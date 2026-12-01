// Package ldrcard makes and opens invitation cards.
//
// A red card is the existing pairing ticket inside a second lock: a file,
// plus a generated string that travels another way. A blue card is sealed to
// one machine's key and needs no string; it carries the signature of an
// operator of the line that machine already belongs to.
//
// Neither card admits anyone. A card leads to a request, and the operator's
// key signs an admission after a person has confirmed it.
//
// The design, and what a card does not protect against, is written down in
// docs/TEAM-SETUP-TECHNICAL.md sections 3 and 6.
package ldrcard

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/apology-is-policy/yip/internal/sealfile"
	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

const (
	// LabelRed derives a red card's key from its string.
	LabelRed = "yip.card.v1.red"
	// LabelBlue is the HPKE info of a blue card. A vault credential opens
	// nothing sealed under another label.
	LabelBlue = "yip.card.v1.blue"

	// PurposeBlueIssue is what an operator key signs to issue a blue card.
	PurposeBlueIssue = "yip.card.blue.issue"
	// PurposeBlueEvidence is what a machine's credential signs to link one
	// join request to one blue card.
	PurposeBlueEvidence = "yip.card.blue.evidence"

	ColorRed  = "red"
	ColorBlue = "blue"

	schemaRed  = "yip.card.red.v1"
	schemaBlue = "yip.card.blue.v1"

	cardIDSize   = 16
	hpkeEncSize  = ldrcrypto.X25519PublicKeySize
	maxNamespace = 128
	maxTicket    = 4096
	minLineID    = 16
	maxLineID    = 64
)

var cardKind = sealfile.Kind{
	Magic:   [8]byte{'Y', 'I', 'P', 'C', 'A', 'R', 'D', 0},
	Version: 1,
	MaxFile: 64 << 10,
}

var cardLimits = ldrcrypto.Limits{MaxBytes: 64 << 10, MaxDepth: 6, MaxItems: 64}

var (
	// ErrNotACard reports bytes that are not a well-formed card.
	ErrNotACard = errors.New("ldrcard: not a card")
	// ErrWrongColor reports a card of the other colour than the one asked for.
	ErrWrongColor = errors.New("ldrcard: the card is of the other colour")
	// ErrNotOpened reports a wrong string, a card for another machine, or a
	// card that was altered. The three cannot be told apart.
	ErrNotOpened = errors.New("ldrcard: the card does not open")
	// ErrInconsistent reports a card whose parts disagree with each other, for
	// example a ticket with another deadline than the card's.
	ErrInconsistent = errors.New("ldrcard: the card's parts disagree")
	// ErrInvalid reports contents that may not go into a card.
	ErrInvalid = errors.New("ldrcard: invalid card contents")
	// ErrIssuer reports a blue card that was not issued by an operator of its
	// source line, or whose signature does not verify.
	ErrIssuer = errors.New("ldrcard: the blue card was not issued by an operator of its source line")
)

// CardID names one card. It is random, and is chosen before the card is
// sealed so that the operator's record of the card can be written first.
type CardID [cardIDSize]byte

// NewCardID returns a fresh card ID.
func NewCardID() (CardID, error) {
	var id CardID
	for id == (CardID{}) {
		if _, err := io.ReadFull(rand.Reader, id[:]); err != nil {
			return CardID{}, err
		}
	}
	return id, nil
}

// Header is what a card says about itself before it is opened. These are
// claims: anyone can write a header. A board may show them, and must not act
// on them.
type Header struct {
	Color     string
	CardID    CardID
	ExpiresMS uint64
	// SourceLineID and SourceCredID are set for a blue card: the line the
	// machine already belongs to, and its credential there.
	SourceLineID []byte
	SourceCredID [32]byte
}

func encodeHeader(h Header, nonce []byte) ([]byte, error) {
	m := ldrcrypto.Map{
		{Key: "card_id", Value: h.CardID[:]},
		{Key: "color", Value: h.Color},
		{Key: "expires_ms", Value: h.ExpiresMS},
	}
	switch h.Color {
	case ColorRed:
		m = append(m, ldrcrypto.MapEntry{Key: "nonce", Value: nonce})
	case ColorBlue:
		m = append(m,
			ldrcrypto.MapEntry{Key: "source_cred_id", Value: h.SourceCredID[:]},
			ldrcrypto.MapEntry{Key: "source_line_id", Value: h.SourceLineID},
		)
	default:
		return nil, ErrInvalid
	}
	return ldrcrypto.MarshalCBORWithLimits(m, cardLimits)
}

func decodeHeader(raw []byte) (h Header, nonce []byte, err error) {
	dec, err := ldrcrypto.UnmarshalCBOR(raw, cardLimits)
	if err != nil {
		return h, nil, fmt.Errorf("%w: header: %v", ErrNotACard, err)
	}
	m, ok := dec.(map[string]any)
	if !ok {
		return h, nil, fmt.Errorf("%w: header is not a map", ErrNotACard)
	}
	color, err := ldrcrypto.MapString(m, "color")
	if err != nil {
		return h, nil, fmt.Errorf("%w: header: %v", ErrNotACard, err)
	}
	var keys []string
	switch color {
	case ColorRed:
		keys = []string{"card_id", "color", "expires_ms", "nonce"}
	case ColorBlue:
		keys = []string{"card_id", "color", "expires_ms", "source_cred_id", "source_line_id"}
	default:
		return h, nil, fmt.Errorf("%w: unknown colour", ErrNotACard)
	}
	if err := ldrcrypto.RequireExactKeys(m, keys); err != nil {
		return h, nil, fmt.Errorf("%w: header: %v", ErrNotACard, err)
	}
	id, e1 := ldrcrypto.MapBytesLen(m, "card_id", cardIDSize)
	exp, e2 := ldrcrypto.MapUint(m, "expires_ms")
	if err := errors.Join(e1, e2); err != nil {
		return h, nil, fmt.Errorf("%w: header: %v", ErrNotACard, err)
	}
	h = Header{Color: color, CardID: CardID(id), ExpiresMS: exp}
	if color == ColorRed {
		nonce, err = ldrcrypto.MapBytesLen(m, "nonce", sealfile.NonceSize)
		if err != nil {
			return Header{}, nil, fmt.Errorf("%w: header: %v", ErrNotACard, err)
		}
		return h, bytes.Clone(nonce), nil
	}
	line, e1 := ldrcrypto.MapBytes(m, "source_line_id")
	cred, e2 := ldrcrypto.MapBytesLen(m, "source_cred_id", 32)
	if err := errors.Join(e1, e2); err != nil {
		return Header{}, nil, fmt.Errorf("%w: header: %v", ErrNotACard, err)
	}
	if len(line) < minLineID || len(line) > maxLineID {
		return Header{}, nil, fmt.Errorf("%w: header: line ID length", ErrNotACard)
	}
	h.SourceLineID = bytes.Clone(line)
	h.SourceCredID = [32]byte(cred)
	return h, nil, nil
}

// split takes a card apart: its claims, the nonce of a red card, the sealed
// part, and the associated data the seal was made with.
func split(file []byte) (h Header, nonce, sealed, aad []byte, err error) {
	hdr, sealed, aad, err := sealfile.Split(cardKind, file)
	if err != nil {
		if errors.Is(err, sealfile.ErrTooLarge) {
			return h, nil, nil, nil, err
		}
		return h, nil, nil, nil, fmt.Errorf("%w: %v", ErrNotACard, err)
	}
	h, nonce, err = decodeHeader(hdr)
	if err != nil {
		return Header{}, nil, nil, nil, err
	}
	return h, nonce, sealed, aad, nil
}

// PeekHeader returns what a card claims about itself. Nothing in the result
// has been verified. A board may say "this card says it expired on Thursday"
// and must still let the person try to open it.
func PeekHeader(file []byte) (Header, error) {
	h, _, _, _, err := split(file)
	return h, err
}

func encodeGrant(g ldrcrypto.JoinGrant) (ldrcrypto.Map, error) {
	if err := g.Validate(); err != nil {
		return nil, fmt.Errorf("%w: grant: %v", ErrInvalid, err)
	}
	if len(g.NamespaceID) > maxNamespace {
		return nil, fmt.Errorf("%w: workstation name too long", ErrInvalid)
	}
	caps := append([]string{}, g.Capabilities...)
	return ldrcrypto.Map{
		{Key: "actor_limit", Value: g.ActorLimit},
		{Key: "capabilities", Value: caps},
		{Key: "namespace_id", Value: g.NamespaceID},
		{Key: "reader", Value: g.Reader},
	}, nil
}

func decodeGrant(v any) (ldrcrypto.JoinGrant, error) {
	var g ldrcrypto.JoinGrant
	m, ok := v.(map[string]any)
	if !ok {
		return g, errors.New("grant is not a map")
	}
	if err := ldrcrypto.RequireExactKeys(m, []string{"actor_limit", "capabilities", "namespace_id", "reader"}); err != nil {
		return g, err
	}
	limit, e1 := ldrcrypto.MapUint(m, "actor_limit")
	caps, e2 := ldrcrypto.MapArray(m, "capabilities")
	ns, e3 := ldrcrypto.MapString(m, "namespace_id")
	reader, e4 := ldrcrypto.MapBool(m, "reader")
	if err := errors.Join(e1, e2, e3, e4); err != nil {
		return g, err
	}
	g = ldrcrypto.JoinGrant{NamespaceID: ns, ActorLimit: limit, Reader: reader}
	for _, c := range caps {
		s, ok := c.(string)
		if !ok {
			return ldrcrypto.JoinGrant{}, errors.New("capability is not text")
		}
		g.Capabilities = append(g.Capabilities, s)
	}
	if err := g.Validate(); err != nil {
		return ldrcrypto.JoinGrant{}, err
	}
	if len(g.NamespaceID) > maxNamespace {
		return ldrcrypto.JoinGrant{}, errors.New("workstation name too long")
	}
	return g, nil
}

// checkTicket requires that a ticket parses and carries the card's deadline.
// It returns the line the ticket leads to.
func checkTicket(ticket string, expiresMS uint64) (lineID []byte, err error) {
	if len(ticket) == 0 || len(ticket) > maxTicket {
		return nil, fmt.Errorf("%w: ticket length", ErrInconsistent)
	}
	t, err := ldrclient.ParsePairTicket(ticket)
	if err != nil {
		return nil, fmt.Errorf("%w: the ticket does not parse", ErrInconsistent)
	}
	if t.ExpiresMS != expiresMS {
		return nil, fmt.Errorf("%w: the ticket and the card name different deadlines", ErrInconsistent)
	}
	return t.LineID, nil
}

func checkTimes(issuedMS, expiresMS uint64) error {
	if expiresMS == 0 || issuedMS == 0 || issuedMS >= expiresMS || expiresMS > ldrcrypto.MaxCounter {
		return fmt.Errorf("%w: issue time and deadline", ErrInvalid)
	}
	return nil
}

// RedCard is what a red card carries.
type RedCard struct {
	// CardID is chosen by the issuer with NewCardID before sealing.
	CardID CardID
	// Ticket is the existing yip-pair:// ticket: the line, the relay with its
	// pin, the deadline and the slot secret.
	Ticket string
	// Grant is what the invitation offers, for display. The joining desk
	// checks it against the operator's invitation fetched from the slot.
	Grant ldrcrypto.JoinGrant
	// IssuedMS and ExpiresMS are Unix milliseconds. ExpiresMS is the one
	// deadline the relay quoted; the ticket carries the same value.
	IssuedMS  uint64
	ExpiresMS uint64
}

func (c RedCard) encodeBody() ([]byte, error) {
	grant, err := encodeGrant(c.Grant)
	if err != nil {
		return nil, err
	}
	return ldrcrypto.MarshalCBORWithLimits(ldrcrypto.Map{
		{Key: "card_id", Value: c.CardID[:]},
		{Key: "expires_ms", Value: c.ExpiresMS},
		{Key: "grant", Value: grant},
		{Key: "issued_ms", Value: c.IssuedMS},
		{Key: "schema", Value: schemaRed},
		{Key: "ticket", Value: c.Ticket},
	}, cardLimits)
}

// SealRed seals a red card and makes the string that opens it. The string is
// generated here and seals exactly this one card. The file and the string are
// meant to travel two different ways.
func SealRed(c RedCard) (file []byte, unlock string, err error) {
	if c.CardID == (CardID{}) {
		return nil, "", fmt.Errorf("%w: the card has no ID", ErrInvalid)
	}
	if err := checkTimes(c.IssuedMS, c.ExpiresMS); err != nil {
		return nil, "", err
	}
	if _, err := checkTicket(c.Ticket, c.ExpiresMS); err != nil {
		return nil, "", err
	}
	plain, err := c.encodeBody()
	if err != nil {
		return nil, "", err
	}
	defer sealfile.Wipe(plain)
	nonce, err := sealfile.NewNonce()
	if err != nil {
		return nil, "", err
	}
	hdr, err := encodeHeader(Header{Color: ColorRed, CardID: c.CardID, ExpiresMS: c.ExpiresMS}, nonce)
	if err != nil {
		return nil, "", err
	}
	prefix, err := sealfile.Prefix(cardKind, hdr)
	if err != nil {
		return nil, "", err
	}
	unlock, raw, err := sealfile.NewString()
	if err != nil {
		return nil, "", err
	}
	defer sealfile.Wipe(raw[:])
	key, err := sealfile.DeriveKey(raw[:], c.CardID[:], LabelRed, sealfile.KeySize)
	if err != nil {
		return nil, "", err
	}
	defer sealfile.Wipe(key)
	sealed, err := sealfile.Seal(key, nonce, prefix, plain)
	if err != nil {
		return nil, "", err
	}
	file = append(prefix, sealed...)
	if int64(len(file)) > cardKind.MaxFile {
		return nil, "", fmt.Errorf("%w: the card would exceed its size limit", ErrInvalid)
	}
	return file, unlock, nil
}

// OpenRed opens a red card with its string. A mistyped string is reported as
// sealfile.ErrStringMistyped before anything is opened. A wrong string and an
// altered card are both ErrNotOpened.
func OpenRed(file []byte, unlock string) (RedCard, error) {
	raw, err := sealfile.ParseString(unlock)
	if err != nil {
		return RedCard{}, err
	}
	defer sealfile.Wipe(raw[:])
	h, nonce, sealed, aad, err := split(file)
	if err != nil {
		return RedCard{}, err
	}
	if h.Color != ColorRed {
		return RedCard{}, ErrWrongColor
	}
	key, err := sealfile.DeriveKey(raw[:], h.CardID[:], LabelRed, sealfile.KeySize)
	if err != nil {
		return RedCard{}, err
	}
	defer sealfile.Wipe(key)
	plain, err := sealfile.Open(key, nonce, aad, sealed)
	if err != nil {
		return RedCard{}, ErrNotOpened
	}
	defer sealfile.Wipe(plain)

	dec, err := ldrcrypto.UnmarshalCBOR(plain, cardLimits)
	if err != nil {
		return RedCard{}, fmt.Errorf("%w: body: %v", ErrNotACard, err)
	}
	m, ok := dec.(map[string]any)
	if !ok {
		return RedCard{}, fmt.Errorf("%w: body is not a map", ErrNotACard)
	}
	if err := ldrcrypto.RequireExactKeys(m, []string{"card_id", "expires_ms", "grant", "issued_ms", "schema", "ticket"}); err != nil {
		return RedCard{}, fmt.Errorf("%w: body: %v", ErrNotACard, err)
	}
	schema, e1 := ldrcrypto.MapString(m, "schema")
	id, e2 := ldrcrypto.MapBytesLen(m, "card_id", cardIDSize)
	exp, e3 := ldrcrypto.MapUint(m, "expires_ms")
	issued, e4 := ldrcrypto.MapUint(m, "issued_ms")
	ticket, e5 := ldrcrypto.MapString(m, "ticket")
	grant, e6 := decodeGrant(m["grant"])
	if err := errors.Join(e1, e2, e3, e4, e5, e6); err != nil {
		return RedCard{}, fmt.Errorf("%w: body: %v", ErrNotACard, err)
	}
	if schema != schemaRed {
		return RedCard{}, fmt.Errorf("%w: unknown body schema", ErrNotACard)
	}
	// The header was authenticated by the open, so these can differ only if
	// the issuer wrote them differently. Refuse all the same: a card names
	// one ID and one deadline.
	if h.CardID == (CardID{}) || CardID(id) != h.CardID || exp != h.ExpiresMS {
		return RedCard{}, fmt.Errorf("%w: header and body", ErrInconsistent)
	}
	if err := checkTimes(issued, exp); err != nil {
		return RedCard{}, fmt.Errorf("%w: %v", ErrInconsistent, err)
	}
	if _, err := checkTicket(ticket, exp); err != nil {
		return RedCard{}, err
	}
	return RedCard{CardID: h.CardID, Ticket: ticket, Grant: grant, IssuedMS: issued, ExpiresMS: exp}, nil
}
