package ldrcard

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
)

// A machine that joins with a blue card sends its join request inside a small
// container, next to evidence that links this one request to this one card:
//
//	"YIPREQ2\0" ‖ CBOR{schema, kind: "blue", request, evidence}
//
// A machine that joins with a red card sends the join request as it is today.
// The two cannot be confused: a join request is a CBOR map, and the first
// byte of the container cannot begin one.
const (
	requestMagic  = "YIPREQ2\x00"
	schemaRequest = "yip.pair.request.v2"

	// KindPlain is the kind of a join request sent as it is today.
	KindPlain = ""
	// KindBlue is the kind of a join request that carries blue evidence.
	KindBlue = "blue"

	// MaxRequestBytes is the largest request that fits a pairing envelope. The
	// envelope's sealing refuses a plaintext over this size; EncodeRequest
	// refuses at the same number, so an oversize request fails where it is
	// built and not at the relay.
	MaxRequestBytes = ldrrelay.MaxPairEnvelopeBytes - 256
)

var requestLimits = ldrcrypto.Limits{MaxBytes: MaxRequestBytes, MaxDepth: 6, MaxItems: 32}

var (
	// ErrRequest reports bytes that are not a request this package reads, or a
	// request of a kind the slot does not accept.
	ErrRequest = errors.New("ldrcard: not an acceptable pairing request")
	// ErrEvidence reports blue evidence that names another card or source, or
	// whose signature does not verify for this request.
	ErrEvidence = errors.New("ldrcard: the evidence does not link this request to this card")
)

// IssuedBlue identifies a blue card for its evidence. The joining desk takes
// it from the opened card (BlueCard.Issued). The operator's desk takes it from
// its own record of the card it issued, never from what arrives.
type IssuedBlue struct {
	CardID       CardID
	SourceLineID []byte
	SourceCredID [32]byte
	TargetLineID []byte
}

func (b IssuedBlue) clone() IssuedBlue {
	b.SourceLineID = bytes.Clone(b.SourceLineID)
	b.TargetLineID = bytes.Clone(b.TargetLineID)
	return b
}

func (b IssuedBlue) check() error {
	if b.CardID == (CardID{}) || b.SourceCredID == ([32]byte{}) || !validLineID(b.SourceLineID) || !validLineID(b.TargetLineID) {
		return fmt.Errorf("%w: a blue card is named by its ID, its source line and credential, and its target line", ErrInvalid)
	}
	return nil
}

// Evidence is what the joining machine adds to its join request: which card,
// and a signature by the credential the card was sealed to.
type Evidence struct {
	CardID       CardID
	SourceLineID []byte
	SourceCredID [32]byte
	Sig          []byte
}

func (e Evidence) clone() Evidence {
	e.SourceLineID = bytes.Clone(e.SourceLineID)
	e.Sig = bytes.Clone(e.Sig)
	return e
}

// evidenceBody is what the source credential signs. requestDigest is the
// digest ldrcrypto.VerifyJoinRequest returns. It covers the fresh keys, the
// grant, the target line and its generation, so the evidence is good for that
// one request and no other.
func evidenceBody(b IssuedBlue, requestDigest [32]byte) ([]byte, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	if requestDigest == ([32]byte{}) {
		return nil, fmt.Errorf("%w: no request digest", ErrInvalid)
	}
	return ldrcrypto.MarshalCBORWithLimits([]any{
		b.CardID[:], b.SourceLineID, b.SourceCredID[:], b.TargetLineID, requestDigest[:],
	}, requestLimits)
}

// SignEvidence makes the evidence for one join request. src is the signer of
// the credential the card was sealed to. The signature is checked under the
// signer's own public key before it is returned.
func SignEvidence(src ldrcrypto.Signer, card IssuedBlue, requestDigest [32]byte) (Evidence, error) {
	if src == nil {
		return Evidence{}, fmt.Errorf("%w: no signer", ErrInvalid)
	}
	card = card.clone()
	body, err := evidenceBody(card, requestDigest)
	if err != nil {
		return Evidence{}, err
	}
	pub := src.PublicKey().Clone()
	sig, err := ldrcrypto.SignDomain(src, PurposeBlueEvidence, 1, body)
	if err != nil {
		return Evidence{}, err
	}
	if len(sig) == 0 || len(sig) > maxSig {
		return Evidence{}, fmt.Errorf("%w: signature length", ErrEvidence)
	}
	if err := ldrcrypto.VerifyDomain(pub, PurposeBlueEvidence, 1, body, sig); err != nil {
		return Evidence{}, fmt.Errorf("%w: the signature does not verify under the signer's own key", ErrEvidence)
	}
	return Evidence{CardID: card.CardID, SourceLineID: card.SourceLineID, SourceCredID: card.SourceCredID, Sig: sig}, nil
}

// VerifyEvidence checks evidence on the operator's desk.
//
// expect comes from the operator's own record of the card. source is the
// credential as the source line records it now, which the caller has just
// synced; its two keys must give the credential ID in the record, and the
// signature must verify under its signing key. requestDigest is what
// ldrcrypto.VerifyJoinRequest returned for the request that arrived with the
// evidence.
//
// What is verified is a signature over the operator's record and that digest.
// The fields of ev are compared with the record and are not what is signed
// over, so evidence cannot steer the check to another card.
func VerifyEvidence(ev Evidence, expect IssuedBlue, requestDigest [32]byte, source Recipient) error {
	ev, expect, source = ev.clone(), expect.clone(), source.clone()
	body, err := evidenceBody(expect, requestDigest)
	if err != nil {
		return err
	}
	credID, err := ldrcrypto.DeriveCredID(source.SigningKey, source.EncryptionKey)
	if err != nil {
		return fmt.Errorf("%w: source credential: %v", ErrInvalid, err)
	}
	if credID != expect.SourceCredID {
		return fmt.Errorf("%w: these are not the keys of the credential the card was issued to", ErrEvidence)
	}
	if ev.CardID != expect.CardID || ev.SourceCredID != expect.SourceCredID || !bytes.Equal(ev.SourceLineID, expect.SourceLineID) {
		return fmt.Errorf("%w: it names another card or another source", ErrEvidence)
	}
	if len(ev.Sig) == 0 || len(ev.Sig) > maxSig {
		return fmt.Errorf("%w: signature length", ErrEvidence)
	}
	if err := ldrcrypto.VerifyDomain(source.SigningKey, PurposeBlueEvidence, 1, body, ev.Sig); err != nil {
		return fmt.Errorf("%w: the signature does not verify for this request", ErrEvidence)
	}
	return nil
}

// EncodeRequest puts a signed join request and its blue evidence into one
// container, the plaintext of the pairing envelope. signedRequest is the join
// request exactly as the target line uses it today.
func EncodeRequest(signedRequest []byte, ev Evidence) ([]byte, error) {
	if len(signedRequest) == 0 {
		return nil, fmt.Errorf("%w: no join request", ErrInvalid)
	}
	if ev.CardID == (CardID{}) || ev.SourceCredID == ([32]byte{}) || !validLineID(ev.SourceLineID) || len(ev.Sig) == 0 || len(ev.Sig) > maxSig {
		return nil, fmt.Errorf("%w: incomplete evidence", ErrInvalid)
	}
	if len(signedRequest) > MaxRequestBytes {
		return nil, fmt.Errorf("%w: the request would exceed %d bytes", ErrInvalid, MaxRequestBytes)
	}
	ev = ev.clone()
	body, err := ldrcrypto.MarshalCBORWithLimits(ldrcrypto.Map{
		{Key: "evidence", Value: ldrcrypto.Map{
			{Key: "card_id", Value: ev.CardID[:]},
			{Key: "sig", Value: ev.Sig},
			{Key: "source_cred_id", Value: ev.SourceCredID[:]},
			{Key: "source_line_id", Value: ev.SourceLineID},
		}},
		{Key: "kind", Value: KindBlue},
		{Key: "request", Value: bytes.Clone(signedRequest)},
		{Key: "schema", Value: schemaRequest},
	}, requestLimits)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	out := append([]byte(requestMagic), body...)
	if len(out) > MaxRequestBytes {
		return nil, fmt.Errorf("%w: the request would exceed %d bytes", ErrInvalid, MaxRequestBytes)
	}
	return out, nil
}

// DecodeRequest reads the plaintext of a pairing request envelope.
//
// A join request as it is sent today comes back unchanged with KindPlain and
// no evidence; it has not been parsed here. A container comes back as
// KindBlue with the join request and the evidence that travelled with it;
// neither has been verified. Anything else is ErrRequest: an unknown schema or
// kind, a container that is not exactly in this package's encoding, bytes
// that cannot begin a join request.
//
// Which kind a slot accepts is decided by AcceptKind, from the operator's own
// record of the card, and never from the request.
func DecodeRequest(raw []byte) (kind string, signedRequest []byte, ev *Evidence, err error) {
	if len(raw) == 0 || len(raw) > MaxRequestBytes {
		return "", nil, nil, fmt.Errorf("%w: length", ErrRequest)
	}
	raw = bytes.Clone(raw)
	if !bytes.HasPrefix(raw, []byte(requestMagic)) {
		// A join request is a CBOR map: major type 5.
		if raw[0]>>5 != 5 {
			return "", nil, nil, fmt.Errorf("%w: neither a join request nor a container", ErrRequest)
		}
		return KindPlain, raw, nil, nil
	}
	body := raw[len(requestMagic):]
	dec, err := ldrcrypto.UnmarshalCBOR(body, requestLimits)
	if err != nil {
		return "", nil, nil, fmt.Errorf("%w: %v", ErrRequest, err)
	}
	m, ok := dec.(map[string]any)
	if !ok {
		return "", nil, nil, fmt.Errorf("%w: not a map", ErrRequest)
	}
	// Schema and kind first, so that a newer container is reported as such
	// and not as a malformed one.
	schema, err := ldrcrypto.MapString(m, "schema")
	if err != nil || schema != schemaRequest {
		return "", nil, nil, fmt.Errorf("%w: unknown schema", ErrRequest)
	}
	k, err := ldrcrypto.MapString(m, "kind")
	if err != nil || k != KindBlue {
		return "", nil, nil, fmt.Errorf("%w: unknown kind", ErrRequest)
	}
	if err := ldrcrypto.RequireExactKeys(m, []string{"evidence", "kind", "request", "schema"}); err != nil {
		return "", nil, nil, fmt.Errorf("%w: %v", ErrRequest, err)
	}
	req, err := ldrcrypto.MapBytes(m, "request")
	if err != nil || len(req) == 0 {
		return "", nil, nil, fmt.Errorf("%w: no join request", ErrRequest)
	}
	em, ok := m["evidence"].(map[string]any)
	if !ok {
		return "", nil, nil, fmt.Errorf("%w: evidence is not a map", ErrRequest)
	}
	if err := ldrcrypto.RequireExactKeys(em, []string{"card_id", "sig", "source_cred_id", "source_line_id"}); err != nil {
		return "", nil, nil, fmt.Errorf("%w: evidence: %v", ErrRequest, err)
	}
	id, e1 := ldrcrypto.MapBytesLen(em, "card_id", cardIDSize)
	sig, e2 := ldrcrypto.MapBytes(em, "sig")
	cred, e3 := ldrcrypto.MapBytesLen(em, "source_cred_id", 32)
	line, e4 := ldrcrypto.MapBytes(em, "source_line_id")
	if err := errors.Join(e1, e2, e3, e4); err != nil {
		return "", nil, nil, fmt.Errorf("%w: evidence: %v", ErrRequest, err)
	}
	e := Evidence{CardID: CardID(id), SourceLineID: bytes.Clone(line), SourceCredID: [32]byte(cred), Sig: bytes.Clone(sig)}
	// Only the one encoding EncodeRequest writes is read.
	again, err := EncodeRequest(req, e)
	if err != nil || !bytes.Equal(again, raw) {
		return "", nil, nil, fmt.Errorf("%w: not in this package's encoding", ErrRequest)
	}
	return KindBlue, bytes.Clone(req), &e, nil
}

// AcceptKind is the rule for which kind of request a slot takes. recorded is
// the colour in the operator's own record of the card that opened the slot:
// ColorRed, ColorBlue, or empty when there is no record. arrived is the kind
// DecodeRequest returned.
//
//	record   arrives as       result
//	red      plain            continue as a red card
//	red      a container      refuse
//	blue     a blue container continue with the blue checks
//	blue     plain            refuse: stripped evidence does not turn a blue card into a red one
//	none     anything         refuse: never treated as red or as an old-style invitation
func AcceptKind(recorded, arrived string) error {
	switch {
	case recorded == ColorRed && arrived == KindPlain:
		return nil
	case recorded == ColorBlue && arrived == KindBlue:
		return nil
	case recorded != ColorRed && recorded != ColorBlue:
		return fmt.Errorf("%w: this desk has no record of a card for the slot", ErrRequest)
	default:
		return fmt.Errorf("%w: a %s card's slot does not take this kind of request", ErrRequest, recorded)
	}
}
