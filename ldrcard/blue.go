package ldrcard

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"github.com/apology-is-policy/yip/internal/sealfile"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

// maxSig bounds a signature inside a card or a request. Ed25519 signatures
// are 64 bytes and P-256 ones at most 72.
const maxSig = 128

// Recipient is the machine a blue card is sealed to: the two public keys of
// its credential on the source line. Together they give the credential's ID.
type Recipient struct {
	SigningKey    ldrcrypto.PublicKey
	EncryptionKey ldrcrypto.PublicKey
}

func (r Recipient) clone() Recipient {
	return Recipient{SigningKey: r.SigningKey.Clone(), EncryptionKey: r.EncryptionKey.Clone()}
}

// OpenFunc opens enc ‖ ciphertext that was sealed to one credential's
// encryption key. The OpenSealedToMe method of a vault credential is one, so
// the key itself stays in the vault.
type OpenFunc func(info, aad, sealed []byte) ([]byte, error)

// BlueCard is what a blue card carries.
//
// A BlueCard that OpenBlue returned has been opened and found consistent, and
// nothing more. Who issued it is still a claim until VerifyIssuer has passed.
type BlueCard struct {
	// CardID is chosen by the issuer with NewCardID before sealing.
	CardID CardID
	// SourceLineID and SourceCredID name the line the machine already belongs
	// to and its credential there. The card is sealed to that credential.
	SourceLineID []byte
	SourceCredID [32]byte
	// Ticket is the yip-pair:// ticket for the target line.
	Ticket string
	// TargetLineID, TargetDescriptorDigest and TargetOperatorKey say which line
	// the card leads to. The joining desk compares them with the invitation it
	// fetches from the slot.
	TargetLineID           []byte
	TargetDescriptorDigest [32]byte
	TargetOperatorKey      ldrcrypto.PublicKey
	// Grant is what the invitation offers.
	Grant ldrcrypto.JoinGrant
	// IssuedMS and ExpiresMS are Unix milliseconds. ExpiresMS is the one
	// deadline the relay quoted; the ticket carries the same value.
	IssuedMS  uint64
	ExpiresMS uint64
	// IssuerKey is the operator key that signed the card. SealBlue takes it
	// from the signer. After OpenBlue it is what the card claims.
	IssuerKey ldrcrypto.PublicKey

	// sig is the issuer's signature. It cannot be set from outside this
	// package, so a BlueCard built by hand never passes VerifyIssuer.
	sig []byte
}

func (c BlueCard) clone() BlueCard {
	c.SourceLineID = bytes.Clone(c.SourceLineID)
	c.TargetLineID = bytes.Clone(c.TargetLineID)
	c.TargetOperatorKey = c.TargetOperatorKey.Clone()
	c.Grant.Capabilities = slices.Clone(c.Grant.Capabilities)
	c.IssuerKey = c.IssuerKey.Clone()
	c.sig = bytes.Clone(c.sig)
	return c
}

func (c BlueCard) header() Header {
	return Header{Color: ColorBlue, CardID: c.CardID, ExpiresMS: c.ExpiresMS, SourceLineID: c.SourceLineID, SourceCredID: c.SourceCredID}
}

func validLineID(id []byte) bool { return len(id) >= minLineID && len(id) <= maxLineID }

// check holds a blue card's contents to the rules that sealing and opening
// both apply.
func (c BlueCard) check() error {
	if c.CardID == (CardID{}) {
		return errors.New("the card has no ID")
	}
	if err := checkTimes(c.IssuedMS, c.ExpiresMS); err != nil {
		return err
	}
	if !validLineID(c.SourceLineID) || !validLineID(c.TargetLineID) {
		return errors.New("line ID length")
	}
	if c.SourceCredID == ([32]byte{}) {
		return errors.New("no source credential")
	}
	if c.TargetDescriptorDigest == ([32]byte{}) {
		return errors.New("no target descriptor digest")
	}
	if err := c.TargetOperatorKey.ValidateSigningKey(); err != nil {
		return fmt.Errorf("target operator key: %v", err)
	}
	if err := c.IssuerKey.ValidateSigningKey(); err != nil {
		return fmt.Errorf("issuer key: %v", err)
	}
	line, err := checkTicket(c.Ticket, c.ExpiresMS)
	if err != nil {
		return err
	}
	if !bytes.Equal(line, c.TargetLineID) {
		return errors.New("the ticket leads to another line than the card names")
	}
	return nil
}

func (c BlueCard) encodeInner() ([]byte, error) {
	grant, err := encodeGrant(c.Grant)
	if err != nil {
		return nil, err
	}
	opKey, err := c.TargetOperatorKey.ToCBOR()
	if err != nil {
		return nil, fmt.Errorf("%w: target operator key: %v", ErrInvalid, err)
	}
	return ldrcrypto.MarshalCBORWithLimits(ldrcrypto.Map{
		{Key: "card_id", Value: c.CardID[:]},
		{Key: "expires_ms", Value: c.ExpiresMS},
		{Key: "grant", Value: grant},
		{Key: "issued_ms", Value: c.IssuedMS},
		{Key: "schema", Value: schemaBlue},
		{Key: "target_descriptor_digest", Value: c.TargetDescriptorDigest[:]},
		{Key: "target_line_id", Value: c.TargetLineID},
		{Key: "target_operator_key", Value: opKey},
		{Key: "ticket", Value: c.Ticket},
	}, cardLimits)
}

// signedParts returns the two encodings the issuer signs, and what is signed:
// CBOR[header, inner], each as a byte string. Everything in them comes from
// the card's fields as they are now.
func (c BlueCard) signedParts() (hdr, inner, signed []byte, err error) {
	hdr, err = encodeHeader(c.header(), nil)
	if err != nil {
		return nil, nil, nil, err
	}
	inner, err = c.encodeInner()
	if err != nil {
		return nil, nil, nil, err
	}
	signed, err = ldrcrypto.MarshalCBORWithLimits([]any{hdr, inner}, cardLimits)
	if err != nil {
		sealfile.Wipe(inner)
		return nil, nil, nil, err
	}
	return hdr, inner, signed, nil
}

// SealBlue seals a blue card to one machine and signs it with an operator key
// of the source line.
//
// to is the machine's credential on the source line. The card must name that
// credential: c.SourceCredID has to be the ID the two keys give. c.IssuerKey
// may be left empty; if set, it must be the signer's key.
//
// The signature is checked under the signer's own public key before the card
// is sealed, so a signer that returns something else fails here and not on
// the joining desk.
func SealBlue(c BlueCard, to Recipient, issuer ldrcrypto.Signer) ([]byte, error) {
	if issuer == nil {
		return nil, fmt.Errorf("%w: no issuer", ErrInvalid)
	}
	// One private copy of everything the caller handed in. It is checked and
	// then used, and the caller cannot change it in between.
	c, to = c.clone(), to.clone()
	issuerKey := issuer.PublicKey().Clone()
	if c.IssuerKey.Alg != "" || len(c.IssuerKey.Bytes) != 0 {
		if !c.IssuerKey.Equal(issuerKey) {
			return nil, fmt.Errorf("%w: the card names another issuer than the key that signs it", ErrInvalid)
		}
	}
	c.IssuerKey = issuerKey
	c.sig = nil
	if err := c.check(); err != nil {
		if errors.Is(err, ErrInconsistent) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	credID, err := ldrcrypto.DeriveCredID(to.SigningKey, to.EncryptionKey)
	if err != nil {
		return nil, fmt.Errorf("%w: recipient: %v", ErrInvalid, err)
	}
	if credID != c.SourceCredID {
		return nil, fmt.Errorf("%w: the card names another credential than the one it is sealed to", ErrInvalid)
	}

	hdr, inner, signed, err := c.signedParts()
	if err != nil {
		return nil, err
	}
	defer sealfile.Wipe(inner)
	defer sealfile.Wipe(signed)
	sig, err := ldrcrypto.SignDomain(issuer, PurposeBlueIssue, 1, signed)
	if err != nil {
		return nil, err
	}
	if len(sig) == 0 || len(sig) > maxSig {
		return nil, fmt.Errorf("%w: signature length", ErrIssuer)
	}
	if err := ldrcrypto.VerifyDomain(issuerKey, PurposeBlueIssue, 1, signed, sig); err != nil {
		return nil, fmt.Errorf("%w: the signature does not verify under the signer's own key", ErrIssuer)
	}
	ik, err := issuerKey.ToCBOR()
	if err != nil {
		return nil, fmt.Errorf("%w: issuer key: %v", ErrInvalid, err)
	}
	plain, err := ldrcrypto.MarshalCBORWithLimits(ldrcrypto.Map{
		{Key: "inner", Value: inner},
		{Key: "issuer_key", Value: ik},
		{Key: "sig", Value: sig},
	}, cardLimits)
	if err != nil {
		return nil, err
	}
	defer sealfile.Wipe(plain)
	prefix, err := sealfile.Prefix(cardKind, hdr)
	if err != nil {
		return nil, err
	}
	// HPKE returns its enc value only now, so it cannot be inside the header
	// or the signed bytes. It travels in front of the ciphertext, and HPKE's
	// own key schedule binds it.
	enc, ct, err := ldrcrypto.HPKESealBase(to.EncryptionKey, []byte(LabelBlue), prefix, plain)
	if err != nil {
		return nil, err
	}
	if len(enc) != hpkeEncSize {
		return nil, errors.New("ldrcard: unexpected HPKE enc length")
	}
	file := make([]byte, 0, len(prefix)+len(enc)+len(ct))
	file = append(append(append(file, prefix...), enc...), ct...)
	if int64(len(file)) > cardKind.MaxFile {
		return nil, fmt.Errorf("%w: the card would exceed its size limit", ErrInvalid)
	}
	return file, nil
}

// OpenBlue opens a blue card on the machine it was sealed to. find is given
// the line and the credential the card's header names and returns that
// credential's opening function; with a vault it looks the credential up and
// returns its OpenSealedToMe. An error from find, for example that this desk
// holds no such credential, is returned unchanged.
//
// The header is a claim when find is called. Once the card has opened, the
// header is known to be the one it was sealed with.
//
// What is returned has passed these checks: framing and limits; it opens under
// that credential; header and body name the same card and deadline; the
// ticket leads to the target line and carries the same deadline; every
// encoding is the one this package writes. It has not been checked who issued
// it. Call VerifyIssuer next, after syncing the source line.
func OpenBlue(file []byte, find func(sourceLine []byte, sourceCred [32]byte) (OpenFunc, error)) (BlueCard, error) {
	if find == nil {
		return BlueCard{}, fmt.Errorf("%w: no way to open was given", ErrInvalid)
	}
	if int64(len(file)) > cardKind.MaxFile {
		return BlueCard{}, sealfile.ErrTooLarge
	}
	// One private copy. The header that is decoded, the bytes that are opened
	// and the associated data all come from it.
	file = bytes.Clone(file)
	h, _, sealed, aad, err := split(file)
	if err != nil {
		return BlueCard{}, err
	}
	if h.Color != ColorBlue {
		return BlueCard{}, ErrWrongColor
	}
	if len(sealed) <= hpkeEncSize {
		return BlueCard{}, fmt.Errorf("%w: nothing sealed", ErrNotACard)
	}
	open, err := find(bytes.Clone(h.SourceLineID), h.SourceCredID)
	if err != nil {
		return BlueCard{}, err
	}
	if open == nil {
		return BlueCard{}, ErrNotOpened
	}
	plain, err := open([]byte(LabelBlue), aad, sealed)
	if err != nil {
		if errors.Is(err, sealfile.ErrOpen) || errors.Is(err, ldrcrypto.ErrHPKEDecryptFailed) || errors.Is(err, ldrcrypto.ErrHPKEInvalidInput) {
			return BlueCard{}, ErrNotOpened
		}
		return BlueCard{}, err
	}
	defer sealfile.Wipe(plain)

	dec, err := ldrcrypto.UnmarshalCBOR(plain, cardLimits)
	if err != nil {
		return BlueCard{}, fmt.Errorf("%w: body: %v", ErrNotACard, err)
	}
	m, ok := dec.(map[string]any)
	if !ok {
		return BlueCard{}, fmt.Errorf("%w: body is not a map", ErrNotACard)
	}
	if err := ldrcrypto.RequireExactKeys(m, []string{"inner", "issuer_key", "sig"}); err != nil {
		return BlueCard{}, fmt.Errorf("%w: body: %v", ErrNotACard, err)
	}
	inner, e1 := ldrcrypto.MapBytes(m, "inner")
	sig, e2 := ldrcrypto.MapBytes(m, "sig")
	issuerKey, e3 := ldrcrypto.ParsePublicKey(m["issuer_key"])
	if err := errors.Join(e1, e2, e3); err != nil {
		return BlueCard{}, fmt.Errorf("%w: body: %v", ErrNotACard, err)
	}
	if len(sig) == 0 || len(sig) > maxSig {
		return BlueCard{}, fmt.Errorf("%w: signature length", ErrNotACard)
	}

	idec, err := ldrcrypto.UnmarshalCBOR(inner, cardLimits)
	if err != nil {
		return BlueCard{}, fmt.Errorf("%w: inner: %v", ErrNotACard, err)
	}
	im, ok := idec.(map[string]any)
	if !ok {
		return BlueCard{}, fmt.Errorf("%w: inner is not a map", ErrNotACard)
	}
	if err := ldrcrypto.RequireExactKeys(im, []string{
		"card_id", "expires_ms", "grant", "issued_ms", "schema",
		"target_descriptor_digest", "target_line_id", "target_operator_key", "ticket",
	}); err != nil {
		return BlueCard{}, fmt.Errorf("%w: inner: %v", ErrNotACard, err)
	}
	schema, e1 := ldrcrypto.MapString(im, "schema")
	id, e2 := ldrcrypto.MapBytesLen(im, "card_id", cardIDSize)
	exp, e3 := ldrcrypto.MapUint(im, "expires_ms")
	issued, e4 := ldrcrypto.MapUint(im, "issued_ms")
	ticket, e5 := ldrcrypto.MapString(im, "ticket")
	grant, e6 := decodeGrant(im["grant"])
	digest, e7 := ldrcrypto.MapBytesLen(im, "target_descriptor_digest", 32)
	target, e8 := ldrcrypto.MapBytes(im, "target_line_id")
	opKey, e9 := ldrcrypto.ParsePublicKey(im["target_operator_key"])
	if err := errors.Join(e1, e2, e3, e4, e5, e6, e7, e8, e9); err != nil {
		return BlueCard{}, fmt.Errorf("%w: inner: %v", ErrNotACard, err)
	}
	if schema != schemaBlue {
		return BlueCard{}, fmt.Errorf("%w: unknown body schema", ErrNotACard)
	}
	// The header was authenticated by the open, so these can differ only if
	// the issuer wrote them differently. Refuse all the same.
	if CardID(id) != h.CardID || exp != h.ExpiresMS {
		return BlueCard{}, fmt.Errorf("%w: header and body", ErrInconsistent)
	}
	c := BlueCard{
		CardID:                 h.CardID,
		SourceLineID:           bytes.Clone(h.SourceLineID),
		SourceCredID:           h.SourceCredID,
		Ticket:                 ticket,
		TargetLineID:           bytes.Clone(target),
		TargetDescriptorDigest: [32]byte(digest),
		TargetOperatorKey:      opKey,
		Grant:                  grant,
		IssuedMS:               issued,
		ExpiresMS:              exp,
		IssuerKey:              issuerKey,
		sig:                    bytes.Clone(sig),
	}
	if err := c.check(); err != nil {
		if errors.Is(err, ErrInconsistent) {
			return BlueCard{}, err
		}
		return BlueCard{}, fmt.Errorf("%w: %v", ErrInconsistent, err)
	}
	// The card's fields, encoded again, must give the very bytes that were in
	// the file. VerifyIssuer checks the signature over the fields; this is
	// what makes that the same as checking it over the file.
	hdr2, inner2, signed, err := c.signedParts()
	if err != nil {
		return BlueCard{}, fmt.Errorf("%w: %v", ErrNotACard, err)
	}
	defer sealfile.Wipe(inner2)
	defer sealfile.Wipe(signed)
	prefix2, err := sealfile.Prefix(cardKind, hdr2)
	if err != nil || !bytes.Equal(prefix2, aad) || !bytes.Equal(inner2, inner) {
		return BlueCard{}, fmt.Errorf("%w: not in this package's encoding", ErrNotACard)
	}
	return c, nil
}

// VerifyIssuer checks who issued an opened blue card. The caller has just
// synced and verified the source line; isOperatorNow answers from that view
// whether a key is one of that line's operators now. A source line that cannot
// be synced is a reason not to call this at all, never a reason to pass.
//
// It checks, in this order: the card came from OpenBlue or SealBlue and has
// not been altered since, the issuer's key is an operator of the source line
// now, and the signature over the card's header and body verifies under that
// key. The signature is checked over the card's fields as they are at this
// moment, so a field changed after opening fails here.
func (c BlueCard) VerifyIssuer(isOperatorNow func(sourceLine []byte, key ldrcrypto.PublicKey) bool) error {
	if isOperatorNow == nil {
		return fmt.Errorf("%w: no view of the source line was given", ErrIssuer)
	}
	c = c.clone()
	if len(c.sig) == 0 {
		return fmt.Errorf("%w: the card carries no signature", ErrIssuer)
	}
	if err := c.check(); err != nil {
		return fmt.Errorf("%w: %v", ErrIssuer, err)
	}
	_, inner, signed, err := c.signedParts()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrIssuer, err)
	}
	defer sealfile.Wipe(inner)
	defer sealfile.Wipe(signed)
	if !isOperatorNow(bytes.Clone(c.SourceLineID), c.IssuerKey.Clone()) {
		return fmt.Errorf("%w: the key that signed it is not an operator of the source line now", ErrIssuer)
	}
	if err := ldrcrypto.VerifyDomain(c.IssuerKey, PurposeBlueIssue, 1, signed, c.sig); err != nil {
		return fmt.Errorf("%w: the signature does not verify", ErrIssuer)
	}
	return nil
}

// Issued returns what identifies this card in blue evidence.
func (c BlueCard) Issued() IssuedBlue {
	return IssuedBlue{
		CardID:       c.CardID,
		SourceLineID: bytes.Clone(c.SourceLineID),
		SourceCredID: c.SourceCredID,
		TargetLineID: bytes.Clone(c.TargetLineID),
	}
}
