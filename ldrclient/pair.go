package ldrclient

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
)

const (
	PairTicketScheme = "yip-pair://"

	PairStepInvitation = "op.invitation"
	PairStepRequest    = "join.request"
	PairStepChallenge  = "op.challenge"
	PairStepProof      = "join.proof"
	PairStepComplete   = "op.complete"

	pairSlotInfo     = "yip.ldr.pair.slot.v1"
	pairAuthInfo     = "yip.ldr.pair.auth.v1"
	pairStepKeyTag   = "yip.ldr.pair.step-key"
	pairEnvelopeTag  = "yip.ldr.pair.envelope"
	maxPairTicketLen = 4096
)

var (
	ErrInvalidPairTicket     = errors.New("ldrclient: invalid pairing ticket")
	ErrPairOriginMismatch    = errors.New("ldrclient: fetched line descriptor disagrees with pairing ticket")
	ErrPairEnvelopeCorrupted = errors.New("ldrclient: pairing envelope authentication or decryption failed")
)

// PairTicket holds the secret bootstrap material for relay-mediated pairing.
// String and GoString intentionally redact the secret so accidental formatting
// never leaks capability material to logs or error strings; use EncodeTicket
// explicitly when exporting to a private file or operator display.
type PairTicket struct {
	LineID    []byte
	Origin    ldrcrypto.RelayOrigin
	ExpiresMS uint64
	Secret    [32]byte
}

func (PairTicket) String() string   { return "yip-pair://[redacted]" }
func (PairTicket) GoString() string { return "ldrclient.PairTicket{Redacted: true}" }

// NewPairTicket generates a fresh 256-bit pairing capability for desc expiring
// at absolute Unix timestamp expiresMS.
func NewPairTicket(desc ldrcrypto.CreationDescriptor, expiresMS uint64) (PairTicket, error) {
	if len(desc.LineID) < 16 || len(desc.LineID) > 64 {
		return PairTicket{}, fmt.Errorf("%w: invalid line ID length", ErrInvalidPairTicket)
	}
	if expiresMS == 0 {
		return PairTicket{}, fmt.Errorf("%w: missing expiry", ErrInvalidPairTicket)
	}
	if err := desc.RelayOrigin.Validate(); err != nil {
		return PairTicket{}, fmt.Errorf("%w: %v", ErrInvalidPairTicket, err)
	}
	var sec [32]byte
	if _, err := io.ReadFull(rand.Reader, sec[:]); err != nil {
		return PairTicket{}, err
	}
	return PairTicket{
		LineID: bytes.Clone(desc.LineID),
		Origin: ldrcrypto.RelayOrigin{
			URL:             desc.RelayOrigin.URL,
			TLSPolicy:       desc.RelayOrigin.TLSPolicy,
			TLSPin:          bytes.Clone(desc.RelayOrigin.TLSPin),
			SessionBinding:  desc.RelayOrigin.SessionBinding,
			InnerServerName: desc.RelayOrigin.InnerServerName,
			OuterTLSPolicy:  desc.RelayOrigin.OuterTLSPolicy,
			OuterTLSPin:     bytes.Clone(desc.RelayOrigin.OuterTLSPin),
		},
		ExpiresMS: expiresMS,
		Secret:    sec,
	}, nil
}

func encodeBindingCode(b string) (uint64, error) {
	switch b {
	case ldrcrypto.SessionBindingTLS13Exporter:
		return 1, nil
	case ldrcrypto.SessionBindingWSTLS13Exporter:
		return 2, nil
	default:
		return 0, fmt.Errorf("%w: unsupported session binding %q", ErrInvalidPairTicket, b)
	}
}

func decodeBindingCode(code uint64) (string, error) {
	switch code {
	case 1:
		return ldrcrypto.SessionBindingTLS13Exporter, nil
	case 2:
		return ldrcrypto.SessionBindingWSTLS13Exporter, nil
	default:
		return "", fmt.Errorf("%w: unknown binding code %d", ErrInvalidPairTicket, code)
	}
}

func encodeTLSPolicyCode(pol string) (uint64, error) {
	switch pol {
	case "":
		return 0, nil
	case ldrcrypto.TLSPolicyPinSPKISHA256:
		return 1, nil
	case ldrcrypto.TLSPolicyPinCARootPEM:
		return 2, nil
	case ldrcrypto.TLSPolicyWebPKI:
		return 3, nil
	default:
		return 0, fmt.Errorf("%w: unsupported TLS policy %q", ErrInvalidPairTicket, pol)
	}
}

func decodeTLSPolicyCode(code uint64) (string, error) {
	switch code {
	case 0:
		return "", nil
	case 1:
		return ldrcrypto.TLSPolicyPinSPKISHA256, nil
	case 2:
		return ldrcrypto.TLSPolicyPinCARootPEM, nil
	case 3:
		return ldrcrypto.TLSPolicyWebPKI, nil
	default:
		return "", fmt.Errorf("%w: unknown TLS policy code %d", ErrInvalidPairTicket, code)
	}
}

// EncodeTicket serializes t into a compact single-line yip-pair:// capability URI.
func (t PairTicket) EncodeTicket() (string, error) {
	if len(t.LineID) < 16 || len(t.LineID) > 64 || t.ExpiresMS == 0 {
		return "", ErrInvalidPairTicket
	}
	if err := t.Origin.Validate(); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidPairTicket, err)
	}
	u, err := url.Parse(t.Origin.URL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !strings.HasPrefix(t.Origin.URL, "https://") {
		return "", fmt.Errorf("%w: invalid HTTPS relay URL", ErrInvalidPairTicket)
	}
	bindCode, err := encodeBindingCode(t.Origin.SessionBinding)
	if err != nil {
		return "", err
	}
	tlsCode, err := encodeTLSPolicyCode(t.Origin.TLSPolicy)
	if err != nil || tlsCode == 0 {
		return "", ErrInvalidPairTicket
	}
	outerCode, err := encodeTLSPolicyCode(t.Origin.OuterTLSPolicy)
	if err != nil {
		return "", err
	}
	innerSNI := t.Origin.InnerServerName
	if t.Origin.SessionBinding == ldrcrypto.SessionBindingWSTLS13Exporter && innerSNI == u.Hostname() {
		innerSNI = ""
	}
	fragCBOR, err := ldrcrypto.MarshalCBOR([]any{
		uint64(1),
		t.LineID,
		bindCode,
		tlsCode,
		bytes.Clone(t.Origin.TLSPin),
		innerSNI,
		outerCode,
		bytes.Clone(t.Origin.OuterTLSPin),
		t.ExpiresMS,
		bytes.Clone(t.Secret[:]),
	})
	if err != nil {
		return "", err
	}
	base := PairTicketScheme + strings.TrimPrefix(t.Origin.URL, "https://")
	out := base + "#" + base64.RawURLEncoding.EncodeToString(fragCBOR)
	if len(out) > maxPairTicketLen {
		return "", fmt.Errorf("%w: ticket exceeds maximum length", ErrInvalidPairTicket)
	}
	return out, nil
}

// ParsePairTicket strictly decodes and validates a yip-pair:// capability URI.
func ParsePairTicket(raw string) (PairTicket, error) {
	s := strings.TrimSpace(raw)
	if len(s) == 0 || len(s) > maxPairTicketLen || !strings.HasPrefix(s, PairTicketScheme) {
		return PairTicket{}, ErrInvalidPairTicket
	}
	rest := strings.TrimPrefix(s, PairTicketScheme)
	basePart, fragPart, ok := strings.Cut(rest, "#")
	if !ok || basePart == "" || fragPart == "" || strings.Contains(fragPart, "#") {
		return PairTicket{}, ErrInvalidPairTicket
	}
	httpsURL := "https://" + basePart
	u, err := url.Parse(httpsURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return PairTicket{}, ErrInvalidPairTicket
	}
	fragBytes, err := base64.RawURLEncoding.DecodeString(fragPart)
	if err != nil {
		return PairTicket{}, ErrInvalidPairTicket
	}
	dec, err := ldrcrypto.UnmarshalCBOR(fragBytes, ldrcrypto.Limits{MaxBytes: maxPairTicketLen, MaxDepth: 8, MaxItems: 32})
	if err != nil {
		return PairTicket{}, ErrInvalidPairTicket
	}
	arr, ok := dec.([]any)
	if !ok || len(arr) != 10 {
		return PairTicket{}, ErrInvalidPairTicket
	}
	ver, ok0 := arr[0].(uint64)
	lineID, ok1 := arr[1].([]byte)
	bindCode, ok2 := arr[2].(uint64)
	tlsCode, ok3 := arr[3].(uint64)
	tlsPin, ok4 := arr[4].([]byte)
	innerSNI, ok5 := arr[5].(string)
	outerCode, ok6 := arr[6].(uint64)
	outerPin, ok7 := arr[7].([]byte)
	expiresMS, ok8 := arr[8].(uint64)
	secBytes, ok9 := arr[9].([]byte)
	if !ok0 || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 || !ok9 {
		return PairTicket{}, ErrInvalidPairTicket
	}
	if ver != 1 || len(lineID) < 16 || len(lineID) > 64 || expiresMS == 0 || len(secBytes) != 32 {
		return PairTicket{}, ErrInvalidPairTicket
	}
	binding, err := decodeBindingCode(bindCode)
	if err != nil {
		return PairTicket{}, err
	}
	tlsPol, err := decodeTLSPolicyCode(tlsCode)
	if err != nil || tlsPol == "" {
		return PairTicket{}, ErrInvalidPairTicket
	}
	outerPol, err := decodeTLSPolicyCode(outerCode)
	if err != nil {
		return PairTicket{}, err
	}
	if binding == ldrcrypto.SessionBindingWSTLS13Exporter && innerSNI == "" {
		innerSNI = u.Hostname()
	}
	origin := ldrcrypto.RelayOrigin{
		URL:             httpsURL,
		TLSPolicy:       tlsPol,
		TLSPin:          bytes.Clone(tlsPin),
		SessionBinding:  binding,
		InnerServerName: innerSNI,
		OuterTLSPolicy:  outerPol,
		OuterTLSPin:     bytes.Clone(outerPin),
	}
	if err := origin.Validate(); err != nil {
		return PairTicket{}, fmt.Errorf("%w: %v", ErrInvalidPairTicket, err)
	}
	var sec [32]byte
	copy(sec[:], secBytes)
	return PairTicket{
		LineID:    bytes.Clone(lineID),
		Origin:    origin,
		ExpiresMS: expiresMS,
		Secret:    sec,
	}, nil
}

// VerifyDescriptorMatchesTicket enforces that a fetched CreationDescriptor agrees
// identically with the bootstrap ticket's line ID, relay URL, session binding
// carrier, inner/outer TLS policies and pins, and observed inner leaf SPKI.
func (t PairTicket) VerifyDescriptorMatchesTicket(desc ldrcrypto.CreationDescriptor, peerSPKI *[32]byte) error {
	if !bytes.Equal(desc.LineID, t.LineID) {
		return fmt.Errorf("%w: line ID mismatch", ErrPairOriginMismatch)
	}
	got := desc.RelayOrigin
	want := t.Origin
	if got.URL != want.URL ||
		got.SessionBinding != want.SessionBinding ||
		got.TLSPolicy != want.TLSPolicy ||
		!bytes.Equal(got.TLSPin, want.TLSPin) ||
		got.InnerServerName != want.InnerServerName ||
		got.OuterTLSPolicy != want.OuterTLSPolicy ||
		!bytes.Equal(got.OuterTLSPin, want.OuterTLSPin) {
		return fmt.Errorf("%w: relay origin, carrier, or TLS policy mismatch", ErrPairOriginMismatch)
	}
	if peerSPKI != nil && got.TLSPolicy == ldrcrypto.TLSPolicyPinSPKISHA256 && !bytes.Equal(peerSPKI[:], got.TLSPin) {
		return fmt.Errorf("%w: peer TLS leaf SPKI mismatch", ErrPairOriginMismatch)
	}
	return nil
}

// PairMaterial holds the HKDF-derived mailbox slot identifier, Ed25519 turn
// signer, and directional per-step AEAD sealer/opener derived from a PairTicket.
type PairMaterial struct {
	LineID []byte
	SlotID [16]byte
	Signer *ldrcrypto.Ed25519PrivateKey
	secret [32]byte
}

// DeriveMaterial derives deterministic slot, authentication, and directional
// encryption material from the ticket's 256-bit secret and line ID.
func (t PairTicket) DeriveMaterial() (PairMaterial, error) {
	if len(t.LineID) < 16 || len(t.LineID) > 64 {
		return PairMaterial{}, ErrInvalidPairTicket
	}
	slotBytes, err := hkdf.Key(sha256.New, t.Secret[:], t.LineID, pairSlotInfo, 16)
	if err != nil {
		return PairMaterial{}, err
	}
	seedBytes, err := hkdf.Key(sha256.New, t.Secret[:], t.LineID, pairAuthInfo, 32)
	if err != nil {
		return PairMaterial{}, err
	}
	signer, err := ldrcrypto.NewEd25519PrivateKeyFromSeed(seedBytes)
	if err != nil {
		return PairMaterial{}, err
	}
	var slotID [16]byte
	copy(slotID[:], slotBytes)
	return PairMaterial{
		LineID: bytes.Clone(t.LineID),
		SlotID: slotID,
		Signer: signer,
		secret: t.Secret,
	}, nil
}

func (pm PairMaterial) stepKeyAndContext(stepRole string) ([]byte, []byte, error) {
	switch stepRole {
	case PairStepInvitation, PairStepRequest, PairStepChallenge, PairStepProof, PairStepComplete:
	default:
		return nil, nil, fmt.Errorf("ldrclient: unknown pair step role %q", stepRole)
	}
	keyInfo, err := ldrcrypto.MarshalCBOR([]any{pairStepKeyTag, uint64(1), stepRole, pm.SlotID[:]})
	if err != nil {
		return nil, nil, err
	}
	stepKey, err := hkdf.Key(sha256.New, pm.secret[:], pm.LineID, string(keyInfo), ldrcrypto.EpochKeySize)
	if err != nil {
		return nil, nil, err
	}
	ctxBytes, err := ldrcrypto.MarshalCBOR([]any{pairEnvelopeTag, uint64(1), stepRole, pm.LineID, pm.SlotID[:]})
	if err != nil {
		return nil, nil, err
	}
	return stepKey, ctxBytes, nil
}

// Seal encrypts plaintext under a directional step-specific key and a fresh
// 32-byte per-message HKDF salt (producing a unique one-time AES-256-GCM key
// and 12-byte nonce per call). Callers SHOULD persist the returned ciphertext
// before transmitting so retries reuse the exact sealed bytes.
func (pm PairMaterial) Seal(stepRole string, plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 || len(plaintext) > ldrrelay.MaxPairEnvelopeBytes-256 {
		return nil, errors.New("ldrclient: pairing plaintext out of bounds")
	}
	stepKey, ctxBytes, err := pm.stepKeyAndContext(stepRole)
	if err != nil {
		return nil, err
	}
	pkg, err := ldrcrypto.SealPayload(stepKey, ctxBytes, plaintext)
	if err != nil {
		return nil, err
	}
	if len(pkg) > ldrrelay.MaxPairEnvelopeBytes {
		return nil, errors.New("ldrclient: sealed pairing envelope exceeds bound")
	}
	return pkg, nil
}

// Open authenticates and decrypts a directional step-specific pairing envelope.
func (pm PairMaterial) Open(stepRole string, envelope []byte) ([]byte, error) {
	if len(envelope) == 0 || len(envelope) > ldrrelay.MaxPairEnvelopeBytes {
		return nil, ErrPairEnvelopeCorrupted
	}
	stepKey, ctxBytes, err := pm.stepKeyAndContext(stepRole)
	if err != nil {
		return nil, err
	}
	pt, err := ldrcrypto.OpenPayload(stepKey, ctxBytes, envelope)
	if err != nil {
		return nil, ErrPairEnvelopeCorrupted
	}
	return pt, nil
}
