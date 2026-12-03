package ldrvault

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/apology-is-policy/yip/ldrcrypto"
)

// Every signature in the tree is made by ldrcrypto.SignDomain, the only caller
// of Signer.SignRaw. So every message a key is asked to sign is the small
// array [purpose, version, "sha-512", length, digest], and a handle can read
// the purpose and refuse the ones not on its list.
//
// The lists below are written down from the call sites. The test
// TestSigningCallSitesAreClassified fails when a call site appears that is
// not accounted for here.
const (
	purposeIntent       = ldrcrypto.PurposeIntentSignatureDigest
	purposeInvitation   = "yip.ldr.workstation-invitation"
	purposeModemChannel = "yip.modem.peer-channel"
	purposeHandover     = "ldr.origin-handover"
	purposeBlueIssue    = "yip.card.blue.issue"
	purposeBlueEvidence = "yip.card.blue.evidence"

	originOperator = "operator"

	// signVersion is the one version of every purpose that the handles sign.
	signVersion = 1
)

// Purposes an operator key may sign as a digest. Intents are not among them:
// they are signed only through Grant.SignIntentBody, which sees the body.
var operatorDigestPurposes = []string{
	ldrcrypto.PurposeSessionAuth,
	ldrcrypto.PurposeQuery,
	ldrcrypto.PurposeAnchorRequest,
	purposeInvitation,
	purposeBlueIssue,
}

// Purposes a member credential's signing key may sign.
var memberPurposes = []string{
	purposeIntent,
	ldrcrypto.PurposeSessionAuth,
	ldrcrypto.PurposeQuery,
	ldrcrypto.PurposeAnchorRequest,
	ldrcrypto.PurposeRegister,
	ldrcrypto.PurposeJoinReqSig,
	ldrcrypto.PurposeJoinProofSig,
	purposeModemChannel,
	purposeBlueEvidence,
}

// Purposes a root key may sign while a line is created, initialized or
// recovered.
var rootPurposes = []string{
	purposeIntent,
	ldrcrypto.PurposeDescriptorSig,
	ldrcrypto.PurposeSessionAuth,
	ldrcrypto.PurposeQuery,
	ldrcrypto.PurposeAnchorRequest,
	purposeHandover,
}

var precommitLimits = ldrcrypto.Limits{MaxBytes: 512, MaxDepth: 2, MaxItems: 8}

// precommitPurpose reads the purpose out of a signing pre-commitment and
// refuses anything that is not exactly one, at version 1.
func precommitPurpose(msg []byte) (string, error) {
	dec, err := ldrcrypto.UnmarshalCBOR(msg, precommitLimits)
	if err != nil {
		return "", fmt.Errorf("%w: not a signing pre-commitment", ErrScope)
	}
	arr, ok := dec.([]any)
	if !ok || len(arr) != 5 {
		return "", fmt.Errorf("%w: not a signing pre-commitment", ErrScope)
	}
	purpose, ok1 := arr[0].(string)
	version, ok2 := arr[1].(uint64)
	alg, ok3 := arr[2].(string)
	_, ok4 := arr[3].(uint64)
	digest, ok5 := arr[4].([]byte)
	// Every purpose on the lists is signed at version 1 today. Another version
	// of a purpose is another message format; it has to be added here on
	// purpose, not accepted because its name is familiar.
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || purpose == "" || version != signVersion ||
		alg != ldrcrypto.AlgDigestSHA5 || len(digest) != 64 {
		return "", fmt.Errorf("%w: not a signing pre-commitment", ErrScope)
	}
	return purpose, nil
}

// NewOperatorKey makes an operator signing key for a line. Admin vaults only.
func (tx *Tx) NewOperatorKey(line []byte, alg string) (ldrcrypto.PublicKey, error) {
	k, err := newSigKey(alg)
	if err != nil {
		return ldrcrypto.PublicKey{}, err
	}
	return tx.addOperator(line, k)
}

// ImportOperatorKey brings in an operator key from a file-based installation.
// It reads the secret it is given; nothing in this package writes one out.
func (tx *Tx) ImportOperatorKey(line []byte, alg string, secret []byte) (ldrcrypto.PublicKey, error) {
	k, err := sigKeyFromSecret(alg, secret)
	if err != nil {
		return ldrcrypto.PublicKey{}, err
	}
	return tx.addOperator(line, k)
}

func (tx *Tx) addOperator(line []byte, k *sigKey) (ldrcrypto.PublicKey, error) {
	err := tx.do(func(b *body) error {
		if tx.s.role != RoleAdmin {
			return ErrWrongRole
		}
		if err := validLine(line); err != nil {
			return err
		}
		idx := operatorIndex(line, k.pub)
		if _, dup := b.operators[idx]; dup {
			return ErrExists
		}
		b.operators[idx] = &operatorEntry{line: bytes.Clone(line), key: k}
		return nil
	})
	if err != nil {
		k.wipe()
		return ldrcrypto.PublicKey{}, err
	}
	return k.pub.Clone(), nil
}

// RemoveOperatorKey deletes an operator key from the vault.
func (tx *Tx) RemoveOperatorKey(line []byte, key ldrcrypto.PublicKey) error {
	return tx.do(func(b *body) error {
		idx := operatorIndex(line, key)
		e, ok := b.operators[idx]
		if !ok {
			return ErrNotFound
		}
		e.key.wipe()
		delete(b.operators, idx)
		return nil
	})
}

// OperatorKeys lists the public operator keys the vault holds for a line.
func (s *Session) OperatorKeys(line []byte) ([]ldrcrypto.PublicKey, error) {
	if err := s.enter(); err != nil {
		return nil, err
	}
	defer s.leave()
	b := s.body()
	var out []ldrcrypto.PublicKey
	for _, idx := range sortedKeys(b.operators) {
		if e := b.operators[idx]; bytes.Equal(e.line, line) {
			out = append(out, e.key.pub.Clone())
		}
	}
	return out, nil
}

// Scope is what one grant may sign.
type Scope struct {
	// Purposes are the digest-only purposes allowed, each from the fixed list
	// for operator keys. The intent purpose is never one of them.
	Purposes []string
	// OpTypes are the record types allowed for intents.
	OpTypes []string
	// Require, if set, is given every intent before it is signed. It holds an
	// intent to the inputs a person reviewed: return an error to refuse.
	Require func(IntentInfo) error
	// Max is the number of signatures allowed in total. Zero is refused.
	Max int
}

// IntentInfo is what Scope.Require is shown of an intent.
type IntentInfo struct {
	OpType string
	// Fields is the canonical encoding of the intent's fields.
	Fields []byte
}

// Grant is permission to use one operator key for one approved action. It is
// not a general signer.
//
// An unlocked admin vault is not a standing permission to sign as the
// operator. Grants are made in the interactive admin flow, for an action a
// person has just reviewed.
//
// A Grant value is a reference to the permission. A copy of one draws on the
// same count and ends with it. The zero Grant signs nothing.
type Grant struct{ *grantState }

// grantState is the one state behind every reference to a grant.
type grantState struct {
	s     *session
	line  []byte
	pub   ldrcrypto.PublicKey
	scope Scope

	// left and closed are guarded by s.mu.
	left   int
	closed bool
}

var errNoGrant = fmt.Errorf("%w: not a grant", ErrScope)

// Approve makes a grant for an operator key of a line.
func (s *Session) Approve(line []byte, key ldrcrypto.PublicKey, scope Scope) (*Grant, error) {
	if scope.Max <= 0 {
		return nil, fmt.Errorf("%w: a grant needs a positive count", ErrScope)
	}
	if len(scope.Purposes) == 0 && len(scope.OpTypes) == 0 {
		return nil, fmt.Errorf("%w: a grant must allow something", ErrScope)
	}
	for _, p := range scope.Purposes {
		if !slices.Contains(operatorDigestPurposes, p) {
			return nil, fmt.Errorf("%w: purpose %q is not one an operator key signs as a digest", ErrScope, p)
		}
	}
	for _, t := range scope.OpTypes {
		if t == "" {
			return nil, fmt.Errorf("%w: empty record type", ErrScope)
		}
	}
	if err := s.enter(); err != nil {
		return nil, err
	}
	defer s.leave()
	e, ok := s.body().operators[operatorIndex(line, key)]
	if !ok {
		return nil, ErrNotFound
	}
	g := &grantState{
		s:    s.session,
		line: bytes.Clone(e.line),
		pub:  e.key.pub.Clone(),
		// The scope is copied: changing the caller's slices afterwards changes
		// nothing about what was granted.
		scope: Scope{
			Purposes: slices.Clone(scope.Purposes),
			OpTypes:  slices.Clone(scope.OpTypes),
			Require:  scope.Require,
			Max:      scope.Max,
		},
		left: scope.Max,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != stOpen || s.grants == nil {
		return nil, ErrLocked
	}
	s.grants[g] = struct{}{}
	return &Grant{g}, nil
}

// PublicKey returns the operator's public key.
func (g *Grant) PublicKey() ldrcrypto.PublicKey {
	if g == nil || g.grantState == nil {
		return ldrcrypto.PublicKey{}
	}
	return g.pub.Clone()
}

// Close ends the grant, for every reference to it.
func (g *Grant) Close() {
	if g == nil || g.grantState == nil {
		return
	}
	g.s.mu.Lock()
	defer g.s.mu.Unlock()
	g.closed = true
	g.left = 0
	if g.s.grants != nil {
		delete(g.s.grants, g.grantState)
	}
}

// take uses up one signature. It is called after every check and before the
// signature is made, under the session's lock, so two callers cannot both
// take the last one.
func (g *grantState) take() error {
	g.s.mu.Lock()
	defer g.s.mu.Unlock()
	if g.s.state != stOpen {
		// Locking began while this signature was being checked. It is not made.
		return ErrLocked
	}
	if g.closed || g.left <= 0 {
		return fmt.Errorf("%w: the grant is used up or closed", ErrScope)
	}
	g.left--
	if g.left == 0 {
		// Used up: the session need not remember it any longer.
		g.closed = true
		delete(g.s.grants, g)
	}
	return nil
}

func (g *grantState) key() (*sigKey, error) {
	e, ok := g.s.body().operators[operatorIndex(g.line, g.pub)]
	if !ok {
		return nil, ErrNotFound
	}
	return e.key, nil
}

// SignRaw signs a digest-only pre-commitment. It can hold the purpose and the
// count and nothing more: a digest shows neither a line nor an action. It
// always refuses the intent purpose, so there is no way around the body check
// of SignIntentBody.
func (g *Grant) SignRaw(msg []byte) ([]byte, error) {
	if g == nil || g.grantState == nil {
		return nil, errNoGrant
	}
	if err := g.s.enter(); err != nil {
		return nil, err
	}
	defer g.s.leave()
	// One private copy is checked and signed. The caller's slice is not looked
	// at again, so changing it meanwhile changes nothing.
	msg = bytes.Clone(msg)
	purpose, err := precommitPurpose(msg)
	if err != nil {
		return nil, err
	}
	if purpose == purposeIntent {
		return nil, fmt.Errorf("%w: intents are signed through SignIntentBody", ErrScope)
	}
	if !slices.Contains(g.scope.Purposes, purpose) {
		return nil, fmt.Errorf("%w: purpose %q", ErrScope, purpose)
	}
	k, err := g.key()
	if err != nil {
		return nil, err
	}
	if err := g.take(); err != nil {
		return nil, err
	}
	return k.signRaw(msg)
}

var intentLimits = ldrcrypto.DefaultLimits()

// SignIntentBody is ldrcrypto.IntentBodySigner. It decodes the canonical body
// and requires, before signing: the line is exactly the grant's line, the
// origin is the operator's, the principal is this operator key, the record
// type is allowed, and Require, if set, accepts. Then it signs exactly
// ldrcrypto.IntentSigningMessage(body).
//
// The body is copied once on entry. Every check, Require and the signature
// work on that copy, so what is signed is what was checked even if the caller
// changes its slice meanwhile.
func (g *Grant) SignIntentBody(body []byte) ([]byte, error) {
	if g == nil || g.grantState == nil {
		return nil, errNoGrant
	}
	if err := g.s.enter(); err != nil {
		return nil, err
	}
	defer g.s.leave()
	body = bytes.Clone(body)
	dec, err := ldrcrypto.UnmarshalCBOR(body, intentLimits)
	if err != nil {
		return nil, fmt.Errorf("%w: intent body: %v", ErrScope, err)
	}
	m, ok := dec.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: intent body is not a map", ErrScope)
	}
	line, err := ldrcrypto.MapBytes(m, "line_id")
	if err != nil || !bytes.Equal(line, g.line) {
		return nil, fmt.Errorf("%w: the intent is for another line", ErrScope)
	}
	origin, err := ldrcrypto.MapString(m, "origin")
	if err != nil || origin != originOperator {
		return nil, fmt.Errorf("%w: the intent's origin is not the operator's", ErrScope)
	}
	prin, err := ldrcrypto.ParsePrincipal(m["principal"])
	if err != nil || !prin.Equal(ldrcrypto.OperatorPrincipal(g.pub)) {
		return nil, fmt.Errorf("%w: the intent names another principal", ErrScope)
	}
	opType, err := ldrcrypto.MapString(m, "op_type")
	if err != nil || !slices.Contains(g.scope.OpTypes, opType) {
		return nil, fmt.Errorf("%w: record type %q", ErrScope, opType)
	}
	if g.scope.Require != nil {
		fields, ok := m["fields"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: intent has no fields", ErrScope)
		}
		enc, err := ldrcrypto.MarshalCBOR(fields)
		if err != nil {
			return nil, fmt.Errorf("%w: intent fields: %v", ErrScope, err)
		}
		if err := g.scope.Require(IntentInfo{OpType: opType, Fields: enc}); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrScope, err)
		}
	}
	msg, err := ldrcrypto.IntentSigningMessage(body)
	if err != nil {
		return nil, err
	}
	k, err := g.key()
	if err != nil {
		return nil, err
	}
	if err := g.take(); err != nil {
		return nil, err
	}
	return k.signRaw(msg)
}

// purposeSigner is an ldrcrypto.Signer that signs only pre-commitments whose
// purpose is on its list. find resolves the key at every use.
type purposeSigner struct {
	pub     ldrcrypto.PublicKey
	allowed []string
	enter   func() error
	leave   func()
	find    func() (*sigKey, error)
}

func (p *purposeSigner) PublicKey() ldrcrypto.PublicKey { return p.pub.Clone() }

func (p *purposeSigner) SignRaw(msg []byte) ([]byte, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer p.leave()
	msg = bytes.Clone(msg) // checked and signed from one private copy
	purpose, err := precommitPurpose(msg)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(p.allowed, purpose) {
		return nil, fmt.Errorf("%w: purpose %q", ErrScope, purpose)
	}
	k, err := p.find()
	if err != nil {
		return nil, err
	}
	return k.signRaw(msg)
}
