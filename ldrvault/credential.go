package ldrvault

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"sort"

	"github.com/apology-is-policy/yip/internal/sealfile"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

// LabelBlueCard is the HPKE info of a blue card, the only thing a credential's
// encryption key opens besides epoch wraps.
const LabelBlueCard = "yip.card.v1.blue"

const hpkeEncSize = ldrcrypto.X25519PublicKeySize

// CredRef names a credential: the line it belongs to and its ID.
type CredRef struct {
	Line   []byte
	CredID [32]byte
}

// CredentialInfo is the public half of a credential.
type CredentialInfo struct {
	Ref           CredRef
	SigningKey    ldrcrypto.PublicKey
	EncryptionKey ldrcrypto.PublicKey
}

// EpochRef names an epoch key: the line, the generation of the verified
// activation it came from, and the epoch number. The generation is part of the
// reference because an epoch number is monotonic along one reconciled history
// and not unique across histories that were discarded or copied.
type EpochRef struct {
	Line       []byte
	Generation uint64
	Epoch      uint64
}

// EpochInfo is a reference with a check value, never the key. A present
// reference with a different check value is a conflict to reconcile, not
// something to overwrite; only a missing key may be fetched again.
type EpochInfo struct {
	Ref   EpochRef
	Check [16]byte
}

// EpochKey uses an epoch key without revealing it.
type EpochKey interface {
	Seal(contextBytes, plaintext []byte) ([]byte, error)
	Open(contextBytes, pkg []byte) ([]byte, error)
}

// Credential is a signing key and an X25519 key, never separated. In an admin
// vault it is the admin's own reader credential; in a workstation vault it is
// the desk's membership of a line.
type Credential interface {
	Info() CredentialInfo
	// Signer signs the purposes a member signs, and no others.
	Signer() ldrcrypto.Signer
	RespondJoinChallenge(expectedOp ldrcrypto.PublicKey, req ldrcrypto.JoinRequest, ch ldrcrypto.JoinChallenge) (ldrcrypto.JoinProof, error)

	// AcceptEpochKey unwraps with the X25519 key and stores the epoch key in
	// the caller's transaction. It returns ErrBadWrap only when the bytes it
	// was given fail to unwrap; no other error may become a durable bad-wrap
	// marker.
	AcceptEpochKey(tx *Tx, ref EpochRef, wrap []byte, ctx ldrcrypto.EpochWrapContext) error

	// WrapFreshEpoch generates a fresh epoch key, wraps it once per context,
	// forgets it and returns the wraps in the order given. It stores nothing:
	// the generator takes its own key back from its own committed wrap.
	WrapFreshEpoch(ctxs []ldrcrypto.EpochWrapContext) (wraps [][]byte, err error)

	// Epoch and Epochs reach the epoch keys this credential has accepted, and
	// no other credential's.
	Epoch(ref EpochRef) (EpochKey, error)
	Epochs() ([]EpochInfo, error)

	// OpenSealedToMe opens enc ‖ ciphertext sealed to this credential's X25519
	// key. It refuses any info other than LabelBlueCard.
	OpenSealedToMe(info, aad, sealed []byte) ([]byte, error)
}

// NewCredential makes a credential for a line.
func (tx *Tx) NewCredential(line []byte, sigAlg string) (CredentialInfo, error) {
	sig, err := newSigKey(sigAlg)
	if err != nil {
		return CredentialInfo{}, err
	}
	encSecret := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, encSecret); err != nil {
		sig.wipe()
		return CredentialInfo{}, err
	}
	defer sealfile.Wipe(encSecret)
	if err := validLine(line); err != nil {
		sig.wipe()
		return CredentialInfo{}, err
	}
	c, err := newCredEntry(line, sig, encSecret)
	if err != nil {
		sig.wipe()
		return CredentialInfo{}, err
	}
	err = tx.do(func(b *body) error {
		idx := credIndex(line, c.credID)
		if _, dup := b.creds[idx]; dup {
			return ErrExists
		}
		b.creds[idx] = c
		return nil
	})
	if err != nil {
		c.wipe()
		return CredentialInfo{}, err
	}
	return c.info(), nil
}

func (c *credEntry) info() CredentialInfo {
	return CredentialInfo{
		Ref:           CredRef{Line: bytes.Clone(c.line), CredID: c.credID},
		SigningKey:    c.sig.pub.Clone(),
		EncryptionKey: c.encPub.Clone(),
	}
}

// RemoveCredential deletes a credential and the epoch keys it accepted.
func (tx *Tx) RemoveCredential(ref CredRef) error {
	return tx.do(func(b *body) error {
		idx := credIndex(ref.Line, ref.CredID)
		c, ok := b.creds[idx]
		if !ok {
			return ErrNotFound
		}
		for k, e := range b.epochs {
			if e.credID == ref.CredID && bytes.Equal(e.line, ref.Line) {
				sealfile.Wipe(e.key)
				delete(b.epochs, k)
			}
		}
		c.wipe()
		delete(b.creds, idx)
		return nil
	})
}

// Credential returns the handle of a credential made in this transaction or
// before it. The handle works on the vault as published; only AcceptEpochKey
// works on a transaction.
func (tx *Tx) Credential(ref CredRef) (Credential, error) {
	var h *credHandle
	err := tx.do(func(b *body) error {
		c, ok := b.creds[credIndex(ref.Line, ref.CredID)]
		if !ok {
			return ErrNotFound
		}
		h = &credHandle{s: tx.s, info: c.info()}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return h, nil
}

// Credential returns the handle of a credential.
func (s *Session) Credential(ref CredRef) (Credential, error) {
	if err := s.enter(); err != nil {
		return nil, err
	}
	defer s.leave()
	c, ok := s.body().creds[credIndex(ref.Line, ref.CredID)]
	if !ok {
		return nil, ErrNotFound
	}
	return &credHandle{s: s.session, info: c.info()}, nil
}

// Credentials lists the credentials the vault holds for a line.
func (s *Session) Credentials(line []byte) ([]CredentialInfo, error) {
	if err := s.enter(); err != nil {
		return nil, err
	}
	defer s.leave()
	b := s.body()
	var out []CredentialInfo
	for _, idx := range sortedKeys(b.creds) {
		if c := b.creds[idx]; bytes.Equal(c.line, line) {
			out = append(out, c.info())
		}
	}
	return out, nil
}

type credHandle struct {
	s    *session
	info CredentialInfo
}

func (h *credHandle) Info() CredentialInfo {
	return CredentialInfo{
		Ref:           CredRef{Line: bytes.Clone(h.info.Ref.Line), CredID: h.info.Ref.CredID},
		SigningKey:    h.info.SigningKey.Clone(),
		EncryptionKey: h.info.EncryptionKey.Clone(),
	}
}

func (h *credHandle) index() string { return credIndex(h.info.Ref.Line, h.info.Ref.CredID) }

func (h *credHandle) entry(b *body) (*credEntry, error) {
	c, ok := b.creds[h.index()]
	if !ok {
		return nil, ErrNotFound
	}
	return c, nil
}

func (h *credHandle) Signer() ldrcrypto.Signer {
	return &purposeSigner{
		pub:     h.info.SigningKey.Clone(),
		allowed: memberPurposes,
		enter:   h.s.enter,
		leave:   h.s.leave,
		find: func() (*sigKey, error) {
			c, err := h.entry(h.s.body())
			if err != nil {
				return nil, err
			}
			return c.sig, nil
		},
	}
}

// rawSigner signs with a key the caller already holds between enter and
// leave. It is used only for calls into ldrcrypto that build the message
// themselves, and never leaves this package.
type rawSigner struct{ k *sigKey }

func (r rawSigner) PublicKey() ldrcrypto.PublicKey     { return r.k.pub.Clone() }
func (r rawSigner) SignRaw(msg []byte) ([]byte, error) { return r.k.signRaw(msg) }

func (h *credHandle) RespondJoinChallenge(expectedOp ldrcrypto.PublicKey, req ldrcrypto.JoinRequest, ch ldrcrypto.JoinChallenge) (ldrcrypto.JoinProof, error) {
	if err := h.s.enter(); err != nil {
		return ldrcrypto.JoinProof{}, err
	}
	defer h.s.leave()
	c, err := h.entry(h.s.body())
	if err != nil {
		return ldrcrypto.JoinProof{}, err
	}
	priv, err := c.encPriv()
	if err != nil {
		return ldrcrypto.JoinProof{}, err
	}
	return ldrcrypto.RespondJoinChallenge(rawSigner{c.sig}, priv, expectedOp, req, ch)
}

// checkWrapContext requires that a wrap context belongs to this reference and
// this credential: same line, same generation, the context's new epoch equal
// to the reference's, and the recipient equal to this credential's ID and its
// real public encryption key.
func checkWrapContext(c *credEntry, ref EpochRef, ctx ldrcrypto.EpochWrapContext) error {
	switch {
	case !bytes.Equal(ref.Line, c.line) || !bytes.Equal(ctx.LineID, c.line):
		return fmt.Errorf("%w: line", ErrContextMismatch)
	case ctx.Generation != ref.Generation:
		return fmt.Errorf("%w: generation", ErrContextMismatch)
	case ctx.NewEpoch != ref.Epoch:
		return fmt.Errorf("%w: epoch", ErrContextMismatch)
	case ctx.RecipientCredID != c.credID:
		return fmt.Errorf("%w: recipient credential", ErrContextMismatch)
	case !ctx.RecipientEncKey.Equal(c.encPub):
		return fmt.Errorf("%w: recipient encryption key", ErrContextMismatch)
	case len(ctx.OpIdentityBytes) == 0:
		return fmt.Errorf("%w: incomplete context", ErrContextMismatch)
	}
	return nil
}

// cloneWrapContext copies the parts of a wrap context that the caller could
// still change.
func cloneWrapContext(c ldrcrypto.EpochWrapContext) ldrcrypto.EpochWrapContext {
	c.LineID = bytes.Clone(c.LineID)
	c.OpIdentityBytes = bytes.Clone(c.OpIdentityBytes)
	c.RecipientEncKey = c.RecipientEncKey.Clone()
	return c
}

func (h *credHandle) AcceptEpochKey(tx *Tx, ref EpochRef, wrap []byte, ctx ldrcrypto.EpochWrapContext) error {
	if tx == nil || tx.txState == nil {
		return ErrTxDone
	}
	if tx.s != h.s {
		return ErrForeignTx
	}
	if err := h.s.enter(); err != nil {
		return err
	}
	defer h.s.leave()
	// What is checked below is what is unwrapped: private copies, so the
	// caller's slices are not looked at again.
	ref.Line = bytes.Clone(ref.Line)
	wrap = bytes.Clone(wrap)
	ctx = cloneWrapContext(ctx)
	return tx.do(func(b *body) error {
		c, err := h.entry(b)
		if err != nil {
			return err
		}
		if err := checkWrapContext(c, ref, ctx); err != nil {
			return err
		}
		priv, err := c.encPriv()
		if err != nil {
			return err
		}
		key, err := ldrcrypto.UnwrapEpochKey(priv, wrap, ctx)
		if err != nil {
			// The context was checked above, so what failed is the bytes.
			return fmt.Errorf("%w: %v", ErrBadWrap, err)
		}
		idx := epochIndex(c.line, c.credID, ref.Generation, ref.Epoch)
		if old, ok := b.epochs[idx]; ok {
			same := bytes.Equal(old.key, key)
			sealfile.Wipe(key)
			if !same {
				return ErrEpochConflict
			}
			return nil
		}
		b.epochs[idx] = &epochEntry{line: bytes.Clone(c.line), credID: c.credID, gen: ref.Generation, epoch: ref.Epoch, key: key}
		return nil
	})
}

func (h *credHandle) WrapFreshEpoch(ctxs []ldrcrypto.EpochWrapContext) ([][]byte, error) {
	if err := h.s.enter(); err != nil {
		return nil, err
	}
	defer h.s.leave()
	c, err := h.entry(h.s.body())
	if err != nil {
		return nil, err
	}
	if len(ctxs) == 0 {
		return nil, fmt.Errorf("%w: no recipients", ErrContextMismatch)
	}
	// The contexts checked below are the ones wrapped for: private copies.
	own := make([]ldrcrypto.EpochWrapContext, len(ctxs))
	for i, x := range ctxs {
		own[i] = cloneWrapContext(x)
	}
	ctxs = own
	first := ctxs[0]
	seenID := map[[32]byte]bool{}
	seenKey := map[string]bool{}
	mine := 0
	for _, x := range ctxs {
		// Everything except the recipient is the same for all.
		if !bytes.Equal(x.LineID, first.LineID) || x.Generation != first.Generation ||
			x.ProfileDigest != first.ProfileDigest || x.NewEpoch != first.NewEpoch ||
			x.ExpectEpoch != first.ExpectEpoch || x.AuthEpoch != first.AuthEpoch ||
			!bytes.Equal(x.OpIdentityBytes, first.OpIdentityBytes) || x.ReaderSetDigest != first.ReaderSetDigest {
			return nil, fmt.Errorf("%w: the contexts differ in more than the recipient", ErrContextMismatch)
		}
		if err := x.RecipientEncKey.ValidateEncryptionKey(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrContextMismatch, err)
		}
		kb := string(x.RecipientEncKey.Bytes)
		if seenID[x.RecipientCredID] || seenKey[kb] {
			return nil, fmt.Errorf("%w: a recipient appears twice", ErrContextMismatch)
		}
		seenID[x.RecipientCredID] = true
		seenKey[kb] = true
		idMine := x.RecipientCredID == c.credID
		keyMine := x.RecipientEncKey.Equal(c.encPub)
		if idMine != keyMine {
			return nil, fmt.Errorf("%w: this credential's ID and encryption key do not appear together", ErrContextMismatch)
		}
		if idMine {
			mine++
		}
	}
	if !bytes.Equal(first.LineID, c.line) || len(first.OpIdentityBytes) == 0 {
		return nil, fmt.Errorf("%w: line", ErrContextMismatch)
	}
	if mine != 1 {
		// The generator must be an entitled reader itself.
		return nil, fmt.Errorf("%w: this credential must be exactly one of the recipients", ErrContextMismatch)
	}
	key, err := ldrcrypto.GenerateEpochKey()
	if err != nil {
		return nil, err
	}
	defer sealfile.Wipe(key)
	wraps := make([][]byte, len(ctxs))
	for i, x := range ctxs {
		if wraps[i], err = ldrcrypto.WrapEpochKey(key, x); err != nil {
			return nil, err
		}
	}
	return wraps, nil
}

func epochCheck(e *epochEntry) ([16]byte, error) {
	var out [16]byte
	info, err := ldrcrypto.MarshalCBOR([]any{labelEpochChk, e.line, e.gen, e.epoch, e.credID[:]})
	if err != nil {
		return out, err
	}
	v, err := sealfile.DeriveKey(e.key, nil, string(info), len(out))
	if err != nil {
		return out, err
	}
	copy(out[:], v)
	return out, nil
}

func (h *credHandle) Epochs() ([]EpochInfo, error) {
	if err := h.s.enter(); err != nil {
		return nil, err
	}
	defer h.s.leave()
	b := h.s.body()
	if _, err := h.entry(b); err != nil {
		return nil, err
	}
	var out []EpochInfo
	for _, e := range b.epochs {
		if e.credID != h.info.Ref.CredID || !bytes.Equal(e.line, h.info.Ref.Line) {
			continue
		}
		chk, err := epochCheck(e)
		if err != nil {
			return nil, err
		}
		out = append(out, EpochInfo{Ref: EpochRef{Line: bytes.Clone(e.line), Generation: e.gen, Epoch: e.epoch}, Check: chk})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ref.Generation != out[j].Ref.Generation {
			return out[i].Ref.Generation < out[j].Ref.Generation
		}
		return out[i].Ref.Epoch < out[j].Ref.Epoch
	})
	return out, nil
}

func (h *credHandle) Epoch(ref EpochRef) (EpochKey, error) {
	if err := h.s.enter(); err != nil {
		return nil, err
	}
	defer h.s.leave()
	if !bytes.Equal(ref.Line, h.info.Ref.Line) {
		return nil, ErrNotFound
	}
	idx := epochIndex(h.info.Ref.Line, h.info.Ref.CredID, ref.Generation, ref.Epoch)
	if _, ok := h.s.body().epochs[idx]; !ok {
		return nil, ErrNotFound
	}
	return &epochHandle{s: h.s, idx: idx}, nil
}

type epochHandle struct {
	s   *session
	idx string
}

func (e *epochHandle) use(fn func(key []byte) ([]byte, error)) ([]byte, error) {
	if err := e.s.enter(); err != nil {
		return nil, err
	}
	defer e.s.leave()
	ent, ok := e.s.body().epochs[e.idx]
	if !ok {
		return nil, ErrNotFound
	}
	return fn(ent.key)
}

func (e *epochHandle) Seal(contextBytes, plaintext []byte) ([]byte, error) {
	return e.use(func(key []byte) ([]byte, error) { return ldrcrypto.SealPayload(key, contextBytes, plaintext) })
}

func (e *epochHandle) Open(contextBytes, pkg []byte) ([]byte, error) {
	return e.use(func(key []byte) ([]byte, error) { return ldrcrypto.OpenPayload(key, contextBytes, pkg) })
}

func (h *credHandle) OpenSealedToMe(info, aad, sealed []byte) ([]byte, error) {
	if string(info) != LabelBlueCard {
		return nil, fmt.Errorf("%w: this key opens blue cards and epoch wraps only", ErrScope)
	}
	if len(sealed) <= hpkeEncSize {
		return nil, sealfile.ErrOpen
	}
	if err := h.s.enter(); err != nil {
		return nil, err
	}
	defer h.s.leave()
	c, err := h.entry(h.s.body())
	if err != nil {
		return nil, err
	}
	priv, err := c.encPriv()
	if err != nil {
		return nil, err
	}
	// The label is the constant, not the caller's slice, which was only compared.
	pt, err := ldrcrypto.HPKEOpenBase(priv, sealed[:hpkeEncSize], []byte(LabelBlueCard), aad, sealed[hpkeEncSize:])
	if err != nil {
		return nil, sealfile.ErrOpen
	}
	return pt, nil
}
