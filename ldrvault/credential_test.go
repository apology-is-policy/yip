package ldrvault

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/internal/sealfile"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

func newCred(t *testing.T, s *Session, line []byte) Credential {
	t.Helper()
	var info CredentialInfo
	update(t, s, func(tx *Tx) (err error) {
		info, err = tx.NewCredential(line, ldrcrypto.AlgEd25519)
		return err
	})
	c, err := s.Credential(info.Ref)
	if err != nil {
		t.Fatalf("Credential: %v", err)
	}
	return c
}

func TestCredentialSignsWhatAMemberSigns(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleWorkstation)
	c := newCred(t, s, lineA)
	info := c.Info()
	want, err := ldrcrypto.DeriveCredID(info.SigningKey, info.EncryptionKey)
	if err != nil || want != info.Ref.CredID {
		t.Fatalf("the credential ID is not derived from its two keys: %v", err)
	}
	signer := c.Signer()
	if !signer.PublicKey().Equal(info.SigningKey) {
		t.Fatal("the signer names another key")
	}
	body := []byte("body")
	for _, p := range memberPurposes {
		sig, err := ldrcrypto.SignDomain(signer, p, 1, body)
		if err != nil {
			t.Fatalf("purpose %q: %v", p, err)
		}
		if err := ldrcrypto.VerifyDomain(info.SigningKey, p, 1, body, sig); err != nil {
			t.Fatalf("purpose %q: %v", p, err)
		}
	}
	for _, p := range []string{
		ldrcrypto.PurposeDescriptorSig, purposeHandover, purposeInvitation, purposeBlueIssue,
		"yip.ldr.pair.turn", "ldr.epoch-wrap", "anything",
	} {
		if _, err := ldrcrypto.SignDomain(signer, p, 1, body); !errors.Is(err, ErrScope) {
			t.Fatalf("purpose %q: got %v, want ErrScope", p, err)
		}
	}
	for name, msg := range map[string][]byte{
		"bytes that are not cbor": []byte("sign this please"),
		"an empty message":        nil,
		"a cbor map":              intentBody(t, lineA, ldrcrypto.CredentialPrincipal(info.Ref.CredID), "post", nil),
	} {
		if _, err := signer.SignRaw(msg); !errors.Is(err, ErrScope) {
			t.Fatalf("%s: got %v, want ErrScope", name, err)
		}
	}

	// A member's intent, signed the way the client signs it today.
	intent := intentBody(t, lineA, ldrcrypto.CredentialPrincipal(info.Ref.CredID), "post", nil)
	signed, err := ldrcrypto.SignIntent(signer, intent)
	if err != nil {
		t.Fatalf("SignIntent: %v", err)
	}
	if err := signed.Verify(info.SigningKey); err != nil {
		t.Fatalf("the member's intent does not verify: %v", err)
	}

	// A P-256 credential works the same way.
	var p256 CredentialInfo
	update(t, s, func(tx *Tx) (err error) {
		p256, err = tx.NewCredential(lineA, ldrcrypto.AlgECDSAP256)
		return err
	})
	pc, err := s.Credential(p256.Ref)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ldrcrypto.SignDomain(pc.Signer(), ldrcrypto.PurposeQuery, 1, body)
	if err != nil {
		t.Fatal(err)
	}
	if err := ldrcrypto.VerifyDomain(p256.SigningKey, ldrcrypto.PurposeQuery, 1, body, sig); err != nil {
		t.Fatal(err)
	}
}

func joinRequest(t *testing.T, c Credential, id byte) ldrcrypto.JoinRequest {
	t.Helper()
	info := c.Info()
	req, err := ldrcrypto.SignJoinRequest(c.Signer(), ldrcrypto.JoinRequest{
		RequestID:        bytes.Repeat([]byte{id}, 16),
		LineID:           info.Ref.Line,
		Generation:       1,
		DescriptorDigest: [32]byte{0x88},
		EncryptionKey:    info.EncryptionKey,
		Grant:            ldrcrypto.JoinGrant{NamespaceID: "desk-1", ActorLimit: 2, Reader: true, Capabilities: []string{"actor_declare"}},
	})
	if err != nil {
		t.Fatalf("SignJoinRequest: %v", err)
	}
	if req.CredID != info.Ref.CredID {
		t.Fatal("the join request names another credential")
	}
	return req
}

// The whole join ceremony against the existing library, with the joiner's two
// keys in a vault, across a lock and an unlock.
func TestJoinCeremonyWithAVaultCredential(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleWorkstation)
	c := newCred(t, s, lineA)
	ref := c.Info().Ref
	op, err := ldrcrypto.GenerateEd25519Key()
	if err != nil {
		t.Fatal(err)
	}
	impostor, err := ldrcrypto.GenerateEd25519Key()
	if err != nil {
		t.Fatal(err)
	}

	req := joinRequest(t, c, 0x22)
	ch, secret, err := ldrcrypto.CreateJoinChallenge(op.PublicKey(), req)
	if err != nil {
		t.Fatalf("CreateJoinChallenge: %v", err)
	}
	if _, err := c.RespondJoinChallenge(impostor.PublicKey(), req, ch); err == nil {
		t.Fatal("answered a challenge although another operator was expected")
	}
	proof, err := c.RespondJoinChallenge(op.PublicKey(), req, ch)
	if err != nil {
		t.Fatalf("RespondJoinChallenge: %v", err)
	}
	if err := ldrcrypto.VerifyJoinProof(op.PublicKey(), req, ch, secret, proof); err != nil {
		t.Fatalf("VerifyJoinProof: %v", err)
	}
	mustLock(t, s)
	if _, err := c.RespondJoinChallenge(op.PublicKey(), req, ch); !errors.Is(err, ErrLocked) {
		t.Fatalf("after Lock: got %v, want ErrLocked", err)
	}

	s = mustUnlock(t, path, RoleWorkstation, testPassword)
	list, err := s.Credentials(lineA)
	if err != nil || len(list) != 1 || list[0].Ref.CredID != ref.CredID {
		t.Fatalf("Credentials after unlock: %v %v", list, err)
	}
	if other, err := s.Credentials(lineB); err != nil || len(other) != 0 {
		t.Fatalf("Credentials of another line: %v %v", other, err)
	}
	c, err = s.Credential(ref)
	if err != nil {
		t.Fatal(err)
	}
	req = joinRequest(t, c, 0x33)
	ch, secret, err = ldrcrypto.CreateJoinChallenge(op.PublicKey(), req)
	if err != nil {
		t.Fatal(err)
	}
	proof, err = c.RespondJoinChallenge(op.PublicKey(), req, ch)
	if err != nil {
		t.Fatalf("RespondJoinChallenge after unlock: %v", err)
	}
	if err := ldrcrypto.VerifyJoinProof(op.PublicKey(), req, ch, secret, proof); err != nil {
		t.Fatalf("VerifyJoinProof after unlock: %v", err)
	}
}

func wrapContext(line []byte, gen, epoch uint64, to CredentialInfo) ldrcrypto.EpochWrapContext {
	return ldrcrypto.EpochWrapContext{
		LineID:          bytes.Clone(line),
		Generation:      gen,
		ProfileDigest:   [32]byte{0x01},
		NewEpoch:        epoch,
		ExpectEpoch:     epoch - 1,
		AuthEpoch:       2,
		OpIdentityBytes: []byte("op-identity"),
		RecipientCredID: to.Ref.CredID,
		RecipientEncKey: to.EncryptionKey.Clone(),
		ReaderSetDigest: [32]byte{0x02},
	}
}

func accept(s *Session, c Credential, ref EpochRef, wrap []byte, ctx ldrcrypto.EpochWrapContext) error {
	return s.Update(func(tx *Tx) error { return c.AcceptEpochKey(tx, ref, wrap, ctx) })
}

func mustEpochs(t *testing.T, c Credential) []EpochInfo {
	t.Helper()
	out, err := c.Epochs()
	if err != nil {
		t.Fatalf("Epochs: %v", err)
	}
	return out
}

func TestEpochKeysBelongToTheCredentialThatAcceptedThem(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleWorkstation)
	c1, c2 := newCred(t, s, lineA), newCred(t, s, lineA)
	// A reader outside any vault, with keys from the existing library.
	outSig, _ := ldrcrypto.GenerateEd25519Key()
	outEnc, err := ldrcrypto.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	outID, err := ldrcrypto.DeriveCredID(outSig.PublicKey(), outEnc.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	outsider := CredentialInfo{Ref: CredRef{Line: lineA, CredID: outID}, EncryptionKey: outEnc.PublicKey()}

	ref := EpochRef{Line: lineA, Generation: 4, Epoch: 7}
	ctxs := []ldrcrypto.EpochWrapContext{
		wrapContext(lineA, 4, 7, c1.Info()),
		wrapContext(lineA, 4, 7, c2.Info()),
		wrapContext(lineA, 4, 7, outsider),
	}
	genBefore := fileGen(t, path)
	wraps, err := c1.WrapFreshEpoch(ctxs)
	if err != nil {
		t.Fatalf("WrapFreshEpoch: %v", err)
	}
	if len(wraps) != len(ctxs) {
		t.Fatalf("%d wraps for %d contexts", len(wraps), len(ctxs))
	}
	// Generating stores nothing: the vault never holds an epoch key the line
	// has not committed.
	if n := len(mustEpochs(t, c1)); n != 0 || fileGen(t, path) != genBefore {
		t.Fatalf("WrapFreshEpoch stored something: %d epochs, generation %d", n, fileGen(t, path))
	}

	// The generator takes its own key back from its own wrap, like every reader.
	if err := accept(s, c1, ref, wraps[0], ctxs[0]); err != nil {
		t.Fatalf("AcceptEpochKey: %v", err)
	}
	mine := mustEpochs(t, c1)
	if len(mine) != 1 || !bytes.Equal(mine[0].Ref.Line, lineA) || mine[0].Ref.Generation != 4 || mine[0].Ref.Epoch != 7 {
		t.Fatalf("Epochs of the accepting credential: %+v", mine)
	}
	// The other credential on the same line sees nothing of it.
	if n := len(mustEpochs(t, c2)); n != 0 {
		t.Fatalf("the other credential lists %d epoch keys", n)
	}
	if _, err := c2.Epoch(ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the other credential's Epoch: got %v, want ErrNotFound", err)
	}
	// A reference that names another line finds nothing, even where the
	// generation and epoch numbers match a key this credential holds.
	for _, wrong := range []EpochRef{
		{Line: lineB, Generation: 4, Epoch: 7},
		{Line: nil, Generation: 4, Epoch: 7},
		{Line: lineA, Generation: 5, Epoch: 7},
		{Line: lineA, Generation: 4, Epoch: 6},
	} {
		if _, err := c1.Epoch(wrong); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Epoch(%x, %d, %d): got %v, want ErrNotFound", wrong.Line, wrong.Generation, wrong.Epoch, err)
		}
	}

	k1, err := c1.Epoch(ref)
	if err != nil {
		t.Fatal(err)
	}
	payloadCtx, plain := []byte("payload context"), []byte("a record payload")
	pkg, err := k1.Seal(payloadCtx, plain)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	// The outside reader unwraps with the library and opens what the vault
	// sealed: all three wraps carry one key, and the format is the existing one.
	outKey, err := ldrcrypto.UnwrapEpochKey(outEnc, wraps[2], ctxs[2])
	if err != nil {
		t.Fatalf("the outside reader cannot unwrap: %v", err)
	}
	if got, err := ldrcrypto.OpenPayload(outKey, payloadCtx, pkg); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("the outside reader cannot open the vault's payload: %v", err)
	}
	fromOutside, err := ldrcrypto.SealPayload(outKey, payloadCtx, plain)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := k1.Open(payloadCtx, fromOutside); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("the vault cannot open the outside reader's payload: %v", err)
	}
	if _, err := k1.Open([]byte("another context"), pkg); err == nil {
		t.Fatal("opened under another context")
	}

	if err := accept(s, c2, ref, wraps[1], ctxs[1]); err != nil {
		t.Fatalf("second credential's AcceptEpochKey: %v", err)
	}
	k2, err := c2.Epoch(ref)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := k2.Open(payloadCtx, pkg); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("the second credential cannot open: %v", err)
	}
	// One key, two holders: the check values differ, because each is bound to
	// its credential.
	theirs := mustEpochs(t, c2)
	if len(theirs) != 1 || theirs[0].Check == mine[0].Check {
		t.Fatalf("check values of two credentials for one key: %x %x", mine[0].Check, theirs)
	}
	if bytes.Contains(outKey, mine[0].Check[:]) || bytes.Contains(mine[0].Check[:], outKey[:16]) {
		t.Fatal("the check value shows part of the key")
	}

	// Across a lock and an unlock the keys and the check values are the same.
	mustLock(t, s)
	if _, err := k1.Open(payloadCtx, pkg); !errors.Is(err, ErrLocked) {
		t.Fatalf("epoch key after Lock: got %v, want ErrLocked", err)
	}
	s = mustUnlock(t, path, RoleWorkstation, testPassword)
	c1, err = s.Credential(c1.Info().Ref)
	if err != nil {
		t.Fatal(err)
	}
	again := mustEpochs(t, c1)
	if len(again) != 1 || again[0].Check != mine[0].Check {
		t.Fatalf("after unlock: %+v, want the check value %x", again, mine[0].Check)
	}
	k1, err = c1.Epoch(ref)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := k1.Open(payloadCtx, pkg); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("after unlock: %v", err)
	}

	// Removing a credential removes its epoch keys and nobody else's.
	c2, err = s.Credential(c2.Info().Ref)
	if err != nil {
		t.Fatal(err)
	}
	update(t, s, func(tx *Tx) error { return tx.RemoveCredential(c1.Info().Ref) })
	if _, err := k1.Open(payloadCtx, pkg); !errors.Is(err, ErrNotFound) {
		t.Fatalf("epoch key of a removed credential: got %v, want ErrNotFound", err)
	}
	if _, err := c1.Epochs(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Epochs of a removed credential: got %v, want ErrNotFound", err)
	}
	if _, err := c1.Signer().SignRaw(precommit(t, ldrcrypto.PurposeQuery, nil)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("signer of a removed credential: got %v, want ErrNotFound", err)
	}
	if n := len(mustEpochs(t, c2)); n != 1 {
		t.Fatalf("the other credential now lists %d epoch keys", n)
	}
}

func TestAcceptEpochKeyRefusals(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleWorkstation)
	c1, c2 := newCred(t, s, lineA), newCred(t, s, lineA)
	cB := newCred(t, s, lineB)
	ref := EpochRef{Line: lineA, Generation: 4, Epoch: 7}
	ctx1, ctx2 := wrapContext(lineA, 4, 7, c1.Info()), wrapContext(lineA, 4, 7, c2.Info())
	wraps, err := c1.WrapFreshEpoch([]ldrcrypto.EpochWrapContext{ctx1, ctx2})
	if err != nil {
		t.Fatal(err)
	}

	// A context or a reference that is not this credential's is refused before
	// any unwrapping, and never as a bad wrap: a bad-wrap marker is durable.
	mismatches := map[string]struct {
		ref EpochRef
		ctx ldrcrypto.EpochWrapContext
	}{
		"reference for another line":      {EpochRef{Line: lineB, Generation: 4, Epoch: 7}, ctx1},
		"context for another line":        {ref, wrapContext(lineB, 4, 7, c1.Info())},
		"reference of another generation": {EpochRef{Line: lineA, Generation: 5, Epoch: 7}, ctx1},
		"context of another generation":   {ref, wrapContext(lineA, 5, 7, c1.Info())},
		"reference of another epoch":      {EpochRef{Line: lineA, Generation: 4, Epoch: 8}, ctx1},
		"context of another epoch":        {ref, wrapContext(lineA, 4, 8, c1.Info())},
		"another recipient":               {ref, ctx2},
		"another recipient ID":            {ref, func() ldrcrypto.EpochWrapContext { x := ctx1; x.RecipientCredID = c2.Info().Ref.CredID; return x }()},
		"another recipient key":           {ref, func() ldrcrypto.EpochWrapContext { x := ctx1; x.RecipientEncKey = c2.Info().EncryptionKey; return x }()},
		"no operation identity":           {ref, func() ldrcrypto.EpochWrapContext { x := ctx1; x.OpIdentityBytes = nil; return x }()},
	}
	for name, m := range mismatches {
		err := accept(s, c1, m.ref, wraps[0], m.ctx)
		if !errors.Is(err, ErrContextMismatch) || errors.Is(err, ErrBadWrap) {
			t.Fatalf("%s: got %v, want ErrContextMismatch and not ErrBadWrap", name, err)
		}
	}

	// Bytes that do not open for this credential and context are a bad wrap.
	flipped := bytes.Clone(wraps[0])
	flipped[len(flipped)/2] ^= 1
	otherOp := ctx1
	otherOp.OpIdentityBytes = []byte("another operation")
	otherReaders := ctx1
	otherReaders.ReaderSetDigest = [32]byte{0x09}
	bad := map[string]struct {
		wrap []byte
		ctx  ldrcrypto.EpochWrapContext
	}{
		"the other credential's wrap":   {wraps[1], ctx1},
		"one bit changed":               {flipped, ctx1},
		"truncated":                     {wraps[0][:len(wraps[0])-1], ctx1},
		"empty":                         {nil, ctx1},
		"not a wrap":                    {[]byte("not a wrap"), ctx1},
		"another operation's context":   {wraps[0], otherOp},
		"another reader set in context": {wraps[0], otherReaders},
	}
	for name, b := range bad {
		if err := accept(s, c1, ref, b.wrap, b.ctx); !errors.Is(err, ErrBadWrap) {
			t.Fatalf("%s: got %v, want ErrBadWrap", name, err)
		}
	}
	if n := len(mustEpochs(t, c1)); n != 0 {
		t.Fatalf("a refused wrap stored %d keys", n)
	}

	// A transaction that fails after accepting stores nothing.
	boom := errors.New("the caller's own step failed")
	err = s.Update(func(tx *Tx) error {
		if err := c1.AcceptEpochKey(tx, ref, wraps[0], ctx1); err != nil {
			return err
		}
		return boom
	})
	wantErr(t, "a transaction that fails", err, boom)
	if n := len(mustEpochs(t, c1)); n != 0 {
		t.Fatalf("a failed transaction stored %d keys", n)
	}

	// The key goes in once. The same key again changes nothing, in the same
	// transaction or a later one.
	gen := fileGen(t, path)
	update(t, s, func(tx *Tx) error {
		if err := c1.AcceptEpochKey(tx, ref, wraps[0], ctx1); err != nil {
			return err
		}
		return c1.AcceptEpochKey(tx, ref, wraps[0], ctx1)
	})
	if err := accept(s, c1, ref, wraps[0], ctx1); err != nil {
		t.Fatalf("the same key again: %v", err)
	}
	stored := mustEpochs(t, c1)
	if len(stored) != 1 || fileGen(t, path) != gen+2 {
		t.Fatalf("after accepting the same key three times: %d keys, generation %d", len(stored), fileGen(t, path))
	}

	// A different key for the same reference is a conflict, and nothing is
	// overwritten.
	rival, err := c1.WrapFreshEpoch([]ldrcrypto.EpochWrapContext{ctx1})
	if err != nil {
		t.Fatal(err)
	}
	err = accept(s, c1, ref, rival[0], ctx1)
	if !errors.Is(err, ErrEpochConflict) || errors.Is(err, ErrBadWrap) {
		t.Fatalf("a different key for a stored reference: got %v, want ErrEpochConflict", err)
	}
	if after := mustEpochs(t, c1); len(after) != 1 || after[0].Check != stored[0].Check {
		t.Fatalf("a conflict changed the stored key: %+v", after)
	}
	// The same epoch number under another generation is another key, stored
	// next to the first.
	ctxG5 := wrapContext(lineA, 5, 7, c1.Info())
	g5, err := c1.WrapFreshEpoch([]ldrcrypto.EpochWrapContext{ctxG5})
	if err != nil {
		t.Fatal(err)
	}
	refG5 := EpochRef{Line: lineA, Generation: 5, Epoch: 7}
	if err := accept(s, c1, refG5, g5[0], ctxG5); err != nil {
		t.Fatalf("the same epoch number in another generation: %v", err)
	}
	both := mustEpochs(t, c1)
	if len(both) != 2 || both[0].Ref.Generation != 4 || both[1].Ref.Generation != 5 || both[0].Check == both[1].Check {
		t.Fatalf("two generations of one epoch number: %+v", both)
	}

	// A credential of another line cannot be handed this line's wrap.
	if err := accept(s, cB, ref, wraps[0], ctx1); !errors.Is(err, ErrContextMismatch) {
		t.Fatalf("a credential of another line: got %v, want ErrContextMismatch", err)
	}

	// Transactions: none, one that has ended, one of another session.
	if err := c1.AcceptEpochKey(nil, ref, wraps[0], ctx1); !errors.Is(err, ErrTxDone) {
		t.Fatalf("no transaction: got %v, want ErrTxDone", err)
	}
	var ended *Tx
	update(t, s, func(tx *Tx) error { ended = tx; return nil })
	if err := c1.AcceptEpochKey(ended, ref, wraps[0], ctx1); !errors.Is(err, ErrTxDone) {
		t.Fatalf("an ended transaction: got %v, want ErrTxDone", err)
	}
	other := mustCreate(t, vaultPath(t), RoleWorkstation)
	err = other.Update(func(tx *Tx) error { return c1.AcceptEpochKey(tx, ref, wraps[0], ctx1) })
	wantErr(t, "a transaction of another session", err, ErrForeignTx)
}

// Locking that begins while a wrap is waiting to be accepted is a lock, not a
// bad wrap: the caller must not write a durable bad-wrap marker for it.
func TestAcceptEpochKeyWhileLockingIsNotABadWrap(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleWorkstation)
	c := newCred(t, s, lineA)
	ref := EpochRef{Line: lineA, Generation: 1, Epoch: 1}
	ctx := wrapContext(lineA, 1, 1, c.Info())
	wraps, err := c.WrapFreshEpoch([]ldrcrypto.EpochWrapContext{ctx})
	if err != nil {
		t.Fatal(err)
	}
	gen := fileGen(t, path)
	err = s.Update(func(tx *Tx) error {
		short, cancel := context.WithTimeout(bg, 20*time.Millisecond)
		defer cancel()
		if err := s.Lock(short); !errors.Is(err, ErrLocking) {
			t.Errorf("Lock from inside a transaction: got %v, want ErrLocking", err)
		}
		return c.AcceptEpochKey(tx, ref, wraps[0], ctx)
	})
	if !errors.Is(err, ErrLocked) || errors.Is(err, ErrBadWrap) {
		t.Fatalf("AcceptEpochKey after locking began: got %v, want ErrLocked", err)
	}
	waitFor(t, s.Locked(), "locking to finish when the transaction returned")
	if fileGen(t, path) != gen {
		t.Fatal("the refused transaction was saved")
	}
}

func TestWrapFreshEpochRefusals(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleWorkstation)
	me, peer := newCred(t, s, lineA), newCred(t, s, lineA)
	mine, theirs := wrapContext(lineA, 4, 7, me.Info()), wrapContext(lineA, 4, 7, peer.Info())
	change := func(c ldrcrypto.EpochWrapContext, fn func(*ldrcrypto.EpochWrapContext)) ldrcrypto.EpochWrapContext {
		fn(&c)
		return c
	}
	stranger, err := ldrcrypto.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]ldrcrypto.EpochWrapContext{
		"no contexts":                          nil,
		"the generator is not a reader":        {theirs},
		"the generator twice":                  {mine, mine},
		"a reader twice":                       {mine, theirs, theirs},
		"one recipient key under two IDs":      {mine, theirs, change(theirs, func(c *ldrcrypto.EpochWrapContext) { c.RecipientCredID = [32]byte{9} })},
		"one ID with two recipient keys":       {mine, theirs, change(theirs, func(c *ldrcrypto.EpochWrapContext) { c.RecipientEncKey = stranger.PublicKey() })},
		"the generator's ID with another key":  {change(mine, func(c *ldrcrypto.EpochWrapContext) { c.RecipientEncKey = stranger.PublicKey() }), theirs},
		"the generator's key under another ID": {change(mine, func(c *ldrcrypto.EpochWrapContext) { c.RecipientCredID = [32]byte{9} }), theirs},
		"another line":                         {wrapContext(lineB, 4, 7, me.Info())},
		"lines that differ":                    {mine, wrapContext(lineB, 4, 7, peer.Info())},
		"generations that differ":              {mine, wrapContext(lineA, 5, 7, peer.Info())},
		"epochs that differ":                   {mine, wrapContext(lineA, 4, 8, peer.Info())},
		"profiles that differ":                 {mine, change(theirs, func(c *ldrcrypto.EpochWrapContext) { c.ProfileDigest = [32]byte{7} })},
		"expected epochs that differ":          {mine, change(theirs, func(c *ldrcrypto.EpochWrapContext) { c.ExpectEpoch = 1 })},
		"authority epochs that differ":         {mine, change(theirs, func(c *ldrcrypto.EpochWrapContext) { c.AuthEpoch = 9 })},
		"operations that differ":               {mine, change(theirs, func(c *ldrcrypto.EpochWrapContext) { c.OpIdentityBytes = []byte("other") })},
		"reader sets that differ":              {mine, change(theirs, func(c *ldrcrypto.EpochWrapContext) { c.ReaderSetDigest = [32]byte{7} })},
		"no operation identity":                {change(mine, func(c *ldrcrypto.EpochWrapContext) { c.OpIdentityBytes = nil })},
		"a recipient key that is not X25519":   {mine, change(theirs, func(c *ldrcrypto.EpochWrapContext) { c.RecipientEncKey = peer.Info().SigningKey })},
	}
	for name, ctxs := range cases {
		wraps, err := me.WrapFreshEpoch(ctxs)
		if !errors.Is(err, ErrContextMismatch) || wraps != nil {
			t.Fatalf("%s: got (%d wraps, %v), want ErrContextMismatch", name, len(wraps), err)
		}
	}
	if _, err := me.WrapFreshEpoch([]ldrcrypto.EpochWrapContext{theirs, mine}); err != nil {
		t.Fatalf("the generator in second place: %v", err)
	}
}

func TestOpenSealedToMeOpensBlueCardsOnly(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleWorkstation)
	c, other := newCred(t, s, lineA), newCred(t, s, lineA)
	info := c.Info()
	label, aad, plain := []byte(LabelBlueCard), []byte("card header"), []byte("card contents")
	seal := func(to ldrcrypto.PublicKey, info, aad []byte) []byte {
		t.Helper()
		enc, ct, err := ldrcrypto.HPKESealBase(to, info, aad, plain)
		if err != nil {
			t.Fatalf("HPKESealBase: %v", err)
		}
		return append(enc, ct...)
	}
	sealed := seal(info.EncryptionKey, label, aad)
	got, err := c.OpenSealedToMe(label, aad, sealed)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("OpenSealedToMe: %v", err)
	}

	flipped := bytes.Clone(sealed)
	flipped[len(flipped)-1] ^= 1
	for name, in := range map[string]struct{ aad, sealed []byte }{
		"another header":           {[]byte("another header"), sealed},
		"one bit changed":          {aad, flipped},
		"sealed to another":        {aad, seal(other.Info().EncryptionKey, label, aad)},
		"only an encapsulated key": {aad, sealed[:32]},
		"nothing":                  {aad, nil},
	} {
		if _, err := c.OpenSealedToMe(label, in.aad, in.sealed); !errors.Is(err, sealfile.ErrOpen) {
			t.Fatalf("%s: got %v, want ErrOpen", name, err)
		}
	}

	// Anything sealed under another label is refused without being opened, even
	// though the key could open it. That is what keeps this method from being a
	// way to read an epoch key out of its wrap.
	for _, l := range []string{"yip.card.v1.red", "ldr.epoch-wrap", "", LabelBlueCard + "x"} {
		if _, err := c.OpenSealedToMe([]byte(l), aad, seal(info.EncryptionKey, []byte(l), aad)); !errors.Is(err, ErrScope) {
			t.Fatalf("label %q: got %v, want ErrScope", l, err)
		}
	}
	ctx := wrapContext(lineA, 1, 1, info)
	wraps, err := c.WrapFreshEpoch([]ldrcrypto.EpochWrapContext{ctx})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := ldrcrypto.UnmarshalCBORDefault(wraps[0])
	if err != nil {
		t.Fatal(err)
	}
	wm := dec.(map[string]any)
	wrapSealed := append(bytes.Clone(wm["enc"].([]byte)), wm["ct"].([]byte)...)
	ek, err := info.EncryptionKey.ToCBOR()
	if err != nil {
		t.Fatal(err)
	}
	wrapInfo, err := ldrcrypto.MarshalCBOR([]any{
		ldrcrypto.PurposeEpochWrap, uint64(1), ctx.LineID, ctx.Generation, ctx.ProfileDigest[:], ctx.NewEpoch,
		ctx.ExpectEpoch, ctx.AuthEpoch, ctx.OpIdentityBytes, ctx.RecipientCredID[:], ek, ctx.ReaderSetDigest[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.OpenSealedToMe(wrapInfo, wrapInfo, wrapSealed); !errors.Is(err, ErrScope) {
		t.Fatalf("an epoch wrap with its real context: got %v, want ErrScope", err)
	}
	if _, err := c.OpenSealedToMe(label, wrapInfo, wrapSealed); !errors.Is(err, sealfile.ErrOpen) {
		t.Fatalf("an epoch wrap called a blue card: got %v, want ErrOpen", err)
	}
	// The same bytes do open as a wrap, so the refusals above were refusals and
	// not a test that built the wrong bytes.
	if err := accept(s, c, EpochRef{Line: lineA, Generation: 1, Epoch: 1}, wraps[0], ctx); err != nil {
		t.Fatalf("the wrap used above does not open as a wrap: %v", err)
	}
}

// Signatures made while a lock begins are either whole and valid or refused.
// Run with the race detector: a key wiped under a running signature shows up
// there.
func TestSigningWhileLockBegins(t *testing.T) {
	for round := 0; round < 20; round++ {
		s := mustCreate(t, vaultPath(t), RoleWorkstation)
		c := newCred(t, s, lineA)
		pub := c.Info().SigningKey
		signer := c.Signer()
		body := []byte("body")
		var wg sync.WaitGroup
		start := make(chan struct{})
		failures := make(chan string, 64)
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for {
					sig, err := ldrcrypto.SignDomain(signer, ldrcrypto.PurposeQuery, 1, body)
					if errors.Is(err, ErrLocked) {
						return
					}
					if err != nil {
						failures <- err.Error()
						return
					}
					if err := ldrcrypto.VerifyDomain(pub, ldrcrypto.PurposeQuery, 1, body, sig); err != nil {
						failures <- "a signature made during locking does not verify"
						return
					}
				}
			}()
		}
		close(start)
		time.Sleep(time.Duration(round%5) * time.Millisecond)
		mustLock(t, s)
		wg.Wait()
		close(failures)
		for f := range failures {
			t.Fatal(f)
		}
	}
}

func TestCredentialInfoIsACopy(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleWorkstation)
	c := newCred(t, s, lineA)
	a := c.Info()
	a.Ref.Line[0] ^= 0xff
	a.SigningKey.Bytes[0] ^= 0xff
	a.EncryptionKey.Bytes[0] ^= 0xff
	b := c.Info()
	if !bytes.Equal(b.Ref.Line, lineA) || slices.Equal(a.SigningKey.Bytes, b.SigningKey.Bytes) || slices.Equal(a.EncryptionKey.Bytes, b.EncryptionKey.Bytes) {
		t.Fatal("changing what Info returned changed the handle")
	}
	if _, err := ldrcrypto.SignDomain(c.Signer(), ldrcrypto.PurposeQuery, 1, nil); err != nil {
		t.Fatalf("the handle no longer finds its credential: %v", err)
	}
}

// Handles keep working while the vault is saved again and again. Every save
// publishes a new copy of the contents and overwrites the one before it once
// nothing uses it. Run with the race detector: a key overwritten under a
// running signature shows up there, and as a signature that does not verify.
func TestSigningWhileTheVaultIsSaved(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleAdmin)
	op := newOperator(t, s, lineA)
	c := newCred(t, s, lineA)
	_, hc := newHost(t, s)
	ref := EpochRef{Line: lineA, Generation: 1, Epoch: 1}
	ctx := wrapContext(lineA, 1, 1, c.Info())
	wraps, err := c.WrapFreshEpoch([]ldrcrypto.EpochWrapContext{ctx})
	if err != nil {
		t.Fatal(err)
	}
	if err := accept(s, c, ref, wraps[0], ctx); err != nil {
		t.Fatal(err)
	}
	ek, err := c.Epoch(ref)
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.Approve(lineA, op, Scope{Purposes: []string{ldrcrypto.PurposeQuery}, Max: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := hc.TLSCertificate()
	if err != nil {
		t.Fatal(err)
	}
	tlsMsg := verifyMessage(tlsClientVerifyContext, 0, make([]byte, 32))
	body, payloadCtx := []byte("body"), []byte("payload context")

	work := map[string]func() error{
		"credential signer": func() error {
			sig, err := ldrcrypto.SignDomain(c.Signer(), ldrcrypto.PurposeQuery, 1, body)
			if err != nil {
				return err
			}
			return ldrcrypto.VerifyDomain(c.Info().SigningKey, ldrcrypto.PurposeQuery, 1, body, sig)
		},
		"grant": func() error {
			sig, err := ldrcrypto.SignDomain(g, ldrcrypto.PurposeQuery, 1, body)
			if err != nil {
				return err
			}
			return ldrcrypto.VerifyDomain(op, ldrcrypto.PurposeQuery, 1, body, sig)
		},
		"host control": func() error {
			sig, err := cert.PrivateKey.(crypto.Signer).Sign(rand.Reader, tlsMsg, crypto.Hash(0))
			if err != nil {
				return err
			}
			if !ed25519.Verify(ed25519.PublicKey(hc.PublicKey().Bytes), tlsMsg, sig) {
				return errors.New("the handshake signature does not verify")
			}
			return nil
		},
		"epoch key": func() error {
			pkg, err := ek.Seal(payloadCtx, body)
			if err != nil {
				return err
			}
			got, err := ek.Open(payloadCtx, pkg)
			if err != nil {
				return err
			}
			if !bytes.Equal(got, body) {
				return errors.New("the payload did not come back")
			}
			return nil
		},
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	failures := make(chan string, 16)
	for name, fn := range work {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := fn(); err != nil {
					failures <- name + ": " + err.Error()
					return
				}
			}
		}()
	}
	for i := 0; i < 40; i++ {
		putState(t, s, "k", string(rune('a'+i%26)))
	}
	close(stop)
	wg.Wait()
	close(failures)
	for f := range failures {
		t.Error(f)
	}
}
