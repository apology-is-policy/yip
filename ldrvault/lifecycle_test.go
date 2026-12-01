package ldrvault

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/ldrcrypto"
)

// A Grant, a Tx and a Session are references. Copying the value a pointer
// leads to must not make a second permission, a second transaction or a
// second unlocked vault.

func TestCopiedGrantDrawsOnTheSameCount(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleAdmin)
	op := newOperator(t, s, lineA)
	scope := Scope{Purposes: []string{ldrcrypto.PurposeSessionAuth}, Max: 3}
	msg := precommit(t, ldrcrypto.PurposeSessionAuth, []byte("auth"))

	g, err := s.Approve(lineA, op, scope)
	if err != nil {
		t.Fatal(err)
	}
	cp := *g
	for i, signer := range []*Grant{g, &cp, g} {
		if _, err := signer.SignRaw(msg); err != nil {
			t.Fatalf("signature %d: %v", i+1, err)
		}
	}
	// Three were approved and three were made. Neither reference has one left.
	_, err = g.SignRaw(msg)
	wantErr(t, "a fourth signature through the grant", err, ErrScope)
	_, err = cp.SignRaw(msg)
	wantErr(t, "a fourth signature through the copy", err, ErrScope)
	if n := len(s.grants); n != 0 {
		t.Fatalf("the session still remembers %d grants", n)
	}

	// Many copies at once cannot make more signatures than were approved.
	const max, callers = 10, 8
	scope.Max = max
	g, err = s.Approve(lineA, op, scope)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	made := 0
	for i := 0; i < callers; i++ {
		own := *g
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < max; j++ {
				if _, err := own.SignRaw(msg); err == nil {
					mu.Lock()
					made++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if made != max {
		t.Fatalf("%d signatures were made on a grant for %d", made, max)
	}

	// Closing through a copy ends the grant for every reference.
	g, err = s.Approve(lineA, op, scope)
	if err != nil {
		t.Fatal(err)
	}
	cp = *g
	cp.Close()
	_, err = g.SignRaw(msg)
	wantErr(t, "signing after a copy was closed", err, ErrScope)

	// And locking ends a copy with the session.
	g, err = s.Approve(lineA, op, scope)
	if err != nil {
		t.Fatal(err)
	}
	cp = *g
	mustLock(t, s)
	_, err = cp.SignRaw(msg)
	wantErr(t, "signing through a copy after Lock", err, ErrLocked)

	// The zero Grant signs nothing.
	var zero Grant
	_, err = zero.SignRaw(msg)
	wantErr(t, "the zero grant, SignRaw", err, ErrScope)
	_, err = zero.SignIntentBody([]byte{0xa0})
	wantErr(t, "the zero grant, SignIntentBody", err, ErrScope)
	zero.Close()
	if !zero.PublicKey().Equal(ldrcrypto.PublicKey{}) {
		t.Fatal("the zero grant names a key")
	}
}

func TestCopiedTxEndsWithItsTransaction(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleAdmin)
	var copied Tx
	var held *Tx
	update(t, s, func(tx *Tx) error {
		copied, held = *tx, tx
		return tx.PutState("k", []byte("saved"))
	})
	for name, tx := range map[string]*Tx{"the transaction": held, "a copy of it": &copied} {
		wantErr(t, name+", PutState", tx.PutState("k", []byte("late")), ErrTxDone)
		_, err := tx.NewOperatorKey(lineA, ldrcrypto.AlgEd25519)
		wantErr(t, name+", NewOperatorKey", err, ErrTxDone)
		_, _, err = tx.State("k")
		wantErr(t, name+", State", err, ErrTxDone)
	}
	if got := readState(t, s, "k"); got != "saved" {
		t.Fatalf("the vault holds %q", got)
	}
	var zero Tx
	wantErr(t, "the zero transaction", zero.PutState("k", []byte("x")), ErrTxDone)
}

func TestCopiedSessionIsTheSameUnlockedVault(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	cp := *s
	putState(t, &cp, "k", "through the copy")
	if got := readState(t, s, "k"); got != "through the copy" {
		t.Fatalf("the session does not see what its copy saved: %q", got)
	}
	if cp.Info().Generation != s.Info().Generation {
		t.Fatal("the copy counts generations of its own")
	}
	mustLock(t, s)
	// Locked once, for both.
	if _, _, err := cp.ReadState("k"); !errors.Is(err, ErrLocked) {
		t.Fatalf("reading through a copy after Lock: %v", err)
	}
	if err := cp.Update(func(*Tx) error { return nil }); !errors.Is(err, ErrLocked) {
		t.Fatalf("saving through a copy after Lock: %v", err)
	}
	waitFor(t, cp.Done(), "the copy's Done")
	waitFor(t, cp.Locked(), "the copy's Locked")
	if err := cp.Lock(bg); err != nil {
		t.Fatalf("locking the copy: %v", err)
	}
	// The lock file was given up once, by the one state behind both.
	mustLock(t, mustUnlock(t, path, RoleAdmin, testPassword))

	// The zero Session is a locked one.
	var zero Session
	if _, _, err := zero.ReadState("k"); !errors.Is(err, ErrLocked) {
		t.Fatalf("the zero session, ReadState: %v", err)
	}
	if err := zero.Update(func(*Tx) error { return nil }); !errors.Is(err, ErrLocked) {
		t.Fatalf("the zero session, Update: %v", err)
	}
	if err := zero.ChangePassword(testPassword, otherPassword); !errors.Is(err, ErrLocked) {
		t.Fatalf("the zero session, ChangePassword: %v", err)
	}
	if _, err := zero.Approve(lineA, ldrcrypto.PublicKey{}, Scope{OpTypes: []string{"x"}, Max: 1}); !errors.Is(err, ErrLocked) {
		t.Fatalf("the zero session, Approve: %v", err)
	}
	if _, err := zero.OperatorKeys(lineA); !errors.Is(err, ErrLocked) {
		t.Fatalf("the zero session, OperatorKeys: %v", err)
	}
	if _, err := zero.Credential(CredRef{Line: lineA}); !errors.Is(err, ErrLocked) {
		t.Fatalf("the zero session, Credential: %v", err)
	}
	if _, err := zero.Credentials(lineA); !errors.Is(err, ErrLocked) {
		t.Fatalf("the zero session, Credentials: %v", err)
	}
	if _, err := zero.HostControl(HostRef{}); !errors.Is(err, ErrLocked) {
		t.Fatalf("the zero session, HostControl: %v", err)
	}
	waitFor(t, zero.Done(), "the zero session's Done")
	waitFor(t, zero.Locked(), "the zero session's Locked")
	if err := zero.Lock(bg); err != nil {
		t.Fatalf("locking the zero session: %v", err)
	}
	if info := zero.Info(); info.Generation != 0 || info.VaultID != nil {
		t.Fatalf("the zero session describes a vault: %+v", info)
	}
}

// A callback that panics must not leave a live transaction, a copy of the
// keys in memory, or a session that can never lock.
func TestPanicInATransactionEndsIt(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	newOperator(t, s, lineA)
	putState(t, s, "k", "before")
	genBefore := s.Info().Generation
	fileBefore := mustRead(t, path)

	var held *Tx
	var cand *body
	var secrets [][]byte
	func() {
		defer func() {
			if r := recover(); r != "the callback gave up" {
				t.Fatalf("the panic did not reach the caller unchanged: %v", r)
			}
		}()
		_ = s.Update(func(tx *Tx) error {
			held, cand = tx, tx.cand
			if err := tx.PutState("k", []byte("during")); err != nil {
				t.Fatal(err)
			}
			for _, e := range cand.operators {
				secrets = append(secrets, e.key.secret, e.key.ed)
			}
			secrets = append(secrets, cand.state["k"])
			panic("the callback gave up")
		})
		t.Fatal("Update returned after a panic in its callback")
	}()

	wantErr(t, "the transaction after the panic", held.PutState("k", []byte("late")), ErrTxDone)
	if len(secrets) != 3 {
		t.Fatalf("expected 3 secret slices to watch, found %d", len(secrets))
	}
	for i, b := range secrets {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatalf("secret %d of the abandoned transaction was not overwritten", i)
		}
	}
	// Nothing changed, in memory or on disk.
	if got := readState(t, s, "k"); got != "before" {
		t.Fatalf("after the panic the vault holds %q", got)
	}
	if s.Info().Generation != genBefore || !bytes.Equal(mustRead(t, path), fileBefore) {
		t.Fatal("the panic changed the vault")
	}
	// The session carries on, and locks without waiting for anything.
	putState(t, s, "k", "after")
	ctx, cancel := context.WithTimeout(bg, 10*time.Second)
	defer cancel()
	if err := s.Lock(ctx); err != nil {
		t.Fatalf("Lock after a panic in a transaction: %v", err)
	}
	if got := readState(t, mustUnlock(t, path, RoleAdmin, testPassword), "k"); got != "after" {
		t.Fatalf("reopened, the vault holds %q", got)
	}
}

// A panic in Require is the caller's, too: no signature is used up and the
// session can still lock.
func TestPanicInRequireLeavesTheGrantAndTheSession(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleAdmin)
	op := newOperator(t, s, lineA)
	explode := true
	g, err := s.Approve(lineA, op, Scope{OpTypes: []string{"credential_add"}, Max: 1, Require: func(IntentInfo) error {
		if explode {
			panic("the review gave up")
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	body := intentBody(t, lineA, ldrcrypto.OperatorPrincipal(op), "credential_add", ldrcrypto.Map{{Key: "namespace", Value: "desk-1"}})
	func() {
		defer func() {
			if r := recover(); r != "the review gave up" {
				t.Fatalf("the panic did not reach the caller unchanged: %v", r)
			}
		}()
		_, _ = g.SignIntentBody(body)
		t.Fatal("SignIntentBody returned after a panic in Require")
	}()
	explode = false
	if _, err := g.SignIntentBody(body); err != nil {
		t.Fatalf("the one approved signature after the panic: %v", err)
	}
	ctx, cancel := context.WithTimeout(bg, 10*time.Second)
	defer cancel()
	if err := s.Lock(ctx); err != nil {
		t.Fatalf("Lock after a panic in Require: %v", err)
	}
}

// What a grant signs is what it checked. The caller's slice is copied once on
// entry, so a caller that changes it while the grant is deciding still gets a
// signature over the bytes that were checked, and over nothing else.
func TestIntentIsSignedFromTheBytesThatWereChecked(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleAdmin)
	op := newOperator(t, s, lineA)
	prin := ldrcrypto.OperatorPrincipal(op)
	reviewed := intentBody(t, lineA, prin, "credential_add", ldrcrypto.Map{{Key: "namespace", Value: "desk-1"}})
	// The same intent for another desk: what a caller might swap in.
	swapped := intentBody(t, lineA, prin, "credential_add", ldrcrypto.Map{{Key: "namespace", Value: "desk-2"}})
	if len(swapped) != len(reviewed) || bytes.Equal(swapped, reviewed) {
		t.Fatal("test setup: the two bodies must differ and have one length")
	}

	passed := append([]byte(nil), reviewed...)
	var shown IntentInfo
	g, err := s.Approve(lineA, op, Scope{OpTypes: []string{"credential_add"}, Max: 1, Require: func(in IntentInfo) error {
		shown = in
		// The caller rewrites its slice while the grant is still deciding.
		copy(passed, swapped)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := g.SignIntentBody(passed)
	if err != nil {
		t.Fatalf("SignIntentBody: %v", err)
	}
	if !bytes.Equal(passed, swapped) {
		t.Fatal("test setup: the caller's slice was not rewritten")
	}
	if err := ldrcrypto.VerifyDomain(op, ldrcrypto.PurposeIntentSignatureDigest, 1, reviewed, sig); err != nil {
		t.Fatalf("the signature is not over the bytes that were checked: %v", err)
	}
	if err := ldrcrypto.VerifyDomain(op, ldrcrypto.PurposeIntentSignatureDigest, 1, swapped, sig); err == nil {
		t.Fatal("the signature covers bytes that were swapped in after the check")
	}
	wantFields, err := ldrcrypto.MarshalCBOR(map[string]any{"namespace": "desk-1"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(shown.Fields, wantFields) {
		t.Fatal("Require was shown other fields than the ones signed")
	}
}
