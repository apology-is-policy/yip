package ldrvault

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
)

// A grant is the signer the intent dispatch in ldrcrypto.SignIntent looks for.
var _ ldrcrypto.IntentBodySigner = (*Grant)(nil)

func update(t *testing.T, s *Session, fn func(tx *Tx) error) {
	t.Helper()
	if err := s.Update(fn); err != nil {
		t.Fatalf("Update: %v", err)
	}
}

func newOperator(t *testing.T, s *Session, line []byte) ldrcrypto.PublicKey {
	t.Helper()
	var pub ldrcrypto.PublicKey
	update(t, s, func(tx *Tx) (err error) {
		pub, err = tx.NewOperatorKey(line, ldrcrypto.AlgEd25519)
		return err
	})
	return pub
}

func precommit(t *testing.T, purpose string, body []byte) []byte {
	t.Helper()
	msg, err := ldrcrypto.SigningPrecommitment(purpose, 1, body)
	if err != nil {
		t.Fatalf("SigningPrecommitment: %v", err)
	}
	return msg
}

// intentBody builds a real canonical intent body, the way the client does.
func intentBody(t *testing.T, line []byte, prin ldrcrypto.Principal, opType string, fields ldrcrypto.Map, change ...func(*ldrrelay.WireIntentInput)) []byte {
	t.Helper()
	in := ldrrelay.WireIntentInput{
		LineID:     line,
		Generation: 1,
		Origin:     "operator",
		Principal:  prin,
		OpID:       "op-0001",
		OpType:     opType,
		ValidityMS: 60000,
		Fields:     fields,
	}
	for _, c := range change {
		c(&in)
	}
	body, err := ldrrelay.BuildWireIntentBody(in)
	if err != nil {
		t.Fatalf("BuildWireIntentBody: %v", err)
	}
	return body
}

// waitFor fails the test when ch does not close in time. A check that was
// removed must make a test fail, not hang.
func waitFor(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func wantErr(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: got %v, want %v", what, err, want)
	}
}

func TestSignIntentWithOperatorGrant(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleAdmin)
	key := newOperator(t, s, lineA)
	principal := ldrcrypto.OperatorPrincipal(key)
	fields := ldrcrypto.Map{{Key: "namespace", Value: "workstation"}}
	wantFields, err := ldrcrypto.MarshalCBOR(fields)
	if err != nil {
		t.Fatal(err)
	}
	request := intentBody(t, lineA, principal, "credential_enroll", fields)
	approved := bytes.Clone(request)
	reviews := 0
	grant, err := s.Approve(lineA, key, Scope{OpTypes: []string{"credential_enroll"}, Max: 1, Require: func(intent IntentInfo) error {
		if intent.OpType != "credential_enroll" || !bytes.Equal(intent.Fields, wantFields) {
			t.Fatal("review received different enrollment fields")
		}
		reviews++
		clear(request) // The review callback can release the caller's request buffer.
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = ldrcrypto.SignIntent(grant, intentBody(t, lineB, principal, "credential_enroll", fields))
	wantErr(t, "grant used for a different line", err, ErrScope)
	envelope, err := ldrcrypto.SignIntent(grant, request)
	if err != nil {
		t.Fatal(err)
	}
	if err := envelope.Verify(key); err != nil || !bytes.Equal(envelope.BodyBytes, approved) || reviews != 1 {
		t.Fatalf("approved envelope: verification %v, matching body %t, reviews %d", err, bytes.Equal(envelope.BodyBytes, approved), reviews)
	}
	_, err = ldrcrypto.SignIntent(grant, approved)
	wantErr(t, "exhausted grant", err, ErrScope)
}

func TestGrantSignsWhatWasApprovedAndNothingElse(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleAdmin)
	op := newOperator(t, s, lineA)
	other := newOperator(t, s, lineA)
	opB := newOperator(t, s, lineB)
	_ = opB

	g, err := s.Approve(lineA, op, Scope{
		Purposes: []string{ldrcrypto.PurposeSessionAuth},
		OpTypes:  []string{"credential_add"},
		Max:      3,
	})
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if !g.PublicKey().Equal(op) {
		t.Fatal("the grant names another key")
	}
	prin := ldrcrypto.OperatorPrincipal(op)
	fields := ldrcrypto.Map{{Key: "namespace", Value: "desk-1"}}

	// Everything in this list is refused, and no refusal uses up a signature.
	var credID [32]byte
	credID[0] = 7
	refusedBodies := map[string][]byte{
		"another line":       intentBody(t, lineB, prin, "credential_add", fields),
		"another operator":   intentBody(t, lineA, ldrcrypto.OperatorPrincipal(other), "credential_add", fields),
		"a root principal":   intentBody(t, lineA, ldrcrypto.RootPrincipal(op), "credential_add", fields),
		"a credential":       intentBody(t, lineA, ldrcrypto.CredentialPrincipal(credID), "credential_add", fields),
		"record type":        intentBody(t, lineA, prin, "credential_revoke", fields),
		"origin root":        intentBody(t, lineA, prin, "credential_add", fields, func(in *ldrrelay.WireIntentInput) { in.Origin = "root" }),
		"origin credential":  intentBody(t, lineA, prin, "credential_add", fields, func(in *ldrrelay.WireIntentInput) { in.Origin = "credential" }),
		"origin actor":       intentBody(t, lineA, prin, "credential_add", fields, func(in *ldrrelay.WireIntentInput) { in.Origin = "actor"; in.ActorID = "a"; in.BindingGen = 1 }),
		"not an intent body": []byte("not cbor at all"),
		"an empty body":      nil,
		"a cbor array":       precommit(t, ldrcrypto.PurposeSessionAuth, []byte("x")),
	}
	for name, body := range refusedBodies {
		if _, err := g.SignIntentBody(body); !errors.Is(err, ErrScope) {
			t.Fatalf("intent with %s: got %v, want ErrScope", name, err)
		}
	}
	good := intentBody(t, lineA, prin, "credential_add", fields)
	intentMsg, err := ldrcrypto.IntentSigningMessage(good)
	if err != nil {
		t.Fatal(err)
	}
	refusedRaw := map[string][]byte{
		"a purpose not granted":      precommit(t, ldrcrypto.PurposeQuery, []byte("x")),
		"the intent purpose":         intentMsg,
		"a member purpose":           precommit(t, ldrcrypto.PurposeRegister, []byte("x")),
		"a root purpose":             precommit(t, ldrcrypto.PurposeDescriptorSig, []byte("x")),
		"bytes that are not cbor":    []byte("sign this please"),
		"an intent body itself":      good,
		"an empty message":           nil,
		"a pre-commitment plus tail": append(precommit(t, ldrcrypto.PurposeSessionAuth, []byte("x")), 0),
	}
	// Arrays that are almost a pre-commitment, each naming a purpose the grant
	// allows.
	almost := map[string][]any{
		"a 32-byte digest":         {ldrcrypto.PurposeSessionAuth, uint64(1), "sha-512", uint64(1), make([]byte, 32)},
		"another digest algorithm": {ldrcrypto.PurposeSessionAuth, uint64(1), "sha-256", uint64(1), make([]byte, 64)},
		"four elements":            {ldrcrypto.PurposeSessionAuth, uint64(1), "sha-512", make([]byte, 64)},
		"six elements":             {ldrcrypto.PurposeSessionAuth, uint64(1), "sha-512", uint64(1), make([]byte, 64), uint64(0)},
		"a version that is text":   {ldrcrypto.PurposeSessionAuth, "1", "sha-512", uint64(1), make([]byte, 64)},
		"version 2 of the purpose": {ldrcrypto.PurposeSessionAuth, uint64(2), "sha-512", uint64(1), make([]byte, 64)},
		"version 0 of the purpose": {ldrcrypto.PurposeSessionAuth, uint64(0), "sha-512", uint64(1), make([]byte, 64)},
		"a length that is text":    {ldrcrypto.PurposeSessionAuth, uint64(1), "sha-512", "1", make([]byte, 64)},
		"a digest that is text":    {ldrcrypto.PurposeSessionAuth, uint64(1), "sha-512", uint64(1), "digest"},
		"a purpose that is bytes":  {[]byte(ldrcrypto.PurposeSessionAuth), uint64(1), "sha-512", uint64(1), make([]byte, 64)},
	}
	for name, arr := range almost {
		enc, err := ldrcrypto.MarshalCBOR(arr)
		if err != nil {
			t.Fatal(err)
		}
		refusedRaw[name] = enc
	}
	for name, msg := range refusedRaw {
		if _, err := g.SignRaw(msg); !errors.Is(err, ErrScope) {
			t.Fatalf("SignRaw of %s: got %v, want ErrScope", name, err)
		}
	}
	// The library's own intent signing, when it goes through SignRaw, is refused
	// the same way: there is no way around the body check.
	if _, err := ldrcrypto.SignDomain(g, ldrcrypto.PurposeIntentSignatureDigest, 1, good); !errors.Is(err, ErrScope) {
		t.Fatalf("SignDomain with the intent purpose: got %v, want ErrScope", err)
	}

	// Three signatures were granted and none is used yet.
	sig, err := g.SignIntentBody(good)
	if err != nil {
		t.Fatalf("SignIntentBody: %v", err)
	}
	if err := ldrcrypto.VerifyDomain(op, ldrcrypto.PurposeIntentSignatureDigest, 1, good, sig); err != nil {
		t.Fatalf("the intent signature does not verify: %v", err)
	}
	authBody := []byte("session auth body")
	sig, err = ldrcrypto.SignDomain(g, ldrcrypto.PurposeSessionAuth, 1, authBody)
	if err != nil {
		t.Fatalf("SignDomain(session-auth): %v", err)
	}
	if err := ldrcrypto.VerifyDomain(op, ldrcrypto.PurposeSessionAuth, 1, authBody, sig); err != nil {
		t.Fatalf("the session signature does not verify: %v", err)
	}
	if _, err := g.SignIntentBody(good); err != nil {
		t.Fatalf("third signature: %v", err)
	}
	if _, err := g.SignIntentBody(good); !errors.Is(err, ErrScope) {
		t.Fatalf("fourth signature: got %v, want ErrScope", err)
	}
	if _, err := g.SignRaw(precommit(t, ldrcrypto.PurposeSessionAuth, authBody)); !errors.Is(err, ErrScope) {
		t.Fatalf("fifth signature: got %v, want ErrScope", err)
	}
	// A grant that is used up is forgotten; the session does not collect them.
	s.mu.Lock()
	remembered := len(s.grants)
	s.mu.Unlock()
	if remembered != 0 {
		t.Fatalf("the session still remembers %d grants after the only one was used up", remembered)
	}
}

func TestApproveRefusals(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleAdmin)
	op := newOperator(t, s, lineA)
	stranger, err := ldrcrypto.GenerateEd25519Key()
	if err != nil {
		t.Fatal(err)
	}
	ok := Scope{OpTypes: []string{"credential_add"}, Max: 1}

	cases := []struct {
		name  string
		line  []byte
		key   ldrcrypto.PublicKey
		scope Scope
		want  error
	}{
		{"no count", lineA, op, Scope{OpTypes: []string{"credential_add"}}, ErrScope},
		{"a negative count", lineA, op, Scope{OpTypes: []string{"credential_add"}, Max: -1}, ErrScope},
		{"nothing allowed", lineA, op, Scope{Max: 1}, ErrScope},
		{"the intent purpose as a digest", lineA, op, Scope{Purposes: []string{ldrcrypto.PurposeIntentSignatureDigest}, Max: 1}, ErrScope},
		{"a member purpose", lineA, op, Scope{Purposes: []string{ldrcrypto.PurposeRegister}, Max: 1}, ErrScope},
		{"a root purpose", lineA, op, Scope{Purposes: []string{ldrcrypto.PurposeDescriptorSig}, Max: 1}, ErrScope},
		{"the handover purpose", lineA, op, Scope{Purposes: []string{purposeHandover}, Max: 1}, ErrScope},
		{"an unknown purpose", lineA, op, Scope{Purposes: []string{"anything"}, Max: 1}, ErrScope},
		{"an empty record type", lineA, op, Scope{OpTypes: []string{""}, Max: 1}, ErrScope},
		{"a key the vault does not hold", lineA, stranger.PublicKey(), ok, ErrNotFound},
		{"the key under another line", lineB, op, ok, ErrNotFound},
	}
	for _, c := range cases {
		if g, err := s.Approve(c.line, c.key, c.scope); !errors.Is(err, c.want) || g != nil {
			t.Fatalf("%s: got (%v, %v), want %v", c.name, g, err, c.want)
		}
	}
	for _, p := range operatorDigestPurposes {
		if _, err := s.Approve(lineA, op, Scope{Purposes: []string{p}, Max: 1}); err != nil {
			t.Fatalf("purpose %q: %v", p, err)
		}
	}
}

func TestGrantRequireHoldsAnIntentToReviewedInputs(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleAdmin)
	op := newOperator(t, s, lineA)
	prin := ldrcrypto.OperatorPrincipal(op)
	reviewed := ldrcrypto.Map{{Key: "namespace", Value: "desk-1"}, {Key: "reader", Value: true}}
	reviewedBytes, err := ldrcrypto.MarshalCBOR(reviewed)
	if err != nil {
		t.Fatal(err)
	}

	var seen []IntentInfo
	purposes := []string{ldrcrypto.PurposeQuery}
	opTypes := []string{"credential_add"}
	g, err := s.Approve(lineA, op, Scope{
		Purposes: purposes,
		OpTypes:  opTypes,
		Max:      1,
		Require: func(i IntentInfo) error {
			seen = append(seen, i)
			if !bytes.Equal(i.Fields, reviewedBytes) {
				return errors.New("not what was reviewed")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// The scope was copied: changing the caller's slices changes nothing.
	purposes[0] = ldrcrypto.PurposeSessionAuth
	opTypes[0] = "credential_revoke"
	if _, err := g.SignRaw(precommit(t, ldrcrypto.PurposeSessionAuth, []byte("x"))); !errors.Is(err, ErrScope) {
		t.Fatalf("purpose swapped into the caller's slice: got %v, want ErrScope", err)
	}

	changed := ldrcrypto.Map{{Key: "namespace", Value: "desk-2"}, {Key: "reader", Value: true}}
	if _, err := g.SignIntentBody(intentBody(t, lineA, prin, "credential_add", changed)); !errors.Is(err, ErrScope) {
		t.Fatalf("changed fields: got %v, want ErrScope", err)
	}
	if _, err := g.SignIntentBody(intentBody(t, lineA, prin, "credential_revoke", reviewed)); !errors.Is(err, ErrScope) {
		t.Fatalf("record type swapped into the caller's slice: got %v, want ErrScope", err)
	}
	if len(seen) != 1 {
		t.Fatalf("Require ran %d times; it should see only intents that passed every other check", len(seen))
	}
	// The refusal did not use up the one signature. Fields in another order in
	// the source are the same canonical bytes.
	reordered := ldrcrypto.Map{{Key: "reader", Value: true}, {Key: "namespace", Value: "desk-1"}}
	body := intentBody(t, lineA, prin, "credential_add", reordered)
	sig, err := g.SignIntentBody(body)
	if err != nil {
		t.Fatalf("reviewed intent: %v", err)
	}
	if err := ldrcrypto.VerifyDomain(op, ldrcrypto.PurposeIntentSignatureDigest, 1, body, sig); err != nil {
		t.Fatal(err)
	}
	if got := seen[len(seen)-1]; got.OpType != "credential_add" || !bytes.Equal(got.Fields, reviewedBytes) {
		t.Fatalf("Require saw %q %x", got.OpType, got.Fields)
	}
	if _, err := g.SignIntentBody(body); !errors.Is(err, ErrScope) {
		t.Fatalf("second signature: got %v, want ErrScope", err)
	}
}

func TestGrantLastSignatureIsTakenOnce(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleAdmin)
	op := newOperator(t, s, lineA)
	body := intentBody(t, lineA, ldrcrypto.OperatorPrincipal(op), "credential_add", nil)
	msg := precommit(t, ldrcrypto.PurposeQuery, []byte("q"))

	for round := 0; round < 50; round++ {
		g, err := s.Approve(lineA, op, Scope{Purposes: []string{ldrcrypto.PurposeQuery}, OpTypes: []string{"credential_add"}, Max: 2})
		if err != nil {
			t.Fatal(err)
		}
		const callers = 8
		var wg sync.WaitGroup
		errs := make([]error, callers)
		start := make(chan struct{})
		for i := 0; i < callers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				if i%2 == 0 {
					_, errs[i] = g.SignIntentBody(body)
				} else {
					_, errs[i] = g.SignRaw(msg)
				}
			}(i)
		}
		close(start)
		wg.Wait()
		made := 0
		for _, err := range errs {
			switch {
			case err == nil:
				made++
			case !errors.Is(err, ErrScope):
				t.Fatalf("unexpected error: %v", err)
			}
		}
		if made != 2 {
			t.Fatalf("round %d: %d signatures were made from a grant of 2", round, made)
		}
	}
}

func TestGrantEnds(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleAdmin)
	op := newOperator(t, s, lineA)
	scope := Scope{Purposes: []string{ldrcrypto.PurposeQuery}, OpTypes: []string{"credential_add"}, Max: 100}
	msg := precommit(t, ldrcrypto.PurposeQuery, []byte("q"))
	body := intentBody(t, lineA, ldrcrypto.OperatorPrincipal(op), "credential_add", nil)

	closed, err := s.Approve(lineA, op, scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := closed.SignRaw(msg); err != nil {
		t.Fatal(err)
	}
	closed.Close()
	closed.Close() // closing twice is harmless
	if _, err := closed.SignRaw(msg); !errors.Is(err, ErrScope) {
		t.Fatalf("after Close: got %v, want ErrScope", err)
	}
	if _, err := closed.SignIntentBody(body); !errors.Is(err, ErrScope) {
		t.Fatalf("after Close: got %v, want ErrScope", err)
	}

	// A grant for a key that is then removed stops working.
	gone, err := s.Approve(lineA, op, scope)
	if err != nil {
		t.Fatal(err)
	}
	live, err := s.Approve(lineA, op, scope)
	if err != nil {
		t.Fatal(err)
	}
	second := newOperator(t, s, lineA)
	keeps, err := s.Approve(lineA, second, scope)
	if err != nil {
		t.Fatal(err)
	}
	update(t, s, func(tx *Tx) error { return tx.RemoveOperatorKey(lineA, op) })
	if _, err := gone.SignRaw(msg); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after the key was removed: got %v, want ErrNotFound", err)
	}
	if _, err := live.SignIntentBody(body); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after the key was removed: got %v, want ErrNotFound", err)
	}
	if _, err := keeps.SignRaw(msg); err != nil {
		t.Fatalf("a grant for a key that is still there: %v", err)
	}
	keys, err := s.OperatorKeys(lineA)
	if err != nil || len(keys) != 1 || !keys[0].Equal(second) {
		t.Fatalf("OperatorKeys: %v %v", keys, err)
	}

	// Locking ends every grant.
	mustLock(t, s)
	if _, err := keeps.SignRaw(msg); !errors.Is(err, ErrLocked) {
		t.Fatalf("after Lock: got %v, want ErrLocked", err)
	}
	if _, err := s.Approve(lineA, second, scope); !errors.Is(err, ErrLocked) {
		t.Fatalf("Approve after Lock: got %v, want ErrLocked", err)
	}
	keeps.Close() // must not panic on a locked session
}

func TestOperatorKeysSurviveLockAndUnlock(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	ed := newOperator(t, s, lineA)
	var p256 ldrcrypto.PublicKey
	update(t, s, func(tx *Tx) (err error) {
		p256, err = tx.NewOperatorKey(lineB, ldrcrypto.AlgECDSAP256)
		return err
	})
	// A key from a file-based installation comes in by its secret.
	seed := bytes.Repeat([]byte{0x42}, 32)
	want, err := ldrcrypto.NewEd25519PrivateKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	var imported ldrcrypto.PublicKey
	update(t, s, func(tx *Tx) (err error) {
		imported, err = tx.ImportOperatorKey(lineA, ldrcrypto.AlgEd25519, seed)
		return err
	})
	if !imported.Equal(want.PublicKey()) {
		t.Fatal("the imported key is not the key of the seed")
	}
	err = s.Update(func(tx *Tx) error {
		_, err := tx.ImportOperatorKey(lineA, ldrcrypto.AlgEd25519, seed)
		return err
	})
	wantErr(t, "importing the same key twice", err, ErrExists)
	mustLock(t, s)

	s = mustUnlock(t, path, RoleAdmin, testPassword)
	for _, c := range []struct {
		line []byte
		key  ldrcrypto.PublicKey
	}{{lineA, ed}, {lineB, p256}, {lineA, imported}} {
		g, err := s.Approve(c.line, c.key, Scope{Purposes: []string{ldrcrypto.PurposeQuery}, Max: 1})
		if err != nil {
			t.Fatalf("Approve after unlock: %v", err)
		}
		sig, err := ldrcrypto.SignDomain(g, ldrcrypto.PurposeQuery, 1, []byte("q"))
		if err != nil {
			t.Fatal(err)
		}
		if err := ldrcrypto.VerifyDomain(c.key, ldrcrypto.PurposeQuery, 1, []byte("q"), sig); err != nil {
			t.Fatalf("%s key: %v", c.key.Alg, err)
		}
	}
	keys, err := s.OperatorKeys(lineA)
	if err != nil || len(keys) != 2 {
		t.Fatalf("OperatorKeys(lineA): %d keys, %v", len(keys), err)
	}
	if !slices.ContainsFunc(keys, func(k ldrcrypto.PublicKey) bool { return k.Equal(ed) }) {
		t.Fatal("OperatorKeys misses a key")
	}
}

// A signature that is being checked when locking begins is not made, and Lock
// waits for the check to return before it wipes anything.
func TestLockWaitsForASignatureBeingChecked(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleAdmin)
	op := newOperator(t, s, lineA)
	body := intentBody(t, lineA, ldrcrypto.OperatorPrincipal(op), "credential_add", nil)

	entered, release := make(chan struct{}), make(chan struct{})
	letGo := sync.OnceFunc(func() { close(release) })
	defer letGo()
	g, err := s.Approve(lineA, op, Scope{OpTypes: []string{"credential_add"}, Max: 1, Require: func(IntentInfo) error {
		close(entered)
		<-release
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := g.SignIntentBody(body)
		result <- err
	}()
	waitFor(t, entered, "the check of the signature to begin")

	short, cancel := context.WithTimeout(bg, 50*time.Millisecond)
	defer cancel()
	wantErr(t, "Lock while a check is running", s.Lock(short), ErrLocking)
	select {
	case <-s.Done():
	default:
		t.Fatal("Done is not closed although locking has begun")
	}
	select {
	case <-s.Locked():
		t.Fatal("Locked closed while an operation was still running")
	default:
	}
	if _, _, err := s.ReadState("x"); !errors.Is(err, ErrLocked) {
		t.Fatalf("a new operation during locking: got %v, want ErrLocked", err)
	}

	letGo()
	if err := <-result; !errors.Is(err, ErrLocked) {
		t.Fatalf("the signature that was being checked: got %v, want ErrLocked", err)
	}
	waitFor(t, s.Locked(), "locking to finish after the running operation returned")
	mustLock(t, s)
}
