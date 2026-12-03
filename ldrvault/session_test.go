package ldrvault

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/internal/sealfile"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

func TestWorkstationVaultHoldsNoOperatorOrHostKeys(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleWorkstation)
	gen := fileGen(t, path)
	attempts := map[string]func(tx *Tx) error{
		"NewOperatorKey": func(tx *Tx) error { _, err := tx.NewOperatorKey(lineA, ldrcrypto.AlgEd25519); return err },
		"ImportOperatorKey": func(tx *Tx) error {
			_, err := tx.ImportOperatorKey(lineA, ldrcrypto.AlgEd25519, bytes.Repeat([]byte{1}, 32))
			return err
		},
		"NewHostControl": func(tx *Tx) error { _, _, err := tx.NewHostControl(); return err },
	}
	for name, fn := range attempts {
		wantErr(t, name+" in a workstation vault", s.Update(fn), ErrWrongRole)
	}
	if fileGen(t, path) != gen {
		t.Fatal("a refused transaction was saved")
	}
	mustLock(t, s)

	// A file that claims the workstation role and carries an operator key or a
	// host-control key does not open, even though its seal is good.
	for _, kind := range []string{"operator", "host-control"} {
		b := newBody()
		k, err := newSigKey(ldrcrypto.AlgEd25519)
		if err != nil {
			t.Fatal(err)
		}
		if kind == "operator" {
			b.operators[operatorIndex(lineA, k.pub)] = &operatorEntry{line: lineA, key: k}
		} else {
			b.hosts[HostRef{1}] = &hostEntry{ref: HostRef{1}, key: k}
		}
		salt, nonce := bytes.Repeat([]byte{3}, saltSize), bytes.Repeat([]byte{4}, sealfile.NonceSize)
		h := header{role: RoleWorkstation, vaultID: bytes.Repeat([]byte{5}, vaultIDSize), prof: writeProfile(), salt: salt, gen: 1, nonce: nonce}
		file, err := sealVault(h, deriveMaster(testPassword, salt, h.prof), b)
		if err != nil {
			t.Fatal(err)
		}
		forged := vaultPath(t)
		if err := os.WriteFile(forged, file, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Unlock(forged, Expect{Role: RoleWorkstation}, testPassword); !errors.Is(err, ErrOpenFailed) {
			t.Fatalf("a workstation vault with a %s key: got %v, want ErrOpenFailed", kind, err)
		}
		// The same body under the admin role opens, so the refusal above is the
		// role and not a mistake in how this test built the file.
		h.role = RoleAdmin
		file, err = sealVault(h, deriveMaster(testPassword, salt, h.prof), b)
		if err != nil {
			t.Fatal(err)
		}
		asAdmin := vaultPath(t)
		if err := os.WriteFile(asAdmin, file, 0o600); err != nil {
			t.Fatal(err)
		}
		mustLock(t, mustUnlock(t, asAdmin, RoleAdmin, testPassword))
	}
}

// A body that breaks the vault's own rules does not open, even under a good
// seal: an epoch key must belong to a credential in the same vault.
func TestEpochKeyWithoutItsCredentialDoesNotOpen(t *testing.T) {
	build := func(withCredential bool) string {
		t.Helper()
		b := newBody()
		sig, err := newSigKey(ldrcrypto.AlgEd25519)
		if err != nil {
			t.Fatal(err)
		}
		c, err := newCredEntry(lineA, sig, bytes.Repeat([]byte{7}, 32))
		if err != nil {
			t.Fatal(err)
		}
		if withCredential {
			b.creds[credIndex(lineA, c.credID)] = c
		}
		b.epochs[epochIndex(lineA, c.credID, 1, 1)] = &epochEntry{line: lineA, credID: c.credID, gen: 1, epoch: 1, key: bytes.Repeat([]byte{9}, ldrcrypto.EpochKeySize)}
		salt, nonce := bytes.Repeat([]byte{3}, saltSize), bytes.Repeat([]byte{4}, sealfile.NonceSize)
		h := header{role: RoleWorkstation, vaultID: bytes.Repeat([]byte{5}, vaultIDSize), prof: writeProfile(), salt: salt, gen: 1, nonce: nonce}
		file, err := sealVault(h, deriveMaster(testPassword, salt, h.prof), b)
		if err != nil {
			t.Fatal(err)
		}
		path := vaultPath(t)
		if err := os.WriteFile(path, file, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	if _, err := Unlock(build(false), Expect{Role: RoleWorkstation}, testPassword); !errors.Is(err, ErrOpenFailed) {
		t.Fatalf("an epoch key without its credential: got %v, want ErrOpenFailed", err)
	}
	mustLock(t, mustUnlock(t, build(true), RoleWorkstation, testPassword))
}

// A header that breaks a rule of the format does not open, even when the seal
// under it is good.
func TestHeaderRulesAreEnforced(t *testing.T) {
	build := func(change func(*header)) string {
		t.Helper()
		salt, nonce := bytes.Repeat([]byte{3}, saltSize), bytes.Repeat([]byte{4}, sealfile.NonceSize)
		h := header{role: RoleAdmin, vaultID: bytes.Repeat([]byte{5}, vaultIDSize), prof: writeProfile(), salt: salt, gen: 1, nonce: nonce}
		change(&h)
		file, err := sealVault(h, deriveMaster(testPassword, salt, h.prof), newBody())
		if err != nil {
			t.Fatal(err)
		}
		path := vaultPath(t)
		if err := os.WriteFile(path, file, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	mustLock(t, mustUnlock(t, build(func(*header) {}), RoleAdmin, testPassword))
	for name, c := range map[string]struct {
		change func(*header)
		want   error
	}{
		"generation zero": {func(h *header) { h.gen = 0 }, sealfile.ErrFormat},
		"an unknown role": {func(h *header) { h.role = "root" }, sealfile.ErrFormat},
		"a short salt":    {func(h *header) { h.salt = h.salt[:saltSize-1] }, sealfile.ErrFormat},
		"a long vault ID": {func(h *header) { h.vaultID = append(h.vaultID, 0) }, sealfile.ErrFormat},
	} {
		if _, err := Unlock(build(c.change), Expect{Role: RoleAdmin}, testPassword); !errors.Is(err, c.want) {
			t.Errorf("a header with %s: got %v, want %v", name, err, c.want)
		}
	}
}

// One key per generation and per vault, so no key seals more than the retries
// of one save.
func TestBodyKeyIsPerGenerationAndPerVault(t *testing.T) {
	master := bytes.Repeat([]byte{1}, masterSize)
	idA, idB := bytes.Repeat([]byte{2}, vaultIDSize), bytes.Repeat([]byte{3}, vaultIDSize)
	key := func(master, id []byte, gen uint64) string {
		t.Helper()
		k, err := bodyKey(master, id, gen)
		if err != nil || len(k) != sealfile.KeySize {
			t.Fatalf("bodyKey: %d bytes, %v", len(k), err)
		}
		return string(k)
	}
	base := key(master, idA, 7)
	if base != key(master, idA, 7) {
		t.Fatal("the same inputs gave two keys")
	}
	for name, other := range map[string]string{
		"the next generation": key(master, idA, 8),
		"another vault":       key(master, idB, 7),
		"another master":      key(bytes.Repeat([]byte{9}, masterSize), idA, 7),
	} {
		if other == base {
			t.Errorf("%s has the same body key", name)
		}
	}
}

func TestBadKeyArguments(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleAdmin)
	short, long := make([]byte, 15), make([]byte, 65)
	for name, fn := range map[string]func(tx *Tx) error{
		"operator key for a short line": func(tx *Tx) error { _, err := tx.NewOperatorKey(short, ""); return err },
		"operator key for a long line":  func(tx *Tx) error { _, err := tx.NewOperatorKey(long, ""); return err },
		"credential for a short line":   func(tx *Tx) error { _, err := tx.NewCredential(short, ""); return err },
		"credential for no line":        func(tx *Tx) error { _, err := tx.NewCredential(nil, ""); return err },
	} {
		wantErr(t, name, s.Update(fn), ErrInvalid)
	}
	for name, fn := range map[string]func(tx *Tx) error{
		"operator key":       func(tx *Tx) error { _, err := tx.NewOperatorKey(lineA, "rsa"); return err },
		"credential":         func(tx *Tx) error { _, err := tx.NewCredential(lineA, ldrcrypto.AlgX25519); return err },
		"imported key":       func(tx *Tx) error { _, err := tx.ImportOperatorKey(lineA, "dsa", make([]byte, 32)); return err },
		"x25519 as operator": func(tx *Tx) error { _, err := tx.NewOperatorKey(lineA, ldrcrypto.AlgX25519); return err },
	} {
		wantErr(t, name+" with an unknown algorithm", s.Update(fn), ldrcrypto.ErrUnsupportedAlgorithm)
	}
	err := s.Update(func(tx *Tx) error {
		_, err := tx.ImportOperatorKey(lineA, ldrcrypto.AlgEd25519, make([]byte, 31))
		return err
	})
	wantErr(t, "a seed of the wrong length", err, ldrcrypto.ErrInvalidKey)
	wantErr(t, "removing an operator key that is not there",
		s.Update(func(tx *Tx) error {
			return tx.RemoveOperatorKey(lineA, ldrcrypto.PublicKey{Alg: ldrcrypto.AlgEd25519, Bytes: make([]byte, 32)})
		}), ErrNotFound)
	wantErr(t, "removing a credential that is not there",
		s.Update(func(tx *Tx) error { return tx.RemoveCredential(CredRef{Line: lineA}) }), ErrNotFound)
	if _, err := s.Credential(CredRef{Line: lineA}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Credential that is not there: got %v", err)
	}
	if _, err := s.HostControl(HostRef{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("HostControl that is not there: got %v", err)
	}
}

func TestTransactionEndsWithItsCallback(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	c := newCred(t, s, lineA)

	// A callback that returns an error changes nothing, in memory or on disk.
	gen := fileGen(t, path)
	boom := errors.New("stop")
	var made CredentialInfo
	err := s.Update(func(tx *Tx) error {
		if _, err := tx.NewOperatorKey(lineA, ""); err != nil {
			return err
		}
		if _, _, err := tx.NewHostControl(); err != nil {
			return err
		}
		var err error
		if made, err = tx.NewCredential(lineB, ""); err != nil {
			return err
		}
		// Inside the transaction the new credential is there.
		if _, err := tx.Credential(made.Ref); err != nil {
			return err
		}
		if err := tx.PutState("card", []byte("issued")); err != nil {
			return err
		}
		if v, ok, err := tx.State("card"); err != nil || !ok || string(v) != "issued" {
			t.Errorf("the transaction does not see its own write: %q %v %v", v, ok, err)
		}
		return boom
	})
	wantErr(t, "a failing callback", err, boom)
	if keys, _ := s.OperatorKeys(lineA); len(keys) != 0 {
		t.Fatal("an operator key of a failed transaction is in the vault")
	}
	if _, err := s.Credential(made.Ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a credential of a failed transaction: got %v, want ErrNotFound", err)
	}
	if got := readState(t, s, "card"); got != "" {
		t.Fatalf("state of a failed transaction: %q", got)
	}
	if fileGen(t, path) != gen {
		t.Fatal("a failed transaction was saved")
	}

	// After the callback every method of the transaction refuses.
	var tx *Tx
	update(t, s, func(x *Tx) error { tx = x; return x.PutState("kept", []byte("1")) })
	ref := EpochRef{Line: lineA, Generation: 1, Epoch: 1}
	ended := map[string]func() error{
		"NewOperatorKey": func() error { _, err := tx.NewOperatorKey(lineA, ""); return err },
		"ImportOperatorKey": func() error {
			_, err := tx.ImportOperatorKey(lineA, ldrcrypto.AlgEd25519, make([]byte, 32))
			return err
		},
		"RemoveOperatorKey": func() error { return tx.RemoveOperatorKey(lineA, ldrcrypto.PublicKey{}) },
		"NewHostControl":    func() error { _, _, err := tx.NewHostControl(); return err },
		"RemoveHostControl": func() error { return tx.RemoveHostControl(HostRef{}) },
		"NewCredential":     func() error { _, err := tx.NewCredential(lineA, ""); return err },
		"RemoveCredential":  func() error { return tx.RemoveCredential(c.Info().Ref) },
		"Credential":        func() error { _, err := tx.Credential(c.Info().Ref); return err },
		"PutState":          func() error { return tx.PutState("kept", []byte("2")) },
		"State":             func() error { _, _, err := tx.State("kept"); return err },
		"DeleteState":       func() error { return tx.DeleteState("kept") },
		"AcceptEpochKey":    func() error { return c.AcceptEpochKey(tx, ref, nil, wrapContext(lineA, 1, 1, c.Info())) },
	}
	for name, fn := range ended {
		if err := fn(); !errors.Is(err, ErrTxDone) {
			t.Fatalf("%s after the callback: got %v, want ErrTxDone", name, err)
		}
	}
	var none *Tx
	if err := none.PutState("x", nil); !errors.Is(err, ErrTxDone) {
		t.Fatalf("a nil transaction: got %v, want ErrTxDone", err)
	}
	if got := readState(t, s, "kept"); got != "1" {
		t.Fatalf("an ended transaction changed the vault: %q", got)
	}
	if _, err := s.Credential(c.Info().Ref); err != nil {
		t.Fatalf("an ended transaction removed a credential: %v", err)
	}

	// One transaction used from several goroutines stays consistent.
	update(t, s, func(tx *Tx) error {
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				name := "n" + string(rune('a'+i))
				if err := tx.PutState(name, []byte{byte(i)}); err != nil {
					t.Errorf("PutState: %v", err)
				}
				if _, _, err := tx.State(name); err != nil {
					t.Errorf("State: %v", err)
				}
			}(i)
		}
		wg.Wait()
		return nil
	})
	for i := 0; i < 8; i++ {
		if v, ok, err := s.ReadState("n" + string(rune('a'+i))); err != nil || !ok || !bytes.Equal(v, []byte{byte(i)}) {
			t.Fatalf("state written from goroutine %d: %x %v %v", i, v, ok, err)
		}
	}
}

func TestStateIsCopiedAndKeptApartFromKeys(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	op := newOperator(t, s, lineA)

	in := []byte("value")
	var seen []byte
	update(t, s, func(tx *Tx) error {
		if err := tx.PutState("card/1", in); err != nil {
			return err
		}
		in[0] = 'X' // the caller changes its slice after handing it over
		v, _, err := tx.State("card/1")
		if err != nil {
			return err
		}
		seen = bytes.Clone(v)
		v[0] = 'Z' // and changes what the transaction handed back
		again, _, err := tx.State("card/1")
		if string(again) != "value" {
			t.Errorf("the transaction handed out its own slice: %q", again)
		}
		return err
	})
	if string(seen) != "value" {
		t.Fatalf("the transaction kept the caller's slice: %q", seen)
	}
	out, ok, err := s.ReadState("card/1")
	if err != nil || !ok || string(out) != "value" {
		t.Fatalf("ReadState: %q %v %v", out, ok, err)
	}
	out[0] = 'Y' // and changes what it was handed back
	if got := readState(t, s, "card/1"); got != "value" {
		t.Fatalf("ReadState handed out the vault's own slice: %q", got)
	}
	if _, ok, err := s.ReadState("absent"); ok || err != nil {
		t.Fatalf("an absent entry: %v %v", ok, err)
	}

	bad := map[string]string{
		"empty":         "",
		"a space":       "card 1",
		"a newline":     "card\n1",
		"not ASCII":     "kärtchen",
		"a zero byte":   "card\x001",
		"too long":      strings.Repeat("n", maxStateName+1),
		"a delete byte": "card\x7f",
	}
	for what, name := range bad {
		wantErr(t, "a state name with "+what, s.Update(func(tx *Tx) error { return tx.PutState(name, nil) }), ErrInvalid)
	}
	wantErr(t, "a state value over the limit",
		s.Update(func(tx *Tx) error { return tx.PutState("big", make([]byte, maxStateData+1)) }), ErrInvalid)
	update(t, s, func(tx *Tx) error { return tx.PutState(strings.Repeat("n", maxStateName), make([]byte, maxStateData)) })

	// No state name reaches a key: deleting or overwriting every name a key
	// could be stored under leaves the key in place.
	update(t, s, func(tx *Tx) error {
		for _, name := range []string{operatorIndex(lineA, op), "operator", "keys", "card/1"} {
			if err := tx.PutState(name, []byte("overwritten")); err != nil {
				return err
			}
			if err := tx.DeleteState(name); err != nil {
				return err
			}
		}
		return tx.DeleteState("never-there")
	})
	if keys, err := s.OperatorKeys(lineA); err != nil || len(keys) != 1 || !keys[0].Equal(op) {
		t.Fatalf("the operator key after state changes: %v %v", keys, err)
	}
	if _, ok, _ := s.ReadState("card/1"); ok {
		t.Fatal("a deleted entry is still there")
	}
	mustLock(t, s)
	s = mustUnlock(t, path, RoleAdmin, testPassword)
	if v, ok, _ := s.ReadState(strings.Repeat("n", maxStateName)); !ok || len(v) != maxStateData {
		t.Fatalf("the largest allowed entry after unlock: %d bytes, %v", len(v), ok)
	}
}

// Every handle obtained before locking refuses afterwards, and what the
// session held in memory has been overwritten.
func TestEveryHandleRefusesOnceLocked(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	op := newOperator(t, s, lineA)
	hostRef, hc := newHost(t, s)
	c := newCred(t, s, lineA)
	ref := EpochRef{Line: lineA, Generation: 1, Epoch: 1}
	ctx := wrapContext(lineA, 1, 1, c.Info())
	wraps, err := c.WrapFreshEpoch([]ldrcrypto.EpochWrapContext{ctx})
	if err != nil {
		t.Fatal(err)
	}
	if err := accept(s, c, ref, wraps[0], ctx); err != nil {
		t.Fatal(err)
	}
	putState(t, s, "card", "issued")
	ek, err := c.Epoch(ref)
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.Approve(lineA, op, Scope{Purposes: []string{ldrcrypto.PurposeQuery}, OpTypes: []string{"credential_add"}, Max: 10})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := hc.TLSCertificate()
	if err != nil {
		t.Fatal(err)
	}
	signer := c.Signer()
	req := joinRequest(t, c, 0x22)
	opKey, _ := ldrcrypto.GenerateEd25519Key()
	ch, _, err := ldrcrypto.CreateJoinChallenge(opKey.PublicKey(), req)
	if err != nil {
		t.Fatal(err)
	}
	enc, ct, err := ldrcrypto.HPKESealBase(c.Info().EncryptionKey, []byte(LabelBlueCard), nil, []byte("card"))
	if err != nil {
		t.Fatal(err)
	}
	msg := precommit(t, ldrcrypto.PurposeQuery, []byte("q"))
	body := intentBody(t, lineA, ldrcrypto.OperatorPrincipal(op), "credential_add", nil)
	tlsMsg := verifyMessage(tlsClientVerifyContext, 0, make([]byte, 32))

	// What the session holds in memory, to look at after the lock.
	held := s.cur
	master := s.master
	var secrets [][]byte
	for _, e := range held.operators {
		secrets = append(secrets, e.key.secret, e.key.ed)
	}
	for _, e := range held.hosts {
		secrets = append(secrets, e.key.secret, e.key.ed)
	}
	for _, e := range held.creds {
		secrets = append(secrets, e.sig.secret, e.sig.ed, e.enc)
	}
	for _, e := range held.epochs {
		secrets = append(secrets, e.key)
	}
	for _, v := range held.state {
		secrets = append(secrets, v)
	}
	secrets = append(secrets, master)
	if len(secrets) != 10 {
		t.Fatalf("expected 10 secret slices to watch, found %d", len(secrets))
	}
	for _, b := range secrets {
		if len(b) == 0 || bytes.Equal(b, make([]byte, len(b))) {
			t.Fatal("a secret is empty before the lock; the check below would prove nothing")
		}
	}

	mustLock(t, s)
	for i, b := range secrets {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatalf("secret %d was not overwritten by Lock", i)
		}
	}
	if s.cur != nil || s.master != nil || s.lock != nil || s.retired != nil {
		t.Fatal("the locked session still refers to its contents")
	}
	select {
	case <-s.Done():
	default:
		t.Fatal("Done is open after Lock")
	}
	select {
	case <-s.Locked():
	default:
		t.Fatal("Locked is open after Lock")
	}

	refused := map[string]func() error{
		"Grant.SignRaw":              func() error { _, err := g.SignRaw(msg); return err },
		"Grant.SignIntentBody":       func() error { _, err := g.SignIntentBody(body); return err },
		"HostControl.TLSCertificate": func() error { _, err := hc.TLSCertificate(); return err },
		"the TLS signer": func() error {
			_, err := cert.PrivateKey.(crypto.Signer).Sign(rand.Reader, tlsMsg, crypto.Hash(0))
			return err
		},
		"Credential.Signer":               func() error { _, err := signer.SignRaw(msg); return err },
		"Credential.RespondJoinChallenge": func() error { _, err := c.RespondJoinChallenge(opKey.PublicKey(), req, ch); return err },
		"Credential.WrapFreshEpoch":       func() error { _, err := c.WrapFreshEpoch([]ldrcrypto.EpochWrapContext{ctx}); return err },
		"Credential.Epochs":               func() error { _, err := c.Epochs(); return err },
		"Credential.Epoch":                func() error { _, err := c.Epoch(ref); return err },
		"Credential.OpenSealedToMe":       func() error { _, err := c.OpenSealedToMe([]byte(LabelBlueCard), nil, append(enc, ct...)); return err },
		"EpochKey.Seal":                   func() error { _, err := ek.Seal([]byte("ctx"), []byte("p")); return err },
		"EpochKey.Open":                   func() error { _, err := ek.Open([]byte("ctx"), []byte("p")); return err },
		"Session.Update":                  func() error { return s.Update(func(*Tx) error { t.Error("the callback ran"); return nil }) },
		"Session.ReadState":               func() error { _, _, err := s.ReadState("card"); return err },
		"Session.Approve":                 func() error { _, err := s.Approve(lineA, op, Scope{OpTypes: []string{"x"}, Max: 1}); return err },
		"Session.OperatorKeys":            func() error { _, err := s.OperatorKeys(lineA); return err },
		"Session.Credential":              func() error { _, err := s.Credential(c.Info().Ref); return err },
		"Session.Credentials":             func() error { _, err := s.Credentials(lineA); return err },
		"Session.HostControl":             func() error { _, err := s.HostControl(hostRef); return err },
		"Session.ChangePassword":          func() error { return s.ChangePassword(testPassword, otherPassword) },
	}
	for name, fn := range refused {
		if err := fn(); !errors.Is(err, ErrLocked) {
			t.Fatalf("%s after Lock: got %v, want ErrLocked", name, err)
		}
	}
	// Locking again is harmless and says the same thing.
	mustLock(t, s)
	// And the vault is free for the next opener, with everything in it.
	s2 := mustUnlock(t, path, RoleAdmin, testPassword)
	if got := readState(t, s2, "card"); got != "issued" {
		t.Fatalf("state after unlock: %q", got)
	}
	c2, err := s2.Credential(c.Info().Ref)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(mustEpochs(t, c2)); n != 1 {
		t.Fatalf("epoch keys after unlock: %d", n)
	}
}

// A save publishes a new copy of the contents. The copy it replaces is
// overwritten as soon as nothing is using it, not only at Lock.
func TestReplacedContentsAreOverwritten(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleAdmin)
	newOperator(t, s, lineA)
	putState(t, s, "k", "first")
	old := s.cur
	var secrets [][]byte
	for _, e := range old.operators {
		secrets = append(secrets, e.key.secret, e.key.ed)
	}
	secrets = append(secrets, old.state["k"])
	if len(secrets) != 3 {
		t.Fatalf("expected 3 secret slices to watch, found %d", len(secrets))
	}
	putState(t, s, "k", "second")
	if s.cur == old {
		t.Fatal("the save changed the published contents in place")
	}
	for i, b := range secrets {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatalf("secret %d of the replaced contents was not overwritten", i)
		}
	}
	// The contents of a transaction that failed are overwritten too.
	var cand *body
	boom := errors.New("stop")
	err := s.Update(func(tx *Tx) error {
		if err := tx.PutState("k", []byte("third")); err != nil {
			return err
		}
		cand = tx.cand
		return boom
	})
	wantErr(t, "a failing callback", err, boom)
	if v := cand.state["k"]; !bytes.Equal(v, make([]byte, len(v))) {
		t.Fatal("the contents of a failed transaction were not overwritten")
	}
	if got := readState(t, s, "k"); got != "second" {
		t.Fatalf("the vault holds %q", got)
	}
}

// A save that is running when Lock is called finishes, the lock file stays
// held until it has, and nothing says "locked" early.
func TestLockWaitsForASaveInFlight(t *testing.T) {
	path := vaultPath(t)
	fs := defaultFS()
	s, err := createWith(fs, path, RoleAdmin, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Lock(bg) })
	putState(t, s, "k", "old")

	entered, release := make(chan struct{}), make(chan struct{})
	letGo := sync.OnceFunc(func() { close(release) })
	defer letGo()
	realSync := fs.syncDir
	var once sync.Once
	fs.syncDir = func(dir string) error {
		once.Do(func() {
			close(entered)
			<-release
		})
		return realSync(dir)
	}
	saved := make(chan error, 1)
	go func() { saved <- s.Update(func(tx *Tx) error { return tx.PutState("k", []byte("new")) }) }()
	waitFor(t, entered, "the save to reach its directory sync")

	short, cancel := context.WithTimeout(bg, 50*time.Millisecond)
	defer cancel()
	wantErr(t, "Lock while a save is running", s.Lock(short), ErrLocking)
	select {
	case <-s.Done():
	default:
		t.Fatal("Done is not closed although locking has begun")
	}
	select {
	case <-s.Locked():
		t.Fatal("Locked closed while a save was still running")
	default:
	}
	if _, _, err := s.ReadState("k"); !errors.Is(err, ErrLocked) {
		t.Fatalf("a new operation during locking: got %v, want ErrLocked", err)
	}
	wantErr(t, "a new transaction during locking", s.Update(func(*Tx) error { return nil }), ErrLocked)
	// The session still owns the file: nobody else can open it yet.
	if _, err := Unlock(path, Expect{Role: RoleAdmin}, testPassword); !errors.Is(err, ErrInUse) {
		t.Fatalf("a second opener during locking: got %v, want ErrInUse", err)
	}
	// A second Lock call waits the same way.
	short2, cancel2 := context.WithTimeout(bg, 20*time.Millisecond)
	defer cancel2()
	wantErr(t, "a second Lock while a save is running", s.Lock(short2), ErrLocking)

	letGo()
	if err := <-saved; err != nil {
		t.Fatalf("the save that was running when Lock was called: %v", err)
	}
	waitFor(t, s.Locked(), "locking to finish after the save returned")
	mustLock(t, s)

	s2 := mustUnlock(t, path, RoleAdmin, testPassword)
	if got := readState(t, s2, "k"); got != "new" {
		t.Fatalf("after unlock the vault holds %q, want the generation whose save was running", got)
	}
}

// After a save whose outcome is unknown the session refuses everything except
// Lock, and what a caller reads after unlocking is what is on disk.
func TestUncertainSessionRefusesEverythingButLock(t *testing.T) {
	path := vaultPath(t)
	fs := defaultFS()
	s, err := createWith(fs, path, RoleAdmin, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Lock(bg) })
	op := newOperator(t, s, lineA)
	c := newCred(t, s, lineA)
	g, err := s.Approve(lineA, op, Scope{Purposes: []string{ldrcrypto.PurposeQuery}, Max: 5})
	if err != nil {
		t.Fatal(err)
	}
	signer := c.Signer()
	msg := precommit(t, ldrcrypto.PurposeQuery, []byte("q"))

	boom := errors.New("disk error")
	realSync := fs.syncDir
	fs.syncDir = func(string) error { return boom }
	wantErr(t, "a save that fails at the directory sync", s.Update(func(tx *Tx) error { return tx.PutState("k", []byte("v")) }), ErrUncertain)
	fs.syncDir = realSync

	for name, fn := range map[string]func() error{
		"Update":            func() error { return s.Update(func(*Tx) error { return nil }) },
		"ReadState":         func() error { _, _, err := s.ReadState("k"); return err },
		"Approve":           func() error { _, err := s.Approve(lineA, op, Scope{OpTypes: []string{"x"}, Max: 1}); return err },
		"a grant":           func() error { _, err := g.SignRaw(msg); return err },
		"a credential":      func() error { _, err := signer.SignRaw(msg); return err },
		"Credential lookup": func() error { _, err := s.Credential(c.Info().Ref); return err },
		"ChangePassword":    func() error { return s.ChangePassword(testPassword, otherPassword) },
	} {
		if err := fn(); !errors.Is(err, ErrUncertain) {
			t.Fatalf("%s after an uncertain save: got %v, want ErrUncertain", name, err)
		}
	}
	mustLock(t, s)
	if _, err := g.SignRaw(msg); !errors.Is(err, ErrLocked) {
		t.Fatalf("a grant after the uncertain session locked: got %v, want ErrLocked", err)
	}
	s2 := mustUnlock(t, path, RoleAdmin, testPassword)
	if got := readState(t, s2, "k"); got != "v" {
		t.Fatalf("after unlock: %q (in this test the rename had happened, so the new generation is on disk)", got)
	}
}

func TestPasswordChangeKeepsKeysAndRefusesTheWrongOldPassword(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	op := newOperator(t, s, lineA)
	c := newCred(t, s, lineA)
	g, err := s.Approve(lineA, op, Scope{Purposes: []string{ldrcrypto.PurposeQuery}, Max: 5})
	if err != nil {
		t.Fatal(err)
	}
	gen := fileGen(t, path)
	wantErr(t, "a wrong old password", s.ChangePassword(otherPassword, []byte("a third long password")), ErrOpenFailed)
	wantErr(t, "a new password that is too short", s.ChangePassword(testPassword, []byte("short")), ErrPasswordTooShort)
	if fileGen(t, path) != gen {
		t.Fatal("a refused password change was saved")
	}
	if err := s.ChangePassword(testPassword, otherPassword); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	// Handles made before the change keep working: the keys did not change.
	sig, err := ldrcrypto.SignDomain(g, ldrcrypto.PurposeQuery, 1, []byte("q"))
	if err != nil {
		t.Fatalf("a grant across a password change: %v", err)
	}
	if err := ldrcrypto.VerifyDomain(op, ldrcrypto.PurposeQuery, 1, []byte("q"), sig); err != nil {
		t.Fatal(err)
	}
	// And the session saves under the new password from then on.
	putState(t, s, "k", "after")
	mustLock(t, s)
	if _, err := Unlock(path, Expect{Role: RoleAdmin}, testPassword); !errors.Is(err, ErrOpenFailed) {
		t.Fatalf("the old password after the change: got %v, want ErrOpenFailed", err)
	}
	s = mustUnlock(t, path, RoleAdmin, otherPassword)
	if got := readState(t, s, "k"); got != "after" {
		t.Fatalf("state after the change: %q", got)
	}
	if _, err := s.Credential(c.Info().Ref); err != nil {
		t.Fatalf("the credential after the change: %v", err)
	}
}
