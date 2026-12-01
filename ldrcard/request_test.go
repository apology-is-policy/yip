package ldrcard

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
	"github.com/apology-is-policy/yip/ldrvault"
)

func digest(tag byte) [32]byte {
	var d [32]byte
	for i := range d {
		d[i] = tag
	}
	return d
}

// plainRequest stands in for a signed join request as it is sent today: a
// CBOR map of about n bytes.
func plainRequest(t *testing.T, n int) []byte {
	t.Helper()
	raw, err := ldrcrypto.MarshalCBORWithLimits(ldrcrypto.Map{
		{Key: "body", Value: make([]byte, n)},
		{Key: "schema", Value: "ldr.join-request-file.v1"},
	}, ldrcrypto.Limits{MaxBytes: 1 << 20, MaxDepth: 4, MaxItems: 16})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestEvidenceLinksOneRequestToOneCard(t *testing.T) {
	f := newBlueFixture(t)
	card := f.card.Issued()
	source := f.machine.recipient()
	d := digest(0xd1)
	ev, err := SignEvidence(f.machine.sig, card, d)
	if err != nil {
		t.Fatalf("SignEvidence: %v", err)
	}
	if ev.CardID != card.CardID || !bytes.Equal(ev.SourceLineID, card.SourceLineID) || ev.SourceCredID != card.SourceCredID {
		t.Fatalf("evidence = %+v", ev)
	}
	if err := VerifyEvidence(ev, card, d, source); err != nil {
		t.Fatalf("VerifyEvidence: %v", err)
	}

	// The same evidence presented for something else. In each case the
	// operator's record or the request differs and the evidence does not.
	otherMachine := newMachine(t, f.machine.line)
	replays := map[string]func(expect *IssuedBlue, d *[32]byte, src *Recipient){
		"another request":     func(_ *IssuedBlue, d *[32]byte, _ *Recipient) { *d = digest(0xd2) },
		"another card":        func(e *IssuedBlue, _ *[32]byte, _ *Recipient) { e.CardID = newID(t) },
		"another source line": func(e *IssuedBlue, _ *[32]byte, _ *Recipient) { e.SourceLineID = lineID(0x44) },
		"another target line": func(e *IssuedBlue, _ *[32]byte, _ *Recipient) { e.TargetLineID = lineID(0x44) },
		"another source machine": func(e *IssuedBlue, _ *[32]byte, src *Recipient) {
			e.SourceCredID = otherMachine.cred
			*src = otherMachine.recipient()
		},
		// The record names this credential, and the caller hands in another
		// machine's keys as if they were its keys.
		"keys that are not the credential's": func(_ *IssuedBlue, _ *[32]byte, src *Recipient) { *src = otherMachine.recipient() },
		"the signing key alone exchanged":    func(_ *IssuedBlue, _ *[32]byte, src *Recipient) { src.SigningKey = otherMachine.sig.PublicKey() },
		// The right signing key, so the signature verifies, beside an encryption
		// key that is not this credential's.
		"the encryption key alone exchanged": func(_ *IssuedBlue, _ *[32]byte, src *Recipient) { src.EncryptionKey = otherMachine.enc.PublicKey() },
	}
	for name, change := range replays {
		expect, dd, src := card.clone(), d, source.clone()
		change(&expect, &dd, &src)
		wantErr(t, "evidence replayed for "+name, VerifyEvidence(ev, expect, dd, src), ErrEvidence)
	}

	// The evidence itself altered. Its fields are compared with the record;
	// they are not what the signature is checked over.
	alterations := map[string]func(e *Evidence){
		"its card ID":           func(e *Evidence) { e.CardID[0] ^= 1 },
		"its source line":       func(e *Evidence) { e.SourceLineID = lineID(0x44) },
		"its source credential": func(e *Evidence) { e.SourceCredID[0] ^= 1 },
		"its signature":         func(e *Evidence) { e.Sig[0] ^= 1 },
		"no signature":          func(e *Evidence) { e.Sig = nil },
		"a signature too long":  func(e *Evidence) { e.Sig = make([]byte, maxSig+1) },
	}
	for name, change := range alterations {
		bad := ev.clone()
		change(&bad)
		wantErr(t, "evidence with "+name+" changed", VerifyEvidence(bad, card, d, source), ErrEvidence)
	}

	// Evidence signed by another key that claims this card.
	forged, err := SignEvidence(otherMachine.sig, card, d)
	if err != nil {
		t.Fatal(err)
	}
	wantErr(t, "evidence signed by another machine", VerifyEvidence(forged, card, d, source), ErrEvidence)

	// A signature of the issuing purpose is not evidence.
	body, err := evidenceBody(card, d)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ldrcrypto.SignDomain(f.machine.sig, PurposeBlueIssue, 1, body)
	if err != nil {
		t.Fatal(err)
	}
	wrongPurpose := ev.clone()
	wrongPurpose.Sig = sig
	wantErr(t, "a signature made for another purpose", VerifyEvidence(wrongPurpose, card, d, source), ErrEvidence)
}

func TestEvidenceRefusesIncompleteInputs(t *testing.T) {
	f := newBlueFixture(t)
	card := f.card.Issued()
	d := digest(0xd1)
	ev, err := SignEvidence(f.machine.sig, card, d)
	if err != nil {
		t.Fatal(err)
	}
	incomplete := map[string]func(c *IssuedBlue, d *[32]byte){
		"no card ID":                         func(c *IssuedBlue, _ *[32]byte) { c.CardID = CardID{} },
		"no source credential":               func(c *IssuedBlue, _ *[32]byte) { c.SourceCredID = [32]byte{} },
		"no source line":                     func(c *IssuedBlue, _ *[32]byte) { c.SourceLineID = nil },
		"a target line ID that is too short": func(c *IssuedBlue, _ *[32]byte) { c.TargetLineID = []byte("short") },
		"no request digest":                  func(_ *IssuedBlue, d *[32]byte) { *d = [32]byte{} },
	}
	for name, change := range incomplete {
		c, dd := card.clone(), d
		change(&c, &dd)
		_, err := SignEvidence(f.machine.sig, c, dd)
		wantErr(t, "sign with "+name, err, ErrInvalid)
		wantErr(t, "verify with "+name, VerifyEvidence(ev, c, dd, f.machine.recipient()), ErrInvalid)
	}
	_, err = SignEvidence(nil, card, d)
	wantErr(t, "no signer", err, ErrInvalid)
	wantErr(t, "no source keys", VerifyEvidence(ev, card, d, Recipient{}), ErrInvalid)
	wantErr(t, "an empty record", VerifyEvidence(ev, IssuedBlue{}, d, f.machine.recipient()), ErrInvalid)
	wantErr(t, "empty evidence", VerifyEvidence(Evidence{}, card, d, f.machine.recipient()), ErrEvidence)

	other, _ := ldrcrypto.GenerateEd25519Key()
	_, err = SignEvidence(lyingSigner{says: f.machine.sig.PublicKey(), signs: other}, card, d)
	wantErr(t, "a signer that signs with another key than it names", err, ErrEvidence)
	refused := errors.New("the vault is locked")
	_, err = SignEvidence(refusingSigner{f.machine.sig.PublicKey(), refused}, card, d)
	wantErr(t, "a signer that refuses", err, refused)
}

func TestRequestContainerRoundTrip(t *testing.T) {
	f := newBlueFixture(t)
	ev, err := SignEvidence(f.machine.sig, f.card.Issued(), digest(0xd1))
	if err != nil {
		t.Fatal(err)
	}
	req := plainRequest(t, 700)
	raw, err := EncodeRequest(req, ev)
	if err != nil {
		t.Fatalf("EncodeRequest: %v", err)
	}
	if !bytes.HasPrefix(raw, []byte("YIPREQ2\x00")) {
		t.Fatalf("the container begins %q", raw[:8])
	}
	kind, gotReq, gotEv, err := DecodeRequest(raw)
	if err != nil {
		t.Fatalf("DecodeRequest: %v", err)
	}
	if kind != KindBlue || !bytes.Equal(gotReq, req) || gotEv == nil || !reflect.DeepEqual(*gotEv, ev) {
		t.Fatalf("decoded kind %q, evidence %+v", kind, gotEv)
	}
	// The decoded evidence still verifies.
	if err := VerifyEvidence(*gotEv, f.card.Issued(), digest(0xd1), f.machine.recipient()); err != nil {
		t.Fatal(err)
	}

	// A join request as it is sent today comes back as it is.
	kind, gotReq, gotEv, err = DecodeRequest(req)
	if err != nil || kind != KindPlain || !bytes.Equal(gotReq, req) || gotEv != nil {
		t.Fatalf("a plain request: kind %q, evidence %v, %v", kind, gotEv, err)
	}
	// What comes back is a copy.
	gotReq[0] ^= 1
	if req[0] == gotReq[0] {
		t.Fatal("DecodeRequest returned the caller's own bytes")
	}
}

func TestRequestSizeLimitIsThePairingEnvelopes(t *testing.T) {
	// The envelope's own bound, which today is 16 128 bytes.
	if got := ldrrelay.MaxPairEnvelopeBytes - 256; MaxRequestBytes != got {
		t.Fatalf("MaxRequestBytes = %d, the pairing envelope takes %d", MaxRequestBytes, got)
	}
	if limit := 16128; MaxRequestBytes != limit {
		t.Fatalf("MaxRequestBytes = %d, the note says %d", MaxRequestBytes, limit)
	}
	f := newBlueFixture(t)
	ev, err := SignEvidence(f.machine.sig, f.card.Issued(), digest(0xd1))
	if err != nil {
		t.Fatal(err)
	}
	// Find the join request size that fills the container exactly.
	probe, err := EncodeRequest(make([]byte, 4000), ev)
	if err != nil {
		t.Fatal(err)
	}
	overhead := len(probe) - 4000
	exact := make([]byte, MaxRequestBytes-overhead)
	exact[0] = 0xa0
	raw, err := EncodeRequest(exact, ev)
	if err != nil || len(raw) != MaxRequestBytes {
		t.Fatalf("a container of %d bytes: %v", len(raw), err)
	}
	if kind, got, _, err := DecodeRequest(raw); err != nil || kind != KindBlue || !bytes.Equal(got, exact) {
		t.Fatalf("decoding a container at the limit: %q, %v", kind, err)
	}
	_, err = EncodeRequest(make([]byte, len(exact)+1), ev)
	wantErr(t, "a container one byte over the limit", err, ErrInvalid)
	_, err = EncodeRequest(make([]byte, MaxRequestBytes+1), ev)
	wantErr(t, "a join request over the limit by itself", err, ErrInvalid)

	// Arriving: one byte over is refused whatever it is.
	over := append(bytes.Clone(raw), 0)
	_, _, _, err = DecodeRequest(over)
	wantErr(t, "an arriving container one byte over", err, ErrRequest)
	plainOver := make([]byte, MaxRequestBytes+1)
	plainOver[0] = 0xa0
	_, _, _, err = DecodeRequest(plainOver)
	wantErr(t, "an arriving plain request one byte over", err, ErrRequest)
	plainAt := plainOver[:MaxRequestBytes]
	if kind, _, _, err := DecodeRequest(plainAt); err != nil || kind != KindPlain {
		t.Fatalf("a plain request at the limit: %q, %v", kind, err)
	}

	// The number is the pairing envelope's own: a container at the limit is
	// sealed by the existing code, and one byte more is not.
	pt, err := ldrclient.ParsePairTicket(f.card.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	pm, err := pt.DeriveMaterial()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pm.Seal(ldrclient.PairStepRequest, raw); err != nil {
		t.Fatalf("the pairing envelope refuses a container at the limit: %v", err)
	}
	if _, err := pm.Seal(ldrclient.PairStepRequest, over); err == nil {
		t.Fatal("the pairing envelope takes more than MaxRequestBytes; the two limits have come apart")
	}
}

func TestEncodeRequestRefusesIncompleteEvidence(t *testing.T) {
	f := newBlueFixture(t)
	ev, err := SignEvidence(f.machine.sig, f.card.Issued(), digest(0xd1))
	if err != nil {
		t.Fatal(err)
	}
	req := plainRequest(t, 100)
	cases := map[string]func(e *Evidence, req *[]byte){
		"no join request":      func(_ *Evidence, r *[]byte) { *r = nil },
		"no card ID":           func(e *Evidence, _ *[]byte) { e.CardID = CardID{} },
		"no source credential": func(e *Evidence, _ *[]byte) { e.SourceCredID = [32]byte{} },
		"no source line":       func(e *Evidence, _ *[]byte) { e.SourceLineID = nil },
		"no signature":         func(e *Evidence, _ *[]byte) { e.Sig = nil },
		"a signature too long": func(e *Evidence, _ *[]byte) { e.Sig = make([]byte, maxSig+1) },
	}
	for name, change := range cases {
		e, r := ev.clone(), bytes.Clone(req)
		change(&e, &r)
		_, err := EncodeRequest(r, e)
		wantErr(t, name, err, ErrInvalid)
	}
}

// container builds a container from a map a test chooses.
func container(t *testing.T, m ldrcrypto.Map) []byte {
	t.Helper()
	body, err := ldrcrypto.MarshalCBORWithLimits(m, requestLimits)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte(requestMagic), body...)
}

func TestDecodeRequestRefusesWhatItDoesNotKnow(t *testing.T) {
	f := newBlueFixture(t)
	ev, err := SignEvidence(f.machine.sig, f.card.Issued(), digest(0xd1))
	if err != nil {
		t.Fatal(err)
	}
	req := plainRequest(t, 100)
	evMap := func() ldrcrypto.Map {
		return ldrcrypto.Map{
			{Key: "card_id", Value: ev.CardID[:]},
			{Key: "sig", Value: ev.Sig},
			{Key: "source_cred_id", Value: ev.SourceCredID[:]},
			{Key: "source_line_id", Value: ev.SourceLineID},
		}
	}
	good := func() ldrcrypto.Map {
		return ldrcrypto.Map{
			{Key: "evidence", Value: evMap()},
			{Key: "kind", Value: KindBlue},
			{Key: "request", Value: req},
			{Key: "schema", Value: schemaRequest},
		}
	}
	// The helper builds what EncodeRequest builds.
	want, err := EncodeRequest(req, ev)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(container(t, good()), want) {
		t.Fatal("the test's own container differs from EncodeRequest's")
	}

	cases := map[string][]byte{
		"nothing":                             {},
		"the magic and nothing else":          []byte(requestMagic),
		"the magic, cut short":                []byte(requestMagic)[:5],
		"bytes that begin neither":            []byte("hello"),
		"an array":                            {0x80},
		"a newer schema":                      container(t, setKey(good(), "schema", "yip.pair.request.v3")),
		"an unknown kind":                     container(t, setKey(good(), "kind", "green")),
		"the kind of a plain request":         container(t, setKey(good(), "kind", "")),
		"red as a kind":                       container(t, setKey(good(), "kind", ColorRed)),
		"no kind":                             container(t, setKey(good(), "kind", nil)),
		"no schema":                           container(t, setKey(good(), "schema", nil)),
		"no evidence":                         container(t, setKey(good(), "evidence", nil)),
		"no request":                          container(t, setKey(good(), "request", nil)),
		"an empty request":                    container(t, setKey(good(), "request", []byte{})),
		"a key too many":                      container(t, setKey(good(), "zz", uint64(1))),
		"evidence that is not a map":          container(t, setKey(good(), "evidence", "trust me")),
		"evidence with a key too many":        container(t, setKey(good(), "evidence", setKey(evMap(), "zz", uint64(1)))),
		"evidence without a signature":        container(t, setKey(good(), "evidence", setKey(evMap(), "sig", nil))),
		"evidence with an empty signature":    container(t, setKey(good(), "evidence", setKey(evMap(), "sig", []byte{}))),
		"a card ID of the wrong length":       container(t, setKey(good(), "evidence", setKey(evMap(), "card_id", make([]byte, 15)))),
		"a credential ID of the wrong length": container(t, setKey(good(), "evidence", setKey(evMap(), "source_cred_id", make([]byte, 31)))),
		"a source line ID that is too short":  container(t, setKey(good(), "evidence", setKey(evMap(), "source_line_id", []byte("short")))),
		"an all-zero card ID":                 container(t, setKey(good(), "evidence", setKey(evMap(), "card_id", make([]byte, 16)))),
		"a byte after the container":          append(bytes.Clone(want), 0),
		"the container cut short":             want[:len(want)-1],
		"a container that is not a map":       append([]byte(requestMagic), 0x80),
	}
	for name, raw := range cases {
		kind, r, e, err := DecodeRequest(raw)
		if !errors.Is(err, ErrRequest) || kind != "" || r != nil || e != nil {
			t.Fatalf("%s: kind %q, %v", name, kind, err)
		}
	}
}

// Every bit of the first byte and every byte of a container changed in turn.
// A changed container is never read as a plain request, and never as the
// container it was.
func TestChangedContainerIsNeverTakenForAnother(t *testing.T) {
	f := newBlueFixture(t)
	ev, err := SignEvidence(f.machine.sig, f.card.Issued(), digest(0xd1))
	if err != nil {
		t.Fatal(err)
	}
	req := plainRequest(t, 60)
	raw, err := EncodeRequest(req, ev)
	if err != nil {
		t.Fatal(err)
	}
	check := func(i int, bad []byte) {
		t.Helper()
		kind, r, e, err := DecodeRequest(bad)
		if err != nil {
			return
		}
		if kind == KindPlain {
			t.Fatalf("byte %d changed: read as a plain join request", i)
		}
		if !bytes.Equal(r, req) {
			// The join request's bytes changed. The pairing envelope and the
			// join request's own signature cover those, not this container.
			return
		}
		if reflect.DeepEqual(*e, ev) {
			t.Fatalf("byte %d changed: read as the container it was", i)
		}
		if VerifyEvidence(*e, f.card.Issued(), digest(0xd1), f.machine.recipient()) == nil {
			t.Fatalf("byte %d changed: the evidence changed and still verifies", i)
		}
	}
	for bit := 0; bit < 8; bit++ {
		bad := bytes.Clone(raw)
		bad[0] ^= 1 << bit
		check(0, bad)
	}
	for i := range raw {
		bad := bytes.Clone(raw)
		bad[i] ^= 0x01
		check(i, bad)
	}
	// The first byte of the container is not one that can begin a CBOR map,
	// which is what a join request is.
	if requestMagic[0]>>5 == 5 {
		t.Fatal("the container's first byte could begin a join request")
	}
}

// Which kind of request is taken on which slot. The operator's own record of
// the card is the only source of a slot's kind.
func TestKindTable(t *testing.T) {
	rows := []struct {
		recorded, arrived string
		ok                bool
	}{
		{ColorRed, KindPlain, true},
		{ColorRed, KindBlue, false},
		{ColorBlue, KindBlue, true},
		{ColorBlue, KindPlain, false}, // stripped evidence does not turn a blue card into a red one
		{"", KindPlain, false},        // no record: never treated as red or as an old-style invitation
		{"", KindBlue, false},
		{"green", KindPlain, false},
		{"green", KindBlue, false},
		{ColorRed, "green", false},
		{ColorBlue, "green", false},
		{ColorBlue, ColorRed, false},
		{"RED", KindPlain, false},
		{"Blue", KindBlue, false},
	}
	for _, r := range rows {
		err := AcceptKind(r.recorded, r.arrived)
		if r.ok && err != nil {
			t.Fatalf("record %q, request %q: %v", r.recorded, r.arrived, err)
		}
		if !r.ok && !errors.Is(err, ErrRequest) {
			t.Fatalf("record %q, request %q: accepted (%v)", r.recorded, r.arrived, err)
		}
	}
	// End to end: a blue card's request with its evidence taken off arrives as
	// a plain request, and the blue slot does not take it.
	f := newBlueFixture(t)
	ev, err := SignEvidence(f.machine.sig, f.card.Issued(), digest(0xd1))
	if err != nil {
		t.Fatal(err)
	}
	req := plainRequest(t, 60)
	raw, err := EncodeRequest(req, ev)
	if err != nil {
		t.Fatal(err)
	}
	kind, inner, _, err := DecodeRequest(raw)
	if err != nil || AcceptKind(ColorBlue, kind) != nil {
		t.Fatalf("the blue request on its own slot: %v", err)
	}
	wantErr(t, "the blue request on a red slot", AcceptKind(ColorRed, kind), ErrRequest)
	kind, _, _, err = DecodeRequest(inner)
	if err != nil || kind != KindPlain {
		t.Fatalf("the stripped request: %q, %v", kind, err)
	}
	wantErr(t, "the stripped request on the blue slot", AcceptKind(ColorBlue, kind), ErrRequest)
}

// ---- with real vaults ---------------------------------------------------

var vaultPassword = []byte("correct horse battery staple")

// The whole way with the keys where they will be: the operator's key in an
// admin vault, the machine's credential in a workstation vault. No private key
// leaves either.
func TestBlueCardWithRealVaults(t *testing.T) {
	if LabelBlue != ldrvault.LabelBlueCard {
		t.Fatalf("the card's label %q is not the one the vault opens for, %q", LabelBlue, ldrvault.LabelBlueCard)
	}
	bg := context.Background()
	source, target := lineID(0x22), lineID(0x33)

	admin, err := ldrvault.Create(filepath.Join(t.TempDir(), "admin.yipvault"), ldrvault.RoleAdmin, vaultPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Lock(bg)
	var opKey ldrcrypto.PublicKey
	if err := admin.Update(func(tx *ldrvault.Tx) (err error) {
		opKey, err = tx.NewOperatorKey(source, ldrcrypto.AlgEd25519)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	desk, err := ldrvault.Create(filepath.Join(t.TempDir(), "desk.yipvault"), ldrvault.RoleWorkstation, vaultPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer desk.Lock(bg)
	var info ldrvault.CredentialInfo
	if err := desk.Update(func(tx *ldrvault.Tx) (err error) {
		info, err = tx.NewCredential(source, ldrcrypto.AlgEd25519)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	to := Recipient{SigningKey: info.SigningKey, EncryptionKey: info.EncryptionKey}

	targetOp, _ := ldrcrypto.GenerateEd25519Key()
	card := BlueCard{
		CardID:                 newID(t),
		SourceLineID:           source,
		SourceCredID:           info.Ref.CredID,
		Ticket:                 ticketFor(t, target, testExpires, 3),
		TargetLineID:           target,
		TargetDescriptorDigest: digest(0xdd),
		TargetOperatorKey:      targetOp.PublicKey(),
		Grant:                  grant(),
		IssuedMS:               testIssued,
		ExpiresMS:              testExpires,
	}

	// The operator approves one signature, for issuing a blue card.
	g, err := admin.Approve(source, opKey, ldrvault.Scope{Purposes: []string{PurposeBlueIssue}, Max: 1})
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	file, err := SealBlue(card, to, g)
	if err != nil {
		t.Fatalf("SealBlue with a grant: %v", err)
	}
	// The grant is used up: a second card needs a second approval.
	_, err = SealBlue(card, to, g)
	wantErr(t, "a second card on a grant for one", err, ldrvault.ErrScope)
	// A grant for another purpose does not issue cards.
	g2, err := admin.Approve(source, opKey, ldrvault.Scope{Purposes: []string{ldrcrypto.PurposeQuery}, Max: 1})
	if err != nil {
		t.Fatal(err)
	}
	_, err = SealBlue(card, to, g2)
	wantErr(t, "a grant for another purpose", err, ldrvault.ErrScope)

	// The desk opens it with the credential the header names.
	find := func(line []byte, id [32]byte) (OpenFunc, error) {
		c, err := desk.Credential(ldrvault.CredRef{Line: line, CredID: id})
		if err != nil {
			return nil, err
		}
		return c.OpenSealedToMe, nil
	}
	opened, err := OpenBlue(file, find)
	if err != nil {
		t.Fatalf("OpenBlue with a vault: %v", err)
	}
	want := card
	want.IssuerKey = opKey
	if !sameBlue(opened, want) {
		t.Fatalf("opened %+v", opened)
	}
	if err := opened.VerifyIssuer(func(line []byte, key ldrcrypto.PublicKey) bool {
		return bytes.Equal(line, source) && key.Equal(opKey)
	}); err != nil {
		t.Fatalf("VerifyIssuer: %v", err)
	}

	// A desk whose vault holds no such credential says so in its own words.
	other, err := ldrvault.Create(filepath.Join(t.TempDir(), "other.yipvault"), ldrvault.RoleWorkstation, vaultPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Lock(bg)
	_, err = OpenBlue(file, func(line []byte, id [32]byte) (OpenFunc, error) {
		c, err := other.Credential(ldrvault.CredRef{Line: line, CredID: id})
		if err != nil {
			return nil, err
		}
		return c.OpenSealedToMe, nil
	})
	wantErr(t, "a desk without the credential", err, ldrvault.ErrNotFound)

	// The evidence, signed by the credential's own signer and by no other key.
	cred, err := desk.Credential(info.Ref)
	if err != nil {
		t.Fatal(err)
	}
	d := digest(0xd1)
	ev, err := SignEvidence(cred.Signer(), opened.Issued(), d)
	if err != nil {
		t.Fatalf("SignEvidence with a vault credential: %v", err)
	}
	if err := VerifyEvidence(ev, card.Issued(), d, to); err != nil {
		t.Fatalf("VerifyEvidence: %v", err)
	}
	// A member's key does not issue cards.
	_, err = SealBlue(card, to, cred.Signer())
	wantErr(t, "a card issued with a member's key", err, ldrvault.ErrScope)
	// An operator's key does not sign evidence.
	if _, err := admin.Approve(source, opKey, ldrvault.Scope{Purposes: []string{PurposeBlueEvidence}, Max: 1}); !errors.Is(err, ldrvault.ErrScope) {
		t.Fatalf("an operator key approved for evidence: %v", err)
	}

	// Once the desk's vault is locked the card does not open, and that is
	// reported as a locked vault and not as a bad card.
	if err := desk.Lock(bg); err != nil {
		t.Fatal(err)
	}
	_, err = OpenBlue(file, func([]byte, [32]byte) (OpenFunc, error) { return cred.OpenSealedToMe, nil })
	wantErr(t, "a locked vault", err, ldrvault.ErrLocked)
	_, err = SignEvidence(cred.Signer(), opened.Issued(), d)
	wantErr(t, "evidence from a locked vault", err, ldrvault.ErrLocked)
}

// The blue path on both desks with the bytes the existing library makes: a
// signed join request for the target line, the request file as ldrclient
// saves it, the pairing envelope of the slot, and the digest that
// ldrcrypto.VerifyJoinRequest gives on each side.
func TestBlueEvidenceTravelsWithARealJoinRequest(t *testing.T) {
	bg := context.Background()
	source, target := lineID(0x22), lineID(0x33)

	desk, err := ldrvault.Create(filepath.Join(t.TempDir(), "desk.yipvault"), ldrvault.RoleWorkstation, vaultPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer desk.Lock(bg)
	var src, fresh ldrvault.CredentialInfo
	if err := desk.Update(func(tx *ldrvault.Tx) (err error) {
		if src, err = tx.NewCredential(source, ldrcrypto.AlgEd25519); err != nil {
			return err
		}
		fresh, err = tx.NewCredential(target, ldrcrypto.AlgEd25519)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	srcCred, err := desk.Credential(src.Ref)
	if err != nil {
		t.Fatal(err)
	}
	freshCred, err := desk.Credential(fresh.Ref)
	if err != nil {
		t.Fatal(err)
	}
	srcKeys := Recipient{SigningKey: src.SigningKey, EncryptionKey: src.EncryptionKey}

	// The operator's own record of the card, and the slot's ticket.
	record := IssuedBlue{CardID: newID(t), SourceLineID: source, SourceCredID: src.Ref.CredID, TargetLineID: target}
	pt, err := ldrclient.ParsePairTicket(ticketFor(t, target, testExpires, 5))
	if err != nil {
		t.Fatal(err)
	}
	pm, err := pt.DeriveMaterial()
	if err != nil {
		t.Fatal(err)
	}

	sign := func(id byte) (ldrcrypto.JoinRequest, []byte, [32]byte) {
		t.Helper()
		req, err := ldrcrypto.SignJoinRequest(freshCred.Signer(), ldrcrypto.JoinRequest{
			RequestID:        bytes.Repeat([]byte{id}, 16),
			LineID:           target,
			Generation:       1,
			DescriptorDigest: digest(0xdd),
			EncryptionKey:    fresh.EncryptionKey,
			Grant:            grant(),
		})
		if err != nil {
			t.Fatalf("SignJoinRequest: %v", err)
		}
		path := filepath.Join(t.TempDir(), "request.cbor")
		if err := ldrclient.SaveJoinRequest(path, req); err != nil {
			t.Fatalf("SaveJoinRequest: %v", err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		d, err := ldrcrypto.VerifyJoinRequest(req)
		if err != nil {
			t.Fatalf("VerifyJoinRequest: %v", err)
		}
		return req, raw, d
	}

	// The joining desk. The request file, as it is, is a plain request: a red
	// card's slot takes it and a blue card's slot does not.
	_, reqRaw, d := sign(0x41)
	kind, got, none, err := DecodeRequest(reqRaw)
	if err != nil || kind != KindPlain || !bytes.Equal(got, reqRaw) || none != nil {
		t.Fatalf("the library's request file: kind %q, evidence %v, %v", kind, none, err)
	}
	if err := AcceptKind(ColorRed, kind); err != nil {
		t.Fatalf("a red slot refuses the library's request file: %v", err)
	}
	wantErr(t, "a plain request on a blue slot", AcceptKind(ColorBlue, kind), ErrRequest)

	ev, err := SignEvidence(srcCred.Signer(), record, d)
	if err != nil {
		t.Fatalf("SignEvidence: %v", err)
	}
	container, err := EncodeRequest(reqRaw, ev)
	if err != nil {
		t.Fatalf("EncodeRequest: %v", err)
	}
	envelope, err := pm.Seal(ldrclient.PairStepRequest, container)
	if err != nil {
		t.Fatalf("the pairing envelope: %v", err)
	}

	// The operator's desk: open the envelope, read the container, load the
	// join request with the library, and check the evidence against the
	// digest the library computed here.
	plain, err := pm.Open(ldrclient.PairStepRequest, envelope)
	if err != nil {
		t.Fatalf("opening the pairing envelope: %v", err)
	}
	kind, inner, gotEv, err := DecodeRequest(plain)
	if err != nil || kind != KindBlue || gotEv == nil {
		t.Fatalf("the arrived container: kind %q, %v", kind, err)
	}
	if err := AcceptKind(ColorBlue, kind); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "a container on a red slot", AcceptKind(ColorRed, kind), ErrRequest)
	arrivedPath := filepath.Join(t.TempDir(), "arrived.cbor")
	if err := os.WriteFile(arrivedPath, inner, 0o600); err != nil {
		t.Fatal(err)
	}
	arrived, dHere, err := ldrclient.LoadJoinRequest(arrivedPath)
	if err != nil {
		t.Fatalf("LoadJoinRequest of what arrived: %v", err)
	}
	if dHere != d {
		t.Fatal("the two desks computed different digests for one request")
	}
	if arrived.CredID != fresh.Ref.CredID || !bytes.Equal(arrived.LineID, target) {
		t.Fatal("the arrived request is not the one that was sent")
	}
	if err := VerifyEvidence(*gotEv, record, dHere, srcKeys); err != nil {
		t.Fatalf("VerifyEvidence: %v", err)
	}

	// The same evidence beside another request of the same desk for the same
	// line: refused.
	_, otherRaw, dOther := sign(0x42)
	if dOther == d {
		t.Fatal("two requests gave one digest")
	}
	swapped, err := EncodeRequest(otherRaw, ev)
	if err != nil {
		t.Fatal(err)
	}
	_, _, swappedEv, err := DecodeRequest(swapped)
	if err != nil {
		t.Fatal(err)
	}
	wantErr(t, "the evidence beside another request", VerifyEvidence(*swappedEv, record, dOther, srcKeys), ErrEvidence)

	// Evidence signed by the fresh credential, the one that signs the join
	// request itself, proves nothing about the source line.
	byFresh, err := SignEvidence(freshCred.Signer(), record, d)
	if err != nil {
		t.Fatal(err)
	}
	wantErr(t, "evidence signed by the new credential", VerifyEvidence(byFresh, record, d, srcKeys), ErrEvidence)
	// And the new credential's keys are not accepted in place of the source's.
	freshKeys := Recipient{SigningKey: fresh.SigningKey, EncryptionKey: fresh.EncryptionKey}
	wantErr(t, "the new credential's keys as the source", VerifyEvidence(byFresh, record, d, freshKeys), ErrEvidence)
}
