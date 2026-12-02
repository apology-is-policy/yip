package ldrcard

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/apology-is-policy/yip/internal/sealfile"
	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

const (
	testIssued  = uint64(1_800_000_000_000)
	testExpires = testIssued + 48*3600*1000
)

func lineID(tag byte) []byte { return bytes.Repeat([]byte{tag}, 16) }

// ticketFor returns a pairing ticket for a line with a deadline. Every call
// makes a different slot secret out of salt.
func ticketFor(t *testing.T, line []byte, expiresMS uint64, salt byte) string {
	t.Helper()
	pt := ldrclient.PairTicket{
		LineID: line,
		Origin: ldrcrypto.RelayOrigin{
			URL:            "https://relay.example.org:8443",
			TLSPolicy:      ldrcrypto.TLSPolicyPinSPKISHA256,
			TLSPin:         bytes.Repeat([]byte{0x5a}, 32),
			SessionBinding: ldrcrypto.SessionBindingTLS13Exporter,
		},
		ExpiresMS: expiresMS,
	}
	for i := range pt.Secret {
		pt.Secret[i] = salt + byte(i)
	}
	s, err := pt.EncodeTicket()
	if err != nil {
		t.Fatalf("ticket: %v", err)
	}
	return s
}

func newID(t *testing.T) CardID {
	t.Helper()
	id, err := NewCardID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func wantErr(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: got %v, want %v", what, err, want)
	}
}

func grant() ldrcrypto.JoinGrant {
	return ldrcrypto.JoinGrant{NamespaceID: "bob-pc", ActorLimit: 4, Reader: true, Capabilities: []string{"a", "b"}}
}

func redCard(t *testing.T) RedCard {
	t.Helper()
	return RedCard{
		CardID:    newID(t),
		Ticket:    ticketFor(t, lineID(0x11), testExpires, 1),
		Grant:     grant(),
		IssuedMS:  testIssued,
		ExpiresMS: testExpires,
	}
}

// otherString returns a well-formed string that differs from s.
func otherString(t *testing.T, s string) string {
	t.Helper()
	for {
		o, _, err := sealfile.NewString()
		if err != nil {
			t.Fatal(err)
		}
		if o != s {
			return o
		}
	}
}

func TestRedCardRoundTrip(t *testing.T) {
	c := redCard(t)
	file, unlock, err := SealRed(c)
	if err != nil {
		t.Fatalf("SealRed: %v", err)
	}
	if int64(len(file)) > cardKind.MaxFile {
		t.Fatalf("a card of %d bytes", len(file))
	}
	h, err := PeekHeader(file)
	if err != nil {
		t.Fatalf("PeekHeader: %v", err)
	}
	if h.Color != ColorRed || h.CardID != c.CardID || h.ExpiresMS != c.ExpiresMS || h.SourceLineID != nil || h.SourceCredID != ([32]byte{}) {
		t.Fatalf("header = %+v", h)
	}
	got, err := OpenRed(file, unlock)
	if err != nil {
		t.Fatalf("OpenRed: %v", err)
	}
	if !reflect.DeepEqual(got, c) {
		t.Fatalf("opened %+v, sealed %+v", got, c)
	}
	// The same card sealed twice gives two files and two strings.
	file2, unlock2, err := SealRed(c)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(file, file2) || unlock == unlock2 {
		t.Fatal("sealing twice gave the same file or the same string")
	}
	// The ticket's secret is not in the file in the clear.
	if bytes.Contains(file, []byte(c.Ticket)) || bytes.Contains(file, []byte("yip-pair://")) {
		t.Fatal("the ticket is readable in the file")
	}
}

func TestRedCardDoesNotOpenWithoutItsOwnString(t *testing.T) {
	c := redCard(t)
	file, unlock, err := SealRed(c)
	if err != nil {
		t.Fatal(err)
	}
	_, err = OpenRed(file, otherString(t, unlock))
	wantErr(t, "another string", err, ErrNotOpened)

	// The right string on another card, even one with the same contents.
	other, otherUnlock, err := SealRed(c)
	if err != nil {
		t.Fatal(err)
	}
	_, err = OpenRed(other, unlock)
	wantErr(t, "the string of one card on another", err, ErrNotOpened)
	_, err = OpenRed(file, otherUnlock)
	wantErr(t, "the string of the other card", err, ErrNotOpened)

	// A changed check symbol is always told apart as mistyped, before
	// anything is opened.
	typo := []byte(unlock)
	last := len(typo) - 1
	if typo[last] == '2' {
		typo[last] = '3'
	} else {
		typo[last] = '2'
	}
	_, err = OpenRed(file, string(typo))
	wantErr(t, "a mistyped string", err, sealfile.ErrStringMistyped)

	// A changed data symbol is told apart whenever the check symbol catches
	// it. The check symbol is five bits of a hash, so about one changed symbol
	// in 32 gets past it and is then refused as a wrong string. Neither opens
	// the card. Every other symbol is tried in the first place, so the test
	// does not depend on which string was drawn.
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	first := strings.IndexFunc(unlock, func(r rune) bool { return r != '-' })
	caughtByCheck := 0
	for _, r := range alphabet {
		if byte(r) == unlock[first] {
			continue
		}
		typed := unlock[:first] + string(r) + unlock[first+1:]
		_, err = OpenRed(file, typed)
		switch {
		case errors.Is(err, sealfile.ErrStringMistyped):
			caughtByCheck++
		case errors.Is(err, ErrNotOpened):
		default:
			t.Fatalf("first symbol changed to %c: got %v, want a mistyped string or a card that does not open", r, err)
		}
	}
	if caughtByCheck < 20 {
		t.Fatalf("the check symbol caught only %d of 31 mistypings of the first symbol", caughtByCheck)
	}
	_, err = OpenRed(file, "")
	if err == nil {
		t.Fatal("an empty string opened a card")
	}
}

// Every byte of a red card changed in turn: the card never opens.
func TestRedCardWithAnyByteChangedDoesNotOpen(t *testing.T) {
	file, unlock, err := SealRed(redCard(t))
	if err != nil {
		t.Fatal(err)
	}
	for i := range file {
		bad := bytes.Clone(file)
		bad[i] ^= 0x01
		if _, err := OpenRed(bad, unlock); err == nil {
			t.Fatalf("the card opened with byte %d changed", i)
		}
	}
	for _, n := range []int{0, 1, 12, 13, 14, len(file) / 2, len(file) - 1} {
		if _, err := OpenRed(file[:n], unlock); err == nil {
			t.Fatalf("the card opened when cut to %d bytes", n)
		}
	}
	if _, err := OpenRed(append(bytes.Clone(file), 0), unlock); err == nil {
		t.Fatal("the card opened with a byte added")
	}
	big := make([]byte, cardKind.MaxFile+1)
	copy(big, file)
	_, err = OpenRed(big, unlock)
	wantErr(t, "a file over the limit", err, sealfile.ErrTooLarge)
	_, err = OpenBlue(big, func([]byte, [32]byte) (OpenFunc, error) {
		t.Fatal("looked up a credential for an oversized card")
		return nil, nil
	})
	wantErr(t, "oversized blue input", err, sealfile.ErrTooLarge)
	_, err = PeekHeader([]byte("not a card at all"))
	wantErr(t, "other bytes", err, ErrNotACard)
}

func TestSealRedRefuses(t *testing.T) {
	// Each refusal for its own reason: a card that may not be made is
	// ErrInvalid, and one whose ticket does not fit it is ErrInconsistent.
	cases := []struct {
		name   string
		change func(c *RedCard)
		want   error
	}{
		{"no card ID", func(c *RedCard) { c.CardID = CardID{} }, ErrInvalid},
		{"no issue time", func(c *RedCard) { c.IssuedMS = 0 }, ErrInvalid},
		{"no deadline", func(c *RedCard) { c.ExpiresMS = 0 }, ErrInvalid},
		{"a deadline before the issue", func(c *RedCard) { c.IssuedMS = c.ExpiresMS }, ErrInvalid},
		{"a deadline out of range", func(c *RedCard) { c.ExpiresMS = ldrcrypto.MaxCounter + 1 }, ErrInvalid},
		{"no ticket", func(c *RedCard) { c.Ticket = "" }, ErrInconsistent},
		{"something that is no ticket", func(c *RedCard) { c.Ticket = "yip-pair://relay.example.org#AAAA" }, ErrInconsistent},
		{"a ticket with another deadline", func(c *RedCard) { c.Ticket = ticketFor(t, lineID(0x11), testExpires+1, 1) }, ErrInconsistent},
		{"a grant without a workstation name", func(c *RedCard) { c.Grant.NamespaceID = "" }, ErrInvalid},
		{"a workstation name that is too long", func(c *RedCard) { c.Grant.NamespaceID = strings.Repeat("n", maxNamespace+1) }, ErrInvalid},
		{"capabilities out of order", func(c *RedCard) { c.Grant.Capabilities = []string{"b", "a"} }, ErrInvalid},
	}
	for _, tc := range cases {
		c := redCard(t)
		tc.change(&c)
		file, unlock, err := SealRed(c)
		if file != nil || unlock != "" {
			t.Fatalf("%s: sealed (%v)", tc.name, err)
		}
		wantErr(t, tc.name, err, tc.want)
	}
	if _, _, err := SealRed(RedCard{}); err == nil {
		t.Fatal("an empty card was sealed")
	}
}

// sealRedRaw seals a red card whose header and body are given separately, so
// that a test can make the two disagree. An honest issuer cannot.
func sealRedRaw(t *testing.T, h Header, body ldrcrypto.Map) (file []byte, unlock string) {
	t.Helper()
	nonce, err := sealfile.NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	hdr, err := encodeHeader(h, nonce)
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := sealfile.Prefix(cardKind, hdr)
	if err != nil {
		t.Fatal(err)
	}
	unlock, raw, err := sealfile.NewString()
	if err != nil {
		t.Fatal(err)
	}
	key, err := sealfile.DeriveKey(raw[:], h.CardID[:], LabelRed, sealfile.KeySize)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := ldrcrypto.MarshalCBORWithLimits(body, cardLimits)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealfile.Seal(key, nonce, prefix, plain)
	if err != nil {
		t.Fatal(err)
	}
	return append(prefix, sealed...), unlock
}

// grantMap is a grant as a card carries it, for tests that change one key.
func grantMap(t *testing.T, g ldrcrypto.JoinGrant) ldrcrypto.Map {
	t.Helper()
	m, err := encodeGrant(g)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func redBody(t *testing.T, c RedCard) ldrcrypto.Map {
	t.Helper()
	g := grantMap(t, c.Grant)
	return ldrcrypto.Map{
		{Key: "card_id", Value: c.CardID[:]},
		{Key: "expires_ms", Value: c.ExpiresMS},
		{Key: "grant", Value: g},
		{Key: "issued_ms", Value: c.IssuedMS},
		{Key: "schema", Value: schemaRed},
		{Key: "ticket", Value: c.Ticket},
	}
}

func setKey(m ldrcrypto.Map, key string, value any) ldrcrypto.Map {
	out := make(ldrcrypto.Map, 0, len(m)+1)
	found := false
	for _, e := range m {
		if e.Key == key {
			found = true
			if value == nil {
				continue
			}
			e.Value = value
		}
		out = append(out, e)
	}
	if !found && value != nil {
		out = append(out, ldrcrypto.MapEntry{Key: key, Value: value})
	}
	return out
}

// A card names one ID and one deadline: in its header, in its body and in its
// ticket. A card whose copies differ is refused although it opens.
func TestRedCardWhosePartsDisagreeIsRefused(t *testing.T) {
	c := redCard(t)
	h := Header{Color: ColorRed, CardID: c.CardID, ExpiresMS: c.ExpiresMS}

	// The helper itself makes a card that opens, so the refusals below are
	// about the disagreement and not about the helper.
	file, unlock := sealRedRaw(t, h, redBody(t, c))
	if got, err := OpenRed(file, unlock); err != nil || !reflect.DeepEqual(got, c) {
		t.Fatalf("the test's own sealing: %+v, %v", got, err)
	}

	other := newID(t)
	cases := []struct {
		name string
		h    Header
		body ldrcrypto.Map
		want error
	}{
		{"reserved zero ID in header and body", Header{Color: ColorRed, ExpiresMS: c.ExpiresMS}, setKey(redBody(t, c), "card_id", make([]byte, cardIDSize)), ErrInconsistent},
		{"header and body name different cards", h, setKey(redBody(t, c), "card_id", other[:]), ErrInconsistent},
		{"header and body name different deadlines", Header{Color: ColorRed, CardID: c.CardID, ExpiresMS: c.ExpiresMS + 1}, redBody(t, c), ErrInconsistent},
		{"body and ticket name different deadlines", h, setKey(redBody(t, c), "ticket", ticketFor(t, lineID(0x11), c.ExpiresMS-1, 1)), ErrInconsistent},
		{"the body's ticket is no ticket", h, setKey(redBody(t, c), "ticket", "nonsense"), ErrInconsistent},
		{"issued after the deadline", h, setKey(redBody(t, c), "issued_ms", c.ExpiresMS+5), ErrInconsistent},
		{"an unknown schema", h, setKey(redBody(t, c), "schema", "yip.card.red.v2"), ErrNotACard},
		{"a key too many", h, setKey(redBody(t, c), "zz", uint64(1)), ErrNotACard},
		{"a key missing", h, setKey(redBody(t, c), "grant", nil), ErrNotACard},
		{"a grant that is not a grant", h, setKey(redBody(t, c), "grant", "all of it"), ErrNotACard},
		{"a grant with a key too many", h, setKey(redBody(t, c), "grant", setKey(grantMap(t, c.Grant), "zz", uint64(1))), ErrNotACard},
		{"a grant with a key missing", h, setKey(redBody(t, c), "grant", setKey(grantMap(t, c.Grant), "reader", nil)), ErrNotACard},
		{"a grant whose capabilities are not text", h, setKey(redBody(t, c), "grant", setKey(grantMap(t, c.Grant), "capabilities", []any{uint64(7)})), ErrNotACard},
	}
	for _, tc := range cases {
		file, unlock := sealRedRaw(t, tc.h, tc.body)
		_, err := OpenRed(file, unlock)
		wantErr(t, tc.name, err, tc.want)
	}
}

func TestCardsOfOneColourDoNotOpenAsTheOther(t *testing.T) {
	red, unlock, err := SealRed(redCard(t))
	if err != nil {
		t.Fatal(err)
	}
	f := newBlueFixture(t)
	blue := f.seal(t)
	_, err = OpenRed(blue, unlock)
	wantErr(t, "a blue card opened as red", err, ErrWrongColor)
	_, err = OpenBlue(red, f.machine.find)
	wantErr(t, "a red card opened as blue", err, ErrWrongColor)
	if f.machine.asked != 0 {
		t.Fatal("a red card made the desk look for a credential")
	}
}

// ---- blue --------------------------------------------------------------

var errNoSuchCredential = errors.New("this desk holds no such credential")

// machine is a desk with a credential on a source line, holding its keys
// outside a vault.
type machine struct {
	line  []byte
	sig   *ldrcrypto.Ed25519PrivateKey
	enc   *ldrcrypto.X25519PrivateKey
	cred  [32]byte
	asked int
	infos []string
}

func newMachine(t *testing.T, line []byte) *machine {
	t.Helper()
	sig, err := ldrcrypto.GenerateEd25519Key()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := ldrcrypto.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	id, err := ldrcrypto.DeriveCredID(sig.PublicKey(), enc.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return &machine{line: line, sig: sig, enc: enc, cred: id}
}

func (m *machine) recipient() Recipient {
	return Recipient{SigningKey: m.sig.PublicKey(), EncryptionKey: m.enc.PublicKey()}
}

func (m *machine) open(info, aad, sealed []byte) ([]byte, error) {
	m.infos = append(m.infos, string(info))
	if len(sealed) <= hpkeEncSize {
		return nil, sealfile.ErrOpen
	}
	pt, err := ldrcrypto.HPKEOpenBase(m.enc, sealed[:hpkeEncSize], info, aad, sealed[hpkeEncSize:])
	if err != nil {
		return nil, sealfile.ErrOpen
	}
	return pt, nil
}

// find is what a desk does with a card's header: look for that credential.
func (m *machine) find(line []byte, cred [32]byte) (OpenFunc, error) {
	m.asked++
	if !bytes.Equal(line, m.line) || cred != m.cred {
		return nil, errNoSuchCredential
	}
	return m.open, nil
}

type blueFixture struct {
	issuer  *ldrcrypto.Ed25519PrivateKey
	machine *machine
	card    BlueCard
}

func newBlueFixture(t *testing.T) *blueFixture {
	t.Helper()
	issuer, err := ldrcrypto.GenerateEd25519Key()
	if err != nil {
		t.Fatal(err)
	}
	targetOp, err := ldrcrypto.GenerateEd25519Key()
	if err != nil {
		t.Fatal(err)
	}
	m := newMachine(t, lineID(0x22))
	target := lineID(0x33)
	return &blueFixture{issuer: issuer, machine: m, card: BlueCard{
		CardID:                 newID(t),
		SourceLineID:           m.line,
		SourceCredID:           m.cred,
		Ticket:                 ticketFor(t, target, testExpires, 7),
		TargetLineID:           target,
		TargetDescriptorDigest: [32]byte{1, 2, 3},
		TargetOperatorKey:      targetOp.PublicKey(),
		Grant:                  grant(),
		IssuedMS:               testIssued,
		ExpiresMS:              testExpires,
	}}
}

func (f *blueFixture) seal(t *testing.T) []byte {
	t.Helper()
	file, err := SealBlue(f.card, f.machine.recipient(), f.issuer)
	if err != nil {
		t.Fatalf("SealBlue: %v", err)
	}
	return file
}

// isOperator answers "is this key an operator of this line now" from a fixed
// set, and records what it was asked.
type operators struct {
	line  []byte
	keys  []ldrcrypto.PublicKey
	asked int
}

func (o *operators) now(line []byte, key ldrcrypto.PublicKey) bool {
	o.asked++
	if !bytes.Equal(line, o.line) {
		return false
	}
	for _, k := range o.keys {
		if k.Equal(key) {
			return true
		}
	}
	return false
}

func (f *blueFixture) operators() *operators {
	return &operators{line: f.machine.line, keys: []ldrcrypto.PublicKey{f.issuer.PublicKey()}}
}

// sameBlue compares what two blue cards carry, the signature aside.
func sameBlue(a, b BlueCard) bool {
	a.sig, b.sig = nil, nil
	return reflect.DeepEqual(a, b)
}

func TestBlueCardRoundTrip(t *testing.T) {
	f := newBlueFixture(t)
	file := f.seal(t)
	if int64(len(file)) > cardKind.MaxFile {
		t.Fatalf("a card of %d bytes", len(file))
	}
	h, err := PeekHeader(file)
	if err != nil {
		t.Fatalf("PeekHeader: %v", err)
	}
	if h.Color != ColorBlue || h.CardID != f.card.CardID || h.ExpiresMS != f.card.ExpiresMS ||
		!bytes.Equal(h.SourceLineID, f.machine.line) || h.SourceCredID != f.machine.cred {
		t.Fatalf("header = %+v", h)
	}
	got, err := OpenBlue(file, f.machine.find)
	if err != nil {
		t.Fatalf("OpenBlue: %v", err)
	}
	want := f.card
	want.IssuerKey = f.issuer.PublicKey()
	if !sameBlue(got, want) {
		t.Fatalf("opened %+v\nsealed %+v", got, want)
	}
	// The desk was asked for one credential, and its key was used under the
	// blue card's label and no other.
	if f.machine.asked != 1 || len(f.machine.infos) != 1 || f.machine.infos[0] != LabelBlue {
		t.Fatalf("asked %d times, labels %q", f.machine.asked, f.machine.infos)
	}
	ops := f.operators()
	if err := got.VerifyIssuer(ops.now); err != nil {
		t.Fatalf("VerifyIssuer: %v", err)
	}
	if ops.asked != 1 {
		t.Fatalf("the source line was asked %d times", ops.asked)
	}
	if got.Issued().CardID != f.card.CardID || !bytes.Equal(got.Issued().TargetLineID, f.card.TargetLineID) {
		t.Fatalf("Issued = %+v", got.Issued())
	}
	// Nothing of the ticket is readable in the file.
	if bytes.Contains(file, []byte("yip-pair://")) {
		t.Fatal("the ticket is readable in the file")
	}
	// Sealed twice, two different files, both good.
	file2 := f.seal(t)
	if bytes.Equal(file, file2) {
		t.Fatal("sealing twice gave the same file")
	}
	if _, err := OpenBlue(file2, f.machine.find); err != nil {
		t.Fatal(err)
	}
}

func TestBlueCardOpensOnlyOnTheMachineItWasSealedTo(t *testing.T) {
	f := newBlueFixture(t)
	file := f.seal(t)

	// Another desk on the same source line does not hold the credential the
	// card names. Its own answer comes back unchanged.
	other := newMachine(t, f.machine.line)
	_, err := OpenBlue(file, other.find)
	wantErr(t, "a desk without the credential", err, errNoSuchCredential)

	// A desk that tries its own key all the same.
	_, err = OpenBlue(file, func([]byte, [32]byte) (OpenFunc, error) { return other.open, nil })
	wantErr(t, "another machine's key", err, ErrNotOpened)

	// No way to open, and a lookup that returns nothing.
	_, err = OpenBlue(file, nil)
	wantErr(t, "no lookup", err, ErrInvalid)
	_, err = OpenBlue(file, func([]byte, [32]byte) (OpenFunc, error) { return nil, nil })
	wantErr(t, "a lookup that returns nothing", err, ErrNotOpened)

	// An opener's other failures are passed on as they are: "the vault is
	// locked" must not read as "the card does not open".
	locked := errors.New("the vault is locked")
	_, err = OpenBlue(file, func([]byte, [32]byte) (OpenFunc, error) {
		return func(_, _, _ []byte) ([]byte, error) { return nil, locked }, nil
	})
	wantErr(t, "an opener's own error", err, locked)
	if errors.Is(err, ErrNotOpened) {
		t.Fatal("an opener's own error was reported as a card that does not open")
	}
}

// Every byte of a blue card changed in turn, the enc value included: the card
// never opens.
func TestBlueCardWithAnyByteChangedDoesNotOpen(t *testing.T) {
	f := newBlueFixture(t)
	file := f.seal(t)
	any := func([]byte, [32]byte) (OpenFunc, error) { return f.machine.open, nil }
	for i := range file {
		bad := bytes.Clone(file)
		bad[i] ^= 0x01
		if _, err := OpenBlue(bad, any); err == nil {
			t.Fatalf("the card opened with byte %d changed", i)
		}
	}
	// Cut anywhere, and in particular to a header with no enc, with half an
	// enc, and with an enc and nothing behind it.
	hdr, sealed, _, err := sealfile.Split(cardKind, file)
	if err != nil {
		t.Fatal(err)
	}
	prefix := len(file) - len(sealed)
	_ = hdr
	for _, n := range []int{0, 5, prefix, prefix + 16, prefix + hpkeEncSize, prefix + hpkeEncSize + 1, len(file) - 1} {
		if _, err := OpenBlue(file[:n], any); err == nil {
			t.Fatalf("the card opened when cut to %d bytes", n)
		}
	}
	_, err = OpenBlue(file[:prefix+hpkeEncSize], any)
	wantErr(t, "an enc with nothing behind it", err, ErrNotACard)
	if _, err := OpenBlue(append(bytes.Clone(file), 0), any); err == nil {
		t.Fatal("the card opened with a byte added")
	}
	// An enc one byte longer: the same bytes, shifted.
	longer := append(bytes.Clone(file[:prefix+hpkeEncSize]), 0)
	longer = append(longer, file[prefix+hpkeEncSize:]...)
	if _, err := OpenBlue(longer, any); err == nil {
		t.Fatal("the card opened with a longer enc")
	}
}

func TestBlueCardIssuerIsChecked(t *testing.T) {
	f := newBlueFixture(t)
	c, err := OpenBlue(f.seal(t), f.machine.find)
	if err != nil {
		t.Fatal(err)
	}

	// Signed by a key that is not an operator of the source line.
	stranger, _ := ldrcrypto.GenerateEd25519Key()
	notOurs := &operators{line: f.machine.line, keys: []ldrcrypto.PublicKey{stranger.PublicKey()}}
	wantErr(t, "an issuer that is not an operator", c.VerifyIssuer(notOurs.now), ErrIssuer)
	if notOurs.asked != 1 {
		t.Fatal("the source line was not asked")
	}
	// An operator, but of another line.
	elsewhere := &operators{line: lineID(0x44), keys: []ldrcrypto.PublicKey{f.issuer.PublicKey()}}
	wantErr(t, "an operator of another line", c.VerifyIssuer(elsewhere.now), ErrIssuer)
	// No view of the source line at all.
	wantErr(t, "no view of the source line", c.VerifyIssuer(nil), ErrIssuer)

	// What the source line is asked about is the card's own line and key, and
	// changing what it was handed does not change the card.
	err = c.VerifyIssuer(func(line []byte, key ldrcrypto.PublicKey) bool {
		ok := bytes.Equal(line, f.machine.line) && key.Equal(f.issuer.PublicKey())
		line[0] ^= 0xff
		key.Bytes[0] ^= 0xff
		return ok
	})
	if err != nil {
		t.Fatalf("VerifyIssuer: %v", err)
	}
	if !bytes.Equal(c.SourceLineID, f.machine.line) || !c.IssuerKey.Equal(f.issuer.PublicKey()) {
		t.Fatal("the callback changed the card")
	}

	// A card that never came out of OpenBlue carries no signature, whatever
	// its fields say.
	wantErr(t, "an empty card", BlueCard{}.VerifyIssuer(f.operators().now), ErrIssuer)
	byHand := f.card
	byHand.IssuerKey = f.issuer.PublicKey()
	wantErr(t, "a card built by hand", byHand.VerifyIssuer(f.operators().now), ErrIssuer)
}

// sealBlueRaw seals a blue card from parts a test chooses: the header, the
// inner body, the key it claims as issuer and the signature. An honest issuer
// cannot make the parts disagree.
func sealBlueRaw(t *testing.T, to Recipient, h Header, inner ldrcrypto.Map, issuerKey ldrcrypto.PublicKey, sign func(signed []byte) []byte, extra ...ldrcrypto.MapEntry) []byte {
	t.Helper()
	hdr, err := encodeHeader(h, nil)
	if err != nil {
		t.Fatal(err)
	}
	innerBytes, err := ldrcrypto.MarshalCBORWithLimits(inner, cardLimits)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := ldrcrypto.MarshalCBORWithLimits([]any{hdr, innerBytes}, cardLimits)
	if err != nil {
		t.Fatal(err)
	}
	ik, err := issuerKey.ToCBOR()
	if err != nil {
		t.Fatal(err)
	}
	body := ldrcrypto.Map{{Key: "inner", Value: innerBytes}, {Key: "issuer_key", Value: ik}, {Key: "sig", Value: sign(signed)}}
	body = append(body, extra...)
	plain, err := ldrcrypto.MarshalCBORWithLimits(body, cardLimits)
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := sealfile.Prefix(cardKind, hdr)
	if err != nil {
		t.Fatal(err)
	}
	enc, ct, err := ldrcrypto.HPKESealBase(to.EncryptionKey, []byte(LabelBlue), prefix, plain)
	if err != nil {
		t.Fatal(err)
	}
	return append(append(prefix, enc...), ct...)
}

func (f *blueFixture) inner(t *testing.T) ldrcrypto.Map {
	t.Helper()
	g, err := encodeGrant(f.card.Grant)
	if err != nil {
		t.Fatal(err)
	}
	op, err := f.card.TargetOperatorKey.ToCBOR()
	if err != nil {
		t.Fatal(err)
	}
	return ldrcrypto.Map{
		{Key: "card_id", Value: f.card.CardID[:]},
		{Key: "expires_ms", Value: f.card.ExpiresMS},
		{Key: "grant", Value: g},
		{Key: "issued_ms", Value: f.card.IssuedMS},
		{Key: "schema", Value: schemaBlue},
		{Key: "target_descriptor_digest", Value: f.card.TargetDescriptorDigest[:]},
		{Key: "target_line_id", Value: f.card.TargetLineID},
		{Key: "target_operator_key", Value: op},
		{Key: "ticket", Value: f.card.Ticket},
	}
}

func (f *blueFixture) signWith(t *testing.T, key ldrcrypto.Signer) func([]byte) []byte {
	return func(signed []byte) []byte {
		t.Helper()
		sig, err := ldrcrypto.SignDomain(key, PurposeBlueIssue, 1, signed)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
}

func TestBlueCardWithASignatureThatDoesNotVerify(t *testing.T) {
	f := newBlueFixture(t)
	h := f.card.header()
	to := f.machine.recipient()

	// The helper makes a card that opens and verifies, so the refusals below
	// are about what was changed.
	good := sealBlueRaw(t, to, h, f.inner(t), f.issuer.PublicKey(), f.signWith(t, f.issuer))
	c, err := OpenBlue(good, f.machine.find)
	if err != nil {
		t.Fatalf("the test's own sealing: %v", err)
	}
	if err := c.VerifyIssuer(f.operators().now); err != nil {
		t.Fatalf("the test's own sealing: %v", err)
	}

	stranger, _ := ldrcrypto.GenerateEd25519Key()
	cases := map[string][]byte{
		// Anyone who knows the machine's public key can seal to it. What they
		// cannot do is sign as an operator of its line.
		"it names an operator, and someone else signed": sealBlueRaw(t, to, h, f.inner(t), f.issuer.PublicKey(), f.signWith(t, stranger)),
		"signed for another purpose": sealBlueRaw(t, to, h, f.inner(t), f.issuer.PublicKey(), func(signed []byte) []byte {
			sig, err := ldrcrypto.SignDomain(f.issuer, PurposeBlueEvidence, 1, signed)
			if err != nil {
				t.Fatal(err)
			}
			return sig
		}),
		"signed over the body alone": sealBlueRaw(t, to, h, f.inner(t), f.issuer.PublicKey(), func(signed []byte) []byte {
			inner, err := ldrcrypto.MarshalCBORWithLimits(f.inner(t), cardLimits)
			if err != nil {
				t.Fatal(err)
			}
			return f.signWith(t, f.issuer)(inner)
		}),
	}
	for name, file := range cases {
		c, err := OpenBlue(file, f.machine.find)
		if err != nil {
			t.Fatalf("%s: OpenBlue: %v", name, err)
		}
		wantErr(t, name, c.VerifyIssuer(f.operators().now), ErrIssuer)
	}

	// The header is signed too. The same body and signature under a header
	// that names another deadline or another card open and do not verify, or
	// do not open at all.
	for name, h2 := range map[string]Header{
		"another card ID in the header":     {Color: ColorBlue, CardID: newID(t), ExpiresMS: h.ExpiresMS, SourceLineID: h.SourceLineID, SourceCredID: h.SourceCredID},
		"another source line in the header": {Color: ColorBlue, CardID: h.CardID, ExpiresMS: h.ExpiresMS, SourceLineID: lineID(0x55), SourceCredID: h.SourceCredID},
	} {
		var sig []byte
		_ = sealBlueRaw(t, to, h, f.inner(t), f.issuer.PublicKey(), func(signed []byte) []byte {
			sig = f.signWith(t, f.issuer)(signed)
			return sig
		})
		file := sealBlueRaw(t, to, h2, f.inner(t), f.issuer.PublicKey(), func([]byte) []byte { return sig })
		c, err := OpenBlue(file, func([]byte, [32]byte) (OpenFunc, error) { return f.machine.open, nil })
		if err != nil {
			continue
		}
		ops := &operators{line: c.SourceLineID, keys: []ldrcrypto.PublicKey{f.issuer.PublicKey()}}
		wantErr(t, name, c.VerifyIssuer(ops.now), ErrIssuer)
	}
}

func TestBlueCardWhosePartsDisagreeIsRefused(t *testing.T) {
	f := newBlueFixture(t)
	h := f.card.header()
	to := f.machine.recipient()
	sign := f.signWith(t, f.issuer)
	other := newID(t)
	extraOp, _ := ldrcrypto.GenerateX25519Key()
	xk, _ := extraOp.PublicKey().ToCBOR()
	cases := []struct {
		name  string
		h     Header
		inner ldrcrypto.Map
		want  error
	}{
		{"header and body name different cards", h, setKey(f.inner(t), "card_id", other[:]), ErrInconsistent},
		{"header and body name different deadlines", Header{Color: ColorBlue, CardID: h.CardID, ExpiresMS: h.ExpiresMS + 1, SourceLineID: h.SourceLineID, SourceCredID: h.SourceCredID}, f.inner(t), ErrInconsistent},
		{"body and ticket name different deadlines", h, setKey(f.inner(t), "ticket", ticketFor(t, f.card.TargetLineID, testExpires-1, 7)), ErrInconsistent},
		{"the ticket leads to another line", h, setKey(f.inner(t), "ticket", ticketFor(t, lineID(0x66), testExpires, 7)), ErrInconsistent},
		{"the body names another target than the ticket", h, setKey(f.inner(t), "target_line_id", lineID(0x66)), ErrInconsistent},
		{"issued after the deadline", h, setKey(f.inner(t), "issued_ms", testExpires+1), ErrInconsistent},
		{"no descriptor digest", h, setKey(f.inner(t), "target_descriptor_digest", make([]byte, 32)), ErrInconsistent},
		{"a target line ID that is too short", h, setKey(f.inner(t), "target_line_id", []byte("short")), ErrInconsistent},
		{"an encryption key as the target's operator", h, setKey(f.inner(t), "target_operator_key", xk), ErrInconsistent},
		{"an unknown schema", h, setKey(f.inner(t), "schema", "yip.card.blue.v2"), ErrNotACard},
		{"a key too many", h, setKey(f.inner(t), "zz", uint64(1)), ErrNotACard},
		{"a key missing", h, setKey(f.inner(t), "grant", nil), ErrNotACard},
		{"a digest of the wrong length", h, setKey(f.inner(t), "target_descriptor_digest", []byte{1, 2, 3}), ErrNotACard},
		{"a grant with a key too many", h, setKey(f.inner(t), "grant", setKey(grantMap(t, f.card.Grant), "zz", uint64(1))), ErrNotACard},
		{"a grant with a key missing", h, setKey(f.inner(t), "grant", setKey(grantMap(t, f.card.Grant), "reader", nil)), ErrNotACard},
	}
	for _, tc := range cases {
		file := sealBlueRaw(t, to, tc.h, tc.inner, f.issuer.PublicKey(), sign)
		_, err := OpenBlue(file, f.machine.find)
		wantErr(t, tc.name, err, tc.want)
	}
	// The outer body.
	file := sealBlueRaw(t, to, h, f.inner(t), f.issuer.PublicKey(), sign, ldrcrypto.MapEntry{Key: "zz", Value: uint64(1)})
	_, err := OpenBlue(file, f.machine.find)
	wantErr(t, "a key too many beside the signature", err, ErrNotACard)
	file = sealBlueRaw(t, to, h, f.inner(t), f.issuer.PublicKey(), func([]byte) []byte { return make([]byte, maxSig+1) })
	_, err = OpenBlue(file, f.machine.find)
	wantErr(t, "a signature that is too long", err, ErrNotACard)
	file = sealBlueRaw(t, to, h, f.inner(t), extraOp.PublicKey(), sign)
	_, err = OpenBlue(file, f.machine.find)
	wantErr(t, "an encryption key as the issuer", err, ErrInconsistent)
}

// The signature is checked over the card's fields as they are when
// VerifyIssuer is called. Whatever is changed after opening, the check fails.
func TestBlueCardChangedAfterOpeningDoesNotVerify(t *testing.T) {
	f := newBlueFixture(t)
	file := f.seal(t)
	otherKey, _ := ldrcrypto.GenerateEd25519Key()
	changes := map[string]func(c *BlueCard){
		"the card ID":           func(c *BlueCard) { c.CardID[0] ^= 1 },
		"the source line":       func(c *BlueCard) { c.SourceLineID[0] ^= 1 },
		"the source credential": func(c *BlueCard) { c.SourceCredID[0] ^= 1 },
		"the ticket":            func(c *BlueCard) { c.Ticket = ticketFor(t, c.TargetLineID, c.ExpiresMS, 99) },
		"the target line": func(c *BlueCard) {
			c.TargetLineID = lineID(0x77)
			c.Ticket = ticketFor(t, c.TargetLineID, c.ExpiresMS, 7)
		},
		"the descriptor digest":    func(c *BlueCard) { c.TargetDescriptorDigest[0] ^= 1 },
		"the target's operator":    func(c *BlueCard) { c.TargetOperatorKey = otherKey.PublicKey() },
		"the workstation name":     func(c *BlueCard) { c.Grant.NamespaceID = "eve-pc" },
		"the actor limit":          func(c *BlueCard) { c.Grant.ActorLimit++ },
		"the reader flag":          func(c *BlueCard) { c.Grant.Reader = !c.Grant.Reader },
		"the capabilities":         func(c *BlueCard) { c.Grant.Capabilities = []string{"a", "b", "c"} },
		"the issue time":           func(c *BlueCard) { c.IssuedMS++ },
		"the deadline":             func(c *BlueCard) { c.ExpiresMS++; c.Ticket = ticketFor(t, c.TargetLineID, c.ExpiresMS, 7) },
		"the issuer":               func(c *BlueCard) { c.IssuerKey = otherKey.PublicKey() },
		"the deadline, ticket not": func(c *BlueCard) { c.ExpiresMS++ },
	}
	for name, change := range changes {
		c, err := OpenBlue(file, f.machine.find)
		if err != nil {
			t.Fatal(err)
		}
		change(&c)
		// Every key is an operator here: only the signature can refuse.
		err = c.VerifyIssuer(func([]byte, ldrcrypto.PublicKey) bool { return true })
		wantErr(t, "after changing "+name, err, ErrIssuer)
	}
	// A copy shares nothing that matters: changing the copy leaves the
	// original good.
	c, err := OpenBlue(file, f.machine.find)
	if err != nil {
		t.Fatal(err)
	}
	cp := c
	cp.Grant.ActorLimit++
	if err := c.VerifyIssuer(f.operators().now); err != nil {
		t.Fatalf("the original after its copy was changed: %v", err)
	}
}

func TestSealBlueRefuses(t *testing.T) {
	stranger := newMachine(t, lineID(0x22))
	otherKey, _ := ldrcrypto.GenerateEd25519Key()
	xKey, _ := ldrcrypto.GenerateX25519Key()
	cases := map[string]func(f *blueFixture, to *Recipient){
		"no card ID":                                 func(f *blueFixture, _ *Recipient) { f.card.CardID = CardID{} },
		"no deadline":                                func(f *blueFixture, _ *Recipient) { f.card.ExpiresMS = 0 },
		"issued after the deadline":                  func(f *blueFixture, _ *Recipient) { f.card.IssuedMS = f.card.ExpiresMS + 1 },
		"a source line ID that is too short":         func(f *blueFixture, _ *Recipient) { f.card.SourceLineID = []byte("short") },
		"a target line ID that is too long":          func(f *blueFixture, _ *Recipient) { f.card.TargetLineID = make([]byte, maxLineID+1) },
		"no source credential":                       func(f *blueFixture, _ *Recipient) { f.card.SourceCredID = [32]byte{} },
		"no descriptor digest":                       func(f *blueFixture, _ *Recipient) { f.card.TargetDescriptorDigest = [32]byte{} },
		"no target operator":                         func(f *blueFixture, _ *Recipient) { f.card.TargetOperatorKey = ldrcrypto.PublicKey{} },
		"an encryption key as the target's operator": func(f *blueFixture, _ *Recipient) { f.card.TargetOperatorKey = xKey.PublicKey() },
		"a ticket for another line": func(f *blueFixture, _ *Recipient) {
			f.card.Ticket = ticketFor(t, lineID(0x66), testExpires, 7)
		},
		"a ticket with another deadline": func(f *blueFixture, _ *Recipient) {
			f.card.Ticket = ticketFor(t, f.card.TargetLineID, testExpires+1, 7)
		},
		"no ticket":                            func(f *blueFixture, _ *Recipient) { f.card.Ticket = "" },
		"a grant without a workstation name":   func(f *blueFixture, _ *Recipient) { f.card.Grant.NamespaceID = "" },
		"another issuer named than the signer": func(f *blueFixture, _ *Recipient) { f.card.IssuerKey = otherKey.PublicKey() },
		// The card names one credential and is sealed to another's keys.
		"sealed to another machine than it names": func(_ *blueFixture, to *Recipient) { *to = stranger.recipient() },
		"the signing key of one machine and the encryption key of another": func(_ *blueFixture, to *Recipient) {
			to.EncryptionKey = stranger.enc.PublicKey()
		},
		"a recipient without keys": func(_ *blueFixture, to *Recipient) { *to = Recipient{} },
	}
	for name, change := range cases {
		f := newBlueFixture(t)
		to := f.machine.recipient()
		change(f, &to)
		file, err := SealBlue(f.card, to, f.issuer)
		if err == nil || file != nil {
			t.Fatalf("%s: sealed", name)
		}
		if !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrInconsistent) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	f := newBlueFixture(t)
	_, err := SealBlue(f.card, f.machine.recipient(), nil)
	wantErr(t, "no issuer", err, ErrInvalid)
	if _, err := SealBlue(BlueCard{}, Recipient{}, f.issuer); err == nil {
		t.Fatal("an empty card was sealed")
	}
	// Naming the signer as issuer is allowed; it is what an opened card says.
	f.card.IssuerKey = f.issuer.PublicKey()
	if _, err := SealBlue(f.card, f.machine.recipient(), f.issuer); err != nil {
		t.Fatalf("with the signer named as issuer: %v", err)
	}
}

// lyingSigner says it is one key and signs with another.
type lyingSigner struct {
	says  ldrcrypto.PublicKey
	signs ldrcrypto.Signer
	// during runs while the card is being signed.
	during func()
}

func (l lyingSigner) PublicKey() ldrcrypto.PublicKey { return l.says }
func (l lyingSigner) SignRaw(msg []byte) ([]byte, error) {
	if l.during != nil {
		l.during()
	}
	return l.signs.SignRaw(msg)
}

func TestSealBlueChecksTheSignatureItWasGiven(t *testing.T) {
	f := newBlueFixture(t)
	other, _ := ldrcrypto.GenerateEd25519Key()
	_, err := SealBlue(f.card, f.machine.recipient(), lyingSigner{says: f.issuer.PublicKey(), signs: other})
	wantErr(t, "a signer that signs with another key than it names", err, ErrIssuer)

	refused := errors.New("the operator did not approve")
	_, err = SealBlue(f.card, f.machine.recipient(), refusingSigner{f.issuer.PublicKey(), refused})
	wantErr(t, "a signer that refuses", err, refused)
}

type refusingSigner struct {
	pub ldrcrypto.PublicKey
	err error
}

func (r refusingSigner) PublicKey() ldrcrypto.PublicKey { return r.pub }
func (r refusingSigner) SignRaw([]byte) ([]byte, error) { return nil, r.err }

// What is checked is what is sealed and what is opened: the caller's own
// slices may change during the call without effect.
func TestCallersBytesAreCopiedOnce(t *testing.T) {
	f := newBlueFixture(t)
	c := f.card
	c.SourceLineID = bytes.Clone(f.card.SourceLineID)
	c.TargetLineID = bytes.Clone(f.card.TargetLineID)
	c.Grant.Capabilities = []string{"a", "b"}
	to := f.machine.recipient()
	to.EncryptionKey = to.EncryptionKey.Clone()
	file, err := SealBlue(c, to, lyingSigner{says: f.issuer.PublicKey(), signs: f.issuer, during: func() {
		// While the operator's key is signing, the caller's values change.
		c.SourceLineID[0] ^= 0xff
		c.TargetLineID[0] ^= 0xff
		c.Grant.Capabilities[0] = "zzz"
		to.EncryptionKey.Bytes[0] ^= 0xff
	}})
	if err != nil {
		t.Fatalf("SealBlue: %v", err)
	}
	got, err := OpenBlue(file, f.machine.find)
	if err != nil {
		t.Fatalf("OpenBlue: %v", err)
	}
	want := f.card
	want.IssuerKey = f.issuer.PublicKey()
	if !sameBlue(got, want) {
		t.Fatalf("sealed %+v, want what was checked: %+v", got, want)
	}
	if err := got.VerifyIssuer(f.operators().now); err != nil {
		t.Fatal(err)
	}

	// Opening: the lookup overwrites the caller's file.
	mine := bytes.Clone(file)
	got, err = OpenBlue(mine, func(line []byte, cred [32]byte) (OpenFunc, error) {
		for i := range mine {
			mine[i] = 0
		}
		return f.machine.find(line, cred)
	})
	if err != nil {
		t.Fatalf("OpenBlue while the caller's bytes change: %v", err)
	}
	if !sameBlue(got, want) {
		t.Fatal("OpenBlue returned something else than the card it was given")
	}
	// The opened card owns its bytes.
	got.SourceLineID[0] ^= 1
	again, err := OpenBlue(file, f.machine.find)
	if err != nil || !sameBlue(again, want) {
		t.Fatalf("a second open: %v", err)
	}
}

func TestPeekHeaderReadsClaimsOnly(t *testing.T) {
	// A header anyone can write: a card that says it expired long ago, with
	// nothing sealed behind it that opens.
	hdr, err := encodeHeader(Header{Color: ColorRed, CardID: CardID{9}, ExpiresMS: 1}, make([]byte, sealfile.NonceSize))
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := sealfile.Prefix(cardKind, hdr)
	if err != nil {
		t.Fatal(err)
	}
	file := append(prefix, make([]byte, 40)...)
	h, err := PeekHeader(file)
	if err != nil || h.ExpiresMS != 1 || h.Color != ColorRed {
		t.Fatalf("PeekHeader: %+v, %v", h, err)
	}
	unlock, _, _ := sealfile.NewString()
	_, err = OpenRed(file, unlock)
	wantErr(t, "a card that is only a header", err, ErrNotOpened)

	bad := map[string]ldrcrypto.Map{
		"an unknown colour": {{Key: "card_id", Value: make([]byte, 16)}, {Key: "color", Value: "green"}, {Key: "expires_ms", Value: uint64(1)}},
		"a red header with a blue card's keys": {{Key: "card_id", Value: make([]byte, 16)}, {Key: "color", Value: ColorRed}, {Key: "expires_ms", Value: uint64(1)},
			{Key: "source_cred_id", Value: make([]byte, 32)}, {Key: "source_line_id", Value: make([]byte, 16)}},
		"a blue header without a source": {{Key: "card_id", Value: make([]byte, 16)}, {Key: "color", Value: ColorBlue}, {Key: "expires_ms", Value: uint64(1)}},
		"a card ID of the wrong length":  {{Key: "card_id", Value: make([]byte, 15)}, {Key: "color", Value: ColorRed}, {Key: "expires_ms", Value: uint64(1)}, {Key: "nonce", Value: make([]byte, 12)}},
		"a nonce of the wrong length":    {{Key: "card_id", Value: make([]byte, 16)}, {Key: "color", Value: ColorRed}, {Key: "expires_ms", Value: uint64(1)}, {Key: "nonce", Value: make([]byte, 11)}},
		"a source line ID that is too short": {{Key: "card_id", Value: make([]byte, 16)}, {Key: "color", Value: ColorBlue}, {Key: "expires_ms", Value: uint64(1)},
			{Key: "source_cred_id", Value: make([]byte, 32)}, {Key: "source_line_id", Value: make([]byte, 15)}},
		"a red header with a key too many": {{Key: "card_id", Value: make([]byte, 16)}, {Key: "color", Value: ColorRed}, {Key: "expires_ms", Value: uint64(1)},
			{Key: "nonce", Value: make([]byte, 12)}, {Key: "zz", Value: uint64(1)}},
		"a blue header with a key too many": {{Key: "card_id", Value: make([]byte, 16)}, {Key: "color", Value: ColorBlue}, {Key: "expires_ms", Value: uint64(1)},
			{Key: "source_cred_id", Value: make([]byte, 32)}, {Key: "source_line_id", Value: make([]byte, 16)}, {Key: "zz", Value: uint64(1)}},
	}
	for name, m := range bad {
		raw, err := ldrcrypto.MarshalCBORWithLimits(m, cardLimits)
		if err != nil {
			t.Fatal(err)
		}
		prefix, err := sealfile.Prefix(cardKind, raw)
		if err != nil {
			t.Fatal(err)
		}
		_, err = PeekHeader(append(prefix, make([]byte, 40)...))
		wantErr(t, name, err, ErrNotACard)
	}
	if _, err := encodeHeader(Header{Color: "green"}, nil); err == nil {
		t.Fatal("a header of an unknown colour was encoded")
	}
}

func TestCardIDsAreRandom(t *testing.T) {
	seen := map[CardID]bool{}
	for i := 0; i < 64; i++ {
		id := newID(t)
		if id == (CardID{}) || seen[id] {
			t.Fatalf("card ID %x repeated or empty", id)
		}
		seen[id] = true
	}
}

func ExampleAcceptKind() {
	fmt.Println(AcceptKind(ColorRed, KindPlain))
	fmt.Println(AcceptKind(ColorBlue, KindBlue))
	fmt.Println(AcceptKind(ColorBlue, KindPlain) != nil)
	// Output:
	// <nil>
	// <nil>
	// true
}
