package ldrvault

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/apology-is-policy/yip/internal/sealfile"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

const (
	bodySchema       = "yip.vault.body.v1"
	signingKeySchema = "ldr.signing-key.v1"
	credKeysSchema   = "ldr.credential-keys.v1"

	kindOperator    = "operator"
	kindCredential  = "credential"
	kindEpoch       = "epoch"
	kindHostControl = "host-control"

	minLineID    = 16
	maxLineID    = 64
	maxStateName = 200
	maxStateData = 1 << 20
)

// sigKey is a signing key held by a vault. The secret is the existing private
// encoding: a 32-byte seed for Ed25519, an x509 EC private key for P-256.
type sigKey struct {
	alg    string
	secret []byte
	pub    ldrcrypto.PublicKey
	ed     ed25519.PrivateKey
	p256   *ldrcrypto.ECDSAP256PrivateKey
}

func newSigKey(alg string) (*sigKey, error) {
	switch alg {
	case "", ldrcrypto.AlgEd25519:
		seed := make([]byte, ed25519.SeedSize)
		if _, err := io.ReadFull(rand.Reader, seed); err != nil {
			return nil, err
		}
		return sigKeyFromSecret(ldrcrypto.AlgEd25519, seed)
	case ldrcrypto.AlgECDSAP256:
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			return nil, err
		}
		return sigKeyFromSecret(alg, der)
	default:
		return nil, fmt.Errorf("%w: %q", ldrcrypto.ErrUnsupportedAlgorithm, alg)
	}
}

func sigKeyFromSecret(alg string, secret []byte) (*sigKey, error) {
	k := &sigKey{alg: alg, secret: bytes.Clone(secret)}
	switch alg {
	case ldrcrypto.AlgEd25519:
		if len(secret) != ed25519.SeedSize {
			return nil, fmt.Errorf("%w: ed25519 seed length", ldrcrypto.ErrInvalidKey)
		}
		k.ed = ed25519.NewKeyFromSeed(k.secret)
		k.pub = ldrcrypto.PublicKey{Alg: alg, Bytes: bytes.Clone(k.ed.Public().(ed25519.PublicKey))}
	case ldrcrypto.AlgECDSAP256:
		priv, err := x509.ParseECPrivateKey(secret)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ldrcrypto.ErrInvalidKey, err)
		}
		p, err := ldrcrypto.NewECDSAP256PrivateKey(priv)
		if err != nil {
			return nil, err
		}
		k.p256 = p
		k.pub = p.PublicKey()
	default:
		return nil, fmt.Errorf("%w: %q", ldrcrypto.ErrUnsupportedAlgorithm, alg)
	}
	if err := k.pub.ValidateSigningKey(); err != nil {
		return nil, err
	}
	return k, nil
}

func (k *sigKey) signRaw(msg []byte) ([]byte, error) {
	if k.ed != nil {
		return ed25519.Sign(k.ed, msg), nil
	}
	if k.p256 != nil {
		return k.p256.SignRaw(msg)
	}
	return nil, ErrLocked
}

func (k *sigKey) clone() *sigKey {
	c, err := sigKeyFromSecret(k.alg, k.secret)
	if err != nil {
		// The secret was valid when this key was built; it cannot fail now.
		panic("ldrvault: stored signing key no longer parses: " + err.Error())
	}
	return c
}

// wipe overwrites what this package can reach. The parsed P-256 key lives in
// the standard library's types and is only dropped.
func (k *sigKey) wipe() {
	sealfile.Wipe(k.secret)
	sealfile.Wipe(k.ed)
	k.ed = nil
	k.p256 = nil
}

func (k *sigKey) encode() ([]byte, error) {
	pub, err := k.pub.ToCBOR()
	if err != nil {
		return nil, err
	}
	return ldrcrypto.MarshalCBOR(ldrcrypto.Map{
		{Key: "alg", Value: k.alg},
		{Key: "pub", Value: pub},
		{Key: "schema", Value: signingKeySchema},
		{Key: "secret", Value: k.secret},
		{Key: "v", Value: uint64(1)},
	})
}

func decodeSigKey(raw []byte) (*sigKey, error) {
	dec, err := ldrcrypto.UnmarshalCBORDefault(raw)
	if err != nil {
		return nil, err
	}
	m, ok := dec.(map[string]any)
	if !ok {
		return nil, errors.New("signing key is not a map")
	}
	if err := ldrcrypto.RequireExactKeys(m, []string{"alg", "pub", "schema", "secret", "v"}); err != nil {
		return nil, err
	}
	if s, _ := ldrcrypto.MapString(m, "schema"); s != signingKeySchema {
		return nil, errors.New("unexpected signing key schema")
	}
	if v, err := ldrcrypto.MapUint(m, "v"); err != nil || v != 1 {
		return nil, errors.New("unexpected signing key version")
	}
	alg, err := ldrcrypto.MapString(m, "alg")
	if err != nil {
		return nil, err
	}
	secret, err := ldrcrypto.MapBytes(m, "secret")
	if err != nil {
		return nil, err
	}
	pub, err := ldrcrypto.ParsePublicKey(m["pub"])
	if err != nil {
		return nil, err
	}
	k, err := sigKeyFromSecret(alg, secret)
	if err != nil {
		return nil, err
	}
	if !k.pub.Equal(pub) {
		k.wipe()
		return nil, errors.New("signing key does not match its recorded public key")
	}
	return k, nil
}

type operatorEntry struct {
	line []byte
	key  *sigKey
}

type hostEntry struct {
	ref HostRef
	key *sigKey
}

type credEntry struct {
	line   []byte
	sig    *sigKey
	enc    []byte // 32-byte X25519 private key
	encPub ldrcrypto.PublicKey
	credID [32]byte
}

func (c *credEntry) encPriv() (*ldrcrypto.X25519PrivateKey, error) {
	return ldrcrypto.NewX25519PrivateKey(c.enc)
}

func (c *credEntry) encode() ([]byte, error) {
	sigPub, err := c.sig.pub.ToCBOR()
	if err != nil {
		return nil, err
	}
	encPub, err := c.encPub.ToCBOR()
	if err != nil {
		return nil, err
	}
	return ldrcrypto.MarshalCBOR(ldrcrypto.Map{
		{Key: "cred_id", Value: c.credID[:]},
		{Key: "enc_pub", Value: encPub},
		{Key: "enc_secret", Value: c.enc},
		{Key: "schema", Value: credKeysSchema},
		{Key: "sig_alg", Value: c.sig.alg},
		{Key: "sig_pub", Value: sigPub},
		{Key: "sig_secret", Value: c.sig.secret},
		{Key: "v", Value: uint64(1)},
	})
}

func newCredEntry(line []byte, sig *sigKey, encSecret []byte) (*credEntry, error) {
	priv, err := ldrcrypto.NewX25519PrivateKey(encSecret)
	if err != nil {
		return nil, err
	}
	encPub := priv.PublicKey()
	cid, err := ldrcrypto.DeriveCredID(sig.pub, encPub)
	if err != nil {
		return nil, err
	}
	return &credEntry{line: bytes.Clone(line), sig: sig, enc: bytes.Clone(encSecret), encPub: encPub, credID: cid}, nil
}

func decodeCredEntry(line, raw []byte) (*credEntry, error) {
	dec, err := ldrcrypto.UnmarshalCBORDefault(raw)
	if err != nil {
		return nil, err
	}
	m, ok := dec.(map[string]any)
	if !ok {
		return nil, errors.New("credential is not a map")
	}
	if err := ldrcrypto.RequireExactKeys(m, []string{"cred_id", "enc_pub", "enc_secret", "schema", "sig_alg", "sig_pub", "sig_secret", "v"}); err != nil {
		return nil, err
	}
	if s, _ := ldrcrypto.MapString(m, "schema"); s != credKeysSchema {
		return nil, errors.New("unexpected credential schema")
	}
	if v, err := ldrcrypto.MapUint(m, "v"); err != nil || v != 1 {
		return nil, errors.New("unexpected credential version")
	}
	sigAlg, e1 := ldrcrypto.MapString(m, "sig_alg")
	sigSecret, e2 := ldrcrypto.MapBytes(m, "sig_secret")
	encSecret, e3 := ldrcrypto.MapBytesLen(m, "enc_secret", 32)
	cid, e4 := ldrcrypto.MapBytesLen(m, "cred_id", 32)
	sigPub, e5 := ldrcrypto.ParsePublicKey(m["sig_pub"])
	encPub, e6 := ldrcrypto.ParsePublicKey(m["enc_pub"])
	if err := errors.Join(e1, e2, e3, e4, e5, e6); err != nil {
		return nil, err
	}
	sig, err := sigKeyFromSecret(sigAlg, sigSecret)
	if err != nil {
		return nil, err
	}
	c, err := newCredEntry(line, sig, encSecret)
	if err != nil {
		sig.wipe()
		return nil, err
	}
	if !c.sig.pub.Equal(sigPub) || !c.encPub.Equal(encPub) || !bytes.Equal(c.credID[:], cid) {
		c.wipe()
		return nil, errors.New("credential does not match its recorded public keys")
	}
	return c, nil
}

func (c *credEntry) wipe() {
	c.sig.wipe()
	sealfile.Wipe(c.enc)
}

type epochEntry struct {
	line   []byte
	credID [32]byte
	gen    uint64
	epoch  uint64
	key    []byte
}

// body is everything a vault seals. A body that a session has published is
// never changed: a transaction works on a copy and the session swaps it in.
type body struct {
	operators map[string]*operatorEntry
	hosts     map[HostRef]*hostEntry
	creds     map[string]*credEntry
	epochs    map[string]*epochEntry
	state     map[string][]byte
}

func newBody() *body {
	return &body{
		operators: map[string]*operatorEntry{},
		hosts:     map[HostRef]*hostEntry{},
		creds:     map[string]*credEntry{},
		epochs:    map[string]*epochEntry{},
		state:     map[string][]byte{},
	}
}

func validLine(line []byte) error {
	if len(line) < minLineID || len(line) > maxLineID {
		return fmt.Errorf("%w: line ID of %d bytes", ErrInvalid, len(line))
	}
	return nil
}

func operatorIndex(line []byte, pub ldrcrypto.PublicKey) string {
	return hex.EncodeToString(line) + "|" + pub.Alg + "|" + hex.EncodeToString(pub.Bytes)
}

func credIndex(line []byte, credID [32]byte) string {
	return hex.EncodeToString(line) + "|" + hex.EncodeToString(credID[:])
}

func epochIndex(line []byte, credID [32]byte, gen, epoch uint64) string {
	return fmt.Sprintf("%s|%020d|%020d", credIndex(line, credID), gen, epoch)
}

func (b *body) clone() *body {
	c := newBody()
	for k, v := range b.operators {
		c.operators[k] = &operatorEntry{line: bytes.Clone(v.line), key: v.key.clone()}
	}
	for k, v := range b.hosts {
		c.hosts[k] = &hostEntry{ref: v.ref, key: v.key.clone()}
	}
	for k, v := range b.creds {
		c.creds[k] = &credEntry{line: bytes.Clone(v.line), sig: v.sig.clone(), enc: bytes.Clone(v.enc), encPub: v.encPub.Clone(), credID: v.credID}
	}
	for k, v := range b.epochs {
		c.epochs[k] = &epochEntry{line: bytes.Clone(v.line), credID: v.credID, gen: v.gen, epoch: v.epoch, key: bytes.Clone(v.key)}
	}
	for k, v := range b.state {
		c.state[k] = bytes.Clone(v)
	}
	return c
}

func (b *body) wipe() {
	for _, v := range b.operators {
		v.key.wipe()
	}
	for _, v := range b.hosts {
		v.key.wipe()
	}
	for _, v := range b.creds {
		v.wipe()
	}
	for _, v := range b.epochs {
		sealfile.Wipe(v.key)
	}
	for _, v := range b.state {
		sealfile.Wipe(v)
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func keyEntry(kind string, ref ldrcrypto.Map, data []byte) ldrcrypto.Map {
	return ldrcrypto.Map{
		{Key: "data", Value: data},
		{Key: "kind", Value: kind},
		{Key: "ref", Value: ref},
	}
}

func (b *body) encode() ([]byte, error) {
	keys := make([]any, 0, len(b.operators)+len(b.hosts)+len(b.creds)+len(b.epochs))
	for _, k := range sortedKeys(b.operators) {
		e := b.operators[k]
		data, err := e.key.encode()
		if err != nil {
			return nil, err
		}
		pub, err := e.key.pub.ToCBOR()
		if err != nil {
			return nil, err
		}
		keys = append(keys, keyEntry(kindOperator, ldrcrypto.Map{{Key: "key", Value: pub}, {Key: "line", Value: e.line}}, data))
	}
	hostRefs := make([]string, 0, len(b.hosts))
	for h := range b.hosts {
		hostRefs = append(hostRefs, string(h[:]))
	}
	sort.Strings(hostRefs)
	for _, hr := range hostRefs {
		e := b.hosts[HostRef([]byte(hr))]
		data, err := e.key.encode()
		if err != nil {
			return nil, err
		}
		keys = append(keys, keyEntry(kindHostControl, ldrcrypto.Map{{Key: "host", Value: e.ref[:]}}, data))
	}
	for _, k := range sortedKeys(b.creds) {
		e := b.creds[k]
		data, err := e.encode()
		if err != nil {
			return nil, err
		}
		keys = append(keys, keyEntry(kindCredential, ldrcrypto.Map{{Key: "cred_id", Value: e.credID[:]}, {Key: "line", Value: e.line}}, data))
	}
	for _, k := range sortedKeys(b.epochs) {
		e := b.epochs[k]
		keys = append(keys, keyEntry(kindEpoch, ldrcrypto.Map{
			{Key: "cred_id", Value: e.credID[:]},
			{Key: "epoch", Value: e.epoch},
			{Key: "generation", Value: e.gen},
			{Key: "line", Value: e.line},
		}, e.key))
	}
	state := make(ldrcrypto.Map, 0, len(b.state))
	for _, k := range sortedKeys(b.state) {
		state = append(state, ldrcrypto.MapEntry{Key: k, Value: b.state[k]})
	}
	return ldrcrypto.MarshalCBORWithLimits(ldrcrypto.Map{
		{Key: "keys", Value: keys},
		{Key: "schema", Value: bodySchema},
		{Key: "state", Value: state},
	}, bodyLimits)
}

func decodeBody(raw []byte, role Role) (*body, error) {
	dec, err := ldrcrypto.UnmarshalCBOR(raw, bodyLimits)
	if err != nil {
		return nil, err
	}
	m, ok := dec.(map[string]any)
	if !ok {
		return nil, errors.New("body is not a map")
	}
	if err := ldrcrypto.RequireExactKeys(m, []string{"keys", "schema", "state"}); err != nil {
		return nil, err
	}
	if s, _ := ldrcrypto.MapString(m, "schema"); s != bodySchema {
		return nil, errors.New("unexpected body schema")
	}
	arr, err := ldrcrypto.MapArray(m, "keys")
	if err != nil {
		return nil, err
	}
	b := newBody()
	fail := func(err error) (*body, error) {
		b.wipe()
		return nil, err
	}
	for _, item := range arr {
		em, ok := item.(map[string]any)
		if !ok {
			return fail(errors.New("key entry is not a map"))
		}
		if err := ldrcrypto.RequireExactKeys(em, []string{"data", "kind", "ref"}); err != nil {
			return fail(err)
		}
		kind, e1 := ldrcrypto.MapString(em, "kind")
		data, e2 := ldrcrypto.MapBytes(em, "data")
		ref, e3 := ldrcrypto.MapSubmap(em, "ref")
		if err := errors.Join(e1, e2, e3); err != nil {
			return fail(err)
		}
		if err := b.decodeKeyEntry(role, kind, ref, data); err != nil {
			return fail(fmt.Errorf("%s entry: %w", kind, err))
		}
	}
	// An epoch key belongs to a credential that is in the same vault.
	for _, e := range b.epochs {
		if _, ok := b.creds[credIndex(e.line, e.credID)]; !ok {
			return fail(errors.New("epoch key without its credential"))
		}
	}
	state, err := ldrcrypto.MapSubmap(m, "state")
	if err != nil {
		return fail(err)
	}
	for name, v := range state {
		data, ok := v.([]byte)
		if !ok || validStateName(name) != nil || len(data) > maxStateData {
			return fail(errors.New("invalid state entry"))
		}
		b.state[name] = bytes.Clone(data)
	}
	return b, nil
}

func (b *body) decodeKeyEntry(role Role, kind string, ref map[string]any, data []byte) error {
	switch kind {
	case kindOperator:
		if role != RoleAdmin {
			return errors.New("not allowed in this role")
		}
		if err := ldrcrypto.RequireExactKeys(ref, []string{"key", "line"}); err != nil {
			return err
		}
		line, err := ldrcrypto.MapBytes(ref, "line")
		if err != nil {
			return err
		}
		if err := validLine(line); err != nil {
			return err
		}
		pub, err := ldrcrypto.ParsePublicKey(ref["key"])
		if err != nil {
			return err
		}
		k, err := decodeSigKey(data)
		if err != nil {
			return err
		}
		idx := operatorIndex(line, k.pub)
		if _, dup := b.operators[idx]; dup || !k.pub.Equal(pub) {
			k.wipe()
			return errors.New("duplicate or mismatched reference")
		}
		b.operators[idx] = &operatorEntry{line: bytes.Clone(line), key: k}
	case kindHostControl:
		if role != RoleAdmin {
			return errors.New("not allowed in this role")
		}
		if err := ldrcrypto.RequireExactKeys(ref, []string{"host"}); err != nil {
			return err
		}
		h, err := ldrcrypto.MapBytesLen(ref, "host", len(HostRef{}))
		if err != nil {
			return err
		}
		k, err := decodeSigKey(data)
		if err != nil {
			return err
		}
		hr := HostRef(h)
		if _, dup := b.hosts[hr]; dup || k.alg != ldrcrypto.AlgEd25519 {
			k.wipe()
			return errors.New("duplicate reference or wrong algorithm")
		}
		b.hosts[hr] = &hostEntry{ref: hr, key: k}
	case kindCredential:
		if err := ldrcrypto.RequireExactKeys(ref, []string{"cred_id", "line"}); err != nil {
			return err
		}
		line, e1 := ldrcrypto.MapBytes(ref, "line")
		cid, e2 := ldrcrypto.MapBytesLen(ref, "cred_id", 32)
		if err := errors.Join(e1, e2); err != nil {
			return err
		}
		if err := validLine(line); err != nil {
			return err
		}
		c, err := decodeCredEntry(line, data)
		if err != nil {
			return err
		}
		idx := credIndex(line, c.credID)
		if _, dup := b.creds[idx]; dup || !bytes.Equal(cid, c.credID[:]) {
			c.wipe()
			return errors.New("duplicate or mismatched reference")
		}
		b.creds[idx] = c
	case kindEpoch:
		if err := ldrcrypto.RequireExactKeys(ref, []string{"cred_id", "epoch", "generation", "line"}); err != nil {
			return err
		}
		line, e1 := ldrcrypto.MapBytes(ref, "line")
		cid, e2 := ldrcrypto.MapBytesLen(ref, "cred_id", 32)
		gen, e3 := ldrcrypto.MapUint(ref, "generation")
		epoch, e4 := ldrcrypto.MapUint(ref, "epoch")
		if err := errors.Join(e1, e2, e3, e4); err != nil {
			return err
		}
		if err := validLine(line); err != nil {
			return err
		}
		if len(data) != ldrcrypto.EpochKeySize {
			return errors.New("epoch key length")
		}
		idx := epochIndex(line, [32]byte(cid), gen, epoch)
		if _, dup := b.epochs[idx]; dup {
			return errors.New("duplicate reference")
		}
		b.epochs[idx] = &epochEntry{line: bytes.Clone(line), credID: [32]byte(cid), gen: gen, epoch: epoch, key: bytes.Clone(data)}
	default:
		return errors.New("unknown kind")
	}
	return nil
}

func validStateName(name string) error {
	if name == "" || len(name) > maxStateName {
		return fmt.Errorf("%w: state name length", ErrInvalid)
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; c < 0x21 || c > 0x7e {
			return fmt.Errorf("%w: state name must be printable ASCII without spaces", ErrInvalid)
		}
	}
	return nil
}
