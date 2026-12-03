package main

// The two identities of the agent's transport, and the checks each end makes
// on the other. Neither end trusts a name, an authority or a date: each pins
// the other's public key, and the handshake itself proves both private keys.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// riaParseOwner reads yip-admin:<64 hex>, the complete Ed25519 public key of
// the one administrator an agent accepts.
func riaParseOwner(s string) (ed25519.PublicKey, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), riaOwnerPrefix)
	if !ok {
		return nil, fmt.Errorf("the administrator's key begins with %s", riaOwnerPrefix)
	}
	key, err := hex.DecodeString(rest)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("the administrator's key is %s followed by 64 hex digits; copy it whole", riaOwnerPrefix)
	}
	return ed25519.PublicKey(key), nil
}

// riaParseLine reads the line an agent prints: yip-ria://<host:port>#<64 hex>.
func riaParseLine(line string) (addr string, pin [sha256.Size]byte, err error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(line), riaScheme)
	if !ok {
		return "", pin, fmt.Errorf("the agent's line begins with %s", riaScheme)
	}
	addr, fp, ok := strings.Cut(rest, "#")
	if !ok || strings.ContainsAny(addr, "/?#@ ") {
		return "", pin, errors.New("the agent's line is an address, a # and a fingerprint; copy it whole")
	}
	if host, port, err := splitHostPortStrict(addr); err != nil || host == "" || port == "" {
		return "", pin, errors.New("the agent's line has no host:port address; copy it whole")
	}
	raw, err := hex.DecodeString(fp)
	if err != nil || len(raw) != sha256.Size {
		return "", pin, errors.New("the fingerprint in the agent's line is 64 hex digits; copy it whole")
	}
	copy(pin[:], raw)
	return addr, pin, nil
}

func splitHostPortStrict(addr string) (host, port string, err error) {
	i := strings.LastIndexByte(addr, ':')
	if i <= 0 || i == len(addr)-1 {
		return "", "", errors.New("missing port")
	}
	host, port = addr[:i], addr[i+1:]
	for _, c := range port {
		if c < '0' || c > '9' {
			return "", "", errors.New("port is not a number")
		}
	}
	return host, port, nil
}

// riaIdentity is the agent's own key together with the one administrator it
// accepts. They are written together, in one create-only file, so there is no
// state in which one exists without the other.
type riaIdentity struct {
	key   ed25519.PrivateKey
	owner ed25519.PublicKey
}

type riaIdentityFile struct {
	V     int    `json:"v"`
	Key   string `json:"agent_key"`
	Owner string `json:"owner"`
}

const riaIdentityTmp = "identity.tmp-"

// riaIsIdentityScratch reports whether name is one riaWriteIdentity gives its
// scratch file: the prefix and sixteen lower-case hex digits.
func riaIsIdentityScratch(name string) bool {
	rest, ok := strings.CutPrefix(name, riaIdentityTmp)
	return ok && len(rest) == 16 && riaLowerHex(rest)
}

// riaLoadOrCreateIdentity returns the identity in dir, making it on a first
// start. A later start with another owner is refused: replacing the owner is
// a separate local step, and nothing here does it.
func riaLoadOrCreateIdentity(dir string, owner ed25519.PublicKey) (riaIdentity, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return riaIdentity{}, err
	}
	// What a first start left behind when it was stopped before its file had
	// a name. It never held an identity anyone was told about. Only names of
	// exactly the form riaWriteIdentity makes are removed: anything else
	// that begins the same way is somebody else's file.
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if riaIsIdentityScratch(e.Name()) && e.Type().IsRegular() {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
	path := filepath.Join(dir, "identity")
	id, err := riaReadIdentity(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := riaWriteIdentity(dir, path, owner, false); err != nil && !errors.Is(err, os.ErrExist) {
			return riaIdentity{}, err
		}
		id, err = riaReadIdentity(path)
	}
	if err != nil {
		return riaIdentity{}, err
	}
	if err := id.acceptsOnly(owner); err != nil {
		return riaIdentity{}, err
	}
	return id, nil
}

// acceptsOnly refuses an owner other than the one this identity was made for.
func (id riaIdentity) acceptsOnly(owner ed25519.PublicKey) error {
	if !bytes.Equal(id.owner, owner) {
		return fmt.Errorf("this folder's agent accepts another administrator, %s%s, and not the one given with --owner", riaOwnerPrefix, hex.EncodeToString(id.owner))
	}
	return nil
}

// riaCheckOwner refuses an owner other than the one a folder's agent already
// accepts. It writes nothing; a folder without an agent accepts any owner.
func riaCheckOwner(dir string, owner ed25519.PublicKey) error {
	id, err := riaReadIdentity(filepath.Join(dir, "identity"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return id.acceptsOnly(owner)
}

func riaReadIdentity(path string) (riaIdentity, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return riaIdentity{}, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return riaIdentity{}, fmt.Errorf("%s must be a file that only this login can read", path)
	}
	raw, err := riaReadBounded(path, 4<<10)
	if err != nil {
		return riaIdentity{}, err
	}
	var f riaIdentityFile
	if err := riaDecodeStrict(raw, &f); err != nil || f.V != 1 {
		return riaIdentity{}, fmt.Errorf("%s is not an agent identity", path)
	}
	seed, e1 := hex.DecodeString(f.Key)
	owner, e2 := hex.DecodeString(f.Owner)
	if e1 != nil || e2 != nil || len(seed) != ed25519.SeedSize || len(owner) != ed25519.PublicKeySize {
		return riaIdentity{}, fmt.Errorf("%s is not an agent identity", path)
	}
	return riaIdentity{key: ed25519.NewKeyFromSeed(seed), owner: ed25519.PublicKey(owner)}, nil
}

// riaDecodeStrict reads exactly one JSON value with no unknown key and
// nothing after it.
func riaDecodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("something follows the value")
	}
	return nil
}

// riaWriteIdentity writes a fresh agent key together with its owner to a
// scratch file, syncs it, and gives it its name. With replace unset the name
// has to be free, as on a first start: a hard link, which fails if the name
// exists. With replace set the file at that name is replaced in one step.
func riaWriteIdentity(dir, path string, owner ed25519.PublicKey, replace bool) error {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(riaIdentityFile{V: 1, Key: hex.EncodeToString(key.Seed()), Owner: hex.EncodeToString(owner)})
	if err != nil {
		return err
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := filepath.Join(dir, riaIdentityTmp+hex.EncodeToString(rnd[:]))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if replace {
		if err := os.Rename(tmp, path); err != nil {
			return err
		}
	} else if err := riaLinkIdentity(tmp, path); err != nil {
		return err
	}
	return wizardSyncDir(dir)
}

// riaLinkIdentity gives the identity file its name. Tests stop here to stand
// for an agent killed before the file was linked.
var riaLinkIdentity = os.Link

var (
	riaCertNotBefore = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	riaCertNotAfter  = time.Date(2120, 1, 1, 0, 0, 0, 0, time.UTC)
)

// riaSelfSigned makes the certificate that carries an Ed25519 key through a
// TLS handshake. Its name and dates are not trusted by anyone.
func riaSelfSigned(key ed25519.PrivateKey, name string, usage x509.ExtKeyUsage) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    riaCertNotBefore,
		NotAfter:     riaCertNotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// riaCheckTransport is what both ends require of a finished handshake before
// they look at the other's key: TLS 1.3, the agent's protocol name, a full
// handshake and not a resumed one, and a certificate from the other end.
func riaCheckTransport(cs tls.ConnectionState) (*x509.Certificate, error) {
	switch {
	case cs.Version != tls.VersionTLS13:
		return nil, errors.New("yip-ria: not TLS 1.3")
	case cs.NegotiatedProtocol != riaALPN:
		return nil, errors.New("yip-ria: the other end does not speak " + riaALPN)
	case cs.DidResume:
		return nil, errors.New("yip-ria: a resumed session is not accepted")
	case len(cs.PeerCertificates) == 0:
		return nil, errors.New("yip-ria: the other end presented no key")
	}
	return cs.PeerCertificates[0], nil
}

// riaServerTLS is the agent's side. It accepts a client only if the public
// key of its certificate is the owner's, byte for byte.
func riaServerTLS(id riaIdentity) (cfg *tls.Config, fingerprint string, err error) {
	cert, err := riaSelfSigned(id.key, "yip-ria", x509.ExtKeyUsageServerAuth)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(cert.Leaf.RawSubjectPublicKeyInfo)
	owner := bytes.Clone(id.owner)
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{riaALPN},
		// Any certificate is taken into the handshake, which proves its key;
		// which key it is, is decided below.
		ClientAuth:             tls.RequireAnyClientCert,
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			leaf, err := riaCheckTransport(cs)
			if err != nil {
				return err
			}
			pub, ok := leaf.PublicKey.(ed25519.PublicKey)
			if !ok || subtle.ConstantTimeCompare(pub, owner) != 1 {
				return errors.New("yip-ria: not the administrator this agent accepts")
			}
			return nil
		},
	}, hex.EncodeToString(sum[:]), nil
}

// riaClientTLS is the board's side. It accepts an agent only if the SHA-256
// of its certificate's public key info is the pasted fingerprint. cert is the
// host-control key's certificate, whose private key stays in the vault.
func riaClientTLS(cert tls.Certificate, pin [sha256.Size]byte) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{riaALPN},
		// No session cache: every connection is a full handshake.
		ClientSessionCache: nil,
		// The library's own verification goes by names, authorities and
		// dates, none of which is trusted here. The pin below replaces it.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			leaf, err := riaCheckTransport(cs)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(sum[:], pin[:]) != 1 {
				return errRIAWrongAgent
			}
			return nil
		},
	}
}

// errRIAWrongAgent reports an agent whose key is not the one in the pasted
// line.
var errRIAWrongAgent = errors.New("yip-ria: this is not the agent whose line was pasted")
