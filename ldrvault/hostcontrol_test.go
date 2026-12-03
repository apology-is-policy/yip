package ldrvault

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/ldrcrypto"
)

func newHost(t *testing.T, s *Session) (HostRef, HostControl) {
	t.Helper()
	var ref HostRef
	var pub ldrcrypto.PublicKey
	update(t, s, func(tx *Tx) (err error) {
		ref, pub, err = tx.NewHostControl()
		return err
	})
	h, err := s.HostControl(ref)
	if err != nil {
		t.Fatalf("HostControl: %v", err)
	}
	if !h.PublicKey().Equal(pub) || pub.Alg != ldrcrypto.AlgEd25519 {
		t.Fatal("the handle names another key")
	}
	return ref, h
}

// plainCert is an ordinary self-signed Ed25519 certificate, standing in for the
// other end of the connection.
func plainCert(t *testing.T) (tls.Certificate, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "yip-agent"},
		NotBefore:    certNotBefore,
		NotAfter:     certNotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pub
}

// pin accepts exactly one Ed25519 public key as the peer and nothing else.
func pin(want ed25519.PublicKey) func([][]byte, [][]*x509.Certificate) error {
	return func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) != 1 {
			return errors.New("expected one certificate")
		}
		c, err := x509.ParseCertificate(raw[0])
		if err != nil {
			return err
		}
		got, ok := c.PublicKey.(ed25519.PublicKey)
		if !ok || !bytes.Equal(got, want) {
			return errors.New("the peer is not the pinned key")
		}
		return nil
	}
}

// handshake runs a TLS handshake over an in-memory connection and one message
// from server to client, so both ends have finished.
func handshake(t *testing.T, clientCfg, serverCfg *tls.Config) (clientErr, serverErr error, version uint16) {
	t.Helper()
	cc, sc := net.Pipe()
	defer cc.Close()
	defer sc.Close()
	client, server := tls.Client(cc, clientCfg), tls.Server(sc, serverCfg)
	ctx, cancel := context.WithTimeout(bg, 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		err := server.HandshakeContext(ctx)
		if err == nil {
			_, err = server.Write([]byte("ok"))
		} else {
			_ = sc.Close()
		}
		done <- err
	}()
	clientErr = client.HandshakeContext(ctx)
	if clientErr == nil {
		buf := make([]byte, 2)
		_, clientErr = io.ReadFull(client, buf)
	}
	if clientErr != nil {
		_ = cc.Close()
	}
	serverErr = <-done
	return clientErr, serverErr, client.ConnectionState().Version
}

// mentions reports whether a handshake error is the vault's refusal. Go's
// TLS 1.3 code turns the signer's error into text ("tls: failed to sign
// handshake: ..."), so errors.Is does not see through it. Callers must not
// rely on errors.Is for a handshake error; they ask the session instead.
func mentions(err, want error) bool {
	return err != nil && (errors.Is(err, want) || strings.Contains(err.Error(), want.Error()))
}

// This test pins what Go's TLS code hands a certificate's private key in a
// TLS 1.3 client handshake. The signer in hostcontrol.go signs that one shape
// and nothing else, so a Go release that changes the shape fails here, loudly,
// and not on somebody's desk.
func TestHostControlKeySignsATLS13ClientHandshake(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleAdmin)
	_, hc := newHost(t, s)
	cert, err := hc.TLSCertificate()
	if err != nil {
		t.Fatalf("TLSCertificate: %v", err)
	}
	hostPub := ed25519.PublicKey(hc.PublicKey().Bytes)
	if got, ok := cert.Leaf.PublicKey.(ed25519.PublicKey); !ok || !bytes.Equal(got, hostPub) {
		t.Fatal("the certificate is for another key")
	}
	if _, isKey := cert.PrivateKey.(ed25519.PrivateKey); isKey {
		t.Fatal("the certificate carries the private key itself")
	}
	if _, canDecrypt := cert.PrivateKey.(crypto.Decrypter); canDecrypt {
		t.Fatal("the certificate's key can decrypt")
	}
	if len(cert.SupportedSignatureAlgorithms) != 1 || cert.SupportedSignatureAlgorithms[0] != tls.Ed25519 {
		t.Fatalf("the certificate offers %v", cert.SupportedSignatureAlgorithms)
	}

	agentCert, agentPub := plainCert(t)
	clientCfg := func() *tls.Config {
		return &tls.Config{
			Certificates:          []tls.Certificate{cert},
			InsecureSkipVerify:    true, // the peer is pinned by key below, not by name or authority
			VerifyPeerCertificate: pin(agentPub),
			MinVersion:            tls.VersionTLS13,
		}
	}
	serverCfg := func() *tls.Config {
		return &tls.Config{
			Certificates:          []tls.Certificate{agentCert},
			ClientAuth:            tls.RequireAnyClientCert,
			VerifyPeerCertificate: pin(hostPub),
			MinVersion:            tls.VersionTLS13,
		}
	}

	cErr, sErr, version := handshake(t, clientCfg(), serverCfg())
	if cErr != nil || sErr != nil {
		t.Fatalf("TLS 1.3 handshake with the host-control key: client %v, server %v", cErr, sErr)
	}
	if version != tls.VersionTLS13 {
		t.Fatalf("negotiated version %x", version)
	}

	// A server that pins another key refuses this one.
	_, otherPub := plainCert(t)
	wrongPin := serverCfg()
	wrongPin.VerifyPeerCertificate = pin(otherPub)
	if cErr, sErr, _ := handshake(t, clientCfg(), wrongPin); cErr == nil || sErr == nil {
		t.Fatalf("a server pinning another key accepted: client %v, server %v", cErr, sErr)
	}

	// TLS 1.2 asks the key to sign the whole handshake so far, which is not the
	// one shape this key signs.
	old := clientCfg()
	old.MinVersion = tls.VersionTLS12
	oldServer := serverCfg()
	oldServer.MinVersion, oldServer.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	if cErr, _, _ := handshake(t, old, oldServer); !mentions(cErr, ErrScope) {
		t.Fatalf("TLS 1.2 client handshake: got %v, want ErrScope", cErr)
	}

	// The key does not prove a server: that is another context string.
	asServer := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	plainClient := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}
	if cErr, sErr, _ := handshake(t, plainClient, asServer); cErr == nil || !mentions(sErr, ErrScope) {
		t.Fatalf("host-control key as a server: client %v, server %v, want ErrScope on the server", cErr, sErr)
	}

	// After locking, the same certificate no longer completes a handshake.
	mustLock(t, s)
	if cErr, _, _ := handshake(t, clientCfg(), serverCfg()); !mentions(cErr, ErrLocked) {
		t.Fatalf("handshake after Lock: got %v, want ErrLocked", cErr)
	}
	if _, err := hc.TLSCertificate(); !errors.Is(err, ErrLocked) {
		t.Fatalf("TLSCertificate after Lock: got %v, want ErrLocked", err)
	}
	select {
	case <-hc.Done():
	default:
		t.Fatal("the handle's Done is not closed after Lock")
	}
}

func verifyMessage(context string, sep byte, digest []byte) []byte {
	m := bytes.Repeat([]byte{0x20}, 64)
	m = append(m, context...)
	m = append(m, sep)
	return append(m, digest...)
}

func TestHostControlSignerRefusesEverythingElse(t *testing.T) {
	s := mustCreate(t, vaultPath(t), RoleAdmin)
	ref, hc := newHost(t, s)
	cert, err := hc.TLSCertificate()
	if err != nil {
		t.Fatal(err)
	}
	signer := cert.PrivateKey.(crypto.Signer)
	pub := signer.Public().(ed25519.PublicKey)
	const client = "TLS 1.3, client CertificateVerify"
	const server = "TLS 1.3, server CertificateVerify"

	for _, n := range []int{32, 48} {
		msg := verifyMessage(client, 0, bytes.Repeat([]byte{0xab}, n))
		sig, err := signer.Sign(rand.Reader, msg, crypto.Hash(0))
		if err != nil {
			t.Fatalf("%d-byte transcript digest: %v", n, err)
		}
		if !ed25519.Verify(pub, msg, sig) {
			t.Fatalf("%d-byte transcript digest: the signature does not verify", n)
		}
	}

	good := verifyMessage(client, 0, make([]byte, 32))
	noSpace := bytes.Clone(good)
	noSpace[0] = 0
	lastSpace := bytes.Clone(good)
	lastSpace[63] = 0x21
	shifted := append([]byte{0x20}, good[:len(good)-1]...)
	refused := map[string][]byte{
		"the server's context":       verifyMessage(server, 0, make([]byte, 32)),
		"another separator":          verifyMessage(client, 1, make([]byte, 32)),
		"a first byte not a space":   noSpace,
		"a 64th byte not a space":    lastSpace,
		"65 spaces":                  shifted,
		"an empty digest":            verifyMessage(client, 0, nil),
		"a 31-byte digest":           verifyMessage(client, 0, make([]byte, 31)),
		"a 33-byte digest":           verifyMessage(client, 0, make([]byte, 33)),
		"a 47-byte digest":           verifyMessage(client, 0, make([]byte, 47)),
		"a 49-byte digest":           verifyMessage(client, 0, make([]byte, 49)),
		"a 64-byte digest":           verifyMessage(client, 0, make([]byte, 64)),
		"a line signing message":     precommit(t, ldrcrypto.PurposeSessionAuth, []byte("x")),
		"an intent signing message":  precommit(t, ldrcrypto.PurposeIntentSignatureDigest, []byte("x")),
		"an empty message":           nil,
		"a context in another case":  verifyMessage("tls 1.3, client certificateverify", 0, make([]byte, 32)),
		"a context one byte shorter": verifyMessage(client[:len(client)-1], 0, make([]byte, 33)),
	}
	for name, msg := range refused {
		if _, err := signer.Sign(rand.Reader, msg, crypto.Hash(0)); !errors.Is(err, ErrScope) {
			t.Fatalf("%s: got %v, want ErrScope", name, err)
		}
	}
	options := map[string]crypto.SignerOpts{
		"no options":                nil,
		"SHA-256":                   crypto.SHA256,
		"SHA-512":                   crypto.SHA512,
		"Ed25519 options":           &ed25519.Options{},
		"Ed25519ph":                 &ed25519.Options{Hash: crypto.SHA512},
		"Ed25519ctx":                &ed25519.Options{Context: "x"},
		"options that claim a hash": crypto.SHA384,
	}
	for name, opts := range options {
		if _, err := signer.Sign(rand.Reader, good, opts); !errors.Is(err, ErrScope) {
			t.Fatalf("%s: got %v, want ErrScope", name, err)
		}
	}

	// A removed key stops signing; the handle and the certificate stay behind
	// and are of no use.
	update(t, s, func(tx *Tx) error { return tx.RemoveHostControl(ref) })
	if _, err := signer.Sign(rand.Reader, good, crypto.Hash(0)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after the key was removed: got %v, want ErrNotFound", err)
	}
	if _, err := s.HostControl(ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("HostControl after removal: got %v, want ErrNotFound", err)
	}
	err = s.Update(func(tx *Tx) error { return tx.RemoveHostControl(ref) })
	wantErr(t, "removing twice", err, ErrNotFound)
}

func TestHostControlKeysArePerHostAndSurviveUnlock(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	ref1, h1 := newHost(t, s)
	ref2, h2 := newHost(t, s)
	if ref1 == ref2 || h1.PublicKey().Equal(h2.PublicKey()) {
		t.Fatal("two hosts share a reference or a key")
	}
	mustLock(t, s)

	s = mustUnlock(t, path, RoleAdmin, testPassword)
	again, err := s.HostControl(ref1)
	if err != nil {
		t.Fatalf("HostControl after unlock: %v", err)
	}
	if !again.PublicKey().Equal(h1.PublicKey()) {
		t.Fatal("the key changed across lock and unlock")
	}
	cert, err := again.TLSCertificate()
	if err != nil {
		t.Fatal(err)
	}
	msg := verifyMessage("TLS 1.3, client CertificateVerify", 0, make([]byte, 32))
	sig, err := cert.PrivateKey.(crypto.Signer).Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(h1.PublicKey().Bytes), msg, sig) {
		t.Fatal("the signature is not by the key made before locking")
	}
	// The handle from the earlier session stays refused; it does not come back
	// to life with the new session.
	if _, err := h1.TLSCertificate(); !errors.Is(err, ErrLocked) {
		t.Fatalf("a handle of the earlier session: got %v, want ErrLocked", err)
	}
}
