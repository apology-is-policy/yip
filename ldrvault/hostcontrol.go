package ldrvault

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"time"

	"github.com/apology-is-policy/yip/ldrcrypto"
)

// HostRef names one host-control key. It is random and is assigned when the
// entry is made, before any host is known.
type HostRef [16]byte

// HostControl is the key that proves one board to one host's installation
// agent. There is one per host. It never signs anything on a line and it has
// no raw signing method at all: it signs a TLS 1.3 client handshake and
// nothing else.
type HostControl interface {
	PublicKey() ldrcrypto.PublicKey
	// TLSCertificate returns a self-signed client certificate whose private
	// key asks the session on every use.
	TLSCertificate() (tls.Certificate, error)
	// Done is the session's Done. A connection made with this key is closed
	// when it closes: a finished handshake outlives its signer.
	Done() <-chan struct{}
}

// NewHostControl makes a host-control key. Admin vaults only.
func (tx *Tx) NewHostControl() (HostRef, ldrcrypto.PublicKey, error) {
	var ref HostRef
	if _, err := io.ReadFull(rand.Reader, ref[:]); err != nil {
		return ref, ldrcrypto.PublicKey{}, err
	}
	k, err := newSigKey(ldrcrypto.AlgEd25519)
	if err != nil {
		return ref, ldrcrypto.PublicKey{}, err
	}
	err = tx.do(func(b *body) error {
		if tx.s.role != RoleAdmin {
			return ErrWrongRole
		}
		if _, dup := b.hosts[ref]; dup {
			return ErrExists
		}
		b.hosts[ref] = &hostEntry{ref: ref, key: k}
		return nil
	})
	if err != nil {
		k.wipe()
		return HostRef{}, ldrcrypto.PublicKey{}, err
	}
	return ref, k.pub.Clone(), nil
}

// RemoveHostControl deletes a host-control key.
func (tx *Tx) RemoveHostControl(h HostRef) error {
	return tx.do(func(b *body) error {
		e, ok := b.hosts[h]
		if !ok {
			return ErrNotFound
		}
		e.key.wipe()
		delete(b.hosts, h)
		return nil
	})
}

// HostControl returns the handle for a host-control key.
func (s *Session) HostControl(h HostRef) (HostControl, error) {
	if err := s.enter(); err != nil {
		return nil, err
	}
	defer s.leave()
	e, ok := s.body().hosts[h]
	if !ok {
		return nil, ErrNotFound
	}
	return &hostHandle{s: s.session, ref: h, pub: e.key.pub.Clone()}, nil
}

type hostHandle struct {
	s   *session
	ref HostRef
	pub ldrcrypto.PublicKey
}

func (h *hostHandle) PublicKey() ldrcrypto.PublicKey { return h.pub.Clone() }
func (h *hostHandle) Done() <-chan struct{}          { return h.s.done }

func (h *hostHandle) key() (*sigKey, error) {
	e, ok := h.s.body().hosts[h.ref]
	if !ok {
		return nil, ErrNotFound
	}
	return e.key, nil
}

// Neither end trusts a name, an authority or a date: each pins the other's
// public key. The dates only have to be accepted by the TLS library.
var (
	certNotBefore = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	certNotAfter  = time.Date(2120, 1, 1, 0, 0, 0, 0, time.UTC)
)

func (h *hostHandle) TLSCertificate() (tls.Certificate, error) {
	if err := h.s.enter(); err != nil {
		return tls.Certificate{}, err
	}
	defer h.s.leave()
	k, err := h.key()
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "yip-admin"},
		NotBefore:    certNotBefore,
		NotAfter:     certNotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	// The self-signature is made here, inside the vault, with the key itself.
	// What leaves is the certificate and a signer that can only do one thing.
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.ed.Public(), k.ed)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  &tlsClientSigner{h: h},
		Leaf:        leaf,
		// Offer Ed25519 only, so the library never asks this key for another
		// kind of signature.
		SupportedSignatureAlgorithms: []tls.SignatureScheme{tls.Ed25519},
	}, nil
}

// tlsClientSigner signs a TLS 1.3 client CertificateVerify for Ed25519 and
// refuses everything else.
type tlsClientSigner struct{ h *hostHandle }

func (t *tlsClientSigner) Public() crypto.PublicKey {
	return ed25519.PublicKey(bytes.Clone(t.h.pub.Bytes))
}

const tlsClientVerifyContext = "TLS 1.3, client CertificateVerify"

// isClientCertificateVerify reports whether msg is exactly what a TLS 1.3
// client signs to prove its certificate's key (RFC 8446 section 4.4.3): 64
// spaces, the context string, one zero byte, and a transcript digest of 32 or
// 48 bytes. For Ed25519, Go hands the signer this whole message.
func isClientCertificateVerify(msg []byte) bool {
	const pad = 64
	head := pad + len(tlsClientVerifyContext) + 1
	if len(msg) != head+32 && len(msg) != head+48 {
		return false
	}
	for _, c := range msg[:pad] {
		if c != 0x20 {
			return false
		}
	}
	if string(msg[pad:pad+len(tlsClientVerifyContext)]) != tlsClientVerifyContext {
		return false
	}
	return msg[head-1] == 0
}

func (t *tlsClientSigner) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.Hash(0) {
		return nil, fmt.Errorf("%w: the host-control key signs unhashed TLS handshakes only", ErrScope)
	}
	if _, isOpts := opts.(*ed25519.Options); isOpts {
		return nil, fmt.Errorf("%w: unexpected signing options", ErrScope)
	}
	msg = bytes.Clone(msg) // checked and signed from one private copy
	if !isClientCertificateVerify(msg) {
		return nil, fmt.Errorf("%w: not a TLS 1.3 client handshake", ErrScope)
	}
	if err := t.h.s.enter(); err != nil {
		return nil, err
	}
	defer t.h.s.leave()
	k, err := t.h.key()
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(k.ed, msg), nil
}
