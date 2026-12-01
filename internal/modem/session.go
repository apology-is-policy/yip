// Package modem authenticates an ephemeral byte circuit between two enrolled
// Extensions. The transport carrying the circuit can see traffic sizes.
package modem

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/apology-is-policy/yip/ldrcrypto"
)

const protocol = "yip-modem/1"
const purpose = "yip.modem.peer-channel"

var name = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,63}$")

func ValidProfile(p string) bool {
	return p == "parcel" || p == "git-ro" || (strings.HasPrefix(p, "pipe:") && name.MatchString(strings.TrimPrefix(p, "pipe:")))
}

type Party struct {
	Actor      string
	Credential string
	Binding    uint64
	Key        ldrcrypto.PublicKey
}

// Circuit is derived from a verified Line checkpoint at each endpoint.
// Dialer and Acceptor have the same ordering in both signed proofs.
type Circuit struct {
	Line             string
	Generation       uint64
	Profile          string
	Dialer, Acceptor Party
}

func (c Circuit) transcript(exporter []byte, dial bool) ([]byte, error) {
	party := func(p Party) ([]any, error) {
		key, err := p.Key.CanonicalBytes()
		return []any{p.Actor, p.Credential, p.Binding, key}, err
	}
	a, err := party(c.Dialer)
	if err != nil {
		return nil, err
	}
	b, err := party(c.Acceptor)
	if err != nil {
		return nil, err
	}
	return ldrcrypto.MarshalCBOR([]any{uint64(1), c.Line, c.Generation, c.Profile, a, b, exporter, dial})
}

func ephemeralCert() (tls.Certificate, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
}

// Authenticate binds the inner TLS handshake to both workstation credentials.
// No application bytes may be consumed before this function succeeds. The
// caller owns raw and must close it on every exit, including an error here.
func (c Circuit) Authenticate(ctx context.Context, raw net.Conn, dial bool, signer ldrcrypto.Signer) (*tls.Conn, error) {
	me, peer := c.Dialer, c.Acceptor
	if !dial {
		me, peer = peer, me
	}
	if !ValidProfile(c.Profile) || c.Generation == 0 || me.Actor == peer.Actor || !name.MatchString(me.Actor) || !name.MatchString(peer.Actor) || !signer.PublicKey().Equal(me.Key) {
		return nil, errors.New("invalid Modem identities or profile")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{protocol}, SessionTicketsDisabled: true}
	var ch *tls.Conn
	if dial {
		// The one-use TLS certificate has no public CA. The peer authenticates the
		// exact handshake below with the enrolled key from the verified Line.
		cfg.InsecureSkipVerify = true
		ch = tls.Client(raw, cfg)
	} else {
		cert, err := ephemeralCert()
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
		ch = tls.Server(raw, cfg)
	}
	if err := ch.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	state := ch.ConnectionState()
	if state.NegotiatedProtocol != protocol || state.DidResume {
		return nil, errors.New("unexpected Modem TLS negotiation")
	}
	exporter, err := state.ExportKeyingMaterial("EXPORTER-Yip-Modem-v1", nil, 32)
	if err != nil {
		return nil, err
	}
	mine, err := c.transcript(exporter, dial)
	if err != nil {
		return nil, err
	}
	theirs, err := c.transcript(exporter, !dial)
	if err != nil {
		return nil, err
	}
	sig, err := ldrcrypto.SignDomain(signer, purpose, 1, mine)
	if err != nil {
		return nil, err
	}
	if len(sig) != 64 {
		return nil, errors.New("unexpected Modem signature size")
	}
	verify := func() error {
		var proof [64]byte
		if _, err := io.ReadFull(ch, proof[:]); err != nil {
			return err
		}
		if err := ldrcrypto.VerifyDomain(peer.Key, purpose, 1, theirs, proof[:]); err != nil {
			return fmt.Errorf("Modem peer proof: %w", err)
		}
		return nil
	}
	// The receiver authenticates the caller before issuing its consent proof.
	if dial {
		if _, err = ch.Write(sig); err == nil {
			err = verify()
		}
	} else if err = verify(); err == nil {
		_, err = ch.Write(sig)
	}
	if err != nil {
		return nil, err
	}
	return ch, nil
}
