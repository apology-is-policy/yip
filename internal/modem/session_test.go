package modem

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/ldrcrypto"
)

func TestPeerProofBindsProfile(t *testing.T) {
	a, err := ldrcrypto.GenerateEd25519Key()
	if err != nil {
		t.Fatal(err)
	}
	b, err := ldrcrypto.GenerateECDSAP256Key()
	if err != nil {
		t.Fatal(err)
	}
	original := Circuit{Line: "fixture", Generation: 1, Profile: "parcel", Dialer: Party{"alice", "left", 1, a.PublicKey()}, Acceptor: Party{"bob", "right", 2, b.PublicKey()}}
	for _, change := range []func(*Circuit){func(c *Circuit) { c.Profile = "git-ro" }, func(c *Circuit) { c.Acceptor.Binding++ }, func(c *Circuit) { c.Line = "other" }, func(c *Circuit) { c.Generation++ }} {
		other := original
		change(&other)
		left, right := net.Pipe()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		left.SetDeadline(time.Now().Add(2 * time.Second))
		right.SetDeadline(time.Now().Add(2 * time.Second))
		outcome := make(chan error, 1)
		go func() { _, err := other.Authenticate(ctx, right, false, b); right.Close(); outcome <- err }()
		_, err = original.Authenticate(ctx, left, true, a)
		left.Close()
		peer := <-outcome
		cancel()
		if err == nil || peer == nil {
			t.Fatal("mismatched consent established a circuit")
		}
	}
}
