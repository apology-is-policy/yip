package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

func TestPBXModemCarriers(t *testing.T) {
	for _, carrier := range []string{"direct", "websocket"} {
		t.Run(carrier, func(t *testing.T) {
			fx := newLDRBridgeCarrier(t, 16, nil, carrier == "websocket")
			ak, err := ldrclient.GenerateCredentialKeys(ldrcrypto.AlgEd25519)
			if err != nil {
				t.Fatal(err)
			}
			bk, err := ldrclient.GenerateCredentialKeys(ldrcrypto.AlgECDSAP256)
			if err != nil {
				t.Fatal(err)
			}
			ag, aid, ad := fx.enroll(t, "na", ak, 1, 10)
			bg, bid, bd := fx.enroll(t, "nb", bk, 1, 20)
			fx.activateEpoch(t, "readers")
			a, b := t.TempDir()+"/reader", t.TempDir()+"/reader"
			fx.setupWorkstation(t, a, ak, ag, aid, ad, "alice")
			fx.setupWorkstation(t, b, bk, bg, bid, bd, "bob")
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			prep := func(dir, me, peer string, dial bool) *ldrclient.ModemEndpoint {
				cl, err := ldrclient.OpenClient(dir)
				if err != nil {
					t.Fatal(err)
				}
				defer cl.Close()
				s, err := cl.Dial(ctx, ldrcrypto.PrincipalCredential)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				if _, err = cl.Sync(ctx, s); err != nil {
					t.Fatal(err)
				}
				if _, err = cl.PrepareModem(peer, me, "parcel", dial); err == nil {
					t.Fatal("accepted other workstation as local actor")
				}
				ep, err := cl.PrepareModem(me, peer, "parcel", dial)
				if err != nil {
					t.Fatal(err)
				}
				return ep
			}
			left, right := prep(a, "alice", "bob", true), prep(b, "bob", "alice", false)
			type result struct {
				c net.Conn
				e error
			}
			ready := make(chan result, 1)
			go func() { c, e := right.Connect(ctx); ready <- result{c, e} }()
			ac, err := left.Connect(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer ac.Close()
			br := <-ready
			if br.e != nil {
				t.Fatal(br.e)
			}
			defer br.c.Close()
			data := []byte("independently enrolled workstations")
			if _, err = ac.Write(data); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, len(data))
			if _, err = io.ReadFull(br.c, buf); err != nil || !bytes.Equal(buf, data) {
				t.Fatal(err)
			}
			if err = fx.admin.PrepareForMutation(ctx, fx.sOp, ldrcrypto.PrincipalOperator); err != nil {
				t.Fatal(err)
			}
			if _, err = fx.admin.SubmitCredentialRevoke(ctx, fx.sOp, bk.CredID); err != nil {
				t.Fatal(err)
			}
			br.c.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, err = br.c.Read(buf)
			var timed net.Error
			if err == nil || errors.As(err, &timed) && timed.Timeout() {
				t.Fatalf("circuit survived revocation: %v", err)
			}
		})
	}
}
