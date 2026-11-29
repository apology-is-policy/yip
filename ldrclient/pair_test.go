package ldrclient

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/apology-is-policy/yip/ldrcrypto"
)

func TestPairTicketRoundTripRedactionAndDescriptorAgreement(t *testing.T) {
	lineID := bytes.Repeat([]byte{0x42}, 16)
	innerPin := bytes.Repeat([]byte{0x11}, 32)
	outerPin := bytes.Repeat([]byte{0x22}, 32)

	for _, tc := range []struct {
		name   string
		origin ldrcrypto.RelayOrigin
	}{
		{
			name: "direct-tls13",
			origin: ldrcrypto.RelayOrigin{
				URL:            "https://relay.example.org:8443",
				TLSPolicy:      ldrcrypto.TLSPolicyPinSPKISHA256,
				TLSPin:         innerPin,
				SessionBinding: ldrcrypto.SessionBindingTLS13Exporter,
			},
		},
		{
			name: "ws-tunnel-default-sni",
			origin: ldrcrypto.RelayOrigin{
				URL:             "https://relay.example.org/v1/tunnel",
				TLSPolicy:       ldrcrypto.TLSPolicyPinSPKISHA256,
				TLSPin:          innerPin,
				SessionBinding:  ldrcrypto.SessionBindingWSTLS13Exporter,
				InnerServerName: "relay.example.org",
				OuterTLSPolicy:  ldrcrypto.TLSPolicyWebPKI,
			},
		},
		{
			name: "ws-tunnel-custom-sni-pinned-outer",
			origin: ldrcrypto.RelayOrigin{
				URL:             "https://127.0.0.1:9443/v1/tunnel",
				TLSPolicy:       ldrcrypto.TLSPolicyPinSPKISHA256,
				TLSPin:          innerPin,
				SessionBinding:  ldrcrypto.SessionBindingWSTLS13Exporter,
				InnerServerName: "origin.internal",
				OuterTLSPolicy:  ldrcrypto.TLSPolicyPinSPKISHA256,
				OuterTLSPin:     outerPin,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			desc := ldrcrypto.CreationDescriptor{
				LineID:      lineID,
				Generation:  1,
				RelayOrigin: tc.origin,
			}
			tk, err := NewPairTicket(desc, 1796000000000)
			if err != nil {
				t.Fatalf("NewPairTicket: %v", err)
			}
			enc, err := tk.EncodeTicket()
			if err != nil {
				t.Fatalf("EncodeTicket: %v", err)
			}
			// Redaction checks: String/GoString must never contain the encoded fragment.
			_, frag, _ := strings.Cut(enc, "#")
			if strings.Contains(fmt.Sprint(tk), frag) || strings.Contains(fmt.Sprintf("%#v", tk), frag) {
				t.Fatalf("PairTicket formatting leaked secret fragment")
			}

			parsed, err := ParsePairTicket("  " + enc + "\n")
			if err != nil {
				t.Fatalf("ParsePairTicket: %v", err)
			}
			if parsed.Secret != tk.Secret || parsed.ExpiresMS != tk.ExpiresMS || !bytes.Equal(parsed.LineID, lineID) {
				t.Fatalf("parsed ticket mismatch")
			}
			var peerPin [32]byte
			copy(peerPin[:], innerPin)
			if err := parsed.VerifyDescriptorMatchesTicket(desc, &peerPin); err != nil {
				t.Fatalf("VerifyDescriptorMatchesTicket valid: %v", err)
			}

			// Mutate each descriptor property and ensure agreement fails closed.
			badLine := desc
			badLine.LineID = bytes.Repeat([]byte{0x99}, 16)
			if err := parsed.VerifyDescriptorMatchesTicket(badLine, &peerPin); err == nil {
				t.Fatal("accepted mismatched line ID")
			}

			badURL := desc
			badURL.RelayOrigin.URL = "https://evil.example.org"
			if err := parsed.VerifyDescriptorMatchesTicket(badURL, &peerPin); err == nil {
				t.Fatal("accepted mismatched URL")
			}

			badCarrier := desc
			if badCarrier.RelayOrigin.SessionBinding == ldrcrypto.SessionBindingTLS13Exporter {
				badCarrier.RelayOrigin.SessionBinding = ldrcrypto.SessionBindingWSTLS13Exporter
			} else {
				badCarrier.RelayOrigin.SessionBinding = ldrcrypto.SessionBindingTLS13Exporter
			}
			if err := parsed.VerifyDescriptorMatchesTicket(badCarrier, &peerPin); err == nil {
				t.Fatal("accepted mismatched carrier")
			}

			badPin := desc
			badPin.RelayOrigin.TLSPin = bytes.Repeat([]byte{0xee}, 32)
			if err := parsed.VerifyDescriptorMatchesTicket(badPin, &peerPin); err == nil {
				t.Fatal("accepted mismatched TLS pin")
			}

			var wrongPeer [32]byte
			if err := parsed.VerifyDescriptorMatchesTicket(desc, &wrongPeer); err == nil {
				t.Fatal("accepted mismatched peer leaf SPKI")
			}
		})
	}
}

func TestPairMaterialStepIsolationAndPerMessageSalts(t *testing.T) {
	desc := ldrcrypto.CreationDescriptor{
		LineID:     bytes.Repeat([]byte{0x77}, 16),
		Generation: 1,
		RelayOrigin: ldrcrypto.RelayOrigin{
			URL:            "https://127.0.0.1:8443",
			TLSPolicy:      ldrcrypto.TLSPolicyPinSPKISHA256,
			TLSPin:         bytes.Repeat([]byte{0x33}, 32),
			SessionBinding: ldrcrypto.SessionBindingTLS13Exporter,
		},
	}
	tk, err := NewPairTicket(desc, 1796000000000)
	if err != nil {
		t.Fatal(err)
	}
	pm, err := tk.DeriveMaterial()
	if err != nil {
		t.Fatal(err)
	}

	msg := []byte("ceremony-artifact-bytes")
	c1, err := pm.Seal(PairStepInvitation, msg)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := pm.Seal(PairStepInvitation, msg)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(c1, c2) {
		t.Fatal("distinct Seal calls must draw distinct per-message salts/nonces")
	}
	got, err := pm.Open(PairStepInvitation, c1)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("Open failed: %v", err)
	}
	// Cross-direction / cross-step replay must fail closed.
	for _, wrongRole := range []string{PairStepRequest, PairStepChallenge, PairStepProof, PairStepComplete} {
		if _, err := pm.Open(wrongRole, c1); err == nil {
			t.Fatalf("accepted %s envelope under wrong step role %s", PairStepInvitation, wrongRole)
		}
	}
}
