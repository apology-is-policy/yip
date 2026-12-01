package ldrcrypto

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func TestOfflineOriginHandover(t *testing.T) {
	a, e := GenerateEd25519Key()
	if e != nil {
		t.Fatal(e)
	}
	b, e := GenerateECDSAP256Key()
	if e != nil {
		t.Fatal(e)
	}
	local := RelayOrigin{URL: LocalPBXURL, TLSPolicy: TLSPolicyPinSPKISHA256, TLSPin: bytes.Repeat([]byte{1}, 32), SessionBinding: SessionBindingLocalPBX}
	original := CreationDescriptor{Version: 1, Generation: 1, LineID: bytes.Repeat([]byte{3}, 16), Profile: ProfileV1(), RootKeys: []PublicKey{a.PublicKey(), b.PublicKey()}, RelayOrigin: local}
	signed, e := SignCreationDescriptor(a, original)
	if e != nil {
		t.Fatal(e)
	}
	genesis, e := signed.MarshalCanonical()
	if e != nil {
		t.Fatal(e)
	}
	_, cd, anchor, _, e := VerifyCreationDescriptor(genesis)
	if e != nil {
		t.Fatal(e)
	}
	direct := RelayOrigin{URL: "https://office.example:8443", TLSPolicy: TLSPolicyPinSPKISHA256, TLSPin: bytes.Repeat([]byte{2}, 32), SessionBinding: SessionBindingTLS13Exporter}
	tunnel := direct
	tunnel.URL = "https://office.example/v1/tunnel"
	tunnel.InnerServerName = "office.example"
	tunnel.OuterTLSPolicy = TLSPolicyWebPKI
	tunnel.SessionBinding = SessionBindingWSTLS13Exporter
	head := sha256.Sum256([]byte("checkpoint"))
	wal := sha256.Sum256([]byte("wal"))
	for _, route := range []RelayOrigin{direct, tunnel} {
		for _, root := range []Signer{a, b} {
			raw, e := SignOriginHandover(genesis, route, 42, head, 1234, wal, root)
			if e != nil {
				t.Fatal(e)
			}
			d, current, start, _, e := VerifyLineBootstrap(raw)
			if e != nil {
				t.Fatal(e)
			}
			if current != cd || start != anchor || d.RelayOrigin.URL != route.URL || d.RelayOrigin.SessionBinding != route.SessionBinding || d.Handover.Head != head || d.Handover.WALHash != wal || !d.Handover.Signer.Equal(root.PublicKey()) {
				t.Fatal("Line identity or handover checkpoint changed")
			}
			if _, _, _, _, e = VerifyCreationDescriptor(raw); e == nil {
				t.Fatal("accepted handover as a new genesis")
			}
			if _, e = SignOriginHandover(raw, route, 43, head, 1234, wal, root); e == nil {
				t.Fatal("accepted nested handover")
			}
			for _, field := range [][]byte{[]byte(route.URL), head[:], wal[:]} {
				altered := bytes.Clone(raw)
				i := bytes.LastIndex(altered, field)
				if i < 0 {
					t.Fatal("missing signed field")
				}
				altered[i+len(field)-1] ^= 1
				if _, _, _, _, e = VerifyLineBootstrap(altered); e == nil {
					t.Fatal("accepted altered handover")
				}
			}
		}
	}
	other, e := GenerateEd25519Key()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = SignOriginHandover(genesis, direct, 42, head, 1234, wal, other); e == nil {
		t.Fatal("accepted unrelated root")
	}
	if _, e = SignOriginHandover(genesis, local, 42, head, 1234, wal, a); e == nil {
		t.Fatal("accepted local origin as CO")
	}
}
