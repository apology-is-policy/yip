package ldrcrypto

import (
	"bytes"
	"crypto/rand"
	"errors"
)

// OriginHandover authorizes the one supported origin transition for a Line.
// Genesis and its digest remain the inputs to verification of historical frames.
type OriginHandover struct {
	Genesis []byte
	Signer  PublicKey
	Seq     uint64
	Head    [32]byte
	WALSize uint64
	WALHash [32]byte
}

const handoverPurpose = "ldr.origin-handover"

func SignOriginHandover(original []byte, origin RelayOrigin, seq uint64, head [32]byte, size uint64, wal [32]byte, root Signer) ([]byte, error) {
	desc, cd, _, _, err := VerifyCreationDescriptor(original)
	if err != nil {
		return nil, err
	}
	route, err := origin.ToCBORMap()
	if err != nil {
		return nil, err
	}
	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		return nil, err
	}
	body, err := MarshalCBOR(Map{
		{Key: "cd", Value: cd[:]},
		{Key: "line", Value: desc.LineID},
		{Key: "gen", Value: uint64(1)},
		{Key: "seq", Value: seq},
		{Key: "head", Value: head[:]},
		{Key: "wal_size", Value: size},
		{Key: "wal_hash", Value: wal[:]},
		{Key: "origin", Value: route},
		{Key: "id", Value: id[:]},
	})
	if err != nil {
		return nil, err
	}
	sig, err := SignDomain(root, handoverPurpose, 1, body)
	if err != nil {
		return nil, err
	}
	pub, err := root.PublicKey().ToCBOR()
	if err != nil {
		return nil, err
	}
	raw, err := MarshalCBOR(Map{
		{Key: "v", Value: uint64(1)},
		{Key: "genesis", Value: original},
		{Key: "update", Value: body},
		{Key: "signer", Value: pub},
		{Key: "sig", Value: sig},
	})
	if err == nil {
		_, _, _, _, err = VerifyLineBootstrap(raw)
	}
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// VerifyLineBootstrap checks a genesis descriptor, or a genesis plus one root-signed
// move. Callers replay through Handover.Seq to verify the root still held authority.
func VerifyLineBootstrap(raw []byte) (desc CreationDescriptor, cd, genesis [32]byte, signer PublicKey, err error) {
	value, err := UnmarshalCBORDefault(raw)
	if err != nil {
		return
	}
	m, ok := value.(map[string]any)
	if !ok {
		err = errors.New("Line bootstrap must be a map")
		return
	}
	if _, extended := m["genesis"]; !extended {
		return verifyCreationMap(m)
	}
	if err = RequireExactKeys(m, []string{"v", "genesis", "update", "signer", "sig"}); err != nil {
		return
	}
	version, err := MapUint(m, "v")
	if err != nil || version != 1 {
		err = errors.New("unknown origin handover version")
		return
	}
	original, err := MapBytes(m, "genesis")
	if err != nil {
		return
	}
	desc, cd, genesis, signer, err = VerifyCreationDescriptor(original)
	if err != nil {
		return
	}
	if desc.RelayOrigin.SessionBinding != SessionBindingLocalPBX {
		err = errors.New("handover requires an offline PBX Line")
		return
	}
	root, err := ParsePublicKey(m["signer"])
	if err != nil {
		return
	}
	if !root.Equal(desc.RootKeys[0]) && !root.Equal(desc.RootKeys[1]) {
		err = errors.New("handover signer is outside genesis root set")
		return
	}
	body, err := MapBytes(m, "update")
	if err != nil {
		return
	}
	sig, err := MapBytes(m, "sig")
	if err != nil {
		return
	}
	if err = VerifyDomain(root, handoverPurpose, 1, body, sig); err != nil {
		return
	}
	value, err = UnmarshalCBORDefault(body)
	if err != nil {
		return
	}
	b, ok := value.(map[string]any)
	if !ok {
		err = errors.New("invalid origin handover body")
		return
	}
	if err = RequireExactKeys(b, []string{"id", "gen", "line", "cd", "seq", "head", "origin", "wal_size", "wal_hash"}); err != nil {
		return
	}
	if _, err = MapBytesLen(b, "id", 16); err != nil {
		return
	}
	line, _ := MapBytes(b, "line")
	digest, _ := MapBytesLen(b, "cd", 32)
	gen, _ := MapUint(b, "gen")
	if gen != desc.Generation || !bytes.Equal(line, desc.LineID) || !bytes.Equal(digest, cd[:]) {
		err = errors.New("handover does not match genesis")
		return
	}
	seq, _ := MapUint(b, "seq")
	size, _ := MapUint(b, "wal_size")
	if seq == 0 || size == 0 || seq > MaxCounter || size > MaxCounter {
		err = errors.New("invalid handover checkpoint or WAL length")
		return
	}
	head, err := MapBytesLen(b, "head", 32)
	if err != nil {
		return
	}
	wal, err := MapBytesLen(b, "wal_hash", 32)
	if err != nil {
		return
	}
	origin, err := ParseRelayOrigin(b["origin"])
	if err != nil {
		return
	}
	if (origin.SessionBinding != SessionBindingTLS13Exporter && origin.SessionBinding != SessionBindingWSTLS13Exporter) || origin.TLSPolicy != TLSPolicyPinSPKISHA256 || bytes.Equal(origin.TLSPin, desc.RelayOrigin.TLSPin) {
		err = errors.New("handover requires a distinct pinned network origin")
		return
	}
	desc.Handover = &OriginHandover{Genesis: original, Signer: root, Seq: seq, Head: [32]byte(head), WALSize: size, WALHash: [32]byte(wal)}
	desc.RelayOrigin = origin
	return
}
