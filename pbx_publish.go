package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"time"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
	"github.com/apology-is-policy/yip/ldrstore"
)

const handoverFile = "line.handover.cbor"

func readVerifiedHandover(path, expected string) ([]byte, ldrcrypto.CreationDescriptor, error) {
	var d ldrcrypto.CreationDescriptor
	raw, err := wizardRead(path)
	if err != nil {
		return nil, d, err
	}
	if !digestHex(expected) || fmt.Sprintf("%x", sha256.Sum256(raw)) != expected {
		return nil, d, errors.New("trusted handover SHA-256 differs")
	}
	d, _, _, _, err = ldrcrypto.VerifyLineBootstrap(raw)
	if err == nil && d.Handover == nil {
		err = errors.New("expected a root-signed origin handover")
	}
	return raw, d, err
}

func applyHandoverCLI(args []string, out io.Writer) error {
	args, dir := takeFlag(args, "--dir", "")
	args, path := takeFlag(args, "--in", "")
	args, expected := takeFlag(args, "--expect", "")
	if len(args) != 0 || dir == "" || path == "" || expected == "" {
		return errors.New("use yip ldr handover --dir CREDENTIAL --in line.handover.cbor --expect TRUSTED_BUNDLE_SHA256")
	}
	raw, d, err := readVerifiedHandover(path, expected)
	if err != nil {
		return err
	}
	c, err := ldrclient.OpenClient(dir)
	if err != nil {
		return err
	}
	defer c.Close()
	if err = c.ApplyOriginHandover(raw); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Installed verified handover to %s · Line %x · checkpoint %d\n", d.RelayOrigin.URL, d.LineID, d.Handover.Seq)
	return err
}

func copyLineDirectory(source, dest string) error {
	root, err := os.OpenRoot(source)
	if err != nil {
		return err
	}
	defer root.Close()
	return copyColdLine(root, dest)
}

// Replay only a private working copy. The recovery engine can repair a torn
// tail, which is an error during transfer and must never change the input.
func handoverStatus(storeDir, id string) (ldrrelay.LineStatus, error) {
	var zero ldrrelay.LineStatus
	s, err := ldrstore.OpenFileStore(storeDir)
	if err != nil {
		return zero, err
	}
	defer s.Close()
	e, err := ldrrelay.NewRelayEngine(s, ldrrelay.DefaultClockConfig(), nil)
	if err != nil {
		return zero, err
	}
	lines := e.Status()
	if len(lines) != 1 || lines[0].LineID != id || lines[0].Quarantined || lines[0].RecoveredTornTail || lines[0].Generation != 1 || lines[0].HeadSeq == 0 {
		return zero, errors.New("incomplete or recovering Line cannot be published")
	}
	return lines[0], nil
}

func handoverWAL(dir string) (size uint64, digest [32]byte, err error) {
	f, err := os.Open(filepath.Join(dir, "wal.log"))
	if err != nil {
		return
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	copy(digest[:], h.Sum(nil))
	return uint64(n), digest, err
}

func checkHandoverProvision(lineDir string, raw []byte, fromGenesis bool) error {
	d, cd, gen, _, err := ldrcrypto.VerifyLineBootstrap(raw)
	if err != nil {
		return err
	}
	h := d.Handover
	if h == nil {
		return errors.New("missing handover")
	}
	size, hash, err := handoverWAL(lineDir)
	if err != nil {
		return err
	}
	if size != h.WALSize || hash != h.WALHash {
		return errors.New("exported WAL does not match the signed handover")
	}
	metadata, err := ldrcrypto.MarshalCBOR(ldrcrypto.Map{{Key: "v", Value: uint64(1)}, {Key: "line_id", Value: d.LineID}, {Key: "cd", Value: cd[:]}, {Key: "genesis", Value: gen[:]}, {Key: "descriptor", Value: raw}})
	if err != nil {
		return err
	}
	path := filepath.Join(lineDir, "provision.cbor")
	if fromGenesis {
		return ldrstore.AtomicWriteFile(path, metadata, 0600)
	}
	got, err := wizardRead(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, metadata) {
		return errors.New("transfer provision record differs from its signed handover")
	}
	return nil
}

func verifyStagedHandover(stage, id string, raw []byte, fromGenesis bool) error {
	dir := filepath.Join(stage, "lines", id)
	if err := checkHandoverProvision(dir, raw, fromGenesis); err != nil {
		return err
	}
	st, err := handoverStatus(stage, id)
	if err != nil {
		return err
	}
	d, _, _, _, err := ldrcrypto.VerifyLineBootstrap(raw)
	if err != nil {
		return err
	}
	if st.HeadSeq != d.Handover.Seq || st.Head != hex.EncodeToString(d.Handover.Head[:]) {
		return errors.New("transferred history does not end at the authorized checkpoint")
	}
	return nil
}

// publishLine operates under the PBX writer lock, the relay store lock and both
// credential locks. The fence and its signed decision move together by rename.
func publishLine(home string, args []string, out io.Writer) error {
	args, hostPath := takeFlag(args, "--host", "")
	args, target := takeFlag(args, "--out", "")
	args, head := takeFlag(args, "--expect-head", "")
	args, key := takeFlag(args, "--root-key", "")
	if len(args) != 1 || !bayName(args[0]) || hostPath == "" || (head != "" && (!digestHex(head) || target == "")) {
		return errors.New("use yip line publish NAME --host host.yip [--out NEW_FOLDER --expect-head REVIEWED_HEAD]")
	}
	var host wizardHost
	if err := wizardLoad(hostPath, &host); err != nil {
		return err
	}
	origin, err := host.origin()
	if err != nil {
		return err
	}
	unlock, err := pbxGuard(filepath.Join(home, "instance"), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		return fmt.Errorf("stop the workstation PBX before reviewing or publishing: %w", err)
	}
	defer unlock()
	storeDir := filepath.Join(home, "engine")
	store, err := ldrstore.OpenFileStore(storeDir)
	if err != nil {
		return err
	}
	defer store.Close()
	dir := filepath.Join(home, "lines", args[0])
	var line pbxLine
	if err = wizardLoad(pbxRegistry(dir), &line); err != nil {
		return err
	}
	if !line.valid(args[0]) || line.Archive != nil {
		return errors.New("select a native offline PBX Line")
	}
	var join trunkJournal
	if err = readState(filepath.Join(dir, "join.json"), &join); err != nil && !os.IsNotExist(err) {
		return err
	}
	if join.State == "pending" {
		return errors.New("finish or cancel the pending Trunk change first")
	}
	member, err := filepath.EvalSymlinks(pbxMember(dir))
	if err != nil {
		return err
	}
	live := filepath.Join(storeDir, "lines", line.ID)
	frozen := filepath.Join(dir, "published-store")
	archived, err := wizardExists(frozen)
	if err != nil {
		return err
	}
	src := live
	if archived {
		src = frozen
		if present, e := wizardExists(live); e != nil {
			return e
		} else if present {
			return errors.New("both live and fenced copies exist; keep the PBX stopped")
		}
	}
	if line.ClientDir != "" && (!archived || line.ClientDir != member) {
		return errors.New("only an offline Line may be published")
	}
	stage, err := os.MkdirTemp(dir, ".verify-handover-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	staged := filepath.Join(stage, "lines", line.ID)
	if err = copyLineDirectory(src, staged); err != nil {
		return err
	}
	st, err := handoverStatus(stage, line.ID)
	if err != nil {
		return err
	}
	if head == "" {
		_, err = fmt.Fprintf(out, "Line %s · %s · sequence %d\nFrozen head to review: %s\nDestination %s · origin pin %s\nPublication keeps this Line ID and fences its local writer. Issue fresh invitations after import.\n", line.Name, line.ID, st.HeadSeq, st.Head, host.URL, host.Pin)
		return err
	}
	if st.Head != head {
		return errors.New("reviewed head differs from the stopped Line")
	}
	target, err = ldrclient.CanonicalPath(target)
	if err != nil {
		return err
	}
	canonicalHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		return err
	}
	if wizardContains(canonicalHome, target) || wizardContains(target, canonicalHome) {
		return errors.New("choose a new transfer folder outside the PBX home")
	}
	cached, err := wizardRead(filepath.Join(src, ldrstore.OriginFence))
	fresh := os.IsNotExist(err)
	if err != nil && !fresh {
		return err
	}
	if archived && fresh {
		return errors.New("frozen Line lost its handover decision")
	}
	if exists, e := wizardExists(target); e != nil {
		return e
	} else if exists {
		prev, e := wizardRead(filepath.Join(target, handoverFile))
		if fresh || e != nil || !bytes.Equal(prev, cached) {
			return errors.New("choose a new transfer folder or the same completed export")
		}
	}
	// Verify we can stage the export beside its final path before fencing.
	export, err := os.MkdirTemp(filepath.Dir(target), ".yip-export-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(export)
	clients := make([]*ldrclient.Client, 0, 2)
	for _, path := range []string{member, filepath.Join(dir, "admin")} {
		c, e := ldrclient.OpenClient(path)
		if e != nil {
			return e
		}
		defer c.Close()
		clients = append(clients, c)
		s := c.Status()
		if s.LineID != line.ID || s.Suspect {
			return errors.New("credential differs from the Line or needs reconciliation")
		}
		for _, op := range c.OutboxSnapshot() {
			if op.Status == ldrcore.OutPending || op.Status == ldrcore.OutReconcile {
				return errors.New("settle the local outbox before publishing")
			}
		}
	}
	raw := cached
	if fresh {
		if key == "" {
			var keys wizardCustody
			if err = wizardLoad(filepath.Join(dir, "custody.json"), &keys); err != nil {
				return err
			}
			key = keys.RootA
		}
		km, e := ldrclient.LoadSigningKey(key)
		if e != nil {
			return e
		}
		original := clients[0].SignedDescriptor()
		size, hash, e := handoverWAL(staged)
		if e != nil {
			return e
		}
		hb, _ := hex.DecodeString(head)
		raw, err = ldrcrypto.SignOriginHandover(original, origin, st.HeadSeq, [32]byte(hb), size, hash, km.Signer)
		if err != nil {
			return err
		}
	}
	d, _, _, _, err := ldrcrypto.VerifyLineBootstrap(raw)
	if err != nil {
		return err
	}
	if d.Handover == nil || !reflect.DeepEqual(d.RelayOrigin, origin) || fmt.Sprintf("%x", d.LineID) != line.ID {
		return errors.New("resume the original handover to its reviewed host")
	}
	if err = verifyStagedHandover(stage, line.ID, raw, true); err != nil {
		return err
	}
	for _, c := range clients {
		if err = c.CheckOriginHandover(raw); err != nil {
			return err
		}
	}
	// Export only signed history and encrypted sidecars; local custody stays here.
	if err = copyLineDirectory(staged, filepath.Join(export, "history")); err != nil {
		return err
	}
	if err = wizardSave(filepath.Join(export, handoverFile), raw); err != nil {
		return err
	}
	if fresh {
		if err = wizardSave(filepath.Join(live, ldrstore.OriginFence), raw); err != nil {
			return err
		}
	}
	if !archived {
		if err = os.Rename(live, frozen); err != nil {
			return err
		}
	}
	if err = errors.Join(ldrstore.SyncDir(filepath.Dir(live)), ldrstore.SyncDir(dir)); err != nil {
		return err
	}
	for _, c := range clients {
		if err = c.ApplyOriginHandover(raw); err != nil {
			return err
		}
	}
	for _, path := range []string{filepath.Join(dir, "line.desc.cbor"), filepath.Join(dir, "share", "line.desc.cbor")} {
		prior, e := wizardRead(path)
		if e != nil {
			return e
		}
		if !bytes.Equal(prior, raw) && !bytes.Equal(prior, d.Handover.Genesis) {
			return errors.New("operator workspace descriptor differs from this Line")
		}
		if err = ldrstore.AtomicWriteFile(path, raw, 0600); err != nil {
			return err
		}
	}
	line.ClientDir = member
	if err = writeState(pbxRegistry(dir), line); err != nil {
		return err
	}
	if exists, e := wizardExists(target); e != nil {
		return e
	} else if !exists {
		if err = os.Rename(export, target); err != nil {
			return err
		}
	} else {
		// Recheck a resumed export before reporting it as usable.
		if err = verifyTransferCopy(target, line.ID, raw, dir); err != nil {
			return err
		}
	}
	if err = ldrstore.SyncDir(filepath.Dir(target)); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Source fenced. Transfer %s to %s.\nProvide each workstation %s and its trusted SHA-256 %x.\n", target, host.URL, handoverFile, sha256.Sum256(raw))
	return err
}

func verifyTransferCopy(transfer, id string, raw []byte, parent string) error {
	stage, err := os.MkdirTemp(parent, ".verify-export-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err = copyLineDirectory(filepath.Join(transfer, "history"), filepath.Join(stage, "lines", id)); err != nil {
		return err
	}
	return verifyStagedHandover(stage, id, raw, false)
}

func acceptHandoverCLI(args []string, out io.Writer) error {
	args, workspace := takeFlag(args, "--workspace", "")
	args, source := takeFlag(args, "--in", "")
	args, expected := takeFlag(args, "--expect", "")
	if len(args) != 0 || workspace == "" || source == "" || expected == "" {
		return errors.New("use yip co accept-handover --workspace HOST --in TRANSFER_FOLDER --expect TRUSTED_BUNDLE_SHA256")
	}
	raw, d, err := readVerifiedHandover(filepath.Join(source, handoverFile), expected)
	if err != nil {
		return err
	}
	id := hex.EncodeToString(d.LineID)
	guard, err := fileGuard(filepath.Join(workspace, ".wizard"))
	if err != nil {
		return err
	}
	defer guard()
	role, err := wizardRead(filepath.Join(workspace, "role"))
	if err != nil {
		return err
	}
	if string(role) != "host" {
		return errors.New("choose the destination CO host workspace")
	}
	var host wizardHost
	if err = wizardLoad(filepath.Join(workspace, "host.yip"), &host); err != nil {
		return err
	}
	origin, err := host.origin()
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(d.RelayOrigin, origin) {
		return errors.New("handover is signed for a different host")
	}
	relayDir := filepath.Join(workspace, "relay")
	s, err := ldrstore.OpenFileStore(relayDir)
	if err != nil {
		return fmt.Errorf("accept requires a stopped CO: %w", err)
	}
	defer s.Close()
	tlsDir := filepath.Join(relayDir, "tls")
	tlsConfig, err := ldrrelay.ServerTLSConfig(filepath.Join(tlsDir, "server.crt"), filepath.Join(tlsDir, "server.key"))
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(tlsConfig.Certificates[0].Certificate[0])
	if err != nil {
		return err
	}
	u, err := url.Parse(origin.URL)
	if err != nil {
		return err
	}
	pin := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) || !bytes.Equal(pin[:], origin.TLSPin) || cert.VerifyHostname(u.Hostname()) != nil {
		return errors.New("host certificate differs from signed origin")
	}
	descriptor := filepath.Join(workspace, "line.desc.cbor")
	if old, e := wizardRead(descriptor); e == nil && !bytes.Equal(old, raw) {
		return errors.New("host workspace already configured for another Line or handover")
	} else if e != nil && !os.IsNotExist(e) {
		return e
	}
	dest := filepath.Join(relayDir, "lines", id)
	exists, err := wizardExists(dest)
	if err != nil {
		return err
	}
	if !exists {
		stage, e := os.MkdirTemp(relayDir, ".accept-handover-")
		if e != nil {
			return e
		}
		defer os.RemoveAll(stage)
		staged := filepath.Join(stage, "lines", id)
		if err = copyLineDirectory(filepath.Join(source, "history"), staged); err != nil {
			return err
		}
		if err = verifyStagedHandover(stage, id, raw, false); err != nil {
			return err
		}
		if err = os.Rename(staged, dest); err != nil {
			return err
		}
	}
	if err = ldrstore.SyncDir(filepath.Dir(dest)); err != nil {
		return err
	}
	snap, err := s.LoadLine(d.LineID)
	if err != nil {
		return err
	}
	if !bytes.Equal(snap.Provisioned.SignedDescriptor, raw) {
		return errors.New("destination Line already exists with a different bootstrap")
	}
	if snap.RecoveredTornTail {
		return errors.New("destination WAL needed recovery; verify the retained checkpoint before serving")
	}
	if exists {
		if _, err = ldrrelay.NewRelayEngine(s, ldrrelay.DefaultClockConfig(), nil); err != nil {
			return err
		}
	}
	if err = wizardSave(descriptor, raw); err != nil {
		return err
	}
	if err = wizardSave(filepath.Join(workspace, "provisioned"), snap.Provisioned.DescriptorDigest[:]); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Accepted Line %s · checkpoint %d · %s\nStart the CO, then restart the source PBX and sync.\n", id, d.Handover.Seq, host.URL)
	return err
}
