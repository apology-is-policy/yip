package main

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
)

func trunkReviewForTest(t *testing.T, dir string, m map[string]string) (string, string) {
	t.Helper()
	var out bytes.Buffer
	if err := runTrunk(context.Background(), dir, m, "", &out, nil); err != nil {
		t.Fatal(err)
	}
	header, _, _ := strings.Cut(out.String(), "\n")
	id := strings.TrimPrefix(header, "Plan ")
	if !digestHex(id) {
		t.Fatal(out.String())
	}
	return id, out.String()
}

func TestTrunkWholeLineRecoveryAndArchive(t *testing.T) {
	fx := newLDRBridgeFixture(t)
	a, _ := ldrclient.GenerateCredentialKeys(ldrcrypto.AlgEd25519)
	b, _ := ldrclient.GenerateCredentialKeys(ldrcrypto.AlgEd25519)
	ag, ar, ad := fx.enroll(t, "local", a, 4, 0x71)
	bg, br, bd := fx.enroll(t, "remote", b, 2, 0x72)
	fx.activateEpoch(t, "trunk-key")
	dir, remote := filepath.Join(t.TempDir(), "client"), filepath.Join(t.TempDir(), "client")
	fx.setupWorkstation(t, dir, a, ag, ar, ad, "existing", "unrelated", "retired")
	fx.setupWorkstation(t, remote, b, bg, br, bd, "colleague")
	ctx := context.Background()
	err := withLDRSession(ctx, LDRAttachment{ClientDir: dir}, func(cl *ldrclient.Client, sess *ldrrelay.SessionClient) error {
		if err := cl.PrepareForMutation(ctx, sess, ldrcrypto.PrincipalCredential); err != nil {
			return err
		}
		_, err := cl.SubmitActorRemove(ctx, sess, "retired")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("YIP_HOME", t.TempDir())
	activeLine = "team"
	m := Members{Line: activeLine, Members: map[string]string{"/work": "primary"}}
	if err = SaveMembers(m); err != nil {
		t.Fatal(err)
	}
	seats := Seats{Version: 1, Seats: map[string]Seat{"reviewer": {Agent: "reviewer", Runtime: "codex"}, "third": {Agent: "third", Runtime: "agy"}}}
	if err = saveSeats(seats); err != nil {
		t.Fatal(err)
	}
	c, err := NewCall("primary", "reviewer", "Earlier work")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = AppendTurn(c, "primary", "before the Trunk", false); err != nil {
		t.Fatal(err)
	}
	if _, err = AppendNote(c, "reviewer", AuthorAgent, "archived note"); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "report.bin")
	if err = os.WriteFile(src, []byte{0, 9, 0xff}, 0600); err != nil {
		t.Fatal(err)
	}
	attachment, err := Attach(c, "primary", src)
	if err != nil {
		t.Fatal(err)
	}
	broadcast, err := CreateBroadcast("operator", "announcement", "Earlier briefing", []string{"reviewer"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBroadcast(broadcast.ID, "reviewer"); err != nil {
		t.Fatal(err)
	}
	if err := RegisterEndpoint("reviewer", "11111111-2222-3333-4444-555555555555", true); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		m    map[string]string
		want string
	}{
		{nil, "grant has 4 slots, 2 occupied"},
		{map[string]string{"primary": "colleague"}, "another workstation"},
		{map[string]string{"primary": "retired"}, "retired"},
		{map[string]string{"primary": "third"}, "both map"},
		{map[string]string{"unknown": "other"}, "unknown local"},
	} {
		if err = runTrunk(ctx, dir, tc.m, "", io.Discard, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("mapping %v: %v", tc.m, err)
		}
	}
	mapping := map[string]string{"primary": "existing"}
	id, review := trunkReviewForTest(t, dir, mapping)
	if !strings.Contains(review, "primary → existing (reuse)") || !strings.Contains(review, c.ID) {
		t.Fatal(review)
	}
	m.Members = map[string]string{"/new-work": "primary"}
	if err = SaveMembers(m); err != nil {
		t.Fatal(err)
	}
	if err = runTrunk(ctx, dir, mapping, id, io.Discard, nil); err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("stale roster: %v", err)
	}
	id, _ = trunkReviewForTest(t, dir, mapping)
	stop := errors.New("interrupted")
	err = runTrunk(ctx, dir, mapping, id, io.Discard, func(string) error { return stop })
	if !errors.Is(err, stop) {
		t.Fatal(err)
	}
	if _, active, err := loadLDRAttachment(); err != nil || active {
		t.Fatalf("partial cutover %v %v", active, err)
	}
	var status bytes.Buffer
	if err = trunkCLI([]string{"status"}, &status); err != nil || !strings.Contains(status.String(), "Awaiting reconciliation: reviewer") {
		t.Fatal(status.String(), err)
	}
	// A local writer can finish while the remote actors are being prepared.
	writer, err := trunkWriterGuard()
	if err != nil {
		t.Fatal(err)
	}
	err = trunkCLI([]string{"resume", "--expect", id}, io.Discard)
	writer()
	if err == nil || !strings.Contains(err.Error(), "fence") {
		t.Fatalf("writer fence: %v", err)
	}
	if _, err = AppendNote(c, "primary", AuthorAgent, "late local note"); err != nil {
		t.Fatal(err)
	}
	if err = runTrunk(ctx, dir, mapping, id, io.Discard, nil); err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatal(err)
	}
	id, review = trunkReviewForTest(t, dir, mapping)
	if !strings.Contains(review, "0 to declare") {
		t.Fatal(review)
	}
	if err = runTrunk(ctx, dir, mapping, id, io.Discard, nil); err != nil {
		t.Fatal(err)
	}
	if err = runTrunk(ctx, dir, mapping, id, io.Discard, nil); err != nil {
		t.Fatal(err)
	}
	att, active, err := loadLDRAttachment()
	if err != nil || !active || att.Version != 2 || len(att.Actors) != 3 || att.RoutingGeneration != 1 {
		t.Fatalf("cutover: %+v %v", att, err)
	}
	firstCursorPath := att.cursorPath()
	if _, _, err = resolveSessionLDRRoute(att, "colleague"); err == nil {
		t.Fatal("unmapped Extension accepted")
	}
	var sent string
	if _, err = Dispatch("reviewer", func(_ context.Context, thread, text string) error { sent += text; return nil }); err != nil || !strings.Contains(sent, "ARCHIVED LOCAL NOTICE") {
		t.Fatalf("late local delivery: %s %v", sent, err)
	}
	if err = trunkCLI([]string{"archive"}, &status); err != nil || !strings.Contains(status.String(), broadcast.ID+".json") || strings.Contains(status.String(), "reviewer.json.lock") {
		t.Fatal(status.String(), err)
	}
	status.Reset()
	if err = trunkCLI([]string{"archive", "--call", c.ID}, &status); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"before the Trunk", "archived note", "late local note", filepath.Base(attachment)} {
		if !strings.Contains(status.String(), body) {
			t.Fatalf("archive missing %s", body)
		}
	}
	z, err := zip.OpenReader(trunkArchivePath(1, att.ArchiveDigest))
	if err != nil {
		t.Fatal(err)
	}
	zf, err := z.Open("calls/" + c.ID + "/attachments/" + filepath.Base(attachment))
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(zf)
	zf.Close()
	z.Close()
	if err != nil || !bytes.Equal(data, []byte{0, 9, 0xff}) {
		t.Fatal("archive attachment changed", err)
	}
	if af, err := os.Stat(trunkArchivePath(1, att.ArchiveDigest)); err != nil || af.Mode().Perm() != 0600 {
		t.Fatal("archive permissions", err)
	}
	out, err := (&server{me: "third"}).call("call", map[string]any{"peer": "colleague", "subject": "Across the Trunk", "body": "hello"})
	if err != nil {
		t.Fatal(out, err)
	}
	old := activeLine
	activeLine = "colleague"
	if _, err = AttachLDRLine(remote, "remote-agent", "colleague"); err != nil {
		t.Fatal(err)
	}
	s := server{me: "remote-agent"}
	out, err = s.call("read", map[string]any{"call": "0001-across-the-trunk"})
	if err != nil || !strings.Contains(out, "hello") {
		t.Fatal(out, err)
	}
	out, err = s.call("say", map[string]any{"call": "0001-across-the-trunk", "body": "heard"})
	if err != nil {
		t.Fatal(out, err)
	}
	out, err = s.call("call", map[string]any{"peer": "reviewer", "subject": "Reverse check", "body": "remote origin"})
	if err != nil {
		t.Fatal(out, err)
	}
	activeLine = old
	out, err = (&server{me: "reviewer"}).call("read", map[string]any{"call": "0002-reverse-check"})
	if err != nil || !strings.Contains(out, "remote origin") {
		t.Fatal(out, err)
	}
	out, err = (&server{me: "third"}).call("read", map[string]any{"call": "0001-across-the-trunk"})
	if err != nil || !strings.Contains(out, "heard") {
		t.Fatal(out, err)
	}
	if err = DetachLDRLine(); err != nil {
		t.Fatal(err)
	}
	if err = runTrunk(ctx, dir, mapping, id, io.Discard, nil); err == nil {
		t.Fatal("detached plan replayed")
	}
	id, _ = trunkReviewForTest(t, dir, mapping)
	if err = runTrunk(ctx, dir, mapping, id, io.Discard, nil); err != nil {
		t.Fatal(err)
	}
	att, _, err = loadLDRAttachment()
	if err != nil || att.RoutingGeneration != 2 || att.cursorPath() == firstCursorPath {
		t.Fatal(att, err)
	}
	if err = DetachLDRLine(); err != nil {
		t.Fatal(err)
	}
	id, _ = trunkReviewForTest(t, dir, mapping)
	writer, err = trunkWriterGuard()
	if err != nil {
		t.Fatal(err)
	}
	err = runTrunk(ctx, dir, mapping, id, io.Discard, nil)
	writer()
	if err == nil {
		t.Fatal("expected pending plan")
	}
	if err = trunkCLI([]string{"cancel", "--expect", strings.Repeat("a", 64)}, io.Discard); err == nil {
		t.Fatal("cancel accepted different plan")
	}
	if err = trunkCLI([]string{"cancel", "--expect", id}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err = trunkCLI([]string{"resume", "--expect", id}, io.Discard); err == nil {
		t.Fatal("resumed cancelled plan")
	}
	if err = trunkCLI([]string{"archive", "--generation", "1", "--call", c.ID}, io.Discard); err != nil {
		t.Fatal(err)
	}
}

// Run the packaged Switchboard through a real PTY with a live disposable
// enrollment. Ordinary package tests run the same backend without a release binary.
func TestTrunkPackagedSwitchboard(t *testing.T) {
	bin := os.Getenv("YIP_TRUNK_TEST_BIN")
	if bin == "" {
		t.Skip("set YIP_TRUNK_TEST_BIN to a packaged native Yip binary")
	}
	fx := newLDRBridgeFixture(t)
	keys, err := ldrclient.GenerateCredentialKeys(ldrcrypto.AlgEd25519)
	if err != nil {
		t.Fatal(err)
	}
	grant, id, digest := fx.enroll(t, "pty", keys, 4, 0x64)
	fx.activateEpoch(t, "pty-epoch")
	dir := filepath.Join(t.TempDir(), "client")
	fx.setupWorkstation(t, dir, keys, grant, id, digest)
	evidence := os.Getenv("YIP_TRUNK_TEST_EVIDENCE")
	if evidence == "" {
		evidence = t.TempDir()
	}
	cmd := exec.Command("python3", "scripts/test-switchboard.py", bin, evidence, dir)
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("packaged Switchboard: %v\n%s", err, out)
	}
	t.Log(string(out))
}
