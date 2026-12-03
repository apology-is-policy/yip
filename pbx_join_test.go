package main

import (
	"context"
	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPBXNativeLineCutover(t *testing.T) {
	fx := newLDRBridgeFixture(t)
	root, err := os.MkdirTemp("/tmp", "yj-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	member := filepath.Join(root, "enrolled")
	ck, _ := ldrclient.GenerateCredentialKeys(ldrcrypto.AlgEd25519)
	g, id, h := fx.enroll(t, "local", ck, 2, 44)
	fx.activateEpoch(t, "readers")
	fx.setupWorkstation(t, member, ck, g, id, h)
	home := filepath.Join(root, "pbx")
	t.Setenv("YIP_V2_HOME", home)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	var daemon *exec.Cmd
	start := func() {
		daemon = exec.Command(os.Args[0], "-test.run=^TestPBXDaemonProcess$")
		daemon.Env = append(os.Environ(), "YIP_TEST_PBX_DAEMON=1")
		daemon.Stderr = os.Stderr
		if err := daemon.Start(); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "PBX socket", func() bool { h, e := pbxProbe(ctx); return e == nil && h.PID == daemon.Process.Pid })
	}
	stop := func() {
		if daemon != nil {
			daemon.Process.Kill()
			daemon.Wait()
			daemon = nil
		}
	}
	start()
	defer stop()
	call := func(args ...string) (string, error) {
		var out strings.Builder
		e := pbxCLI(args, strings.NewReader("known archived phrase"), &out, io.Discard)
		return out.String(), e
	}
	run := func(args ...string) string {
		t.Helper()
		txt, e := call(args...)
		if e != nil {
			t.Fatalf("%v: %v", args, e)
		}
		return txt
	}
	run("line", "create", "studio")
	for _, name := range []string{"alice", "bob"} {
		run("ext", "add", "studio", name)
		run("ext", "bind", "studio", name, "--out", filepath.Join(root, name))
	}
	run("call", "bob", "source", "--session", filepath.Join(root, "alice"))
	args := []string{"studio", "--dir", member, "--map", "alice=alex"}
	tag := func() string {
		t.Helper()
		msg := run(append([]string{"trunk", "review"}, args...)...)
		return strings.Fields(msg)[1]
	}
	initial := tag()
	run("say", "0001-source", "--session", filepath.Join(root, "bob"))
	apply := func(id string) (string, error) {
		argv := append([]string{"trunk", "apply"}, args...)
		return call(append(argv, "--expect", id)...)
	}
	if _, e := apply(initial); e == nil {
		t.Fatal("stale source review applied")
	}
	current := tag()
	run("bay", "add", "fixture", "cutover fixture")
	run("hold", "fixture", "local test", "--session", filepath.Join(root, "alice"))
	if _, e := apply(current); e == nil || !strings.Contains(e.Error(), "release workstation Bay") {
		t.Fatal("cutover bypassed live Bay", e)
	}
	if !strings.Contains(run("trunk", "status", "studio"), "Pending plan "+current) {
		t.Fatal("missing durable plan")
	}
	stop()
	start()
	// The Bay and old Line remain usable while declarations have already reached the CO.
	var bay pbxBay
	if e := readState(filepath.Join(home, "runtime", "bays", "fixture.json"), &bay); e != nil || bay.Held == nil {
		t.Fatal(e)
	}
	run("release", "fixture", bay.Held.Claim.Ticket, "--session", filepath.Join(root, "alice"))
	run("trunk", "resume", "studio", "--expect", current)
	run("trunk", "resume", "studio", "--expect", current)
	if _, e := call("ring", "--session", filepath.Join(root, "alice")); e == nil {
		t.Fatal("archived session still active")
	}
	if got := run("trunk", "archive", "studio", "--call", "0001-source"); !strings.Contains(got, "known archived phrase") {
		t.Fatal(got)
	}
	run("ext", "bind", "studio", "alex", "--out", filepath.Join(root, "alex"))
	run("call", "bob", "destination", "--session", filepath.Join(root, "alex"))
	stop()
	start()
	if got := run("trunk", "archive", "studio"); !strings.Contains(got, "0001-source") {
		t.Fatal(got)
	}
	if got := run("read", "0001-destination", "--session", filepath.Join(root, "alex")); !strings.Contains(got, "destination") {
		t.Fatal(got)
	}
}
