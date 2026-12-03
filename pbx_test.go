package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/internal/pbxipc"
	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

func TestPBXDaemonProcess(t *testing.T) {
	if os.Getenv("YIP_TEST_PBX_DAEMON") != "1" {
		t.Skip("subprocess fixture")
	}
	serverVersion = "compatible-test-daemon"
	if err := pbxServe(context.Background(), os.Getenv("YIP_V2_HOME")); err != nil {
		t.Fatal(err)
	}
}

func TestPBXOfflineCallsAndProcessRecovery(t *testing.T) {
	// Keep both Unix socket paths inside Darwin's sockaddr_un limit.
	root, err := os.MkdirTemp("/tmp", "yip-pbx-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	home := filepath.Join(root, "v2")
	t.Setenv("YIP_V2_HOME", home)
	t.Setenv("YIP_HOME", filepath.Join(root, "legacy"))
	t.Setenv("YIP_ROOT", filepath.Join(root, "legacy-line"))
	t.Setenv("YIP_PBX_SESSION", "")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var proc *exec.Cmd
	start := func() {
		proc = exec.Command(os.Args[0], "-test.run=^TestPBXDaemonProcess$")
		proc.Env = append(os.Environ(), "YIP_TEST_PBX_DAEMON=1")
		proc.Stdout, proc.Stderr = os.Stderr, os.Stderr
		if err := proc.Start(); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "PBX readiness", func() bool {
			h, err := pbxProbe(ctx)
			return err == nil && h.PID == proc.Process.Pid
		})
	}
	kill := func() {
		if proc == nil {
			return
		}
		if err := proc.Process.Kill(); err != nil {
			t.Error(err)
		}
		proc.Wait()
		proc = nil
	}
	t.Cleanup(kill)
	run := func(body string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := pbxCLI(args, strings.NewReader(body), &out, io.Discard); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return strings.TrimSpace(out.String())
	}
	reject := func(want, body string, args ...string) {
		t.Helper()
		err := pbxCLI(args, strings.NewReader(body), io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%v: expected %q, got %v", args, want, err)
		}
	}
	if got := run("", "status"); got != "PBX stopped" {
		t.Fatal(got)
	}
	start()
	if _, err := pbxStart(ctx, home, "unsupported-test-feature"); err == nil || !strings.Contains(err.Error(), "unsupported-test-feature") {
		t.Fatalf("missing capability: %v", err)
	}
	health, err := pbxStart(ctx, home, "extension-setup")
	if err != nil || health.PID != proc.Process.Pid || health.Build == serverVersion {
		t.Fatalf("expected the running compatible daemon: %+v, %v", health, err)
	}
	const name = "studio"
	dir := filepath.Join(home, "lines", name)
	run("", "line", "create", name)
	var line pbxLine
	if err := wizardLoad(pbxRegistry(dir), &line); err != nil {
		t.Fatal(err)
	}
	// Simulate interruption just before final publication. All enrollment and
	// authority records already exist. A retry must retain the verified Line.
	if err := os.Remove(pbxRegistry(dir)); err != nil {
		t.Fatal(err)
	}
	kill()
	start()
	if got := run("", "line", "list"); got != "" {
		t.Fatalf("incomplete Line listed: %s", got)
	}
	run("", "line", "clock", name)
	if got := run("", "line", "create", name); !strings.Contains(got, line.ID) {
		t.Fatal(got)
	}
	if got := run("", "line", "list"); got != name {
		t.Fatal(got)
	}
	if got := run("", "line", "create", name); !strings.Contains(got, line.ID) {
		t.Fatal(got)
	}
	file := func(ext string) string { return filepath.Join(root, ext+".session") }
	for _, ext := range []string{"alice", "bob", "charlie"} {
		run("", "ext", "add", name, ext)
		run("", "ext", "add", name, ext)
		run("", "ext", "bind", name, ext, "--out", file(ext))
	}
	if err := wizardLoad(pbxRegistry(dir), &line); err != nil {
		t.Fatal(err)
	}
	for _, socket := range []string{pbxipc.API, pbxipc.Engine} {
		st, err := os.Lstat(filepath.Join(home, socket))
		if err != nil || st.Mode().Type() != os.ModeSocket || st.Mode().Perm() != 0600 {
			t.Fatalf("%s: %v %v", socket, st, err)
		}
	}
	const call = "0001-studio-test"
	callArgs := []string{"call", "bob", "Studio test", "--request-id", strings.Repeat("a", 32), "--session", file("alice")}
	open := run("hello from Alice", callArgs...)
	if !strings.Contains(open, call) || run("hello from Alice", callArgs...) != open {
		t.Fatal(open)
	}
	if got := run("", "ring", "--session", file("bob")); !strings.Contains(got, call) {
		t.Fatal(got)
	}
	reject("does not hold the floor", "unexpected", "say", call, "--session", file("alice"))
	reject("no such call", "", "read", call, "--session", file("charlie"))

	for i, ext := range []string{"bob", "alice"} {
		// Lose the service after signing, once on each side of the relay commit.
		// Submit directly in the second case to deliberately withhold the reply
		// from the client outbox while the real engine commits the intent.
		r := pbxRequest{Op: "say", Line: name, Ext: ext, Call: call, Body: "recovery message by " + ext, RequestID: fmt.Sprintf("%032x", i+1)}
		seq := func() uint64 {
			cl, sess, err := openPBXClient(ctx, dir, line)
			if err != nil {
				t.Fatal(err)
			}
			defer cl.Close()
			defer sess.Close()
			if err := cl.PrepareForMutation(ctx, sess, ldrcrypto.PrincipalCredential); err != nil {
				t.Fatal(err)
			}
			_, staged, err := pbxStageWrite(dir, line, r, cl)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range cl.OutboxSnapshot() {
				if e.OpID != staged.OpID {
					continue
				}
				if e.Status != ldrcore.OutPending || len(e.IntentBytes) == 0 {
					t.Fatal("missing durable intent")
				}
				if i == 0 {
					return 0
				}
				rep, err := sess.Submit(ctx, e.IntentBytes, e.PayloadSidecar, e.WrapSidecars)
				if err != nil || rep.Outcome.Kind != ldrcore.Committed {
					t.Fatalf("engine submit: %v %v", rep.Outcome, err)
				}
				return rep.Outcome.Seq
			}
			t.Fatal("missing signed entry")
			return 0
		}()
		kill()
		start()
		args := []string{"say", call, "--request-id", r.RequestID, "--session", file(ext)}
		before := run("", "result", r.RequestID, "--session", file(ext))
		if !strings.HasPrefix(before, "Pending ") {
			t.Fatal(before)
		}
		got := run(r.Body, args...)
		if seq != 0 && !strings.Contains(got, fmt.Sprintf("sequence %d ", seq)) {
			t.Fatalf("lost original sequence %d: %s", seq, got)
		}
		if again := run(r.Body, args...); again != got {
			t.Fatalf("duplicate result: %s / %s", got, again)
		}
		if run("", "result", r.RequestID, "--session", file(ext)) != got {
			t.Fatal("receipt differs from commit")
		}
		reject("already belongs to another message", "changed body", args...)
		if tr := run("", "read", call, "--session", file(ext)); strings.Count(tr, r.Body) != 1 {
			t.Fatal(tr)
		}
	}
	if tr := run("", "read", call, "--session", file("bob"), "--since", "2"); strings.Contains(tr, "recovery message by bob") || !strings.Contains(tr, "turn 3") || !strings.Contains(tr, "recovery message by alice") {
		t.Fatal(tr)
	}
	bob, err := readPBXSession(file("bob"))
	if err != nil {
		t.Fatal(err)
	}
	fake := pbxRequest{Op: "ring", Line: name, LineID: line.ID, Ext: "alice", Revision: bob.Revision}
	if _, err := pbxRPC(ctx, "/v2/extension", bob.Token, &fake); err == nil {
		t.Fatal("accepted a different Extension's session")
	}
	if _, err := pbxRPC(ctx, "/v2/admin", bob.Token, &pbxRequest{Op: "stop"}); err == nil {
		t.Fatal("accepted Extension as administrator")
	}
	run("", "ext", "unbind", name, "bob")
	reject("session is stale", "", "ring", "--session", file("bob"))
	reject("binding changed", "", "ext", "bind", name, "bob", "--out", file("bob"))
	run("", "ext", "bind", name, "bob", "--out", file("bob-next"))
	run("", "bye", call, "--session", file("alice"))
	run("", "bye", call, "--session", file("bob-next"))
	if got := run("", "ring", "--session", file("bob-next")); got != "nothing ringing." {
		t.Fatal(got)
	}
	if got := run("other direction", "call", "alice", "Return call", "--session", file("bob-next")); !strings.Contains(got, "0002-return-call") {
		t.Fatal(got)
	}
	if got := run("", "ring", "--session", file("alice")); !strings.Contains(got, "0002-return-call") {
		t.Fatal(got)
	}
	run("", "stop")
	if err := proc.Wait(); err != nil {
		t.Fatal(err)
	}
	proc = nil
	for _, name := range []string{"legacy", "legacy-line"} {
		if _, err := os.Stat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Fatalf("legacy path %s touched: %v", name, err)
		}
	}
}
