package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The real service case, found by Codex on Ubuntu (call 0012, turn 39): the
// folder's relay is the main process of a systemd service of this login, with
// Restart=on-failure. Maintenance used to stop it and start it again outside
// the service, which then reported no main process. Now the relay is left to
// its service: nobody is asked, nothing is written, and the service still owns
// the process that answers.
//
// This makes a transient unit with sudo, so it runs only on a GitHub runner,
// where sudo asks for no password. The relay in the unit is this test binary's
// helper relay, as everywhere else. The agent reads the system's own record
// of the relay's control group here, as it does outside the tests.
func TestRIAMaintenanceLeavesARelayToItsService(t *testing.T) {
	riaNeedsServiceManager(t)
	riaRealControlGroups(t)
	useHelperRelay(t)
	b := newRIABoard(t)

	for _, c := range []struct {
		name   string
		marker bool
		want   string
	}{
		// What a unit with `ExecStart=yip relay serve …` gives: the relay does
		// not say that this build's launcher started it.
		{"its own command is the service", false, "was not started by `yip relay start` or by an agent"},
		// What a unit that runs `yip relay start` gives: the relay says it was
		// started detached, and its control group says whose it is.
		{"this build's launcher ran inside the service", true, "is running in the service %s. Yip cannot preserve that service's supervision during maintenance, so the relay was left running and nothing was changed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ws := riaShortDir(t)
			host, lines, addr, _ := riaRunningRelay(t, ws, b, 1)
			stopHelperRelays()
			unit := "yip-test-" + filepath.Base(ws) + ".service"
			serve, err := json.Marshal(host.serveArgs(riaRelayDir(ws), addr))
			if err != nil {
				t.Fatal(err)
			}
			args := []string{"-n", "systemd-run", "--quiet", "--unit=" + unit, "--uid=" + strconv.Itoa(os.Getuid()),
				"--property=Restart=on-failure",
				"--setenv=YIP_RIA_HELPER=1", "--setenv=YIP_RIA_HELPER_ARGS=" + string(serve),
				fmt.Sprintf("--setenv=YIP_RIA_HELPER_OWNER=%d", os.Getpid())}
			if c.marker {
				args = append(args, "--setenv="+riaRelayLaunchEnv+"="+riaRelayDetached)
			}
			// No anchors in the pattern: a service manager reads a dollar sign
			// in a command line as the start of a variable.
			args = append(args, os.Args[0], "-test.run=TestRIAHelperRelay")
			if out, err := exec.Command("sudo", args...).CombinedOutput(); err != nil {
				t.Fatalf("the transient unit: %v\n%s", err, out)
			}
			t.Cleanup(func() { _ = exec.Command("sudo", "-n", "systemctl", "stop", unit).Run() })
			for deadline := time.Now().Add(30 * time.Second); !riaRelayRunning(ws); time.Sleep(50 * time.Millisecond) {
				if time.Now().After(deadline) {
					status, _ := exec.Command("sudo", "-n", "systemctl", "status", "--no-pager", "--lines=40", unit).CombinedOutput()
					t.Fatalf("the relay in the unit did not answer on the folder's socket:\n%s", status)
				}
			}
			riaRelayServes(t, ws, host, lines...)
			mainPID := func() string {
				raw, err := exec.Command("systemctl", "show", unit, "--property=MainPID", "--value").Output()
				if err != nil {
					t.Fatal(err)
				}
				return strings.TrimSpace(string(raw))
			}
			pid, err := riaRelayPID(ws)
			if err != nil || mainPID() != strconv.Itoa(pid) {
				t.Fatalf("the folder's relay is process %d (%v) and the unit's main process is %s", pid, err, mainPID())
			}
			record, _ := riaCgroupRecord(pid)
			own, _ := riaCgroupRecord(os.Getpid())
			t.Logf("the relay's control groups: %q; this test's: %q", strings.TrimSpace(record), strings.TrimSpace(own))

			yes := &riaConsole{answer: true}
			r, err := tryStartRIA(t, ws, b.owner, riaMaintenance(yes, nil))
			want := c.want
			if strings.Contains(want, "%s") {
				want = fmt.Sprintf(want, unit)
			}
			if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), fmt.Sprintf("(process %d)", pid)) {
				t.Fatalf("maintenance beside a relay that a service runs: %v\nwant: %s", err, want)
			}
			if len(yes.prompts()) != 0 || strings.Contains(r.out.String(), "Maintenance pauses it") {
				t.Fatalf("a person was asked about a relay that is never paused:\n%s", r.out.String())
			}
			if riaExists(riaPausedPath(ws)) {
				t.Fatal("a relay that was not paused has a mark")
			}
			time.Sleep(300 * time.Millisecond)
			if now, err := riaRelayPID(ws); err != nil || now != pid || mainPID() != strconv.Itoa(pid) {
				t.Fatalf("afterwards the folder's relay is process %d (%v), it was %d, and the unit's main process is %s", now, err, pid, mainPID())
			}
			riaRelayServes(t, ws, host, lines...)
		})
	}
}

// riaNeedsServiceManager skips a test that makes a systemd unit with sudo
// anywhere but on a GitHub runner, where sudo asks for no password.
func riaNeedsServiceManager(t *testing.T) {
	t.Helper()
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("makes a systemd unit with sudo; runs on a CI runner only")
	}
	if _, err := exec.LookPath("systemd-run"); err != nil {
		t.Skip("no systemd-run on this system")
	}
	if err := exec.Command("sudo", "-n", "true").Run(); err != nil {
		t.Skip("sudo asks for a password here")
	}
}

// riaRealControlGroups makes the agent read the system's own record of a
// process's control groups for the length of a test, as it does outside the
// tests.
func riaRealControlGroups(t *testing.T) {
	t.Helper()
	was := riaControlGroups
	riaControlGroups = riaCgroupRecord
	t.Cleanup(func() { riaControlGroups = was })
}

// The other side of the real service case: a relay that lies in a scope, as
// one does that was started from a login session, is paused and comes back,
// with the system's own record read. The test run itself lies in the service
// of the CI runner, and that is not asked: only where the relay lies decides.
func TestRIAMaintenancePausesARelayInAScope(t *testing.T) {
	riaNeedsServiceManager(t)
	riaRealControlGroups(t)
	useHelperRelay(t)
	b := newRIABoard(t)
	ws := riaShortDir(t)
	host, lines, addr, _ := riaRunningRelay(t, ws, b, 1)
	stopHelperRelays()

	unit := "yip-test-" + filepath.Base(ws) + ".scope"
	serve, err := json.Marshal(host.serveArgs(riaRelayDir(ws), addr))
	if err != nil {
		t.Fatal(err)
	}
	// A scope runs its command in the foreground of systemd-run, so the
	// command is started and left running. It is told what this build's
	// launcher tells a relay.
	scope := exec.Command("sudo", "-n", "systemd-run", "--scope", "--quiet", "--unit="+unit, "--uid="+strconv.Itoa(os.Getuid()),
		"--setenv=YIP_RIA_HELPER=1", "--setenv=YIP_RIA_HELPER_ARGS="+string(serve),
		fmt.Sprintf("--setenv=YIP_RIA_HELPER_OWNER=%d", os.Getpid()),
		"--setenv="+riaRelayLaunchEnv+"="+riaRelayDetached,
		os.Args[0], "-test.run=TestRIAHelperRelay")
	var said strings.Builder
	scope.Stdout, scope.Stderr = &said, &said
	if err := scope.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() { _ = scope.Wait(); close(ended) }()
	t.Cleanup(func() {
		_ = exec.Command("sudo", "-n", "systemctl", "stop", unit).Run()
		<-ended
	})
	for deadline := time.Now().Add(30 * time.Second); !riaRelayRunning(ws); time.Sleep(50 * time.Millisecond) {
		select {
		case <-ended:
			t.Fatalf("the relay in the scope ended while starting:\n%s", said.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the relay in the scope did not answer on the folder's socket:\n%s", said.String())
		}
	}
	riaRelayServes(t, ws, host, lines...)
	pid, err := riaRelayPID(ws)
	if err != nil {
		t.Fatal(err)
	}
	record, _ := riaCgroupRecord(pid)
	own, _ := riaCgroupRecord(os.Getpid())
	t.Logf("the relay's control groups: %q; this test's: %q", strings.TrimSpace(record), strings.TrimSpace(own))
	if unitOf, owner := riaCgroupOwner(record); owner != riaOwnerScope || unitOf != unit {
		t.Fatalf("the relay is not in the scope it was started in: %q", record)
	}

	yes := &riaConsole{answer: true}
	r := startRIA(t, ws, b.owner, riaMaintenance(yes, nil))
	riaSays(t, "the agent", r.out.String(), fmt.Sprintf("(process %d)", pid), "The relay has stopped.")
	if st := riaMustState(t, r.dial(b)); !st.RelayPaused || riaProcessAlive(pid) || len(yes.prompts()) != 1 {
		t.Fatalf("paused %v, the relay alive %v, asked %d time(s)", st.RelayPaused, riaProcessAlive(pid), len(yes.prompts()))
	}
	if err := r.stop(); err != nil {
		t.Fatal(err)
	}
	riaRelayServes(t, ws, host, lines...)
	if riaExists(riaPausedPath(ws)) {
		t.Fatal("the mark stayed beside the relay that was started")
	}
}
