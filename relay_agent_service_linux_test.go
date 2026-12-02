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
// helper relay, as everywhere else.
func TestRIAMaintenanceLeavesARelayToItsService(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("makes a systemd unit with sudo; runs on a CI runner only")
	}
	if _, err := exec.LookPath("systemd-run"); err != nil {
		t.Skip("no systemd-run on this system")
	}
	if err := exec.Command("sudo", "-n", "true").Run(); err != nil {
		t.Skip("sudo asks for a password here")
	}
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
		{"this build's launcher ran inside the service", true, "belongs to the service %s on this host. This agent would stop it and then start it again itself, outside that service"},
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
