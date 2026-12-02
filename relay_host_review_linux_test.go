package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestReviewRIAMaintenanceLifecycle(t *testing.T) {
	bin := os.Getenv("YIP_REVIEW_BIN")
	if bin == "" {
		t.Skip("requires separate binary")
	}
	for _, mode := range []string{"previous-session", "systemd-service"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			useHelperRelay(t)
			ws, board := riaShortDir(t), newRIABoard(t)
			host, lines, addr, _ := riaRunningRelay(t, ws, board, 1)
			stopHelperRelays()
			unit := "yip-review-" + filepath.Base(ws) + ".service"
			if mode == "previous-session" {
				start := exec.CommandContext(ctx, bin, "relay", "start", "--workspace", ws)
				start.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
				if out, err := start.CombinedOutput(); err != nil {
					t.Fatalf("earlier session: %s (%v)", out, err)
				}
			} else {
				args := []string{"-n", "systemd-run", "--quiet", "--unit=" + unit, "--uid=" + strconv.Itoa(os.Getuid()), "--property=Restart=on-failure", bin, "relay"}
				args = append(args, host.serveArgs(riaRelayDir(ws), addr)...)
				if out, err := exec.CommandContext(ctx, "sudo", args...).CombinedOutput(); err != nil {
					t.Fatalf("disposable unit: %s (%v)", out, err)
				}
				t.Cleanup(func() { _ = exec.Command("sudo", "-n", "systemctl", "stop", unit).Run() })
			}
			until := time.Now().Add(10 * time.Second)
			for !riaRelayRunning(ws) && time.Now().Before(until) {
				time.Sleep(50 * time.Millisecond)
			}
			riaRelayServes(t, ws, host, lines...)
			t.Cleanup(func() {
				pid, err := riaRelayPID(ws)
				if err != nil {
					return
				}
				exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
				if err == nil && exe == bin {
					_ = syscall.Kill(pid, syscall.SIGTERM)
				}
			})
			before, err := riaRelayPID(ws)
			if err != nil {
				t.Fatal(err)
			}
			mainPID := func() string {
				raw, err := exec.CommandContext(ctx, "systemctl", "show", unit, "--property=MainPID", "--value").Output()
				if err != nil {
					t.Fatal(err)
				}
				return strings.TrimSpace(string(raw))
			}
			if mode == "systemd-service" && mainPID() != strconv.Itoa(before) {
				t.Fatal("original listener is not the unit's MainPID")
			}

			agent := exec.CommandContext(ctx, bin, "relay", "agent", "--workspace", ws, "--address", addr, "--listen", addr, "--owner", board.owner, "--maintenance")
			agent.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			agent.Stdin = strings.NewReader("yes\n")
			agent.Stderr = os.Stderr
			out, err := agent.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := agent.Start(); err != nil {
				t.Fatal(err)
			}
			defer agent.Process.Kill()
			reader := bufio.NewScanner(out)
			var line string
			for reader.Scan() {
				if s := strings.TrimSpace(reader.Text()); strings.HasPrefix(s, riaScheme) {
					line = s
					break
				}
			}
			if line == "" {
				if err := agent.Wait(); err != nil && mode == "systemd-service" && mainPID() == strconv.Itoa(before) {
					riaRelayServes(t, ws, host, lines...)
					t.Log("refused before stopping the managed service")
					return
				}
				t.Fatal("agent did not offer a connection")
			}
			conn, err := riaDial(ctx, line, board.hc)
			if err != nil {
				t.Fatal(err)
			}
			if s := riaMustState(t, conn); !s.RelayPaused {
				t.Fatal("missing maintenance flag")
			}
			if err := conn.Abort(ctx); err != nil {
				t.Fatal(err)
			}
			for reader.Scan() {
			}
			if err := agent.Wait(); err != nil {
				t.Fatal(err)
			}
			riaRelayServes(t, ws, host, lines...)
			after, err := riaRelayPID(ws)
			if err != nil {
				t.Fatal(err)
			}
			if riaExists(riaPausedPath(ws)) {
				t.Fatal("left pause marker after abort")
			}
			if mode == "systemd-service" {
				current := mainPID()
				t.Logf("listener before=%d after=%d managed MainPID=%s", before, after, current)
				if current != strconv.Itoa(after) {
					t.Fatalf("relay answering after abort is no longer owned by its service")
				}
			} else {
				t.Logf("separate-session maintenance restored confirmed line with listener %d (was %d)", after, before)
			}
		})
	}
}

// Close a disposable controlling terminal while its foreground setup agent is
// waiting for the board. The prior relay was started in a separate session.
func TestReviewRIATerminalHangup(t *testing.T) {
	bin := os.Getenv("YIP_REVIEW_BIN")
	if bin == "" {
		t.Skip("requires separate binary")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	useHelperRelay(t)
	ws, b := riaShortDir(t), newRIABoard(t)
	host, lines, addr, _ := riaRunningRelay(t, ws, b, 1)
	stopHelperRelays()
	start := exec.CommandContext(ctx, bin, "relay", "start", "--workspace", ws)
	start.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if out, err := start.CombinedOutput(); err != nil {
		t.Fatalf("earlier session: %s (%v)", out, err)
	}
	t.Cleanup(func() {
		pid, err := riaRelayPID(ws)
		if err != nil {
			return
		}
		exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		if err == nil && exe == bin {
			_ = syscall.Kill(pid, syscall.SIGTERM)
		}
	})
	script := `
import os, pty, sys
pid, terminal = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], sys.argv[1:])
os.write(terminal, b"yes\n")
pending = b""
while True:
    pending += os.read(terminal, 4096)
    lines = pending.split(b"\n")
    pending = lines.pop()
    connection = next((line.strip() for line in lines if line.strip().startswith(b"yip-ria://")), None)
    if connection:
        print(connection.decode(), flush=True)
        break
if sys.stdin.readline().strip() != "close":
    raise ValueError("missing fixture command")
os.close(terminal)
_, status = os.waitpid(pid, 0)
print("agent exit code:", os.waitstatus_to_exitcode(status), flush=True)
`
	term := exec.CommandContext(ctx, "python3", "-c", script, bin, "relay", "agent", "--workspace", ws, "--address", addr, "--listen", addr, "--owner", b.owner, "--maintenance")
	input, err := term.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := term.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	term.Stderr = os.Stderr
	if err := term.Start(); err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	scan := bufio.NewScanner(output)
	if !scan.Scan() {
		t.Fatal("terminal did not report agent connection")
	}
	conn, err := riaDial(ctx, scan.Text(), b.hc)
	if err != nil {
		t.Fatal(err)
	}
	if state := riaMustState(t, conn); !state.RelayPaused {
		t.Fatal("relay was not paused before terminal closed")
	}
	if _, err := fmt.Fprintln(input, "close"); err != nil {
		t.Fatal(err)
	}
	for scan.Scan() {
		t.Log(scan.Text())
	}
	if err := term.Wait(); err != nil {
		t.Fatal(err)
	}
	if !riaRelayRunning(ws) {
		pending := riaExists(riaPausedPath(ws))
		recoverCmd := exec.CommandContext(ctx, bin, "relay", "start", "--workspace", ws)
		out, err := recoverCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("after terminal closed relay down, mark=%v, explicit restart: %s (%v)", pending, out, err)
		}
		riaRelayServes(t, ws, host, lines...)
		t.Fatalf("after terminal closed relay down, pause mark=%v; explicit relay start restored original Line", pending)
	}
	riaRelayServes(t, ws, host, lines...)
}

// A parsed HTTP 200 without its instance is inconclusive. The stand-in
// performs the same graceful stop after sending that abbreviated receipt.
func TestReviewUncertainStopKeepsRecovery(t *testing.T) {
	useHelperRelay(t)
	ws, b := riaShortDir(t), newRIABoard(t)
	host, lines, addr, _ := riaRunningRelay(t, ws, b, 1)
	stopHelperRelays()
	riaStandInProcess(t, ws, "short-receipt")
	r, err := tryStartRIA(t, ws, b.owner, riaMaintenance(&riaConsole{answer: true}, func(o *riaOpts) { o.Listen = addr }))
	if err != nil {
		t.Fatalf("the relay exited after returning an incomplete receipt: %v (recovery mark %v)", err, riaExists(riaPausedPath(ws)))
	}
	if !riaExists(riaPausedPath(ws)) {
		t.Fatal("the paused relay has no recovery mark")
	}
	if err := r.stop(); err != nil {
		t.Fatal(err)
	}
	riaRelayServes(t, ws, host, lines...)
}

func TestReviewSameServiceClassification(t *testing.T) {
	previous := riaControlGroups
	t.Cleanup(func() { riaControlGroups = previous })
	const relayPID = 7001
	for _, path := range []string{"0::/system.slice/team-relay.service", "0::/system.slice/team-relay.service/workers", "0::/system.slice/unknown.slice"} {
		var reads []int
		riaControlGroups = func(pid int) (string, error) {
			reads = append(reads, pid)
			return path, nil
		}
		if err := riaRelayKeeper(relayPID); err == nil {
			t.Errorf("%s: allowed a service-owned or uncertain relay to enter maintenance", path)
		}
		if len(reads) != 1 || reads[0] != relayPID {
			t.Errorf("%s: inspected processes %v, want the relay alone", path, reads)
		}
	}
}
