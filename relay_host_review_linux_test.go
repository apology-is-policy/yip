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
