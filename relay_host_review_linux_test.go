package main

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/ldrrelay"
	"github.com/apology-is-policy/yip/ldrstore"
)

// Run the actual binary on loopback, including the default detached launcher.
func TestReviewRIAHomeInstall(t *testing.T) {
	bin := os.Getenv("YIP_REVIEW_BIN")
	if bin == "" {
		t.Skip("requires a separately built yip")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	ws := riaShortDir(t)
	board := newRIABoard(t)
	addr := riaFreeAddr(t)
	cmd := exec.CommandContext(ctx, bin, "relay", "agent", "--workspace", ws, "--owner", board.owner, "--address", addr, "--listen", addr)
	cmd.Env = append(os.Environ(), "HOME="+t.TempDir())
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	scan := bufio.NewScanner(stdout)
	var line string
	for scan.Scan() {
		if s := strings.TrimSpace(scan.Text()); strings.HasPrefix(s, riaScheme) {
			line = s
			break
		}
	}
	if line == "" {
		t.Fatalf("no connection line: %v", scan.Err())
	}
	conn, err := riaDial(ctx, line, board.hc)
	if err != nil {
		t.Fatal(err)
	}
	host, err := conn.Identity(ctx, "https://"+addr, false)
	if err != nil {
		t.Fatal(err)
	}
	lines, _ := riaStage(t, conn, host, 1, 2)
	h, err := conn.Finish(ctx, host, lines)
	if err != nil || !h.Done || h.Relay != host || !riaSameLines(h.Lines, lines...) {
		t.Fatalf("handover: %+v, %v", h, err)
	}
	for scan.Scan() {
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}

	// The relay detached from the installer. Identify our child by the peer
	// of this fixture's private socket and its exact, separately built binary.
	var dialer net.Dialer
	sock, err := dialer.DialContext(ctx, "unix", ldrrelay.DefaultAdminSocketPath(riaRelayDir(ws)))
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	raw, err := sock.(*net.UnixConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var peer *syscall.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		peer, peerErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || peerErr != nil {
		t.Fatalf("socket owner: %v %v", err, peerErr)
	}
	pid := int(peer.Pid)
	exe, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
	if err != nil || exe != bin {
		t.Fatalf("unexpected fixture process %q: %v", exe, err)
	}
	defer syscall.Kill(pid, syscall.SIGTERM)
	if err := riaAwaitRelay(ctx, riaHandover{Relay: host}); err != nil {
		t.Fatal(err)
	}
	riaHandedOver(t, ws, host, lines...)
	riaRelayServes(t, ws, host, lines...)
}

func TestReviewRIAFinishAfterStoreContention(t *testing.T) {
	useHelperRelay(t)
	ws := riaShortDir(t)
	r, c, host := riaAgentWithIdentity(t, ws, newRIABoard(t), nil)
	lines, _ := riaStage(t, c, host, 1, 2)
	held, err := ldrstore.OpenFileStore(riaRelayDir(ws))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	_, err = c.Finish(ctx, host, lines)
	state := riaMustState(t, c)
	closeErr := held.Close()
	if !errors.Is(err, errRIAIncomplete) || !riaNeedsReconciling(err) || state.Stage != riaStageCommitting || !riaSameLines(state.LinesConfirmed, lines...) {
		t.Fatalf("Finish during contention: state=%+v err=%v", state, err)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	h, err := c.Finish(ctx, host, lines)
	if err != nil || !h.Done || !riaSameLines(h.Lines, lines...) {
		t.Fatalf("Finish after lock release: %+v, %v", h, err)
	}
	if err := r.wait(30 * time.Second); err != nil {
		t.Fatal(err)
	}
	riaHandedOver(t, ws, host, lines...)
	riaRelayServes(t, ws, host, lines...)
}

func TestReviewRIAMissingStageOnResume(t *testing.T) {
	useHelperRelay(t)
	healed := riaFailLine(t, riaLine2)
	ws := riaShortDir(t)
	r, c, host := riaAgentWithIdentity(t, ws, newRIABoard(t), nil)
	lines, _ := riaStage(t, c, host, 1, 2)
	h, err := c.Finish(context.Background(), host, lines)
	if err != nil || h.Done || len(h.Failed) != 1 {
		t.Fatalf("expected partial installation: %+v, %v", h, err)
	}
	if err := r.stop(); err != nil {
		t.Fatal(err)
	}
	healed.Store(true)
	path := filepath.Join(riaStagedDir(ws), lines[1].LineID+".cbor")
	if err := os.Rename(path, path+".unavailable"); err != nil {
		t.Fatal(err)
	}
	var report strings.Builder
	if err := riaStartWorkspace(ws, 10*time.Second, &report); err == nil {
		t.Errorf("resume reported success without the second confirmed line: %s", report.String())
	}
	if !riaExists(riaMarkerPath(ws)) {
		t.Error("the committing marker was cleared")
	}
	if err := os.Rename(path+".unavailable", path); err != nil {
		t.Fatal(err)
	}
	if err := riaStartWorkspace(ws, 10*time.Second, &report); err != nil {
		t.Fatalf("resume after restoring descriptor: %v, %s", err, report.String())
	}
	riaHandedOver(t, ws, host, lines...)
	riaRelayServes(t, ws, host, lines...)
}
