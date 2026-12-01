package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/ldrrelay"
)

// The end of a run: finish, the hand-over of the port to a real relay process,
// and every way a run can stop on the way there. The relay is this test binary
// started as `yip relay serve`, on loopback, in the test's own folder.

// riaStage stages one line per tag and returns the lines as the agent lists
// them, with their bytes.
func riaStage(t *testing.T, c *riaConn, host wizardHost, tags ...byte) (lines []riaLine, raws [][]byte) {
	t.Helper()
	for _, tag := range tags {
		raw, line := riaTestLine(t, host, tag)
		if _, _, err := c.Line(context.Background(), raw); err != nil {
			t.Fatalf("staging line %02x: %v", tag, err)
		}
		lines, raws = append(lines, line), append(raws, raw)
	}
	return lines, raws
}

// riaRelayServes requires a relay that answers at its address with its own
// TLS key and reports these lines on its local admin socket.
func riaRelayServes(t *testing.T, ws string, host wizardHost, lines ...riaLine) {
	t.Helper()
	origin, err := host.origin()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := ldrrelay.ProbeOrigin(ctx, origin); err != nil {
		t.Fatalf("the relay at %s: %v", host.URL, err)
	}
	if _, err := riaRelayReports(ws, lines); err != nil {
		t.Fatalf("the relay's lines: %v", err)
	}
	st, err := ldrrelay.ReadAdminStatus(ctx, ldrrelay.DefaultAdminSocketPath(riaRelayDir(ws)))
	if err != nil || len(st.Lines) != len(lines) {
		t.Fatalf("the relay reports %d line(s), want %d (%v)", len(st.Lines), len(lines), err)
	}
}

// riaHandedOver requires the record of a finished run that confirmed these
// lines and had no others, and nothing left of the run.
func riaHandedOver(t *testing.T, ws string, host wizardHost, lines ...riaLine) {
	t.Helper()
	res := riaReadResult(t, ws)
	if res.Stage != riaStageHandedOver || res.Relay != host || !riaSameLines(res.Lines, lines...) || !riaSameLines(res.Confirmed, lines...) || res.AtMS <= 0 {
		t.Fatalf("the run's record: %+v", res)
	}
	if got := riaNames(t, riaStagedDir(ws)); len(got) != 0 || riaExists(riaMarkerPath(ws)) {
		t.Fatalf("a finished run left %v staged, marker %v", got, riaExists(riaMarkerPath(ws)))
	}
}

func riaReadResult(t *testing.T, ws string) riaResult {
	t.Helper()
	raw, err := os.ReadFile(riaResultPath(ws))
	if err != nil {
		t.Fatalf("the run's record: %v", err)
	}
	var res riaResult
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	return res
}

// riaAwaitFor is the board's wait, given up after d. The wait has to end when
// it is given up; one that does not fails the test and does not hang it.
func riaAwaitFor(t *testing.T, d time.Duration, expect riaHandover) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- riaAwaitRelay(ctx, expect) }()
	select {
	case err := <-done:
		return err
	case <-time.After(d + 15*time.Second):
		t.Fatalf("the wait for the relay was given up after %s and had not ended 15 s later", d)
		return nil
	}
}

func riaAwait(t *testing.T, expect riaHandover) {
	t.Helper()
	if err := riaAwaitFor(t, 30*time.Second, expect); err != nil {
		t.Fatalf("riaAwaitRelay: %v", err)
	}
}

// failLine makes installing fail for one line until the returned switch is set.
func riaFailLine(t *testing.T, lineID string) *atomic.Bool {
	t.Helper()
	healed := new(atomic.Bool)
	riaHookProvision(t, func(id string) error {
		if id == lineID && !healed.Load() {
			return errors.New("the disk is full")
		}
		return nil
	})
	return healed
}

var riaLine2 = strings.Repeat("02", 16) // the line riaTestLine makes for tag 2

// The whole run: identity, two lines, finish, and the relay answering on the
// port the agent had, with its own key. Then what a person does on the host
// afterwards.
func TestRIAFinishHandsThePortToTheRelay(t *testing.T) {
	useHelperRelay(t)
	ws := riaShortDir(t)
	b := newRIABoard(t)
	ctx := context.Background()
	r, c, host := riaAgentWithIdentity(t, ws, b, nil)
	if host.URL != "https://"+r.addr {
		t.Fatalf("the relay's address %s is not the agent's %s", host.URL, r.addr)
	}
	lines, raws := riaStage(t, c, host, 1, 2)

	h, err := c.Finish(ctx, host, lines)
	if err != nil || !h.Done || h.Relay != host || !riaSameLines(h.Lines, lines...) || !riaSameLines(h.Confirmed, lines...) || len(h.Failed) != 0 {
		t.Fatalf("Finish: %+v, %v", h, err)
	}
	riaAwait(t, h)
	if err := r.wait(30 * time.Second); err != nil {
		t.Fatalf("the agent after the hand-over: %v", err)
	}
	if want := fmt.Sprintf("The relay is running at %s with 2 line(s). This agent has finished.", host.URL); !strings.Contains(r.out.String(), want) {
		t.Fatalf("the agent said:\n%s", r.out.String())
	}
	riaHandedOver(t, ws, host, lines...)
	riaRelayServes(t, ws, host, lines...)
	if fi, err := os.Stat(riaRelayLogPath(ws)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the relay's log: %v, %v", fi, err)
	}
	// The relay is in a process group of its own, so a Ctrl-C at the terminal
	// the agent was started from does not reach it.
	riaRelayHelpers.Lock()
	for _, cmd := range riaRelayHelpers.cmds {
		if pgid, err := syscall.Getpgid(cmd.Process.Pid); err != nil || pgid != cmd.Process.Pid || pgid == syscall.Getpgrp() {
			t.Errorf("the relay (pid %d) is in process group %d, the test in %d (%v)", cmd.Process.Pid, pgid, syscall.Getpgrp(), err)
		}
	}
	started := len(riaRelayHelpers.cmds)
	riaRelayHelpers.Unlock()
	if started != 1 {
		t.Fatalf("%d relay processes were started, want 1", started)
	}
	// The board's wait is pinned to the relay's key: a relay with another key
	// at the same address is not the one that was handed over.
	otherKey := h
	otherKey.Relay.Pin = strings.Repeat("cd", 32)
	if err := riaAwaitFor(t, 700*time.Millisecond, otherKey); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting for a relay with another key: %v", err)
	}
	// What "the relay reports its lines" means: every one that was installed,
	// each with the descriptor that was installed.
	oneMore := append(append([]riaLine(nil), lines...), riaLine{LineID: strings.Repeat("0f", 16), Digest: strings.Repeat("0f", 32)})
	if _, err := riaRelayReports(ws, oneMore); err == nil || !strings.Contains(err.Error(), "does not report line "+strings.Repeat("0f", 16)) {
		t.Fatalf("a relay that misses a line: %v", err)
	}
	otherDescriptor := []riaLine{lines[0], {LineID: lines[1].LineID, Digest: lines[0].Digest}}
	if _, err := riaRelayReports(ws, otherDescriptor); err == nil || !strings.Contains(err.Error(), "reports line "+lines[1].LineID+" with another descriptor") {
		t.Fatalf("a relay that serves another descriptor for a line: %v", err)
	}
	if err := riaAwaitRelay(ctx, riaHandover{}); err == nil {
		t.Fatal("waited for a relay without an identity")
	}
	// The agent is gone from the port: its key no longer answers there.
	if _, err := c.State(ctx); err == nil {
		t.Fatal("the agent still answers after the hand-over")
	}
	// Beside the running relay, an agent does not start and relay start has
	// nothing to do.
	if _, err := tryStartRIA(t, ws, b.owner, nil); err == nil || !strings.Contains(err.Error(), "a relay is running from this folder") {
		t.Fatalf("an agent beside the running relay: %v", err)
	}
	var out bytes.Buffer
	if err := riaStartWorkspace(ws, 20*time.Second, &out); err != nil || !strings.Contains(out.String(), "The relay is already running at "+host.URL) {
		t.Fatalf("relay start beside the running relay: %v\n%s", err, out.String())
	}

	// A run that was confirmed and never recorded as finished, beside the
	// running relay: relay start goes by what the relay itself reports, by
	// line and descriptor, and does not need the store for it.
	if err := os.Remove(riaResultPath(ws)); err != nil {
		t.Fatal(err)
	}
	riaWriteRun(t, ws, riaManifest{V: 1, Relay: host, Lines: oneMore})
	out.Reset()
	if err := riaStartWorkspace(ws, 20*time.Second, &out); err == nil || !strings.Contains(err.Error(), "the relay does not report line "+strings.Repeat("0f", 16)) || !strings.Contains(err.Error(), "Stop the relay, then run this again") {
		t.Fatalf("relay start beside a relay that lacks a confirmed line: %v\n%s", err, out.String())
	}
	if !riaExists(riaMarkerPath(ws)) || riaExists(riaResultPath(ws)) {
		t.Fatal("relay start beside a relay that lacks a confirmed line changed the run's records")
	}
	riaWriteRun(t, ws, riaManifest{V: 1, Relay: host, Lines: otherDescriptor})
	if err := riaStartWorkspace(ws, 20*time.Second, &out); err == nil || !strings.Contains(err.Error(), "with another descriptor") || riaExists(riaResultPath(ws)) {
		t.Fatalf("relay start beside a relay that serves another descriptor: %v", err)
	}
	riaWriteRun(t, ws, riaManifest{V: 1, Relay: host, Lines: lines})
	out.Reset()
	if err := riaStartWorkspace(ws, 20*time.Second, &out); err != nil || !strings.Contains(out.String(), "The run is now recorded as finished.") || strings.Contains(out.String(), "Note:") {
		t.Fatalf("relay start beside a relay that serves the confirmed run: %v\n%s", err, out.String())
	}
	riaHandedOver(t, ws, host, lines...)

	// After a reboot nothing runs. relay start brings the relay back with what
	// it had, and may be run twice.
	stopHelperRelays()
	if riaRelayRunning(ws) {
		t.Fatal("the relay still runs after it was stopped")
	}
	out.Reset()
	if err := riaStartWorkspace(ws, 20*time.Second, &out); err != nil || !strings.Contains(out.String(), fmt.Sprintf("The relay is running at %s with 2 line(s).", host.URL)) {
		t.Fatalf("relay start after a reboot: %v\n%s", err, out.String())
	}
	riaRelayServes(t, ws, host, lines...)
	out.Reset()
	if err := RelayCLI([]string{"start", "--workspace", ws}, &out); err != nil || !strings.Contains(out.String(), "The relay is already running at "+host.URL) {
		t.Fatalf("relay start a second time: %v\n%s", err, out.String())
	}
	riaRelayServes(t, ws, host, lines...)

	// With the relay stopped an agent starts again and reports what is
	// installed. An installed line is not staged again, and not replaced.
	stopHelperRelays()
	r2 := startRIA(t, ws, b.owner, nil)
	c2 := r2.dial(b)
	st := riaMustState(t, c2)
	if st.Stage != riaStageIdentity || st.RelayRunning || !riaSameLines(st.Installed, lines...) || len(st.Staged) != 0 || st.Relay == nil || *st.Relay != host {
		t.Fatalf("the state of an agent in an installed folder: %+v", st)
	}
	if _, _, err := c2.Line(ctx, raws[0]); err != nil {
		t.Fatalf("an installed line sent again: %v", err)
	}
	if got := riaNames(t, riaStagedDir(ws)); len(got) != 0 {
		t.Fatalf("an installed line was staged again: %v", got)
	}
	other, _ := riaTestLine(t, host, 1)
	_, _, err = c2.Line(ctx, other)
	riaRefused(t, "another descriptor for an installed line", err, http.StatusConflict, "line-exists")
	_, err = c2.Finish(ctx, host, lines)
	riaRefused(t, "finish with nothing staged", err, http.StatusConflict, "stage")

	// A second run in the same folder, with the relay stopped. An installed
	// line may be named again with the descriptor it has, and not with another.
	raw3, line3 := riaTestLine(t, host, 3)
	if _, _, err := c2.Line(ctx, raw3); err != nil {
		t.Fatal(err)
	}
	other1, otherLine1 := riaTestLine(t, host, 1)
	_, err = c2.Finish(ctx, host, []riaLine{otherLine1, line3})
	riaRefused(t, "a run naming an installed line with another descriptor", err, http.StatusConflict, "other-lines")
	// Nor when that other descriptor lies in the staged folder, put there by
	// hand: the line is installed, and installing never replaces a line.
	staged1 := filepath.Join(riaStagedDir(ws), lines[0].LineID+".cbor")
	if err := os.WriteFile(staged1, other1, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = c2.Finish(ctx, host, []riaLine{otherLine1, line3})
	riaRefused(t, "a run naming another descriptor staged over an installed line", err, http.StatusConflict, "other-lines")
	if riaExists(riaMarkerPath(ws)) {
		t.Fatal("a refused finish recorded a run")
	}
	if err := os.Remove(staged1); err != nil {
		t.Fatal(err)
	}
	second := []riaLine{lines[0], line3}
	h2, err := c2.Finish(ctx, host, second)
	if err != nil || !h2.Done || !riaSameLines(h2.Confirmed, second...) || !riaSameLines(h2.Lines, lines[0], lines[1], line3) {
		t.Fatalf("finish of a second run: %+v, %v", h2, err)
	}
	riaAwait(t, h2)
	if err := r2.wait(30 * time.Second); err != nil {
		t.Fatalf("the agent after the second hand-over: %v", err)
	}
	if res := riaReadResult(t, ws); res.Stage != riaStageHandedOver || !riaSameLines(res.Confirmed, second...) || !riaSameLines(res.Lines, lines[0], lines[1], line3) {
		t.Fatalf("the second run's record: %+v", res)
	}
	riaRelayServes(t, ws, host, lines[0], lines[1], line3)
}

// The answer to finish never reaches the board. The agent hands over all the
// same, and the board finds the relay by asking the relay.
func TestRIAFinishWhoseAnswerIsNotRead(t *testing.T) {
	useHelperRelay(t)
	ws := riaShortDir(t)
	b := newRIABoard(t)
	r, c, host := riaAgentWithIdentity(t, ws, b, nil)
	lines, _ := riaStage(t, c, host, 1, 2)

	body, err := json.Marshal(map[string]any{"lines": lines})
	if err != nil {
		t.Fatal(err)
	}
	conn := r.rawConn(b)
	fmt.Fprintf(conn, "POST /v1/finish HTTP/1.1\r\nHost: agent\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	_ = conn.Close()

	// All the board has is the relay identity it asked for.
	riaAwait(t, riaHandover{Relay: host})
	if err := r.wait(30 * time.Second); err != nil {
		t.Fatalf("the agent after the hand-over: %v", err)
	}
	riaHandedOver(t, ws, host, lines...)
	riaRelayServes(t, ws, host, lines...)
}

// The board gives up while the agent is still installing. Its call says that
// the outcome is unknown; the agent goes on and hands over.
func TestRIAFinishGivenUpOnWhileInstalling(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	riaHookProvision(t, func(string) error {
		once.Do(func() { close(entered) })
		<-release
		return nil
	})
	useHelperRelay(t)
	ws := riaShortDir(t)
	b := newRIABoard(t)
	r, c, host := riaAgentWithIdentity(t, ws, b, nil)
	lines, _ := riaStage(t, c, host, 1, 2)

	short, cancel := context.WithCancel(context.Background())
	go func() {
		<-entered
		cancel()
	}()
	begun := time.Now()
	if _, err := c.Finish(short, host, lines); !errors.Is(err, errRIAOutcomeUnknown) || !errors.Is(err, context.Canceled) || time.Since(begun) > 5*time.Second {
		t.Fatalf("a finish given up on: %v after %s", err, time.Since(begun))
	}
	// Asked again, the agent says where it is.
	if st := riaMustState(t, c); st.Stage != riaStageCommitting {
		t.Fatalf("the stage while installing: %q", st.Stage)
	}
	// Until the relay answers the outcome stays unknown, and the board's wait
	// says so and does not report success.
	if err := riaAwaitFor(t, 700*time.Millisecond, riaHandover{Relay: host}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting for a relay that is not up: %v", err)
	}

	close(release)
	riaAwait(t, riaHandover{Relay: host})
	if err := r.wait(30 * time.Second); err != nil {
		t.Fatalf("the agent after the hand-over: %v", err)
	}
	riaHandedOver(t, ws, host, lines...)
	riaRelayServes(t, ws, host, lines...)
}

// One line cannot be installed. The answer says which and why, the agent stays,
// nothing is started, and finish may be sent again.
func TestRIAFinishWithALineThatFails(t *testing.T) {
	healed := riaFailLine(t, riaLine2)
	useHelperRelay(t)
	ws := riaShortDir(t)
	b := newRIABoard(t)
	ctx := context.Background()
	r, c, host := riaAgentWithIdentity(t, ws, b, nil)
	lines, _ := riaStage(t, c, host, 1, 2)

	for attempt := 1; attempt <= 2; attempt++ {
		h, err := c.Finish(ctx, host, lines)
		if err != nil || h.Done || h.Relay != host || !riaSameLines(h.Lines, lines[0]) || !riaSameLines(h.Confirmed, lines...) || len(h.Failed) != 1 || h.Failed[0].LineID != lines[1].LineID || !strings.Contains(h.Failed[0].Error, "the disk is full") {
			t.Fatalf("finish, attempt %d: %+v, %v", attempt, h, err)
		}
		st := riaMustState(t, c)
		if st.Stage != riaStageCommitting || st.RelayRunning || !riaSameLines(st.Installed, lines[0]) || !riaSameLines(st.Staged, lines...) || !riaSameLines(st.Confirmed, lines...) {
			t.Fatalf("the state after attempt %d: %+v", attempt, st)
		}
	}
	riaRefused(t, "abort after finish was accepted", c.Abort(ctx), http.StatusConflict, "stage")
	if riaExists(riaResultPath(ws)) {
		t.Fatal("a run with a failed line recorded a hand-over")
	}
	select {
	case err := <-r.done:
		t.Fatalf("the agent ended with a line still to install: %v", err)
	default:
	}

	healed.Store(true)
	h, err := c.Finish(ctx, host, lines)
	if err != nil || !h.Done || !riaSameLines(h.Lines, lines...) || len(h.Failed) != 0 {
		t.Fatalf("finish once the line can be installed: %+v, %v", h, err)
	}
	riaAwait(t, h)
	if err := r.wait(30 * time.Second); err != nil {
		t.Fatalf("the agent after the hand-over: %v", err)
	}
	riaHandedOver(t, ws, host, lines...)
	riaRelayServes(t, ws, host, lines...)
}

// The agent is stopped after finish was accepted and before every line is
// installed. Nothing is started with a part of the lines; `yip relay start`
// on the host completes the run.
func TestRIAStoppedWhileInstallingIsCompletedOnTheHost(t *testing.T) {
	healed := riaFailLine(t, riaLine2)
	useHelperRelay(t)
	ws := riaShortDir(t)
	b := newRIABoard(t)
	ctx := context.Background()
	r, c, host := riaAgentWithIdentity(t, ws, b, nil)
	lines, _ := riaStage(t, c, host, 1, 2)
	if h, err := c.Finish(ctx, host, lines); err != nil || h.Done {
		t.Fatalf("finish: %+v, %v", h, err)
	}
	if err := r.stop(); err != nil {
		t.Fatalf("stopping: %v", err)
	}
	if got := riaNames(t, riaStagedDir(ws)); len(got) != 2 || !riaExists(riaMarkerPath(ws)) || riaRelayRunning(ws) {
		t.Fatalf("a stopped agent left %v staged, marker %v, relay %v", got, riaExists(riaMarkerPath(ws)), riaRelayRunning(ws))
	}

	// While the line still fails, nothing is started.
	var out bytes.Buffer
	err := riaStartWorkspace(ws, 20*time.Second, &out)
	if err == nil || !strings.Contains(err.Error(), "not every line could be installed; nothing was started") || !strings.Contains(out.String(), "Line "+lines[1].LineID+" could not be installed: the disk is full") {
		t.Fatalf("relay start with a line that fails: %v\n%s", err, out.String())
	}
	if riaRelayRunning(ws) || !riaExists(riaMarkerPath(ws)) || riaExists(riaResultPath(ws)) {
		t.Fatal("a refused relay start started a relay, or lost the run")
	}
	// An agent started now finds the run where it stopped.
	r2 := startRIA(t, ws, b.owner, nil)
	st := riaMustState(t, r2.dial(b))
	if st.Stage != riaStageCommitting || !riaSameLines(st.Installed, lines[0]) || !riaSameLines(st.Staged, lines...) {
		t.Fatalf("the state of an agent started in a stopped run: %+v", st)
	}
	r2.stop()

	healed.Store(true)
	out.Reset()
	if err := riaStartWorkspace(ws, 20*time.Second, &out); err != nil || !strings.Contains(out.String(), fmt.Sprintf("The relay is running at %s with 2 line(s).", host.URL)) {
		t.Fatalf("relay start completing the run: %v\n%s", err, out.String())
	}
	riaHandedOver(t, ws, host, lines...)
	riaRelayServes(t, ws, host, lines...)
	out.Reset()
	if err := riaStartWorkspace(ws, 20*time.Second, &out); err != nil || !strings.Contains(out.String(), "already running") {
		t.Fatalf("relay start a second time: %v\n%s", err, out.String())
	}
}

// The same stopped run, completed through a new agent on the same port.
func TestRIAStoppedWhileInstallingIsCompletedByTheNextAgent(t *testing.T) {
	healed := riaFailLine(t, riaLine2)
	useHelperRelay(t)
	ws := riaShortDir(t)
	b := newRIABoard(t)
	ctx := context.Background()
	r, c, host := riaAgentWithIdentity(t, ws, b, nil)
	lines, _ := riaStage(t, c, host, 1, 2)
	if h, err := c.Finish(ctx, host, lines); err != nil || h.Done {
		t.Fatalf("finish: %+v, %v", h, err)
	}
	r.stop()
	healed.Store(true)

	r2 := startRIA(t, ws, b.owner, func(o *riaOpts) { o.Listen = r.addr })
	c2 := r2.dial(b)
	if st := riaMustState(t, c2); st.Stage != riaStageCommitting {
		t.Fatalf("the stage of the next agent: %q", st.Stage)
	}
	h, err := c2.Finish(ctx, host, lines)
	if err != nil || !h.Done || !riaSameLines(h.Lines, lines...) {
		t.Fatalf("finish through the next agent: %+v, %v", h, err)
	}
	riaAwait(t, h)
	if err := r2.wait(30 * time.Second); err != nil {
		t.Fatalf("the next agent after the hand-over: %v", err)
	}
	riaHandedOver(t, ws, host, lines...)
	riaRelayServes(t, ws, host, lines...)
}

// The lines are installed and the relay does not come up. The agent says so
// and keeps the run; the host completes it when the relay can start.
func TestRIARelayThatDoesNotComeUp(t *testing.T) {
	useHelperRelay(t)
	helper := riaRelayCommand
	riaRelayCommand = func([]string) (*exec.Cmd, error) {
		return exec.Command("/bin/sh", "-c", "echo the relay could not start; exit 3"), nil
	}
	ws := riaShortDir(t)
	b := newRIABoard(t)
	r, c, host := riaAgentWithIdentity(t, ws, b, nil)
	lines, _ := riaStage(t, c, host, 1)
	h, err := c.Finish(context.Background(), host, lines)
	if err != nil || !h.Done {
		t.Fatalf("Finish: %+v, %v", h, err)
	}
	err = r.wait(30 * time.Second)
	if err == nil || !strings.Contains(err.Error(), "the lines are installed, but the relay did not come up") || !strings.Contains(err.Error(), "the relay stopped while starting (exit status 3)") ||
		!strings.Contains(err.Error(), "yip relay start --workspace "+shellQuote(ws)) || !strings.Contains(err.Error(), riaRelayLogPath(ws)) {
		t.Fatalf("the agent whose relay did not start: %v", err)
	}
	if !riaExists(riaMarkerPath(ws)) || riaExists(riaResultPath(ws)) || len(riaNames(t, riaStagedDir(ws))) != 1 {
		t.Fatal("a run whose relay did not start was recorded as handed over")
	}
	if log, _ := os.ReadFile(riaRelayLogPath(ws)); !strings.Contains(string(log), "the relay could not start") {
		t.Fatalf("the relay's log: %q", log)
	}
	// The board's wait does not report success either.
	if err := riaAwaitFor(t, 700*time.Millisecond, h); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting for a relay that did not start: %v", err)
	}

	// A relay that starts and never reports is left running: it may only be
	// slow, and its state is not known.
	var sleeper *exec.Cmd
	riaRelayCommand = func([]string) (*exec.Cmd, error) {
		sleeper = exec.Command("/bin/sleep", "60")
		return sleeper, nil
	}
	var out bytes.Buffer
	err = riaStartWorkspace(ws, 700*time.Millisecond, &out)
	if err == nil || !strings.Contains(err.Error(), "did not report its lines within 700ms") || !strings.Contains(err.Error(), "it was left running") {
		t.Fatalf("relay start with a relay that never reports: %v", err)
	}
	if sleeper == nil || sleeper.Process == nil || sleeper.Process.Signal(syscall.Signal(0)) != nil {
		t.Fatal("the relay that did not report was not left running")
	}
	_ = sleeper.Process.Kill()
	if !riaExists(riaMarkerPath(ws)) || riaExists(riaResultPath(ws)) {
		t.Fatal("a run whose relay never reported was recorded as handed over")
	}

	// A command that cannot be built at all.
	riaRelayCommand = func([]string) (*exec.Cmd, error) { return nil, errors.New("no executable") }
	if err := riaStartWorkspace(ws, time.Second, &out); err == nil || !strings.Contains(err.Error(), "no executable") {
		t.Fatalf("relay start without a command: %v", err)
	}

	riaRelayCommand = helper
	out.Reset()
	if err := riaStartWorkspace(ws, 20*time.Second, &out); err != nil {
		t.Fatalf("relay start once the relay can start: %v\n%s", err, out.String())
	}
	riaHandedOver(t, ws, host, lines...)
	riaRelayServes(t, ws, host, lines...)
}

// relay start does only what the folder allows.
func TestRIARelayStartRefusals(t *testing.T) {
	started := new(atomic.Int32)
	orig := riaRelayCommand
	riaRelayCommand = func([]string) (*exec.Cmd, error) {
		started.Add(1)
		return nil, errors.New("the test starts no relay")
	}
	t.Cleanup(func() { riaRelayCommand = orig })
	b := newRIABoard(t)
	var out bytes.Buffer

	// A relay identity and no line.
	ws := riaShortDir(t)
	r, c, host := riaAgentWithIdentity(t, ws, b, nil)
	r.stop()
	if err := riaStartWorkspace(ws, time.Second, &out); err == nil || !strings.Contains(err.Error(), "no line is installed in this folder") {
		t.Fatalf("relay start without a line: %v", err)
	}
	// Lines that were staged and never confirmed are not installed by it.
	r = startRIA(t, ws, b.owner, nil)
	c = r.dial(b)
	riaStage(t, c, host, 1)
	r.stop()
	out.Reset()
	err := riaStartWorkspace(ws, time.Second, &out)
	if err == nil || !strings.Contains(err.Error(), "no line is installed in this folder") || !strings.Contains(out.String(), "Lines are staged here that no administrator has confirmed") {
		t.Fatalf("relay start with unconfirmed lines: %v\n%s", err, out.String())
	}
	if got := riaNames(t, riaStagedDir(ws)); len(got) != 1 || riaExists(riaMarkerPath(ws)) || riaExists(riaResultPath(ws)) {
		t.Fatalf("relay start with unconfirmed lines left %v staged", got)
	}
	if lines, err := riaInstalledLines(ws); err != nil || len(lines) != 0 {
		t.Fatalf("relay start installed %v (%v)", lines, err)
	}
	// A relay identity that cannot be read.
	if err := os.WriteFile(riaHostPath(ws), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := riaStartWorkspace(ws, time.Second, &out); err == nil {
		t.Fatal("relay start with an unreadable relay identity")
	}
	if n := started.Load(); n != 0 {
		t.Fatalf("a refused relay start ran the relay command %d time(s)", n)
	}
}

// Where the relay listens when its address does not say it: the agent keeps
// what it was told and gives it to the relay.
func TestRIARelayListensWhereItWasTold(t *testing.T) {
	var mu sync.Mutex
	var got []string
	orig := riaRelayCommand
	riaRelayCommand = func(args []string) (*exec.Cmd, error) {
		mu.Lock()
		got = append([]string(nil), args...)
		mu.Unlock()
		return nil, errors.New("the test starts no relay")
	}
	t.Cleanup(func() { riaRelayCommand = orig })
	b := newRIABoard(t)
	ctx := context.Background()

	ws := riaShortDir(t)
	r := startRIA(t, ws, b.owner, func(o *riaOpts) { o.RelayListen = "127.0.0.1:7443" })
	c := r.dial(b)
	host, err := c.Identity(ctx, "https://relay.example.org:443", false)
	if err != nil {
		t.Fatal(err)
	}
	lines, _ := riaStage(t, c, host, 1)
	if _, err := c.Finish(ctx, host, lines); err != nil {
		t.Fatal(err)
	}
	if err := r.wait(30 * time.Second); err == nil || !strings.Contains(err.Error(), "the test starts no relay") {
		t.Fatalf("the agent: %v", err)
	}
	mu.Lock()
	args := strings.Join(got, " ")
	mu.Unlock()
	if want := "serve --dir " + riaRelayDir(ws) + " --listen 127.0.0.1:7443"; args != want {
		t.Fatalf("the relay was started with %q, want %q", args, want)
	}
	// relay start on the host uses the same, without being told again.
	var out bytes.Buffer
	_ = riaStartWorkspace(ws, time.Second, &out)
	mu.Lock()
	args = strings.Join(got, " ")
	mu.Unlock()
	if want := "serve --dir " + riaRelayDir(ws) + " --listen 127.0.0.1:7443"; args != want {
		t.Fatalf("relay start used %q, want %q", args, want)
	}
	// Another listen address for a folder that has one is refused.
	if _, err := tryStartRIA(t, ws, b.owner, func(o *riaOpts) { o.RelayListen = "127.0.0.1:7444" }); err == nil || !strings.Contains(err.Error(), "this folder's relay listens elsewhere") {
		t.Fatalf("another relay listen address: %v", err)
	}

	// Without one, the relay listens on every interface at the port of its
	// address, which is the port the agent had.
	ws2 := riaShortDir(t)
	r2 := startRIA(t, ws2, b.owner, nil)
	c2 := r2.dial(b)
	host2, err := c2.Identity(ctx, "https://relay.example.org:8443", false)
	if err != nil {
		t.Fatal(err)
	}
	lines2, _ := riaStage(t, c2, host2, 1)
	if _, err := c2.Finish(ctx, host2, lines2); err != nil {
		t.Fatal(err)
	}
	_ = r2.wait(30 * time.Second)
	mu.Lock()
	args = strings.Join(got, " ")
	mu.Unlock()
	if want := "serve --dir " + riaRelayDir(ws2) + " --listen :8443"; args != want {
		t.Fatalf("the relay was started with %q, want %q", args, want)
	}
}

// Installing never replaces a line. A staged descriptor for a line that is
// installed with another descriptor can only come from someone writing in the
// folder; it fails, and the installed line stays as it is.
func TestRIAInstallNeverReplacesALine(t *testing.T) {
	orig := riaRelayCommand
	riaRelayCommand = func([]string) (*exec.Cmd, error) { return nil, errors.New("the test starts no relay") }
	t.Cleanup(func() { riaRelayCommand = orig })
	ws := riaShortDir(t)
	b := newRIABoard(t)
	r, c, host := riaAgentWithIdentity(t, ws, b, nil)
	lines, _ := riaStage(t, c, host, 1)
	if h, err := c.Finish(context.Background(), host, lines); err != nil || !h.Done {
		t.Fatalf("Finish: %+v, %v", h, err)
	}
	_ = r.wait(30 * time.Second)
	// The relay did not start, so the run is still recorded as confirmed. The
	// same descriptor again is satisfied by the store, as often as it is tried.
	m, found, err := riaLoadManifest(ws)
	if err != nil || !found || m.Relay != host || !riaSameLines(m.Lines, lines...) {
		t.Fatalf("the record of the confirmed run: %+v, %v, %v", m, found, err)
	}
	for i := 0; i < 2; i++ {
		installed, failed, err := riaInstallConfirmed(ws, m)
		if err != nil || len(failed) != 0 || !riaSameLines(installed, lines...) {
			t.Fatalf("installing an installed line again: %v, %v, %v", installed, failed, err)
		}
	}
	// Another descriptor staged under the same line changes nothing: the line
	// is installed with the descriptor that was confirmed.
	other, otherLine := riaTestLine(t, host, 1)
	if err := os.WriteFile(filepath.Join(riaStagedDir(ws), lines[0].LineID+".cbor"), other, 0o600); err != nil {
		t.Fatal(err)
	}
	if installed, failed, err := riaInstallConfirmed(ws, m); err != nil || len(failed) != 0 || !riaSameLines(installed, lines...) {
		t.Fatalf("installing with another descriptor staged: %v, %v, %v", installed, failed, err)
	}
	// A run that confirmed another descriptor for a line that is installed
	// fails for that line, and the installed line stays as it is.
	riaWriteRun(t, ws, riaManifest{V: 1, Relay: host, Lines: []riaLine{otherLine}})
	m2, _, err := riaLoadManifest(ws)
	if err != nil {
		t.Fatal(err)
	}
	installed, failed, err := riaInstallConfirmed(ws, m2)
	if err != nil || len(failed) != 1 || failed[0].LineID != otherLine.LineID || !strings.Contains(failed[0].Error, "already installed with another descriptor") || !riaSameLines(installed, lines...) {
		t.Fatalf("installing another descriptor over a line: %v, %v, %v", installed, failed, err)
	}
	var out bytes.Buffer
	if err := riaStartWorkspace(ws, time.Second, &out); err == nil || !strings.Contains(err.Error(), "not every line could be installed; nothing was started") {
		t.Fatalf("relay start with another descriptor confirmed over a line: %v", err)
	}
	if again, err := riaInstalledLines(ws); err != nil || !riaSameLines(again, lines...) {
		t.Fatalf("the store afterwards: %v, %v", again, err)
	}
}

// riaWriteRun puts the record of a confirmed run into a folder by hand, in
// place of whatever record is there.
func riaWriteRun(t *testing.T, ws string, m riaManifest) {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(riaMarkerPath(ws), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}
