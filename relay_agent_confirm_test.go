package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/ldrrelay"
	"github.com/apology-is-policy/yip/ldrstore"
)

// What a confirmed run is held to. Finish names the lines; the agent records
// them at the point of no return; and every way of going on afterwards, by
// this agent, the next one or `yip relay start`, completes that list or keeps
// the run pending. The first agent commit recorded only that finish had been
// accepted, and Codex's review showed what that allowed.

// riaNoRelay makes starting the relay fail, and counts how often it was tried.
func riaNoRelay(t *testing.T) *atomic.Int32 {
	t.Helper()
	started := new(atomic.Int32)
	orig := riaRelayCommand
	riaRelayCommand = func([]string) (*exec.Cmd, error) {
		started.Add(1)
		return nil, errors.New("the test starts no relay")
	}
	t.Cleanup(func() { riaRelayCommand = orig })
	return started
}

func riaJSON(t *testing.T, v any) string {
	t.Helper()
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// Finish names the lines it confirms. The agent refuses a list that is not
// exactly what its folder holds for the run, while abort can still discard
// what is there, and records the list it accepts.
func TestRIAFinishConfirmsExactlyTheLinesNamed(t *testing.T) {
	riaHookProvision(t, func(string) error { return errors.New("the disk is full") })
	ws := riaShortDir(t)
	b := newRIABoard(t)
	ctx := context.Background()
	_, c, host := riaAgentWithIdentity(t, ws, b, nil)
	lines, _ := riaStage(t, c, host, 1, 2)
	_, line3 := riaTestLine(t, host, 3)
	_, line2b := riaTestLine(t, host, 2)
	if line2b.Digest == lines[1].Digest {
		t.Fatal("the test made the same descriptor twice")
	}
	var out json.RawMessage
	post := func(body string) error {
		return c.do(ctx, http.MethodPost, "/v1/finish", "application/json", []byte(body), &out)
	}
	unchanged := func(what string) {
		t.Helper()
		st := riaMustState(t, c)
		if st.Stage != riaStageStaged || !riaSameLines(st.Staged, lines...) || len(st.Confirmed) != 0 || riaExists(riaMarkerPath(ws)) || riaExists(filepath.Join(riaRelayDir(ws), "lines")) {
			t.Fatalf("%s changed something: %+v, record %v", what, st, riaExists(riaMarkerPath(ws)))
		}
	}

	// Not a list of lines.
	good := riaJSON(t, map[string]any{"lines": lines})
	id15, id65 := strings.Repeat("ab", 15), strings.Repeat("ab", 65)
	for name, body := range map[string]string{
		"nothing":                          "",
		"an empty object":                  "{}",
		"no line":                          `{"lines":[]}`,
		"another key":                      strings.TrimSuffix(good, "}") + `,"force":true}`,
		"something after":                  good + "x",
		"a line twice":                     riaJSON(t, map[string]any{"lines": []riaLine{lines[0], lines[0]}}),
		"a digest cut short":               riaJSON(t, map[string]any{"lines": []riaLine{{LineID: lines[0].LineID, Digest: lines[0].Digest[:62]}}}),
		"no digest":                        riaJSON(t, map[string]any{"lines": []riaLine{{LineID: lines[0].LineID}}}),
		"a digest not in hex":              riaJSON(t, map[string]any{"lines": []riaLine{{LineID: lines[0].LineID, Digest: strings.Repeat("zz", 32)}}}),
		"a digest in capitals":             riaJSON(t, map[string]any{"lines": []riaLine{{LineID: lines[0].LineID, Digest: strings.ToUpper(lines[0].Digest)}}}),
		"a line ID in capitals":            riaJSON(t, map[string]any{"lines": []riaLine{{LineID: strings.Repeat("AB", 16), Digest: lines[0].Digest}}}),
		"a line ID of 15 bytes":            riaJSON(t, map[string]any{"lines": []riaLine{{LineID: id15, Digest: lines[0].Digest}}}),
		"a line ID of 65 bytes":            riaJSON(t, map[string]any{"lines": []riaLine{{LineID: id65, Digest: lines[0].Digest}}}),
		"a line ID of 16 and a half bytes": riaJSON(t, map[string]any{"lines": []riaLine{{LineID: strings.Repeat("ab", 16) + "a", Digest: lines[0].Digest}}}),
		"a digest of 32 and a half bytes":  riaJSON(t, map[string]any{"lines": []riaLine{{LineID: lines[0].LineID, Digest: lines[0].Digest + "a"}}}),
		"a line ID not in hex":             riaJSON(t, map[string]any{"lines": []riaLine{{LineID: strings.Repeat("zz", 16), Digest: lines[0].Digest}}}),
	} {
		riaRefused(t, "finish with "+name, post(body), http.StatusBadRequest, "bad-request")
		unchanged("finish with " + name)
	}
	// One run holds a bounded number of lines, and the bound on the request
	// holds that many with the longest line ID there is.
	longest := func(n int) []riaLine {
		out := make([]riaLine, n)
		for i := range out {
			out[i] = riaLine{LineID: fmt.Sprintf("%0128x", i+1), Digest: lines[0].Digest}
		}
		return out
	}
	full := riaJSON(t, map[string]any{"lines": longest(riaMaxRunLines)})
	if len(full) > riaMaxFinishBody {
		t.Fatalf("%d lines with the longest line ID take %d bytes, over the request's bound of %d", riaMaxRunLines, len(full), riaMaxFinishBody)
	}
	riaRefused(t, "finish with as many lines as a run holds", post(full), http.StatusConflict, "other-lines")
	riaRefused(t, "finish with one line more than a run holds", post(riaJSON(t, map[string]any{"lines": longest(riaMaxRunLines + 1)})), http.StatusBadRequest, "bad-request")
	riaRefused(t, "a finish body at its bound", post(strings.Repeat(" ", riaMaxFinishBody)), http.StatusBadRequest, "bad-request")
	riaRefused(t, "a finish body one byte over", post(strings.Repeat(" ", riaMaxFinishBody+1)), http.StatusRequestEntityTooLarge, "too-large")
	unchanged("finish with a body at and over its bound")

	// A list that is not what the folder holds. The refusal says which line
	// and what is wrong with it.
	for _, tc := range []struct {
		name string
		want []riaLine
		says string
	}{
		{"a staged line left out", []riaLine{lines[0]}, "line " + lines[1].LineID + " is staged here and was not named"},
		{"a line that is not here", []riaLine{lines[0], lines[1], line3}, "line " + line3.LineID + " is neither staged nor installed here"},
		{"another descriptor for a staged line", []riaLine{lines[0], line2b}, "line " + line2b.LineID + " is here with another descriptor than the one named"},
	} {
		_, err := c.Finish(ctx, host, tc.want)
		riaRefused(t, "finish with "+tc.name, err, http.StatusConflict, "other-lines")
		if !strings.Contains(err.Error(), tc.says) {
			t.Fatalf("finish with %s was refused with: %v", tc.name, err)
		}
		unchanged("finish with " + tc.name)
	}

	// The list, in any order: accepted, and recorded as the run will be held
	// to it.
	h, err := c.Finish(ctx, host, []riaLine{lines[1], lines[0]})
	if err != nil || h.Done || h.Relay != host || !riaSameLines(h.Confirmed, lines...) || len(h.Lines) != 0 || len(h.Failed) != 2 || h.Failed[0].LineID != lines[0].LineID || h.Failed[1].LineID != lines[1].LineID {
		t.Fatalf("finish: %+v, %v", h, err)
	}
	record, err := os.ReadFile(riaMarkerPath(ws))
	if err != nil || string(record) != riaJSON(t, riaManifest{V: 1, Relay: host, Lines: lines}) {
		t.Fatalf("the record of the confirmed run: %s, %v", record, err)
	}
	if fi, err := os.Stat(riaMarkerPath(ws)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the record's mode: %v, %v", fi, err)
	}
	if st := riaMustState(t, c); st.Stage != riaStageCommitting || !riaSameLines(st.Confirmed, lines...) || !riaSameLines(st.Staged, lines...) || len(st.Installed) != 0 {
		t.Fatalf("the state after finish was accepted: %+v", st)
	}
	// From here the run is these lines. Another list is refused and changes
	// nothing; the same list goes on, and the record is never written again.
	for name, want := range map[string][]riaLine{
		"fewer lines":        {lines[0]},
		"one line more":      {lines[0], lines[1], line3},
		"another descriptor": {lines[0], line2b},
	} {
		_, err := c.Finish(ctx, host, want)
		riaRefused(t, "finish again with "+name, err, http.StatusConflict, "other-lines")
	}
	if h, err := c.Finish(ctx, host, lines); err != nil || h.Done || len(h.Failed) != 2 {
		t.Fatalf("finish again with the same lines: %+v, %v", h, err)
	}
	if again, err := os.ReadFile(riaMarkerPath(ws)); err != nil || !bytes.Equal(again, record) {
		t.Fatalf("the record changed after it was written: %s, %v", again, err)
	}
	if st := riaMustState(t, c); st.Stage != riaStageCommitting || !riaSameLines(st.Confirmed, lines...) {
		t.Fatalf("the state after refused lists: %+v", st)
	}
}

// Codex's first finding. Two lines are confirmed, the second cannot be
// installed, the agent stops, and something happens to the second line's
// staged file. Nobody reports the run as complete with one line: not `yip
// relay start`, and not the next agent.
func TestRIARunIsCompleteOnlyWithEveryConfirmedLine(t *testing.T) {
	healed := riaFailLine(t, riaLine2)
	started := riaNoRelay(t)
	b := newRIABoard(t)
	ctx := context.Background()

	type stoppedRun struct {
		ws      string
		host    wizardHost
		lines   []riaLine
		raws    [][]byte
		staged2 string
	}
	// stopped returns a folder whose agent accepted finish for two lines,
	// installed the first, and was stopped.
	stopped := func() stoppedRun {
		t.Helper()
		healed.Store(false)
		ws := riaShortDir(t)
		r, c, host := riaAgentWithIdentity(t, ws, b, nil)
		lines, raws := riaStage(t, c, host, 1, 2)
		if h, err := c.Finish(ctx, host, lines); err != nil || h.Done || len(h.Failed) != 1 {
			t.Fatalf("finish: %+v, %v", h, err)
		}
		r.stop()
		healed.Store(true)
		return stoppedRun{ws, host, lines, raws, filepath.Join(riaStagedDir(ws), lines[1].LineID+".cbor")}
	}
	write := func(path string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name   string
		change func(run stoppedRun)
		reason string
	}{
		{"is gone", func(run stoppedRun) {
			if err := os.Remove(run.staged2); err != nil {
				t.Fatal(err)
			}
		}, "its staged descriptor is missing"},
		{"is another descriptor for the same line", func(run stoppedRun) {
			other, _ := riaTestLine(t, run.host, 2)
			write(run.staged2, other)
		}, "its staged descriptor is not the one that was confirmed"},
		{"is the descriptor of another line", func(run stoppedRun) {
			write(run.staged2, run.raws[0])
		}, "its staged descriptor names another line"},
		{"is a descriptor for another relay", func(run stoppedRun) {
			elsewhere := run.host
			elsewhere.Pin = strings.Repeat("cd", 32)
			other, _ := riaTestLine(t, elsewhere, 2)
			write(run.staged2, other)
		}, "its staged descriptor names another relay identity"},
		{"is not a descriptor", func(run stoppedRun) {
			write(run.staged2, []byte("not a descriptor"))
		}, "its staged descriptor does not verify"},
		{"is over the bound of a line", func(run stoppedRun) {
			write(run.staged2, make([]byte, riaMaxLineBody+1))
		}, "exceeds"},
	} {
		t.Run("the staged file "+tc.name, func(t *testing.T) {
			run := stopped()
			tc.change(run)
			before := started.Load()

			// On the host.
			var out bytes.Buffer
			err := riaStartWorkspace(run.ws, time.Second, &out)
			if err == nil || !strings.Contains(err.Error(), "not every line could be installed; nothing was started") {
				t.Fatalf("relay start: %v\n%s", err, out.String())
			}
			if want := "Line " + run.lines[1].LineID + " could not be installed: "; !strings.Contains(out.String(), want) || !strings.Contains(out.String(), tc.reason) {
				t.Fatalf("relay start said:\n%s", out.String())
			}
			if started.Load() != before || !riaExists(riaMarkerPath(run.ws)) || riaExists(riaResultPath(run.ws)) {
				t.Fatalf("relay start with a confirmed line it cannot install: the relay command ran %d time(s), record of the run %v, record of a hand-over %v", started.Load()-before, riaExists(riaMarkerPath(run.ws)), riaExists(riaResultPath(run.ws)))
			}
			if installed, err := riaInstalledLines(run.ws); err != nil || !riaSameLines(installed, run.lines[0]) {
				t.Fatalf("the store afterwards: %v, %v", installed, err)
			}

			// Through the next agent. Its state still answers, and says what
			// the run is held to.
			r := startRIA(t, run.ws, b.owner, nil)
			c := r.dial(b)
			st := riaMustState(t, c)
			if st.Stage != riaStageCommitting || !riaSameLines(st.Confirmed, run.lines...) || !riaSameLines(st.Installed, run.lines[0]) || !riaSameLines(st.Staged, run.lines[0]) {
				t.Fatalf("the next agent's state: %+v", st)
			}
			for attempt := 1; attempt <= 2; attempt++ {
				h, err := c.Finish(ctx, run.host, run.lines)
				if err != nil || h.Done || !riaSameLines(h.Lines, run.lines[0]) || len(h.Failed) != 1 || h.Failed[0].LineID != run.lines[1].LineID || !strings.Contains(h.Failed[0].Error, tc.reason) {
					t.Fatalf("finish through the next agent, attempt %d: %+v, %v", attempt, h, err)
				}
			}
			select {
			case err := <-r.done:
				t.Fatalf("the agent ended with a confirmed line not installed: %v", err)
			default:
			}
			if started.Load() != before || riaExists(riaResultPath(run.ws)) {
				t.Fatal("an agent with a confirmed line not installed started a relay or recorded a hand-over")
			}

			// With the confirmed descriptor back, the same run completes.
			write(run.staged2, run.raws[1])
			h, err := c.Finish(ctx, run.host, run.lines)
			if err != nil || !h.Done || !riaSameLines(h.Lines, run.lines...) || !riaSameLines(h.Confirmed, run.lines...) {
				t.Fatalf("finish with the confirmed descriptor back: %+v, %v", h, err)
			}
			if err := r.wait(30 * time.Second); err == nil || !strings.Contains(err.Error(), "the test starts no relay") {
				t.Fatalf("the agent after the hand-over: %v", err)
			}
			if started.Load() != before+1 {
				t.Fatalf("the relay command ran %d time(s) for the complete run", started.Load()-before)
			}
		})
	}

	// A staged file the run did not confirm is not installed by going on.
	run := stopped()
	raw3, line3 := riaTestLine(t, run.host, 3)
	write(filepath.Join(riaStagedDir(run.ws), line3.LineID+".cbor"), raw3)
	var out bytes.Buffer
	if err := riaStartWorkspace(run.ws, time.Second, &out); err == nil || !strings.Contains(err.Error(), "the test starts no relay") {
		t.Fatalf("relay start with a staged line nobody confirmed: %v\n%s", err, out.String())
	}
	if installed, err := riaInstalledLines(run.ws); err != nil || !riaSameLines(installed, run.lines...) {
		t.Fatalf("the store after going on: %v, %v", installed, err)
	}

	// What counts is what the store holds. An install step that reports
	// success and installed nothing does not complete the run.
	run = stopped()
	real := riaProvision
	riaProvision = func(*ldrrelay.RelayEngine, []byte) (ldrstore.ProvisionedLine, error) {
		return ldrstore.ProvisionedLine{}, nil
	}
	out.Reset()
	before := started.Load()
	err := riaStartWorkspace(run.ws, time.Second, &out)
	riaProvision = real
	if err == nil || !strings.Contains(err.Error(), "not every line could be installed") || !strings.Contains(out.String(), "Line "+run.lines[1].LineID+" could not be installed: the store does not hold this line after installing it") || started.Load() != before {
		t.Fatalf("relay start with an install step that installs nothing: %v\n%s", err, out.String())
	}
}

// Codex's second finding. Finish is accepted, and then cannot be carried out
// because another program holds the relay's store. That is not a refusal: the
// run is past the point of no return, and the board is told so in a way it
// cannot take for "nothing was done".
func TestRIAFinishAcceptedAndNotCarriedOut(t *testing.T) {
	started := riaNoRelay(t)
	ws := riaShortDir(t)
	b := newRIABoard(t)
	ctx := context.Background()
	r, c, host := riaAgentWithIdentity(t, ws, b, nil)
	lines, _ := riaStage(t, c, host, 1)

	held, err := ldrstore.OpenFileStore(riaRelayDir(ws))
	if err != nil {
		t.Fatal(err)
	}
	var refusal *riaError
	for attempt := 1; attempt <= 2; attempt++ {
		_, err = c.Finish(ctx, host, lines)
		if !errors.Is(err, errRIAIncomplete) || errors.Is(err, errRIAOutcomeUnknown) || errors.As(err, &refusal) || !riaNeedsReconciling(err) || !strings.Contains(err.Error(), "the relay's store cannot be opened") {
			_ = held.Close()
			t.Fatalf("finish while the store is held, attempt %d: %v", attempt, err)
		}
		st := riaMustState(t, c)
		if st.Stage != riaStageCommitting || !riaSameLines(st.Confirmed, lines...) || !riaSameLines(st.Staged, lines...) || len(st.Installed) != 0 {
			_ = held.Close()
			t.Fatalf("the state after attempt %d: %+v", attempt, st)
		}
	}
	riaRefused(t, "abort after finish was accepted", c.Abort(ctx), http.StatusConflict, "stage")
	if started.Load() != 0 || riaExists(riaResultPath(ws)) {
		_ = held.Close()
		t.Fatal("a finish that was not carried out started a relay or recorded a hand-over")
	}
	select {
	case err := <-r.done:
		_ = held.Close()
		t.Fatalf("the agent ended: %v", err)
	default:
	}
	// Once the store is free, the same finish goes on where it stopped.
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	h, err := c.Finish(ctx, host, lines)
	if err != nil || !h.Done || !riaSameLines(h.Lines, lines...) {
		t.Fatalf("finish once the store is free: %+v, %v", h, err)
	}
	if err := r.wait(30 * time.Second); err == nil || !strings.Contains(err.Error(), "the test starts no relay") || started.Load() != 1 {
		t.Fatalf("the agent after the hand-over: %v, relay command ran %d time(s)", err, started.Load())
	}
}

// The moment the run is recorded is the point of no return. If the record
// cannot be written, what the agent answers depends on whether the record is
// on the disk, and never claims more than is known.
func TestRIARecordingTheRunFails(t *testing.T) {
	riaNoRelay(t)
	// What saving the record does: 0 saves, 1 fails and writes nothing, 2
	// writes and then fails, 3 leaves something unreadable and fails, 4 leaves
	// a record for another relay identity and fails.
	var mode, saves atomic.Int32
	syncFailure := errors.New("the folder could not be synced")
	originalSync := riaSyncDir
	riaSyncDir = func(dir string) error {
		if mode.Load() == 2 && filepath.Base(dir) == "agent" {
			return syncFailure
		}
		return originalSync(dir)
	}
	t.Cleanup(func() { riaSyncDir = originalSync })
	orig := riaSave
	riaSave = func(path string, raw []byte) error {
		if path != riaMarkerPath(filepath.Dir(filepath.Dir(path))) {
			return orig(path, raw)
		}
		saves.Add(1)
		switch mode.Load() {
		case 1:
			return errors.New("no space left")
		case 2:
			if err := atomicCreate(path, raw); err != nil {
				return err
			}
			return riaSyncDir(filepath.Dir(path))
		case 3:
			if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
				return err
			}
			return errors.New("the disk failed")
		case 4:
			var m riaManifest
			if err := json.Unmarshal(raw, &m); err != nil {
				return err
			}
			m.Relay.Pin = strings.Repeat("cd", 32)
			other, err := json.Marshal(m)
			if err != nil {
				return err
			}
			if err := os.WriteFile(path, other, 0o600); err != nil {
				return err
			}
			return errors.New("the disk failed")
		}
		return orig(path, raw)
	}
	t.Cleanup(func() { riaSave = orig })
	b := newRIABoard(t)
	ctx := context.Background()
	var refusal *riaError

	// Nothing was written: the run has not begun, and the answer does not say
	// that it has.
	ws := riaShortDir(t)
	r, c, host := riaAgentWithIdentity(t, ws, b, nil)
	lines, _ := riaStage(t, c, host, 1)
	mode.Store(1)
	_, err := c.Finish(ctx, host, lines)
	if !errors.Is(err, errRIAOutcomeUnknown) || errors.Is(err, errRIAIncomplete) || errors.As(err, &refusal) || !strings.Contains(err.Error(), "nothing was installed") {
		t.Fatalf("finish whose record could not be written: %v", err)
	}
	if st := riaMustState(t, c); st.Stage != riaStageStaged || len(st.Confirmed) != 0 || riaExists(riaMarkerPath(ws)) || riaExists(filepath.Join(riaRelayDir(ws), "lines")) {
		t.Fatalf("the state after a record that was not written: %+v", st)
	}
	mode.Store(0)
	if h, err := c.Finish(ctx, host, lines); err != nil || !h.Done {
		t.Fatalf("finish once the record can be written: %+v, %v", h, err)
	}
	_ = r.wait(30 * time.Second)

	// The record is there and could not be made durable: the run has begun.
	ws = riaShortDir(t)
	r, c, host = riaAgentWithIdentity(t, ws, b, nil)
	lines, _ = riaStage(t, c, host, 1)
	mode.Store(2)
	saves.Store(0)
	_, err = c.Finish(ctx, host, lines)
	if !errors.Is(err, errRIAIncomplete) || errors.As(err, &refusal) || !strings.Contains(err.Error(), "could not be made durable") {
		t.Fatalf("finish whose record could not be made durable: %v", err)
	}
	if st := riaMustState(t, c); st.Stage != riaStageCommitting || !riaSameLines(st.Confirmed, lines...) || len(st.Installed) != 0 {
		t.Fatalf("the state after a record that could not be made durable: %+v", st)
	}
	riaRefused(t, "abort after the run was recorded", c.Abort(ctx), http.StatusConflict, "stage")
	if _, err := c.Finish(ctx, host, lines); !errors.Is(err, errRIAIncomplete) {
		t.Fatalf("retry while the confirmation directory cannot sync: %v", err)
	}
	if err := r.stop(); err != nil {
		t.Fatal(err)
	}
	if err := riaStartWorkspace(ws, time.Second, io.Discard); !errors.Is(err, syncFailure) {
		t.Fatalf("restart while the confirmation directory cannot sync: %v", err)
	}
	if riaExists(filepath.Join(riaRelayDir(ws), "lines")) || !riaExists(riaMarkerPath(ws)) {
		t.Fatal("an unsynced confirmation must stay pending without provisioning any lines")
	}
	mode.Store(0)
	r = startRIA(t, ws, b.owner, nil)
	c = r.dial(b)
	if h, err := c.Finish(ctx, host, lines); err != nil || !h.Done || saves.Load() != 1 {
		t.Fatalf("finish again: %+v, %v, the record was saved %d time(s)", h, err, saves.Load())
	}
	_ = r.wait(30 * time.Second)

	// Something is there that is not the record of this run: it cannot be
	// read, or it is a record for another relay identity. Nothing goes on by
	// itself, and nothing is called complete.
	for what, m := range map[string]int32{"an unreadable record": 3, "a record for another relay identity": 4} {
		ws = riaShortDir(t)
		r, c, host = riaAgentWithIdentity(t, ws, b, nil)
		var raws [][]byte
		lines, raws = riaStage(t, c, host, 1)
		mode.Store(m)
		for attempt := 1; attempt <= 2; attempt++ {
			_, err = c.Finish(ctx, host, lines)
			if !errors.Is(err, errRIAIncomplete) || errors.As(err, &refusal) {
				t.Fatalf("finish with %s, attempt %d: %v", what, attempt, err)
			}
			if st := riaMustState(t, c); st.Stage != riaStageCommitting || len(st.Confirmed) != 0 || len(st.Installed) != 0 {
				t.Fatalf("the state with %s: %+v", what, st)
			}
		}
		if !strings.Contains(err.Error(), "cannot be read") {
			t.Fatalf("the second finish with %s: %v", what, err)
		}
		riaRefused(t, "abort with "+what, c.Abort(ctx), http.StatusConflict, "stage")
		// Nor is a line taken again: which lines the run holds is not known.
		if _, _, err := c.Line(ctx, raws[0]); !errors.Is(err, errRIAIncomplete) || errors.As(err, &refusal) || !strings.Contains(err.Error(), "cannot be read") {
			t.Fatalf("a line sent again with %s: %v", what, err)
		}
		r.stop()
		if riaExists(filepath.Join(riaRelayDir(ws), "lines")) || len(riaNames(t, riaStagedDir(ws))) != 1 {
			t.Fatalf("a run with %s installed or removed something", what)
		}
	}
}

// The record of a confirmed run is read whole or not used. One that cannot be
// read is never taken for "no run was confirmed".
func TestRIARecordOfAConfirmedRunIsReadOrRefused(t *testing.T) {
	riaHookProvision(t, func(string) error { return errors.New("the disk is full") })
	started := riaNoRelay(t)
	ws := riaShortDir(t)
	b := newRIABoard(t)
	r, c, host := riaAgentWithIdentity(t, ws, b, nil)
	lines, _ := riaStage(t, c, host, 1)
	if h, err := c.Finish(context.Background(), host, lines); err != nil || h.Done {
		t.Fatalf("finish: %+v, %v", h, err)
	}
	r.stop()
	good, err := os.ReadFile(riaMarkerPath(ws))
	if err != nil {
		t.Fatal(err)
	}
	otherVersion := strings.Replace(string(good), `"v":1`, `"v":2`, 1)
	if otherVersion == string(good) {
		t.Fatalf("the record has no version to change: %s", good)
	}
	elsewhere := host
	elsewhere.Pin = strings.Repeat("cd", 32)
	refused := func(name, record, want string) {
		t.Helper()
		if err := os.WriteFile(riaMarkerPath(ws), []byte(record), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := tryStartRIA(t, ws, b.owner, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("an agent started with %s as the record of its run: %v", name, err)
		}
		var out bytes.Buffer
		if err := riaStartWorkspace(ws, time.Second, &out); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("relay start with %s as the record of the run: %v\n%s", name, err, out.String())
		}
		if on, _ := os.ReadFile(riaMarkerPath(ws)); string(on) != record || len(riaNames(t, riaStagedDir(ws))) != 1 || started.Load() != 0 || riaExists(riaResultPath(ws)) {
			t.Fatalf("with %s as the record of the run, something was changed or started", name)
		}
	}
	for name, record := range map[string]string{
		"the word the first build wrote": "committing\n",
		"nothing":                        "",
		"an empty object":                "{}",
		"another version":                otherVersion,
		"another key":                    strings.TrimSuffix(string(good), "}") + `,"x":1}`,
		"something after":                string(good) + "x",
		"no line":                        riaJSON(t, riaManifest{V: 1, Relay: host}),
		"a line twice":                   riaJSON(t, riaManifest{V: 1, Relay: host, Lines: []riaLine{lines[0], lines[0]}}),
		"a line without a digest":        riaJSON(t, riaManifest{V: 1, Relay: host, Lines: []riaLine{{LineID: lines[0].LineID}}}),
		"no relay identity":              riaJSON(t, riaManifest{V: 1, Lines: lines}),
	} {
		refused(name, record, "is not the record of a confirmed run")
	}
	refused("a record over its bound", string(good)+strings.Repeat(" ", riaMaxManifest+1-len(good)), "exceeds")
	refused("a record for another relay identity", riaJSON(t, riaManifest{V: 1, Relay: elsewhere, Lines: lines}), "names another relay identity than the folder's")

	// The record as it was, padded to its bound, is read.
	if err := os.WriteFile(riaMarkerPath(ws), []byte(string(good)+strings.Repeat(" ", riaMaxManifest-len(good))), 0o600); err != nil {
		t.Fatal(err)
	}
	r2 := startRIA(t, ws, b.owner, nil)
	if st := riaMustState(t, r2.dial(b)); st.Stage != riaStageCommitting || !riaSameLines(st.Confirmed, lines...) {
		t.Fatalf("the state with the record back: %+v", st)
	}
}

// The staged files are removed, and their removal made durable, before the
// record of the run is removed. A crash in between leaves a record whose lines
// are installed; the other order could bring an abandoned stage back.
func TestRIAClearingARunRemovesItsRecordLast(t *testing.T) {
	ws := riaShortDir(t)
	fill := func() {
		t.Helper()
		if err := os.MkdirAll(riaStagedDir(ws), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{strings.Repeat("01", 16) + ".cbor", strings.Repeat("02", 16) + ".cbor"} {
			if err := os.WriteFile(filepath.Join(riaStagedDir(ws), name), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(riaMarkerPath(ws), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	orig := riaSyncDir
	t.Cleanup(func() { riaSyncDir = orig })
	var seen []string
	var failAt string
	riaSyncDir = func(dir string) error {
		rel, _ := filepath.Rel(ws, dir)
		seen = append(seen, fmt.Sprintf("%s: %d staged, record %v", rel, len(riaNames(t, riaStagedDir(ws))), riaExists(riaMarkerPath(ws))))
		if dir == failAt {
			return errors.New("the folder could not be synced")
		}
		return orig(dir)
	}

	fill()
	if err := riaClearRun(ws); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(seen, "; "), "agent/staged: 0 staged, record true; agent: 0 staged, record false"; got != want {
		t.Fatalf("clearing a run synced\n  %s\nwant\n  %s", got, want)
	}

	// If the removal of the staged files cannot be made durable, the record
	// stays.
	fill()
	failAt = riaStagedDir(ws)
	if err := riaClearRun(ws); err == nil || !riaExists(riaMarkerPath(ws)) {
		t.Fatalf("clearing with a staged folder that cannot be synced: %v, record %v", err, riaExists(riaMarkerPath(ws)))
	}
	failAt = riaAgentDir(ws)
	if err := riaClearRun(ws); err == nil {
		t.Fatal("clearing with an agent folder that cannot be synced reported success")
	}
	failAt = ""

	// A folder in which nothing was ever staged.
	if err := os.RemoveAll(riaStagedDir(ws)); err != nil {
		t.Fatal(err)
	}
	if err := riaClearRun(ws); err != nil {
		t.Fatalf("clearing a folder without a staged folder: %v", err)
	}
}

// riaFakeRelay answers on a folder's local admin socket as a running relay
// does, with the lines the test gives it.
func riaFakeRelay(t *testing.T, ws string) (set func(...ldrrelay.LineStatus)) {
	t.Helper()
	var mu sync.Mutex
	var lines []ldrrelay.LineStatus
	sock := ldrrelay.DefaultAdminSocketPath(riaRelayDir(ws))
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/v1/status" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		_ = json.NewEncoder(w).Encode(ldrrelay.RelayAdminStatus{PID: os.Getpid(), Launch: "detached", Instance: strings.Repeat("0", 32), Lines: lines})
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = os.Remove(sock)
	})
	return func(now ...ldrrelay.LineStatus) {
		mu.Lock()
		lines = now
		mu.Unlock()
	}
}

// A run was confirmed, and a relay runs in the folder without the run being
// recorded as finished. `yip relay start` goes by what the relay reports, by
// line ID and descriptor digest: it records the run as finished when the relay
// serves every confirmed line, and otherwise changes nothing.
func TestRIARelayStartBesideARunningRelay(t *testing.T) {
	riaFailLine(t, riaLine2)
	started := riaNoRelay(t)
	ws := riaShortDir(t)
	b := newRIABoard(t)
	r, c, host := riaAgentWithIdentity(t, ws, b, nil)
	lines, _ := riaStage(t, c, host, 1, 2)
	if h, err := c.Finish(context.Background(), host, lines); err != nil || h.Done {
		t.Fatalf("finish: %+v, %v", h, err)
	}
	r.stop()
	record, err := os.ReadFile(riaMarkerPath(ws))
	if err != nil {
		t.Fatal(err)
	}
	relay := riaFakeRelay(t, ws)
	served := func(l riaLine) ldrrelay.LineStatus {
		return ldrrelay.LineStatus{LineID: l.LineID, DescriptorDigest: l.Digest}
	}
	earlier := riaLine{LineID: strings.Repeat("0e", 16), Digest: strings.Repeat("ee", 32)}

	for _, tc := range []struct {
		name   string
		serves []ldrrelay.LineStatus
		want   string
	}{
		{"no line", nil, "the relay does not report line " + lines[0].LineID},
		{"one of the two lines", []ldrrelay.LineStatus{served(lines[0])}, "the relay does not report line " + lines[1].LineID},
		{"a line under another descriptor", []ldrrelay.LineStatus{served(lines[0]), {LineID: lines[1].LineID, DescriptorDigest: lines[0].Digest}}, "the relay reports line " + lines[1].LineID + " with another descriptor"},
		{"a line without its digest", []ldrrelay.LineStatus{served(lines[0]), {LineID: lines[1].LineID}}, "the relay reports line " + lines[1].LineID + " without a descriptor digest"},
		{"other lines only", []ldrrelay.LineStatus{served(earlier)}, "the relay does not report line " + lines[0].LineID},
	} {
		relay(tc.serves...)
		var out bytes.Buffer
		err := riaStartWorkspace(ws, time.Second, &out)
		if err == nil || !strings.Contains(err.Error(), "a relay is running here, and the run that was confirmed is not complete") || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "stop the relay, then run this again") {
			t.Fatalf("relay start beside a relay that serves %s: %v\n%s", tc.name, err, out.String())
		}
		if on, _ := os.ReadFile(riaMarkerPath(ws)); !bytes.Equal(on, record) || len(riaNames(t, riaStagedDir(ws))) != 2 || riaExists(riaResultPath(ws)) || started.Load() != 0 {
			t.Fatalf("relay start beside a relay that serves %s changed something", tc.name)
		}
	}
	// An agent does not start beside it either.
	if _, err := tryStartRIA(t, ws, b.owner, nil); err == nil || !strings.Contains(err.Error(), "a relay is running from this folder") {
		t.Fatalf("an agent beside the running relay: %v", err)
	}

	// The relay serves every confirmed line, and one of an earlier run. That
	// a line is quarantined is said, and is another matter than which
	// descriptor it is.
	second := served(lines[1])
	second.Quarantined, second.QuarantineReason = true, "its log does not verify"
	relay(second, served(earlier), served(lines[0]))
	var out bytes.Buffer
	if err := riaStartWorkspace(ws, time.Second, &out); err != nil {
		t.Fatalf("relay start beside a relay that serves the run: %v\n%s", err, out.String())
	}
	if want := fmt.Sprintf("The relay is already running at %s with 3 line(s), among them every line of the run that was confirmed. The run is now recorded as finished.", host.URL); !strings.Contains(out.String(), want) {
		t.Fatalf("relay start said:\n%s", out.String())
	}
	if want := "Note: the relay reports line " + lines[1].LineID + " as quarantined: its log does not verify"; !strings.Contains(out.String(), want) || strings.Count(out.String(), "Note:") != 1 {
		t.Fatalf("relay start said:\n%s", out.String())
	}
	res := riaReadResult(t, ws)
	if res.Stage != riaStageHandedOver || res.Relay != host || !riaSameLines(res.Confirmed, lines...) || !riaSameLines(res.Lines, lines[0], lines[1], earlier) || res.AtMS <= 0 {
		t.Fatalf("the run's record: %+v", res)
	}
	if got := riaNames(t, riaStagedDir(ws)); len(got) != 0 || riaExists(riaMarkerPath(ws)) || started.Load() != 0 {
		t.Fatalf("a run recorded as finished left %v staged, record %v, relay command ran %d time(s)", got, riaExists(riaMarkerPath(ws)), started.Load())
	}
	out.Reset()
	if err := riaStartWorkspace(ws, time.Second, &out); err != nil || !strings.Contains(out.String(), "The relay is already running at "+host.URL+".") {
		t.Fatalf("relay start a second time: %v\n%s", err, out.String())
	}
}

// Codex's third finding. Start-up removes the scratch files the agent's own
// first start can leave, and nothing that only begins the same way.
func TestRIAStartRemovesOnlyItsOwnScratchFiles(t *testing.T) {
	ws := riaShortDir(t)
	b := newRIABoard(t)
	startRIA(t, ws, b.owner, nil).stop()
	keep := []string{"identity.tmp-notes", "identity.tmp-", "identity.tmp-00112233445566778", "identity.tmp-001122334455667", "identity.tmp-00112233445566AA", "identity.tmp-0011223344556g77", "identity.tmp-0011223344556677.bak", "identity.tmp-001122334455667788"}
	own := []string{"identity.tmp-0011223344556677", "identity.tmp-abcdef0123456789"}
	for _, name := range append(append([]string(nil), own...), keep...) {
		if err := os.WriteFile(filepath.Join(riaAgentDir(ws), name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A folder with a scratch file's name is not a scratch file.
	if err := os.Mkdir(filepath.Join(riaAgentDir(ws), "identity.tmp-ffffffffffffffff"), 0o700); err != nil {
		t.Fatal(err)
	}
	keep = append(keep, "identity.tmp-ffffffffffffffff")
	startRIA(t, ws, b.owner, nil).stop()
	got := " " + strings.Join(riaNames(t, riaAgentDir(ws)), " ") + " "
	for _, name := range keep {
		if !strings.Contains(got, " "+name+" ") {
			t.Errorf("start-up removed %s, which is not a scratch file of the agent's", name)
		}
	}
	for _, name := range own {
		if strings.Contains(got, " "+name+" ") {
			t.Errorf("start-up left the agent's own scratch file %s", name)
		}
	}
}

// One run stages a bounded number of lines, so that what is staged can always
// be confirmed in one finish.
func TestRIAOneRunHoldsABoundedNumberOfLines(t *testing.T) {
	ws := riaShortDir(t)
	b := newRIABoard(t)
	ctx := context.Background()
	r, c, host := riaAgentWithIdentity(t, ws, b, nil)
	raw1, _ := riaTestLine(t, host, 1)
	raw2, line2 := riaTestLine(t, host, 2)
	if _, _, err := c.Line(ctx, raw1); err != nil {
		t.Fatal(err)
	}
	// Stand-ins for the other lines of a full run: the count goes by what is
	// in the staged folder.
	filler := func(i int) string {
		return filepath.Join(riaStagedDir(ws), fmt.Sprintf("%032x.cbor", 0xa0000+i))
	}
	for i := 0; i < riaMaxRunLines-1; i++ {
		if err := os.WriteFile(filler(i), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err := c.Line(ctx, raw2)
	riaRefused(t, "one line more than a run holds", err, http.StatusConflict, "too-many")
	if riaExists(filepath.Join(riaStagedDir(ws), line2.LineID+".cbor")) || len(riaNames(t, riaStagedDir(ws))) != riaMaxRunLines {
		t.Fatal("a refused line was staged")
	}
	// A line that is staged already is still answered as it was.
	if _, _, err := c.Line(ctx, raw1); err != nil {
		t.Fatalf("a staged line sent again in a full run: %v", err)
	}
	if err := os.Remove(filler(0)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Line(ctx, raw2); err != nil {
		t.Fatalf("a line once there is room: %v", err)
	}
	if err := c.Abort(ctx); err != nil {
		t.Fatal(err)
	}
	_ = r.wait(10 * time.Second)
}

// The board takes an answer for a refusal only if it is one the agent sends
// before it has changed anything. This holds the board's list to the agent's
// own code: every refusal the agent sends is in the list with its status, and
// the list names nothing the agent does not send.
func TestRIAEveryRefusalOfTheAgentIsKnownToTheBoard(t *testing.T) {
	src, err := os.ReadFile("relay_agent.go")
	if err != nil {
		t.Fatal(err)
	}
	statuses := map[string]int{
		"StatusBadRequest": 400, "StatusNotFound": 404, "StatusMethodNotAllowed": 405, "StatusConflict": 409,
		"StatusRequestEntityTooLarge": 413, "StatusServiceUnavailable": 503, "StatusInternalServerError": 500,
	}
	sent := map[string]bool{}
	calls := regexp.MustCompile(`a\.refuse\(w, http\.(\w+), "([^"]+)"`).FindAllStringSubmatch(string(src), -1)
	if n := strings.Count(string(src), "a.refuse(w, "); n != len(calls) || n < 30 {
		t.Fatalf("the agent refuses in %d places, and %d of them were read", n, len(calls))
	}
	for _, m := range calls {
		status, code := statuses[m[1]], m[2]
		sent[code] = true
		switch code {
		case "internal", riaCodeIncomplete:
			// Not refusals: the agent could not do what it was asked, and may
			// have begun.
			if status != http.StatusInternalServerError {
				t.Errorf("the agent sends %s with status %d", code, status)
			}
			if _, listed := riaRefusals[code]; listed {
				t.Errorf("the board takes %s for a refusal", code)
			}
		default:
			if riaRefusals[code] != status || status == 0 {
				t.Errorf("the agent refuses with %d %s, and the board's list has %d for it", status, code, riaRefusals[code])
			}
		}
	}
	for code := range riaRefusals {
		if !sent[code] {
			t.Errorf("the board's list names %s, which the agent never sends", code)
		}
	}
	if !sent["internal"] || !sent[riaCodeIncomplete] {
		t.Error("the agent sends no internal or incomplete answer, so this test read the wrong thing")
	}
}

// Codex's answer in turn 39 of the review: a confirmed line whose staged
// descriptor is lost or damaged before it is installed is sent again by the
// board. The agent takes it only if it is that line's confirmed descriptor,
// the set of confirmed lines stays as it is, sending it twice changes nothing,
// and the run then completes without anyone writing in the host's folder.
func TestRIAConfirmedLineIsSentAgain(t *testing.T) {
	healed := riaFailLine(t, riaLine2)
	started := riaNoRelay(t)
	b := newRIABoard(t)
	ctx := context.Background()

	for _, tc := range []struct {
		name   string
		change func(t *testing.T, host wizardHost, staged2 string, raws [][]byte)
	}{
		{"is gone", func(t *testing.T, _ wizardHost, staged2 string, _ [][]byte) {
			if err := os.Remove(staged2); err != nil {
				t.Fatal(err)
			}
		}},
		{"is another descriptor for the same line", func(t *testing.T, host wizardHost, staged2 string, _ [][]byte) {
			other, _ := riaTestLine(t, host, 2)
			if err := os.WriteFile(staged2, other, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"is the descriptor of another line", func(t *testing.T, _ wizardHost, staged2 string, raws [][]byte) {
			if err := os.WriteFile(staged2, raws[0], 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"is not a descriptor", func(t *testing.T, _ wizardHost, staged2 string, _ [][]byte) {
			if err := os.WriteFile(staged2, []byte("not a descriptor"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"is over the bound of a line", func(t *testing.T, _ wizardHost, staged2 string, _ [][]byte) {
			if err := os.WriteFile(staged2, make([]byte, riaMaxLineBody+1), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run("the staged file "+tc.name, func(t *testing.T) {
			// Two lines are confirmed, the first is installed, the agent stops,
			// and something happens to the second line's staged file.
			healed.Store(false)
			ws := riaShortDir(t)
			r, c, host := riaAgentWithIdentity(t, ws, b, nil)
			lines, raws := riaStage(t, c, host, 1, 2)
			if h, err := c.Finish(ctx, host, lines); err != nil || h.Done || len(h.Failed) != 1 {
				t.Fatalf("finish: %+v, %v", h, err)
			}
			r.stop()
			healed.Store(true)
			staged2 := filepath.Join(riaStagedDir(ws), lines[1].LineID+".cbor")
			tc.change(t, host, staged2, raws)
			record, err := os.ReadFile(riaMarkerPath(ws))
			if err != nil {
				t.Fatal(err)
			}
			damaged, _ := os.ReadFile(staged2)
			before := started.Load()

			r = startRIA(t, ws, b.owner, nil)
			c = r.dial(b)
			if st := riaMustState(t, c); st.Stage != riaStageCommitting || !riaSameLines(st.Confirmed, lines...) || !riaSameLines(st.Installed, lines[0]) || !riaSameLines(st.Staged, lines[0]) {
				t.Fatalf("the next agent's state: %+v", st)
			}
			unchanged := func(what string) {
				t.Helper()
				now, _ := os.ReadFile(staged2)
				if !bytes.Equal(now, damaged) {
					t.Fatalf("%s changed the second line's staged file", what)
				}
				if again, err := os.ReadFile(riaMarkerPath(ws)); err != nil || !bytes.Equal(again, record) {
					t.Fatalf("%s changed the record of the run: %v", what, err)
				}
				if names := riaNames(t, riaStagedDir(ws)); len(names) > 2 {
					t.Fatalf("%s left %v staged", what, names)
				}
				if st := riaMustState(t, c); st.Stage != riaStageCommitting || !riaSameLines(st.Confirmed, lines...) || !riaSameLines(st.Staged, lines[0]) {
					t.Fatalf("the state after %s: %+v", what, st)
				}
			}

			// Only the run's own lines are taken, each with its own descriptor.
			raw3, _ := riaTestLine(t, host, 3)
			_, _, err = c.Line(ctx, raw3)
			riaRefused(t, "a line the run did not confirm", err, http.StatusConflict, "other-lines")
			unchanged("a line the run did not confirm")
			other2, _ := riaTestLine(t, host, 2)
			_, _, err = c.Line(ctx, other2)
			riaRefused(t, "another descriptor for a confirmed line", err, http.StatusConflict, "other-lines")
			unchanged("another descriptor for a confirmed line")
			elsewhere := host
			elsewhere.Pin = strings.Repeat("cd", 32)
			foreign, _ := riaTestLine(t, elsewhere, 2)
			_, _, err = c.Line(ctx, foreign)
			riaRefused(t, "a line for another relay", err, http.StatusConflict, "other-relay")
			unchanged("a line for another relay")

			// The confirmed descriptor is taken, and the file is those bytes.
			for attempt := 1; attempt <= 2; attempt++ {
				id, digest, err := c.Line(ctx, raws[1])
				if err != nil || riaLineOf(id, digest) != lines[1] {
					t.Fatalf("the confirmed descriptor sent again, attempt %d: %v", attempt, err)
				}
				now, err := os.ReadFile(staged2)
				if err != nil || !bytes.Equal(now, raws[1]) {
					t.Fatalf("the staged file after attempt %d is not the confirmed descriptor (%v)", attempt, err)
				}
				if fi, err := os.Stat(staged2); err != nil || fi.Mode().Perm() != 0o600 {
					t.Fatalf("the staged file's mode after attempt %d: %v, %v", attempt, fi.Mode(), err)
				}
				if again, err := os.ReadFile(riaMarkerPath(ws)); err != nil || !bytes.Equal(again, record) {
					t.Fatalf("sending a confirmed line again changed the record of the run: %v", err)
				}
				if names := riaNames(t, riaStagedDir(ws)); len(names) != 2 {
					t.Fatalf("staged after attempt %d: %v", attempt, names)
				}
				if st := riaMustState(t, c); st.Stage != riaStageCommitting || !riaSameLines(st.Confirmed, lines...) || !riaSameLines(st.Staged, lines...) || !riaSameLines(st.Installed, lines[0]) {
					t.Fatalf("the state after attempt %d: %+v", attempt, st)
				}
			}
			// So is the descriptor of a confirmed line that is installed already.
			if id, digest, err := c.Line(ctx, raws[0]); err != nil || riaLineOf(id, digest) != lines[0] {
				t.Fatalf("the descriptor of an installed, confirmed line sent again: %v", err)
			}
			if started.Load() != before || riaExists(riaResultPath(ws)) {
				t.Fatal("sending a line again started a relay or recorded a hand-over")
			}

			// The same run completes.
			h, err := c.Finish(ctx, host, lines)
			if err != nil || !h.Done || !riaSameLines(h.Lines, lines...) || !riaSameLines(h.Confirmed, lines...) {
				t.Fatalf("finish after the line was sent again: %+v, %v", h, err)
			}
			if err := r.wait(30 * time.Second); err == nil || !strings.Contains(err.Error(), "the test starts no relay") {
				t.Fatalf("the agent after the hand-over: %v", err)
			}
			if started.Load() != before+1 {
				t.Fatalf("the relay command ran %d time(s) for the complete run", started.Load()-before)
			}
		})
	}

	// The write fails. That is not a refusal, the run is where it was with the
	// second line's file missing, and sending the line once more repairs it.
	t.Run("the descriptor cannot be written", func(t *testing.T) {
		healed.Store(false)
		ws := riaShortDir(t)
		r, c, host := riaAgentWithIdentity(t, ws, b, nil)
		lines, raws := riaStage(t, c, host, 1, 2)
		if h, err := c.Finish(ctx, host, lines); err != nil || h.Done || len(h.Failed) != 1 {
			t.Fatalf("finish: %+v, %v", h, err)
		}
		r.stop()
		healed.Store(true)
		staged2 := filepath.Join(riaStagedDir(ws), lines[1].LineID+".cbor")
		other, _ := riaTestLine(t, host, 2)
		if err := os.WriteFile(staged2, other, 0o600); err != nil {
			t.Fatal(err)
		}
		save := riaSave
		var failed atomic.Int32
		riaSave = func(path string, raw []byte) error {
			if path == staged2 && failed.Add(1) == 1 {
				return errors.New("the disk is full")
			}
			return save(path, raw)
		}
		r = startRIA(t, ws, b.owner, nil)
		t.Cleanup(func() {
			r.stop()
			riaSave = save
		})
		c = r.dial(b)
		var refusal *riaError
		if _, _, err := c.Line(ctx, raws[1]); !errors.Is(err, errRIAOutcomeUnknown) || errors.As(err, &refusal) || !strings.Contains(err.Error(), "internal") {
			t.Fatalf("the confirmed descriptor sent again while the write fails: %v", err)
		}
		if st := riaMustState(t, c); st.Stage != riaStageCommitting || !riaSameLines(st.Confirmed, lines...) || !riaSameLines(st.Staged, lines[0]) || riaExists(staged2) {
			t.Fatalf("the state after the failed write: %+v, second line's file there: %v", st, riaExists(staged2))
		}
		if id, digest, err := c.Line(ctx, raws[1]); err != nil || riaLineOf(id, digest) != lines[1] {
			t.Fatalf("the confirmed descriptor sent once more: %v", err)
		}
		if now, err := os.ReadFile(staged2); err != nil || !bytes.Equal(now, raws[1]) || failed.Load() != 2 {
			t.Fatalf("the staged file after the second attempt (%v), written %d time(s)", err, failed.Load())
		}
		// A descriptor that is there already is not written again, so that
		// nothing which fails later takes a good file away.
		if id, digest, err := c.Line(ctx, raws[1]); err != nil || riaLineOf(id, digest) != lines[1] || failed.Load() != 2 {
			t.Fatalf("the confirmed descriptor sent a third time: %v, written %d time(s)", err, failed.Load())
		}
		// And nothing is written for a confirmed line that is installed: its
		// staged file is not needed any more, and one that is gone stays gone.
		staged1 := filepath.Join(riaStagedDir(ws), lines[0].LineID+".cbor")
		if err := os.Remove(staged1); err != nil {
			t.Fatal(err)
		}
		if id, digest, err := c.Line(ctx, raws[0]); err != nil || riaLineOf(id, digest) != lines[0] || riaExists(staged1) {
			t.Fatalf("the descriptor of an installed line sent again: %v, its staged file there: %v", err, riaExists(staged1))
		}
		if h, err := c.Finish(ctx, host, lines); err != nil || !h.Done || !riaSameLines(h.Lines, lines...) {
			t.Fatalf("finish after the line was sent again: %+v, %v", h, err)
		}
		_ = r.wait(30 * time.Second)
	})

	// The whole staged folder is gone. The confirmed line that is not
	// installed is sent again, the folder is made anew for it, private, and
	// the run completes.
	t.Run("the staged folder is gone", func(t *testing.T) {
		healed.Store(false)
		ws := riaShortDir(t)
		r, c, host := riaAgentWithIdentity(t, ws, b, nil)
		lines, raws := riaStage(t, c, host, 1, 2)
		if h, err := c.Finish(ctx, host, lines); err != nil || h.Done || len(h.Failed) != 1 {
			t.Fatalf("finish: %+v, %v", h, err)
		}
		r.stop()
		healed.Store(true)
		if err := os.RemoveAll(riaStagedDir(ws)); err != nil {
			t.Fatal(err)
		}
		r = startRIA(t, ws, b.owner, nil)
		c = r.dial(b)
		if st := riaMustState(t, c); st.Stage != riaStageCommitting || !riaSameLines(st.Confirmed, lines...) || !riaSameLines(st.Installed, lines[0]) || len(st.Staged) != 0 {
			t.Fatalf("the next agent's state: %+v", st)
		}
		if id, digest, err := c.Line(ctx, raws[1]); err != nil || riaLineOf(id, digest) != lines[1] {
			t.Fatalf("the confirmed descriptor sent again: %v", err)
		}
		staged2 := filepath.Join(riaStagedDir(ws), lines[1].LineID+".cbor")
		if now, err := os.ReadFile(staged2); err != nil || !bytes.Equal(now, raws[1]) {
			t.Fatalf("the staged file is not the confirmed descriptor (%v)", err)
		}
		if fi, err := os.Stat(riaStagedDir(ws)); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("the staged folder made anew: %v, %v", fi, err)
		}
		if h, err := c.Finish(ctx, host, lines); err != nil || !h.Done || !riaSameLines(h.Lines, lines...) {
			t.Fatalf("finish after the line was sent again: %+v, %v", h, err)
		}
		_ = r.wait(30 * time.Second)
	})
}
