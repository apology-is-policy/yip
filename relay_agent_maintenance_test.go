package main

import (
	"bufio"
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
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/ldrrelay"
)

// Maintenance of a running relay, and replacing the owner. The relay is this
// test binary started as `yip relay serve`, in a process of its own, on
// loopback and in the test's own folder; it is paused and started as a real
// one would be. The console is a stand-in that gives one answer.

// riaConsole stands for the person at the console. It keeps what it was asked.
type riaConsole struct {
	mu     sync.Mutex
	answer bool
	before func() // runs before the answer is given
	asked  []string
}

func (c *riaConsole) confirm(prompt string) bool {
	c.mu.Lock()
	c.asked = append(c.asked, prompt)
	before, answer := c.before, c.answer
	c.mu.Unlock()
	if before != nil {
		before()
	}
	return answer
}

func (c *riaConsole) prompts() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.asked...)
}

// riaMaintenance are the options of an agent run with --maintenance and this
// console.
func riaMaintenance(c *riaConsole, more func(*riaOpts)) func(*riaOpts) {
	return func(o *riaOpts) {
		o.Maintenance = true
		o.Confirm = c.confirm
		if more != nil {
			more(o)
		}
	}
}

// riaRunningRelay installs a relay with one line per tag through a first agent
// run. It returns the relay's identity, its lines, the address the agent had,
// which is the relay's from then on, and the relay's process.
func riaRunningRelay(t *testing.T, ws string, b *riaBoard, tags ...byte) (host wizardHost, lines []riaLine, addr string, pid int) {
	t.Helper()
	r, c, host := riaAgentWithIdentity(t, ws, b, nil)
	lines, _ = riaStage(t, c, host, tags...)
	if h, err := c.Finish(context.Background(), host, lines); err != nil || !h.Done {
		t.Fatalf("the first run's finish: %+v, %v", h, err)
	}
	if err := r.wait(30 * time.Second); err != nil {
		t.Fatalf("the first run: %v", err)
	}
	riaRelayServes(t, ws, host, lines...)
	return host, lines, r.addr, riaRelayProcess(t)
}

// riaRelayProcess is the relay process the tests started last.
func riaRelayProcess(t *testing.T) int {
	t.Helper()
	riaRelayHelpers.Lock()
	defer riaRelayHelpers.Unlock()
	n := len(riaRelayHelpers.cmds)
	if n == 0 || riaRelayHelpers.cmds[n-1].Process == nil {
		t.Fatal("no relay process was started")
	}
	return riaRelayHelpers.cmds[n-1].Process.Pid
}

func riaRelaysStarted() int {
	riaRelayHelpers.Lock()
	defer riaRelayHelpers.Unlock()
	return len(riaRelayHelpers.cmds)
}

func riaProcessAlive(pid int) bool { return syscall.Kill(pid, 0) == nil }

// riaSameRelay requires that the relay that ran before still runs, untouched:
// the same process, the same lines, and no mark of a pause.
func riaSameRelay(t *testing.T, what, ws string, host wizardHost, pid int, lines ...riaLine) {
	t.Helper()
	if !riaProcessAlive(pid) {
		t.Fatalf("%s: the relay (process %d) is gone", what, pid)
	}
	if now, err := riaRelayPID(ws); err != nil || now != pid {
		t.Fatalf("%s: the folder's relay is process %d (%v), and was %d", what, now, err, pid)
	}
	if riaExists(riaPausedPath(ws)) {
		t.Fatalf("%s: the folder is marked as having a paused relay", what)
	}
	riaRelayServes(t, ws, host, lines...)
}

// riaNewRelay requires a relay that was started again: another process than
// before, serving these lines, with no mark of a pause left.
func riaNewRelay(t *testing.T, what, ws string, host wizardHost, was int, lines ...riaLine) int {
	t.Helper()
	if riaProcessAlive(was) {
		t.Fatalf("%s: the relay that was paused (process %d) still runs", what, was)
	}
	riaRelayServes(t, ws, host, lines...)
	now, err := riaRelayPID(ws)
	if err != nil || now == was || now != riaRelayProcess(t) {
		t.Fatalf("%s: the folder's relay is process %d (%v); it was %d, and the last one started is %d", what, now, err, was, riaRelayProcess(t))
	}
	if riaExists(riaPausedPath(ws)) {
		t.Fatalf("%s: the mark of a paused relay was left beside a running one", what)
	}
	return now
}

func riaSays(t *testing.T, what, got string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Fatalf("%s did not say %q. It said:\n%s", what, want, got)
		}
	}
}

// The answer at the console is the word yes and nothing else.
func TestRIAConsoleTakesOnlyYes(t *testing.T) {
	for answer, want := range map[string]bool{
		"yes\n":        true,
		"  yes  \r\n":  true,
		"yes":          true,
		"y\n":          false,
		"Yes\n":        false,
		"YES\n":        false,
		"yes please\n": false,
		"no\n":         false,
		"\n":           false,
		"":             false,
		"\nyes\n":      false,
	} {
		var out bytes.Buffer
		if got := riaConsoleConfirm(strings.NewReader(answer), &out)("Type yes: "); got != want {
			t.Errorf("the answer %q was taken as %v", answer, got)
		}
		if out.String() != "Type yes: " {
			t.Errorf("the console was asked %q", out.String())
		}
	}
}

// Beside a running relay an agent does nothing until a person has read what
// will be interrupted and has typed yes. Everything that would refuse the
// command afterwards refuses it before, so the relay is not paused for
// nothing; and a refusal leaves the relay as it was, the same process.
func TestRIAMaintenanceAsksBeforeItPausesTheRelay(t *testing.T) {
	useHelperRelay(t)
	ws := riaShortDir(t)
	b, other := newRIABoard(t), newRIABoard(t)
	host, lines, addr, pid := riaRunningRelay(t, ws, b, 1, 2)
	agentDir := strings.Join(riaNames(t, riaAgentDir(ws)), " ")
	unchanged := func(what string) {
		t.Helper()
		riaSameRelay(t, what, ws, host, pid, lines...)
		if got := strings.Join(riaNames(t, riaAgentDir(ws)), " "); got != agentDir {
			t.Fatalf("%s: the agent's folder holds %q, and held %q", what, got, agentDir)
		}
	}

	// Without --maintenance: refused, with the way to go on.
	if _, err := tryStartRIA(t, ws, b.owner, nil); err == nil || err != errRIARelayRunning || !strings.Contains(err.Error(), "run the same command with --maintenance") {
		t.Fatalf("an agent beside a running relay: %v", err)
	}
	unchanged("an agent without --maintenance")

	// With it, and nobody to ask.
	r, err := tryStartRIA(t, ws, b.owner, func(o *riaOpts) { o.Maintenance = true })
	if err == nil || !strings.Contains(err.Error(), "the relay was not paused, and nothing was changed") {
		t.Fatalf("maintenance without a console: %v", err)
	}
	unchanged("maintenance without a console")
	// What the person is shown before anything stops.
	riaSays(t, "the agent", r.out.String(),
		fmt.Sprintf("A relay is running from this folder at %s (process %d), with 2 line(s):\n  %s\n  %s\n", host.URL, pid, lines[0].LineID, lines[1].LineID),
		"Maintenance pauses it. Desks on these lines are disconnected until it is started again, and then reconnect by themselves.",
		"When this agent finishes or is cancelled, the relay is started again, with this build, as:\n  yip relay serve --dir "+riaRelayDir(ws)+" --listen "+addr+"\n",
	)

	// With another place for the relay to listen on record, the command that
	// is shown is the one with that place.
	if err := os.WriteFile(riaListenPath(ws), []byte("127.0.0.1:7443"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err = tryStartRIA(t, ws, b.owner, func(o *riaOpts) { o.Maintenance = true })
	if err == nil {
		t.Fatal("maintenance without a console went on")
	}
	riaSays(t, "the agent", r.out.String(), "as:\n  yip relay serve --dir "+riaRelayDir(ws)+" --listen 127.0.0.1:7443\n")
	if err := os.Remove(riaListenPath(ws)); err != nil {
		t.Fatal(err)
	}
	unchanged("maintenance without a console, with a listen address on record")

	// The answer is no.
	no := &riaConsole{}
	if _, err := tryStartRIA(t, ws, b.owner, riaMaintenance(no, nil)); err == nil || !strings.Contains(err.Error(), "the relay was not paused, and nothing was changed") {
		t.Fatalf("maintenance that was not confirmed: %v", err)
	}
	if got := no.prompts(); len(got) != 1 || got[0] != "Type yes to pause the relay: " {
		t.Fatalf("the console was asked %q", got)
	}
	unchanged("maintenance that was not confirmed")

	// Ctrl-C at the question is an answer of no, at once; and a yes that comes
	// after it pauses nothing.
	asked, answerNow := make(chan struct{}), make(chan struct{})
	late := &riaConsole{answer: true, before: func() { close(asked); <-answerNow }}
	sigCtx, ctrlC := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() {
		o := riaOpts{Workspace: ws, Owner: b.owner, Address: "127.0.0.1:1", Listen: "127.0.0.1:0", Times: riaTestTimes()}
		riaMaintenance(late, nil)(&o)
		ended <- riaRun(sigCtx, o, &riaOutput{})
	}()
	<-asked
	ctrlC()
	select {
	case err := <-ended:
		if err == nil || !strings.Contains(err.Error(), "the relay was not paused, and nothing was changed") {
			t.Fatalf("maintenance stopped at the question: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Ctrl-C at the question did not end the command")
	}
	close(answerNow)
	time.Sleep(200 * time.Millisecond)
	unchanged("maintenance stopped at the question")

	// From here on the answer would be yes, and nobody is asked, because each
	// of these commands is one the agent refuses.
	yes := &riaConsole{answer: true}
	notAsked := func(what string, err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v, want an error with %q", what, err, want)
		}
		if got := yes.prompts(); len(got) != 0 {
			t.Fatalf("%s: the console was asked %q", what, got)
		}
		unchanged(what)
	}
	// Another administrator than the folder's.
	_, err = tryStartRIA(t, ws, other.owner, riaMaintenance(yes, nil))
	notAsked("maintenance by another administrator", err, "this folder's agent accepts another administrator")
	// Another place for the relay to listen than the folder's.
	if err := os.WriteFile(riaListenPath(ws), []byte(addr), 0o600); err != nil {
		t.Fatal(err)
	}
	agentDir = strings.Join(riaNames(t, riaAgentDir(ws)), " ")
	_, err = tryStartRIA(t, ws, b.owner, riaMaintenance(yes, func(o *riaOpts) { o.RelayListen = "127.0.0.1:7444" }))
	notAsked("maintenance with another relay listen address", err, "this folder's relay listens elsewhere: at "+addr+", and not at the 127.0.0.1:7444 given with --relay-listen")
	if err := os.Remove(riaListenPath(ws)); err != nil {
		t.Fatal(err)
	}
	// A record of a confirmed run that cannot be read.
	if err := os.WriteFile(riaMarkerPath(ws), []byte("committing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	agentDir = strings.Join(riaNames(t, riaAgentDir(ws)), " ")
	_, err = tryStartRIA(t, ws, b.owner, riaMaintenance(yes, nil))
	notAsked("maintenance in a folder whose record cannot be read", err, "is not the record of a confirmed run")
	if err := os.Remove(riaMarkerPath(ws)); err != nil {
		t.Fatal(err)
	}
	// An address the agent's line cannot carry.
	agentDir = strings.Join(riaNames(t, riaAgentDir(ws)), " ")
	_, err = tryStartRIA(t, ws, b.owner, riaMaintenance(yes, func(o *riaOpts) { o.Address = "rhel build:8443" }))
	notAsked("maintenance with an unusable address", err, "must be host:port")

	// The command itself, with the console a person would type at.
	stdin := riaConsoleIn
	defer func() { riaConsoleIn = stdin }()
	riaConsoleIn = strings.NewReader("no\n")
	if err := riaCLI("agent", "--maintenance", "--owner", b.owner, "--address", addr, "--listen", "127.0.0.1:0", "--workspace", ws); err == nil || !strings.Contains(err.Error(), "the relay was not paused, and nothing was changed") {
		t.Fatalf("yip relay agent --maintenance, answered no: %v", err)
	}
	unchanged("the command, answered no")
	riaConsoleIn = strings.NewReader("yes\n")
	if err := riaCLI("agent", "--owner", b.owner, "--address", addr, "--listen", "127.0.0.1:0", "--workspace", ws); err != errRIARelayRunning {
		t.Fatalf("yip relay agent without --maintenance: %v", err)
	}
	unchanged("the command without --maintenance")
	if n := riaRelaysStarted(); n != 1 {
		t.Fatalf("%d relay processes were started, want the first and no other", n)
	}
}

// The good path: the relay is paused, the agent listens on the port the relay
// had, a line is added, and the relay comes back as another process with the
// old line and the new one.
func TestRIAMaintenanceAddsALine(t *testing.T) {
	useHelperRelay(t)
	ws := riaShortDir(t)
	b := newRIABoard(t)
	ctx := context.Background()
	host, lines, addr, pid := riaRunningRelay(t, ws, b, 1)
	tlsKey, err := os.ReadFile(filepath.Join(riaRelayDir(ws), "tls", "server.key"))
	if err != nil {
		t.Fatal(err)
	}

	yes := &riaConsole{answer: true}
	r := startRIA(t, ws, b.owner, riaMaintenance(yes, func(o *riaOpts) { o.Listen = addr }))
	if r.addr != addr {
		t.Fatalf("the agent listens at %s, and the relay had %s", r.addr, addr)
	}
	if got := yes.prompts(); len(got) != 1 {
		t.Fatalf("the console was asked %q", got)
	}
	riaSays(t, "the agent", r.out.String(), "The relay has stopped.")
	if riaProcessAlive(pid) || riaRelayRunning(ws) {
		t.Fatal("the agent listens while the relay it paused still runs")
	}
	if !riaExists(riaPausedPath(ws)) {
		t.Fatal("a paused relay has no mark that it is owed a start")
	}
	c := r.dial(b)
	st := riaMustState(t, c)
	if st.Stage != riaStageIdentity || !st.RelayPaused || st.RelayRunning || st.Relay == nil || *st.Relay != host || !riaSameLines(st.Installed, lines...) || len(st.Staged) != 0 || len(st.Confirmed) != 0 {
		t.Fatalf("the state of an agent in maintenance: %+v", st)
	}
	// The relay's identity is the one it had.
	if again, err := c.Identity(ctx, host.URL, false); err != nil || again != host {
		t.Fatalf("Identity in maintenance: %+v, %v", again, err)
	}
	added, _ := riaStage(t, c, host, 3)
	all := append(append([]riaLine(nil), lines...), added...)
	h, err := c.Finish(ctx, host, added)
	if err != nil || !h.Done || h.Relay != host || !riaSameLines(h.Confirmed, added...) || !riaSameLines(h.Lines, all...) {
		t.Fatalf("Finish in maintenance: %+v, %v", h, err)
	}
	riaAwait(t, h)
	if err := r.wait(30 * time.Second); err != nil {
		t.Fatalf("the agent after the hand-over: %v", err)
	}
	riaSays(t, "the agent", r.out.String(), fmt.Sprintf("The relay is running at %s with 2 line(s). This agent has finished.", host.URL))
	if strings.Contains(r.out.String(), "running again") {
		t.Fatalf("a relay that was handed over was also started again:\n%s", r.out.String())
	}
	riaNewRelay(t, "after maintenance", ws, host, pid, all...)
	if n := riaRelaysStarted(); n != 2 {
		t.Fatalf("%d relay processes were started, want 2", n)
	}
	res := riaReadResult(t, ws)
	if res.Stage != riaStageHandedOver || res.Relay != host || !riaSameLines(res.Confirmed, added...) || !riaSameLines(res.Lines, all...) {
		t.Fatalf("the run's record: %+v", res)
	}
	if got := riaNames(t, riaStagedDir(ws)); len(got) != 0 || riaExists(riaMarkerPath(ws)) {
		t.Fatalf("a finished maintenance left %v staged, record %v", got, riaExists(riaMarkerPath(ws)))
	}
	if now, _ := os.ReadFile(filepath.Join(riaRelayDir(ws), "tls", "server.key")); !bytes.Equal(now, tlsKey) {
		t.Fatal("maintenance changed the relay's TLS key")
	}
}

// Every way out of maintenance that is not a hand-over starts the relay again
// as it was.
func TestRIAMaintenanceBringsTheRelayBack(t *testing.T) {
	useHelperRelay(t)
	b := newRIABoard(t)
	ctx := context.Background()
	again := func(host wizardHost, n int) string {
		return fmt.Sprintf("The relay is running again at %s with %d line(s).", host.URL, n)
	}

	t.Run("abort", func(t *testing.T) {
		ws := riaShortDir(t)
		host, lines, addr, pid := riaRunningRelay(t, ws, b, 1)
		before := riaRelaysStarted()
		r := startRIA(t, ws, b.owner, riaMaintenance(&riaConsole{answer: true}, func(o *riaOpts) { o.Listen = addr }))
		c := r.dial(b)
		riaStage(t, c, host, 3)
		if err := c.Abort(ctx); err != nil {
			t.Fatalf("Abort: %v", err)
		}
		if err := r.wait(30 * time.Second); err != nil {
			t.Fatalf("the aborted agent: %v", err)
		}
		riaSays(t, "the agent", r.out.String(), "Aborted by the administrator.", again(host, 1))
		riaNewRelay(t, "after abort", ws, host, pid, lines...)
		if got := riaNames(t, riaStagedDir(ws)); len(got) != 0 || riaRelaysStarted() != before+1 {
			t.Fatalf("after abort: %v staged, %d relay(s) started", got, riaRelaysStarted()-before)
		}
	})

	t.Run("idle", func(t *testing.T) {
		ws := riaShortDir(t)
		host, lines, addr, pid := riaRunningRelay(t, ws, b, 1)
		before := riaRelaysStarted()
		idle := 2 * time.Second
		// The person takes longer to answer than the agent may be idle. The
		// idle time counts from when the agent listens.
		slow := &riaConsole{answer: true, before: func() { time.Sleep(idle + idle/4) }}
		r := startRIA(t, ws, b.owner, riaMaintenance(slow, func(o *riaOpts) { o.Listen, o.Times.Idle = addr, idle }))
		time.Sleep(idle / 4)
		c := r.dial(b)
		riaStage(t, c, host, 3)
		if err := r.wait(30 * time.Second); err != nil {
			t.Fatalf("the idle agent: %v", err)
		}
		riaSays(t, "the agent", r.out.String(), "Staged lines were discarded", again(host, 1))
		riaNewRelay(t, "after the idle exit", ws, host, pid, lines...)
		if got := riaNames(t, riaStagedDir(ws)); len(got) != 0 || riaRelaysStarted() != before+1 {
			t.Fatalf("after the idle exit: %v staged, %d relay(s) started", got, riaRelaysStarted()-before)
		}
	})

	t.Run("a signal", func(t *testing.T) {
		ws := riaShortDir(t)
		host, lines, addr, pid := riaRunningRelay(t, ws, b, 1)
		before := riaRelaysStarted()
		r := startRIA(t, ws, b.owner, riaMaintenance(&riaConsole{answer: true}, func(o *riaOpts) { o.Listen = addr }))
		staged, _ := riaStage(t, r.dial(b), host, 3)
		if err := r.stop(); err != nil {
			t.Fatalf("the stopped agent: %v", err)
		}
		riaSays(t, "the agent", r.out.String(), "Stopped. Nothing that was staged has been removed", again(host, 1))
		pid = riaNewRelay(t, "after a signal", ws, host, pid, lines...)
		if got := riaNames(t, riaStagedDir(ws)); len(got) != 1 || riaRelaysStarted() != before+1 {
			t.Fatalf("after a signal: %v staged, %d relay(s) started", got, riaRelaysStarted()-before)
		}
		// The next maintenance goes on where this one stopped.
		r = startRIA(t, ws, b.owner, riaMaintenance(&riaConsole{answer: true}, func(o *riaOpts) { o.Listen = addr }))
		c := r.dial(b)
		if st := riaMustState(t, c); st.Stage != riaStageStaged || !st.RelayPaused || !riaSameLines(st.Staged, staged...) || !riaSameLines(st.Installed, lines...) {
			t.Fatalf("the state of the next maintenance: %+v", st)
		}
		h, err := c.Finish(ctx, host, staged)
		if err != nil || !h.Done {
			t.Fatalf("Finish: %+v, %v", h, err)
		}
		if err := r.wait(30 * time.Second); err != nil {
			t.Fatalf("the agent after the hand-over: %v", err)
		}
		riaNewRelay(t, "after the second maintenance", ws, host, pid, lines[0], staged[0])
	})

	// A relay folder that never had an agent: the relay runs, and there is no
	// agent folder. The agent is made for whoever starts it there, after the
	// answer and not before.
	t.Run("a folder without an agent", func(t *testing.T) {
		ws := riaShortDir(t)
		host, lines, addr, pid := riaRunningRelay(t, ws, b, 1)
		if err := os.RemoveAll(riaAgentDir(ws)); err != nil {
			t.Fatal(err)
		}
		newcomer := newRIABoard(t)
		if _, err := tryStartRIA(t, ws, newcomer.owner, riaMaintenance(&riaConsole{}, nil)); err == nil || riaExists(riaAgentDir(ws)) {
			t.Fatalf("maintenance answered no in a folder without an agent: %v, agent folder %v", err, riaExists(riaAgentDir(ws)))
		}
		riaSameRelay(t, "maintenance answered no", ws, host, pid, lines...)
		r := startRIA(t, ws, newcomer.owner, riaMaintenance(&riaConsole{answer: true}, func(o *riaOpts) { o.Listen = addr }))
		if fi, err := os.Stat(riaAgentDir(ws)); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("the agent's folder: %v, %v", fi, err)
		}
		c := r.dial(newcomer)
		if st := riaMustState(t, c); !st.RelayPaused || st.Relay == nil || *st.Relay != host || !riaSameLines(st.Installed, lines...) {
			t.Fatalf("the state of the first agent in a relay folder: %+v", st)
		}
		if err := c.Abort(ctx); err != nil {
			t.Fatalf("Abort: %v", err)
		}
		if err := r.wait(30 * time.Second); err != nil {
			t.Fatalf("the aborted agent: %v", err)
		}
		riaNewRelay(t, "after abort", ws, host, pid, lines...)
	})

	// The start fails after the pause, at the first thing the agent writes.
	t.Run("a listen address that cannot be written down", func(t *testing.T) {
		ws := riaShortDir(t)
		host, lines, addr, pid := riaRunningRelay(t, ws, b, 1)
		before := riaRelaysStarted()
		save := riaSave
		riaSave = func(path string, raw []byte) error {
			if path == riaListenPath(ws) {
				return errors.New("no space left")
			}
			return save(path, raw)
		}
		defer func() { riaSave = save }()
		r, err := tryStartRIA(t, ws, b.owner, riaMaintenance(&riaConsole{answer: true}, func(o *riaOpts) { o.Listen, o.RelayListen = addr, addr }))
		if err == nil || !strings.Contains(err.Error(), "where the relay listens could not be written down: no space left") {
			t.Fatalf("an agent that cannot write down where the relay listens: %v", err)
		}
		riaSays(t, "the agent", r.out.String(), "The relay has stopped.", again(host, 1))
		riaNewRelay(t, "after a failed start", ws, host, pid, lines...)
		if riaExists(riaListenPath(ws)) || riaRelaysStarted() != before+1 {
			t.Fatalf("listen address on record %v, %d relay(s) started", riaExists(riaListenPath(ws)), riaRelaysStarted()-before)
		}
	})

	t.Run("a port that is taken", func(t *testing.T) {
		ws := riaShortDir(t)
		host, lines, _, pid := riaRunningRelay(t, ws, b, 1)
		before := riaRelaysStarted()
		taken, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer taken.Close()
		r, err := tryStartRIA(t, ws, b.owner, riaMaintenance(&riaConsole{answer: true}, func(o *riaOpts) { o.Listen = taken.Addr().String() }))
		if err == nil || !strings.Contains(err.Error(), "address already in use") {
			t.Fatalf("an agent on a port that is taken: %v", err)
		}
		riaSays(t, "the agent", r.out.String(), "The relay has stopped.", again(host, 1))
		riaNewRelay(t, "after a failed start", ws, host, pid, lines...)
		if riaRelaysStarted() != before+1 {
			t.Fatalf("%d relay(s) started", riaRelaysStarted()-before)
		}
	})
}

// Maintenance that stops while it installs. The relay comes back with what is
// installed by then, which is not the whole run, and the run is not reported
// as finished by anyone: not by the agent, not by `yip relay start` beside the
// relay. The next maintenance completes it.
func TestRIAMaintenanceInterruptedWhileInstalling(t *testing.T) {
	healed := riaFailLine(t, riaLine2)
	useHelperRelay(t)
	ws := riaShortDir(t)
	b := newRIABoard(t)
	ctx := context.Background()
	host, lines, addr, pid := riaRunningRelay(t, ws, b, 1)

	idle := 2 * time.Second
	r := startRIA(t, ws, b.owner, riaMaintenance(&riaConsole{answer: true}, func(o *riaOpts) { o.Listen, o.Times.Idle = addr, idle }))
	c := r.dial(b)
	added, _ := riaStage(t, c, host, 2, 3)
	h, err := c.Finish(ctx, host, added)
	if err != nil || h.Done || len(h.Failed) != 1 || h.Failed[0].LineID != riaLine2 || !riaSameLines(h.Lines, lines[0], added[1]) {
		t.Fatalf("Finish with a line that fails: %+v, %v", h, err)
	}
	if st := riaMustState(t, c); st.Stage != riaStageCommitting || !st.RelayPaused || st.RelayRunning {
		t.Fatalf("the state after a finish that is not through: %+v", st)
	}
	if err := r.wait(30 * time.Second); err != nil {
		t.Fatalf("the idle agent: %v", err)
	}
	riaSays(t, "the agent", r.out.String(),
		"with lines still to install. They stay where they are; to install them, run this agent again with --maintenance.",
		fmt.Sprintf("The relay is running again at %s with 2 line(s).", host.URL))
	if strings.Contains(r.out.String(), "This agent has finished") {
		t.Fatalf("an interrupted maintenance said it had finished:\n%s", r.out.String())
	}
	pid = riaNewRelay(t, "after the interrupted maintenance", ws, host, pid, lines[0], added[1])
	// The run is where it was: recorded, not finished.
	if !riaExists(riaMarkerPath(ws)) || len(riaNames(t, riaStagedDir(ws))) != 2 {
		t.Fatalf("the interrupted run: record %v, staged %v", riaExists(riaMarkerPath(ws)), riaNames(t, riaStagedDir(ws)))
	}
	if res := riaReadResult(t, ws); !riaSameLines(res.Confirmed, lines...) {
		t.Fatalf("the interrupted run was recorded as finished: %+v", res)
	}
	var out bytes.Buffer
	err = riaStartWorkspace(ws, 20*time.Second, &out)
	if err == nil || !strings.Contains(err.Error(), "the run that was confirmed is not complete: the relay does not report line "+riaLine2) || !strings.Contains(err.Error(), "run the agent with --maintenance") {
		t.Fatalf("relay start beside the relay that came back: %v\n%s", err, out.String())
	}
	if !riaExists(riaMarkerPath(ws)) {
		t.Fatal("relay start removed the record of a run that is not complete")
	}
	riaSameRelay(t, "relay start beside the relay that came back", ws, host, pid, lines[0], added[1])

	// The next maintenance finds the run and completes it.
	healed.Store(true)
	r = startRIA(t, ws, b.owner, riaMaintenance(&riaConsole{answer: true}, func(o *riaOpts) { o.Listen = addr }))
	c = r.dial(b)
	if st := riaMustState(t, c); st.Stage != riaStageCommitting || !st.RelayPaused || !riaSameLines(st.Confirmed, added...) || !riaSameLines(st.Installed, lines[0], added[1]) || !riaSameLines(st.Staged, added...) {
		t.Fatalf("the state of the next maintenance: %+v", st)
	}
	if err := c.Abort(ctx); err == nil {
		t.Fatal("a confirmed run was aborted")
	}
	h, err = c.Finish(ctx, host, added)
	if err != nil || !h.Done || !riaSameLines(h.Lines, lines[0], added[0], added[1]) {
		t.Fatalf("Finish in the next maintenance: %+v, %v", h, err)
	}
	if err := r.wait(30 * time.Second); err != nil {
		t.Fatalf("the agent after the hand-over: %v", err)
	}
	riaNewRelay(t, "after the next maintenance", ws, host, pid, lines[0], added[0], added[1])
	res := riaReadResult(t, ws)
	if res.Stage != riaStageHandedOver || !riaSameLines(res.Confirmed, added...) || !riaSameLines(res.Lines, lines[0], added[0], added[1]) {
		t.Fatalf("the run's record: %+v", res)
	}
	if got := riaNames(t, riaStagedDir(ws)); len(got) != 0 || riaExists(riaMarkerPath(ws)) {
		t.Fatalf("the completed run left %v staged, record %v", got, riaExists(riaMarkerPath(ws)))
	}
}

// riaRelayThatFails makes the relay command one that ends at once, counted.
// Call it while no agent runs.
func riaRelayThatFails() *atomic.Int32 {
	n := new(atomic.Int32)
	riaRelayCommand = func([]string) (*exec.Cmd, error) {
		n.Add(1)
		return exec.Command("/bin/sh", "-c", "echo the relay could not start; exit 3"), nil
	}
	return n
}

// A paused relay that does not come up again. The agent says so, the mark that
// a relay is owed a start stays, and whatever runs next in the folder starts
// it: an agent when it ends, or `yip relay start`.
func TestRIAPausedRelayThatDoesNotComeBack(t *testing.T) {
	useHelperRelay(t)
	helper := riaRelayCommand
	b := newRIABoard(t)
	ctx := context.Background()

	// pausedAndDown leaves a folder whose relay was paused and could not be
	// started again when maintenance was aborted.
	pausedAndDown := func(t *testing.T) (ws string, host wizardHost, lines []riaLine, addr string, pid int) {
		t.Helper()
		riaRelayCommand = helper
		ws = riaShortDir(t)
		host, lines, addr, pid = riaRunningRelay(t, ws, b, 1)
		tries := riaRelayThatFails()
		r := startRIA(t, ws, b.owner, riaMaintenance(&riaConsole{answer: true}, func(o *riaOpts) { o.Listen = addr }))
		if err := r.dial(b).Abort(ctx); err != nil {
			t.Fatalf("Abort: %v", err)
		}
		err := r.wait(30 * time.Second)
		if err == nil || !strings.Contains(err.Error(), "the relay was paused for maintenance and did not come up again: the relay stopped while starting (exit status 3)") ||
			!strings.Contains(err.Error(), "See "+riaRelayLogPath(ws)+", then run: yip relay start --workspace "+shellQuote(ws)) {
			t.Fatalf("the agent whose relay did not come back: %v", err)
		}
		if tries.Load() != 1 || riaRelayRunning(ws) || riaProcessAlive(pid) || !riaExists(riaPausedPath(ws)) {
			t.Fatalf("a relay that did not come back: %d start(s), running %v, mark %v", tries.Load(), riaRelayRunning(ws), riaExists(riaPausedPath(ws)))
		}
		if strings.Contains(r.out.String(), "running again") {
			t.Fatalf("the agent said the relay runs again:\n%s", r.out.String())
		}
		riaRelayCommand = helper
		return ws, host, lines, addr, pid
	}

	t.Run("the next agent starts it when it ends", func(t *testing.T) {
		ws, host, lines, addr, pid := pausedAndDown(t)
		// No --maintenance and no console: nothing is running to be paused.
		r := startRIA(t, ws, b.owner, func(o *riaOpts) { o.Listen = addr })
		riaSays(t, "the agent", r.out.String(), "This folder's relay was paused for maintenance and is not running. It is started again when this agent finishes or is cancelled.")
		if st := riaMustState(t, r.dial(b)); !st.RelayPaused || st.RelayRunning || !riaSameLines(st.Installed, lines...) {
			t.Fatalf("the state of an agent beside a paused relay: %+v", st)
		}
		if err := r.stop(); err != nil {
			t.Fatalf("the stopped agent: %v", err)
		}
		riaSays(t, "the agent", r.out.String(), fmt.Sprintf("The relay is running again at %s with 1 line(s).", host.URL))
		riaNewRelay(t, "after the next agent", ws, host, pid, lines...)
	})

	t.Run("relay start starts it", func(t *testing.T) {
		ws, host, lines, _, pid := pausedAndDown(t)
		var out bytes.Buffer
		if err := riaStartWorkspace(ws, 20*time.Second, &out); err != nil {
			t.Fatalf("relay start: %v\n%s", err, out.String())
		}
		riaSays(t, "relay start", out.String(), fmt.Sprintf("The relay is running at %s with 1 line(s).", host.URL))
		pid = riaNewRelay(t, "after relay start", ws, host, pid, lines...)
		// A mark beside a running relay means nothing, and relay start removes
		// it: a relay that runs is owed no start.
		if err := os.WriteFile(riaPausedPath(ws), []byte("paused\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		if err := riaStartWorkspace(ws, 20*time.Second, &out); err != nil || !strings.Contains(out.String(), "The relay is already running at "+host.URL) {
			t.Fatalf("relay start beside the running relay: %v\n%s", err, out.String())
		}
		riaSameRelay(t, "relay start beside the running relay", ws, host, pid, lines...)
	})

	// The run is complete and the relay does not come up at the hand-over. It
	// is not started a second time by the agent; the mark and the record stay,
	// and relay start completes both.
	t.Run("at the hand-over", func(t *testing.T) {
		riaRelayCommand = helper
		ws := riaShortDir(t)
		host, lines, addr, pid := riaRunningRelay(t, ws, b, 1)
		tries := riaRelayThatFails()
		r := startRIA(t, ws, b.owner, riaMaintenance(&riaConsole{answer: true}, func(o *riaOpts) { o.Listen = addr }))
		c := r.dial(b)
		added, _ := riaStage(t, c, host, 3)
		if h, err := c.Finish(ctx, host, added); err != nil || !h.Done {
			t.Fatalf("Finish: %+v, %v", h, err)
		}
		err := r.wait(30 * time.Second)
		if err == nil || !strings.Contains(err.Error(), "the lines are installed, but the relay did not come up") || strings.Contains(err.Error(), "did not come up again") {
			t.Fatalf("the agent whose relay did not start: %v", err)
		}
		if tries.Load() != 1 {
			t.Fatalf("the relay was started %d time(s) at the hand-over, want once", tries.Load())
		}
		if !riaExists(riaPausedPath(ws)) || !riaExists(riaMarkerPath(ws)) || riaRelayRunning(ws) {
			t.Fatalf("after a hand-over without a relay: mark %v, record %v, running %v", riaExists(riaPausedPath(ws)), riaExists(riaMarkerPath(ws)), riaRelayRunning(ws))
		}
		riaRelayCommand = helper
		var out bytes.Buffer
		if err := riaStartWorkspace(ws, 20*time.Second, &out); err != nil {
			t.Fatalf("relay start: %v\n%s", err, out.String())
		}
		riaNewRelay(t, "after relay start", ws, host, pid, lines[0], added[0])
		if res := riaReadResult(t, ws); res.Stage != riaStageHandedOver || !riaSameLines(res.Confirmed, added...) || !riaSameLines(res.Lines, lines[0], added[0]) || riaExists(riaMarkerPath(ws)) {
			t.Fatalf("the run's record: %+v, record of the run %v", res, riaExists(riaMarkerPath(ws)))
		}
	})
}

// A relay that was paused for a run is not kept down by that run. If the run
// cannot be completed on the host, `yip relay start` starts the relay with
// what is installed, says that the run is not complete, and keeps the run.
func TestRIARelayStartBringsAPausedRelayBackWithoutItsRun(t *testing.T) {
	healed := riaFailLine(t, riaLine2)
	useHelperRelay(t)
	helper := riaRelayCommand
	ws := riaShortDir(t)
	b := newRIABoard(t)
	host, lines, addr, pid := riaRunningRelay(t, ws, b, 1)

	riaRelayThatFails()
	r := startRIA(t, ws, b.owner, riaMaintenance(&riaConsole{answer: true}, func(o *riaOpts) { o.Listen = addr }))
	c := r.dial(b)
	added, _ := riaStage(t, c, host, 2, 3)
	if h, err := c.Finish(context.Background(), host, added); err != nil || h.Done || len(h.Failed) != 1 {
		t.Fatalf("Finish with a line that fails: %+v, %v", h, err)
	}
	if err := r.stop(); err == nil || !strings.Contains(err.Error(), "did not come up again") {
		t.Fatalf("the stopped agent: %v", err)
	}
	if !riaExists(riaPausedPath(ws)) || !riaExists(riaMarkerPath(ws)) || riaRelayRunning(ws) {
		t.Fatal("the folder is not one with a paused relay and a run that is not through")
	}
	record, _ := os.ReadFile(riaMarkerPath(ws))
	riaRelayCommand = helper

	var out bytes.Buffer
	err := riaStartWorkspace(ws, 20*time.Second, &out)
	if err == nil || !strings.Contains(err.Error(), "not every line of the confirmed run could be installed. The relay that was paused for it is running again with the lines that are installed, and the run stays as it is") {
		t.Fatalf("relay start with a paused relay and a line that fails: %v\n%s", err, out.String())
	}
	riaSays(t, "relay start", out.String(), "Line "+riaLine2+" could not be installed: the disk is full", fmt.Sprintf("The relay is running again at %s with 2 line(s).", host.URL))
	pid = riaNewRelay(t, "after relay start", ws, host, pid, lines[0], added[1])
	if now, _ := os.ReadFile(riaMarkerPath(ws)); !bytes.Equal(now, record) || len(riaNames(t, riaStagedDir(ws))) != 2 {
		t.Fatal("relay start changed the run it could not complete")
	}
	if res := riaReadResult(t, ws); !riaSameLines(res.Confirmed, lines...) {
		t.Fatalf("the run was recorded as finished: %+v", res)
	}

	// Once the line can be installed and the relay is stopped, relay start
	// completes the run.
	healed.Store(true)
	out.Reset()
	if err := riaStartWorkspace(ws, 20*time.Second, &out); err == nil || !strings.Contains(err.Error(), "the run that was confirmed is not complete") {
		t.Fatalf("relay start beside the relay: %v\n%s", err, out.String())
	}
	stopHelperRelays()
	if riaProcessAlive(pid) {
		t.Fatal("the relay did not stop")
	}
	out.Reset()
	if err := riaStartWorkspace(ws, 20*time.Second, &out); err != nil {
		t.Fatalf("relay start once the line can be installed: %v\n%s", err, out.String())
	}
	riaRelayServes(t, ws, host, lines[0], added[0], added[1])
	if res := riaReadResult(t, ws); res.Stage != riaStageHandedOver || !riaSameLines(res.Confirmed, added...) || !riaSameLines(res.Lines, lines[0], added[0], added[1]) || riaExists(riaMarkerPath(ws)) {
		t.Fatalf("the run's record: %+v", res)
	}
}

// riaStandIn starts a stand-in relay process on the folder's local admin
// socket (riaStandInRelay) and waits until it answers. stop ends it.
func riaStandIn(ws, how string, env ...string) (cmd *exec.Cmd, stop func(), err error) {
	cmd = exec.Command(os.Args[0], "-test.run=^TestRIAHelperRelay$")
	cmd.Env = append(os.Environ(), "YIP_RIA_HELPER=1", "YIP_RIA_STANDIN="+how, "YIP_RIA_STANDIN_SOCK="+ldrrelay.DefaultAdminSocketPath(riaRelayDir(ws)))
	cmd.Env = append(cmd.Env, env...)
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	ended := make(chan struct{})
	go func() { _ = cmd.Wait(); close(ended) }()
	stop = func() {
		_ = cmd.Process.Kill()
		<-ended
	}
	for deadline := time.Now().Add(10 * time.Second); !riaRelayRunning(ws); {
		if time.Now().After(deadline) {
			stop()
			return nil, nil, errors.New("the stand-in relay did not answer on the folder's socket")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return cmd, stop, nil
}

func riaStandInProcess(t *testing.T, ws, how string, env ...string) *exec.Cmd {
	t.Helper()
	cmd, stop, err := riaStandIn(ws, how, env...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	return cmd
}

// The agent asks a relay to stop and never forces it. One that does not stop
// in time is left running, and one that cannot be told apart from this process
// or whose address is not on record is not asked at all.
func TestRIAMaintenanceNeverForcesARelayToStop(t *testing.T) {
	b := newRIABoard(t)

	t.Run("a relay that does not stop", func(t *testing.T) {
		ws := riaShortDir(t)
		r, _, host := riaAgentWithIdentity(t, ws, b, nil)
		r.stop()
		stand := riaStandInProcess(t, ws, "stubborn")
		pid := stand.Process.Pid
		yes := &riaConsole{answer: true}
		r, err := tryStartRIA(t, ws, b.owner, riaMaintenance(yes, func(o *riaOpts) { o.Times.RelayDown = 700 * time.Millisecond }))
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the relay (process %d) did not stop within 700ms. Nothing else was changed. If it stops later, start it again with: yip relay start --workspace %s", pid, shellQuote(ws))) {
			t.Fatalf("maintenance beside a relay that does not stop: %v", err)
		}
		riaSays(t, "the agent", r.out.String(), fmt.Sprintf("A relay is running from this folder at %s (process %d), with 0 line(s):", host.URL, pid))
		if strings.Contains(r.out.String(), "The relay has stopped") || strings.Contains(r.out.String(), "Paste this line") {
			t.Fatalf("the agent went on beside a relay that did not stop:\n%s", r.out.String())
		}
		if len(yes.prompts()) != 1 || !riaProcessAlive(pid) || !riaRelayRunning(ws) {
			t.Fatalf("asked %d time(s), relay alive %v, answering %v", len(yes.prompts()), riaProcessAlive(pid), riaRelayRunning(ws))
		}
		// It was asked to stop, so the folder says a start may be owed.
		if !riaExists(riaPausedPath(ws)) {
			t.Fatal("a relay that was asked to stop has no mark")
		}
	})

	// The relay stops answering and its process stays, as one that is slow to
	// let go of its port and its store. The agent does not go on beside it.
	t.Run("a relay that stops answering and does not end", func(t *testing.T) {
		ws := riaShortDir(t)
		r, _, _ := riaAgentWithIdentity(t, ws, b, nil)
		r.stop()
		pid := riaStandInProcess(t, ws, "lingers").Process.Pid
		r, err := tryStartRIA(t, ws, b.owner, riaMaintenance(&riaConsole{answer: true}, func(o *riaOpts) { o.Times.RelayDown = 700 * time.Millisecond }))
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the relay (process %d) did not stop within 700ms", pid)) {
			t.Fatalf("maintenance beside a relay whose process stays: %v", err)
		}
		if riaRelayRunning(ws) || !riaProcessAlive(pid) {
			t.Fatalf("the stand-in: answering %v, alive %v; it should have stopped answering and stayed", riaRelayRunning(ws), riaProcessAlive(pid))
		}
		if strings.Contains(r.out.String(), "The relay has stopped") || !riaExists(riaPausedPath(ws)) {
			t.Fatalf("the agent went on beside a process that had not ended, or left no mark:\n%s", r.out.String())
		}
	})

	// The relay ends as asked and another one answers from the folder at once,
	// as under a service manager that starts it again. The agent needs the
	// relay to stay stopped, so it does not go on, and it says what happened
	// instead of waiting for a relay that has in fact stopped.
	t.Run("a relay that something starts again", func(t *testing.T) {
		ws := riaShortDir(t)
		r, _, _ := riaAgentWithIdentity(t, ws, b, nil)
		r.stop()
		pid := riaStandInProcess(t, ws, "restarted").Process.Pid
		t.Cleanup(func() {
			if next, err := riaRelayPID(ws); err == nil && next != pid {
				_ = syscall.Kill(next, syscall.SIGKILL)
			}
		})
		yes := &riaConsole{answer: true}
		r, err := tryStartRIA(t, ws, b.owner, riaMaintenance(yes, func(o *riaOpts) { o.Times.RelayDown = 5 * time.Second }))
		next, perr := riaRelayPID(ws)
		if perr != nil || next == pid {
			t.Fatalf("the stand-in was not started again: process %d, %v (the agent: %v)", next, perr, err)
		}
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the relay (process %d) stopped, and another process (%d) answers from this folder in its place: something on this host starts the relay again by itself. This agent needs the relay to stay stopped until it starts it again itself, so it does not go on. Nothing else was changed", pid, next)) {
			t.Fatalf("maintenance beside a relay that is started again: %v", err)
		}
		if strings.Contains(r.out.String(), "The relay has stopped") || strings.Contains(r.out.String(), "Paste this line") || strings.Contains(r.out.String(), "running again") {
			t.Fatalf("the agent went on beside a relay that was started again:\n%s", r.out.String())
		}
		if len(yes.prompts()) != 1 || riaProcessAlive(pid) || !riaRelayRunning(ws) {
			t.Fatalf("asked %d time(s), first relay alive %v, a relay answering %v", len(yes.prompts()), riaProcessAlive(pid), riaRelayRunning(ws))
		}
		// A relay runs from the folder, so none is owed a start.
		if riaExists(riaPausedPath(ws)) {
			t.Fatal("the mark of a paused relay stayed beside a relay that runs")
		}
	})

	// The relay ends as asked, and what answers from the folder in its place
	// does not name itself as a relay of this build does. That is not a relay
	// seen to run from the folder, so the agent does not say that one was
	// started again, and the mark stays.
	t.Run("a relay that stops, with something else answering in its place", func(t *testing.T) {
		ws := riaShortDir(t)
		r, _, _ := riaAgentWithIdentity(t, ws, b, nil)
		r.stop()
		pid := riaStandInProcess(t, ws, "restarted", "YIP_RIA_STANDIN_NEXT=old").Process.Pid
		t.Cleanup(func() {
			if next, err := riaRelayPID(ws); err == nil && next != pid {
				_ = syscall.Kill(next, syscall.SIGKILL)
			}
		})
		yes := &riaConsole{answer: true}
		r, err := tryStartRIA(t, ws, b.owner, riaMaintenance(yes, func(o *riaOpts) { o.Times.RelayDown = 1500 * time.Millisecond }))
		want := fmt.Sprintf("the relay (process %d) stopped, and what listens on this folder's relay socket now does not answer as a relay of this build. Nothing else was changed. If it stops later, start it again with: yip relay start --workspace %s", pid, shellQuote(ws))
		if err == nil || !strings.Contains(err.Error(), want) || errors.Is(err, errRIARelayStartedAgain) || errors.Is(err, errRIARelayKept) {
			t.Fatalf("maintenance beside a relay that is replaced by something else: %v\nwant: %s", err, want)
		}
		if riaProcessAlive(pid) || !riaRelayRunning(ws) {
			t.Fatalf("the stand-in alive %v, something answering %v", riaProcessAlive(pid), riaRelayRunning(ws))
		}
		if strings.Contains(r.out.String(), "The relay has stopped") || strings.Contains(r.out.String(), "Paste this line") {
			t.Fatalf("the agent went on:\n%s", r.out.String())
		}
		if !riaExists(riaPausedPath(ws)) {
			t.Fatal("the mark is gone, and no relay was seen to run from the folder")
		}
	})

	t.Run("a socket that names this process", func(t *testing.T) {
		ws := riaShortDir(t)
		r, _, _ := riaAgentWithIdentity(t, ws, b, nil)
		r.stop()
		riaFakeRelay(t, ws)
		yes := &riaConsole{answer: true}
		_, err := tryStartRIA(t, ws, b.owner, riaMaintenance(yes, nil))
		if err == nil || !strings.Contains(err.Error(), "the running relay's process could not be identified, so it is left running") || !strings.Contains(err.Error(), fmt.Sprintf("names process %d, which cannot be a relay", os.Getpid())) {
			t.Fatalf("maintenance beside a socket of this process: %v", err)
		}
		if len(yes.prompts()) != 0 || riaExists(riaPausedPath(ws)) || !riaRelayRunning(ws) {
			t.Fatalf("asked %d time(s), mark %v, answering %v", len(yes.prompts()), riaExists(riaPausedPath(ws)), riaRelayRunning(ws))
		}
	})

	t.Run("a relay whose address is not on record", func(t *testing.T) {
		ws := riaShortDir(t)
		if err := os.WriteFile(filepath.Join(ws, "role"), []byte("host"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(riaRelayDir(ws), 0o700); err != nil {
			t.Fatal(err)
		}
		riaFakeRelay(t, ws)
		yes := &riaConsole{answer: true}
		_, err := tryStartRIA(t, ws, b.owner, riaMaintenance(yes, nil))
		if err == nil || !strings.Contains(err.Error(), "the folder has no record of its address") || !strings.Contains(err.Error(), "The relay is left running") {
			t.Fatalf("maintenance beside a relay without a record: %v", err)
		}
		if len(yes.prompts()) != 0 || riaExists(riaPausedPath(ws)) || riaExists(riaAgentDir(ws)) {
			t.Fatalf("asked %d time(s), mark %v, agent folder %v", len(yes.prompts()), riaExists(riaPausedPath(ws)), riaExists(riaAgentDir(ws)))
		}
	})

	// With --maintenance and no relay there is nothing to pause, and nobody is
	// asked.
	t.Run("no relay", func(t *testing.T) {
		ws := riaShortDir(t)
		yes := &riaConsole{answer: true}
		r := startRIA(t, ws, b.owner, riaMaintenance(yes, nil))
		riaSays(t, "the agent", r.out.String(), "No relay is running from this folder, so there is nothing to pause.")
		if st := riaMustState(t, r.dial(b)); st.RelayPaused || len(yes.prompts()) != 0 || riaExists(riaPausedPath(ws)) {
			t.Fatalf("maintenance without a relay: paused %v, asked %d time(s)", st.RelayPaused, len(yes.prompts()))
		}
		if err := r.stop(); err != nil || strings.Contains(r.out.String(), "running again") {
			t.Fatalf("the stopped agent: %v\n%s", err, r.out.String())
		}
	})
}

// The person takes a while to answer, and the relay that was shown is gone by
// then. Nothing is asked to stop, because the process that was shown is no
// longer the folder's relay.
func TestRIAMaintenanceStopsOnlyTheRelayItShowed(t *testing.T) {
	useHelperRelay(t)
	ws := riaShortDir(t)
	b := newRIABoard(t)
	_, _, _, pid := riaRunningRelay(t, ws, b, 1)
	meanwhile := &riaConsole{answer: true, before: func() {
		stopHelperRelays()
		for i := 0; i < 200 && (riaProcessAlive(pid) || riaRelayRunning(ws)); i++ {
			time.Sleep(20 * time.Millisecond)
		}
	}}
	r, err := tryStartRIA(t, ws, b.owner, riaMaintenance(meanwhile, nil))
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("process %d is no longer the relay that runs from this folder, so nothing was paused and nothing was changed", pid)) {
		t.Fatalf("maintenance whose relay went away while the person decided: %v", err)
	}
	if riaExists(riaPausedPath(ws)) || strings.Contains(r.out.String(), "The relay has stopped") || strings.Contains(r.out.String(), "running again") {
		t.Fatalf("the agent acted on a relay that was not the one it showed:\n%s", r.out.String())
	}
}

// The same, with another process on the folder's socket by the time the answer
// comes. It is not the one that was shown, so it is not asked to stop: neither
// when it is another relay, with an instance of its own, nor when it reports
// the instance of the relay that was shown.
func TestRIAMaintenanceDoesNotStopAnotherProcess(t *testing.T) {
	for name, sameInstance := range map[string]bool{
		"another relay": false,
		"a process that reports the instance of the relay that was shown": true,
	} {
		t.Run(name, func(t *testing.T) {
			useHelperRelay(t)
			ws := riaShortDir(t)
			b := newRIABoard(t)
			_, _, _, pid := riaRunningRelay(t, ws, b, 1)
			var env []string
			if sameInstance {
				seen, _, err := riaRelayLook(ws)
				if err != nil || seen.Peer != pid {
					t.Fatalf("the relay before maintenance: %+v, %v", seen, err)
				}
				env = append(env, "YIP_RIA_STANDIN_INSTANCE="+seen.Status.Instance)
			}
			var other *exec.Cmd
			var failed error
			meanwhile := &riaConsole{answer: true, before: func() {
				stopHelperRelays()
				for i := 0; i < 200 && (riaProcessAlive(pid) || riaRelayRunning(ws)); i++ {
					time.Sleep(20 * time.Millisecond)
				}
				var stop func()
				if other, stop, failed = riaStandIn(ws, "polite", env...); failed == nil {
					t.Cleanup(stop)
				}
			}}
			r, err := tryStartRIA(t, ws, b.owner, riaMaintenance(meanwhile, nil))
			if failed != nil {
				t.Fatal(failed)
			}
			if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("process %d is no longer the relay that runs from this folder, so nothing was paused and nothing was changed", pid)) {
				t.Fatalf("maintenance beside another process than the one shown: %v", err)
			}
			time.Sleep(300 * time.Millisecond)
			if !riaProcessAlive(other.Process.Pid) || !riaRelayRunning(ws) {
				t.Fatal("a process that was not shown was asked to stop")
			}
			if riaExists(riaPausedPath(ws)) || strings.Contains(r.out.String(), "The relay has stopped") {
				t.Fatalf("the agent acted on a process it had not shown:\n%s", r.out.String())
			}
		})
	}
}

// The identity file is exchanged while the person decides. The owner is
// compared again once the agent has the folder to itself: it does not serve
// for an administrator other than the one on its command line, and the relay
// it paused comes back.
func TestRIAMaintenanceComparesTheOwnerAgainAfterTheAnswer(t *testing.T) {
	useHelperRelay(t)
	ws := riaShortDir(t)
	b, other := newRIABoard(t), newRIABoard(t)
	host, lines, _, pid := riaRunningRelay(t, ws, b, 1)
	otherKey, err := riaParseOwner(other.owner)
	if err != nil {
		t.Fatal(err)
	}
	var failed error
	meanwhile := &riaConsole{answer: true, before: func() {
		failed = riaWriteIdentity(riaAgentDir(ws), filepath.Join(riaAgentDir(ws), "identity"), otherKey, true)
	}}
	r, err := tryStartRIA(t, ws, b.owner, riaMaintenance(meanwhile, nil))
	if failed != nil {
		t.Fatal(failed)
	}
	if err == nil || !strings.Contains(err.Error(), "this folder's agent accepts another administrator, "+other.owner) {
		t.Fatalf("maintenance whose identity file was exchanged: %v", err)
	}
	riaSays(t, "the agent", r.out.String(), "The relay has stopped.", fmt.Sprintf("The relay is running again at %s with 1 line(s).", host.URL))
	if strings.Contains(r.out.String(), "Paste this line") {
		t.Fatalf("the agent served for another administrator:\n%s", r.out.String())
	}
	riaNewRelay(t, "after the refused start", ws, host, pid, lines...)
}

// Replacing the administrator a folder's agent accepts: a local command that
// says what it does, asks, and then gives the agent a new key as well.
func TestRIAReplaceOwner(t *testing.T) {
	riaNoRelay(t)
	ws := riaShortDir(t)
	a, b := newRIABoard(t), newRIABoard(t)
	ctx := context.Background()
	r, c, host := riaAgentWithIdentity(t, ws, a, nil)
	riaStage(t, c, host, 1)
	oldLine := r.line
	idPath := filepath.Join(riaAgentDir(ws), "identity")

	// While an agent runs in the folder nothing else writes there.
	yes := &riaConsole{answer: true}
	var out bytes.Buffer
	// Under a bound: a command that waited for the folder instead of refusing
	// would otherwise hang the test.
	beside := make(chan error, 1)
	go func() {
		var out bytes.Buffer
		beside <- riaReplaceOwner(ws, b.owner, yes.confirm, &out)
	}()
	select {
	case err := <-beside:
		if err == nil || !strings.Contains(err.Error(), "another yip program is working in this folder") {
			t.Fatalf("replacing the owner beside a running agent: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("replacing the owner beside a running agent was not refused: it is still waiting")
	}
	r.stop()
	before, _ := os.ReadFile(idPath)
	hostRecord, _ := os.ReadFile(riaHostPath(ws))
	tlsKey, _ := os.ReadFile(filepath.Join(riaRelayDir(ws), "tls", "server.key"))
	same := func(what string) {
		t.Helper()
		if now, _ := os.ReadFile(idPath); !bytes.Equal(now, before) || len(riaNames(t, riaStagedDir(ws))) != 1 {
			t.Fatalf("%s changed the folder", what)
		}
	}

	// Refused without asking.
	for name, tc := range map[string]struct{ ws, owner, want string }{
		"the same administrator": {ws, a.owner, "this folder's agent already accepts that administrator"},
		"a shortened key":        {ws, "yip-admin:9f3c51d2", "64 hex digits"},
		"no folder":              {filepath.Join(ws, "missing"), b.owner, "is not a relay folder"},
		"a folder without agent": {riaShortDir(t), b.owner, "has no agent yet; start one with --owner"},
	} {
		if err := riaReplaceOwner(tc.ws, tc.owner, yes.confirm, &out); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v, want an error with %q", name, err, tc.want)
		}
		same(name)
	}
	if got := yes.prompts(); len(got) != 0 {
		t.Fatalf("the console was asked %q for commands that are refused", got)
	}
	// Not confirmed: nobody to ask, and the answer no.
	out.Reset()
	if err := riaReplaceOwner(ws, b.owner, nil, &out); err == nil || !strings.Contains(err.Error(), "the administrator was not replaced, and nothing was changed") {
		t.Fatalf("replacing the owner without a console: %v", err)
	}
	same("a replacement nobody confirmed")
	no := &riaConsole{}
	out.Reset()
	if err := riaReplaceOwner(ws, b.owner, no.confirm, &out); err == nil || !strings.Contains(err.Error(), "the administrator was not replaced, and nothing was changed") {
		t.Fatalf("replacing the owner, answered no: %v", err)
	}
	same("a replacement answered no")
	if got := no.prompts(); len(got) != 1 || got[0] != "Type yes to replace the administrator: " {
		t.Fatalf("the console was asked %q", got)
	}
	riaSays(t, "the command", out.String(),
		"This folder's agent accepts:   "+a.owner+"\n",
		"After this it accepts only:    "+b.owner+"\n",
		"The agent gets a new key, so the line it prints changes.",
		"Lines the present administrator staged and did not confirm are discarded.",
		"The relay, its identity and its lines are not touched.")

	// A run the present administrator confirmed is completed first.
	riaWriteRun(t, ws, riaManifest{V: 1, Relay: host, Lines: []riaLine{{LineID: strings.Repeat("01", 16), Digest: strings.Repeat("ab", 32)}}})
	if err := riaReplaceOwner(ws, b.owner, yes.confirm, &out); err == nil || !strings.Contains(err.Error(), "lines confirmed by the present administrator are still being installed") || !strings.Contains(err.Error(), "yip relay start --workspace "+shellQuote(ws)) {
		t.Fatalf("replacing the owner of a confirmed run: %v", err)
	}
	same("a replacement during a confirmed run")
	if len(yes.prompts()) != 0 {
		t.Fatal("the console was asked during a confirmed run")
	}
	if err := os.Remove(riaMarkerPath(ws)); err != nil {
		t.Fatal(err)
	}

	// Confirmed, through the command and the console a person types at.
	stdin := riaConsoleIn
	defer func() { riaConsoleIn = stdin }()
	riaConsoleIn = strings.NewReader("yes\n")
	if err := riaCLI("agent", "--replace-owner", b.owner, "--workspace", ws); err != nil {
		t.Fatalf("yip relay agent --replace-owner: %v", err)
	}
	after, err := os.ReadFile(idPath)
	if err != nil || bytes.Equal(after, before) {
		t.Fatalf("the identity file after the replacement: %v", err)
	}
	if fi, err := os.Lstat(idPath); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the identity file after the replacement: %v, %v", fi, err)
	}
	was, _ := riaReadIdentity(idPath)
	if got := riaOwnerPrefix + fmt.Sprintf("%x", []byte(was.owner)); got != b.owner {
		t.Fatalf("the folder's agent accepts %s, want %s", got, b.owner)
	}
	if got := riaNames(t, riaAgentDir(ws)); strings.Join(got, " ") != "identity staged" {
		t.Fatalf("the agent's folder after the replacement holds %v", got)
	}
	if got := riaNames(t, riaStagedDir(ws)); len(got) != 0 {
		t.Fatalf("what the old administrator staged was kept: %v", got)
	}
	if now, _ := os.ReadFile(riaHostPath(ws)); !bytes.Equal(now, hostRecord) {
		t.Fatal("the replacement changed the relay's identity record")
	}
	if now, _ := os.ReadFile(filepath.Join(riaRelayDir(ws), "tls", "server.key")); !bytes.Equal(now, tlsKey) {
		t.Fatal("the replacement changed the relay's TLS key")
	}

	// The old administrator is refused, at the command and at the port.
	if _, err := tryStartRIA(t, ws, a.owner, nil); err == nil || !strings.Contains(err.Error(), "this folder's agent accepts another administrator, "+b.owner) {
		t.Fatalf("a start by the old administrator: %v", err)
	}
	r = startRIA(t, ws, b.owner, nil)
	if _, oldPin, _ := strings.Cut(oldLine, "#"); strings.HasSuffix(r.line, "#"+oldPin) {
		t.Fatal("the agent kept its key when its owner was replaced")
	}
	if _, err := riaDial(ctx, r.line, a.hc); err == nil {
		t.Fatal("the old administrator's key was accepted after the replacement")
	}
	if st := riaMustState(t, r.dial(b)); st.Stage != riaStageIdentity || st.Relay == nil || *st.Relay != host {
		t.Fatalf("the state for the new administrator: %+v", st)
	}
	r.stop()
	// Answered with anything but yes at the real console, nothing happens.
	riaConsoleIn = strings.NewReader("y\n")
	if err := riaCLI("agent", "--replace-owner", a.owner, "--workspace", ws); err == nil || !strings.Contains(err.Error(), "the administrator was not replaced") {
		t.Fatalf("yip relay agent --replace-owner, answered y: %v", err)
	}
	if now, _ := os.ReadFile(idPath); !bytes.Equal(now, after) {
		t.Fatal("a replacement that was not confirmed changed the identity")
	}
}

// A relay that this agent could not start again the way it was started is not
// paused, and nobody is asked: one of a build that cannot be asked to stop
// over its socket, one that this build's launcher did not start, one that
// reports another process than the listener, and a listener that is no relay.
func TestRIAMaintenanceRefusesARelayItCannotStartAgain(t *testing.T) {
	b := newRIABoard(t)
	refused := func(t *testing.T, ws string, pid int, yes *riaConsole, r *riaRunning, err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("maintenance: %v\nwant: %s", err, want)
		}
		if len(yes.prompts()) != 0 || strings.Contains(r.out.String(), "Maintenance pauses it") {
			t.Fatalf("a person was asked about a relay that is never paused:\n%s", r.out.String())
		}
		if riaExists(riaPausedPath(ws)) {
			t.Fatal("a relay that was not paused has a mark")
		}
		if now, perr := riaRelayPID(ws); !riaProcessAlive(pid) || perr != nil || now != pid {
			t.Fatalf("the relay afterwards: process %d alive %v, the folder's listener is %d (%v)", pid, riaProcessAlive(pid), now, perr)
		}
	}
	for how, want := range map[string]string{
		"old":     "is from an older build that cannot be asked to stop through its local socket, and this agent sends no signal to a process. It was left running. This agent pauses only a relay of the current build that the current launcher started, so upgrade the relay through that launcher first: yip relay start",
		"by-hand": "was not started by `yip relay start` or by an agent. Whatever started it looks after it, and this agent could not start it again the same way, so it does not pause it. Nothing was changed",
		"liar":    "is not the relay that answers on it (which says it is process",
	} {
		t.Run("a stand-in relay: "+how, func(t *testing.T) {
			ws := riaShortDir(t)
			r, _, _ := riaAgentWithIdentity(t, ws, b, nil)
			r.stop()
			pid := riaStandInProcess(t, ws, how).Process.Pid
			yes := &riaConsole{answer: true}
			r, err := tryStartRIA(t, ws, b.owner, riaMaintenance(yes, nil))
			refused(t, ws, pid, yes, r, err, want)
			if !strings.Contains(err.Error(), fmt.Sprintf("(process %d)", pid)) && how != "liar" {
				t.Fatalf("the refusal does not name the process: %v", err)
			}
		})
	}

	// The real relay, started as a service manager or a person would start it:
	// by its own command, and not by this build's launcher.
	t.Run("a relay started by its own command", func(t *testing.T) {
		useHelperRelay(t)
		ws := riaShortDir(t)
		host, lines, addr, _ := riaRunningRelay(t, ws, b, 1)
		stopHelperRelays()
		cmd, err := riaRelayCommand(host.serveArgs(riaRelayDir(ws), addr))
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		go func() { _ = cmd.Wait() }()
		for deadline := time.Now().Add(20 * time.Second); !riaRelayRunning(ws); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the relay did not answer on the folder's socket")
			}
		}
		pid := cmd.Process.Pid
		yes := &riaConsole{answer: true}
		r, err := tryStartRIA(t, ws, b.owner, riaMaintenance(yes, nil))
		refused(t, ws, pid, yes, r, err, fmt.Sprintf("the relay that runs from this folder (process %d) was not started by `yip relay start` or by an agent", pid))
		riaRelayServes(t, ws, host, lines...)
		// Nor does it take the request to stop from anybody, as its launcher
		// keeps it.
		seen, _, err := riaRelayLook(ws)
		if err != nil || seen.Status.Launch != "" || seen.Status.PID != pid {
			t.Fatalf("the relay's status: %+v, %v", seen, err)
		}
		if _, err := riaStopRelay(ws, seen, time.Second); !errors.Is(err, errRIARelayKept) || !strings.Contains(err.Error(), "HTTP 409") {
			t.Fatalf("a request to stop sent to a relay its launcher keeps: %v", err)
		}
		riaRelayServes(t, ws, host, lines...)
	})

	// Something listens on the folder's socket and does not answer as a relay:
	// it closes every connection, it answers something that is no status, or
	// it answers an error whose text could be read as a status. The folder is
	// not treated as free, and what listens is not taken for a relay, with or
	// without --maintenance.
	for name, answer := range map[string]func(c net.Conn){
		"closes every connection": func(c net.Conn) {},
		"answers something that is no status": func(c net.Conn) {
			_, _ = http.ReadRequest(bufio.NewReader(c))
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\nConnection: close\r\n\r\nhello\n")
		},
		"answers an error with a status for a body": func(c net.Conn) {
			_, _ = http.ReadRequest(bufio.NewReader(c))
			body := fmt.Sprintf(`{"lines":[],"pid":%d,"launch":"detached","instance":%q}`, os.Getpid(), strings.Repeat("ab", 16))
			_, _ = fmt.Fprintf(c, "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		},
	} {
		t.Run("a listener that is no relay: "+name, func(t *testing.T) {
			ws := riaShortDir(t)
			r, _, _ := riaAgentWithIdentity(t, ws, b, nil)
			r.stop()
			ln, err := net.Listen("unix", ldrrelay.DefaultAdminSocketPath(riaRelayDir(ws)))
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					answer(c)
					_ = c.Close()
				}
			}()
			for with, change := range map[string]func(*riaOpts){"with": riaMaintenance(&riaConsole{answer: true}, nil), "without": nil} {
				_, err := tryStartRIA(t, ws, b.owner, change)
				if err == nil || !strings.Contains(err.Error(), "something listens on this folder's relay socket and could not be identified as the folder's relay, so it is left as it is") {
					t.Fatalf("%s --maintenance beside a listener that is no relay: %v", with, err)
				}
			}
			if riaExists(riaPausedPath(ws)) {
				t.Fatal("a mark was written")
			}
		})
	}

	// What the record of a relay's control group leads to, with records put in
	// the place of the system's. That is the same on every system; the tests
	// with a real service and a real scope run only where there is a service
	// manager. Where the agent itself lies is not asked: a relay in a service
	// is the service's, also when the agent runs in that same service.
	plant := func(t *testing.T, relay string, unreadable error) {
		t.Helper()
		was := riaControlGroups
		riaControlGroups = func(pid int) (string, error) {
			if pid == os.Getpid() {
				t.Errorf("the agent read its own control group")
			}
			return relay, unreadable
		}
		t.Cleanup(func() { riaControlGroups = was })
	}
	for name, c := range map[string]struct {
		relay      string
		unreadable error
		want       string
	}{
		"a service":                    {"0::/system.slice/yip-relay.service\n", nil, "is running in the service yip-relay.service. Yip cannot preserve that service's supervision during maintenance, so the relay was left running and nothing was changed"},
		"a group beneath a service":    {"0::/system.slice/runner.service/jobs/7\n", nil, "is running in the service runner.service. Yip cannot preserve"},
		"a slice and nothing nearer":   {"0::/user.slice/user-1000.slice\n", nil, `control group "/user.slice/user-1000.slice"). It does not pause a relay that it may not be able to start again the same way. Nothing was changed`},
		"a record that cannot be read": {"", errors.New("the record is not to be had"), "could not read which service, if any, looks after the relay that runs from this folder"},
	} {
		t.Run("a relay whose control group is "+name, func(t *testing.T) {
			ws := riaShortDir(t)
			r, _, _ := riaAgentWithIdentity(t, ws, b, nil)
			r.stop()
			pid := riaStandInProcess(t, ws, "polite").Process.Pid
			plant(t, c.relay, c.unreadable)
			yes := &riaConsole{answer: true}
			r, err := tryStartRIA(t, ws, b.owner, riaMaintenance(yes, nil))
			refused(t, ws, pid, yes, r, err, c.want)
			if !strings.Contains(err.Error(), fmt.Sprintf("(process %d", pid)) {
				t.Fatalf("the refusal does not name the process: %v", err)
			}
			if c.unreadable != nil && !strings.Contains(err.Error(), c.unreadable.Error()) {
				t.Fatalf("the refusal does not say why the record could not be read: %v", err)
			}
			if strings.Contains(err.Error(), "yip relay start") || strings.Contains(err.Error(), "systemctl") {
				t.Fatalf("the refusal gives a recipe: %v", err)
			}
		})
	}
	// And a relay it may pause: one in a login session, and one in a group
	// that no service manager made.
	for name, relay := range map[string]string{
		"a login session":         "0::/user.slice/user-1000.slice/session-3.scope\n",
		"a container's own group": "0::/docker/0123abcd\n",
	} {
		t.Run("a relay whose control group is "+name, func(t *testing.T) {
			useHelperRelay(t)
			ws := riaShortDir(t)
			host, lines, _, _ := riaRunningRelay(t, ws, b, 1)
			stopHelperRelays()
			pid := riaStandInProcess(t, ws, "polite").Process.Pid
			plant(t, relay, nil)
			yes := &riaConsole{answer: true}
			r := startRIA(t, ws, b.owner, riaMaintenance(yes, nil))
			riaSays(t, "the agent", r.out.String(), fmt.Sprintf("(process %d)", pid), "The relay has stopped.")
			if st := riaMustState(t, r.dial(b)); !st.RelayPaused || riaProcessAlive(pid) || len(yes.prompts()) != 1 {
				t.Fatalf("paused %v, the stand-in alive %v, asked %d time(s)", st.RelayPaused, riaProcessAlive(pid), len(yes.prompts()))
			}
			if err := r.stop(); err != nil {
				t.Fatal(err)
			}
			riaRelayServes(t, ws, host, lines...)
		})
	}
}

// Whether a relay is one this agent may pause is decided from what the system
// says about the folder's listener and what the relay says about itself, and
// each part of that decides alone.
func TestRIAOnlyARelayOfThisLauncherIsPaused(t *testing.T) {
	pid := os.Getpid() + 1
	good := func() riaRelaySeen {
		return riaRelaySeen{Peer: pid, Status: ldrrelay.RelayAdminStatus{PID: pid, Launch: "detached", Instance: "0123456789abcdef0123456789abcdef"}}
	}
	if err := good().pausable(); err != nil {
		t.Fatalf("a relay that this build's launcher started: %v", err)
	}
	const (
		noRelay = "which cannot be a relay"
		old     = "is from an older build that cannot be asked to stop through its local socket"
		other   = "is not the relay that answers on it"
		kept    = "was not started by `yip relay start` or by an agent"
	)
	for name, c := range map[string]struct {
		change func(*riaRelaySeen)
		want   string
	}{
		"the system names no process":            {func(s *riaRelaySeen) { s.Peer, s.Status.PID = 0, 0 }, "names process 0, " + noRelay},
		"the system names the first process":     {func(s *riaRelaySeen) { s.Peer, s.Status.PID = 1, 1 }, "names process 1, " + noRelay},
		"the system names this process":          {func(s *riaRelaySeen) { s.Peer, s.Status.PID = os.Getpid(), os.Getpid() }, noRelay},
		"the relay names no process":             {func(s *riaRelaySeen) { s.Status.PID = 0 }, old},
		"the relay reports no instance":          {func(s *riaRelaySeen) { s.Status.Instance = "" }, old},
		"an instance that is too short":          {func(s *riaRelaySeen) { s.Status.Instance = s.Status.Instance[1:] }, old},
		"an instance that is too long":           {func(s *riaRelaySeen) { s.Status.Instance += "0" }, old},
		"an instance in capitals":                {func(s *riaRelaySeen) { s.Status.Instance = strings.ToUpper(s.Status.Instance) }, old},
		"an instance that is not hexadecimal":    {func(s *riaRelaySeen) { s.Status.Instance = "g" + s.Status.Instance[1:] }, old},
		"the relay names another process":        {func(s *riaRelaySeen) { s.Status.PID++ }, other},
		"the relay does not say how it was run":  {func(s *riaRelaySeen) { s.Status.Launch = "" }, kept},
		"the relay was run in some other manner": {func(s *riaRelaySeen) { s.Status.Launch = "service" }, kept},
	} {
		seen := good()
		c.change(&seen)
		if err := seen.pausable(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v\nwant: %s", name, err, c.want)
		}
	}
}

// After the yes, the relay that was shown is asked to stop over the folder's
// socket, and no process is sent a signal. A relay that says no, or that is
// another instance by then, goes on serving and nothing is changed. One that
// stops without an answer has stopped.
func TestRIAMaintenanceAsksTheRelayItShowedToStop(t *testing.T) {
	b := newRIABoard(t)

	for how, want := range map[string]string{
		"refuses": "did not take the request to stop (HTTP 409: this relay is managed by its launcher): the relay was not paused, and nothing was changed. Run this again",
		"fickle":  "is no longer the relay that runs from this folder, so nothing was paused and nothing was changed. Run this again",
	} {
		t.Run("a stand-in relay: "+how, func(t *testing.T) {
			ws := riaShortDir(t)
			r, _, _ := riaAgentWithIdentity(t, ws, b, nil)
			r.stop()
			pid := riaStandInProcess(t, ws, how).Process.Pid
			yes := &riaConsole{answer: true}
			r, err := tryStartRIA(t, ws, b.owner, riaMaintenance(yes, nil))
			if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), fmt.Sprintf("process %d", pid)) {
				t.Fatalf("maintenance: %v", err)
			}
			if len(yes.prompts()) != 1 || strings.Contains(r.out.String(), "The relay has stopped") || strings.Contains(r.out.String(), "Paste this line") {
				t.Fatalf("asked %d time(s); the agent said:\n%s", len(yes.prompts()), r.out.String())
			}
			if riaExists(riaPausedPath(ws)) || !riaProcessAlive(pid) || !riaRelayRunning(ws) {
				t.Fatalf("mark %v, relay alive %v, answering %v", riaExists(riaPausedPath(ws)), riaProcessAlive(pid), riaRelayRunning(ws))
			}
		})
	}

	// The relay ends on the request and its answer never arrives. It has
	// stopped, so the agent goes on, and brings the folder's relay back.
	t.Run("a relay that stops without an answer", func(t *testing.T) {
		useHelperRelay(t)
		ws := riaShortDir(t)
		host, lines, _, _ := riaRunningRelay(t, ws, b, 1)
		stopHelperRelays()
		pid := riaStandInProcess(t, ws, "silent").Process.Pid
		yes := &riaConsole{answer: true}
		r := startRIA(t, ws, b.owner, riaMaintenance(yes, nil))
		riaSays(t, "the agent", r.out.String(), fmt.Sprintf("(process %d)", pid),
			"The relay did not answer the request to stop as expected: no answer came back. Its process is gone and nothing answers from this folder, so it has stopped.",
			"The relay has stopped.")
		if st := riaMustState(t, r.dial(b)); !st.RelayPaused || riaProcessAlive(pid) {
			t.Fatalf("paused %v, the stand-in alive %v", st.RelayPaused, riaProcessAlive(pid))
		}
		if err := r.stop(); err != nil {
			t.Fatal(err)
		}
		riaRelayServes(t, ws, host, lines...)
		if riaExists(riaPausedPath(ws)) {
			t.Fatal("the mark stayed beside the relay that was started")
		}
	})

	// What the agent takes from an answer to the request, on riaStopRelay
	// alone, against a listener in this process, which stays whatever it
	// answers. The relay's own no is a no at once. Its own yes is a yes, and
	// then the process decides. Anything else is neither: it is not taken for
	// a no, because a relay may have accepted the request and answered badly,
	// and what the process does is waited for all the same.
	t.Run("what an answer means", func(t *testing.T) {
		ws := riaShortDir(t)
		if err := os.MkdirAll(riaRelayDir(ws), 0o700); err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("unix", ldrrelay.DefaultAdminSocketPath(riaRelayDir(ws)))
		if err != nil {
			t.Fatal(err)
		}
		const instance = "0123456789abcdef0123456789abcdef"
		type answer struct {
			status int
			body   string
		}
		var now atomic.Value
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/admin/v1/stop" {
				a := now.Load().(answer)
				w.WriteHeader(a.status)
				_, _ = w.Write([]byte(a.body))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"lines": []any{}, "pid": os.Getpid(), "launch": "detached", "instance": instance})
		})}
		go func() { _ = srv.Serve(ln) }()
		defer srv.Close()
		seen := riaRelaySeen{Peer: os.Getpid(), Status: ldrrelay.RelayAdminStatus{PID: os.Getpid(), Launch: "detached", Instance: instance}}
		const notOwn = "it answered HTTP 200 with something that is not its own receipt"
		for name, c := range map[string]struct {
			answer
			odd string
		}{
			"200, not JSON":             {answer{200, "stopping"}, notOwn},
			"200, half a receipt":       {answer{200, fmt.Sprintf(`{"ok":true,"pid":%d,"inst`, os.Getpid())}, notOwn},
			"200, without ok":           {answer{200, fmt.Sprintf(`{"pid":%d,"instance":%q}`, os.Getpid(), instance)}, notOwn},
			"200, ok is false":          {answer{200, fmt.Sprintf(`{"ok":false,"pid":%d,"instance":%q}`, os.Getpid(), instance)}, notOwn},
			"200, from another process": {answer{200, fmt.Sprintf(`{"ok":true,"pid":%d,"instance":%q}`, os.Getpid()+1, instance)}, notOwn},
			"200, for another instance": {answer{200, fmt.Sprintf(`{"ok":true,"pid":%d,"instance":%q}`, os.Getpid(), strings.Repeat("f", 32))}, notOwn},
			"200, without an instance":  {answer{200, fmt.Sprintf(`{"ok":true,"pid":%d}`, os.Getpid())}, notOwn},
			"500":                       {answer{500, "something went wrong"}, "it answered HTTP 500"},
			"400":                       {answer{400, "expected the reviewed relay instance"}, "it answered HTTP 400"},
			"404":                       {answer{404, "not found"}, "it answered HTTP 404"},
			"202":                       {answer{202, fmt.Sprintf(`{"ok":true,"pid":%d,"instance":%q}`, os.Getpid(), instance)}, "it answered HTTP 202"},
		} {
			now.Store(c.answer)
			odd, err := riaStopRelay(ws, seen, 300*time.Millisecond)
			want := fmt.Sprintf("the relay (process %d) did not stop within 300ms, and whether it took the request to stop is not known: %s", os.Getpid(), c.odd)
			if err == nil || errors.Is(err, errRIARelayKept) || errors.Is(err, errRIARelayStartedAgain) || err.Error() != want || odd != c.odd {
				t.Errorf("an answer of %s: %q, %v\nwant: %s", name, odd, err, want)
			}
		}
		// Its own no, at once.
		now.Store(answer{409, "the running relay differs from the reviewed instance"})
		began := time.Now()
		if odd, err := riaStopRelay(ws, seen, 20*time.Second); !errors.Is(err, errRIARelayKept) || odd != "" || !strings.Contains(err.Error(), "did not take the request to stop (HTTP 409: the running relay differs from the reviewed instance)") || time.Since(began) > 10*time.Second {
			t.Fatalf("the relay's own no: %q, %v, after %s", odd, err, time.Since(began))
		}
		// Its own yes, from a process that stays: the relay has not stopped,
		// and nothing about its answer is in doubt.
		now.Store(answer{200, fmt.Sprintf(`{"ok":true,"pid":%d,"instance":%q}`, os.Getpid(), instance)})
		if odd, err := riaStopRelay(ws, seen, 300*time.Millisecond); err == nil || errors.Is(err, errRIARelayKept) || odd != "" || err.Error() != fmt.Sprintf("the relay (process %d) did not stop within 300ms", os.Getpid()) {
			t.Fatalf("the relay's own yes, from a process that stays: %q, %v", odd, err)
		}
	})

	// A request meant for one process is not sent when the system names
	// another as the listener.
	t.Run("another listener gets no request", func(t *testing.T) {
		ws := riaShortDir(t)
		if err := os.MkdirAll(riaRelayDir(ws), 0o700); err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("unix", ldrrelay.DefaultAdminSocketPath(riaRelayDir(ws)))
		if err != nil {
			t.Fatal(err)
		}
		var got, conns atomic.Int32
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				got.Add(1)
				_, _ = w.Write([]byte(`{"ok":true}`))
			}),
			ConnState: func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					conns.Add(1)
				}
			},
		}
		go func() { _ = srv.Serve(ln) }()
		defer srv.Close()
		peer, _, _, answers, err := riaRelayCall(ws, http.MethodPost, "/admin/v1/stop", map[string]string{"instance": "x"}, os.Getpid()+1)
		if !answers || !errors.Is(err, errRIAOtherListener) || peer != os.Getpid() {
			t.Fatalf("a request for another process: listener %d, answers %v, %v", peer, answers, err)
		}
		time.Sleep(100 * time.Millisecond)
		if got.Load() != 0 {
			t.Fatal("the request was sent to a process it was not meant for")
		}
		// And is sent when the listener is the one that is meant.
		if _, status, _, _, err := riaRelayCall(ws, http.MethodPost, "/admin/v1/stop", map[string]string{"instance": "x"}, os.Getpid()); err != nil || status != http.StatusOK || got.Load() != 1 {
			t.Fatalf("a request for this listener: HTTP %d, %v, received %d", status, err, got.Load())
		}
		// Which process listens is asked on the connection the request goes
		// out on, so each of the two calls made one connection and no more.
		time.Sleep(100 * time.Millisecond)
		if conns.Load() != 2 {
			t.Fatalf("two calls made %d connections", conns.Load())
		}
		seen := riaRelaySeen{Peer: os.Getpid() + 1}
		if _, err := riaStopRelay(ws, seen, time.Second); !errors.Is(err, errRIARelayKept) || got.Load() != 1 {
			t.Fatalf("stopping a relay that is not the listener: %v, received %d", err, got.Load())
		}
	})
}

// The relay answers the request to stop with something that is neither its
// own yes nor its own no. Codex found what the agent did with that (call 0012,
// turn 43): it took half a receipt for a no and removed its mark, the relay
// had in fact accepted and stopped, and the folder was left with no relay and
// nothing to say that one was owed a start.
//
// Such an answer decides nothing. A relay that stops after it has stopped: the
// agent says what it got, goes on, and the relay comes back when the agent
// ends. A relay that stays may have accepted or not: the agent does not go
// on, says that it does not know, and keeps the mark.
func TestRIAMaintenanceKeepsItsMarkAfterAnUnclearAnswerToTheStop(t *testing.T) {
	b := newRIABoard(t)
	for how, said := range map[string]string{
		"garbled": "it answered HTTP 200 with something that is not its own receipt",
		"error":   "it answered HTTP 500",
	} {
		t.Run(how+", and the relay then stops", func(t *testing.T) {
			useHelperRelay(t)
			ws := riaShortDir(t)
			host, lines, _, _ := riaRunningRelay(t, ws, b, 1)
			stopHelperRelays()
			pid := riaStandInProcess(t, ws, how).Process.Pid
			yes := &riaConsole{answer: true}
			r := startRIA(t, ws, b.owner, riaMaintenance(yes, nil))
			riaSays(t, "the agent", r.out.String(),
				"The relay did not answer the request to stop as expected: "+said+". Its process is gone and nothing answers from this folder, so it has stopped.",
				"The relay has stopped.")
			if st := riaMustState(t, r.dial(b)); !st.RelayPaused || riaProcessAlive(pid) || riaRelayRunning(ws) {
				t.Fatalf("paused %v, the stand-in alive %v, answering %v", st.RelayPaused, riaProcessAlive(pid), riaRelayRunning(ws))
			}
			if !riaExists(riaPausedPath(ws)) {
				t.Fatal("a relay that stopped has no mark, so nothing says that it is owed a start")
			}
			if err := r.stop(); err != nil {
				t.Fatal(err)
			}
			riaRelayServes(t, ws, host, lines...)
			if riaExists(riaPausedPath(ws)) {
				t.Fatal("the mark stayed beside the relay that was started")
			}
		})
		t.Run(how+", and the relay stays", func(t *testing.T) {
			ws := riaShortDir(t)
			r, _, _ := riaAgentWithIdentity(t, ws, b, nil)
			r.stop()
			pid := riaStandInProcess(t, ws, how+"-stays").Process.Pid
			yes := &riaConsole{answer: true}
			r, err := tryStartRIA(t, ws, b.owner, riaMaintenance(yes, func(o *riaOpts) { o.Times.RelayDown = 700 * time.Millisecond }))
			want := fmt.Sprintf("the relay (process %d) did not stop within 700ms, and whether it took the request to stop is not known: %s. Nothing else was changed. If it stops later, start it again with: yip relay start --workspace %s", pid, said, shellQuote(ws))
			if err == nil || !strings.Contains(err.Error(), want) || errors.Is(err, errRIARelayKept) {
				t.Fatalf("maintenance beside a relay that answers unclearly and stays: %v\nwant: %s", err, want)
			}
			if strings.Contains(err.Error(), "the relay was not paused") || strings.Contains(r.out.String(), "The relay has stopped") || strings.Contains(r.out.String(), "Paste this line") {
				t.Fatalf("the agent took an unclear answer for a no or for a yes: %v\n%s", err, r.out.String())
			}
			if len(yes.prompts()) != 1 || !riaProcessAlive(pid) || !riaRelayRunning(ws) {
				t.Fatalf("asked %d time(s), relay alive %v, answering %v", len(yes.prompts()), riaProcessAlive(pid), riaRelayRunning(ws))
			}
			if !riaExists(riaPausedPath(ws)) {
				t.Fatal("the mark is gone, and the relay may yet stop")
			}
		})
	}
}

// Which service, if any, looks after a process is read from its control
// groups: the nearest service or scope from the process's own group upwards.
func TestRIAControlGroupsSayWhoKeepsARelay(t *testing.T) {
	for _, c := range []struct {
		name, record string
		unit         string
		owner        riaOwner
	}{
		{"a login session", "0::/user.slice/user-1000.slice/session-5.scope\n", "session-5.scope", riaOwnerScope},
		{"a system service", "0::/system.slice/yip-relay.service\n", "yip-relay.service", riaOwnerService},
		{"a service with groups of its own beneath it", "0::/system.slice/yip-relay.service/payload/relay\n", "yip-relay.service", riaOwnerService},
		{"a user's own service", "0::/user.slice/user-1000.slice/user@1000.service/app.slice/yip-relay.service\n", "yip-relay.service", riaOwnerService},
		{"a scope beneath a user's manager", "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-term-77.scope\n", "app-term-77.scope", riaOwnerScope},
		{"a scheduler's service, where a job started it", "0::/system.slice/crond.service\n", "crond.service", riaOwnerService},
		{"a slice and nothing nearer", "0::/user.slice/user-1000.slice\n", "/user.slice/user-1000.slice", riaOwnerUnclear},
		{"a container without a service manager", "0::/\n", "", riaOwnerNone},
		{"a container's own group", "0::/docker/0123abcd\n", "", riaOwnerNone},
		{"no record at all", "", "", riaOwnerNone},
		{"hierarchies of controllers and none of a service manager", "12:pids:/system.slice/yip-relay.service\n3:cpu,cpuacct:/system.slice/yip-relay.service\n", "", riaOwnerNone},
		{"several hierarchies, a service in the manager's own", "12:pids:/user.slice\n1:name=systemd:/system.slice/yip-relay.service\n0::/user.slice/user-1000.slice/session-5.scope\n", "yip-relay.service", riaOwnerService},
		{"several hierarchies, a session in the manager's own", "12:pids:/system.slice/yip-relay.service\n1:name=systemd:/user.slice/user-1000.slice/session-5.scope\n", "session-5.scope", riaOwnerScope},
	} {
		if unit, owner := riaCgroupOwner(c.record); unit != c.unit || owner != c.owner {
			t.Errorf("%s: unit %q, owner %d; want %q, %d", c.name, unit, owner, c.unit, c.owner)
		}
	}
}

// The relay is started with the environment its command carries, or with this
// process's own when the command carries none, as the installed executable's
// does; and in both cases with the report that this launcher started it.
func TestRIARelayIsStartedWithTheLaunchReport(t *testing.T) {
	t.Setenv("YIP_RIA_TEST_INHERITED", "from the launcher")
	for name, c := range map[string]struct {
		env  []string
		want []string
		not  string
	}{
		"a command without an environment of its own": {nil, []string{"YIP_RIA_TEST_INHERITED=from the launcher", "YIP_RELAY_LAUNCH=detached"}, "YIP_RIA_TEST_OWN="},
		"a command with an environment of its own":    {[]string{"YIP_RIA_TEST_OWN=1"}, []string{"YIP_RIA_TEST_OWN=1", "YIP_RELAY_LAUNCH=detached"}, "YIP_RIA_TEST_INHERITED="},
	} {
		t.Run(name, func(t *testing.T) {
			ws := riaShortDir(t)
			if err := os.MkdirAll(riaAgentDir(ws), 0o700); err != nil {
				t.Fatal(err)
			}
			got := filepath.Join(t.TempDir(), "environment")
			was := riaRelayCommand
			riaRelayCommand = func([]string) (*exec.Cmd, error) {
				cmd := exec.Command("/bin/sh", "-c", `/usr/bin/env > "$0"`, got)
				cmd.Env = c.env
				return cmd, nil
			}
			t.Cleanup(func() { riaRelayCommand = was })
			// The command is no relay and ends at once, which is all this
			// test needs of it.
			if _, err := riaBringUpRelay(ws, wizardHost{}, "127.0.0.1:0", nil, 20*time.Second); err == nil || !strings.Contains(err.Error(), "the relay stopped while starting") {
				t.Fatalf("a command that is no relay: %v", err)
			}
			raw, err := os.ReadFile(got)
			if err != nil {
				t.Fatal(err)
			}
			has := map[string]bool{}
			for _, line := range strings.Split(string(raw), "\n") {
				has[line] = true
			}
			for _, want := range c.want {
				if !has[want] {
					t.Errorf("the relay's environment has no %q:\n%s", want, raw)
				}
			}
			if strings.Contains(string(raw), c.not) {
				t.Errorf("the relay's environment has %s:\n%s", c.not, raw)
			}
		})
	}
}
