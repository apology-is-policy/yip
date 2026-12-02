package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The agent as a process of its own, ended the ways a person or a session
// ends it: the keys of a terminal, a stop request, a terminal that closes, and
// output that nobody reads any more. A relay that was paused for maintenance
// comes back in each of them. The tests elsewhere end the agent from inside
// and so do not exercise which signals the command takes.

// TestRIAHelperAgent is not a test. It is `yip relay agent …` in a process of
// its own, with the console and the signals of the real command. The relay it
// starts is the helper relay, told to end with the test run and not with this
// process, which ends first.
func TestRIAHelperAgent(t *testing.T) {
	if os.Getenv("YIP_RIA_AGENT") != "1" {
		t.Skip("only as a helper process")
	}
	var args []string
	if err := json.Unmarshal([]byte(os.Getenv("YIP_RIA_AGENT_ARGS")), &args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	run := os.Getenv("YIP_RIA_TEST_RUN")
	riaRelayCommand = func(serveArgs []string) (*exec.Cmd, error) {
		raw, err := json.Marshal(serveArgs)
		if err != nil {
			return nil, err
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestRIAHelperRelay$")
		cmd.Env = append(os.Environ(), "YIP_RIA_HELPER=1", "YIP_RIA_HELPER_ARGS="+string(raw), "YIP_RIA_HELPER_OWNER="+run)
		return cmd, nil
	}
	if err := RelayCLI(append([]string{"agent"}, args...), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "yip:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

// riaAgentProc is an agent that runs as a process of its own.
type riaAgentProc struct {
	t      *testing.T
	cmd    *exec.Cmd
	stdout *os.File // this end is read here; closing it leaves nobody reading
	said   *riaOutput
	errs   *riaOutput
	line   string
	done   chan error
}

// riaAgentEnv is the environment of the helper agent for these arguments.
func riaAgentEnv(args ...string) []string {
	raw, _ := json.Marshal(args)
	return append(os.Environ(), "YIP_RIA_AGENT=1", "YIP_RIA_AGENT_ARGS="+string(raw), fmt.Sprintf("YIP_RIA_TEST_RUN=%d", os.Getpid()))
}

// riaStopFolderRelay ends whatever relay answers from the folder. A relay that
// a helper agent started is not among the ones this test run started itself.
func riaStopFolderRelay(ws string) {
	pid, err := riaRelayPID(ws)
	if err != nil {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGTERM)
	for i := 0; i < 100 && riaProcessAlive(pid); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

// riaMaintenanceProcess starts `yip relay agent … --maintenance` in a process
// of its own, in a folder whose relay runs, answers yes at its console, and
// waits until it has printed its line. wrap, if given, is a command to run it
// under.
func riaMaintenanceProcess(t *testing.T, ws string, b *riaBoard, addr string, wrap ...string) *riaAgentProc {
	t.Helper()
	argv := append(append([]string{}, wrap...), os.Args[0], "-test.run=^TestRIAHelperAgent$")
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = riaAgentEnv("--workspace", ws, "--owner", b.owner, "--address", addr, "--listen", addr, "--maintenance")
	cmd.Stdin = strings.NewReader("yes\n")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	p := &riaAgentProc{t: t, cmd: cmd, stdout: r, said: &riaOutput{}, errs: &riaOutput{}, done: make(chan error, 1)}
	cmd.Stdout = w
	cmd.Stderr = p.errs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = r.Close()
		riaStopFolderRelay(ws)
	})
	go func() { p.done <- cmd.Wait() }()
	found := make(chan string, 1)
	go func() {
		scan := bufio.NewScanner(r)
		for scan.Scan() {
			fmt.Fprintln(p.said, scan.Text())
			if s := strings.TrimSpace(scan.Text()); strings.HasPrefix(s, riaScheme) {
				select {
				case found <- s:
				default:
				}
			}
		}
	}()
	select {
	case p.line = <-found:
	case err := <-p.done:
		t.Fatalf("the agent ended before it printed its line: %v\n%s\n%s", err, p.said.String(), p.errs.String())
	case <-time.After(40 * time.Second):
		t.Fatalf("the agent printed no line within 40 s:\n%s\n%s", p.said.String(), p.errs.String())
	}
	return p
}

// ended waits for the process and returns how it ended.
func (p *riaAgentProc) ended(d time.Duration) error {
	p.t.Helper()
	select {
	case err := <-p.done:
		return err
	case <-time.After(d):
		p.t.Fatalf("the agent did not end within %s; it said:\n%s\n%s", d, p.said.String(), p.errs.String())
		return nil
	}
}

// riaPausedByProcess requires that the agent in the process has paused the
// folder's relay and serves its owner.
func riaPausedByProcess(t *testing.T, p *riaAgentProc, ws string, b *riaBoard, was int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := riaDial(ctx, p.line, b.hc)
	if err != nil {
		t.Fatalf("the agent's line: %v\n%s", err, p.said.String())
	}
	if st := riaMustState(t, conn); !st.RelayPaused {
		t.Fatalf("the agent's state does not report a paused relay: %+v", st)
	}
	if riaProcessAlive(was) || riaRelayRunning(ws) || !riaExists(riaPausedPath(ws)) {
		t.Fatalf("the relay: process alive %v, answering %v, mark %v", riaProcessAlive(was), riaRelayRunning(ws), riaExists(riaPausedPath(ws)))
	}
}

// riaBackAfterProcess requires that the folder's relay runs again as it was,
// in another process, with no mark left.
func riaBackAfterProcess(t *testing.T, what, ws string, host wizardHost, was int, lines ...riaLine) {
	t.Helper()
	if !riaRelayRunning(ws) {
		t.Fatalf("%s: no relay runs from the folder. The team's relay stayed down (mark of a pause: %v)", what, riaExists(riaPausedPath(ws)))
	}
	riaRelayServes(t, ws, host, lines...)
	if now, err := riaRelayPID(ws); err != nil || now == was {
		t.Fatalf("%s: the folder's relay is process %d (%v), and the paused one was %d", what, now, err, was)
	}
	if riaExists(riaPausedPath(ws)) {
		t.Fatalf("%s: the mark of a paused relay was left beside a running one", what)
	}
}

// Every signal a terminal or a session sends the agent ends it in order, and
// the relay it paused runs again.
func TestRIAMaintenanceEndsInOrderOnEverySignal(t *testing.T) {
	useHelperRelay(t)
	b := newRIABoard(t)
	for _, c := range []struct {
		name string
		sig  syscall.Signal
	}{
		{"Ctrl-C", syscall.SIGINT},
		{"a stop request", syscall.SIGTERM},
		// A terminal that closes, or an SSH session that drops.
		{"a hangup", syscall.SIGHUP},
		{`Ctrl-\`, syscall.SIGQUIT},
	} {
		t.Run(c.name, func(t *testing.T) {
			ws := riaShortDir(t)
			host, lines, addr, pid := riaRunningRelay(t, ws, b, 1)
			p := riaMaintenanceProcess(t, ws, b, addr)
			riaPausedByProcess(t, p, ws, b, pid)
			if err := p.cmd.Process.Signal(c.sig); err != nil {
				t.Fatal(err)
			}
			if err := p.ended(60 * time.Second); err != nil {
				t.Errorf("the agent ended with: %v\n%s", err, p.errs.String())
			}
			riaBackAfterProcess(t, c.name, ws, host, pid, lines...)
			riaSays(t, "the agent", p.said.String(), "The relay has stopped.", fmt.Sprintf("The relay is running again at %s with 1 line(s).", host.URL))
		})
	}
}

// The agent's output goes to a pipe, and whoever read it is gone: the far end
// of `ssh host yip relay agent …`, or a program it was piped into. Writing to
// such a pipe ends a program unless it says otherwise. The agent goes on, and
// when it is stopped the relay comes back, although nothing it says is read.
func TestRIAMaintenanceOutlivesOutputNobodyReads(t *testing.T) {
	useHelperRelay(t)
	b := newRIABoard(t)
	ws := riaShortDir(t)
	host, lines, addr, pid := riaRunningRelay(t, ws, b, 1)
	p := riaMaintenanceProcess(t, ws, b, addr)
	riaPausedByProcess(t, p, ws, b, pid)
	if err := p.stdout.Close(); err != nil {
		t.Fatal(err)
	}
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := p.ended(60 * time.Second); err != nil {
		t.Errorf("the agent ended with: %v\n%s", err, p.errs.String())
	}
	riaBackAfterProcess(t, "output nobody reads", ws, host, pid, lines...)
}

// Started under nohup, the agent is meant to outlive its terminal. A hangup
// does not end it and the relay stays paused; a stop request still ends it in
// order.
func TestRIAMaintenanceUnderNohupOutlivesAHangup(t *testing.T) {
	nohup, err := exec.LookPath("nohup")
	if err != nil {
		t.Skip("no nohup on this system")
	}
	useHelperRelay(t)
	b := newRIABoard(t)
	ws := riaShortDir(t)
	host, lines, addr, pid := riaRunningRelay(t, ws, b, 1)
	p := riaMaintenanceProcess(t, ws, b, addr, nohup)
	riaPausedByProcess(t, p, ws, b, pid)
	if err := p.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-p.done:
		t.Fatalf("under nohup a hangup ended the agent: %v\n%s", err, p.said.String())
	case <-time.After(time.Second):
	}
	riaPausedByProcess(t, p, ws, b, pid)
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := p.ended(60 * time.Second); err != nil {
		t.Errorf("the agent ended with: %v\n%s", err, p.errs.String())
	}
	riaBackAfterProcess(t, "a stop request under nohup", ws, host, pid, lines...)
}

// The real thing: the agent is the foreground program of a terminal, reads its
// yes from that terminal, and the terminal closes while it waits for its
// owner, as when an SSH session drops. The relay comes back.
//
// The terminal is made with Python's pty module, as in the review by Codex
// that found this.
func TestRIAMaintenanceSurvivesItsTerminalClosing(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3 to make a terminal with")
	}
	useHelperRelay(t)
	b := newRIABoard(t)
	ws := riaShortDir(t)
	host, lines, addr, pid := riaRunningRelay(t, ws, b, 1)
	const script = `
import os, pty, sys
pid, term = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], sys.argv[1:])
os.write(term, b"yes\n")
seen, line = b"", None
while line is None:
    seen += os.read(term, 4096)
    whole = seen.split(b"\n")[:-1]
    line = next((l.strip() for l in whole if l.strip().startswith(b"yip-ria://")), None)
print(seen.decode(errors="replace").replace("\r", ""), flush=True)
print("LINE " + line.decode(), flush=True)
sys.stdin.readline()
os.close(term)
_, status = os.waitpid(pid, 0)
print("ENDED %d" % os.waitstatus_to_exitcode(status), flush=True)
`
	term := exec.Command(python, "-c", script, os.Args[0], "-test.run=^TestRIAHelperAgent$")
	term.Env = riaAgentEnv("--workspace", ws, "--owner", b.owner, "--address", addr, "--listen", addr, "--maintenance")
	closeIt, err := term.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	said, err := term.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	errs := &riaOutput{}
	term.Stderr = errs
	if err := term.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = term.Process.Kill()
		riaStopFolderRelay(ws)
	})
	timer := time.AfterFunc(90*time.Second, func() { _ = term.Process.Kill() })
	defer timer.Stop()
	scan := bufio.NewScanner(said)
	var all []string
	p := &riaAgentProc{t: t, said: &riaOutput{}, errs: errs}
	for scan.Scan() {
		all = append(all, scan.Text())
		if s, ok := strings.CutPrefix(scan.Text(), "LINE "); ok {
			p.line = s
			break
		}
	}
	if p.line == "" {
		t.Fatalf("the agent printed no line on its terminal:\n%s\n%s", strings.Join(all, "\n"), errs.String())
	}
	// It read its yes from the terminal.
	riaSays(t, "the agent on its terminal", strings.Join(all, "\n"), "Type yes to pause the relay: ", "The relay has stopped.")
	riaPausedByProcess(t, p, ws, b, pid)
	if _, err := fmt.Fprintln(closeIt, "close"); err != nil {
		t.Fatal(err)
	}
	ended := ""
	for scan.Scan() {
		all = append(all, scan.Text())
		if s, ok := strings.CutPrefix(scan.Text(), "ENDED "); ok {
			ended = s
		}
	}
	if err := term.Wait(); err != nil {
		t.Fatalf("the terminal: %v\n%s", err, errs.String())
	}
	if ended != "0" {
		t.Errorf("when its terminal closed the agent ended with %q, and not in order", ended)
	}
	riaBackAfterProcess(t, "a terminal that closed", ws, host, pid, lines...)
}
