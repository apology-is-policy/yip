package main

// Maintenance: an agent in a folder whose relay is running. The relay has to
// pause, because only one program may hold its store and, on most hosts, the
// one permitted port. Nothing is paused before a person at the console has
// read what will be interrupted and has typed yes; and every way out of the
// agent that is not a hand-over starts the relay again as it was.
//
// Also here: replacing the one administrator a folder's agent accepts, which
// is a local command with its own confirmation and nothing over the network.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/apology-is-policy/yip/ldrrelay"
)

var (
	// errRIAOtherLogin reports a relay socket whose listener runs under another
	// login than this agent.
	errRIAOtherLogin = errors.New("the relay in this folder runs under another login")
	// errRIARelayRunning is the answer to an agent started without
	// --maintenance in a folder whose relay runs.
	errRIARelayRunning = errors.New("a relay is running from this folder. To add a line, or to replace the relay with this build, run the same command with --maintenance: it says what will be interrupted and asks before it pauses the relay")
	// errRIARelayStartedAgain reports a relay that stopped as asked and was
	// replaced at once by another one, which this agent did not start.
	errRIARelayStartedAgain = errors.New("something on this host starts the relay again by itself. This agent needs the relay to stay stopped until it starts it again itself, so it does not go on")
)

// riaPausedPath is the mark of a relay that was stopped for maintenance and is
// owed a start. It is written before the relay is asked to stop and removed
// when a relay runs from the folder again.
func riaPausedPath(ws string) string { return filepath.Join(ws, "agent", "paused") }

// riaConsoleIn is where a person's answers are read. Tests replace it.
var riaConsoleIn io.Reader = os.Stdin

// riaConsoleConfirm asks at the console and takes exactly "yes" for an answer.
func riaConsoleConfirm(in io.Reader, out io.Writer) func(prompt string) bool {
	return func(prompt string) bool {
		fmt.Fprint(out, prompt)
		line, _ := bufio.NewReader(in).ReadString('\n')
		return strings.TrimSpace(line) == "yes"
	}
}

// riaAsk asks at the console and gives up when ctx ends, so that Ctrl-C at the
// question is an answer of no. An answer that comes later is not acted on.
func riaAsk(ctx context.Context, confirm func(string) bool, prompt string) bool {
	answer := make(chan bool, 1)
	go func() { answer <- confirm(prompt) }()
	select {
	case yes := <-answer:
		return yes
	case <-ctx.Done():
		return false
	}
}

// riaRelayPID returns the process that listens on the folder's local admin
// socket: the relay that runs from this folder, and no other process.
func riaRelayPID(ws string) (int, error) {
	conn, err := net.DialTimeout("unix", ldrrelay.DefaultAdminSocketPath(riaRelayDir(ws)), 2*time.Second)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, errors.New("the relay's local socket is not a Unix socket")
	}
	pid, err := riaPeerPID(uc)
	if err != nil {
		return 0, err
	}
	if pid <= 1 || pid == os.Getpid() {
		return 0, fmt.Errorf("the relay's local socket names process %d, which cannot be a relay", pid)
	}
	return pid, nil
}

// riaStopRelay asks one process to stop, as Ctrl-C would, and waits until it
// is gone and the folder's local socket no longer answers. It never forces: a
// relay that does not stop in time is left as it is, and that is the error.
//
// A process that is gone has closed its socket. If a relay answers from the
// folder all the same, it is another one, started by something else on the
// host: errRIARelayStartedAgain.
func riaStopRelay(ws string, pid int, wait time.Duration) error {
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return fmt.Errorf("the relay (process %d) could not be asked to stop: %w", pid, err)
	}
	deadline := time.Now().Add(wait)
	for {
		gone := errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
		answers := riaRelayRunning(ws)
		if gone && !answers {
			return nil
		}
		if gone {
			who := "another process"
			if next, err := riaRelayPID(ws); err == nil {
				who = fmt.Sprintf("another process (%d)", next)
			}
			return fmt.Errorf("the relay (process %d) stopped, and %s answers from this folder in its place: %w", pid, who, errRIARelayStartedAgain)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the relay (process %d) did not stop within %s", pid, wait)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// riaPauseForMaintenance decides what an agent does about the relay of its
// folder before it listens. paused reports a relay that is owed a start when
// this agent ends without handing over.
//
// The caller has already checked the owner and everything else it can check
// without the relay's store, so a relay is not paused for a command that
// would then be refused.
func riaPauseForMaintenance(ctx context.Context, ws string, o riaOpts, relayListen string, out io.Writer) (paused bool, err error) {
	marked, err := wizardExists(riaPausedPath(ws))
	if err != nil {
		return false, err
	}
	statuses, err := riaRelayLines(ws)
	if err != nil {
		// No relay answers on the folder's local socket.
		switch {
		case marked:
			fmt.Fprintln(out, "This folder's relay was paused for maintenance and is not running. It is started again when this agent finishes or is cancelled.")
		case o.Maintenance:
			fmt.Fprintln(out, "No relay is running from this folder, so there is nothing to pause.")
		}
		return marked, nil
	}
	if !o.Maintenance {
		return false, errRIARelayRunning
	}
	host, found, err := riaLoadHost(ws)
	if err != nil {
		return false, err
	}
	if !found {
		return false, fmt.Errorf("a relay is running from this folder, and the folder has no record of its address (%s), so this agent could not start it again as it was. The relay is left running", riaHostPath(ws))
	}
	pid, err := riaRelayPID(ws)
	if err != nil {
		return false, fmt.Errorf("the running relay's process could not be identified, so it is left running: %w", err)
	}
	fmt.Fprintf(out, "A relay is running from this folder at %s (process %d), with %d line(s):\n", host.URL, pid, len(statuses))
	for _, l := range statuses {
		fmt.Fprintf(out, "  %s\n", l.LineID)
	}
	fmt.Fprintln(out, "Maintenance pauses it. Desks on these lines are disconnected until it is started again, and then reconnect by themselves.")
	fmt.Fprintf(out, "When this agent finishes or is cancelled, the relay is started again, with this build, as:\n  yip relay %s\n", strings.Join(host.serveArgs(riaRelayDir(ws), relayListen), " "))
	if o.Confirm == nil || !riaAsk(ctx, o.Confirm, "Type yes to pause the relay: ") {
		return false, errors.New("the relay was not paused, and nothing was changed")
	}
	// The answer may have taken a while. Only the process that was shown is
	// asked to stop, and only while it is still the one on the folder's socket.
	if now, err := riaRelayPID(ws); err != nil || now != pid {
		return false, fmt.Errorf("process %d is no longer the relay that runs from this folder, so nothing was paused and nothing was changed. Run this again", pid)
	}
	// The mark comes first: a mark beside a running relay is harmless, a
	// stopped relay without one would be owed a start that nobody knows of.
	// A relay folder that never had an agent has no folder for it yet.
	if err := os.MkdirAll(riaAgentDir(ws), 0o700); err != nil {
		return false, err
	}
	if err := wizardSave(riaPausedPath(ws), []byte("paused\n")); err != nil {
		return false, err
	}
	if err := riaStopRelay(ws, pid, o.Times.RelayDown); err != nil {
		if errors.Is(err, errRIARelayStartedAgain) {
			// A relay runs from the folder, so none is owed a start.
			return false, errors.Join(fmt.Errorf("%w. Nothing else was changed", err), riaClearPaused(ws))
		}
		return false, fmt.Errorf("%w. Nothing else was changed. If it stops later, start it again with: yip relay start --workspace %s", err, shellQuote(ws))
	}
	fmt.Fprintln(out, "The relay has stopped.")
	return true, nil
}

// riaResume starts the relay again as it was, with the lines its store holds,
// in a folder whose relay was paused for maintenance. In any other folder it
// does nothing. resumed reports that a relay runs because of this call.
//
// It does not look at a run that was confirmed: what of that run is installed
// is served, and the run stays as it is for whoever completes it.
func riaResume(ws string, wait time.Duration, out io.Writer) (resumed bool, err error) {
	if marked, err := wizardExists(riaPausedPath(ws)); err != nil || !marked {
		return false, err
	}
	start := func() (wizardHost, int, error) {
		host, found, err := riaLoadHost(ws)
		if err != nil {
			return host, 0, err
		}
		if !found {
			return host, 0, errors.New("the folder has no record of the relay's address")
		}
		lines, err := riaInstalledLines(ws)
		if err != nil {
			return host, 0, err
		}
		listen, err := riaRelayListen(ws)
		if err != nil {
			return host, 0, err
		}
		_, err = riaStartRelay(ws, host, listen, lines, wait)
		return host, len(lines), err
	}
	host, lines, err := start()
	if err != nil {
		return false, fmt.Errorf("the relay was paused for maintenance and did not come up again: %w\nSee %s, then run: yip relay start --workspace %s", err, riaRelayLogPath(ws), shellQuote(ws))
	}
	fmt.Fprintf(out, "The relay is running again at %s with %d line(s).\n", host.URL, lines)
	return true, nil
}

// riaClearPaused removes the mark of a paused relay, once a relay runs again.
func riaClearPaused(ws string) error {
	if err := os.Remove(riaPausedPath(ws)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// riaReplaceOwner is `yip relay agent --replace-owner yip-admin:<key>`: the
// local, deliberate way to change which administrator a folder's agent
// accepts. It asks at the console. The agent gets a new key as well, so what
// the old administrator knew about this agent identifies nothing any more.
// The relay, its identity and its lines are not touched.
func riaReplaceOwner(ws, newOwner string, confirm func(string) bool, out io.Writer) error {
	owner, err := riaParseOwner(newOwner)
	if err != nil {
		return err
	}
	if fi, err := os.Stat(ws); err != nil || !fi.IsDir() {
		return fmt.Errorf("%s is not a relay folder", ws)
	}
	unlock, err := riaLockWorkspace(ws)
	if err != nil {
		return err
	}
	defer unlock()
	path := filepath.Join(riaAgentDir(ws), "identity")
	old, err := riaReadIdentity(path)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s has no agent yet; start one with --owner", ws)
	}
	if err != nil {
		return err
	}
	if bytes.Equal(old.owner, owner) {
		return errors.New("this folder's agent already accepts that administrator")
	}
	stage, err := riaReadStage(ws)
	if err != nil {
		return err
	}
	if stage == riaStageCommitting {
		return fmt.Errorf("lines confirmed by the present administrator are still being installed in this folder. Complete that first: yip relay start --workspace %s", shellQuote(ws))
	}
	fmt.Fprintf(out, "This folder's agent accepts:   %s%s\n", riaOwnerPrefix, hex.EncodeToString(old.owner))
	fmt.Fprintf(out, "After this it accepts only:    %s%s\n", riaOwnerPrefix, hex.EncodeToString(owner))
	fmt.Fprintln(out, "The agent gets a new key, so the line it prints changes.")
	if stage == riaStageStaged {
		fmt.Fprintln(out, "Lines the present administrator staged and did not confirm are discarded.")
	}
	fmt.Fprintln(out, "The relay, its identity and its lines are not touched.")
	if confirm == nil || !confirm("Type yes to replace the administrator: ") {
		return errors.New("the administrator was not replaced, and nothing was changed")
	}
	// What the old administrator staged is not carried over to the new one.
	if err := riaClearRun(ws); err != nil {
		return err
	}
	if err := riaWriteIdentity(riaAgentDir(ws), path, owner, true); err != nil {
		return err
	}
	fmt.Fprintf(out, "Done. Start the agent with --owner %s%s to get its new line.\n", riaOwnerPrefix, hex.EncodeToString(owner))
	return nil
}
