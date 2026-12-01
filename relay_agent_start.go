package main

// Starting the relay in a host workspace: what the agent does at the end of a
// run, and `yip relay start --workspace`, which a person runs on the host
// after a reboot or to complete a run whose agent stopped while installing.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/apology-is-policy/yip/ldrrelay"
)

// riaRelayCommand builds the command that serves the relay. Tests replace it.
var riaRelayCommand = func(serveArgs []string) (*exec.Cmd, error) {
	bin, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return exec.Command(bin, append([]string{"relay"}, serveArgs...)...), nil
}

// riaRelayReports asks the relay's local admin socket for its lines and
// requires every expected one.
func riaRelayReports(ws string, expect []riaLine) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	st, err := ldrrelay.ReadAdminStatus(ctx, ldrrelay.DefaultAdminSocketPath(riaRelayDir(ws)))
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, l := range st.Lines {
		have[l.LineID] = true
	}
	for _, l := range expect {
		if !have[l.LineID] {
			return fmt.Errorf("the relay does not report line %s", l.LineID)
		}
	}
	return nil
}

// riaStartRelay starts the relay detached from this process and waits until
// its local admin socket reports the expected lines. A relay that already
// runs here and reports them is left as it is. The caller has stopped
// listening and has closed the store.
//
// If the relay does not report in time it is left running: its state is then
// unknown, and killing it could interrupt a start that was only slow.
func riaStartRelay(ws string, host wizardHost, listen string, expect []riaLine, wait time.Duration) error {
	if riaRelayRunning(ws) {
		return riaRelayReports(ws, expect)
	}
	log, err := os.OpenFile(riaRelayLogPath(ws), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer log.Close()
	cmd, err := riaRelayCommand(host.serveArgs(riaRelayDir(ws), listen))
	if err != nil {
		return err
	}
	cmd.Dir = ws
	cmd.Stdin = nil
	cmd.Stdout = log
	cmd.Stderr = log
	// Its own session: it outlives this process and its terminal.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	var last error
	for {
		select {
		case err := <-ended:
			return fmt.Errorf("the relay stopped while starting (%v)", err)
		case <-deadline.C:
			return fmt.Errorf("the relay did not report its lines within %s (last answer: %v); it was left running", wait, last)
		case <-tick.C:
			if last = riaRelayReports(ws, expect); last == nil {
				return nil
			}
		}
	}
}

// relayCLIStart is `yip relay start --workspace <folder>`. It opens no port of
// its own and needs no administrator. It installs what an agent was still
// installing when it stopped, starts the relay detached with the identity and
// lines the workspace has, and is safe to run twice.
func relayCLIStart(args []string, out io.Writer) error {
	var ws string
	args, ws = takeFlag(args, "--workspace", "")
	if len(args) > 0 {
		return fmt.Errorf("unexpected arguments: %v", args)
	}
	if ws == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		ws = filepath.Join(home, "yip-relay")
	}
	ws, err := filepath.Abs(ws)
	if err != nil {
		return err
	}
	return riaStartWorkspace(ws, riaDefaultTimes().RelayUp, out)
}

func riaStartWorkspace(ws string, wait time.Duration, out io.Writer) error {
	if fi, err := os.Stat(ws); err != nil || !fi.IsDir() {
		return fmt.Errorf("%s is not a relay folder", ws)
	}
	unlock, err := riaLockWorkspace(ws)
	if err != nil {
		return err
	}
	defer unlock()
	host, found, err := riaLoadHost(ws)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("%s has no relay identity; an installation agent makes one", ws)
	}
	stage, err := riaReadStage(ws)
	if err != nil {
		return err
	}
	if riaRelayRunning(ws) {
		if stage == riaStageCommitting {
			return errors.New("a relay is running here, and lines are still waiting to be installed; stop the relay, then run this again")
		}
		fmt.Fprintf(out, "The relay is already running at %s.\n", host.URL)
		return nil
	}
	var lines []riaLine
	switch stage {
	case riaStageCommitting:
		// An agent accepted finish and stopped before it was through.
		installed, failed, err := riaInstallStaged(ws, host)
		if err != nil {
			return err
		}
		if len(failed) > 0 {
			for _, f := range failed {
				fmt.Fprintf(out, "Line %s could not be installed: %s\n", f.LineID, f.Error)
			}
			return errors.New("not every line could be installed; nothing was started")
		}
		lines = installed
	case riaStageStaged:
		fmt.Fprintln(out, "Lines are staged here that no administrator has confirmed. They are left as they are and not installed.")
		fallthrough
	default:
		if lines, err = riaInstalledLines(ws); err != nil {
			return err
		}
	}
	if len(lines) == 0 {
		return errors.New("no line is installed in this folder, so there is nothing to serve")
	}
	listen, err := riaRelayListen(ws)
	if err != nil {
		return err
	}
	if err := riaStartRelay(ws, host, listen, lines, wait); err != nil {
		return fmt.Errorf("%w\nSee %s", err, riaRelayLogPath(ws))
	}
	if stage == riaStageCommitting {
		if err := riaRecordHandover(ws, host, lines); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "The relay is running at %s with %d line(s).\n", host.URL, len(lines))
	return nil
}
