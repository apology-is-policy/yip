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
	"sort"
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

// riaRelayLines asks the relay's local admin socket what it serves.
func riaRelayLines(ws string) ([]ldrrelay.LineStatus, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	st, err := ldrrelay.ReadAdminStatus(ctx, ldrrelay.DefaultAdminSocketPath(riaRelayDir(ws)))
	if err != nil {
		return nil, err
	}
	return st.Lines, nil
}

// riaReported requires every expected line among what a relay reports, by line
// ID and by descriptor digest. A relay that reports a line without its digest
// has not shown that it serves the confirmed descriptor. Whether a line is
// healthy is another question, which riaSayHealth answers.
func riaReported(statuses []ldrrelay.LineStatus, expect []riaLine) error {
	have := map[string]string{}
	for _, l := range statuses {
		have[l.LineID] = l.DescriptorDigest
	}
	for _, l := range expect {
		switch digest, ok := have[l.LineID]; {
		case !ok:
			return fmt.Errorf("the relay does not report line %s", l.LineID)
		case digest == "":
			return fmt.Errorf("the relay reports line %s without a descriptor digest, so it has not shown which descriptor it serves", l.LineID)
		case digest != l.Digest:
			return fmt.Errorf("the relay reports line %s with another descriptor than the expected one", l.LineID)
		}
	}
	return nil
}

// riaRelayReports asks the running relay and requires every expected line.
func riaRelayReports(ws string, expect []riaLine) ([]ldrrelay.LineStatus, error) {
	statuses, err := riaRelayLines(ws)
	if err != nil {
		return nil, err
	}
	return statuses, riaReported(statuses, expect)
}

// riaSayHealth says which of the lines the relay reports as quarantined. That
// a line is the confirmed one and that it is in order are two findings.
func riaSayHealth(out io.Writer, statuses []ldrrelay.LineStatus, lines []riaLine) {
	asked := map[string]bool{}
	for _, l := range lines {
		asked[l.LineID] = true
	}
	for _, s := range statuses {
		if asked[s.LineID] && s.Quarantined {
			fmt.Fprintf(out, "Note: the relay reports line %s as quarantined: %s\n", s.LineID, s.QuarantineReason)
		}
	}
}

// riaStartRelay starts the relay detached from this process and waits until
// its local admin socket reports the expected lines, each with the expected
// descriptor. A relay that already runs here and reports them is left as it
// is. The caller has stopped listening and has closed the store. It returns
// what the relay reported.
//
// If the relay does not report in time it is left running: its state is then
// unknown, and killing it could interrupt a start that was only slow.
func riaStartRelay(ws string, host wizardHost, listen string, expect []riaLine, wait time.Duration) ([]ldrrelay.LineStatus, error) {
	statuses, err := riaBringUpRelay(ws, host, listen, expect, wait)
	if err != nil {
		return nil, err
	}
	// A relay runs from the folder, so none is owed a start any more.
	return statuses, riaClearPaused(ws)
}

func riaBringUpRelay(ws string, host wizardHost, listen string, expect []riaLine, wait time.Duration) ([]ldrrelay.LineStatus, error) {
	if riaRelayRunning(ws) {
		return riaRelayReports(ws, expect)
	}
	log, err := os.OpenFile(riaRelayLogPath(ws), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	defer log.Close()
	cmd, err := riaRelayCommand(host.serveArgs(riaRelayDir(ws), listen))
	if err != nil {
		return nil, err
	}
	cmd.Dir = ws
	// The relay is told that this launcher started it detached. It says so in
	// its status and then takes a request to stop on its local socket, which
	// is how a later agent may pause it for maintenance.
	if cmd.Env == nil {
		cmd.Env = os.Environ()
	}
	cmd.Env = append(cmd.Env, riaRelayLaunchEnv+"="+riaRelayDetached)
	cmd.Stdin = nil
	cmd.Stdout = log
	cmd.Stderr = log
	// Its own session: it outlives this process and its terminal.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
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
			return nil, fmt.Errorf("the relay stopped while starting (%v)", err)
		case <-deadline.C:
			return nil, fmt.Errorf("the relay did not report its lines within %s (last answer: %v); it was left running", wait, last)
		case <-tick.C:
			var statuses []ldrrelay.LineStatus
			if statuses, last = riaRelayReports(ws, expect); last == nil {
				return statuses, nil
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
	m, err := riaLoadRun(ws, host)
	if err != nil {
		return err
	}
	if riaRelayRunning(ws) {
		// A relay runs, so none is owed a start, whatever a mark says.
		if err := riaClearPaused(ws); err != nil {
			return err
		}
		if m == nil {
			fmt.Fprintf(out, "The relay is already running at %s.\n", host.URL)
			return nil
		}
		// A run was confirmed and its end was never recorded. The relay holds
		// the store, so the only evidence is what the relay itself reports.
		statuses, err := riaRelayReports(ws, m.Lines)
		if err != nil {
			return fmt.Errorf("a relay is running here, and the run that was confirmed is not complete: %w\nThe relay and the run are left as they are. To complete the run, stop the relay, then run this again; or run the agent with --maintenance and finish from the Switchboard", err)
		}
		lines := riaReportedLines(statuses)
		if err := riaRecordHandover(ws, host, m.Lines, lines); err != nil {
			return err
		}
		fmt.Fprintf(out, "The relay is already running at %s with %d line(s), among them every line of the run that was confirmed. The run is now recorded as finished.\n", host.URL, len(lines))
		riaSayHealth(out, statuses, lines)
		return nil
	}
	var lines []riaLine
	if m != nil {
		// An agent accepted finish and stopped before it was through.
		installed, failed, err := riaInstallConfirmed(ws, *m)
		if err != nil {
			return err
		}
		if len(failed) > 0 {
			for _, f := range failed {
				fmt.Fprintf(out, "Line %s could not be installed: %s\n", f.LineID, f.Error)
			}
			// A relay that was paused for this run is not kept down by it: it
			// comes back with what is installed, and the run stays as it is.
			resumed, err := riaResume(ws, wait, out)
			if err != nil {
				return err
			}
			if resumed {
				return errors.New("not every line of the confirmed run could be installed. The relay that was paused for it is running again with the lines that are installed, and the run stays as it is")
			}
			return errors.New("not every line could be installed; nothing was started")
		}
		lines = installed
	} else {
		if files, err := riaStagedFiles(ws); err != nil {
			return err
		} else if len(files) > 0 {
			fmt.Fprintln(out, "Lines are staged here that no administrator has confirmed. They are left as they are and not installed.")
		}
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
	statuses, err := riaStartRelay(ws, host, listen, lines, wait)
	if err != nil {
		return fmt.Errorf("%w\nSee %s", err, riaRelayLogPath(ws))
	}
	if m != nil {
		if err := riaRecordHandover(ws, host, m.Lines, lines); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "The relay is running at %s with %d line(s).\n", host.URL, len(lines))
	riaSayHealth(out, statuses, lines)
	return nil
}

// riaReportedLines is what a running relay serves, as lines, sorted by ID.
func riaReportedLines(statuses []ldrrelay.LineStatus) []riaLine {
	out := make([]riaLine, 0, len(statuses))
	for _, s := range statuses {
		out = append(out, riaLine{LineID: s.LineID, Digest: s.DescriptorDigest})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LineID < out[j].LineID })
	return out
}
