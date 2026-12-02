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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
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
	// errRIARelayKept reports a relay that was asked to stop and refused, and
	// goes on serving.
	errRIARelayKept = errors.New("the relay was not paused")
	// errRIAOtherListener reports that another process listens on the folder's
	// socket than the one a request was meant for. The request was not sent.
	errRIAOtherListener = errors.New("another process listens on this folder's relay socket")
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

// riaRelayLaunch is how this build starts a relay that it can stop and start
// again: detached from the command that started it, and told so in its
// environment. A relay started this way says so in its status and takes a
// request to stop on its local socket. A relay started any other way does
// neither, and its launcher keeps control of its life.
const (
	riaRelayLaunchEnv = "YIP_RELAY_LAUNCH"
	riaRelayDetached  = "detached"
)

// riaRelaySeen is one look at the relay of a folder: which process listens on
// the folder's local socket, as the system says, and what the relay says about
// itself, both from the same connection.
type riaRelaySeen struct {
	Peer   int
	Status ldrrelay.RelayAdminStatus
}

// riaRelayCall opens one connection to the folder's local socket, asks the
// system which process listens there, and sends one request on that same
// connection. answers is false when nothing listens. body, if not nil, is
// sent as JSON. With only set, the request is sent to that process and to no
// other: if the system names another listener, nothing is sent and the error
// is errRIAOtherListener.
func riaRelayCall(ws, method, path string, body any, only int) (peer, status int, raw []byte, answers bool, err error) {
	conn, err := net.DialTimeout("unix", ldrrelay.DefaultAdminSocketPath(riaRelayDir(ws)), 2*time.Second)
	if err != nil {
		return 0, 0, nil, false, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, 0, nil, true, errors.New("the relay's local socket is not a Unix socket")
	}
	if peer, err = riaPeerPID(uc); err != nil {
		return 0, 0, nil, true, err
	}
	if only != 0 && peer != only {
		return peer, 0, nil, true, errRIAOtherListener
	}
	var payload io.Reader
	if body != nil {
		enc, err := json.Marshal(body)
		if err != nil {
			return peer, 0, nil, true, err
		}
		payload = bytes.NewReader(enc)
	}
	req, err := http.NewRequest(method, "http://relay.local"+path, payload)
	if err != nil {
		return peer, 0, nil, true, err
	}
	req.Close = true
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if err := req.Write(conn); err != nil {
		return peer, 0, nil, true, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return peer, 0, nil, true, err
	}
	defer resp.Body.Close()
	if raw, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20)); err != nil {
		return peer, 0, nil, true, err
	}
	return peer, resp.StatusCode, raw, true, nil
}

// riaRelayLook looks at the relay of a folder once. answers is false when
// nothing listens on the folder's local socket: no relay runs. An error with
// answers set means something listens there that could not be read as a relay.
func riaRelayLook(ws string) (seen riaRelaySeen, answers bool, err error) {
	peer, status, raw, answers, err := riaRelayCall(ws, http.MethodGet, "/admin/v1/status", nil, 0)
	if err != nil {
		return riaRelaySeen{}, answers, err
	}
	if status != http.StatusOK {
		return riaRelaySeen{}, true, fmt.Errorf("its status answered HTTP %d", status)
	}
	seen.Peer = peer
	if err := json.Unmarshal(raw, &seen.Status); err != nil {
		return riaRelaySeen{}, true, fmt.Errorf("its status cannot be read: %w", err)
	}
	return seen, true, nil
}

// riaRelayPID returns the process that listens on the folder's local admin
// socket: the relay that runs from this folder, and no other process.
func riaRelayPID(ws string) (int, error) {
	seen, _, err := riaRelayLook(ws)
	return seen.Peer, err
}

// pausable says whether this agent can stop the relay it sees and start it
// again as it was. It can for a relay that this build's own launcher started
// detached, that says which process it is, and that is the process the system
// names as the listener. For every other relay the error says why not, and
// the relay is not touched.
func (seen riaRelaySeen) pausable() error {
	st := seen.Status
	if seen.Peer <= 1 || seen.Peer == os.Getpid() {
		return fmt.Errorf("the running relay's process could not be identified, so it is left running: the relay's local socket names process %d, which cannot be a relay", seen.Peer)
	}
	if st.PID == 0 || len(st.Instance) != 32 || !riaLowerHex(st.Instance) {
		return fmt.Errorf("the relay that runs from this folder (process %d) is from a build that cannot be asked to stop through its local socket, and this agent sends no signal to a process. It is left running. To replace it with this build, stop it where it was started and then run: yip relay start", seen.Peer)
	}
	if st.PID != seen.Peer {
		return fmt.Errorf("the process that listens on this folder's relay socket (%d) is not the relay that answers on it (which says it is process %d), so it is left running", seen.Peer, st.PID)
	}
	if st.Launch != riaRelayDetached {
		return fmt.Errorf("the relay that runs from this folder (process %d) was not started by `yip relay start` or by an agent. Whatever started it looks after it, and this agent could not start it again the same way, so it does not pause it. Nothing was changed", seen.Peer)
	}
	return nil
}

// riaOwner is what a process's control group says about who looks after it.
type riaOwner int

const (
	riaOwnerNone    riaOwner = iota // no service manager's unit holds the process
	riaOwnerScope                   // a scope: processes that something else started, such as a login session
	riaOwnerService                 // a service: the service manager started its processes and looks after them
	riaOwnerUnclear                 // inside the service manager's tree, and in no service or scope
	riaOwnerShared                  // a service or unclear group that this agent is in as well
)

// riaCgroupPath reads the content of /proc/<pid>/cgroup on Linux and returns
// the process's path in the service manager's hierarchy: the hierarchy named
// for systemd where there are several, the single one otherwise.
func riaCgroupPath(content string) (path string, found bool) {
	for _, line := range strings.Split(content, "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) != 3 {
			continue
		}
		switch {
		case f[1] == "name=systemd":
			return f[2], true
		case f[0] == "0" && f[1] == "" && !found:
			path, found = f[2], true
		}
	}
	return path, found
}

// riaCgroupOwner names the unit of the service manager that holds a process:
// the nearest path component, from the process's own group upwards, that is a
// service or a scope. A service may have groups of its own beneath it, so its
// unit need not be the last component; and a login scope may lie beneath the
// service of a user's own manager, where the scope is the nearer one and
// decides.
func riaCgroupOwner(content string) (unit string, owner riaOwner) {
	path, found := riaCgroupPath(content)
	if !found {
		// No hierarchy of a service manager: nothing here holds the process.
		return "", riaOwnerNone
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	units := false
	for i := len(parts) - 1; i >= 0; i-- {
		switch c := parts[i]; {
		case strings.HasSuffix(c, ".service"):
			return c, riaOwnerService
		case strings.HasSuffix(c, ".scope"):
			return c, riaOwnerScope
		case strings.HasSuffix(c, ".slice"):
			units = true
		}
	}
	if units {
		return path, riaOwnerUnclear
	}
	return "", riaOwnerNone
}

// riaKeptBy decides from the control-group records of the relay and of this
// agent whether pausing the relay would take it away from something that
// looks after it. A relay that this agent starts lies in the agent's own
// group. So a relay in a service's group stays with that service only if the
// agent is in the very same group; in any other case it would leave it.
func riaKeptBy(relay, self string) (unit string, owner riaOwner) {
	unit, owner = riaCgroupOwner(relay)
	if owner != riaOwnerService && owner != riaOwnerUnclear {
		return unit, owner
	}
	there, _ := riaCgroupPath(relay)
	if here, found := riaCgroupPath(self); found && here == there {
		return unit, riaOwnerShared
	}
	return unit, owner
}

// riaRelayKeeper refuses a relay that something on the host looks after in a
// way this agent would undo by starting the relay again itself.
func riaRelayKeeper(pid int) error {
	relay, err := riaCgroupRecord(pid)
	if err != nil {
		return fmt.Errorf("this agent could not read which service, if any, looks after the relay that runs from this folder (process %d): %w. It does not pause a relay that it may not be able to start again the same way. Nothing was changed", pid, err)
	}
	self, _ := riaCgroupRecord(os.Getpid())
	switch unit, owner := riaKeptBy(relay, self); owner {
	case riaOwnerService:
		return fmt.Errorf("the relay that runs from this folder (process %d) belongs to the service %s on this host. This agent would stop it and then start it again itself, outside that service, which would no longer look after it. It does not pause it. Maintenance of a relay that a service runs is not built. Nothing was changed", pid, unit)
	case riaOwnerUnclear:
		return fmt.Errorf("this agent could not establish that nothing else on this host looks after the relay that runs from this folder (process %d, control group %q). It does not pause a relay that it may not be able to start again the same way. Nothing was changed", pid, unit)
	}
	return nil
}

// riaStopRelay asks the relay that was shown to stop, and waits until its
// process is gone and the folder's local socket no longer answers. The request
// goes over the folder's socket, on a connection whose other end the system
// names as that process, and carries the instance the relay reported when it
// was shown: no signal is sent to a process number. It never forces: a relay
// that does not stop in time is left as it is, and that is the error.
//
// errRIARelayKept means the relay refused and goes on serving. A process that
// is gone has closed its socket, so if a relay answers from the folder after
// that, it is another one, started by something else on the host:
// errRIARelayStartedAgain.
func riaStopRelay(ws string, seen riaRelaySeen, wait time.Duration) error {
	pid := seen.Peer
	_, status, raw, answers, err := riaRelayCall(ws, http.MethodPost, "/admin/v1/stop", map[string]string{"instance": seen.Status.Instance}, pid)
	switch {
	case !answers:
		// Nothing listens any more. Whether the process is gone is seen below.
	case errors.Is(err, errRIAOtherListener):
		// Nothing was sent.
		return fmt.Errorf("process %d is no longer the relay that runs from this folder: %w", pid, errRIARelayKept)
	case err != nil:
		// The request may have arrived. A relay that accepted it stops whether
		// or not its answer came back, so what it does now decides.
	case status == http.StatusOK:
		var reply struct {
			OK       bool   `json:"ok"`
			PID      int    `json:"pid"`
			Instance string `json:"instance"`
		}
		if json.Unmarshal(raw, &reply) != nil || !reply.OK || reply.PID != pid || reply.Instance != seen.Status.Instance {
			return fmt.Errorf("the relay (process %d) gave an answer to the request to stop that is not its own: %w", pid, errRIARelayKept)
		}
	default:
		return fmt.Errorf("the relay (process %d) did not take the request to stop (HTTP %d: %s): %w", pid, status, strings.TrimSpace(string(raw)), errRIARelayKept)
	}
	deadline := time.Now().Add(wait)
	for {
		gone := errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
		next, answers, _ := riaRelayLook(ws)
		if gone && !answers {
			return nil
		}
		if gone {
			who := "another process"
			if next.Peer != 0 {
				who = fmt.Sprintf("another process (%d)", next.Peer)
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
	seen, answers, err := riaRelayLook(ws)
	if !answers {
		// Nothing listens on the folder's local socket: no relay runs.
		switch {
		case marked:
			fmt.Fprintln(out, "This folder's relay was paused for maintenance and is not running. It is started again when this agent finishes or is cancelled.")
		case o.Maintenance:
			fmt.Fprintln(out, "No relay is running from this folder, so there is nothing to pause.")
		}
		return marked, nil
	}
	if err != nil {
		return false, fmt.Errorf("something listens on this folder's relay socket and could not be identified as the folder's relay, so it is left as it is: %w", err)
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
	// Everything that makes this relay one the agent must not pause is looked
	// at now, before anybody is asked and before anything is written: a relay
	// it cannot ask to stop, one it did not start itself, and one that a
	// service on the host looks after.
	if err := seen.pausable(); err != nil {
		return false, err
	}
	if err := riaRelayKeeper(seen.Peer); err != nil {
		return false, err
	}
	fmt.Fprintf(out, "A relay is running from this folder at %s (process %d), with %d line(s):\n", host.URL, seen.Peer, len(seen.Status.Lines))
	for _, l := range seen.Status.Lines {
		fmt.Fprintf(out, "  %s\n", l.LineID)
	}
	fmt.Fprintln(out, "Maintenance pauses it. Desks on these lines are disconnected until it is started again, and then reconnect by themselves.")
	fmt.Fprintf(out, "When this agent finishes or is cancelled, the relay is started again, with this build, as:\n  yip relay %s\n", strings.Join(host.serveArgs(riaRelayDir(ws), relayListen), " "))
	if o.Confirm == nil || !riaAsk(ctx, o.Confirm, "Type yes to pause the relay: ") {
		return false, errors.New("the relay was not paused, and nothing was changed")
	}
	// The answer may have taken a while. Only the relay that was shown is asked
	// to stop: the same process on the folder's socket, and the same instance
	// of the relay in it.
	gone := fmt.Errorf("process %d is no longer the relay that runs from this folder, so nothing was paused and nothing was changed. Run this again", seen.Peer)
	if now, answers, err := riaRelayLook(ws); !answers || err != nil || now.Peer != seen.Peer || now.Status.Instance != seen.Status.Instance {
		return false, gone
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
	if err := riaStopRelay(ws, seen, o.Times.RelayDown); err != nil {
		switch {
		case errors.Is(err, errRIARelayKept):
			// The relay goes on serving, so none is owed a start.
			return false, errors.Join(fmt.Errorf("%w, and nothing was changed. Run this again", err), riaClearPaused(ws))
		case errors.Is(err, errRIARelayStartedAgain):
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
