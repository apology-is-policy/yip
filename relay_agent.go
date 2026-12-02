package main

// The relay installation agent: `yip relay agent`.
//
// A person starts it by hand on the host, under an ordinary login. It accepts
// one administrator, named on its command line by a public key, and does a
// short fixed list of things inside one folder: make the relay's TLS identity,
// take signed lines, install them, start the relay, and exit. There is no
// operation that takes a path, a command or a file name.
//
// The design, and what the agent does not protect against, is written down in
// docs/TEAM-SETUP-TECHNICAL.md sections 4 and 6.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
	"github.com/apology-is-policy/yip/ldrstore"
)

const (
	// riaProtocol is the agent's own protocol number. A board that expects
	// another number refuses.
	riaProtocol = 1
	// riaTeamSetupProfile names what team setup needs from the relay this
	// executable starts, on top of the wire version. Profile 1 is the
	// relay-quoted pairing deadline (ldrrelay's PairDeadline) with a ceiling
	// of 48 hours (ldrrelay.MaxPairTTL). A test holds the number to both.
	riaTeamSetupProfile = 1

	riaALPN        = "yip-ria/1"
	riaScheme      = "yip-ria://"
	riaOwnerPrefix = "yip-admin:"

	riaMaxConns      = 4
	riaMaxLineBody   = 1 << 20
	riaMaxSmallBody  = 4 << 10
	riaMaxHeaderSize = 8 << 10
	// riaMaxRunLines is how many lines one run can stage and confirm. The
	// bound on the finish request holds that many lines with the longest line
	// ID the protocol allows, so what is staged can always be confirmed.
	riaMaxRunLines   = 256
	riaMaxFinishBody = 64 << 10
	riaMaxManifest   = riaMaxFinishBody + riaMaxSmallBody

	riaStageFresh      = "fresh"
	riaStageIdentity   = "identity"
	riaStageStaged     = "staged"
	riaStageCommitting = "committing"
	riaStageHandedOver = "handed-over"
)

// riaTimes are the agent's bounds. Tests shorten them.
type riaTimes struct {
	Handshake time.Duration // a TLS handshake
	Head      time.Duration // a request's head
	Body      time.Duration // a request's body
	Reply     time.Duration // writing a reply
	ConnIdle  time.Duration // a connection between requests
	Idle      time.Duration // the agent without an authenticated request
	RelayUp   time.Duration // the started relay reporting its lines
	RelayDown time.Duration // a relay paused for maintenance being gone
	Drain     time.Duration // open connections finishing before the port changes hands
}

func riaDefaultTimes() riaTimes {
	return riaTimes{
		Handshake: 10 * time.Second,
		Head:      10 * time.Second,
		Body:      30 * time.Second,
		Reply:     30 * time.Second,
		ConnIdle:  60 * time.Second,
		Idle:      15 * time.Minute,
		RelayUp:   30 * time.Second,
		RelayDown: 30 * time.Second,
		Drain:     5 * time.Second,
	}
}

// riaLine names an installed or staged line.
type riaLine struct {
	LineID string `json:"line_id"`
	Digest string `json:"descriptor_digest"`
}

// riaState is the answer to GET /v1/state.
type riaState struct {
	AgentProtocol    int         `json:"agent_protocol"`
	Build            string      `json:"build"`
	Revision         string      `json:"revision"`
	RelayProtocol    uint64      `json:"relay_protocol"`
	TeamSetupProfile int         `json:"team_setup_profile"`
	Stage            string      `json:"stage"`
	RelayRunning     bool        `json:"relay_running"`
	RelayPaused      bool        `json:"relay_paused"`
	Relay            *wizardHost `json:"relay,omitempty"`
	Installed        []riaLine   `json:"lines_installed"`
	Staged           []riaLine   `json:"lines_staged"`
	// Confirmed is the list finish was accepted for, from the stage
	// committing on. Before that it is empty.
	Confirmed []riaLine `json:"lines_confirmed"`
}

// riaFailure is one line that could not be installed.
type riaFailure struct {
	LineID string `json:"line_id"`
	Error  string `json:"error"`
}

// riaHandover is the answer to POST /v1/finish. Confirmed is the list the run
// was confirmed for. With Done set, every confirmed line is installed and the
// agent is about to start the relay; Relay and Lines say what to expect from
// it, and Lines is everything the relay's store holds, which may be more than
// this run confirmed. The relay is not up yet when this is sent. With Done
// unset, Failed names every confirmed line that is not installed.
type riaHandover struct {
	Done      bool         `json:"done"`
	Relay     wizardHost   `json:"relay"`
	Confirmed []riaLine    `json:"confirmed"`
	Lines     []riaLine    `json:"lines"`
	Failed    []riaFailure `json:"failed,omitempty"`
}

// riaResult is what the agent leaves in the workspace at the end of a run.
type riaResult struct {
	Stage     string     `json:"stage"`
	Relay     wizardHost `json:"relay"`
	Confirmed []riaLine  `json:"confirmed"`
	Lines     []riaLine  `json:"lines"`
	AtMS      int64      `json:"at_ms"`
}

// riaManifest is the record of a confirmed run: the relay identity and the
// lines, by ID and descriptor digest, that finish was accepted for. It is
// written once, at the point of no return, and never changed. A run is
// complete when the relay's store holds every line in it, and not before.
type riaManifest struct {
	V     int        `json:"v"`
	Relay wizardHost `json:"relay"`
	Lines []riaLine  `json:"lines"`
}

type riaErrorBody struct {
	Code    string `json:"error"`
	Message string `json:"message"`
}

// Workspace layout. Everything the agent writes is under the workspace that
// was fixed when it started.
func riaAgentDir(ws string) string     { return filepath.Join(ws, "agent") }
func riaStagedDir(ws string) string    { return filepath.Join(ws, "agent", "staged") }
func riaMarkerPath(ws string) string   { return filepath.Join(ws, "agent", "committing") }
func riaResultPath(ws string) string   { return filepath.Join(ws, "agent", "result.json") }
func riaRelayLogPath(ws string) string { return filepath.Join(ws, "agent", "relay.log") }
func riaListenPath(ws string) string   { return filepath.Join(ws, "agent", "relay-listen") }
func riaRelayDir(ws string) string     { return filepath.Join(ws, "relay") }
func riaHostPath(ws string) string     { return filepath.Join(ws, "host.yip") }

// riaLockWorkspace takes the workspace's guard without waiting. It is the
// same guard the wizard's host steps and accept-handover take, so one program
// at a time writes in a workspace.
func riaLockWorkspace(ws string) (func(), error) {
	unlock, err := fileGuardMode(filepath.Join(ws, ".wizard"), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return nil, errors.New("another yip program is working in this folder; wait for it to finish, or stop it")
	}
	return unlock, err
}

// riaPrepareWorkspace makes the workspace if it is not there and requires that
// it is private to this login.
func riaPrepareWorkspace(ws string) error {
	if err := os.MkdirAll(ws, 0o700); err != nil {
		return err
	}
	fi, err := os.Stat(ws)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a folder", ws)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s can be read or changed by other logins; run: chmod 700 %s", ws, shellQuote(ws))
	}
	return nil
}

// riaClaimWorkspace requires a folder that is a relay host's already, or one
// that nothing has used yet, and marks it as a relay host's. The mark is the
// same file the commands that work on a host folder look for today.
func riaClaimWorkspace(ws string) error {
	rolePath := filepath.Join(ws, "role")
	exists, err := wizardExists(rolePath)
	if err != nil {
		return err
	}
	if !exists {
		entries, err := os.ReadDir(ws)
		if err != nil {
			return err
		}
		for _, e := range entries {
			// The guard's own file, and the scratch folder a first start that
			// was stopped early may have left.
			if n := e.Name(); n != ".wizard.lock" && n != ".tmp" {
				return fmt.Errorf("%s is not empty and is not a relay folder; choose an empty folder", ws)
			}
		}
	}
	if err := wizardSave(rolePath, []byte("host")); err != nil {
		return fmt.Errorf("%s belongs to another yip workflow: %w", ws, err)
	}
	return nil
}

// riaLoadHost reads the relay's identity record. found is false when the
// workspace has none yet.
func riaLoadHost(ws string) (h wizardHost, found bool, err error) {
	exists, err := wizardExists(riaHostPath(ws))
	if err != nil || !exists {
		return wizardHost{}, false, err
	}
	if err := wizardLoad(riaHostPath(ws), &h); err != nil {
		return wizardHost{}, false, err
	}
	if _, err := h.origin(); err != nil {
		return wizardHost{}, false, err
	}
	return h, true, nil
}

// riaStagedFiles lists the staged descriptors, sorted by name.
func riaStagedFiles(ws string) ([]string, error) {
	entries, err := os.ReadDir(riaStagedDir(ws))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || !strings.HasSuffix(name, ".cbor") {
			continue
		}
		if id, err := hex.DecodeString(strings.TrimSuffix(name, ".cbor")); err != nil || len(id) == 0 {
			continue
		}
		out = append(out, filepath.Join(riaStagedDir(ws), name))
	}
	sort.Strings(out)
	return out, nil
}

// riaReadBounded reads a file the agent wrote itself, with the same bound that
// applied when it arrived.
func riaReadBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return raw, nil
}

// riaVerifyStaged verifies one staged descriptor again: a signed creation
// descriptor for the line its file is named after, on this host's relay. A
// staged file is never trusted because of where it lies.
func riaVerifyStaged(raw []byte, lineID string, origin ldrcrypto.RelayOrigin) (riaLine, error) {
	d, cd, _, _, err := ldrcrypto.VerifyCreationDescriptor(raw)
	if err != nil {
		return riaLine{}, fmt.Errorf("does not verify: %w", err)
	}
	if hex.EncodeToString(d.LineID) != lineID {
		return riaLine{}, errors.New("names another line")
	}
	if !d.RelayOrigin.Equal(origin) {
		return riaLine{}, errors.New("names another relay identity")
	}
	return riaLine{LineID: lineID, Digest: hex.EncodeToString(cd[:])}, nil
}

// riaStagedLines verifies every staged descriptor again and returns what is
// staged, sorted by line ID.
func riaStagedLines(ws string, host wizardHost) ([]riaLine, error) {
	files, err := riaStagedFiles(ws)
	if err != nil {
		return nil, err
	}
	origin, err := host.origin()
	if err != nil {
		return nil, err
	}
	var lines []riaLine
	for _, f := range files {
		raw, err := riaReadBounded(f, riaMaxLineBody)
		if err != nil {
			return nil, err
		}
		line, err := riaVerifyStaged(raw, strings.TrimSuffix(filepath.Base(f), ".cbor"), origin)
		if err != nil {
			return nil, fmt.Errorf("staged line %s %w", filepath.Base(f), err)
		}
		lines = append(lines, line)
	}
	return lines, nil
}

// riaCheckLines requires a list of one to riaMaxRunLines distinct lines, each
// a line ID and a descriptor digest in lower-case hex, and returns it sorted
// by line ID.
func riaCheckLines(lines []riaLine) ([]riaLine, error) {
	if len(lines) == 0 {
		return nil, errors.New("no line is named")
	}
	if len(lines) > riaMaxRunLines {
		return nil, fmt.Errorf("more than %d lines", riaMaxRunLines)
	}
	out := append([]riaLine(nil), lines...)
	sort.Slice(out, func(i, j int) bool { return out[i].LineID < out[j].LineID })
	for i, l := range out {
		// A line ID is 16 to 64 bytes, a digest 32.
		if !riaLowerHex(l.LineID) || len(l.LineID)%2 != 0 || len(l.LineID) < 32 || len(l.LineID) > 128 {
			return nil, fmt.Errorf("%q is not a line ID", l.LineID)
		}
		if !riaLowerHex(l.Digest) || len(l.Digest) != 64 {
			return nil, fmt.Errorf("line %s has no descriptor digest of 64 hex digits", l.LineID)
		}
		if i > 0 && out[i-1].LineID == l.LineID {
			return nil, fmt.Errorf("line %s is named twice", l.LineID)
		}
	}
	return out, nil
}

// riaLowerHex reports whether s is lower-case hex digits and nothing else.
func riaLowerHex(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// riaSameLineSet reports whether two checked, sorted lists name the same lines
// with the same descriptors.
func riaSameLineSet(a, b []riaLine) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// riaConfirmable requires that a list to confirm is exactly what the folder
// holds for it: every staged line is in the list, and every line in the list
// is installed, or else staged, with the descriptor that is named. A line that
// is installed counts as it is installed, whatever is staged beside it:
// installing never replaces a line, so a run that named another descriptor
// for it could never complete.
func riaConfirmable(want, staged, installed []riaLine) error {
	inStore, inStage := map[string]string{}, map[string]string{}
	for _, l := range installed {
		inStore[l.LineID] = l.Digest
	}
	for _, l := range staged {
		inStage[l.LineID] = l.Digest
	}
	named := map[string]bool{}
	for _, l := range want {
		named[l.LineID] = true
		digest, ok := inStore[l.LineID]
		if !ok {
			digest, ok = inStage[l.LineID]
		}
		switch {
		case !ok:
			return fmt.Errorf("line %s is neither staged nor installed here", l.LineID)
		case digest != l.Digest:
			return fmt.Errorf("line %s is here with another descriptor than the one named", l.LineID)
		}
	}
	for _, l := range staged {
		if !named[l.LineID] {
			return fmt.Errorf("line %s is staged here and was not named", l.LineID)
		}
	}
	return nil
}

// riaSave writes a file create-only and makes it durable. Tests replace it to
// stand for a disk that fails at that moment.
var riaSave = wizardSave

// riaSyncDir makes a folder's entries durable. Tests watch it.
var riaSyncDir = wizardSyncDir

// riaLoadManifest reads the record of a confirmed run. found is false when
// the folder has none. A record that is there and cannot be read is an error:
// it is never taken for "no run was confirmed".
func riaLoadManifest(ws string) (m riaManifest, found bool, err error) {
	raw, err := riaReadBounded(riaMarkerPath(ws), riaMaxManifest)
	if errors.Is(err, os.ErrNotExist) {
		return riaManifest{}, false, nil
	}
	if err != nil {
		return riaManifest{}, false, err
	}
	bad := fmt.Errorf("%s is not the record of a confirmed run; this needs a person to look at it", riaMarkerPath(ws))
	if err := riaDecodeStrict(raw, &m); err != nil || m.V != 1 {
		return riaManifest{}, false, bad
	}
	if _, err := m.Relay.origin(); err != nil {
		return riaManifest{}, false, bad
	}
	if m.Lines, err = riaCheckLines(m.Lines); err != nil {
		return riaManifest{}, false, bad
	}
	return m, true, nil
}

// riaLoadRun reads the record of a confirmed run for a folder whose relay
// identity is host, and requires that the run was confirmed for that identity.
// It returns nil when no run is confirmed.
func riaLoadRun(ws string, host wizardHost) (*riaManifest, error) {
	m, found, err := riaLoadManifest(ws)
	if err != nil || !found {
		return nil, err
	}
	if m.Relay != host {
		return nil, fmt.Errorf("the run confirmed in %s names another relay identity than the folder's; this needs a person to look at it", ws)
	}
	return &m, nil
}

// riaConfirmedDescriptor returns the staged descriptor of a confirmed line: the
// exact one that was confirmed, verified again, or an error that says what is
// wrong with it.
func riaConfirmedDescriptor(ws string, origin ldrcrypto.RelayOrigin, l riaLine) ([]byte, error) {
	raw, err := riaReadBounded(filepath.Join(riaStagedDir(ws), l.LineID+".cbor"), riaMaxLineBody)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("its staged descriptor is missing")
	}
	if err != nil {
		return nil, err
	}
	got, err := riaVerifyStaged(raw, l.LineID, origin)
	if err != nil {
		return nil, fmt.Errorf("its staged descriptor %w", err)
	}
	if got.Digest != l.Digest {
		return nil, errors.New("its staged descriptor is not the one that was confirmed")
	}
	return raw, nil
}

// riaStagedOf lists the confirmed lines whose exact descriptor is staged.
func riaStagedOf(ws string, m riaManifest) []riaLine {
	out := []riaLine{}
	origin, err := m.Relay.origin()
	if err != nil {
		return out
	}
	for _, l := range m.Lines {
		if _, err := riaConfirmedDescriptor(ws, origin, l); err == nil {
			out = append(out, l)
		}
	}
	return out
}

// riaInstalledLines lists the lines in the relay's store. It opens the store,
// so the relay must not be running. Nothing is created for a workspace that
// has no store yet.
func riaInstalledLines(ws string) ([]riaLine, error) {
	if exists, err := wizardExists(filepath.Join(riaRelayDir(ws), "lines")); err != nil || !exists {
		return nil, err
	}
	st, err := ldrstore.OpenFileStore(riaRelayDir(ws))
	if err != nil {
		return nil, err
	}
	defer st.Close()
	eng, err := ldrrelay.NewRelayEngine(st, ldrrelay.DefaultClockConfig(), nil)
	if err != nil {
		return nil, err
	}
	return riaEngineLines(eng), nil
}

func riaEngineLines(eng *ldrrelay.RelayEngine) []riaLine {
	var out []riaLine
	for _, s := range eng.Status() {
		id, err := hex.DecodeString(s.LineID)
		if err != nil {
			continue
		}
		if _, cd, _, ok := eng.LineDescriptor(id); ok {
			out = append(out, riaLine{LineID: s.LineID, Digest: hex.EncodeToString(cd[:])})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LineID < out[j].LineID })
	return out
}

// riaInstallConfirmed makes the relay's store hold every line of a confirmed
// run, with the store's own provisioning, and closes the store again. A line
// that is installed with the confirmed descriptor is satisfied; any other is
// installed from its staged descriptor, which has to be the exact one that was
// confirmed. Staged files the run did not confirm are not looked at. The call
// is safe to repeat.
//
// installed is what the store holds afterwards. failed names every confirmed
// line the store does not hold with the confirmed descriptor: the run is
// complete when failed is empty, and only then.
func riaInstallConfirmed(ws string, m riaManifest) (installed []riaLine, failed []riaFailure, err error) {
	origin, err := m.Relay.origin()
	if err != nil {
		return nil, nil, err
	}
	// A prior attempt may have linked the confirmation file and then failed
	// to sync its directory. A retry in that process, or a new process on
	// the same boot, can still read the link. Make it durable before the
	// relay store acquires any part of the confirmed run.
	if err := riaSyncDir(riaAgentDir(ws)); err != nil {
		return nil, nil, fmt.Errorf("cannot sync the confirmed run before installing lines: %w", err)
	}
	st, err := ldrstore.OpenFileStore(riaRelayDir(ws))
	if err != nil {
		return nil, nil, fmt.Errorf("the relay's store cannot be opened (is a relay running in this folder?): %w", err)
	}
	defer st.Close()
	eng, err := ldrrelay.NewRelayEngine(st, ldrrelay.DefaultClockConfig(), nil)
	if err != nil {
		return nil, nil, err
	}
	why := map[string]string{}
	for _, l := range m.Lines {
		id, _ := hex.DecodeString(l.LineID)
		if _, cd, _, ok := eng.LineDescriptor(id); ok {
			if hex.EncodeToString(cd[:]) != l.Digest {
				why[l.LineID] = "this line is already installed with another descriptor"
			}
			continue
		}
		raw, err := riaConfirmedDescriptor(ws, origin, l)
		if err != nil {
			why[l.LineID] = err.Error()
			continue
		}
		if _, err := riaProvision(eng, raw); err != nil {
			why[l.LineID] = err.Error()
		}
	}
	// What counts is what the store holds now, whatever each step reported.
	installed = riaEngineLines(eng)
	have := map[string]string{}
	for _, l := range installed {
		have[l.LineID] = l.Digest
	}
	for _, l := range m.Lines {
		reason, bad := why[l.LineID]
		if !bad && have[l.LineID] != l.Digest {
			reason, bad = "the store does not hold this line after installing it", true
		}
		if bad {
			failed = append(failed, riaFailure{LineID: l.LineID, Error: reason})
		}
	}
	return installed, failed, nil
}

// riaProvision is the store's own provisioning. Tests replace it to make one
// line fail.
var riaProvision = func(eng *ldrrelay.RelayEngine, raw []byte) (ldrstore.ProvisionedLine, error) {
	return eng.Provision(raw)
}

// riaClearRun removes what a finished or abandoned run staged. The relay's
// identity and its store are not touched.
//
// The staged files go first, and their removal is made durable before the
// record of the confirmed run is removed. A crash in between leaves a record
// whose lines are all installed, which the next start completes; the other
// order could bring an abandoned stage back without its record.
func riaClearRun(ws string) error {
	files, err := riaStagedFiles(ws)
	if err != nil {
		return err
	}
	for _, f := range files {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := riaSyncDir(riaStagedDir(ws)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(riaMarkerPath(ws)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return riaSyncDir(riaAgentDir(ws))
}

// riaRelayRunning reports whether a relay answers on the workspace's local
// admin socket.
func riaRelayRunning(ws string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err := ldrrelay.ReadAdminStatus(ctx, ldrrelay.DefaultAdminSocketPath(riaRelayDir(ws)))
	return err == nil
}

// riaReadStage reads the stage of a run from what is in the workspace. A
// record of a confirmed run means committing whether or not it can be read;
// reading it is riaLoadRun's part.
func riaReadStage(ws string) (string, error) {
	if recorded, err := wizardExists(riaMarkerPath(ws)); err != nil {
		return "", err
	} else if recorded {
		return riaStageCommitting, nil
	}
	files, err := riaStagedFiles(ws)
	if err != nil {
		return "", err
	}
	if len(files) > 0 {
		return riaStageStaged, nil
	}
	if _, found, err := riaLoadHost(ws); err != nil {
		return "", err
	} else if found {
		return riaStageIdentity, nil
	}
	return riaStageFresh, nil
}

func riaRevision() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" {
			return s.Value
		}
	}
	return ""
}

// riaExit is why the agent's serving ends.
type riaExit int

const (
	riaExitNone riaExit = iota
	riaExitHandover
	riaExitAbort
	riaExitIdle
)

// riaAgent is one running agent.
type riaAgent struct {
	ws    string
	times riaTimes
	out   io.Writer
	// paused: the folder's relay was stopped for maintenance and is owed a
	// start when this agent ends without handing over.
	paused bool

	// op admits one changing operation at a time. A second is answered busy.
	op sync.Mutex

	mu        sync.Mutex
	stage     string
	host      *wizardHost
	installed []riaLine
	// confirmed is the record of the run finish was accepted for. It is set
	// with the stage committing and is the same as the file on the disk.
	confirmed *riaManifest
	exit      riaExit
	exitCh    chan struct{}
	lastSeen  time.Time
}

func (a *riaAgent) snapshot() (stage string, host *wizardHost, installed []riaLine) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.host != nil {
		h := *a.host
		host = &h
	}
	return a.stage, host, append([]riaLine(nil), a.installed...)
}

func (a *riaAgent) setStage(stage string) {
	a.mu.Lock()
	a.stage = stage
	a.mu.Unlock()
}

// run returns the record of the confirmed run, or nil before finish was
// accepted.
func (a *riaAgent) run() *riaManifest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.confirmed
}

// commit takes the agent past the point of no return, with the record that is
// on the disk.
func (a *riaAgent) commit(m *riaManifest) {
	a.mu.Lock()
	a.stage, a.confirmed = riaStageCommitting, m
	a.mu.Unlock()
}

// end asks the serving loop to stop. The first reason wins.
func (a *riaAgent) end(why riaExit) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.exit == riaExitNone {
		a.exit = why
		close(a.exitCh)
	}
}

func (a *riaAgent) touch() {
	a.mu.Lock()
	a.lastSeen = time.Now()
	a.mu.Unlock()
}

func (a *riaAgent) reply(w http.ResponseWriter, status int, v any) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(a.times.Reply))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *riaAgent) refuse(w http.ResponseWriter, status int, code, message string) {
	a.reply(w, status, riaErrorBody{Code: code, Message: message})
}

// body reads a request body under its bound and its deadline.
func (a *riaAgent) body(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(a.times.Body))
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			a.refuse(w, http.StatusRequestEntityTooLarge, "too-large", fmt.Sprintf("the request body exceeds %d bytes", limit))
		} else {
			a.refuse(w, http.StatusBadRequest, "bad-request", "the request body could not be read")
		}
		return nil, false
	}
	return raw, true
}

// handler is the whole list of what the agent does. Every connection that
// reaches it has proven the administrator's key.
func (a *riaAgent) handler() http.Handler {
	routes := map[string]struct {
		method string
		fn     func(http.ResponseWriter, *http.Request)
	}{
		"/v1/state":    {http.MethodGet, a.handleState},
		"/v1/identity": {http.MethodPost, a.handleIdentity},
		"/v1/line":     {http.MethodPost, a.handleLine},
		"/v1/finish":   {http.MethodPost, a.handleFinish},
		"/v1/abort":    {http.MethodPost, a.handleAbort},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.touch()
		route, ok := routes[r.URL.Path]
		if !ok || r.URL.RawQuery != "" {
			a.refuse(w, http.StatusNotFound, "not-found", "the agent has no such operation")
			return
		}
		if r.Method != route.method {
			a.refuse(w, http.StatusMethodNotAllowed, "method", "wrong method for this operation")
			return
		}
		route.fn(w, r)
	})
}

// begin admits one changing operation, in one of the stages it is allowed in.
func (a *riaAgent) begin(w http.ResponseWriter, allowed ...string) (stage string, ok bool) {
	if !a.op.TryLock() {
		a.refuse(w, http.StatusServiceUnavailable, "busy", "another operation is running; ask again when it has finished")
		return "", false
	}
	stage, _, _ = a.snapshot()
	for _, s := range allowed {
		if s == stage {
			return stage, true
		}
	}
	a.op.Unlock()
	a.refuse(w, http.StatusConflict, "stage", fmt.Sprintf("not possible in stage %q", stage))
	return "", false
}

func (a *riaAgent) handleState(w http.ResponseWriter, _ *http.Request) {
	stage, host, installed := a.snapshot()
	st := riaState{
		AgentProtocol:    riaProtocol,
		Build:            serverVersion,
		Revision:         riaRevision(),
		RelayProtocol:    ldrcrypto.ProtocolVersion,
		TeamSetupProfile: riaTeamSetupProfile,
		Stage:            stage,
		RelayRunning:     riaRelayRunning(a.ws),
		RelayPaused:      a.paused,
		Relay:            host,
		Installed:        installed,
		Staged:           []riaLine{},
		Confirmed:        []riaLine{},
	}
	if st.Installed == nil {
		st.Installed = []riaLine{}
	}
	switch m := a.run(); {
	case m != nil:
		// From committing on the state always answers: it is what a board asks
		// when a finish did not complete. Staged is then every confirmed line
		// whose exact descriptor is still there to install from.
		st.Confirmed = m.Lines
		st.Staged = riaStagedOf(a.ws, *m)
	case host != nil:
		staged, err := riaStagedLines(a.ws, *host)
		if err != nil {
			a.refuse(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		if staged != nil {
			st.Staged = staged
		}
	}
	a.reply(w, http.StatusOK, st)
}

func (a *riaAgent) handleIdentity(w http.ResponseWriter, r *http.Request) {
	raw, ok := a.body(w, r, riaMaxSmallBody)
	if !ok {
		return
	}
	var req struct {
		URL    string `json:"url"`
		Tunnel bool   `json:"tunnel"`
	}
	if err := riaDecodeStrict(raw, &req); err != nil {
		a.refuse(w, http.StatusBadRequest, "bad-request", "expected {\"url\": …, \"tunnel\": …}")
		return
	}
	want := wizardHost{Version: 1, URL: req.URL, Tunnel: req.Tunnel, Pin: strings.Repeat("00", 32)}
	if _, err := want.origin(); err != nil {
		a.refuse(w, http.StatusBadRequest, "bad-request", "not an address a relay can have: "+err.Error())
		return
	}
	u, err := url.Parse(req.URL)
	if err != nil || u.Hostname() == "" {
		a.refuse(w, http.StatusBadRequest, "bad-request", "not an address a relay can have")
		return
	}
	if _, ok := a.begin(w, riaStageFresh, riaStageIdentity, riaStageStaged); !ok {
		return
	}
	defer a.op.Unlock()

	if _, host, _ := a.snapshot(); host != nil {
		if host.URL != req.URL || host.Tunnel != req.Tunnel {
			a.refuse(w, http.StatusConflict, "other-address", "this host's relay already has the address "+host.URL)
			return
		}
		a.reply(w, http.StatusOK, *host)
		return
	}
	tlsDir := filepath.Join(riaRelayDir(a.ws), "tls")
	pin, err := ldrrelay.InitSelfSignedCert(filepath.Join(tlsDir, "server.crt"), filepath.Join(tlsDir, "server.key"), []string{u.Hostname()})
	if err != nil {
		a.refuse(w, http.StatusInternalServerError, "internal", "the relay's TLS identity could not be made: "+err.Error())
		return
	}
	want.Pin = hex.EncodeToString(pin[:])
	if err := wizardRecord(riaHostPath(a.ws), want); err != nil {
		a.refuse(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	a.mu.Lock()
	a.host = &want
	if a.stage == riaStageFresh {
		a.stage = riaStageIdentity
	}
	a.mu.Unlock()
	a.reply(w, http.StatusOK, want)
}

func (a *riaAgent) handleLine(w http.ResponseWriter, r *http.Request) {
	raw, ok := a.body(w, r, riaMaxLineBody)
	if !ok {
		return
	}
	d, cd, _, _, err := ldrcrypto.VerifyCreationDescriptor(raw)
	if err != nil {
		a.refuse(w, http.StatusBadRequest, "invalid-line", "not a signed line: "+err.Error())
		return
	}
	stage, ok := a.begin(w, riaStageIdentity, riaStageStaged, riaStageCommitting)
	if !ok {
		return
	}
	defer a.op.Unlock()

	_, host, installed := a.snapshot()
	origin, err := host.origin()
	if err != nil {
		a.refuse(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	if !d.RelayOrigin.Equal(origin) {
		a.refuse(w, http.StatusConflict, "other-relay", "the signed line names another relay identity than this host's")
		return
	}
	line := riaLine{LineID: hex.EncodeToString(d.LineID), Digest: hex.EncodeToString(cd[:])}
	if stage == riaStageCommitting {
		a.lineAgain(w, raw, line, installed)
		return
	}
	for _, have := range installed {
		if have.LineID != line.LineID {
			continue
		}
		if have.Digest != line.Digest {
			a.refuse(w, http.StatusConflict, "line-exists", "this line is already installed with another descriptor")
			return
		}
		a.reply(w, http.StatusOK, line)
		return
	}
	if err := os.MkdirAll(riaStagedDir(a.ws), 0o700); err != nil {
		a.refuse(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	path := filepath.Join(riaStagedDir(a.ws), line.LineID+".cbor")
	if old, err := riaReadBounded(path, riaMaxLineBody); err == nil {
		if !bytes.Equal(old, raw) {
			a.refuse(w, http.StatusConflict, "line-exists", "another descriptor is already staged for this line")
			return
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		a.refuse(w, http.StatusInternalServerError, "internal", err.Error())
		return
	} else {
		files, err := riaStagedFiles(a.ws)
		if err != nil {
			a.refuse(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		if len(files) >= riaMaxRunLines {
			a.refuse(w, http.StatusConflict, "too-many", fmt.Sprintf("%d lines are staged, and one run holds no more; finish this run first", riaMaxRunLines))
			return
		}
		if err := wizardSave(path, raw); err != nil {
			a.refuse(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
	}
	a.setStage(riaStageStaged)
	a.reply(w, http.StatusOK, line)
}

// lineAgain is the line operation after a run was confirmed. The set of lines
// is fixed by then, so the only thing taken is the descriptor a confirmed line
// was confirmed with, for a line whose staged file was lost or damaged before
// it was installed. The file is written again with exactly these bytes, and
// finish for the same lines can then install it. Sending it twice, or for a
// line that is installed already, changes nothing.
func (a *riaAgent) lineAgain(w http.ResponseWriter, raw []byte, line riaLine, installed []riaLine) {
	m := a.run()
	if m == nil {
		a.refuse(w, http.StatusInternalServerError, "incomplete", "the record of the confirmed run cannot be read; this needs a person to look at it on the host")
		return
	}
	confirmed := false
	for _, l := range m.Lines {
		confirmed = confirmed || l == line
	}
	if !confirmed {
		a.refuse(w, http.StatusConflict, "other-lines", "a run is confirmed here, and this is not one of its lines with the descriptor it was confirmed with; the state lists them as lines_confirmed")
		return
	}
	for _, have := range installed {
		if have == line {
			a.reply(w, http.StatusOK, line)
			return
		}
	}
	path := filepath.Join(riaStagedDir(a.ws), line.LineID+".cbor")
	old, err := riaReadBounded(path, riaMaxLineBody)
	if err == nil && bytes.Equal(old, raw) {
		a.reply(w, http.StatusOK, line)
		return
	}
	// What lies there is not this descriptor: nothing, or something that could
	// not be installed for this run in any case. It goes, and the confirmed
	// descriptor takes its place. If the agent stops in between, the file is
	// missing, which is the state this operation repairs.
	if err := os.MkdirAll(riaStagedDir(a.ws), 0o700); err != nil {
		a.refuse(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		a.refuse(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	if err := riaSave(path, raw); err != nil {
		a.refuse(w, http.StatusInternalServerError, "internal", "the confirmed descriptor could not be written again: "+err.Error())
		return
	}
	a.reply(w, http.StatusOK, line)
}

func (a *riaAgent) handleFinish(w http.ResponseWriter, r *http.Request) {
	raw, ok := a.body(w, r, riaMaxFinishBody)
	if !ok {
		return
	}
	var req struct {
		Lines []riaLine `json:"lines"`
	}
	if err := riaDecodeStrict(raw, &req); err != nil {
		a.refuse(w, http.StatusBadRequest, "bad-request", "expected {\"lines\": [{\"line_id\": …, \"descriptor_digest\": …}, …]}")
		return
	}
	want, err := riaCheckLines(req.Lines)
	if err != nil {
		a.refuse(w, http.StatusBadRequest, "bad-request", "not a list of lines to confirm: "+err.Error())
		return
	}
	stage, ok := a.begin(w, riaStageStaged, riaStageCommitting)
	if !ok {
		return
	}
	defer a.op.Unlock()
	_, host, installed := a.snapshot()

	m := a.run()
	switch {
	case stage == riaStageStaged:
		// Before the point of no return. Everything staged is verified once
		// more and compared with the list, so that what goes wrong here is
		// refused while abort can still discard it.
		staged, err := riaStagedLines(a.ws, *host)
		if err != nil {
			a.refuse(w, http.StatusConflict, "bad-staged", "what is staged here no longer verifies ("+err.Error()+"); abort discards it")
			return
		}
		if err := riaConfirmable(want, staged, installed); err != nil {
			a.refuse(w, http.StatusConflict, "other-lines", "the lines to confirm are not what this folder holds: "+err.Error())
			return
		}
		m = &riaManifest{V: 1, Relay: *host, Lines: want}
		rec, err := json.Marshal(m)
		if err != nil {
			a.refuse(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		// From here there is no way back: abort is refused, and a restart goes
		// on installing these lines and no others.
		if err := riaSave(riaMarkerPath(a.ws), rec); err != nil {
			// Whether the record is on the disk decides what this was.
			on, lerr := riaLoadRun(a.ws, *host)
			if lerr == nil && on == nil {
				a.refuse(w, http.StatusInternalServerError, "internal", "the run could not be recorded, and nothing was installed: "+err.Error())
				return
			}
			// The run has begun. on is nil if what is there cannot be read;
			// then nothing goes on until a person has looked.
			a.commit(on)
			a.refuse(w, http.StatusInternalServerError, "incomplete", "the run was confirmed, and its record could not be made durable: "+err.Error())
			return
		}
		a.commit(m)
	case m == nil:
		a.refuse(w, http.StatusInternalServerError, "incomplete", "the record of the confirmed run cannot be read; this needs a person to look at it on the host")
		return
	case !riaSameLineSet(m.Lines, want):
		a.refuse(w, http.StatusConflict, "other-lines", "this run was confirmed for other lines than these; the state lists them as lines_confirmed")
		return
	}

	installed, failed, err := riaInstallConfirmed(a.ws, *m)
	if err != nil {
		// Finish was accepted and could not be carried out. That is not a
		// refusal: the run is where the state says it is.
		a.refuse(w, http.StatusInternalServerError, "incomplete", err.Error())
		return
	}
	a.mu.Lock()
	a.installed = installed
	a.mu.Unlock()
	if installed == nil {
		installed = []riaLine{}
	}
	if len(failed) > 0 {
		a.reply(w, http.StatusOK, riaHandover{Relay: m.Relay, Confirmed: m.Lines, Lines: installed, Failed: failed})
		return
	}
	// Every confirmed line is installed. What happens next does not depend on
	// whether this answer arrives: the hand-over is asked for before it is
	// written.
	defer a.end(riaExitHandover)
	a.reply(w, http.StatusOK, riaHandover{Done: true, Relay: m.Relay, Confirmed: m.Lines, Lines: installed})
}

func (a *riaAgent) handleAbort(w http.ResponseWriter, _ *http.Request) {
	if _, ok := a.begin(w, riaStageFresh, riaStageIdentity, riaStageStaged); !ok {
		return
	}
	defer a.op.Unlock()
	if err := riaClearRun(a.ws); err != nil {
		a.refuse(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	if _, host, _ := a.snapshot(); host != nil {
		a.setStage(riaStageIdentity)
	} else {
		a.setStage(riaStageFresh)
	}
	defer a.end(riaExitAbort)
	a.reply(w, http.StatusOK, map[string]bool{"aborted": true})
}

// riaServerConn is an accepted connection whose handshake has been checked. It
// hides the TLS type from net/http, which would otherwise look for a handler
// of the negotiated protocol name and close the connection for want of one.
type riaServerConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *riaServerConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// riaChanListener hands checked connections to net/http.
type riaChanListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
	addr  net.Addr
}

func (l *riaChanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *riaChanListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *riaChanListener) Addr() net.Addr { return l.addr }

// accept takes connections off the port. At most riaMaxConns exist at a time,
// counted from accept: one more is closed at once, before any handshake.
func (a *riaAgent) accept(ln net.Listener, cfg *tls.Config, to *riaChanListener) {
	slots := make(chan struct{}, riaMaxConns)
	for {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = raw.Close()
			continue
		}
		release := func() { <-slots }
		go func() {
			_ = raw.SetDeadline(time.Now().Add(a.times.Handshake))
			tc := tls.Server(raw, cfg)
			if err := tc.Handshake(); err != nil {
				_ = tc.Close()
				release()
				return
			}
			// The configuration has checked the key, the protocol name and the
			// absence of resumption. Check the name here once more: a
			// handshake completes with a client that offers none.
			if cs := tc.ConnectionState(); cs.NegotiatedProtocol != riaALPN || cs.DidResume || cs.Version != tls.VersionTLS13 {
				_ = tc.Close()
				release()
				return
			}
			_ = raw.SetDeadline(time.Time{})
			conn := &riaServerConn{Conn: tc, release: release}
			select {
			case to.conns <- conn:
			case <-to.done:
				_ = conn.Close()
			}
		}()
	}
}

// riaOpts are the options of one agent run.
type riaOpts struct {
	Workspace   string
	Owner       string // yip-admin:<64 hex>
	Address     string // host:port, as the board will dial it
	Listen      string // where to listen; default: every interface, Address's port
	RelayListen string // where the relay listens, if not what its address says
	// Maintenance allows the agent to pause a relay that runs from the folder,
	// after Confirm has said yes at the console. Without Confirm nothing is
	// ever paused.
	Maintenance bool
	Confirm     func(prompt string) bool
	Times       riaTimes
	// Ready, if set, is told where the agent listens once it does.
	Ready chan<- riaReady
}

// riaReady is what a started agent says about itself.
type riaReady struct {
	Addr string // the listener's address
	Line string // yip-ria://address#fingerprint
}

func relayCLIAgent(args []string, out io.Writer) error {
	var o riaOpts
	args, o.Workspace = takeFlag(args, "--workspace", "")
	args, o.Owner = takeFlag(args, "--owner", "")
	args, o.Address = takeFlag(args, "--address", "")
	args, o.Listen = takeFlag(args, "--listen", "")
	args, o.RelayListen = takeFlag(args, "--relay-listen", "")
	var replaceOwner string
	args, replaceOwner = takeFlag(args, "--replace-owner", "")
	for i, arg := range args {
		if arg == "--maintenance" {
			o.Maintenance = true
			args = append(args[:i:i], args[i+1:]...)
			break
		}
	}
	if len(args) > 0 {
		return fmt.Errorf("unexpected arguments: %v", args)
	}
	if o.Workspace == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		o.Workspace = filepath.Join(home, "yip-relay")
	}
	o.Confirm = riaConsoleConfirm(riaConsoleIn, out)
	if replaceOwner != "" {
		if o.Owner != "" || o.Address != "" || o.Listen != "" || o.RelayListen != "" || o.Maintenance {
			return errors.New("--replace-owner is a command of its own: yip relay agent --replace-owner yip-admin:<key> [--workspace <folder>]")
		}
		ws, err := filepath.Abs(o.Workspace)
		if err != nil {
			return err
		}
		return riaReplaceOwner(ws, replaceOwner, o.Confirm, out)
	}
	if o.Owner == "" || o.Address == "" {
		return errors.New("use: yip relay agent --owner yip-admin:<key> --address <host:port> [--workspace <folder>] [--listen <addr>] [--maintenance]")
	}
	o.Times = riaDefaultTimes()
	ctx, stop := signal.NotifyContext(context.Background(), riaStopSignals()...)
	defer stop()
	// Output that nobody reads any more must not end the agent: writing to a
	// pipe whose reader is gone would, and a paused relay would stay down.
	signal.Ignore(syscall.SIGPIPE)
	return riaRun(ctx, o, out)
}

// riaStopSignals are the signals that end the agent in order. A relay paused
// for maintenance comes back only if the agent ends that way, so the list has
// everything a terminal or a session sends a foreground program: Ctrl-C, a
// stop request, Ctrl-\, and the hangup of a terminal that closes or an SSH
// session that drops. A hangup that was ignored when the agent started, as
// under nohup, stays ignored.
func riaStopSignals() []os.Signal {
	sigs := []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT}
	if !signal.Ignored(syscall.SIGHUP) {
		sigs = append(sigs, syscall.SIGHUP)
	}
	return sigs
}

// riaRun runs the agent until it hands over, is aborted, has been idle for too
// long, or ctx ends.
func riaRun(ctx context.Context, o riaOpts, out io.Writer) (err error) {
	owner, err := riaParseOwner(o.Owner)
	if err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(o.Address)
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("--address %q must be host:port, as the Switchboard will reach this host", o.Address)
	}
	// The address goes into the line a person pastes. One that the line cannot
	// carry would only be found out at the Switchboard.
	if _, _, err := riaParseLine(riaScheme + o.Address + "#" + strings.Repeat("0", 64)); err != nil {
		return fmt.Errorf("--address %q must be host:port, as the Switchboard will reach this host", o.Address)
	}
	listen := o.Listen
	if listen == "" {
		listen = net.JoinHostPort("", port)
	}
	ws, err := filepath.Abs(o.Workspace)
	if err != nil {
		return err
	}
	if err := riaPrepareWorkspace(ws); err != nil {
		return err
	}
	// One agent per workspace, for its whole life.
	unlock, err := riaLockWorkspace(ws)
	if err != nil {
		return err
	}
	defer unlock()
	if err := riaClaimWorkspace(ws); err != nil {
		return err
	}
	// Everything that can refuse this command without the relay's store is
	// looked at before a running relay is touched: the owner, where the relay
	// listens, and what the folder holds of an unfinished run.
	if err := riaCheckOwner(riaAgentDir(ws), owner); err != nil {
		return err
	}
	relayListen, err := riaRelayListen(ws)
	if err != nil {
		return err
	}
	if o.RelayListen != "" {
		if relayListen != "" && relayListen != o.RelayListen {
			return fmt.Errorf("this folder's relay listens elsewhere: at %s, and not at the %s given with --relay-listen", relayListen, o.RelayListen)
		}
		relayListen = o.RelayListen
	}
	a := &riaAgent{ws: ws, times: o.Times, out: out, exitCh: make(chan struct{})}
	if a.stage, err = riaReadStage(ws); err != nil {
		return err
	}
	if h, found, err := riaLoadHost(ws); err != nil {
		return err
	} else if found {
		a.host = &h
	}
	if a.host == nil && (a.stage == riaStageStaged || a.stage == riaStageCommitting) {
		// Every staged line names a relay identity, and the record of it is gone.
		return fmt.Errorf("%s holds lines of an unfinished run and no relay identity (%s is missing); this needs a person to look at it", ws, riaHostPath(ws))
	}
	if a.host != nil {
		if a.confirmed, err = riaLoadRun(ws, *a.host); err != nil {
			return err
		}
	}
	// A relay that runs from this folder is dealt with now: refused without
	// --maintenance, and with it paused once a person has said yes.
	if a.paused, err = riaPauseForMaintenance(ctx, ws, o, relayListen, out); err != nil {
		return err
	}
	// From here on, every way out that is not a hand-over starts a paused relay
	// again as it was. In a folder whose relay was not paused this does nothing.
	handedOver := false
	defer func() {
		if handedOver {
			return
		}
		if _, rerr := riaResume(ws, o.Times.RelayUp, out); rerr != nil {
			err = errors.Join(err, rerr)
		}
	}()

	if o.RelayListen != "" {
		if err := riaSave(riaListenPath(ws), []byte(o.RelayListen)); err != nil {
			return fmt.Errorf("where the relay listens could not be written down: %w", err)
		}
	}
	id, err := riaLoadOrCreateIdentity(riaAgentDir(ws), owner)
	if err != nil {
		return err
	}
	cfg, fingerprint, err := riaServerTLS(id)
	if err != nil {
		return err
	}
	// The store is free now, whether or not a relay ran before.
	if a.installed, err = riaInstalledLines(ws); err != nil {
		return err
	}

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	checked := &riaChanListener{conns: make(chan net.Conn), done: make(chan struct{}), addr: ln.Addr()}
	srv := &http.Server{
		Handler:           a.handler(),
		ReadHeaderTimeout: o.Times.Head,
		// The whole request, body included, whether or not an operation reads
		// the body. An operation that does read one sets its own, shorter bound.
		ReadTimeout:    o.Times.Head + o.Times.Body,
		IdleTimeout:    o.Times.ConnIdle,
		MaxHeaderBytes: riaMaxHeaderSize,
		// Without this the library answers "OPTIONS *" itself. The list of what
		// this agent answers is the table in handler and nothing else.
		DisableGeneralOptionsHandler: true,
	}
	srv.SetKeepAlivesEnabled(true)
	go a.accept(ln, cfg, checked)
	served := make(chan struct{})
	go func() { _ = srv.Serve(checked); close(served) }()
	// stopServing ends listening and every connection. After it returns the
	// port is free.
	stopServing := func() {
		_ = ln.Close()
		drain, cancel := context.WithTimeout(context.Background(), o.Times.Drain)
		_ = srv.Shutdown(drain)
		cancel()
		_ = srv.Close()
		_ = checked.Close()
		<-served
	}

	line := riaScheme + o.Address + "#" + fingerprint
	root := "no root"
	if os.Geteuid() == 0 {
		root = "running as root, which this agent does not need"
	}
	fmt.Fprintf(out, "Yip relay installation agent · build %s · %s, %s\n", serverVersion, riaWhere(ws), root)
	fmt.Fprintf(out, "Accepting one administrator: %s%s\n", riaOwnerPrefix, hex.EncodeToString(owner))
	fmt.Fprintf(out, "Paste this line into your Switchboard:\n\n  %s\n\n", line)
	fmt.Fprintf(out, "Waiting. This agent exits when the installation finishes, or after %s idle.\n", riaIdleWords(o.Times.Idle))
	// The idle time counts from here, and not from the start of the command: a
	// person may have taken a while to answer at the console.
	a.touch()
	if o.Ready != nil {
		o.Ready <- riaReady{Addr: ln.Addr().String(), Line: line}
	}

	idle := time.NewTicker(riaIdleTick(o.Times.Idle))
	defer idle.Stop()
	for {
		select {
		case <-ctx.Done():
			stopServing()
			fmt.Fprintln(out, "Stopped. Nothing that was staged has been removed; start the agent again to go on.")
			return nil
		case <-idle.C:
			a.mu.Lock()
			quiet := time.Since(a.lastSeen) >= o.Times.Idle
			a.mu.Unlock()
			if quiet {
				a.end(riaExitIdle)
			}
		case <-a.exitCh:
			stopServing()
			handedOver, err = a.finishRun(o)
			return err
		}
	}
}

// riaWhere says in a few words where the agent writes: "home folder only" when
// that is true of the folder it was given, and the folder otherwise.
func riaWhere(ws string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "only in " + ws
	}
	realHome, err1 := filepath.EvalSymlinks(home)
	realWS, err2 := filepath.EvalSymlinks(ws)
	if err1 != nil || err2 != nil {
		return "only in " + ws
	}
	rel, err := filepath.Rel(realHome, realWS)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "only in " + ws
	}
	return "home folder only"
}

func riaIdleTick(idle time.Duration) time.Duration {
	if t := idle / 10; t >= 10*time.Millisecond {
		return t
	}
	return 10 * time.Millisecond
}

func riaIdleWords(d time.Duration) string {
	if d >= time.Minute && d%time.Minute == 0 {
		return fmt.Sprintf("%d minutes", int(d/time.Minute))
	}
	return d.String()
}

// finishRun is what the agent does after it has stopped listening.
//
// handedOver is true when the run ended with every confirmed line installed
// and the relay asked to start, whether or not it came up: a relay that was
// paused for maintenance is then not started a second time by the caller.
func (a *riaAgent) finishRun(o riaOpts) (handedOver bool, err error) {
	// The operation that asked for the end has answered; wait for it to let go.
	a.op.Lock()
	defer a.op.Unlock()
	a.mu.Lock()
	why, stage, host, installed, m := a.exit, a.stage, a.host, append([]riaLine(nil), a.installed...), a.confirmed
	a.mu.Unlock()

	switch why {
	case riaExitAbort:
		fmt.Fprintln(a.out, "Aborted by the administrator. Staged lines were discarded; the relay's identity is kept.")
		return false, nil
	case riaExitIdle:
		if stage == riaStageCommitting {
			if a.paused {
				// The relay that ran before comes back with what is installed
				// by now. The rest stays staged for the next maintenance.
				fmt.Fprintf(a.out, "Idle for %s with lines still to install. They stay where they are; to install them, run this agent again with --maintenance.\n", riaIdleWords(o.Times.Idle))
				return false, nil
			}
			fmt.Fprintf(a.out, "Idle for %s with lines still to install. Run: yip relay start --workspace %s\n", riaIdleWords(o.Times.Idle), shellQuote(a.ws))
			return false, nil
		}
		if err := riaClearRun(a.ws); err != nil {
			return false, err
		}
		fmt.Fprintf(a.out, "Idle for %s. Staged lines were discarded; the relay's identity is kept.\n", riaIdleWords(o.Times.Idle))
		return false, nil
	}

	// Hand over: every confirmed line is installed, the port is free.
	listen, err := riaRelayListen(a.ws)
	if err != nil {
		return true, err
	}
	statuses, err := riaStartRelay(a.ws, *host, listen, installed, o.Times.RelayUp)
	if err != nil {
		return true, fmt.Errorf("the lines are installed, but the relay did not come up: %w\nSee %s, then run: yip relay start --workspace %s", err, riaRelayLogPath(a.ws), shellQuote(a.ws))
	}
	if err := riaRecordHandover(a.ws, *host, m.Lines, installed); err != nil {
		return true, err
	}
	fmt.Fprintf(a.out, "The relay is running at %s with %d line(s). This agent has finished.\n", host.URL, len(installed))
	riaSayHealth(a.out, statuses, installed)
	return true, nil
}

// riaRecordHandover writes the end of a run and clears what the run staged.
// confirmed is the run's list, lines everything the relay was started with.
func riaRecordHandover(ws string, host wizardHost, confirmed, lines []riaLine) error {
	res, err := json.Marshal(riaResult{Stage: riaStageHandedOver, Relay: host, Confirmed: confirmed, Lines: lines, AtMS: time.Now().UnixMilli()})
	if err != nil {
		return err
	}
	if err := atomicReplace(riaResultPath(ws), res); err != nil {
		return err
	}
	return riaClearRun(ws)
}

func riaRelayListen(ws string) (string, error) {
	raw, err := os.ReadFile(riaListenPath(ws))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return strings.TrimSpace(string(raw)), err
}
