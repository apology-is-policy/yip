package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/apology-is-policy/yip/internal/pbxipc"
	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

const pbxHelp = `yip pbx start | status | stop
yip pbx line list | create NAME | info NAME | clock NAME | resume-clock NAME
yip line publish NAME --host host.yip [--out TRANSFER_FOLDER --expect-head TRUSTED_HEAD]
yip line check-backup LINE_ID --store COPIED_ENGINE_DIR --expect-head TRUSTED_HEAD
yip pbx trunk review|apply|resume|cancel|status|archive LINE [--dir MEMBER] [--map EXT=ACTOR] [--expect PLAN] [--call ID]
yip pbx line connect NAME --client-dir ENROLLED_MEMBER_DIR | disconnect NAME
yip pbx ext add LINE EXT | unbind LINE EXT
yip pbx ext bind LINE EXT --out PRIVATE_SESSION_FILE
yip pbx ext setup LINE EXT --provider codex|claude|claude-channels|claude-rewake|agy --workspace DIR [--launch-only] (--preview | --expect PLAN)
yip pbx ext launch LINE EXT [-- ASSISTANT_ARGS...]
yip pbx mcp | mcp-config [--codex | --channels | --agy | --rewake] --session FILE
yip pbx listen --agy|--rewake --workspace DIR --session FILE
yip pbx launch codex|claude|claude-channels|claude-rewake|agy --session FILE [--workspace DIR] [-- ASSISTANT_ARGS...]
yip pbx bay list [BAY] | add BAY DESCRIPTION | history BAY | recover BAY TICKET REASON
yip pbx resources [BAY] | hold BAY REASON [--ticket ID] [--ttl SECONDS] [--wait SECONDS] [--pids CSV]
yip pbx release BAY TICKET | renew BAY TICKET [--ttl SECONDS] [--pids CSV] | cancel_request BAY TICKET
yip pbx queue_history BAY
yip pbx ring | read CALL [--since TURN] [--since-note NOTE] | result REQUEST_ID
yip pbx call PEER SUBJECT [--request-id ID] < message.txt
yip pbx inbox [--all] | wait CALL [--timeout SECONDS]
yip pbx attach CALL FILE | dispute CALL < claim.txt | disputes CALL
yip pbx measure CALL [DISPUTE] < measurement.txt | call_status CALL STATE [RELATED] < reason.txt
yip pbx note CALL [--request-id ID] < note.txt
yip pbx presence [EXT] | busy "what I am doing" | roadmaps [EXT]
yip pbx roadmap post < roadmap.json | at [STATION] [--note TEXT] [--done] | clear
yip pbx line broadcast NAME --kind briefing|announcement|regroup --id ID --to EXT,EXT [--admin-dir DIR --operator-key FILE] < message.txt
yip pbx broadcasts [--all] | broadcast read ID | broadcast reply ID [--request-id ID] < reply.txt
yip pbx say CALL [--request-id ID] < reply.txt
yip pbx bye CALL [--request-id ID]

Choose a bound Extension with --session FILE or YIP_PBX_SESSION. With neither,
a command acts as the one Extension set up in the checkout it is run in. An
environment that names another Extension than the checkout's is refused.
Local state lives in ~/.yip/v2 or the absolute path in YIP_V2_HOME.
A new binding replaces the previous session for that Extension.
`

// Preserve the project Line inspector and its --line/--as selectors.
// Explicit workstation management verbs always use the authenticated PBX.
func workstationCommands(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	op := args[0]
	switch op {
	case "ring", "call", "say", "bye", "read", "result", "roadmap", "broadcast":
		return boundWorkstationCommand(args)
	}
	if pbxCallTool(op) || isPBXCollaborationOp(op) || bayExtensionOp(op) {
		return boundWorkstationCommand(args)
	}
	switch op {
	case "pbx":
		return args[1:]
	case "line":
		if len(args) >= 2 && !strings.HasPrefix(args[1], "-") {
			return args
		}
	case "ext":
		if len(args) >= 2 && args[1] != "settings" {
			return args
		}
	case "bay":
		return args
	case "trunk":
		if len(args) >= 2 && (args[1] == "connect" || args[1] == "disconnect" || args[1] == "info") {
			return append([]string{"line"}, args[1:]...)
		}
	}
	return nil
}

// A bare project command keeps its existing meaning. A session is an explicit
// selection of the workstation PBX, including in a provider's child shell.
func boundWorkstationCommand(args []string) []string {
	rest, _ := takeFlag(args[1:], "--session", "")
	if len(rest) != len(args)-1 || hasFlag(rest, "--session") {
		return args
	}
	if os.Getenv("YIP_PBX_SESSION") == "" {
		return nil
	}
	for _, selector := range []string{"--line", "--as"} {
		remaining, _ := takeFlag(rest, selector, "")
		if len(remaining) != len(rest) {
			return nil
		}
	}
	return args
}

type pbxSession struct {
	modem         bool
	listenCommand string
	callTools     bool
	bays          bool
	collaboration bool
	trunk         bool
	Version       int    `json:"version"`
	Line          string `json:"line"`
	LineID        string `json:"line_id"`
	Ext           string `json:"extension"`
	Revision      uint64 `json:"revision"`
	Token         string `json:"token"`
}

func readPBXSession(path string) (pbxSession, error) {
	var s pbxSession
	if path == "" {
		return s, errors.New("set YIP_PBX_SESSION or pass --session FILE")
	}
	if err := pbxipc.PrivateFile(path); err != nil {
		return s, err
	}
	if err := wizardLoad(path, &s); err != nil {
		return s, err
	}
	if s.Version != pbxProtocol || !validComponent(s.Line) || !validComponent(s.Ext) || !pbxLineID(s.LineID) || !pbxHex(s.Token, 32) || s.Revision == 0 {
		return s, errors.New("invalid PBX session file")
	}
	return s, nil
}
func pbxOffline(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED)
}
func pbxProbe(ctx context.Context) (*pbxHealth, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	v, err := pbxRPC(ctx, "/v2/health", "", nil)
	if err != nil {
		return nil, err
	}
	if v.Health == nil {
		return nil, errors.New("PBX did not return its protocol and capabilities")
	}
	if v.Health.Protocol != pbxProtocol {
		return nil, fmt.Errorf("PBX build %s speaks protocol %d. This client requires protocol %d", v.Health.Build, v.Health.Protocol, pbxProtocol)
	}
	return v.Health, nil
}
func (h *pbxHealth) requireCapabilities(required []string) (*pbxHealth, error) {
	for _, capability := range required {
		if !slices.Contains(h.Capabilities, capability) {
			return nil, fmt.Errorf("PBX build %s does not provide %q. To upgrade, stop the PBX with its running executable and start it with the new one", h.Build, capability)
		}
	}
	return h, nil
}
func pbxStartupLock(ctx context.Context, home string) (func(), error) {
	path := filepath.Join(home, "startup")
	for {
		unlock, err := pbxGuard(path, syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return unlock, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func pbxStart(ctx context.Context, home string, required ...string) (*pbxHealth, error) {
	if err := pbxipc.EnsureHome(home); err != nil {
		return nil, err
	}
	unlock, err := pbxStartupLock(ctx, home)
	if err != nil {
		return nil, err
	}
	defer unlock()
	health, err := pbxProbe(ctx)
	if err == nil {
		return health.requireCapabilities(required)
	}
	if !pbxOffline(err) {
		return nil, err
	}
	bin, err := os.Executable()
	if err != nil {
		return nil, err
	}
	logPath := filepath.Join(home, "pbx.log")
	if err := pbxipc.PrivateFile(logPath); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	defer log.Close()
	cmd := exec.Command(bin, "pbx", "serve")
	cmd.Dir = home
	cmd.Stdout = log
	cmd.Stderr = log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	tick := time.NewTicker(40 * time.Millisecond)
	defer tick.Stop()
	startCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for {
		select {
		case err := <-ended:
			return nil, fmt.Errorf("PBX exited during startup (%v); see %s", err, logPath)
		case <-startCtx.Done():
			return nil, fmt.Errorf("PBX readiness: %w (last probe: %v); see %s", startCtx.Err(), err, logPath)
		case <-tick.C:
			// Our child can bind the socket just before it sets the final 0600
			// mode. Keep probing until a fully checked connection succeeds.
			if health, err = pbxProbe(startCtx); err == nil {
				return health.requireCapabilities(required)
			}
		}
	}
}

// Publish a session without overwriting any existing credential file.
func newPBXSession(path, line, id, ext string, rev uint64) (pbxSession, error) {
	s := pbxSession{Version: pbxProtocol, Line: line, LineID: id, Ext: ext, Revision: rev}
	token, err := pbxSecret(32)
	if err != nil {
		return s, err
	}
	s.Token = token
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return s, err
	}
	if err = pbxipc.EnsureFileParent(path); err != nil {
		return s, err
	}
	return s, ldrclient.WriteNewPrivateFile(path, append(data, '\n'))
}
func pbxBindCLI(ctx context.Context, admin string, r pbxRequest, path string) (string, error) {
	if path == "" {
		return "", errors.New("choose a private session file with --out")
	}
	r.Op = "binding"
	info, err := pbxRPC(ctx, "/v2/admin", admin, &r)
	if err != nil {
		return "", err
	}
	s, err := readPBXSession(path)
	if os.IsNotExist(err) {
		if info.Revision == ^uint64(0) {
			return "", errors.New("Extension binding generation exhausted")
		}
		s, err = newPBXSession(path, r.Line, info.LineID, r.Ext, info.Revision+1)
		if err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}
	if s.Line != r.Line || s.LineID != info.LineID || s.Ext != r.Ext {
		return "", errors.New("session file belongs to a different Line or Extension")
	}
	r.Op = "bind"
	r.LineID = s.LineID
	r.TokenHash = pbxTokenHash(s.Token)
	r.Revision = s.Revision
	if _, err = pbxRPC(ctx, "/v2/admin", admin, &r); err != nil {
		return "", err
	}
	return fmt.Sprintf("Bound %s on %s · session generation %d\nSession file: %s", s.Ext, s.Line, s.Revision, path), nil
}
func pbxStop(ctx context.Context, home string) (string, error) {
	if err := pbxipc.CheckHome(home); os.IsNotExist(err) {
		return "PBX stopped", nil
	} else if err != nil {
		return "", err
	}
	unlock, err := pbxStartupLock(ctx, home)
	if err != nil {
		return "", err
	}
	defer unlock()
	if _, err := pbxProbe(ctx); pbxOffline(err) {
		return "PBX stopped", nil
	} else if err != nil {
		return "", err
	}
	token, err := pbxAdminKey(home, false)
	if err != nil {
		return "", err
	}
	if _, err = pbxRPC(ctx, "/v2/admin", token, &pbxRequest{Op: "stop"}); err != nil && !pbxOffline(err) {
		return "", err
	}
	tick := time.NewTicker(30 * time.Millisecond)
	defer tick.Stop()
	for {
		free, err := pbxGuard(filepath.Join(home, "instance"), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			free()
			return "PBX stopped", nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return "", err
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-tick.C:
		}
	}
}
func pbxCLI(args []string, in io.Reader, out, diag io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		fmt.Fprint(out, pbxHelp)
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 110*time.Second)
	defer cancel()
	home, err := pbxipc.Home()
	if err != nil {
		return err
	}
	op := args[0]
	rest := args[1:]
	if op == "roadmap" || op == "broadcast" {
		if len(rest) == 0 {
			return errors.New(pbxHelp)
		}
		op, rest = op+"_"+rest[0], rest[1:]
	}
	if op == "line" && first(rest) == "publish" {
		return publishLine(home, rest[1:], out)
	}
	if op == "line" && first(rest) == "check-backup" {
		return checkLineBackup(rest[1:], out)
	}
	if op == "trunk" {
		return pbxJoinCLI(ctx, home, rest, out)
	}
	if op == "ext" && (first(rest) == "setup" || first(rest) == "launch") {
		return pbxSetupCLI(ctx, home, rest, out)
	}
	if op == "launch" {
		return launchPBXAssistant(ctx, home, rest)
	}
	if op == "mcp" || op == "mcp-config" || op == "listen" {
		return pbxRingerCLI(ctx, home, op, rest, in, out)
	}
	if op == "serve" {
		if len(rest) != 0 {
			return errors.New(pbxHelp)
		}
		return pbxServe(context.Background(), home)
	}
	if op == "start" || op == "status" || op == "stop" {
		if len(rest) != 0 {
			return errors.New(pbxHelp)
		}
		if op == "stop" {
			msg, err := pbxStop(ctx, home)
			if err == nil {
				fmt.Fprintln(out, msg)
			}
			return err
		}
		var h *pbxHealth
		if op == "start" {
			h, err = pbxStart(ctx, home)
		} else {
			h, err = pbxProbe(ctx)
			if pbxOffline(err) {
				fmt.Fprintln(out, "PBX stopped")
				return nil
			}
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "PBX ready · protocol %d · build %s · pid %d\nSocket: %s\nExecutable: %s\nCapabilities: %s\n", h.Protocol, h.Build, h.PID, filepath.Join(home, pbxipc.API), h.Executable, strings.Join(h.Capabilities, ", "))
		return nil
	}
	var r pbxRequest
	var session, path string
	admin := op == "line" || op == "ext" || op == "bay"
	if admin {
		rest, path = takeFlag(rest, "--out", "")
		switch {
		case op == "bay" && path == "" && len(rest) > 0:
			r.Op = "bay_" + rest[0]
			if !bayAdminOp(r.Op) {
				return errors.New(pbxHelp)
			}
			if err = parsePBXBay(&r, rest[1:]); err != nil {
				return err
			}
		case op == "line" && first(rest) == "broadcast" && path == "":
			r.Op = "create-broadcast"
			rest, r.Kind = takeFlag(rest, "--kind", "")
			rest, r.Call = takeFlag(rest, "--id", "")
			rest, r.AdminDir = takeFlag(rest, "--admin-dir", "")
			rest, r.OperatorKey = takeFlag(rest, "--operator-key", "")
			for _, path := range []*string{&r.AdminDir, &r.OperatorKey} {
				if *path != "" {
					*path, err = filepath.Abs(*path)
					if err != nil {
						return err
					}
				}
			}
			var recipients string
			rest, recipients = takeFlag(rest, "--to", "")
			if len(rest) != 2 || recipients == "" {
				return errors.New(pbxHelp)
			}
			r.Line = rest[1]
			for _, ext := range strings.Split(recipients, ",") {
				r.Recipients = append(r.Recipients, strings.TrimSpace(ext))
			}
			r.Body, err = pbxReadMessage(in)
			if err != nil {
				return err
			}
		case op == "line" && len(rest) == 4 && rest[0] == "connect" && rest[2] == "--client-dir" && rest[3] != "" && path == "":
			r.Op, r.Line = rest[0], rest[1]
			r.ClientDir, err = filepath.Abs(rest[3])
			if err != nil {
				return err
			}
		case op == "line" && len(rest) == 1 && rest[0] == "list" && path == "":
			r.Op = "list"
		case op == "line" && len(rest) == 2 && path == "":
			r.Op, r.Line = rest[0], rest[1]
			switch r.Op {
			case "create", "info", "clock", "resume-clock", "disconnect":
			default:
				return errors.New(pbxHelp)
			}
		case op == "ext" && len(rest) == 3:
			r.Op, r.Line, r.Ext = rest[0], rest[1], rest[2]
			switch r.Op {
			case "bind":
				if path == "" {
					return errors.New("choose a private session file with --out")
				}
			case "add", "unbind":
				if path != "" {
					return errors.New(pbxHelp)
				}
			default:
				return errors.New(pbxHelp)
			}
		default:
			return errors.New(pbxHelp)
		}
	} else {
		var chosen error
		if rest, session, chosen = pbxShellSession(home, rest); chosen != nil {
			return chosen
		}
		s, err := readPBXSession(session)
		if err != nil {
			return err
		}
		r = pbxRequest{Op: op, Line: s.Line, LineID: s.LineID, Ext: s.Ext, Revision: s.Revision}
		session = s.Token
		if pbxCallTool(op) {
			switch op {
			case "attach", "dispute", "measure", "call_status":
				rest, r.RequestID = takeFlag(rest, "--request-id", "")
				if r.RequestID == "" {
					r.RequestID, err = pbxSecret(16)
					if err != nil {
						return err
					}
				}
				fmt.Fprintln(diag, "PBX request", r.RequestID)
			}
			if err := parsePBXCall(&r, rest, in); err != nil {
				return err
			}
		} else if op == "call" || op == "say" || op == "bye" || op == "note" || op == "broadcast_reply" {
			rest, r.RequestID = takeFlag(rest, "--request-id", "")
			if r.RequestID == "" {
				r.RequestID, err = pbxSecret(16)
				if err != nil {
					return err
				}
			}
			if !pbxHex(r.RequestID, 16) {
				return errors.New("request ID must be 32 lowercase hex digits")
			}
			if op != "call" && len(rest) == 1 {
				r.Call = rest[0]
			} else if op == "call" && len(rest) >= 2 {
				r.Peer = rest[0]
				r.Subject = strings.Join(rest[1:], " ")
			} else {
				return errors.New(pbxHelp)
			}
			if op != "bye" {
				r.Body, err = pbxReadMessage(in)
				if err != nil {
					return err
				}
			}
			fmt.Fprintln(diag, "PBX request", r.RequestID)
		} else if op == "read" {
			var after, note, event string
			rest, event = takeFlag(rest, "--since-event", "0")
			r.AfterEvent, err = strconv.Atoi(event)
			if err != nil || r.AfterEvent < 0 {
				return errors.New("use a nonnegative event cursor")
			}
			rest, note = takeFlag(rest, "--since-note", "0")
			r.AfterNote, err = strconv.Atoi(note)
			if err != nil || r.AfterNote < 0 {
				return errors.New("use a nonnegative note cursor")
			}
			rest, after = takeFlag(rest, "--since", "0")
			r.After, err = strconv.Atoi(after)
			if len(rest) != 1 || err != nil || r.After < 0 {
				return errors.New("use read CALL [--since nonnegative-turn-number]")
			}
			r.Call = rest[0]
		} else if bayExtensionOp(op) {
			if err = parsePBXBay(&r, rest); err != nil {
				return err
			}
		} else if isPBXCollaborationOp(op) {
			if err = parsePBXCollaboration(&r, rest, in); err != nil {
				return err
			}
		} else if op == "result" && len(rest) == 1 {
			r.RequestID = rest[0]
		} else if op != "ring" || len(rest) != 0 {
			return errors.New(pbxHelp)
		}
	}
	capability := "extension-calls"
	if admin {
		capability = "local-lines"
	}
	if r.Op == "connect" || r.Op == "disconnect" {
		capability = "shared-trunk"
	}
	if isPBXCollaborationOp(r.Op) || r.Op == "create-broadcast" || r.AfterNote > 0 {
		capability = "extension-collaboration"
	}
	if pbxCallTool(r.Op) || r.AfterEvent > 0 {
		capability = "call-tools"
	}
	if bayAdminOp(r.Op) || bayExtensionOp(r.Op) {
		capability = "host-bays"
	}
	if _, err = pbxStart(ctx, home, capability); err != nil {
		return err
	}
	if admin {
		token, err := pbxAdminKey(home, false)
		if err != nil {
			return err
		}
		if r.Op == "bind" {
			msg, err := pbxBindCLI(ctx, token, r, path)
			if err == nil {
				fmt.Fprintln(out, msg)
			}
			return err
		}
		reply, err := pbxRPC(ctx, "/v2/admin", token, &r)
		if err != nil {
			return err
		}
		fmt.Fprintln(out, reply.Message)
		return nil
	}
	reply, err := pbxExtensionRPC(ctx, session, r)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, strings.TrimRight(reply.Message, "\n"))
	return nil
}

func pbxReadMessage(in io.Reader) (string, error) {
	limit := int64(ldrcrypto.ProfileV1().MaxPlaintextBytes)
	data, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil {
		return "", err
	}
	if len(data) == 0 || int64(len(data)) > limit {
		return "", errors.New("provide a nonempty message within the turn size limit")
	}
	return string(data), nil
}
