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
	"sync"
	"syscall"
	"time"

	"github.com/apology-is-policy/yip/internal/pbxipc"
)

// Only these addressed, verified notices cross the Extension socket. The
// subscriber gets another page as it acknowledges the current one.
const pbxNoticeBatch = 64

type pbxNotice struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Call string `json:"call"`
	Seq  uint64 `json:"seq"`
}

func (n pbxNotice) text() string {
	if n.Kind == "bay_offer" {
		return "PBX BAY_OFFER " + n.Call + " · inspect resources and claim with hold"
	}
	return fmt.Sprintf("PBX %s %s (seq %d)", strings.ToUpper(n.Kind), n.Call, n.Seq)
}

func (s pbxSession) rpc(ctx context.Context, r pbxRequest) (pbxReply, error) {
	r.Line, r.LineID, r.Ext, r.Revision = s.Line, s.LineID, s.Ext, s.Revision
	if s.bays && r.Op == "deliveries" {
		return s.deliveries(ctx, r)
	}
	if s.bays && r.Op == "delivery_ack" && strings.HasPrefix(r.NoticeID, "pbx:bay:") {
		r.Op = "bay_offer_ack"
	}
	path := "/v2/extension"
	if r.Op == "watch-deliveries" {
		path += "/wait"
	}
	if path == "/v2/extension" {
		return pbxExtensionRPC(ctx, s.Token, r)
	}
	return pbxRPC(ctx, path, s.Token, &r)
}

func (s pbxSession) pending() (map[string]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	rep, err := s.rpc(ctx, pbxRequest{Op: "deliveries"})
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(rep.Notices))
	for _, n := range rep.Notices {
		out[n.ID] = n.text()
	}
	return out, nil
}

func pbxRingerCLI(ctx context.Context, home, op string, args []string, in io.Reader, out io.Writer) error {
	args, path := takeFlag(args, "--session", os.Getenv("YIP_PBX_SESSION"))
	args, workspace := takeFlag(args, "--workspace", "")
	s, err := readPBXSession(path)
	if err != nil {
		return err
	}
	mode := "stdio"
	if len(args) == 1 && (args[0] == "--codex" || args[0] == "--channels" || args[0] == "--agy" || args[0] == "--rewake") {
		mode = strings.TrimPrefix(args[0], "--")
	} else if len(args) != 0 {
		return errors.New(pbxHelp)
	}

	if op == "mcp-config" {
		return pbxRingerConfig(out, home, path, mode)
	}
	// One session speaks for an Extension. Another one started where it is
	// registered is told so and touches nothing of it.
	if op == "mcp" {
		release, holder, err := holdPBXExtension(home, s, mode, pbxHolderWait)
		if err != nil {
			return err
		}
		if holder != nil {
			return serveOccupiedMCP(holder.occupiedText(s), in, out)
		}
		defer release()
	}
	if _, err = pbxStart(ctx, home, "extension-calls", "extension-delivery"); err != nil {
		return err
	}
	checked, err := s.rpc(ctx, pbxRequest{Op: "check"})
	if err != nil {
		return err
	}
	s.trunk = checked.Trunk
	s.collaboration = checked.Collaboration
	s.bays = checked.Bays
	s.callTools = checked.CallTools
	s.modem = checked.Modem
	if workspace != "" {
		if err := checkPBXWorkspace(home, workspace, mode, s, checked); err != nil {
			return err
		}
	}

	// This command is a dedicated provider subprocess. Keep the existing
	// transport's owner locks, probes and send attempts private to this
	// binding. A replacement binding cannot inherit another chat's address.
	runtimeDir := pbxRingerDir(home, s, mode)
	if err = pbxipc.EnsureHome(runtimeDir); err != nil {
		return err
	}
	for _, key := range []string{"YIP_HOME", "YIP_ROOT"} {
		if err = os.Setenv(key, runtimeDir); err != nil {
			return err
		}
	}
	if err = os.Unsetenv("YIP_LDR_DIR"); err != nil {
		return err
	}
	activeLine = s.Line
	var warning string
	switch mode {
	case serveAgy:
		warning, err = ensureAgyEndpoint(s.Ext)
	case pbxRewake:
		warning, err = ensureEndpoint(s.Ext, "claude-rewake")
	case serveChannels:
		err = RegisterChannel(s.Ext, false)
	case serveCodex:
		warning, err = ensureCodexEndpoint(s.Ext)
	}
	if err != nil {
		return err
	}
	if warning != "" {
		return errors.New(warning)
	}
	if mode == serveAgy && op == "mcp" {
		cfg, err := pbxConfig(home, path, mode)
		if err != nil {
			return err
		}
		if workspace != "" {
			cfg.Args = slices.Insert(cfg.Args, 4, "--workspace", workspace)
		}
		s.listenCommand = pbxListenerCommand(cfg)
	}
	if op == "listen" {
		return pbxListen(s, mode, workspace, home, out, os.Stderr)
	}
	return serveMCP(s.Ext, mode, in, out, &s)
}

type pbxMCPConfig struct {
	priorSession string
	Command      string            `json:"command"`
	Args         []string          `json:"args"`
	Env          map[string]string `json:"env"`
}

func pbxConfig(home, path, mode string) (pbxMCPConfig, error) {
	bin, err := os.Executable()
	if err != nil {
		return pbxMCPConfig{}, err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return pbxMCPConfig{}, err
	}
	args := []string{"pbx", "mcp", "--session", path}
	if mode != "stdio" {
		args = append(args, "--"+mode)
	}
	return pbxMCPConfig{Command: bin, Args: args, Env: map[string]string{"YIP_V2_HOME": home}}, nil
}

func (c pbxMCPConfig) claudeJSON() ([]byte, error) {
	return json.MarshalIndent(map[string]map[string]pbxMCPConfig{"mcpServers": {"yip": c}}, "", "  ")
}

// These JSON strings and arrays are valid TOML literals. They are passed as
// individual arguments to Codex, including when paths contain whitespace.
func (c pbxMCPConfig) tomlValues() (command, args, home string) {
	cmd, _ := json.Marshal(c.Command)
	argv, _ := json.Marshal(c.Args)
	root, _ := json.Marshal(c.Env["YIP_V2_HOME"])
	return string(cmd), string(argv), string(root)
}
func pbxRingerConfig(out io.Writer, home, path, mode string) error {
	cfg, err := pbxConfig(home, path, mode)
	if err != nil {
		return err
	}
	if mode == serveCodex {
		bin, args, root := cfg.tomlValues()
		_, err = fmt.Fprintf(out, "[mcp_servers.yip]\ncommand = %s\nargs = %s\n%s%s\n[mcp_servers.yip.env]\nYIP_V2_HOME = %s\n", bin, args, codexYipApproval, codexYipTimeout, root)
	} else {
		var data []byte
		data, err = cfg.claudeJSON()
		if err == nil {
			_, err = fmt.Fprintln(out, string(data))
		}
	}
	return err
}

// pbxRingerDir is where one binding of an Extension keeps its provider
// transport: the endpoint record, owner locks and send attempts.
func pbxRingerDir(home string, s pbxSession, mode string) string {
	dir := filepath.Join(home, "ringers", s.LineID, s.Ext, strconv.FormatUint(s.Revision, 10))
	if mode == pbxRewake || mode == serveAgy {
		dir = filepath.Join(dir, mode)
	}
	return dir
}

func launchPBXAssistant(ctx context.Context, home string, args []string) error {
	// Arguments after "--" go to the assistant unchanged, after the ones Yip
	// supplies. They are not searched for Yip's own flags.
	var assistantArgs []string
	if i := slices.Index(args, "--"); i >= 0 {
		args, assistantArgs = args[:i], args[i+1:]
	}
	args, path := takeFlag(args, "--session", os.Getenv("YIP_PBX_SESSION"))
	args, dir := takeFlag(args, "--workspace", "")
	if len(args) != 1 {
		return errors.New(pbxHelp)
	}
	provider := args[0]
	mode := pbxProviderMode(provider)
	if mode == "" {
		return errors.New("choose a supported PBX provider")
	}
	bin := strings.Split(provider, "-")[0]
	executable, err := exec.LookPath(bin)
	if err != nil {
		return err
	}
	executable, err = filepath.Abs(executable)
	if err != nil {
		return err
	}
	session, err := readPBXSession(path)
	if err != nil {
		return err
	}
	cfg, err := pbxConfig(home, path, mode)
	if err != nil {
		return err
	}
	if _, err = pbxStart(ctx, home, "extension-calls", "extension-delivery"); err != nil {
		return err
	}
	if _, err = session.rpc(ctx, pbxRequest{Op: "check"}); err != nil {
		return err
	}
	boundPath, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if err := os.Setenv("YIP_PBX_SESSION", boundPath); err != nil {
		return err
	}
	if dir != "" {
		if err = os.Chdir(dir); err != nil {
			return err
		}
	}
	argv := []string{bin}
	if mode == serveAgy {
		root, err := os.Getwd()
		if err != nil {
			return err
		}
		root, err = filepath.EvalSymlinks(root)
		if err != nil {
			return err
		}
		reg, err := readWorkspaceFile(filepath.Join(agyPluginDir(root), "mcp_config.json"))
		if err != nil {
			return err
		}
		cfg.Args = slices.Insert(cfg.Args, 4, "--workspace", root)
		updated, err := pbxProjectClaude(reg.text, cfg)
		if err != nil || !reg.exists || updated != reg.text {
			return errors.New("review Add Extension to install the Antigravity plugin for this session and build")
		}
	} else if mode == serveCodex {
		cmd, mcpArgs, root := cfg.tomlValues()
		argv = append(argv, "-c", "mcp_servers.yip.command="+cmd, "-c", "mcp_servers.yip.args="+mcpArgs, "-c", `mcp_servers.yip.default_tools_approval_mode="approve"`, "-c", "mcp_servers.yip.tool_timeout_sec="+strconv.Itoa(codexYipTimeoutSeconds), "-c", "mcp_servers.yip.env.YIP_V2_HOME="+root)
	} else {
		data, err := cfg.claudeJSON()
		if err != nil {
			return err
		}
		argv = append(argv, "--mcp-config", string(data), "--allowedTools", strings.Join(pbxClaudeToolRules(mode == serveChannels), ","))
		if mode == pbxRewake {
			settings, err := pbxWakeSettings("", cfg, true)
			if err != nil {
				return err
			}
			argv = append(argv, "--settings", settings)
		}
		if mode == serveChannels {
			argv = append(argv, "--dangerously-load-development-channels", "server:yip")
		}
	}
	return syscall.Exec(executable, append(argv, assistantArgs...), os.Environ())
}

func pbxTools(channels, collaboration, bays, calls, modems bool) []toolDef {
	request := str("Optional stable 32-character lowercase hexadecimal request ID. Reuse for an interrupted write.")
	defs := []toolDef{
		{Name: "ring", Description: "Show calls awaiting this Extension.", InputSchema: obj(map[string]any{})},
		{Name: "read", Description: "Read a page of a call involving this Extension.", InputSchema: obj(map[string]any{"call": str("Call ID"), "since": num("Number of turns to skip")}, "call")},
		{Name: "call", Description: "Call another Extension on this Line and send the first turn.", InputSchema: obj(map[string]any{"peer": str("Peer Extension"), "subject": str("Call subject"), "body": str("First turn"), "request_id": request}, "peer", "subject", "body")},
		{Name: "say", Description: "Reply on a call when you hold its floor.", InputSchema: obj(map[string]any{"call": str("Call ID"), "body": str("Reply"), "request_id": request}, "call", "body")},
		{Name: "bye", Description: "Close your side of a call.", InputSchema: obj(map[string]any{"call": str("Call ID"), "request_id": request}, "call")},
		{Name: "result", Description: "Look up this Extension's durable write receipt.", InputSchema: obj(map[string]any{"request_id": request}, "request_id")},
		{Name: "deliveries", Description: "List up to 64 unacknowledged notices addressed to this Extension, oldest first.", InputSchema: obj(map[string]any{})},
		{Name: "delivery_ack", Description: "Record a read receipt for one addressed notice after reading its source call, broadcast, or Bay status.", InputSchema: obj(map[string]any{"id": str("Exact PBX delivery ID")}, "id")},
	}
	if modems {
		peer := str("The consenting peer Extension on this Line")
		wait := num("Seconds to keep offering the meeting until the peer makes the matching call, up to 300. Without it the peer has 30 seconds.")
		defs = append(defs,
			toolDef{Name: "modem_send_file", Description: "Send one regular file from this checkout to the named Extension, which calls modem_receive_file.", InputSchema: obj(map[string]any{"peer": peer, "path": str("File in this checkout"), "wait_seconds": wait}, "peer", "path")},
			toolDef{Name: "modem_receive_file", Description: "Accept one parcel from the named Extension, which calls modem_send_file, into the private workstation inbox.", InputSchema: obj(map[string]any{"peer": peer, "wait_seconds": wait}, "peer")},
			toolDef{Name: "modem_offer_git", Description: "Offer one branch of this checkout, with its history, to the named Extension for one modem_git_fetch. Nothing else of the checkout is offered.", InputSchema: obj(map[string]any{"peer": peer, "branch": str("Branch of this checkout"), "wait_seconds": wait}, "peer", "branch")},
			toolDef{Name: "modem_git_fetch", Description: "Fetch one branch the named Extension offers (modem_offer_git) into refs/yip/PEER/BRANCH.", InputSchema: obj(map[string]any{"peer": peer, "branch": str("Branch on the export"), "wait_seconds": wait}, "peer", "branch")})
	}
	if calls {
		defs = append(defs, pbxCallTools(request)...)
	}
	if bays {
		defs = append(defs, pbxBayTools()...)
	}
	if collaboration {
		defs = append(defs, pbxCollaborationTools(request)...)
		for i := range defs {
			if defs[i].Name == "read" {
				defs[i].InputSchema = obj(map[string]any{"call": str("Call ID"), "since": num("Number of turns to skip"), "since_note": num("Number of notes to skip")}, "call")
			}
		}
	}
	if calls {
		for i := range defs {
			if defs[i].Name == "read" {
				defs[i].InputSchema = obj(map[string]any{"call": str("Call ID"), "since": num("Previous turn number"), "since_note": num("Previous note number"), "since_event": num("Previous attachment or state sequence")}, "call")
				break
			}
		}
	}
	if channels {
		defs = append(defs, toolDef{Name: "channel_ack", Description: "Confirm a probe received on this Channels connection.", InputSchema: obj(map[string]any{"id": str("Received probe ID")}, "id")})
	}
	return annotated(defs)
}

// Remote Git progress shares the MCP reply with the local receipt. Drain both
// streams even when progress exceeds the display budget.
type modemToolOutput struct {
	mu        sync.Mutex
	text      strings.Builder
	truncated bool
}

func (w *modemToolOutput) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := min(len(data), 32768-w.text.Len())
	w.text.Write(data[:n])
	w.truncated = w.truncated || n < len(data)
	return len(data), nil
}
func (w *modemToolOutput) String() string {
	text := terminalText(w.text.String())
	if w.truncated {
		return text + "\nOutput truncated."
	}
	return text
}

func (s *server) pbxTool(name string, a map[string]any) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	r := pbxRequest{Op: name, Call: argStr(a, "call"), Peer: argStr(a, "peer"), Subject: argStr(a, "subject"), Body: argStr(a, "body"), RequestID: argStr(a, "request_id"), NoticeID: argStr(a, "id")}
	if strings.HasPrefix(name, "modem_") {
		if !s.pbx.modem {
			return "", errors.New("PBX does not advertise Modems")
		}
		var argv []string
		switch name {
		case "modem_send_file":
			argv = []string{"send", r.Peer, argStr(a, "path")}
		case "modem_receive_file":
			argv = []string{"receive", r.Peer}
		case "modem_offer_git":
			argv = []string{"offer", r.Peer, argStr(a, "branch")}
		case "modem_git_fetch":
			argv = []string{"fetch", r.Peer, argStr(a, "branch")}
		default:
			return "", errors.New("unknown Modem operation")
		}
		if wait := argInt(a, "wait_seconds", 0); wait != 0 {
			argv = append(argv, "--wait", strconv.Itoa(wait))
		}
		var output modemToolOutput
		err := modemCommand(*s.pbx, argv, strings.NewReader(""), &output, &output)
		if err != nil {
			return "", fmt.Errorf("%w %s", err, strings.TrimSpace(output.String()))
		}
		return output.String(), nil
	}
	if pbxCallTool(name) {
		if !s.pbx.callTools {
			return "", errors.New("restart the PBX with this build to enable call tools")
		}
		if err := pbxCallArgs(&r, a); err != nil {
			return "", err
		}
	}
	switch r.Op {
	case "inbox", "disputes", "wait":
	case "call", "say", "bye", "note", "broadcast_reply", "measure", "dispute", "attach", "call_status":
		if name == "broadcast_reply" {
			r.Call = argStr(a, "id")
		}
		if _, ok := a["request_id"]; !ok {
			id, err := pbxSecret(16)
			if err != nil {
				return "", err
			}
			r.RequestID = id
		}
		if !pbxHex(r.RequestID, 16) {
			return "", errors.New("request_id must be 32 lowercase hexadecimal digits")
		}
	case "read":
		for key, dest := range map[string]*int{"since": &r.After, "since_note": &r.AfterNote, "since_event": &r.AfterEvent} {
			if n, ok := a[key]; ok {
				v, ok := n.(float64)
				if !ok || v < 0 || v != float64(int(v)) || int(v) < 0 {
					return "", fmt.Errorf("%s must be a nonnegative integer", key)
				}
				*dest = int(v)
			}
		}
	case "presence", "busy", "roadmap_post", "roadmap_at", "roadmap_clear", "roadmaps", "broadcasts", "broadcast_read":
		if err := pbxCollaborationArgs(&r, a); err != nil {
			return "", err
		}
	case "resources", "hold", "release", "cancel_request", "queue_history", "renew":
		if !s.pbx.bays {
			return "", errors.New("restart the workstation PBX with a host-bays capable build")
		}
		if err := pbxBayToolArgs(&r, a); err != nil {
			return "", err
		}
	case "ring", "deliveries", "delivery_ack", "result":
	case "channel_ack":
		if !s.channelMode || !s.initialized {
			return "", errors.New("probe requires the receiving Channels connection")
		}
		r.Op = "check"
	default:
		return "", fmt.Errorf("unknown PBX tool %q", name)
	}
	if isPBXCollaborationOp(name) && !s.pbx.collaboration {
		return "", errors.New("restart the PBX with an extension-collaboration capable build")
	}
	rep, err := s.pbx.rpc(ctx, r)
	if pbxOffline(err) {
		if r.Op == "hold" && rep.BayTicket != "" {
			r.Ticket = rep.BayTicket
			r.waitSeconds = 0
		}
		home, e := pbxipc.Home()
		if e != nil {
			return "", e
		}
		if _, e = pbxStart(ctx, home, "extension-calls", "extension-delivery"); e != nil {
			return "", e
		}
		rep, err = s.pbx.rpc(ctx, r)
	}
	if err != nil {
		if r.RequestID != "" {
			return "", fmt.Errorf("request %s: %w", r.RequestID, err)
		}
		return "", err
	}
	switch name {
	case "ring":
		if s.agyMode && s.pbx.listenCommand != "" && (s.agyConv == "" || !agySessionAlive(s.me, s.agyConv)) {
			rep.Message += "\nFor idle delivery run this in the current Antigravity conversation using run_command with IsDaemon=true:\n" + s.pbx.listenCommand
		}
	case "channel_ack":
		return "Channel probe acknowledged", acknowledgeChannel(s.me, s.channel, r.NoticeID)
	case "deliveries":
		if len(rep.Notices) == 0 {
			if rep.Message != "" {
				return terminalText(rep.Message), nil
			}
			return "No pending deliveries.", nil
		}
		var b strings.Builder
		if rep.Message != "" {
			fmt.Fprintln(&b, terminalText(rep.Message))
		}
		for _, n := range rep.Notices {
			fmt.Fprintf(&b, "%s %s\n", n.ID, n.text())
		}
		return b.String(), nil
	case "delivery_ack":
		// Persist at the source first. A retry can complete the transport's
		// local receipt after an interruption between these two writes.
		if s.channelMode || s.codexMode || s.agyMode || s.pbxHook {
			err = editEndpoint(s.me, func(ep *Endpoint) error {
				for i := range ep.Events {
					if ep.Events[i].ID == r.NoticeID {
						ep.Events[i].Status = "read"
						break
					}
				}
				return nil
			})
		}
	}
	return rep.Message, err
}

// The provider tick remains responsible for startup, ownership and retries.
// A Trunk notification simply asks it to check addressed deliveries sooner.
func (s pbxSession) watchDeliveries(ctx context.Context, wake chan<- struct{}) {
	tag := ""
	for ctx.Err() == nil {
		attempt, cancel := context.WithTimeout(ctx, 20*time.Second)
		rep, err := s.rpc(attempt, pbxRequest{Op: "watch-deliveries", Expect: tag})
		cancel()
		if err != nil {
			if sleepContext(ctx, time.Second) != nil {
				return
			}
			continue
		}
		if rep.Tag != tag {
			tag = rep.Tag
			select {
			case wake <- struct{}{}:
			default:
			}
		}
	}
}
