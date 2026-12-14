package main

// #include "bridge.h"
// #include <stdlib.h>
import "C"

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"unicode"
	"unsafe"
)

// Each field becomes exactly one argv value (or a checkbox, positional
// argument or stdin body). No shell interprets operator input.
type formField struct {
	label, flag      string
	optional, toggle bool
	path, secret     bool
}

func field(label, flag string) formField { return formField{label: label, flag: flag} }
func optional(label, flag string) formField {
	return formField{label: label, flag: flag, optional: true}
}
func pathField(label, flag string) formField {
	return formField{label: label, flag: flag, path: true}
}
func optionalPath(label, flag string) formField {
	return formField{label: label, flag: flag, optional: true, path: true}
}
func optionalSecret(label, flag string) formField {
	return formField{label: label, flag: flag, optional: true, secret: true}
}
func toggle(label, flag string) formField {
	return formField{label: label, flag: flag, optional: true, toggle: true}
}

type boardAction struct {
	group, label, command string
	fields                []formField
}

func form(group, label, command string, fields ...formField) boardAction {
	return boardAction{group, label, command, fields}
}

var clientDir = pathField("Client directory", "--dir")
var adminDir = pathField("Operator client directory", "--dir")
var relayDir = pathField("Relay data directory", "--dir")
var descriptor = pathField("Signed descriptor file", "--descriptor")
var digest = field("Trusted descriptor fingerprint", "--expect")
var operatorKey = pathField("Operator key file", "--operator-key")
var requestFile = pathField("Join request file", "--request")
var challengeFile = pathField("Challenge file", "--challenge")
var runtimeField = field("Runtime", "--runtime")
var lineField = field("Local line", "--line")
var profileField = optional("Profile", "--profile")
var seatField = optional("Seat name", "--as")
var actorField = field("Actor", "--actor")
var byField = optional("Attribution", "--by")
var rootKey = pathField("Root key file", "--root-key")
var callID = field("Call ID", "--call")
var fromActor = field("Sending actor", "--from")
var message = field("Message", "--body")
var dispute = field("Dispute ID", "--dispute")
var setupFolder = pathField("Private operator setup folder", "--workspace")
var hostFolder = pathField("Private relay host folder", "--workspace")
var inviteFolder = pathField("Private folder for this invitation", "--workspace")
var memberFolder = pathField("Private workstation folder", "--workspace")
var exchangeFolder = pathField("Authenticated exchange folder", "--exchange")
var pbxLineField = field("PBX Line", "")
var pbxExtension = field("Extension name", "")
var pbxSessionFile = pathField("Private session file", "--session")
var modemPeer = field("Peer Extension", "")
var pbxCheckout = pathField("Working directory", "--workspace")

var actions = []boardAction{
	form("Workstation PBX", "Create offline Line", "pbx line create", pbxLineField),
	form("Workstation PBX", "Connect enrolled workstation", "pbx line connect", pbxLineField, pathField("Enrolled member directory", "--client-dir")),
	form("Workstation PBX", "Disconnect Trunk", "pbx line disconnect", pbxLineField),
	form("Workstation PBX", "Add Extension", "pbx ext add", pbxLineField, pbxExtension),
	form("Workstation PBX", "Bind Extension", "pbx ext bind", pbxLineField, pbxExtension, pathField("Private session file", "--out")),
	form("Workstation PBX", "Launch Codex", "pbx launch codex", pbxSessionFile, pbxCheckout),
	form("Workstation PBX", "Launch Claude", "pbx launch claude", pbxSessionFile, pbxCheckout),
	form("Workstation PBX", "Launch Claude with Channels", "pbx launch claude-channels", pbxSessionFile, pbxCheckout),
	form("Workstation PBX", "Send a parcel", "modem send", modemPeer, pathField("File in this checkout", ""), pbxSessionFile),
	form("Workstation PBX", "Receive a parcel", "modem receive", modemPeer, pbxSessionFile),
	form("Workstation PBX", "Offer a Git export", "modem export", modemPeer, pathField("Dedicated bare repository", ""), pbxSessionFile),
	form("Workstation PBX", "Fetch a Git branch", "modem fetch", modemPeer, field("Branch", ""), pbxSessionFile),
	form("Workstation PBX", "Show MCP configuration", "pbx mcp-config", pbxSessionFile),
	form("Workstation PBX", "Show Line and Extensions", "pbx line info", pbxLineField),
	form("Workstation PBX", "List PBX Lines", "pbx line list"),
	form("Workstation PBX", "Start workstation PBX", "pbx start"),
	form("Workstation PBX", "PBX status", "pbx status"),
	form("Workstation PBX", "Stop workstation PBX", "pbx stop"),
	form("Workstation PBX", "Review Line publication", "pbx line publish", pbxLineField, pathField("CO host identity", "--host")),
	form("Workstation PBX", "Publish reviewed Line", "pbx line publish", pbxLineField, pathField("CO host identity", "--host"), field("Reviewed checkpoint head", "--expect-head"), pathField("New transfer folder", "--out"), optionalPath("Signing root key", "--root-key")),
	form("Workstation Bays", "List Bays", "pbx bay list", optional("Bay name", "")),
	form("Workstation Bays", "Add a Bay", "pbx bay add", field("Bay name", ""), field("Description", "")),
	form("Workstation Bays", "Show recent activity", "pbx bay history", field("Bay name", "")),
	form("Workstation Bays", "Recover an expired lease", "pbx bay recover", field("Bay name", ""), field("Current lease ticket", ""), field("Recovery reason", "")),
	form("Set up a relay", "Create host identity", "ldr wizard host", hostFolder, field("Public HTTPS URL", "--url"), toggle("Use a WebSocket tunnel", "--tunnel")),
	form("Set up a relay", "Prepare keys and sign line", "ldr wizard prepare", setupFolder, pathField("Host identity from relay", "--in"), optionalPath("First root key location", "--root-a"), optionalPath("Second root key location", "--root-b"), optionalPath("Operator key location", "--operator-key")),
	form("Set up a relay", "Provision on relay host", "ldr wizard provision", hostFolder, pathField("Signed line from operator", "--in")),
	form("Set up a relay", "Start relay here", "@wizard-serve", hostFolder, optional("Listener address override", "--listen")),
	form("Set up a relay", "Initialize line", "ldr wizard initialize", setupFolder),
	form("Set up a relay", "Show setup progress", "ldr wizard status", setupFolder),
	form("Set up a relay", "Accept published Line", "co accept-handover", hostFolder, pathField("Received transfer folder", "--in"), field("Trusted handover SHA-256", "--expect")),
	form("Invite a workstation", "Pair through relay", "ldr wizard pair-invite", inviteFolder, field("Workstation name", "--namespace"), optionalPath("Operator setup folder", "--setup"), optional("Maximum actors (default 4)", "--actor-limit"), toggle("Exclude encrypted content", "--no-reader"), optional("Ticket lifetime (default 30m)", "--ttl"), optionalPath("Existing operator client directory", "--admin-dir"), optionalPath("Existing operator signing key", "--operator-key")),
	form("Invite a workstation", "Approve relay workstation", "ldr wizard pair-invite --wait", inviteFolder, optional("Confirmed workstation code", "--code")),
	form("Invite a workstation", "Cancel relay invitation", "ldr wizard pair-cancel", inviteFolder, optionalPath("Existing operator client directory", "--admin-dir"), optionalPath("Existing operator signing key", "--operator-key")),
	form("Invite a workstation", "Create invitation", "ldr wizard invite", inviteFolder, field("Workstation name", "--namespace"), optionalPath("Operator setup folder", "--setup"), optional("Maximum actors (default 4)", "--actor-limit"), toggle("Exclude encrypted content", "--no-reader"), optionalPath("Existing operator client directory", "--admin-dir"), optionalPath("Existing operator signing key", "--operator-key")),
	form("Invite a workstation", "Review workstation request", "ldr wizard review", inviteFolder, pathField("Request from workstation", "--in")),
	form("Invite a workstation", "Approve workstation", "ldr wizard approve", inviteFolder, field("Code from workstation owner", "--code")),
	form("Invite a workstation", "Complete enrollment", "ldr wizard admit", inviteFolder, pathField("Proof from workstation", "--in")),
	form("Invite a workstation", "Pair using an exchange folder", "ldr wizard exchange-invite", inviteFolder, exchangeFolder, optional("Confirmed workstation code", "--code"), toggle("Wait for the workstation (2 minutes)", "--wait")),
	form("Invite a workstation", "Show invitation progress", "ldr wizard status", inviteFolder),
	form("Join a line", "Pair through relay", "ldr wizard pair-join --wait", memberFolder, optionalSecret("Pairing ticket from operator", "@stdin"), optional("Declare actor", "--actor")),
	form("Join a line", "Open invitation", "ldr wizard join", memberFolder, pathField("Invitation from operator", "--in")),
	form("Join a line", "Answer operator challenge", "ldr wizard prove", memberFolder, pathField("Challenge from operator", "--in")),
	form("Join a line", "Activate workstation", "ldr wizard activate", memberFolder),
	form("Join a line", "Declare workstation actor", "@wizard-declare", memberFolder, actorField),
	form("Join a line", "Install fresh handover", "ldr handover", clientDir, pathField("Operator handover file", "--in"), field("Trusted handover SHA-256", "--expect")),
	form("Join a line", "Connect local seat", "@wizard-attach", memberFolder, lineField, field("Local seat", "--as"), actorField),
	form("Join a line", "Join using an exchange folder", "ldr wizard exchange-join", memberFolder, exchangeFolder, toggle("Wait for the operator (2 minutes)", "--wait")),
	form("Join a line", "Show workstation progress", "ldr wizard status", memberFolder),
	form("Connect to relay", "Inspect signed descriptor", "ldr inspect", descriptor),
	form("Connect to relay", "Verify relay connection", "ldr inspect --probe", descriptor, digest),
	form("Connect to relay", "Create workstation request", "ldr join request", descriptor, digest, clientDir, field("Workstation namespace", "--namespace"), optional("Actor limit", "--actor-limit"), toggle("Receive encrypted content", "--reader"), pathField("Save request to", "--out")),
	form("Connect to relay", "Prove workstation keys", "ldr join prove", clientDir, pathField("Trusted operator public key", "--operator-pub"), requestFile, challengeFile, pathField("Save proof to", "--out")),
	form("Connect to relay", "Activate workstation", "ldr join activate", clientDir),
	form("Connect to relay", "Declare actor", "ldr actor declare", clientDir, actorField),
	form("Connect to relay", "Remove actor", "ldr actor remove", clientDir, actorField),
	form("Connect to relay", "Attach local line", "ldr attach", clientDir, lineField, seatField, optional("Relay actor", "--actor")),
	form("Connect to relay", "Detach local line", "ldr detach", lineField),
	form("Enroll workstation", "Inspect signed request", "ldr join inspect", requestFile),
	form("Enroll workstation", "Issue challenge", "ldr join challenge", operatorKey, requestFile, field("Reviewed request digest", "--expect-request"), field("Verified signing fingerprint", "--expect-signing"), field("Verified encryption fingerprint", "--expect-encryption"), pathField("Save challenge to", "--out-challenge"), pathField("Keep secret in local file", "--out-secret")),
	form("Enroll workstation", "Enroll verified workstation", "ldr join enroll", adminDir, operatorKey, requestFile, challengeFile, pathField("Local challenge secret file", "--secret"), pathField("Workstation proof file", "--proof")),
	form("Enroll workstation", "Activate reader epoch", "ldr epoch activate", adminDir, operatorKey),
	form("Enroll workstation", "Revoke credential", "ldr join revoke", adminDir, operatorKey, field("Credential ID", "--cred-id")),
	form("Create a Line", "Workstation PBX Line", "pbx line create", field("Line name", "")),
	form("Create a Line", "Project Line", "switchboard --create-line", field("Line name", "")),
	form("Add Extension", "Add Extension", "@agent", lineField, field("Assistant", ""), field("Extension name", ""), field("Workspace", ""), optional("Folder", ""), optional("Profile name", ""), field("Claude wakeup", ""), toggle("Use shared Claude settings", ""), toggle("Register a seat explicitly", ""), field("Project instructions", ""), toggle("Show local files in Git", "")),
	form("Bring this Line onto a Trunk", "Bring this Line onto a Trunk", "@trunk", lineField, clientDir, optional("Actor mappings", ""), optional("Archived call ID", "")),
	form("Manage Lines", "View another line", "@line", lineField),
	form("Extension settings", "Extension settings", "@workspace", lineField, field("Extension", "--as"), field("Project instructions", ""), field("Git visibility", "")),
	form("Manage Agents", "Launch PBX Extension", "@launch-pbx", field("Registered Extension", "")),
	form("Manage Agents", "Remove agent", "uninstall", lineField, field("Agent name", "--as"), profileField),
	form("Diagnostics", "Run Doctor", "doctor", runtimeField, profileField, optional("Line", "--line")),
	form("Diagnostics", "Re-probe overdue local endpoints", "switchboard --reprobe", lineField, byField),
	form("Client tools", "Client status", "ldr status", clientDir),
	form("Client tools", "Sync client", "ldr sync", clientDir),
	form("Client tools", "List actors", "ldr actor list", clientDir),
	form("Client tools", "Set actor addressing", "ldr actor addressing", clientDir, actorField, field("Default addressing (true/false)", "--default")),
	form("Client tools", "List registers", "ldr register list", clientDir, optional("Register", "--register")),
	form("Client tools", "Update actor register", "ldr register put", clientDir, actorField, field("Register", "--register"), message),
	form("Relay calls", "List calls", "ldr call list", clientDir, optional("Actor", "--actor"), toggle("Include all", "--all")),
	form("Relay calls", "Read call", "ldr call read", clientDir, callID),
	form("Relay calls", "Open call", "ldr call open", clientDir, fromActor, field("Recipient", "--to"), callID, field("Subject", "--subject"), message),
	form("Relay calls", "Send turn", "ldr call say", clientDir, fromActor, callID, message, toggle("Barge", "--barge")),
	form("Relay calls", "Say bye", "ldr call bye", clientDir, fromActor, callID),
	form("Relay calls", "Add actor note", "ldr call note", clientDir, fromActor, callID, message),
	form("Relay calls", "Set call status", "ldr call status", clientDir, fromActor, callID, field("State", "--state"), optional("Reason", "--reason"), optional("Related call", "--related")),
	form("Relay calls", "Attach file", "ldr call attach", clientDir, fromActor, callID, pathField("Attachment file", "--path")),
	form("Relay calls", "Ratify as operator", "ldr call ratify", adminDir, operatorKey, callID, message),
	form("Relay calls", "Record dispute", "ldr call dispute", clientDir, fromActor, callID, field("Claim", "--claim")),
	form("Relay calls", "Record measurement", "ldr call measure", clientDir, fromActor, callID, dispute, field("Command", "--cmd")),
	form("Relay calls", "Resolve dispute", "ldr call resolve", clientDir, fromActor, callID, dispute, field("Kind", "--kind"), field("Detail", "--detail")),
	form("Relay broadcasts", "List broadcasts", "ldr broadcast list", clientDir, optional("Actor", "--actor"), toggle("Include all", "--all")),
	form("Relay broadcasts", "Read broadcast", "ldr broadcast read", clientDir, actorField, field("Broadcast ID", "--id")),
	form("Relay broadcasts", "Reply to broadcast", "ldr broadcast reply", clientDir, actorField, field("Broadcast ID", "--id"), message),
	form("Resources", "Inspect resource configuration", "config show"),
	form("Resources", "Initialize resource configuration", "config init", toggle("All line clients have restarted", "--clients-restarted")),
	form("Resources", "Migrate resource configuration", "config migrate", toggle("All line clients have restarted", "--clients-restarted")),
	form("Resources", "Validate configuration", "config validate", pathField("Configuration file", "")),
	form("Resources", "Apply configuration", "config apply", pathField("Configuration file", ""), toggle("All line clients have restarted", "--clients-restarted")),
	form("Host a line", "Generate relay certificate", "relay init", relayDir, field("Certificate hostnames", "--hosts")),
	form("Host a line", "Provision signed line", "relay provision", relayDir, descriptor),
	form("Host a line", "Serve in this terminal", "@serve", relayDir, optional("Direct listen address or off", "--listen"), optional("Tunnel loopback address or Unix socket", "--tunnel-listen"), optional("Tunnel path", "--tunnel-path"), optionalPath("TLS certificate file", "--cert"), optionalPath("TLS private key file", "--key"), optional("Tunnel capacity", "--max-tunnels"), optional("Authentication concurrency", "--max-auth"), optional("Per-line admission limit", "--max-per-line")),
	form("Host a line", "Inspect live relay", "relay clock status", relayDir),
	form("Host a line", "Inspect offline store", "relay status", relayDir),
	form("Host a line", "Resume relay clock", "relay clock resume", relayDir, field("Hosted line ID", "--line-id")),
	form("Host a line", "Monitor local admin socket", "@monitor", pathField("Relay admin socket path", "--admin-sock")),
	form("Line administration", "Generate signing key", "ldr root keygen", pathField("Private key output file", "--out"), pathField("Public key output file", "--pub"), optional("Algorithm", "--alg")),
	form("Line administration", "Sign line descriptor", "ldr root descriptor", pathField("First root public key file", "--root1"), pathField("Second root public key file", "--root2"), pathField("Root signing key file", "--signer"), field("Relay HTTPS URL", "--url"), field("TLS policy", "--tls-policy"), optionalPath("SPKI pin or CA file", "--tls-pin"), optional("Session binding", "--session-binding"), optional("Inner server name", "--inner-server-name"), optional("Outer TLS policy", "--outer-tls-policy"), optionalPath("Outer pin or CA file", "--outer-tls-pin"), pathField("Save descriptor to", "--out")),
	form("Line administration", "Create operator reader request", "ldr root reader-request", adminDir, field("Namespace", "--namespace"), pathField("Save request to", "--out")),
	form("Line administration", "Replace root key", "ldr root replace-root", adminDir, rootKey, pathField("Old root public key file", "--old-root-pub"), pathField("New root public key file", "--new-root-pub")),
	form("Line administration", "Initialize provisioned line", "ldr root init-line", adminDir, descriptor, rootKey),
	form("Line administration", "Authorize operator", "ldr root authorize-operator", adminDir, rootKey, pathField("Operator public key", "--operator-pub")),
	form("Line administration", "Revoke operator", "ldr root revoke-operator", adminDir, rootKey, pathField("Operator public key", "--operator-pub")),
	form("Broadcasts", "Send local briefing", "broadcast briefing", lineField, byField, field("Recipients (comma-separated)", "--to"), field("Message", "@stdin")),
	form("Broadcasts", "Send local announcement", "broadcast announcement", lineField, byField, field("Recipients (comma-separated)", "--to"), field("Message", "@stdin")),
	form("Broadcasts", "Send local regroup", "broadcast regroup", lineField, byField, field("Recipients (comma-separated)", "--to"), field("Message", "@stdin")),
	form("Broadcasts", "Send PBX broadcast", "pbx line broadcast", pbxLineField, field("Broadcast ID", "--id"), field("Kind", "--kind"), field("Recipients (comma-separated)", "--to"), field("Message", "@stdin")),
	form("Broadcasts", "Send Trunk broadcast", "pbx line broadcast", pbxLineField, pathField("Operator client directory", "--admin-dir"), operatorKey, field("Broadcast ID", "--id"), field("Kind", "--kind"), field("Recipients (comma-separated)", "--to"), field("Message", "@stdin")),
	form("Broadcasts", "Send relay broadcast", "ldr broadcast create", adminDir, operatorKey, field("Kind", "--kind"), field("Recipients (comma-separated)", "--to"), byField, field("Message", "--body")),
	form("Calls", "Note as operator", "switchboard --note", lineField, field("Call ID", "--call"), byField, field("Message", "@stdin")),
	form("Calls", "Signed note as operator", "ldr call ratify", adminDir, operatorKey, field("Call ID", "--call"), field("Message", "--body")),
	form("Calls", "Arbitrate local dispute", "switchboard --arbitrate", lineField, field("Call ID", "--call"), field("Dispute ID", "--dispute"), byField, field("Resolution", "@stdin")),
}

func expandHomePath(path string) (string, error) {
	if !strings.HasPrefix(path, "~/") {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, path[2:]), nil
}

func cstrings(values ...string) ([]*C.char, func()) {
	out := make([]*C.char, len(values))
	for i, s := range values {
		out[i] = C.CString(s)
	}
	return out, func() {
		for _, p := range out {
			C.free(unsafe.Pointer(p))
		}
	}
}
func registerActions() {
	for _, a := range actions {
		v, free := cstrings(a.group, a.label)
		C.board_action(v[0], v[1])
		free()
		for _, f := range a.fields {
			label := f.label
			if f.optional && !f.toggle {
				label += " (optional)"
			}
			s, free := cstrings(label)
			var kind C.int
			if f.toggle {
				kind = 1
			} else if f.secret {
				kind = 2
			}
			C.board_field(s[0], kind)
			free()
		}
	}
}
func (a boardAction) arguments(values []string) (args []string, body string, err error) {
	if len(values) != len(a.fields) {
		return nil, "", fmt.Errorf("invalid field count")
	}
	if a.command == "@trunk" {
		name, pbx := strings.CutPrefix(values[0], pbxLabel)
		if !extensionName.MatchString(name) {
			return nil, "", fmt.Errorf("select a local Line first")
		}
		if pbx {
			return []string{"pbx", "trunk", "status", name}, "", nil
		}
		return []string{"--line", name, "trunk", "status"}, "", nil
	}
	if a.command == "@workspace" {
		return settingsArguments(values)
	}
	if a.command == "@agent" {
		return agentArguments(values)
	}
	args = strings.Fields(a.command)
	for i, f := range a.fields {
		v := strings.TrimSpace(values[i])
		if v == "" {
			if f.flag == "--by" && os.Getenv("YIP_SWITCHBOARD_BY") != "" {
				args = append(args, f.flag, os.Getenv("YIP_SWITCHBOARD_BY"))
				continue
			}
			if f.optional {
				continue
			}
			return nil, "", fmt.Errorf("Enter %s", f.label)
		}
		if f.toggle {
			args = append(args, f.flag)
			continue
		}
		if f.flag == "@stdin" {
			body = values[i]
			if f.secret && strings.HasPrefix(a.command, "ldr wizard pair-join") {
				args = append(args, "--ticket-stdin")
			}
			continue
		}
		if strings.HasPrefix(v, "--") {
			return nil, "", fmt.Errorf("%s cannot begin with --", f.label)
		}
		if f.flag == "--to" {
			v = strings.Join(recipients(v), ",")
		}
		if f.path {
			v, err = expandHomePath(v)
		} else if f.flag == "--tunnel-listen" && strings.HasPrefix(v, "unix:~/") {
			var path string
			path, err = expandHomePath(strings.TrimPrefix(v, "unix:"))
			v = "unix:" + path
		}
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", f.label, err)
		}
		if f.flag != "" {
			args = append(args, f.flag)
		}
		args = append(args, v)
	}
	switch a.command {
	case "@wizard-declare", "@wizard-attach":
		command := []string{"ldr", "actor", "declare"}
		if a.command == "@wizard-attach" {
			command = []string{"ldr", "attach"}
		}
		command = append(command, "--dir", filepath.Join(args[2], "client"))
		args = append(command, args[3:]...)
	}
	return args, body, nil
}

// Keep the process draining output after the display budget is consumed.
type displayOutput struct {
	mu        sync.Mutex
	buf       strings.Builder
	truncated bool
}

func (w *displayOutput) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := min(len(b), 65536-w.buf.Len())
	_, _ = w.buf.Write(b[:n])
	if n < len(b) {
		w.truncated = true
	}
	return len(b), nil
}

type progressStream struct {
	out        *displayOutput
	onProgress func(string)
	inFrame    bool
	frame      strings.Builder
}

func sanitizeDisplayText(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
}

func (ps *progressStream) Write(b []byte) (int, error) {
	total := len(b)
	for len(b) > 0 {
		idx := strings.IndexByte(string(b), '\x1e')
		if !ps.inFrame {
			if idx < 0 {
				_, _ = ps.out.Write(b)
				break
			}
			if idx > 0 {
				_, _ = ps.out.Write(b[:idx])
			}
			ps.inFrame = true
			ps.frame.Reset()
			b = b[idx+1:]
		} else {
			if idx < 0 {
				if ps.frame.Len() < 4096 {
					_, _ = ps.frame.Write(b[:min(len(b), 4096-ps.frame.Len())])
				}
				break
			}
			if idx > 0 && ps.frame.Len() < 4096 {
				_, _ = ps.frame.Write(b[:min(idx, 4096-ps.frame.Len())])
			}
			ps.inFrame = false
			if ps.onProgress != nil {
				if msg := strings.TrimSpace(sanitizeDisplayText(ps.frame.String())); msg != "" {
					ps.onProgress(msg)
				}
			}
			ps.frame.Reset()
			b = b[idx+1:]
		}
	}
	return total, nil
}

func runAction(ctx context.Context, yip, dir string, args []string, body string) (string, error) {
	return runActionWithProgress(ctx, yip, dir, args, body, nil)
}

func runActionWithProgress(ctx context.Context, yip, dir string, args []string, body string, onProgress func(string)) (string, error) {
	cmd := exec.CommandContext(ctx, yip, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "YIP_SWITCHBOARD_PROGRESS=1")
	cmd.Stdin = strings.NewReader(body)
	var out displayOutput
	cmd.Stdout = &out
	cmd.Stderr = &progressStream{out: &out, onProgress: onProgress}
	err := cmd.Run()
	out.mu.Lock()
	raw := out.buf.String()
	truncated := out.truncated
	out.mu.Unlock()
	msg := sanitizeDisplayText(raw)
	if truncated {
		msg += "\nOutput truncated."
	}
	return strings.TrimSpace(msg), err
}
func actionStatus(message string, busy, failed bool) {
	text, free := cstrings(terminalCells(message))
	defer free()
	var state C.int
	if busy {
		state = 1
	}
	if failed {
		state = 2
	}
	C.board_result(text[0], state)
}
