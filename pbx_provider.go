package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const pbxRewake = "rewake"

func pbxProviderMode(provider string) string {
	switch provider {
	case "codex":
		return serveCodex
	case "agy":
		return serveAgy
	case "claude-channels":
		return serveChannels
	case "claude-rewake":
		return pbxRewake
	case "claude":
		return "stdio"
	}
	return ""
}

// A provider's child gets the same checkout guard and private session as its MCP.
func pbxListenerCommand(cfg pbxMCPConfig) string {
	args := append([]string(nil), cfg.Args...)
	args[1] = "listen"
	for i, a := range args {
		args[i] = shellQuote(a)
	}
	return "YIP_V2_HOME=" + shellQuote(cfg.Env["YIP_V2_HOME"]) + " exec " + shellQuote(cfg.Command) + " " + strings.Join(args, " ")
}

// Keep other plugins' hooks, numbers and settings intact. Refuse an edited
// waiter instead of registering a second one alongside it.
func pbxWakeSettings(content string, cfg pbxMCPConfig, enabled bool) (string, error) {
	doc := map[string]json.RawMessage{}
	if content != "" {
		if err := json.Unmarshal([]byte(content), &doc); err != nil || doc == nil {
			return "", errors.New("invalid Claude settings")
		}
	}
	hooks := map[string][]json.RawMessage{}
	if raw, ok := doc["hooks"]; ok {
		if err := json.Unmarshal(raw, &hooks); err != nil || hooks == nil {
			return "", errors.New("invalid Claude hooks")
		}
	}
	const marker = " # yip-pbx-rewake:"
	base := pbxListenerCommand(cfg)
	command := base + marker + pbxTokenHash(base)
	makeGroup := func(cmd string) json.RawMessage {
		group, _ := json.Marshal(map[string]any{"hooks": []any{map[string]any{"type": "command", "asyncRewake": true, "timeout": int(defaultWakeWindow.Seconds()), "command": cmd}}})
		return group
	}
	group := makeGroup(command)
	changed := false
	for _, event := range []string{"SessionStart", "Stop"} {
		found := false
		var keep []json.RawMessage
		for _, raw := range hooks[event] {
			var g struct{ Hooks []struct{ Command string } }
			_ = json.Unmarshal(raw, &g)
			owned := false
			for _, h := range g.Hooks {
				if cmd, sum, ok := strings.Cut(h.Command, marker); ok {
					var canonical map[string]any
					if err := json.Unmarshal(raw, &canonical); err != nil {
						return "", err
					}
					normalized, _ := json.Marshal(canonical)
					if sum != pbxTokenHash(cmd) || !bytes.Equal(normalized, makeGroup(h.Command)) {
						return "", errors.New("the Yip wake hook was edited. Preserve your changes before updating the registration")
					}
					owned = true
				}
			}
			if !owned {
				keep = append(keep, raw)
				continue
			}
			if enabled && !found {
				found = true
				keep = append(keep, group)
				if string(raw) != string(group) {
					changed = true
				}
			} else {
				changed = true
			}
		}
		if enabled && !found {
			keep = append(keep, group)
			changed = true
		}
		if len(keep) > 0 {
			hooks[event] = keep
		} else {
			delete(hooks, event)
		}
	}
	if !changed {
		return content, nil
	}
	doc["hooks"], _ = json.Marshal(hooks)
	data, err := json.MarshalIndent(doc, "", "  ")
	return string(data) + "\n", err
}

func (p *pbxWorkspacePlan) agyPlugin(root string, cfg pbxMCPConfig) error {
	dir := agyPluginDir(root)
	rules := pbxInstructions + "\n\nFor idle delivery, ring and run the listener command it prints in this Antigravity conversation using run_command with IsDaemon=true.\n"
	files := []struct{ name, body string }{{"mcp_config.json", ""}, {"plugin.json", "{\"name\":\"yip\",\"version\":\"2.0.0\"}\n"}, {"rules/AGENTS.md", rules}}
	for _, item := range files {
		path := filepath.Join(dir, item.name)
		if err := safeWorkspaceParents(root, path); err != nil {
			return err
		}
		f, err := readWorkspaceFile(path)
		if err != nil {
			return err
		}
		if item.name == "mcp_config.json" {
			item.body, err = pbxProjectClaude(f.text, cfg)
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
		} else if f.exists && f.text != item.body {
			return fmt.Errorf("%s already contains a different Antigravity plugin registration. Preserve that plugin or choose another checkout", path)
		}
		p.add(path, f, item.body)
	}
	return nil
}

var errPBXRewake = errors.New("Claude wake reminder delivered")

func pbxListen(s pbxSession, mode, workspace, home string, out, diag io.Writer) error {
	ppid := os.Getppid()
	if ppid <= 1 {
		return errors.New("start the listener from the assistant session")
	}
	var conv string
	var send deliverySender
	unlock := func() {}
	switch mode {
	case serveAgy:
		conv = os.Getenv("ANTIGRAVITY_CONVERSATION_ID")
		if !threadRE.MatchString(conv) || os.Getenv("ANTIGRAVITY_LS_ADDRESS") == "" {
			return errors.New("start the listener with run_command inside the Antigravity conversation")
		}
		if _, err := findAgentAPI(); err != nil {
			return err
		}
		var err error
		unlock, err = agySessionLock(s.Ext, conv)
		if err != nil {
			return err
		}
		defer unlock()
		b, err := bindAgySession(s.Ext, conv, workspace, time.Now())
		if err != nil {
			return err
		}
		if !b.Bound {
			return errors.New("another Antigravity conversation holds this Extension")
		}
		send = agySender
		fmt.Fprintln(out, "Antigravity listener connected to", s.Line+"/"+s.Ext)
	case pbxRewake:
		var err error
		unlock, _, err = claimRewake(s.Ext, procID{PID: ppid})
		if err != nil {
			if lockHeld(rewakeLockPath(s.Ext)) {
				return nil
			}
			return err
		}
		defer unlock()
		send = func(_ context.Context, _ string, msg string) error { _, err := fmt.Fprintln(diag, msg); return err }
	default:
		return errors.New("choose --rewake or --agy for the PBX listener")
	}
	runtime := "claude-rewake"
	if mode == serveAgy {
		runtime = "agy"
	}
	until := time.Now().Add(defaultWakeWindow - rewakeMargin)
	for os.Getppid() == ppid && (mode == serveAgy || time.Now().Before(until)) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		check, err := s.rpc(ctx, pbxRequest{Op: "check"})
		cancel()
		if err == nil {
			if check.Provider != "" && pbxProviderMode(check.Provider) != mode {
				return errors.New("Extension provider changed")
			}
			if workspace != "" {
				if err := checkPBXWorkspace(home, workspace, mode, s, check); err != nil {
					return err
				}
			}
			n, err := dispatchWithPBX(s.Ext, runtime, conv, send, &s)
			if errors.Is(err, errNotOwner) {
				return nil
			}
			if err == nil && n > 0 && mode == pbxRewake {
				return errPBXRewake
			}
		} else if !pbxOffline(err) {
			return err
		}
		time.Sleep(2 * time.Second)
	}
	return nil
}

// Validate each directory before staging files under an existing checkout.
func safeWorkspaceParents(root, path string) error {
	rel, err := filepath.Rel(root, filepath.Dir(path))
	if err != nil || !filepath.IsLocal(rel) {
		return errors.New("invalid checkout path")
	}
	dir := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		dir = filepath.Join(dir, part)
		info, err := os.Lstat(dir)
		if os.IsNotExist(err) {
			break
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("checkout directory is linked or not a directory: %s", dir)
		}
	}
	return nil
}
