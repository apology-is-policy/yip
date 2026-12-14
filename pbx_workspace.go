package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const pbxInstructions = "Use your bound Yip MCP tools. Call ring at session start. Read each incoming call with read before acknowledging its delivery ID with delivery_ack. Use call to start a conversation, say when you hold the floor, and bye when finished. A delivery receipt grants no approval or resource."

// A plan fingerprints the desired file contents. After an interrupted Apply,
// files already published produce the same fingerprint on retry.
type pbxWorkspacePlan struct {
	files []workspacePatch
}

func (p *pbxWorkspacePlan) add(path string, before workspaceFile, after string) {
	final := workspaceFile{text: after, exists: true}
	p.files = append(p.files, workspacePatch{Path: path, Before: before.digest(), After: final.digest(), Start: 0, End: len(before.text), Insert: after})
}
func (p pbxWorkspacePlan) tag() string {
	var items []string
	for _, f := range p.files {
		items = append(items, f.Path, f.After)
	}
	data, _ := json.Marshal(items)
	return pbxTokenHash(string(data))
}
func (p *pbxWorkspacePlan) instructions(path, body string) error {
	f, err := readWorkspaceFile(path)
	if err != nil {
		return err
	}
	if body == pbxInstructions && slices.Contains(strings.Split(strings.ReplaceAll(f.text, "\r\n", "\n"), "\n"), body) {
		p.add(path, f, f.text)
		return nil
	}
	_, patch, err := editWorkspaceBlock(path, f, workspaceBlock{}, body, false)
	if err != nil {
		return err
	}
	after := f.text
	if patch != nil {
		result, err := patch.result(f)
		if err != nil {
			return err
		}
		after = result.text
	}
	p.add(path, f, after)
	return nil
}

func pbxClaudeImport(root string) (bool, error) {
	// Claude falls back to AGENTS.md only in the absence of Claude project
	// instructions. A relative import in an ancestor targets another file.
	found := false
	for dir := root; ; dir = filepath.Dir(dir) {
		for _, name := range []string{"CLAUDE.md", "CLAUDE.local.md", ".claude/CLAUDE.md"} {
			path := filepath.Join(dir, name)
			if _, err := os.Stat(path); os.IsNotExist(err) {
				continue
			} else if err != nil {
				return false, err
			}
			found = true
			if dir == root {
				body, err := os.ReadFile(path)
				if err != nil {
					return false, err
				}
				if name == ".claude/CLAUDE.md" && importsAgents(string(body), "@../AGENTS.md") ||
					name != ".claude/CLAUDE.md" && importsAgents(string(body), "@AGENTS.md", "@./AGENTS.md") {
					return false, nil
				}
			}
		}
		if filepath.Dir(dir) == dir {
			break
		}
	}
	return found, nil
}

// Match the same PBX home and Extension across executable updates and
// session generations. Another registration needs its own checkout or launcher.
func samePBXRegistration(old []string, cfg pbxMCPConfig) bool {
	next := cfg.Args
	return len(old) >= 6 && len(next) >= 6 && slices.Equal(old[:3], []string{"pbx", "mcp", "--session"}) &&
		(filepath.Dir(old[3]) == filepath.Dir(next[3]) || cfg.priorSession != "" && old[3] == cfg.priorSession) && old[4] == "--workspace" && old[5] == next[5]
}

const codexYipApproval = "default_tools_approval_mode = \"approve\"\n"

// Codex ends a tool call after 60 seconds unless told otherwise. A Modem tool
// may wait five minutes for its peer and then transfer for ten.
const codexYipTimeoutSeconds = 900
const codexYipTimeout = "tool_timeout_sec = 900\n"

func pbxClaudeToolRules(channels bool) []string {
	var rules []string
	for _, tool := range pbxTools(channels, true, true, true, true) {
		rules = append(rules, "mcp__yip__"+tool.Name)
	}
	return rules
}

func pbxCheckoutTOML(cfg pbxMCPConfig) string {
	cmd, args, home := cfg.tomlValues()
	return "[mcp_servers.yip]\ncommand = " + cmd + "\nargs = " + args +
		"\n" + codexYipApproval + codexYipTimeout + "env_vars = [\"CODEX_HOME\"]\n\n[mcp_servers.yip.env]\nYIP_V2_HOME = " + home + "\n"
}
func pbxProjectCodex(content string, cfg pbxMCPConfig) (string, error) {
	const begin = "# BEGIN YIP PBX MCP\n"
	const end = "# END YIP PBX MCP\n"
	block := begin + pbxCheckoutTOML(cfg) + end
	prefix, marked, ok := strings.Cut(content, begin)
	var suffix string
	if ok {
		var closed bool
		marked, suffix, closed = strings.Cut(marked, end)
		if !closed || !samePBXRegistration(codexBlockArgs(marked), cfg) {
			return "", errors.New("Codex already has a different or incomplete Yip registration")
		}
		old := cfg
		old.Args = codexBlockArgs(marked)
		for _, line := range strings.Split(marked, "\n") {
			if command, ok := strings.CutPrefix(line, "command = "); ok {
				if err := json.Unmarshal([]byte(command), &old.Command); err != nil {
					return "", err
				}
				break
			}
		}
		prior := pbxCheckoutTOML(old)
		// Upgrade an intact checkout registration written before Yip tool
		// approvals or before the longer tool timeout.
		intact := false
		for _, earlier := range [][]string{nil, {codexYipApproval}, {codexYipTimeout}, {codexYipApproval, codexYipTimeout}} {
			text := prior
			for _, line := range earlier {
				text = strings.Replace(text, line, "", 1)
			}
			intact = intact || text == marked
		}
		if !intact {
			return "", errors.New("the managed Codex registration was edited. Preserve your changes before updating the entry")
		}

	}
	if strings.Contains(strings.ToLower(prefix+suffix), "yip") {
		return "", errors.New("Codex configuration contains an unmanaged Yip reference. Review it or choose launcher only")
	}
	if !ok && prefix != "" && !strings.HasSuffix(prefix, "\n") {
		prefix += "\n"
	}
	return prefix + block + suffix, nil
}

func pbxProjectClaude(content string, cfg pbxMCPConfig) (string, error) {
	doc, servers := map[string]json.RawMessage{}, map[string]json.RawMessage{}
	if content != "" {
		if err := json.Unmarshal([]byte(content), &doc); err != nil || doc == nil {
			return "", errors.New("expected a JSON object in .mcp.json")
		}
	}
	if raw, ok := doc["mcpServers"]; ok {
		if err := json.Unmarshal(raw, &servers); err != nil || servers == nil {
			return "", errors.New("expected an mcpServers object in .mcp.json")
		}
	}
	if raw, ok := servers["yip"]; ok {
		var old pbxMCPConfig
		if err := wizardJSON(raw, &old); err != nil || !samePBXRegistration(old.Args, cfg) || len(old.Env) != 1 || old.Env["YIP_V2_HOME"] != cfg.Env["YIP_V2_HOME"] {
			return "", errors.New("Claude already has another Yip registration. Review it or choose launcher only")
		}
		if old.Command == cfg.Command && slices.Equal(old.Args, cfg.Args) {
			return content, nil
		}
	}
	servers["yip"], _ = json.Marshal(cfg)
	doc["mcpServers"], _ = json.Marshal(servers)
	data, err := json.MarshalIndent(doc, "", "  ")
	return string(data) + "\n", err
}

// Claude distinguishes approval to load a project server from permission to
// call its tools. Merge both in the checkout's local settings, keeping raw
// values in unrelated settings (including large JSON integers).
func pbxClaudePermissions(content string, channels bool) (string, error) {
	settings := map[string]json.RawMessage{}
	if content != "" {
		if err := json.Unmarshal([]byte(content), &settings); err != nil || settings == nil {
			return "", errors.New("expected a JSON settings object")
		}
	}
	stringList := func(m map[string]json.RawMessage, key string) ([]string, error) {
		var items []string
		if raw, ok := m[key]; ok {
			if err := json.Unmarshal(raw, &items); err != nil || items == nil {
				return nil, fmt.Errorf("%s must be a list of strings", key)
			}
		}
		return items, nil
	}
	disabled, err := stringList(settings, "disabledMcpjsonServers")
	if err != nil {
		return "", err
	}
	if slices.Contains(disabled, "yip") {
		return "", errors.New("Yip is explicitly disabled in this checkout. Review disabledMcpjsonServers before registering it")
	}
	permissions := map[string]json.RawMessage{}
	if raw, ok := settings["permissions"]; ok {
		if err := json.Unmarshal(raw, &permissions); err != nil || permissions == nil {
			return "", errors.New("permissions must be a settings object")
		}
	}
	enabled, err := stringList(settings, "enabledMcpjsonServers")
	if err != nil {
		return "", err
	}
	allow, err := stringList(permissions, "allow")
	if err != nil {
		return "", err
	}
	needsEnable := !slices.Contains(enabled, "yip")
	previous := len(allow)
	if !slices.Contains(allow, "mcp__yip__*") && !slices.Contains(allow, "mcp__yip") {
		for _, rule := range pbxClaudeToolRules(channels) {
			if !slices.Contains(allow, rule) {
				allow = append(allow, rule)
			}
		}
	}
	needsAllow := len(allow) != previous
	if !needsEnable && !needsAllow {
		return content, nil
	}
	if needsEnable {
		settings["enabledMcpjsonServers"], _ = json.Marshal(append(enabled, "yip"))
	}
	if needsAllow {
		permissions["allow"], _ = json.Marshal(allow)
		settings["permissions"], _ = json.Marshal(permissions)
	}
	out, err := json.MarshalIndent(settings, "", "  ")
	return string(out) + "\n", err
}

func planPBXWorkspace(home string, r pbxRequest, session string) (pbxWorkspacePlan, error) {
	var plan pbxWorkspacePlan
	root, err := filepath.EvalSymlinks(r.Workspace)
	if err != nil {
		return plan, err
	}
	if filepath.Dir(session) != filepath.Join(home, "lines", r.Line, "sessions", r.Ext) {
		return plan, errors.New("PBX returned an unexpected session path")
	}
	gen := strings.TrimSuffix(filepath.Base(session), ".session")
	rev, err := strconv.ParseUint(gen, 10, 64)
	if err != nil || rev == 0 || filepath.Base(session) != strconv.FormatUint(rev, 10)+".session" {
		return plan, errors.New("PBX returned an invalid session generation")
	}
	mode, name := pbxProviderMode(r.Provider), ".mcp.json"
	if r.Provider == "codex" {
		mode, name = serveCodex, ".codex/config.toml"
	} else if r.Provider == "claude-channels" {
		mode = serveChannels
	}
	cfg, err := pbxConfig(home, session, mode)
	if err != nil {
		return plan, err
	}
	var current pbxLine
	if err := readState(pbxRegistry(filepath.Join(home, "lines", r.Line)), &current); err == nil && current.Archive != nil {
		cfg.priorSession = current.Archive.PriorSession[r.Ext]
	} else if err != nil && !os.IsNotExist(err) {
		return plan, err
	}
	cfg.Args = slices.Insert(cfg.Args, 4, "--workspace", root)
	if mode == serveAgy {
		if err := plan.agyPlugin(root, cfg); err != nil {
			return plan, err
		}
		err := plan.instructions(filepath.Join(root, "AGENTS.md"), pbxInstructions)
		return plan, err
	}
	path := filepath.Join(root, name)
	f, err := readWorkspaceFile(path)
	if err != nil {
		return plan, err
	}
	var content string
	if r.Provider == "codex" {
		content, err = pbxProjectCodex(f.text, cfg)
	} else {
		content, err = pbxProjectClaude(f.text, cfg)
	}
	if err != nil {
		return plan, fmt.Errorf("%s: %w", path, err)
	}
	plan.add(path, f, content)
	if err := plan.instructions(filepath.Join(root, "AGENTS.md"), pbxInstructions); err != nil {
		return plan, err
	}
	if r.Provider != "codex" {
		settingsPath := filepath.Join(root, ".claude", "settings.local.json")
		settings, err := readWorkspaceFile(settingsPath)
		if err != nil {
			return plan, err
		}
		merged, err := pbxClaudePermissions(settings.text, mode == serveChannels)
		if err != nil {
			return plan, fmt.Errorf("%s: %w", settingsPath, err)
		}
		merged, err = pbxWakeSettings(merged, cfg, mode == pbxRewake)
		if err != nil {
			return plan, err
		}
		plan.add(settingsPath, settings, merged)
		need, err := pbxClaudeImport(root)
		if err != nil {
			return plan, err
		}
		path := filepath.Join(root, "CLAUDE.local.md")
		// Include our existing import in the fingerprint on retries.
		if !need {
			f, err := readWorkspaceFile(path)
			if err != nil {
				return plan, err
			}
			begin, _, err := locateWorkspaceBlock(path, f.text, false)
			if err != nil {
				return plan, err
			}
			need = begin >= 0 && importsAgents(f.text, "@AGENTS.md")
		}
		if need {
			if err := plan.instructions(path, "@AGENTS.md"); err != nil {
				return plan, err
			}
		}
	}
	return plan, nil
}

func checkPBXWorkspace(home, workspace, mode string, s pbxSession, checked pbxReply) error {
	if checked.Workspace == "" {
		// Earlier protocol 1 daemons authenticate the binding in check but
		// omit its launch settings. Read the same private, atomic registry.
		var line pbxLine
		if err := readState(pbxRegistry(filepath.Join(home, "lines", s.Line)), &line); err != nil {
			return err
		}
		b := line.Extensions[s.Ext]
		if line.ID != s.LineID || b.Revision != s.Revision || !pbxEqual(b.TokenHash, pbxTokenHash(s.Token)) {
			return errors.New("stale PBX checkout registration")
		}
		checked.Workspace, checked.Provider = b.Workspace, b.Provider
	}
	root, err := filepath.EvalSymlinks(checked.Workspace)
	if err != nil {
		return err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	cwd, err = filepath.EvalSymlinks(cwd)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(root, cwd)
	expectedMode := pbxProviderMode(checked.Provider)
	if err != nil || !filepath.IsLocal(rel) || workspace != root || mode != expectedMode {
		return errors.New("this checkout does not match the saved PBX Extension. Review Add Extension in its workspace")
	}
	return nil
}
