package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPBXCheckoutPlans(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "repo")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "pbx")
	touch := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	plan := func(provider, ext string) (pbxWorkspacePlan, error) {
		r := pbxRequest{Line: "studio", Ext: ext, Provider: provider, Workspace: dir}
		return planPBXWorkspace(home, r, filepath.Join(home, "lines", r.Line, "sessions", ext, "1.session"))
	}
	mustPlan := func(provider, ext string) pbxWorkspacePlan {
		t.Helper()
		p, err := plan(provider, ext)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	apply := func(p pbxWorkspacePlan) {
		t.Helper()
		for _, f := range p.files {
			if err := f.apply(); err != nil {
				t.Fatal(err)
			}
		}
	}
	touch("AGENTS.md", "Team guidelines\r\n")
	codex := mustPlan("codex", "review")
	if _, err := os.Stat(filepath.Join(dir, ".codex")); !os.IsNotExist(err) {
		t.Fatal("preview created config directory")
	}
	// Simulate an interrupted Apply after the provider file was written.
	if err := codex.files[0].apply(); err != nil {
		t.Fatal(err)
	}
	if p := mustPlan("codex", "review"); p.tag() != codex.tag() {
		t.Fatal("partially published plan changed")
	} else {
		apply(p)
	}
	if _, err := plan("codex", "writer"); err == nil {
		t.Fatal("second Codex took over checkout")
	}
	installed := readWorkspaceText(t, filepath.Join(dir, ".codex", "config.toml"))
	if strings.Count(installed, codexYipApproval) != 1 {
		t.Fatal(installed)
	}
	touch(".codex/config.toml", strings.Replace(installed, codexYipApproval, "", 1))
	upgrade := mustPlan("codex", "review")
	apply(upgrade)
	if next := mustPlan("codex", "review"); next.tag() != upgrade.tag() {
		t.Fatal("unstable Codex permission upgrade")
	}
	installed = readWorkspaceText(t, filepath.Join(dir, ".codex", "config.toml"))
	if strings.Count(installed, codexYipTimeout) != 1 || strings.Count(installed, codexYipApproval) != 1 {
		t.Fatal(installed)
	}
	// A registration written before the longer tool timeout is upgraded; one
	// whose timeout was edited is not overwritten.
	touch(".codex/config.toml", strings.Replace(installed, codexYipTimeout, "", 1))
	apply(mustPlan("codex", "review"))
	if readWorkspaceText(t, filepath.Join(dir, ".codex", "config.toml")) != installed {
		t.Fatal("the Codex tool timeout was not added")
	}
	touch(".codex/config.toml", strings.Replace(installed, codexYipTimeout, "tool_timeout_sec = 30\n", 1))
	if _, err := plan("codex", "review"); err == nil {
		t.Fatal("an edited Codex registration was overwritten")
	}
	touch(".codex/config.toml", installed)
	touch("CLAUDE.md", "Claude instructions\n")
	touch(".mcp.json", `{"mcpServers":{"tools":{"command":"other"}},"unrelated":10000000000000000001}`)
	claude := mustPlan("claude-channels", "writer")
	apply(claude)
	if len(claude.files) != 4 || !strings.Contains(readWorkspaceText(t, filepath.Join(dir, "CLAUDE.local.md")), "@AGENTS.md") ||
		!strings.Contains(readWorkspaceText(t, filepath.Join(dir, ".mcp.json")), "10000000000000000001") {
		t.Fatal("Claude instructions or unrelated settings were lost")
	}
	if got := mustPlan("claude-channels", "writer"); got.tag() != claude.tag() {
		t.Fatal("completed plan changed")
	}
	doc := readWorkspaceText(t, filepath.Join(dir, "AGENTS.md"))
	if strings.Count(doc, pbxInstructions) != 1 || !strings.HasPrefix(doc, "Team guidelines\r\n") {
		t.Fatal(doc)
	}
	touch("AGENTS.md", doc+"Extra guidance\n")
	if got := mustPlan("claude-channels", "writer"); got.tag() == claude.tag() {
		t.Fatal("concurrent edit did not invalidate the review")
	}
	if _, err := plan("claude", "another"); err == nil {
		t.Fatal("second Claude took over checkout")
	}
	path := filepath.Join(".codex", "config.toml")
	touch(path, strings.Replace(readWorkspaceText(t, filepath.Join(dir, path)), "env_vars =", "custom = true\nenv_vars =", 1))
	if _, err := plan("codex", "review"); err == nil {
		t.Fatal("overwrote edited Codex block")
	}
	touch("AGENTS.md", pbxInstructions+"\n")
	if got := mustPlan("claude-channels", "writer"); !slices.ContainsFunc(got.files, func(p workspacePatch) bool { return filepath.Base(p.Path) == "AGENTS.md" && p.Before == p.After }) {
		t.Fatal("duplicated existing instructions")
	}
}

func TestPBXClaudePermissionMerge(t *testing.T) {
	original := `{"permissions":{"ask":["mcp__yip__call"],"deny":["mcp__yip__say"],"allow":["Read"]},"enabledMcpjsonServers":["other"],"other":9007199254740993}`
	got, err := pbxClaudePermissions(original, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"mcp__yip__call", "mcp__yip__say", "Read", "other", "9007199254740993", "mcp__yip__channel_ack", `"yip"`} {
		if !strings.Contains(got, field) {
			t.Fatalf("missing %s in %s", field, got)
		}
	}
	if again, err := pbxClaudePermissions(got, true); err != nil || again != got {
		t.Fatalf("second merge: %s %v", again, err)
	}
	for _, malformed := range []string{`{"permissions":{"allow":{}}}`, `{"enabledMcpjsonServers":null}`, `{"disabledMcpjsonServers":["yip"]}`, `{"permissions":null}`} {
		if _, err := pbxClaudePermissions(malformed, false); err == nil {
			t.Fatalf("accepted %s", malformed)
		}
	}
}
