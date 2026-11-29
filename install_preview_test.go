package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReviewedInstallRechecksWorkspaceAndPreservesSharedSettings(t *testing.T) {
	dir := seatFixture(t)
	t.Setenv("YIP_ROOT", filepath.Join(t.TempDir(), "new-line"))
	if err := os.Mkdir(filepath.Join(dir, ".claude"), 0755); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(dir, ".claude", "settings.json")
	original := []byte("{ \"hooks\": { \"Stop\": [] }, \"theme\": \"dark\" }\n")
	if err := os.WriteFile(settings, original, 0600); err != nil {
		t.Fatal(err)
	}
	preview := func() *installResult {
		t.Helper()
		res, err := InstallWith(dir, "team", "sable", true, "claude-rewake", InstallOptions{Preview: true})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	plan := preview()
	if !strings.Contains(plan.Plan, ".claude/settings.local.json") || strings.Contains(plan.Plan, settings+"\n") {
		t.Fatal(plan)
	}
	if _, err := os.Stat(Root()); !os.IsNotExist(err) {
		t.Fatalf("review created line state: %v", err)
	}
	mcp := filepath.Join(dir, ".mcp.json")
	if _, err := os.Stat(mcp); !os.IsNotExist(err) {
		t.Fatalf("review wrote MCP: %v", err)
	}
	if err := os.WriteFile(mcp, []byte(`{"mcpServers":{"editor":{"command":"editor"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	apply := func(p *installResult) error {
		_, err := InstallWith(dir, "team", "sable", true, "claude-rewake", InstallOptions{ExpectedPlan: p.PlanID})
		return err
	}
	if err := apply(plan); err == nil || !strings.Contains(err.Error(), "plan changed") {
		t.Fatalf("stale plan: %v", err)
	}
	if _, err := os.Stat(endpointPath("sable")); !os.IsNotExist(err) {
		t.Fatalf("stale apply registered delivery: %v", err)
	}
	updated := preview()
	if err := os.WriteFile(mcp, []byte(`{"mcpServers":{"editor":{"command":"editor-v2"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := apply(updated); err == nil {
		t.Fatal("accepted changed contents in an existing config")
	}
	if err := apply(preview()); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(settings); err != nil || string(got) != string(original) {
		t.Fatalf("shared settings changed: %q %v", got, err)
	}
	if got, err := os.ReadFile(mcp); err != nil || !strings.Contains(string(got), "editor") {
		t.Fatalf("lost MCP server: %s %v", got, err)
	}
	for _, tc := range []struct{ agent, runtime string }{{"quill", "codex"}, {"carbon", "agy"}} {
		res, err := InstallWith(dir, "team", tc.agent, true, tc.runtime, InstallOptions{Preview: true})
		if err != nil || !strings.Contains(res.Plan, "Share this checkout with sable") {
			t.Fatalf("shared preview: %+v %v", res, err)
		}
		if _, err := InstallWith(dir, "team", tc.agent, true, tc.runtime, InstallOptions{ExpectedPlan: res.PlanID}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := InstallWith(dir, "team", "other", true, "claude-rewake", InstallOptions{Preview: true}); err == nil || !strings.Contains(err.Error(), "worktree") {
		t.Fatalf("second Claude: %v", err)
	}
	if _, err := UninstallFrom(dir, "quill", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".claude", "settings.local.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(agyPluginDir(dir), "mcp_config.json")); err != nil {
		t.Fatal(err)
	}
}

func TestReviewRejectsForeignProviderConfigAndMalformedHooks(t *testing.T) {
	dir := seatFixture(t)
	mcp := filepath.Join(dir, ".mcp.json")
	if err := os.WriteFile(mcp, []byte(`{"mcpServers":{"yip":{"args":["serve","--as","sable","--line","elsewhere"]}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	preview := func() error {
		_, err := InstallWith(dir, "team", "sable", true, "claude-rewake", InstallOptions{Preview: true})
		return err
	}
	if err := preview(); err == nil {
		t.Fatal("accepted a checkout wired to another line")
	}
	if err := os.Remove(mcp); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, ".claude"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".claude", "settings.local.json"), []byte(`{"hooks":{"Stop":"user data"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := preview(); err == nil {
		t.Fatal("accepted hooks that installation would overwrite")
	}
}
