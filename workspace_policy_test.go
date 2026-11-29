package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func workspaceGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=Fixture", "-c", "user.email=test@example.invalid"}, args...)...)
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %s %v", args, b, err)
	}
	return strings.TrimSpace(string(b))
}

func workspaceFixture(t *testing.T) string {
	t.Helper()
	dir := seatFixture(t)
	workspaceGit(t, dir, "init", "-q")
	workspaceGit(t, dir, "commit", "-qm", "fixture", "--allow-empty")
	return dir
}

func applyWorkspace(t *testing.T, root, agent, runtime, mode string, hide bool) string {
	t.Helper()
	opts := InstallOptions{Preview: true, Instructions: mode, ExcludeLocal: hide}
	r, err := InstallWith(root, "team", agent, true, runtime, opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.Preview = false
	opts.ExpectedPlan = r.PlanID
	if _, err = InstallWith(root, "team", agent, true, runtime, opts); err != nil {
		t.Fatal(err)
	}
	return r.Plan
}

func readWorkspaceText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestWorkspaceSharedCheckoutOwnershipAndBytePreservation(t *testing.T) {
	dir := workspaceFixture(t)
	doc := filepath.Join(dir, "AGENTS.md")
	before := "Project rules\r\nSecond line"
	if err := os.WriteFile(doc, []byte(before), 0640); err != nil {
		t.Fatal(err)
	}
	info := filepath.Join(dir, ".git", "info", "exclude")
	orig := readWorkspaceText(t, info)
	p, err := InstallWith(dir, "team", "sable", true, "claude-rewake", InstallOptions{Preview: true, Instructions: "local", ExcludeLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	if readWorkspaceText(t, doc) != before || readWorkspaceText(t, info) != orig || !strings.Contains(p.Plan, workspaceInstructions) {
		t.Fatal("preview changed files or omitted the managed text")
	}
	applyWorkspace(t, dir, "sable", "claude-rewake", "local", true)
	applyWorkspace(t, dir, "quill", "codex", "local", true)
	applyWorkspace(t, dir, "quill", "codex", "local", true)
	applyWorkspace(t, dir, "carbon", "agy", "local", true)
	content := readWorkspaceText(t, doc)
	if strings.Count(content, "<!-- BEGIN YIP") != 1 || !strings.Contains(content, before+"\r\n<!--") {
		t.Fatal(content)
	}
	rules := readWorkspaceText(t, info)
	for _, s := range []string{"/.codex/config.toml", "/.agents/plugins/yip/mcp_config.json", "/.mcp.json", "/CLAUDE.local.md"} {
		if !strings.Contains(rules, s+"\n") {
			t.Fatal(s, rules)
		}
	}
	if strings.Contains(rules, "\n/AGENTS.md\n") {
		t.Fatal("hid a pre-existing project document")
	}
	if _, err := UninstallFrom(dir, "sable", ""); err != nil {
		t.Fatal(err)
	}
	if readWorkspaceText(t, doc) != content || strings.Contains(readWorkspaceText(t, info), "\n/.mcp.json\n") {
		t.Fatal("one uninstall changed shared instructions or kept orphan rules")
	}
	if _, err := os.Stat(filepath.Join(dir, "CLAUDE.local.md")); !os.IsNotExist(err) {
		t.Fatal("orphan Claude import")
	}
	for _, name := range []string{"carbon", "quill"} {
		if _, err := UninstallFrom(dir, name, ""); err != nil {
			t.Fatal(err)
		}
	}
	if readWorkspaceText(t, doc) != before || readWorkspaceText(t, info) != orig {
		t.Fatal("original bytes were not restored")
	}
	st, _ := os.Stat(doc)
	if st.Mode().Perm() != 0640 {
		t.Fatalf("mode %v", st.Mode())
	}
}

func TestWorkspaceTrackedInstructionsAndBorrowedImports(t *testing.T) {
	dir := workspaceFixture(t)
	agents := filepath.Join(dir, "AGENTS.md")
	claude := filepath.Join(dir, "CLAUDE.md")
	if err := os.WriteFile(agents, []byte("Team guidance\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(claude, []byte("@./AGENTS.md\n"), 0644); err != nil {
		t.Fatal(err)
	}
	workspaceGit(t, dir, "add", "AGENTS.md", "CLAUDE.md")
	applyWorkspace(t, dir, "sable", "claude-rewake", "local", true)
	if readWorkspaceText(t, agents) != "Team guidance\n" {
		t.Fatal("locally modified a tracked document")
	}
	if strings.Contains(readWorkspaceText(t, filepath.Join(dir, "CLAUDE.local.md")), "@AGENTS.md") {
		t.Fatal("duplicated an existing import")
	}
	applyWorkspace(t, dir, "sable", "claude-rewake", "team", true)
	if !strings.Contains(readWorkspaceText(t, agents), workspaceInstructions) || readWorkspaceText(t, claude) != "@./AGENTS.md\n" {
		t.Fatal("team instructions or import incorrect")
	}
	if _, err := UninstallFrom(dir, "sable", ""); err != nil {
		t.Fatal(err)
	}
	if readWorkspaceText(t, agents) != "Team guidance\n" || readWorkspaceText(t, claude) != "@./AGENTS.md\n" {
		t.Fatal("removed unowned instructions")
	}
	inherited := "<!-- BEGIN YIP EXTENSION -->\n" + workspaceInstructions + "\n<!-- END YIP EXTENSION -->\n"
	if err := os.WriteFile(agents, []byte(inherited), 0644); err != nil {
		t.Fatal(err)
	}
	applyWorkspace(t, dir, "quill", "codex", "team", true)
	if _, err := UninstallFrom(dir, "quill", ""); err != nil {
		t.Fatal(err)
	}
	if readWorkspaceText(t, agents) != inherited {
		t.Fatal("stripped instructions inherited from another workstation")
	}
}

func TestWorkspaceLinkedWorktreeExclusions(t *testing.T) {
	a := workspaceFixture(t)
	b := filepath.Join(t.TempDir(), "other")
	workspaceGit(t, a, "worktree", "add", "-qb", "other", b)
	b, _ = filepath.EvalSymlinks(b)
	if err := os.MkdirAll(filepath.Join(b, ".codex"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b, ".codex", "config.toml"), []byte("model = \"user-choice\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	plan := applyWorkspace(t, a, "west", "codex", "local", true)
	info := filepath.Join(a, ".git", "info", "exclude")
	if !strings.Contains(plan, b) || strings.Contains(readWorkspaceText(t, info), "\n/.codex/config.toml\n") {
		t.Fatal("hid a sibling's untracked configuration", plan)
	}
	applyWorkspace(t, b, "east", "claude-rewake", "team", true)
	if strings.Contains(readWorkspaceText(t, info), "\n/AGENTS.md\n") {
		t.Fatal("team document still hidden in the linked checkout")
	}
	if _, err := UninstallFrom(b, "east", ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readWorkspaceText(t, info), "\n/AGENTS.md\n") {
		t.Fatal("remaining worktree lost its owned Git rule")
	}
}

func TestWorkspaceStaleReviewAndMalformedMarkers(t *testing.T) {
	dir := workspaceFixture(t)
	doc := filepath.Join(dir, "AGENTS.md")
	opts := InstallOptions{Preview: true, Instructions: "team", ExcludeLocal: true}
	r, err := InstallWith(dir, "team", "west", true, "codex", opts)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(doc, []byte("Colleague's new rules\n"), 0644); err != nil {
		t.Fatal(err)
	}
	opts.Preview = false
	opts.ExpectedPlan = r.PlanID
	if _, err = InstallWith(dir, "team", "west", true, "codex", opts); err == nil {
		t.Fatal("installed after project instructions changed")
	}
	if _, err = os.Stat(filepath.Join(dir, ".codex", "config.toml")); !os.IsNotExist(err) {
		t.Fatal("stale review changed provider config")
	}
	applyWorkspace(t, dir, "west", "codex", "team", true)
	edited := strings.Replace(readWorkspaceText(t, doc), workspaceInstructions, "Keep this edit", 1)
	if err = os.WriteFile(doc, []byte(edited), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = UninstallFrom(dir, "west", ""); err == nil {
		t.Fatal("removed an edited block")
	}
	if readWorkspaceText(t, doc) != edited || LoadMembers().PathOf("west") == "" {
		t.Fatal("partial removal after conflict")
	}
	if err = os.Remove(doc); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "outside")
	if err = os.WriteFile(other, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(other, doc); err != nil {
		t.Fatal(err)
	}
	opts.Preview = true
	if _, err = InstallWith(dir, "team", "west", true, "codex", opts); err == nil || readWorkspaceText(t, other) != "untouched" {
		t.Fatal("followed a project symlink")
	}
}

func TestWorkspaceResumeAfterFirstFileAndKeepUserEdits(t *testing.T) {
	dir := workspaceFixture(t)
	applyWorkspace(t, dir, "sable", "claude-rewake", "copy", false)
	w, err := workspaceLocation(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.load(); err != nil {
		t.Fatal(err)
	}
	opts := InstallOptions{Instructions: "local", ExcludeLocal: true}
	c, err := w.plan("sable", "claude-rewake", opts, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.edits) < 2 {
		t.Fatal("expected more than one file")
	}
	// Stop at the same durable boundary as a process lost after one rename.
	w.state.Files, w.state.Owners, w.state.Pending = c.files, c.owners, c.edits
	if err = writeState(w.path, w.state); err != nil {
		t.Fatal(err)
	}
	if err = c.edits[0].apply(); err != nil {
		t.Fatal(err)
	}
	missing := ""
	for _, p := range c.edits[1:] {
		if _, err := os.Stat(p.Path); os.IsNotExist(err) {
			missing = p.Path
			break
		}
	}
	if missing == "" {
		t.Fatal("fixture missing an unfinished creation")
	}
	opts.Preview = true
	res, err := InstallWith(dir, "team", "sable", true, "claude-rewake", opts)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Plan, "Finish previously reviewed edit") {
		t.Fatal(res.Plan)
	}
	if _, err = os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("preview applied a pending edit")
	}
	opts.Preview = false
	opts.ExpectedPlan = res.PlanID
	if _, err = InstallWith(dir, "team", "sable", true, "claude-rewake", opts); err != nil {
		t.Fatal(err)
	}
	if err = w.load(); err != nil || len(w.state.Pending) != 0 {
		t.Fatalf("unsettled journal: %v %+v", err, w.state.Pending)
	}
	doc := filepath.Join(dir, "AGENTS.md")
	f, err := os.OpenFile(doc, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteString("My project notes\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err = UninstallFrom(dir, "sable", ""); err != nil {
		t.Fatal(err)
	}
	if got := readWorkspaceText(t, doc); got != "My project notes\n" {
		t.Fatal(got)
	}
}

func TestWorkspaceLocalInstructionsAdoptedByGit(t *testing.T) {
	dir := workspaceFixture(t)
	doc := filepath.Join(dir, "AGENTS.md")
	applyWorkspace(t, dir, "sable", "claude-rewake", "local", true)
	workspaceGit(t, dir, "add", "-f", "AGENTS.md")
	before := readWorkspaceText(t, doc)
	applyWorkspace(t, dir, "sable", "claude-rewake", "local", true)
	if readWorkspaceText(t, doc) != before {
		t.Fatal("local mode stripped newly tracked instructions")
	}
	if _, err := UninstallFrom(dir, "sable", ""); err != nil {
		t.Fatal(err)
	}
	if readWorkspaceText(t, doc) != before {
		t.Fatal("uninstall removed instructions adopted by Git")
	}
}
