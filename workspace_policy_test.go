package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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

func TestWorkspaceSettingsFromAnyFolderWithoutReinstall(t *testing.T) {
	root := workspaceFixture(t)
	applyWorkspace(t, root, "sable", "claude-rewake", "local", true)
	t.Chdir(t.TempDir())
	run := func(args ...string) (string, error) {
		var out strings.Builder
		err := extensionSettings(append([]string{"settings"}, args...), "sable", &out)
		return out.String(), err
	}
	plan := func(args ...string) string {
		t.Helper()
		out, err := run(append([]string{"--preview"}, args...)...)
		if err != nil {
			t.Fatal(err)
		}
		line, _, _ := strings.Cut(out, "\n")
		id, ok := strings.CutPrefix(line, "Plan ")
		if !ok || len(id) != 64 {
			t.Fatal(out)
		}
		return id
	}
	apply := func(args ...string) {
		t.Helper()
		id := plan(args...)
		if _, err := run(append([]string{"--apply-plan", id}, args...)...); err != nil {
			t.Fatal(err)
		}
	}
	files := []string{membersPath(), filepath.Join(root, ".mcp.json"), filepath.Join(root, ".claude", "settings.local.json")}
	before := map[string]string{}
	for _, f := range files {
		before[f] = readWorkspaceText(t, f)
	}
	current, err := run()
	if err != nil || !strings.Contains(current, "instructions: local") {
		t.Fatal(current, err)
	}
	next := []string{"--instructions", "team", "--show-local"}
	stale := plan(next...)
	if err := os.WriteFile(filepath.Join(root, "CLAUDE.md"), []byte("User preferences\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := run(append([]string{"--apply-plan", stale}, next...)...); err == nil {
		t.Fatal("applied stale plan")
	}
	apply(next...)
	if content := readWorkspaceText(t, filepath.Join(root, "CLAUDE.md")); !strings.HasPrefix(content, "User preferences\n") || !strings.Contains(content, "@AGENTS.md") {
		t.Fatal(content)
	}
	if _, err := os.Stat(filepath.Join(root, "CLAUDE.local.md")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	apply("--instructions", "copy", "--exclude-local")
	if content := readWorkspaceText(t, filepath.Join(root, "CLAUDE.md")); content != "User preferences\n" {
		t.Fatal(content)
	}
	if _, err := os.Stat(filepath.Join(root, "AGENTS.md")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if content := readWorkspaceText(t, filepath.Join(root, ".git", "info", "exclude")); !strings.Contains(content, "/.mcp.json") {
		t.Fatal(content)
	}
	for _, f := range files {
		if readWorkspaceText(t, f) != before[f] {
			t.Fatal("changed provider registration", f)
		}
	}
}

func TestWorkspaceSettingsAdoptLegacyAndInspectProfile(t *testing.T) {
	root := workspaceFixture(t)
	if _, err := InstallRuntime(root, "team", "quill", false, "codex"); err != nil {
		t.Fatal(err)
	}
	w, err := workspaceLocation(root)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	query := func(name string, args ...string) error {
		out.Reset()
		return extensionSettings(append([]string{"settings"}, args...), name, &out)
	}
	if err := query("quill"); err != nil || !strings.Contains(out.String(), "No workspace settings") {
		t.Fatal(out.String(), err)
	}
	if _, err := os.Stat(w.path); !os.IsNotExist(err) {
		t.Fatal("inspection created ledger", err)
	}
	if err := query("quill", "--preview", "--instructions", "local", "--exclude-local"); err != nil {
		t.Fatal(err)
	}
	id := strings.Fields(out.String())[1]
	if err := query("quill", "--apply-plan", id, "--instructions", "local", "--exclude-local"); err != nil {
		t.Fatal(err)
	}
	rules := readWorkspaceText(t, filepath.Join(root, ".git", "info", "exclude"))
	if strings.Contains(rules, "/.codex/") || !strings.Contains(rules, "/AGENTS.md") {
		t.Fatal(rules)
	}
	if _, err := InstallWith(root, "team", "roamer", false, "codex", InstallOptions{Profile: "roaming"}); err != nil {
		t.Fatal(err)
	}
	if err := query("roamer"); err != nil || !strings.Contains(out.String(), "Global Codex profile roaming") {
		t.Fatal(out.String(), err)
	}
	if err := query("roamer", "--preview", "--instructions", "local"); err == nil {
		t.Fatal("accepted editing a profile's launch directory")
	}
	if err := query("unknown"); err == nil {
		t.Fatal("accepted unknown extension")
	}
}

func TestWorkspaceWorktreesShareExcludesAndHonorVisibility(t *testing.T) {
	a := workspaceFixture(t)
	b := filepath.Join(t.TempDir(), "second")
	workspaceGit(t, a, "worktree", "add", "-qb", "second", b)
	b, _ = filepath.EvalSymlinks(b)
	applyWorkspace(t, a, "west", "codex", "local", true)
	applyWorkspace(t, b, "east", "codex", "local", true)
	exclude := filepath.Join(a, ".git", "info", "exclude")
	rule := "\n/.codex/config.toml\n"
	set := func(agent string, flags ...string) {
		t.Helper()
		args := append([]string{"settings"}, flags...)
		var out strings.Builder
		if err := extensionSettings(append(slices.Clone(args), "--preview"), agent, &out); err != nil {
			t.Fatal(err)
		}
		id := strings.Fields(out.String())[1]
		if err := extensionSettings(append(args, "--apply-plan", id), agent, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	set("east", "--show-local")
	if strings.Contains(readWorkspaceText(t, exclude), rule) {
		t.Fatal("shared exclude overrode East's explicit visibility")
	}
	set("east", "--exclude-local")
	if !strings.Contains(readWorkspaceText(t, exclude), rule) {
		t.Fatal("shared rule missing")
	}
	f := filepath.Join(b, ".codex", "config.toml")
	before := readWorkspaceText(t, f)
	if err := os.WriteFile(f, []byte(before+"\n# My local edits\n"), 0644); err != nil {
		t.Fatal(err)
	}
	set("west", "--exclude-local")
	if strings.Contains(readWorkspaceText(t, exclude), rule) {
		t.Fatal("hid mixed provider config in sibling")
	}
	if err := os.WriteFile(f, []byte(before), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := UninstallFrom(a, "east", ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readWorkspaceText(t, exclude), rule) {
		t.Fatal("remaining workstation lost its rule after uninstall")
	}
}

func TestWorkspacePendingEditCanBeReviewedAfterSurroundingProseChanges(t *testing.T) {
	dir := workspaceFixture(t)
	applyWorkspace(t, dir, "sable", "claude-rewake", "copy", true)
	w, err := workspaceLocation(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.load(); err != nil {
		t.Fatal(err)
	}
	change, err := w.plan("sable", "claude", InstallOptions{Instructions: "local", ExcludeLocal: true, settingsOnly: true}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	w.state.Owners, w.state.Files, w.state.Pending = change.owners, change.files, change.edits
	if err := writeState(w.path, w.state); err != nil {
		t.Fatal(err)
	}
	doc := filepath.Join(dir, "AGENTS.md")
	add := func(text string) {
		t.Helper()
		if err := os.WriteFile(doc, []byte(text), 0640); err != nil {
			t.Fatal(err)
		}
	}
	add("Team note")
	preview := func() string {
		t.Helper()
		var out strings.Builder
		if err := extensionSettings([]string{"settings", "--preview"}, "sable", &out); err != nil {
			t.Fatal(err)
		}
		return strings.Fields(out.String())[1]
	}
	stale := preview()
	if readWorkspaceText(t, doc) != "Team note" {
		t.Fatal("preview wrote to file")
	}
	add("Team note changed again")
	if err := extensionSettings([]string{"settings", "--apply-plan", stale}, "sable", io.Discard); err == nil {
		t.Fatal("stale rebased edit was applied")
	}
	if err := extensionSettings([]string{"settings", "--apply-plan", preview()}, "sable", io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readWorkspaceText(t, doc), "Team note changed again\n<!--") {
		t.Fatal("lost concurrent prose")
	}
	if strings.Contains(readWorkspaceText(t, w.exclude), "\n/AGENTS.md\n") {
		t.Fatal("newly user-owned document was hidden")
	}
	if _, err := UninstallFrom(dir, "sable", ""); err != nil {
		t.Fatal(err)
	}
	if readWorkspaceText(t, doc) != "Team note changed again" {
		t.Fatal("cleanup removed user text")
	}
}

func TestWorkspaceModifiedPluginGuidanceStaysVisible(t *testing.T) {
	dir := workspaceFixture(t)
	applyWorkspace(t, dir, "carbon", "agy", "local", true)
	path := filepath.Join(agyPluginDir(dir), "rules", "AGENTS.md")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("\nLocal preference\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	var review strings.Builder
	if err := extensionSettings([]string{"settings", "--preview"}, "carbon", &review); err != nil {
		t.Fatal(err)
	}
	if err := extensionSettings([]string{"settings", "--apply-plan", strings.Fields(review.String())[1]}, "carbon", io.Discard); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(readWorkspaceText(t, filepath.Join(dir, ".git", "info", "exclude")), "/.agents/plugins/yip/rules/AGENTS.md\n") {
		t.Fatal("edited plugin rule still excluded")
	}
	if _, err := UninstallFrom(dir, "carbon", ""); err == nil {
		t.Fatal("uninstall discarded an edited rule")
	}
	if !strings.Contains(readWorkspaceText(t, path), "Local preference") {
		t.Fatal("changed the edited rule")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	custom := filepath.Join(agyPluginDir(dir), "notes.md")
	if err := os.WriteFile(custom, []byte("Project notes"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := UninstallFrom(dir, "carbon", ""); err != nil {
		t.Fatal(err)
	}
	if readWorkspaceText(t, custom) != "Project notes" {
		t.Fatal("removed an unrelated plugin file")
	}
}

func TestWorkspaceTeamAdoptsInstructionsIntoIndex(t *testing.T) {
	dir := workspaceFixture(t)
	doc := filepath.Join(dir, "AGENTS.md")
	if err := os.WriteFile(doc, []byte("Team rules\n"), 0644); err != nil {
		t.Fatal(err)
	}
	workspaceGit(t, dir, "add", "AGENTS.md")
	applyWorkspace(t, dir, "quill", "codex", "team", true)
	if _, err := UninstallFrom(dir, "quill", ""); err != nil {
		t.Fatal(err)
	}
	if readWorkspaceText(t, doc) != "Team rules\n" {
		t.Fatal("unstaged additions left on uninstall")
	}
	applyWorkspace(t, dir, "quill", "codex", "team", true)
	workspaceGit(t, dir, "add", "AGENTS.md")
	shared := readWorkspaceText(t, doc)
	if _, err := UninstallFrom(dir, "quill", ""); err != nil {
		t.Fatal(err)
	}
	if readWorkspaceText(t, doc) != shared {
		t.Fatal("removed team instructions already staged for others")
	}
}
