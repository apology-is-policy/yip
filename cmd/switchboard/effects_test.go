package main

import (
	"strings"
	"testing"
)

func findForm(t *testing.T, key string) boardAction {
	t.Helper()
	for _, a := range actions {
		if a.group+"/"+a.label == key {
			return a
		}
	}
	t.Fatalf("no form %q", key)
	return boardAction{}
}

// The values of a form, given by the label of their field.
func valuesFor(t *testing.T, a boardAction, given map[string]string) []string {
	t.Helper()
	values := make([]string, len(a.fields))
	for label, value := range given {
		found := false
		for i, f := range a.fields {
			if f.label == label {
				values[i], found = value, true
			}
		}
		if !found {
			t.Fatalf("%s has no field %q", a.label, label)
		}
	}
	return values
}

func effectText(h happening) string {
	return strings.Join(h.changes, "\n") + "\n" + h.remark
}

// A list belongs to a form that exists, and every list reads as sentences
// whether the form is empty or filled: no placeholder, no doubled space, no
// value fused to the word before it.
func TestEveryEffectListBelongsToAFormAndReadsWell(t *testing.T) {
	t.Setenv("YIP_SWITCHBOARD_BY", "")
	t.Setenv("USER", "marker-user-name")
	for key := range formEffects {
		a := findForm(t, key)
		filled := make([]string, len(a.fields))
		for i, f := range a.fields {
			filled[i] = "value" + f.label[:1]
			if f.toggle {
				filled[i] = "1"
			}
		}
		for _, values := range [][]string{make([]string, len(a.fields)), filled} {
			h := a.effects(values)
			if len(h.changes) < 2 {
				t.Errorf("%s: %d changes", key, len(h.changes))
			}
			for _, line := range append(append([]string{}, h.changes...), h.remark) {
				if line != strings.TrimSpace(line) || strings.Contains(line, "  ") || strings.ContainsAny(line, "<>\n\x1f") {
					t.Errorf("%s: %q", key, line)
				}
				// The name of whoever runs the board is never repeated.
				if strings.Contains(line, "marker-user-name") {
					t.Errorf("%s repeats the user name: %q", key, line)
				}
			}
		}
	}
	if h := findForm(t, "Diagnostics/Run Doctor").effects([]string{"claude", "", ""}); len(h.changes) != 0 || h.remark != "" {
		t.Fatalf("a form without a list answered %+v", h)
	}
	if h := findForm(t, "Calls/Note as operator").effects([]string{"too", "few"}); len(h.changes) != 0 {
		t.Fatalf("a wrong number of values answered %+v", h)
	}
}

func TestEffectsFollowTheValues(t *testing.T) {
	t.Setenv("YIP_SWITCHBOARD_BY", "")
	say := func(key string, given map[string]string) string {
		t.Helper()
		a := findForm(t, key)
		return effectText(a.effects(valuesFor(t, a, given)))
	}
	must := func(text string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(text, want) {
				t.Errorf("missing %q in:\n%s", want, text)
			}
		}
	}
	mustNot := func(text string, bad ...string) {
		t.Helper()
		for _, word := range bad {
			if strings.Contains(text, word) {
				t.Errorf("unwanted %q in:\n%s", word, text)
			}
		}
	}

	must(say("Create a Line/Workstation PBX Line", map[string]string{"Line name": "quay"}), "a new Line quay hosted", "outside any repository")
	must(say("Create a Line/Workstation PBX Line", nil), "a new Line hosted")
	must(say("Create a Line/Project Line", map[string]string{"Line name": "quay"}), "a new project Line quay:", "A name that is taken is refused")

	note := say("Calls/Note as operator", map[string]string{"Call ID": "0007-scheduler-change", "Local line": "harbour"})
	must(note, "a note in call 0007, marked as from operator", "the floor stays where it is")
	mustNot(note, "scheduler-change")
	must(say("Calls/Note as operator", map[string]string{"Call ID": "review", "Attribution": "mira"}), "a note in call review, marked as from mira")
	must(say("Calls/Note as operator", nil), "a note in the call you name")
	t.Setenv("YIP_SWITCHBOARD_BY", "desk-two")
	must(say("Calls/Note as operator", map[string]string{"Call ID": "0007-x"}), "marked as from desk-two")
	must(say("Broadcasts/Send local briefing", map[string]string{"Recipients (comma-separated)": "mira"}), "marked as from desk-two")
	t.Setenv("YIP_SWITCHBOARD_BY", "")
	must(say("Calls/Signed note as operator", map[string]string{"Call ID": "0007-x"}), "call 0007, signed with the operator key")

	briefing := say("Broadcasts/Send local briefing", map[string]string{"Recipients (comma-separated)": "mira, otto ,"})
	must(briefing, "one briefing to 2 Extensions: mira, otto, marked as from your user name", "asks each of them for a reply")
	one := say("Broadcasts/Send local announcement", map[string]string{"Recipients (comma-separated)": "juno", "Attribution": "mira"})
	must(one, "one announcement to 1 Extension: juno, marked as from mira", "asks for no answer")
	mustNot(one, "asks each of them for a reply")
	must(say("Broadcasts/Send local regroup", nil), "one regroup to the Extensions you name", "a regroup asks each")
	must(say("Broadcasts/Send PBX broadcast", map[string]string{"Kind": "announcement", "Recipients (comma-separated)": "a,b,c"}),
		"one announcement to 3 Extensions: a, b, c, signed as the operator of this Line", "asks for no answer")
	// A kind the list does not hold yet is the one the form starts with.
	must(say("Broadcasts/Send Trunk broadcast", nil), "one briefing to the Extensions you name, signed with the operator key you name")

	must(say("Workstation Bays/Add a Bay", map[string]string{"Bay name": "bench"}), "a Bay bench on this workstation")
	must(say("Workstation Bays/Recover an expired lease", map[string]string{"Bay name": "bench"}), "the lease on bench ends", "is not told")
	remove := say("Manage Agents/Remove agent", map[string]string{"Local line": "harbour", "Agent name": "otto"})
	must(remove, "otto is taken off the Line harbour", "Its folder, its branch")
	profile := say("Manage Agents/Remove agent", map[string]string{"Local line": "harbour", "Agent name": "otto", "Profile": "night"})
	must(profile, "the Codex profile night; no checkout is touched")
	mustNot(profile, "Its folder")
}

func TestEffectsOfAddExtension(t *testing.T) {
	a := findForm(t, "Add Extension/Add Extension")
	say := func(given map[string]string) string {
		t.Helper()
		return effectText(a.effects(valuesFor(t, a, given)))
	}
	must := func(text string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(text, want) {
				t.Errorf("missing %q in:\n%s", want, text)
			}
		}
	}
	mustNot := func(text string, bad ...string) {
		t.Helper()
		for _, word := range bad {
			if strings.Contains(text, word) {
				t.Errorf("unwanted %q in:\n%s", word, text)
			}
		}
	}
	base := func(more map[string]string) map[string]string {
		given := map[string]string{"Local line": "harbour", "Assistant": "claude", "Extension name": "nell", "Workspace": "This folder"}
		for k, v := range more {
			given[k] = v
		}
		return given
	}

	local := say(base(nil))
	must(local, "nell joins the Line harbour and works in this folder", ".mcp.json and .claude/settings.local.json",
		"never to a file Git tracks", "hidden from Git", "Review lists every file")
	shared := say(base(map[string]string{"Use shared Claude settings": "1", "Project instructions": "Shared with the team", "Show local files in Git": "1"}))
	must(shared, ".mcp.json and .claude/settings.json in that folder", "AGENTS.md and CLAUDE.md, for you to commit")
	mustNot(shared, "hidden from Git", "settings.local.json")
	codex := say(base(map[string]string{"Assistant": "codex", "Workspace": "Another folder", "Folder": "~/work/nell", "Project instructions": "Copy instructions myself"}))
	must(codex, "works in ~/work/nell", ".codex/config.toml and .codex/hooks.json", "no instructions file changes")
	mustNot(codex, "CLAUDE.md")
	must(say(base(map[string]string{"Assistant": "agy", "Project instructions": "Shared with the team"})), ".agents/plugins/yip", "go into AGENTS.md, for you to commit")

	tree := say(base(map[string]string{"Workspace": "New worktree", "Folder": "../harbour-nell"}))
	must(tree, "a new worktree at ../harbour-nell on a new branch harbour-nell", "as a second step", "Review shows the Git command")
	mustNot(tree, ".mcp.json")
	must(say(base(map[string]string{"Workspace": "New worktree"})), "at the path you enter")
	must(say(base(map[string]string{"Assistant": "codex", "Workspace": "Codex profile", "Profile name": "night"})),
		"as the Codex profile night", "no checkout changes")

	pbx := say(base(map[string]string{"Local line": pbxLabel + "quay", "Project instructions": "Register in this checkout"}))
	must(pbx, "nell becomes an Extension of the Line quay and works in this folder", "a private session for nell",
		".mcp.json and .claude/settings.local.json and into AGENTS.md", "also where Git tracks them")
	mustNot(pbx, "PBX · ", "hidden from Git")
	launcher := say(base(map[string]string{"Local line": pbxLabel + "quay", "Assistant": "codex", "Project instructions": "Use launcher only"}))
	must(launcher, "no file in the folder changes")
	mustNot(launcher, "AGENTS.md", ".codex")
	must(say(base(map[string]string{"Local line": pbxLabel + "quay", "Assistant": "codex"})), ".codex/config.toml and into AGENTS.md")
	// Nothing chosen yet: the list still reads as sentences.
	must(say(nil), "the new Extension joins the Line you chose and works in this folder")
}

// What the board is given: a line a change, then the remark behind a unit
// separator, each on one line.
func TestEffectsAsTheBoardReadsThem(t *testing.T) {
	a := findForm(t, "Calls/Note as operator")
	h := a.effects(valuesFor(t, a, map[string]string{"Call ID": "0007-x", "Message": "two\nlines"}))
	if len(h.changes) != 2 || h.remark != noteRemark {
		t.Fatalf("%+v", h)
	}
	// The message itself is never repeated in the list.
	if strings.Contains(effectText(h), "two") {
		t.Fatalf("the list repeats the message: %q", effectText(h))
	}
}

func TestRecipientsAreDividedByCommasAlone(t *testing.T) {
	a := findForm(t, "Broadcasts/Send local briefing")
	values := valuesFor(t, a, map[string]string{"Local line": "harbour", "Recipients (comma-separated)": " mira , otto,", "Message": "m"})
	args, body, err := a.arguments(values)
	if err != nil || body != "m" {
		t.Fatal(args, body, err)
	}
	if got := strings.Join(args, " "); got != "broadcast briefing --line harbour --to mira,otto" {
		t.Fatalf("arguments: %q", got)
	}
	if text := a.commandText(values); !strings.HasPrefix(text, "yip broadcast briefing --line harbour --to mira,otto\x1e") {
		t.Fatalf("command line: %q", text)
	}
}
