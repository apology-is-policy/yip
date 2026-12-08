package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/internal/pbxipc"
)

func pairMembers(claude, codex string) []pbxBoardMember {
	return []pbxBoardMember{
		{Name: "claude", State: "bound", Provider: "claude-channels", Workspace: claude},
		{Name: "codex", State: "bound", Provider: "codex", Workspace: codex},
	}
}

// The board is sent what yip pair status prints, as data: a field that a
// record does not hold stays empty, and a time that is not known is no time.
func TestBoardPairOf(t *testing.T) {
	t.Setenv("HOME", "/srv")
	at := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	st := pairStatus{Pair: "login", Line: "shop-login", Repository: "/srv/shop", Session: true, Seats: []pairSeatStatus{
		{Extension: "claude", Assistant: "Claude Code", Running: true, Pane: "%1",
			Worktree: pairWorktree{Path: "/srv/shop-login-claude", Branch: "login/claude", Ahead: 3, Changed: 2},
			pairReading: pairReading{Model: "claude-test-1", Effort: "high", Tokens: 118400, State: pairWorking, Since: at, Last: at.Add(time.Minute),
				Events: []pairEvent{{At: at, Kind: pairPrompt, Text: "Add a retry"}, {Kind: pairTool, Name: "Bash", Text: "go test", Failed: true}}}},
		{Extension: "codex", Assistant: "Codex", Worktree: pairWorktree{Path: "/srv/shop-login-codex", Missing: true},
			pairReading: pairReading{Problem: "Its worktree is not there.", Model: "gpt-test", Tokens: 80000, Window: 258400,
				Limits: []pairLimit{{WindowMinutes: 300, UsedPercent: 17.6, ResetsAt: at}, {WindowMinutes: 10080, UsedPercent: 42.5}}}},
	}}
	want := boardPair{Name: "login", Repository: "~/shop", Session: true, Read: true, Seats: []boardPairSeat{
		{Extension: "claude", Assistant: "Claude Code", Running: true, Pane: "%1", Model: "claude-test-1 · high", Tokens: 118400, TokensText: "118k",
			Tree: "~/shop-login-claude", Branch: "login/claude", Ahead: 3, Changed: 2, State: pairWorking, Since: at.Unix(), Last: at.Unix() + 60,
			Events: []boardPairEvent{{At: at.Unix(), Kind: pairPrompt, Text: "Add a retry"}, {Kind: pairTool, Name: "Bash", Text: "go test", Failed: true}}},
		{Extension: "codex", Assistant: "Codex", Model: "gpt-test", Tokens: 80000, Window: 258400, TokensText: "80k", WindowText: "258k",
			Limits: []boardPairLimit{{"5 h", 18, at.Unix()}, {"week", 42, 0}}, Tree: "~/shop-login-codex", Missing: true, Problem: "Its worktree is not there."},
	}}
	got := boardPairOf(st)
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("the pair for the board:\n%+v\nwant\n%+v", *got, want)
	}
	// The share of a limit is rounded as yip pair status prints it.
	for i, l := range st.Seats[1].Limits {
		if printed := fmt.Sprintf("%.0f", l.UsedPercent); fmt.Sprint(got.Seats[1].Limits[i].Used) != printed {
			t.Errorf("a limit of %v%% is %d on the board and %s in the status", l.UsedPercent, got.Seats[1].Limits[i].Used, printed)
		}
	}
}

// A Line is its pair's by what yip pair made: the name of the Line and the
// two worktrees that its Extensions are set up in.
func TestPairOfLine(t *testing.T) {
	f := newPairFixture(t)
	t.Chdir(f.repo)
	f.session(false)
	f.pair("--detach")
	claudeTree, codexTree := f.repo+"-pair-claude", f.repo+"-pair-codex"
	p := pairOfLine("demo-pair", pairMembers(claudeTree, codexTree))
	if p == nil || p.Name != "pair" || p.Root != f.repo || p.Line != "demo-pair" || p.Seats[1].Tree != codexTree {
		t.Fatalf("the Line of the pair: %+v", p)
	}
	// A third Extension on the Line does not change whose it is.
	if pairOfLine("demo-pair", append(pairMembers(claudeTree, codexTree), pbxBoardMember{Name: "review", State: "registered"})) == nil {
		t.Fatal("a third Extension made the Line no pair's")
	}
	// A pair name may hold a hyphen. Git says where the repository ends.
	for _, ext := range []string{"claude", "codex"} {
		f.git(f.repo, "worktree", "add", "-q", "-b", "a-b/"+ext, f.repo+"-a-b-"+ext)
	}
	if p := pairOfLine("demo-a-b", pairMembers(f.repo+"-a-b-claude", f.repo+"-a-b-codex")); p == nil || p.Name != "a-b" || p.Root != f.repo {
		t.Fatalf("a pair with a hyphen in its name: %+v", p)
	}
	for name, got := range map[string]*pairPlan{
		"another Line with the same folders": pairOfLine("demo-other", pairMembers(claudeTree, codexTree)),
		"the folders exchanged":              pairOfLine("demo-pair", pairMembers(codexTree, claudeTree)),
		"the main checkout as a folder":      pairOfLine("demo-pair", pairMembers(f.repo, codexTree)),
		"the folders of two pairs":           pairOfLine("demo-pair", pairMembers(claudeTree, f.repo+"-a-b-codex")),
		"one Extension alone":                pairOfLine("demo-pair", pairMembers(claudeTree, codexTree)[:1]),
		"an Extension without a folder":      pairOfLine("demo-pair", pairMembers("", codexTree)),
		"a folder that is no repository's":   pairOfLine("demo-pair", pairMembers(f.root, f.root)),
		"no Extensions":                      pairOfLine("demo-pair", nil),
	} {
		if got != nil {
			t.Errorf("%s is taken for a pair: %+v", name, got)
		}
	}
	// With one worktree gone the other still says whose Line it is.
	if err := os.RemoveAll(claudeTree); err != nil {
		t.Fatal(err)
	}
	if p := pairOfLine("demo-pair", pairMembers(claudeTree, codexTree)); p == nil || p.Name != "pair" {
		t.Fatalf("with one worktree gone: %+v", p)
	}
	if err := os.RemoveAll(codexTree); err != nil {
		t.Fatal(err)
	}
	if p := pairOfLine("demo-pair", pairMembers(claudeTree, codexTree)); p != nil {
		t.Fatalf("with both worktrees gone: %+v", p)
	}
}

// The board asks once a second. What changes rarely is looked at again only
// after its time, a record is read again only after it was written to, and
// what proved slow waits ten times as long as it took.
func TestPairWatch(t *testing.T) {
	f := newPairFixture(t)
	t.Chdir(f.repo)
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(f.root, "claude"))
	t.Setenv("CODEX_HOME", filepath.Join(f.root, "codex"))
	f.session(false)
	f.pair("--detach")
	claudeTree, codexTree := f.repo+"-pair-claude", f.repo+"-pair-codex"
	members := pairMembers(claudeTree, codexTree)
	start := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	after := func(d time.Duration) time.Time { return start.Add(d) }
	// A clock that stands still: no look takes any time.
	w := pairWatch{clock: func() time.Time { return start }}

	if got := w.read("demo-other", members, true, true, start); got != nil {
		t.Fatalf("a Line of another name has a pair: %+v", got)
	}
	// While the room is off screen the answer only says that there is a pair.
	if got := w.read("demo-pair", members, true, false, start); got == nil || !reflect.DeepEqual(*got, boardPair{Name: "pair"}) {
		t.Fatalf("the pair while its room is off screen: %+v", got)
	}
	first := w.read("demo-pair", members, true, true, start)
	if first == nil || first.Name != "pair" || first.Repository != homeShort(f.repo) || !first.Read || first.Session || len(first.Seats) != 2 {
		t.Fatalf("the first reading: %+v", first)
	}
	for i, problem := range []string{"Claude Code has kept no conversation for this worktree yet.", "Codex has kept no conversation for this worktree yet."} {
		if s := first.Seats[i]; s.Problem != problem || s.Running || s.State != "" || s.Branch != "pair/"+s.Extension || s.Tree != homeShort(f.repo+"-pair-"+s.Extension) {
			t.Fatalf("seat %d of the first reading: %+v", i, s)
		}
	}

	// Everything changes at once: the session comes up with Claude Code's
	// pane, both keep a record, and a file is written in a worktree.
	f.session(true, "%1\t: "+pairMarker("claude")+"; yip pbx ext launch demo-pair claude")
	record := writeRecord(t, filepath.Join(f.root, "claude", "projects", pairNotAlnum.ReplaceAllString(claudeTree, "-"), "one.jsonl"), jsonLines(t, claudeTurn(claudeTree)...))
	turn := codexTurn(codexTree)
	writeRecord(t, filepath.Join(f.root, "codex", "sessions", "2026", "03", "01", "rollout-2026-03-01T09-00-00-aaaa.jsonl"), jsonLines(t, turn[:len(turn)-2]...))
	f.write(filepath.Join(claudeTree, "notes.txt"), "to do\n", 0o644)

	// A second later the board has what it had.
	if got := w.read("demo-pair", members, true, true, after(time.Second)); !reflect.DeepEqual(got, first) {
		t.Fatalf("a second later something was looked at again:\n%+v\n%+v", got, first)
	}
	// The panes and Claude Code's record are looked at first.
	got := w.read("demo-pair", members, true, true, after(pairPanesEvery))
	claude, codex := got.Seats[0], got.Seats[1]
	if !got.Session || !claude.Running || claude.Pane != "%1" || codex.Running {
		t.Fatalf("the panes after %s: %+v", pairPanesEvery, got)
	}
	if claude.Problem != "" || claude.State != pairIdle || claude.Model != "claude-test-1 · high" || claude.Tokens != 103720 || claude.TokensText != "104k" ||
		claude.Window != 0 || claude.WindowText != "" || len(claude.Limits) != 0 || len(claude.Events) != 6 || claude.Since == 0 || claude.Last == 0 {
		t.Fatalf("Claude Code after %s: %+v", pairRecordEvery, claude)
	}
	if e := claude.Events[3]; e != (boardPairEvent{At: pairDay.Add(10 * time.Second).Unix(), Kind: pairTool, Name: "Bash", Text: "go test ./client", Failed: true}) {
		t.Fatalf("what Claude Code did: %+v", claude.Events)
	}
	if codex.Problem == "" || claude.Changed != 0 {
		t.Fatalf("Codex's record or a worktree was looked at before its time: %+v", got)
	}
	// Then the worktrees.
	if got = w.read("demo-pair", members, true, true, after(pairTreesEvery-time.Second)); got.Seats[0].Changed != 0 {
		t.Fatalf("a worktree was looked at before %s", pairTreesEvery)
	}
	if got = w.read("demo-pair", members, true, true, after(pairTreesEvery)); got.Seats[0].Changed != 1 || got.Seats[0].Ahead != 0 || got.Seats[1].Changed != 0 {
		t.Fatalf("the worktrees after %s: %+v", pairTreesEvery, got)
	}
	// Then Codex's record, which is found among all that Codex has kept.
	if got = w.read("demo-pair", members, true, true, after(pairRolloutEvery-time.Second)); got.Seats[1].Problem == "" {
		t.Fatalf("Codex's record was looked for before %s", pairRolloutEvery)
	}
	got = w.read("demo-pair", members, true, true, after(pairRolloutEvery))
	codex = got.Seats[1]
	if codex.Problem != "" || codex.State != pairWorking || codex.Model != "gpt-test-codex · high" || codex.Tokens != 80000 || codex.Window != 258400 ||
		codex.TokensText != "80k" || codex.WindowText != "258k" || len(codex.Events) != 5 ||
		!reflect.DeepEqual(codex.Limits, []boardPairLimit{{"5 h", 41, 1796731200}, {"week", 18, 1797000000}}) {
		t.Fatalf("Codex after %s: %+v", pairRolloutEvery, codex)
	}

	// A record is read again when it was written to, at the next asking.
	later := after(pairRolloutEvery + time.Second)
	prompt := func(at int, text string) jsonObject {
		return jsonObject{"type": "user", "timestamp": pairAt(at), "cwd": claudeTree, "isSidechain": false, "message": jsonObject{"role": "user", "content": text}}
	}
	more := jsonLines(t, append(claudeTurn(claudeTree), prompt(60, "Now the tests"))...)
	writeRecord(t, record, more)
	if got = w.read("demo-pair", members, true, true, later); got.Seats[0].State != pairWorking || got.Seats[0].Since != pairDay.Add(60*time.Second).Unix() {
		t.Fatalf("a record that grew was not read again: %+v", got.Seats[0])
	}
	// One that is as long and as old as it was is not read.
	st, err := os.Stat(record)
	if err != nil {
		t.Fatal(err)
	}
	same := bytes.Replace(more, []byte("Now the tests"), []byte("Not the tests"), 1)
	writeRecord(t, record, same)
	if err := os.Chtimes(record, st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	if got = w.read("demo-pair", members, true, true, later); got.Seats[0].Events[len(got.Seats[0].Events)-1].Text != "Now the tests" {
		t.Fatalf("a record that did not change was read again: %+v", got.Seats[0].Events)
	}
	if err := os.Chtimes(record, st.ModTime().Add(time.Second), st.ModTime().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if got = w.read("demo-pair", members, true, true, later); got.Seats[0].Events[len(got.Seats[0].Events)-1].Text != "Not the tests" {
		t.Fatalf("a record with a new time was not read again: %+v", got.Seats[0].Events)
	}
	// One that grew is read although its time stands, as it can where the
	// file system keeps time in whole seconds.
	if st, err = os.Stat(record); err != nil {
		t.Fatal(err)
	}
	writeRecord(t, record, append(same, jsonLines(t, prompt(70, "And the docs"))...))
	if err := os.Chtimes(record, st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	if got = w.read("demo-pair", members, true, true, later); got.Seats[0].Events[len(got.Seats[0].Events)-1].Text != "And the docs" {
		t.Fatalf("a record that grew within one tick of its time was not read again: %+v", got.Seats[0].Events)
	}
	// A record that is gone is looked for at once, and missed.
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	if got = w.read("demo-pair", members, true, true, later); got.Seats[0].Problem == "" || got.Seats[0].State != "" || len(got.Seats[0].Events) != 0 {
		t.Fatalf("a record that is gone: %+v", got.Seats[0])
	}

	// Whose Line it is is asked again after its time, and only of a Line that
	// was observed: one whose PBX does not answer keeps its pair.
	// It was asked last when Codex's record was first read.
	if got = w.read("demo-pair", nil, true, false, after(2*pairPlanEvery-time.Second)); got == nil {
		t.Fatalf("whose Line it is was asked again before %s had passed", pairPlanEvery)
	}
	if got = w.read("demo-pair", nil, false, true, after(2*pairPlanEvery)); got == nil || !got.Session || !got.Seats[0].Running {
		t.Fatalf("a Line that was not observed lost its pair: %+v", got)
	}
	if got = w.read("demo-pair", nil, true, true, after(2*pairPlanEvery)); got != nil {
		t.Fatalf("a Line without the Extensions of a pair kept one: %+v", got)
	}
	if got = w.read("demo-pair", nil, false, true, after(2*pairPlanEvery+time.Second)); got != nil {
		t.Fatalf("a pair came back unobserved: %+v", got)
	}

	// What takes a second is not done again before ten have passed.
	ticks := 0
	slow := pairWatch{clock: func() time.Time {
		ticks++
		return start.Add(time.Duration(ticks) * time.Second)
	}}
	f.session(false)
	if got = slow.read("demo-pair", members, true, true, start); got == nil || got.Session {
		t.Fatalf("the slow watch at first: %+v", got)
	}
	f.session(true, "%1\t: "+pairMarker("claude")+"; yip pbx ext launch demo-pair claude")
	if got = slow.read("demo-pair", members, true, true, after(10*time.Second-time.Millisecond)); got == nil || got.Session {
		t.Fatalf("a slow look was repeated after its usual time: %+v", got)
	}
	if got = slow.read("demo-pair", members, true, true, after(10*time.Second)); got == nil || !got.Session {
		t.Fatalf("a slow look was not repeated after ten times its length: %+v", got)
	}
}

// The stream says of a PBX Line whether it is a pair's, and reads the two
// assistants when the board says that their room is on screen.
func TestSnapshotStreamCarriesThePair(t *testing.T) {
	f := newPairFixture(t)
	t.Chdir(f.repo)
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(f.root, "claude"))
	t.Setenv("CODEX_HOME", filepath.Join(f.root, "codex"))
	f.session(false)
	f.pair("--detach")
	claudeTree := f.repo + "-pair-claude"
	writeRecord(t, filepath.Join(f.root, "claude", "projects", pairNotAlnum.ReplaceAllString(claudeTree, "-"), "one.jsonl"), jsonLines(t, claudeTurn(claudeTree)...))
	f.session(true, "%1\t: "+pairMarker("claude")+"; yip pbx ext launch demo-pair claude")

	serve := func(line, requests string, n int) []switchboardSnapshot {
		t.Helper()
		t.Setenv("YIP_SWITCHBOARD_PBX", line)
		var out bytes.Buffer
		if err := serveSwitchboardSnapshots(context.Background(), strings.NewReader(requests), &out); err != nil {
			t.Fatal(err)
		}
		snaps := make([]switchboardSnapshot, n)
		dec := json.NewDecoder(&out)
		for i := range snaps {
			if err := dec.Decode(&snaps[i]); err != nil {
				t.Fatalf("snapshot %d: %v\n%s", i, err, out.String())
			}
			if snaps[i].Error != "" {
				t.Fatalf("snapshot %d: %s", i, snaps[i].Error)
			}
		}
		return snaps
	}
	snaps := serve("demo-pair", `{"Selected":""}`+"\n"+`{"Selected":"","Pair":true}`+"\n", 2)
	if p := snaps[0].Pair; p == nil || !reflect.DeepEqual(*p, boardPair{Name: "pair"}) {
		t.Fatalf("the pair unasked: %+v", p)
	}
	p := snaps[1].Pair
	if p == nil || !p.Read || !p.Session || len(p.Seats) != 2 || !p.Seats[0].Running || p.Seats[0].State != pairIdle || p.Seats[0].TokensText != "104k" ||
		p.Seats[1].Running || p.Seats[1].Problem == "" {
		t.Fatalf("the pair asked for: %+v", p)
	}

	// A PBX Line that yip pair did not make has no pair.
	home, err := pbxipc.Home()
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pbxAdminKey(home, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pbxRPC(context.Background(), "/v2/admin", admin, &pbxRequest{Op: "create", Line: "plain"}); err != nil {
		t.Fatal(err)
	}
	if snaps = serve("plain", `{"Selected":"","Pair":true}`+"\n", 1); snaps[0].Pair != nil {
		t.Fatalf("a Line that is no pair's has one: %+v", snaps[0].Pair)
	}
}
