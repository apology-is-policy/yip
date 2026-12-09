package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// pairStarted says how a started Claude Code would be woken, from the
// arguments its stand-in received.
func pairStarted(argv []string) string {
	channel := slices.Contains(argv, "--dangerously-load-development-channels")
	hook := false
	if i := slices.Index(argv, "--settings"); i >= 0 && i+1 < len(argv) {
		// The waiter is armed when a session starts and when a turn ends.
		var settings struct {
			Hooks map[string][]struct {
				Hooks []struct {
					AsyncRewake bool   `json:"asyncRewake"`
					Command     string `json:"command"`
				} `json:"hooks"`
			} `json:"hooks"`
		}
		armed := 0
		if json.Unmarshal([]byte(argv[i+1]), &settings) == nil {
			for _, event := range []string{"SessionStart", "Stop"} {
				for _, group := range settings.Hooks[event] {
					for _, h := range group.Hooks {
						if h.AsyncRewake && strings.Contains(h.Command, "'pbx' 'listen'") && strings.Contains(h.Command, "'--rewake'") {
							armed++
						}
					}
				}
			}
		}
		hook = armed == 2
	}
	switch {
	case channel && hook:
		return "both"
	case channel:
		return "channels"
	case hook:
		return "rewake"
	}
	return "neither"
}

// provider asks the PBX what an Extension of a pair is set up with.
func (f *pairFixture) provider(line, ext string) string {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	admin, err := pbxAdminKey(f.home, false)
	if err != nil {
		f.t.Fatal(err)
	}
	rep, err := pbxRPC(ctx, "/v2/admin", admin, &pbxRequest{Op: "launch-info", Line: line, Ext: ext})
	if err != nil {
		f.t.Fatalf("Extension %s on %s: %v", ext, line, err)
	}
	return rep.Provider
}

// setUp sets an Extension up as yip pbx ext setup does it, for the launcher
// only: the way someone changes a pair's Extension by hand.
func (f *pairFixture) setUp(line, ext, provider, workspace string) {
	f.t.Helper()
	run := func(args ...string) string {
		f.t.Helper()
		var out bytes.Buffer
		if err := pbxCLI(args, strings.NewReader(""), &out, os.Stderr); err != nil {
			f.t.Fatalf("%v: %v", args, err)
		}
		return out.String()
	}
	setup := []string{"ext", "setup", line, ext, "--provider", provider, "--workspace", workspace, "--launch-only"}
	plan, _, _ := strings.Cut(strings.TrimPrefix(run(append(setup, "--preview")...), "Plan "), "\n")
	run(append(setup, "--expect", plan)...)
}

// claudeComesUp runs yip pair with no tmux session and returns its summary
// and how the Claude Code it started would be woken.
func (f *pairFixture) claudeComesUp(args ...string) (summary, woken string, argv []string) {
	f.t.Helper()
	f.session(false)
	f.calls(f.tmuxLog)
	summary = f.pair(append(args, "--detach")...)
	calls := f.calls(f.tmuxLog)
	if len(calls) != 3 || calls[1][0] != "new-session" {
		f.t.Fatalf("tmux was asked: %q", calls)
	}
	_, _, argv = f.runPane(calls[1])
	return summary, pairStarted(argv), argv
}

// Where channels are not allowed, Claude Code is woken by its own hook. The
// pair is told once and keeps it.
func TestPairWakesClaudeCodeByRewake(t *testing.T) {
	f := newPairFixture(t)
	t.Chdir(f.repo)
	claudeTree := f.repo + "-pair-claude"

	out, woken, _ := f.claudeComesUp("--rewake")
	if woken != "rewake" || f.provider("demo-pair", "claude") != "claude-rewake" || f.provider("demo-pair", "codex") != "codex" {
		t.Fatalf("a new pair with --rewake started Claude Code with %s, set up as %s", woken, f.provider("demo-pair", "claude"))
	}
	if !strings.Contains(out, "Claude Code is woken by its rewake hook.\n") {
		t.Fatalf("the summary does not say how Claude Code is woken:\n%s", out)
	}
	for _, name := range []string{".mcp.json", ".claude"} {
		if _, err := os.Lstat(filepath.Join(claudeTree, name)); err == nil {
			t.Fatalf("setup for rewake wrote %s into the worktree", name)
		}
	}

	// Coming back without a word about it: the pair keeps what it has.
	out, woken, argv := f.claudeComesUp()
	if woken != "rewake" || argv[len(argv)-1] != "--continue" || f.provider("demo-pair", "claude") != "claude-rewake" {
		t.Fatalf("coming back started Claude Code with %s and %q", woken, argv)
	}
	if !strings.Contains(out, "Claude Code is woken by its rewake hook.\n") || strings.Contains(out, "now") {
		t.Fatalf("the summary of a pair that kept its way:\n%s", out)
	}

	// Told otherwise while Claude Code runs: the setup changes, nothing is
	// started, and the summary says what the running one needs.
	f.session(true, pairPane("%1", "claude"), pairPane("%2", "codex"))
	out = f.pair("--channels", "--detach")
	if calls := f.calls(f.tmuxLog); len(calls) != 2 || calls[1][0] != "list-panes" {
		t.Fatalf("with both panes up tmux was asked: %q", calls)
	}
	if f.provider("demo-pair", "claude") != "claude-channels" {
		t.Fatalf("--channels left the Extension as %s", f.provider("demo-pair", "claude"))
	}
	if !strings.Contains(out, "woken through Yip's development channel from its next start") || !strings.Contains(out, "is not woken until then: end it in its pane and run this command again.\n") {
		t.Fatalf("the summary after a change under a running Claude Code:\n%s", out)
	}
	// The same word again changes nothing and says nothing.
	if out = f.pair("--channels", "--detach"); strings.Contains(out, "woken") {
		t.Fatalf("the summary of a pair that already had channels:\n%s", out)
	}
	f.calls(f.tmuxLog)

	// Told while its pane is closed and Codex runs on: Claude Code starts
	// beside Codex the new way, so there is nothing left to do by hand.
	f.session(true, pairPane("%2", "codex"))
	out = f.pair("--rewake", "--detach")
	calls := f.calls(f.tmuxLog)
	if len(calls) != 3 || calls[2][0] != "split-window" {
		t.Fatalf("with Claude Code's pane gone tmux was asked: %q", calls)
	}
	if _, _, argv = f.runPane(calls[2]); pairStarted(argv) != "rewake" || !strings.Contains(out, "Claude Code is now woken by its rewake hook.\n") || strings.Contains(out, "next start") {
		t.Fatalf("a change with Claude Code's pane closed started it with %s:\n%s", pairStarted(argv), out)
	}
	f.session(true, pairPane("%1", "claude"), pairPane("%2", "codex"))
	if out = f.pair("--channels", "--detach"); !strings.Contains(out, "from its next start") {
		t.Fatalf("back to channels under a running Claude Code:\n%s", out)
	}
	f.calls(f.tmuxLog)

	// With the session gone it starts the usual way, and the summary is the
	// usual one.
	out, woken, _ = f.claudeComesUp()
	if woken != "channels" || strings.Contains(out, "woken") {
		t.Fatalf("after --channels Claude Code started with %s:\n%s", woken, out)
	}

	// The environment says it for the workstation: an existing pair changes,
	// and with no pane running the summary only says that it did.
	t.Setenv("YIP_PAIR_CLAUDE", " Rewake ")
	out, woken, _ = f.claudeComesUp()
	if woken != "rewake" || !strings.Contains(out, "Claude Code is now woken by its rewake hook.\n") || strings.Contains(out, "next start") {
		t.Fatalf("YIP_PAIR_CLAUDE=rewake started Claude Code with %s:\n%s", woken, out)
	}
	// A new pair takes it from the environment too.
	if _, woken, _ = f.claudeComesUp("second"); woken != "rewake" || f.provider("demo-second", "claude") != "claude-rewake" {
		t.Fatalf("a new pair under YIP_PAIR_CLAUDE=rewake started Claude Code with %s", woken)
	}
	// The command line is heard before the environment.
	if out, woken, _ = f.claudeComesUp("--channels"); woken != "channels" || !strings.Contains(out, "Claude Code is now woken through Yip's development channel.\n") {
		t.Fatalf("--channels under YIP_PAIR_CLAUDE=rewake started Claude Code with %s:\n%s", woken, out)
	}
	if f.provider("demo-second", "claude") != "claude-rewake" {
		t.Fatal("a change to one pair reached another")
	}
}

// An Extension that someone set up another way by hand is still the pair's:
// yip pair comes back to it as it is.
func TestPairKeepsAClaudeCodeSetUpByHand(t *testing.T) {
	f := newPairFixture(t)
	t.Chdir(f.repo)
	claudeTree, codexTree := f.repo+"-pair-claude", f.repo+"-pair-codex"
	if _, woken, _ := f.claudeComesUp(); woken != "channels" {
		t.Fatalf("a new pair started Claude Code with %s", woken)
	}

	f.setUp("demo-pair", "claude", "claude-rewake", claudeTree)
	out, woken, argv := f.claudeComesUp()
	if woken != "rewake" || argv[len(argv)-1] != "--continue" || !strings.Contains(out, "Claude Code is woken by its rewake hook.\n") {
		t.Fatalf("after a change by hand Claude Code started with %s and %q:\n%s", woken, argv, out)
	}

	// Without channel or hook it is not woken at all, and the pair says so.
	f.setUp("demo-pair", "claude", "claude", claudeTree)
	if out, woken, _ = f.claudeComesUp(); woken != "neither" || !strings.Contains(out, "Claude Code is woken only by its next turn.\n") {
		t.Fatalf("a plain Claude Code started with %s:\n%s", woken, out)
	}

	// Another assistant in a seat is not the pair's. Nothing is started.
	refused := func(want string, args ...string) {
		t.Helper()
		f.session(false)
		var out bytes.Buffer
		if err := pairCLI(args, &out); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("yip pair %v: want %q, got %v", args, want, err)
		}
		if calls := f.calls(f.tmuxLog); len(calls) != 0 {
			t.Fatalf("tmux was asked: %q", calls)
		}
	}
	f.setUp("demo-pair", "codex", "claude", codexTree)
	refused("Extension codex on Line demo-pair is set up as claude in", "--detach")
	f.setUp("demo-pair", "codex", "codex", codexTree)
	f.setUp("demo-pair", "claude", "codex", claudeTree)
	refused("Extension claude on Line demo-pair is set up as codex in", "--detach")
	refused("and this pair needs claude-rewake in", "--detach", "--rewake")
	if f.provider("demo-pair", "claude") != "codex" {
		t.Fatal("a refused run changed the Extension")
	}
}

// A word yip pair does not know for the way to wake Claude Code is refused
// before anything is made.
func TestPairRefusesAnUnknownWayToWake(t *testing.T) {
	f := newPairFixture(t)
	t.Chdir(f.repo)
	nothing := func(when string) {
		t.Helper()
		var lines bytes.Buffer
		if err := pbxCLI([]string{"line", "list"}, strings.NewReader(""), &lines, os.Stderr); err != nil || strings.TrimSpace(lines.String()) != "" {
			t.Fatalf("%s: a Line was made: %v %q", when, err, lines.String())
		}
		if got, _ := filepath.Glob(f.repo + "-*"); len(got) != 0 {
			t.Fatalf("%s: folders were made: %v", when, got)
		}
		if calls := f.calls(f.tmuxLog); len(calls) != 0 {
			t.Fatalf("%s: tmux was asked: %q", when, calls)
		}
	}
	var out bytes.Buffer
	t.Setenv("YIP_PAIR_CLAUDE", "tmux")
	if err := pairCLI([]string{"--detach"}, &out); err == nil || !strings.Contains(err.Error(), `YIP_PAIR_CLAUDE is "tmux". It takes rewake or channels`) {
		t.Fatalf("YIP_PAIR_CLAUDE=tmux: %v", err)
	}
	nothing("an unknown word in the environment")
	t.Setenv("YIP_PAIR_CLAUDE", "")
	if err := pairCLI([]string{"--rewake", "--channels", "--detach"}, &out); err == nil || !strings.Contains(err.Error(), "yip pair [NAME] [--detach]") {
		t.Fatalf("both ways at once: %v", err)
	}
	nothing("both ways at once")
	// Each word is taken from the environment, and from the command line
	// even where the environment holds a wrong one.
	for word, provider := range pairWakes {
		t.Setenv("YIP_PAIR_CLAUDE", word)
		if got, err := pairWake(""); err != nil || got != provider {
			t.Fatalf("YIP_PAIR_CLAUDE=%s: %q, %v", word, got, err)
		}
		t.Setenv("YIP_PAIR_CLAUDE", "tmux")
		if got, err := pairWake(word); err != nil || got != provider {
			t.Fatalf("--%s over a wrong environment: %q, %v", word, got, err)
		}
	}
	if len(pairWakes) != 2 || pairWakes["rewake"] != "claude-rewake" || pairWakes["channels"] != "claude-channels" {
		t.Fatalf("the ways to wake Claude Code: %v", pairWakes)
	}
}
