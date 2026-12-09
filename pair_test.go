package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPairPlanNames(t *testing.T) {
	p, err := newPairPlan("/src/Shop.Web", "Login Flow")
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "login-flow" || p.Line != "shop-web-login-flow" {
		t.Fatalf("name %q, Line %q", p.Name, p.Line)
	}
	want := []pairSeat{
		{Ext: "claude", Label: "Claude Code", Provider: "claude-channels", Tree: "/src/Shop.Web-login-flow-claude", Branch: "login-flow/claude"},
		{Ext: "codex", Label: "Codex", Provider: "codex", Tree: "/src/Shop.Web-login-flow-codex", Branch: "login-flow/codex"},
	}
	if !slices.Equal(p.Seats, want) {
		t.Fatalf("seats: %+v", p.Seats)
	}
	if p.peer(p.Seats[0]).Ext != "codex" || p.peer(p.Seats[1]).Ext != "claude" {
		t.Fatal("each seat's partner is the other seat")
	}
	if got := p.again(); got != "yip pair login-flow" {
		t.Fatalf("the way back to a named pair: %q", got)
	}
	if unnamed, err := newPairPlan("/src/Shop.Web", "pair"); err != nil || unnamed.again() != "yip pair" {
		t.Fatalf("the way back to the pair without a name: %q, %v", unnamed.again(), err)
	}
	for _, bad := range []string{"", "---", "!?"} {
		if _, err := newPairPlan("/src/shop", bad); err == nil {
			t.Fatalf("name %q was accepted", bad)
		}
	}
	if _, err := newPairPlan("/src/...", "pair"); err == nil {
		t.Fatal("a folder name without letters or digits named a Line")
	}
	if _, err := newPairPlan("/src/shop", strings.Repeat("a", 130)); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("a Line name beyond the limit: %v", err)
	}
}

func TestPairCommands(t *testing.T) {
	p, err := newPairPlan("/src/shop", "login")
	if err != nil {
		t.Fatal(err)
	}
	claude, codex := p.Seats[0], p.Seats[1]
	launch := func(ext string, rest ...string) []string {
		return append([]string{"/bin/yip", "pbx", "ext", "launch", "shop-login", ext, "--"}, rest...)
	}
	check := func(what string, got, want []string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Fatalf("%s:\n got %q\nwant %q", what, got, want)
		}
	}

	// A first start has nothing to pick up.
	resume, fresh := p.commands("/bin/yip", claude, nil, false, "")
	check("new Claude Code", fresh, launch("claude", "--", p.opening(claude)))
	check("no Claude Code conversation yet", resume, nil)
	resume, fresh = p.commands("/bin/yip", codex, nil, false, "")
	check("new Codex", fresh, launch("codex", p.opening(codex)))
	check("no Codex conversation yet", resume, nil)

	// Coming back, with the user's own flags.
	resume, fresh = p.commands("/bin/yip", claude, []string{"--model", "opus"}, true, "")
	check("Claude Code picks up", resume, launch("claude", "--model", "opus", "--continue"))
	check("Claude Code fallback", fresh, launch("claude", "--model", "opus", "--", p.opening(claude)))
	resume, fresh = p.commands("/bin/yip", codex, []string{"--yolo"}, true, "0198aaaa-bbbb-7ccc-8ddd-eeeeffff0001")
	check("Codex picks up", resume, launch("codex", "resume", "--yolo", "0198aaaa-bbbb-7ccc-8ddd-eeeeffff0001", p.rejoining(codex)))
	check("Codex fallback", fresh, launch("codex", "--yolo", p.opening(codex)))

	// A Codex that never made a Yip call recorded no conversation.
	resume, _ = p.commands("/bin/yip", codex, nil, true, "")
	check("Codex without a recorded conversation", resume, nil)

	for _, s := range p.Seats {
		text := p.opening(s)
		peer := p.peer(s)
		for _, part := range []string{"`" + s.Ext + "`", "`shop-login`", "`" + peer.Ext + "`", "`" + s.Branch + "`", peer.Tree, "`ring`"} {
			if !strings.Contains(text, part) {
				t.Fatalf("the opening for %s does not mention %s:\n%s", s.Ext, part, text)
			}
		}
		if !strings.Contains(p.rejoining(s), "`ring`") || !strings.Contains(p.rejoining(s), "`"+peer.Ext+"`") {
			t.Fatalf("the rejoining prompt for %s: %s", s.Ext, p.rejoining(s))
		}
	}
}

// The pane script is run by sh, as tmux runs it.
func TestPairPaneScript(t *testing.T) {
	seat := pairSeat{Ext: "codex", Label: "Codex"}
	sh := func(code string) []string { return []string{"sh", "-c", code} }
	run := func(resume, fresh []string, window int) string {
		t.Helper()
		script := pairPaneScript(seat, map[string]string{"PAIR_TEST_VALUE": "it's set"}, resume, fresh, window)
		if !strings.HasPrefix(script, ": yip-pair:codex; ") || strings.Contains(script, "\n") {
			t.Fatalf("the script is one line that starts with the seat's mark: %q", script)
		}
		cmd := exec.Command("sh", "-c", script)
		cmd.Stdin = strings.NewReader("\n")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return string(out)
	}
	const held = "Codex ended with status"
	const again = "Codex did not pick up its last conversation. Starting a new one."

	if got := run(nil, sh(`echo "new: $PAIR_TEST_VALUE"`), 20); got != "new: it's set\n" {
		t.Fatalf("a new conversation that ends normally: %q", got)
	}
	if got := run(nil, sh("echo new; exit 5"), 20); !strings.HasPrefix(got, "new\n") || !strings.Contains(got, held+" 5. Press Enter to close this pane.") {
		t.Fatalf("a failure must stay on screen: %q", got)
	}
	if got := run(sh("echo resumed"), sh("echo new"), 20); got != "resumed\n" {
		t.Fatalf("a conversation that was picked up: %q", got)
	}
	if got := run(sh("echo nothing to resume; exit 1"), sh("echo new"), 20); !strings.Contains(got, again) || !strings.HasSuffix(got, "new\n") || strings.Contains(got, held) {
		t.Fatalf("a resume that fails at once starts a new conversation: %q", got)
	}
	if got := run(sh("exit 1"), sh("echo new; exit 9"), 20); !strings.Contains(got, held+" 9.") {
		t.Fatalf("a failing new conversation after a failed resume: %q", got)
	}
	// Past the window the assistant ran and then ended. Starting another
	// conversation there would surprise the user who just quit it.
	if got := run(sh("sleep 2; echo worked; exit 3"), sh("echo new"), 1); strings.Contains(got, "new") || strings.Contains(got, again) || !strings.Contains(got, held+" 3.") {
		t.Fatalf("an assistant that ended later: %q", got)
	}
}

// The pane commands call this binary's launcher. In a test the binary is the
// test executable, which runs the launcher through this fixture.
func TestPairLauncherProcess(t *testing.T) {
	if os.Getenv("YIP_TEST_PAIR_LAUNCHER") != "1" {
		t.Skip("subprocess fixture")
	}
	args := flag.Args()
	if len(args) == 0 || args[0] != "pbx" {
		fmt.Fprintln(os.Stderr, "unexpected launcher arguments:", args)
		os.Exit(3)
	}
	// A pane that lost its environment would have the launcher start a PBX
	// of its own under the fixture's HOME, which nothing stops afterwards.
	if os.Getenv("YIP_V2_HOME") == "" {
		fmt.Fprintln(os.Stderr, "launcher: the pane did not bring YIP_V2_HOME")
		os.Exit(5)
	}
	err := pbxCLI(args[1:], os.Stdin, os.Stdout, os.Stderr)
	// The launcher replaces this process with the assistant. Returning means
	// it did not.
	fmt.Fprintln(os.Stderr, "launcher:", err)
	os.Exit(4)
}

type pairFixture struct {
	t                  *testing.T
	root, home, repo   string
	tmuxLog, launchLog string
}

func (f *pairFixture) write(path, text string, mode os.FileMode) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		f.t.Fatal(err)
	}
}

func (f *pairFixture) git(dir string, args ...string) string {
	f.t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid"}, args...)...).CombinedOutput()
	if err != nil {
		f.t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// calls reads a log of invocations: a header line with the number of
// arguments, then one argument a line. It empties the log.
func (f *pairFixture) calls(path string) [][]string {
	f.t.Helper()
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		f.t.Fatal(err)
	}
	os.Remove(path)
	var calls [][]string
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	for i := 0; i < len(lines) && lines[i] != ""; {
		var n int
		if _, err := fmt.Sscanf(lines[i], "CALL %d", &n); err != nil || i+1+n > len(lines) {
			f.t.Fatalf("log %s is malformed at line %d: %q", path, i+1, lines[i])
		}
		calls = append(calls, lines[i+1:i+1+n])
		i += 1 + n
	}
	return calls
}

// session says whether the stand-in tmux reports the pair's session as
// running, and which panes it lists for it: an id, a tab, the pane's command.
func (f *pairFixture) session(up bool, panes ...string) {
	f.t.Helper()
	state := filepath.Join(f.root, "tmux-state")
	os.RemoveAll(state)
	if up {
		f.write(filepath.Join(state, "session"), "", 0o644)
		f.write(filepath.Join(state, "panes"), strings.Join(panes, "\n")+"\n", 0o644)
	}
}

// tmuxIs makes the stand-in tmux behave in a named way: "full" has no space
// for one more pane.
func (f *pairFixture) tmuxIs(how string) {
	f.t.Helper()
	f.write(filepath.Join(f.root, "tmux-state", how), "", 0o644)
}

// windowRows is what the stand-in tmux says of the height of the pair's
// window. Without it the window has 24 rows.
func (f *pairFixture) windowRows(rows string) {
	f.t.Helper()
	f.write(filepath.Join(f.root, "tmux-state", "rows"), rows+"\n", 0o644)
}

// renderer puts a stand-in for the Switchboard's renderer beside yip.
func (f *pairFixture) renderer() {
	f.t.Helper()
	f.write(filepath.Join(f.root, "bin", switchboardRenderer), "#!/bin/sh\n", 0o755)
}

func pairPane(id, name string) string { return id + "\tsh -c ': " + pairMarker(name) + "; ...'" }

func (f *pairFixture) pair(args ...string) string {
	f.t.Helper()
	var out bytes.Buffer
	if err := pairCLI(args, &out); err != nil {
		f.t.Fatalf("yip pair %v: %v", args, err)
	}
	return out.String()
}

// runPane runs a pane's command as tmux would and returns what the
// assistant's stand-in received: its folder, its session file, its arguments.
func (f *pairFixture) runPane(call []string) (dir, session string, argv []string) {
	f.t.Helper()
	at := slices.Index(call, "-c")
	if at < 0 || len(call) < at+5 || call[at+2] != "sh" || call[at+3] != "-c" {
		f.t.Fatalf("not a pane command: %q", call)
	}
	cmd := exec.Command("sh", "-c", call[at+4])
	cmd.Dir = call[at+1]
	// A tmux server keeps its own environment. The script must bring what
	// the assistant needs.
	cmd.Env = []string{"HOME=" + f.root, "PATH=/nonexistent"}
	if out, err := cmd.CombinedOutput(); err != nil {
		f.t.Fatalf("pane command: %v: %s", err, out)
	}
	got := f.calls(f.launchLog)
	if len(got) != 1 || len(got[0]) < 2 {
		f.t.Fatalf("the pane started %d assistants: %q", len(got), got)
	}
	return got[0][0], got[0][1], got[0][2:]
}

func newPairFixture(t *testing.T) *pairFixture {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	// Keep both Unix socket paths inside Darwin's sockaddr_un limit.
	root, err := os.MkdirTemp("/tmp", "yip-pair-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	if root, err = filepath.EvalSymlinks(root); err != nil {
		t.Fatal(err)
	}
	f := &pairFixture{t: t, root: root, home: filepath.Join(root, "v2"), repo: filepath.Join(root, "work", "demo"),
		tmuxLog: filepath.Join(root, "tmux.log"), launchLog: filepath.Join(root, "launch.log")}
	t.Setenv("YIP_V2_HOME", f.home)
	t.Setenv("YIP_HOME", filepath.Join(root, "legacy"))
	t.Setenv("YIP_ROOT", filepath.Join(root, "legacy-line"))
	t.Setenv("YIP_PBX_SESSION", "")
	t.Setenv("YIP_PAIR_CLAUDE_ARGS", "")
	t.Setenv("YIP_PAIR_CODEX_ARGS", "")
	t.Setenv("YIP_PAIR_CLAUDE", "")
	t.Setenv("TMUX", "")
	bin := filepath.Join(root, "bin")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	// One argument a line. An argument's own line breaks become spaces.
	record := `{ printf 'CALL %s\n' "$#"; for a in "$@"; do printf '%s\n' "$(printf '%s' "$a" | tr '\n' ' ')"; done; } >> `
	f.write(filepath.Join(bin, "tmux"), "#!/bin/sh\n"+record+shellQuote(f.tmuxLog)+"\n"+
		"state="+shellQuote(filepath.Join(root, "tmux-state"))+"\n"+
		"case \"$1\" in\n"+
		"has-session) [ -f \"$state/session\" ] || { echo \"can't find session\" >&2; exit 1; } ;;\n"+
		"list-panes) cat \"$state/panes\" ;;\n"+
		"display-message) if [ -f \"$state/rows\" ]; then cat \"$state/rows\"; else echo 24; fi ;;\n"+
		"split-window) if [ -f \"$state/full\" ]; then echo 'no space for new pane' >&2; exit 1; fi ;;\n"+
		"esac\n", 0o755)
	assistant := "#!/bin/sh\nset -- \"$(pwd -P)\" \"${YIP_PBX_SESSION:-}\" \"$@\"\n" + record + shellQuote(f.launchLog) + "\n"
	f.write(filepath.Join(bin, "claude"), assistant, 0o755)
	f.write(filepath.Join(bin, "codex"), assistant, 0o755)
	yip := filepath.Join(bin, "yip")
	f.write(yip, "#!/bin/sh\nYIP_TEST_PAIR_LAUNCHER=1 exec "+shellQuote(os.Args[0])+" -test.run='^TestPairLauncherProcess$' \"$@\"\n", 0o755)
	previous, size := pairExecutable, pairTerminalSize
	pairExecutable = func() (string, error) { return yip, nil }
	// No terminal, as where a program runs yip pair.
	pairTerminalSize = func() (int, int, bool) { return 0, 0, false }
	t.Cleanup(func() { pairExecutable, pairTerminalSize = previous, size })

	f.write(filepath.Join(f.repo, "README.md"), "# Demo\n", 0o644)
	f.write(filepath.Join(f.repo, "AGENTS.md"), "# Agents\n\nHouse rules.\n", 0o644)
	f.git(f.repo, "init", "-q", "-b", "main")
	f.git(f.repo, "add", ".")
	f.git(f.repo, "commit", "-qm", "init")

	proc := exec.Command(os.Args[0], "-test.run=^TestPBXDaemonProcess$")
	proc.Env = append(os.Environ(), "YIP_TEST_PBX_DAEMON=1")
	proc.Stdout, proc.Stderr = os.Stderr, os.Stderr
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		proc.Process.Kill()
		proc.Wait()
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if h, err := pbxProbe(ctx); err == nil && h.PID == proc.Process.Pid {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the PBX did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return f
}

func TestPairSetsUpStartsAndComesBack(t *testing.T) {
	f := newPairFixture(t)
	t.Chdir(f.repo)
	claudeTree, codexTree := f.repo+"-pair-claude", f.repo+"-pair-codex"
	p, err := newPairPlan(f.repo, "pair")
	if err != nil {
		t.Fatal(err)
	}
	clean := func(when string) {
		t.Helper()
		for _, dir := range []string{f.repo, claudeTree, codexTree} {
			if got := f.git(dir, "status", "--porcelain"); got != "" {
				t.Fatalf("%s: git status in %s is not clean:\n%s", when, dir, got)
			}
		}
	}

	// First run: a Line, two worktrees, two Extensions, two panes.
	f.session(false)
	out := f.pair("--detach")
	for _, part := range []string{"PBX Line and tmux session demo-pair", claudeTree, codexTree, "branch pair/claude", "branch pair/codex", "Come back with: yip pair\n", "tmux attach -t '=demo-pair'"} {
		if !strings.Contains(out, part) {
			t.Fatalf("the summary does not mention %q:\n%s", part, out)
		}
	}
	if got := f.git(claudeTree, "branch", "--show-current") + " " + f.git(codexTree, "branch", "--show-current"); got != "pair/claude pair/codex" {
		t.Fatalf("branches: %s", got)
	}
	clean("after the first run")
	for _, dir := range []string{claudeTree, codexTree} {
		for _, name := range []string{".mcp.json", ".claude", ".codex", ".agents"} {
			if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
				t.Fatalf("setup wrote %s into %s", name, dir)
			}
		}
	}
	var info bytes.Buffer
	if err := pbxCLI([]string{"line", "info", "demo-pair"}, strings.NewReader(""), &info, os.Stderr); err != nil || !strings.Contains(info.String(), "Extensions: claude, codex") {
		t.Fatalf("the Line: %v\n%s", err, info.String())
	}
	calls := f.calls(f.tmuxLog)
	if len(calls) != 3 || !slices.Equal(calls[0], []string{"has-session", "-t", "=demo-pair"}) ||
		!slices.Equal(calls[1][:8], []string{"new-session", "-d", "-s", "demo-pair", "-c", claudeTree, "sh", "-c"}) ||
		!slices.Equal(calls[2][:8], []string{"split-window", "-h", "-t", "=demo-pair:", "-c", codexTree, "sh", "-c"}) {
		t.Fatalf("tmux was asked: %q", calls)
	}
	if !strings.Contains(calls[1][8], pairMarker("claude")) || !strings.Contains(calls[2][8], pairMarker("codex")) {
		t.Fatal("each pane command carries its seat's mark")
	}
	dir, session, argv := f.runPane(calls[1])
	if dir != claudeTree || !slices.Equal(argv[len(argv)-4:], []string{"--dangerously-load-development-channels", "server:yip", "--", p.opening(p.Seats[0])}) {
		t.Fatalf("Claude Code started in %s with %q", dir, argv)
	}
	if s, err := readPBXSession(session); err != nil || s.Line != "demo-pair" || s.Ext != "claude" {
		t.Fatalf("Claude Code's session %q: %+v, %v", session, s, err)
	}
	dir, session, argv = f.runPane(calls[2])
	if dir != codexTree || argv[0] != "-c" || argv[len(argv)-1] != p.opening(p.Seats[1]) || slices.Contains(argv, "resume") {
		t.Fatalf("Codex started in %s with %q", dir, argv)
	}
	codexSession, err := readPBXSession(session)
	if err != nil || codexSession.Line != "demo-pair" || codexSession.Ext != "codex" {
		t.Fatalf("Codex's session %q: %+v, %v", session, codexSession, err)
	}
	clean("after both assistants started")

	// Again while the session is up: nothing is started.
	f.session(true, pairPane("%1", "claude"), pairPane("%2", "codex"))
	f.pair("--detach")
	if calls = f.calls(f.tmuxLog); len(calls) != 2 || calls[0][0] != "has-session" || !slices.Equal(calls[1], []string{"list-panes", "-s", "-t", "=demo-pair", "-F", "#{pane_id}\t#{pane_start_command}"}) {
		t.Fatalf("with both panes up tmux was asked: %q", calls)
	}

	// One pane was closed: only that assistant is started again, beside its
	// partner and not beside whichever pane has the keyboard.
	f.session(true, pairPane("%1", "claude"))
	f.pair("--detach")
	if calls = f.calls(f.tmuxLog); len(calls) != 3 || !slices.Equal(calls[2][:8], []string{"split-window", "-h", "-t", "%1", "-c", codexTree, "sh", "-c"}) {
		t.Fatalf("with Codex's pane gone tmux was asked: %q", calls)
	}
	f.session(true, pairPane("%7", "codex"))
	f.pair("--detach")
	if calls = f.calls(f.tmuxLog); len(calls) != 3 || !slices.Equal(calls[2][:9], []string{"split-window", "-h", "-b", "-t", "%7", "-c", claudeTree, "sh", "-c"}) {
		t.Fatalf("with Claude Code's pane gone tmux was asked: %q", calls)
	}
	// Both closed while something else keeps the session: side by side where
	// the keyboard is, Claude Code at the left.
	f.session(true, "%9\tzsh")
	f.pair("--detach")
	if calls = f.calls(f.tmuxLog); len(calls) != 4 ||
		!slices.Equal(calls[2][:9], []string{"split-window", "-h", "-b", "-t", "=demo-pair:", "-c", claudeTree, "sh", "-c"}) ||
		!slices.Equal(calls[3][:8], []string{"split-window", "-h", "-t", "=demo-pair:", "-c", codexTree, "sh", "-c"}) {
		t.Fatalf("with both panes gone tmux was asked: %q", calls)
	}

	// The session is gone and Codex's server recorded its conversation. Run
	// from inside a worktree: the pair still belongs to the main checkout.
	const thread = "0198aaaa-bbbb-7ccc-8ddd-eeeeffff0001"
	f.write(filepath.Join(pbxRingerDir(f.home, codexSession, serveCodex), "delivery", "codex.json"), `{"version":1,"agent":"codex","runtime":"codex","thread":"`+thread+`","known":{},"events":[]}`, 0o600)
	f.session(false)
	t.Chdir(claudeTree)
	t.Setenv("YIP_PAIR_CLAUDE_ARGS", "--model opus")
	t.Setenv("YIP_PAIR_CODEX_ARGS", "--yolo")
	f.pair("--detach")
	if got := f.git(f.repo, "worktree", "list"); strings.Count(got, "\n") != 2 {
		t.Fatalf("worktrees after coming back from inside one:\n%s", got)
	}
	calls = f.calls(f.tmuxLog)
	if len(calls) != 3 || calls[1][0] != "new-session" || calls[2][0] != "split-window" {
		t.Fatalf("coming back, tmux was asked: %q", calls)
	}
	if _, _, argv = f.runPane(calls[1]); !slices.Equal(argv[len(argv)-3:], []string{"--model", "opus", "--continue"}) {
		t.Fatalf("Claude Code came back with %q", argv)
	}
	if _, _, argv = f.runPane(calls[2]); !slices.Equal(argv[len(argv)-4:], []string{"resume", "--yolo", thread, p.rejoining(p.Seats[1])}) {
		t.Fatalf("Codex came back with %q", argv)
	}
	clean("after coming back")
}

// The Switchboard gets a pane under the two assistants wherever its renderer
// stands beside yip.
func TestPairOpensTheBoard(t *testing.T) {
	f := newPairFixture(t)
	t.Chdir(f.repo)
	claudeTree, codexTree := f.repo+"-pair-claude", f.repo+"-pair-codex"
	const told = "  Switchboard  under them, in its Pair room\n"
	height := []string{"display-message", "-p", "-t", "=demo-pair:", "#{window_height}"}
	// The board is the last thing tmux is asked for, after the height of the
	// window. Its pane is so many rows high, or as tmux halves the window.
	boardAt := func(calls [][]string, at int, rows ...string) {
		t.Helper()
		want := append(append([]string{"split-window", "-d", "-v", "-f"}, rows...), "-t", "=demo-pair:", "-c", f.repo, "sh", "-c")
		if len(calls) != at+1 || !slices.Equal(calls[at-1], height) || !slices.Equal(calls[at][:len(want)], want) {
			t.Fatalf("for the board tmux was asked: %q", calls)
		}
		yip := filepath.Join(f.root, "bin", "yip")
		if script := calls[at][len(want)]; !strings.HasPrefix(script, ": "+pairMarker("board")+"; ") ||
			!strings.HasSuffix(script, "; exec "+shellQuote(yip)+" switchboard --pbx 'demo-pair' --room pair") {
			t.Fatalf("the board's pane runs: %s", script)
		}
	}

	// A build without the renderer has no board pane and does not speak of one.
	f.session(false)
	if out := f.pair("--detach"); strings.Contains(out, "Switchboard") {
		t.Fatalf("without a renderer the summary speaks of the board:\n%s", out)
	}
	if calls := f.calls(f.tmuxLog); len(calls) != 3 {
		t.Fatalf("without a renderer tmux was asked: %q", calls)
	}

	// With it: the two assistants, then the board under both, and the
	// keyboard stays with the assistants. A session nobody is attached to
	// has 24 rows, of which the board gets two fifths.
	f.renderer()
	f.session(false)
	if out := f.pair("--detach"); !strings.Contains(out, told) {
		t.Fatalf("the summary does not say where the board is:\n%s", out)
	}
	calls := f.calls(f.tmuxLog)
	if len(calls) != 5 || !slices.Equal(calls[1][:6], []string{"new-session", "-d", "-s", "demo-pair", "-c", claudeTree}) || !slices.Equal(calls[2][:2], []string{"split-window", "-h"}) {
		t.Fatalf("tmux was asked: %q", calls)
	}
	boardAt(calls, 4, "-l", "9")

	// Run in a terminal, the session is made in its size, less the row of
	// tmux's status line. The board gets twenty rows of the forty-nine.
	pairTerminalSize = func() (int, int, bool) { return 200, 50, true }
	f.session(false)
	f.windowRows("49")
	f.pair("--detach")
	calls = f.calls(f.tmuxLog)
	if len(calls) != 5 || !slices.Equal(calls[1][:10], []string{"new-session", "-d", "-s", "demo-pair", "-x", "200", "-y", "49", "-c", claudeTree}) {
		t.Fatalf("in a terminal of 200 by 50 tmux was asked: %q", calls)
	}
	boardAt(calls, 4, "-l", "20")
	// Inside tmux the terminal is a pane, and its size is not the window's.
	t.Setenv("TMUX", "/tmp/tmux-0/default,1,0")
	f.session(false)
	f.pair("--detach")
	if calls = f.calls(f.tmuxLog); len(calls) != 5 || !slices.Equal(calls[1][:6], []string{"new-session", "-d", "-s", "demo-pair", "-c", claudeTree}) {
		t.Fatalf("inside tmux, tmux was asked: %q", calls)
	}
	t.Setenv("TMUX", "")
	pairTerminalSize = func() (int, int, bool) { return 0, 0, false }

	// --no-board leaves it out.
	f.session(false)
	if out := f.pair("--detach", "--no-board"); strings.Contains(out, "Switchboard") {
		t.Fatalf("--no-board:\n%s", out)
	}
	if calls = f.calls(f.tmuxLog); len(calls) != 3 {
		t.Fatalf("with --no-board tmux was asked: %q", calls)
	}

	// The session is up with its board: nothing is opened.
	f.session(true, pairPane("%1", "claude"), pairPane("%2", "codex"), pairPane("%3", "board"))
	if out := f.pair("--detach"); !strings.Contains(out, told) {
		t.Fatalf("the summary of a pair whose board is up:\n%s", out)
	}
	if calls = f.calls(f.tmuxLog); len(calls) != 2 {
		t.Fatalf("with every pane up tmux was asked: %q", calls)
	}
	// The board was closed: it comes back, and nothing else is started.
	f.session(true, pairPane("%1", "claude"), pairPane("%2", "codex"))
	f.windowRows("60")
	f.pair("--detach")
	boardAt(f.calls(f.tmuxLog), 3, "-l", "24")
	// It stays closed for --no-board.
	f.pair("--detach", "--no-board")
	if calls = f.calls(f.tmuxLog); len(calls) != 2 {
		t.Fatalf("with --no-board and the session up tmux was asked: %q", calls)
	}
	// Ten rows are the lowest window that is shared out.
	f.session(true, pairPane("%1", "claude"), pairPane("%2", "codex"))
	f.windowRows("10")
	f.pair("--detach")
	boardAt(f.calls(f.tmuxLog), 3, "-l", "4")
	// A window too low to share out, and a tmux that does not say how high
	// its window is: tmux halves the window.
	for _, rows := range []string{"9", "", "tall"} {
		f.session(true, pairPane("%1", "claude"), pairPane("%2", "codex"))
		f.windowRows(rows)
		f.pair("--detach")
		boardAt(f.calls(f.tmuxLog), 3)
	}

	// Both assistants ended and the board keeps the session. They go above
	// it, in the rows the board's share leaves: Claude Code across the
	// window, Codex beside it.
	f.session(true, pairPane("%3", "board"))
	f.windowRows("49")
	f.pair("--detach")
	if calls = f.calls(f.tmuxLog); len(calls) != 5 || !slices.Equal(calls[2], height) ||
		!slices.Equal(calls[3][:11], []string{"split-window", "-v", "-b", "-f", "-l", "28", "-t", "=demo-pair:", "-c", claudeTree, "sh"}) ||
		!slices.Equal(calls[4][:8], []string{"split-window", "-h", "-t", "=demo-pair:", "-c", codexTree, "sh", "-c"}) {
		t.Fatalf("with only the board left tmux was asked: %q", calls)
	}
	// One assistant ended beside the board: it comes back beside its partner.
	f.session(true, pairPane("%2", "codex"), pairPane("%3", "board"))
	f.pair("--detach")
	if calls = f.calls(f.tmuxLog); len(calls) != 3 || !slices.Equal(calls[2][:6], []string{"split-window", "-h", "-b", "-t", "%2", "-c"}) {
		t.Fatalf("with Claude Code's pane gone beside the board tmux was asked: %q", calls)
	}

	// No space for one more pane: the pair is up all the same, and the
	// summary says how to open the board.
	f.session(true, pairPane("%1", "claude"), pairPane("%2", "codex"))
	f.tmuxIs("full")
	out := f.pair("--detach")
	if strings.Contains(out, told) || !strings.Contains(out, "The Switchboard did not get a pane (tmux: no space for new pane). Open it with: yip switchboard --pbx demo-pair --room pair\n") ||
		!strings.Contains(out, "Come back with: yip pair\n") {
		t.Fatalf("the summary when tmux has no space for the board:\n%s", out)
	}
	f.calls(f.tmuxLog)
}

// The board's share of a window.
func TestPairBoardRows(t *testing.T) {
	for window, want := range map[int]int{0: 0, 10: 4, 24: 9, 30: 12, 40: 16, 47: 18, 48: 20, 49: 20, 50: 20, 52: 20, 53: 21, 60: 24, 100: 40} {
		if got := pairBoardRows(window); got != want {
			t.Errorf("in a window of %d rows the board gets %d, want %d", window, got, want)
		}
	}
}

// The board's pane runs the Switchboard on the pair's Line in its Pair room,
// with the PATH and the PBX home of the command that made it, and without the
// Extension of the shell that command ran in.
func TestPairBoardScript(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	yip := filepath.Join(dir, "my yip")
	if err := os.WriteFile(yip, []byte("#!/bin/sh\nprintf '%s\\n' \"$PATH\" \"${YIP_V2_HOME:-}\" \"${YIP_PBX_SESSION-unset}\" \"$@\" > "+shellQuote(log)+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", pairBoardScript(yip, "demo-pair", map[string]string{"PATH": "/usr/bin:/bin", "YIP_V2_HOME": "/srv/it's"}))
	// A tmux server keeps its own environment, here with an Extension's session.
	cmd.Env = []string{"PATH=/nonexistent", "YIP_PBX_SESSION=/srv/claude.session"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the board's pane: %v: %s", err, out)
	}
	got, err := os.ReadFile(log)
	if want := "/usr/bin:/bin\n/srv/it's\nunset\nswitchboard\n--pbx\ndemo-pair\n--room\npair\n"; err != nil || string(got) != want {
		t.Fatalf("the board was started with %q, %v, want %q", got, err, want)
	}
}

func TestPairRefusesBeforeCreatingAnything(t *testing.T) {
	f := newPairFixture(t)
	nothing := func(name string) {
		t.Helper()
		var lines bytes.Buffer
		if err := pbxCLI([]string{"line", "list"}, strings.NewReader(""), &lines, os.Stderr); err != nil || strings.Contains(lines.String(), name) {
			t.Fatalf("a Line was created for %s: %v %q", name, err, lines.String())
		}
		if got, _ := filepath.Glob(f.repo + "-" + name + "-*"); len(got) != 0 && !(len(got) == 1 && name == "taken") {
			t.Fatalf("folders were created for %s: %v", name, got)
		}
		if calls := f.calls(f.tmuxLog); len(calls) != 0 {
			t.Fatalf("tmux was asked for %s: %q", name, calls)
		}
	}
	refused := func(want string, args ...string) {
		t.Helper()
		var out bytes.Buffer
		if err := pairCLI(args, &out); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("yip pair %v: want %q, got %v", args, want, err)
		}
	}

	t.Chdir(f.root)
	refused("inside a Git repository", "--detach")

	t.Chdir(f.repo)
	refused("yip pair [NAME] [--detach]", "one", "two")
	refused("yip pair [NAME] [--detach]", "--unknown")
	refused("letters or digits", "!!!")

	// A folder in the way that is not this repository's worktree.
	f.write(filepath.Join(f.repo+"-taken-claude", "notes.txt"), "mine\n", 0o644)
	refused("is not a worktree of", "taken", "--detach")
	nothing("taken")

	// A missing program is found before anything is created.
	if err := os.Remove(filepath.Join(f.root, "bin", "codex")); err != nil {
		t.Fatal(err)
	}
	// Only the stand-ins and git are on the PATH now, so a codex installed
	// on this machine is not found either.
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(git, filepath.Join(f.root, "bin", "git")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Join(f.root, "bin"))
	refused("Not found: codex", "nocodex", "--detach")
	nothing("nocodex")

	var help bytes.Buffer
	if err := pairCLI([]string{"--help"}, &help); err != nil || help.String() != pairHelp {
		t.Fatalf("help: %v %q", err, help.String())
	}
}

// An Extension of that name set up for another folder is the user's. The
// pair does not take it over.
func TestPairLeavesAnotherSetupAlone(t *testing.T) {
	f := newPairFixture(t)
	t.Chdir(f.repo)
	elsewhere := filepath.Join(f.root, "elsewhere")
	f.write(filepath.Join(elsewhere, "keep"), "", 0o644)
	run := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := pbxCLI(args, strings.NewReader(""), &out, os.Stderr); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out.String()
	}
	run("line", "create", "demo-pair")
	setup := []string{"ext", "setup", "demo-pair", "claude", "--provider", "claude-channels", "--workspace", elsewhere, "--launch-only"}
	plan, _, _ := strings.Cut(strings.TrimPrefix(run(append(setup, "--preview")...), "Plan "), "\n")
	run(append(setup, "--expect", plan)...)

	f.session(false)
	var out bytes.Buffer
	err := pairCLI([]string{"--detach"}, &out)
	if err == nil || !strings.Contains(err.Error(), "yip pbx ext unbind demo-pair claude") || !strings.Contains(err.Error(), elsewhere) {
		t.Fatalf("an Extension set up elsewhere: %v", err)
	}
	if calls := f.calls(f.tmuxLog); len(calls) != 0 {
		t.Fatalf("tmux was asked: %q", calls)
	}
}
