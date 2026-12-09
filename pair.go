package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/apology-is-policy/yip/internal/pbxipc"
)

const pairHelp = `yip pair [NAME] [--detach] [--no-board] [--rewake | --channels]
yip pair status [NAME] [--json]
yip pair list [--json]

Run it anywhere inside a Git repository. Claude Code and Codex get a worktree
and a branch each, a PBX Line of their own, and a tmux session where they sit
side by side, ready for the task. Under them the Switchboard shows what each
is doing, in its Pair room. Run the same command again to come back: it
attaches to the tmux session, or reopens both assistants with their last
conversations when the session is gone.

  NAME        names the pair (default: pair). Each name is a separate pair
              with its own Line, worktrees and conversations.
  --detach    set everything up and start the assistants without attaching.
  --no-board  leave the Switchboard out of the tmux session.
  --rewake    wake an idle Claude Code through a hook of its own. Use it
              where Claude Code channels are not allowed.
  --channels  wake it through Yip's development channel. A new pair does
              that unless it is told otherwise.

For a repository in ~/src/shop and the name login:

  PBX Line and tmux session   shop-login
  Claude Code                 ~/src/shop-login-claude   branch login/claude
  Codex                       ~/src/shop-login-codex    branch login/codex

Nothing is written into the repository. Each assistant receives its Yip
settings when it starts. Put flags you always pass to an assistant in
YIP_PAIR_CLAUDE_ARGS and YIP_PAIR_CODEX_ARGS. It needs git, tmux, claude and
codex on the PATH.

A pair keeps the way its Claude Code is woken until --rewake or --channels
names the other one. YIP_PAIR_CLAUDE=rewake, or channels, says the same for
every pair this workstation starts. A Claude Code that is running takes the
change when it is started again.

yip pair status says what each assistant of a pair is doing, from the record
it keeps of its own conversation. yip pair list names the pairs of this
repository and the command that brings each one back. Neither starts
anything: yip pair status --help.
`

// A resume that fails within this many seconds found no conversation to pick
// up, so a new one is started. A later failure is the assistant ending.
const pairResumeWindow = 20

type pairSeat struct {
	Ext      string // the Extension, which is also the program's name
	Label    string
	Provider string
	Tree     string
	Branch   string
}

type pairPlan struct {
	Name, Root, Line string
	Seats            []pairSeat
}

var (
	pairWordRE   = regexp.MustCompile(`[^a-z0-9]+`)
	pairThreadRE = regexp.MustCompile(`^[0-9A-Za-z-]{8,64}$`)
	// Tests replace this: their own executable is the test binary.
	pairExecutable = os.Executable
	// The size of the terminal yip pair was run in, where it was run in one.
	// Tests replace this too.
	pairTerminalSize = func() (columns, rows int, ok bool) {
		cmd := exec.Command("stty", "size")
		cmd.Stdin = os.Stdin
		out, err := cmd.Output()
		if err != nil {
			return 0, 0, false
		}
		if _, err := fmt.Sscanf(string(out), "%d %d", &rows, &columns); err != nil || rows < 10 || columns < 40 {
			return 0, 0, false
		}
		return columns, rows, true
	}
)

// pairWord reduces a name to what a Line, a tmux session and a branch all
// accept.
func pairWord(s string) string {
	return strings.Trim(pairWordRE.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

func newPairPlan(root, name string) (pairPlan, error) {
	p := pairPlan{Name: pairWord(name), Root: root}
	if p.Name == "" {
		return p, errors.New("choose a pair name with letters or digits")
	}
	if slices.Contains(pairCommands, p.Name) {
		return p, fmt.Errorf("%s is kept for a command of yip pair. Choose another pair name", p.Name)
	}
	repo := pairWord(filepath.Base(root))
	if repo == "" {
		return p, fmt.Errorf("the folder name of %s has no letters or digits to name a Line with", root)
	}
	p.Line = repo + "-" + p.Name
	if !validComponent(p.Line) {
		return p, fmt.Errorf("the Line name %s is too long. Choose a shorter pair name", p.Line)
	}
	base := filepath.Join(filepath.Dir(root), filepath.Base(root)+"-"+p.Name)
	p.Seats = []pairSeat{
		{Ext: "claude", Label: "Claude Code", Provider: "claude-channels", Tree: base + "-claude", Branch: p.Name + "/claude"},
		{Ext: "codex", Label: "Codex", Provider: "codex", Tree: base + "-codex", Branch: p.Name + "/codex"},
	}
	return p, nil
}

// again is the command that attaches to the pair, or starts it again.
func (p pairPlan) again() string {
	if p.Name == "pair" {
		return "yip pair"
	}
	return "yip pair " + p.Name
}

func pairRun(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		// The program's own words say more than its exit status.
		var exit *exec.ExitError
		if errors.As(err, &exit) && len(bytes.TrimSpace(exit.Stderr)) > 0 {
			return "", errors.New(string(bytes.TrimSpace(exit.Stderr)))
		}
		return "", err
	}
	return strings.TrimRight(string(out), "\n"), nil
}

// pairMainWorktree is the repository's main checkout, whichever of its
// worktrees dir is in. Git lists it first.
func pairMainWorktree(dir string) (string, error) {
	out, err := pairRun("git", "-C", dir, "worktree", "list", "--porcelain")
	if err != nil {
		return "", err
	}
	entry, _, _ := strings.Cut(out, "\n\n")
	root := ""
	for _, line := range strings.Split(entry, "\n") {
		if line == "bare" {
			return "", errors.New("this repository is bare. yip pair needs one with a working tree")
		}
		if path, ok := strings.CutPrefix(line, "worktree "); ok {
			root = path
		}
	}
	if root == "" {
		return "", errors.New("git did not name the repository's main worktree")
	}
	return filepath.EvalSymlinks(root)
}

// worktreeState reports whether the seat's worktree is already there. A
// folder of that name that belongs to something else is an error: nothing of
// the user's is reused or replaced.
func (p pairPlan) worktreeState(s pairSeat) (bool, error) {
	st, err := os.Lstat(s.Tree)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !st.IsDir() {
		return false, fmt.Errorf("%s exists and is not a folder", s.Tree)
	}
	if root, err := pairMainWorktree(s.Tree); err != nil || root != p.Root {
		return false, fmt.Errorf("%s exists and is not a worktree of %s. Choose another pair name or move that folder", s.Tree, p.Root)
	}
	return true, nil
}

func (p pairPlan) addWorktree(s pairSeat) error {
	args := []string{"-C", p.Root, "worktree", "add", "-b", s.Branch, s.Tree}
	if _, err := pairRun("git", "-C", p.Root, "show-ref", "--verify", "--quiet", "refs/heads/"+s.Branch); err == nil {
		// The branch is left from an earlier worktree of this pair.
		args = []string{"-C", p.Root, "worktree", "add", s.Tree, s.Branch}
	}
	if _, err := pairRun("git", args...); err != nil {
		return fmt.Errorf("git worktree add for %s: %w", s.Label, err)
	}
	return nil
}

// The ways yip pair has of waking an idle Claude Code, by the word the
// command line and YIP_PAIR_CLAUDE use for each.
var pairWakes = map[string]string{"channels": "claude-channels", "rewake": "claude-rewake"}

// pairWake is the provider that the command line, or else the environment,
// names for Claude Code. It is empty where neither names one.
func pairWake(flag string) (string, error) {
	if flag != "" {
		return pairWakes[flag], nil
	}
	word := strings.ToLower(strings.TrimSpace(os.Getenv("YIP_PAIR_CLAUDE")))
	if word == "" {
		return "", nil
	}
	if provider, ok := pairWakes[word]; ok {
		return provider, nil
	}
	return "", fmt.Errorf("YIP_PAIR_CLAUDE is %q. It takes rewake or channels", os.Getenv("YIP_PAIR_CLAUDE"))
}

// pairProgram is the assistant a provider starts: Claude Code has several
// providers, one for each way of reaching it while it is idle.
func pairProgram(provider string) string {
	program, _, _ := strings.Cut(provider, "-")
	return program
}

// pairWoken says how an idle Claude Code is reached under a provider.
func pairWoken(provider string) string {
	switch provider {
	case "claude-channels":
		return "through Yip's development channel"
	case "claude-rewake":
		return "by its rewake hook"
	}
	return "only by its next turn"
}

// pairSetup is how a seat's Extension stands after pairExtension.
type pairSetup struct {
	Session  string // its private session file
	Provider string // the provider it is set up with now
	Was      string // the provider it had before, empty for a new Extension
}

// pairExtension makes sure the seat's Extension is set up for launch. Setup
// is launcher-only: the PBX records the provider and the worktree, and
// nothing is written into the worktree. An Extension that is there keeps the
// provider it has, as long as that starts the seat's assistant, unless want
// names another one for it.
func pairExtension(ctx context.Context, admin, line string, s pairSeat, want string) (pairSetup, error) {
	set := pairSetup{Provider: s.Provider}
	if want != "" {
		set.Provider = want
	}
	if rep, err := pbxRPC(ctx, "/v2/admin", admin, &pbxRequest{Op: "launch-info", Line: line, Ext: s.Ext}); err == nil {
		workspace := rep.Workspace
		if resolved, err := filepath.EvalSymlinks(workspace); err == nil {
			workspace = resolved
		}
		if pairProgram(rep.Provider) != pairProgram(s.Provider) || workspace != s.Tree {
			return set, fmt.Errorf("Extension %s on Line %s is set up as %s in %s, and this pair needs %s in %s. Run yip pbx ext unbind %s %s and try again", s.Ext, line, rep.Provider, rep.Workspace, set.Provider, s.Tree, line, s.Ext)
		}
		set.Session, set.Was = rep.SessionFile, rep.Provider
		if want == "" || want == rep.Provider {
			set.Provider = rep.Provider
			return set, nil
		}
		// The Extension and its session stay. Only its provider changes.
	}
	// Not set up yet, due for another provider, or in a state the review
	// explains.
	setup := pbxRequest{Op: "review-setup", Line: line, Ext: s.Ext, Provider: set.Provider, Workspace: s.Tree}
	rep, err := pbxRPC(ctx, "/v2/admin", admin, &setup)
	if err != nil {
		return set, fmt.Errorf("Extension %s on Line %s: %w", s.Ext, line, err)
	}
	plan, _, _ := strings.Cut(strings.TrimPrefix(rep.Message, "Plan "), "\n")
	if !strings.HasPrefix(rep.Message, "Plan ") || !pbxHex(plan, 32) {
		return set, errors.New("the PBX returned no setup plan. Update yip and restart the PBX")
	}
	setup.Op, setup.Expect = "apply-setup", plan
	if _, err = pbxRPC(ctx, "/v2/admin", admin, &setup); err != nil {
		return set, fmt.Errorf("Extension %s on Line %s: %w", s.Ext, line, err)
	}
	set.Session = rep.SessionFile
	return set, nil
}

// pairCodexThread is the Codex conversation that last used the Extension.
// Its Yip server records the conversation at the first Yip tool call.
func pairCodexThread(home, sessionFile string) string {
	s, err := readPBXSession(sessionFile)
	if err != nil {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(pbxRingerDir(home, s, serveCodex), "delivery", s.Ext+".json"))
	var ep struct {
		Thread string `json:"thread"`
	}
	if err != nil || json.Unmarshal(data, &ep) != nil || !pairThreadRE.MatchString(ep.Thread) {
		return ""
	}
	return ep.Thread
}

func (p pairPlan) peer(s pairSeat) pairSeat {
	for _, other := range p.Seats {
		if other.Ext != s.Ext {
			return other
		}
	}
	return s
}

// A new conversation opens with this, so both assistants are on the Line
// before the user types anything. Codex is reachable only after its first Yip
// tool call.
func (p pairPlan) opening(s pairSeat) string {
	peer := p.peer(s)
	return fmt.Sprintf("You are Extension `%s` on the Yip PBX Line `%s`, pair-programming with %s, Extension `%s`. This folder is your own worktree of the repository at %s, on branch `%s`. %s works in %s on branch `%s`. Call the Yip `ring` tool now so that your partner can reach you. Then say in one line that you are ready, and wait for the task.",
		s.Ext, p.Line, peer.Label, peer.Ext, p.Root, s.Branch, peer.Label, peer.Tree, peer.Branch)
}

func (p pairPlan) rejoining(s pairSeat) string {
	peer := p.peer(s)
	return fmt.Sprintf("yip pair restarted this session. Call the Yip `ring` tool now so that your partner, Extension `%s`, can reach you again. Then say in one line that you are back, and wait for instructions.", peer.Ext)
}

// commands gives the command that picks up the seat's last conversation, when
// there is one to try, and the command that starts a new one.
func (p pairPlan) commands(yip string, s pairSeat, extra []string, existed bool, thread string) (resume, fresh []string) {
	launch := []string{yip, "pbx", "ext", "launch", p.Line, s.Ext, "--"}
	with := func(args ...string) []string { return append(slices.Clone(launch), args...) }
	if s.Ext == "codex" {
		fresh = with(append(slices.Clone(extra), p.opening(s))...)
		if thread != "" {
			resume = with(append(append([]string{"resume"}, extra...), thread, p.rejoining(s))...)
		}
		return resume, fresh
	}
	// Claude Code's tool and server lists take any number of values. The
	// second "--" ends them, so the prompt is read as the prompt.
	fresh = with(append(slices.Clone(extra), "--", p.opening(s))...)
	if existed {
		resume = with(append(slices.Clone(extra), "--continue")...)
	}
	return resume, fresh
}

func pairMarker(ext string) string { return "yip-pair:" + ext }

// pairExports sets a pane's environment, in sh. A tmux server keeps the
// environment it was started with, which may be another one.
func pairExports(env map[string]string) string {
	names := make([]string, 0, len(env))
	for name := range env {
		names = append(names, name)
	}
	slices.Sort(names)
	var b strings.Builder
	for _, name := range names {
		fmt.Fprintf(&b, "export %s=%s; ", name, shellQuote(env[name]))
	}
	return b.String()
}

// pairPaneScript is what a tmux pane runs, as one line of sh. A pane closes
// when its assistant ends normally. After a failure it stays until Enter, so
// the reason can be read.
func pairPaneScript(s pairSeat, env map[string]string, resume, fresh []string, window int) string {
	words := func(argv []string) string {
		quoted := make([]string, len(argv))
		for i, a := range argv {
			quoted[i] = shellQuote(a)
		}
		return strings.Join(quoted, " ")
	}
	var b strings.Builder
	fmt.Fprintf(&b, ": %s; %s", pairMarker(s.Ext), pairExports(env))
	if resume != nil {
		fmt.Fprintf(&b, "t=$(date +%%s); %s; c=$?; ", words(resume))
		fmt.Fprintf(&b, "if [ $c -ne 0 ] && [ $(( $(date +%%s) - t )) -lt %d ]; then echo; echo %s; %s; c=$?; fi; ",
			window, shellQuote(s.Label+" did not pick up its last conversation. Starting a new one."), words(fresh))
	} else {
		fmt.Fprintf(&b, "%s; c=$?; ", words(fresh))
	}
	fmt.Fprintf(&b, `if [ $c -ne 0 ]; then echo; echo %s" $c. Press Enter to close this pane."; read -r _; fi`, shellQuote(s.Label+" ended with status"))
	return b.String()
}

// pairBoardScript is what the pane of the Switchboard runs: the board on the
// pair's Line, opened in its Pair room. The board is the operator's own, so
// it does not take the Extension of the shell that yip pair was run in.
func pairBoardScript(yip, line string, env map[string]string) string {
	return fmt.Sprintf(": %s; unset YIP_PBX_SESSION; %sexec %s switchboard --pbx %s --room pair",
		pairMarker("board"), pairExports(env), shellQuote(yip), shellQuote(line))
}

// pairBoardRows is the height of the board's pane in a window of so many
// rows: two fifths of it. A window of forty-eight rows or more gives the
// board twenty at least, the height from which it has its line of
// explanations under the room.
func pairBoardRows(window int) int {
	rows := window * 2 / 5
	if window >= 48 && rows < 20 {
		rows = 20
	}
	return rows
}

// pairWindowRows asks tmux for the height of the pair's window. Zero where
// tmux does not say.
func pairWindowRows(window string) int {
	out, _ := pairRun("tmux", "display-message", "-p", "-t", window, "#{window_height}")
	rows, _ := strconv.Atoi(strings.TrimSpace(out))
	return rows
}

// pairSplit asks tmux for one more pane across the pair's window: the board
// at its foot, or the assistants above a board that was left alone. A
// height is written in rows, which every tmux takes; a share of the window
// is not, before tmux 3.1. A window too low to share out, or one whose
// height tmux does not say, is halved by tmux.
func pairSplit(window string, above bool, rest ...string) error {
	args := []string{"split-window", "-d", "-v", "-f"}
	rows := pairWindowRows(window)
	height := pairBoardRows(rows)
	if above {
		// What is left over the board and the line between them.
		args, height = []string{"split-window", "-v", "-b", "-f"}, rows-pairBoardRows(rows)-1
	}
	if rows >= 10 {
		args = append(args, "-l", strconv.Itoa(height))
	}
	_, err := pairRun("tmux", append(append(args, "-t", window), rest...)...)
	return err
}

func pairCLI(args []string, out io.Writer) error {
	if verb := first(args); verb == "status" || verb == "list" {
		return pairObserveCLI(verb, args[1:], out)
	}
	// The list is also asked for as a flag.
	if i := slices.Index(args, "--list"); i >= 0 {
		return pairObserveCLI("list", slices.Delete(slices.Clone(args), i, i+1), out)
	}
	detach, withBoard, wake := false, true, ""
	var names []string
	for _, a := range args {
		switch {
		case a == "--help" || a == "-h" || a == "help":
			_, err := io.WriteString(out, pairHelp)
			return err
		case a == "--detach" || a == "-d":
			detach = true
		case a == "--no-board":
			withBoard = false
		case a == "--rewake" || a == "--channels":
			if wake != "" && wake != a[2:] {
				return errors.New(pairHelp)
			}
			wake = a[2:]
		case strings.HasPrefix(a, "-"):
			return errors.New(pairHelp)
		default:
			names = append(names, a)
		}
	}
	if len(names) > 1 {
		return errors.New(pairHelp)
	}
	name := "pair"
	if len(names) == 1 {
		name = names[0]
	}
	want, err := pairWake(wake)
	if err != nil {
		return err
	}

	// Find out what is missing before anything is created.
	var missing []string
	for _, tool := range []string{"git", "tmux", "claude", "codex"} {
		if _, err := exec.LookPath(tool); err != nil {
			missing = append(missing, tool)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("yip pair needs git, tmux, claude and codex on the PATH. Not found: %s", strings.Join(missing, ", "))
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	root, err := pairMainWorktree(cwd)
	if err != nil {
		return fmt.Errorf("run yip pair inside a Git repository (%w)", err)
	}
	p, err := newPairPlan(root, name)
	if err != nil {
		return err
	}
	have := make([]bool, len(p.Seats))
	for i, s := range p.Seats {
		if have[i], err = p.worktreeState(s); err != nil {
			return err
		}
	}
	yip, err := pairExecutable()
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 110*time.Second)
	defer cancel()
	home, err := pbxipc.Home()
	if err != nil {
		return err
	}
	if _, err = pbxStart(ctx, home, "extension-setup"); err != nil {
		return err
	}
	admin, err := pbxAdminKey(home, false)
	if err != nil {
		return err
	}
	// Creating a Line that exists returns it unchanged.
	if _, err = pbxRPC(ctx, "/v2/admin", admin, &pbxRequest{Op: "create", Line: p.Line}); err != nil {
		return fmt.Errorf("PBX Line %s: %w", p.Line, err)
	}

	env := map[string]string{"PATH": os.Getenv("PATH")}
	if v := os.Getenv("YIP_V2_HOME"); v != "" {
		env["YIP_V2_HOME"] = v
	}
	scripts := make([]string, len(p.Seats))
	var claude pairSetup
	for i, s := range p.Seats {
		if !have[i] {
			if err = p.addWorktree(s); err != nil {
				return err
			}
		}
		choice := ""
		if s.Ext == "claude" {
			choice = want
		}
		set, err := pairExtension(ctx, admin, p.Line, s, choice)
		if err != nil {
			return err
		}
		if s.Ext == "claude" {
			claude = set
		}
		existed := set.Was != ""
		thread := ""
		if s.Ext == "codex" && existed {
			thread = pairCodexThread(home, set.Session)
		}
		extra := strings.Fields(os.Getenv("YIP_PAIR_" + strings.ToUpper(s.Ext) + "_ARGS"))
		resume, fresh := p.commands(yip, s, extra, existed, thread)
		scripts[i] = pairPaneScript(s, env, resume, fresh, pairResumeWindow)
	}
	// The board is the renderer that stands beside yip. A build without one
	// has no pane for it.
	board := ""
	if withBoard {
		if real, err := filepath.EvalSymlinks(yip); err == nil {
			if st, err := os.Stat(filepath.Join(filepath.Dir(real), switchboardRenderer)); err == nil && !st.IsDir() {
				board = pairBoardScript(yip, p.Line, env)
			}
		}
	}

	// The tmux session carries the Line's name. "=" asks tmux for that exact
	// name, where a bare name also matches a longer one that starts with it.
	target := "=" + p.Line
	window := target + ":" // the session's window, and in it the pane that has the keyboard
	panes := map[string]string{}
	claudeRuns := false // Claude Code's pane was there before this run
	if _, err = pairRun("tmux", "has-session", "-t", target); err != nil {
		open := []string{"new-session", "-d", "-s", p.Line}
		// A session made in a terminal gets that terminal's size, less the
		// row of tmux's status line. So the panes are shared out once, and
		// stay as they are when the terminal attaches. Inside tmux the
		// terminal is a pane, which says nothing of the window to come.
		if columns, rows, ok := pairTerminalSize(); ok && os.Getenv("TMUX") == "" {
			open = append(open, "-x", strconv.Itoa(columns), "-y", strconv.Itoa(rows-1))
		}
		if _, err = pairRun("tmux", append(open, "-c", p.Seats[0].Tree, "sh", "-c", scripts[0])...); err != nil {
			return fmt.Errorf("tmux: %w", err)
		}
		if _, err = pairRun("tmux", "split-window", "-h", "-t", window, "-c", p.Seats[1].Tree, "sh", "-c", scripts[1]); err != nil {
			return fmt.Errorf("tmux: %w", err)
		}
	} else {
		// The session is up. Start again only what is gone from it.
		if panes, err = p.tmuxPanes(); err != nil {
			return fmt.Errorf("tmux: %w", err)
		}
		claudeRuns = panes["claude"] != ""
		made := false
		for i, s := range p.Seats {
			if panes[s.Ext] != "" {
				continue
			}
			at, where := window, []string{"-c", s.Tree, "sh", "-c", scripts[i]}
			if partner := panes[p.peer(s).Ext]; partner != "" {
				at = partner // beside its partner, wherever the keyboard is
			} else if !made && panes["board"] != "" {
				// Only the board is left of the pair. The assistants go above
				// it, across the window.
				if err = pairSplit(window, true, where...); err != nil {
					return fmt.Errorf("tmux: %w", err)
				}
				made = true
				continue
			}
			open := []string{"split-window", "-h"}
			if i == 0 {
				open = append(open, "-b") // Claude Code keeps the left side
			}
			if _, err = pairRun("tmux", append(append(open, "-t", at), where...)...); err != nil {
				return fmt.Errorf("tmux: %w", err)
			}
			made = true
		}
	}
	// The board goes under the assistants, across the whole window, and the
	// keyboard stays where it is. The pair works without the board, so one
	// that does not open is said and nothing more.
	boardNote := ""
	if board != "" && panes["board"] == "" {
		if err := pairSplit(window, false, "-c", p.Root, "sh", "-c", board); err != nil {
			boardNote = fmt.Sprintf("The Switchboard did not get a pane (tmux: %v). Open it with: yip switchboard --pbx %s --room pair\n", err, p.Line)
		}
	}

	fmt.Fprintf(out, "Pair %s · PBX Line and tmux session %s\n", p.Name, p.Line)
	for _, s := range p.Seats {
		fmt.Fprintf(out, "  %-12s %s   branch %s\n", s.Label, s.Tree, s.Branch)
	}
	if board != "" && boardNote == "" {
		fmt.Fprintf(out, "  %-12s under them, in its Pair room\n", "Switchboard")
	}
	io.WriteString(out, boardNote)
	// How Claude Code is woken is said where it is not the usual way, and
	// where this run changed it.
	label := p.Seats[0].Label
	switch changed := claude.Was != "" && claude.Was != claude.Provider; {
	case changed && claudeRuns:
		fmt.Fprintf(out, "%s is set up to be woken %s from its next start. The one that is running was started the other way and is not woken until then: end it in its pane and run this command again.\n", label, pairWoken(claude.Provider))
	case changed:
		fmt.Fprintf(out, "%s is now woken %s.\n", label, pairWoken(claude.Provider))
	case claude.Provider != p.Seats[0].Provider:
		fmt.Fprintf(out, "%s is woken %s.\n", label, pairWoken(claude.Provider))
	}
	fmt.Fprintf(out, "Come back with: %s\n", p.again())
	if detach {
		fmt.Fprintf(out, "Attach with: tmux attach -t %s\n", shellQuote(target))
		return nil
	}
	tmux, err := exec.LookPath("tmux")
	if err != nil {
		return err
	}
	verb := "attach-session"
	if os.Getenv("TMUX") != "" {
		verb = "switch-client"
	}
	return syscall.Exec(tmux, []string{"tmux", verb, "-t", target}, os.Environ())
}
