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
	"strings"
	"syscall"
	"time"

	"github.com/apology-is-policy/yip/internal/pbxipc"
)

const pairHelp = `yip pair [NAME] [--detach]
yip pair status [NAME] [--json]
yip pair list [--json]

Run it anywhere inside a Git repository. Claude Code and Codex get a worktree
and a branch each, a PBX Line of their own, and a tmux session where they sit
side by side, ready for the task. Run the same command again to come back: it
attaches to the tmux session, or reopens both assistants with their last
conversations when the session is gone.

  NAME      names the pair (default: pair). Each name is a separate pair with
            its own Line, worktrees and conversations.
  --detach  set everything up and start the assistants without attaching.

For a repository in ~/src/shop and the name login:

  PBX Line and tmux session   shop-login
  Claude Code                 ~/src/shop-login-claude   branch login/claude
  Codex                       ~/src/shop-login-codex    branch login/codex

Nothing is written into the repository. Each assistant receives its Yip
settings when it starts. Put flags you always pass to an assistant in
YIP_PAIR_CLAUDE_ARGS and YIP_PAIR_CODEX_ARGS. It needs git, tmux, claude and
codex on the PATH.

yip pair status says what each assistant of a pair is doing, from the record
it keeps of its own conversation. yip pair list names the pairs of this
repository. Neither starts anything: yip pair status --help.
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

// pairExtension makes sure the seat's Extension is set up for launch and
// returns its private session file. Setup is launcher-only: the PBX records
// the provider and the worktree, and nothing is written into the worktree.
func pairExtension(ctx context.Context, admin, line string, s pairSeat) (session string, existed bool, err error) {
	if rep, err := pbxRPC(ctx, "/v2/admin", admin, &pbxRequest{Op: "launch-info", Line: line, Ext: s.Ext}); err == nil {
		workspace := rep.Workspace
		if resolved, err := filepath.EvalSymlinks(workspace); err == nil {
			workspace = resolved
		}
		if rep.Provider != s.Provider || workspace != s.Tree {
			return "", true, fmt.Errorf("Extension %s on Line %s is set up as %s in %s, and this pair needs %s in %s. Run yip pbx ext unbind %s %s and try again", s.Ext, line, rep.Provider, rep.Workspace, s.Provider, s.Tree, line, s.Ext)
		}
		return rep.SessionFile, true, nil
	}
	// Not set up yet, or in a state the review explains.
	setup := pbxRequest{Op: "review-setup", Line: line, Ext: s.Ext, Provider: s.Provider, Workspace: s.Tree}
	rep, err := pbxRPC(ctx, "/v2/admin", admin, &setup)
	if err != nil {
		return "", false, fmt.Errorf("Extension %s on Line %s: %w", s.Ext, line, err)
	}
	plan, _, _ := strings.Cut(strings.TrimPrefix(rep.Message, "Plan "), "\n")
	if !strings.HasPrefix(rep.Message, "Plan ") || !pbxHex(plan, 32) {
		return "", false, errors.New("the PBX returned no setup plan. Update yip and restart the PBX")
	}
	setup.Op, setup.Expect = "apply-setup", plan
	if _, err = pbxRPC(ctx, "/v2/admin", admin, &setup); err != nil {
		return "", false, fmt.Errorf("Extension %s on Line %s: %w", s.Ext, line, err)
	}
	return rep.SessionFile, false, nil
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
	fmt.Fprintf(&b, ": %s; ", pairMarker(s.Ext))
	names := make([]string, 0, len(env))
	for name := range env {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		fmt.Fprintf(&b, "export %s=%s; ", name, shellQuote(env[name]))
	}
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

func pairCLI(args []string, out io.Writer) error {
	if verb := first(args); verb == "status" || verb == "list" {
		return pairObserveCLI(verb, args[1:], out)
	}
	detach := false
	var names []string
	for _, a := range args {
		switch {
		case a == "--help" || a == "-h" || a == "help":
			_, err := io.WriteString(out, pairHelp)
			return err
		case a == "--detach" || a == "-d":
			detach = true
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
	for i, s := range p.Seats {
		if !have[i] {
			if err = p.addWorktree(s); err != nil {
				return err
			}
		}
		session, existed, err := pairExtension(ctx, admin, p.Line, s)
		if err != nil {
			return err
		}
		thread := ""
		if s.Ext == "codex" && existed {
			thread = pairCodexThread(home, session)
		}
		extra := strings.Fields(os.Getenv("YIP_PAIR_" + strings.ToUpper(s.Ext) + "_ARGS"))
		resume, fresh := p.commands(yip, s, extra, existed, thread)
		scripts[i] = pairPaneScript(s, env, resume, fresh, pairResumeWindow)
	}

	// The tmux session carries the Line's name. "=" asks tmux for that exact
	// name, where a bare name also matches a longer one that starts with it.
	target := "=" + p.Line
	if _, err = pairRun("tmux", "has-session", "-t", target); err != nil {
		for i, s := range p.Seats {
			open := []string{"split-window", "-h", "-t", target + ":", "-c", s.Tree}
			if i == 0 {
				open = []string{"new-session", "-d", "-s", p.Line, "-c", s.Tree}
			}
			if _, err = pairRun("tmux", append(open, "sh", "-c", scripts[i])...); err != nil {
				return fmt.Errorf("tmux: %w", err)
			}
		}
	} else {
		// The session is up. Start again only an assistant whose pane is gone.
		panes, err := pairRun("tmux", "list-panes", "-s", "-t", target, "-F", "#{pane_start_command}")
		if err != nil {
			return fmt.Errorf("tmux: %w", err)
		}
		for i, s := range p.Seats {
			if strings.Contains(panes, pairMarker(s.Ext)) {
				continue
			}
			open := []string{"split-window", "-h", "-t", target + ":", "-c", s.Tree}
			if i == 0 {
				open = slices.Insert(open, 2, "-b") // Claude Code keeps the left side
			}
			if _, err = pairRun("tmux", append(open, "sh", "-c", scripts[i])...); err != nil {
				return fmt.Errorf("tmux: %w", err)
			}
		}
	}

	fmt.Fprintf(out, "Pair %s · PBX Line and tmux session %s\n", p.Name, p.Line)
	for _, s := range p.Seats {
		fmt.Fprintf(out, "  %-12s %s   branch %s\n", s.Label, s.Tree, s.Branch)
	}
	again := "yip pair"
	if p.Name != "pair" {
		again += " " + p.Name
	}
	fmt.Fprintf(out, "Come back with: %s\n", again)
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
