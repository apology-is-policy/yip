package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const pairObserveHelp = `yip pair status [NAME] [--json]
yip pair list [--json]

Run them anywhere inside the repository of the pair.

  status  says for each assistant of a pair whether its pane is up, where
          its worktree stands, and what its own record of the conversation
          holds: the model, how full the context is, whether it is working,
          and the last things it was given, did and said.
  list    names the pairs of this repository.
  --json  prints the same as one JSON object, for a program or an agent.

The record is Claude Code's transcript and Codex's rollout, read on this
workstation. Only what a record holds is shown: Codex records the size of the
context window and the plan's limits, Claude Code does not.
`

// The names a pair cannot have: they are, or will be, commands of yip pair.
var pairCommands = []string{"status", "list", "say", "stop", "remove", "help"}

// pairWorktree is where a seat's worktree stands against the main checkout.
type pairWorktree struct {
	Path    string `json:"path"`
	Missing bool   `json:"missing,omitempty"`
	Branch  string `json:"branch,omitempty"`
	Ahead   int    `json:"ahead"`   // commits that the main checkout's HEAD does not have
	Changed int    `json:"changed"` // files with changes that are not committed
}

type pairSeatStatus struct {
	Extension string       `json:"extension"`
	Assistant string       `json:"assistant"`
	Running   bool         `json:"running"` // its tmux pane is there
	Pane      string       `json:"pane,omitempty"`
	Worktree  pairWorktree `json:"worktree"`
	pairReading
}

type pairStatus struct {
	Pair       string            `json:"pair"`
	Line       string            `json:"line"`
	Repository string            `json:"repository"`
	Session    bool              `json:"session"` // the tmux session is up
	Seats      []pairSeatStatus  `json:"seats"`
	TestedWith map[string]string `json:"readers_tested_with"`
}

func pairWorktreeStatus(root string, s pairSeat) pairWorktree {
	w := pairWorktree{Path: s.Tree}
	if st, err := os.Stat(s.Tree); err != nil || !st.IsDir() {
		w.Missing = true
		return w
	}
	w.Branch, _ = pairRun("git", "-C", s.Tree, "branch", "--show-current")
	if base, err := pairRun("git", "-C", root, "rev-parse", "--verify", "--quiet", "HEAD"); err == nil {
		if n, err := pairRun("git", "-C", s.Tree, "rev-list", "--count", base+"..HEAD"); err == nil {
			w.Ahead, _ = strconv.Atoi(n)
		}
	}
	if out, err := pairRun("git", "-C", s.Tree, "status", "--porcelain"); err == nil && out != "" {
		w.Changed = strings.Count(out, "\n") + 1
	}
	return w
}

// pairPanes finds the tmux pane of each seat by the mark its command carries.
// The answer is nil when the pair's session is not up.
func (p pairPlan) panes() map[string]string {
	out, err := pairRun("tmux", "list-panes", "-s", "-t", "="+p.Line, "-F", "#{pane_id}\t#{pane_start_command}")
	if err != nil {
		return nil
	}
	panes := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		id, command, _ := strings.Cut(line, "\t")
		for _, s := range p.Seats {
			if strings.Contains(command, pairMarker(s.Ext)) {
				panes[s.Ext] = id
			}
		}
	}
	return panes
}

func (p pairPlan) status() pairStatus {
	st := pairStatus{Pair: p.Name, Line: p.Line, Repository: p.Root,
		TestedWith: map[string]string{"Claude Code": pairTestedClaude, "Codex": pairTestedCodex}}
	panes := p.panes()
	st.Session = panes != nil
	for _, s := range p.Seats {
		seat := pairSeatStatus{Extension: s.Ext, Assistant: s.Label, Pane: panes[s.Ext], Running: panes[s.Ext] != "", Worktree: pairWorktreeStatus(p.Root, s)}
		switch {
		case seat.Worktree.Missing:
			seat.Problem = "Its worktree is not there."
		case s.Ext == "codex":
			if path := pairCodexRollout(s.Tree); path != "" {
				seat.pairReading = readCodexRollout(path)
			} else {
				seat.Problem = "Codex has kept no conversation for this worktree yet."
			}
		default:
			if path := pairClaudeTranscript(s.Tree); path != "" {
				seat.pairReading = readClaudeTranscript(path)
			} else {
				seat.Problem = "Claude Code has kept no conversation for this worktree yet."
			}
		}
		st.Seats = append(st.Seats, seat)
	}
	return st
}

// pairAge writes a length of time the short way: 40 s, 12 min, 3 h 5 min.
func pairAge(d time.Duration) string {
	switch d = d.Round(time.Second); {
	case d < time.Minute:
		return fmt.Sprintf("%d s", max(int(d/time.Second), 0))
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d/time.Minute))
	case d < 48*time.Hour:
		if m := int(d/time.Minute) % 60; m > 0 {
			return fmt.Sprintf("%d h %d min", int(d/time.Hour), m)
		}
		return fmt.Sprintf("%d h", int(d/time.Hour))
	default:
		return fmt.Sprintf("%d days", int(d/(24*time.Hour)))
	}
}

// pairWindowName names a window of a plan's allowance by its length.
func pairWindowName(minutes int64) string {
	switch {
	case minutes == 7*24*60:
		return "week"
	case minutes >= 24*60 && minutes%(24*60) == 0:
		return fmt.Sprintf("%d days", minutes/(24*60))
	case minutes >= 60 && minutes%60 == 0:
		return fmt.Sprintf("%d h", minutes/60)
	default:
		return fmt.Sprintf("%d min", minutes)
	}
}

// pairContext says how full the context is, with what the record holds.
func (r pairReading) context() string {
	switch {
	case r.Tokens <= 0:
		return ""
	case r.Window > 0:
		return fmt.Sprintf("%s of %s tokens (%d%%)", pairCount(r.Tokens), pairCount(r.Window), min(r.Tokens*100/r.Window, 100))
	default:
		return pairCount(r.Tokens) + " tokens"
	}
}

func (r pairReading) limits() string {
	parts := make([]string, len(r.Limits))
	for i, l := range r.Limits {
		parts[i] = fmt.Sprintf("%s %.0f%% used", pairWindowName(l.WindowMinutes), l.UsedPercent)
	}
	return strings.Join(parts, " · ")
}

// activity says what the assistant is doing and for how long.
func (s pairSeatStatus) activity(session bool, now time.Time) string {
	var parts []string
	if s.State != "" {
		state := s.State
		if !s.Since.IsZero() && now.After(s.Since) {
			state += " for " + pairAge(now.Sub(s.Since))
		}
		parts = append(parts, state)
	}
	if session && !s.Running {
		parts = append(parts, "its pane is closed")
	}
	return strings.Join(parts, " · ")
}

func (st pairStatus) write(out io.Writer, now time.Time) {
	session := "tmux session up"
	if !st.Session {
		session = "no tmux session. Start it with: yip pair"
		if st.Pair != "pair" {
			session += " " + st.Pair
		}
	}
	fmt.Fprintf(out, "Pair %s · PBX Line %s · %s\n", st.Pair, st.Line, session)
	for _, s := range st.Seats {
		head := s.Assistant
		if activity := s.activity(st.Session, now); activity != "" {
			head += " · " + activity
		}
		fmt.Fprintf(out, "\n%s\n", head)
		row := func(name, value string) {
			if value != "" {
				fmt.Fprintf(out, "  %-9s %s\n", name, value)
			}
		}
		model := s.Model
		if model != "" && s.Effort != "" {
			model += " · " + s.Effort
		}
		row("Model", model)
		row("Context", s.context())
		row("Limits", s.limits())
		tree := s.Worktree.Path
		if s.Worktree.Missing {
			tree += " · not there"
		} else {
			if s.Worktree.Branch != "" {
				tree += " · " + s.Worktree.Branch
			}
			tree += fmt.Sprintf(" · %d ahead · %d changed", s.Worktree.Ahead, s.Worktree.Changed)
		}
		row("Worktree", tree)
		if s.Problem != "" {
			fmt.Fprintf(out, "  %s\n", s.Problem)
		}
		for _, e := range s.Events {
			what := e.Kind
			if e.Kind == pairTool {
				what = e.Name
			}
			mark := " "
			if e.Failed {
				mark = "✗"
			}
			at := "     "
			if !e.At.IsZero() {
				at = e.At.Local().Format("15:04")
			}
			fmt.Fprintf(out, "  %s  %-16s %s %s\n", at, what, mark, e.Text)
		}
	}
}

// pairNames lists the pairs of a repository by its worktrees: a pair's are
// beside the main checkout, named after it, the pair and the assistant.
func pairNames(root string) ([]string, error) {
	out, err := pairRun("git", "-C", root, "worktree", "list", "--porcelain")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(out, "\n") {
		path, ok := strings.CutPrefix(line, "worktree ")
		if !ok {
			continue
		}
		if resolved, err := filepath.EvalSymlinks(path); err == nil {
			path = resolved
		}
		rest, ok := strings.CutPrefix(path, root+"-")
		if !ok {
			continue
		}
		for _, ext := range []string{"claude", "codex"} {
			if name, ok := strings.CutSuffix(rest, "-"+ext); ok && name != "" && pairWord(name) == name && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return names, nil
}

// pairObserveCLI is yip pair status and yip pair list. Neither starts or
// changes anything.
func pairObserveCLI(verb string, args []string, out io.Writer) error {
	asJSON := false
	var names []string
	for _, a := range args {
		switch {
		case a == "--help" || a == "-h":
			_, err := io.WriteString(out, pairObserveHelp)
			return err
		case a == "--json":
			asJSON = true
		case strings.HasPrefix(a, "-"):
			return errors.New(pairObserveHelp)
		default:
			names = append(names, a)
		}
	}
	if len(names) > 1 || verb == "list" && len(names) > 0 {
		return errors.New(pairObserveHelp)
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	root, err := pairMainWorktree(cwd)
	if err != nil {
		return fmt.Errorf("run yip pair %s inside a Git repository (%w)", verb, err)
	}
	emit := func(v any) error {
		data, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "%s\n", data)
		return err
	}
	if verb == "list" {
		found, err := pairNames(root)
		if err != nil {
			return err
		}
		type row struct {
			Pair    string `json:"pair"`
			Line    string `json:"line"`
			Session bool   `json:"session"`
		}
		rows := []row{}
		for _, name := range found {
			p, err := newPairPlan(root, name)
			if err != nil {
				continue
			}
			rows = append(rows, row{p.Name, p.Line, p.panes() != nil})
		}
		if asJSON {
			return emit(rows)
		}
		if len(rows) == 0 {
			_, err = fmt.Fprintln(out, "This repository has no pair yet. Start one with: yip pair")
			return err
		}
		for _, r := range rows {
			session := "tmux session up"
			if !r.Session {
				session = "no tmux session"
			}
			fmt.Fprintf(out, "%-16s PBX Line %-24s %s\n", r.Pair, r.Line, session)
		}
		return nil
	}
	name := "pair"
	if len(names) == 1 {
		name = names[0]
	}
	p, err := newPairPlan(root, name)
	if err != nil {
		return err
	}
	st := p.status()
	if missing := slices.IndexFunc(st.Seats, func(s pairSeatStatus) bool { return !s.Worktree.Missing }) < 0; missing && !st.Session {
		return fmt.Errorf("this repository has no pair named %s. yip pair list names the ones it has", p.Name)
	}
	if asJSON {
		return emit(st)
	}
	st.write(out, time.Now())
	return nil
}
