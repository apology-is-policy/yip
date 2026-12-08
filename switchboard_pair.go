package main

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The Pair room of the Switchboard shows the two assistants of a pair as
// yip pair status reads them: from the tmux session, the two worktrees and the
// record each assistant keeps of its own conversation. What a record holds is
// shown on the board's own screen and goes nowhere else.
//
// The board asks once a second. So the room is read only while it is on
// screen, what changes rarely is kept between two askings, a record is read
// again only after it was written to, and nothing that proved slow is done
// again before ten times as long has passed.

type boardPairLimit struct {
	Name   string // the window of the plan's allowance: "5 h", "week"
	Used   int    // percent
	Resets int64  `json:",omitempty"`
}

type boardPairEvent struct {
	At     int64  `json:",omitempty"`
	Kind   string // prompt, tool, says, compacted
	Name   string `json:",omitempty"` // the tool
	Text   string `json:",omitempty"`
	Failed bool   `json:",omitempty"`
}

// An assistant of the pair. A field its record does not hold stays empty.
type boardPairSeat struct {
	Extension, Assistant string
	Running              bool   `json:",omitempty"` // its tmux pane is there
	Pane                 string `json:",omitempty"`
	Model                string `json:",omitempty"` // with the effort it runs at
	// How full its context is, as numbers and as yip pair status writes them.
	// Only Codex records the size of the window.
	Tokens, Window         int64            `json:",omitempty"`
	TokensText, WindowText string           `json:",omitempty"`
	Limits                 []boardPairLimit `json:",omitempty"`
	Tree                   string           // its worktree; the home folder is ~
	Branch                 string           `json:",omitempty"`
	Missing                bool             `json:",omitempty"`
	Ahead, Changed         int              `json:",omitempty"`
	State                  string           `json:",omitempty"` // working, idle
	Since, Last            int64            `json:",omitempty"`
	Problem                string           `json:",omitempty"`
	Events                 []boardPairEvent `json:",omitempty"`
}

type boardPair struct {
	Name       string
	Repository string `json:",omitempty"`
	Session    bool   `json:",omitempty"` // its tmux session is up
	// The assistants were read for this snapshot. Without it the snapshot
	// only says that the Line is a pair's.
	Read  bool            `json:",omitempty"`
	Seats []boardPairSeat `json:",omitempty"`
}

func pairUnix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func boardPairOf(st pairStatus) *boardPair {
	out := &boardPair{Name: st.Pair, Repository: homeShort(st.Repository), Session: st.Session, Read: true}
	for _, s := range st.Seats {
		seat := boardPairSeat{Extension: s.Extension, Assistant: s.Assistant, Running: s.Running, Pane: s.Pane,
			Model: s.model(), Tokens: s.Tokens, Window: s.Window,
			Tree: homeShort(s.Worktree.Path), Branch: s.Worktree.Branch, Missing: s.Worktree.Missing,
			Ahead: s.Worktree.Ahead, Changed: s.Worktree.Changed,
			State: s.State, Since: pairUnix(s.Since), Last: pairUnix(s.Last), Problem: s.Problem}
		if s.Tokens > 0 {
			seat.TokensText = pairCount(s.Tokens)
		}
		if s.Window > 0 {
			seat.WindowText = pairCount(s.Window)
		}
		for _, l := range s.Limits {
			// Rounded as yip pair status prints it.
			seat.Limits = append(seat.Limits, boardPairLimit{pairWindowName(l.WindowMinutes), int(math.RoundToEven(l.UsedPercent)), pairUnix(l.ResetsAt)})
		}
		for _, e := range s.Events {
			seat.Events = append(seat.Events, boardPairEvent{pairUnix(e.At), e.Kind, e.Name, e.Text, e.Failed})
		}
		out.Seats = append(out.Seats, seat)
	}
	return out
}

// pairOfLine is the pair a PBX Line was made for, or nil. yip pair names the
// Line after the repository and the pair, and sets up the Extensions claude
// and codex in two worktrees beside the main checkout. A Line that only
// looks like that is no pair's.
func pairOfLine(line string, members []pbxBoardMember) *pairPlan {
	trees := map[string]string{}
	for _, m := range members {
		if m.Workspace == "" {
			continue
		}
		trees[m.Name] = m.Workspace
		if resolved, err := filepath.EvalSymlinks(m.Workspace); err == nil {
			trees[m.Name] = resolved
		}
	}
	if trees["claude"] == "" || trees["codex"] == "" {
		return nil
	}
	for _, ext := range []string{"claude", "codex"} {
		root, err := pairMainWorktree(trees[ext])
		if err != nil {
			continue // this worktree is gone; the other one may still say
		}
		name, ok := strings.CutPrefix(trees[ext], root+"-")
		if ok {
			name, ok = strings.CutSuffix(name, "-"+ext)
		}
		if !ok {
			return nil
		}
		p, err := newPairPlan(root, name)
		if err != nil || p.Line != line {
			return nil
		}
		for _, s := range p.Seats {
			if trees[s.Ext] != s.Tree {
				return nil
			}
		}
		return &p
	}
	return nil
}

// How long one look serves the board.
const (
	pairPlanEvery    = 10 * time.Second
	pairPanesEvery   = 2 * time.Second
	pairTreesEvery   = 5 * time.Second
	pairRecordEvery  = 2 * time.Second  // Claude Code keeps one folder for a worktree
	pairRolloutEvery = 10 * time.Second // Codex's is found among all it has kept
)

// pairPace says when something may be done again: after its time, and not
// before ten times as long as it took.
type pairPace struct{ next time.Time }

func (p pairPace) due(now time.Time) bool { return !now.Before(p.next) }

func (p *pairPace) done(now time.Time, every, took time.Duration) {
	if slow := 10 * took; slow > every {
		every = slow
	}
	p.next = now.Add(every)
}

type pairRecord struct {
	path    string
	sought  pairPace
	size    int64
	changed time.Time
	read    pairPace
	reading pairReading
}

// pairWatch reads the pair of the Line on the board.
type pairWatch struct {
	line    string
	plan    *pairPlan
	planned pairPace
	panes   map[string]string
	paned   pairPace
	trees   map[string]pairWorktree
	treed   map[string]*pairPace
	records map[string]*pairRecord
	// What measures how long a look took. Tests replace it.
	clock func() time.Time
}

func (w *pairWatch) took(start time.Time) time.Duration { return w.clock().Sub(start) }

// read answers for the Line with the Extensions the PBX lists for it. observed
// says that the list is a new observation, whole that the room is on screen.
func (w *pairWatch) read(line string, members []pbxBoardMember, observed, whole bool, now time.Time) *boardPair {
	if w.clock == nil {
		w.clock = time.Now
	}
	if line != w.line {
		*w = pairWatch{line: line, clock: w.clock}
	}
	// A Line that could not be observed keeps the pair it was known for: the
	// assistants and their records do not depend on the PBX.
	if observed && w.planned.due(now) {
		start := w.clock()
		plan := pairOfLine(line, members)
		if plan == nil || w.plan == nil || plan.Root != w.plan.Root || plan.Name != w.plan.Name {
			*w = pairWatch{line: line, clock: w.clock}
		}
		w.plan = plan
		w.planned.done(now, pairPlanEvery, w.took(start))
	}
	if w.plan == nil {
		return nil
	}
	if !whole {
		return &boardPair{Name: w.plan.Name}
	}
	return boardPairOf(w.plan.statusFrom(pairSources{
		panes: func(p pairPlan) map[string]string {
			if w.paned.due(now) {
				start := w.clock()
				w.panes = p.panes()
				w.paned.done(now, pairPanesEvery, w.took(start))
			}
			return w.panes
		},
		worktree: func(root string, s pairSeat) pairWorktree {
			if w.treed == nil {
				w.trees, w.treed = map[string]pairWorktree{}, map[string]*pairPace{}
			}
			pace := w.treed[s.Ext]
			if pace == nil {
				pace = &pairPace{}
				w.treed[s.Ext] = pace
			}
			if pace.due(now) {
				start := w.clock()
				w.trees[s.Ext] = pairWorktreeStatus(root, s)
				pace.done(now, pairTreesEvery, w.took(start))
			}
			return w.trees[s.Ext]
		},
		reading: func(s pairSeat) (pairReading, bool) { return w.record(s, now) },
	}))
}

// record is what the seat's record says. The record is looked for now and
// then, since a new conversation is a new file, and read when it has grown.
func (w *pairWatch) record(s pairSeat, now time.Time) (pairReading, bool) {
	if w.records == nil {
		w.records = map[string]*pairRecord{}
	}
	rec := w.records[s.Ext]
	if rec == nil {
		rec = &pairRecord{}
		w.records[s.Ext] = rec
	}
	if rec.sought.due(now) {
		every := pairRecordEvery
		if s.Ext == "codex" {
			every = pairRolloutEvery
		}
		start := w.clock()
		path := pairRecordPath(s)
		if path != rec.path {
			*rec = pairRecord{path: path}
		}
		rec.sought.done(now, every, w.took(start))
	}
	if rec.path == "" {
		return pairReading{}, false
	}
	st, err := os.Stat(rec.path)
	if err != nil {
		// It was there a moment ago. The next asking looks for it again.
		*rec = pairRecord{}
		return pairReading{}, false
	}
	if (st.Size() != rec.size || !st.ModTime().Equal(rec.changed)) && rec.read.due(now) {
		start := w.clock()
		rec.reading = pairReadRecord(s, rec.path)
		rec.size, rec.changed = st.Size(), st.ModTime()
		rec.read.done(now, 0, w.took(start))
	}
	return rec.reading, true
}
