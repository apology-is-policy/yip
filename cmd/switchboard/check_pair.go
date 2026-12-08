package main

// #include "bridge.h"
import "C"

import (
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gdamore/tcell/v2"
)

// The Pair room: it exists on the Line of a pair only, F7 is its key there
// and the key of Configuration everywhere else, and it shows of each
// assistant what the snapshot holds and nothing that it does not hold.
func checkPair(screen tcell.SimulationScreen, live boardSnapshot, draw func(input) string, click func(int, int) string) error {
	p := boardProbe{draw}
	screen.SetSize(140, 40)
	ink := func(x, y int) int32 {
		_, _, style, _ := screen.GetContent(x, y)
		fg, _, _ := style.Decompose()
		return fg.Hex()
	}
	const red, yellow, green, bright = 0xea3323, 0xffff97, 0x75fb4c, 0xd7ffd7
	tabs := func(grid string) string { return strings.Split(grid, "\n")[1] }
	bar := func(grid string) string {
		rows := strings.Split(grid, "\n")
		return rows[len(rows)-2]
	}

	// A Line that is no pair's has no such room, and F7 opens Configuration.
	applySnapshot(live, "first")
	C.board_room(0)
	grid := p.settle()
	if C.board_room(5); C.board_room_current() != 0 || strings.Contains(tabs(grid), "Pair") || strings.Contains(bar(grid), "Pair") {
		return fmt.Errorf("a Line that is no pair's offers the Pair room\n%s", grid)
	}
	pressF7()
	if grid = p.settle(); !strings.Contains(grid, "╡Configuration ╞") || C.board_room_current() != 0 {
		return fmt.Errorf("F7 did not open Configuration on a Line that is no pair's\n%s", grid)
	}
	pressF7()
	if grid = p.settle(); strings.Contains(grid, "╡Configuration ╞") {
		return fmt.Errorf("F7 did not close Configuration\n%s", grid)
	}

	now := time.Now().Unix()
	line := pbxLabel + "shop-login"
	clock := func(at int64) string { return time.Unix(at, 0).Local().Format("15:04") }
	claude := boardPairSeat{Extension: "claude", Assistant: "Claude Code", Pane: "%1", Running: true, Model: "claude-test-1 · high",
		Tokens: 118000, TokensText: "118k", Tree: "~/src/shop-login-claude", Branch: "login/claude", Ahead: 3, Changed: 2,
		State: "working", Since: now - 130, Last: now - 4,
		Events: []boardPairEvent{
			{At: now - 300, Kind: "prompt", Text: "Add a retry with backoff to the client"},
			{At: now - 290, Kind: "tool", Name: "Read", Text: "client/http.go"},
			{At: now - 200, Kind: "tool", Name: "Bash", Text: "go test ./client", Failed: true},
			{At: now - 130, Kind: "tool", Name: "yip.call", Text: "Review the retry loop"},
		}}
	codex := boardPairSeat{Extension: "codex", Assistant: "Codex", Pane: "%2", Running: true, Model: "gpt-test-codex · high",
		Tokens: 80000, Window: 258400, TokensText: "80k", WindowText: "258k",
		Limits: []boardPairLimit{{Name: "5 h", Used: 41}, {Name: "week", Used: 92}},
		Tree:   "~/src/shop-login-codex", Branch: "login/codex", State: "idle", Since: now - 60, Last: now - 60,
		Events: []boardPairEvent{
			{At: now - 125, Kind: "prompt", Text: "Review the retry loop"},
			{At: now - 100, Kind: "tool", Name: "shell", Text: "git fetch"},
			{At: now - 60, Kind: "says", Text: "It also retries on a 4xx"},
		}}
	room := func(seats ...boardPairSeat) boardSnapshot {
		return boardSnapshot{
			Line: line, PBXLines: []string{line}, Extensions: []string{"claude", "codex"}, Recent: []string{"claude"},
			Jacks:     []boardJack{{Name: "claude", Assistant: "Claude Code", State: "contact", Contact: now - 4}, {Name: "codex", Assistant: "Codex", State: "quiet"}},
			LineCards: []boardLineCard{{Name: line, Kind: "pbx", Extensions: 2}},
			Calls: []callSnapshot{
				{ID: "0001-old", Subject: "An older matter", Status: "resolved", Participants: "claude ⇄ codex", Route: "Local call"},
				{ID: "0002-retry", Subject: "Review the retry loop", Status: "open", Floor: "codex", Participants: "claude ⇄ codex",
					Route: "Local call", Turns: 1, Last: now - 130}},
			RoadmapData: []boardRoadmap{{Agent: "claude", Arc: "Retries", Stations: []boardStation{
				{ID: "find", Name: "Find the loop", Status: "passed"}, {ID: "fix", Name: "Add backoff", Status: "active"}, {ID: "land", Name: "Land it"}}}},
			Pair: &boardPair{Name: "login", Repository: "~/src/shop", Session: true, Read: len(seats) > 0, Seats: seats},
		}
	}

	// The Line of a pair has the room as its last tab, with F7 on the key bar.
	// A snapshot that only says so is enough for that.
	applySnapshot(room(), "0002-retry")
	grid = p.settle()
	if !strings.HasSuffix(strings.TrimRight(tabs(grid), " "), "Frame room   Pair") || !strings.Contains(bar(grid), "F7 Pair") || C.board_room_current() != 0 {
		return fmt.Errorf("the Line of a pair does not offer its room as the last tab\n%s", grid)
	}
	if C.board_views()&16 != 0 {
		return fmt.Errorf("the assistants are read while their room is not on screen")
	}
	pressF7()
	grid = p.settle()
	if C.board_room_current() != 5 || strings.Contains(grid, "╡Configuration ╞") || C.board_views()&16 == 0 {
		return fmt.Errorf("F7 did not lead to the Pair room\n%s", grid)
	}
	if err := gridLacks(grid, "the room before its first reading", "╡Pair · login · ~/src/shop ╞", "┌─ claude ", "┌─ codex ", "reading…", "Reading its record…"); err != nil {
		return err
	}

	applySnapshot(room(claude, codex), "0002-retry")
	grid = p.settle()
	if err := gridLacks(grid, "the Pair room",
		"╡Pair · login · ~/src/shop ╞", "╡claude · Claude Code ╞", "╡codex · Codex ╞",
		"working 2 min", "idle 1 min", "② Review the retry loop", "▸╡",
		"Now       ", "working for 2 min", "idle for 1 min",
		"Model     claude-test-1 · high", "Model     gpt-test-codex · high",
		"Context   118k tokens", "Context   ▰▰▰▱▱▱▱▱▱▱  30% of 258k tokens",
		"Limits    5 h 41% used · week 92% used",
		"Worktree  login/claude · 3 ahead · 2 changed", "Worktree  login/codex · 0 ahead · clean",
		"Arc       ", "Add backoff · 2 of 3 · Retries",
		clock(now-300)+"  prompt       ", "Add a retry with backoff to the client", "Read           client/http.go",
		"Bash         ✗ go test ./client", "yip.call       Review the retry loop", "says           It also retries on a 4xx"); err != nil {
		return err
	}
	// A limit that is nearly used up is red, a context that is not is green,
	// and a tool that failed has a red mark.
	for _, want := range []struct {
		text string
		rgb  int32
	}{{"week 92% used", red}, {"▰▰▰", green}, {"✗ go test", red}, {"2 changed", yellow}} {
		x, y := cellOf(grid, want.text)
		if x < 0 || ink(x, y) != want.rgb {
			return fmt.Errorf("%q is not in the ink #%06x (it is #%06x)\n%s", want.text, want.rgb, ink(x, y), grid)
		}
	}
	// What a record does not hold is not drawn: Claude Code's has no size of
	// the window and no limits.
	left := func(grid string) string {
		var half strings.Builder
		for _, row := range strings.Split(grid, "\n") {
			cells := []rune(row)
			half.WriteString(string(cells[:min(len(cells), 70)]))
			half.WriteByte('\n')
		}
		return half.String()
	}
	if err := gridShows(left(grid), "the pane of Claude Code", "▰", "▱", "Limits", "%"); err != nil {
		return err
	}
	// The boxes stand as far from the frame at the right as at the left, and
	// no row is cut by its frame.
	whole := func(grid, what string) error {
		rows := strings.Split(grid, "\n")
		for y := 2; y < len(rows)-3; y++ {
			row := strings.TrimRight(rows[y], " ")
			if row != "" && !strings.HasSuffix(row, "║") && !strings.HasSuffix(row, "╗") && !strings.HasSuffix(row, "╝") {
				return fmt.Errorf("%s: row %d does not end at a frame\n%s", what, y, grid)
			}
		}
		return nil
	}
	if err := whole(grid, "the Pair room"); err != nil {
		return err
	}
	if !strings.Contains(grid, "║  ┌─ claude ") || !strings.Contains(grid, "┐  ║") || !strings.Contains(grid, "│  ║") {
		return fmt.Errorf("the boxes do not keep two cells from the frame\n%s", grid)
	}
	if last := bar(grid); strings.Contains(last, "Broadcast") || strings.Contains(last, "n p") || strings.Contains(last, "Note as operator") {
		return fmt.Errorf("the key bar offers keys the Pair room does not take\n%s", grid)
	}

	// The line under the room explains the row under the pointer, and F1
	// leads to its word.
	hover := func(label string, dx int) (string, error) {
		x, y := cellOf(p.settle(), label)
		if x < 0 {
			return "", fmt.Errorf("no %q on the screen\n%s", label, p.settle())
		}
		draw(input{x: x + dx, y: y})
		rows := strings.Split(draw(input{x: x + dx, y: y}), "\n")
		return rows[len(rows)-3], nil
	}
	for _, want := range []struct {
		label string
		hint  []string
	}{
		{"Context   ▰", []string{"Context — how much of its context window", "F1 Context"}},
		{"Context   118k", []string{"Context — the tokens the assistant holds now", "no size of the window"}},
		{"Limits    5 h", []string{"Limits — how much of the plan's allowance is used"}},
		{"Worktree  login/claude", []string{"Worktree — its own checkout", "~/src/shop-login-claude"}},
		{"says           It also", []string{"Record — what an assistant keeps of its own conversation", "F1 Record"}},
		{"② Review the retry loop", []string{"Cord — the open call between the two; codex has the floor", "F1 Cord"}},
	} {
		line, err := hover(want.label, 2)
		if err != nil {
			return err
		}
		for _, part := range want.hint {
			if !strings.Contains(line, part) {
				return fmt.Errorf("the hint on %q lacks %q: %s", want.label, part, line)
			}
		}
	}

	// A light runs along the cord toward the side that has the floor, while
	// the assistant there is working. Codex has the floor and is idle.
	lights := func() (map[int]bool, error) {
		seen := map[int]bool{}
		for range 80 {
			grid := draw(input{x: -1, y: -1})
			// The cord is the row whose line ends in a head at Codex's box.
			end, y := cellOf(grid, "▸╡")
			if end < 0 {
				return nil, fmt.Errorf("no cord on the screen\n%s", grid)
			}
			x := strings.IndexRune(strings.Split(grid, "\n")[y], '╞')
			if x < 0 {
				return nil, fmt.Errorf("the cord does not begin at a box\n%s", grid)
			}
			for x = utf8.RuneCountInString(strings.Split(grid, "\n")[y][:x]); x < end; x++ {
				if ink(x, y) == bright {
					seen[x] = true
				}
			}
		}
		return seen, nil
	}
	seen, err := lights()
	if err != nil {
		return err
	}
	if len(seen) != 0 {
		return fmt.Errorf("a light runs toward an assistant that is idle")
	}
	busy := codex
	busy.State, busy.Since = "working", now-5
	applySnapshot(room(claude, busy), "0002-retry")
	if seen, err = lights(); err != nil {
		return err
	}
	if still := os.Getenv("YIP_REDUCED_MOTION") != ""; still != (len(seen) == 0) || (!still && len(seen) < 10) {
		return fmt.Errorf("the light on the cord: lit cells %d, reduced motion %v", len(seen), still)
	}

	// A click on the cord opens its call on the Board, one on the arc opens
	// it in Roadmaps.
	applySnapshot(room(claude, codex), "0002-retry")
	x, y := cellOf(p.settle(), "② Review the retry loop")
	click(x+2, y)
	if grid = p.settle(); C.board_room_current() != 0 || C.board_selected() != 1 {
		return fmt.Errorf("a click on the cord did not open its call on the Board\n%s", grid)
	}
	pressF7()
	x, y = cellOf(p.settle(), "Add backoff")
	click(x+2, y)
	if grid = p.settle(); C.board_room_current() != 2 || !strings.Contains(grid, "Retries") {
		return fmt.Errorf("a click on the arc did not open it in Roadmaps\n%s", grid)
	}
	pressF7()

	// F1 explains the room, with its words first in the book.
	C.board_help()
	grid = p.settle()
	if err := gridLacks(grid, "F1 in the Pair room", "╡Phrase book ╞", "tmux", "approval.", "Context", "Record"); err != nil {
		return err
	}
	p.key(27, 0)
	if grid = p.settle(); strings.Contains(grid, "╡Phrase book ╞") || C.board_room_current() != 5 {
		return fmt.Errorf("Esc did not close the phrase book over the Pair room\n%s", grid)
	}
	// The View menu names the room with its key, and Configuration without.
	x, y = cellOf(p.settle(), "View")
	grid = click(x+1, y)
	var pairRow, configRow string
	for _, row := range strings.Split(grid, "\n") {
		if strings.Contains(row, "✓ Pair") {
			pairRow = row
		}
		if strings.Contains(row, "  Configuration") {
			configRow = row
		}
	}
	if !strings.Contains(pairRow, "F7") || configRow == "" || strings.Contains(configRow, "F7") {
		return fmt.Errorf("the View menu on the Line of a pair: %q, %q\n%s", pairRow, configRow, grid)
	}
	p.key(27, 0)
	if grid = p.settle(); C.board_room_current() != 5 {
		return fmt.Errorf("closing the View menu left the Pair room\n%s", grid)
	}

	// A board outside tmux offers no way to a pane: none on the key bar, none
	// in the rows, and the digits are not the room's.
	taken := func() string { return C.GoString(C.board_take_pane()) }
	if err := gridShows(grid, "the Pair room outside tmux", "its pane", "claude's pane", "codex's pane"); err != nil {
		return err
	}
	if C.board_room_key(0, '1') != 0 || C.board_room_key(0, '2') != 0 || taken() != "" {
		return fmt.Errorf("outside tmux the Pair room took a digit")
	}
	// In a tmux pane the digits 1 and 2 lead to the panes of the two. The key
	// bar names them, and each pane has the way at the end of its first row.
	C.board_in_tmux(1)
	defer C.board_in_tmux(0)
	grid = p.settle()
	if err := gridLacks(grid, "the Pair room in tmux", "1 its pane", "2 its pane", "1 claude's pane", "2 codex's pane", "working for 2 min"); err != nil {
		return err
	}
	if err := whole(grid, "the Pair room in tmux"); err != nil {
		return err
	}
	for _, want := range []struct {
		key  rune
		pane string
	}{{'1', "%1"}, {'2', "%2"}} {
		p.key(0, want.key)
		if got, again := taken(), taken(); got != want.pane || again != "" {
			return fmt.Errorf("the digit %c asked for the pane %q, and then for %q", want.key, got, again)
		}
	}
	if C.board_room_key(0, '3') != 0 || C.board_room_key(13, 0) != 0 || taken() != "" {
		return fmt.Errorf("the Pair room took a key that is not its own")
	}
	// A click does what the key does, in the row and on the bar.
	x, y = cellOf(p.settle(), "2 its pane")
	click(x+3, y)
	if got := taken(); got != "%2" {
		return fmt.Errorf("a click on the way to Codex's pane asked for %q\n%s", got, p.settle())
	}
	x, y = cellOf(p.settle(), "1 claude's pane")
	click(x+3, y)
	if got := taken(); got != "%1" {
		return fmt.Errorf("a click on the key bar asked for %q\n%s", got, p.settle())
	}
	if line, err := hover("1 its pane", 3); err != nil || !strings.Contains(line, "Pane — a part of a tmux window") || !strings.Contains(line, "F1 Pane") {
		return fmt.Errorf("the hint on the way to a pane: %s, %v", line, err)
	}
	// A menu that is open keeps the keyboard.
	x, y = cellOf(p.settle(), "View")
	click(x+1, y)
	if C.board_room_key(0, '1') != 0 || taken() != "" {
		return fmt.Errorf("a digit went to a pane while a menu was open")
	}
	p.key(27, 0)
	p.settle()
	// So does a dialog.
	C.board_toggle_view(4)
	if grid = p.settle(); !strings.Contains(grid, "╡Configuration ╞") || C.board_room_key(0, '1') != 0 || taken() != "" {
		return fmt.Errorf("a digit went to a pane while a dialog had the keyboard\n%s", grid)
	}
	C.board_toggle_view(4)
	if grid = p.settle(); strings.Contains(grid, "╡Configuration ╞") || C.board_room_current() != 5 {
		return fmt.Errorf("Configuration did not close over the Pair room\n%s", grid)
	}
	if p.key(0, '1'); taken() != "%1" {
		return fmt.Errorf("after a dialog closed the digit 1 did not lead to Claude Code's pane")
	}

	// Without the tmux session the way to start it stands where the cord
	// would, and neither assistant is said to work.
	down := func(s boardPairSeat) boardPairSeat {
		s.Running, s.Pane = false, ""
		return s
	}
	stopped := room(down(claude), down(codex))
	stopped.Pair.Session = false
	applySnapshot(stopped, "0002-retry")
	grid = p.settle()
	if err := gridLacks(grid, "a pair without its tmux session", "no tmux session · start it with: yip pair login", "◌ not running",
		"not running · last active ", "│ ◌ not running"); err != nil {
		return err
	}
	if err := gridShows(grid, "a pair without its tmux session", "② Review", "▸╡", "working", "idle for", "its pane", "claude's pane"); err != nil {
		return err
	}
	if C.board_room_key(0, '1') != 0 || taken() != "" {
		return fmt.Errorf("a digit led to the pane of an assistant that is not running")
	}
	// A pair named pair is started without its name.
	stopped.Pair.Name = "pair"
	applySnapshot(stopped, "0002-retry")
	if grid = p.settle(); !strings.Contains(grid, "start it with: yip pair ┄") {
		return fmt.Errorf("the pair named pair is not started as yip pair\n%s", grid)
	}
	// One pane closed while the session is up.
	applySnapshot(room(claude, down(codex)), "0002-retry")
	grid = p.settle()
	if err := gridLacks(grid, "a closed pane", "its pane is closed · last active 1 min ago", "╡ ◌ its pane is closed", "working for 2 min"); err != nil {
		return err
	}
	if x, y = cellOf(grid, "its pane is closed ·"); ink(x, y) != yellow {
		return fmt.Errorf("a closed pane is not in yellow\n%s", grid)
	}
	// The way leads to the pane that is there, and to no other.
	if err := gridLacks(grid, "a closed pane", "1 its pane", "1 claude's pane"); err != nil {
		return err
	}
	if err := gridShows(grid, "a closed pane", "2 its pane", "2 codex's pane"); err != nil {
		return err
	}
	if C.board_room_key(0, '2') != 0 || taken() != "" {
		return fmt.Errorf("a digit led to a pane that is closed")
	}
	if p.key(0, '1'); taken() != "%1" {
		return fmt.Errorf("beside a closed pane the digit 1 did not lead to Claude Code's")
	}

	// An assistant without a record, and one whose worktree is gone: the
	// sentence stands where its last lines would.
	fresh := boardPairSeat{Extension: "codex", Assistant: "Codex", Pane: "%2", Running: true, Tree: "~/src/shop-login-codex", Branch: "login/codex",
		Problem: "Codex has kept no conversation for this worktree yet."}
	gone := boardPairSeat{Extension: "claude", Assistant: "Claude Code", Tree: "~/src/shop-login-claude", Missing: true, Problem: "Its worktree is not there."}
	applySnapshot(room(gone, fresh), "0002-retry")
	grid = p.settle()
	if err := gridLacks(grid, "assistants that could not be read", "Codex has kept no conversation for this worktree yet.", "Its worktree is not there.",
		"Worktree  not there: ~/src/shop-login-claude", "Now       ○ running", "its pane is closed"); err != nil {
		return err
	}
	if err := gridShows(grid, "assistants that could not be read", "Model", "Context", "Limits", "prompt", "working", "idle"); err != nil {
		return err
	}
	if x, y = cellOf(grid, "not there: ~/src"); ink(x, y) != red {
		return fmt.Errorf("a worktree that is gone is not in red\n%s", grid)
	}

	// Narrower than a hundred columns the two panes stand one above the
	// other. The two and their cord stand above in boxes where that leaves
	// each pane twelve rows, on one row where it leaves each seven, as in
	// the pane yip pair gives the board, and not at all below that.
	applySnapshot(room(claude, codex), "0002-retry")
	for _, size := range []struct {
		w, h    int
		stacked bool
		cord    string
	}{{99, 34, true, "boxes"}, {100, 18, false, "row"}, {80, 24, true, "row"}, {60, 16, true, "none"},
		{120, 21, false, "boxes"}, {120, 20, false, "row"}, {120, 13, false, "row"}, {120, 12, false, "none"},
		{80, 33, true, "boxes"}, {80, 32, true, "row"}, {60, 21, true, "row"}, {60, 20, true, "none"}} {
		screen.SetSize(size.w, size.h)
		grid = p.settle()
		what := fmt.Sprintf("the Pair room at %dx%d", size.w, size.h)
		if err := whole(grid, what); err != nil {
			return err
		}
		ax, ay := cellOf(grid, "╡claude · Claude Code ╞")
		bx, by := cellOf(grid, "╡codex · Codex ╞")
		if ax < 0 || bx < 0 || (ax == bx) != size.stacked || (ay == by) == size.stacked {
			return fmt.Errorf("%s: the panes stand at %d,%d and %d,%d\n%s", what, ax, ay, bx, by, grid)
		}
		if strings.Contains(grid, "╡Pair · login · ~/src/shop ╞") != (size.cord != "none") || strings.Contains(grid, "┌─ claude ") != (size.cord == "boxes") {
			return fmt.Errorf("%s: the two above the panes, want %s\n%s", what, size.cord, grid)
		}
		if size.cord == "row" {
			// One row between the frame's two: a lamp and a name at each
			// end, the jacks, and the cord with its head at Codex's.
			rows := strings.Split(grid, "\n")
			_, y := cellOf(grid, "▸╡ codex ○")
			if y < 1 || !strings.Contains(rows[y], " claude ╞═") || !strings.Contains(rows[y], "② ") ||
				!strings.Contains(rows[y-1], "╡Pair · login") || !strings.HasPrefix(strings.TrimLeft(rows[y+1], " "), "╚") {
				return fmt.Errorf("%s: the two and their cord on one row\n%s", what, grid)
			}
		}
		if err := gridLacks(grid, what, "working for 2 min", "idle for 1 min", "118k tokens", "▰▰▰▱▱▱▱▱▱▱  30%", "1 its pane", "2 its pane"); err != nil {
			return err
		}
		// A pane with fewer rows than lines keeps the newest of them.
		if size.w == 99 && (!strings.Contains(grid, "yip.call       Review the retry loop") || strings.Contains(grid, "Add a retry with backoff")) {
			return fmt.Errorf("%s: a pane too low for every line does not keep the newest\n%s", what, grid)
		}
	}
	// The smallest terminal has no width for the way in the row. The digit
	// leads there all the same.
	screen.SetSize(40, 10)
	if grid = p.settle(); !strings.Contains(grid, "╡claude") || !strings.Contains(grid, "working") || strings.Contains(grid, "its pane") {
		return fmt.Errorf("the smallest terminal lost the Pair room, or cut a row for the way to a pane\n%s", grid)
	}
	if p.key(0, '2'); taken() != "%2" {
		return fmt.Errorf("on the smallest terminal the digit 2 did not lead to Codex's pane")
	}
	screen.SetSize(140, 40)

	// A snapshot that only says the Line is a pair's leaves nothing of an
	// earlier reading on the screen.
	applySnapshot(room(), "0002-retry")
	if grid = p.settle(); strings.Contains(grid, "working") || strings.Contains(grid, "118k") || !strings.Contains(grid, "Reading its record…") {
		return fmt.Errorf("an old reading stayed on the screen\n%s", grid)
	}
	// A snapshot that only reports a problem says nothing of the pair: the
	// room stays, with what it had.
	applySnapshot(room(claude, codex), "0002-retry")
	p.settle()
	applySnapshot(boardSnapshot{Line: line, PBXLines: []string{line}, Error: "Workstation PBX is stopped. Start it in Line → Workstation PBX."}, "")
	if grid = p.settle(); C.board_room_current() != 5 || !strings.Contains(grid, "working for 2 min") {
		return fmt.Errorf("a problem with the PBX closed the Pair room\n%s", grid)
	}
	// The pair is the Line's. A problem on another Line does not bring it there.
	other := pbxLabel + "quay"
	applySnapshot(boardSnapshot{Line: other, PBXLines: []string{line, other}, Error: "Workstation PBX is stopped. Start it in Line → Workstation PBX."}, "")
	if grid = p.settle(); C.board_room_current() != 0 || strings.Contains(tabs(grid), "Pair") {
		return fmt.Errorf("the pair of one Line followed to another\n%s", grid)
	}
	pressF7()
	if grid = p.settle(); !strings.Contains(grid, "╡Configuration ╞") {
		return fmt.Errorf("F7 did not open Configuration on the other Line\n%s", grid)
	}
	pressF7()
	// Back on its Line the room has its tab again, and is not entered unasked.
	applySnapshot(room(claude, codex), "0002-retry")
	if grid = p.settle(); C.board_room_current() != 0 || !strings.Contains(tabs(grid), "Pair") {
		return fmt.Errorf("the pair's Line came back without its tab, or in its room\n%s", grid)
	}
	// A click on the tab enters it, Esc leads back to the Board.
	x, y = cellOf(grid, " Pair ")
	click(x+2, y)
	if grid = p.settle(); C.board_room_current() != 5 {
		return fmt.Errorf("a click on the tab did not open the Pair room\n%s", grid)
	}
	p.key(27, 0)
	if grid = p.settle(); C.board_room_current() != 0 {
		return fmt.Errorf("Esc did not lead from the Pair room to the Board\n%s", grid)
	}
	// The Line stops being a pair's while its room is on screen.
	pressF7()
	plain := room(claude, codex)
	plain.Pair = nil
	applySnapshot(plain, "0002-retry")
	if grid = p.settle(); C.board_room_current() != 0 || strings.Contains(tabs(grid), "Pair") || strings.Contains(bar(grid), "F7") {
		return fmt.Errorf("the room stayed on a Line that is no pair's any more\n%s", grid)
	}

	// --room names a room by the first word of its name.
	if got := C.GoString(C.board_room_words()); got != "board, exchange, roadmaps, team, frame, pair" {
		return fmt.Errorf("the words for --room: %s", got)
	}
	for i, word := range []string{"board", "exchange", "roadmaps", "team", "frame", " Pair "} {
		if got := roomNamed(word); got != i {
			return fmt.Errorf("--room %q is room %d, want %d", word, got, i)
		}
	}
	for _, word := range []string{"", "pairs", "frame room", "f7", "5"} {
		if got := roomNamed(word); got != -1 {
			return fmt.Errorf("--room %q is room %d, want none", word, got)
		}
	}
	if _, err := wishFor("cellar"); err == nil || !strings.Contains(err.Error(), `no room called "cellar". Its rooms: board, exchange, roadmaps, team, frame, pair`) {
		return fmt.Errorf("--room cellar: %v", err)
	}
	if none, err := wishFor(" "); err != nil || none.index != -1 {
		return fmt.Errorf("no --room: %+v, %v", none, err)
	}
	// A board started for the Pair room enters it when the Line's rooms are
	// known, and once only.
	wish, err := wishFor("Pair")
	if err != nil {
		return err
	}
	applySnapshot(room(claude, codex), "0002-retry")
	p.settle()
	if wish.enter(); C.board_room_current() != 5 {
		return fmt.Errorf("a board started with --room pair did not enter the Pair room")
	}
	C.board_room(0)
	if wish.enter(); C.board_room_current() != 0 {
		return fmt.Errorf("--room led to its room a second time")
	}
	// An operator who went to a room before that stays there.
	wish, _ = wishFor("pair")
	C.board_room(2)
	if wish.enter(); C.board_room_current() != 2 {
		return fmt.Errorf("--room took the operator out of the room they went to")
	}
	C.board_room(0)
	if wish.enter(); C.board_room_current() != 0 {
		return fmt.Errorf("--room led to its room after the operator had chosen one")
	}
	// A Line without that room says so and stays on the Board.
	const notThere = "Not there — the room asked for with --room pair. This Line does not have it."
	wish, _ = wishFor("pair")
	applySnapshot(live, "first")
	p.settle()
	wish.enter()
	if grid = p.settle(); C.board_room_current() != 0 || !strings.Contains(grid, notThere) {
		return fmt.Errorf("--room pair on a Line that is no pair's\n%s", grid)
	}
	say("")
	if grid = p.settle(); strings.Contains(grid, "Not there") {
		return fmt.Errorf("a sentence that was taken back stayed on the screen\n%s", grid)
	}
	C.board_room(0)
	p.settle()
	return nil
}
