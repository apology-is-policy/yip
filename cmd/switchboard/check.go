package main

// #include "bridge.h"
import "C"

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gdamore/tcell/v2"
)

const checkOperator = "check-operator"

func check() error {
	// The board is started with a name for whoever sits at it. The check gives
	// one of its own, so that what it reads does not depend on who runs it.
	if err := os.Setenv("YIP_SWITCHBOARD_BY", checkOperator); err != nil {
		return err
	}
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		return err
	}
	defer screen.Fini()
	screen.SetSize(90, 25)
	initBoard()
	defer C.board_close()

	draw := func(in input) string {
		frame(screen, in, 50*time.Millisecond)
		var text strings.Builder
		width, height := screen.Size()
		for y := 0; y < height; y++ {
			for x := 0; x < width; x++ {
				r, _, _, n := screen.GetContent(x, y)
				text.WriteRune(r)
				x += max(0, n-1)
			}
			text.WriteByte('\n')
		}
		return text.String()
	}
	idle := input{x: -1, y: -1}
	initial := draw(idle)
	for _, label := range []string{"Yip", "View", "Board", "Roadmaps", "F1 Help", "q Quit", "Calls", "Transcript", "copper lantern finch", "╔", "║", "╚", "╝"} {
		if !strings.Contains(initial, label) {
			return fmt.Errorf("missing %q in prototype frame\n%s", label, initial)
		}
	}
	rows := strings.Split(initial, "\n")
	// The Frame room runs commands. The demonstration board has no Line to run them on.
	if C.board_room(4); C.board_room_current() != 0 || strings.Contains(rows[1], "Frame room") {
		return fmt.Errorf("the demonstration board offers the Frame room\n%s", initial)
	}
	// Nor has it a Line for the Exchange to show.
	if C.board_room(1); C.board_room_current() != 0 || strings.Contains(rows[1], "Exchange") {
		return fmt.Errorf("the demonstration board offers the Exchange\n%s", initial)
	}
	// Nor does it offer keys that would write into a call.
	if last := rows[len(rows)-1]; strings.Contains(last, "Note as operator") || strings.Contains(last, "b Broadcast") {
		return fmt.Errorf("the demonstration board offers a note or a broadcast\n%s", initial)
	}
	const leftEdge, leftEnd, rightEdge, rightEnd = 1, 29, 31, 88
	// The room has the rows between the tabs and the two rows at the bottom.
	for y := 3; y < 22; y++ {
		row := []rune(rows[y])
		if row[0] != ' ' || row[89] != ' ' || row[30] != ' ' {
			return fmt.Errorf("expected a one-cell gutter on row %d", y)
		}
		for _, x := range []int{leftEdge, leftEnd, rightEdge, rightEnd} {
			if row[x] != '║' {
				return fmt.Errorf("missing side at (%d,%d)\n%s", x, y, initial)
			}
		}
	}
	for _, bounds := range [][2]int{{leftEdge, leftEnd}, {rightEdge, rightEnd}} {
		start, end := bounds[0], bounds[1]
		top, bottom := []rune(rows[2]), []rune(rows[22])
		if !strings.HasPrefix(string(top[start:end+1]), "╔═╡█╞══╡") || top[end] != '╗' ||
			string(bottom[start:end+1]) != "╚"+strings.Repeat("═", end-start-1)+"╝" {
			return fmt.Errorf("incorrect frame caps\n%s", initial)
		}
	}
	checkInk := func(x, y int, want int32) error {
		_, _, style, _ := screen.GetContent(x, y)
		fg, _, _ := style.Decompose()
		if fg != tcell.NewHexColor(want) {
			return fmt.Errorf("foreground at (%d,%d) is #%06x, want #%06x", x, y, fg.Hex(), want)
		}
		return nil
	}
	// Color assertions read the final tcell cells, after ImTUI palette conversion.
	for _, ink := range []struct {
		row  int
		name string
		rgb  int32
	}{{6, "codex-peer", 0x99d5fb}, {8, "codex", 0x75fb4c}} {
		at := strings.Index(rows[ink.row], ink.name)
		if at < 0 {
			return fmt.Errorf("missing speaker %s", ink.name)
		}
		if err := checkInk(len([]rune(rows[ink.row][:at])), ink.row, ink.rgb); err != nil {
			return err
		}
	}
	background := func(x, y int) tcell.Color {
		_, _, style, _ := screen.GetContent(x, y)
		_, bg, _ := style.Decompose()
		return bg
	}
	for _, y := range []int{3, 11, 21} {
		for _, x := range []int{leftEdge, rightEdge} {
			if background(x-1, y) == background(x, y) || background(x, y) != background(x+1, y) {
				return fmt.Errorf("pane background is offset at column %d, row %d", x, y)
			}
		}
	}
	if strings.Contains(draw(input{x: -1, y: -1, toggleChat: true}), "copper lantern finch") {
		return fmt.Errorf("collapsed pane still renders transcript")
	}
	draw(input{x: -1, y: -1, toggleChat: true})
	// The third call is the Unicode fixture.
	draw(input{x: 7, y: 14})
	draw(input{x: 7, y: 14, down: true})
	unicodeFrame := draw(input{x: 7, y: 14})
	for _, label := range []string{"Příliš žluťoučký kůň", "界", "東京", "🐦"} {
		if !strings.Contains(unicodeFrame, label) {
			return fmt.Errorf("missing %q in Unicode fixture\n%s", label, unicodeFrame)
		}
	}
	click := func(x, y int) string {
		draw(input{x: x, y: y})
		draw(input{x: x, y: y, down: true})
		return draw(input{x: x, y: y})
	}
	drag := func(x, y, toX, toY int) string {
		draw(input{x: x, y: y})
		draw(input{x: x, y: y, down: true})
		draw(input{x: toX, y: toY, down: true})
		return draw(input{x: toX, y: toY})
	}
	cell := func(row, label string) int {
		at := strings.Index(row, label)
		if at < 0 {
			return -1
		}
		return len([]rune(row[:at]))
	}
	menuX := cell(rows[0], "Yip")
	if menuX < 0 || cell(rows[1], "Board") < 0 || cell(rows[1], "Roadmaps") < 0 || background(60, 0) == background(60, 1) || background(60, 1) != background(0, 3) {
		return fmt.Errorf("expected a one-row menu above the room tabs\n%s", initial)
	}
	// The hint line has no ground of its own; the key bar under it has.
	if !strings.Contains(rows[23], "Board — ") || cell(rows[24], "F1 Help") < 0 || background(60, 23) != background(0, 3) || background(60, 24) == background(0, 3) {
		return fmt.Errorf("expected a hint line above the key bar\n%s", initial)
	}
	if err := checkInk(menuX, 0, 0xffff97); err != nil {
		return err
	}
	if err := checkDemoBook(draw); err != nil {
		return err
	}
	opened := click(menuX+1, 0)
	if menuX < 0 || !strings.Contains(opened, "Quit") {
		return fmt.Errorf("Switchboard menu did not open\n%s", opened)
	}
	for y, row := range strings.Split(opened, "\n") {
		if x := strings.Index(row, "Quit"); x >= 0 {
			if err := checkInk(len([]rune(row[:x])), y, 0xea3323); err != nil {
				return err
			}
			break
		}
	}
	click(86, 0)
	draw(idle)
	if err := checkInk(4, 2, 0x5f5f84); err != nil {
		return err
	}
	draw(input{x: 4, y: 2})
	if err := checkInk(4, 2, 0x73adf9); err != nil {
		return err
	}
	draw(input{x: 4, y: 2, down: true})
	if err := checkInk(4, 2, 0x0f87fa); err != nil {
		return err
	}
	draw(input{x: 4, y: 2})
	collapsed := draw(idle)
	if strings.Contains(collapsed, "Idle wake trial") {
		return fmt.Errorf("title-bar button did not collapse the Calls pane\n%s", collapsed)
	}
	for i := 0; i < 6; i++ {
		draw(idle)
	}
	click(4, 2)
	for i := 0; i < 6; i++ {
		draw(idle)
	}
	// A drag inside a pane leaves it where it is, so the pointer can be used
	// on what the pane holds. Only its title row moves it.
	placed := strings.Split(draw(idle), "\n")
	still := strings.Split(drag(10, 20, 15, 21), "\n")
	if at := cell(placed[2], "Calls"); at < 0 || cell(still[2], "Calls") != at || strings.Contains(still[3], "Calls") {
		return fmt.Errorf("a drag inside the Calls pane moved it\n%s", strings.Join(still, "\n"))
	}
	for i := 0; i < 6; i++ {
		draw(idle)
	}
	moved := drag(8, 2, 11, 3)
	if strings.Index(strings.Split(moved, "\n")[3], "Calls") < 0 {
		return fmt.Errorf("drag did not move the Calls pane\n%s", moved)
	}
	resized := drag(32, 23, 39, 23)
	if strings.IndexRune(strings.Split(resized, "\n")[3], '╗') <= strings.IndexRune(strings.Split(moved, "\n")[3], '╗') {
		return fmt.Errorf("resize did not widen the Calls frame\n%s", resized)
	}
	screen.SetSize(110, 32)
	if enlarged := draw(idle); !strings.Contains(enlarged, "Transcript") || []rune(strings.Split(enlarged, "\n")[29])[108] != '╝' {
		return fmt.Errorf("terminal resize lost the transcript or its outer gutters\n%s", enlarged)
	}
	C.board_close()
	initBoard()
	screen.SetSize(124, 32)
	live := boardSnapshot{
		Line: "test-live-line", TranscriptID: "first", Transcript: "test-peer · TURN #12 · 12:00\nLive transcript with 東京", TranscriptInks: "g ",
		Calls:    []callSnapshot{{ID: "first", Subject: "First live call", Participants: "test-peer ⇄ another-peer", Status: "open", Floor: "test-peer", Route: "Local call"}, {ID: "second", Subject: "Second live call", Participants: "other ⇄ test-peer", Status: "resolved", Route: "Local call"}},
		Overview: []string{"Checkpoint 71"}, OverviewInks: "b", Topology: []string{"Actor topology"},
	}
	applySnapshot(live, "")
	liveFrame := draw(idle)
	for _, label := range []string{"› First live call", "☏ Second live call", "│ test-peer ⇄ another-peer", "│ open · Floor: test-peer", "│ Local call", "Live transcript with 東京", "Line status", "Checkpoint 71"} {
		if !strings.Contains(liveFrame, label) {
			return fmt.Errorf("missing %q from live snapshot frame\n%s", label, liveFrame)
		}
	}
	// Body text should line up with the transcript divider above it.
	liveRows := strings.Split(liveFrame, "\n")
	messageAt := strings.Index(liveRows[9], "test-peer · TURN")
	if messageAt < 0 {
		return fmt.Errorf("missing first message beneath divider")
	}
	start := len([]rune(liveRows[9][:messageAt]))
	rule := []rune(liveRows[8])
	if rule[start] != '─' || rule[start-1] == '─' {
		return fmt.Errorf("transcript body begins at %d, out of line with its divider\n%s", start, liveFrame)
	}
	for label, want := range map[string]int32{
		"test-peer · TURN #12": 0x75fb4c, "Checkpoint 71": 0x99d5fb,
		"Floor: test-peer": 0x75fb4c, "test-peer ⇄ another-peer": 0x99d5fb,
	} {
		found := false
		for y, row := range strings.Split(liveFrame, "\n") {
			if offset := strings.Index(row, label); offset >= 0 {
				if err := checkInk(len([]rune(row[:offset])), y, want); err != nil {
					return err
				}
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("missing styled field %q", label)
		}
	}
	for y, row := range strings.Split(liveFrame, "\n") {
		if x := strings.Index(row, "Second live call"); x >= 0 {
			click(len([]rune(row[:x]))+1, y)
			break
		}
	}
	if int(C.board_selected()) != 1 {
		return fmt.Errorf("could not select second live call")
	}
	switched := draw(idle)
	if !strings.Contains(switched, "☏ First live call") || !strings.Contains(switched, "› Second live call") {
		return fmt.Errorf("call markers did not follow selection")
	}
	// Deliver the selected call's full history after the click, as the live stream does.
	// Check following to the tail across a width change, then switching back to a short call.
	live.TranscriptID = "second"
	live.Transcript = strings.Repeat("An ordinary wrapped message from the other workstation. ", 2400) +
		"\n\nLast entry 東京"
	applySnapshot(live, "second")
	for _, width := range []int{124, 80, 150} {
		screen.SetSize(width, 32)
		draw(idle)
		if rendered := draw(idle); !strings.Contains(rendered, "Last entry 東京") {
			return fmt.Errorf("follow lost the long transcript tail at width %d", width)
		}
	}
	// The header and both corners of the bottom frame stay fixed as the body scrolls.
	beforeWheel := draw(idle)
	wheel := input{x: 65, y: 18, wheel: 5}
	draw(wheel)
	afterWheel := draw(idle)
	beforeRows, afterRows := strings.Split(beforeWheel, "\n"), strings.Split(afterWheel, "\n")
	for y := 2; y <= 8; y++ {
		if beforeRows[y] != afterRows[y] {
			return fmt.Errorf("transcript header moved at row %d", y)
		}
	}
	// The dock takes four rows under the Transcript: its frame, a blank row
	// and one lane.
	// The dock under the Transcript is five rows tall at the least.
	if !strings.Contains(beforeRows[24], "╚"+strings.Repeat("═", 150-36-38-4)+"╝") || beforeRows[24] != afterRows[24] ||
		!strings.Contains(beforeRows[25], "╡Where everyone is ╞") {
		return fmt.Errorf("damaged transcript bottom edge: %s", afterRows[24])
	}
	if strings.Contains(afterWheel, "Last entry 東京") {
		return fmt.Errorf("wheel did not scroll the conversation")
	}
	// The SHF-style button keeps its label; its adjacent lamp tracks following.
	followRow := afterRows[7]
	labelOffset := strings.Index(followRow, "Follow")
	if labelOffset < 0 {
		return fmt.Errorf("missing Follow button")
	}
	lampOffset := strings.LastIndex(followRow[:labelOffset], "█")
	if lampOffset < 0 {
		return fmt.Errorf("missing Follow lamp")
	}
	lampX := len([]rune(followRow[:lampOffset]))
	buttonX := len([]rune(followRow[:labelOffset])) + 1
	if background(lampX+1, 7) != background(buttonX, 7) || background(lampX-1, 7) == background(buttonX, 7) {
		return fmt.Errorf("Follow button does not meet its lamp")
	}
	if err := checkInk(lampX, 7, 0xea3323); err != nil {
		return err
	}
	live.Transcript += "\nNewest follow check"
	applySnapshot(live, "second")
	draw(idle)
	if paused := draw(idle); strings.Contains(paused, "Newest follow check") {
		return fmt.Errorf("scrolling up did not pause following")
	}
	draw(input{x: 65, y: 18, wheel: -1})
	if err := checkInk(lampX, 7, 0xea3323); err != nil {
		return err
	}
	draw(input{x: 65, y: 18, wheel: -20})
	if err := checkInk(lampX, 7, 0x75fb4c); err != nil {
		return err
	}
	live.Transcript += "\nAutomatic follow resumed"
	applySnapshot(live, "second")
	draw(idle)
	if resumed := draw(idle); !strings.Contains(resumed, "Automatic follow resumed") {
		return fmt.Errorf("scrolling to the bottom did not resume following")
	}
	click(buttonX, 7)
	live.Transcript += strings.Repeat("\nManual pause check", 40) + "\nManual resume check"
	applySnapshot(live, "second")
	draw(idle)
	if paused := draw(idle); strings.Contains(paused, "Manual resume check") {
		return fmt.Errorf("manual pause at the bottom was overridden")
	}
	if err := checkInk(lampX, 7, 0xea3323); err != nil {
		return err
	}
	click(buttonX, 7)
	if resumed := draw(idle); !strings.Contains(resumed, "Manual resume check") {
		return fmt.Errorf("Follow button did not resume at the newest entry")
	}
	if err := checkInk(lampX, 7, 0x75fb4c); err != nil {
		return err
	}
	click(9, 6)
	if int(C.board_selected()) != 0 {
		return fmt.Errorf("could not return to the first live call")
	}
	live.TranscriptID, live.Transcript = "first", "Short transcript again"
	applySnapshot(live, "first")
	draw(idle)
	if rendered := draw(idle); !strings.Contains(rendered, live.Transcript) {
		return fmt.Errorf("switching from the long call lost the short transcript")
	}
	live.Calls[0], live.Calls[1] = live.Calls[1], live.Calls[0]
	if selected := applySnapshot(live, "second"); selected != "second" || int(C.board_selected()) != 0 {
		return fmt.Errorf("live refresh lost selection across reorder")
	}
	live.Health = []string{"Verified relay checkpoint"}
	live.Topology = []string{"Workstation topology"}
	live.Broadcasts = []string{"Operator briefing"}
	live.Roadmaps = []string{"Station one"}
	applySnapshot(live, "second")
	// Line status shows the Line's health when it is chosen there, and the
	// board asks for the health only while it is shown.
	if C.board_views()&4 != 0 {
		return fmt.Errorf("the board asked for the Line's health while nothing showed it")
	}
	choose := func(from, to string) string {
		x, y := cellOf(draw(idle), from)
		if x < 0 {
			return ""
		}
		click(x, y)
		// The choice is in the list that opened under the box.
		rows := strings.Split(draw(idle), "\n")
		at, below := cellOf(strings.Join(rows[y+1:], "\n"), to)
		if at < 0 {
			return ""
		}
		click(at, y+1+below)
		return draw(idle)
	}
	if shown := choose("Overview", "Health"); !strings.Contains(shown, "Verified relay checkpoint") || strings.Contains(shown, "Checkpoint 71") || C.board_views()&4 == 0 {
		return fmt.Errorf("Health in Line status did not show the Line's health or ask for it\n%s", shown)
	}
	if shown := choose("Health", "Overview"); !strings.Contains(shown, "Checkpoint 71") || strings.Contains(shown, "Verified relay checkpoint") || C.board_views()&4 != 0 {
		return fmt.Errorf("Overview in Line status did not come back, or the health was still asked for\n%s", shown)
	}
	// The broadcasts of the Line are there too, as no menu opens their window.
	if C.board_views()&1 != 0 {
		return fmt.Errorf("the board asked for the broadcasts while nothing showed them")
	}
	if shown := choose("Overview", "Broadcasts"); !strings.Contains(shown, "Operator briefing") || strings.Contains(shown, "Checkpoint 71") || C.board_views()&1 == 0 {
		return fmt.Errorf("Broadcasts in Line status did not show the broadcasts or ask for them\n%s", shown)
	}
	if shown := choose("Broadcasts", "Overview"); !strings.Contains(shown, "Checkpoint 71") || C.board_views()&1 != 0 {
		return fmt.Errorf("Overview in Line status did not come back from the broadcasts\n%s", shown)
	}
	for i, want := range []string{"Workstation topology", "Verified relay checkpoint", "Operator briefing", "Station one", "Run Doctor"} {
		C.board_toggle_view(C.int(i))
		draw(idle)
		if i == 1 && !strings.Contains(draw(idle), "onto the relay.") {
			return fmt.Errorf("relay introduction clipped at column boundary")
		}
		if !strings.Contains(draw(idle), want) {
			return fmt.Errorf("window %d did not show %q", i, want)
		}
		C.board_toggle_view(C.int(i))
		draw(idle)
	}
	// Exercise real title controls and the usable body width after a terminal resize.
	for _, size := range [][2]int{{160, 44}, {80, 24}, {40, 10}} {
		screen.SetSize(size[0], size[1])
		C.board_toggle_view(2)
		draw(idle)
		rendered := strings.Split(draw(idle), "\n")
		located := false
		for y, row := range rendered {
			pos := strings.Index(row, "╡Broadcasts ╞")
			if pos < 0 {
				continue
			}
			left := strings.LastIndex(row[:pos], "╔")
			right := strings.Index(row[pos:], "╗")
			if left < 0 || right < 0 {
				return fmt.Errorf("missing dialog corner at %v: %s", size, row)
			}
			x := len([]rune(row[:left]))
			end := len([]rune(row[:pos+right]))
			if diff := x - (size[0] - 1 - end); diff < -2 || diff > 2 || end-x < min(80, size[0]-7) {
				return fmt.Errorf("unbalanced dialog at %v: %s", size, row)
			}
			dot := strings.Index(row[pos:pos+right], "●")
			if dot < 0 {
				return fmt.Errorf("missing close lamp")
			}
			closeX := len([]rune(row[:pos+dot]))
			if err := checkInk(closeX, y, 0xea3323); err != nil {
				return err
			}
			click(closeX, y)
			if C.board_views()&1 != 0 {
				return fmt.Errorf("red lamp left the dialog open at %v", size)
			}
			located = true
			break
		}
		if !located {
			return fmt.Errorf("missing Broadcasts window at %v", size)
		}
	}
	if err := checkRoadmaps(screen, live, draw, click); err != nil {
		return err
	}
	if err := checkFrames(screen, draw, click); err != nil {
		return err
	}
	if err := checkDialogs(screen, live, draw, click); err != nil {
		return err
	}
	if err := checkJobs(screen, live, draw, click); err != nil {
		return err
	}
	if err := checkExchange(screen, live, draw, click); err != nil {
		return err
	}
	if err := checkPair(screen, live, draw, click); err != nil {
		return err
	}
	if err := checkPhraseBook(screen, live, draw, click); err != nil {
		return err
	}
	if err := checkTeam(screen, live, draw, click); err != nil {
		return err
	}
	if err := checkTeamWait(screen, live, draw, click); err != nil {
		return err
	}
	if err := checkHowTo(screen, live, draw, click); err != nil {
		return err
	}
	titles := []string{"Line topology", "Relays", "Broadcasts", "Roadmaps", "Configuration", "Create a Line", "Add Extension", "Manage Lines", "Manage Agents", "Connect to a Relay", "Relay client", "Relay operator", "Compose broadcast"}
	for _, size := range [][2]int{{124, 36}, {80, 24}, {40, 10}} {
		screen.SetSize(size[0], size[1])
		for i, title := range titles {
			C.board_toggle_view(C.int(i))
			draw(idle)
			rendered := strings.Split(draw(idle), "\n")
			header := false
			for y, row := range rendered {
				index := strings.Index(row, "╡"+title+" ╞")
				if index < 0 {
					continue
				}
				header = true
				left := strings.LastIndex(row[:index], "╔")
				right := strings.Index(row[index:], "╗")
				if left < 0 || right < 0 {
					return fmt.Errorf("clipped title %q at %v", title, size)
				}
				x := len([]rune(row[:left]))
				end := len([]rune(row[:index+right]))
				bottom := false
				for _, body := range rendered[y+1:] {
					cells := []rune(body)
					if len(cells) <= end {
						break
					}
					if cells[x] == '╚' && cells[end] == '╝' {
						bottom = true
						break
					}
					if cells[x] != '║' || cells[end] != '║' {
						return fmt.Errorf("broken side of %q at %v\n%s", title, size, body)
					}
				}
				if !bottom {
					return fmt.Errorf("missing bottom of %q at %v", title, size)
				}
				break
			}
			if !header {
				return fmt.Errorf("missing framed %q at %v\n%s", title, size, strings.Join(rendered, "\n"))
			}
			C.board_toggle_view(C.int(i))
			draw(idle)
		}
	}
	screen.SetSize(100, 32)
	C.board_toggle_view(12) // Compose
	draw(idle)
	compose := draw(idle)
	fieldFound := false
	for y, row := range strings.Split(compose, "\n") {
		if at := strings.Index(row, "Recipients ("); at >= 0 {
			// A click on a label puts the keyboard in its field.
			click(len([]rune(row[:at]))+2, y)
			for _, r := range "review-team" {
				C.board_key(0, C.uint(r))
				draw(idle)
			}
			fieldFound = true
			break
		}
	}
	if !fieldFound || !strings.Contains(draw(idle), "review-team") {
		return fmt.Errorf("could not edit the broadcast draft\n%s", compose)
	}
	C.board_toggle_view(4)
	draw(idle)
	if configuration := draw(idle); !strings.Contains(configuration, "Run Doctor") {
		return fmt.Errorf("configuration inherited the broadcast form\n%s", configuration)
	}
	C.board_toggle_view(4)
	C.board_toggle_view(12)
	C.board_toggle_view(12)
	draw(idle)
	if !strings.Contains(draw(idle), "review-team") {
		return fmt.Errorf("opening Configuration lost the broadcast draft")
	}
	C.board_toggle_view(12)
	live.TranscriptID = "first"
	live.Transcript = "Alice · TURN #1\nFirst line\n\nBob · NOTE #1\nSecond line"
	live.TranscriptInks = "b dgy"
	applySnapshot(live, "first")
	draw(idle)
	if !strings.Contains(draw(idle), strings.Repeat("┄", 12)) {
		return fmt.Errorf("missing inter-message divider")
	}
	// Verify JoinLine (index 16) masks secret ticket input, redacts Review, and exposes Cancel when busy.
	screen.SetSize(110, 36)
	C.board_toggle_view(16)
	draw(idle)
	joinView := draw(idle)
	ticketTyped := false
	for y, row := range strings.Split(joinView, "\n") {
		if at := strings.Index(row, "Pairing ticket from operator"); at >= 0 {
			click(len([]rune(row[:at]))+2, y)
			for _, r := range "yip-pair://secret-value" {
				C.board_key(0, C.uint(r))
				draw(idle)
			}
			ticketTyped = true
			break
		}
	}
	if !ticketTyped {
		return fmt.Errorf("missing Pairing ticket from operator field in Join a line\n%s", joinView)
	}
	afterMask := draw(idle)
	if strings.Contains(afterMask, "secret-value") || !strings.Contains(afterMask, "**********") {
		return fmt.Errorf("secret pairing ticket not rendered as asterisks\n%s", afterMask)
	}
	for y, row := range strings.Split(afterMask, "\n") {
		if at := strings.Index(row, "Review"); at >= 0 {
			click(len([]rune(row[:at]))+2, y)
			break
		}
	}
	reviewScreen := draw(idle)
	if !strings.Contains(reviewScreen, "[redacted]") || strings.Contains(reviewScreen, "secret-value") {
		return fmt.Errorf("Review screen did not redact secret pairing ticket\n%s", reviewScreen)
	}
	for y, row := range strings.Split(reviewScreen, "\n") {
		if at := strings.Index(row, "Apply"); at >= 0 {
			click(len([]rune(row[:at]))+2, y)
			break
		}
	}
	submittedIdx := int(C.board_take_action())
	if submittedIdx < 0 {
		return fmt.Errorf("expected Join a line action submission")
	}
	if got := C.GoString(C.board_value(1)); got != "yip-pair://secret-value" {
		return fmt.Errorf("unexpected secret value %q before clear", got)
	}
	C.board_clear_secrets(C.int(submittedIdx))
	if got := C.GoString(C.board_value(1)); got != "" {
		return fmt.Errorf("board_clear_secrets left %q in memory", got)
	}
	actionStatus("Confirm workstation code 123456-abcdef\nWaiting for operator approval…", true, false)
	busyScreen := draw(idle)
	if !strings.Contains(busyScreen, "Cancel") || !strings.Contains(busyScreen, "123456-abcdef") {
		return fmt.Errorf("busy Join a line screen missing live status or Cancel button\n%s", busyScreen)
	}
	for y, row := range strings.Split(busyScreen, "\n") {
		if at := strings.Index(row, "Cancel"); at >= 0 {
			click(len([]rune(row[:at]))+2, y)
			break
		}
	}
	if C.board_take_cancel() == 0 {
		return fmt.Errorf("clicking Cancel did not signal cancellation")
	}
	actionStatus("", false, false)
	C.board_toggle_view(16)
	// Exercise the same form and event queue as a real operator. Review must
	// be a distinct read-only request, including after Back and retry.
	screen.SetSize(92, 28)
	C.board_toggle_view(6)
	draw(idle)
	clickLabel := func(label string, dy int) error {
		grid := draw(idle)
		for y, row := range strings.Split(grid, "\n") {
			if at := strings.Index(row, label); at >= 0 {
				click(len([]rune(row[:at]))+1, y+dy)
				return nil
			}
		}
		return fmt.Errorf("missing extension control %q\n%s", label, grid)
	}
	if err := clickLabel("Name others will call", 0); err != nil {
		return err
	}
	for _, r := range "sable" {
		C.board_key(0, C.uint(r))
		draw(idle)
	}
	fieldCell := func(grid, label string) (int, int) {
		for y, row := range strings.Split(grid, "\n") {
			if at := strings.Index(row, label); at >= 0 {
				return len([]rune(row[:at])), y
			}
		}
		return -1, -1
	}
	C.board_key(0, '!')
	grid := draw(idle)
	nx, ny := fieldCell(grid, "Name others will call")
	wx, wy := fieldCell(grid, "Use only letters, digits")
	// The field begins at its "[", to the right of the label on the same row.
	fieldX := -1
	if ny >= 0 {
		row := []rune(strings.Split(grid, "\n")[ny])
		for x := nx; x < len(row); x++ {
			if row[x] == '[' {
				fieldX = x
				break
			}
		}
	}
	if wx != fieldX || wy != ny-1 || wx < 0 {
		return fmt.Errorf("expected the warning above the name field before Next\n%s", grid)
	}
	if err := checkInk(wx, wy, 0xea3323); err != nil {
		return err
	}
	C.board_key(8, 0)
	grid = draw(idle)
	if x, y := fieldCell(grid, "Name others will call"); x != nx || y != ny || strings.Contains(grid, "Use only letters, digits") || !strings.Contains(grid, "sable") {
		return fmt.Errorf("editing did not clear the warning in place\n%s", grid)
	}
	if err := clickLabel("Next", 0); err != nil {
		return err
	}
	if idx := int(C.board_take_action()); idx < 0 || actions[idx].command != "@agent" || C.board_extension_task() != C.EXT_NEXT {
		return fmt.Errorf("Next did not submit the Extension identity")
	}
	if err := validateExtensionIdentity(C.GoString(C.board_value(C.EXT_LINE)), C.GoString(C.board_value(C.EXT_NAME))); err != nil {
		return err
	}
	actionStatus("", false, false)
	if grid := draw(idle); !strings.Contains(grid, "This folder") || !strings.Contains(grid, "Advanced Claude settings") {
		return fmt.Errorf("missing default extension workspace\n%s", grid)
	}
	// The footer: other actions from the left margin, the main action at the
	// right beside Help, a blank row above and below.
	checkFooter := func(grid string) error {
		rows := strings.Split(grid, "\n")
		x, y := fieldCell(grid, "[ Back ]")
		next, nextY := fieldCell(grid, "[ Review ▸  F9 ] [ ? ]")
		if x < 0 || next <= x || y != nextY || y+2 >= len(rows) {
			return fmt.Errorf("missing footer navigation\n%s", grid)
		}
		row := []rune(rows[y])
		left := x
		for left >= 0 && row[left] != '║' {
			left--
		}
		right := next
		for right < len(row) && row[right] != '║' {
			right++
		}
		if left < 0 || right == len(row) {
			return fmt.Errorf("missing dialog frame\n%s", grid)
		}
		if []rune(rows[y+2])[left] != '╚' {
			return fmt.Errorf("expected one blank row below the navigation\n%s", grid)
		}
		for _, other := range []int{y - 1, y + 1} {
			if strings.TrimSpace(string([]rune(rows[other])[left+1:right])) != "" {
				return fmt.Errorf("expected a blank row beside the navigation at row %d\n%s", other, grid)
			}
		}
		if x-left != 2 || right-next != len([]rune("[ Review ▸  F9 ] [ ? ]"))+1 {
			return fmt.Errorf("footer margins: left %d, right %d, want 1 each\n%s", x-left-1, right-next-len([]rune("[ Review ▸  F9 ] [ ? ]")), grid)
		}
		// The main action is in the accent ink, the others in the text ink.
		if err := checkInk(next+2, y, 0xffff97); err != nil {
			return fmt.Errorf("main action ink: %w", err)
		}
		return nil
	}
	for _, size := range [][2]int{{92, 28}, {64, 20}} {
		screen.SetSize(size[0], size[1])
		draw(idle)
		if err := checkFooter(draw(idle)); err != nil {
			return err
		}
	}
	screen.SetSize(92, 28)
	draw(idle)
	reviewExtension := func() error {
		if err := clickLabel("Review", 0); err != nil {
			return err
		}
		idx := int(C.board_take_action())
		if idx < 0 || actions[idx].command != "@agent" || C.board_extension_task() != C.EXT_REVIEW ||
			C.GoString(C.board_value(2)) != "sable" {
			return fmt.Errorf("review submitted the wrong operation")
		}
		actionStatus("Create .mcp.json\nLaunch: claude", false, false)
		return nil
	}
	if err := reviewExtension(); err != nil {
		return err
	}
	if err := clickLabel("Back", 0); err != nil {
		return err
	}
	if C.board_take_action() >= 0 {
		return fmt.Errorf("back applied an installation")
	}
	if err := reviewExtension(); err != nil {
		return err
	}
	if err := clickLabel("Apply", 0); err != nil {
		return err
	}
	if C.board_take_action() < 0 || C.board_extension_task() != C.EXT_APPLY {
		return fmt.Errorf("Apply lost the reviewed extension")
	}
	actionStatus("Launch: claude", false, false)
	if err := clickLabel("Run Doctor", 0); err != nil {
		return err
	}
	if C.board_take_action() < 0 || C.board_extension_task() != C.EXT_DOCTOR {
		return fmt.Errorf("missing installed extension diagnostics")
	}
	actionStatus("Start the assistant to check its connection", false, true)
	if err := clickLabel("Add another Extension", 0); err != nil {
		return err
	}
	if grid := draw(idle); !strings.Contains(grid, "Name others will call") || strings.Contains(grid, "sable") {
		return fmt.Errorf("new extension reused the previous identity\n%s", grid)
	}
	// Relays has more destinations than fit in one row. A narrow window
	// wraps them; a short one keeps the remaining destinations in More.
	C.board_toggle_view(6)
	screen.SetSize(72, 30)
	C.board_toggle_view(1)
	draw(idle)
	grid = draw(idle)
	firstX, firstY := fieldCell(grid, "Bring this Line onto a Trunk")
	wrapped := false
	for _, label := range []string{"Connect to a Relay", "Detach this line", "Set up a relay", "Invite a workstation", "Join a line", "Client operations", "Relay operator", "Line topology"} {
		x, y := fieldCell(grid, label)
		if x == firstX && y == firstY+2 {
			wrapped = true
		}
	}
	if firstX < 0 || !wrapped {
		return fmt.Errorf("relay navigation did not wrap at the left margin\n%s", grid)
	}
	screen.SetSize(44, 13)
	draw(idle)
	if err := clickLabel("More...", 0); err != nil {
		return err
	}
	if err := clickLabel("Join a line", 0); err != nil {
		return err
	}
	if grid = draw(idle); !strings.Contains(grid, "╡Join a line ╞") {
		return fmt.Errorf("footer overflow did not open Join a line\n%s", grid)
	}
	fmt.Println("Switchboard views, ImTUI palette, minimizer states, one-row menu, frame spacing, drag, resize, selection and Unicode verified")
	return nil
}

// The dock on the Board and the Roadmaps room draw arcs from data. A lane
// leads to the room, a station can be selected, and c leads back to the call.
func checkRoadmaps(screen tcell.SimulationScreen, live boardSnapshot, draw func(input) string, click func(int, int) string) error {
	idle := input{x: -1, y: -1}
	find := func(grid string, parts ...string) (int, int) {
	rows:
		for y, row := range strings.Split(grid, "\n") {
			for _, part := range parts {
				if !strings.Contains(row, part) {
					continue rows
				}
			}
			return utf8.RuneCountInString(row[:strings.Index(row, parts[0])]), y
		}
		return -1, -1
	}
	screen.SetSize(160, 44)
	live.Extensions = []string{"idle-peer", "test-peer"}
	live.Recent = []string{"test-peer"}
	live.RoadmapData = []boardRoadmap{{Agent: "test-peer", Arc: "Ship the bell", Description: "Cast, tune and hang it.",
		Note: "Tuning the third partial", At: time.Now().Add(-90 * time.Second).UTC().Format(time.RFC3339),
		Stations: []boardStation{
			{ID: "cast", Name: "Cast the bell", Status: "passed"},
			{ID: "cool", Name: "Let it cool", Status: "skipped", Detour: true},
			{ID: "tune", Name: "Tune the bell", Description: "Bring every partial into line.", Status: "active"},
			{ID: "hang", Name: "Hang the bell", Status: "ahead"}}}}
	selected := applySnapshot(live, "second")
	draw(idle)
	board := draw(idle)
	// A lane with an arc comes before one without.
	x, y := find(board, "test-peer", "2/3", "Tune the bell", "Tuning the third partial")
	_, quiet := find(board, "idle-peer", "no arc posted")
	if x < 0 || quiet != y+1 || !strings.Contains(board, "╡Where everyone is ╞") {
		return fmt.Errorf("the dock does not show each Extension's arc\n%s", board)
	}
	if row := strings.Split(board, "\n")[y]; !strings.Contains(row, "●") || !strings.ContainsAny(row, "◉◎") || !strings.Contains(row, "○") {
		return fmt.Errorf("the dock's rail lacks its marks: %s", row)
	}
	if C.board_views()&2 == 0 {
		return fmt.Errorf("an open dock does not ask for roadmaps")
	}
	click(x+1, y)
	if C.board_room_current() != 2 {
		return fmt.Errorf("a lane in the dock did not open the Roadmaps room")
	}
	room := draw(idle)
	for _, want := range []string{"╡Roadmaps ╞", "╡Station ╞", "EXTENSION", "Ship the bell", "2 of 3", "Cast, tune and hang it.",
		"Cast the bell", "┣━━⊘ Let it cool", "detour · skipped", "◀ NOW · said 1 min ago", "Hang the bell",
		"4 stations · 1 done · 1 detour", "station 2 of 3 · test-peer is here", "Bring every partial into line.",
		"Tuning the third partial", "before  Cast the bell", "after   Hang the bell", "call with another-peer", "Open call"} {
		if !strings.Contains(room, want) {
			return fmt.Errorf("the Roadmaps room lacks %q\n%s", want, room)
		}
	}
	if strings.Contains(room, "Line status") || strings.Contains(room, "╡Calls ╞") {
		return fmt.Errorf("the Board's panes are drawn in the Roadmaps room\n%s", room)
	}
	// Down moves from the lane to its first station.
	if C.board_room_key(262, 0) == 0 {
		return fmt.Errorf("the Roadmaps room did not take the Down key")
	}
	draw(idle)
	if grid := draw(idle); !strings.Contains(grid, "station 1 of 3 · done") {
		return fmt.Errorf("Down did not select the first station\n%s", grid)
	}
	// A click selects a station as well.
	sx, sy := find(room, "Hang the bell")
	click(sx+1, sy)
	if grid := draw(idle); !strings.Contains(grid, "station 3 of 3") {
		return fmt.Errorf("a click did not select a station\n%s", grid)
	}
	// Left folds the lane, Right unfolds it.
	C.board_room_key(256, 0)
	draw(idle)
	if grid := draw(idle); strings.Contains(grid, "┣━━⊘ Let it cool") || !strings.Contains(grid, "Ship the bell") {
		return fmt.Errorf("Left did not fold the lane\n%s", grid)
	}
	C.board_room_key(257, 0)
	draw(idle)
	if grid := draw(idle); !strings.Contains(grid, "┣━━⊘ Let it cool") {
		return fmt.Errorf("Right did not unfold the lane\n%s", grid)
	}
	// c opens the call this Extension is in, on the Board.
	C.board_room_key(0, 'c')
	draw(idle)
	if C.board_room_current() != 0 || live.Calls[int(C.board_selected())].ID != "first" {
		return fmt.Errorf("c did not lead to the Extension's call")
	}
	if grid := draw(idle); !strings.Contains(grid, "Roadmap of test-peer") {
		return fmt.Errorf("the conversation has no way to its roadmap\n%s", grid)
	}
	// Esc leads back from the room, and the room's keys are not taken on the Board.
	C.board_room(2)
	draw(idle)
	if C.board_dismiss() == 0 || C.board_room_current() != 0 || C.board_room_key(262, 0) != 0 {
		return fmt.Errorf("Esc did not lead back to the Board")
	}
	// Both panes keep their frames on a small terminal, and a very low one
	// keeps the lanes.
	C.board_room(2)
	for _, size := range [][2]int{{100, 30}, {80, 24}, {40, 10}} {
		screen.SetSize(size[0], size[1])
		draw(idle)
		grid := draw(idle)
		if !strings.Contains(grid, "╡Roadmaps ╞") || (size[1] >= 16) != strings.Contains(grid, "╡Station ╞") || !strings.Contains(grid, "test-peer") {
			return fmt.Errorf("the Roadmaps room broke at %v\n%s", size, grid)
		}
	}
	// An older PBX sends drawn rows only. They are shown, with the reason.
	screen.SetSize(160, 44)
	live.RoadmapData = nil
	live.Roadmaps = []string{"test-peer  Ship the bell", "  ● Cast the bell"}
	applySnapshot(live, selected)
	draw(idle)
	if grid := draw(idle); !strings.Contains(grid, "older build") || !strings.Contains(grid, "● Cast the bell") {
		return fmt.Errorf("drawn rows from an older PBX are not shown\n%s", grid)
	}
	C.board_room(0)
	draw(idle)
	if grid := draw(idle); !strings.Contains(grid, "Restart the workstation PBX") {
		return fmt.Errorf("the dock does not say why it has no lanes\n%s", grid)
	}
	live.Roadmaps = []string{"Station one"}
	applySnapshot(live, selected)
	draw(idle)
	return nil
}

// The Frame room lists every form on its shelves, finds one by a word, shows
// the command line the chosen form would run, and stops a form that still
// needs a value.
func checkFrames(screen tcell.SimulationScreen, draw func(input) string, click func(int, int) string) error {
	idle := input{x: -1, y: -1}
	settle := func() string {
		draw(idle)
		return draw(idle)
	}
	// A key goes where the board's loop sends it.
	key := func(code int, r rune) {
		switch {
		case C.board_editing() != 0 && code == 27:
			C.board_leave_field()
		case C.board_editing() != 0:
			C.board_key(C.int(code), C.uint(r))
		case code == 27 && C.board_dismiss() != 0:
		case C.board_room_key(C.int(code), C.uint(r)) == 0:
			C.board_key(C.int(code), C.uint(r))
		}
		draw(idle)
	}
	typeText := func(text string) {
		for _, r := range text {
			key(0, r)
		}
	}
	at := func(grid, label string) (int, int) {
		for y, row := range strings.Split(grid, "\n") {
			if i := strings.Index(row, label); i >= 0 {
				return utf8.RuneCountInString(row[:i]), y
			}
		}
		return -1, -1
	}
	form := func(label string) int {
		for i, a := range actions {
			if a.label == label {
				return i
			}
		}
		return -1
	}

	screen.SetSize(160, 44)
	C.board_room(4)
	grid := settle()
	rows := strings.Split(grid, "\n")
	all := fmt.Sprintf("%d of %d", len(actions), len(actions))
	if C.board_room_current() != 4 || !strings.Contains(grid, "╡Frame room · every command ╞") || !strings.Contains(grid, "╡Command ╞") ||
		!strings.Contains(grid, all) || !strings.Contains(rows[1], "Frame room") || !strings.Contains(rows[43], "F6 Frame room") || !strings.Contains(rows[43], "/ Find") {
		return fmt.Errorf("the Frame room did not open\n%s", grid)
	}
	// Each pane's corner stands over its side, also under a title that is not ASCII.
	corners := 0
	for x, r := range []rune(rows[2]) {
		if r == '╗' {
			corners++
			if []rune(rows[3])[x] != '║' {
				return fmt.Errorf("a pane's corner is off its side at column %d\n%s", x, grid)
			}
		}
	}
	if corners != 2 {
		return fmt.Errorf("the Frame room has %d panes, want 2\n%s", corners, grid)
	}
	for _, name := range shelves {
		if !strings.Contains(grid, "▸ "+name) {
			return fmt.Errorf("the shelf %q is not listed\n%s", name, grid)
		}
	}
	// The keyboard is in the list: Enter opens the first shelf, the left arrow closes it.
	key(13, 0)
	if grid = settle(); !strings.Contains(grid, "▾ "+shelves[0]) || !strings.Contains(grid, "List PBX Lines") || !strings.Contains(grid, "yip pbx line list") {
		return fmt.Errorf("Enter did not open the first shelf\n%s", grid)
	}
	key(256, 0)
	if grid = settle(); !strings.Contains(grid, "▸ "+shelves[0]) || strings.Contains(grid, "List PBX Lines") {
		return fmt.Errorf("the left arrow did not close the shelf\n%s", grid)
	}
	// A slash leads to Find. What is found stands under the name of its shelf.
	key(0, '/')
	settle()
	if C.board_editing() == 0 {
		return fmt.Errorf("a slash did not lead to the Find field")
	}
	typeText("validate conf")
	if grid = settle(); !strings.Contains(grid, fmt.Sprintf("1 of %d", len(actions))) || !strings.Contains(grid, "BAYS") ||
		!strings.Contains(grid, "Validate configuration") || strings.Contains(grid, "▸ "+shelves[0]) {
		return fmt.Errorf("Find did not narrow the list\n%s", grid)
	}
	// The down arrow leaves the field for the first form found.
	key(262, 0)
	grid = settle()
	x, y := at(grid, "<Configuration file>")
	if C.board_editing() != 0 || !strings.Contains(grid, "╡Validate configuration ╞") || !strings.Contains(grid, "─ This runs ─") ||
		!strings.Contains(grid, "yip config validate <Configuration file>") || !strings.Contains(grid, "[ Run ▸  F10 ]") ||
		!strings.Contains(grid, "› Validate configuration") || strings.Contains(grid, "Copy command") || x < 0 {
		return fmt.Errorf("the first form found is not shown with its command line\n%s", grid)
	}
	// A value that is missing is in the accent ink, and the form does not run without it.
	if _, _, style, _ := screen.GetContent(x, y); func() bool { fg, _, _ := style.Decompose(); return fg != tcell.NewHexColor(0xffff97) }() {
		return fmt.Errorf("the missing value is not marked at (%d,%d)", x, y)
	}
	C.board_extension_shortcut(10)
	if grid = settle(); !strings.Contains(grid, "Still needed: Configuration file") || C.board_take_action() >= 0 {
		return fmt.Errorf("a form ran without its value\n%s", grid)
	}
	// Enter leads into the form. The command line follows what is typed, quoted for a shell.
	key(13, 0)
	settle()
	if C.board_editing() == 0 {
		return fmt.Errorf("Enter did not lead into the form's first field")
	}
	typeText("~/my rules.json")
	const line = "yip config validate ~/'my rules.json'"
	if grid = settle(); !strings.Contains(grid, line) || strings.Contains(grid, "Still needed") {
		return fmt.Errorf("the command line does not follow the field\n%s", grid)
	}
	x, y = at(grid, "Copy command")
	if x < 0 {
		return fmt.Errorf("a complete command line cannot be copied\n%s", grid)
	}
	click(x+2, y)
	// The button says so from the next frame on.
	grid = settle()
	if copied := C.GoString(C.board_take_clipboard()); copied != line || !strings.Contains(grid, "Copied ✓") {
		return fmt.Errorf("copied %q, want %q\n%s", copied, line, grid)
	}
	// Esc leads from the form to the list, and from the list to the Board.
	key(27, 0)
	settle()
	if C.board_room_current() != 4 || C.board_room_key(262, 0) == 0 {
		return fmt.Errorf("Esc did not lead from the form back to the list")
	}
	key(27, 0)
	if settle(); C.board_room_current() != 0 {
		return fmt.Errorf("Esc did not lead from the list back to the Board")
	}

	// A form that changes something is reviewed first. Coming back to Find replaces what it held.
	C.board_room(4)
	settle()
	key(0, '/')
	settle()
	typeText("record dispute")
	key(262, 0)
	grid = settle()
	if !strings.Contains(grid, "╡Record dispute ╞") || !strings.Contains(grid, "[ Review ▸  F9 ]") || strings.Contains(grid, "validate conf") {
		return fmt.Errorf("the second search did not replace the first\n%s", grid)
	}
	C.board_extension_shortcut(9)
	if grid = settle(); !strings.Contains(grid, "Still needed: Client directory, Sending actor, Call ID, Claim") || strings.Contains(grid, "Check the values") {
		return fmt.Errorf("an empty form reached its review\n%s", grid)
	}
	key(13, 0)
	settle()
	for i, value := range []string{"/c", "mira", "0007", "it stalls"} {
		if i > 0 {
			key(9, 0)
			settle()
		}
		typeText(value)
	}
	C.board_extension_shortcut(9)
	grid = settle()
	const dispute = "yip ldr call dispute --dir /c --from mira --call 0007 --claim 'it stalls'"
	if !strings.Contains(grid, "Check the values. Apply runs the command below.") || !strings.Contains(grid, "Claim: it stalls") ||
		!strings.Contains(grid, dispute) || !strings.Contains(grid, "[ Back ]") || !strings.Contains(grid, "[ Apply ▸  F10 ]") {
		return fmt.Errorf("the review does not show the values and the command\n%s", grid)
	}
	// Advanced changes the list alone: the form stays chosen and its review stands.
	{
		x, y := at(grid, "Call  Team")
		opened := click(x+1, y)
		if x, y = at(opened, "Advanced ▸"); x < 0 {
			return fmt.Errorf("the Call menu has no Advanced\n%s", opened)
		}
		click(x+1, y)
		grid = settle()
		if !strings.Contains(grid, "▾ Calls and broadcasts") || !strings.Contains(grid, "╡Record dispute ╞") || !strings.Contains(grid, "Claim: it stalls") ||
			!strings.Contains(grid, "[ Apply ▸  F10 ]") {
			return fmt.Errorf("Advanced took the chosen form or its review away\n%s", grid)
		}
		// The list has the keyboard now. A click in the form gives it back.
		x, y = at(grid, "Claim: it stalls")
		click(x+1, y)
		settle()
	}
	C.board_extension_shortcut(10)
	settle()
	index := int(C.board_take_action())
	if index != form("Record dispute") || C.GoString(C.board_value(3)) != "it stalls" {
		return fmt.Errorf("Apply submitted form %d", index)
	}
	actionStatus("Recorded for the check.", false, false)
	if grid = settle(); !strings.Contains(grid, "RESULT") || !strings.Contains(grid, "Recorded for the check.") || strings.Contains(grid, "Check the values") {
		return fmt.Errorf("the result is not shown\n%s", grid)
	}
	// A form found by its name comes first, though sixteen mention both words.
	// A word is found at the start of a word: "pair" is not in "repair".
	key(27, 0)
	settle()
	key(0, '/')
	settle()
	typeText("sign line")
	key(262, 0)
	if grid = settle(); !strings.Contains(grid, "╡Sign line descriptor ╞") {
		return fmt.Errorf("the form named as typed is not the first found\n%s", grid)
	}
	key(0, '/')
	settle()
	typeText("pair")
	if grid = settle(); !strings.Contains(grid, "Pair through relay") || strings.Contains(grid, "Run Doctor") {
		return fmt.Errorf("a word was found inside another word\n%s", grid)
	}
	// A job is opened from its card; it has a dialog of its own.
	key(27, 0)
	settle()
	key(0, '/')
	settle()
	typeText("wakeup job")
	key(262, 0)
	if grid = settle(); !strings.Contains(grid, "[ Open the job ▸ ]") || !strings.Contains(grid, "A job in several steps") {
		return fmt.Errorf("a job has no card\n%s", grid)
	}
	// A narrow terminal shows the list or the form. Esc and the button lead back.
	key(13, 0)
	screen.SetSize(80, 24)
	grid = settle()
	if !strings.Contains(grid, "╡Add Extension ╞") || strings.Contains(grid, "every command") || !strings.Contains(grid, "[ ‹ Forms ]") {
		return fmt.Errorf("a narrow Frame room does not show the form alone\n%s", grid)
	}
	key(27, 0)
	if grid = settle(); !strings.Contains(grid, "╡Frame room · every command ╞") || strings.Contains(grid, "╡Add Extension ╞") {
		return fmt.Errorf("Esc did not lead back to the list on a narrow terminal\n%s", grid)
	}
	// F10 with the list up is for no form. It does not wait for the next
	// form that is shown: one that only reads would run at once.
	C.board_extension_shortcut(10)
	settle()
	key(0, '/')
	settle()
	typeText("pbx status")
	key(262, 0)
	key(13, 0)
	if grid = settle(); !strings.Contains(grid, "╡PBX status ╞") || !strings.Contains(grid, "[ ‹ Forms ]") {
		return fmt.Errorf("a form that only reads did not open on a narrow terminal\n%s", grid)
	}
	if index := int(C.board_take_action()); index >= 0 {
		return fmt.Errorf("F10 that was pressed over the list ran form %d when it was shown", index)
	}
	key(27, 0)
	settle()
	screen.SetSize(40, 10)
	if grid = settle(); !strings.Contains(grid, "Find") {
		return fmt.Errorf("the Frame room broke at 40 by 10\n%s", grid)
	}
	screen.SetSize(160, 44)
	C.board_room(0)
	settle()
	return nil
}

// What the room checks share. A key goes where the board's loop sends it.
type boardProbe struct {
	draw func(input) string
}

func (p boardProbe) settle() string {
	idle := input{x: -1, y: -1}
	p.draw(idle)
	return p.draw(idle)
}

func (p boardProbe) key(code int, r rune) {
	switch {
	case C.board_editing() != 0 && code == 27:
		C.board_leave_field()
	case C.board_editing() != 0:
		C.board_key(C.int(code), C.uint(r))
	case code == 27 && C.board_dismiss() != 0:
	case C.board_room_key(C.int(code), C.uint(r)) == 0:
		C.board_key(C.int(code), C.uint(r))
	}
	p.draw(input{x: -1, y: -1})
}

func (p boardProbe) typeText(text string) {
	for _, r := range text {
		p.key(0, r)
	}
}

// The cell where a text begins on the screen, or -1, -1.
func cellOf(grid, label string) (int, int) {
	for y, row := range strings.Split(grid, "\n") {
		if i := strings.Index(row, label); i >= 0 {
			return utf8.RuneCountInString(row[:i]), y
		}
	}
	return -1, -1
}

func formIndex(group, label string) int {
	for i, a := range actions {
		if a.group == group && a.label == label {
			return i
		}
	}
	return -1
}

// The Board's letters and the dialogs they open: a note as operator in the
// selected call, a broadcast. A dialog says what will happen with the values
// it holds, takes F9 and F10, and one that only reads runs at once.
func checkDialogs(screen tcell.SimulationScreen, live boardSnapshot, draw func(input) string, click func(int, int) string) error {
	p := boardProbe{draw}
	screen.SetSize(160, 44)
	C.board_room(0)
	applySnapshot(live, "first")
	grid := p.settle()
	bar := strings.Split(grid, "\n")[43]
	if !strings.Contains(bar, "r Note as operator") || !strings.Contains(bar, "b Broadcast") || !strings.Contains(bar, "n p Call") {
		return fmt.Errorf("the Board's key bar does not offer a note and a broadcast\n%s", grid)
	}
	// A PBX Line has no command for an operator's note: the key is not offered and does nothing.
	hosted := live
	hosted.Line = pbxLabel + "quay"
	applySnapshot(hosted, "first")
	grid = p.settle()
	if bar = strings.Split(grid, "\n")[43]; strings.Contains(bar, "Note as operator") || !strings.Contains(bar, "b Broadcast") {
		return fmt.Errorf("a PBX Line offers a note as operator\n%s", grid)
	}
	p.key(0, 'r')
	if grid = p.settle(); strings.Contains(grid, "╡Note as operator ╞") {
		return fmt.Errorf("r opened a note on a PBX Line\n%s", grid)
	}
	// Nor does a broadcast, which is a row among the calls, take a note.
	mixed := live
	mixed.Calls = append([]callSnapshot{{ID: "regroup-1", Subject: "Regroup", Participants: "operator → 2 recipients", Status: "open", Route: "Broadcast · regroup"}}, live.Calls...)
	applySnapshot(mixed, "regroup-1")
	grid = p.settle()
	if bar = strings.Split(grid, "\n")[43]; strings.Contains(bar, "Note as operator") {
		return fmt.Errorf("a broadcast offers a note as operator\n%s", grid)
	}
	p.key(0, 'r')
	if grid = p.settle(); strings.Contains(grid, "╡Note as operator ╞") {
		return fmt.Errorf("r opened a note on a broadcast\n%s", grid)
	}
	applySnapshot(live, "first")
	p.settle()

	// r opens the note for the selected call, with the keyboard in its message.
	p.key(0, 'r')
	grid = p.settle()
	for _, want := range []string{"╡Note as operator ╞", "First live call", "test-peer ⇄ another-peer", "─ What will happen ─",
		"a note in call first, marked as from " + checkOperator, "the floor stays where it is", "[ Review ▸  F9 ]"} {
		if !strings.Contains(grid, want) {
			return fmt.Errorf("the note dialog lacks %q\n%s", want, grid)
		}
	}
	if C.board_editing() == 0 {
		return fmt.Errorf("the note dialog did not take the keyboard into its message\n%s", grid)
	}
	if strings.Contains(grid, "Local line") || strings.Contains(grid, "Call ID") {
		return fmt.Errorf("the note dialog asks for the Line or the call it was opened for\n%s", grid)
	}
	// An empty note does not reach its review.
	C.board_extension_shortcut(9)
	if grid = p.settle(); !strings.Contains(grid, "Still needed: Message") || strings.Contains(grid, "Read it once more") {
		return fmt.Errorf("an empty note reached its review\n%s", grid)
	}
	// Letters typed into the message are text: r, b and q do nothing else.
	p.typeText("bring quiet rebar")
	if grid = p.settle(); !strings.Contains(grid, "bring quiet rebar") || strings.Contains(grid, "╡Compose broadcast ╞") {
		return fmt.Errorf("letters typed into the note were taken as keys\n%s", grid)
	}
	C.board_extension_shortcut(9)
	grid = p.settle()
	for _, want := range []string{"Read it once more. Apply adds it to the call.", "Message: bring quiet rebar", "[ Back ]", "[ Apply ▸  F10 ]", "─ What will happen ─"} {
		if !strings.Contains(grid, want) {
			return fmt.Errorf("the note's review lacks %q\n%s", want, grid)
		}
	}
	if strings.Contains(grid, "Still needed") || C.board_take_action() >= 0 {
		return fmt.Errorf("the review kept a warning or ran the note\n%s", grid)
	}
	// While the dialog has the keyboard, the Board's letters rest.
	p.key(0, 'b')
	if grid = p.settle(); strings.Contains(grid, "╡Compose broadcast ╞") {
		return fmt.Errorf("b opened a broadcast behind a dialog\n%s", grid)
	}
	C.board_extension_shortcut(10)
	p.settle()
	note := formIndex("Calls", "Note as operator")
	if index := int(C.board_take_action()); index != note || note < 0 || C.GoString(C.board_value(0)) != "test-live-line" ||
		C.GoString(C.board_value(1)) != "first" || C.GoString(C.board_value(3)) != "bring quiet rebar" {
		return fmt.Errorf("Apply submitted form %d with %q, %q, %q", index, C.GoString(C.board_value(0)), C.GoString(C.board_value(1)), C.GoString(C.board_value(3)))
	}
	if args, body, err := actions[note].arguments([]string{"test-live-line", "first", "", "bring quiet rebar"}); err != nil || body != "bring quiet rebar" ||
		strings.Join(args, " ") != "switchboard --note --line test-live-line --call first --by "+checkOperator {
		return fmt.Errorf("the note runs %q with %q: %v", args, body, err)
	}
	// A note that was added does not stay in the field to be added twice.
	actionStatus("Note 1 added for the check.", false, false)
	if grid = p.settle(); !strings.Contains(grid, "Note 1 added for the check.") || !strings.Contains(grid, "[ Close ]") ||
		strings.Contains(grid, "bring quiet rebar") || C.GoString(C.board_value(3)) != "" {
		return fmt.Errorf("the added note is still in its field\n%s", grid)
	}
	x, y := cellOf(grid, "[ Close ]")
	click(x+2, y)
	if grid = p.settle(); strings.Contains(grid, "╡Note as operator ╞") {
		return fmt.Errorf("Close left the note dialog open\n%s", grid)
	}
	// A failure keeps what was typed.
	p.key(0, 'r')
	p.settle()
	p.typeText("again")
	C.board_extension_shortcut(9)
	p.settle()
	C.board_extension_shortcut(10)
	p.settle()
	if int(C.board_take_action()) != note {
		return fmt.Errorf("the second note was not submitted")
	}
	actionStatus("no such call", false, true)
	if grid = p.settle(); !strings.Contains(grid, "no such call") || C.GoString(C.board_value(3)) != "again" {
		return fmt.Errorf("a refused note lost its text\n%s", grid)
	}
	p.key(27, 0)
	p.key(27, 0)
	if grid = p.settle(); strings.Contains(grid, "╡Note as operator ╞") {
		return fmt.Errorf("Esc left the note dialog open\n%s", grid)
	}

	// b opens a broadcast. Its list follows the recipients as they are typed.
	p.key(0, 'b')
	grid = p.settle()
	if !strings.Contains(grid, "╡Compose broadcast ╞") || !strings.Contains(grid, "one briefing to the Extensions you name") {
		return fmt.Errorf("b did not open a broadcast that says what will happen\n%s", grid)
	}
	x, y = cellOf(grid, "Recipients (comma-separated)")
	click(x+2, y)
	p.settle()
	p.typeText("mira, otto")
	if grid = p.settle(); !strings.Contains(grid, "one briefing to 2 Extensions: mira, otto") || !strings.Contains(grid, "asks each of them for a reply") {
		return fmt.Errorf("the broadcast's list does not follow its recipients\n%s", grid)
	}
	// F9 leads to the review of any dialog's form, F10 from there runs it.
	p.key(27, 0)
	C.board_extension_shortcut(9)
	if grid = p.settle(); !strings.Contains(grid, "Recipients (comma-separated): mira, otto") || !strings.Contains(grid, "[ Apply ▸  F10 ]") {
		return fmt.Errorf("F9 did not lead to the broadcast's review\n%s", grid)
	}
	C.board_extension_shortcut(10)
	p.settle()
	if index := int(C.board_take_action()); index != formIndex("Broadcasts", "Send local briefing") {
		return fmt.Errorf("F10 submitted form %d", index)
	}
	actionStatus("", false, false)
	p.key(27, 0)
	p.settle()

	// Create a Line has one thing to type: the keyboard is in it at once.
	C.board_toggle_view(5)
	p.settle()
	if C.board_editing() == 0 {
		return fmt.Errorf("Create a Line did not take the keyboard into its name")
	}
	p.typeText("quay")
	if grid = p.settle(); !strings.Contains(grid, "a new Line quay hosted by this workstation's PBX") || !strings.Contains(grid, "the board moves to the new Line") {
		return fmt.Errorf("Create a Line does not say what will happen\n%s", grid)
	}
	p.key(27, 0)
	p.key(27, 0)

	// A form that only reads has nothing to review: it runs at once.
	C.board_toggle_view(4)
	grid = p.settle()
	if !strings.Contains(grid, "╡Configuration ╞") || !strings.Contains(grid, "Run Doctor") || !strings.Contains(grid, "[ Run ▸  F10 ]") || strings.Contains(grid, "[ Review") {
		return fmt.Errorf("a form that only reads asks for a review\n%s", grid)
	}
	C.board_extension_shortcut(10)
	p.settle()
	if index := int(C.board_take_action()); index != formIndex("Diagnostics", "Run Doctor") {
		return fmt.Errorf("F10 on a reading form submitted %d", index)
	}
	actionStatus("", false, false)
	// A note as operator has a dialog of its own, which alone holds its
	// form: among the forms of Configuration, Calls begins with a dispute.
	grid = p.settle()
	x, y = cellOf(grid, "Section")
	click(x+2, y)
	grid = p.settle()
	// In the list a section stands inside the frame of the list.
	if x, y = cellOf(grid, "│ Calls "); x < 0 {
		return fmt.Errorf("the sections of Configuration did not open\n%s", grid)
	}
	click(x+3, y)
	if grid = p.settle(); !strings.Contains(grid, "Arbitrate local dispute") || !strings.Contains(grid, "Dispute ID") {
		return fmt.Errorf("the Calls of Configuration do not begin with a dispute\n%s", grid)
	}
	// The dialog is left on the section it opens with.
	x, y = cellOf(grid, "Section")
	click(x+2, y)
	if x, y = cellOf(p.settle(), "│ Diagnostics "); x < 0 {
		return fmt.Errorf("the sections of Configuration did not open again\n%s", p.settle())
	}
	click(x+3, y)
	if grid = p.settle(); !strings.Contains(grid, "Run Doctor") {
		return fmt.Errorf("Configuration did not go back to its diagnostics\n%s", grid)
	}
	C.board_toggle_view(4)

	// The Frame room shows every form, and a form is one set of values. The
	// note that was written and not added is still in this one: while its
	// dialog holds it, the Frame room names the job, leads to it, and draws
	// no field of the form.
	C.board_room(4)
	p.settle()
	p.key(0, '/')
	p.settle()
	p.typeText("note as operator")
	p.key(262, 0)
	grid = p.settle()
	if err := gridLacks(grid, "the Frame room on a form that a dialog holds", "Call › Note as operator… (r)",
		"Note as operator holds this form now: Note in First live call · written · not added.", "[ Open the job ▸ ]"); err != nil {
		return err
	}
	if err := gridShows(grid, "the Frame room on a form that a dialog holds", "─ What will happen ─", "─ This runs ─", "Review ▸", "Message"); err != nil {
		return err
	}
	x, y = cellOf(grid, "[ Open the job ▸ ]")
	click(x+2, y)
	if grid = p.settle(); !strings.Contains(grid, "╡Note as operator ╞") || !strings.Contains(grid, "again") {
		return fmt.Errorf("the Frame room did not lead to the note that holds its form\n%s", grid)
	}
	p.key(27, 0)
	p.key(27, 0)
	p.key(27, 0)
	C.board_room(0)
	if grid = p.settle(); strings.Contains(grid, "╡Note as operator ╞") {
		return fmt.Errorf("Esc left the note dialog open\n%s", grid)
	}
	return nil
}

// Work that was begun in a dialog and left unfinished waits in a row under
// the room. The check before this one left a note that was written and not
// added: the row is there when this one begins.
func checkJobs(screen tcell.SimulationScreen, live boardSnapshot, draw func(input) string, click func(int, int) string) error {
	p := boardProbe{draw}
	screen.SetSize(160, 44)
	C.board_room(0)
	applySnapshot(live, "first")
	rowsOf := func(grid string) []string { return strings.Split(grid, "\n") }
	// Esc leaves a text field first and closes the dialog then.
	closeDialog := func(title string) (string, error) {
		for i := 0; i < 3; i++ {
			p.key(27, 0)
			if grid := p.settle(); !strings.Contains(grid, "╡"+title+" ╞") {
				return grid, nil
			}
		}
		return "", fmt.Errorf("Esc did not close %s\n%s", title, p.settle())
	}
	// The row with the jobs is the third from the bottom, and the room ends
	// above it. Without a job the room has that row.
	stripOf := func(grid, want string) error {
		rows := rowsOf(grid)
		if !strings.HasPrefix(rows[41], " F12 Jobs  ") || !strings.Contains(rows[41], want) {
			return fmt.Errorf("the row under the room lacks %q\n%s", want, grid)
		}
		if !strings.HasPrefix(rows[40], " ╚") || !strings.HasPrefix(rows[42], " ▪ ") || !strings.HasPrefix(rows[43], " F1 Help") {
			return fmt.Errorf("the room, the hint line and the key bar are not around the jobs\n%s", grid)
		}
		return nil
	}
	noStrip := func(grid, when string) error {
		rows := rowsOf(grid)
		if strings.Contains(grid, "F12 Jobs") || !strings.HasPrefix(rows[41], " ╚") {
			return fmt.Errorf("%s: a row of jobs is on screen, or the room did not take its row back\n%s", when, grid)
		}
		return nil
	}
	// The drop mark of the first job: the second cell after its text.
	dropCell := func(grid string) (int, int) {
		row := []rune(rowsOf(grid)[41])
		for x := 11; x+2 < len(row); x++ {
			if row[x] == ' ' && row[x+1] == ' ' {
				return x + 1, 41
			}
		}
		return -1, -1
	}
	hover := func(x, y int) string {
		draw(input{x: x, y: y})
		return draw(input{x: x, y: y})
	}

	const note = "① Note in First live call · written · not added"
	grid := p.settle()
	if err := stripOf(grid, note); err != nil {
		return err
	}
	// F12 opens it as it was left, and the room has its row again.
	C.board_jobs()
	if grid = p.settle(); !strings.Contains(grid, "╡Note as operator ╞") || !strings.Contains(grid, "again") {
		return fmt.Errorf("F12 did not open the note that was left\n%s", grid)
	}
	if err := noStrip(grid, "with the note open"); err != nil {
		return err
	}
	grid, err := closeDialog("Note as operator")
	if err != nil {
		return err
	}
	if err = stripOf(grid, note); err != nil {
		return err
	}
	if hintRow := rowsOf(grid)[42]; !strings.Contains(hintRow, "Parked — Note in First live call waits in the row under the room. F12 or a click on it opens it again.") {
		return fmt.Errorf("the hint line does not say where the note went\n%s", grid)
	}
	// Under the pointer a job says what it is and shows its drop mark.
	x, y := cellOf(grid, "① Note in")
	if grid = hover(x+3, y); !strings.Contains(rowsOf(grid)[42], "Job — Note in First live call: written · not added. A click opens it where you left it.") ||
		!strings.Contains(rowsOf(grid)[41], "added ×") {
		return fmt.Errorf("a job under the pointer does not explain itself\n%s", grid)
	}
	click(x+3, y)
	if grid = p.settle(); !strings.Contains(grid, "╡Note as operator ╞") || !strings.Contains(grid, "again") {
		return fmt.Errorf("a click on the job did not open it\n%s", grid)
	}
	if grid, err = closeDialog("Note as operator"); err != nil {
		return err
	}
	// The drop mark forgets the job and what was typed for it.
	dx, dy := dropCell(grid)
	if grid = hover(dx, dy); !strings.Contains(rowsOf(grid)[42], "Drop — a click forgets Note in First live call and what was entered for it.") {
		return fmt.Errorf("the drop mark at %d,%d does not explain itself\n%s", dx, dy, grid)
	}
	click(dx, dy)
	grid = p.settle()
	if err = noStrip(grid, "after the drop mark"); err != nil {
		return err
	}
	if strings.Contains(rowsOf(grid)[42], "Parked") {
		return fmt.Errorf("the hint line still speaks of a job that was dropped\n%s", grid)
	}
	p.key(0, 'r')
	if grid = p.settle(); !strings.Contains(grid, "╡Note as operator ╞") || strings.Contains(grid, "again") {
		return fmt.Errorf("a dropped note is still in its dialog\n%s", grid)
	}
	if grid, err = closeDialog("Note as operator"); err != nil {
		return err
	}
	if err = noStrip(grid, "after an empty note"); err != nil {
		return err
	}
	// With no job in it, the Frame room shows the form itself: the same list
	// above the command line, and the call the dialog filled in.
	C.board_room(4)
	p.settle()
	p.key(0, '/')
	p.settle()
	p.typeText("note as operator")
	p.key(262, 0)
	grid = p.settle()
	_, happen := cellOf(grid, "─ What will happen ─")
	_, runs := cellOf(grid, "─ This runs ─")
	if happen < 0 || runs <= happen || !strings.Contains(grid, "yip switchboard --note --line test-live-line --call first") ||
		!strings.Contains(grid, "--by "+checkOperator) || !strings.Contains(grid, "a note in call first, marked as from "+checkOperator) ||
		strings.Contains(grid, "holds this form now") {
		return fmt.Errorf("the Frame room does not show what a note will do\n%s", grid)
	}
	p.key(27, 0)
	C.board_room(0)
	p.settle()
	// A note that is written and not added is not thrown away for the sake
	// of another call: r there shows the note, and the hint line says what
	// is in the way.
	p.key(0, 'r')
	p.settle()
	p.typeText("held")
	if grid, err = closeDialog("Note as operator"); err != nil {
		return err
	}
	const heldNote = "Note in First live call · written · not added"
	if err = stripOf(grid, "① "+heldNote); err != nil {
		return err
	}
	first := C.board_selected()
	C.board_select(1 - first)
	p.settle()
	p.key(0, 'r')
	grid = p.settle()
	if !strings.Contains(grid, "╡Note as operator ╞") || !strings.Contains(grid, "held") || !strings.Contains(grid, "First live call") ||
		!strings.Contains(rowsOf(grid)[42], "In the way — "+heldNote+" is still in this dialog. Add it or drop it from the row first.") {
		return fmt.Errorf("r on another call did not show the note that was written, or did not say that it is in the way\n%s", grid)
	}
	if grid, err = closeDialog("Note as operator"); err != nil {
		return err
	}
	C.board_select(first)
	p.settle()
	// The note is for a call of this Line. With another Line on the board
	// the job names its own, and r on a call of the same number there does
	// not move the note to it.
	elsewhere := live
	elsewhere.Line = "scratch"
	applySnapshot(elsewhere, "first")
	const noteElsewhere = "Note in First live call on test-live-line · written · not added"
	if err = stripOf(p.settle(), "① "+noteElsewhere); err != nil {
		return err
	}
	p.key(0, 'r')
	grid = p.settle()
	if !strings.Contains(rowsOf(grid)[42], "In the way — "+noteElsewhere+" is still in this dialog. Add it or drop it from the row first.") {
		return fmt.Errorf("r on another Line did not say that a note is in the way\n%s", grid)
	}
	// Its dialog does not add it there: it says which Line the note is for
	// and offers to drop it.
	if err = gridLacks(grid, "the note of another Line", "╡Note as operator ╞", "This note is for a call of the Line test-live-line, which is not on", "[ Drop this note ]"); err != nil {
		return err
	}
	if err = gridShows(grid, "the note of another Line", "Review ▸", "Apply ▸"); err != nil {
		return err
	}
	x, y = cellOf(grid, "[ Drop this note ]")
	click(x+2, y)
	grid = p.settle()
	if strings.Contains(grid, "╡Note as operator ╞") {
		return fmt.Errorf("Drop this note left the dialog open\n%s", grid)
	}
	if err = noStrip(grid, "after the note of another Line was dropped"); err != nil {
		return err
	}
	applySnapshot(live, "first")
	p.key(0, 'r')
	if grid = p.settle(); !strings.Contains(grid, "╡Note as operator ╞") || strings.Contains(grid, "held") || strings.Contains(grid, "This note is for") {
		return fmt.Errorf("a note that was dropped on another Line is still in its dialog\n%s", grid)
	}
	if grid, err = closeDialog("Note as operator"); err != nil {
		return err
	}
	if err = noStrip(grid, "after an empty note on the Line that came back"); err != nil {
		return err
	}
	// A Line on a relay takes a signed note, whose form has no field for the
	// Line. r on its call leads back into it all the same.
	signed := live
	signed.ClientDir = "member"
	applySnapshot(signed, "first")
	p.key(0, 'r')
	p.settle()
	p.typeText("sealed")
	if grid, err = closeDialog("Note as operator"); err != nil {
		return err
	}
	if err = stripOf(grid, "① Note in First live call · written · not added"); err != nil {
		return fmt.Errorf("a signed note: %w", err)
	}
	p.key(0, 'r')
	if grid = p.settle(); !strings.Contains(grid, "╡Note as operator ╞") || !strings.Contains(grid, "sealed") || strings.Contains(rowsOf(grid)[42], "In the way") {
		return fmt.Errorf("r on the call of a signed note did not lead back into it, or says that it is in its own way\n%s", grid)
	}
	if grid, err = closeDialog("Note as operator"); err != nil {
		return err
	}
	dx, dy = dropCell(grid)
	click(dx, dy)
	if err = noStrip(p.settle(), "after dropping the signed note"); err != nil {
		return err
	}
	applySnapshot(live, "first")
	p.settle()

	// Add Extension past its first page is a job. F8 leads back into it.
	submit := func(key, task int, what string) error {
		C.board_extension_shortcut(C.int(key))
		p.settle()
		if index := int(C.board_take_action()); index < 0 || actions[index].command != "@agent" || int(C.board_extension_task()) != task {
			return fmt.Errorf("%s was not submitted", what)
		}
		return nil
	}
	// Each page says which of the four steps it is, and a rail at its right
	// shows the way: a tick for a step behind, the number of the one on
	// screen, a dotted rail to those ahead.
	C.board_toggle_view(6)
	if grid = p.settle(); !strings.Contains(grid, "Step 1 of 4 · Assistant and line") || !strings.Contains(grid, "①┄┄②┄┄③┄┄④") {
		return fmt.Errorf("the first page of Add Extension does not say where it stands\n%s", grid)
	}
	x, y = cellOf(grid, "①┄┄②┄┄③┄┄④")
	if grid = hover(x+4, y); !strings.Contains(rowsOf(grid)[42], "Steps — Add Extension goes in four: 1 the assistant and its Line, 2 its workspace, 3 the review, 4 installed.") {
		return fmt.Errorf("the rail of steps does not explain itself\n%s", grid)
	}
	p.typeText("sable")
	if err = submit(9, int(C.EXT_NEXT), "the name of the Extension"); err != nil {
		return err
	}
	actionStatus("", false, false)
	if grid = p.settle(); !strings.Contains(grid, "Step 2 of 4 · Workspace for sable") || !strings.Contains(grid, "✓━━②┄┄③┄┄④") {
		return fmt.Errorf("the Extension did not reach its workspace, or the page does not say which step it is\n%s", grid)
	}
	if grid, err = closeDialog("Add Extension"); err != nil {
		return err
	}
	if err = stripOf(grid, "① Add Extension sable · step 2 of 4 · workspace to choose"); err != nil {
		return err
	}
	x, y = cellOf(grid, "① Add Extension sable")
	if grid = hover(x+3, y); !strings.Contains(rowsOf(grid)[42], "Job — Add Extension sable, step 2 of 4: workspace to choose. A click opens it where you left it.") {
		return fmt.Errorf("the hint line does not say which step the job is at\n%s", grid)
	}
	C.board_toggle_view(6)
	if grid = p.settle(); !strings.Contains(grid, "Workspace for sable") || strings.Contains(grid, "Name others will call") {
		return fmt.Errorf("F8 did not lead back into the job\n%s", grid)
	}
	if err = submit(9, int(C.EXT_REVIEW), "the review"); err != nil {
		return err
	}
	actionStatus("Create .mcp.json\nLaunch: claude", false, false)
	if grid = p.settle(); !strings.Contains(grid, "Step 3 of 4 · Review Extension") || !strings.Contains(grid, "✓━━✓━━③┄┄④") {
		return fmt.Errorf("the Extension did not reach its review, or the page does not say which step it is\n%s", grid)
	}
	if grid, err = closeDialog("Add Extension"); err != nil {
		return err
	}
	if err = stripOf(grid, "① Add Extension sable · step 3 of 4 · reviewed · to apply"); err != nil {
		return err
	}
	// A task goes on with its dialog closed. The row says so, and says when
	// it ended; such a job cannot be dropped while it works.
	C.board_jobs()
	p.settle()
	if err = submit(10, int(C.EXT_APPLY), "Apply"); err != nil {
		return err
	}
	actionStatus("Add Extension…", true, false)
	p.settle()
	C.board_toggle_view(6)
	grid = p.settle()
	if err = stripOf(grid, "① Add Extension sable · "); err != nil {
		return err
	}
	if !strings.Contains(rowsOf(grid)[41], "working") || !strings.Contains(rowsOf(grid)[42], "Still working — Add Extension sable goes on with its dialog closed.") {
		return fmt.Errorf("a task behind a closed dialog is not on the row\n%s", grid)
	}
	// Asked for another Extension meanwhile, the dialog shows the one that
	// is being added, and the hint line says to wait for it.
	asked, freeAsked := cstrings("quay", "pike")
	defer freeAsked()
	C.board_team_assistant(asked[0], asked[1])
	if grid = p.settle(); !strings.Contains(grid, "╡Add Extension ╞") || strings.Contains(grid, "pike") ||
		!strings.Contains(rowsOf(grid)[42], "In the way — Add Extension sable is still working in this dialog. Ask again when it has ended.") {
		return fmt.Errorf("another Extension was not told to wait for the one that is being added\n%s", grid)
	}
	C.board_toggle_view(6)
	grid = p.settle()
	if strings.Contains(rowsOf(grid)[41], "step") {
		return fmt.Errorf("a job whose task runs is said to stand at a step\n%s", grid)
	}
	dx, dy = dropCell(grid)
	if grid = hover(dx, dy); strings.Contains(rowsOf(grid)[41], "×") || strings.Contains(rowsOf(grid)[42], "Drop —") {
		return fmt.Errorf("a working job offers to be dropped\n%s", grid)
	}
	actionStatus("Launch: claude", false, false)
	grid = p.settle()
	if err = stripOf(grid, "① Add Extension sable · done · result to read"); err != nil {
		return err
	}
	if !strings.Contains(rowsOf(grid)[42], "Done — Add Extension sable ended with its dialog closed. F12 or a click on it shows the result.") {
		return fmt.Errorf("the hint line does not say that the task ended\n%s", grid)
	}
	// Asked for another Extension now, the dialog shows the result that was
	// not read, and the hint line says so.
	C.board_team_assistant(asked[0], asked[1])
	if grid = p.settle(); !strings.Contains(grid, "Step 4 of 4 · Installed: sable on test-live-line") || !strings.Contains(grid, "✓━━✓━━✓━━④") || !strings.Contains(grid, "[ Done ]") ||
		!strings.Contains(rowsOf(grid)[42], "In the way — Add Extension sable had a result that was not read. This dialog shows it now; ask again after it.") {
		return fmt.Errorf("the job did not open on its result, or the hint line does not say why it was shown\n%s", grid)
	}
	// On a project Line nothing is left to do here: closed, it is no job,
	// and F8 begins a new Extension.
	if grid, err = closeDialog("Add Extension"); err != nil {
		return err
	}
	if err = noStrip(grid, "after an Extension was installed on a project Line"); err != nil {
		return err
	}
	C.board_toggle_view(6)
	if grid = p.settle(); !strings.Contains(grid, "Name others will call") || strings.Contains(grid, "sable") {
		return fmt.Errorf("F8 did not begin a new Extension\n%s", grid)
	}
	// A task that failed behind its closed dialog says so.
	p.typeText("tern")
	if err = submit(9, int(C.EXT_NEXT), "the second name"); err != nil {
		return err
	}
	actionStatus("", false, false)
	p.settle()
	if err = submit(9, int(C.EXT_REVIEW), "the second review"); err != nil {
		return err
	}
	actionStatus("Review…", true, false)
	p.settle()
	C.board_toggle_view(6)
	p.settle()
	actionStatus("no such folder", false, true)
	grid = p.settle()
	if err = stripOf(grid, "① Add Extension tern · failed · reason to read"); err != nil {
		return err
	}
	if !strings.Contains(rowsOf(grid)[42], "Failed — Add Extension tern ended with its dialog closed.") {
		return fmt.Errorf("the hint line does not say that the task failed\n%s", grid)
	}
	C.board_jobs()
	if grid = p.settle(); !strings.Contains(grid, "no such folder") || !strings.Contains(grid, "Workspace for tern") {
		return fmt.Errorf("the failed job did not open on its reason\n%s", grid)
	}
	if grid, err = closeDialog("Add Extension"); err != nil {
		return err
	}
	if err = stripOf(grid, "① Add Extension tern · step 2 of 4 · workspace to choose"); err != nil {
		return err
	}
	// Where the row has no width for all of it, the step gives way first;
	// in a narrow dialog the rail does, and the page still says its step.
	C.board_room(1)
	p.settle()
	screen.SetSize(60, 24)
	if row := rowsOf(p.settle())[21]; !strings.Contains(row, "① Add Extension tern · workspace to choose") || strings.Contains(row, "step") {
		return fmt.Errorf("60 columns do not drop the step of the job first\n%s", p.settle())
	}
	screen.SetSize(44, 20)
	C.board_jobs()
	if grid = p.settle(); !strings.Contains(grid, "Step 2 of 4 · Workspace for te…") || strings.Contains(grid, "✓━━") {
		return fmt.Errorf("a narrow Add Extension does not keep its step and drop its rail\n%s", grid)
	}
	if _, err = closeDialog("Add Extension"); err != nil {
		return err
	}
	screen.SetSize(160, 44)
	C.board_room(0)
	grid = p.settle()
	if err = stripOf(grid, "① Add Extension tern · step 2 of 4 · workspace to choose"); err != nil {
		return err
	}
	dx, dy = dropCell(grid)
	click(dx, dy)
	if err = noStrip(p.settle(), "after dropping the second Extension"); err != nil {
		return err
	}
	C.board_toggle_view(6)
	if grid = p.settle(); !strings.Contains(grid, "Name others will call") || strings.Contains(grid, "tern") {
		return fmt.Errorf("a dropped Extension is still in its dialog\n%s", grid)
	}
	if _, err = closeDialog("Add Extension"); err != nil {
		return err
	}

	// A new worktree takes two tasks: the worktree is made, and the review
	// of the Extension in it follows by itself. With the dialog closed over
	// the first, the row says "working" until the second has ended, and
	// then asks for the operator once.
	C.board_toggle_view(6)
	p.settle()
	p.typeText("wren")
	if err = submit(9, int(C.EXT_NEXT), "the third name"); err != nil {
		return err
	}
	actionStatus("", false, false)
	grid = p.settle()
	x, y = cellOf(grid, "Where will this assistant work?")
	click(x+2, y)
	grid = p.settle()
	if x, y = cellOf(grid, "New worktree"); x < 0 {
		return fmt.Errorf("the list of workspaces did not open\n%s", grid)
	}
	click(x+2, y)
	grid = p.settle()
	if x, y = cellOf(grid, "New worktree path"); x < 0 {
		return fmt.Errorf("a new worktree has no field for its path\n%s", grid)
	}
	click(x+2, y)
	p.settle()
	p.typeText("../wren")
	p.key(27, 0)
	if err = submit(9, int(C.EXT_REVIEW), "the review of the worktree"); err != nil {
		return err
	}
	actionStatus("Create the worktree ../wren", false, false)
	if grid = p.settle(); !strings.Contains(grid, "Step 3 of 4 · Review worktree") || !strings.Contains(grid, "wren on test-live-line") || !strings.Contains(grid, "Create worktree ▸  F10") {
		return fmt.Errorf("the worktree did not reach its review\n%s", grid)
	}
	if err = submit(10, int(C.EXT_APPLY), "Create worktree"); err != nil {
		return err
	}
	actionStatus("Add Extension…", true, false)
	p.settle()
	C.board_toggle_view(6)
	// The row turns a spinner before the word.
	working := func(when string) error {
		grid = p.settle()
		if err := stripOf(grid, "① Add Extension wren · "); err != nil {
			return fmt.Errorf("%s: %w", when, err)
		}
		if job := rowsOf(grid)[41]; !strings.Contains(job, "working") || strings.Contains(job, "done") || strings.Contains(job, "review") {
			return fmt.Errorf("%s: the row does not say that the job is working\n%s", when, grid)
		}
		return nil
	}
	if err = working("while the worktree is made"); err != nil {
		return err
	}
	actionStatus("Worktree created", false, false)
	if err = working("between the worktree and its review"); err != nil {
		return err
	}
	if index := int(C.board_take_action()); index < 0 || actions[index].command != "@agent" || int(C.board_extension_task()) != int(C.EXT_REVIEW) {
		return fmt.Errorf("the review did not follow the worktree by itself")
	}
	actionStatus("Add Extension…", true, false)
	if err = working("while the review that follows a worktree runs"); err != nil {
		return err
	}
	actionStatus("Create .mcp.json\nLaunch: claude", false, false)
	grid = p.settle()
	if err = stripOf(grid, "① Add Extension wren · done · result to read"); err != nil {
		return err
	}
	if !strings.Contains(rowsOf(grid)[42], "Done — Add Extension wren ended with its dialog closed.") {
		return fmt.Errorf("the hint line does not say that the review after the worktree ended\n%s", grid)
	}
	C.board_jobs()
	if grid = p.settle(); !strings.Contains(grid, "Step 3 of 4 · Review Extension") || !strings.Contains(grid, "Worktree created: ../wren") || !strings.Contains(grid, "Apply ▸  F10") {
		return fmt.Errorf("the job did not open on the review that followed its worktree\n%s", grid)
	}
	if grid, err = closeDialog("Add Extension"); err != nil {
		return err
	}
	if err = stripOf(grid, "① Add Extension wren · step 3 of 4 · reviewed · to apply"); err != nil {
		return err
	}
	dx, dy = dropCell(grid)
	click(dx, dy)
	if err = noStrip(p.settle(), "after dropping the third Extension"); err != nil {
		return err
	}

	// On a PBX Line an installed Extension waits to be started, until the
	// Line on the board says that it has a session. Done ends the job too.
	// The pages name the Line, which need not be the one on the board.
	installOtto := func() error {
		names, free := cstrings("quay", "otto")
		C.board_team_assistant(names[0], names[1])
		free()
		if grid = p.settle(); !strings.Contains(grid, "╡Add Extension ╞") || !strings.Contains(grid, "otto") {
			return fmt.Errorf("the Extension of a PBX Line did not open\n%s", grid)
		}
		if C.board_editing() != 0 {
			p.key(27, 0)
		}
		for _, step := range []struct {
			key, task    int
			result, page string
		}{{9, int(C.EXT_NEXT), "", "Step 2 of 4 · Workspace for otto on PBX · quay"}, {9, int(C.EXT_REVIEW), "Register the Extension", "otto on PBX · quay"},
			{10, int(C.EXT_APPLY), "Ready on PBX Line quay. Open another terminal to run yip pbx ext launch quay otto", "Installed: otto on PBX · quay"}} {
			if err = submit(step.key, step.task, "a step of the PBX Extension"); err != nil {
				return err
			}
			actionStatus(step.result, false, false)
			if grid = p.settle(); !strings.Contains(grid, step.page) {
				return fmt.Errorf("a page of the PBX Extension lacks %q\n%s", step.page, grid)
			}
		}
		if grid = p.settle(); !strings.Contains(grid, "Launch assistant") || !strings.Contains(grid, "[ Done ]") {
			return fmt.Errorf("the PBX Extension is not installed\n%s", grid)
		}
		// The command that starts it stands in a block of its own, which
		// copies it as it stands, and the sentence that leads to it stays.
		const launch = "yip pbx ext launch quay otto"
		if err = gridLacks(grid, "the launch command of an installed Extension", "Open another terminal to run", "─ Command ─", "│ "+launch); err != nil {
			return err
		}
		if x, y := cellOf(grid, "Copy command"); x < 0 {
			return fmt.Errorf("the launch command has no Copy command\n%s", grid)
		} else {
			click(x+2, y)
		}
		if grid = p.settle(); C.GoString(C.board_take_clipboard()) != launch || !strings.Contains(grid, "Copied ✓") {
			return fmt.Errorf("Copy command did not copy %q\n%s", launch, grid)
		}
		grid, err = closeDialog("Add Extension")
		return err
	}
	if err = installOtto(); err != nil {
		return err
	}
	// Another Line is on the board, so the job names its own.
	const startElsewhere = "Add Extension otto on PBX · quay · step 4 of 4 · installed · to start"
	if err = stripOf(grid, "① "+startElsewhere); err != nil {
		return err
	}
	// The Frame room shows every form, this one too. Choosing it there
	// leaves the job with its Line.
	C.board_room(4)
	p.settle()
	for _, find := range []string{"doctor", "wakeup job"} {
		p.key(0, '/')
		p.settle()
		p.typeText(find)
		p.key(262, 0)
		grid = p.settle()
	}
	if !strings.Contains(grid, "[ Open the job ▸ ]") || !strings.Contains(grid, "╡Add Extension ╞") {
		return fmt.Errorf("the Frame room did not choose Add Extension\n%s", grid)
	}
	C.board_room(0)
	if err = stripOf(p.settle(), "① "+startElsewhere); err != nil {
		return fmt.Errorf("after the Frame room chose the form of a job: %w", err)
	}
	// Asked for another Extension, the dialog shows the job all the same:
	// the hint line says what is in the way, and the Team room, which asked,
	// is not left. Asked for the same Extension again, it shows the job as
	// it was left.
	C.board_room(3)
	p.settle()
	names, free := cstrings("quay", "pike", "otto")
	C.board_team_assistant(names[0], names[1])
	grid = p.settle()
	if C.board_room_current() != 3 || !strings.Contains(grid, "Installed: otto on PBX · quay") || strings.Contains(grid, "pike") ||
		!strings.Contains(rowsOf(grid)[42], "In the way — Add Extension otto on PBX · quay · installed · to start is still in this dialog. Finish it or drop it from the row first.") {
		return fmt.Errorf("another Extension took the dialog of a job, or the hint line does not say what is in the way: room %d\n%s", int(C.board_room_current()), grid)
	}
	if _, err = closeDialog("Add Extension"); err != nil {
		free()
		return err
	}
	C.board_team_assistant(names[0], names[2])
	free()
	grid = p.settle()
	if C.board_room_current() != 0 || !strings.Contains(grid, "Installed: otto on PBX · quay") || !strings.Contains(grid, "[ Done ]") || strings.Contains(rowsOf(grid)[42], "In the way") {
		return fmt.Errorf("the same Extension did not lead back into its job, or is said to be in its own way: room %d\n%s", int(C.board_room_current()), grid)
	}
	if grid, err = closeDialog("Add Extension"); err != nil {
		return err
	}
	// F8 leads into it too, and says that it is for another Line.
	C.board_toggle_view(6)
	grid = p.settle()
	if !strings.Contains(grid, "Installed: otto on PBX · quay") ||
		!strings.Contains(rowsOf(grid)[42], "Still here — Add Extension otto on PBX · quay was begun for another Line than the one on the board. Finish it or drop it from the row to begin one here.") {
		return fmt.Errorf("F8 does not say that the job it opened is for another Line\n%s", grid)
	}
	if grid, err = closeDialog("Add Extension"); err != nil {
		return err
	}
	hosted := live
	hosted.Line = pbxLabel + "quay"
	hosted.Jacks = []boardJack{{Name: "otto", State: "unset"}}
	applySnapshot(hosted, "first")
	// On its own Line the job does not name it.
	const start = "① Add Extension otto · step 4 of 4 · installed · to start"
	if err = stripOf(p.settle(), start); err != nil {
		return fmt.Errorf("an Extension without a session: %w", err)
	}
	C.board_jobs()
	grid = p.settle()
	x, y = cellOf(grid, "[ Done ]")
	click(x+2, y)
	grid = p.settle()
	if strings.Contains(grid, "╡Add Extension ╞") {
		return fmt.Errorf("Done left the dialog open\n%s", grid)
	}
	if err = noStrip(grid, "after Done"); err != nil {
		return err
	}
	// Installed once more. The job ends when the Line shows the Extension
	// with a session. After every task the board is given the Line without
	// its Extensions for a moment: that does not bring the job back.
	if err = installOtto(); err != nil {
		return err
	}
	if err = stripOf(grid, start); err != nil {
		return err
	}
	hosted.Jacks = []boardJack{{Name: "otto", State: "contact"}}
	applySnapshot(hosted, "first")
	if err = noStrip(p.settle(), "once the Extension has a session"); err != nil {
		return err
	}
	hosted.Jacks = nil
	applySnapshot(hosted, "first")
	if err = noStrip(p.settle(), "while the Line does not list the Extension that was started"); err != nil {
		return err
	}
	applySnapshot(live, "first")
	if err = noStrip(p.settle(), "with another Line on the board after the Extension was started"); err != nil {
		return err
	}

	// Two jobs keep the order they came in, and F12 opens the newest. A
	// form that was reviewed and not applied is a job under its own name.
	p.key(0, 'b')
	p.settle()
	if C.board_editing() != 0 {
		p.key(27, 0)
	}
	C.board_extension_shortcut(9)
	if grid = p.settle(); !strings.Contains(grid, "[ Apply ▸  F10 ]") {
		return fmt.Errorf("the broadcast did not reach its review\n%s", grid)
	}
	if grid, err = closeDialog("Compose broadcast"); err != nil {
		return err
	}
	const briefing = "① Send local briefing · reviewed · to apply"
	if err = stripOf(grid, briefing); err != nil {
		return err
	}
	p.key(0, 'r')
	p.settle()
	p.typeText("later")
	if grid, err = closeDialog("Note as operator"); err != nil {
		return err
	}
	if err = stripOf(grid, briefing); err != nil {
		return err
	}
	second := "② Note in First live call · written · not added"
	if row := rowsOf(grid)[41]; !strings.Contains(row, second) || strings.Index(row, second) < strings.Index(row, briefing) {
		return fmt.Errorf("the second job is not after the first\n%s", grid)
	}
	C.board_jobs()
	if grid = p.settle(); !strings.Contains(grid, "╡Note as operator ╞") || strings.Contains(grid, "╡Compose broadcast ╞") {
		return fmt.Errorf("F12 did not open the newest job\n%s", grid)
	}
	if _, err = closeDialog("Note as operator"); err != nil {
		return err
	}
	// A narrower terminal cuts the jobs, and a still narrower one counts
	// those it has no width for. Under twelve rows there is no row for them.
	screen.SetSize(80, 24)
	grid = p.settle()
	if row := rowsOf(grid)[21]; !strings.Contains(row, "① Send local briefi… · review…") || !strings.Contains(row, "② Note in First liv… · writte…") {
		return fmt.Errorf("80 columns do not show both jobs, cut\n%s", grid)
	}
	// The Board keeps its panes where a very small terminal pushed them, so
	// the smallest sizes are tried in a room whose panes are always placed.
	screen.SetSize(160, 44)
	C.board_room(1)
	p.settle()
	screen.SetSize(44, 16)
	grid = p.settle()
	if row := rowsOf(grid)[14]; !strings.Contains(row, "① Send local brief…  ") || !strings.Contains(row, "+1 more") || strings.Contains(row, "②") {
		return fmt.Errorf("44 columns do not count the job they have no width for\n%s", grid)
	}
	// The key bar holds Help, the rooms it has the width for, and Quit.
	if bar := strings.TrimRight(rowsOf(grid)[15], " "); bar != " F1 Help  F2 Board  F3 Exchange  │   q Quit" {
		return fmt.Errorf("44 columns: the key bar is %q\n%s", bar, grid)
	}
	screen.SetSize(80, 11)
	if grid = p.settle(); strings.Contains(grid, "Jobs") {
		return fmt.Errorf("eleven rows spend one on the jobs\n%s", grid)
	}
	screen.SetSize(160, 44)
	C.board_room(0)
	grid = p.settle()
	for i := 0; i < 2; i++ {
		dx, dy = dropCell(grid)
		click(dx, dy)
		grid = p.settle()
	}
	if err = noStrip(grid, "after dropping both jobs"); err != nil {
		return err
	}
	// A broadcast that was reviewed belongs to the Line it was reviewed on.
	// When another Line comes onto the board it goes, and the hint line
	// says so.
	p.key(0, 'b')
	p.settle()
	if C.board_editing() != 0 {
		p.key(27, 0)
	}
	C.board_extension_shortcut(9)
	p.settle()
	if grid, err = closeDialog("Compose broadcast"); err != nil {
		return err
	}
	if err = stripOf(grid, briefing); err != nil {
		return err
	}
	applySnapshot(elsewhere, "first")
	grid = p.settle()
	if err = noStrip(grid, "after the Line of a reviewed broadcast left the board"); err != nil {
		return err
	}
	if !strings.Contains(rowsOf(grid)[42], "Dropped — a broadcast that was reviewed for the Line test-live-line and not sent.") {
		return fmt.Errorf("the hint line does not say that a reviewed broadcast went with its Line\n%s", grid)
	}
	applySnapshot(live, "first")
	p.settle()
	// What a broadcast answered stays to be read, whichever Line comes.
	p.key(0, 'b')
	p.settle()
	if C.board_editing() != 0 {
		p.key(27, 0)
	}
	C.board_extension_shortcut(9)
	p.settle()
	C.board_extension_shortcut(10)
	p.settle()
	if index := int(C.board_take_action()); index != formIndex("Broadcasts", "Send local briefing") {
		return fmt.Errorf("the broadcast was not submitted: form %d", index)
	}
	actionStatus("Send local briefing…", true, false)
	p.settle()
	C.board_toggle_view(12)
	p.settle()
	actionStatus("no such Extension", false, true)
	const unsent = "① Send local briefing · failed · reason to read"
	if err = stripOf(p.settle(), unsent); err != nil {
		return err
	}
	applySnapshot(elsewhere, "first")
	if err = stripOf(p.settle(), unsent); err != nil {
		return fmt.Errorf("with another Line on the board: %w", err)
	}
	C.board_jobs()
	if grid = p.settle(); !strings.Contains(grid, "╡Compose broadcast ╞") || !strings.Contains(grid, "no such Extension") {
		return fmt.Errorf("the reason a broadcast failed was lost with its Line\n%s", grid)
	}
	if grid, err = closeDialog("Compose broadcast"); err != nil {
		return err
	}
	if err = noStrip(grid, "after the reason was read"); err != nil {
		return err
	}
	applySnapshot(live, "first")
	p.settle()

	// A plan for a Trunk that the PBX keeps is a job the board cannot drop.
	C.board_toggle_view(18)
	grid = p.settle()
	x, y = cellOf(grid, "[ Status ]")
	if !strings.Contains(grid, "╡Bring this Line onto a Trunk ╞") || x < 0 {
		return fmt.Errorf("the Trunk dialog did not open\n%s", grid)
	}
	click(x+2, y)
	p.settle()
	if index := int(C.board_take_action()); index < 0 || actions[index].command != "@trunk" || C.board_extension_task() != C.EXT_INSPECT {
		return fmt.Errorf("Status was not submitted")
	}
	// The answer comes with the dialog closed. The plan it tells of is the
	// PBX's: read or unread, the board cannot drop it.
	actionStatus("Bring this Line onto a Trunk…", true, false)
	p.settle()
	C.board_toggle_view(18)
	p.settle()
	actionStatus("Local routing\nPending plan 7f3a", false, false)
	grid = p.settle()
	if err = stripOf(grid, "① Trunk for test-live-line · done · result to read"); err != nil {
		return err
	}
	dx, dy = dropCell(grid)
	if grid = hover(dx, dy); strings.Contains(rowsOf(grid)[41], "×") || strings.Contains(rowsOf(grid)[42], "Drop —") {
		return fmt.Errorf("an unread result offers to drop a plan that the PBX keeps\n%s", grid)
	}
	C.board_jobs()
	if grid = p.settle(); !strings.Contains(grid, "Resume pending plan") {
		return fmt.Errorf("the Trunk dialog does not offer the pending plan\n%s", grid)
	}
	// Reading the local archive says nothing of the plan, which stays.
	x, y = cellOf(grid, "Read local history")
	click(x+2, y)
	grid = p.settle()
	if x, y = cellOf(grid, "[ Open local archive ]"); x < 0 {
		return fmt.Errorf("the Trunk dialog does not offer its local archive\n%s", grid)
	}
	click(x+2, y)
	p.settle()
	if index := int(C.board_take_action()); index < 0 || C.board_extension_task() != C.TRUNK_ARCHIVE {
		return fmt.Errorf("Open local archive was not submitted")
	}
	actionStatus("Archived calls: none", false, false)
	if grid = p.settle(); !strings.Contains(grid, "Archived calls: none") || !strings.Contains(grid, "Resume pending plan") {
		return fmt.Errorf("the local archive made the board forget a plan that the PBX keeps\n%s", grid)
	}
	if grid, err = closeDialog("Bring this Line onto a Trunk"); err != nil {
		return err
	}
	if err = stripOf(grid, "① Trunk for test-live-line · plan prepared · to resume or cancel"); err != nil {
		return err
	}
	dx, dy = dropCell(grid)
	if grid = hover(dx, dy); strings.Contains(rowsOf(grid)[41], "×") {
		return fmt.Errorf("a plan that the PBX keeps offers to be dropped\n%s", grid)
	}
	x, y = cellOf(grid, "① Trunk for")
	click(x+3, y)
	grid = p.settle()
	x, y = cellOf(grid, "[ Cancel preparation ]")
	if x < 0 {
		return fmt.Errorf("the job did not open the Trunk dialog on its plan\n%s", grid)
	}
	click(x+2, y)
	p.settle()
	if index := int(C.board_take_action()); index < 0 || C.board_extension_task() != C.TRUNK_CANCEL {
		return fmt.Errorf("Cancel preparation was not submitted")
	}
	actionStatus("Preparation ended. Local routing stays.", false, false)
	p.settle()
	if grid, err = closeDialog("Bring this Line onto a Trunk"); err != nil {
		return err
	}
	if err = noStrip(grid, "after the plan was cancelled"); err != nil {
		return err
	}

	// Line status stands at the right once the Transcript keeps 56 columns
	// beside it. One column short of that it stands under Calls.
	screen.SetSize(131, 44)
	grid = p.settle()
	if top := rowsOf(grid)[2]; !strings.Contains(top, "╡Calls ╞") || !strings.Contains(top, "╡Transcript ╞") || strings.Contains(top, "╡Line status ╞") ||
		!strings.Contains(grid, " ╔═╡█╞══╡Line status ╞") {
		return fmt.Errorf("131 columns do not put Line status under Calls\n%s", grid)
	}
	screen.SetSize(132, 44)
	grid = p.settle()
	if top := rowsOf(grid)[2]; !strings.Contains(top, "╡Calls ╞") || !strings.Contains(top, "╡Transcript ╞") || !strings.Contains(top, "╡Line status ╞") {
		return fmt.Errorf("132 columns do not put Line status at the right\n%s", grid)
	}
	screen.SetSize(160, 44)
	p.settle()
	return nil
}

// The Exchange shows the Extensions of the Line as jacks in the cabinet of
// their workstation, its open calls as cords, and the Lines kept on this
// workstation. What is selected has a card at the right, and the buttons of
// the card open the dialogs that act on it.
func checkExchange(screen tcell.SimulationScreen, live boardSnapshot, draw func(input) string, click func(int, int) string) error {
	p := boardProbe{draw}
	screen.SetSize(160, 44)
	now := time.Now().Unix()
	room := boardSnapshot{
		Line: "harbour", Lines: []string{"harbour", "scratch"}, PBXLines: []string{pbxLabel + "quay"},
		Extensions: []string{"juno", "mira", "otto"}, Recent: []string{"mira"},
		Jacks: []boardJack{
			{Name: "juno", State: "quiet"},
			{Name: "mira", Assistant: "Claude Code", Wake: "Channels verified for this session", Folder: "~/work/harbour-mira",
				Branch: "mira/scheduler", Busy: "running the suite", State: "contact", Contact: now - 16},
			{Name: "otto", Assistant: "Codex", Profile: "night", Wake: "Codex session live; delivering to its chat", State: "quiet", Contact: now - 2*3600 - 60},
		},
		LineCards: []boardLineCard{{Name: "harbour", Kind: "project", Extensions: 3}, {Name: "scratch", Kind: "relay", Extensions: 1},
			{Name: pbxLabel + "quay", Kind: "trunk", Extensions: 5}},
		Calls: []callSnapshot{
			{ID: "0007-scheduler", Subject: "Scheduler change needs a second pair of eyes", Status: "open", Floor: "otto", Participants: "mira ⇄ otto",
				Route: "Local call", Turns: 3, Last: now - 130},
			{ID: "broadcast:regroup-1", Subject: "Regroup before the cut", Status: "open", Participants: "operator → 2 recipients",
				Route: "Broadcast · regroup", Progress: "0/2 read · 0 replied", Last: now - 60},
			{ID: "0003-old", Subject: "An old matter", Status: "resolved", Participants: "mira ⇄ juno", Route: "Local call"},
		},
		RoadmapData: []boardRoadmap{{Agent: "mira", Arc: "Scheduler stall", Note: "second variant is compiling", Stations: []boardStation{
			{ID: "find", Name: "Find it", Status: "passed"}, {ID: "fix", Name: "Fix the lost wakeup", Status: "active"}, {ID: "land", Name: "Land it"}}}},
		BayData: []boardBayData{{Name: "mac", State: "held", Holder: "mira", Reason: "kernel suite", Expires: now + 2*3600 + 600,
			Queue: []struct{ Owner, State string }{{"otto", "queued"}}}, {Name: "bench", State: "free"}},
		Kept: &boardKept{Extension: "mira", Files: []struct{ Name, What, Git string }{{".mcp.json", "its connection to Yip", "hidden"},
			{".claude/settings.local.json", "its hooks", "hidden"}, {"CLAUDE.local.md", "its instructions", "hidden"}}},
	}
	applySnapshot(room, "0007-scheduler")
	C.board_room(1)
	grid := p.settle()
	rows := strings.Split(grid, "\n")
	if C.board_room_current() != 1 || !strings.Contains(rows[1], "Exchange") || !strings.Contains(rows[43], "F3 Exchange") || !strings.Contains(rows[43], "n New Line") {
		return fmt.Errorf("the Exchange did not open\n%s", grid)
	}
	lacks := func(grid, what string, wants ...string) error {
		for _, want := range wants {
			if !strings.Contains(grid, want) {
				return fmt.Errorf("%s lacks %q\n%s", what, want, grid)
			}
		}
		return nil
	}
	shows := func(grid, what string, bad ...string) error {
		for _, word := range bad {
			if strings.Contains(grid, word) {
				return fmt.Errorf("%s shows %q\n%s", what, word, grid)
			}
		}
		return nil
	}
	// A click on a text that is on the screen.
	press := func(label string) error {
		x, y := cellOf(p.settle(), label)
		if x < 0 {
			return fmt.Errorf("no %q on the screen\n%s", label, p.settle())
		}
		click(x+2, y)
		return nil
	}
	// One cabinet for a Line on one workstation, a jack for each Extension
	// with its lamp and the cords in it, the open calls, the Lines.
	if err := lacks(grid, "the Exchange", "╡Exchange · harbour ╞", "WORKSTATIONS", "this Line is on one workstation", "┌─ this workstation ─", "3 Extensions",
		"○ juno", "mira ① ◆", "otto ①", "◆ holds a machine", "Claude Code", "in contact", "quiet 2 h", "CORDS", "BETWEEN", "TURNS", "LAST", "mira ⇄ otto", "otto ◀", "2 min",
		"◎", "operator → 2 recipients", "0/2 read", "LINES ON THIS WORKSTATION", "▸ harbour", "project Line · this workstation only",
		"scratch    project Line · on a Trunk to its team", "quay       PBX Line · on a Trunk to its team", "5 Extensions", "on the board",
		"[ + Add Extension  F8 ]", "[ + New Line  n ]", "[ Bring this Line onto a Trunk…  t ]"); err != nil {
		return err
	}
	// A call that is closed is not a cord, and a Line on one workstation has
	// no route to tell and no server to name.
	if err := shows(grid, "the Exchange", "An old matter", "ROUTE", "PBX · quay", "CENTRAL OFFICE", "RELAY", "TRUNK", "╤"); err != nil {
		return err
	}
	// A narrower terminal has no width for the name of the third button: it
	// says Trunk there, and the frame cuts no button.
	screen.SetSize(108, 44)
	narrow := p.settle()
	if err := lacks(narrow, "the Exchange at 108 columns", "[ + Add Extension  F8 ]  [ + New Line  n ]  [ Trunk…  t ]  "); err != nil {
		return err
	}
	if err := shows(narrow, "the Exchange at 108 columns", "Bring this Line onto a Trunk…  t", "Advanced ▸"); err != nil {
		return err
	}
	// Between the two the row has the width for Advanced only beside the
	// short name. The link is worth more than the long one.
	screen.SetSize(140, 44)
	between := p.settle()
	if footer := strings.Split(between, "\n")[40]; !strings.Contains(footer, "[ + New Line  n ]  [ Trunk…  t ]  ") || !strings.Contains(footer, "[ Advanced ▸ ]  ║ ║") {
		return fmt.Errorf("the Exchange at 140 columns does not make room for Advanced\n%s", between)
	}
	screen.SetSize(160, 44)
	grid = p.settle()
	// The card begins with the first Extension. It leaves out what the Line does not say.
	if err := lacks(grid, "the card of an Extension the Line knows little of", "╡Extension ╞", "one assistant's seat on a Line", "Workstation", "this one",
		"more than 3 minutes ago", "[ Settings… ]", "[ Remove… ]"); err != nil {
		return err
	}
	if err := shows(grid, "the card of an Extension the Line knows little of", "Woken by", "Assistant  ", "NOW", "[ Launch… ]", "[ Roadmap ]",
		"HOLDS", "WAITS FOR", "WHAT YIP KEEPS"); err != nil {
		return err
	}
	// A folder is read for the Extension whose card is open, when it has one.
	if wanted := C.GoString(C.board_kept_wanted()); wanted != "" {
		return fmt.Errorf("the card of an Extension without a folder asks for the folder of %q", wanted)
	}
	// The arrow keys move through the jacks, then the cords, then the Lines.
	p.key(262, 0)
	grid = p.settle()
	if err := lacks(grid, "the card of an Extension in contact", "Claude Code", "~/work/harbour-mira", "mira/scheduler", "Woken by", "Channels verified for this",
		"s ago", "SAYS IT IS BUSY WITH", "running the suite", "NOW", "Fix the lost wakeup", "Scheduler stall · station 2 of 3", "second variant is compiling",
		"① with otto · floor otto", "[ Roadmap ]", "[ Open call ① ]", "HOLDS", "◆ mac · 2 h left", "kernel suite",
		"WHAT YIP KEEPS IN ITS FOLDER", ".mcp.json", "its connection to Yip", ".claude/settings.local.json", "its hooks", "CLAUDE.local.md",
		"All 3 are hidden from Git."); err != nil {
		return err
	}
	if err := shows(grid, "the card of an Extension in contact", "WAITS FOR", "· hidden from Git"); err != nil {
		return err
	}
	if wanted := C.GoString(C.board_kept_wanted()); wanted != "mira" {
		return fmt.Errorf("the card of mira asks for the folder of %q", wanted)
	}
	// What the keys selected is pointed at while nothing is under the
	// pointer: the line above the key bar says what it is and what Enter
	// does, and its end says that F1 leads to the word.
	hintOf := func(grid string) string { return strings.TrimRight(strings.Split(grid, "\n")[42], " ") }
	if hint := hintOf(grid); !strings.HasPrefix(hint, " ▪ Extension — one assistant's seat on a Line. Enter opens the roadmap it posted.") || !strings.HasSuffix(hint, "  F1 Extension") {
		return fmt.Errorf("the hint line does not say what the keys selected: %q\n%s", hint, grid)
	}
	// A reading made for another Extension does not appear on this card.
	stale := room
	stale.Kept = &boardKept{Extension: "juno", Files: room.Kept.Files}
	applySnapshot(stale, "0007-scheduler")
	if err := shows(p.settle(), "the card of mira while the folder read is another's", "WHAT YIP KEEPS", ".mcp.json"); err != nil {
		return err
	}
	applySnapshot(room, "0007-scheduler")
	p.settle()
	p.key(262, 0)
	grid = p.settle()
	if err := lacks(grid, "the card of a profile seat", "night (a Codex profile", "2 h ago", "① with mira · its turn", "WAITS FOR", "◇ mac · place 1 in the queue"); err != nil {
		return err
	}
	// What was read for one Extension is not shown for another.
	if err := shows(grid, "the card of a profile seat", "HOLDS", "WHAT YIP KEEPS"); err != nil {
		return err
	}
	// It posted no roadmap, so Enter is not promised one.
	if hint := hintOf(grid); !strings.HasPrefix(hint, " ▪ Extension — one assistant's seat on a Line. Its card says where it works and what it is in.") {
		return fmt.Errorf("the hint line promises a roadmap of an Extension that posted none: %q", hint)
	}
	// F1 opens the book at the word. While the book has the keyboard the
	// line is the book's; closed, the selection is pointed at again.
	C.board_help()
	if book := p.settle(); !strings.Contains(book, "╡Phrase book ╞") || !strings.Contains(book, "▸ Extension ") || strings.Contains(hintOf(book), "one assistant's seat") {
		return fmt.Errorf("F1 on an Extension the keys selected did not open the book at its word\n%s", book)
	}
	C.board_help()
	if hint := hintOf(p.settle()); !strings.HasPrefix(hint, " ▪ Extension — ") || !strings.HasSuffix(hint, "  F1 Extension") {
		return fmt.Errorf("the selection is not pointed at after the book closed: %q", hint)
	}
	p.key(262, 0)
	grid = p.settle()
	if hint := hintOf(grid); !strings.HasPrefix(hint, " ▪ Cord — an open call between two Extensions. Enter opens it on the Board.") || !strings.HasSuffix(hint, "  F1 Cord") {
		return fmt.Errorf("the hint line does not say that a cord is selected: %q", hint)
	}
	if err := lacks(grid, "the card of a cord", "╡Cord ╞", "an open call between two Extensions", "otto owes the next turn", "Turns", "Last entry", "[ Open on the Board ]"); err != nil {
		return err
	}
	if wanted := C.GoString(C.board_kept_wanted()); wanted != "" {
		return fmt.Errorf("the card of a cord asks for the folder of %q", wanted)
	}
	// Enter opens the cord on the Board.
	p.key(13, 0)
	if grid = p.settle(); C.board_room_current() != 0 || C.board_selected() != 0 || !strings.Contains(grid, "Scheduler change needs a second pair of eyes") {
		return fmt.Errorf("Enter on a cord did not open its call on the Board\n%s", grid)
	}
	C.board_room(1)
	p.settle()
	// The button of the card does the same.
	if err := press("[ Open on the Board ]"); err != nil {
		return err
	}
	if grid = p.settle(); C.board_room_current() != 0 || C.board_selected() != 0 {
		return fmt.Errorf("the button of a cord's card did not open its call on the Board\n%s", grid)
	}
	C.board_room(1)
	p.settle()
	p.key(262, 0)
	grid = p.settle()
	if err := lacks(grid, "the card of a broadcast", "╡Cord ╞", "one message to several Extensions", "regroup", "0/2 read · 0 replied"); err != nil {
		return err
	}
	if hint := hintOf(grid); !strings.HasPrefix(hint, " ▪ Broadcast — one message to several Extensions. It stays here until each of them has answered it.") {
		return fmt.Errorf("the hint line does not say that a broadcast is selected: %q", hint)
	}
	p.key(262, 0)
	grid = p.settle()
	if hint := hintOf(grid); !strings.HasPrefix(hint, " ▪ Line — a named meeting place for assistants. This is the one on the board.") || !strings.HasSuffix(hint, "  F1 Line") {
		return fmt.Errorf("the hint line does not say that the Line on the board is selected: %q", hint)
	}
	C.board_help()
	if book := p.settle(); !strings.Contains(book, "╡Phrase book ╞") || !strings.Contains(book, "▸ Line ") {
		return fmt.Errorf("F1 on a Line the keys selected did not open the book at its word\n%s", book)
	}
	C.board_help()
	grid = p.settle()
	if err := lacks(grid, "the card of the Line on the board", "╡Line ╞", "a named meeting place", "this workstation only", "Open calls", "This Line is on the board."); err != nil {
		return err
	}
	// It is on the board already: its card does not offer to bring it there.
	if err := shows(grid, "the card of the Line on the board", "[ Bring it onto the board ]"); err != nil {
		return err
	}
	p.key(262, 0)
	grid = p.settle()
	if err := lacks(grid, "the card of another Line", "a project Line:", "on a Trunk to its team's", "1 Extension", "[ Bring it onto the board ]"); err != nil {
		return err
	}
	if hint := hintOf(grid); !strings.HasPrefix(hint, " ▪ Line — a named meeting place for assistants. Enter brings this one onto the board.") {
		return fmt.Errorf("the hint line does not say what Enter does with another Line: %q", hint)
	}
	// Enter brings that Line onto the board, as the Line picker does.
	p.key(13, 0)
	p.settle()
	if index := int(C.board_take_action()); index != formIndex("Manage Lines", "View another line") || C.GoString(C.board_value(0)) != "scratch" {
		return fmt.Errorf("Enter on a Line submitted form %d with %q", index, C.GoString(C.board_value(0)))
	}
	actionStatus("", false, false)
	p.settle()
	// The button of the card does the same.
	{
		x, y := cellOf(p.settle(), "[ Bring it onto the board ]")
		click(x+2, y)
		p.settle()
		if index := int(C.board_take_action()); index != formIndex("Manage Lines", "View another line") || C.GoString(C.board_value(0)) != "scratch" {
			return fmt.Errorf("the button of a Line's card submitted form %d with %q", index, C.GoString(C.board_value(0)))
		}
		actionStatus("", false, false)
		p.settle()
	}
	// A PBX Line that the PBX no longer lists is kept in the list. Its card
	// offers nothing, the line does not promise that Enter brings it onto
	// the board, and Enter does nothing.
	{
		lost := room
		lost.LineCards = append(append([]boardLineCard{}, room.LineCards...), boardLineCard{Name: pbxLabel + "old", Kind: "gone"})
		applySnapshot(lost, "0007-scheduler")
		p.settle()
		p.key(262, 0)
		p.key(262, 0)
		gone := p.settle()
		if err := lacks(gone, "the card of a Line the PBX no longer lists", "╡Line ╞", "a PBX Line that this", "longer lists", "not found on this workstation"); err != nil {
			return err
		}
		if err := shows(gone, "the card of a Line the PBX no longer lists", "[ Bring it onto the board ]"); err != nil {
			return err
		}
		if hint := hintOf(gone); !strings.HasPrefix(hint, " ▪ Line — a named meeting place for assistants. This workstation's PBX no longer lists this one.") {
			return fmt.Errorf("the hint line of a Line the PBX no longer lists: %q", hint)
		}
		p.key(13, 0)
		p.settle()
		if index := int(C.board_take_action()); index >= 0 {
			return fmt.Errorf("Enter on a Line the PBX no longer lists submitted form %d", index)
		}
		applySnapshot(room, "0007-scheduler")
		p.settle()
	}

	// n makes a new Line and t brings this one onto a Trunk.
	p.key(0, 'n')
	if grid = p.settle(); !strings.Contains(grid, "╡Create a Line ╞") {
		return fmt.Errorf("n did not open Create a Line\n%s", grid)
	}
	p.key(27, 0)
	p.key(27, 0)
	if grid = p.settle(); strings.Contains(grid, "╡Create a Line ╞") || C.board_room_current() != 1 {
		return fmt.Errorf("Esc did not lead from the dialog back to the Exchange\n%s", grid)
	}
	p.key(0, 't')
	if grid = p.settle(); !strings.Contains(grid, "╡Bring this Line onto a Trunk ╞") {
		return fmt.Errorf("t did not open the Trunk dialog\n%s", grid)
	}
	C.board_toggle_view(18)
	p.settle()

	// The buttons of a card open the dialog for the Extension it shows.
	// Advanced, at the right end of the footer, leads to the Frame room with
	// the shelves of Lines open, the others shut and the search emptied.
	C.board_room(4)
	p.settle()
	p.key(0, '/')
	p.settle()
	p.typeText("parcel")
	if grid = p.settle(); !strings.Contains(grid, "MOVE FILES BETWEEN WORKSTATIONS") || strings.Contains(grid, "▸ Calls and broadcasts") {
		return fmt.Errorf("the Frame room did not search\n%s", grid)
	}
	p.key(27, 0)
	C.board_room(1)
	grid = p.settle()
	if footer := strings.Split(grid, "\n")[40]; !strings.Contains(footer, "[ Bring this Line onto a Trunk…  t ]") || !strings.Contains(footer, "[ Advanced ▸ ]  ║ ║") {
		return fmt.Errorf("Advanced is not at the right end of the footer of the Exchange\n%s", grid)
	}
	if err := press("[ Advanced ▸ ]"); err != nil {
		return err
	}
	grid = p.settle()
	if C.board_room_current() != 4 {
		return fmt.Errorf("Advanced did not lead to the Frame room\n%s", grid)
	}
	if err := lacks(grid, "the Frame room that Advanced opened from the Exchange", "▾ Lines and Extensions", "Find  [ a name, a command, a word"); err != nil {
		return err
	}
	if err := shows(grid, "the Frame room that Advanced opened from the Exchange", "MOVE FILES BETWEEN WORKSTATIONS", "▸ Lines and Extensions", "parcel"); err != nil {
		return err
	}
	// The list has the keyboard, at the first of those shelves: Enter shuts
	// it, and the others stand as Advanced left them.
	p.key(13, 0)
	grid = p.settle()
	if err := lacks(grid, "the shelves that Advanced opened from the Exchange", "▸ Lines and Extensions", "▸ Calls and broadcasts", "▾ Bays", "▾ This workstation",
		"▸ Join a Central Office by hand", "▸ Host a Central Office", "▸ Keys and authority", "▸ Move files between workstations", "▸ Health and repair"); err != nil {
		return err
	}
	// Each menu of a thing ends in the same link, for its own shelves.
	advanced := func(menu string, open, shut []string) error {
		C.board_room(0)
		x, y := cellOf(p.settle(), menu)
		if x < 0 {
			return fmt.Errorf("no menu %q", menu)
		}
		opened := click(x+1, y)
		if x, y = cellOf(opened, "Advanced ▸"); x < 0 {
			return fmt.Errorf("the menu %s has no Advanced\n%s", menu, opened)
		}
		click(x+1, y)
		grid := p.settle()
		if C.board_room_current() != 4 {
			return fmt.Errorf("Advanced in the menu %s did not lead to the Frame room\n%s", menu, grid)
		}
		// Shut the open shelves one by one, so that every head is in view.
		for i, name := range open {
			if !strings.Contains(grid, "▾ "+name) {
				return fmt.Errorf("Advanced in the menu %s did not open the shelf %s\n%s", menu, name, grid)
			}
			if i == 0 {
				p.key(13, 0)
				grid = p.settle()
			}
		}
		for _, name := range append(shut, open[0]) {
			if !strings.Contains(grid, "▸ "+name) {
				return fmt.Errorf("Advanced in the menu %s left the shelf %s open, or the list is not at its first shelf\n%s", menu, name, grid)
			}
		}
		return nil
	}
	if err := advanced("Line  Extension", []string{"Lines and Extensions", "Bays", "This workstation"},
		[]string{"Calls and broadcasts", "Join a Central Office by hand", "Host a Central Office", "Keys and authority", "Move files between workstations", "Health and repair"}); err != nil {
		return err
	}
	if err := advanced("Extension  Call", []string{"Lines and Extensions", "Move files between workstations"},
		[]string{"Calls and broadcasts", "Bays", "This workstation", "Join a Central Office by hand", "Host a Central Office", "Keys and authority", "Health and repair"}); err != nil {
		return err
	}
	if err := advanced("Call  Team", []string{"Calls and broadcasts"},
		[]string{"Lines and Extensions", "Bays", "This workstation", "Join a Central Office by hand", "Host a Central Office", "Keys and authority", "Move files between workstations",
			"Health and repair"}); err != nil {
		return err
	}
	// Two long shelves stay open here, and the last heads are below the pane.
	if err := advanced("Team  View", []string{"Join a Central Office by hand", "Host a Central Office", "Keys and authority"},
		[]string{"Lines and Extensions", "Calls and broadcasts", "Bays", "This workstation"}); err != nil {
		return err
	}
	C.board_room(1)
	p.settle()
	// A selection made with a click is not pointed at once the pointer has
	// left it: the line is the room's again. One made with the keys is, but
	// not under a dialog, which has the keyboard then.
	if err := press("otto ①"); err != nil {
		return err
	}
	if hint := hintOf(p.settle()); !strings.HasPrefix(hint, " ▪ Exchange — ") {
		return fmt.Errorf("a clicked selection is still pointed at with the pointer away: %q", hint)
	}
	p.key(261, 0)
	grid = p.settle()
	if hint := hintOf(grid); !strings.HasPrefix(hint, " ▪ Extension — ") {
		return fmt.Errorf("the keys moved the selection and the line does not say so: %q", hint)
	}
	// The thing under the pointer comes first, and the selection comes back
	// when the pointer has left it.
	{
		x, y := cellOf(grid, "mira ⇄ otto")
		p.draw(input{x: x + 2, y: y})
		if hint := hintOf(p.draw(input{x: x + 2, y: y})); !strings.HasPrefix(hint, " ▪ Cord — ") {
			return fmt.Errorf("the selection hides the thing under the pointer: %q", hint)
		}
		if hint := hintOf(p.settle()); !strings.HasPrefix(hint, " ▪ Extension — ") {
			return fmt.Errorf("the selection is not pointed at after the pointer left: %q", hint)
		}
		// Under an open menu the keys do not reach the room, so the line
		// does not promise what Enter does there.
		x, y = cellOf(grid, "Line  Extension")
		if menu := click(x+1, y); !strings.Contains(menu, "Create a Line…") || strings.Contains(hintOf(menu), "Extension — ") {
			return fmt.Errorf("the selection is pointed at under an open menu\n%s", menu)
		}
		p.key(27, 0)
		if hint := hintOf(p.settle()); !strings.HasPrefix(hint, " ▪ Extension — ") {
			return fmt.Errorf("the selection is not pointed at after the menu closed: %q", hint)
		}
	}
	// On another Line an Extension of the same name is another one. Nobody
	// selected it there, though the card stays with the name.
	{
		C.board_room(0)
		other := room
		other.Line = "scratch"
		applySnapshot(other, "0007-scheduler")
		C.board_room(1)
		if hint := hintOf(p.settle()); !strings.HasPrefix(hint, " ▪ Exchange — ") {
			return fmt.Errorf("an Extension of the same name on another Line is pointed at: %q", hint)
		}
		applySnapshot(room, "0007-scheduler")
		p.settle()
		p.key(261, 0)
		p.key(262, 0)
		if hint := hintOf(p.settle()); !strings.HasPrefix(hint, " ▪ Extension — one assistant's seat on a Line. Enter opens the roadmap it posted.") {
			return fmt.Errorf("the keys did not select mira again: %q", hint)
		}
	}
	// When what was selected is gone, the card moves to the first Extension.
	// Nobody selected that one, and it is not pointed at.
	without := room
	without.Extensions = []string{"juno", "otto"}
	without.Jacks = []boardJack{room.Jacks[0], room.Jacks[2]}
	applySnapshot(without, "0007-scheduler")
	if moved := p.settle(); !strings.HasPrefix(hintOf(moved), " ▪ Exchange — ") || !strings.Contains(moved, "more than 3 minutes ago") {
		return fmt.Errorf("the card moved by itself and the line points at where it went\n%s", moved)
	}
	applySnapshot(room, "0007-scheduler")
	p.settle()
	p.key(262, 0)
	p.settle()
	p.key(0, 'n')
	if under := p.settle(); !strings.Contains(under, "╡Create a Line ╞") || strings.Contains(hintOf(under), "Extension — ") {
		return fmt.Errorf("the selection is pointed at under a dialog\n%s", under)
	}
	p.key(27, 0)
	p.key(27, 0)
	// The keys left mira selected, and pointed at.
	if hint := hintOf(p.settle()); !strings.HasPrefix(hint, " ▪ Extension — one assistant's seat on a Line. Enter opens the roadmap it posted.") {
		return fmt.Errorf("the selection is not pointed at after the dialog closed: %q", hint)
	}
	if err := press("[ Remove… ]"); err != nil {
		return err
	}
	grid = p.settle()
	if err := lacks(grid, "the removal the Exchange opened", "╡Manage Agents ╞", "Agent name", "[ mira", "is taken off the Line harbour"); err != nil {
		return err
	}
	// A removal that was reviewed is a job. The card that opened it leads
	// back into it. The card of another Extension is shown the job as well,
	// and the hint line says what is in the way.
	jobsRow := func(grid string) string { return strings.Split(grid, "\n")[41] }
	hintRow := func(grid string) string { return strings.Split(grid, "\n")[42] }
	// A review shows the values as text: "Agent name: mira".
	C.board_extension_shortcut(9)
	if grid = p.settle(); !strings.Contains(grid, "Agent name: mira") {
		return fmt.Errorf("the removal did not reach its review\n%s", grid)
	}
	C.board_toggle_view(8)
	if grid = p.settle(); !strings.Contains(jobsRow(grid), "① Remove agent · reviewed · to apply") {
		return fmt.Errorf("a reviewed removal is not on the row of jobs\n%s", grid)
	}
	// What the board has just said comes before what the keys selected.
	if !strings.HasPrefix(hintRow(grid), " ▪ Parked — ") {
		return fmt.Errorf("the selection hides what the board has just said: %q", hintRow(grid))
	}
	// The row of jobs takes a row from the room, and this card is longer than
	// its pane. Its buttons stand under it and do not scroll away with it.
	if err := press("mira ①"); err != nil {
		return err
	}
	grid = p.settle()
	// The card is the pane at the right: what a row holds after "║ ║".
	ofCard := func(row string) string {
		at := strings.LastIndex(row, "║ ║")
		if at < 0 {
			return "no card on this row"
		}
		return strings.Trim(row[at:], "║ █░")
	}
	if rows := strings.Split(grid, "\n"); ofCard(rows[38]) != "[ Roadmap ]  [ Open call ① ]" || !strings.Contains(rows[38], "║ ║  [ Roadmap ]") ||
		ofCard(rows[39]) != "[ Settings… ]  [ Remove… ]" || !strings.Contains(rows[39], "║ ║  [ Settings… ]") ||
		strings.Contains(grid, "All 3 are hidden from Git.") || ofCard(rows[36]) != "its instructions" || ofCard(rows[37]) != "" {
		return fmt.Errorf("the buttons of a card longer than its pane are not under it\n%s", grid)
	}
	// On a low and narrow terminal the card lies under the room and its
	// buttons need two rows. There they would leave the card four rows, so
	// they scroll with it: the card keeps its seven. The footer of the room
	// leaves out the button it has no width for.
	screen.SetSize(56, 29)
	low := p.settle()
	if rows := strings.Split(low, "\n"); !strings.Contains(rows[24], "║  Branch        mira/scheduler") || strings.Contains(low, "[ Settings… ]") ||
		!strings.Contains(rows[14], "║  [ + Add Extension  F8 ]  [ + New Line  n ]    ") || strings.Contains(low, "[ Trun") {
		return fmt.Errorf("a low card does not keep its rows, or the frame cuts a button\n%s", low)
	}
	for i := 0; i < 30; i++ {
		draw(input{x: 20, y: 22, wheel: -1})
	}
	low = p.settle()
	if rows := strings.Split(low, "\n"); !strings.Contains(rows[23], "║  [ Roadmap ]  [ Open call ① ]  [ Settings… ]") || !strings.Contains(rows[24], "║  [ Remove… ]") {
		return fmt.Errorf("the buttons of a low card are not at its end\n%s", low)
	}
	if err := press("[ Remove… ]"); err != nil {
		return err
	}
	if low = p.settle(); !strings.Contains(low, "Agent name: mira") {
		return fmt.Errorf("a button at the end of a low card did not lead into its job\n%s", low)
	}
	C.board_toggle_view(8)
	p.settle()
	// The key of a button that was left out works all the same.
	p.key(0, 't')
	if low = p.settle(); !strings.Contains(low, "╡Bring this Line onto a Trunk ╞") {
		return fmt.Errorf("t did not open the Trunk dialog where its button is left out\n%s", low)
	}
	C.board_toggle_view(18)
	// Narrower still, the second button goes as well.
	screen.SetSize(44, 29)
	if low = p.settle(); !strings.Contains(low, "║  [ + Add Extension  F8 ]    ") || strings.Contains(low, "[ + New") {
		return fmt.Errorf("the footer of a very narrow Exchange cuts a button\n%s", low)
	}
	p.key(0, 'n')
	if low = p.settle(); !strings.Contains(low, "╡Create a Line ╞") {
		return fmt.Errorf("n did not open Create a Line where its button is left out\n%s", low)
	}
	C.board_toggle_view(5)
	screen.SetSize(160, 44)
	p.settle()
	if err := press("[ Remove… ]"); err != nil {
		return err
	}
	if grid = p.settle(); !strings.Contains(grid, "Agent name: mira") || strings.Contains(hintRow(grid), "In the way") {
		return fmt.Errorf("the card of the same Extension did not lead back into its removal\n%s", grid)
	}
	C.board_toggle_view(8)
	if err := press("otto ①"); err != nil {
		return err
	}
	if err := press("[ Remove… ]"); err != nil {
		return err
	}
	grid = p.settle()
	if !strings.Contains(grid, "Agent name: mira") || !strings.Contains(grid, "mira is taken off the Line harbour") ||
		!strings.Contains(hintRow(grid), "In the way — Remove agent · reviewed · to apply is still in this dialog. Finish it or drop it from the row first.") {
		return fmt.Errorf("the card of another Extension took the dialog of a reviewed removal, or the hint line does not say what is in the way\n%s", grid)
	}
	C.board_toggle_view(8)
	// The removal stays with its Line. A PBX Line has no such form in Manage
	// Agents: there the job names its Line, and its dialog still shows the
	// review.
	bare := room
	bare.Line = pbxLabel + "quay"
	bare.Extensions, bare.Jacks = nil, nil
	applySnapshot(bare, "0007-scheduler")
	if grid = p.settle(); !strings.Contains(jobsRow(grid), "① Remove agent on harbour · reviewed · to apply") {
		return fmt.Errorf("a removal reviewed on another Line does not name its Line\n%s", grid)
	}
	// A review is for the Line that was on the board when it was made:
	// there is no Apply here, and F10 runs nothing.
	C.board_jobs()
	grid = p.settle()
	if err := lacks(grid, "a removal reviewed on another Line", "╡Manage Agents ╞", "Agents on PBX · quay", "Remove agent", "Local line: harbour", "Agent name: mira",
		"This was reviewed with the Line harbour on the board.", "[ Back ]"); err != nil {
		return err
	}
	if err := shows(grid, "a removal reviewed on another Line", "Apply ▸"); err != nil {
		return err
	}
	C.board_extension_shortcut(10)
	p.settle()
	if index := int(C.board_take_action()); index >= 0 {
		return fmt.Errorf("F10 applied a removal that was reviewed with another Line on the board")
	}
	C.board_toggle_view(8)
	// Back on its Line it can be applied again. The Frame room shows the same
	// form: while the dialog holds the job, it draws none of its fields.
	applySnapshot(room, "0007-scheduler")
	p.settle()
	C.board_room(4)
	p.settle()
	p.key(0, '/')
	p.settle()
	p.typeText("remove agent")
	p.key(262, 0)
	grid = p.settle()
	if err := lacks(grid, "the Frame room on a form that Manage Agents holds", "Manage Agents holds this form now: Remove agent · reviewed · to apply.", "[ Open the job ▸ ]"); err != nil {
		return err
	}
	if err := shows(grid, "the Frame room on a form that Manage Agents holds", "Agent name", "Review ▸", "Apply ▸"); err != nil {
		return err
	}
	if err := press("[ Open the job ▸ ]"); err != nil {
		return err
	}
	if err := lacks(p.settle(), "the removal back on its Line", "╡Manage Agents ╞", "Agent name: mira", "Apply ▸  F10"); err != nil {
		return err
	}
	if err := press("[ Back ]"); err != nil {
		return err
	}
	C.board_toggle_view(8)
	if grid = p.settle(); strings.Contains(grid, "F12 Jobs") {
		return fmt.Errorf("a removal that was taken back is still a job\n%s", grid)
	}
	// With the job gone the Frame room has the form. What it reviews is for
	// the Line on the board too. And the form keeps the Line it holds when
	// the board knows, as after every task, only the Line it shows.
	if err := lacks(grid, "the Frame room on the form of a job that is gone", "─ This runs ─", "--line harbour", "--as mira", "Review ▸  F9"); err != nil {
		return err
	}
	C.board_extension_shortcut(9)
	if err := lacks(p.settle(), "the review of the Frame room", "Check the values.", "Apply ▸  F10"); err != nil {
		return err
	}
	only := room
	only.Line, only.Lines = "scratch", []string{"scratch"}
	applySnapshot(only, "0007-scheduler")
	grid = p.settle()
	if err := lacks(grid, "a review of the Frame room with another Line on the board", "This was reviewed with the Line harbour on the board.", "[ Back ]", "--line harbour"); err != nil {
		return err
	}
	if err := shows(grid, "a review of the Frame room with another Line on the board", "Apply ▸", "Check the values."); err != nil {
		return err
	}
	C.board_extension_shortcut(10)
	p.settle()
	if index := int(C.board_take_action()); index >= 0 {
		return fmt.Errorf("F10 in the Frame room applied what was reviewed with another Line on the board")
	}
	if err := press("[ Back ]"); err != nil {
		return err
	}
	grid = p.settle()
	if err := lacks(grid, "a form drawn while the board knows one Line", "--line harbour", "Review ▸  F9"); err != nil {
		return err
	}
	if err := shows(grid, "a form drawn while the board knows one Line", "--line scratch"); err != nil {
		return err
	}
	applySnapshot(room, "0007-scheduler")
	C.board_room(1)
	p.settle()

	if err := press("mira ①"); err != nil {
		return err
	}
	if err := press("[ Settings… ]"); err != nil {
		return err
	}
	if err := lacks(p.settle(), "the settings the Exchange opened", "╡Extension settings ╞", "Registered extension", "[ mira"); err != nil {
		return err
	}
	// Settings that were reviewed are for the Line they were reviewed on.
	// With another Line on the board the job names its own, and its dialog
	// offers nothing to apply.
	C.board_extension_shortcut(9)
	p.settle()
	if index := int(C.board_take_action()); index != formIndex("Extension settings", "Extension settings") || int(C.board_extension_task()) != int(C.EXT_REVIEW) {
		return fmt.Errorf("the review of the settings was not submitted")
	}
	actionStatus("Keep the instructions as they are", false, false)
	if err := lacks(p.settle(), "the review of settings", "Review settings for mira", "Keep the instructions as they are", "Apply settings ▸  F10"); err != nil {
		return err
	}
	C.board_toggle_view(17)
	if grid = p.settle(); !strings.Contains(jobsRow(grid), "① Settings of mira · reviewed · to apply") {
		return fmt.Errorf("reviewed settings are not on the row of jobs\n%s", grid)
	}
	other := room
	other.Line = "scratch"
	applySnapshot(other, "0007-scheduler")
	// The change of Line is no news of the job: the hint line does not
	// announce it once more under its longer name.
	if grid = p.settle(); !strings.Contains(jobsRow(grid), "① Settings of mira on harbour · reviewed · to apply") || strings.Contains(hintRow(grid), "on harbour") {
		return fmt.Errorf("settings reviewed on another Line do not name their Line, or the hint line tells of them again\n%s", grid)
	}
	C.board_jobs()
	grid = p.settle()
	if err := lacks(grid, "settings reviewed for another Line", "╡Extension settings ╞", "This dialog was opened for the Line harbour, which is not on the", "[ Begin for this Line ]"); err != nil {
		return err
	}
	if err := shows(grid, "settings reviewed for another Line", "Review settings for", "Keep the instructions as they are", "Apply settings"); err != nil {
		return err
	}
	C.board_extension_shortcut(10)
	p.settle()
	if index := int(C.board_take_action()); index >= 0 {
		return fmt.Errorf("F10 applied settings that were reviewed for another Line")
	}
	C.board_toggle_view(17)
	p.settle()
	// An Extension of the same name on the Line you see is another one: its
	// card does not lead into that review without a word.
	if err := press("mira ①"); err != nil {
		return err
	}
	if err := press("[ Settings… ]"); err != nil {
		return err
	}
	grid = p.settle()
	if !strings.Contains(grid, "[ Begin for this Line ]") ||
		!strings.Contains(hintRow(grid), "In the way — Settings of mira on harbour · reviewed · to apply is still in this dialog. Finish it or drop it from the row first.") {
		return fmt.Errorf("the card of an Extension on another Line led into a review without a word\n%s", grid)
	}
	if err := press("[ Begin for this Line ]"); err != nil {
		return err
	}
	grid = p.settle()
	if err := lacks(grid, "settings begun anew for the Line on the board", "Local line · scratch", "Registered extension"); err != nil {
		return err
	}
	// What was in the way is gone, and the hint line no longer says it.
	if strings.Contains(hintRow(grid), "In the way") {
		return fmt.Errorf("the hint line still says that settings are in the way after they were begun anew\n%s", grid)
	}
	C.board_toggle_view(17)
	if grid = p.settle(); strings.Contains(grid, "F12 Jobs") {
		return fmt.Errorf("settings that were begun anew are still a job\n%s", grid)
	}
	applySnapshot(room, "0007-scheduler")
	screen.SetSize(160, 44)
	p.settle()

	// A PBX Line on a Trunk: a cabinet for each workstation, a route for each
	// cord, and an Extension that the board can start.
	hosted := room
	hosted.Line = pbxLabel + "quay"
	hosted.Extensions, hosted.LaunchableExtensions = []string{"kai", "mira"}, []string{"mira"}
	hosted.Jacks = []boardJack{
		{Name: "mira", Assistant: "Claude Code", Wake: "Live Channels", Folder: "~/work/quay", State: "contact", Launch: true},
		{Name: "kai", State: "unset"},
		{Name: "juno", Workstation: "lab-mac", State: "remote"},
		{Name: "bolt", Workstation: "rhel-build", State: "remote"},
	}
	hosted.Calls = []callSnapshot{
		{ID: "c1", Subject: "Release notes wording", Status: "open", Floor: "juno", Participants: "mira ⇄ juno", Route: "Workstation PBX · Trunk"},
		{ID: "c2", Subject: "A name the Line does not list", Status: "open", Participants: "mira ⇄ stranger", Route: "Workstation PBX · Trunk"}}
	hosted.PBXLamp, hosted.TrunkLamp, hosted.TrunkText = "on", "on", "connected"
	hosted.Office = &boardOffice{Address: "studio-co.example.net", Entry: 412}
	hosted.BayData = []boardBayData{{Name: "workstation", State: "held", Holder: "mira", Reason: "full build", Expires: now + 2430,
		Queue: []struct{ Owner, State string }{{"kai", "offered"}}}, {Name: "bench", State: "free"}}
	// Git treats these two files differently, so each says how.
	hosted.Kept = &boardKept{Extension: "mira", Files: []struct{ Name, What, Git string }{{".mcp.json", "its connection to Yip", "hidden"},
		{"AGENTS.md", "its instructions", "tracked"}}}
	applySnapshot(hosted, "c1")
	grid = p.settle()
	// The Central Office is named above the Trunk, and the Trunk is a bar with
	// a drop to the cabinet of each workstation.
	if err := lacks(grid, "the Exchange of a Line on a Trunk", "╡Exchange · quay ╞", "CENTRAL OFFICE  studio-co.example.net", "✓ connected · verified to entry 412",
		"the server this team shares", "each cabinet below is a workstation it links", "TRUNK ═", "═╤═", "┌─ this workstation ─", "─┴──┐", "2 Extensions on its PBX",
		"┌─ lab-mac ─", "┌─ rhel-build ─", "│ 1 Extension ", "◌ kai", "no session yet", "juno ①", "ROUTE", "juno ◀", "Trunk", "nobody", "▸ quay",
		"mira ①② ◆", "◆ holds a Bay"); err != nil {
		return err
	}
	// The older service says neither turns nor times, and this Line has its Trunk.
	if err := shows(grid, "the Exchange of a Line on a Trunk", "TURNS", "LAST", "Bring this Line onto a Trunk", "WORKSTATIONS", "RELAY", "╌", "⋯"); err != nil {
		return err
	}
	// A drop meets the top of its cabinet: the bar, the drop and the corner
	// stand in one column.
	rows = strings.Split(grid, "\n")
	for y, row := range rows {
		x := strings.Index(row, "╤")
		if x < 0 {
			continue
		}
		at := len([]rune(row[:x]))
		below, corner := []rune(rows[y+1]), []rune(rows[y+2])
		if at >= len(below) || at >= len(corner) || below[at] != '│' || corner[at] != '┴' {
			return fmt.Errorf("the Trunk's first drop does not reach its cabinet\n%s", grid)
		}
		break
	}
	if err := press("mira ①②"); err != nil {
		return err
	}
	grid = p.settle()
	if err := lacks(grid, "the card of a PBX Extension", "Live Channels", "within the last 3 minutes", "[ Launch… ]", "HOLDS", "◆ workstation · 40 min left", "full build",
		"WHAT YIP KEEPS IN ITS FOLDER", "its connection to Yip · hidden from Git", "its instructions · in the repository"); err != nil {
		return err
	}
	if err := shows(grid, "the card of a PBX Extension", "Both are", "On the Trunk"); err != nil {
		return err
	}
	if err := shows(grid, "the card of a PBX Extension", "[ Settings… ]", "[ Remove… ]"); err != nil {
		return err
	}
	if err := press("[ Launch… ]"); err != nil {
		return err
	}
	if err := lacks(p.settle(), "the launch the Exchange opened", "╡Manage Agents ╞", "Registered Extension", "[ mira"); err != nil {
		return err
	}
	// This form names no Line: it starts the Extension on the PBX Line that
	// is on the board. Its review is for the Line it was made on, and says
	// so on the row while another one is there.
	C.board_extension_shortcut(9)
	if grid = p.settle(); !strings.Contains(grid, "Registered Extension: mira") {
		return fmt.Errorf("the launch did not reach its review\n%s", grid)
	}
	C.board_toggle_view(8)
	docked := hosted
	docked.Line = pbxLabel + "dock"
	applySnapshot(docked, "c1")
	if job := strings.Split(p.settle(), "\n")[41]; !strings.Contains(job, "① Launch PBX Extension on PBX · quay · reviewed · to apply") {
		return fmt.Errorf("a launch reviewed on another PBX Line does not name its Line: %q", job)
	}
	C.board_jobs()
	grid = p.settle()
	if err := lacks(grid, "a launch reviewed on another PBX Line", "Registered Extension: mira", "This was reviewed with the Line PBX · quay on the board.", "[ Back ]"); err != nil {
		return err
	}
	if err := shows(grid, "a launch reviewed on another PBX Line", "Apply ▸"); err != nil {
		return err
	}
	C.board_extension_shortcut(10)
	p.settle()
	if index := int(C.board_take_action()); index >= 0 {
		return fmt.Errorf("F10 launched an Extension that was reviewed for another PBX Line")
	}
	if err := press("[ Back ]"); err != nil {
		return err
	}
	applySnapshot(hosted, "c1")
	p.settle()
	C.board_toggle_view(8)
	if err := press("juno ①"); err != nil {
		return err
	}
	grid = p.settle()
	if err := lacks(grid, "the card of an Extension on another workstation", "lab-mac", "It works on another workstation."); err != nil {
		return err
	}
	if err := shows(grid, "the card of an Extension on another workstation", "[ Launch… ]", "Last contact", "WHAT YIP KEEPS"); err != nil {
		return err
	}
	if wanted := C.GoString(C.board_kept_wanted()); wanted != "" {
		return fmt.Errorf("the card of an Extension on another workstation asks for the folder of %q", wanted)
	}
	if err := press("◌ kai"); err != nil {
		return err
	}
	if err := lacks(p.settle(), "the card of an Extension a Bay is offered to", "WAITS FOR", "◇ workstation · offered: it can claim it"); err != nil {
		return err
	}
	// A Trunk that is down: the bar is broken, the lamp's text says why, and
	// an empty cabinet does not invite a first Extension.
	down := hosted
	down.Jacks, down.Calls, down.Office, down.BayData, down.Kept = nil, nil, nil, nil, nil
	down.Error, down.TrunkLamp, down.TrunkText = "Trunk disconnected", "warn", "disconnected"
	applySnapshot(down, "")
	grid = p.settle()
	if err := lacks(grid, "the Exchange of a Line whose Trunk is down", "CENTRAL OFFICE  address not known here", "! disconnected", "TRUNK ╌", "╌┬╌",
		"not read: see the message above", "Not read: see the message above."); err != nil {
		return err
	}
	// What could not be read is not reported as empty.
	if err := shows(grid, "the Exchange of a Line whose Trunk is down", "F8 adds the first", "═╤═", "verified to entry", "No open calls", "Open calls"); err != nil {
		return err
	}
	// A project Line that was brought onto a Trunk: its Central Office is
	// named, its workstations hang from the Trunk, there is no second Trunk to
	// offer, and a call that names an Extension as the Trunk does is still a
	// cord in its jack.
	attached := room
	attached.LineCards = []boardLineCard{{Name: "harbour", Kind: "relay", Extensions: 3}}
	attached.Lines, attached.PBXLines = []string{"harbour"}, nil
	attached.TrunkLamp, attached.TrunkText = "on", "reached"
	attached.Office = &boardOffice{Address: "relay.example.net", Entry: 77}
	attached.BayData, attached.Kept = nil, nil
	attached.Jacks = []boardJack{
		{Name: "mira", Actor: "mira-at-atlas", Assistant: "Claude Code", Folder: "~/work/harbour-mira", State: "contact", Contact: now - 16},
		{Name: "pike", Workstation: "lab-mac", State: "remote"}}
	attached.Calls = []callSnapshot{{ID: "r1", Subject: "Across the relay", Status: "open", Floor: "pike", Participants: "mira-at-atlas ⇄ pike", Route: "Relay call"}}
	attached.RoadmapData = nil
	applySnapshot(attached, "r1")
	grid = p.settle()
	if err := lacks(grid, "the Exchange of a project Line on a Trunk", "CENTRAL OFFICE  relay.example.net", "✓ reached · verified to entry 77", "TRUNK ═",
		"═╤═", "┌─ this workstation ─", "┌─ lab-mac ─", "│ 1 Extension ", "mira ①", "pike ①", "ROUTE", "pike ◀          Trunk", "⇅ Trunk reached",
		"▸ harbour    project Line · on a Trunk to its team"); err != nil {
		return err
	}
	if err := shows(grid, "the Exchange of a project Line on a Trunk", "WORKSTATIONS", "◆", "Bring this Line onto a Trunk"); err != nil {
		return err
	}
	if err := press("mira ①"); err != nil {
		return err
	}
	if err := lacks(p.settle(), "the card of an Extension the Trunk knows by another name", "On the Trunk", "as mira-at-atlas", "① with pike · floor pike"); err != nil {
		return err
	}
	applySnapshot(hosted, "c1")
	if err := press("juno ①"); err != nil {
		return err
	}
	p.settle()
	// Stacked on a narrow terminal; on a low one the room alone.
	screen.SetSize(100, 40)
	// There the cabinets take two rows, and the bar goes on above the second.
	if err := lacks(p.settle(), "the stacked Exchange", "╡Exchange · quay ╞", "╡Extension ╞", "┌─ lab-mac ─", "═ ⋯", "⋯ ═"); err != nil {
		return err
	}
	screen.SetSize(80, 24)
	grid = p.settle()
	if !strings.Contains(grid, "╡Exchange · quay ╞") || strings.Contains(grid, "╡Extension ╞") {
		return fmt.Errorf("a low terminal does not keep the room alone\n%s", grid)
	}
	screen.SetSize(40, 10)
	if grid = p.settle(); !strings.Contains(grid, "╡Exchange") {
		return fmt.Errorf("the smallest terminal lost the Exchange\n%s", grid)
	}
	// Esc leads back to the Board.
	screen.SetSize(160, 44)
	p.key(27, 0)
	if grid = p.settle(); C.board_room_current() != 0 {
		return fmt.Errorf("Esc did not lead from the Exchange to the Board\n%s", grid)
	}
	applySnapshot(live, "first")
	p.settle()
	return nil
}

// The cell where a text begins at or right of a column, or -1, -1.
func cellFrom(grid, label string, from int) (int, int) {
	for y, row := range strings.Split(grid, "\n") {
		cells := []rune(row)
		if len(cells) <= from {
			continue
		}
		if i := strings.Index(string(cells[from:]), label); i >= 0 {
			return from + utf8.RuneCountInString(string(cells[from:])[:i]), y
		}
	}
	return -1, -1
}

func gridLacks(grid, what string, wants ...string) error {
	for _, want := range wants {
		if !strings.Contains(grid, want) {
			return fmt.Errorf("%s lacks %q\n%s", what, want, grid)
		}
	}
	return nil
}

func gridShows(grid, what string, nots ...string) error {
	for _, not := range nots {
		if strings.Contains(grid, not) {
			return fmt.Errorf("%s shows %q\n%s", what, not, grid)
		}
	}
	return nil
}

// F1 on the board that has no Line: the phrase book lies over the room, says
// what this board is, and leads to no room that the board does not have.
func checkDemoBook(draw func(input) string) error {
	p := boardProbe{draw}
	before := p.settle()
	C.board_help()
	grid := p.settle()
	if err := gridLacks(grid, "the phrase book of the demonstration board", "╡Phrase book ╞", "A demonstration board: three sample calls",
		"WORDS USED HERE", "▸ Call", "Esc Close", "Phrase book — the words of this board"); err != nil {
		return err
	}
	// 90 columns are too few for the room and the book side by side.
	if x, y := cellOf(grid, "╡Phrase book ╞"); x != 31 || y != 2 {
		return fmt.Errorf("the phrase book of a narrow board begins at (%d,%d), want (31,2)\n%s", x, y, grid)
	}
	for i := 0; i < 4; i++ {
		p.key(262, 0)
	}
	grid = p.settle()
	if err := gridLacks(grid, "the fifth word of the demonstration board", "▸ Line"); err != nil {
		return err
	}
	// The Exchange is the room of that word, and this board has none.
	if err := gridShows(grid, "the key bar of a board without the Exchange", "Enter Show"); err != nil {
		return err
	}
	p.key(13, 0)
	if grid = p.settle(); C.board_room_current() != 0 || !strings.Contains(grid, "╡Phrase book ╞") {
		return fmt.Errorf("Enter on a word without a room did something\n%s", grid)
	}
	p.key(27, 0)
	if grid = p.settle(); grid != before {
		return fmt.Errorf("Esc did not put the demonstration board back as it was\n%s", grid)
	}
	return nil
}

// The phrase book on a Line: beside the room on a wide terminal and over it on
// a narrower one, with the keys it takes and the ones it leaves alone.
func checkPhraseBook(screen tcell.SimulationScreen, live boardSnapshot, draw func(input) string, click func(int, int) string) error {
	p := boardProbe{draw}
	screen.SetSize(160, 44)
	C.board_room(0)
	applySnapshot(live, "first")
	closed := p.settle()
	statusAt, _ := cellOf(closed, "╡Line status ╞")
	if statusAt < 108 || strings.Contains(closed, "╡Phrase book ╞") {
		return fmt.Errorf("the Board before F1: Line status at column %d\n%s", statusAt, closed)
	}
	row := func(grid string, y int) string { return strings.Split(grid, "\n")[y] }

	// F1 on the Board. The book takes 52 columns and the room keeps 108.
	C.board_help()
	grid := p.settle()
	if err := gridLacks(grid, "the phrase book on the Board", "╡Phrase book ╞", "The calls of the Line on the board", "WORDS USED HERE", "▸ Call",
		"Note as operator", "OTHER WORDS ON THIS BOARD"); err != nil {
		return err
	}
	if x, y := cellOf(grid, "╡Phrase book ╞"); x != 115 || y != 2 {
		return fmt.Errorf("the phrase book begins at (%d,%d), want (115,2)\n%s", x, y, grid)
	}
	for y := 2; y < 42; y++ {
		if cells := []rune(row(grid, y)); cells[107] != ' ' || cells[108] == ' ' {
			return fmt.Errorf("row %d: the room and the book are not one column apart\n%s", y, grid)
		}
	}
	if x, _ := cellOf(grid, "╡Line status ╞"); x < 0 || x >= 107 {
		return fmt.Errorf("the Board did not make room for the phrase book: Line status at column %d\n%s", x, grid)
	}
	if err := gridLacks(row(grid, 43), "the key bar under the phrase book", "Esc Close", "↑↓ Word"); err != nil {
		return err
	}
	// Call is a word of the room on screen, and the book does not hide the room.
	if err := gridShows(row(grid, 43), "the key bar under the phrase book", "n p Call", "Enter Show"); err != nil {
		return err
	}
	if !strings.Contains(row(grid, 42), "Phrase book — the words of this board and their meaning. Esc closes it.") {
		return fmt.Errorf("the line above the key bar is not about the phrase book\n%s", grid)
	}
	// The letters of the room rest while the book has the keyboard.
	p.key(0, 'r')
	p.key(0, 'b')
	if err := gridShows(p.settle(), "the Board under the phrase book", "╡Note as operator ╞", "╡Compose broadcast ╞"); err != nil {
		return err
	}
	// A click selects a word, the arrows move on from it.
	x, y := cellFrom(grid, "Floor", 108)
	if x < 0 {
		return fmt.Errorf("the phrase book lacks the word Floor\n%s", grid)
	}
	click(x+1, y)
	if err := gridLacks(p.settle(), "a click on a word", "▸ Floor"); err != nil {
		return err
	}
	for i := 0; i < 3; i++ {
		p.key(262, 0)
	}
	grid = p.settle()
	if err := gridLacks(grid, "three words further", "▸ Line", "Enter Show it"); err != nil {
		return err
	}
	// Enter leads to the room of the word. Beside the room the book stays,
	// keeps the keyboard and the word, and says what the new room is.
	p.key(13, 0)
	grid = p.settle()
	if C.board_room_current() != 1 {
		return fmt.Errorf("Enter on Line did not lead to the Exchange\n%s", grid)
	}
	if err := gridLacks(grid, "the phrase book beside the Exchange", "╡Phrase book ╞", "The Line on the board as an exchange", "WORDS USED HERE", "▸ Line",
		"Esc Close"); err != nil {
		return err
	}
	if err := gridShows(row(grid, 43), "the key bar after Enter in the phrase book", "n New Line", "Enter Show"); err != nil {
		return err
	}
	// Another room by its own key: the room takes the keyboard, and the book
	// starts again at its top with the words of that room.
	C.board_room(0)
	grid = p.settle()
	if err := gridLacks(grid, "the phrase book after F2", "╡Phrase book ╞", "The calls of the Line on the board", "▸ Call", "n p Call"); err != nil {
		return err
	}
	if err := gridShows(row(grid, 43), "the key bar after F2", "Esc Close"); err != nil {
		return err
	}
	// F1 gives the keyboard back to the book; F1 on the book closes it.
	C.board_help()
	if err := gridLacks(row(p.settle(), 43), "the key bar after F1 beside an open book", "Esc Close"); err != nil {
		return err
	}
	C.board_help()
	grid = p.settle()
	if x, _ := cellOf(grid, "╡Line status ╞"); x != statusAt || strings.Contains(grid, "╡Phrase book ╞") {
		return fmt.Errorf("F1 on the phrase book did not close it and give the room its columns back\n%s", grid)
	}

	// Esc closes the book and leads nowhere, whoever has the keyboard.
	C.board_room(1)
	p.settle()
	C.board_help()
	p.settle()
	p.key(27, 0)
	if grid = p.settle(); C.board_room_current() != 1 || strings.Contains(grid, "╡Phrase book ╞") {
		return fmt.Errorf("Esc on the phrase book: room %d\n%s", int(C.board_room_current()), grid)
	}
	C.board_help()
	p.settle()
	C.board_room(2)
	p.settle()
	p.key(27, 0)
	if grid = p.settle(); C.board_room_current() != 2 || strings.Contains(grid, "╡Phrase book ╞") {
		return fmt.Errorf("Esc with the keyboard in the room did not close the phrase book first: room %d\n%s", int(C.board_room_current()), grid)
	}
	p.key(27, 0)
	if grid = p.settle(); C.board_room_current() != 0 {
		return fmt.Errorf("a second Esc did not lead back to the Board\n%s", grid)
	}

	// F1 on a dialog: the book is about the dialog, which moves left of it.
	// Esc closes the book, then the dialog.
	C.board_toggle_view(4)
	grid = p.settle()
	dialogAt, _ := cellOf(grid, "╡Configuration ╞")
	C.board_help()
	grid = p.settle()
	if err := gridLacks(grid, "the phrase book on a dialog", "╡Phrase book ╞", "Manage local lines and agents", "WORDS USED HERE"); err != nil {
		return err
	}
	if x, _ := cellOf(grid, "╡Configuration ╞"); dialogAt < 0 || x < 0 || x >= dialogAt || x+70 > 107 {
		return fmt.Errorf("the dialog did not move left of the phrase book: column %d, before %d\n%s", x, dialogAt, grid)
	}
	p.key(27, 0)
	if grid = p.settle(); strings.Contains(grid, "╡Phrase book ╞") || !strings.Contains(grid, "╡Configuration ╞") {
		return fmt.Errorf("Esc on the phrase book of a dialog\n%s", grid)
	}
	p.key(27, 0)
	if grid = p.settle(); strings.Contains(grid, "╡Configuration ╞") {
		return fmt.Errorf("a second Esc did not close the dialog\n%s", grid)
	}

	// The end of the book: how the words fit together.
	C.board_help()
	p.settle()
	for i := 0; i < 5; i++ {
		p.key(264, 0)
	}
	if err := gridLacks(p.settle(), "the end of the phrase book", "▸ Switchboard", "HOW THEY FIT", "Extension ─┴─ PBX  this workstation", "║ Trunk", "Central Office  a team's server",
		"Extension ─┬─ PBX  another workstation"); err != nil {
		return err
	}
	// The book closes and does not fold: its frame has no minimizer, and a
	// click where one would be changes nothing.
	click(111, 2)
	grid = p.settle()
	if frame := string([]rune(row(grid, 2))[108:]); !strings.HasPrefix(frame, "╔══════╡Phrase book ╞═") || !strings.Contains(grid, "HOW THEY FIT") {
		return fmt.Errorf("the frame of the phrase book\n%s", grid)
	}
	// The mark at the right end of its frame closes it.
	closeAt, _ := cellFrom(grid, "╡●╞", 108)
	click(closeAt+1, 2)
	if grid = p.settle(); strings.Contains(grid, "Phrase book") {
		return fmt.Errorf("the phrase book did not close\n%s", grid)
	}

	// 120 columns: the book lies over the right of the room, which keeps its
	// columns. A click on a pane under it does not bring the pane above it.
	screen.SetSize(120, 36)
	narrow := p.settle()
	narrowStatus, _ := cellOf(narrow, "╡Line status ╞")
	C.board_help()
	grid = p.settle()
	if x, y := cellOf(grid, "╡Phrase book ╞"); x != 61 || y != 2 {
		return fmt.Errorf("the phrase book over the room begins at (%d,%d), want (61,2)\n%s", x, y, grid)
	}
	if !strings.HasPrefix(row(grid, 2), row(narrow, 2)[:len(string([]rune(row(narrow, 2))[:54]))]) {
		return fmt.Errorf("the room moved under the phrase book\n%s", grid)
	}
	click(45, 20)
	grid = p.settle()
	if x, y := cellOf(grid, "╡Phrase book ╞"); x != 61 || y != 2 || []rune(row(grid, 20))[54] != '║' || !strings.Contains(row(grid, 35), "n p Call") {
		return fmt.Errorf("a click on the Transcript under the phrase book\n%s", grid)
	}
	// Enter there closes the book to show the room, also for a word of this room.
	C.board_help()
	grid = p.settle()
	if err := gridLacks(row(grid, 35), "the key bar of a phrase book over the room", "Esc Close", "Enter Show it"); err != nil {
		return err
	}
	p.key(13, 0)
	grid = p.settle()
	if x, _ := cellOf(grid, "╡Line status ╞"); C.board_room_current() != 0 || strings.Contains(grid, "╡Phrase book ╞") || x != narrowStatus {
		return fmt.Errorf("Enter in a phrase book over the room did not close it\n%s", grid)
	}
	// 80 columns: the line above the key bar still says how to close it.
	screen.SetSize(80, 24)
	p.settle()
	C.board_help()
	grid = p.settle()
	if !strings.Contains(grid, "╡Phrase book ╞") || !strings.Contains(row(grid, 22), "Esc closes it.") {
		return fmt.Errorf("the phrase book on 80 columns\n%s", grid)
	}
	p.key(27, 0)
	screen.SetSize(160, 44)
	if grid = p.settle(); strings.Contains(grid, "Phrase book") {
		return fmt.Errorf("the phrase book did not close\n%s", grid)
	}

	// F1 on a single thing. The hint line names what the pointer is on.
	// Where that name is a word of the book, the end of the line says that
	// F1 leads to it, and the book opens with the word chosen.
	hover := func(x, y int) string {
		draw(input{x: x, y: y})
		return draw(input{x: x, y: y})
	}
	x, y = cellOf(grid, "Line test-live-line")
	if x < 0 {
		return fmt.Errorf("the header does not name the Line\n%s", grid)
	}
	grid = hover(x+7, y)
	if hint := strings.TrimRight(row(grid, 42), " "); !strings.HasPrefix(hint, " ▪ Line — a named meeting place for assistants.") || !strings.HasSuffix(hint, "  F1 Line") {
		return fmt.Errorf("the hint line does not say that F1 leads to the word: %q\n%s", hint, grid)
	}
	C.board_help()
	grid = p.settle()
	if err := gridLacks(grid, "the phrase book after F1 on the Line", "╡Phrase book ╞", "The calls of the Line on the board", "▸ Line "); err != nil {
		return err
	}
	if strings.Contains(grid, "▸ Call") {
		return fmt.Errorf("F1 on the Line chose the first word of the book\n%s", grid)
	}
	// While the book has the keyboard F1 closes it, so the line promises
	// nothing, whatever the pointer is on.
	if hint := row(hover(x+7, y), 42); !strings.Contains(hint, "Line — a named meeting place") || strings.Contains(hint, "F1") {
		return fmt.Errorf("the hint line promises a word while F1 would close the book: %q", hint)
	}
	C.board_help()
	if grid = p.settle(); strings.Contains(grid, "Phrase book") {
		return fmt.Errorf("F1 on the book did not close it\n%s", grid)
	}
	// A thing without a word of its own: no promise, and the book opens at
	// its first word.
	x, y = cellOf(grid, "Board")
	if hint := row(hover(x+2, y), 42); y != 1 || !strings.Contains(hint, "Board — the calls on this Line") || strings.Contains(hint, "F1") {
		return fmt.Errorf("the hint line promises a word for the tab of the Board: %q", hint)
	}
	C.board_help()
	if grid = p.settle(); !strings.Contains(grid, "▸ Call") {
		return fmt.Errorf("F1 on a thing without a word did not open the book at its top\n%s", grid)
	}
	C.board_help()
	p.settle()
	// In a dialog F1 explains the dialog, wherever the pointer rests. While
	// a dialog has the keyboard the line promises no word, and the book
	// does not go to one.
	C.board_toggle_view(6)
	grid = p.settle()
	x, y = cellOf(grid, "Line test-live-line")
	if y != 0 || !strings.Contains(grid, "╡Add Extension ╞") {
		return fmt.Errorf("Add Extension did not open under the header\n%s", grid)
	}
	if hint := row(hover(x+7, y), 42); !strings.Contains(hint, "Line — a named meeting place") || strings.Contains(hint, "F1") {
		return fmt.Errorf("the hint line promises a word while a dialog has the keyboard: %q", hint)
	}
	C.board_help()
	if err := gridLacks(p.settle(), "the phrase book after F1 in a dialog", "╡Phrase book ╞", "Choose the assistant and the name"); err != nil {
		return err
	}
	// A word that was pointed at would be scrolled to in the frames after
	// the first.
	p.settle()
	if grid = p.settle(); strings.Contains(grid, "▸ Line ") {
		return fmt.Errorf("F1 in a dialog followed the pointer that rests outside it\n%s", grid)
	}
	C.board_help()
	for i := 0; i < 3 && strings.Contains(p.settle(), "╡Add Extension ╞"); i++ {
		p.key(27, 0)
	}
	if grid = p.settle(); strings.Contains(grid, "╡Add Extension ╞") || strings.Contains(grid, "Phrase book") || strings.Contains(grid, "F12 Jobs") {
		return fmt.Errorf("the dialog and the book did not close, or left a job\n%s", grid)
	}
	// On 80 columns the explanation has the line to itself, and the word is
	// further down than the book shows at first: it is brought into view.
	screen.SetSize(80, 24)
	grid = p.settle()
	x, y = cellOf(grid, "Line test-live-line")
	if x < 0 {
		return fmt.Errorf("80 columns: the header does not name the Line\n%s", grid)
	}
	grid = hover(x+7, y)
	if hint := row(grid, 22); !strings.Contains(hint, "Line — a named meeting place") || strings.Contains(hint, "F1") {
		return fmt.Errorf("80 columns: the hint line gives its width to the promise: %q\n%s", hint, grid)
	}
	// The book comes up at its top; the frames after that scroll to the word.
	C.board_help()
	p.settle()
	if grid = p.settle(); !strings.Contains(grid, "▸ Line ") || strings.Contains(grid, "The calls of the Line on the board") {
		return fmt.Errorf("80 columns: the word F1 was pressed on is not in view\n%s", grid)
	}
	p.key(27, 0)
	screen.SetSize(160, 44)
	draw(input{x: 80, y: 20})
	if grid = p.settle(); strings.Contains(grid, "Phrase book") {
		return fmt.Errorf("the phrase book did not close\n%s", grid)
	}
	return nil
}

// The Team room: this workstation, the Trunk and the Central Office joined by
// a cord, the workstations of the Line, and the page of the Team helper drawn
// as a form. The helper is wanted only while the room is on screen.
func checkTeam(screen tcell.SimulationScreen, live boardSnapshot, draw func(input) string, click func(int, int) string) error {
	p := boardProbe{draw}
	screen.SetSize(160, 44)
	C.board_room(0)
	p.settle()
	if C.board_team_visible() != 0 {
		return fmt.Errorf("Team administration is wanted outside its room")
	}
	row := func(grid, label string) string {
		for _, r := range strings.Split(grid, "\n") {
			if strings.Contains(r, label) {
				return r
			}
		}
		return ""
	}
	team := live
	team.Line = pbxLabel + "quay"
	team.Jacks = []boardJack{{Name: "mira", State: "contact"}, {Name: "otto", Actor: "otto-at-atlas", State: "quiet"},
		{Name: "juno", Workstation: "lab-mac", State: "remote"}, {Name: "kai", Workstation: "lab-mac", State: "remote"},
		{Name: "bolt", Workstation: "rhel-build", State: "remote"}}
	team.PBXLamp, team.TrunkLamp, team.TrunkText = "on", "on", "connected"
	team.Office = &boardOffice{Address: "studio-co.example.net", Entry: 412}
	applySnapshot(team, "first")
	// A page as the helper sends it: a locked vault.
	locked := nativeTeamPage{Title: "Team administration", Detail: "Admin locked. Unlock this desk to manage your teams."}
	locked.Fields = []struct {
		Label, Value string
		Secret       bool
	}{{"Master password", "", true}}
	locked.Buttons = []struct{ ID, Label string }{{"unlock", "Unlock"}, {"open-desk", "Workstation and cards"}}
	showTeamPage(locked)
	C.board_room(3)
	grid := p.settle()
	rows := strings.Split(grid, "\n")
	if C.board_room_current() != 3 || C.board_team_visible() == 0 || !strings.Contains(rows[1], "Team") || !strings.Contains(rows[43], "F5 Team") {
		return fmt.Errorf("the Team room did not open\n%s", grid)
	}
	if err := gridLacks(grid, "the Team room of a Line on a Trunk", "╡Team · quay ╞", "┌─ This workstation ─", "● PBX running", "mira, otto work here",
		"┌─ Trunk ─", "⇅ connected", "verified to entry 412", "┌─ Central Office ─", "studio-co.example.net", "the server this team shares",
		"This Line is shared: its Central Office links the workstations listed below.",
		"╡Workstations of this Line ╞", "WORKSTATION", "EXTENSIONS", "this workstation", "mira, otto (as", "otto-at-atlas)", "lab-mac", "juno, kai", "rhel-build", "bolt",
		"Of another workstation the board knows the",
		"╡Team administration ╞", "Admin locked. Unlock this desk to manage your teams.", "Master password", "[ Unlock ]", "[ Workstation and cards ]"); err != nil {
		return err
	}
	// Under the workstations the room says where every single step is, and
	// leads there: the Frame room with the shelves of a team open.
	if err := gridLacks(grid, "the Team room of a Line on a Trunk", "Every single step of joining, hosting and keys", "is also a form in the Frame room", "Going there leaves", "[ Advanced ▸ ]"); err != nil {
		return err
	}
	{
		x, y := cellOf(grid, "[ Advanced ▸ ]")
		click(x+2, y)
		frames := p.settle()
		if C.board_room_current() != 4 {
			return fmt.Errorf("Advanced in the Team room did not lead to the Frame room\n%s", frames)
		}
		if err := gridLacks(frames, "the Frame room that Advanced opened from the Team room", "▸ Lines and Extensions", "▸ Calls and broadcasts", "▸ Bays", "▸ This workstation",
			"▾ Join a Central Office by hand", "▾ Host a Central Office"); err != nil {
			return err
		}
		// The list is at the first of them. With that one shut the third is in view.
		p.key(13, 0)
		if err := gridLacks(p.settle(), "the shelves that Advanced opened from the Team room", "▸ Join a Central Office by hand", "▾ Host a Central Office", "▾ Keys and authority"); err != nil {
			return err
		}
		C.board_room(3)
		grid = p.settle()
	}
	// The cord leaves the side of one stage and enters the next, twice.
	if stage := row(grid, "● PBX running"); strings.Count(stage, "╞══") != 2 || strings.Count(stage, "══╡") != 2 || strings.Contains(stage, "╌") {
		return fmt.Errorf("the cord of a connected Trunk\n%s", grid)
	}
	// The page is named like its pane, so the name stands once: on the frame.
	if strings.Count(grid, "Team administration") != 1 {
		return fmt.Errorf("the page repeats the title of its pane\n%s", grid)
	}
	// The room has no keys of its own, and the Board's are not offered in it.
	if err := gridShows(rows[43], "the key bar of the Team room", "n p Call", "Note as operator", "Fold panes"); err != nil {
		return err
	}
	// A click on a label puts the keyboard in its field. A password is not shown.
	x, y := cellOf(grid, "Master password")
	click(x+2, y)
	p.settle()
	if C.board_editing() == 0 {
		return fmt.Errorf("a click on the label did not reach the password field\n%s", p.settle())
	}
	p.typeText("larch-9-harbour")
	grid = p.settle()
	if strings.Contains(grid, "larch-9") || C.GoString(C.board_team_value(0)) != "larch-9-harbour" {
		return fmt.Errorf("the password field: holds %q\n%s", C.GoString(C.board_team_value(0)), grid)
	}
	// A button of the page asks the helper for its action.
	x, y = cellOf(grid, "[ Unlock ]")
	click(x+3, y)
	if action := C.GoString(C.board_team_command()); action != "unlock" {
		return fmt.Errorf("the button asked for %q, want unlock\n%s", action, p.settle())
	}
	C.board_team_sent(1)
	if err := gridLacks(p.settle(), "a page that waits for the helper", "Working…"); err != nil {
		return err
	}
	// The next page has a name of its own, which stands above it. The
	// password is gone with the page that asked for it.
	card := nativeTeamPage{Title: "Red card · lab-mac", Detail: "Line  quay\nWorkstation  lab-mac\nStatus  Request received", Unlocked: true}
	card.Buttons = []struct{ ID, Label string }{{"approve-card", "Codes match · approve"}, {"lock", "Lock admin"}}
	showTeamPage(card)
	grid = p.settle()
	if err := gridLacks(grid, "a page with a name of its own", "Red card · lab-mac", "Status  Request received", "[ Codes match · approve ]", "[ Lock admin ]"); err != nil {
		return err
	}
	if C.board_team_value(0) != nil || strings.Contains(grid, "Master password") {
		return fmt.Errorf("the next page kept a field of the last one\n%s", grid)
	}
	// A command the page gives to run elsewhere is a copy block like any
	// other; the Team session does the copying.
	agent := nativeTeamPage{Title: "Start the host agent", Detail: "Run this on the relay host.", Copy: "./yip relay agent --owner yip-admin:3f2a", Unlocked: true}
	showTeamPage(agent)
	grid = p.settle()
	if err := gridLacks(grid, "a Team page with a command", "─ Command ─", "│ ./yip relay agent --owner yip-admin:3f2a", "Copy command"); err != nil {
		return err
	}
	if x, y := cellOf(grid, "Copy command"); x >= 0 {
		click(x+2, y)
	}
	if asked := C.GoString(C.board_team_command()); asked != "@copy" {
		return fmt.Errorf("Copy command on a Team page asked for %q\n%s", asked, p.settle())
	}
	C.board_team_sent(0)
	showTeamPage(card)
	grid = p.settle()

	// F1: the book is about the room, which keeps its stages beside it.
	C.board_help()
	grid = p.settle()
	if err := gridLacks(grid, "the phrase book in the Team room", "╡Phrase book ╞", "The team behind the Line on the board", "┌─ This workstation ─",
		"╡Team administration ╞"); err != nil {
		return err
	}
	p.key(27, 0)
	if grid = p.settle(); C.board_room_current() != 3 || strings.Contains(grid, "╡Phrase book ╞") {
		return fmt.Errorf("Esc on the phrase book left the Team room\n%s", grid)
	}

	// A Trunk that is down: the cord is broken and the lamp's text says why.
	down := team
	down.Jacks, down.Office = nil, nil
	down.Error, down.TrunkLamp, down.TrunkText = "Trunk disconnected", "warn", "disconnected · no route to the office"
	applySnapshot(down, "")
	grid = p.settle()
	if err := gridLacks(grid, "the Team room of a Line whose Trunk is down", "! disconnected", "no route to the office", "address not known here",
		"its Extensions were not read", "Trunk disconnected"); err != nil {
		return err
	}
	if stage := row(grid, "! disconnected"); strings.Count(stage, "╞╌╌") != 2 || strings.Contains(stage, "═") {
		return fmt.Errorf("the cord of a Trunk that is down\n%s", grid)
	}
	// A stopped PBX says so.
	stopped := down
	stopped.PBXLamp, stopped.TrunkLamp, stopped.TrunkText, stopped.Error = "off", "", "", "Workstation PBX is stopped."
	applySnapshot(stopped, "")
	if err := gridLacks(p.settle(), "the Team room over a stopped PBX", "● PBX stopped"); err != nil {
		return err
	}
	// A Line without a Trunk: three stages and no cord.
	applySnapshot(live, "first")
	grid = p.settle()
	if err := gridLacks(grid, "the Team room of a Line without a Trunk", "╡Team · test-live-line ╞", "a project Line", "○ none",
		"this Line stays on this workstation", "a server that a team shares", "This Line has no Trunk.", "This Line has no Trunk, and so no other"); err != nil {
		return err
	}
	if stage := row(grid, "○ none"); strings.ContainsAny(stage, "╞╡═╌") {
		return fmt.Errorf("a Line without a Trunk has a cord\n%s", grid)
	}

	// On a narrower or a lower terminal Team administration has the room.
	for _, size := range [][2]int{{100, 40}, {160, 28}, {80, 24}} {
		screen.SetSize(size[0], size[1])
		grid = p.settle()
		if err := gridLacks(grid, fmt.Sprintf("the Team room at %dx%d", size[0], size[1]), "╡Team administration ╞", "Red card · lab-mac", "[ Lock admin ]"); err != nil {
			return err
		}
		if err := gridShows(grid, fmt.Sprintf("the Team room at %dx%d", size[0], size[1]), "┌─ This workstation ─", "╡Workstations of this Line ╞"); err != nil {
			return err
		}
	}
	screen.SetSize(160, 44)
	p.settle()

	// The helper hands a new Extension to its dialog, and the room is left.
	v, free := cstrings("quay", "reviewer")
	C.board_team_assistant(v[0], v[1])
	free()
	grid = p.settle()
	if C.board_room_current() != 0 || C.board_team_visible() != 0 || !strings.Contains(grid, "╡Add Extension ╞") || !strings.Contains(grid, "reviewer") {
		return fmt.Errorf("the Extension the Team helper asked for: room %d\n%s", int(C.board_room_current()), grid)
	}
	p.key(27, 0)
	if p.settle(); C.board_editing() != 0 {
		p.key(27, 0)
	}
	if grid = p.settle(); strings.Contains(grid, "╡Add Extension ╞") {
		return fmt.Errorf("the Add Extension dialog stayed open\n%s", grid)
	}
	// Esc leads from the room to the Board, and the helper is no longer wanted.
	C.board_room(3)
	p.settle()
	p.key(27, 0)
	if grid = p.settle(); C.board_room_current() != 0 || C.board_team_visible() != 0 {
		return fmt.Errorf("Esc did not lead from the Team room to the Board\n%s", grid)
	}
	showTeamPage(nativeTeamPage{})
	C.board_team_sent(0)
	p.settle()
	return nil
}

// A page of the Team room that waits keeps its helper while the room is off
// screen, and the row of jobs says so. The helper here is a script that
// answers as the real one does: two pages that wait for a request, then one
// that asks for the operator. The loop that the board runs is run by hand,
// with a clock of its own.
func checkTeamWait(screen tcell.SimulationScreen, live boardSnapshot, draw func(input) string, click func(int, int) string) error {
	p := boardProbe{draw}
	screen.SetSize(160, 44)
	C.board_room(0)
	applySnapshot(live, "first")
	dir, err := os.MkdirTemp("", "yip-team-wait-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	helper := filepath.Join(dir, "helper")
	const waiting = `{"Title":"Red card · spare-laptop","Detail":"Status  Issued","Poll":"refresh-card","Buttons":[{"ID":"refresh-card","Label":"Check for request"},{"ID":"withdraw-card","Label":"Withdraw card"}],"Unlocked":true}`
	const received = `{"Title":"Red card · spare-laptop","Detail":"Status  Request received","Buttons":[{"ID":"approve-card","Label":"Codes match"}],"Unlocked":true}`
	const withdrawn = `{"Title":"Red card · spare-laptop","Detail":"Status  Withdrawn","Buttons":[{"ID":"back","Label":"Back"}],"Unlocked":true}`
	// A page of the workstation's own vault: it waits, and the admin vault
	// is not open.
	const joining = `{"Title":"Workstation and cards","Detail":"Status  Waiting for approval","Poll":"refresh-card","Buttons":[{"ID":"refresh-card","Label":"Check for request"}]}`
	// The stand-in answers its first two requests with the page that waits
	// and the others with the one that does not. Files beside it change
	// that: .die ends it at the next request, .slow holds its answer back
	// for as long as the file is there, .desk makes it serve the
	// workstation's page.
	script := "#!/bin/sh\nn=0\nwhile read -r line; do\n  n=$((n+1))\n  if [ -f \"$0.die\" ]; then exit 0; fi\n" +
		"  case \"$line\" in *'\"Action\":\"withdraw-card\"'*) echo '" + withdrawn + "'; continue;; esac\n" +
		"  while [ -f \"$0.slow\" ]; do sleep 0.05; done\n" +
		"  if [ -f \"$0.desk\" ]; then echo '" + joining + "'\n  elif [ \"$n\" -le 2 ]; then echo '" + waiting + "'\n  else echo '" + received + "'; fi\ndone\n"
	flag := func(name string, on bool) error {
		if !on {
			return os.RemoveAll(helper + "." + name)
		}
		return os.WriteFile(helper+"."+name, nil, 0o600)
	}
	if err = os.WriteFile(helper, []byte(script), 0o700); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := time.Now()
	team := boardTeamSession{ctx: ctx, bin: helper, dir: dir, lastInput: now}
	defer func() {
		team.stop()
		team.park(teamNotParked)
		showTeamPage(nativeTeamPage{})
		C.board_team_sent(0)
		C.board_room(0)
		p.settle()
	}()
	turn := func() string {
		p.settle()
		team.frame(screen, now)
		return p.settle()
	}
	await := func(what string, done func() bool) error {
		for i := 0; i < 500; i++ {
			turn()
			if team.reply == nil && done() {
				return nil
			}
			time.Sleep(10 * time.Millisecond)
		}
		return fmt.Errorf("the helper did not answer: %s\n%s", what, p.settle())
	}
	rowsOf := func(grid string) []string { return strings.Split(grid, "\n") }
	job := func(grid, state, said string) error {
		rows := rowsOf(grid)
		if !strings.HasPrefix(rows[41], " F12 Jobs  ① Red card · spare-laptop · ") || !strings.Contains(rows[41], state) {
			return fmt.Errorf("the row under the room lacks the Team room's page with %q\n%s", state, grid)
		}
		if said != "" && !strings.Contains(rows[42], said) {
			return fmt.Errorf("the hint line lacks %q\n%s", said, grid)
		}
		return nil
	}
	dropCell := func(grid string) int {
		row := []rune(rowsOf(grid)[41])
		for x := 11; x+2 < len(row); x++ {
			if row[x] == ' ' && row[x+1] == ' ' {
				return x + 1
			}
		}
		return -1
	}
	hover := func(x, y int) string {
		draw(input{x: x, y: y})
		return draw(input{x: x, y: y})
	}
	// The room asks its helper for a page, and the page waits.
	enter := func() error {
		C.board_room(3)
		if err := await("the page of the room", func() bool { return team.current.Poll == "refresh-card" }); err != nil {
			return err
		}
		if grid := p.settle(); !strings.Contains(grid, "Red card · spare-laptop") || !strings.Contains(grid, "Check for request") || strings.Contains(grid, "F12 Jobs") {
			return fmt.Errorf("the Team room does not show the page that waits, or lists it as a job\n%s", grid)
		}
		return nil
	}
	leave := func() (string, error) {
		C.board_room(0)
		grid := turn()
		if team.stopHelper == nil {
			return grid, fmt.Errorf("the helper of a page that waits was stopped when the room was left\n%s", grid)
		}
		return grid, job(grid, "waiting · stays unlocked", "")
	}

	if err = enter(); err != nil {
		return err
	}
	grid, err := leave()
	if err != nil {
		return err
	}
	if err = job(grid, "waiting", "Still waiting — Red card · spare-laptop waits on while you are in another room, and what the Team room unlocked stays unlocked."); err != nil {
		return err
	}
	// The helper is polled as it is in the room: after five seconds.
	polled := team.nextPoll
	if turn(); team.reply != nil || team.nextPoll != polled {
		return fmt.Errorf("the page was polled before its five seconds had passed")
	}
	now = now.Add(6 * time.Second)
	team.lastInput = now
	if err = await("the second page that waits", func() bool { return team.nextPoll != polled }); err != nil {
		return err
	}
	if err = job(p.settle(), "waiting · stays unlocked", ""); err != nil {
		return err
	}
	// A poll that brings a page which no longer waits calls the operator,
	// and the helper stays for the page to be acted on.
	now = now.Add(6 * time.Second)
	team.lastInput = now
	if err = await("the page that asks for the operator", func() bool { return team.current.Poll == "" && team.current.Title != "" }); err != nil {
		return err
	}
	grid = turn()
	if err = job(grid, "no longer waiting · to look at", "Look — Red card · spare-laptop is no longer waiting. F12 or a click on it leads to the Team room."); err != nil {
		return err
	}
	if team.stopHelper == nil {
		return fmt.Errorf("the helper was stopped when its wait was over")
	}
	x, y := cellOf(grid, "① Red card")
	if grid = hover(x+3, y); !strings.Contains(rowsOf(grid)[42], "Job — Red card · spare-laptop is no longer waiting; the Team room is still unlocked. A click leads to it.") {
		return fmt.Errorf("the job of the Team room does not explain itself\n%s", grid)
	}
	click(x+3, y)
	grid = turn()
	if C.board_room_current() != 3 || !strings.Contains(grid, "Status  Request received") || !strings.Contains(grid, "Codes match") || strings.Contains(grid, "F12 Jobs") {
		return fmt.Errorf("a click on the job did not lead to the page in the Team room\n%s", grid)
	}
	// That page does not wait: leaving the room stops its helper, as before.
	C.board_room(0)
	if grid = turn(); team.stopHelper != nil || strings.Contains(grid, "F12 Jobs") {
		return fmt.Errorf("a page that does not wait kept its helper, or a job, when the room was left\n%s", grid)
	}

	// Ten minutes without input stop a helper that waits, and the row says
	// that the room was locked. Input after that does not bring it back.
	if err = enter(); err != nil {
		return err
	}
	if _, err = leave(); err != nil {
		return err
	}
	now = now.Add(11 * time.Minute)
	grid = turn()
	const locked = "Locked — the Team room was locked while Red card · spare-laptop waited: ten minutes passed without a key or a click, or its helper closed."
	if err = job(grid, "locked while it waited · to unlock", locked); err != nil {
		return err
	}
	if team.stopHelper != nil {
		return fmt.Errorf("the helper outlived ten minutes without input")
	}
	team.touch(now)
	if grid = turn(); team.stopHelper != nil {
		return fmt.Errorf("input brought a stopped helper back")
	}
	if err = job(grid, "locked while it waited · to unlock", ""); err != nil {
		return err
	}
	dx := dropCell(grid)
	if grid = hover(dx, 41); !strings.Contains(rowsOf(grid)[42], "Drop — a click takes this reminder off the row. The Team room stays locked.") {
		return fmt.Errorf("the drop mark of a locked wait at %d does not explain itself\n%s", dx, grid)
	}
	click(dx, 41)
	if grid = turn(); strings.Contains(grid, "F12 Jobs") || team.stopHelper != nil {
		return fmt.Errorf("the reminder of a locked wait was not dropped\n%s", grid)
	}

	// The drop mark of a page that waits locks the room at once.
	if err = enter(); err != nil {
		return err
	}
	if grid, err = leave(); err != nil {
		return err
	}
	dx = dropCell(grid)
	if grid = hover(dx, 41); !strings.Contains(rowsOf(grid)[42], "Lock — a click locks the Team room now and ends the wait of Red card · spare-laptop.") {
		return fmt.Errorf("the drop mark of a page that waits at %d does not explain itself\n%s", dx, grid)
	}
	click(dx, 41)
	if grid = turn(); strings.Contains(grid, "F12 Jobs") || team.stopHelper != nil {
		return fmt.Errorf("the drop mark did not lock the Team room\n%s", grid)
	}

	// A key that comes after ten idle minutes, before the next frame, does
	// not save the helper: a board that slept does not wake up unlocked.
	if err = enter(); err != nil {
		return err
	}
	if _, err = leave(); err != nil {
		return err
	}
	now = now.Add(11 * time.Minute)
	team.touch(now)
	if team.stopHelper != nil {
		return fmt.Errorf("a key after ten idle minutes saved the helper")
	}
	grid = turn()
	if err = job(grid, "locked while it waited · to unlock", ""); err != nil {
		return err
	}
	click(dropCell(grid), 41)
	if grid = turn(); strings.Contains(grid, "F12 Jobs") {
		return fmt.Errorf("the reminder of a locked wait was not dropped\n%s", grid)
	}

	// An action of the operator's own that is still on its way when the
	// room is left: the helper lives to finish it. The page it brings does
	// not wait, so the room is left on such a page, which locks it.
	if err = enter(); err != nil {
		return err
	}
	x, y = cellOf(p.settle(), "Withdraw card")
	if x < 0 {
		return fmt.Errorf("the page that waits has no Withdraw card\n%s", p.settle())
	}
	click(x+2, y)
	p.settle()
	team.frame(screen, now)
	if team.reply == nil || !team.asked {
		return fmt.Errorf("the click on Withdraw card was not sent")
	}
	C.board_room(0)
	if err = await("the answer to Withdraw card", func() bool { return team.stopHelper == nil }); err != nil {
		return fmt.Errorf("an action that ended on a page which does not wait kept the helper off screen: %w", err)
	}
	if grid = turn(); strings.Contains(grid, "F12 Jobs") || team.parked != teamNotParked {
		return fmt.Errorf("a locked Team room is on the row of jobs (%d)\n%s", team.parked, grid)
	}

	// A click that comes while a poll is on its way is not lost: it is
	// sent once the poll has answered, where the page still offers it.
	if err = enter(); err != nil {
		return err
	}
	if err = flag("slow", true); err != nil {
		return err
	}
	now = now.Add(6 * time.Second)
	team.lastInput = now
	p.settle()
	team.frame(screen, now)
	if team.reply == nil || team.asked {
		return fmt.Errorf("the page in the room was not polled after five seconds")
	}
	x, y = cellOf(p.settle(), "Withdraw card")
	click(x+2, y)
	p.settle()
	if team.frame(screen, now); team.reply == nil {
		return fmt.Errorf("the poll that was held back had answered before the click")
	}
	if err = flag("slow", false); err != nil {
		return err
	}
	if err = await("Withdraw card after the poll", func() bool { return strings.Contains(team.current.Detail, "Withdrawn") }); err != nil {
		return fmt.Errorf("a click during a poll was lost: %w", err)
	}
	if grid = p.settle(); !strings.Contains(grid, "Status  Withdrawn") {
		return fmt.Errorf("the room does not show what the click brought\n%s", grid)
	}

	// A helper that closes leaves a page with nothing behind it. Leaving
	// the room takes that page away, and the room asks anew when entered.
	if err = flag("die", true); err != nil {
		return err
	}
	x, y = cellOf(p.settle(), "[ Back")
	if x < 0 {
		return fmt.Errorf("the page after Withdraw card has no Back\n%s", p.settle())
	}
	click(x+3, y)
	if err = await("the end of the helper", func() bool { return team.stopHelper == nil }); err != nil {
		return err
	}
	if grid = p.settle(); !strings.Contains(grid, "The private Team session closed. Leave the Team room and enter it again to unlock and resume.") {
		return fmt.Errorf("the room does not say that its helper closed\n%s", grid)
	}
	C.board_room(0)
	if grid = turn(); strings.Contains(grid, "F12 Jobs") || team.shown {
		return fmt.Errorf("a page without a helper stayed when the room was left\n%s", grid)
	}
	if err = flag("die", false); err != nil {
		return err
	}
	if err = enter(); err != nil {
		return fmt.Errorf("the room did not ask anew after its helper had closed: %w", err)
	}
	// A helper that closes while its page waits off screen: the row says
	// that the room is locked, and the room asks anew when entered.
	if _, err = leave(); err != nil {
		return err
	}
	if err = flag("die", true); err != nil {
		return err
	}
	now = now.Add(6 * time.Second)
	team.lastInput = now
	if err = await("the end of the helper off screen", func() bool { return team.stopHelper == nil }); err != nil {
		return err
	}
	grid = turn()
	if err = job(grid, "locked while it waited · to unlock", ""); err != nil {
		return err
	}
	if err = flag("die", false); err != nil {
		return err
	}
	x, y = cellOf(grid, "① Red card")
	click(x+3, y)
	if C.board_room_current() != 3 {
		return fmt.Errorf("a click on the reminder did not lead to the Team room\n%s", p.settle())
	}
	if err = enter(); err != nil {
		return fmt.Errorf("the room did not ask anew after its helper had closed off screen: %w", err)
	}

	// The Team room stands first in the row, before a job that came
	// earlier, so that a narrow row never counts it among the rest. The
	// room is locked first, for the note to be the older job.
	if grid, err = leave(); err != nil {
		return err
	}
	click(dropCell(grid), 41)
	if grid = turn(); team.stopHelper != nil || strings.Contains(grid, "F12 Jobs") {
		return fmt.Errorf("the drop mark did not lock the Team room\n%s", grid)
	}
	p.key(0, 'r')
	p.settle()
	p.typeText("later")
	for i := 0; i < 3 && strings.Contains(p.settle(), "╡Note as operator ╞"); i++ {
		p.key(27, 0)
	}
	if grid = turn(); !strings.HasPrefix(rowsOf(grid)[41], " F12 Jobs  ① Note in First live call · written · not added") {
		return fmt.Errorf("the note is not the first job\n%s", grid)
	}
	C.board_room(3)
	if err = await("the page of the room beside a job", func() bool { return team.current.Poll == "refresh-card" }); err != nil {
		return err
	}
	C.board_room(0)
	grid = turn()
	row := rowsOf(grid)[41]
	if team.stopHelper == nil || !strings.HasPrefix(row, " F12 Jobs  ① Red card · spare-laptop · ") || !strings.Contains(row, "② Note in First live call · written · not added") {
		return fmt.Errorf("the Team room is not first in the row\n%s", grid)
	}
	// Without a row for the jobs nothing could say that the helper runs:
	// it is stopped. The smallest sizes are tried in a room whose panes are
	// always placed.
	C.board_room(1)
	screen.SetSize(80, 11)
	if grid = turn(); team.stopHelper != nil || team.parked != teamNotParked {
		return fmt.Errorf("eleven rows have no row for the jobs, and the helper ran on (%d)\n%s", team.parked, grid)
	}
	screen.SetSize(160, 44)
	C.board_room(0)
	grid = turn()
	if !strings.HasPrefix(rowsOf(grid)[41], " F12 Jobs  ① Note in First live call · written · not added") {
		return fmt.Errorf("the note is not the one job left\n%s", grid)
	}
	click(dropCell(grid), 41)
	if grid = turn(); strings.Contains(grid, "F12 Jobs") {
		return fmt.Errorf("the note was not dropped\n%s", grid)
	}

	// A page of the workstation's own vault waits with the admin vault
	// shut. The Team menu then has no Lock admin; it locks the room.
	if err = flag("desk", true); err != nil {
		return err
	}
	C.board_room(3)
	if err = await("the workstation's page", func() bool { return team.current.Title == "Workstation and cards" }); err != nil {
		return err
	}
	C.board_room(0)
	grid = turn()
	if !strings.HasPrefix(rowsOf(grid)[41], " F12 Jobs  ① Workstation and cards · ") || team.stopHelper == nil {
		return fmt.Errorf("the workstation's page that waits is not on the row\n%s", grid)
	}
	x, y = cellOf(grid, "Team  View")
	grid = click(x+1, y)
	if strings.Contains(grid, "Lock admin") || !strings.Contains(grid, "Lock the Team room") {
		return fmt.Errorf("the Team menu does not offer to lock a room whose admin vault is shut\n%s", grid)
	}
	x, y = cellOf(grid, "Lock the Team room")
	click(x+2, y)
	if grid = turn(); team.stopHelper != nil || strings.Contains(grid, "F12 Jobs") {
		return fmt.Errorf("Lock the Team room did not stop the helper\n%s", grid)
	}
	if err = flag("desk", false); err != nil {
		return err
	}
	// The menus lead to the rooms and the Frame room. None opens a window of
	// the earlier design.
	earlier := []string{"Manage Lines…", "Workstation PBX…", "Workstation Bays", "Line topology", "onto a Trunk…", "Manage Agents…",
		"Extension settings…", "Broadcasts ", "Set up a relay…", "Invite a workstation…", "Join a line…", "Connect to a Relay…", "Relays", "Configuration"}
	for _, menu := range []struct{ at, wants string }{{"Line  Ext", "Create a Line…"}, {"Extension  Call", "Add Extension…"}, {"Call  Team", "Compose broadcast…"}, {"Team  View", "Workstation and cards"}, {"View  Help", "Reset layout"}} {
		grid = turn()
		x, y = cellOf(grid, menu.at)
		if x < 0 {
			return fmt.Errorf("no menu at %q\n%s", menu.at, grid)
		}
		grid = click(x+1, y)
		if !strings.Contains(grid, menu.wants) || !strings.Contains(grid, "Lines and Extensions") && menu.at[:4] == "Line" {
			return fmt.Errorf("the menu %q did not open as expected\n%s", menu.at, grid)
		}
		for _, label := range earlier {
			if strings.Contains(grid, label) {
				return fmt.Errorf("the menu %q still offers %q\n%s", menu.at, label, grid)
			}
		}
		p.key(27, 0)
	}
	grid = turn()
	x, y = cellOf(grid, "Line  Ext")
	click(x+1, y)
	x, y = cellOf(turn(), "Lines and Extensions")
	click(x+2, y)
	if turn(); C.board_room_current() != 1 {
		return fmt.Errorf("Lines and Extensions did not lead to the Exchange\n%s", turn())
	}
	C.board_room(0)
	return nil
}

// The How-To library opens from the menu bar with its recipes folded. An
// opened recipe shows its steps with each command in a copy block, and Find
// keeps the recipes that have every word typed.
func checkHowTo(screen tcell.SimulationScreen, live boardSnapshot, draw func(input) string, click func(int, int) string) error {
	p := boardProbe{draw}
	screen.SetSize(124, 44)
	C.board_room(0)
	applySnapshot(live, "first")
	grid := p.settle()
	x, y := cellOf(grid, "View  Help")
	if x < 0 {
		return fmt.Errorf("the menu bar has no Help\n%s", grid)
	}
	grid = click(x+7, y)
	if !strings.Contains(grid, "Phrase book") || !strings.Contains(grid, "How-To…") {
		return fmt.Errorf("the Help menu does not offer the phrase book and How-To\n%s", grid)
	}
	x, y = cellOf(grid, "How-To…")
	click(x+1, y)
	grid = p.settle()
	titles := []string{"Move an assistant and its conversation to another folder", "Add a second assistant beside one that is running",
		"After this computer restarts", "Send a file or a branch to another assistant"}
	if !strings.Contains(grid, "╡How-To ╞") || strings.Contains(grid, "─ Command ─") {
		return fmt.Errorf("How-To did not open with its recipes folded\n%s", grid)
	}
	for _, title := range titles {
		if !strings.Contains(grid, title) {
			return fmt.Errorf("How-To lacks the recipe %q\n%s", title, grid)
		}
	}
	x, y = cellOf(grid, titles[0])
	click(x+2, y)
	grid = p.settle()
	setup := "yip pbx ext setup LINE NAME --provider claude-rewake --workspace NEW_FOLDER --preview"
	if !strings.Contains(grid, "─ Command ─") || !strings.Contains(grid, "yip pbx ext setup LINE NAME") || !strings.Contains(grid, "Yip moves the Extension") {
		return fmt.Errorf("the opened recipe shows no steps with copy blocks\n%s", grid)
	}
	x, y = cellOf(grid, "Copy command")
	click(x+2, y)
	if grid = p.settle(); C.GoString(C.board_take_clipboard()) != setup || !strings.Contains(grid, "Copied ✓") {
		return fmt.Errorf("the recipe's first copy block did not copy its command\n%s", grid)
	}
	x, y = cellOf(grid, "Find a recipe")
	click(x+1, y)
	p.typeText("relay")
	grid = p.settle()
	if !strings.Contains(grid, titles[2]) || strings.Contains(grid, titles[0]) || strings.Contains(grid, titles[3]) {
		return fmt.Errorf("Find relay did not keep the restart recipe alone\n%s", grid)
	}
	p.typeText(" zebra")
	if grid = p.settle(); !strings.Contains(grid, "No recipe has those words.") || strings.Contains(grid, titles[2]) {
		return fmt.Errorf("Find with a word no recipe has still lists one\n%s", grid)
	}
	// Esc leaves the field, and the next one closes the window.
	p.key(27, 0)
	p.key(27, 0)
	if grid = p.settle(); strings.Contains(grid, "╡How-To ╞") {
		return fmt.Errorf("Esc did not close How-To\n%s", grid)
	}
	return nil
}
