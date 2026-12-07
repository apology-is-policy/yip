package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// The overview reads the list the PBX gives an administrator. This test
// takes that text from the code that writes it, so a change to one side
// without the other fails here.
func TestBayOverviewReadsThePBXList(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	stamp := func(at time.Time) string { return at.Format(time.RFC3339Nano) }
	owner := func(line, ext string) bayOwner { return bayOwner{Line: line, LineID: "0123", Extension: ext} }
	ticket := strings.Repeat("ab", 16)
	bays := []pbxBay{
		{Name: "kora", Description: "Shared desktop · one job at a time"},
		{Name: "pi", Description: "ARM host",
			Held: &bayLease{
				Claim: bayClaim{Owner: owner("studio", "alice"), Ticket: ticket, Reason: "kernel suite · 9 boots, about 40 min"},
				Lease: Lease{Since: stamp(now.Add(-10 * time.Minute)), TTLSecs: 3600, Pids: []int{4242}},
			},
			Queue: []bayClaim{
				{Owner: owner("studio", "bob"), Ticket: ticket, Reason: "next build", Queued: now},
				{Owner: owner("other", "carol"), Ticket: ticket, Reason: "later · maybe", Queued: now},
			}},
		{Name: "press", Description: "Printer",
			Held: &bayLease{
				Claim: bayClaim{Owner: owner("other", "dave"), Ticket: ticket, Reason: "long print"},
				Lease: Lease{Since: stamp(now.Add(-3 * time.Hour)), TTLSecs: 3600},
			}},
		{Name: "bench", Description: "Test bench",
			Queue: []bayClaim{{Owner: owner("studio", "bob"), Ticket: ticket, Reason: "claiming it", Queued: now, Offered: now}}},
	}
	var rows []string
	for i := range bays {
		rows = append(rows, bays[i].status(bayOwner{}, true))
	}
	// A Bay whose record cannot be read, as the list request writes it.
	rows = append(rows, fmt.Sprintf("%q\n  UNAVAILABLE · %s", "broken", "unexpected end of JSON input"))
	text := strings.Join(rows, "\n")
	for _, part := range []string{"HELD by studio/alice", "EXPIRED · still held by other/dave", "Awaiting claim", " · ticket " + ticket, "registered local PIDs"} {
		if !strings.Contains(text, part) {
			t.Fatalf("the fixture does not cover %q:\n%s", part, text)
		}
	}

	got := parseBayList(text)
	want := []boardBay{
		{Name: "kora", State: bayFree},
		{Name: "pi", State: bayHeld, Holder: "studio/alice", Reason: "kernel suite · 9 boots, about 40 min", Expires: now.Add(50 * time.Minute),
			Queue: []boardBayClaim{{"studio/bob", "queued"}, {"other/carol", "queued"}}},
		{Name: "press", State: bayExpired, Holder: "other/dave", Reason: "long print", Expires: now.Add(-2 * time.Hour)},
		{Name: "bench", State: bayAwaiting, Queue: []boardBayClaim{{"studio/bob", "offered"}}},
		{Name: "broken", State: bayUnavailable, Reason: "unexpected end of JSON input"},
	}
	if len(got) != len(want) {
		t.Fatalf("read %d Bays from:\n%s", len(got), text)
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.Name != w.Name || g.State != w.State || g.Holder != w.Holder || g.Reason != w.Reason || !g.Expires.Equal(w.Expires) || !slices.Equal(g.Queue, w.Queue) {
			t.Fatalf("Bay %d:\n got %+v\nwant %+v", i, g, w)
		}
	}

	lines, inks := bayOverview(got, "", "studio", now)
	wantLines := []string{
		"", "WORKSTATION BAYS",
		"◆ kora  FREE",
		"◆ pi  HELD · alice",
		"  50m left",
		"  kernel suite · 9 boots, about 40 min",
		"  ↳ 1 bob · queued",
		"  ↳ 2 other/carol · queued",
		"◆ press  EXPIRED · other/dave",
		"  lease ran out 2.0h ago",
		"  long print",
		"◆ bench  AWAITING CLAIM",
		"  ↳ 1 bob · offered",
		"◆ broken  UNAVAILABLE",
		"  unexpected end of JSON input",
	}
	if !slices.Equal(lines, wantLines) {
		t.Fatalf("overview rows:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(wantLines, "\n"))
	}
	if want := " bgy  yyr  yyr "; inks != want {
		t.Fatalf("inks %q, want %q", inks, want)
	}

	// Seen from another Line, the same holders carry their Line's name.
	lines, _ = bayOverview(got, "", "other", now)
	if lines[3] != "◆ pi  HELD · studio/alice" || lines[7] != "  ↳ 2 carol · queued" || lines[8] != "◆ press  EXPIRED · dave" {
		t.Fatalf("from the other Line:\n%s", strings.Join(lines, "\n"))
	}

	// A long reason is cut, so one Bay cannot push the roster off the pane.
	long := []boardBay{{Name: "pi", State: bayHeld, Holder: "studio/alice", Reason: strings.Repeat("word ", 60), Expires: now.Add(time.Minute)}}
	if lines, _ = bayOverview(long, "", "studio", now); len([]rune(lines[4])) > 98 || !strings.HasSuffix(lines[4], "…") {
		t.Fatalf("a long reason: %q", lines[4])
	}
}

func TestBayOverviewWithoutAList(t *testing.T) {
	lines, inks := bayOverview(nil, "Start the workstation PBX to see its Bays.", "studio", time.Now())
	if !slices.Equal(lines, []string{"", "WORKSTATION BAYS", "Start the workstation PBX to see its Bays."}) || inks != " br" {
		t.Fatalf("a list that cannot be read: %q %q", lines, inks)
	}
	lines, inks = bayOverview(nil, "", "studio", time.Now())
	if !slices.Equal(lines, []string{"", "WORKSTATION BAYS", "No Bays on this workstation."}) || inks != " b " {
		t.Fatalf("no Bays: %q %q", lines, inks)
	}
	// Rows this build does not know leave the Bay listed by name.
	got := parseBayList("lathe · Shop lathe\n  RESERVED for maintenance\n  FREE soon")
	if len(got) != 1 || got[0].Name != "lathe" || got[0].State != "" {
		t.Fatalf("unknown rows: %+v", got)
	}
	if lines, inks = bayOverview(got, "", "studio", time.Now()); lines[2] != "◆ lathe" || inks != " b " {
		t.Fatalf("a Bay in an unknown state: %q %q", lines, inks)
	}
}

func TestBayOverviewSitsAboveTheRoster(t *testing.T) {
	// Spare capacity, as a slice built by appending has: an insert in place
	// would write into the cached rows.
	cached := switchboardSnapshot{
		Overview:     append(make([]string, 0, 32), "WORKSTATION PBX", "studio", "Extensions 2 · Calls 1", "Verified checkpoint 7", "", "ON THE LINE", "", "☏ alice  bound"),
		OverviewInks: "by g b R",
	}
	block, blockInks := []string{"", "WORKSTATION BAYS", "◆ pi  FREE"}, " bg"
	for round := 0; round < 2; round++ {
		// The reader hands out its cached snapshot on every poll.
		got := cached.withBayOverview(block, blockInks)
		want := []string{"WORKSTATION PBX", "studio", "Extensions 2 · Calls 1", "Verified checkpoint 7", "", "WORKSTATION BAYS", "◆ pi  FREE", "", "ON THE LINE", "", "☏ alice  bound"}
		if !slices.Equal(got.Overview, want) || got.OverviewInks != "by g bg b R" {
			t.Fatalf("round %d:\n%q\n%q", round, got.Overview, got.OverviewInks)
		}
		if len(cached.Overview) != 8 || cached.Overview[4] != "" || cached.Overview[5] != "ON THE LINE" || cached.OverviewInks != "by g b R" {
			t.Fatalf("round %d changed the cached snapshot: %q %q", round, cached.Overview, cached.OverviewInks)
		}
	}

	// Without a roster the block goes last, and short inks are filled out.
	bare := switchboardSnapshot{Overview: []string{"WORKSTATION PBX", "studio"}, OverviewInks: "b"}
	got := bare.withBayOverview(block, blockInks)
	if !slices.Equal(got.Overview, []string{"WORKSTATION PBX", "studio", "", "WORKSTATION BAYS", "◆ pi  FREE"}) || got.OverviewInks != "b  bg" {
		t.Fatalf("without a roster: %q %q", got.Overview, got.OverviewInks)
	}
}
