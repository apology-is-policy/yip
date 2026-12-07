package main

import (
	"slices"
	"testing"
	"time"
)

func TestPBXRecentContact(t *testing.T) {
	p := &pbxService{}
	if p.recentContact("studio", "alice") {
		t.Fatal("an Extension that never asked for anything is in recent contact")
	}
	// What a connected listener does by itself is not the assistant acting.
	for _, op := range []string{"check", "deliveries", "watch-deliveries", "bay_offers"} {
		p.touch("studio", "alice", op)
		if p.recentContact("studio", "alice") {
			t.Fatalf("%s counted as contact", op)
		}
	}
	for _, op := range []string{"presence", "read", "say", "hold"} {
		q := &pbxService{}
		q.touch("studio", "alice", op)
		if !q.recentContact("studio", "alice") {
			t.Fatalf("%s did not count as contact", op)
		}
		if q.recentContact("studio", "bob") || q.recentContact("other", "alice") {
			t.Fatalf("%s by alice on studio marked somebody else", op)
		}
	}
	p.contacts.Store("studio\x00alice", time.Now().Add(-pbxContactWindow-time.Second))
	if p.recentContact("studio", "alice") {
		t.Fatal("contact older than the window is still recent")
	}
	p.contacts.Store("studio\x00alice", time.Now().Add(-pbxContactWindow+10*time.Second))
	if !p.recentContact("studio", "alice") {
		t.Fatal("contact inside the window is not recent")
	}
}

// The roster keeps its text and says who was recently in contact through the
// line's ink, which the renderer animates.
func TestPBXRosterMarksRecentContact(t *testing.T) {
	s := switchboardSnapshot{PBXMembers: []pbxBoardMember{
		{Name: "alice", State: "bound", Provider: "claude-channels", Workspace: "/work/a", Recent: true},
		{Name: "bob", State: "bound", Provider: "codex", Workspace: "/work/b"},
		{Name: "carol", State: "registered", Recent: true},
	}}
	s.addPBXRoster()
	if len(s.OverviewInks) != len(s.Overview) {
		t.Fatalf("%d inks for %d lines", len(s.OverviewInks), len(s.Overview))
	}
	for label, want := range map[string]byte{"☏ alice  bound": 'R', "☏ bob  bound": 'g', "☏ carol  registered": 'y'} {
		i := slices.Index(s.Overview, label)
		if i < 0 {
			t.Fatalf("no roster line %q in %q", label, s.Overview)
		}
		if got := s.OverviewInks[i]; got != want {
			t.Errorf("%q has ink %q, want %q", label, got, want)
		}
	}
}
