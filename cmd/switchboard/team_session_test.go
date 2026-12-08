package main

import (
	"testing"
	"time"
)

func TestTeamAway(t *testing.T) {
	cases := []struct {
		name           string
		running, waits bool
		parked         int
		idle, lock     bool
		row            bool
		stop           bool
		next           int
	}{
		{"a page that does not wait stops its helper", true, false, teamNotParked, false, false, true, true, teamNotParked},
		{"a page that waits keeps its helper", true, true, teamNotParked, false, false, true, false, teamWaits},
		{"and it goes on waiting", true, true, teamWaits, false, false, true, false, teamWaits},
		{"a wait that is over keeps the helper for the operator", true, false, teamWaitOver, false, false, true, false, teamWaitOver},
		{"ten idle minutes stop a wait", true, true, teamWaits, true, false, true, true, teamLockedWaiting},
		{"and a wait that is over", true, false, teamWaitOver, true, false, true, true, teamLockedWaiting},
		{"an idle page that does not wait leaves nothing on the row", true, false, teamNotParked, true, false, true, true, teamNotParked},
		{"a lock stops a wait and leaves nothing", true, true, teamWaits, false, true, true, true, teamNotParked},
		{"a lock stops a wait that is over", true, false, teamWaitOver, false, true, true, true, teamNotParked},
		{"a lock takes the note of a lock off the row", false, false, teamLockedWaiting, false, true, true, true, teamNotParked},
		{"the note of a lock stays while nothing runs", false, false, teamLockedWaiting, false, false, true, false, teamLockedWaiting},
		{"nothing runs and nothing is said", false, false, teamNotParked, false, false, true, false, teamNotParked},
		{"a helper that is gone leaves no wait", false, true, teamWaits, false, false, true, false, teamNotParked},
		{"without a row for the jobs a page that waits stops its helper", true, true, teamNotParked, false, false, false, true, teamNotParked},
		{"and so does a wait that loses its row", true, true, teamWaits, false, false, false, true, teamNotParked},
		{"and a wait that is over", true, false, teamWaitOver, false, false, false, true, teamNotParked},
		{"the note of a lock needs no row to stay", false, false, teamLockedWaiting, false, false, false, false, teamLockedWaiting},
	}
	for _, c := range cases {
		stop, next := teamAway(c.running, c.waits, c.parked, c.idle, c.lock, c.row)
		if stop != c.stop || next != c.next {
			t.Errorf("%s: stop %v and row %d, want %v and %d", c.name, stop, next, c.stop, c.next)
		}
	}
}

// The time the computer slept counts as time without input.
func TestTeamIdleTime(t *testing.T) {
	if got := teamIdleTime(time.Minute, time.Hour); got != time.Hour {
		t.Errorf("a minute awake inside an hour that passed counts as %v, want an hour", got)
	}
	if got := teamIdleTime(11*time.Minute, -time.Hour); got != 11*time.Minute {
		t.Errorf("eleven minutes with the clock set back count as %v, want eleven minutes", got)
	}
	// A time without a monotonic reading, as after Round(0), is compared by
	// the wall clock, so both readings agree here.
	last := time.Now()
	if got := sinceInput(last.Add(12*time.Minute), last); got != 12*time.Minute {
		t.Errorf("twelve minutes count as %v", got)
	}
	if got := sinceInput(last.Round(0).Add(12*time.Minute), last); got < 12*time.Minute-time.Second || got > 12*time.Minute+time.Second {
		t.Errorf("twelve minutes by the wall clock count as %v", got)
	}
}

func TestTeamPageOffers(t *testing.T) {
	page := nativeTeamPage{Title: "Red card", Poll: "refresh-card"}
	page.Buttons = append(page.Buttons, struct{ ID, Label string }{"refresh-card", "Check for request"}, struct{ ID, Label string }{"lock", "Lock admin"})
	for action, want := range map[string]bool{"lock": true, "refresh-card": true, "approve-card": false, "@copy": false, "@assistant": false, "open-desk": true, "": false} {
		if got := page.offers(action); got != want {
			t.Errorf("a page with Lock admin and Check for request offers %q: %v, want %v", action, got, want)
		}
	}
	page.Copy, page.ExtensionName = "yip ldr", "otto"
	if !page.offers("@copy") || !page.offers("@assistant") {
		t.Errorf("a page with a command to copy and an Extension to set up does not offer them")
	}
	if !page.waits() {
		t.Errorf("a page with an action to poll does not wait")
	}
	page.Error = "relay unreachable"
	if page.waits() {
		t.Errorf("a page with an error waits")
	}
}
