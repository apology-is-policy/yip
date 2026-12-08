package main

import "testing"

func TestTeamAway(t *testing.T) {
	cases := []struct {
		name           string
		running, waits bool
		parked         int
		idle, lock     bool
		stop           bool
		next           int
	}{
		{"a page that does not wait stops its helper", true, false, teamNotParked, false, false, true, teamNotParked},
		{"a page that waits keeps its helper", true, true, teamNotParked, false, false, false, teamWaits},
		{"and it goes on waiting", true, true, teamWaits, false, false, false, teamWaits},
		{"a wait that is over keeps the helper for the operator", true, false, teamWaitOver, false, false, false, teamWaitOver},
		{"ten idle minutes stop a wait", true, true, teamWaits, true, false, true, teamLockedWaiting},
		{"and a wait that is over", true, false, teamWaitOver, true, false, true, teamLockedWaiting},
		{"an idle page that does not wait leaves nothing on the row", true, false, teamNotParked, true, false, true, teamNotParked},
		{"a lock stops a wait and leaves nothing", true, true, teamWaits, false, true, true, teamNotParked},
		{"a lock stops a wait that is over", true, false, teamWaitOver, false, true, true, teamNotParked},
		{"a lock takes the note of a lock off the row", false, false, teamLockedWaiting, false, true, true, teamNotParked},
		{"the note of a lock stays while nothing runs", false, false, teamLockedWaiting, false, false, false, teamLockedWaiting},
		{"nothing runs and nothing is said", false, false, teamNotParked, false, false, false, teamNotParked},
		{"a helper that is gone leaves no wait", false, true, teamWaits, false, false, false, teamNotParked},
	}
	for _, c := range cases {
		stop, next := teamAway(c.running, c.waits, c.parked, c.idle, c.lock)
		if stop != c.stop || next != c.next {
			t.Errorf("%s: stop %v and row %d, want %v and %d", c.name, stop, next, c.stop, c.next)
		}
	}
}
