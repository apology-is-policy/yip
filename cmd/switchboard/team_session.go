package main

// #include "bridge.h"
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"time"

	"github.com/gdamore/tcell/v2"
)

type nativeTeamPage struct {
	Title, Detail, Error, Copy, Poll string
	ExtensionLine, ExtensionName     string
	Fields                           []struct {
		Label, Value string
		Secret       bool
	}
	Buttons  []struct{ ID, Label string }
	Unlocked bool
}
type nativeTeamResponse struct {
	page nativeTeamPage
	err  error
}
type boardTeamSession struct {
	ctx        context.Context
	bin, dir   string
	stopHelper context.CancelFunc
	stdin      io.WriteCloser
	enc        *json.Encoder
	dec        *json.Decoder
	reply      chan nativeTeamResponse
	lastInput  time.Time
	nextPoll   time.Time
	current    nativeTeamPage
	// What the row of jobs says of the helper while its room is off screen.
	parked int
	// The request in flight is the operator's own, not a poll.
	asked bool
	// A click that came while a poll was in flight, for the frame after its
	// reply.
	pending string
	// The room holds a page. Without a helper behind it, that page is stale.
	shown bool
}

// A page that names an action to poll is waiting for something outside the
// board: a request, an approval. Its helper outlives the room, so that the
// wait goes on while the operator works elsewhere; the row of jobs says so.
const (
	teamNotParked = iota
	// The page waits and its helper polls. What was unlocked stays unlocked.
	teamWaits
	// A poll brought a page that no longer waits, or an error.
	teamWaitOver
	// The helper was stopped after ten minutes without input, or closed,
	// while its page waited.
	teamLockedWaiting
)

const teamIdle = 10 * time.Minute

// How long the helper has gone without input. The monotonic clock may stand
// still while the computer sleeps, and the wall clock may be set back. The
// longer of the two readings counts, so that a board that slept does not
// wake up unlocked.
func teamIdleTime(monotonic, wall time.Duration) time.Duration {
	if wall > monotonic {
		return wall
	}
	return monotonic
}
func sinceInput(now, last time.Time) time.Duration {
	return teamIdleTime(now.Sub(last), now.Round(0).Sub(last.Round(0)))
}

// Whether a page offers an action. A click that was made on the page before
// it counts only then; the helper checks it once more.
func (p nativeTeamPage) offers(action string) bool {
	switch action {
	case "@copy":
		return p.Copy != ""
	case "@assistant":
		return p.ExtensionName != ""
	case "open-desk":
		// The Team menu asks for it on any page.
		return true
	}
	for _, b := range p.Buttons {
		if b.ID == action {
			return true
		}
	}
	return false
}
func (p nativeTeamPage) waits() bool {
	// A page with an error is not polled, so it does not wait.
	return p.Poll != "" && p.Error == ""
}

// What becomes of the helper while its room is off screen: whether it is
// stopped, and what the row of jobs says then. A helper whose page does not
// wait stops when the room is left, as it did when its window was closed.
func teamAway(running, waits bool, parked int, idle, lock, row bool) (stop bool, next int) {
	switch {
	case lock:
		return true, teamNotParked
	case !running:
		// Nothing runs: a lock that was noted stays noted until it is dropped.
		if parked == teamLockedWaiting {
			return false, teamLockedWaiting
		}
		return false, teamNotParked
	case !row:
		// The terminal has no row for the jobs: a helper that nothing on
		// screen speaks of does not run.
		return true, teamNotParked
	case !waits && parked != teamWaitOver:
		return true, teamNotParked
	case idle:
		return true, teamLockedWaiting
	case parked == teamWaitOver:
		return false, teamWaitOver
	}
	return false, teamWaits
}

func (t *boardTeamSession) park(state int) {
	if t.parked != state {
		t.parked = state
		C.board_team_parked(C.int(state))
	}
}

func (t *boardTeamSession) start() error {
	ctx, cancel := context.WithCancel(t.ctx)
	cmd := exec.CommandContext(ctx, t.bin, "ldr", "team-board")
	cmd.Dir = t.dir
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		stdin.Close()
		cancel()
		return err
	}
	if err = cmd.Start(); err != nil {
		stdin.Close()
		out.Close()
		cancel()
		return err
	}
	t.stopHelper = cancel
	t.stdin = stdin
	t.enc = json.NewEncoder(stdin)
	t.dec = json.NewDecoder(out)
	// stdout is consumed before Wait. The helper is killed and reaped even
	// if a network request is in flight when the operator closes the pane.
	go func() { <-ctx.Done(); _ = cmd.Wait() }()
	return nil
}
func (t *boardTeamSession) stop() {
	if t.stopHelper != nil {
		t.stopHelper()
		_ = t.stdin.Close()
	}
	t.stopHelper = nil
	t.reply = nil
	t.asked = false
	t.pending = ""
	t.current = nativeTeamPage{}
	t.enc = nil
	t.dec = nil
	t.stdin = nil
}
func (t *boardTeamSession) touch(now time.Time) {
	// The next frame stops a helper that was idle for too long; this input
	// comes after the fact and does not save it.
	if t.stopHelper != nil && sinceInput(now, t.lastInput) >= teamIdle {
		t.frame(nil, now)
	}
	t.lastInput = now
}
func (t *boardTeamSession) show(p nativeTeamPage) {
	showTeamPage(p)
	t.shown = p.Title != ""
}
func showTeamPage(p nativeTeamPage) {
	v, free := cstrings(p.Title, p.Detail, p.Error, p.Copy)
	defer free()
	var unlocked C.int
	if p.Unlocked {
		unlocked = 1
	}
	C.board_team_reset(v[0], v[1], v[2], v[3], unlocked)
	for _, f := range p.Fields {
		v, free := cstrings(f.Label, f.Value)
		var secret C.int
		if f.Secret {
			secret = 1
		}
		C.board_team_field(v[0], v[1], secret)
		free()
	}
	for _, b := range p.Buttons {
		v, free := cstrings(b.ID, b.Label)
		C.board_team_button(v[0], v[1])
		free()
	}
}
func (t *boardTeamSession) frame(screen tcell.Screen, now time.Time) {
	action := C.GoString(C.board_team_command())
	if action == "" {
		action = t.pending
	}
	t.pending = ""
	running := t.stopHelper != nil
	idle := running && sinceInput(now, t.lastInput) >= teamIdle
	if C.board_team_visible() != 0 {
		t.park(teamNotParked)
		if action == "@lock" || idle {
			t.stop()
			t.show(nativeTeamPage{})
			return
		}
	} else {
		stop, parked := teamAway(running, t.current.waits(), t.parked, idle, action == "@lock", C.board_jobs_fit() != 0)
		if stop || action == "@lock" {
			t.stop()
			t.show(nativeTeamPage{})
		} else if !running && t.shown {
			// A page without a helper behind it is stale. The room asks
			// for a fresh one when it is entered again.
			t.current = nativeTeamPage{}
			t.show(nativeTeamPage{})
		}
		t.park(parked)
		if stop || !running {
			return
		}
	}
	if t.reply != nil {
		select {
		case result := <-t.reply:
			t.reply = nil
			asked := t.asked
			t.asked = false
			away := C.board_team_visible() == 0
			switch {
			case result.err != nil:
				// Off screen the next frame takes this page away again,
				// and the room asks for a fresh one when it is entered.
				t.stop()
				result.page = nativeTeamPage{Title: "Team administration", Error: "The private Team session closed. Leave the Team room and enter it again to unlock and resume."}
				if away {
					t.park(teamLockedWaiting)
				}
			case away && !result.page.waits() && asked:
				// The operator's own action, sent before the room was left,
				// brought a page that does not wait. The room is left on
				// it, which locks it.
				t.stop()
				t.show(nativeTeamPage{})
				t.park(teamNotParked)
				return
			case away && !result.page.waits():
				// The wait is over, or stuck: the row of jobs asks for the operator.
				t.park(teamWaitOver)
			}
			t.nextPoll = now.Add(5 * time.Second)
			t.current = result.page
			t.show(t.current)
			// A click that came while a poll was in flight was made on the
			// page this reply has just replaced. It counts where the new
			// page offers the same action.
			if result.err == nil && !away && action != "" && t.current.offers(action) {
				t.pending = action
			}
		default:
		}
		return
	}
	auto := action == "" && t.current.waits() && !now.Before(t.nextPoll)
	if auto {
		action = t.current.Poll
	}
	if action == "" {
		return
	}
	if action == "@assistant" {
		v, free := cstrings(t.current.ExtensionLine, t.current.ExtensionName)
		C.board_team_assistant(v[0], v[1])
		free()
		C.board_team_sent(0)
		return
	}
	if action == "@copy" {
		if screen != nil {
			screen.SetClipboard([]byte(t.current.Copy))
		}
		C.board_team_sent(0)
		return
	}
	if t.stopHelper == nil {
		if err := t.start(); err != nil {
			t.show(nativeTeamPage{Title: "Team administration", Error: err.Error()})
			return
		}
		t.lastInput = now
	}
	values := make([]string, len(t.current.Fields))
	for i := range values {
		ptr := C.board_team_value(C.int(i))
		if ptr != nil {
			values[i] = C.GoString(ptr)
		}
	}
	// Clear native password buffers as soon as the form is submitted.
	title := t.current.Title
	if title == "" {
		title = "Team administration"
	}
	if !auto {
		t.show(nativeTeamPage{Title: title, Unlocked: t.current.Unlocked})
		C.board_team_sent(1)
	}
	t.asked = !auto
	enc, dec := t.enc, t.dec
	reply := make(chan nativeTeamResponse, 1)
	t.reply = reply
	go func() {
		var res nativeTeamResponse
		res.err = enc.Encode(struct {
			Action string
			Values []string
		}{action, values})
		clear(values)
		if res.err == nil {
			res.err = dec.Decode(&res.page)
		}
		if res.err == nil && res.page.Title == "" {
			res.err = errors.New("invalid Team page")
		}
		reply <- res
	}()
}
