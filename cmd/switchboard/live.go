package main

// #include <stdlib.h>
// #include "bridge.h"
import "C"

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unsafe"

	"github.com/mattn/go-runewidth"
)

type callSnapshot struct {
	ID, Subject, Status, Floor, Participants, Route, Progress string
	Turns                                                     int
	Last                                                      int64
}

// An Extension of the Line and a Line on this workstation, as the Exchange
// room shows them.
type boardJack struct {
	Name, Actor, Workstation, Assistant, Wake, Folder, Profile, Branch, Busy, State string
	Contact                                                                         int64
	Launch                                                                          bool
}

// The server a Line reaches other workstations through, a Bay with those who
// wait for it, and the files Yip keeps in one Extension's folder.
type boardOffice struct {
	Address string
	Entry   uint64
}

type boardBayData struct {
	Name, State, Holder, Reason string
	Expires                     int64
	Queue                       []struct{ Owner, State string }
}

type boardKept struct {
	Extension string
	Files     []struct{ Name, What, Git string }
}

type boardLineCard struct {
	Name, Kind string
	Extensions int
	Paused     bool
}

// The pair a PBX Line was made for by yip pair, and its two assistants as
// their own records of the conversation show them.
type boardPairSeat struct {
	Extension, Assistant, Pane, Model, TokensText, WindowText, Tree, Branch, State, Problem string
	Running, Missing                                                                        bool
	Tokens, Window, Since, Last                                                             int64
	Ahead, Changed                                                                          int
	Limits                                                                                  []boardPairLimit
	Events                                                                                  []boardPairEvent
}

type boardPairLimit struct {
	Name   string
	Used   int
	Resets int64
}

type boardPairEvent struct {
	At               int64
	Kind, Name, Text string
	Failed           bool
}

type boardPair struct {
	Name, Repository string
	Session, Read    bool
	Seats            []boardPairSeat
}

type boardSnapshot struct {
	Bays                                                                       []string
	BayInks                                                                    string
	Lines, PBXLines, RelayLines, RelayLabels, Extensions, LaunchableExtensions []string
	Line, ClientDir, Error, TranscriptID, Transcript                           string
	Calls                                                                      []callSnapshot
	Overview, Topology, Health, Broadcasts, Roadmaps                           []string
	HealthInks, BroadcastInks, RoadmapInks                                     string
	TranscriptInks, OverviewInks, TopologyInks                                 string
	RoadmapData                                                                []boardRoadmap
	Recent                                                                     []string
	PBXLamp, TrunkLamp, TrunkText                                              string
	Jacks                                                                      []boardJack
	LineCards                                                                  []boardLineCard
	Office                                                                     *boardOffice
	BayData                                                                    []boardBayData
	Kept                                                                       *boardKept
	Pair                                                                       *boardPair
}

type boardStation struct {
	ID, Name, Description, Status string
	Detour                        bool
}

type boardRoadmap struct {
	Agent, Arc, Description, Note, At string
	Done                              bool
	Stations                          []boardStation
}

func oneLine(text string) string {
	return strings.Join(strings.Fields(terminalCells(text)), " ")
}

func flag(on bool) C.int {
	if on {
		return 1
	}
	return 0
}

func snapshots(ctx context.Context, yip, dir string, selected, kept *atomic.Value, views *atomic.Uint32) <-chan boardSnapshot {
	updates := make(chan boardSnapshot, 1)
	go func() {
		defer close(updates)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			err := readSnapshots(ctx, yip, dir, selected, kept, views, updates, ticker.C)
			if ctx.Err() != nil {
				return
			}
			select {
			case updates <- boardSnapshot{Error: err.Error()}:
			case <-ctx.Done():
				return
			}
			select {
			case <-ticker.C:
			case <-ctx.Done():
				return
			}
		}
	}()
	return updates
}

// What the board asks of the snapshot stream once a second: the call on
// screen, and the things that are read only while something shows them.
type snapshotRequest struct {
	Selected                                 string
	Broadcasts, Roadmaps, Health, Bays, Pair bool
	RoadmapWidth                             int
	Kept                                     string
}

// views is what board_views answers: a bit for each thing on screen, and the
// width for drawn roadmap rows above them.
func snapshotRequestFor(selected string, views uint32, kept string) snapshotRequest {
	return snapshotRequest{Selected: selected, Broadcasts: views&1 != 0, Roadmaps: views&2 != 0, Health: views&4 != 0, Bays: views&8 != 0,
		Pair: views&16 != 0, RoadmapWidth: int(views >> 8), Kept: kept}
}

func readSnapshots(ctx context.Context, yip, dir string, selected, kept *atomic.Value, views *atomic.Uint32, updates chan<- boardSnapshot, tick <-chan time.Time) error {
	cmd := exec.CommandContext(ctx, yip, "switchboard", "--snapshot-stream")
	cmd.Dir = dir
	var stderr strings.Builder
	cmd.Stderr = &stderr
	requests, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer requests.Close()
	responses, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	defer responses.Close()
	if err := cmd.Start(); err != nil {
		return err
	}
	defer cmd.Wait()
	defer cmd.Process.Kill()
	send, receive := json.NewEncoder(requests), json.NewDecoder(responses)

	for {
		var next boardSnapshot
		v := views.Load()
		err = send.Encode(snapshotRequestFor(selected.Load().(string), v, kept.Load().(string)))
		if err == nil {
			err = receive.Decode(&next)
		}
		if err != nil {
			// Close a broken stream before waiting for stderr.
			_ = requests.Close()
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			if detail := strings.TrimSpace(stderr.String()); detail != "" {
				return fmt.Errorf("%s", detail)
			}
			return fmt.Errorf("read Yip snapshot: %w", err)
		}
		select {
		case updates <- next:
		case <-ctx.Done():
			return ctx.Err()
		}
		select {
		case <-tick:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func terminalCells(text string) string {
	var padded strings.Builder
	for _, r := range text {
		switch {
		case r == '\t':
			padded.WriteString("    ")
		case r == '\n':
			padded.WriteRune(r)
		case unicode.IsPrint(r):
			padded.WriteRune(r)
			if runewidth.RuneWidth(r) == 2 {
				padded.WriteByte(' ')
			}
		}
	}
	return padded.String()
}

func applySnapshot(next boardSnapshot, selected string) string {
	var allocations []*C.char
	copyString := func(s string) *C.char {
		p := C.CString(s)
		allocations = append(allocations, p)
		return p
	}
	defer func() {
		for _, p := range allocations {
			C.free(unsafe.Pointer(p))
		}
	}()

	C.board_lines(copyString(strings.Join(next.Lines, "\n")), copyString(strings.Join(next.RelayLines, "\n")), copyString(next.ClientDir), copyString(terminalCells(strings.Join(next.RelayLabels, "\n"))), copyString(strings.Join(next.Extensions, "\n")), copyString(strings.Join(next.PBXLines, "\n")), copyString(strings.Join(next.LaunchableExtensions, "\n")))
	C.board_snapshot(copyString(terminalCells(next.Line)), copyString(terminalCells(next.Error)),
		copyString(next.TranscriptID), copyString(terminalCells(next.Transcript)),
		copyString(terminalCells(strings.Join(next.Overview, "\n"))),
		copyString(terminalCells(strings.Join(next.Topology, "\n"))),
		copyString(next.TranscriptInks), copyString(next.OverviewInks), copyString(next.TopologyInks))
	for i, group := range []struct {
		rows []string
		inks string
	}{{next.Topology, next.TopologyInks}, {next.Health, next.HealthInks}, {next.Broadcasts, next.BroadcastInks}, {next.Roadmaps, next.RoadmapInks}, {next.Bays, next.BayInks}} {
		C.board_extra(C.int(i), copyString(terminalCells(strings.Join(group.rows, "\n"))), copyString(group.inks))
	}
	C.board_arcs_begin(copyString(terminalCells(strings.Join(next.Roadmaps, "\n"))), copyString(next.RoadmapInks))
	for _, r := range next.RoadmapData {
		var at int64
		if posted, err := time.Parse(time.RFC3339, r.At); err == nil {
			at = posted.Unix()
		}
		C.board_arc(copyString(r.Agent), copyString(oneLine(r.Arc)), copyString(terminalCells(r.Description)),
			copyString(terminalCells(r.Note)), flag(r.Done), C.longlong(at))
		for _, s := range r.Stations {
			C.board_station(copyString(s.ID), copyString(oneLine(s.Name)), copyString(terminalCells(s.Description)),
				copyString(s.Status), flag(s.Detour))
		}
	}
	C.board_arcs_end(copyString(strings.Join(next.Recent, "\n")))
	C.board_lamps(copyString(next.PBXLamp), copyString(next.TrunkLamp), copyString(oneLine(next.TrunkText)))
	C.board_exchange_begin()
	for _, j := range next.Jacks {
		C.board_jack(copyString(oneLine(j.Name)), copyString(oneLine(j.Actor)), copyString(oneLine(j.Workstation)), copyString(oneLine(j.Assistant)), copyString(oneLine(j.Wake)),
			copyString(oneLine(j.Folder)), copyString(oneLine(j.Profile)), copyString(oneLine(j.Branch)), copyString(oneLine(j.Busy)),
			copyString(j.State), C.longlong(j.Contact), flag(j.Launch))
	}
	for _, l := range next.LineCards {
		C.board_line_card(copyString(terminalCells(l.Name)), copyString(l.Kind), C.int(l.Extensions), flag(l.Paused))
	}
	if o := next.Office; o != nil {
		C.board_office(copyString(oneLine(o.Address)), C.longlong(o.Entry))
	}
	for _, b := range next.BayData {
		C.board_bay(copyString(oneLine(b.Name)), copyString(b.State), copyString(oneLine(b.Holder)), copyString(oneLine(b.Reason)), C.longlong(b.Expires))
		for _, c := range b.Queue {
			C.board_bay_claim(copyString(oneLine(c.Owner)), copyString(c.State))
		}
	}
	if k := next.Kept; k != nil {
		C.board_kept(copyString(oneLine(k.Extension)))
		for _, f := range k.Files {
			C.board_kept_file(copyString(oneLine(f.Name)), copyString(oneLine(f.What)), copyString(f.Git))
		}
	}
	C.board_exchange_end()
	if pair := next.Pair; pair != nil {
		C.board_pair_begin(copyString(oneLine(pair.Name)), copyString(oneLine(pair.Repository)), flag(pair.Session), flag(pair.Read))
		for _, s := range pair.Seats {
			C.board_pair_seat(copyString(oneLine(s.Extension)), copyString(oneLine(s.Assistant)), copyString(oneLine(s.Pane)), copyString(oneLine(s.Model)),
				copyString(oneLine(s.TokensText)), copyString(oneLine(s.WindowText)), C.longlong(s.Tokens), C.longlong(s.Window),
				copyString(oneLine(s.Tree)), copyString(oneLine(s.Branch)), C.int(s.Ahead), C.int(s.Changed), flag(s.Missing), flag(s.Running),
				copyString(s.State), C.longlong(s.Since), C.longlong(s.Last), copyString(oneLine(s.Problem)))
			for _, l := range s.Limits {
				C.board_pair_limit(copyString(oneLine(l.Name)), C.int(l.Used), C.longlong(l.Resets))
			}
			for _, e := range s.Events {
				C.board_pair_event(C.longlong(e.At), copyString(e.Kind), copyString(oneLine(e.Name)), copyString(oneLine(e.Text)), flag(e.Failed))
			}
		}
		C.board_pair_end()
	} else if next.Error == "" {
		// A snapshot that only reports a problem says nothing of the pair:
		// the room keeps what it had for the Line.
		C.board_pair_none()
	}
	index := 0
	for i, call := range next.Calls {
		if call.ID == selected {
			index = i
		}
		subject := strings.ReplaceAll(terminalCells(call.Subject), "\n", " ")
		C.board_add_call(copyString(call.ID), copyString(subject),
			copyString(terminalCells(call.Status)), copyString(terminalCells(call.Floor)), copyString(terminalCells(call.Participants)), copyString(call.Route), copyString(terminalCells(call.Progress)),
			C.longlong(call.Last), C.int(call.Turns))
	}
	C.board_select(C.int(index))
	if len(next.Calls) == 0 {
		return ""
	}
	return next.Calls[index].ID
}
