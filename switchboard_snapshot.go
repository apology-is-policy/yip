package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrrelay"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type switchboardSnapshot struct {
	Bays                                                                       []string         `json:",omitempty"`
	BayInks                                                                    string           `json:",omitempty"`
	PBXMembers                                                                 []pbxBoardMember `json:",omitempty"`
	ClientDir                                                                  string
	Lines, PBXLines, RelayLines, RelayLabels, Extensions, LaunchableExtensions []string
	Line                                                                       string
	Error                                                                      string
	TranscriptID                                                               string
	Transcript                                                                 string
	Calls                                                                      []switchboardCall
	Overview                                                                   []string
	Topology                                                                   []string
	Health, Broadcasts, Roadmaps                                               []string
	HealthInks, BroadcastInks, RoadmapInks                                     string
	TranscriptInks, OverviewInks, TopologyInks                                 string
	// The same arcs as Roadmaps, as data. The board draws its own lanes from
	// these so that a station can be selected. Roadmaps stays for a board
	// that predates the field, and is all an older PBX sends.
	RoadmapData []boardRoadmap `json:",omitempty"`
	// Extensions in recent contact, for the board's own roster drawing.
	Recent []string `json:",omitempty"`
	// The header's lamps: "on", "off", "warn", or empty for no lamp.
	PBXLamp, TrunkLamp, TrunkText string `json:",omitempty"`
}

type boardStation struct {
	ID, Name, Description, Status string
	Detour                        bool `json:",omitempty"`
}

type boardRoadmap struct {
	Agent, Arc, Description, Note, At string
	Done                              bool `json:",omitempty"`
	Stations                          []boardStation
}

// boardRoadmaps lists every station of each arc with where it stands. A
// detour follows the main-line station it leaves from, whatever order the
// arc was posted in.
func boardRoadmaps(roadmaps []Roadmap) []boardRoadmap {
	out := make([]boardRoadmap, 0, len(roadmaps))
	for _, r := range roadmaps {
		states := stationStates(r)
		b := boardRoadmap{Agent: terminalText(r.Agent), Arc: terminalText(r.Arc), Description: terminalText(r.Description),
			Note: terminalText(r.Note), At: r.At, Done: r.Done}
		add := func(i int) {
			s := r.Stations[i]
			b.Stations = append(b.Stations, boardStation{ID: s.ID, Name: terminalText(s.Name),
				Description: terminalText(s.Description), Status: states[i], Detour: s.Detour != ""})
		}
		for i, s := range r.Stations {
			if s.Detour != "" {
				continue
			}
			add(i)
			for j, d := range r.Stations {
				if d.Detour == s.ID {
					add(j)
				}
			}
		}
		out = append(out, b)
	}
	return out
}

type switchboardCall struct {
	ID, Subject, Status, Floor, Participants, Route, Progress string
}

func serveSwitchboardSnapshots(ctx context.Context, in io.Reader, out io.Writer) error {
	pbxName := os.Getenv("YIP_SWITCHBOARD_PBX")
	var pbxReader pbxBoardReader
	loader := &sbLoader{}
	state := sbState{}
	var lastDir string
	requests, responses := json.NewDecoder(in), json.NewEncoder(out)
	for {
		var raw json.RawMessage
		var req struct {
			Selected string
			ldrclient.ObservationViews
			Health, Bays bool
			RoadmapWidth int
		}
		if err := requests.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if len(raw) > 0 && raw[0] == '"' {
			if err := json.Unmarshal(raw, &req.Selected); err != nil {
				return err
			}
		} else if err := json.Unmarshal(raw, &req); err != nil {
			return err
		}
		selected := req.Selected
		if pbxName != "" {
			snap := pbxReader.read(ctx, pbxName, selected, req.ObservationViews, req.RoadmapWidth)
			boardLineChoices(&snap)
			// The overview always says who holds each Bay and who waits, as
			// the classic board does for its shared machines. The Bays
			// window shows the same list in full.
			bays, problem := boardBayList(ctx)
			if req.Bays {
				snap.setBays(bays, problem)
			}
			if snap.Error == "" {
				snap = snap.withBayOverview(bayOverview(parseBayList(bays), problem, pbxName, time.Now()))
			}
			if err := responses.Encode(snap); err != nil {
				return err
			}
			continue
		}
		if _, statErr := os.Stat(Root()); os.IsNotExist(statErr) {
			snap := switchboardSnapshot{Overview: []string{"Choose Line, then Create a Line, to connect your first Extension.", "Choose the Line at the right of the menu bar to open an existing one."}}
			boardLineChoices(&snap)
			if req.Bays {
				fillBoardBays(ctx, &snap)
			}
			if err := responses.Encode(snap); err != nil {
				return err
			}
			continue
		}
		att, remote, err := loadLDRAttachment()
		if att.ClientDir != lastDir {
			state = sbState{}
			loader = &sbLoader{}
			lastDir = att.ClientDir
		}
		if err != nil {
			state = sbState{err: err.Error(), relay: &sbRelay{}}
		} else if remote {
			if state.relay == nil {
				state.relay = &sbRelay{}
			}
			state = loadRelayViews(ctx, att, selected, state, req.ObservationViews)
		} else {
			state = loader.load()
		}
		snap := makeSwitchboardSnapshot(state, selected, req.ObservationViews, req.RoadmapWidth)
		if remote && err == nil {
			local, inks := localBoardTopology(state, &att)
			snap.Topology = append(snap.Topology, local...)
			snap.TopologyInks += inks
		}
		snap.ClientDir = att.ClientDir
		snap.Extensions = LineNames()
		for _, name := range snap.Extensions {
			if pr, ok := state.presence[name]; ok && pr.Live() {
				snap.Recent = append(snap.Recent, name)
			}
		}
		if remote {
			snap.TrunkLamp, snap.TrunkText = "on", "relay"
			if err != nil || state.err != "" {
				snap.TrunkLamp = "warn"
			}
		}
		if req.Bays {
			fillBoardBays(ctx, &snap)
		}
		boardLineChoices(&snap)

		if req.Health {
			for _, id := range snap.Lines {
				entry, exists, entryErr := att, remote, err
				if id != activeLine {
					entry, exists, entryErr = readLDRAttachment(filepath.Join(lineDirFor(id), "ldr.json"), "")
				}
				if !exists {
					continue
				}
				label := "Attachment needs attention"
				if entryErr == nil {
					if origin, e := ldrclient.ConfiguredOrigin(entry.ClientDir); e == nil {
						label = origin.URL
					} else {
						label = "Client directory unavailable · " + entry.ClientDir
					}
				}
				snap.RelayLines = append(snap.RelayLines, id)
				snap.RelayLabels = append(snap.RelayLabels, strings.ReplaceAll(terminalText(label), "\n", " "))
			}
		}
		if socket := os.Getenv("YIP_RELAY_ADMIN_SOCKET"); req.Health && socket != "" {
			probe, stop := context.WithTimeout(ctx, 2*time.Second)
			admin, e := ldrrelay.ReadAdminStatus(probe, socket)
			stop()
			snap.Health = append(snap.Health, "", "Relay host · local admin socket")
			if e != nil {
				snap.Health = append(snap.Health, e.Error())
				snap.HealthInks += strings.Repeat(" ", len(snap.Health)-1-len(snap.HealthInks)) + "r"
			} else if st := admin.Admission; st != nil {
				snap.Health = append(snap.Health, fmt.Sprintf("Active tunnels %d · authenticating %d", st.Tunnels, st.Handshakes), fmt.Sprintf("Pending challenges %d · sessions %d", st.Pending, st.Sessions), fmt.Sprintf("Overload rejections %d", st.Overload))
			} else {
				snap.Health = append(snap.Health, "Admission counters unavailable")
			}
			if admin != nil {
				for _, line := range admin.Lines {
					state := "Clock trusted"
					if !line.Clock.Trusted {
						state = "Clock uncertain · " + line.Clock.UncertainReason
					}
					if line.Quarantined {
						state += " · Quarantined: " + line.QuarantineReason
					}
					snap.Health = append(snap.Health, fmt.Sprintf("Line %s · seq %d · %s", line.LineID, line.HeadSeq, state))
				}
			}
		}
		if err := responses.Encode(snap); err != nil {
			return err
		}
	}
}

func makeSwitchboardSnapshot(state sbState, selected string, views ldrclient.ObservationViews, roadmapWidth int) switchboardSnapshot {
	snapshot := switchboardSnapshot{Line: activeLine, Error: state.err}
	view := &view{st: state}
	route := "Local call"
	if state.relay != nil {
		route = "Long-distance call"
	}
	p := switchboardPalette()
	fillBoardConversations(&snapshot, view, selected, route, p)
	snapshot.Overview, snapshot.OverviewInks = snapshotLines(view.dashboard(33, p), p)
	if state.relay == nil {
		snapshot.Topology, snapshot.TopologyInks = localBoardTopology(state, nil)
		snapshot.Health = []string{"Local line · " + activeLine, "No relay attachment"}
		if views.Broadcasts {
			for _, call := range state.calls {
				if call.broadcast != nil {
					rows, inks := snapshotLines(broadcastTranscript(call, 65, p), p)
					snapshot.Broadcasts = append(snapshot.Broadcasts, rows...)
					snapshot.BroadcastInks += inks
				}
			}
		}

	} else {
		snapshot.Topology, snapshot.TopologyInks = snapshotLines(view.relayTopology(p), p)

		r := state.relay
		snapshot.Health, snapshot.HealthInks = snapshotLines(view.relayDashboard(65, p), p)
		stage := r.Stage
		if stage != "" {
			snapshot.Health = append([]string{stage}, snapshot.Health...)
			shade := "g"
			if state.err != "" {
				shade = "r"
			}
			snapshot.HealthInks = shade + snapshot.HealthInks
		}
		if r.Status.LineID != "" {
			snapshot.Health = append(snapshot.Health, "", "Workstation · "+r.Status.DirKind,
				fmt.Sprintf("Generation %d · auth epoch %d", r.Status.Generation, r.Status.AuthEpoch),
				fmt.Sprintf("Projection %d · delivery scan %d", r.Status.ProjectedSeq, r.Status.ScannedSeq),
				fmt.Sprintf("Outbox entries %d", r.Status.OutboxCount))
		}
		fillRelayBroadcasts(&snapshot, r)
	}

	if views.Roadmaps {
		fillBoardRoadmaps(&snapshot, view, roadmapWidth, p)
	}

	return snapshot
}

func fillRelayBroadcasts(snapshot *switchboardSnapshot, r *sbRelay) {
	for _, b := range r.Broadcasts {
		snapshot.Broadcasts = append(snapshot.Broadcasts, terminalText(b.Kind+" · "+b.By+" · "+b.ID), terminalText(b.Body), terminalText("Recipients: "+strings.Join(b.Recipients, ", ")))
		for _, rep := range b.Replies {
			snapshot.Broadcasts = append(snapshot.Broadcasts, terminalText(rep.From+" · "+rep.Body))
		}
	}

	if r.BroadcastError != "" {
		snapshot.Broadcasts = append(snapshot.Broadcasts, terminalText(r.BroadcastError))
	}
}

func fillBoardRoadmaps(snapshot *switchboardSnapshot, view *view, roadmapWidth int, p palette) {
	if roadmapWidth <= 0 {
		roadmapWidth = 65
	}
	width := min(256, max(20, roadmapWidth))
	var notices []string
	if r := view.st.relay; r != nil {
		for _, reg := range r.Roadmaps {
			var payload ldrRoadmapPayload
			switch {
			case reg.ReadStatus != ldrcore.ReadOK:
				notices = append(notices, fmt.Sprintf("%s · %s · epoch %d", reg.Actor, reg.ReadStatus, reg.KeyEpoch))
			case json.Unmarshal(reg.Plaintext, &payload) != nil:
				notices = append(notices, reg.Actor+" · unreadable roadmap")
			case payload.Cleared:
				continue
			case payload.Roadmap == nil || normalizeRoadmap(payload.Roadmap) != nil:
				notices = append(notices, reg.Actor+" · invalid roadmap")
			default:
				rm := *payload.Roadmap
				rm.Agent = reg.Actor
				if reg.Historical {
					rm.Arc += " [historical]"
				}
				view.st.roadmaps = append(view.st.roadmaps, rm)
			}
		}
		if r.RoadmapError != "" {
			notices = append(notices, r.RoadmapError)
		}
	}
	snapshot.Roadmaps, snapshot.RoadmapInks = snapshotLines(view.mapLines(width, p), p)
	snapshot.RoadmapData = boardRoadmaps(view.st.roadmaps)
	for _, notice := range notices {
		snapshot.Roadmaps = append(snapshot.Roadmaps, terminalText(notice))
		snapshot.RoadmapInks += "y"
	}
}

func fillBoardConversations(snapshot *switchboardSnapshot, view *view, selected, route string, p palette) {
	for i, call := range view.st.calls {
		participants := call.call.From + " ⇄ " + call.call.To
		kind := route
		floor := call.floor
		if call.closed || call.status == "resolved" || call.status == "archived" {
			floor = ""
		}
		if call.broadcast != nil {
			participants = fmt.Sprintf("%s → %d recipients", call.broadcast.By, len(call.broadcast.Recipients))
			kind = "Broadcast · " + call.broadcast.Kind
		}
		snapshot.Calls = append(snapshot.Calls, switchboardCall{
			ID: call.call.ID, Subject: terminalText(call.call.Subject), Status: call.status, Floor: floor, Participants: participants, Route: kind, Progress: call.progress(),
		})
		if call.call.ID == selected {
			view.sel = i
		}
	}
	if call := view.selectedConversation(); call != nil {
		var transcript, inks strings.Builder
		if call.broadcast != nil {
			rows, tones := snapshotLines(broadcastTranscript(call, 160, p), p)
			transcript.WriteString(strings.Join(rows, "\n"))
			inks.WriteString(tones)
		} else {
			for i, entry := range call.entries {
				if i > 0 {
					transcript.WriteString("\n\n")
					inks.WriteByte('d')
				}
				header := terminalText(entry.from + " · " + entry.kind)
				if entry.n > 0 {
					header += fmt.Sprintf(" #%d", entry.n)
				}
				if stamp := strings.TrimSpace(shortTime(entry.at)); stamp != "" {
					header += " · " + stamp
				}
				ink := byte('b')
				switch {
				case entry.kind == "BARGE":
					ink = 'r'
				case entry.kind == "HUMAN" || entry.kind == "STATE":
					ink = 'y'
				case entry.kind == "TURN" && entry.from == call.call.To:
					ink = 'g'
				}
				body := terminalText(entry.body)
				transcript.WriteString(header + "\n" + body)
				inks.WriteByte(ink)
				inks.WriteString(strings.Repeat(" ", strings.Count(body, "\n")+1))
			}
		}
		snapshot.TranscriptInks = inks.String()
		snapshot.TranscriptID = call.call.ID
		snapshot.Transcript = strings.TrimRight(transcript.String(), "\n")
	}
}

// Preserve the status renderer’s semantic accents while sending only plain text over the stream.
// Each byte describes one logical row; ordinary text uses the default foreground.
func snapshotLines(rows []string, p palette) ([]string, string) {
	var inks strings.Builder
	for i, row := range rows {
		ink := byte(' ')
		switch {
		case strings.Contains(row, p.red):
			ink = 'r'
		case strings.Contains(row, p.amber):
			ink = 'y'
		case strings.Contains(row, p.green):
			ink = 'g'
		case strings.Contains(row, p.cyan), strings.Contains(row, p.violet):
			ink = 'b'
		}
		inks.WriteByte(ink)
		rows[i] = terminalText(row)
	}
	return rows, inks.String()
}

func localBoardTopology(st sbState, att *LDRAttachment) ([]string, string) {
	rows := []string{"Local line · " + activeLine}
	inks := "y"
	members, seats := LoadMembers(), LoadSeats()
	names := st.members
	if att != nil {
		names = LineNames()
	}
	if len(names) == 0 {
		return append(rows, "No local agents registered."), inks + "b"
	}
	for i, name := range names {
		branch, indent := "├─ ", "│  "
		if i+1 == len(names) {
			branch, indent = "└─ ", "   "
		}
		label := name
		if att != nil {
			label += " → relay actor " + att.actorFor(name)
		}
		rows = append(rows, branch+terminalText(label))
		inks += "g"
		detail := "Worktree · " + members.PathOf(name)
		if seat, ok := seats.Seats[name]; ok {
			detail = seatDescription(seat)
		}
		rows = append(rows, indent+terminalText(detail))
		inks += " "
		status := st.endpoints[name]
		if att != nil {
			status = EndpointStatus(name)
		}
		if status != "" {
			rows = append(rows, indent+terminalText(status))
			inks += "b"
		}
	}
	return rows, inks
}
