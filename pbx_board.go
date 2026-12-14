package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/apology-is-policy/yip/internal/pbxipc"
	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
)

const pbxBoardPrefix = "PBX · "

// Only operator-visible binding information belongs in the observation.
type pbxBoardMember struct {
	Name, State, Provider, Workspace string
	Recent                           bool `json:",omitempty"` // its session acted within pbxContactWindow
}

// Operator observation runs inside the Line's existing critical section. It
// syncs the verified client without scanning deliveries or resolving writes.
func (p *pbxService) observe(ctx context.Context, dir string, line pbxLine, r pbxRequest) (pbxReply, error) {
	cl, err := openPBXReplica(ctx, dir, line, ldrclient.OpenObserver)
	if err != nil {
		return pbxReply{}, err
	}
	defer cl.Close()
	var s *ldrrelay.SessionClient
	detail := ""
	var registers ldrrelay.RegisterCursor
	var refresh int64
	if line.ClientDir != "" {
		t := p.trunk(line.Name)
		if t == nil {
			return pbxReply{}, errors.New("Trunk disconnected")
		}
		ready, state := t.status()
		if !ready {
			return pbxReply{}, fmt.Errorf("Trunk %s", state)
		}
		if err = pbxCheckMembership(cl, line.ClientDir); err != nil {
			return pbxReply{}, err
		}
		detail = state
		if r.Roadmaps {
			t.mu.RLock()
			registers = t.registers
			t.mu.RUnlock()
			// Older relays cannot invalidate a register-only view.
			if registers == (ldrrelay.RegisterCursor{}) {
				refresh = time.Now().Unix()
			}
		}
	} else {
		s, err = cl.Dial(ctx, ldrcrypto.PrincipalCredential)
		if err != nil {
			return pbxReply{}, err
		}
		defer s.Close()
		if _, err = cl.Sync(ctx, s); err != nil {
			return pbxReply{}, err
		}
	}
	status := cl.Status()
	if r.Roadmaps && line.ClientDir == "" {
		hint, err := s.WaitLine(ctx, status.CheckpointSeq, ldrrelay.RegisterCursor{}, 0)
		if err != nil {
			return pbxReply{}, err
		}
		registers = hint.Registers
	}
	// Who was recently in contact changes without any change to the Line, so it
	// is part of what makes a cached snapshot stale.
	var recent []string
	for name, b := range line.Extensions {
		if b.TokenHash != "" && p.recentContact(line.Name, name) {
			recent = append(recent, name)
		}
	}
	slices.Sort(recent)
	// Modem transfers are journaled on this workstation, outside the Line.
	transfers, journal := readModemJournal(p.home, line.ID)
	key, _ := json.Marshal([]any{line.ID, status.CheckpointHd, status.HasEpochKeys, line.Extensions, r.Call, detail, r.Broadcasts, r.Roadmaps, r.RoadmapWidth, registers, refresh, recent, journal})
	tag := pbxTokenHash(string(key))
	if tag == r.Expect {
		return pbxReply{Tag: tag}, nil
	}
	if s == nil {
		s, err = cl.Dial(ctx, ldrcrypto.PrincipalCredential)
		if err != nil {
			return pbxReply{}, err
		}
		defer s.Close()
	}
	obs, err := cl.ObserveCheckpoint(ctx, s, r.Call, nil, ldrclient.ObservationViews{Broadcasts: r.Broadcasts, Roadmaps: r.Roadmaps})
	if err != nil {
		return pbxReply{}, err
	}
	snap := switchboardSnapshot{Line: pbxBoardPrefix + line.Name}
	state := observedCallState(&sbRelay{CallObservation: obs})
	addModemEntries(&state, transfers)
	source := "Workstation PBX"
	if line.ClientDir != "" {
		source = "Workstation PBX · Trunk"
	}
	v := &view{st: state}
	palette := switchboardPalette()
	fillBoardConversations(&snap, v, r.Call, source, palette)
	if r.Broadcasts {
		fillRelayBroadcasts(&snap, state.relay)
	}
	if r.Roadmaps {
		fillBoardRoadmaps(&snap, v, r.RoadmapWidth, palette)
	}
	if obs.BroadcastError != "" || obs.RoadmapError != "" {
		tag = "retry-" + tag
	}
	for ext := range line.Extensions {
		snap.Extensions = append(snap.Extensions, ext)
	}
	slices.Sort(snap.Extensions)
	snap.Overview = []string{"WORKSTATION PBX", line.Name, fmt.Sprintf("Extensions %d · Calls %d", len(snap.Extensions), len(snap.Calls)), fmt.Sprintf("Verified checkpoint %d", status.CheckpointSeq)}
	snap.OverviewInks = "by g"
	snap.Health = []string{"Workstation PBX · " + line.Name, "Private local socket", fmt.Sprintf("Verified checkpoint %d · key epoch %d", status.CheckpointSeq, status.KeyEpoch)}
	snap.HealthInks = "b g"
	snap.Topology = []string{"Workstation PBX · " + line.Name}
	snap.TopologyInks = "b"
	if line.ClientDir != "" {
		snap.ClientDir = line.ClientDir
		desc, _, _, _ := cl.Descriptor()
		snap.Health = append(snap.Health, "Trunk · "+terminalText(desc.RelayOrigin.URL))
		snap.HealthInks += "b"
		snap.Overview = append(snap.Overview, "Trunk · "+detail)
		snap.OverviewInks += "b"
	}
	for index, name := range snap.Extensions {
		b := line.Extensions[name]
		member := pbxBoardMember{Name: name, State: "registered"}
		if b.TokenHash != "" {
			member.State, member.Provider, member.Workspace = "bound", b.Provider, b.Workspace
			member.Recent = p.recentContact(line.Name, name)
		}
		snap.PBXMembers = append(snap.PBXMembers, member)
		detail := member.State
		if member.Provider != "" {
			snap.LaunchableExtensions = append(snap.LaunchableExtensions, name)
			detail += " · " + member.Provider + " · " + terminalText(member.Workspace)
		}
		branch := "├─ "
		if index == len(snap.Extensions)-1 {
			branch = "└─ "
		}
		snap.Topology = append(snap.Topology, branch+name+" · "+detail)
		snap.TopologyInks += "g"
	}
	if line.ClientDir != "" {
		for _, actor := range obs.Actors {
			if actor.Live && actor.Cred != line.Credential {
				snap.Topology = append(snap.Topology, "☏ "+terminalText(actor.ID)+" · remote · "+terminalText(actor.Namespace))
				snap.TopologyInks += "b"
			}
		}
	}
	return pbxReply{Board: &snap, Tag: tag}, nil
}

// Older protocol 1 daemons supply the same details in ordered topology rows.
func legacyPBXMembers(s switchboardSnapshot) []pbxBoardMember {
	var members []pbxBoardMember
	for i, name := range s.Extensions {
		m := pbxBoardMember{Name: name}
		if i+1 < len(s.Topology) {
			row := strings.TrimPrefix(strings.TrimPrefix(s.Topology[i+1], "├─ "), "└─ ")
			if details, ok := strings.CutPrefix(row, name+" · "); ok {
				state, launch, _ := strings.Cut(details, " · ")
				if state == "registered" || state == "bound" {
					m.State = state
					m.Provider, m.Workspace, _ = strings.Cut(launch, " · ")
				}
			}
		}
		members = append(members, m)
	}
	return members
}

func (s *switchboardSnapshot) addPBXRoster() {
	members := s.PBXMembers
	if members == nil {
		members = legacyPBXMembers(*s)
	}
	s.Overview = append(s.Overview, "", "ON THE LINE")
	s.OverviewInks += " b"
	if len(members) == 0 {
		s.Overview = append(s.Overview, "No Extensions registered.")
		s.OverviewInks += " "
		return
	}
	for _, m := range members {
		label := "☏ " + m.Name
		if m.State != "" {
			label += "  " + m.State
		}
		s.Overview = append(s.Overview, "", label)
		if m.State == "bound" && m.Recent {
			// The renderer pulses the mark and colours the name; the text
			// stays the same for a terminal that shows neither.
			s.OverviewInks += " R"
		} else if m.State == "bound" {
			s.OverviewInks += " g"
		} else {
			s.OverviewInks += " y"
		}
		provider := assistantName(m.Provider)
		if wake := pbxWake(m.Provider); wake != "" {
			provider += " · " + wake
		}
		if provider != "" {
			s.Overview = append(s.Overview, "  "+provider)
			s.OverviewInks += "b"
		}
		if path := homeShort(m.Workspace); path != "" {
			s.Overview = append(s.Overview, "  "+strings.ReplaceAll(terminalText(path), "\n", " "))
			s.OverviewInks += " "
		}
	}
}

// How a notice reaches a PBX Extension while its assistant is idle, where
// the provider it was set up with says so.
func pbxWake(provider string) string {
	switch provider {
	case "claude-rewake":
		return "Automatic wakeup"
	case "claude-channels":
		return "Live Channels"
	}
	return ""
}

// setPBXJacks reads the Extensions of a PBX Line as data: those registered on
// this workstation, then those the Trunk brings from other workstations. The
// service lists the second kind as topology rows, which an older service
// writes the same way.
func (s *switchboardSnapshot) setPBXJacks() {
	members := s.PBXMembers
	if members == nil {
		members = legacyPBXMembers(*s)
	}
	s.Jacks = nil
	for _, m := range members {
		j := boardJack{Name: m.Name, Assistant: assistantName(m.Provider), Wake: pbxWake(m.Provider),
			Folder: homeShort(m.Workspace), State: "quiet", Launch: m.Provider != ""}
		switch {
		case m.State == "registered":
			j.State = "unset"
		case m.State == "bound" && m.Recent:
			j.State = "contact"
		}
		s.Jacks = append(s.Jacks, j)
	}
	for _, row := range s.Topology {
		rest, ok := strings.CutPrefix(row, "☏ ")
		if !ok {
			continue
		}
		if name, workstation, ok := strings.Cut(rest, " · remote · "); ok && name != "" && workstation != "" {
			s.Jacks = append(s.Jacks, boardJack{Name: name, Workstation: workstation, State: "remote"})
		}
	}
}

// Include stopped PBXs in the picker without starting the service when the
// operator is observing an unrelated checkout.
func pbxBoardLines() ([]pbxLine, error) {
	home, err := pbxipc.Home()
	if err != nil {
		return nil, err
	}
	if err = pbxipc.CheckHome(home); os.IsNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return pbxRegistries(home)
}

// A checkout can belong to several Lines. Only choose a Line when its
// registered workspace identifies it unambiguously.
func checkoutPBXLine(root string) string {
	home, err := pbxipc.Home()
	if err != nil || pbxipc.CheckHome(home) != nil {
		return ""
	}
	lines, err := pbxRegistries(home)
	if err != nil {
		return ""
	}
	var found string
	for _, line := range lines {
		for _, ext := range line.Extensions {
			if ext.Workspace == "" {
				continue
			}
			path, err := filepath.EvalSymlinks(ext.Workspace)
			if err == nil && path == root {
				if found != "" && found != line.Name {
					return ""
				}
				found = line.Name
			}
		}
	}
	return found
}

type pbxBoardReader struct {
	tag      string
	snapshot switchboardSnapshot
}

func (b *pbxBoardReader) read(ctx context.Context, name, selected string, views ldrclient.ObservationViews, width int) switchboardSnapshot {
	out := switchboardSnapshot{Line: pbxBoardPrefix + name}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	home, err := pbxipc.Home()
	if err == nil {
		err = pbxipc.CheckHome(home)
	}
	var token string
	if err == nil {
		token, err = pbxAdminKey(home, false)
	}
	if err == nil {
		var rep pbxReply
		req := pbxRequest{Op: "observe", Line: name, Call: selected, Expect: b.tag, Broadcasts: views.Broadcasts, Roadmaps: views.Roadmaps}
		if views.Roadmaps {
			req.RoadmapWidth = width
		}
		rep, err = pbxRPC(ctx, "/v2/admin", token, &req)
		if err != nil && err.Error() == "invalid PBX request body" && (views.Roadmaps || views.Broadcasts) {
			// Protocol 1 daemons predating the auxiliary panes reject new fields.
			rep, err = pbxRPC(ctx, "/v2/admin", token, &pbxRequest{Op: "observe", Line: name, Call: selected})
			if err == nil && rep.Board != nil {
				msg := "Restart the workstation PBX with this build to view Line activity."
				rep.Board.Roadmaps = []string{msg}
				rep.Board.Broadcasts = []string{msg}
			}
		}
		if err == nil {
			switch {
			case rep.Board != nil && rep.Board.Line == out.Line && rep.Tag != "":
				b.snapshot, b.tag = *rep.Board, rep.Tag
				b.snapshot.addPBXRoster()
				b.snapshot.setPBXLamps()
				b.snapshot.setPBXJacks()
				b.snapshot.setPBXOffice()
			case rep.Tag == "" || rep.Tag != b.tag:
				err = errors.New("PBX did not return an observation. Start the matching build")
			}
			if err == nil {
				return b.snapshot
			}
		}
	}
	b.tag = ""
	if pbxOffline(err) {
		out.Error = "Workstation PBX is stopped. Start it with Start workstation PBX in the Frame room (F6)."
		out.PBXLamp = "off"
	} else {
		out.Error = err.Error()
		// The service answered and the Line could not be observed. A Trunk
		// that is down says so in the error.
		out.PBXLamp = "on"
		if detail, ok := strings.CutPrefix(out.Error, "Trunk "); ok {
			out.TrunkLamp, out.TrunkText = "warn", detail
		} else {
			out.PBXLamp = "warn"
		}
	}
	return out
}

// setPBXLamps reads the header's two lamps and the Extensions in recent
// contact from an observation. The Trunk's state is the overview row the
// service wrote, so an older service is read the same way.
func (s *switchboardSnapshot) setPBXLamps() {
	s.PBXLamp, s.Recent = "on", nil
	for _, m := range s.PBXMembers {
		if m.Recent && m.State == "bound" {
			s.Recent = append(s.Recent, m.Name)
		}
	}
	if s.ClientDir == "" {
		return
	}
	s.TrunkLamp, s.TrunkText = "on", "connected"
	for _, row := range s.Overview {
		if detail, ok := strings.CutPrefix(row, "Trunk · "); ok {
			s.TrunkText = detail
			if !strings.HasPrefix(detail, "connected") {
				s.TrunkLamp = "warn"
			}
		}
	}
}

func boardLocalLines() []string {
	var lines []string
	if _, err := os.Stat(Root()); err == nil && activeLine != "" {
		lines = append(lines, activeLine)
	}
	if os.Getenv("YIP_ROOT") == "" {
		entries, _ := os.ReadDir(filepath.Join(yipHome(), "lines"))
		for _, e := range entries {
			if e.IsDir() && e.Name() != activeLine {
				lines = append(lines, e.Name())
			}
		}
		slices.Sort(lines)
	}
	return lines
}

// boardLineChoices lists the Lines on this workstation: by name for the
// picker, and as cards for the Exchange room.
func boardLineChoices(snap *switchboardSnapshot) {
	snap.Lines = boardLocalLines()
	for _, id := range snap.Lines {
		snap.LineCards = append(snap.LineCards, projectLineCard(id))
	}
	lines, err := pbxBoardLines()
	if err != nil {
		snap.Health = append(snap.Health, "PBX directory: "+terminalText(err.Error()))
	}
	for _, line := range lines {
		card := boardLineCard{Name: pbxBoardPrefix + line.Name, Kind: "pbx", Extensions: len(line.Extensions)}
		if line.ClientDir != "" {
			card.Kind, card.Paused = "trunk", line.Paused
		}
		snap.PBXLines = append(snap.PBXLines, card.Name)
		snap.LineCards = append(snap.LineCards, card)
	}
	// Keep an unavailable selection visible as such in the picker.
	if strings.HasPrefix(snap.Line, pbxBoardPrefix) && !slices.Contains(snap.PBXLines, snap.Line) {
		snap.PBXLines = append(snap.PBXLines, snap.Line)
		snap.LineCards = append(snap.LineCards, boardLineCard{Name: snap.Line, Kind: "gone"})
	}
}

// A project Line as the Exchange room lists it. Its Extensions are the
// checkouts and the seats its folder names.
func projectLineCard(id string) boardLineCard {
	dir := lineDirFor(id)
	if id == activeLine {
		dir = Root()
	}
	card := boardLineCard{Name: id, Kind: "project"}
	names := map[string]bool{}
	var members Members
	if readState(filepath.Join(dir, "members.json"), &members) == nil {
		for _, name := range members.Members {
			names[name] = true
		}
	}
	var seats Seats
	if readState(filepath.Join(dir, "seats.json"), &seats) == nil {
		for name := range seats.Seats {
			names[name] = true
		}
	}
	card.Extensions = len(names)
	if _, err := os.Stat(filepath.Join(dir, "ldr.json")); err == nil {
		card.Kind = "relay"
	}
	return card
}

// An open Bay pane reads the local service without starting it or contacting a CO.
func fillBoardBays(ctx context.Context, snap *switchboardSnapshot) {
	snap.setBays(boardBayList(ctx))
}

// boardBayList is the administrator's list of the workstation's Bays, or what
// to show in its place when the list cannot be read.
func boardBayList(ctx context.Context) (text, problem string) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	home, err := pbxipc.Home()
	var key string
	if err == nil {
		key, err = pbxAdminKey(home, false)
	}
	var rep pbxReply
	if err == nil {
		rep, err = pbxRPC(ctx, "/v2/admin", key, &pbxRequest{Op: "bay_list"})
	}
	if err != nil {
		msg := err.Error()
		if pbxOffline(err) || os.IsNotExist(err) {
			msg = "Start the workstation PBX to see its Bays."
		} else if health, e := pbxProbe(ctx); e == nil && !slices.Contains(health.Capabilities, "host-bays") {
			msg = "Restart the workstation PBX with this build to see its Bays."
		}
		return "", terminalText(msg)
	}
	return terminalText(rep.Message), ""
}

func (snap *switchboardSnapshot) setBays(text, problem string) {
	if problem != "" {
		snap.Bays = []string{problem}
		snap.BayInks = "r"
		return
	}
	snap.Bays = strings.Split(text, "\n")
	var inks strings.Builder
	for _, row := range snap.Bays {
		switch {
		case !strings.HasPrefix(row, "  "):
			inks.WriteByte('b')
		case strings.HasPrefix(row, "  FREE"):
			inks.WriteByte('g')
		case strings.HasPrefix(row, "  EXPIRED"), strings.HasPrefix(row, "  UNAVAILABLE"):
			inks.WriteByte('r')
		case strings.HasPrefix(row, "  HELD") || strings.Contains(row, " · offered · "):
			inks.WriteByte('y')
		default:
			inks.WriteByte(' ')
		}
	}
	snap.BayInks = inks.String()
}
