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
)

const pbxBoardPrefix = "PBX · "

// Only operator-visible binding information belongs in the observation.
type pbxBoardMember struct {
	Name, State, Provider, Workspace string
}

// Operator observation runs inside the Line's existing critical section. It
// syncs the verified client without scanning deliveries or resolving writes.
func pbxObserve(ctx context.Context, dir string, line pbxLine, r pbxRequest) (pbxReply, error) {
	cl, s, err := openPBXClient(ctx, dir, line)
	if err != nil {
		return pbxReply{}, err
	}
	defer cl.Close()
	defer s.Close()
	if _, err = cl.Sync(ctx, s); err != nil {
		return pbxReply{}, err
	}
	status := cl.Status()
	key, _ := json.Marshal([]any{line.ID, status.CheckpointHd, status.HasEpochKeys, line.Extensions, r.Call})
	tag := pbxTokenHash(string(key))
	if tag == r.Expect {
		return pbxReply{Tag: tag}, nil
	}
	obs, err := cl.ObserveCheckpoint(ctx, s, r.Call, nil, ldrclient.ObservationViews{})
	if err != nil {
		return pbxReply{}, err
	}
	snap := switchboardSnapshot{Line: pbxBoardPrefix + line.Name}
	state := observedCallState(&sbRelay{CallObservation: obs})
	fillBoardConversations(&snap, &view{st: state}, r.Call, "Workstation PBX", switchboardPalette())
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
	for index, name := range snap.Extensions {
		b := line.Extensions[name]
		member := pbxBoardMember{Name: name, State: "registered"}
		if b.TokenHash != "" {
			member.State, member.Provider, member.Workspace = "bound", b.Provider, b.Workspace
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
	home, _ := os.UserHomeDir()
	for _, m := range members {
		label := "☏ " + m.Name
		if m.State != "" {
			label += "  " + m.State
		}
		s.Overview = append(s.Overview, "", label)
		if m.State == "bound" {
			s.OverviewInks += " g"
		} else {
			s.OverviewInks += " y"
		}
		provider := m.Provider
		switch provider {
		case "claude-channels":
			provider = "Claude Code · Live Channels"
		case "claude":
			provider = "Claude Code"
		case "codex":
			provider = "Codex"
		}
		if provider != "" {
			s.Overview = append(s.Overview, "  "+provider)
			s.OverviewInks += "b"
		}
		if path := m.Workspace; path != "" {
			if home != "" && path == home {
				path = "~"
			} else if home != "" && strings.HasPrefix(path, home+string(filepath.Separator)) {
				path = "~" + path[len(home):]
			}
			s.Overview = append(s.Overview, "  "+strings.ReplaceAll(terminalText(path), "\n", " "))
			s.OverviewInks += " "
		}
	}
}

// Include stopped PBXs in the picker without starting the service when the
// operator is observing an unrelated checkout.
func pbxBoardLines() ([]string, error) {
	home, err := pbxipc.Home()
	if err != nil {
		return nil, err
	}
	if err = pbxipc.CheckHome(home); os.IsNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return pbxLineNames(home)
}

type pbxBoardReader struct {
	tag      string
	snapshot switchboardSnapshot
}

func (b *pbxBoardReader) read(ctx context.Context, name, selected string) switchboardSnapshot {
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
		rep, err = pbxRPC(ctx, "/v2/admin", token, &pbxRequest{Op: "observe", Line: name, Call: selected, Expect: b.tag})
		if err == nil {
			switch {
			case rep.Board != nil && rep.Board.Line == out.Line && rep.Tag != "":
				b.snapshot, b.tag = *rep.Board, rep.Tag
				b.snapshot.addPBXRoster()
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
		out.Error = "Workstation PBX is stopped. Start it in Actions → Workstation PBX."
	} else {
		out.Error = err.Error()
	}
	return out
}

func boardLocalLines() []string {
	lines := []string{activeLine}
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

func boardLineChoices(snap *switchboardSnapshot) {
	snap.Lines = boardLocalLines()
	names, err := pbxBoardLines()
	if err != nil {
		snap.Health = append(snap.Health, "PBX directory: "+terminalText(err.Error()))
	}
	for _, name := range names {
		snap.PBXLines = append(snap.PBXLines, pbxBoardPrefix+name)
	}
	// Keep an unavailable selection visible as such in the picker.
	if strings.HasPrefix(snap.Line, pbxBoardPrefix) && !slices.Contains(snap.PBXLines, snap.Line) {
		snap.PBXLines = append(snap.PBXLines, snap.Line)
	}
}
