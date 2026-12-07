package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcore"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSwitchboardSnapshotStream(t *testing.T) {
	tmpLine(t)
	var out bytes.Buffer
	if err := serveSwitchboardSnapshots(context.Background(), strings.NewReader("\"\"\n\"missing\"\n"), &out); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&out)
	for i := 0; i < 2; i++ {
		var snap switchboardSnapshot
		if err := dec.Decode(&snap); err != nil {
			t.Fatal(err)
		}
		if snap.Error != "" || len(snap.Overview) == 0 || snap.TranscriptID != "" {
			t.Fatalf("unexpected empty-line snapshot: %+v", snap)
		}
	}
}

func TestSwitchboardSnapshotFollowsSelectedCall(t *testing.T) {
	state := sbState{calls: []*sbCall{
		{call: &Call{ID: "first"}},
		{call: &Call{ID: "second", Subject: "\033[31mLive call", From: "self", To: "peer"}, entries: []sbEntry{
			{kind: "TURN", from: "peer", n: 3, body: "message\033[0m with 東京"},
		}},
	}}
	snap := makeSwitchboardSnapshot(state, "second", ldrclient.ObservationViews{}, 65)
	if snap.TranscriptID != "second" || snap.Transcript != "peer · TURN #3\nmessage with 東京" || !strings.HasPrefix(snap.TranscriptInks, "g ") ||
		len(snap.Calls) != 2 || snap.Calls[1].Subject != "Live call" || snap.Calls[1].Route != "Local call" || snap.Calls[1].Participants != "self ⇄ peer" {
		t.Fatalf("unexpected selected snapshot: %+v", snap)
	}
}

func TestSwitchboardCreateNamedLine(t *testing.T) {
	previous := activeLine
	t.Cleanup(func() { activeLine = previous })
	t.Setenv("YIP_HOME", t.TempDir())
	t.Setenv("YIP_ROOT", "")
	if err := createSwitchboardLine([]string{"garden"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(callsDir()); err != nil {
		t.Fatal(err)
	}
	if err := createSwitchboardLine([]string{"garden"}); err == nil {
		t.Fatal("accepted duplicate")
	}
	if err := createSwitchboardLine([]string{"../other"}); err == nil {
		t.Fatal("accepted invalid name")
	}
}

func TestSwitchboardRelayRoadmapUsesVerifiedActorAndStations(t *testing.T) {
	payload := ldrRoadmapPayload{Roadmap: &Roadmap{Agent: "untrusted-label", Arc: "Release", Active: "review", Stations: []RoadmapStation{{Name: "Draft", ID: "draft"}, {Name: "Review", ID: "review"}}}}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	st := sbState{relay: &sbRelay{CallObservation: ldrclient.CallObservation{Roadmaps: []ldrclient.VerifiedRegister{{Actor: "garden-bot", ReadStatus: ldrcore.ReadOK, Plaintext: body, Historical: true}}}}}
	snap := makeSwitchboardSnapshot(st, "", ldrclient.ObservationViews{Roadmaps: true}, 110)
	text := strings.Join(snap.Roadmaps, "\n")
	for _, label := range []string{"garden-bot", "Release", "[historical]", "Review", "Draft", "NOW"} {
		if !strings.Contains(text, label) {
			t.Fatalf("missing %q: %s", label, text)
		}
	}
	if strings.Contains(text, "untrusted-label") {
		t.Fatal("displayed actor label from roadmap body")
	}
}

func TestSwitchboardOpensRegisteredWorkspaceWithoutCreatingProjectState(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "yip-board-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	t.Setenv("YIP_V2_HOME", home)
	t.Setenv("YIP_HOME", filepath.Join(t.TempDir(), "project-lines"))
	t.Setenv("YIP_ROOT", "")
	t.Setenv("YIP_SWITCHBOARD_PBX", "")
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "workspace-link")
	if err := os.Symlink(workspace, alias); err != nil {
		t.Fatal(err)
	}
	register := func(name string) {
		t.Helper()
		dir := filepath.Join(home, "lines", name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		line := pbxLine{Name: name, ID: strings.Repeat("a", 32), Credential: strings.Repeat("b", 64), Descriptor: strings.Repeat("c", 64),
			Extensions: map[string]pbxBinding{"left": {Workspace: alias}, "right": {Workspace: alias}}}
		if err := writeState(pbxRegistry(dir), &line); err != nil {
			t.Fatal(err)
		}
	}
	register("studio")
	if got := checkoutPBXLine(workspace); got != "studio" {
		t.Fatalf("workspace resolved to %q", got)
	}
	register("review")
	if got := checkoutPBXLine(workspace); got != "" {
		t.Fatalf("ambiguous checkout resolved to %q", got)
	}
	var output bytes.Buffer
	if err := serveSwitchboardSnapshots(context.Background(), strings.NewReader("\"\"\n"), &output); err != nil {
		t.Fatal(err)
	}
	var snap switchboardSnapshot
	if err := json.Unmarshal(output.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if len(snap.Lines) != 0 || len(snap.PBXLines) != 2 || !strings.Contains(strings.Join(snap.Overview, " "), "Create a Line") {
		t.Fatalf("first launch: %+v", snap)
	}
	if _, err := os.Stat(Root()); !os.IsNotExist(err) {
		t.Fatalf("opening an unconfigured checkout wrote project state: %v", err)
	}
}

// The board draws arcs from data. A detour follows the station it leaves
// from, whatever order the arc was posted in.
func TestBoardRoadmapsAsData(t *testing.T) {
	arc := Roadmap{Agent: "mira", Arc: "\033[31mShip it", Note: "tuning", At: "2026-12-07T10:00:00Z", Active: "two", Stations: []RoadmapStation{
		{ID: "one", Name: "One", State: "done"},
		{ID: "two", Name: "Two", Description: "second"},
		{ID: "three", Name: "Three"},
		{ID: "side", Name: "Side", Detour: "one"},
	}}
	got := boardRoadmaps([]Roadmap{arc})
	if len(got) != 1 || got[0].Agent != "mira" || got[0].Arc != "Ship it" || got[0].Note != "tuning" || got[0].At != arc.At {
		t.Fatalf("unexpected arc: %+v", got)
	}
	var order []string
	for _, s := range got[0].Stations {
		order = append(order, fmt.Sprintf("%s/%s/%v", s.ID, s.Status, s.Detour))
	}
	if want := "one/passed/false side/skipped/true two/active/false three/ahead/false"; strings.Join(order, " ") != want {
		t.Fatalf("stations %v, want %s", order, want)
	}
	state := sbState{roadmaps: []Roadmap{arc}}
	if snap := makeSwitchboardSnapshot(state, "", ldrclient.ObservationViews{Roadmaps: true}, 65); len(snap.RoadmapData) != 1 || len(snap.Roadmaps) == 0 {
		t.Fatalf("a snapshot with the Roadmaps view lacks the arcs: %+v", snap)
	}
	if snap := makeSwitchboardSnapshot(state, "", ldrclient.ObservationViews{}, 65); snap.RoadmapData != nil || snap.Roadmaps != nil {
		t.Fatalf("a snapshot without the Roadmaps view carries arcs: %+v", snap)
	}
}

// The header's lamps are read from what the PBX already sends.
func TestPBXBoardLamps(t *testing.T) {
	snap := switchboardSnapshot{PBXMembers: []pbxBoardMember{
		{Name: "alice", State: "bound", Recent: true}, {Name: "bob", State: "bound"}, {Name: "carol", State: "registered", Recent: true}}}
	snap.setPBXLamps()
	if snap.PBXLamp != "on" || snap.TrunkLamp != "" || strings.Join(snap.Recent, ",") != "alice" {
		t.Fatalf("offline Line: %+v", snap)
	}
	snap.ClientDir, snap.Overview = "/member", []string{"WORKSTATION PBX", "studio", "Trunk · connected · shared wait"}
	snap.setPBXLamps()
	if snap.TrunkLamp != "on" || snap.TrunkText != "connected · shared wait" {
		t.Fatalf("connected Trunk: %+v", snap)
	}
	snap.Overview = []string{"Trunk · reconnecting · dial tcp: refused"}
	snap.setPBXLamps()
	if snap.TrunkLamp != "warn" || !strings.HasPrefix(snap.TrunkText, "reconnecting") {
		t.Fatalf("reconnecting Trunk: %+v", snap)
	}
}
