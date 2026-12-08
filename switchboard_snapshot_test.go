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
	"slices"
	"strings"
	"testing"
	"time"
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

// The Exchange room reads the Extensions of a PBX Line from what the service
// already sends: its members, and the rows it writes for the Extensions the
// Trunk brings from other workstations.
func TestPBXJacks(t *testing.T) {
	t.Setenv("HOME", "/home/op")
	snap := switchboardSnapshot{
		PBXMembers: []pbxBoardMember{
			{Name: "alice", State: "bound", Provider: "claude-channels", Workspace: "/home/op/work/a", Recent: true},
			{Name: "bob", State: "bound", Provider: "codex", Workspace: "/srv/b"},
			{Name: "carol", State: "registered", Recent: true},
			{Name: "dora", State: "bound", Provider: "claude-rewake", Workspace: "/home/op"}},
		Topology: []string{"Workstation PBX · studio", "├─ alice · bound · claude-channels · /home/op/work/a",
			"☏ erin · remote · lab-mac", "☏ frank · remote · lab-mac", "☏  · remote · lab-mac", "☏ gone · remote · ", "☏ plain row"},
	}
	snap.setPBXJacks()
	want := []boardJack{
		{Name: "alice", Assistant: "Claude Code", Wake: "Live Channels", Folder: "~/work/a", State: "contact", Launch: true},
		{Name: "bob", Assistant: "Codex", Folder: "/srv/b", State: "quiet", Launch: true},
		// A name without a session is not in contact, whatever the service says.
		{Name: "carol", State: "unset"},
		{Name: "dora", Assistant: "Claude Code", Wake: "Automatic wakeup", Folder: "~", State: "quiet", Launch: true},
		{Name: "erin", Workstation: "lab-mac", State: "remote"},
		{Name: "frank", Workstation: "lab-mac", State: "remote"},
	}
	if !slices.Equal(snap.Jacks, want) {
		t.Fatalf("jacks:\n%+v\nwant:\n%+v", snap.Jacks, want)
	}
	// Read twice, the list is the same list.
	snap.setPBXJacks()
	if !slices.Equal(snap.Jacks, want) {
		t.Fatalf("a second reading changed the jacks: %+v", snap.Jacks)
	}
	// An older service sends no members. They are read from its rows.
	old := switchboardSnapshot{Extensions: []string{"alice", "bob"},
		Topology: []string{"Workstation PBX · studio", "├─ alice · bound · codex · /srv/a", "└─ bob · registered"}}
	old.setPBXJacks()
	if want := []boardJack{{Name: "alice", Assistant: "Codex", Folder: "/srv/a", State: "quiet", Launch: true}, {Name: "bob", State: "unset"}}; !slices.Equal(old.Jacks, want) {
		t.Fatalf("an older service: %+v", old.Jacks)
	}
}

// On a project Line an Extension is a checkout or a seat. Which assistant
// runs it is on the seat, or on the endpoint its notices go to.
func TestProjectJacks(t *testing.T) {
	tmpLine(t)
	t.Setenv("HOME", "/home/op")
	if err := SaveMembers(Members{Members: map[string]string{"/home/op/work/mira": "mira", "/srv/kai": "kai"}}); err != nil {
		t.Fatal(err)
	}
	if err := saveSeats(Seats{Seats: map[string]Seat{
		"otto": {Agent: "otto", Runtime: "codex", Profile: "night"},
		"juno": {Agent: "juno", Runtime: "agy", Workdir: "/home/op/work/mira"},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(endpointPath("kai")), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeState(endpointPath("kai"), Endpoint{Version: 1, Agent: "kai", Runtime: "claude-channels", Known: map[string]bool{}}); err != nil {
		t.Fatal(err)
	}
	beat, long := time.Now().Add(-20*time.Second).UTC(), time.Now().Add(-2*time.Hour).UTC()
	st := sbState{
		presence: map[string]Presence{
			"mira": {Agent: "mira", Beat: beat.Format(time.RFC3339), Branch: "mira/scheduler", Busy: "running the suite"},
			"otto": {Agent: "otto", Beat: long.Format(time.RFC3339)},
			"juno": {Agent: "juno", Beat: beat.Format(time.RFC3339)},
		},
		endpoints: map[string]string{"mira": "Channels verified for this session"},
		retired:   map[string]bool{"juno": true},
	}
	jacks := projectJacks(st, &sbLoader{})
	if len(jacks) != 4 || jacks[0].Name != "juno" || jacks[1].Name != "kai" || jacks[2].Name != "mira" || jacks[3].Name != "otto" {
		t.Fatalf("jacks: %+v", jacks)
	}
	juno, kai, mira, otto := jacks[0], jacks[1], jacks[2], jacks[3]
	if want := (boardJack{Name: "mira", Wake: "Channels verified for this session", Folder: "~/work/mira", Branch: "mira/scheduler",
		Busy: "running the suite", State: "contact", Contact: beat.Unix()}); mira != want {
		t.Errorf("a checkout in contact: %+v", mira)
	}
	// Its endpoint says which assistant a checkout runs, and how it is woken.
	if kai.Assistant != "Claude Code" || kai.Folder != "/srv/kai" || kai.State != "quiet" || kai.Contact != 0 || !strings.HasPrefix(kai.Wake, "Channels disconnected") {
		t.Errorf("a checkout that was never heard from: %+v", kai)
	}
	if otto.Assistant != "Codex" || otto.Profile != "night" || otto.Folder != "" || otto.State != "quiet" || otto.Contact != long.Unix() || otto.Wake != "no endpoint; inbox only" {
		t.Errorf("a profile seat that is quiet: %+v", otto)
	}
	// A retired Extension is retired, however lately it was heard from.
	if juno.Assistant != "Antigravity" || juno.Folder != "~/work/mira" || juno.State != "retired" {
		t.Errorf("a retired seat in a shared checkout: %+v", juno)
	}
}

// The room lists every Line on this workstation with what kind it is and how
// many Extensions it has.
func TestBoardLineCards(t *testing.T) {
	previous := activeLine
	t.Cleanup(func() { activeLine = previous })
	t.Setenv("YIP_HOME", t.TempDir())
	t.Setenv("YIP_ROOT", "")
	t.Setenv("YIP_V2_HOME", filepath.Join(t.TempDir(), "v2"))
	activeLine = "harbour"
	if err := EnsureRoot(); err != nil {
		t.Fatal(err)
	}
	if err := SaveMembers(Members{Members: map[string]string{"/work/a": "mira", "/work/b": "kai"}}); err != nil {
		t.Fatal(err)
	}
	if err := saveSeats(Seats{Seats: map[string]Seat{"otto": {Agent: "otto", Runtime: "codex", Profile: "night"}}}); err != nil {
		t.Fatal(err)
	}
	quay := lineDirFor("quay")
	if err := os.MkdirAll(quay, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"members.json": `{"line":"quay","members":{"/work/q":"nell"}}`, "ldr.json": "{}"} {
		if err := os.WriteFile(filepath.Join(quay, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(lineDirFor("empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	snap := switchboardSnapshot{Line: "harbour"}
	boardLineChoices(&snap)
	want := []boardLineCard{{Name: "empty", Kind: "project"}, {Name: "harbour", Kind: "project", Extensions: 3}, {Name: "quay", Kind: "relay", Extensions: 1}}
	if !slices.Equal(snap.LineCards, want) || !slices.Equal(snap.Lines, []string{"empty", "harbour", "quay"}) || len(snap.PBXLines) != 0 {
		t.Fatalf("cards %+v, Lines %q, PBX Lines %q", snap.LineCards, snap.Lines, snap.PBXLines)
	}
	// A PBX Line on the board stays in the list when its registry is not there.
	gone := switchboardSnapshot{Line: pbxBoardPrefix + "studio"}
	boardLineChoices(&gone)
	if n := len(gone.LineCards); n != 4 || gone.LineCards[3] != (boardLineCard{Name: pbxBoardPrefix + "studio", Kind: "gone"}) ||
		!slices.Equal(gone.PBXLines, []string{pbxBoardPrefix + "studio"}) {
		t.Fatalf("a Line the PBX does not list: %+v, %q", gone.LineCards, gone.PBXLines)
	}
}

// A call carries the time of its newest entry and its number of turns.
func TestSnapshotCallTimes(t *testing.T) {
	tmpLine(t)
	at := time.Now().Add(-5 * time.Minute).UTC().Truncate(time.Second)
	state := sbState{calls: []*sbCall{
		{call: &Call{ID: "first", From: "a", To: "b"}, lastAt: at.Format(time.RFC3339), turns: 3, status: "open"},
		{call: &Call{ID: "second", From: "a", To: "b"}, lastAt: "unknown", status: "open"},
	}}
	snap := makeSwitchboardSnapshot(state, "", ldrclient.ObservationViews{}, 65)
	if len(snap.Calls) != 2 || snap.Calls[0].Last != at.Unix() || snap.Calls[0].Turns != 3 || snap.Calls[1].Last != 0 || snap.Calls[1].Turns != 0 {
		t.Fatalf("calls: %+v", snap.Calls)
	}
}
