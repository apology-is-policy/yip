package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/ldrclient"
)

// The Central Office of a Line on a Trunk is read from the rows the service
// already writes: where it is, and how far this workstation has verified.
func TestPBXOffice(t *testing.T) {
	snap := switchboardSnapshot{
		Health:   []string{"Workstation PBX · studio", "Private local socket", "Verified checkpoint 412 · key epoch 3", "Trunk · https://co.example.net"},
		Overview: []string{"WORKSTATION PBX", "studio", "Extensions 2 · Calls 1", "Verified checkpoint 412", "Trunk · connected"},
	}
	if snap.setPBXOffice(); snap.Office != nil {
		t.Fatalf("a Line without a Trunk has an office: %+v", snap.Office)
	}
	snap.ClientDir = "/member"
	if snap.setPBXOffice(); snap.Office == nil || *snap.Office != (boardOffice{Address: "https://co.example.net", Entry: 412}) {
		t.Fatalf("office: %+v", snap.Office)
	}
	// The state of the Trunk is not its address.
	snap.Health, snap.Overview = nil, []string{"Trunk · reconnecting · dial tcp: refused"}
	if snap.setPBXOffice(); snap.Office == nil || *snap.Office != (boardOffice{}) {
		t.Fatalf("an office the rows do not name: %+v", snap.Office)
	}
}

// On a project Line that was brought onto a Trunk, an Extension here can
// have another name there, and the Trunk brings those of other workstations.
func TestRelayJacks(t *testing.T) {
	tmpLine(t)
	att := LDRAttachment{Actors: map[string]string{"mira": "mira-at-atlas"}}
	relay := &sbRelay{CallObservation: ldrclient.CallObservation{Actors: []ldrclient.ActorSummary{
		{ID: "mira-at-atlas", Namespace: "atlas", Live: true},
		{ID: "otto", Namespace: "atlas", Live: true},
		{ID: "pike", Namespace: "lab-mac", Live: true},
		{ID: "left", Namespace: "lab-mac"},
	}}}
	got := relayJacks([]boardJack{{Name: "mira", State: "contact"}, {Name: "otto", State: "quiet"}}, att, relay)
	want := []boardJack{{Name: "mira", Actor: "mira-at-atlas", State: "contact"}, {Name: "otto", State: "quiet"},
		{Name: "pike", Workstation: "lab-mac", State: "remote"}}
	if !slices.Equal(got, want) {
		t.Fatalf("jacks:\n%+v\nwant:\n%+v", got, want)
	}
	// Before the first observation there is nothing to add.
	if got := relayJacks([]boardJack{{Name: "otto"}}, att, nil); !slices.Equal(got, []boardJack{{Name: "otto"}}) {
		t.Fatalf("without an observation: %+v", got)
	}
}

func TestBayData(t *testing.T) {
	until := time.Unix(1_900_000_000, 0)
	got := bayData([]boardBay{
		{Name: "bench", State: bayFree},
		{Name: "kiln", State: bayHeld, Holder: "studio/alice", Reason: "kernel suite", Expires: until,
			Queue: []boardBayClaim{{"studio/bob", "queued"}, {"other/carol", "queued"}}},
		{Name: "press", State: bayExpired, Holder: "other/dave", Reason: "long print", Expires: until},
		{Name: "lathe", State: bayAwaiting, Queue: []boardBayClaim{{"studio/bob", "offered"}}},
		{Name: "broken", State: bayUnavailable, Reason: "unexpected end of JSON input"},
		{Name: "odd"},
	}, "studio")
	want := []boardBayData{
		{Name: "bench", State: "free"},
		// An Extension of the board's own Line is known by its name alone.
		{Name: "kiln", State: "held", Holder: "alice", Reason: "kernel suite", Expires: until.Unix(),
			Queue: []boardBayClaim{{"bob", "queued"}, {"other/carol", "queued"}}},
		{Name: "press", State: "expired", Holder: "other/dave", Reason: "long print", Expires: until.Unix()},
		{Name: "lathe", State: "awaiting", Queue: []boardBayClaim{{"bob", "offered"}}},
		{Name: "broken", State: "unavailable", Reason: "unexpected end of JSON input"},
		{Name: "odd"},
	}
	if len(got) != len(want) {
		t.Fatalf("%d Bays: %+v", len(got), got)
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.Name != w.Name || g.State != w.State || g.Holder != w.Holder || g.Reason != w.Reason || g.Expires != w.Expires || !slices.Equal(g.Queue, w.Queue) {
			t.Errorf("Bay %d:\n got %+v\nwant %+v", i, g, w)
		}
	}
}

func TestMachineData(t *testing.T) {
	since := time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)
	stamp := func(at time.Time) string { return at.Format(time.RFC3339) }
	got := machineData([]sbResource{
		{name: "bench"},
		{name: "mac", held: true, lease: Lease{Holder: "mira", Reason: "the suite", Phase: "boot 3 of 9", Since: stamp(since), TTLSecs: 3600},
			queue: []QueueEntry{{Agent: "otto", Offered: stamp(since)}, {Agent: "juno"}}},
		{name: "rig", held: true, lease: Lease{Holder: "otto", Reason: "a long run", Since: stamp(since.Add(-2 * time.Hour)), Renewed: stamp(since.Add(-time.Hour)), TTLSecs: 600}},
	})
	want := []boardBayData{
		{Name: "bench", State: "free"},
		// What it says it is doing now comes before why it took the machine.
		{Name: "mac", State: "held", Holder: "mira", Reason: "boot 3 of 9", Expires: since.Add(time.Hour).Unix(),
			Queue: []boardBayClaim{{"otto", "offered"}, {"juno", "queued"}}},
		// A lease runs from its last renewal.
		{Name: "rig", State: "expired", Holder: "otto", Reason: "a long run", Expires: since.Add(-time.Hour).Add(10 * time.Minute).Unix()},
	}
	if len(got) != len(want) {
		t.Fatalf("%d machines: %+v", len(got), got)
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.Name != w.Name || g.State != w.State || g.Holder != w.Holder || g.Reason != w.Reason || g.Expires != w.Expires || !slices.Equal(g.Queue, w.Queue) {
			t.Errorf("machine %d:\n got %+v\nwant %+v", i, g, w)
		}
	}
}

func writeKept(t *testing.T, root, name, text string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A file is named only when the mark Yip writes is found in it.
func TestFolderKeeps(t *testing.T) {
	first, last := workspaceMarkers(false)
	block := func(body string) string { return "# Notes\n\n" + first + "\n" + body + "\n" + last + "\n" }
	hook := `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"yip hook stop ` + hookMarker + `"}]}]}`

	project := t.TempDir()
	writeKept(t, project, ".mcp.json", `{"mcpServers":{"other":{},"yip":{"command":"yip"}}}`)
	writeKept(t, project, ".claude/settings.json", `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"lint"}]}]},"permissions":{"allow":["Bash(ls)"]}}`)
	writeKept(t, project, ".claude/settings.local.json", hook+`,"permissions":{"allow":["mcp__yip__ring"]}}`)
	writeKept(t, project, ".codex/config.toml", "model = \"x\"\n"+codexBegin+"[mcp_servers.yip]\ncommand = \"yip\"\n"+codexEnd)
	writeKept(t, project, ".codex/hooks.json", hook+"}")
	writeKept(t, project, "AGENTS.md", block(workspaceInstructions))
	writeKept(t, project, "CLAUDE.md", "# Our project\n")
	writeKept(t, project, "CLAUDE.local.md", block("@AGENTS.md"))
	want := []boardKeptFile{
		{Name: ".mcp.json", What: keptConnection},
		{Name: ".claude/settings.local.json", What: keptHooks + " and " + keptPermission},
		{Name: ".codex/config.toml", What: keptConnection},
		{Name: ".codex/hooks.json", What: keptHooks},
		{Name: "AGENTS.md", What: keptInstructions},
		{Name: "CLAUDE.local.md", What: keptImport},
	}
	if got := folderKeeps(project); !slices.Equal(got, want) {
		t.Fatalf("a project checkout:\n%+v\nwant:\n%+v", got, want)
	}

	// What a PBX Extension is set up with: the wakeup as a hook, the tools
	// allowed, and its instructions as a line of their own.
	hosted := t.TempDir()
	writeKept(t, hosted, ".mcp.json", `{"mcpServers":{"yip":{"command":"yip","args":["pbx","mcp"]}}}`)
	writeKept(t, hosted, ".claude/settings.local.json", `{"enabledMcpjsonServers":["yip"],"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"yip pbx listen # yip-pbx-rewake:abc"}]}]}}`)
	writeKept(t, hosted, ".claude/settings.json", `{"permissions":{"allow":["mcp__yip"]}}`)
	writeKept(t, hosted, "AGENTS.md", "# Team rules\n\n"+pbxInstructions+"\n")
	want = []boardKeptFile{
		{Name: ".mcp.json", What: keptConnection},
		{Name: ".claude/settings.json", What: keptPermission},
		{Name: ".claude/settings.local.json", What: keptHooks + " and " + keptPermission},
		{Name: "AGENTS.md", What: keptInstructions},
	}
	if got := folderKeeps(hosted); !slices.Equal(got, want) {
		t.Fatalf("a PBX workspace:\n%+v\nwant:\n%+v", got, want)
	}

	// Files of the same names that carry nothing of Yip's, a file that
	// cannot be read as what it should be, and a link in place of a file.
	plain := t.TempDir()
	writeKept(t, plain, ".mcp.json", `{"mcpServers":{"other":{}}}`)
	writeKept(t, plain, ".claude/settings.local.json", `{"permissions":{"allow":["mcp__yippee__x"]}}`)
	writeKept(t, plain, ".codex/config.toml", "[mcp_servers.other]\n")
	writeKept(t, plain, ".codex/hooks.json", "not json")
	writeKept(t, plain, "AGENTS.md", "Yip is mentioned here, and "+first+" is not on a line of its own.\n")
	writeKept(t, plain, "CLAUDE.md", first+"\nan open block\n")
	if err := os.Symlink(filepath.Join(project, "CLAUDE.local.md"), filepath.Join(plain, "CLAUDE.local.md")); err != nil {
		t.Fatal(err)
	}
	if got := folderKeeps(plain); len(got) != 0 {
		t.Fatalf("a folder without Yip's marks: %+v", got)
	}
	if got := folderKeeps(filepath.Join(plain, "missing")); len(got) != 0 {
		t.Fatalf("a folder that is not there: %+v", got)
	}
}

// Git says of each file whether it is in the repository, hidden by an ignore
// rule, or listed as untracked.
func TestKeptGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	// The answer must not depend on the ignore rules of whoever runs the test.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	root := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", root}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	for _, name := range []string{"AGENTS.md", ".mcp.json", ".claude/settings.local.json", "CLAUDE.local.md", ".agents/plugins/yip/plugin.json", ".codex/config.toml"} {
		writeKept(t, root, name, "x\n")
	}
	git("add", "AGENTS.md", ".agents/plugins/yip/plugin.json")
	writeKept(t, root, ".git/info/exclude", "/.mcp.json\n/.claude/\n")
	files := []boardKeptFile{{Name: "AGENTS.md"}, {Name: ".mcp.json"}, {Name: ".claude/settings.local.json"}, {Name: "CLAUDE.local.md"},
		{Name: ".agents/plugins/yip"}, {Name: ".codex/config.toml"}}
	keptGit(context.Background(), root, files)
	var got []string
	for _, f := range files {
		got = append(got, f.Name+"="+f.Git)
	}
	want := []string{"AGENTS.md=tracked", ".mcp.json=hidden", ".claude/settings.local.json=hidden", "CLAUDE.local.md=shown",
		".agents/plugins/yip=tracked", ".codex/config.toml=shown"}
	if !slices.Equal(got, want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
	// Outside a repository Git has nothing to say.
	bare := t.TempDir()
	outside := []boardKeptFile{{Name: ".mcp.json"}}
	if keptGit(context.Background(), bare, outside); outside[0].Git != "" {
		t.Fatalf("outside a repository: %+v", outside)
	}
}

// One reading of a folder serves the card for a while, and a card that moves
// to another Extension is read anew.
func TestKeptReader(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	writeKept(t, root, ".mcp.json", `{"mcpServers":{"yip":{}}}`)
	var k keptReader
	ctx, now := context.Background(), time.Unix(1_900_000_000, 0)
	if got := k.read(ctx, "", root, now); got != nil {
		t.Fatalf("no card is open: %+v", got)
	}
	if got := k.read(ctx, "mira", "", now); got != nil {
		t.Fatalf("an Extension without a folder: %+v", got)
	}
	first := k.read(ctx, "mira", root, now)
	if first == nil || first.Extension != "mira" || len(first.Files) != 1 || first.Files[0].Name != ".mcp.json" {
		t.Fatalf("first reading: %+v", first)
	}
	writeKept(t, root, ".codex/config.toml", "[mcp_servers.yip]\n")
	if again := k.read(ctx, "mira", root, now.Add(keptEvery-time.Second)); again != first {
		t.Fatalf("the folder was read again within %s", keptEvery)
	}
	if later := k.read(ctx, "mira", root, now.Add(keptEvery)); later == first || len(later.Files) != 2 {
		t.Fatalf("an aged reading was served: %+v", later)
	}
	if moved := k.read(ctx, "otto", other, now.Add(keptEvery)); moved == nil || moved.Extension != "otto" || len(moved.Files) != 0 {
		t.Fatalf("another Extension: %+v", moved)
	}
}

// The folder comes from the Line's own records, never from the request.
func TestExtensionFolders(t *testing.T) {
	tmpLine(t)
	if err := SaveMembers(Members{Members: map[string]string{"/work/mira": "mira"}}); err != nil {
		t.Fatal(err)
	}
	if err := saveSeats(Seats{Seats: map[string]Seat{
		"otto": {Agent: "otto", Runtime: "codex", Profile: "night", Workdir: "/work/ignored"},
		"juno": {Agent: "juno", Runtime: "agy", Workdir: "/work/mira"},
	}}); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"mira": "/work/mira", "juno": "/work/mira", "otto": "", "nobody": "", "": "", "/etc": ""} {
		if got := projectFolder(name); got != want {
			t.Errorf("project folder of %q: %q, want %q", name, got, want)
		}
	}
	snap := switchboardSnapshot{PBXMembers: []pbxBoardMember{{Name: "alice", State: "bound", Workspace: "/srv/a"}, {Name: "carol", State: "registered"}}}
	for name, want := range map[string]string{"alice": "/srv/a", "carol": "", "nobody": "", "": ""} {
		if got := snap.pbxFolder(name); got != want {
			t.Errorf("PBX folder of %q: %q, want %q", name, got, want)
		}
	}
	// An older service names the folder in its rows.
	old := switchboardSnapshot{Extensions: []string{"alice"}, Topology: []string{"Workstation PBX · studio", "└─ alice · bound · codex · /srv/a"}}
	if got := old.pbxFolder("alice"); got != "/srv/a" {
		t.Errorf("an older service: %q", got)
	}
}

// The board asks for the folder of the Extension whose card is open, and the
// stream answers for that one. A project Line also sends its shared machines.
func TestSnapshotStreamReadsTheFolderAskedFor(t *testing.T) {
	tmpLine(t)
	root := t.TempDir()
	writeKept(t, root, ".mcp.json", `{"mcpServers":{"yip":{}}}`)
	if err := SaveMembers(Members{Members: map[string]string{root: "mira"}}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	requests := `{"Selected":""}` + "\n" + `{"Selected":"","Kept":"mira"}` + "\n" + `{"Selected":"","Kept":"nobody"}` + "\n"
	if err := serveSwitchboardSnapshots(context.Background(), strings.NewReader(requests), &out); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&out)
	var snaps [3]switchboardSnapshot
	for i := range snaps {
		if err := dec.Decode(&snaps[i]); err != nil {
			t.Fatal(err)
		}
	}
	if snaps[0].Kept != nil || snaps[2].Kept != nil {
		t.Fatalf("a folder was read unasked: %+v %+v", snaps[0].Kept, snaps[2].Kept)
	}
	kept := snaps[1].Kept
	if kept == nil || kept.Extension != "mira" || len(kept.Files) != 1 || kept.Files[0].Name != ".mcp.json" || kept.Files[0].What != keptConnection {
		t.Fatalf("the folder of mira: %+v", kept)
	}
	var names []string
	for _, r := range resourceList() {
		names = append(names, r.Name)
	}
	if len(names) == 0 {
		t.Fatal("the fixture has no shared machines")
	}
	for _, snap := range snaps {
		var got []string
		for _, b := range snap.BayData {
			got = append(got, b.Name)
			if b.State != "free" || b.Holder != "" {
				t.Errorf("a machine nobody holds: %+v", b)
			}
		}
		if !slices.Equal(got, names) {
			t.Fatalf("machines %v, want %v", got, names)
		}
	}
}
