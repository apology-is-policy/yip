package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/apology-is-policy/yip/ldrclient"
)

// The Exchange room draws three more things from data: the server a Line
// reaches other workstations through, the Bays with who holds and who waits,
// and the files in one Extension's folder that carry something of Yip's.

// The Central Office a Line reaches other workstations through: that of a PBX
// Line on a Trunk, or the relay a project Line was brought onto.
type boardOffice struct {
	Address string `json:",omitempty"`
	// The newest entry of the Line that this workstation has verified.
	Entry uint64 `json:",omitempty"`
}

// setPBXOffice reads the Central Office of a Line on a Trunk from the rows
// the service writes, so an older service is read the same way.
func (s *switchboardSnapshot) setPBXOffice() {
	s.Office = nil
	if s.ClientDir == "" {
		return
	}
	office := &boardOffice{}
	for _, row := range s.Health {
		if address, ok := strings.CutPrefix(row, "Trunk · "); ok {
			office.Address = address
		}
	}
	for _, row := range s.Overview {
		if entry, ok := strings.CutPrefix(row, "Verified checkpoint "); ok {
			office.Entry, _ = strconv.ParseUint(entry, 10, 64)
		}
	}
	s.Office = office
}

// relayOffice names the relay of an attached project Line by the address
// this workstation was given for it.
func relayOffice(att LDRAttachment, relay *sbRelay) *boardOffice {
	office := &boardOffice{}
	if origin, err := ldrclient.ConfiguredOrigin(att.ClientDir); err == nil {
		office.Address = strings.ReplaceAll(terminalText(origin.URL), "\n", " ")
	}
	if relay != nil {
		office.Entry = relay.Status.CheckpointSeq
	}
	return office
}

// relayJacks gives each Extension here the name the relay knows it by, where
// that is another one, and adds the Extensions the relay brings from other
// workstations. The calls of such a Line name their sides as the relay does.
func relayJacks(jacks []boardJack, att LDRAttachment, relay *sbRelay) []boardJack {
	here := map[string]bool{}
	for i := range jacks {
		actor := att.actorFor(jacks[i].Name)
		here[actor] = true
		if actor != jacks[i].Name {
			jacks[i].Actor = terminalText(actor)
		}
	}
	if relay == nil {
		return jacks
	}
	for _, actor := range relay.Actors {
		if actor.Live && !here[actor.ID] {
			jacks = append(jacks, boardJack{Name: terminalText(actor.ID), Workstation: terminalText(actor.Namespace), State: "remote"})
		}
	}
	return jacks
}

// A Bay of this workstation, or a shared machine of a project Line, as data.
type boardBayData struct {
	Name    string
	State   string          `json:",omitempty"` // free, held, expired, awaiting, unavailable
	Holder  string          `json:",omitempty"`
	Reason  string          `json:",omitempty"`
	Expires int64           `json:",omitempty"` // Unix time its lease runs out
	Queue   []boardBayClaim `json:",omitempty"`
}

// bayData names an Extension of the board's own Line by its name and another
// Line's as line/extension, as the overview does.
func bayData(bays []boardBay, line string) []boardBayData {
	who := func(owner string) string { return strings.TrimPrefix(owner, line+"/") }
	states := map[string]string{bayFree: "free", bayHeld: "held", bayExpired: "expired", bayAwaiting: "awaiting", bayUnavailable: "unavailable"}
	var out []boardBayData
	for _, b := range bays {
		d := boardBayData{Name: b.Name, State: states[b.State], Holder: who(b.Holder), Reason: b.Reason}
		if !b.Expires.IsZero() {
			d.Expires = b.Expires.Unix()
		}
		for _, c := range b.Queue {
			d.Queue = append(d.Queue, boardBayClaim{Owner: who(c.Owner), State: c.State})
		}
		out = append(out, d)
	}
	return out
}

// machineData is the same for the shared machines of a project Line.
func machineData(resources []sbResource) []boardBayData {
	var out []boardBayData
	for _, r := range resources {
		d := boardBayData{Name: r.name, State: "free"}
		if r.held {
			l := r.lease
			d.State, d.Holder, d.Reason = "held", l.Holder, l.Phase
			if d.Reason == "" {
				d.Reason = l.Reason
			}
			if l.Expired() {
				d.State = "expired"
			}
			since := l.Since
			if l.Renewed != "" {
				since = l.Renewed
			}
			if at, err := time.Parse(time.RFC3339, since); err == nil {
				d.Expires = at.Add(time.Duration(l.TTLSecs) * time.Second).Unix()
			}
		}
		for _, q := range r.queue {
			state := "queued"
			if q.Offered != "" {
				state = "offered"
			}
			d.Queue = append(d.Queue, boardBayClaim{Owner: q.Agent, State: state})
		}
		out = append(out, d)
	}
	return out
}

// A file in an Extension's folder that carries something of Yip's.
type boardKeptFile struct {
	Name string // relative to the folder
	What string
	// tracked: the file is in the repository. hidden: an ignore rule keeps it
	// out of Git's sight. shown: Git lists it as untracked. Empty where the
	// folder is not in a repository or Git did not answer.
	Git string `json:",omitempty"`
}

type boardKept struct {
	Extension string
	Files     []boardKeptFile `json:",omitempty"`
}

const (
	keptConnection   = "its connection to Yip"
	keptHooks        = "its hooks"
	keptPermission   = "the permission to use Yip's tools"
	keptInstructions = "its instructions"
	keptImport       = "a line that brings in AGENTS.md"
	keptPlugin       = "its plugin for Antigravity"
)

// A file Yip writes is small. A larger one is not read every few seconds.
func keptText(path string) (string, bool) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return "", false
	}
	data, err := os.ReadFile(path)
	return string(data), err == nil
}

func keptObject(path string) map[string]any {
	text, ok := keptText(path)
	if !ok {
		return nil
	}
	var m map[string]any
	if json.Unmarshal([]byte(text), &m) != nil {
		return nil
	}
	return m
}

// Whether a hooks object runs a command of Yip's: the hooks of a project
// Line, or the wakeup of a PBX Extension.
func keptHookCommand(hooks any) bool {
	events, _ := hooks.(map[string]any)
	for _, groups := range events {
		list, _ := groups.([]any)
		for _, group := range list {
			g, _ := group.(map[string]any)
			handlers, _ := g["hooks"].([]any)
			for _, h := range handlers {
				handler, _ := h.(map[string]any)
				command, _ := handler["command"].(string)
				if strings.Contains(command, hookMarker) || strings.Contains(command, "# yip-pbx-rewake:") {
					return true
				}
			}
		}
	}
	return false
}

// folderKeeps lists the files in a folder that carry something of Yip's now.
// Each is named only when the mark Yip writes is found in it: its server in a
// connection file, its command in a hook, its marked block in instructions.
func folderKeeps(root string) []boardKeptFile {
	var out []boardKeptFile
	add := func(name, what string) {
		if what != "" {
			out = append(out, boardKeptFile{Name: name, What: what})
		}
	}
	if m := keptObject(filepath.Join(root, ".mcp.json")); m != nil {
		if servers, _ := m["mcpServers"].(map[string]any); servers["yip"] != nil {
			add(".mcp.json", keptConnection)
		}
	}
	for _, name := range []string{".claude/settings.json", ".claude/settings.local.json"} {
		m := keptObject(filepath.Join(root, name))
		if m == nil {
			continue
		}
		hooks := keptHookCommand(m["hooks"])
		allowed := false
		if enabled, _ := m["enabledMcpjsonServers"].([]any); slices.Contains(enabled, any("yip")) {
			allowed = true
		}
		if permissions, _ := m["permissions"].(map[string]any); permissions != nil {
			rules, _ := permissions["allow"].([]any)
			for _, rule := range rules {
				if text, _ := rule.(string); text == "mcp__yip" || strings.HasPrefix(text, "mcp__yip__") {
					allowed = true
				}
			}
		}
		switch {
		case hooks && allowed:
			add(name, keptHooks+" and "+keptPermission)
		case hooks:
			add(name, keptHooks)
		case allowed:
			add(name, keptPermission)
		}
	}
	if text, ok := keptText(filepath.Join(root, ".codex", "config.toml")); ok && strings.Contains(text, "[mcp_servers.yip]") {
		add(".codex/config.toml", keptConnection)
	}
	if m := keptObject(filepath.Join(root, ".codex", "hooks.json")); m != nil && keptHookCommand(m["hooks"]) {
		add(".codex/hooks.json", keptHooks)
	}
	if st, err := os.Lstat(filepath.Join(agyPluginDir(root), "plugin.json")); err == nil && st.Mode().IsRegular() {
		if rel, err := filepath.Rel(root, agyPluginDir(root)); err == nil && filepath.IsLocal(rel) {
			add(filepath.ToSlash(rel), keptPlugin)
		}
	}
	for _, name := range []string{"AGENTS.md", "CLAUDE.md", "CLAUDE.local.md"} {
		path := filepath.Join(root, name)
		text, ok := keptText(path)
		if !ok {
			continue
		}
		text = strings.ReplaceAll(text, "\r\n", "\n")
		first, last := workspaceMarkers(false)
		if start, end, err := locateWorkspaceBlock(path, text, false); err == nil && start >= 0 {
			body := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(text[start:end]), first), last))
			if body == "@AGENTS.md" {
				add(name, keptImport)
			} else {
				add(name, keptInstructions)
			}
		} else if slices.Contains(strings.Split(text, "\n"), pbxInstructions) {
			add(name, keptInstructions)
		}
	}
	return out
}

// keptGit asks Git about each file with two commands that only read: which
// are in the repository, and which an ignore rule hides. A folder outside a
// repository leaves every answer empty.
func keptGit(ctx context.Context, root string, files []boardKeptFile) {
	if len(files) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var names []string
	for _, f := range files {
		names = append(names, f.Name)
	}
	// Each answer is a list of paths, each ended by a zero byte.
	git := func(input string, args ...string) ([]string, error) {
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", root}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_OPTIONAL_LOCKS=0")
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.Output()
		return strings.Split(strings.TrimRight(string(out), "\x00"), "\x00"), err
	}
	// A folder Yip names can hold tracked files, so a path under it counts.
	within := func(paths []string, name string) bool {
		return slices.ContainsFunc(paths, func(p string) bool { return p == name || strings.HasPrefix(p, name+"/") })
	}
	tracked, err := git("", append([]string{"--literal-pathspecs", "ls-files", "-z", "--"}, names...)...)
	if err != nil {
		return
	}
	// This command takes the names on its input, ended the same way. It
	// exits with 1 when no rule matches any of them.
	ignored, err := git(strings.Join(names, "\x00")+"\x00", "check-ignore", "-z", "--stdin")
	if exit, ok := err.(*exec.ExitError); err != nil && (!ok || exit.ExitCode() != 1) {
		return
	}
	for i, f := range files {
		switch {
		case within(tracked, f.Name):
			files[i].Git = "tracked"
		case within(ignored, f.Name), slices.Contains(ignored, f.Name+"/"):
			files[i].Git = "hidden"
		default:
			files[i].Git = "shown"
		}
	}
}

// How long one reading of a folder serves the board.
const keptEvery = 10 * time.Second

// keptReader reads the folder of the Extension whose card is open, and reads
// it again when the card moves to another one or the reading has aged.
type keptReader struct {
	extension, root string
	at              time.Time
	last            *boardKept
}

func (k *keptReader) read(ctx context.Context, extension, root string, now time.Time) *boardKept {
	if extension == "" || !filepath.IsAbs(root) {
		*k = keptReader{}
		return nil
	}
	if k.last != nil && k.extension == extension && k.root == root && now.Sub(k.at) < keptEvery {
		return k.last
	}
	files := folderKeeps(root)
	keptGit(ctx, root, files)
	*k = keptReader{extension: extension, root: root, at: now, last: &boardKept{Extension: extension, Files: files}}
	return k.last
}

// The folder of an Extension of the project Line on the board. A seat on a
// Codex profile has none.
func projectFolder(name string) string {
	if name == "" {
		return ""
	}
	if seat, ok := LoadSeats().Seats[name]; ok {
		if seat.Profile != "" {
			return ""
		}
		return seat.Workdir
	}
	return LoadMembers().PathOf(name)
}

// The folder a PBX Extension was set up in, as the service reported it.
func (s *switchboardSnapshot) pbxFolder(name string) string {
	members := s.PBXMembers
	if members == nil {
		members = legacyPBXMembers(*s)
	}
	for _, m := range members {
		if m.Name == name && name != "" {
			return m.Workspace
		}
	}
	return ""
}
