package main

// #include "bridge.h"
// #include <stdlib.h>
import "C"

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"
)

// "What will happen": what a form will do with the values it holds, in plain
// words, one line a change. Only the forms an operator meets every day have
// such a list; every other form says what it does on its card in the Frame
// room. A line states what the command does, never what it might do: each one
// here was read off the command it describes.

// The values of a form by the label of their field.
type formValues struct {
	action boardAction
	values []string
}

func (v formValues) get(label string) string {
	for i, f := range v.action.fields {
		if f.label == label && i < len(v.values) {
			return strings.TrimSpace(v.values[i])
		}
	}
	return ""
}

// A value as it stands in a sentence, or the words for one that is missing.
func named(value, missing string) string {
	if value == "" {
		return missing
	}
	return value
}

// What a form will do: the changes, and a closing remark in a quieter ink.
type happening struct {
	changes []string
	remark  string
}

func recipients(list string) []string {
	var names []string
	for _, name := range strings.Split(list, ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, name)
		}
	}
	return names
}

func countOf(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// Who a broadcast or a note is marked as coming from. The board passes the
// name it was started with when the form leaves Attribution empty. Without
// one, a note is the operator's, and a broadcast on a project Line carries
// the user name of whoever sends it; that name is not repeated here.
func attribution(given, fallback string) string {
	if given != "" {
		return given
	}
	if by := os.Getenv("YIP_SWITCHBOARD_BY"); by != "" {
		return by
	}
	return fallback
}

// A call as a sentence names it: by its number, which is how the board and
// the assistants refer to it.
func callName(id string) string {
	if id == "" {
		return "the call you name"
	}
	if number, _, ok := strings.Cut(id, "-"); ok && number != "" && strings.Trim(number, "0123456789") == "" {
		return "call " + number
	}
	return "call " + id
}

// What each kind of broadcast asks of those who get it.
func broadcastAsks(kind string) string {
	if kind == "announcement" {
		return "an announcement asks for no answer: it leaves each inbox once it is read"
	}
	return "a " + kind + " asks each of them for a reply, and stays in their inbox until they give one"
}

func broadcastTo(kind, list string) string {
	to := recipients(list)
	if len(to) == 0 {
		return "one " + kind + " to the Extensions you name"
	}
	return "one " + kind + " to " + countOf(len(to), "Extension", "Extensions") + ": " + strings.Join(to, ", ")
}

func localBroadcast(kind string) func(formValues) happening {
	return func(v formValues) happening {
		return happening{changes: []string{
			broadcastTo(kind, v.get("Recipients (comma-separated)")) + ", marked as from " + attribution(v.get("Attribution"), "your user name"),
			broadcastAsks(kind),
			"each of them gets a notice with its next delivery; nothing that is running is interrupted",
		}, remark: "A broadcast is outside every call: no floor moves."}
	}
}

func pbxBroadcast(signed string) func(formValues) happening {
	return func(v formValues) happening {
		kind := v.get("Kind")
		if kind != "announcement" && kind != "regroup" {
			kind = "briefing"
		}
		return happening{changes: []string{
			broadcastTo(kind, v.get("Recipients (comma-separated)")) + ", " + signed,
			broadcastAsks(kind),
		}, remark: "Every recipient must be an Extension of this Line. Sending the same ID and contents again delivers it once."}
	}
}

const noteRemark = "A note is not a turn: the floor stays where it is and nobody owes an answer."

var formEffects = map[string]func(formValues) happening{
	"Create a Line/Workstation PBX Line": func(v formValues) happening {
		name := v.get("Line name")
		if name != "" {
			name = " " + name
		}
		return happening{changes: []string{
			"a new Line" + name + " hosted by this workstation's PBX: its calls stay on this workstation",
			"its keys and its log are kept in Yip's own folder, outside any repository",
			"the PBX starts in the background if it is not running",
			"the board moves to the new Line",
		}, remark: "A Line of that name that exists already is left as it is, and the board moves to it."}
	},
	"Create a Line/Project Line": func(v formValues) happening {
		name := v.get("Line name")
		if name != "" {
			name = " " + name
		}
		return happening{changes: []string{
			"a new project Line" + name + ": an empty folder for its calls in Yip's own folder, outside any repository",
			"the board moves to the new Line",
		}, remark: "A name that is taken is refused. The Line has no Extension yet: add the first with F8."}
	},
	"Broadcasts/Send local briefing":     localBroadcast("briefing"),
	"Broadcasts/Send local announcement": localBroadcast("announcement"),
	"Broadcasts/Send local regroup":      localBroadcast("regroup"),
	"Broadcasts/Send PBX broadcast":      pbxBroadcast("signed as the operator of this Line"),
	"Broadcasts/Send Trunk broadcast":    pbxBroadcast("signed with the operator key you name"),
	"Calls/Note as operator": func(v formValues) happening {
		return happening{changes: []string{
			"a note in " + callName(v.get("Call ID")) + ", marked as from " + attribution(v.get("Attribution"), "operator"),
			"both sides of the call get it with their next notices",
		}, remark: noteRemark}
	},
	"Calls/Signed note as operator": func(v formValues) happening {
		return happening{changes: []string{
			"a note in " + callName(v.get("Call ID")) + ", signed with the operator key",
			"both sides of the call get a notice, on whichever workstation they work",
		}, remark: noteRemark}
	},
	"Workstation Bays/Add a Bay": func(v formValues) happening {
		name := v.get("Bay name")
		if name != "" {
			name = " " + name
		}
		return happening{changes: []string{
			"a Bay" + name + " on this workstation, free to hold",
			"every Extension of every PBX Line here shares it and its queue",
		}, remark: "A Bay of that name with the same description is left as it is."}
	},
	"Workstation Bays/Recover an expired lease": func(v formValues) happening {
		bay := named(v.get("Bay name"), "the Bay you name")
		return happening{changes: []string{
			"the lease on " + bay + " ends, and your reason goes into its history",
			"the first Extension in its queue is offered the Bay; it still has to take the hold itself",
		}, remark: "Refused while the lease has time left or its work may still be running. The Extension that held it is not told."}
	},
	"Manage Agents/Remove agent": func(v formValues) happening {
		name := named(v.get("Agent name"), "the agent you name")
		line := named(v.get("Local line"), "the Line you name")
		if profile := v.get("Profile"); profile != "" {
			return happening{changes: []string{
				name + " is taken off the Line " + line,
				"Yip's block leaves the Codex profile " + profile + "; no checkout is touched",
			}, remark: "The calls it took part in stay."}
		}
		return happening{changes: []string{
			name + " is taken off the Line " + line,
			"Yip's own entries for it leave the assistant's settings and instructions in its folder",
		}, remark: "Its folder, its branch and the calls it took part in stay. A block in an instructions file that Git tracks is left for you."}
	},
	"Add Extension/Add Extension": extensionEffects,
}

// The files in a folder that carry Yip's entries for each assistant.
func assistantFiles(assistant string, pbx, shared bool) string {
	switch assistant {
	case "claude":
		if !pbx && shared {
			return ".mcp.json and .claude/settings.json"
		}
		return ".mcp.json and .claude/settings.local.json"
	case "codex":
		if pbx {
			return ".codex/config.toml"
		}
		return ".codex/config.toml and .codex/hooks.json"
	case "agy":
		return "the plugin folder .agents/plugins/yip"
	}
	return "the assistant's settings"
}

func extensionEffects(v formValues) happening {
	name := named(v.get("Extension name"), "the new Extension")
	assistant := v.get("Assistant")
	line := v.get("Local line")
	pbxLine, pbx := strings.CutPrefix(line, pbxLabel)
	if pbx {
		line = pbxLine
	}
	line = named(line, "you chose")
	folder := v.get("Folder")
	review := "Review lists every file before anything is written."
	where := "this folder"
	switch v.get("Workspace") {
	case "New worktree":
		tree := "a new worktree at the path you enter, on a new branch named after its last part"
		if folder != "" {
			tree = "a new worktree at " + folder + " on a new branch " + filepath.Base(folder)
		}
		return happening{changes: []string{
			tree + ", from the commit this checkout is on",
			"then the settings for " + name + " in that worktree, for you to review and apply as a second step",
		}, remark: "Review shows the Git command before it runs."}
	case "Codex profile":
		if !pbx {
			return happening{changes: []string{
				name + " joins the Line " + line + " as the Codex profile " + named(v.get("Profile name"), "you name"),
				"Yip's block goes into that profile's configuration in your Codex home; no checkout changes",
				"the profile can be started from any checkout",
			}, remark: review}
		}
	case "Another folder":
		where = named(folder, "the folder you enter")
	}
	if pbx {
		h := happening{changes: []string{name + " becomes an Extension of the Line " + line + " and works in " + where}, remark: review}
		h.changes = append(h.changes, "a private session for "+name+", kept in Yip's own folder")
		if v.get("Project instructions") == "Use launcher only" {
			h.changes = append(h.changes, "no file in the folder changes; start the assistant from the board to give it the Yip tools")
		} else {
			h.changes = append(h.changes, "Yip's entries go into "+assistantFiles(assistant, true, false)+" and into AGENTS.md in that folder, also where Git tracks them")
		}
		return h
	}
	h := happening{changes: []string{name + " joins the Line " + line + " and works in " + where}, remark: review}
	h.changes = append(h.changes, "Yip's entries go into "+assistantFiles(assistant, false, v.get("Use shared Claude settings") != "")+" in that folder")
	switch v.get("Project instructions") {
	case "Shared with the team":
		shared := "AGENTS.md"
		if assistant == "claude" {
			shared = "AGENTS.md and CLAUDE.md"
		}
		h.changes = append(h.changes, "Yip's instructions go into "+shared+", for you to commit")
	case "Copy instructions myself":
		h.changes = append(h.changes, "no instructions file changes; the text is shown for you to place")
	default:
		h.changes = append(h.changes, "Yip's instructions are added for this checkout only, never to a file Git tracks")
	}
	if v.get("Show local files in Git") == "" {
		h.changes = append(h.changes, "the machine-local files Yip creates are hidden from Git, for every worktree of the repository")
	}
	return h
}

// What the form will do with these values. A form without a list answers
// with nothing.
func (a boardAction) effects(values []string) happening {
	describe, ok := formEffects[a.group+"/"+a.label]
	if !ok || len(values) != len(a.fields) {
		return happening{}
	}
	return describe(formValues{a, values})
}

// The caller frees the answer: a line a change, then the remark behind a unit
// separator.
//
//export board_effects
func board_effects(index C.int, values **C.char, count C.int) *C.char {
	if index < 0 || int(index) >= len(actions) {
		return nil
	}
	given := make([]string, int(count))
	if count > 0 {
		for i, p := range unsafe.Slice(values, int(count)) {
			given[i] = C.GoString(p)
		}
	}
	h := actions[index].effects(given)
	if len(h.changes) == 0 {
		return nil
	}
	lines := make([]string, 0, len(h.changes)+1)
	for _, change := range h.changes {
		lines = append(lines, oneLine(change))
	}
	if h.remark != "" {
		lines = append(lines, "\x1f"+oneLine(h.remark))
	}
	return C.CString(strings.Join(lines, "\n"))
}
