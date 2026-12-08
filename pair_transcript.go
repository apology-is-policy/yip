package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// What yip pair shows of an assistant comes from the record that assistant
// keeps of its own conversation: Claude Code's transcript and Codex's rollout.
// Only what such a record holds is shown. Claude Code's has no size of the
// context window and no plan limits, so neither is shown for it.
//
// Both records are private formats of their programs and change without
// notice. The readers take the few fields named here, skip every line they do
// not know, and say in a sentence when a file gives them nothing.
//
// A record holds everything that was typed. It is read on this workstation,
// from its end, and kept nowhere. Nothing of it goes onto a Line.
const (
	pairTestedClaude = "2.1.339"
	pairTestedCodex  = "0.174.0"
	// A reading looks at no more than this much of a record's end.
	pairReadLimit = 8 << 20
	// The lines of recent activity a reading keeps.
	pairEventCount = 12
	pairEventWidth = 96

	pairWorking = "working"
	pairIdle    = "idle"

	pairPrompt    = "prompt"
	pairTool      = "tool"
	pairSays      = "says"
	pairCompacted = "compacted"
)

// pairEvent is one line of what an assistant did: something it was given, a
// tool it used, the first line of what it said.
type pairEvent struct {
	At     time.Time `json:"at,omitzero"`
	Kind   string    `json:"kind"`
	Name   string    `json:"name,omitempty"`
	Text   string    `json:"text,omitempty"`
	Failed bool      `json:"failed,omitempty"`
}

// pairLimit is one window of a plan's allowance, as Codex records it.
type pairLimit struct {
	WindowMinutes int64     `json:"window_minutes"`
	UsedPercent   float64   `json:"used_percent"`
	ResetsAt      time.Time `json:"resets_at,omitzero"`
}

// pairReading is what one record says about its assistant. A field the record
// does not hold stays empty.
type pairReading struct {
	Transcript string      `json:"transcript,omitempty"`
	Problem    string      `json:"problem,omitempty"`
	Version    string      `json:"assistant_version,omitempty"`
	Model      string      `json:"model,omitempty"`
	Effort     string      `json:"effort,omitempty"`
	Tokens     int64       `json:"context_tokens,omitempty"`
	Window     int64       `json:"context_window,omitempty"`
	Limits     []pairLimit `json:"limits,omitempty"`
	State      string      `json:"state,omitempty"`
	Since      time.Time   `json:"since,omitzero"`
	Last       time.Time   `json:"last,omitzero"`
	Events     []pairEvent `json:"events,omitempty"`
}

// pairBackward calls visit with the lines of a file, the last one first, until
// visit returns false or limit bytes are read. A line whose beginning lies
// before the limit is not visited.
func pairBackward(f io.ReaderAt, size, limit int64, visit func(line []byte) bool) error {
	var rest []byte // the end of a line whose beginning is not read yet
	block := int64(64 << 10)
	pos := size
	for pos > 0 && size-pos < limit {
		n := min(block, pos, limit-(size-pos))
		pos -= n
		buf := make([]byte, n, n+int64(len(rest)))
		if _, err := f.ReadAt(buf, pos); err != nil && err != io.EOF {
			return err
		}
		buf = append(buf, rest...)
		for {
			i := bytes.LastIndexByte(buf, '\n')
			if i < 0 {
				break
			}
			line := bytes.TrimSpace(buf[i+1:])
			buf = buf[:i]
			if len(line) > 0 && !visit(line) {
				return nil
			}
		}
		rest = buf
		// A long line is joined from ever larger blocks, not from many small ones.
		block = min(block*2, 4<<20)
	}
	if line := bytes.TrimSpace(rest); pos == 0 && len(line) > 0 {
		visit(line)
	}
	return nil
}

// pairDecode reads one line of a record. A field of another type than the
// one expected is left empty, and the rest of the line is used.
func pairDecode(raw []byte, line any) bool {
	err := json.Unmarshal(raw, line)
	var mismatch *json.UnmarshalTypeError
	return err == nil || errors.As(err, &mismatch)
}

func pairTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// pairLine reduces text from a record to one line that is safe to print.
func pairLine(s string, width int) string {
	for _, line := range strings.Split(s, "\n") {
		if line = strings.Join(strings.Fields(terminalText(line)), " "); line != "" {
			return trunc(line, width)
		}
	}
	return ""
}

// pairToolName shortens the name of a tool that a server provides:
// mcp__yip__say is yip.say.
func pairToolName(name string) string {
	if rest, ok := strings.CutPrefix(name, "mcp__"); ok {
		if server, tool, ok := strings.Cut(rest, "__"); ok {
			name = server + "." + tool
		}
	}
	return pairLine(name, 32)
}

// pairBrief is the one argument that says what a tool call was about.
func pairBrief(input map[string]json.RawMessage, cwd string) string {
	for _, key := range []string{"file_path", "path", "notebook_path", "command", "cmd", "pattern", "query", "url", "subject", "description", "prompt", "skill", "body", "text", "note", "call", "peer", "resource"} {
		var s string
		if raw, ok := input[key]; !ok || json.Unmarshal(raw, &s) != nil || strings.TrimSpace(s) == "" {
			continue
		}
		if strings.HasSuffix(key, "path") && cwd != "" {
			if rel, err := filepath.Rel(cwd, s); err == nil && filepath.IsLocal(rel) {
				s = rel
			}
		}
		return pairLine(s, pairEventWidth)
	}
	return ""
}

var pairTagRE = regexp.MustCompile(`^<([a-z][a-z-]*)[^>]*>`)

// pairPromptText is the first line of something an assistant was given. Text
// that Claude Code wraps in a tag is not all a prompt: the output of a local
// command and a reminder from the program are neither shown nor counted as
// work to answer. The second result says whether an answer is due.
func pairPromptText(s string) (text string, due bool) {
	s = strings.TrimSpace(s)
	m := pairTagRE.FindStringSubmatch(s)
	if m == nil {
		return pairLine(s, pairEventWidth), true
	}
	inside := func(tag string) string {
		_, after, _ := strings.Cut(s, "<"+tag+">")
		in, _, _ := strings.Cut(after, "</"+tag+">")
		return in
	}
	switch tag := m[1]; {
	case tag == "command-name" || tag == "command-message":
		// A command typed with a slash. Whether it asks the model for anything
		// is not in this line.
		return pairLine(inside("command-name"), pairEventWidth), false
	case strings.HasPrefix(tag, "local-command") || tag == "system-reminder" || tag == "task-notification" || tag == "bash-stdout" || tag == "bash-stderr":
		return "", false
	default:
		// A message that arrived for the assistant, such as one from its
		// partner on the Line.
		body, _, _ := strings.Cut(s[len(m[0]):], "</"+tag+">")
		return pairLine(body, pairEventWidth), true
	}
}

type claudeLine struct {
	Type             string `json:"type"`
	Subtype          string `json:"subtype"`
	Timestamp        string `json:"timestamp"`
	Cwd              string `json:"cwd"`
	Version          string `json:"version"`
	Effort           string `json:"effort"`
	IsSidechain      bool   `json:"isSidechain"`
	IsMeta           bool   `json:"isMeta"`
	IsCompactSummary bool   `json:"isCompactSummary"`
	Message          *struct {
		Model      string          `json:"model"`
		StopReason *string         `json:"stop_reason"`
		Content    json.RawMessage `json:"content"`
		Usage      *struct {
			Input    int64 `json:"input_tokens"`
			Read     int64 `json:"cache_read_input_tokens"`
			Creation int64 `json:"cache_creation_input_tokens"`
			Output   int64 `json:"output_tokens"`
		} `json:"usage"`
	} `json:"message"`
	CompactMetadata *struct {
		PreTokens  int64 `json:"preTokens"`
		PostTokens int64 `json:"postTokens"`
	} `json:"compactMetadata"`
}

type claudeBlock struct {
	Type      string                     `json:"type"`
	Text      string                     `json:"text"`
	ID        string                     `json:"id"`
	Name      string                     `json:"name"`
	Input     map[string]json.RawMessage `json:"input"`
	ToolUseID string                     `json:"tool_use_id"`
	IsError   bool                       `json:"is_error"`
}

// readClaudeTranscript reads the end of a conversation that Claude Code keeps
// as one JSON object a line. From a line of the assistant it takes the model,
// the effort and the token counts of that request, which together are what the
// conversation held then. A reply that ended its turn, or the line that times
// a turn, means the assistant is idle. A prompt, a tool call or a tool result
// after that means it is working.
func readClaudeTranscript(path string) pairReading {
	r := pairReading{Transcript: path}
	f, err := os.Open(path)
	if err != nil {
		r.Problem = "Claude Code's transcript could not be opened: " + pairLine(err.Error(), 120)
		return r
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		r.Problem = "Claude Code's transcript could not be read: " + pairLine(err.Error(), 120)
		return r
	}
	var (
		known  bool
		gauged bool
		began  bool // the prompt that began the work in progress was found
		failed = map[string]bool{}
	)
	add := func(e pairEvent) {
		if len(r.Events) < pairEventCount && (e.Text != "" || e.Name != "") {
			r.Events = append(r.Events, e)
		}
	}
	err = pairBackward(f, st.Size(), pairReadLimit, func(raw []byte) bool {
		var l claudeLine
		if !pairDecode(raw, &l) || l.IsSidechain {
			return true
		}
		if l.Type != "assistant" && l.Type != "user" && l.Type != "system" {
			return true
		}
		known = true
		at := pairTime(l.Timestamp)
		if r.Last.IsZero() {
			r.Last = at
		}
		if r.Version == "" {
			r.Version = pairLine(l.Version, 24)
		}
		decide := func(state string) {
			if r.State == "" {
				r.State = state
				if state == pairIdle {
					r.Since = at
				}
			}
		}
		// Something the assistant was given. When it asks for an answer and
		// no later line ended the turn, the work in progress began with it.
		given := func(s string) {
			text, due := pairPromptText(s)
			if text != "" {
				add(pairEvent{At: at, Kind: pairPrompt, Text: text})
			}
			if !due {
				return
			}
			decide(pairWorking)
			if r.State == pairWorking && !began {
				r.Since, began = at, true
			}
		}
		switch l.Type {
		case "system":
			switch l.Subtype {
			case "turn_duration":
				decide(pairIdle)
			case "compact_boundary":
				e := pairEvent{At: at, Kind: pairCompacted, Text: "the conversation was compacted"}
				if m := l.CompactMetadata; m != nil && m.PreTokens > 0 && m.PostTokens > 0 {
					e.Text = fmt.Sprintf("compacted from %s to %s tokens", pairCount(m.PreTokens), pairCount(m.PostTokens))
				}
				add(e)
			}
		case "assistant":
			m := l.Message
			if m == nil {
				break
			}
			if m.StopReason == nil || *m.StopReason == "tool_use" || *m.StopReason == "pause_turn" {
				decide(pairWorking)
			} else {
				decide(pairIdle)
			}
			// A line that Claude Code wrote itself, for an error, names no model.
			if u := m.Usage; !gauged && u != nil && m.Model != "" && !strings.HasPrefix(m.Model, "<") {
				r.Model, r.Effort = pairLine(m.Model, 48), pairLine(l.Effort, 16)
				r.Tokens = u.Input + u.Read + u.Creation + u.Output
				gauged = true
			}
			var blocks []claudeBlock
			_ = json.Unmarshal(m.Content, &blocks)
			for _, b := range slices.Backward(blocks) {
				switch b.Type {
				case "text":
					add(pairEvent{At: at, Kind: pairSays, Text: pairLine(b.Text, pairEventWidth)})
				case "tool_use":
					add(pairEvent{At: at, Kind: pairTool, Name: pairToolName(b.Name), Text: pairBrief(b.Input, l.Cwd), Failed: failed[b.ID]})
				}
			}
		case "user":
			m := l.Message
			if m == nil || l.IsMeta || l.IsCompactSummary {
				break
			}
			var text string
			if json.Unmarshal(m.Content, &text) == nil {
				given(text)
				break
			}
			var blocks []claudeBlock
			_ = json.Unmarshal(m.Content, &blocks)
			for _, b := range slices.Backward(blocks) {
				switch b.Type {
				case "tool_result":
					// The reply that called the tool already says it is working.
					if b.IsError {
						failed[b.ToolUseID] = true
					}
				case "text":
					given(b.Text)
				}
			}
		}
		return len(r.Events) < pairEventCount || !gauged || r.State == "" || (r.State == pairWorking && !began)
	})
	if err != nil {
		r.Problem = "Claude Code's transcript could not be read: " + pairLine(err.Error(), 120)
		return r
	}
	if !known {
		r.Problem = fmt.Sprintf("Claude Code's transcript has no line this build of yip can read. Its reader was written for Claude Code %s.", pairTestedClaude)
	}
	slices.Reverse(r.Events)
	return r
}

type codexWindow struct {
	UsedPercent   float64 `json:"used_percent"`
	WindowMinutes int64   `json:"window_minutes"`
	ResetsAt      int64   `json:"resets_at"`
}

type codexLine struct {
	Type      string `json:"type"`
	Timestamp string `json:"timestamp"`
	Payload   *struct {
		Type       string `json:"type"`
		Model      string `json:"model"`
		Effort     string `json:"effort"`
		Cwd        string `json:"cwd"`
		CLIVersion string `json:"cli_version"`
		Info       *struct {
			Last *struct {
				Total int64 `json:"total_tokens"`
			} `json:"last_token_usage"`
			Window int64 `json:"model_context_window"`
		} `json:"info"`
		RateLimits *struct {
			Primary   *codexWindow `json:"primary"`
			Secondary *codexWindow `json:"secondary"`
		} `json:"rate_limits"`
		Item *struct {
			Type      string          `json:"type"`
			Status    string          `json:"status"`
			Command   []string        `json:"command"`
			ExitCode  *int            `json:"exit_code"`
			Cwd       string          `json:"cwd"`
			Server    string          `json:"server"`
			Tool      string          `json:"tool"`
			Arguments json.RawMessage `json:"arguments"`
			Result    *struct {
				IsError bool `json:"isError"`
			} `json:"result"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"item"`
	} `json:"payload"`
}

// readCodexRollout reads the end of a conversation that Codex keeps as one
// JSON object a line. Codex records when a task starts and when it is
// complete, how many tokens the last request held and how large the model's
// window is, and how much of the plan's allowance is used.
func readCodexRollout(path string) pairReading {
	r := pairReading{Transcript: path}
	f, err := os.Open(path)
	if err != nil {
		r.Problem = "Codex's rollout could not be opened: " + pairLine(err.Error(), 120)
		return r
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		r.Problem = "Codex's rollout could not be read: " + pairLine(err.Error(), 120)
		return r
	}
	_, r.Version = codexMeta(f)
	var known, gauged, limited bool
	add := func(e pairEvent) {
		if len(r.Events) < pairEventCount && (e.Text != "" || e.Name != "") {
			r.Events = append(r.Events, e)
		}
	}
	err = pairBackward(f, st.Size(), pairReadLimit, func(raw []byte) bool {
		var l codexLine
		if !pairDecode(raw, &l) || l.Payload == nil {
			return true
		}
		p := l.Payload
		at := pairTime(l.Timestamp)
		switch {
		case l.Type == "turn_context":
			known = true
			if r.Model == "" {
				r.Model, r.Effort = pairLine(p.Model, 48), pairLine(p.Effort, 16)
			}
		case l.Type == "compacted" || l.Type == "event_msg" && p.Type == "context_compacted":
			known = true
			add(pairEvent{At: at, Kind: pairCompacted, Text: "the conversation was compacted"})
		case l.Type != "event_msg":
			return true
		case p.Type == "task_started" || p.Type == "task_complete" || p.Type == "turn_aborted":
			known = true
			if r.State == "" {
				r.State, r.Since = pairIdle, at
				if p.Type == "task_started" {
					r.State = pairWorking
				}
			}
		case p.Type == "token_count":
			known = true
			if !gauged && p.Info != nil && p.Info.Last != nil {
				r.Tokens, r.Window, gauged = p.Info.Last.Total, p.Info.Window, true
			}
			if !limited && p.RateLimits != nil {
				for _, w := range []*codexWindow{p.RateLimits.Primary, p.RateLimits.Secondary} {
					if w == nil {
						continue
					}
					limit := pairLimit{WindowMinutes: w.WindowMinutes, UsedPercent: w.UsedPercent}
					if w.ResetsAt > 0 {
						limit.ResetsAt = time.Unix(w.ResetsAt, 0).UTC()
					}
					r.Limits = append(r.Limits, limit)
				}
				limited = true
			}
		case p.Type == "item_completed" && p.Item != nil:
			known = true
			item := p.Item
			text := func() string {
				for _, c := range item.Content {
					if line := pairLine(c.Text, pairEventWidth); line != "" {
						return line
					}
				}
				return ""
			}
			switch item.Type {
			case "UserMessage":
				add(pairEvent{At: at, Kind: pairPrompt, Text: text()})
			case "AgentMessage":
				add(pairEvent{At: at, Kind: pairSays, Text: text()})
			case "CommandExecution":
				e := pairEvent{At: at, Kind: pairTool, Name: "shell", Failed: item.Status == "failed" || item.ExitCode != nil && *item.ExitCode != 0}
				if n := len(item.Command); n > 0 {
					// The command is the last word of what ran it: sh -lc "…".
					e.Text = pairLine(item.Command[n-1], pairEventWidth)
				}
				add(e)
			case "McpToolCall":
				var arguments map[string]json.RawMessage
				_ = json.Unmarshal(item.Arguments, &arguments)
				add(pairEvent{At: at, Kind: pairTool, Name: pairLine(item.Server+"."+item.Tool, 32), Text: pairBrief(arguments, item.Cwd),
					Failed: item.Status == "failed" || item.Result != nil && item.Result.IsError})
			}
		}
		if r.Last.IsZero() && known {
			r.Last = at
		}
		return len(r.Events) < pairEventCount || !gauged || !limited || r.State == "" || r.Model == ""
	})
	if err != nil {
		r.Problem = "Codex's rollout could not be read: " + pairLine(err.Error(), 120)
		return r
	}
	if !known {
		r.Problem = fmt.Sprintf("Codex's rollout has no line this build of yip can read. Its reader was written for Codex %s.", pairTestedCodex)
	}
	slices.Reverse(r.Events)
	return r
}

// codexMeta reads the folder and the version of Codex from the first line of
// a rollout. That line also carries the model's instructions, so it is long.
func codexMeta(f io.ReaderAt) (cwd, version string) {
	line, err := bufio.NewReaderSize(io.NewSectionReader(f, 0, 4<<20), 64<<10).ReadBytes('\n')
	if err != nil && err != io.EOF {
		return "", ""
	}
	var l codexLine
	if !pairDecode(line, &l) || l.Type != "session_meta" || l.Payload == nil {
		return "", ""
	}
	return l.Payload.Cwd, pairLine(l.Payload.CLIVersion, 24)
}

var pairNotAlnum = regexp.MustCompile(`[^A-Za-z0-9]`)

// pairNewest is the file among paths that was written to last.
func pairNewest(paths []string) string {
	newest, at := "", time.Time{}
	for _, path := range paths {
		if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() && (newest == "" || st.ModTime().After(at)) {
			newest, at = path, st.ModTime()
		}
	}
	return newest
}

// pairClaudeTranscript is the conversation Claude Code wrote to last in a
// folder. Claude Code keeps the conversations of a folder together, under the
// folder's path with every character that is not a letter or a digit replaced
// by a dash.
func pairClaudeTranscript(tree string) string {
	base := os.Getenv("CLAUDE_CONFIG_DIR")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		base = filepath.Join(home, ".claude")
	}
	files, _ := filepath.Glob(filepath.Join(base, "projects", pairNotAlnum.ReplaceAllString(tree, "-"), "*.jsonl"))
	// Some versions keep a subagent's conversation beside the main one.
	files = slices.DeleteFunc(files, func(path string) bool { return strings.HasPrefix(filepath.Base(path), "agent-") })
	return pairNewest(files)
}

// pairCodexRollout is the conversation Codex wrote to last in a folder. Codex
// keeps its conversations by day, and each begins with the folder it was
// started in. Only the most recently written ones are opened to look.
func pairCodexRollout(tree string) string {
	base := os.Getenv("CODEX_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		base = filepath.Join(home, ".codex")
	}
	type rollout struct {
		path string
		at   time.Time
	}
	var all []rollout
	_ = filepath.WalkDir(filepath.Join(base, "sessions"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasPrefix(d.Name(), "rollout-") || !strings.HasSuffix(d.Name(), ".jsonl") {
			return nil
		}
		if info, err := d.Info(); err == nil && info.Mode().IsRegular() {
			all = append(all, rollout{path, info.ModTime()})
		}
		return nil
	})
	slices.SortFunc(all, func(a, b rollout) int { return b.at.Compare(a.at) })
	for _, candidate := range all[:min(len(all), 200)] {
		f, err := os.Open(candidate.path)
		if err != nil {
			continue
		}
		cwd, _ := codexMeta(f)
		f.Close()
		if cwd == tree {
			return candidate.path
		}
	}
	return ""
}

// pairCount writes a number of tokens the short way: 950, 12k, 1.2M.
func pairCount(n int64) string {
	switch {
	case n < 1000:
		return fmt.Sprint(n)
	case n < 999_500:
		return fmt.Sprintf("%dk", (n+500)/1000)
	default:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	}
}
