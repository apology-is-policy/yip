package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type jsonObject = map[string]any

// jsonLines writes a record as its program does: one JSON object a line.
func jsonLines(t *testing.T, lines ...any) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, line := range lines {
		if raw, ok := line.(string); ok {
			b.WriteString(raw + "\n")
			continue
		}
		data, err := json.Marshal(line)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(append(data, '\n'))
	}
	return b.Bytes()
}

func writeRecord(t *testing.T, path string, data []byte) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A day that is past on any clock the tests run by.
var pairDay = time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)

func pairAt(seconds int) string {
	return pairDay.Add(time.Duration(seconds) * time.Second).Format(time.RFC3339Nano)
}

func eventLines(events []pairEvent) []string {
	out := make([]string, len(events))
	for i, e := range events {
		out[i] = e.Kind + "|" + e.Name + "|" + e.Text
		if e.Failed {
			out[i] += "|failed"
		}
	}
	return out
}

func TestPairBackward(t *testing.T) {
	read := func(text string, limit int64, stopAt string) []string {
		var got []string
		err := pairBackward(strings.NewReader(text), int64(len(text)), limit, func(line []byte) bool {
			got = append(got, string(line))
			return string(line) != stopAt
		})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := read("one\n\n  two  \nthree\n", 1<<20, ""); !slices.Equal(got, []string{"three", "two", "one"}) {
		t.Fatalf("lines from the end: %q", got)
	}
	if got := read("one\ntwo\nthree", 1<<20, ""); !slices.Equal(got, []string{"three", "two", "one"}) {
		t.Fatalf("a last line without its end: %q", got)
	}
	if got := read("one\ntwo\nthree\n", 1<<20, "two"); !slices.Equal(got, []string{"three", "two"}) {
		t.Fatalf("it read on after it was told to stop: %q", got)
	}
	// A line that begins before the limit is cut, and is not handed over.
	if got := read("one\ntwo\nthree\n", 8, ""); !slices.Equal(got, []string{"three"}) {
		t.Fatalf("within eight bytes of the end: %q", got)
	}
	if got := read("", 1<<20, ""); got != nil {
		t.Fatalf("an empty file: %q", got)
	}
	// A line far longer than one block arrives whole, and so do its neighbours.
	long := strings.Repeat("x", 700<<10)
	if got := read("first\n"+long+"\nlast\n", 8<<20, ""); len(got) != 3 || got[0] != "last" || got[1] != long || got[2] != "first" {
		t.Fatalf("a long line: %d lines", len(got))
	}
}

func TestPairPromptText(t *testing.T) {
	for _, c := range []struct {
		in, text string
		due      bool
	}{
		{"  Add a retry\nand a test ", "Add a retry", true},
		{"<local-command-stdout>Compacted</local-command-stdout>", "", false},
		{"<system-reminder>Mind the gap</system-reminder>", "", false},
		{"<command-name>/compact</command-name>\n<command-message>compact</command-message>", "/compact", false},
		{"<command-message>review</command-message>\n<command-name>/review</command-name>", "/review", false},
		{"<channel source=\"yip\" agent=\"codex\">\nReview done: two findings\n</channel>", "Review done: two findings", true},
		{"a < b is the invariant", "a < b is the invariant", true},
		{"red \x1b[31mtext\x1b[0m and a \x1b]52;c;AAAA\x07 clipboard", "red text and a clipboard", true},
	} {
		if text, due := pairPromptText(c.in); text != c.text || due != c.due {
			t.Errorf("%q: got %q, %v", c.in, text, due)
		}
	}
	if got := pairToolName("mcp__yip__say"); got != "yip.say" {
		t.Errorf("a tool of a server: %q", got)
	}
	// What a call was about: what was said before which call it was said on.
	raw := func(s string) json.RawMessage { return json.RawMessage(s) }
	if got := pairBrief(map[string]json.RawMessage{"call": raw(`"0001-retry"`), "body": raw(`"Two findings\nand a nit"`)}, ""); got != "Two findings" {
		t.Errorf("a call with a body: %q", got)
	}
	if got := pairBrief(map[string]json.RawMessage{"call": raw(`"0001-retry"`), "since": raw(`4`)}, ""); got != "0001-retry" {
		t.Errorf("a call without a body: %q", got)
	}
	if got := pairBrief(map[string]json.RawMessage{"since": raw(`4`), "body": raw(`{"not": "text"}`)}, ""); got != "" {
		t.Errorf("a call with nothing to show: %q", got)
	}
}

// claudeTurn is a conversation of one turn in Claude Code's format: a prompt,
// three tool calls of which the second fails, and a reply that ends the turn.
func claudeTurn(tree string) []any {
	usage := func(read int) jsonObject {
		return jsonObject{"input_tokens": 20, "cache_read_input_tokens": read, "cache_creation_input_tokens": 3000, "output_tokens": 700}
	}
	assistant := func(at int, stop any, read int, blocks ...jsonObject) jsonObject {
		return jsonObject{"type": "assistant", "timestamp": pairAt(at), "cwd": tree, "version": "2.1.337", "effort": "high", "isSidechain": false,
			"message": jsonObject{"model": "claude-test-1", "stop_reason": stop, "usage": usage(read), "content": blocks}}
	}
	result := func(at int, id string, failed bool) jsonObject {
		return jsonObject{"type": "user", "timestamp": pairAt(at), "cwd": tree, "isSidechain": false,
			"message": jsonObject{"role": "user", "content": []jsonObject{{"type": "tool_result", "tool_use_id": id, "is_error": failed, "content": "…"}}}}
	}
	return []any{
		jsonObject{"type": "mode", "mode": "default"},
		jsonObject{"type": "user", "timestamp": pairAt(0), "cwd": tree, "isSidechain": false,
			"message": jsonObject{"role": "user", "content": "Add a retry with backoff to the client\nand keep the old timeout"}},
		assistant(5, "tool_use", 90000,
			jsonObject{"type": "thinking", "thinking": "Where is the client?"},
			jsonObject{"type": "text", "text": "I will read the client first."},
			jsonObject{"type": "tool_use", "id": "r1", "name": "Read", "input": jsonObject{"file_path": filepath.Join(tree, "client", "http.go")}}),
		result(6, "r1", false),
		assistant(10, "tool_use", 95000,
			jsonObject{"type": "tool_use", "id": "b1", "name": "Bash", "input": jsonObject{"command": "go test ./client", "description": "Run the client tests"}}),
		result(20, "b1", true),
		// A subagent's lines are its own conversation.
		jsonObject{"type": "assistant", "timestamp": pairAt(21), "isSidechain": true,
			"message": jsonObject{"model": "claude-sub", "stop_reason": "end_turn", "usage": usage(900000), "content": []jsonObject{{"type": "text", "text": "From a subagent."}}}},
		"this line is not JSON",
		"",
		assistant(30, "tool_use", 99000,
			jsonObject{"type": "tool_use", "id": "s1", "name": "mcp__yip__say", "input": jsonObject{"call": "0001-retry", "body": "Please review the retry loop\nIt is in client/http.go"}}),
		result(31, "s1", false),
		assistant(40, "end_turn", 100000, jsonObject{"type": "text", "text": "Done. The retry\tloop is in.\x1b[31m It is red."}),
		jsonObject{"type": "system", "subtype": "turn_duration", "timestamp": pairAt(41), "durationMs": 41000, "isSidechain": false},
	}
}

func TestReadClaudeTranscript(t *testing.T) {
	dir := t.TempDir()
	tree := "/work/demo-pair-claude"
	turn := claudeTurn(tree)

	r := readClaudeTranscript(writeRecord(t, filepath.Join(dir, "idle.jsonl"), jsonLines(t, turn...)))
	if r.Problem != "" || r.Model != "claude-test-1" || r.Effort != "high" || r.Version != "2.1.337" || r.Tokens != 20+100000+3000+700 || r.Window != 0 || r.Limits != nil {
		t.Fatalf("the gauges of an idle conversation: %+v", r)
	}
	if r.State != pairIdle || !r.Since.Equal(pairDay.Add(41*time.Second)) || !r.Last.Equal(pairDay.Add(41*time.Second)) {
		t.Fatalf("an ended turn: %s since %s, last %s", r.State, r.Since, r.Last)
	}
	want := []string{
		"prompt||Add a retry with backoff to the client",
		"says||I will read the client first.",
		"tool|Read|client/http.go",
		"tool|Bash|go test ./client|failed",
		"tool|yip.say|Please review the retry loop",
		"says||Done. The retry loop is in. It is red.",
	}
	if got := eventLines(r.Events); !slices.Equal(got, want) {
		t.Fatalf("what it did:\n got %q\nwant %q", got, want)
	}
	if !r.Events[0].At.Equal(pairDay) || !r.Events[5].At.Equal(pairDay.Add(40*time.Second)) {
		t.Fatalf("the times of its lines: %s, %s", r.Events[0].At, r.Events[5].At)
	}

	// Without the reply and the line that times the turn, it is at work since
	// the prompt, and the gauges are those of its last request.
	r = readClaudeTranscript(writeRecord(t, filepath.Join(dir, "working.jsonl"), jsonLines(t, turn[:len(turn)-2]...)))
	if r.State != pairWorking || !r.Since.Equal(pairDay) || r.Tokens != 20+99000+3000+700 || !r.Last.Equal(pairDay.Add(31*time.Second)) {
		t.Fatalf("a turn in progress: %s since %s, %d tokens, last %s", r.State, r.Since, r.Tokens, r.Last)
	}
	// A reply that is still being written has no reason to stop yet.
	streaming := append(slices.Clone(turn[:len(turn)-2]), jsonObject{"type": "assistant", "timestamp": pairAt(35), "isSidechain": false,
		"message": jsonObject{"model": "claude-test-1", "stop_reason": nil, "content": []jsonObject{{"type": "text", "text": "Looking at"}}}})
	if r = readClaudeTranscript(writeRecord(t, filepath.Join(dir, "streaming.jsonl"), jsonLines(t, streaming...))); r.State != pairWorking || !r.Since.Equal(pairDay) {
		t.Fatalf("a reply in progress: %s since %s", r.State, r.Since)
	}

	// What follows an ended turn without asking the model for anything leaves
	// it idle: a command typed with a slash, the compaction, its summary and
	// the command's output.
	after := append(slices.Clone(turn),
		jsonObject{"type": "user", "timestamp": pairAt(50), "isSidechain": false, "message": jsonObject{"content": "<command-name>/compact</command-name>\n<command-message>compact</command-message>"}},
		jsonObject{"type": "system", "subtype": "compact_boundary", "timestamp": pairAt(60), "isSidechain": false, "compactMetadata": jsonObject{"preTokens": 103720, "postTokens": 9100}},
		jsonObject{"type": "user", "timestamp": pairAt(61), "isSidechain": false, "isCompactSummary": true, "message": jsonObject{"content": "This session is being continued."}},
		jsonObject{"type": "user", "timestamp": pairAt(62), "isSidechain": false, "isMeta": true, "message": jsonObject{"content": "Caveat: generated by a command."}},
		jsonObject{"type": "user", "timestamp": pairAt(63), "isSidechain": false, "message": jsonObject{"content": "<local-command-stdout>Compacted</local-command-stdout>"}})
	r = readClaudeTranscript(writeRecord(t, filepath.Join(dir, "compacted.jsonl"), jsonLines(t, after...)))
	if r.State != pairIdle || !r.Since.Equal(pairDay.Add(41*time.Second)) || !r.Last.Equal(pairDay.Add(63*time.Second)) {
		t.Fatalf("after a compaction: %s since %s, last %s", r.State, r.Since, r.Last)
	}
	if got := eventLines(r.Events); len(got) != 8 || got[6] != "prompt||/compact" || got[7] != "compacted||compacted from 104k to 9k tokens" {
		t.Fatalf("a compaction in what it did: %q", got)
	}
	// A message from its partner asks for an answer.
	asked := append(slices.Clone(after), jsonObject{"type": "user", "timestamp": pairAt(70), "isSidechain": false,
		"message": jsonObject{"content": []jsonObject{{"type": "text", "text": "<channel source=\"yip\" agent=\"codex\">\nReview done: two findings\n</channel>"}}}})
	r = readClaudeTranscript(writeRecord(t, filepath.Join(dir, "asked.jsonl"), jsonLines(t, asked...)))
	if r.State != pairWorking || !r.Since.Equal(pairDay.Add(70*time.Second)) || r.Events[len(r.Events)-1].Text != "Review done: two findings" {
		t.Fatalf("a message that arrived: %s since %s, %q", r.State, r.Since, eventLines(r.Events))
	}

	// Only the last lines are kept, and the reading stops when it has them.
	var many []any
	for i := range 40 {
		many = append(many, jsonObject{"type": "assistant", "timestamp": pairAt(i), "isSidechain": false,
			"message": jsonObject{"model": "claude-test-1", "stop_reason": "end_turn", "usage": jsonObject{"input_tokens": i}, "content": []jsonObject{{"type": "text", "text": "Line " + string(rune('A'+i%26))}}}})
	}
	r = readClaudeTranscript(writeRecord(t, filepath.Join(dir, "many.jsonl"), jsonLines(t, many...)))
	if len(r.Events) != pairEventCount || r.Events[pairEventCount-1].Text != "Line N" || r.Events[0].Text != "Line C" || r.Tokens != 39 {
		t.Fatalf("the last lines of many: %q, %d tokens", eventLines(r.Events), r.Tokens)
	}

	// A field that has become something else in a newer Claude Code is left
	// empty. The rest of the line is still read.
	drift := jsonLines(t, jsonObject{"type": "assistant", "timestamp": pairAt(0), "effort": jsonObject{"level": "high"}, "version": 3, "isSidechain": false,
		"message": jsonObject{"model": "claude-test-2", "stop_reason": "end_turn", "usage": jsonObject{"input_tokens": 7}, "content": []jsonObject{{"type": "text", "text": "Still here."}}}})
	r = readClaudeTranscript(writeRecord(t, filepath.Join(dir, "drift.jsonl"), drift))
	if r.Problem != "" || r.Model != "claude-test-2" || r.Effort != "" || r.Version != "" || r.Tokens != 7 || r.State != pairIdle || len(r.Events) != 1 {
		t.Fatalf("a line with fields of another type: %+v", r)
	}
}

func TestReadClaudeTranscriptThatCannotBeRead(t *testing.T) {
	dir := t.TempDir()
	if r := readClaudeTranscript(filepath.Join(dir, "none.jsonl")); !strings.HasPrefix(r.Problem, "Claude Code's transcript could not be opened") || r.State != "" {
		t.Fatalf("a file that is not there: %+v", r)
	}
	for name, data := range map[string][]byte{
		"empty":   nil,
		"unknown": jsonLines(t, jsonObject{"type": "mode"}, jsonObject{"kind": "something else"}, "not JSON", "[1, 2]"),
	} {
		r := readClaudeTranscript(writeRecord(t, filepath.Join(dir, name+".jsonl"), data))
		if !strings.Contains(r.Problem, "no line this build of yip can read") || !strings.Contains(r.Problem, pairTestedClaude) || r.State != "" || r.Events != nil {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	// The assistant is writing while the file is read: the last line is cut.
	whole := jsonLines(t, claudeTurn("/work/tree")...)
	cut := append(slices.Clone(whole), []byte(`{"type":"assistant","timestamp":"2026-01-05T11:00:00Z","message":{"model":"claude-te`)...)
	r := readClaudeTranscript(writeRecord(t, filepath.Join(dir, "cut.jsonl"), cut))
	if r.Problem != "" || r.State != pairIdle || r.Model != "claude-test-1" || len(r.Events) != 6 {
		t.Fatalf("a last line that is cut: %+v", r)
	}
	// A line of half a megabyte, as a tool's output can be, is passed over.
	big := append(slices.Clone(whole), jsonLines(t, jsonObject{"type": "attachment", "content": strings.Repeat("y", 500<<10)})...)
	if r = readClaudeTranscript(writeRecord(t, filepath.Join(dir, "big.jsonl"), big)); r.State != pairIdle || len(r.Events) != 6 {
		t.Fatalf("after a long line: %+v", r)
	}
}

// codexTurn is a conversation of one turn in Codex's format.
func codexTurn(tree string) []any {
	event := func(at int, payload jsonObject) jsonObject {
		return jsonObject{"type": "event_msg", "timestamp": pairAt(at), "payload": payload}
	}
	item := func(at int, fields jsonObject) jsonObject {
		return event(at, jsonObject{"type": "item_completed", "item": fields})
	}
	return []any{
		jsonObject{"type": "session_meta", "timestamp": pairAt(0), "payload": jsonObject{"id": "0f0e0d0c-thread", "cwd": tree, "cli_version": "0.174.0",
			"base_instructions": jsonObject{"text": strings.Repeat("Be careful. ", 4000)}}},
		// An earlier turn ran on another model. The last turn's is the one that counts.
		jsonObject{"type": "turn_context", "timestamp": pairAt(0), "payload": jsonObject{"model": "gpt-test-older", "effort": "low", "cwd": tree}},
		jsonObject{"type": "turn_context", "timestamp": pairAt(1), "payload": jsonObject{"model": "gpt-test-codex", "effort": "high", "cwd": tree, "approval_policy": "never"}},
		event(2, jsonObject{"type": "task_started", "model_context_window": 258400}),
		item(3, jsonObject{"type": "UserMessage", "content": []jsonObject{{"type": "text", "text": "Review the retry loop\nin client/http.go"}}}),
		jsonObject{"type": "response_item", "timestamp": pairAt(4), "payload": jsonObject{"type": "reasoning", "encrypted_content": "…"}},
		item(5, jsonObject{"type": "Reasoning", "summary_text": []string{"Thinking about retries."}}),
		item(6, jsonObject{"type": "CommandExecution", "command": []string{"/bin/zsh", "-lc", "go test ./client"}, "exit_code": 1, "status": "failed", "cwd": tree}),
		item(7, jsonObject{"type": "CommandExecution", "command": []string{"/bin/zsh", "-lc", "git diff main"}, "exit_code": 0, "status": "completed", "cwd": tree}),
		item(8, jsonObject{"type": "McpToolCall", "server": "yip", "tool": "say", "status": "completed", "arguments": jsonObject{"call": "0001-retry", "body": "It also retries on a 4xx\nSee line 80"},
			"result": jsonObject{"content": []jsonObject{{"type": "text", "text": "sent"}}}}),
		event(9, jsonObject{"type": "token_count", "info": jsonObject{"last_token_usage": jsonObject{"total_tokens": 80000}, "total_token_usage": jsonObject{"total_tokens": 900000}, "model_context_window": 258400},
			"rate_limits": jsonObject{"primary": jsonObject{"used_percent": 41.0, "window_minutes": 300, "resets_at": 1796731200}, "secondary": jsonObject{"used_percent": 18.4, "window_minutes": 10080, "resets_at": 1797000000}}}),
		item(10, jsonObject{"type": "AgentMessage", "phase": "final_answer", "content": []jsonObject{{"type": "Text", "text": "It also retries on a 4xx."}}}),
		// Codex also writes a count that only carries the limits.
		event(11, jsonObject{"type": "token_count", "info": nil, "rate_limits": jsonObject{"primary": jsonObject{"used_percent": 42.6, "window_minutes": 300, "resets_at": 1796731200}, "secondary": nil}}),
		event(12, jsonObject{"type": "task_complete", "last_agent_message": "It also retries on a 4xx."}),
	}
}

func TestReadCodexRollout(t *testing.T) {
	dir := t.TempDir()
	tree := "/work/demo-pair-codex"
	turn := codexTurn(tree)
	r := readCodexRollout(writeRecord(t, filepath.Join(dir, "idle.jsonl"), jsonLines(t, turn...)))
	if r.Problem != "" || r.Model != "gpt-test-codex" || r.Effort != "high" || r.Version != "0.174.0" || r.Tokens != 80000 || r.Window != 258400 {
		t.Fatalf("the gauges of an idle conversation: %+v", r)
	}
	if len(r.Limits) != 1 || r.Limits[0].WindowMinutes != 300 || r.Limits[0].UsedPercent != 42.6 || !r.Limits[0].ResetsAt.Equal(time.Unix(1796731200, 0)) {
		t.Fatalf("the limits are those of the last count: %+v", r.Limits)
	}
	if r.State != pairIdle || !r.Since.Equal(pairDay.Add(12*time.Second)) || !r.Last.Equal(pairDay.Add(12*time.Second)) {
		t.Fatalf("a complete task: %s since %s, last %s", r.State, r.Since, r.Last)
	}
	want := []string{
		"prompt||Review the retry loop",
		"tool|shell|go test ./client|failed",
		"tool|shell|git diff main",
		"tool|yip.say|It also retries on a 4xx",
		"says||It also retries on a 4xx.",
	}
	if got := eventLines(r.Events); !slices.Equal(got, want) {
		t.Fatalf("what it did:\n got %q\nwant %q", got, want)
	}

	// Without the line that completes the task it is at work since it started.
	// Both windows of the plan are in the count before.
	r = readCodexRollout(writeRecord(t, filepath.Join(dir, "working.jsonl"), jsonLines(t, turn[:len(turn)-2]...)))
	if r.State != pairWorking || !r.Since.Equal(pairDay.Add(2*time.Second)) || len(r.Limits) != 2 || r.Limits[1].WindowMinutes != 10080 || r.Limits[1].UsedPercent != 18.4 {
		t.Fatalf("a task in progress: %s since %s, limits %+v", r.State, r.Since, r.Limits)
	}
	if got := r.context(); got != "80k of 258k tokens (30%)" {
		t.Fatalf("how full the context is: %q", got)
	}
	if got := r.limits(); got != "5 h 41% used · week 18% used" {
		t.Fatalf("the limits in words: %q", got)
	}

	if r = readCodexRollout(filepath.Join(dir, "none.jsonl")); !strings.HasPrefix(r.Problem, "Codex's rollout could not be opened") {
		t.Fatalf("a file that is not there: %+v", r)
	}
	r = readCodexRollout(writeRecord(t, filepath.Join(dir, "unknown.jsonl"), jsonLines(t, jsonObject{"type": "world_state", "payload": jsonObject{"full": true}}, "not JSON")))
	if !strings.Contains(r.Problem, "no line this build of yip can read") || !strings.Contains(r.Problem, pairTestedCodex) || r.State != "" {
		t.Fatalf("a rollout of unknown lines: %+v", r)
	}
}

func TestPairFindsTheRecords(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(root, "claude"))
	t.Setenv("CODEX_HOME", filepath.Join(root, "codex"))
	tree := "/work/Shop.Web-login-claude"
	if got := pairClaudeTranscript(tree); got != "" {
		t.Fatalf("a folder Claude Code never worked in: %q", got)
	}
	// Claude Code keeps a folder's conversations under its path with a dash
	// for every character that is not a letter or a digit.
	kept := filepath.Join(root, "claude", "projects", "-work-Shop-Web-login-claude")
	older := writeRecord(t, filepath.Join(kept, "aaaa.jsonl"), []byte("{}\n"))
	newer := writeRecord(t, filepath.Join(kept, "0000.jsonl"), []byte("{}\n"))
	writeRecord(t, filepath.Join(kept, "notes.txt"), []byte("not a conversation\n"))
	writeRecord(t, filepath.Join(root, "claude", "projects", "-work-Shop-Web-login-codex", "zzzz.jsonl"), []byte("{}\n"))
	stamp := func(path string, minutes int) {
		t.Helper()
		at := pairDay.Add(time.Duration(minutes) * time.Minute)
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	stamp(older, 1)
	stamp(newer, 2)
	stamp(writeRecord(t, filepath.Join(kept, "agent-1234.jsonl"), []byte("{}\n")), 3)
	if got := pairClaudeTranscript(tree); got != newer {
		t.Fatalf("the conversation written to last: %q", got)
	}

	// Codex keeps conversations by day. Each begins with its folder.
	codexTree := "/work/Shop.Web-login-codex"
	if got := pairCodexRollout(codexTree); got != "" {
		t.Fatalf("no sessions yet: %q", got)
	}
	meta := func(cwd string) []byte {
		return jsonLines(t, jsonObject{"type": "session_meta", "payload": jsonObject{"cwd": cwd, "cli_version": "0.174.0"}}, jsonObject{"type": "turn_context", "payload": jsonObject{"cwd": "/elsewhere"}})
	}
	day := filepath.Join(root, "codex", "sessions", "2026", "12")
	first := writeRecord(t, filepath.Join(day, "07", "rollout-2026-12-07T09-00-00-aaaa.jsonl"), meta(codexTree))
	second := writeRecord(t, filepath.Join(day, "08", "rollout-2026-12-08T09-00-00-bbbb.jsonl"), meta(codexTree))
	other := writeRecord(t, filepath.Join(day, "08", "rollout-2026-12-08T10-00-00-cccc.jsonl"), meta("/work/another"))
	stray := writeRecord(t, filepath.Join(day, "08", "notes.jsonl"), meta(codexTree))
	broken := writeRecord(t, filepath.Join(day, "08", "rollout-2026-12-08T11-00-00-dddd.jsonl"), []byte("not JSON\n"))
	stamp(first, 1)
	stamp(second, 2)
	stamp(other, 3)
	stamp(stray, 4)
	stamp(broken, 5)
	if got := pairCodexRollout(codexTree); got != second {
		t.Fatalf("the rollout of the folder that was written to last: %q", got)
	}
	// A conversation that was picked up again is the older file, written anew.
	stamp(first, 6)
	if got := pairCodexRollout(codexTree); got != first {
		t.Fatalf("a rollout that was picked up again: %q", got)
	}
	if got := pairCodexRollout("/work/nobody"); got != "" {
		t.Fatalf("a folder Codex never worked in: %q", got)
	}
}

func TestPairWords(t *testing.T) {
	for n, want := range map[int64]string{0: "0", 950: "950", 1499: "1k", 1500: "2k", 118400: "118k", 999499: "999k", 999500: "1.0M", 1250000: "1.2M"} {
		if got := pairCount(n); got != want {
			t.Errorf("%d tokens: %q", n, got)
		}
	}
	for d, want := range map[time.Duration]string{-time.Second: "0 s", 40 * time.Second: "40 s", 90 * time.Second: "1 min", 59 * time.Minute: "59 min", 2 * time.Hour: "2 h", 125 * time.Minute: "2 h 5 min", 72 * time.Hour: "3 days"} {
		if got := pairAge(d); got != want {
			t.Errorf("%s: %q", d, got)
		}
	}
	for minutes, want := range map[int64]string{300: "5 h", 10080: "week", 4320: "3 days", 90: "90 min", 15: "15 min"} {
		if got := pairWindowName(minutes); got != want {
			t.Errorf("a window of %d minutes: %q", minutes, got)
		}
	}
	// Claude Code's record has no size of the window, so none is shown.
	if got := (pairReading{Tokens: 118400}).context(); got != "118k tokens" {
		t.Errorf("a context without a window: %q", got)
	}
	if got := (pairReading{}).context() + (pairReading{}).limits(); got != "" {
		t.Errorf("a record that holds neither: %q", got)
	}
	for _, name := range pairCommands {
		if _, err := newPairPlan("/src/shop", name); err == nil || !strings.Contains(err.Error(), "is kept for a command") {
			t.Errorf("a pair was named %s: %v", name, err)
		}
	}
}

func TestPairStatusAndList(t *testing.T) {
	f := newPairFixture(t)
	t.Chdir(f.repo)
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(f.root, "claude"))
	t.Setenv("CODEX_HOME", filepath.Join(f.root, "codex"))
	claudeTree, codexTree := f.repo+"-pair-claude", f.repo+"-pair-codex"
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := pairCLI(args, &out)
		return out.String(), err
	}

	// Before there is a pair, neither command makes one.
	f.session(false)
	if out, err := run("list"); err != nil || !strings.Contains(out, "no pair yet") {
		t.Fatalf("list without a pair: %v\n%s", err, out)
	}
	if out, err := run("list", "--json"); err != nil || strings.TrimSpace(out) != "[]" {
		t.Fatalf("list --json without a pair: %v\n%s", err, out)
	}
	if _, err := run("status"); err == nil || !strings.Contains(err.Error(), "no pair named pair") {
		t.Fatalf("status without a pair: %v", err)
	}
	if _, err := os.Stat(claudeTree); !os.IsNotExist(err) {
		t.Fatalf("looking made a worktree: %v", err)
	}
	for _, args := range [][]string{{"status", "a", "b"}, {"status", "--loud"}, {"list", "pair"}} {
		if _, err := run(args...); err == nil || !strings.Contains(err.Error(), "yip pair status [NAME] [--json]") {
			t.Fatalf("yip pair %v: %v", args, err)
		}
	}
	if out, err := run("status", "--help"); err != nil || !strings.Contains(out, "Only what a record holds is shown") {
		t.Fatalf("status --help: %v\n%s", err, out)
	}

	f.pair("--detach")
	// Claude Code's worktree is a commit ahead and has a file that is not
	// committed. Codex's stands where the main checkout does.
	f.write(filepath.Join(claudeTree, "client.go"), "package client\n", 0o644)
	f.git(claudeTree, "add", ".")
	f.git(claudeTree, "commit", "-qm", "retry")
	f.write(filepath.Join(claudeTree, "notes.txt"), "to do\n", 0o644)
	writeRecord(t, filepath.Join(f.root, "claude", "projects", pairNotAlnum.ReplaceAllString(claudeTree, "-"), "one.jsonl"), jsonLines(t, claudeTurn(claudeTree)...))
	turn := codexTurn(codexTree)
	writeRecord(t, filepath.Join(f.root, "codex", "sessions", "2026", "12", "08", "rollout-2026-12-08T10-00-00-aaaa.jsonl"), jsonLines(t, turn[:len(turn)-2]...))

	// The session is up with Claude Code's pane. Codex's was closed.
	f.session(true, "%1\t: "+pairMarker("claude")+"; export PATH=/bin; yip pbx ext launch demo-pair claude")
	f.calls(f.tmuxLog)
	out, err := run("status", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var st pairStatus
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatalf("status --json is not JSON: %v\n%s", err, out)
	}
	if st.Pair != "pair" || st.Line != "demo-pair" || st.Repository != f.repo || !st.Session || len(st.Seats) != 2 || st.TestedWith["Codex"] != pairTestedCodex {
		t.Fatalf("the pair: %+v", st)
	}
	claude, codex := st.Seats[0], st.Seats[1]
	if claude.Extension != "claude" || claude.Assistant != "Claude Code" || !claude.Running || claude.Pane != "%1" ||
		claude.Worktree != (pairWorktree{Path: claudeTree, Branch: "pair/claude", Ahead: 1, Changed: 1}) {
		t.Fatalf("Claude Code's seat: %+v", claude)
	}
	if claude.State != pairIdle || claude.Model != "claude-test-1" || claude.Tokens != 103720 || claude.Window != 0 || len(claude.Events) != 6 || claude.Events[2].Text != "client/http.go" {
		t.Fatalf("what Claude Code's record says: %+v", claude.pairReading)
	}
	if codex.Extension != "codex" || codex.Running || codex.Pane != "" || codex.Worktree != (pairWorktree{Path: codexTree, Branch: "pair/codex"}) {
		t.Fatalf("Codex's seat: %+v", codex)
	}
	if codex.State != pairWorking || codex.Model != "gpt-test-codex" || codex.Tokens != 80000 || codex.Window != 258400 || len(codex.Limits) != 2 || len(codex.Events) != 5 {
		t.Fatalf("what Codex's record says: %+v", codex.pairReading)
	}
	// The object names its fields as documented.
	for _, field := range []string{`"pair": "pair"`, `"line": "demo-pair"`, `"session": true`, `"running": true`, `"context_tokens": 103720`, `"context_window": 258400`,
		`"assistant_version": "0.174.0"`, `"window_minutes": 10080`, `"state": "working"`, `"kind": "tool"`, `"failed": true`, `"readers_tested_with"`} {
		if !strings.Contains(out, field) {
			t.Fatalf("status --json has no %s:\n%s", field, out)
		}
	}
	if strings.Contains(out, "0001-01-01") {
		t.Fatalf("status --json prints a time that is not known:\n%s", out)
	}

	out, err = run("status", "pair")
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{
		"Pair pair · PBX Line demo-pair · tmux session up\n",
		"\nClaude Code · idle for ",
		"  Model     claude-test-1 · high\n",
		"  Context   104k tokens\n",
		"  Worktree  " + claudeTree + " · pair/claude · 1 ahead · 1 changed\n",
		"  Read" + strings.Repeat(" ", 15) + "client/http.go\n",
		"  Bash" + strings.Repeat(" ", 13) + "✗ go test ./client\n",
		"\nCodex · working for ",
		" · its pane is closed\n",
		"  Model     gpt-test-codex · high\n",
		"  Context   80k of 258k tokens (30%)\n",
		"  Limits    5 h 41% used · week 18% used\n",
		"  Worktree  " + codexTree + " · pair/codex · 0 ahead · 0 changed\n",
		"  yip.say" + strings.Repeat(" ", 12) + "It also retries on a 4xx\n",
	} {
		if !strings.Contains(out, part) {
			t.Fatalf("status does not say %q:\n%s", part, out)
		}
	}
	if strings.Contains(out, "Limits    \n") || strings.Count(out, "Limits") != 1 {
		t.Fatalf("status shows limits that Claude Code's record does not hold:\n%s", out)
	}

	// A worktree beside the repository that yip pair could not have named is
	// not a pair.
	f.git(f.repo, "worktree", "add", "-q", "-b", "notes", f.repo+"-Old_Notes-codex")
	if out, err = run("list"); err != nil || !strings.HasPrefix(out, "pair ") || !strings.Contains(out, "PBX Line demo-pair") || !strings.HasSuffix(out, "tmux session up · come back with: yip pair\n") ||
		strings.Count(out, "\n") != 1 {
		t.Fatalf("list: %v\n%s", err, out)
	}
	// The list is also asked for as a flag, and a program gets the command too.
	if flagged, err := run("--list"); err != nil || flagged != out {
		t.Fatalf("--list: %v\n%s", err, flagged)
	}
	if asJSON, err := run("--json", "--list"); err != nil || !strings.Contains(asJSON, `"command": "yip pair"`) || !strings.Contains(asJSON, `"session": true`) {
		t.Fatalf("--list --json: %v\n%s", err, asJSON)
	}
	if _, err := run("--list", "pair"); err == nil || !strings.Contains(err.Error(), "yip pair list [--json]") {
		t.Fatalf("--list with a name: %v", err)
	}
	// Looking asked tmux for its panes and nothing else, and wrote nothing.
	for _, call := range f.calls(f.tmuxLog) {
		if call[0] != "list-panes" {
			t.Fatalf("looking asked tmux to %q", call)
		}
	}
	if got := f.git(f.repo, "status", "--porcelain"); got != "" {
		t.Fatalf("looking wrote into the repository:\n%s", got)
	}

	// With the session gone both panes are, and the status says how to start it.
	f.session(false)
	if out, err = run("status"); err != nil || !strings.Contains(out, "no tmux session. Start it with: yip pair\n") || strings.Contains(out, "its pane is closed") {
		t.Fatalf("status without a session: %v\n%s", err, out)
	}
	if out, err = run("list"); err != nil || !strings.HasSuffix(out, "no tmux session · start it with: yip pair\n") {
		t.Fatalf("list without a session: %v\n%s", err, out)
	}
	// A seat whose record is not there yet says so, and one whose worktree is gone.
	if err := os.RemoveAll(filepath.Join(f.root, "codex")); err != nil {
		t.Fatal(err)
	}
	f.git(f.repo, "worktree", "remove", "--force", claudeTree)
	if out, err = run("status"); err != nil || !strings.Contains(out, "Codex has kept no conversation for this worktree yet.") ||
		!strings.Contains(out, claudeTree+" · not there") || !strings.Contains(out, "Its worktree is not there.") {
		t.Fatalf("status with a record and a worktree missing: %v\n%s", err, out)
	}
	// What is not known is left out of the object: no time that never was.
	if out, err = run("status", "--json"); err != nil || strings.Contains(out, "0001-01-01") || !strings.Contains(out, `"missing": true`) ||
		!strings.Contains(out, `"problem": "Codex has kept no conversation for this worktree yet."`) || strings.Contains(out, `"state"`) {
		t.Fatalf("status --json with a record and a worktree missing: %v\n%s", err, out)
	}
}
