package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPBXExtensionHasOneSession(t *testing.T) {
	home := t.TempDir()
	alice := pbxSession{Line: "studio", LineID: "line-1", Ext: "alice"}
	release, holder, err := holdPBXExtension(home, alice, "rewake", 0)
	if err != nil || holder != nil {
		t.Fatalf("the first session did not take alice: %v %+v", err, holder)
	}
	// A second server for the same Extension finds the first, as it recorded itself.
	_, holder, err = holdPBXExtension(home, alice, "stdio", 300e6)
	if err != nil || holder == nil || holder.PID != os.Getpid() || holder.Mode != "rewake" || holder.Cwd == "" {
		t.Fatalf("a second session was not told who holds alice: %v %+v", err, holder)
	}
	text := holder.occupiedText(alice)
	for _, want := range []string{"alice on Line studio is already in use", "no Yip tools", "yip pbx ext launch studio NAME", "/mcp"} {
		if !strings.Contains(text, want) {
			t.Fatalf("the answer lacks %q: %s", want, text)
		}
	}
	// Another Extension of the same Line is its own.
	bobRelease, holder, err := holdPBXExtension(home, pbxSession{Line: "studio", LineID: "line-1", Ext: "bob"}, "stdio", 0)
	if err != nil || holder != nil {
		t.Fatalf("bob was held by alice's session: %v %+v", err, holder)
	}
	bobRelease()
	// Once the first lets go, the next takes it.
	release()
	again, holder, err := holdPBXExtension(home, alice, "stdio", 0)
	if err != nil || holder != nil {
		t.Fatalf("alice stayed held after her session ended: %v %+v", err, holder)
	}
	again()
}

func TestOccupiedMCPSaysWhyAndOffersNoTools(t *testing.T) {
	var in bytes.Buffer
	for i, m := range []string{"initialize", "tools/list", "tools/call"} {
		params := json.RawMessage(`{}`)
		if m == "tools/call" {
			params = json.RawMessage(`{"name":"call","arguments":{"to":"bob"}}`)
		}
		_ = json.NewEncoder(&in).Encode(rpcReq{JSONRPC: "2.0", ID: json.RawMessage(string(rune('1' + i))), Method: m, Params: params})
	}
	var out bytes.Buffer
	if err := serveOccupiedMCP("Yip: Extension alice on Line studio is already in use", &in, &out); err != nil {
		t.Fatal(err)
	}
	var replies []struct {
		Result struct {
			Instructions string           `json:"instructions"`
			Tools        []toolDef        `json:"tools"`
			Content      []map[string]any `json:"content"`
			IsError      bool             `json:"isError"`
		} `json:"result"`
	}
	dec := json.NewDecoder(&out)
	for dec.More() {
		var r struct {
			Result struct {
				Instructions string           `json:"instructions"`
				Tools        []toolDef        `json:"tools"`
				Content      []map[string]any `json:"content"`
				IsError      bool             `json:"isError"`
			} `json:"result"`
		}
		if err := dec.Decode(&r); err != nil {
			t.Fatal(err)
		}
		replies = append(replies, r)
	}
	if len(replies) != 3 || !strings.Contains(replies[0].Result.Instructions, "already in use") {
		t.Fatalf("initialize did not say why: %+v", replies)
	}
	if tools := replies[1].Result.Tools; len(tools) != 1 || tools[0].Name != "ring" {
		t.Fatalf("an occupied session offers tools: %+v", tools)
	}
	if c := replies[2].Result; !c.IsError || len(c.Content) != 1 || !strings.Contains(c.Content[0]["text"].(string), "already in use") {
		t.Fatalf("a tool call did not say why: %+v", c)
	}
}

// The MCP server an assistant starts in a registered checkout is the one
// that steps aside.
func TestPBXMCPStepsAsideForTheSessionThatHasTheExtension(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(t.TempDir(), "sessions")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "alice.session")
	s, err := newPBXSession(path, "studio", strings.Repeat("ab", 16), "alice", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readPBXSession(path); err != nil {
		t.Fatal(err)
	}
	release, holder, err := holdPBXExtension(home, s, "channels", 0)
	if err != nil || holder != nil {
		t.Fatal(err, holder)
	}
	defer release()
	var in, out bytes.Buffer
	_ = json.NewEncoder(&in).Encode(rpcReq{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "initialize", Params: json.RawMessage(`{}`)})
	ctx, cancel := context.WithTimeout(context.Background(), 2*pbxHolderWait)
	defer cancel()
	if err := pbxRingerCLI(ctx, home, "mcp", []string{"--session", path}, &in, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "alice on Line studio is already in use") {
		t.Fatalf("the second MCP server did not step aside: %s", out.String())
	}
}
