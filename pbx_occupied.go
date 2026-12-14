package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// A checkout registered for an Extension carries its MCP settings, so any
// assistant started there speaks as that Extension. Two sessions at once
// would read and answer each other's calls. The MCP server of an Extension
// holds this lock for as long as it runs; one that finds it held serves no
// Yip tools and says which session has the Extension.

// pbxHolder is the MCP server that holds an Extension, as it recorded itself.
type pbxHolder struct {
	PID     int    `json:"pid"`
	Cwd     string `json:"cwd"`
	Mode    string `json:"mode"`
	Started string `json:"started"`
}

// How long a new MCP server waits for one that is going away: /mcp reconnect
// starts the next before the last has quite let go.
const pbxHolderWait = 5 * time.Second

func pbxExtensionLock(home string, s pbxSession) string {
	return filepath.Join(home, "ringers", s.LineID, s.Ext, "session.lock")
}

// holdPBXExtension takes the Extension for this MCP server. While another
// live server holds it, the answer is that server, as it recorded itself.
func holdPBXExtension(home string, s pbxSession, mode string, wait time.Duration) (release func(), holder *pbxHolder, err error) {
	path := pbxExtensionLock(home, s)
	deadline := time.Now().Add(wait)
	for {
		unlock, err := holdLock(path)
		if err == nil {
			cwd, _ := os.Getwd()
			me := pbxHolder{PID: os.Getpid(), Cwd: cwd, Mode: mode, Started: time.Now().UTC().Format(time.RFC3339)}
			if err := writeState(path+".owner", me); err != nil {
				unlock()
				return nil, nil, err
			}
			return unlock, nil, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, nil, err
		}
		if !time.Now().Before(deadline) {
			var h pbxHolder
			_ = readState(path+".owner", &h)
			return nil, &h, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// occupiedText says what happened and what to do, for the assistant to tell
// the person who started it.
func (h pbxHolder) occupiedText(s pbxSession) string {
	who := "another assistant session"
	if h.PID > 0 {
		who = fmt.Sprintf("another assistant session (process %d", h.PID)
		if h.Cwd != "" {
			who += " in " + h.Cwd
		}
		if h.Started != "" {
			who += ", since " + h.Started
		}
		who += ")"
	}
	return fmt.Sprintf("Yip: Extension %s on Line %s is already in use by %s. This session has no Yip tools, so that the two do not read and answer each other's calls. "+
		"To give this assistant a place of its own, add an Extension with another name in the Switchboard (Add Extension, F8) and start it with yip pbx ext launch %s NAME. "+
		"If the other session has ended, reconnect Yip here (in Claude Code: /mcp).", s.Ext, s.Line, who, s.Line)
}

// serveOccupiedMCP answers an assistant whose Extension another session
// holds: it says so in its instructions and in the one tool it offers, and
// touches nothing of the Extension's.
func serveOccupiedMCP(text string, in io.Reader, out io.Writer) error {
	enc := json.NewEncoder(out)
	reply := func(id json.RawMessage, result any) {
		if id != nil {
			_ = enc.Encode(rpcResp{JSONRPC: "2.0", ID: id, Result: result})
		}
	}
	dec := json.NewDecoder(in)
	for {
		var req rpcReq
		if err := dec.Decode(&req); err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		switch req.Method {
		case "initialize":
			reply(req.ID, map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "yip", "version": serverVersion},
				"instructions":    text,
			})
		case "ping":
			reply(req.ID, map[string]any{})
		case "tools/list":
			reply(req.ID, map[string]any{"tools": []toolDef{{
				Name:        "ring",
				Description: "Says why this session has no Yip tools: its Extension is in use by another session.",
				InputSchema: obj(map[string]any{}),
				Annotations: map[string]any{"readOnlyHint": true},
			}}})
		case "tools/call":
			reply(req.ID, map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}, "isError": true})
		default:
			if req.ID != nil {
				_ = enc.Encode(rpcResp{JSONRPC: "2.0", ID: req.ID, Error: &rpcErr{Code: -32601, Message: "method not found"}})
			}
		}
	}
}
