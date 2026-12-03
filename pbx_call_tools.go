package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
)

func pbxCallTool(name string) bool {
	switch name {
	case "inbox", "wait", "attach", "dispute", "disputes", "measure", "call_status":
		return true
	}
	return false
}

func pbxCallTools(request any) []toolDef {
	call := str("Call ID")
	return []toolDef{
		{Name: "inbox", Description: "List your calls and addressed broadcasts.", InputSchema: obj(map[string]any{"all": yesno("Include history")})},
		{Name: "wait", Description: "Wait for the floor, a peer bye, or a call state change. Other Extensions can continue using the Line.", InputSchema: obj(map[string]any{"call": call, "timeout_s": num("0–60 seconds; default 60")}, "call")},
		{Name: "attach", Description: "Attach a bounded file snapshot from this checkout to a call.", InputSchema: obj(map[string]any{"call": call, "path": str("File in the current checkout"), "request_id": request}, "call", "path")},
		{Name: "dispute", Description: "Record a disputed claim. Omit the claim to list disputes and measurements.", InputSchema: obj(map[string]any{"call": call, "claim": str("Disputed claim"), "request_id": request}, "call")},
		{Name: "measure", Description: "Record your proposed measurement for a dispute.", InputSchema: obj(map[string]any{"call": call, "dispute": str("Dispute ID; optional if only one is open"), "cmd": str("Measurement or none"), "request_id": request}, "call", "cmd")},
		{Name: "call_status", Description: "Change a call's lifecycle and record why.", InputSchema: obj(map[string]any{"call": call, "state": str("open, deferred, resolved, archived or linked"), "reason": str("Reason for the change"), "related": str("Related call for a link"), "request_id": request}, "call", "state", "reason")},
	}
}

// Open the file at the requesting process. The daemon receives bytes and a
// display name; it never interprets a caller's path on its own filesystem.
func pbxFileSnapshot(r *pbxRequest, path string) error {
	root, err := os.OpenRoot(".")
	if err != nil {
		return err
	}
	defer root.Close()
	if filepath.IsAbs(path) {
		cwd, err := os.Getwd()
		if err != nil {
			return err
		}
		path, err = filepath.Rel(cwd, path)
		if err != nil {
			return err
		}
	}
	f, err := root.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	limit := int64(ldrcrypto.ProfileV1().MaxAttachmentBytes)
	if !st.Mode().IsRegular() || st.Size() > limit {
		return errors.New("choose a regular file within the inline attachment limit")
	}
	r.Filename = filepath.Base(path)
	r.Data, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(r.Data)) > limit {
		return errors.New("attachment exceeds inline limit")
	}
	return err
}

func pbxCallArgs(r *pbxRequest, a map[string]any) error {
	switch r.Op {
	case "inbox":
		r.All = argBool(a, "all")
	case "wait":
		r.waitSeconds = 60
		if _, ok := a["timeout_s"]; ok {
			r.waitSeconds = argInt(a, "timeout_s", -1)
		}
	case "dispute":
		r.Body = argStr(a, "claim")
		if r.Body == "" {
			r.Op = "disputes"
		}
	case "measure":
		r.Body, r.Dispute = argStr(a, "cmd"), argStr(a, "dispute")
	case "call_status":
		r.Body, r.Kind, r.Related = argStr(a, "reason"), argStr(a, "state"), argStr(a, "related")
	case "attach":
		return pbxFileSnapshot(r, argStr(a, "path"))
	}
	return nil
}

func parsePBXCall(r *pbxRequest, args []string, in io.Reader) error {
	if r.Op == "inbox" {
		if len(args) == 1 && args[0] == "--all" {
			r.All = true
			return nil
		}
		if len(args) == 0 {
			return nil
		}
		return errors.New(pbxHelp)
	}
	if r.Op == "wait" {
		var seconds string
		args, seconds = takeFlag(args, "--timeout", "60")
		var err error
		r.waitSeconds, err = strconv.Atoi(seconds)
		if len(args) != 1 || err != nil {
			return errors.New(pbxHelp)
		}
		r.Call = args[0]
		return nil
	}
	if len(args) < 1 {
		return errors.New(pbxHelp)
	}
	r.Call = args[0]
	switch r.Op {
	case "disputes":
		if len(args) == 1 {
			return nil
		}
	case "dispute":
		if len(args) != 1 {
			return errors.New(pbxHelp)
		}
	case "measure":
		if len(args) > 2 {
			return errors.New(pbxHelp)
		}
		if len(args) == 2 {
			r.Dispute = args[1]
		}
	case "call_status":
		if len(args) < 2 || len(args) > 3 {
			return errors.New(pbxHelp)
		}
		r.Kind = args[1]
		if len(args) == 3 {
			r.Related = args[2]
		}
	case "attach":
		if len(args) == 2 {
			return pbxFileSnapshot(r, args[1])
		}
		return errors.New(pbxHelp)
	default:
		return errors.New(pbxHelp)
	}
	if r.Op == "disputes" {
		return errors.New(pbxHelp)
	}
	var err error
	r.Body, err = pbxReadMessage(in)
	return err
}

func pbxCallSummary(ctx context.Context, cl *ldrclient.Client, s *ldrrelay.SessionClient, r pbxRequest, reply *pbxReply) (string, error) {
	if r.Op == "inbox" {
		calls, err := cl.ListCallSummaries(ctx, s, r.Ext, r.All)
		if err != nil {
			return "", err
		}
		broadcasts, err := cl.ListBroadcasts(ctx, s, r.Ext, r.All)
		if err != nil {
			return "", err
		}
		var out strings.Builder
		for _, c := range calls {
			fmt.Fprintf(&out, "%s [%s] %s → %s · floor %s · %s\n", c.ID, c.Status, c.From, c.To, c.Floor, terminalText(c.Subject))
		}
		out.WriteString(formatLDRBroadcasts(broadcasts))
		return terminalText(out.String()), nil
	}
	call := cl.State().Calls[r.Call]
	if call == nil || !call.Involves(r.Ext) {
		return "", errors.New("no such call for this Extension")
	}
	if r.Op == "wait" {
		status := call.Status()
		reply.Waiting = status == "open" && call.Floor() != r.Ext && len(call.Byes) == 0
		return fmt.Sprintf("%s · %s · floor %s · turn %d", r.Call, status, call.Floor(), call.TurnCount), nil
	}
	disputes, err := cl.ReadCallDisputes(ctx, s, r.Call)
	if err != nil {
		return "", err
	}
	if len(disputes) == 0 {
		return "No disputes on this call.", nil
	}
	var out strings.Builder
	for _, d := range disputes {
		fmt.Fprintf(&out, "%s · %s · %s\n", d.ID, d.OpenedBy, d.Claim)
		var peers []string
		for who := range d.Measurements {
			peers = append(peers, who)
		}
		sort.Strings(peers)
		for _, who := range peers {
			fmt.Fprintf(&out, "  %s: %s\n", who, d.Measurements[who])
		}
		if d.Resolved {
			fmt.Fprintf(&out, "  %s by %s: %s\n", d.ResolutionKind, d.ResolutionBy, d.ResolutionText)
		}
	}
	return terminalText(out.String()), nil
}

// A wait is a series of short authenticated observations. The daemon drops
// its Line and client locks between them, including when both peers share a PBX.
func pbxWaitForCall(ctx context.Context, token string, r pbxRequest) (pbxReply, error) {
	if r.waitSeconds < 0 || r.waitSeconds > 60 {
		return pbxReply{}, errors.New("wait accepts 0 through 60 seconds")
	}
	until := time.Now().Add(time.Duration(r.waitSeconds) * time.Second)
	for {
		reply, err := pbxRPC(ctx, "/v2/extension", token, &r)
		if err != nil || !reply.Waiting {
			return reply, err
		}
		left := time.Until(until)
		if left <= 0 {
			reply.Message = "Still waiting: " + reply.Message
			return reply, nil
		}
		if err := sleepContext(ctx, min(left, time.Second)); err != nil {
			return pbxReply{}, err
		}
	}
}

func pbxCallFingerprint(lineID string, r pbxRequest) []byte {
	// Keep existing request receipts readable across a binary upgrade.
	fields := []string{lineID, r.Ext, r.Op, r.Peer, r.Call, r.Subject, r.Body}
	if pbxCallTool(r.Op) {
		data, _ := json.Marshal([]any{fields, r.Kind, r.Related, r.Dispute, r.Filename, r.Data})
		return data
	}
	data, _ := json.Marshal(fields)
	return data
}
