package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
)

func isPBXCollaborationOp(op string) bool {
	switch op {
	case "note", "busy", "presence", "roadmaps", "roadmap_post", "roadmap_at", "roadmap_clear", "broadcasts", "broadcast_read", "broadcast_reply":
		return true
	}
	return false
}

func pbxCollaborationTools(request any) []toolDef {
	defs := []toolDef{
		{Name: "note", Description: "Leave a one-way note on a call involving this Extension. The floor and pending byes stay as they are.", InputSchema: obj(map[string]any{"call": str("Call ID"), "body": str("Note text"), "request_id": request}, "call", "body")},
		{Name: "presence", Description: "Read the latest declared activity on this Line.", InputSchema: obj(map[string]any{"peer": str("Optional Extension name")})},
		{Name: "busy", Description: "Publish this Extension's activity to the Line. An empty string clears the activity.", InputSchema: obj(map[string]any{"text": str("Activity to share")}, "text")},
		{Name: "broadcasts", Description: "List this Extension's outstanding broadcasts. Set all to include its history.", InputSchema: obj(map[string]any{"all": yesno("Include addressed history")})},
		{Name: "broadcast_read", Description: "Read an addressed broadcast and record its read receipt.", InputSchema: obj(map[string]any{"id": str("Broadcast ID")}, "id")},
		{Name: "broadcast_reply", Description: "Send an encrypted reply to an addressed broadcast.", InputSchema: obj(map[string]any{"id": str("Broadcast ID"), "body": str("Reply"), "request_id": request}, "id", "body")},
	}
	return append(defs, roadmapTools()...)
}

func pbxCollaborationArgs(r *pbxRequest, a map[string]any) error {
	switch r.Op {
	case "roadmap_post":
		roadmap, err := roadmapFromArgs(a)
		if err != nil {
			return err
		}
		r.Roadmap = &roadmap
	case "roadmap_at":
		r.Station, r.Body, r.Done = argStr(a, "station"), argStr(a, "note"), argBool(a, "done")
	case "roadmaps":
		r.Peer = argStr(a, "agent")
	case "broadcast_read":
		r.Call = argStr(a, "id")
	case "broadcasts":
		r.All = argBool(a, "all")
	case "busy":
		v, ok := a["text"].(string)
		if !ok {
			return errors.New("busy requires text; use an empty string to clear it")
		}
		r.Body = v
	}
	return nil
}

func parsePBXCollaboration(r *pbxRequest, args []string, in io.Reader) error {
	switch r.Op {
	case "roadmap_post":
		if len(args) != 0 {
			break
		}
		limit := int64(ldrcrypto.ProfileV1().MaxPlaintextBytes)
		data, err := io.ReadAll(io.LimitReader(in, limit+1))
		if err != nil {
			return err
		}
		if int64(len(data)) > limit {
			return errors.New("roadmap exceeds the payload limit")
		}
		var roadmap Roadmap
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err = dec.Decode(&roadmap); err != nil {
			return err
		}
		if dec.Decode(new(any)) != io.EOF {
			return errors.New("expected a single roadmap object")
		}
		r.Roadmap = &roadmap
		return nil
	case "roadmap_at":
		args, r.Body = takeFlag(args, "--note", "")
		if pos := slices.Index(args, "--done"); pos >= 0 {
			r.Done = true
			args = slices.Delete(args, pos, pos+1)
		}
		if len(args) > 1 {
			break
		}
		r.Station = first(args)
		return nil
	case "roadmap_clear":
		if len(args) == 0 {
			return nil
		}
	case "roadmaps", "presence":
		if len(args) <= 1 {
			r.Peer = first(args)
			return nil
		}
	case "busy":
		if len(args) == 1 {
			r.Body = args[0]
			return nil
		}
	case "broadcasts":
		if len(args) == 0 {
			return nil
		}
		if len(args) == 1 && args[0] == "--all" {
			r.All = true
			return nil
		}
	case "broadcast_read":
		if len(args) == 1 {
			r.Call = args[0]
			return nil
		}
	}
	return errors.New(pbxHelp)
}

// All operations here follow authenticated sync and a live actor ownership check.
func pbxCollaboration(ctx context.Context, cl *ldrclient.Client, s *ldrrelay.SessionClient, r pbxRequest) (string, error) {
	switch r.Op {
	case "broadcasts":
		views, err := cl.ListBroadcasts(ctx, s, r.Ext, r.All)
		if err != nil {
			return "", err
		}
		return terminalText(formatLDRBroadcasts(views)), nil
	case "broadcast_read":
		bc := cl.State().Broadcasts[r.Call]
		if bc == nil || !slices.Contains(bc.Recipients, r.Ext) {
			return "", errors.New("no addressed broadcast with that ID")
		}
		if _, err := cl.SubmitBroadcastRead(ctx, s, r.Ext, r.Call); err != nil {
			return "", err
		}
		view, err := cl.ReadBroadcast(ctx, s, r.Ext, r.Call)
		if err != nil {
			return "", err
		}
		return terminalText(formatLDRBroadcastDetail(view)), nil
	case "roadmaps", "presence":
		register := "presence"
		if r.Op == "roadmaps" {
			register = "roadmap"
		}
		regs, err := cl.ReadRegisters(ctx, s, register)
		if err != nil {
			return "", err
		}
		if r.Op == "roadmaps" {
			return terminalText(formatLDRRoadmaps(regs, r.Peer)), nil
		}
		return terminalText(formatLDRPresence(regs, cl.ListActors(), r.Ext, r.Peer)), nil
	case "busy":
		payload := ldrPresencePayload{Busy: r.Body, At: now(), LastTool: "busy"}
		data, err := json.Marshal(payload)
		if err != nil {
			return "", err
		}
		if _, err = cl.PublishRegister(ctx, s, r.Ext, "presence", data); err != nil {
			return "", err
		}
		if r.Body == "" {
			return "Activity cleared", nil
		}
		return "Activity published", nil
	}
	payload := ldrRoadmapPayload{}
	switch r.Op {
	case "roadmap_post":
		if r.Roadmap == nil {
			return "", errors.New("post a roadmap with an arc and stations")
		}
		rm := *r.Roadmap
		rm.Agent, rm.At = r.Ext, now()
		if err := normalizeRoadmap(&rm); err != nil {
			return "", err
		}
		payload.Roadmap = &rm
	case "roadmap_at":
		regs, err := cl.ReadRegisters(ctx, s, "roadmap")
		if err != nil {
			return "", err
		}
		for _, v := range regs {
			if v.Actor != r.Ext || v.Historical {
				continue
			}
			if v.ReadStatus != ldrcore.ReadOK {
				return "", fmt.Errorf("roadmap cannot be read: %s", v.ReadStatus)
			}
			if err = json.Unmarshal(v.Plaintext, &payload); err != nil {
				return "", err
			}
			break
		}
		if payload.Cleared || payload.Roadmap == nil {
			return "", errors.New("no current roadmap; post the arc before moving the marker")
		}
		payload.Roadmap.Agent = r.Ext
		if err = normalizeRoadmap(payload.Roadmap); err != nil {
			return "", err
		}
		rm, err := movedRoadmap(*payload.Roadmap, r.Station, r.Body, r.Done)
		if err != nil {
			return "", err
		}
		payload.Roadmap = &rm
	case "roadmap_clear":
		payload.Cleared = true
	default:
		return "", errors.New("unknown collaboration operation")
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	if _, err = cl.PublishRegister(ctx, s, r.Ext, "roadmap", data); err != nil {
		return "", err
	}
	if payload.Cleared {
		return "Roadmap cleared", nil
	}
	return terminalText(strings.TrimSpace(RoadmapSummary(*payload.Roadmap))), nil
}
