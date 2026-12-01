package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Polls take short RPCs and reauthenticate the binding each time. A waiting
// Extension occupies neither a PBX request slot nor the Line's command lock.
func pbxExtensionRPC(ctx context.Context, token string, r pbxRequest) (pbxReply, error) {
	if r.Op == "wait" {
		return pbxWaitForCall(ctx, token, r)
	}
	if r.waitSeconds < 0 || r.waitSeconds > 60 {
		return pbxReply{}, errors.New("Bay wait must be 0 through 60 seconds")
	}
	until := time.Now().Add(time.Duration(r.waitSeconds) * time.Second)
	for {
		rep, err := pbxRPC(ctx, "/v2/extension", token, &r)
		if err != nil && r.Ticket != "" {
			rep.BayTicket = r.Ticket
		}
		if err != nil || r.Op != "hold" || !rep.BayQueued || !time.Now().Before(until) {
			return rep, err
		}
		r.Ticket = rep.BayTicket
		if err = sleepContext(ctx, min(time.Second, time.Until(until))); err != nil {
			return pbxReply{}, err
		}
	}
}
func pbxBayTools() []toolDef {
	name := str("Name of a Bay on this workstation")
	ticket := str("The ticket for this exact lease or request")
	ttl := num("Lease duration in seconds (1–28800, default 7200)")
	pids := map[string]any{"type": "array", "items": map[string]string{"type": "integer"}, "description": "Local runner PIDs to protect against reclamation while alive"}
	return []toolDef{
		{Name: "resources", Description: "Inspect this workstation's Bays, holders and queue positions. Your own ticket is visible. An offer requires a successful hold before starting work.", InputSchema: obj(map[string]any{"resource": name})},
		{Name: "hold", Description: "Request a host-local Bay in FIFO order. Only HELD grants the lease. A QUEUED result carries a ticket to retry. Repeat hold to inspect an existing lease; renew extends it.", InputSchema: obj(map[string]any{"resource": name, "reason": str("What you will use the Bay for"), "ticket": ticket, "ttl_s": ttl, "timeout_s": num("Seconds to wait, 0–60; default 0"), "pids": pids}, "resource", "reason")},
		{Name: "renew", Description: "Extend your current Bay lease and optionally register additional local runner PIDs.", InputSchema: obj(map[string]any{"resource": name, "ticket": ticket, "ttl_s": ttl, "pids": pids}, "resource", "ticket")},
		{Name: "release", Description: "Release your exact current Bay lease when work finishes.", InputSchema: obj(map[string]any{"resource": name, "ticket": ticket}, "resource", "ticket")},
		{Name: "cancel_request", Description: "Withdraw your exact queued Bay request.", InputSchema: obj(map[string]any{"resource": name, "ticket": ticket}, "resource", "ticket")},
		{Name: "queue_history", Description: "Read the latest 32 host-local events for one Bay.", InputSchema: obj(map[string]any{"resource": name}, "resource")},
	}
}
func bayInteger(value any) (int, error) {
	v, ok := value.(float64)
	if !ok || v < 0 || v != float64(int(v)) || int(v) < 0 {
		return 0, errors.New("expected a nonnegative integer")
	}
	return int(v), nil
}
func pbxBayToolArgs(r *pbxRequest, a map[string]any) error {
	r.Bay, r.Ticket, r.Body = argStr(a, "resource"), argStr(a, "ticket"), argStr(a, "reason")
	for key, dst := range map[string]*int{"ttl_s": &r.TTL, "timeout_s": &r.waitSeconds} {
		if val, ok := a[key]; ok {
			n, err := bayInteger(val)
			if err != nil || key == "ttl_s" && n == 0 {
				return fmt.Errorf("invalid %s", key)
			}
			*dst = n
		}
	}
	if val, ok := a["pids"]; ok {
		pids, ok := val.([]any)
		if !ok {
			return errors.New("pids must be an array of local process IDs")
		}
		for _, raw := range pids {
			pid, err := bayInteger(raw)
			if err != nil {
				return err
			}
			r.Pids = append(r.Pids, pid)
		}
		return validatePids(r.Pids)
	}
	return nil
}
func parsePBXBay(r *pbxRequest, args []string) error {
	if r.Op == "hold" || r.Op == "renew" {
		for _, key := range []string{"--ttl", "--pids", "--wait", "--ticket"} {
			if r.Op == "renew" && (key == "--wait" || key == "--ticket") {
				continue
			}
			var value string
			args, value = takeFlag(args, key, "")
			if value == "" {
				continue
			}
			switch key {
			case "--ticket":
				r.Ticket = value
			case "--pids":
				for _, item := range strings.Split(value, ",") {
					n, err := strconv.Atoi(item)
					if err != nil {
						return errors.New("--pids takes comma-separated local process IDs")
					}
					r.Pids = append(r.Pids, n)
				}
				if err := validatePids(r.Pids); err != nil {
					return err
				}
			case "--ttl", "--wait":
				n, err := strconv.Atoi(value)
				if err != nil || n < 0 || key == "--ttl" && n == 0 {
					return fmt.Errorf("invalid %s", key)
				}
				if key == "--ttl" {
					r.TTL = n
				} else {
					r.waitSeconds = n
				}
			}
		}
	}
	r.Bay = first(args)
	switch r.Op {
	case "resources", "bay_list":
		if len(args) <= 1 {
			return nil
		}
	case "queue_history", "bay_history":
		if len(args) == 1 {
			return nil
		}
	case "hold", "bay_add":
		if len(args) == 2 {
			r.Body = args[1]
			return nil
		}
	case "release", "renew", "cancel_request":
		if len(args) == 2 {
			r.Ticket = args[1]
			return nil
		}
	case "bay_recover":
		if len(args) == 3 {
			r.Ticket, r.Body = args[1], args[2]
			return nil
		}
	}
	return errors.New(pbxHelp)
}
