package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"
)

func trunkCLI(args []string, out io.Writer) error {
	cmd := first(args)
	if len(args) > 0 {
		args = args[1:]
	}
	if cmd == "review" || cmd == "apply" {
		var dir, expect string
		args, dir = takeFlag(args, "--dir", "")
		args, expect = takeFlag(args, "--expect", "")
		if (cmd == "apply" && !digestHex(expect)) || (cmd == "review" && expect != "") {
			return errors.New("review first, then apply with --expect PLAN")
		}
		m := map[string]string{}
		for len(args) > 0 {
			if len(args) < 2 || args[0] != "--map" {
				return errors.New("expected --map extension=actor")
			}
			k, v, ok := strings.Cut(args[1], "=")
			if !ok || v == "" || m[k] != "" {
				return fmt.Errorf("invalid or duplicate mapping %q", args[1])
			}
			m[k] = v
			args = args[2:]
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		return runTrunk(ctx, dir, m, expect, out, nil)
	}
	if cmd == "resume" {
		rest, expect := takeFlag(args, "--expect", "")
		if len(rest) != 0 || !digestHex(expect) {
			return errors.New("resume requires --expect and the pending plan ID from trunk status")
		}
		j, err := readTrunkJournal()
		if err != nil {
			return err
		}
		if j.State != "pending" || j.Review != expect {
			return errors.New("no matching pending plan")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		return runTrunk(ctx, j.Plan.Dir, j.Plan.Actors, expect, out, nil)
	}
	if cmd == "archive" {
		var call, gen string
		args, call = takeFlag(args, "--call", "")
		args, gen = takeFlag(args, "--generation", "")
		if len(args) != 0 || (call != "" && !validComponent(call)) {
			return errors.New("use trunk archive [--generation N] [--call ID]")
		}
		path, err := findTrunkArchive(gen)
		if err != nil {
			return err
		}
		return readTrunkArchive(path, call, out)
	}
	if cmd != "status" && cmd != "cancel" {
		return errors.New("usage: yip trunk review|apply|status|resume|cancel|archive --line NAME")
	}
	expect := ""
	if cmd == "cancel" {
		args, expect = takeFlag(args, "--expect", "")
	}
	if len(args) != 0 {
		return errors.New("unexpected Trunk arguments")
	}
	if _, err := os.Stat(Root()); err != nil {
		return err
	}
	unlock, err := fileGuard(membersPath())
	if err != nil {
		return err
	}
	defer unlock()
	j, err := readTrunkJournal()
	if err != nil {
		return err
	}
	att, active, err := loadLDRAttachment()
	if err != nil {
		return err
	}
	if cmd == "cancel" {
		if active || j.State != "pending" || expect != j.Review {
			return errors.New("cancel requires the pending plan ID from trunk status")
		}
		j.State = "cancelled"
		if err := writeState(trunkJournalPath(), j); err != nil {
			return err
		}
		fmt.Fprintln(out, "Cancelled preparation. Local routing continues. Declared relay actors stay registered.")
		return nil
	}
	if active {
		fmt.Fprintf(out, "Relay routing · %s\nClient %s\n", activeLine, att.ClientDir)
		if att.Version == 2 {
			fmt.Fprintf(out, "Line %s · routing generation %d\nLocal archive %s\n", att.LineID, att.RoutingGeneration, trunkArchivePath(att.RoutingGeneration, att.ArchiveDigest))
		}
		for _, n := range slices.Sorted(maps.Keys(att.Actors)) {
			fmt.Fprintf(out, "  %s → %s\n", n, att.Actors[n])
		}
	} else {
		fmt.Fprintf(out, "Local routing · %s\n", activeLine)
		if j.State == "pending" {
			fmt.Fprintf(out, "Pending plan %s\nClient %s\n", j.Review, j.Plan.Dir)
			if j.Declaring != "" {
				fmt.Fprintf(out, "Awaiting reconciliation: %s\n", j.Declaring)
			}
			for _, a := range slices.Sorted(maps.Keys(j.Plan.Actors)) {
				fmt.Fprintf(out, "  %s → %s\n", a, j.Plan.Actors[a])
			}
		}
		if j.State != "" {
			fmt.Fprintf(out, "Last preparation: %s · %s\nTarget %s\nRecorded declarations: %s\n", j.State, j.Review, j.Plan.Origin, strings.Join(j.Verified, ", "))
		}
	}
	return nil
}
