package main

import (
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Settings resolves the registered workspace by line and name so an operator
// can manage a checkout from the Switchboard running in a different directory.
func extensionSettings(args []string, agent string, out io.Writer) error {
	if first(args) != "settings" || !validComponent(agent) {
		return fmt.Errorf("usage: yip ext settings --line LINE --as NAME [--preview | --apply-plan DIGEST] [--instructions local|team|copy] [--exclude-local | --show-local]")
	}
	flags := flag.NewFlagSet("ext settings", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	mode := flags.String("instructions", "", "project instruction mode")
	hide := flags.Bool("exclude-local", false, "hide eligible machine-local files in Git")
	show := flags.Bool("show-local", false, "show machine-local files in Git")
	preview := flags.Bool("preview", false, "describe proposed changes")
	expected := flags.String("apply-plan", "", "apply a reviewed plan")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || *hide && *show || *preview && *expected != "" {
		return fmt.Errorf("choose one review operation and one Git visibility setting")
	}
	if *mode != "" && *mode != "team" && *mode != "local" && *mode != "copy" {
		return fmt.Errorf("choose local, team or copy instructions")
	}
	if *expected != "" && (len(*expected) != 64 || strings.Trim(*expected, "0123456789abcdef") != "") {
		return fmt.Errorf("use the complete fingerprint from --preview")
	}
	inspect := !*preview && *expected == ""
	if inspect && (*mode != "" || *show || *hide) {
		return fmt.Errorf("review changes with --preview first")
	}
	if *expected != "" {
		unlock, err := fileGuard(membersPath())
		if err != nil {
			return err
		}
		defer unlock()
	}
	var m Members
	if err := readState(membersPath(), &m); err != nil {
		return err
	}
	seats, err := loadSeatsStrict()
	if err != nil {
		return err
	}
	root := m.PathOf(agent)
	seat, isSeat := seats.Seats[agent]
	if isSeat {
		if root != "" {
			return fmt.Errorf("%s has conflicting registrations on %s", agent, activeLine)
		}
		if seat.Profile != "" {
			if !inspect {
				return fmt.Errorf("global profile %s has no checkout to edit; use Inspect for the instructions to copy", seat.Profile)
			}
			fmt.Fprintf(out, "Extension %s on %s\nGlobal Codex profile %s\n\n%s\n", agent, activeLine, seat.Profile, workspaceInstructions)
			return nil
		}
		root = seat.Workdir
	}
	if !filepath.IsAbs(root) {
		return fmt.Errorf("no registered checkout for %q on line %s", agent, activeLine)
	}
	st, err := os.Stat(root)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("registered checkout is not a directory: %s", root)
	}
	w, err := workspaceLocation(root)
	if err != nil {
		return err
	}
	if *expected != "" {
		unlock, err := fileGuard(w.path)
		if err != nil {
			return err
		}
		defer unlock()
	}
	if err := w.load(); err != nil {
		return err
	}
	owner, managed := w.state.Owners[workspaceKey(root, Root(), agent)]
	if !managed {
		owner.Mode = "copy"
	}
	describe := func(mode string, hide bool) string {
		visibility := "show in Git"
		if hide {
			visibility = "exclude eligible untracked files"
		}
		if w.common == "" {
			visibility = "no Git repository (preference: " + visibility + ")"
		}
		return fmt.Sprintf("Extension %s on %s\nCheckout: %s\nProject instructions: %s\nMachine-local files: %s", agent, activeLine, root, mode, visibility)
	}
	if inspect {
		fmt.Fprintln(out, describe(owner.Mode, owner.Hide))
		if !managed {
			fmt.Fprintln(out, "No workspace settings have been saved for this extension.")
		}
		for _, path := range slices.Sorted(maps.Keys(owner.Docs)) {
			fmt.Fprintln(out, path)
		}
		if w.exclude != "" && owner.Hide {
			fmt.Fprintln(out, "Git exclude file: "+w.exclude)
			f, err := readWorkspaceFile(w.exclude)
			if err != nil {
				return err
			}
			start, end, err := locateWorkspaceBlock(w.exclude, f.text, true)
			if err != nil {
				return err
			}
			var applied []string
			if start >= 0 {
				applied = strings.Split(strings.ReplaceAll(f.text[start:end], "\r\n", "\n"), "\n")
			}
			for _, name := range owner.Hidden {
				if slices.Contains(applied, "/"+name) {
					fmt.Fprintln(out, "  /"+name)
				} else {
					fmt.Fprintln(out, "  Shared rule omitted: /"+name)
				}
			}
		}
		if len(w.state.Pending) > 0 {
			fmt.Fprintln(out, "An interrupted workspace edit is pending. Review the current settings to resume.")
		}
		if len(owner.Docs) == 0 {
			fmt.Fprintln(out, "\n"+workspaceInstructions)
		}
		return nil
	}
	if err := w.prepareReview(); err != nil {
		return err
	}
	runtime, err := registeredWorkspaceRuntime(root, agent, seat)
	if err != nil {
		return err
	}
	if *mode == "" {
		*mode = owner.Mode
	}
	wantHide := owner.Hide
	if *hide || *show {
		wantHide = *hide
	}
	local := false
	if strings.HasPrefix(runtime, "claude") {
		_, hooks := hookInstalled(root)
		local = slices.ContainsFunc(hooks, func(h string) bool { return strings.HasPrefix(h, "settings.local.json ") })
	}
	c, err := w.plan(agent, runtime, InstallOptions{Instructions: *mode, ExcludeLocal: wantHide, settingsOnly: true}, local, false)
	if err != nil {
		return err
	}
	res := installResult{Plan: describe(*mode, wantHide) + "\nProvider: " + runtime}
	if err := w.review(c, &res); err != nil {
		return err
	}
	if *preview {
		fmt.Fprintf(out, "Plan %s\n%s\n", res.PlanID, res.Plan)
		return nil
	}
	if res.PlanID != *expected {
		return fmt.Errorf("the workspace plan changed; review the current settings before applying")
	}
	if err := w.finish(); err != nil {
		return err
	}
	if err := w.commit(c, agent); err != nil {
		return err
	}
	fmt.Fprintln(out, "Saved workspace settings.\n"+describe(*mode, wantHide))
	if len(c.owners[workspaceKey(root, Root(), agent)].Docs) == 0 {
		fmt.Fprintln(out, "\n"+workspaceInstructions)
	}
	return nil
}

func registeredWorkspaceRuntime(root, agent string, seat Seat) (string, error) {
	if seat.Runtime == "codex" || seat.Runtime == "agy" {
		return seat.Runtime, nil
	}
	for _, entry := range []struct{ runtime, path string }{{"claude", filepath.Join(root, ".mcp.json")}, {"agy", filepath.Join(agyPluginDir(root), "mcp_config.json")}} {
		id, line, exists, err := reviewMCPRegistration(entry.path)
		if err == nil && exists && line == activeLine && id == agent {
			return entry.runtime, nil
		}
	}
	if data, err := os.ReadFile(filepath.Join(root, ".codex", "config.toml")); err == nil {
		block, _, err := codexManagedBlock(string(data))
		if err == nil && codexBlockLine(block) == activeLine && codexBlockAgent(block) == agent {
			return "codex", nil
		}
	}
	return "", fmt.Errorf("cannot identify the registered provider for %s on %s; inspect its installation with Doctor", agent, activeLine)
}
