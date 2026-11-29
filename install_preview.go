package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// describeInstall runs after InstallWith has resolved checkout membership and
// live bindings. Review calls it without writing even a lock file. Apply calls
// it again inside the normal line membership guard.
func describeInstall(res *installResult, opts InstallOptions, root, runtime, owner string, local, seat, movedOwner bool) error {
	profile := opts.Profile
	var b strings.Builder
	inputs := sha256.New()
	fmt.Fprintf(inputs, "%q %q %q %q %t %t\n", res.Bin, runtime, res.Agent, res.Line, local, seat)
	fmt.Fprintf(&b, "Extension %s on %s\n", res.Agent, res.Line)
	if profile == "" {
		fmt.Fprintf(&b, "Checkout: %s\n", root)
	} else {
		fmt.Fprintf(&b, "Global Codex profile: %s\n", profile)
	}
	switch {
	case res.Reinstall:
		b.WriteString("Update the existing registration.\n")
	case movedOwner:
		fmt.Fprintf(&b, "%s keeps its name and shares this checkout as a seat.\n", owner)
	case seat && owner != "" && profile == "":
		fmt.Fprintf(&b, "Share this checkout with %s under a separate name.\n", owner)
	case seat:
		b.WriteString("Register a named seat.\n")
	default:
		b.WriteString("Register this checkout on the line.\n")
	}
	attachment, attached, err := loadLDRAttachment()
	if err != nil {
		return err
	}
	if attached {
		fmt.Fprintf(&b, "This line uses a relay. Verify actor %s under Relays before calling.\n", attachment.actorFor(res.Agent))
	}
	if _, err := os.Stat(endpointPath(res.Agent)); err == nil {
		ep, err := readEndpoint(res.Agent)
		if err != nil {
			return err
		}
		if ep.Runtime != runtime && !(runtime == "claude" && ep.Runtime == "tmux") {
			return fmt.Errorf("%s already has %s delivery on this line; choose another extension name", res.Agent, ep.Runtime)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if res.Reinstall && owner == res.Agent && (runtime == "agy" || runtime == "codex") {
		id, _, _, err := reviewMCPRegistration(filepath.Join(root, ".mcp.json"))
		if err != nil {
			return err
		}
		if id == res.Agent {
			return fmt.Errorf("Claude already answers to %s in this checkout; choose a different extension name", id)
		}
	}
	var files []string
	launch := runtime
	switch runtime {
	case "codex":
		config := filepath.Join(root, ".codex", "config.toml")
		if profile == "" {
			hookPath := filepath.Join(root, ".codex", "hooks.json")
			if _, err := reviewHooks(hookPath, codexHookEvents); err != nil {
				return err
			}
			files = []string{config, hookPath}
		} else {
			config = codexProfilePath(profile)
			files = []string{config}
			launch += " -p " + profile
		}
		fmt.Fprintf(&b, "Installer lock: %s\n", filepath.Join(filepath.Dir(config), "yip-install.lock"))
		old, err := os.ReadFile(config)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if _, err := codexConfig(string(old), res.Bin, res.Line, res.Agent, false, profile != ""); err != nil {
			return err
		}
		block, _, _ := codexManagedBlock(string(old))
		if other := codexBlockLine(block); other != "" && other != res.Line {
			return fmt.Errorf("%s already serves line %s; choose a separate profile or checkout", config, other)
		}
	case "agy":
		fmt.Fprintf(&b, "Installer lock: %s\n", filepath.Join(root, ".agents", "yip-install.lock"))
		dir := agyPluginDir(root)
		for _, name := range []string{"mcp_config.json", "plugin.json", "hooks.json", "rules/AGENTS.md"} {
			files = append(files, filepath.Join(dir, name))
		}
		if err := reviewMCPIdentity(files[0], res); err != nil {
			return err
		}
	default:
		launch = "claude"
		if runtime == "claude-channels" {
			launch += " --dangerously-load-development-channels server:yip"
		}
		if runtime == "claude-rewake" {
			fmt.Fprintf(&b, "Automatic background wakeup: %s\n", opts.WakeWindow)
		}
		selected, other := "settings.json", "settings.local.json"
		if local {
			selected, other = other, selected
		}
		files = []string{filepath.Join(root, ".mcp.json"), filepath.Join(root, ".claude", selected)}
		if err := reviewMCPIdentity(files[0], res); err != nil {
			return err
		}
		otherPath := filepath.Join(root, ".claude", other)
		events := []string{"PostToolUse", "Stop", "SessionStart"}
		if _, err := reviewHooks(files[1], events); err != nil {
			return err
		}
		otherHooks, err := reviewHooks(otherPath, events)
		if err != nil {
			return err
		}
		if removeClaudeGroups(otherHooks) {
			fmt.Fprintf(&b, "Remove previous Yip hooks from %s.\n", otherPath)
			files = append(files, otherPath)
		}
	}
	fmt.Fprintf(&b, "Line registration and delivery state: %s\n", res.LineDir)
	for _, path := range files {
		verb := "Create"
		_, err := os.Lstat(path)
		switch {
		case err == nil:
			verb = "Update"
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			fmt.Fprintf(inputs, "%q %x\n", path, sha256.Sum256(data))
		case !os.IsNotExist(err):
			return err
		}
		var tracked string
		if rel, err := filepath.Rel(root, path); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) &&
			exec.Command("git", "-C", root, "--literal-pathspecs", "ls-files", "--error-unmatch", "--", rel).Run() == nil {
			tracked = " (tracked by Git)"
		}
		fmt.Fprintf(&b, "%s %s%s\n", verb, path, tracked)
		if runtime == "codex" && verb == "Update" {
			fmt.Fprintf(&b, "Keep first backup: %s.yip-backup\n", path)
		}
	}
	if len(res.Notes) != 0 {
		fmt.Fprintln(&b, strings.Join(res.Notes, "\n"))
	}
	fmt.Fprintf(&b, "Launch: %s", launch)
	res.Plan = b.String()
	fmt.Fprint(inputs, res.Plan)
	res.PlanID = fmt.Sprintf("%x", inputs.Sum(nil))
	return nil
}

func reviewHooks(path string, events []string) (map[string]any, error) {
	m, err := readJSON(path)
	if err != nil {
		return nil, err
	}
	hooks, ok := m["hooks"].(map[string]any)
	if !ok && m["hooks"] != nil {
		return nil, fmt.Errorf("%s: hooks must be an object", path)
	}
	for _, ev := range events {
		if _, ok := hooks[ev].([]any); !ok && hooks[ev] != nil {
			return nil, fmt.Errorf("%s: %s hooks must be a list", path, ev)
		}
	}
	return hooks, nil
}

func reviewMCPRegistration(path string) (identity, line string, exists bool, err error) {
	config, err := readJSON(path)
	if err != nil {
		return "", "", false, err
	}
	servers, ok := config["mcpServers"].(map[string]any)
	if !ok && config["mcpServers"] != nil {
		return "", "", false, fmt.Errorf("%s: mcpServers must be an object", path)
	}
	entry, exists := servers["yip"]
	if !exists {
		return "", "", false, nil
	}
	server, _ := entry.(map[string]any)
	args, _ := server["args"].([]any)
	for i := 0; i+1 < len(args); i++ {
		switch args[i] {
		case "--as":
			identity, _ = args[i+1].(string)
		case "--line":
			line, _ = args[i+1].(string)
		}
	}
	return identity, line, true, nil
}

func reviewMCPIdentity(path string, res *installResult) error {
	identity, line, exists, err := reviewMCPRegistration(path)
	if err != nil || !exists {
		return err
	}
	if identity != res.Agent || line != res.Line {
		return fmt.Errorf("%s already has another Yip registration; choose a separate checkout", path)
	}
	return nil
}
