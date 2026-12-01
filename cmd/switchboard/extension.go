package main

// #include "bridge.h"
import "C"

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	extReview = int(C.EXT_REVIEW)
	extApply  = int(C.EXT_APPLY)
	extDoctor = int(C.EXT_DOCTOR)
)

const pbxLabel = "PBX · "

var extensionName = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")

var projectLineName = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// nameWarning is shared by the editing field and the final Extension check.
func nameWarning(name string, kind int) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "Enter a name."
	}
	if kind == int(C.NAME_PROJECT_LINE) {
		if len(name) > 48 || !projectLineName.MatchString(name) {
			return "Use up to 48 lowercase letters or digits with single internal hyphens."
		}
		return ""
	}
	if len(name) > 128 {
		return "Use at most 128 characters."
	}
	if !extensionName.MatchString(name) {
		if !extensionName.MatchString(name[:1]) {
			return "Start with a letter or digit."
		}
		return "Use only letters, digits, - or _."
	}
	if kind == int(C.NAME_PBX) && name != strings.ToLower(name) {
		if len(name) <= 20 {
			return fmt.Sprintf("Use lowercase. Try %q.", strings.ToLower(name))
		}
		return "Use lowercase letters."
	}
	return ""
}

//export board_name_warning
func board_name_warning(name *C.char, kind C.int) *C.char {
	if message := nameWarning(C.GoString(name), int(kind)); message != "" {
		return C.CString(message)
	}
	return nil
}

func validateExtensionIdentity(line, agent string) error {
	kind := int(C.NAME_PROJECT_EXTENSION)
	if name, ok := strings.CutPrefix(line, pbxLabel); ok {
		kind = int(C.NAME_PBX)
		if name != strings.TrimSpace(name) || nameWarning(name, kind) != "" {
			return fmt.Errorf("choose a valid workstation PBX Line from the Line menu")
		}
	} else if !extensionName.MatchString(line) {
		return fmt.Errorf("choose a project Line")
	}
	if message := nameWarning(agent, kind); message != "" {
		return fmt.Errorf("Name others will call: %s", message)
	}
	return nil
}

func agentArguments(v []string) ([]string, string, error) {
	line, agent := strings.TrimSpace(v[C.EXT_LINE]), strings.TrimSpace(v[C.EXT_NAME])
	if err := validateExtensionIdentity(line, agent); err != nil {
		return nil, "", err
	}
	if name, ok := strings.CutPrefix(line, pbxLabel); ok {
		provider := v[C.EXT_ASSISTANT]
		switch provider {
		case "claude":
			if v[C.EXT_WAKEUP] == "Automatic background wakeup" {
				provider = "claude-rewake"
			} else if v[C.EXT_WAKEUP] == "Live Channels" {
				provider = "claude-channels"
			}
		case "codex", "agy":
		default:
			return nil, "", fmt.Errorf("choose a PBX Ringer")
		}
		switch v[C.EXT_WORKSPACE] {
		case "This folder", "Another folder", "New worktree":
		default:
			return nil, "", fmt.Errorf("choose an existing workspace or new worktree")
		}
		if v[C.EXT_WORKSPACE] != "This folder" && strings.TrimSpace(v[C.EXT_FOLDER]) == "" {
			return nil, "", fmt.Errorf("enter the workspace path")
		}
		args := []string{"pbx", "ext", "setup", name, agent, "--provider", provider}
		if v[C.EXT_INSTRUCTIONS] == "Use launcher only" {
			args = append(args, "--launch-only")
		}
		return args, "", nil
	}
	runtime := v[C.EXT_ASSISTANT]
	switch runtime {
	case "codex", "agy":
	case "claude":
		switch v[C.EXT_WAKEUP] {
		case "", "Automatic background wakeup":
			runtime = "claude-rewake"
		case "Live Channels":
			runtime = "claude-channels"
		case "During active turns":
		default:
			return nil, "", fmt.Errorf("choose a Claude wakeup mode")
		}
	default:
		return nil, "", fmt.Errorf("choose a coding assistant")
	}
	args := []string{"install", "--line", line, "--as", agent, "--runtime", runtime}
	switch v[C.EXT_WORKSPACE] {
	case "This folder":
	case "Another folder", "New worktree":
		if strings.TrimSpace(v[C.EXT_FOLDER]) == "" {
			return nil, "", fmt.Errorf("enter the workspace path")
		}
	case "Codex profile":
		if v[C.EXT_ASSISTANT] != "codex" || !extensionName.MatchString(strings.TrimSpace(v[C.EXT_PROFILE])) {
			return nil, "", fmt.Errorf("choose Codex and enter a valid profile name")
		}
		args = append(args, "--profile", strings.TrimSpace(v[C.EXT_PROFILE]))
	default:
		return nil, "", fmt.Errorf("choose where the extension will work")
	}
	if v[C.EXT_ASSISTANT] != "claude" && v[C.EXT_WORKSPACE] != "Codex profile" && v[C.EXT_SEAT] != "" {
		args = append(args, "--seat")
	}
	if v[C.EXT_ASSISTANT] == "claude" && v[C.EXT_SHARED_SETTINGS] == "" {
		args = append(args, "--local")
	}
	if v[C.EXT_WORKSPACE] != "Codex profile" {
		var mode string
		switch v[C.EXT_INSTRUCTIONS] {
		case "", "Local to this checkout":
			mode = "local"
		case "Shared with the team":
			mode = "team"
		case "Copy instructions myself":
			mode = "copy"
		default:
			return nil, "", fmt.Errorf("choose how to set up project instructions")
		}
		args = append(args, "--instructions", mode)
		if v[C.EXT_SHOW_LOCAL] == "" {
			args = append(args, "--exclude-local")
		}
	}
	return args, "", nil
}

// Only the path for the chosen workspace is active. Hidden values from a
// previous choice must never redirect installation or Doctor.
func extensionDir(dir string, v []string) (string, error) {
	if v[C.EXT_WORKSPACE] == "Another folder" || v[C.EXT_WORKSPACE] == "New worktree" {
		path, err := expandHomePath(strings.TrimSpace(v[C.EXT_FOLDER]))
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(path) {
			dir = path
		} else {
			dir = filepath.Join(dir, path)
		}
	}
	return filepath.Abs(dir)
}

type extensionReview struct {
	commit string
	text   string
}

var safeDisplayArg = regexp.MustCompile("^[A-Za-z0-9/_.:@%+=,-]+$")

func commandDisplay(args []string) string {
	out := make([]string, 0, len(args))
	for _, arg := range args {
		if !safeDisplayArg.MatchString(arg) {
			arg = "'" + strings.ReplaceAll(arg, "'", "'\"'\"'") + "'"
		}
		out = append(out, arg)
	}
	return strings.Join(out, " ")
}

func reviewWorktree(ctx context.Context, dir, path string) (extensionReview, error) {
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return extensionReview{}, fmt.Errorf("choose an unused worktree path")
	}
	branch := filepath.Base(path)
	if checked, err := runAction(ctx, "git", dir, []string{"check-ref-format", "--branch", branch}, ""); err != nil || checked != branch {
		return extensionReview{}, fmt.Errorf("the last part of the path must be a valid new branch name")
	}
	oid, err := runAction(ctx, "git", dir, []string{"rev-parse", "--verify", "HEAD^{commit}"}, "")
	if err != nil {
		return extensionReview{}, fmt.Errorf("start Switchboard in a Git repository with at least one commit")
	}
	if _, err := runAction(ctx, "git", dir, []string{"show-ref", "--verify", "--quiet", "refs/heads/" + branch}, ""); err == nil {
		return extensionReview{}, fmt.Errorf("branch %s already exists; choose a new folder name or an existing checkout", branch)
	}
	args := []string{"git", "worktree", "add", "-b", branch, "--", path, oid}
	return extensionReview{oid, "Create worktree: " + path + "\nNew branch: " + branch + "\nStarting commit: " + oid + "\n" + commandDisplay(args) + "\nThe assistant will run in this worktree. After creation, Switchboard will show the Extension settings for your approval."}, nil
}

func runExtension(ctx context.Context, yip, dir string, args, values []string, task int, reviewed string) (string, string, error) {
	target, err := extensionDir(dir, values)
	if err != nil {
		return "", "", err
	}
	if values[C.EXT_WORKSPACE] == "New worktree" {
		plan, err := reviewWorktree(ctx, dir, target)
		if err != nil {
			return "", "", err
		}
		planID := fmt.Sprintf("%x", sha256.Sum256([]byte(plan.text)))
		if task == extReview {
			return plan.text, planID, nil
		}
		if task != extApply || reviewed != planID {
			return "", "", fmt.Errorf("the worktree plan changed; review again")
		}
		msg, err := runAction(ctx, "git", dir, []string{"worktree", "add", "-b", filepath.Base(target), "--", target, plan.commit}, "")
		return msg, "", err
	}
	if st, err := os.Stat(target); err != nil || !st.IsDir() {
		return "", "", fmt.Errorf("choose an existing folder: %s", target)
	}
	if args[0] == "pbx" {
		args = append(args, "--workspace", target)
		switch task {
		case extReview:
			msg, err := runAction(ctx, yip, dir, append(args, "--preview"), "")
			if err != nil {
				return msg, "", err
			}
			return parseReviewedPlan(msg, "")
		case extApply:
			if reviewed == "" {
				return "", "", fmt.Errorf("review the Extension first")
			}
			msg, err := runAction(ctx, yip, dir, append(args, "--expect", reviewed), "")
			return msg, "", err
		default:
			return "", "", fmt.Errorf("unknown PBX Extension action")
		}
	}
	switch task {
	case extReview:
		msg, err := runAction(ctx, yip, target, append([]string{"install-preview"}, args[1:]...), "")
		if err != nil {
			return msg, "", err
		}
		return parseReviewedPlan(msg, commandDisplay(append([]string{yip}, args...)))
	case extApply:
		if reviewed == "" {
			return "", "", fmt.Errorf("review this installation first")
		}
		msg, err := runAction(ctx, yip, target, append([]string{"install-reviewed", reviewed}, args[1:]...), "")
		return msg, "", err
	case extDoctor:
		doctor := []string{"doctor"}
		for i := 1; i < len(args); i++ {
			if args[i] == "--line" || args[i] == "--as" || args[i] == "--profile" || args[i] == "--runtime" {
				doctor = append(doctor, args[i], args[i+1])
				i++
			}
		}
		msg, err := runAction(ctx, yip, target, doctor, "")
		return msg, "", err
	default:
		return "", "", fmt.Errorf("unknown extension action")
	}
}

func parseReviewedPlan(msg, command string) (string, string, error) {
	header, body, ok := strings.Cut(msg, "\n")
	id, prefix := strings.CutPrefix(header, "Plan ")
	parts := strings.Split(id, ".")
	valid := len(parts) == 1 || len(parts) == 2
	for _, part := range parts {
		decoded, err := hex.DecodeString(part)
		valid = valid && err == nil && len(decoded) == 32
	}
	if !ok || !prefix || !valid {
		return "", "", fmt.Errorf("this Yip binary did not return a reviewable plan")
	}
	if command != "" {
		body += "\n\nCommand: " + command
	}
	return body, id, nil
}

func settingsArguments(v []string) ([]string, string, error) {
	if !extensionName.MatchString(v[0]) || !extensionName.MatchString(v[1]) {
		return nil, "", fmt.Errorf("select a registered extension on the active line")
	}
	args := []string{"ext", "settings", "--line", v[0], "--as", v[1]}
	switch v[2] {
	case "Keep current":
	case "Local to this checkout":
		args = append(args, "--instructions", "local")
	case "Shared with the team":
		args = append(args, "--instructions", "team")
	case "Copy instructions myself":
		args = append(args, "--instructions", "copy")
	default:
		return nil, "", fmt.Errorf("choose a project instructions setting")
	}
	switch v[3] {
	case "Keep current":
	case "Show in Git":
		args = append(args, "--show-local")
	case "Exclude eligible files":
		args = append(args, "--exclude-local")
	default:
		return nil, "", fmt.Errorf("choose Git visibility")
	}
	return args, "", nil
}

func runWorkspaceSettings(ctx context.Context, yip, dir string, args []string, task int, reviewed string) (string, string, error) {
	switch task {
	case int(C.EXT_INSPECT):
		// Selections in the form are drafts. Inspect reads saved settings.
		msg, err := runAction(ctx, yip, dir, args[:6], "")
		return msg, "", err
	case extReview:
		msg, err := runAction(ctx, yip, dir, append(args, "--preview"), "")
		if err != nil {
			return msg, "", err
		}
		return parseReviewedPlan(msg, "")
	case extApply:
		if reviewed == "" {
			return "", "", fmt.Errorf("review these settings first")
		}
		msg, err := runAction(ctx, yip, dir, append(args, "--apply-plan", reviewed), "")
		return msg, "", err
	default:
		return "", "", fmt.Errorf("unknown workspace settings action")
	}
}

func runTrunkAction(ctx context.Context, yip, dir string, values []string, task int, reviewed string) (string, string, error) {
	base := []string{"--line", values[0]}
	trunkArgs := func(cmd string) []string {
		if name, ok := strings.CutPrefix(values[0], pbxLabel); ok {
			return []string{"pbx", "trunk", cmd, name}
		}
		return append(base, "trunk", cmd)
	}
	switch task {
	case int(C.EXT_INSPECT):
		msg, err := runAction(ctx, yip, dir, trunkArgs("status"), "")
		if err == nil {
			for _, line := range strings.Split(msg, "\n") {
				if id, ok := strings.CutPrefix(line, "Pending plan "); ok {
					_, plan, e := parseReviewedPlan("Plan "+id+"\n", "")
					if e != nil {
						return "", "", e
					}
					return msg, plan, nil
				}
			}
		}
		return msg, "", err
	case int(C.TRUNK_RESUME), int(C.TRUNK_CANCEL):
		if reviewed == "" {
			return "", "", fmt.Errorf("inspect the pending plan first")
		}
		command := "resume"
		if task == int(C.TRUNK_CANCEL) {
			command = "cancel"
		}
		msg, err := runAction(ctx, yip, dir, append(trunkArgs(command), "--expect", reviewed), "")
		return msg, "", err
	case int(C.TRUNK_ARCHIVE):
		args := trunkArgs("archive")
		if id := strings.TrimSpace(values[3]); id != "" {
			args = append(args, "--call", id)
		}
		msg, err := runAction(ctx, yip, dir, args, "")
		return msg, "", err
	case extReview, extApply:
		path, err := expandHomePath(strings.TrimSpace(values[1]))
		if err != nil {
			return "", "", err
		}
		if path == "" {
			return "", "", fmt.Errorf("enter the enrolled workstation’s client directory")
		}
		command := "review"
		if task == extApply {
			command = "apply"
			if reviewed == "" {
				return "", "", fmt.Errorf("review this Trunk first")
			}
		}
		args := append(trunkArgs(command), "--dir", path)
		for _, mapping := range strings.Fields(values[2]) {
			args = append(args, "--map", mapping)
		}
		if task == extApply {
			args = append(args, "--expect", reviewed)
		}
		msg, err := runAction(ctx, yip, dir, args, "")
		if err == nil && task == extReview {
			if strings.HasSuffix(msg, "\nOutput truncated.") {
				return "", "", fmt.Errorf("this plan exceeds the Switchboard display limit; use yip trunk review to read the complete plan")
			}
			return parseReviewedPlan(msg, "")
		}
		return msg, "", err
	default:
		return "", "", fmt.Errorf("unknown Trunk action")
	}
}
