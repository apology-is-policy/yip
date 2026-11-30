package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPBXExtensionNames(t *testing.T) {
	for _, tc := range []struct{ line, name, message string }{
		{"PBX · test-line", "desk-2", ""},
		{"PBX · test-line", "Alice", "Enter \"alice\""},
		{"PBX · test-line", "", "Name others will call"},
		{"PBX · test-line", "_desk", "Start with a lowercase letter or digit"},
		{"PBX · test-line", "desk 2", "Extension name"},
		{"PBX · test-line", strings.Repeat("a", 129), "1–128"},
		{"PBX · Broken", "desk-2", "Line menu"},
		{"project", "Alice", ""},
	} {
		err := validateExtensionIdentity(tc.line, tc.name)
		if tc.message == "" && err != nil || tc.message != "" && (err == nil || !strings.Contains(err.Error(), tc.message)) {
			t.Errorf("Line %q, Extension %q: %v", tc.line, tc.name, err)
		}
	}
}

func TestNewWorktreeReviewIsSeparateFromProviderInstallation(t *testing.T) {
	repo := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git: %s %v", out, err)
		}
	}
	git("init", "-q")
	git("-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-qm", "baseline")
	dir := filepath.Join(t.TempDir(), "sable")
	v := []string{"team", "claude", "sable", "New worktree", dir, "", "", "", "", "", ""}
	args, _, err := agentArguments(v)
	if err != nil {
		t.Fatal(err)
	}
	// A successful worktree creation must never invoke the provider installer.
	cannotExecute := filepath.Join(repo, "absent-yip")
	review := func() string {
		t.Helper()
		msg, id, err := runExtension(context.Background(), cannotExecute, repo, args, v, extReview, "")
		if err != nil || id == "" || !strings.Contains(msg, dir) {
			t.Fatalf("review: %q %s %v", msg, id, err)
		}
		return id
	}
	id := review()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("review created a worktree")
	}
	git("-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-qm", "new HEAD")
	if _, _, err := runExtension(context.Background(), cannotExecute, repo, args, v, extApply, id); err == nil {
		t.Fatal("accepted outdated branch point")
	}
	if _, _, err := runExtension(context.Background(), cannotExecute, repo, args, v, extApply, review()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".mcp.json")); !os.IsNotExist(err) {
		t.Fatal("unexpected provider install")
	}
	if _, _, err := runExtension(context.Background(), cannotExecute, repo, args, v, extApply, id); err == nil {
		t.Fatal("overwrote worktree on retry")
	}
	v[3] = "Another folder"
	if target, err := extensionDir(repo, v); err != nil || target != dir {
		t.Fatalf("resume: %s %v", target, err)
	}
	v[3] = "This folder"
	if target, err := extensionDir(repo, v); err != nil || target != repo {
		t.Fatalf("hidden path redirected install: %s %v", target, err)
	}
}
