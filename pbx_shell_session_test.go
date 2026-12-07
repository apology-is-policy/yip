package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A PBX state folder with Extensions bound to checkouts, as Add Extension
// leaves it, without a running PBX: the lookup under test reads only files.
type shellSessionFixture struct {
	t    *testing.T
	home string
	work string
}

func newShellSessionFixture(t *testing.T) *shellSessionFixture {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &shellSessionFixture{t: t, home: filepath.Join(base, "v2"), work: filepath.Join(base, "work")}
	for _, dir := range []string{f.home, f.work} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *shellSessionFixture) checkout(name string) string {
	f.t.Helper()
	dir := filepath.Join(f.work, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		f.t.Fatal(err)
	}
	return dir
}

// bind records ext on the Line as set up in workspace and returns its session
// file. An empty workspace is a launcher-only Extension.
func (f *shellSessionFixture) bind(lineName, lineID, ext, workspace string) string {
	f.t.Helper()
	dir := filepath.Join(f.home, "lines", lineName)
	var line pbxLine
	if err := readState(pbxRegistry(dir), &line); err != nil {
		f.t.Fatal(err)
	}
	if line.Extensions == nil {
		line = pbxLine{Name: lineName, ID: lineID, Extensions: map[string]pbxBinding{}}
	}
	path := filepath.Join(dir, "sessions", ext, "1.session")
	s, err := newPBXSession(path, lineName, lineID, ext, 1)
	if err != nil {
		f.t.Fatal(err)
	}
	line.Extensions[ext] = pbxBinding{Revision: 1, TokenHash: pbxTokenHash(s.Token), Provider: "claude", Workspace: workspace}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		f.t.Fatal(err)
	}
	if err := writeState(pbxRegistry(dir), &line); err != nil {
		f.t.Fatal(err)
	}
	return path
}

const (
	shellLineA = "0123456789abcdef0123456789abcdef"
	shellLineB = "fedcba9876543210fedcba9876543210"
)

func TestPBXShellSessionFollowsTheCheckout(t *testing.T) {
	f := newShellSessionFixture(t)
	mainCheckout, side, outside := f.checkout("repo"), f.checkout("repo-side"), f.checkout("elsewhere")
	sub := filepath.Join(side, "kernel", "sched")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	mainSession := f.bind("project", shellLineA, "main", mainCheckout)
	sideSession := f.bind("project", shellLineA, "side", side)

	for _, c := range []struct {
		name, dir, env, want string
	}{
		{"no environment in a checkout", side, "", sideSession},
		{"no environment below a checkout", sub, "", sideSession},
		{"no environment in the other checkout", mainCheckout, "", mainSession},
		{"no environment outside every checkout", outside, "", ""},
		{"an environment that agrees", side, sideSession, sideSession},
		{"an environment outside every checkout", outside, mainSession, mainSession},
		{"an unreadable environment is left for the caller to report", side, filepath.Join(f.home, "missing.session"), filepath.Join(f.home, "missing.session")},
	} {
		rest, got, err := pbxShellSessionIn(f.home, c.dir, c.env, []string{"presence"})
		if err != nil || got != c.want || len(rest) != 1 || rest[0] != "presence" {
			t.Errorf("%s: got %q, %v, rest %v; want %q", c.name, got, err, rest, c.want)
		}
	}
}

// The reported case: a shell in the side checkout whose environment carries
// main's session. Acting as main is the defect, so nothing may be selected.
func TestPBXShellSessionRefusesAnotherExtensionsEnvironment(t *testing.T) {
	f := newShellSessionFixture(t)
	mainCheckout, side := f.checkout("repo"), f.checkout("repo-side")
	mainSession := f.bind("project", shellLineA, "main", mainCheckout)
	f.bind("project", shellLineA, "side", side)

	_, got, err := pbxShellSessionIn(f.home, side, mainSession, nil)
	if err == nil || got != "" {
		t.Fatalf("selected %q, %v", got, err)
	}
	for _, want := range []string{"selects main on Line project", "belongs to side on Line project", "Nothing was sent", "--session FILE"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}

	// The same Extension name on another Line is another Extension.
	other := f.bind("elsewhere", shellLineB, "side", f.checkout("unrelated"))
	if _, got, err := pbxShellSessionIn(f.home, side, other, nil); err == nil || got != "" {
		t.Fatalf("a namesake on another Line was accepted: %q, %v", got, err)
	}
}

func TestPBXShellSessionExplicitFlagDecides(t *testing.T) {
	f := newShellSessionFixture(t)
	mainCheckout, side := f.checkout("repo"), f.checkout("repo-side")
	mainSession := f.bind("project", shellLineA, "main", mainCheckout)
	f.bind("project", shellLineA, "side", side)

	t.Chdir(side)
	t.Setenv("YIP_PBX_SESSION", mainSession)
	if _, _, err := pbxShellSession(f.home, []string{"presence"}); err == nil {
		t.Fatal("the environment of another Extension was accepted in this checkout")
	}
	for _, args := range [][]string{{"presence", "--session", mainSession}, {"--session=" + mainSession, "presence"}} {
		rest, got, err := pbxShellSession(f.home, args)
		if err != nil || got != mainSession || len(rest) != 1 || rest[0] != "presence" {
			t.Errorf("%v: got %q, %v, rest %v", args, got, err, rest)
		}
	}
	t.Setenv("YIP_PBX_SESSION", "")
	if _, got, err := pbxShellSession(f.home, []string{"presence"}); err != nil || !strings.HasSuffix(got, filepath.Join("side", "1.session")) {
		t.Errorf("without an environment: %q, %v", got, err)
	}
}

func TestPBXShellSessionSharedAndNestedCheckouts(t *testing.T) {
	f := newShellSessionFixture(t)
	shared := f.checkout("shared")
	claude := f.bind("studio", shellLineA, "claude", shared)
	codex := f.bind("studio", shellLineA, "codex", shared)

	_, got, err := pbxShellSessionIn(f.home, shared, "", nil)
	if err == nil || got != "" || !strings.Contains(err.Error(), "claude on Line studio, codex on Line studio") {
		t.Fatalf("two Extensions in one checkout: %q, %v", got, err)
	}
	for _, env := range []string{claude, codex} {
		if _, got, err := pbxShellSessionIn(f.home, shared, env, nil); err != nil || got != env {
			t.Errorf("an environment naming one of the two: %q, %v", got, err)
		}
	}

	// A checkout inside another one: the innermost decides.
	inner := filepath.Join(shared, "vendor", "tool")
	if err := os.MkdirAll(inner, 0o700); err != nil {
		t.Fatal(err)
	}
	tool := f.bind("studio", shellLineA, "tool", inner)
	if _, got, err := pbxShellSessionIn(f.home, inner, "", nil); err != nil || got != tool {
		t.Errorf("innermost checkout: %q, %v", got, err)
	}
	if _, got, err := pbxShellSessionIn(f.home, inner, claude, nil); err == nil || got != "" {
		t.Errorf("the outer checkout's Extension was accepted inside the inner one: %q, %v", got, err)
	}

	// A launcher-only Extension has no checkout and decides nothing.
	solo := f.checkout("solo")
	launcher := f.bind("studio", shellLineA, "launcher", "")
	if _, got, err := pbxShellSessionIn(f.home, solo, "", nil); err != nil || got != "" {
		t.Errorf("a launcher-only Extension claimed a checkout: %q, %v", got, err)
	}
	if _, got, err := pbxShellSessionIn(f.home, solo, launcher, nil); err != nil || got != launcher {
		t.Errorf("a launcher-only environment: %q, %v", got, err)
	}

	// A checkout reached through a symlink is the same checkout.
	link := filepath.Join(f.work, "link")
	if err := os.Symlink(inner, link); err != nil {
		t.Fatal(err)
	}
	if _, got, err := pbxShellSessionIn(f.home, link, "", nil); err != nil || got != tool {
		t.Errorf("through a symlink: %q, %v", got, err)
	}
}
