package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// A command typed in an assistant's shell has two signals for who is typing:
// YIP_PBX_SESSION in the environment, and the checkout the shell stands in.
// The environment can be wrong without anybody noticing. Claude Code, for one,
// merges the env block of the main checkout's .claude/settings.local.json into
// every git worktree of that repository, and the main checkout's value wins,
// so an assistant in a worktree inherits the main checkout's session. A
// command then posts and speaks under another Extension's name.
//
// So: an explicit --session always decides. Without it, the environment is
// used only when it does not contradict the checkout, and a shell with no
// environment acts as the one Extension that is set up in its checkout.

type pbxCheckoutOwner struct {
	line, lineID, ext, root, session string
}

func (o pbxCheckoutOwner) String() string { return o.ext + " on Line " + o.line }

// pbxCheckoutOwners lists the Extensions whose saved workspace holds dir. With
// nested workspaces only the innermost counts. A Line or workspace that cannot
// be read is skipped: this is a lookup, and the PBX still authenticates
// whatever session is finally used.
func pbxCheckoutOwners(home, dir string) []pbxCheckoutOwner {
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil
	}
	lines, err := os.ReadDir(filepath.Join(home, "lines"))
	if err != nil {
		return nil
	}
	var owners []pbxCheckoutOwner
	for _, entry := range lines {
		if !entry.IsDir() {
			continue
		}
		lineDir := filepath.Join(home, "lines", entry.Name())
		var line pbxLine
		if readState(pbxRegistry(lineDir), &line) != nil || line.Name == "" {
			continue
		}
		for ext, b := range line.Extensions {
			if b.Workspace == "" || b.Revision == 0 || b.TokenHash == "" {
				continue
			}
			root, err := filepath.EvalSymlinks(b.Workspace)
			if err != nil {
				continue
			}
			rel, err := filepath.Rel(root, dir)
			if err != nil || !filepath.IsLocal(rel) {
				continue
			}
			session := filepath.Join(lineDir, "sessions", ext, fmt.Sprintf("%d.session", b.Revision))
			if _, err := os.Stat(session); err != nil {
				continue
			}
			owners = append(owners, pbxCheckoutOwner{line: line.Name, lineID: line.ID, ext: ext, root: root, session: session})
		}
	}
	deepest := 0
	for _, o := range owners {
		deepest = max(deepest, len(o.root))
	}
	inner := owners[:0]
	for _, o := range owners {
		if len(o.root) == deepest {
			inner = append(inner, o)
		}
	}
	sort.Slice(inner, func(i, j int) bool { return inner[i].String() < inner[j].String() })
	return inner
}

func pbxOwnerNames(owners []pbxCheckoutOwner) string {
	names := make([]string, len(owners))
	for i, o := range owners {
		names[i] = o.String()
	}
	return strings.Join(names, ", ")
}

// pbxShellSession takes --session out of args and returns the session file a
// shell command acts with. An empty path with no error means nothing selects
// one, and readPBXSession then says how to choose.
func pbxShellSession(home string, args []string) ([]string, string, error) {
	rest, chosen := takeFlag(args, "--session", "")
	if len(rest) != len(args) {
		return rest, chosen, nil
	}
	dir, err := os.Getwd()
	if err != nil {
		return rest, os.Getenv("YIP_PBX_SESSION"), nil
	}
	return pbxShellSessionIn(home, dir, os.Getenv("YIP_PBX_SESSION"), rest)
}

func pbxShellSessionIn(home, dir, env string, rest []string) ([]string, string, error) {
	owners := pbxCheckoutOwners(home, dir)
	if env == "" {
		switch len(owners) {
		case 0:
			return rest, "", nil
		case 1:
			return rest, owners[0].session, nil
		}
		return rest, "", fmt.Errorf("several Extensions are set up in this checkout (%s). Pass --session FILE, or set YIP_PBX_SESSION, to say which one is typing", pbxOwnerNames(owners))
	}
	if len(owners) == 0 {
		return rest, env, nil
	}
	s, err := readPBXSession(env)
	if err != nil {
		// The caller reads it again and reports why it cannot be used.
		return rest, env, nil
	}
	for _, o := range owners {
		if o.lineID == s.LineID && o.ext == s.Ext {
			return rest, env, nil
		}
	}
	return rest, "", fmt.Errorf("this shell's YIP_PBX_SESSION selects %s on Line %s, but this checkout belongs to %s. Nothing was sent. Use your Yip tools, or pass --session FILE to say who is typing, and have the environment of this shell corrected. In a git worktree, Claude Code applies the env block of the main checkout's .claude/settings.local.json", s.Ext, s.Line, pbxOwnerNames(owners))
}
