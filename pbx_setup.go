package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Include the binding and launch settings reviewed by the operator. An actor
// declaration left by an interrupted setup is equivalent to an unbound actor.
func pbxSetupTag(lineID string, r pbxRequest, b pbxBinding) string {
	data, _ := json.Marshal([]any{lineID, r.Ext, r.Provider, r.Workspace, b.Revision, b.TokenHash, b.Provider, b.Workspace})
	return pbxTokenHash(string(data))
}

func pbxExtensionSetup(ctx context.Context, dir string, line *pbxLine, r pbxRequest) (pbxReply, error) {
	var out pbxReply
	b := line.Extensions[r.Ext]
	rev := b.Revision
	if b.TokenHash == "" {
		if rev == ^uint64(0) {
			return out, errors.New("Extension binding generation exhausted")
		}
		rev++
	} else if b.Provider == "" {
		return out, errors.New("this Extension already has a private session issued separately. Launch with that file in Workstation PBX, or choose another Extension name")
	}
	path := filepath.Join(dir, "sessions", r.Ext, strconv.FormatUint(rev, 10)+".session")
	s, err := readPBXSession(path)
	missing := os.IsNotExist(err)
	if !missing && err != nil {
		return out, err
	}
	if !missing && (s.Line != line.Name || s.LineID != line.ID || s.Ext != r.Ext || s.Revision != rev || (b.TokenHash != "" && !pbxEqual(b.TokenHash, pbxTokenHash(s.Token)))) {
		return out, errors.New("private session does not match this Extension binding")
	}
	if missing && b.TokenHash != "" {
		return out, errors.New("bound session file is missing. Restore the private file or explicitly unbind the Extension before setting it up again")
	}
	if r.Op == "launch-info" {
		if missing || b.Provider == "" || b.TokenHash == "" {
			return out, errors.New("set up the Extension in Add Extension first")
		}
		out.Provider, out.Workspace, out.SessionFile = b.Provider, b.Workspace, path
		return out, nil
	}
	switch r.Provider {
	case "codex", "claude", "claude-channels":
	default:
		return out, errors.New("choose Codex, Claude or Claude with Channels")
	}
	if !filepath.IsAbs(r.Workspace) {
		return out, errors.New("choose an absolute workspace path")
	}
	st, err := os.Stat(r.Workspace)
	if err != nil || !st.IsDir() {
		return out, fmt.Errorf("workspace directory is unavailable: %s", r.Workspace)
	}
	tag := pbxSetupTag(line.ID, r, b)
	if r.Op == "review-setup" {
		out.Message = fmt.Sprintf("Plan %s\nWorkstation PBX Line: %s\nLine ID: %s\nExtension: %s\nAssistant runtime: %s\nWorkspace: %q\nPrivate session: %q\nLaunch: yip pbx ext launch %s %s\nProvider settings apply at launch. Choose a workspace free of existing Yip hooks.", tag, line.Name, line.ID, r.Ext, r.Provider, r.Workspace, path, line.Name, r.Ext)
		if b.Provider != "" {
			out.Message += fmt.Sprintf("\nCurrent launch: %s in %q. The existing session stays bound.", b.Provider, b.Workspace)
		}
		return out, nil
	}
	if b.SetupPlan == r.Expect && r.Expect != "" && b.Provider == r.Provider && b.Workspace == r.Workspace {
		out.Message = fmt.Sprintf("Ready on PBX Line %s. Launch with yip pbx ext launch %s %s", line.Name, line.Name, r.Ext)
		return out, nil
	}
	if !pbxEqual(tag, r.Expect) {
		return out, errors.New("PBX Extension settings changed. Review the current plan before applying")
	}
	if _, ok := line.Extensions[r.Ext]; !ok {
		if _, err := pbxAdd(ctx, dir, line, r.Ext); err != nil {
			return out, err
		}
	}
	if missing {
		s, err = newPBXSession(path, line.Name, line.ID, r.Ext, rev)
		if err != nil {
			return out, err
		}
	}
	// Publish the new session's directory ancestors before the binding can
	// refer to it, including when an earlier process left the file staged.
	for _, parent := range []string{filepath.Dir(path), filepath.Dir(filepath.Dir(path)), dir} {
		if err := wizardSyncDir(parent); err != nil {
			return out, err
		}
	}
	line.Extensions[r.Ext] = pbxBinding{Revision: rev, TokenHash: pbxTokenHash(s.Token), Provider: r.Provider, Workspace: r.Workspace, SetupPlan: r.Expect}
	if err = writeState(pbxRegistry(dir), line); err != nil {
		return out, err
	}
	out.Message = fmt.Sprintf("Ready on PBX Line %s. Open another terminal to run yip pbx ext launch %s %s", line.Name, line.Name, r.Ext)
	return out, nil
}

func pbxSetupCLI(ctx context.Context, home string, args []string, out io.Writer) error {
	verb := args[0]
	args = args[1:]
	r := pbxRequest{Op: "launch-info"}
	if verb == "setup" {
		args, r.Provider = takeFlag(args, "--provider", "")
		args, r.Workspace = takeFlag(args, "--workspace", "")
		args, r.Expect = takeFlag(args, "--expect", "")
		switch {
		case r.Expect == "" && hasFlag(args, "--preview"):
			index := slices.Index(args, "--preview")
			args = slices.Delete(args, index, index+1)
			r.Op = "review-setup"
		case pbxHex(r.Expect, 32):
			r.Op = "apply-setup"
		default:
			return errors.New("use --preview to review setup, then --expect with the plan shown")
		}
	}
	if len(args) != 2 {
		return errors.New(pbxHelp)
	}
	r.Line, r.Ext = args[0], args[1]
	if _, err := pbxStart(ctx, home, "extension-setup"); err != nil {
		return err
	}
	admin, err := pbxAdminKey(home, false)
	if err != nil {
		return err
	}
	rep, err := pbxRPC(ctx, "/v2/admin", admin, &r)
	if err != nil {
		return err
	}
	if verb == "launch" {
		return launchPBXAssistant(ctx, home, []string{rep.Provider, "--session", rep.SessionFile, "--workspace", rep.Workspace})
	}
	_, err = fmt.Fprintln(out, strings.TrimSpace(rep.Message))
	return err
}
