package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The ledger holds Yip's own text and the hashes of reviewed files. A replay
// can complete a rename without retaining a copy of anyone's project notes.
type workspaceBlock struct {
	Text      string
	Separator string
	Created   bool
	LocalOnly bool
}

type workspacePatch struct {
	Path, Before, After string
	Start, End          int
	Insert              string
	Transition          *workspaceTransition `json:",omitempty"`
}

// Store managed text only. A fresh review can move the planned splice if
// someone edited surrounding prose while a transaction was interrupted.
type workspaceTransition struct{ From, To workspaceBlock }

type workspaceFile struct {
	text   string
	exists bool
	mode   os.FileMode
}

func (f workspaceFile) digest() string {
	if !f.exists {
		return "absent"
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(f.text)))
}

func readWorkspaceFile(path string) (workspaceFile, error) {
	var f workspaceFile
	// Worktree roots and git common directories are canonicalized by the caller.
	// Never follow a project's symlink to an instruction file or info directory.
	parent := filepath.Dir(path)
	if real, err := filepath.EvalSymlinks(parent); err == nil && real != parent {
		return f, fmt.Errorf("%s: parent resolves to %s", path, real)
	} else if err != nil && !os.IsNotExist(err) {
		return f, err
	}
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	if !st.Mode().IsRegular() {
		return f, fmt.Errorf("%s: expected a regular file; inspect the path before continuing", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return f, err
	}
	return workspaceFile{string(b), true, st.Mode().Perm()}, nil
}

func (p workspacePatch) result(f workspaceFile) (workspaceFile, error) {
	if f.digest() == p.After {
		return f, nil
	}
	if f.digest() != p.Before {
		return f, fmt.Errorf("%s changed after review; preserve your edits and restore the reviewed version before retrying", p.Path)
	}
	if p.Start < 0 || p.End < p.Start || p.End > len(f.text) {
		return f, fmt.Errorf("invalid pending edit for %s", p.Path)
	}
	out := workspaceFile{f.text[:p.Start] + p.Insert + f.text[p.End:], p.After != "absent", f.mode}
	if out.digest() != p.After {
		return f, fmt.Errorf("pending edit fingerprint differs for %s", p.Path)
	}
	return out, nil
}

func (p workspacePatch) apply() error {
	f, err := readWorkspaceFile(p.Path)
	if err != nil {
		return err
	}
	out, err := p.result(f)
	if err != nil {
		return err
	}
	dir := filepath.Dir(p.Path)
	if f.digest() != p.After {
		switch {
		case !out.exists:
			err = os.Remove(p.Path)
		default:
			if err = os.MkdirAll(dir, 0755); err != nil {
				return err
			}
			tmp, e := os.CreateTemp(dir, ".yip-workspace-*")
			if e != nil {
				return e
			}
			defer os.Remove(tmp.Name())
			mode := f.mode
			if !f.exists {
				mode = 0600
			}
			if err = tmp.Chmod(mode); err == nil {
				_, err = tmp.WriteString(out.text)
			}
			if err == nil {
				err = tmp.Sync()
			}
			closeErr := tmp.Close()
			if err == nil {
				err = closeErr
			}
			if err != nil {
				return err
			}
			current, e := readWorkspaceFile(p.Path)
			if e != nil {
				return e
			}
			if current.digest() != p.Before {
				return fmt.Errorf("%s changed during the update; retry after reviewing it", p.Path)
			}
			if f.exists {
				err = os.Rename(tmp.Name(), p.Path)
			} else {
				err = os.Link(tmp.Name(), p.Path)
			}
		}
		if err != nil {
			return err
		}
	}
	d, err := os.Open(dir)
	if os.IsNotExist(err) && !out.exists {
		return nil
	}
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

const workspaceInstructions = "Use your bound Yip MCP tools. Ring at session start. Read incoming notices at their source and acknowledge each delivery with delivery_ack. Read the latest turn before replying. Hold and release the host resource for work that requires it. A notice alone grants no resource or approval."

func workspaceMarkers(exclude bool) (string, string) {
	if exclude {
		return "# BEGIN YIP EXTENSION EXCLUDES", "# END YIP EXTENSION EXCLUDES"
	}
	return "<!-- BEGIN YIP EXTENSION -->", "<!-- END YIP EXTENSION -->"
}

// Find a complete pair of marker lines. A second or partial block cannot be
// attributed to this installation and is left for the author to resolve.
func locateWorkspaceBlock(path, text string, exclude bool) (start, end int, err error) {
	first, last := workspaceMarkers(exclude)
	start, end = -1, -1
	for off := 0; off < len(text); {
		stop := strings.IndexByte(text[off:], '\n')
		if stop < 0 {
			stop = len(text)
		} else {
			stop += off + 1
		}
		line := strings.TrimSuffix(strings.TrimSuffix(text[off:stop], "\n"), "\r")
		switch line {
		case first:
			if start != -1 {
				return -1, -1, fmt.Errorf("%s: duplicate Yip start marker", path)
			}
			start = off
		case last:
			if start == -1 || end != -1 {
				return -1, -1, fmt.Errorf("%s: unmatched Yip end marker", path)
			}
			end = stop
		}
		off = stop
	}
	if start != -1 && end == -1 {
		return -1, -1, fmt.Errorf("%s: missing Yip end marker", path)
	}
	return
}

// editWorkspaceBlock computes one splice. Only a block with a local receipt
// can be changed or removed. An identical block inherited from Git is borrowed.
func editWorkspaceBlock(path string, f workspaceFile, old workspaceBlock, body string, exclude bool) (workspaceBlock, *workspacePatch, error) {
	start, end, err := locateWorkspaceBlock(path, f.text, exclude)
	if err != nil {
		return old, nil, err
	}
	eol := "\n"
	if strings.Contains(f.text, "\r\n") {
		eol = "\r\n"
	}
	first, last := workspaceMarkers(exclude)
	block := ""
	if body != "" {
		block = first + eol + strings.ReplaceAll(body, "\n", eol) + eol + last + eol
	}
	if old.Text != "" && (start < 0 || f.text[start:end] != old.Text) {
		if start < 0 && body == "" {
			return workspaceBlock{}, nil, nil
		}
		return old, nil, fmt.Errorf("%s: the Yip block was edited; restore its marked text or move your edits outside it before retrying", path)
	}
	if old.Text == "" && start >= 0 {
		if body != "" && strings.TrimRight(f.text[start:end], "\r\n") != strings.TrimRight(block, "\r\n") {
			return old, nil, fmt.Errorf("%s already contains a different Yip block; review it before changing the setup", path)
		}
		return old, nil, nil
	}
	if old.Text == block {
		return old, nil, nil
	}
	receipt := old
	insert := block
	if start < 0 {
		start, end = len(f.text), len(f.text)
		receipt.Created = !f.exists
		if start > 0 && !strings.HasSuffix(f.text, "\n") {
			receipt.Separator = eol
			insert = eol + block
		}
	}
	if block == "" && old.Separator != "" && strings.HasSuffix(f.text[:start], old.Separator) && end == len(f.text) {
		start -= len(old.Separator)
	}
	result := f.text[:start] + insert + f.text[end:]
	after := workspaceFile{text: result, exists: block != "" || result != "" || !old.Created}
	receipt.Text = block
	if body == "" {
		receipt = workspaceBlock{}
	}
	return receipt, &workspacePatch{Path: path, Before: f.digest(), After: after.digest(), Start: start, End: end, Insert: insert, Transition: &workspaceTransition{old, receipt}}, nil
}
