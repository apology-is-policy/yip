package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

type workspaceOwner struct {
	Root, Line, Agent, Mode string
	Hide                    bool
	Docs                    map[string]string
	Created                 []string
	Hidden                  []string          // eligible paths this extension requests to exclude
	PluginDigests           map[string]string `json:",omitempty"` // exact generated Antigravity files
}

type workspaceLedger struct {
	Version  int
	Owners   map[string]workspaceOwner
	Files    map[string]workspaceBlock
	Prepared map[string][]string // exclusions reviewed before a provider can create its files
	Pending  []workspacePatch
}

type workspaceStore struct {
	root, common, exclude, path string
	state                       workspaceLedger
	rebased                     bool
}

func workspaceLocation(root string) (workspaceStore, error) {
	w := workspaceStore{root: root}
	common, err := gitCommonDir(root)
	if err == nil {
		common, err = filepath.EvalSymlinks(common)
		if err != nil {
			return w, err
		}
		w.common = common
		w.exclude = filepath.Join(common, "info", "exclude")
	} else if _, e := os.Lstat(filepath.Join(root, ".git")); e == nil {
		return w, fmt.Errorf("read Git directory for %s: %w", root, err)
	}
	key := common
	if key == "" {
		key = root
	}
	home := yipHome()
	if os.Getenv("YIP_ROOT") != "" && os.Getenv("YIP_HOME") == "" {
		home = Root()
	}
	w.path = filepath.Join(home, "workspace-settings", fmt.Sprintf("%x.json", sha256.Sum256([]byte(key))))
	return w, nil
}

func (w *workspaceStore) load() error {
	w.state = workspaceLedger{}
	if _, err := os.Stat(w.path); os.IsNotExist(err) {
		w.state = workspaceLedger{Version: 1, Owners: map[string]workspaceOwner{}, Files: map[string]workspaceBlock{}, Prepared: map[string][]string{}}
		return nil
	} else if err != nil {
		return err
	}
	if err := readState(w.path, &w.state); err != nil {
		return err
	}
	if w.state.Version != 1 || w.state.Owners == nil || w.state.Files == nil || w.state.Prepared == nil {
		return fmt.Errorf("invalid workspace ownership record %s", w.path)
	}
	for _, o := range w.state.Owners {
		for p := range o.Docs {
			if filepath.Dir(p) != o.Root || !workspaceDocPath(p) {
				return fmt.Errorf("unexpected instruction path in %s", w.path)
			}
		}
		for p := range o.PluginDigests {
			if !strings.HasPrefix(p, ".agents/plugins/yip/") || !slices.Contains(runtimeLocalPaths("agy", false), p) {
				return fmt.Errorf("unexpected plugin path in %s", w.path)
			}
		}
	}
	for _, p := range w.state.Pending {
		if p.Path == w.exclude && w.exclude != "" {
			continue
		}
		parent := filepath.Dir(p.Path)
		if !workspaceDocPath(p.Path) || !filepath.IsAbs(parent) || filepath.Clean(p.Path) != p.Path {
			return fmt.Errorf("unexpected pending instruction path in %s", w.path)
		}
		if parent != w.root {
			other, err := workspaceLocation(parent)
			if err != nil || w.common == "" || other.common != w.common || parent != checkoutRoot(parent) {
				return fmt.Errorf("pending instruction path is outside this repository: %s", p.Path)
			}
		}
	}
	return nil
}

func workspaceDocPath(path string) bool {
	switch filepath.Base(path) {
	case "AGENTS.md", "CLAUDE.md", "CLAUDE.local.md":
		return true
	}
	return false
}

func (w *workspaceStore) read(path string) (workspaceFile, error) {
	f, err := readWorkspaceFile(path)
	if err != nil {
		return f, err
	}
	for _, p := range w.state.Pending {
		if p.Path == path {
			return p.result(f)
		}
	}
	return f, nil
}

// Rebase only during preview or fingerprint-checked apply. Ordinary cleanup
// still requires the original fingerprints before replaying a pending edit.
func (w *workspaceStore) prepareReview() error {
	for i, p := range w.state.Pending {
		f, err := readWorkspaceFile(p.Path)
		if err != nil {
			return err
		}
		digest := f.digest()
		if digest == p.Before || digest == p.After {
			continue
		}
		if p.Transition == nil {
			_, err := p.result(f)
			return err
		}
		from, to := p.Transition.From, p.Transition.To
		exclude := p.Path == w.exclude
		start, end, err := locateWorkspaceBlock(p.Path, f.text, exclude)
		if err != nil {
			return err
		}
		if start < 0 && to.Text == "" || start >= 0 && f.text[start:end] == to.Text {
			// The prior write landed. Preserve any newly added surrounding text.
			p.Before, p.After = digest, digest
			p.Start, p.End, p.Insert = 0, 0, ""
		} else {
			body := ""
			if to.Text != "" {
				lines := strings.Split(strings.TrimSuffix(strings.ReplaceAll(to.Text, "\r\n", "\n"), "\n"), "\n")
				if len(lines) < 3 {
					return fmt.Errorf("invalid pending workspace block for %s", p.Path)
				}
				body = strings.Join(lines[1:len(lines)-1], "\n")
			}
			receipt, edit, err := editWorkspaceBlock(p.Path, f, from, body, exclude)
			if err != nil {
				return err
			}
			if edit == nil {
				return fmt.Errorf("unable to reconcile a pending edit to %s", p.Path)
			}
			p = *edit
			if receipt.Text != "" {
				receipt.LocalOnly = w.state.Files[p.Path].LocalOnly
				w.state.Files[p.Path] = receipt
			}
		}
		w.state.Pending[i] = p
		w.rebased = true
	}
	return nil
}

func (w *workspaceStore) finish() error {
	if len(w.state.Pending) == 0 {
		return nil
	}
	if w.rebased {
		if err := writeState(w.path, w.state); err != nil {
			return err
		}
		w.rebased = false
	}
	for _, p := range w.state.Pending {
		if err := p.apply(); err != nil {
			return err
		}
	}
	w.state.Pending = nil
	return writeState(w.path, w.state)
}

func workspaceKey(root, line, agent string) string { return root + "\x00" + line + "\x00" + agent }

func gitTracksFile(root, name string) (bool, error) {
	out, err := exec.Command("git", "-C", root, "--literal-pathspecs", "ls-files", "-z", "--", name).Output()
	return len(out) > 0, err
}

func (w *workspaceStore) worktrees() ([]string, error) {
	out, err := exec.Command("git", "-C", w.root, "worktree", "list", "--porcelain", "-z").Output()
	if err != nil {
		return nil, fmt.Errorf("list worktrees sharing %s: %w", w.exclude, err)
	}
	var paths []string
	for _, field := range strings.Split(string(out), "\x00") {
		if path, ok := strings.CutPrefix(field, "worktree "); ok {
			if path, err = filepath.EvalSymlinks(path); os.IsNotExist(err) {
				continue
			} else if err != nil {
				return nil, err
			}
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	return paths, nil
}

// Ignore commented or fenced examples when recognizing an existing Claude import.
func importsAgents(text string, names ...string) bool {
	fence := ""
	comment := false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if fence != "" {
			if strings.TrimRight(line, string(fence[0])) == "" && len(line) >= len(fence) {
				fence = ""
			}
			continue
		}
		if comment {
			if strings.Contains(line, "-->") {
				comment = false
			}
			continue
		}
		if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			fence = line[:len(line)-len(strings.TrimLeft(line, string(line[0])))]
			continue
		}
		if start := strings.Index(line, "<!--"); start >= 0 {
			comment = !strings.Contains(line[start+4:], "-->")
			continue
		}
		if slices.Contains(names, line) {
			return true
		}
	}
	return false
}

type workspaceChange struct {
	owners  map[string]workspaceOwner
	files   map[string]workspaceBlock
	edits   []workspacePatch
	report  []string
	sources []string
}

func (w *workspaceStore) instructions(o *workspaceOwner, mode, runtime string, c *workspaceChange) error {
	if mode == "copy" {
		c.report = append(c.report, "Copy the instructions from the installation result.")
		return nil
	}
	doc := filepath.Join(w.root, "AGENTS.md")
	tracked := false
	var err error
	if w.common != "" {
		tracked, err = gitTracksFile(w.root, "AGENTS.md")
		if err != nil {
			return err
		}
	}
	include := mode == "team" || !tracked
	if include {
		o.Docs[doc] = workspaceInstructions
	} else {
		c.report = append(c.report, "Keep tracked AGENTS.md. Team instructions can update it explicitly.")
	}
	if !strings.HasPrefix(runtime, "claude") {
		return nil
	}
	target := "CLAUDE.local.md"
	if mode == "team" {
		target = "CLAUDE.md"
	}
	if mode == "local" && w.common != "" {
		tracked, err := gitTracksFile(w.root, target)
		if err != nil {
			return err
		}
		if tracked {
			c.report = append(c.report, "Keep tracked "+target+". The result includes the instructions to copy.")
			return nil
		}
	}
	imported := false
	for _, name := range []string{"CLAUDE.md", "CLAUDE.local.md", ".claude/CLAUDE.md"} {
		path := filepath.Join(w.root, name)
		f, err := w.read(path)
		if err != nil {
			return err
		}
		text := f.text
		// Imports written by Yip still need an owner. Only user text can
		// satisfy this check, including imports already committed by a team.
		if block := w.state.Files[path]; block.Text != "" {
			text = strings.Replace(text, block.Text, "", 1)
		}
		// A team import must also work in the next colleague's checkout.
		if mode == "team" && name == "CLAUDE.local.md" {
			continue
		}
		if name == ".claude/CLAUDE.md" {
			imported = imported || importsAgents(text, "@../AGENTS.md")
		} else {
			imported = imported || importsAgents(text, "@AGENTS.md", "@./AGENTS.md")
		}
	}
	var body []string
	if !imported {
		body = append(body, "@AGENTS.md")
	}
	if !include {
		body = append(body, workspaceInstructions)
	}
	if len(body) > 0 {
		o.Docs[filepath.Join(w.root, target)] = strings.Join(body, "\n\n")
	}
	return nil
}

func runtimeLocalPaths(runtime string, local bool) []string {
	switch runtime {
	case "codex":
		return []string{".codex/config.toml", ".codex/hooks.json", ".codex/yip-install.lock"}
	case "agy":
		return []string{".agents/plugins/yip/plugin.json", ".agents/plugins/yip/mcp_config.json", ".agents/plugins/yip/hooks.json", ".agents/plugins/yip/rules/AGENTS.md", ".agents/yip-install.lock"}
	default:
		paths := []string{".mcp.json"}
		if local {
			paths = append(paths, ".claude/settings.local.json")
		}
		return paths
	}
}

// A generated provider file can become a mixed-use configuration later.
// Recheck its contents before continuing to hide it during a settings change.
func (w *workspaceStore) machineLocalFile(root, name string) bool {
	path := filepath.Join(root, name)
	if strings.HasPrefix(name, ".agents/plugins/yip/") {
		f, err := readWorkspaceFile(path)
		if err != nil || !f.exists {
			return false
		}
		digest := f.digest()
		for _, prior := range w.state.Owners {
			if prior.Root == root && prior.PluginDigests[name] == digest {
				return true
			}
		}
		return false
	}
	base := strings.TrimSuffix(name, ".yip-backup")
	switch base {
	case ".codex/yip-install.lock", ".agents/yip-install.lock":
		st, err := os.Lstat(path)
		return err == nil && st.Mode().IsRegular() && st.Size() == 0
	case ".mcp.json":
		m, err := readJSON(path)
		if err != nil {
			return false
		}
		servers, _ := m["mcpServers"].(map[string]any)
		return len(m) == 1 && len(servers) == 1 && servers["yip"] != nil
	case ".codex/config.toml":
		data, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		_, rest, err := codexManagedBlock(string(data))
		return err == nil && strings.TrimSpace(rest) == ""
	case ".claude/settings.local.json", ".codex/hooks.json":
		m, err := readJSON(path)
		if err != nil {
			return false
		}
		hooks, ok := m["hooks"].(map[string]any)
		if !ok || len(m) != 1 {
			return false
		}
		if base == ".claude/settings.local.json" {
			removeClaudeGroups(hooks)
			return len(hooks) == 0
		}
		for _, ev := range codexHookEvents {
			if len(dropYipHandlers(hooks[ev])) != 0 {
				return false
			}
			delete(hooks, ev)
		}
		return len(hooks) == 0
	default:
		return true
	}
}

func (w *workspaceStore) candidates(o workspaceOwner, key, mode, runtime string, local, settingsOnly bool) ([]string, error) {
	paths := runtimeLocalPaths(runtime, local)
	if mode == "local" {
		for path := range o.Docs {
			paths = append(paths, filepath.Base(path))
		}
	}
	var result []string
	for _, name := range paths {
		tracked, err := gitTracksFile(w.root, name)
		if err != nil {
			return nil, err
		}
		if tracked {
			continue
		}
		path := filepath.Join(w.root, name)
		st, err := os.Lstat(path)
		owned := slices.Contains(w.state.Prepared[key], name)
		for _, prior := range w.state.Owners {
			if prior.Root == w.root && slices.Contains(prior.Created, name) {
				owned = true
			}
		}
		if err == nil && owned && (!st.Mode().IsRegular() || !w.machineLocalFile(w.root, name)) {
			owned = false
		}
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		if block := w.state.Files[path]; block.Text != "" && strings.HasSuffix(name, ".md") {
			f, err := w.read(path)
			if err != nil {
				return nil, err
			}
			owned = block.Created && f.text == block.Text
		}
		if owned || os.IsNotExist(err) && (!settingsOnly || o.Docs[path] != "") {
			result = append(result, name)
			if runtime == "codex" && (name == ".codex/config.toml" || name == ".codex/hooks.json") {
				backup := name + ".yip-backup"
				if _, err := os.Lstat(filepath.Join(w.root, backup)); os.IsNotExist(err) && (!settingsOnly || slices.Contains(w.state.Owners[key].Created, backup)) || err == nil && slices.Contains(w.state.Owners[key].Created, backup) && w.machineLocalFile(w.root, backup) {
					result = append(result, backup)
				}
			}
		}
	}
	sort.Strings(result)
	return result, nil
}

func (w *workspaceStore) plan(agent, runtime string, opts InstallOptions, local, remove bool) (workspaceChange, error) {
	c := workspaceChange{owners: maps.Clone(w.state.Owners), files: maps.Clone(w.state.Files)}
	key := workspaceKey(w.root, Root(), agent)
	o := workspaceOwner{Root: w.root, Line: Root(), Agent: agent, Mode: opts.Instructions, Hide: opts.ExcludeLocal, Docs: map[string]string{}}
	o.PluginDigests = maps.Clone(w.state.Owners[key].PluginDigests)
	paths := map[string]bool{}
	for k, prior := range c.owners {
		if prior.Root == w.root && prior.Line == Root() && (prior.Agent == agent || remove && agent == "") {
			for p := range prior.Docs {
				paths[p] = true
			}
			delete(c.owners, k)
		}
	}
	if !remove {
		if err := w.instructions(&o, opts.Instructions, runtime, &c); err != nil {
			return c, err
		}
		for p := range o.Docs {
			paths[p] = true
		}
		if w.common != "" {
			var err error
			o.Created, err = w.candidates(o, key, opts.Instructions, runtime, local, opts.settingsOnly)
			if err != nil {
				return c, err
			}
		}
		if opts.ExcludeLocal {
			o.Hidden = o.Created
		}
		if opts.ExcludeLocal && w.common == "" {
			c.report = append(c.report, "Git exclusions are available in a Git checkout.")
		}
		c.owners[key] = o
	}
	docPaths := slices.Sorted(maps.Keys(paths))
	if w.exclude != "" {
		docPaths = append(docPaths, w.exclude)
	}
	for _, path := range docPaths {
		var body string
		exclude := path == w.exclude
		if exclude {
			var err error
			body, err = w.excludeBody(c.owners, &c)
			if err != nil {
				return c, err
			}
			if body == "" && w.state.Files[path].Text == "" {
				continue
			}
		} else {
			for _, owner := range c.owners {
				if wanted := owner.Docs[path]; wanted != "" {
					if body == "" || strings.Contains(wanted, body) {
						body = wanted
					} else if !strings.Contains(body, wanted) {
						return c, fmt.Errorf("incompatible instruction blocks for %s", path)
					}
				}
			}
		}
		f, err := w.read(path)
		if err != nil {
			return c, err
		}
		c.sources = append(c.sources, path+" "+f.digest())
		old := w.state.Files[path]
		if !exclude && body == "" && w.common != "" && old.Text != "" {
			tracked, err := gitTracksFile(w.root, filepath.Base(path))
			if err != nil {
				return c, err
			}
			if tracked {
				keep := old.LocalOnly || opts.Instructions == "local"
				if !keep {
					// Team members can adopt a block into the shared Git index.
					// Removing a workstation must preserve that shared decision.
					indexed, err := exec.Command("git", "-C", w.root, "show", ":"+filepath.Base(path)).Output()
					if err != nil {
						return c, fmt.Errorf("inspect staged instructions for %s: %w", path, err)
					}
					normalize := func(text string) string { return strings.ReplaceAll(text, "\r\n", "\n") }
					keep = strings.Contains(normalize(string(indexed)), strings.TrimSuffix(normalize(old.Text), "\n"))
				}
				if keep {
					delete(c.files, path)
					c.report = append(c.report, "Leave the tracked instructions in "+path)
					continue
				}
			}
		}
		next, edit, err := editWorkspaceBlock(path, f, old, body, exclude)
		if err != nil {
			return c, err
		}
		if next.Text == "" {
			delete(c.files, path)
		} else {
			if !exclude && old.Text == "" {
				next.LocalOnly = opts.Instructions == "local"
			}
			if !exclude && opts.Instructions == "team" && o.Docs[path] != "" {
				next.LocalOnly = false
			}
			c.files[path] = next
		}
		if edit != nil {
			c.edits = append(c.edits, *edit)
			word := "Update"
			if !f.exists {
				word = "Create"
			}
			if body == "" {
				word = "Remove managed block from"
			}
			c.report = append(c.report, word+" "+path)
			if body != "" {
				first, last := workspaceMarkers(exclude)
				c.report = append(c.report, first+"\n"+body+"\n"+last)
			}
		} else if body != "" && !exclude {
			c.report = append(c.report, "Use existing instructions in "+path)
		}
	}
	return c, nil
}

func (w *workspaceStore) excludeBody(owners map[string]workspaceOwner, c *workspaceChange) (string, error) {
	all := map[string]bool{}
	for _, o := range owners {
		for _, p := range o.Hidden {
			all[p] = true
		}
	}
	if len(all) == 0 {
		return "", nil
	}
	trees, err := w.worktrees()
	if err != nil {
		return "", err
	}
	c.report = append(c.report, "Git exclusions are shared by: "+strings.Join(trees, ", "))
	var lines []string
	for _, name := range slices.Sorted(maps.Keys(all)) {
		safe := true
		for _, root := range trees {
			path := filepath.Join(root, name)
			owned := false
			for _, o := range owners {
				if o.Root != root {
					continue
				}
				if slices.Contains(o.Hidden, name) {
					owned = true
				} else if o.Docs[path] != "" || slices.Contains(o.Created, name) {
					// A shared exclude cannot hide one user's copy and show another's.
					safe = false
				}
			}
			gone := false
			for _, p := range c.edits {
				if p.Path == path && p.After == "absent" {
					gone = true
				}
			}
			if gone {
				continue
			}
			st, err := os.Lstat(path)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return "", err
			}
			// A previous owner can still have generated files on disk while
			// uninstall is releasing its claim. Validate those bytes too.
			for key, prior := range w.state.Owners {
				if _, kept := owners[key]; !kept && prior.Root == root && slices.Contains(prior.Created, name) {
					owned = true
				}
			}
			if owned && st.Mode().IsRegular() {
				if block := w.state.Files[path]; block.Text != "" {
					current, err := w.read(path)
					if err != nil {
						return "", err
					}
					if block.Created && current.text == block.Text {
						continue
					}
				} else if w.machineLocalFile(root, name) {
					continue
				}
			}
			tracked, err := gitTracksFile(root, name)
			if err != nil {
				return "", err
			}
			if !tracked {
				safe = false
			}
		}
		if safe {
			lines = append(lines, "/"+name)
		} else {
			c.report = append(c.report, "Keep /"+name+" visible for the other checkout or registration.")
		}
	}
	return strings.Join(lines, "\n"), nil
}

func (w *workspaceStore) verifyPluginFiles(agent string) error {
	for _, o := range w.state.Owners {
		if o.Line != Root() || o.Root != w.root || agent != "" && agent != o.Agent {
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(o.PluginDigests)) {
			f, err := readWorkspaceFile(filepath.Join(w.root, name))
			if err != nil {
				return err
			}
			if f.exists && f.digest() != o.PluginDigests[name] {
				return fmt.Errorf("%s has edits since installation; move the edited file aside before replacing or removing the plugin", filepath.Join(w.root, name))
			}
		}
	}
	return nil
}

// Antigravity owns several complete files inside its plugin. Record their
// installed bytes so a later Git settings change can recognize a user's edits.
func (w *workspaceStore) recordPluginFiles(c workspaceChange, agent string) error {
	key := workspaceKey(w.root, Root(), agent)
	o := c.owners[key]
	o.PluginDigests = map[string]string{}
	for _, name := range o.Created {
		if !strings.HasPrefix(name, ".agents/plugins/yip/") {
			continue
		}
		f, err := readWorkspaceFile(filepath.Join(w.root, name))
		if err != nil {
			return err
		}
		if f.exists {
			o.PluginDigests[name] = f.digest()
		}
	}
	c.owners[key] = o
	return nil
}

func (w *workspaceStore) commit(c workspaceChange, agent string) error {
	w.state.Owners, w.state.Files, w.state.Pending = c.owners, c.files, c.edits
	if agent != "" {
		delete(w.state.Prepared, workspaceKey(w.root, Root(), agent))
	} else {
		for k := range w.state.Prepared {
			if strings.HasPrefix(k, w.root+"\x00"+Root()+"\x00") {
				delete(w.state.Prepared, k)
			}
		}
	}
	if err := writeState(w.path, w.state); err != nil {
		return err
	}
	return w.finish()
}

func (w *workspaceStore) review(c workspaceChange, res *installResult) error {
	raw, err := json.Marshal(struct {
		Owners  map[string]workspaceOwner
		Sources []string
		Pending []workspacePatch
	}{c.owners, c.sources, w.state.Pending})
	if err != nil {
		return err
	}
	res.Plan += "\n\nWorkspace settings\n" + strings.Join(c.report, "\n")
	for _, p := range w.state.Pending {
		res.Plan += "\nFinish previously reviewed edit: " + p.Path
		if p.Transition != nil && p.Before != p.After {
			if block := p.Transition.To.Text; block != "" {
				res.Plan += "\n" + strings.TrimRight(block, "\r\n")
			} else {
				res.Plan += " (remove the marked block)"
			}
		}
	}
	res.PlanID = fmt.Sprintf("%x", sha256.Sum256(append([]byte(res.PlanID+"\x00"+res.Plan+"\x00"), raw...)))
	return nil
}

func removeWorkspaceSettings(root, agent string) error {
	w, err := workspaceLocation(root)
	if err != nil {
		return err
	}
	if _, err = os.Stat(w.path); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	unlock, err := fileGuard(w.path)
	if err != nil {
		return err
	}
	defer unlock()
	if err = w.load(); err != nil {
		return err
	}
	if err = w.verifyPluginFiles(agent); err != nil {
		return err
	}
	if err = w.finish(); err != nil {
		return err
	}
	c, err := w.plan(agent, "", InstallOptions{}, false, true)
	if err != nil {
		return err
	}
	return w.commit(c, agent)
}
