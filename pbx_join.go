package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
)

type pbxArchive struct {
	ID, Index, Plan string
	PriorSession    map[string]string `json:"prior_session,omitempty"`
}
type pbxHistoryIndex struct {
	LineID, Head string
	Sequence     uint64
	Calls        map[string]string
	Broadcasts   []ldrclient.BroadcastView
	Roadmaps     []ldrclient.VerifiedRegister
}

func frozenIndex(dir string, a *pbxArchive) (pbxHistoryIndex, error) {
	var index pbxHistoryIndex
	if a == nil || !digestHex(a.ID) || !digestHex(a.Index) {
		return index, errors.New("no verified local archive for this route")
	}
	err := readState(filepath.Join(dir, "archive-"+a.ID, "index.json"), &index)
	if err == nil && trunkHash(index) != a.Index {
		err = errors.New("archive index digest differs")
	}
	return index, err
}
func readPBXArchive(dir string, a *pbxArchive, call string) (string, error) {
	idx, err := frozenIndex(dir, a)
	if err != nil {
		return "", err
	}
	if call == "" {
		var text strings.Builder
		fmt.Fprintf(&text, "Archived Line %s · signed checkpoint %d · %s\n", idx.LineID, idx.Sequence, idx.Head)
		for _, id := range slices.Sorted(maps.Keys(idx.Calls)) {
			fmt.Fprintln(&text, terminalText(id))
		}
		for _, b := range idx.Broadcasts {
			fmt.Fprintf(&text, "Broadcast %s · %s\n", terminalText(b.ID), terminalText(b.Body))
		}
		for _, v := range idx.Roadmaps {
			raw, _ := json.Marshal(v)
			fmt.Fprintf(&text, "Roadmap %s\n", terminalText(string(raw)))
		}
		return text.String(), nil
	}
	hash, ok := idx.Calls[call]
	if !ok {
		return "", errors.New("call is absent from this archive")
	}
	tr, err := frozenTranscript(filepath.Join(dir, "archive-"+a.ID), call, hash)
	if err != nil {
		return "", err
	}
	return terminalText(formatLDRTranscript(tr, "", "", 0, 0)), nil
}

func frozenTranscript(dir, call, hash string) (*ldrclient.CallTranscript, error) {
	var tr ldrclient.CallTranscript
	if err := readState(filepath.Join(dir, trunkHash(call)+".json"), &tr); err != nil {
		return nil, err
	}
	if tr.ID != call || trunkHash(tr) != hash {
		return nil, errors.New("archived transcript digest differs")
	}
	return &tr, nil
}

func snapshotPBXArchive(ctx context.Context, dir, tag string, cl *ldrclient.Client, s *ldrrelay.SessionClient) (*pbxArchive, error) {
	dest := filepath.Join(dir, "archive-"+tag)
	err := wizardInitDir(dest, func(tmp string) error {
		st := cl.Status()
		idx := pbxHistoryIndex{LineID: st.LineID, Head: st.CheckpointHd, Sequence: st.CheckpointSeq, Calls: map[string]string{}}
		obs, err := cl.ObserveCheckpoint(ctx, s, "", nil, ldrclient.ObservationViews{Broadcasts: true, Roadmaps: true})
		if err != nil {
			return err
		}
		if obs.RoadmapError != "" || obs.BroadcastError != "" {
			return fmt.Errorf("cannot archive collaboration data: %s %s", obs.RoadmapError, obs.BroadcastError)
		}
		idx.Broadcasts, idx.Roadmaps = obs.Broadcasts, obs.Roadmaps
		for id := range cl.State().Calls {
			tr, err := cl.ReadCallTranscript(ctx, s, id)
			if err != nil {
				return err
			}
			if err = writeState(filepath.Join(tmp, trunkHash(id)+".json"), tr); err != nil {
				return err
			}
			idx.Calls[id] = trunkHash(tr)
		}
		return writeState(filepath.Join(tmp, "index.json"), idx)
	})
	if err != nil {
		return nil, err
	}
	var idx pbxHistoryIndex
	if err = readState(filepath.Join(dest, "index.json"), &idx); err != nil {
		return nil, err
	}
	st := cl.Status()
	if idx.Head != st.CheckpointHd || idx.LineID != st.LineID || idx.Sequence != st.CheckpointSeq || len(idx.Calls) != len(cl.State().Calls) {
		return nil, errors.New("archived checkpoint differs from the reviewed source")
	}
	a := &pbxArchive{ID: tag, Index: trunkHash(idx), Plan: tag}
	for id := range cl.State().Calls {
		if _, err := frozenTranscript(dest, id, idx.Calls[id]); err != nil {
			return nil, err
		}
	}
	return a, nil
}
func (p *pbxService) noRouteBays(line string) error {
	entries, err := os.ReadDir(p.bayDir())
	if err != nil {
		return err
	}
	for _, f := range entries {
		n, ok := strings.CutSuffix(f.Name(), ".json")
		if !ok {
			continue
		}
		b, err := p.readBay(n)
		if err != nil {
			return err
		}
		if b.Held != nil && b.Held.Claim.Owner.LineID == line {
			return fmt.Errorf("release workstation Bay %s before switching this Line", n)
		}
		for _, q := range b.Queue {
			if q.Owner.LineID == line {
				return fmt.Errorf("resolve the pending %s Bay ticket before switching this Line", n)
			}
		}
	}
	return nil
}
func (p *pbxService) joinLine(ctx context.Context, dir string, line pbxLine, r pbxRequest) (pbxReply, error) {
	var out pbxReply
	journal := filepath.Join(dir, "join.json")
	var j trunkJournal
	err := readState(journal, &j)
	if err != nil && !os.IsNotExist(err) {
		return out, err
	}
	if r.Op == "join-archive" {
		out.Message, err = readPBXArchive(dir, line.Archive, r.Call)
		return out, err
	}
	if r.Op == "join-status" {
		out.Message = "Local routing · " + line.Name
		if line.ClientDir != "" {
			out.Message = "Trunk routing · " + line.ID
		}
		if line.Archive != nil {
			out.Message += "\nArchived source · " + line.Archive.ID
		}
		if j.State == "pending" && (line.Archive == nil || line.Archive.Plan != j.Review) {
			out.Message += "\nPending plan " + j.Review + "\nVerified relay actors: " + strings.Join(j.Verified, ", ")
		}
		return out, nil
	}
	if r.Op == "join-cancel" {
		if j.State != "pending" || j.Review != r.Expect || line.ClientDir != "" {
			return out, errors.New("select the pending plan before cancellation")
		}
		j.State = "cancelled"
		out.Message = "Preparation cancelled. Existing relay actor declarations remain."
		return out, writeState(journal, j)
	}
	if (r.Op == "join-apply" || r.Op == "join-resume") && line.Archive != nil && line.Archive.Plan == r.Expect {
		out.Message = "Trunk already connected · " + line.Name
		return out, nil
	}
	if r.Op != "join-review" && r.Op != "join-apply" && r.Op != "join-resume" {
		return out, errors.New("unknown Trunk operation")
	}
	if line.ClientDir != "" {
		return out, errors.New("choose an offline PBX Line to bring onto the Trunk")
	}
	if r.Op == "join-resume" {
		if j.State != "pending" || j.Review != r.Expect {
			return out, errors.New("no matching pending Trunk plan")
		}
		r.ClientDir, r.Mappings = j.Plan.Dir, j.Plan.Actors
	}
	if !filepath.IsAbs(r.ClientDir) {
		return out, errors.New("choose an absolute enrolled member directory")
	}
	path, err := filepath.EvalSymlinks(r.ClientDir)
	if err != nil {
		return out, err
	}
	if path == pbxMember(dir) {
		return out, errors.New("choose a member of the destination Central Office")
	}
	if err = checkTrunkPath(path); err != nil {
		return out, err
	}
	local, ls, err := openPBXClient(ctx, dir, line)
	if err != nil {
		return out, err
	}
	defer local.Close()
	defer ls.Close()
	if _, err = local.Sync(ctx, ls); err != nil {
		return out, err
	}
	for _, op := range local.OutboxSnapshot() {
		if op.Status != "done" && op.Status != "closed" {
			return out, errors.New("reconcile pending local operations before moving this Line")
		}
	}
	target, err := ldrclient.OpenClientWait(ctx, path)
	if err != nil {
		return out, err
	}
	defer target.Close()
	desc, _, _, _ := target.Descriptor()
	if !pbxRemoteCarrier(desc.RelayOrigin.SessionBinding) {
		return out, errors.New("choose an enrolled Central Office Line")
	}
	rs, err := target.Dial(ctx, ldrcrypto.PrincipalCredential)
	if err != nil {
		return out, err
	}
	defer rs.Close()
	if _, err = target.Sync(ctx, rs); err != nil {
		return out, err
	}
	actors := make(map[string]string)
	seen := make(map[string]bool)
	for name := range r.Mappings {
		if _, ok := line.Extensions[name]; !ok {
			return out, fmt.Errorf("unknown source Extension %q", name)
		}
	}
	for name := range line.Extensions {
		dest := name
		if mapped, ok := r.Mappings[name]; ok {
			dest = mapped
		}
		if !bayName(dest) || seen[dest] {
			return out, fmt.Errorf("choose a unique lowercase actor for %s", name)
		}
		actors[name] = dest
		seen[dest] = true
	}
	st := local.Status()
	plan := trunkPlan{LocalLine: line.Name, Root: line.ID, Roster: trunkHash(line), Dir: path, Actors: actors, History: trunkHistory{Digest: st.CheckpointHd}}
	review, err := assessTrunk(target, plan)
	if err != nil {
		return out, err
	}
	plan = review.Plan
	tag := trunkHash(plan)
	if r.Op == "join-review" {
		var view bytes.Buffer
		fmt.Fprintf(&view, "Plan %s\n%s → %s\nLocal checkpoint %d · %d archived calls\nDestination %s · %s\nActor grant: %d occupied of %d, %d to declare.\n", tag, plan.LocalLine, plan.Origin, st.CheckpointSeq, len(local.State().Calls), plan.LineID, plan.Credential, review.Occupied, review.Limit, len(review.Create))
		for _, name := range slices.Sorted(maps.Keys(actors)) {
			fmt.Fprintf(&view, "  %s → %s\n", name, actors[name])
		}
		view.WriteString("Old sessions end at the switch. Bind or set up the destination Extensions and restart their assistants. Earlier calls stay in the local archive.")
		out.Message = view.String()
		return out, nil
	}
	if !digestHex(r.Expect) || r.Expect != tag {
		return out, errors.New("source history, roster or destination changed; review the Trunk again")
	}
	if j.State == "pending" && j.Review != tag {
		return out, fmt.Errorf("cancel pending plan %s before replacing it", j.Review)
	}
	p.publishMu.Lock()
	defer p.publishMu.Unlock()
	if err = p.uniqueTrunk(line.Name, path, plan.LineID, plan.Credential); err != nil {
		return out, err
	}
	if j.State != "pending" {
		j = trunkJournal{Version: 1, State: "pending", Review: tag, Plan: plan}
		if err = writeState(journal, j); err != nil {
			return out, err
		}
	}
	if err = prepareTrunkActors(ctx, target, rs, &j, journal, nil); err != nil {
		return out, err
	}
	archive, err := snapshotPBXArchive(ctx, dir, tag, local, ls)
	if err != nil {
		return out, err
	}
	next := pbxLine{Name: line.Name, ID: plan.LineID, Descriptor: plan.Descriptor, Credential: plan.Credential, ClientDir: path, Archive: archive, Extensions: map[string]pbxBinding{}}
	var rev uint64
	for _, old := range line.Extensions {
		if old.Revision > rev {
			rev = old.Revision
		}
	}
	if rev == ^uint64(0) {
		return out, errors.New("Extension generation exhausted")
	}
	archive.PriorSession = make(map[string]string)
	for name, dest := range actors {
		if b := line.Extensions[name]; b.Provider != "" && b.TokenHash != "" {
			archive.PriorSession[dest] = filepath.Join(dir, "sessions", name, fmt.Sprintf("%d.session", b.Revision))
		}
		next.Extensions[dest] = pbxBinding{Revision: rev}
		if err = pbxReceiptDir(dir, next, dest); err != nil {
			return out, err
		}
	}
	if err = wizardSyncDir(dir); err != nil {
		return out, err
	}
	// Fence acquisition of host-local Bays across the atomic route publication.
	p.bayMu.Lock()
	defer p.bayMu.Unlock()
	if err = p.noRouteBays(line.ID); err != nil {
		return out, err
	}
	if _, err = local.Sync(ctx, ls); err != nil {
		return out, err
	}
	if local.Status().CheckpointHd != st.CheckpointHd {
		return out, errors.New("local history changed before publication; review again")
	}
	if err = writeState(pbxRegistry(dir), next); err != nil {
		return out, err
	}
	p.startTrunk(next)
	out.Message = "Connected " + next.Name + " · " + next.ID + ". Set up or bind its Extensions and restart their assistants."
	return out, nil
}

func pbxJoinCLI(ctx context.Context, home string, args []string, out io.Writer) error {
	if len(args) < 2 {
		return errors.New(pbxHelp)
	}
	verb := args[0]
	r := pbxRequest{Op: "join-" + verb, Line: args[1]}
	args = args[2:]
	switch verb {
	case "status":
	case "archive":
		args, r.Call = takeFlag(args, "--call", "")
	case "resume", "cancel":
		args, r.Expect = takeFlag(args, "--expect", "")
		if !digestHex(r.Expect) {
			return errors.New("select the reviewed pending plan")
		}
	case "review", "apply":
		args, r.ClientDir = takeFlag(args, "--dir", "")
		if r.ClientDir == "" {
			return errors.New("choose the enrolled member with --dir")
		}
		var err error
		r.ClientDir, err = filepath.Abs(r.ClientDir)
		if err != nil {
			return err
		}
		if verb == "apply" {
			args, r.Expect = takeFlag(args, "--expect", "")
			if !digestHex(r.Expect) {
				return errors.New("review first; apply with --expect PLAN")
			}
		}
		r.Mappings = map[string]string{}
		for len(args) >= 2 && args[0] == "--map" {
			from, to, ok := strings.Cut(args[1], "=")
			if !ok || !bayName(from) || !bayName(to) || r.Mappings[from] != "" {
				return errors.New("expected unique --map extension=actor")
			}
			r.Mappings[from] = to
			args = args[2:]
		}
	default:
		return errors.New(pbxHelp)
	}
	if len(args) > 0 {
		return errors.New(pbxHelp)
	}
	if _, err := pbxStart(ctx, home, "line-cutover"); err != nil {
		return err
	}
	key, err := pbxAdminKey(home, false)
	if err != nil {
		return err
	}
	resp, err := pbxRPC(ctx, "/v2/admin", key, &r)
	if err == nil {
		fmt.Fprintln(out, resp.Message)
	}
	return err
}
