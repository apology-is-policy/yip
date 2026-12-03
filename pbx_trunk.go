package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/apology-is-policy/yip/internal/pbxipc"
	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
)

func pbxLineID(id string) bool {
	return len(id) >= 32 && len(id) <= 128 && pbxHex(id, len(id)/2)
}
func pbxRemoteCarrier(carrier string) bool {
	return carrier == ldrcrypto.SessionBindingTLS13Exporter || carrier == ldrcrypto.SessionBindingWSTLS13Exporter
}
func checkTrunkPath(path string) error {
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(path) || canonical != path {
		return errors.New("Trunk member directory moved; check its registered path")
	}
	return pbxipc.CheckHome(path)
}

func pbxCheckMembership(cl *ldrclient.Client, dir string) error {
	st, _, err := validateLDRClientAndActor(cl, dir, "", "")
	if err != nil {
		return err
	}
	cred := cl.State().Line.Credentials[st.CredID]
	if st.DirKind != ldrclient.DirKindMember || cred == nil || cred.Revoked || st.KeyEpoch <= 0 || !slices.Contains(st.HasEpochKeys, uint64(st.KeyEpoch)) {
		return errors.New("the Trunk needs an enrolled member with an active reader epoch")
	}
	return nil
}

func (p *pbxService) connectTrunk(ctx context.Context, dir string, line pbxLine, req pbxRequest) (pbxReply, error) {
	if !filepath.IsAbs(req.ClientDir) {
		return pbxReply{}, errors.New("choose an absolute enrolled member directory")
	}
	path, err := filepath.EvalSymlinks(req.ClientDir)
	if err != nil {
		return pbxReply{}, err
	}
	if err = checkTrunkPath(path); err != nil {
		return pbxReply{}, err
	}
	if line.Name != "" && (line.ClientDir != path || line.Name != req.Line) {
		return pbxReply{}, errors.New("Line name already belongs to a different route")
	}
	cl, err := ldrclient.OpenObserver(ctx, path)
	if err != nil {
		return pbxReply{}, err
	}
	defer cl.Close()
	desc, digest, _, _ := cl.Descriptor()
	st := cl.Status()
	if !pbxRemoteCarrier(desc.RelayOrigin.SessionBinding) || st.DirKind != ldrclient.DirKindMember || !st.Activated {
		return pbxReply{}, errors.New("choose an activated member of a remote relay")
	}
	if line.Name == "" {
		line = pbxLine{Name: req.Line, ID: st.LineID, Descriptor: hex.EncodeToString(digest[:]), Credential: st.CredID, ClientDir: path, Extensions: map[string]pbxBinding{}}
	}
	if !pbxLineID(st.LineID) || line.ID != st.LineID || line.Credential != st.CredID || line.Descriptor != hex.EncodeToString(digest[:]) {
		return pbxReply{}, errors.New("enrolled member differs from the registered Trunk")
	}
	sess, err := cl.Dial(ctx, ldrcrypto.PrincipalCredential)
	if err != nil {
		return pbxReply{}, err
	}
	defer sess.Close()
	if _, err = cl.Sync(ctx, sess); err != nil {
		return pbxReply{}, err
	}
	if err = pbxCheckMembership(cl, path); err != nil {
		return pbxReply{}, err
	}

	// Only publication is global. Two simultaneous connects cannot register
	// the same credential under aliases and start competing subscriptions.
	p.publishMu.Lock()
	defer p.publishMu.Unlock()
	names, err := pbxLineNames(p.home)
	if err != nil {
		return pbxReply{}, err
	}
	if err = p.uniqueTrunkNames(names, line.Name, path, line.ID, line.Credential); err != nil {
		return pbxReply{}, err
	}
	if !slices.Contains(names, line.Name) {
		entries, err := os.ReadDir(dir)
		if err != nil && !os.IsNotExist(err) {
			return pbxReply{}, err
		}
		if len(entries) != 0 {
			return pbxReply{}, errors.New("Line directory contains an unfinished setup")
		}
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return pbxReply{}, err
	}
	line.Paused = false
	if err = writeState(pbxRegistry(dir), line); err != nil {
		return pbxReply{}, err
	}
	if err = wizardSyncDir(filepath.Dir(dir)); err != nil {
		return pbxReply{}, err
	}
	p.startTrunk(line)
	return pbxReply{LineID: line.ID, Message: "Trunk connected · " + line.Name}, nil
}

func (p *pbxService) uniqueTrunk(localName, path, id, cred string) error {
	names, err := pbxLineNames(p.home)
	if err != nil {
		return err
	}
	return p.uniqueTrunkNames(names, localName, path, id, cred)
}

// The caller holds publishMu through the subsequent registry publication.
func (p *pbxService) uniqueTrunkNames(names []string, localName, path, id, cred string) error {
	var err error
	for _, name := range names {
		if name == localName {
			continue
		}
		var other pbxLine
		if err = wizardLoad(pbxRegistry(filepath.Join(p.home, "lines", name)), &other); err != nil {
			return err
		}
		if other.ClientDir != "" && (other.ClientDir == path || (other.ID == id && other.Credential == cred)) {
			return fmt.Errorf("workstation already connected as %s", name)
		}
	}
	return nil
}

type pbxTrunk struct {
	registers ldrrelay.RegisterCursor
	tags      map[string]string
	changed   chan struct{}
	cancel    context.CancelFunc
	done      chan struct{}
	mu        sync.RWMutex
	ready     bool
	detail    string
}

func (t *pbxTrunk) status() (bool, string) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.ready, t.detail
}

// Tags are addressed invalidation hints. Payloads and read receipts always
// come from the durable replica, including after a process or session restart.
func (t *pbxTrunk) publish(tags map[string]string, detail string, registers ldrrelay.RegisterCursor) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ready := tags != nil
	if ready != t.ready || !maps.Equal(tags, t.tags) {
		close(t.changed)
		t.changed = make(chan struct{})
	}
	t.ready, t.detail, t.tags, t.registers = ready, detail, tags, registers
}

func (t *pbxTrunk) wait(ctx context.Context, ext, expect string) (string, error) {
	if t == nil {
		return "", errors.New("Trunk disconnected")
	}
	deadline := time.NewTimer(15 * time.Second)
	defer deadline.Stop()
	for {
		t.mu.RLock()
		tag, live := t.tags[ext]
		changed, ready := t.changed, t.ready
		t.mu.RUnlock()
		if !ready || !live {
			return "", errors.New("Trunk or Extension unavailable")
		}
		if tag != expect {
			return tag, nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-t.done:
			return "", errors.New("Trunk disconnected")
		case <-deadline.C:
			return tag, nil
		case <-changed:
		}
	}
}

func (p *pbxService) startTrunk(line pbxLine) {
	p.trunkMu.Lock()
	defer p.trunkMu.Unlock()
	if p.ctx.Err() != nil || p.trunks[line.Name] != nil {
		return
	}
	ctx, cancel := context.WithCancel(p.ctx)
	t := &pbxTrunk{cancel: cancel, done: make(chan struct{}), detail: "connecting", changed: make(chan struct{})}
	p.trunks[line.Name] = t
	line.Extensions = nil // binding changes are independent of the shared subscription.
	go func() {
		defer close(t.done)
		delay := 250 * time.Millisecond
		for ctx.Err() == nil {
			started := time.Now()
			attempt, done := p.workstation.subscription(ctx, line.ClientDir)
			err := t.subscribe(attempt, line)
			done()
			if time.Since(started) >= ldrrelay.MaxLineWait {
				delay = 250 * time.Millisecond
			}
			t.publish(nil, "reconnecting · "+err.Error(), ldrrelay.RegisterCursor{})
			if sleepContext(ctx, delay/2+time.Duration(rand.Int64N(int64(delay/2)))) != nil {
				return
			}
			delay = min(10*time.Second, delay*2)
		}
	}()
}
func (p *pbxService) trunk(name string) *pbxTrunk {
	p.trunkMu.Lock()
	defer p.trunkMu.Unlock()
	return p.trunks[name]
}
func (p *pbxService) stopTrunk(name string) {
	p.trunkMu.Lock()
	t := p.trunks[name]
	delete(p.trunks, name)
	p.trunkMu.Unlock()
	if t != nil {
		t.cancel()
		<-t.done
	}
}
func (p *pbxService) restoreTrunks() error {
	base := filepath.Join(p.home, "lines")
	entries, err := os.ReadDir(base)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		var line pbxLine
		err := wizardLoad(pbxRegistry(filepath.Join(base, entry.Name())), &line)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !line.valid(entry.Name()) {
			fmt.Fprintf(os.Stderr, "yip PBX: cannot restore Line %q: invalid registry\n", entry.Name())
			continue
		}
		if line.ClientDir != "" && !line.Paused {
			p.startTrunk(line)
		}
	}
	return nil
}

// The session belongs to this worker. Release the replica lock before parking
// so local acknowledgements and outgoing calls can progress on other sessions.
func (t *pbxTrunk) subscribe(ctx context.Context, line pbxLine) error {
	var sess *ldrrelay.SessionClient
	defer func() {
		if sess != nil {
			sess.Close()
		}
	}()
	var cursor ldrrelay.RegisterCursor
	for {
		seq, err := func() (uint64, error) {
			attempt, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			cl, err := openPBXReplica(attempt, "", line, ldrclient.OpenObserver)
			if err != nil {
				return 0, err
			}
			defer cl.Close()
			if sess == nil {
				sess, err = cl.Dial(attempt, ldrcrypto.PrincipalCredential)
				if err != nil {
					return 0, err
				}
			}
			if _, err = cl.Sync(attempt, sess); err != nil {
				return 0, err
			}
			if err = pbxCheckMembership(cl, line.ClientDir); err != nil {
				return 0, err
			}
			if _, err = cl.ScanDelivery(); err != nil {
				return 0, err
			}
			tags := make(map[string]string)
			for _, a := range cl.ListActors() {
				if a.Live && a.Cred == line.Credential {
					tags[a.ID] = "idle"
				}
			}
			for _, n := range cl.DeliverableNotices() {
				tags[n.Actor] = n.ID
			}
			detail := "connected · shared wait"
			if !sess.SupportsLineWait() {
				detail = "connected · polling"
			}
			t.publish(tags, detail, cursor)
			return cl.Status().CheckpointSeq, nil
		}()
		if err != nil {
			return err
		}
		if !sess.SupportsLineWait() {
			if err = sleepContext(ctx, time.Second); err != nil {
				return err
			}
			continue
		}
		wait, cancel := context.WithTimeout(ctx, ldrrelay.MaxLineWait+5*time.Second)
		hint, err := sess.WaitLine(wait, seq, cursor, ldrrelay.MaxLineWait)
		cancel()
		if err != nil {
			return err
		}
		cursor = hint.Registers
		// Only Sync can advance the durable verified checkpoint.
	}
}

func (p *pbxService) trunkDeliveries(ctx context.Context, line pbxLine, ext string) ([]pbxNotice, error) {
	t := p.trunk(line.Name)
	if t == nil {
		return nil, errors.New("Trunk disconnected")
	}
	// The common idle tick reads only the verified subscriber view. A
	// nonempty inbox is rechecked against durable receipts and actor ownership.
	t.mu.RLock()
	idle := t.ready && t.tags[ext] == "idle"
	t.mu.RUnlock()
	if idle {
		return nil, nil
	}
	cl, err := openPBXReplica(ctx, "", line, ldrclient.OpenObserver)
	if err != nil {
		return nil, err
	}
	defer cl.Close()
	if ready, status := t.status(); !ready {
		return nil, fmt.Errorf("Trunk %s", status)
	}
	if err = pbxCheckMembership(cl, line.ClientDir); err != nil {
		return nil, err
	}
	actor := cl.State().Line.Actors[ext]
	if actor == nil || !actor.Live || actor.Cred != line.Credential {
		return nil, errors.New("Extension no longer owns a live actor")
	}
	return pbxActorNotices(cl, line.ID, ext), nil
}

func (line pbxLine) valid(name string) bool {
	return line.Name == name && validComponent(name) && pbxLineID(line.ID) && pbxHex(line.Descriptor, 32) && pbxHex(line.Credential, 32) && line.Extensions != nil
}

func (p *pbxService) waitTrunks() {
	// Called after cancel and after the API has drained; no new workers start.
	p.trunkMu.Lock()
	defer p.trunkMu.Unlock()
	for _, t := range p.trunks {
		<-t.done
	}
}
