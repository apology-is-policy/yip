package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrvault"
)

// The authenticated local admin socket owns the unlocked workstation vault.
// Extensions use their existing per-actor RPCs and never receive a vault handle.
type pbxWorkstation struct {
	mu       sync.Mutex
	vault    *ldrvault.Session
	status   pbxReply
	lifetime context.Context
	cancel   context.CancelFunc
}

func (w *pbxWorkstation) context(ctx context.Context) context.Context {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.vault == nil {
		return ctx
	}
	return ldrclient.WithWorkstationVault(ctx, w.vault)
}

// Closing an unlocked workstation interrupts this credential's authenticated
// long poll. Other PBX Lines keep their existing connections.
func (w *pbxWorkstation) subscription(ctx context.Context, member string) (context.Context, func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.vault == nil || member != w.status.WorkstationMember {
		return ctx, func() {}
	}
	ctx, cancel := context.WithCancel(ldrclient.WithWorkstationVault(ctx, w.vault))
	stop := context.AfterFunc(w.lifetime, cancel)
	return ctx, func() { stop(); cancel() }
}

func activeWorkstation(dir string, vault *ldrvault.Session) (pbxReply, error) {
	raw, ok, err := vault.ReadState("pending-team-join")
	if err != nil {
		return pbxReply{}, err
	}
	var j teamJoin
	if !ok || json.Unmarshal(raw, &j) != nil || j.Status != "Active" || !bayName(j.Invitation.LineName) || !bayName(j.Actor) {
		return pbxReply{}, errors.New("workstation enrollment is incomplete")
	}
	member, err := filepath.EvalSymlinks(filepath.Join(dir, fmt.Sprintf("member-%x-%x", j.Credential.Ref.Line, j.Credential.Ref.CredID)))
	if err != nil {
		return pbxReply{}, err
	}
	return pbxReply{Message: "Unlocked", WorkstationLine: j.Invitation.LineName, WorkstationActor: j.Actor, WorkstationMember: member, WorkstationDescriptorSHA256: fmt.Sprintf("%x", sha256.Sum256(j.Invitation.Descriptor))}, nil
}

func (w *pbxWorkstation) operation(ctx context.Context, home string, r pbxRequest) (pbxReply, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch r.Op {
	case "workstation-unlock":
		defer clear(r.Data)
		var loc teamVaultLocation
		dir := filepath.Join(home, "team-board")
		if err := wizardLoad(filepath.Join(dir, "workstation-location.json"), &loc); err != nil {
			return pbxReply{}, err
		}
		if loc.Path != filepath.Join(dir, "workstation.vault") || len(loc.ID) != 16 {
			return pbxReply{}, errors.New("unexpected workstation vault location")
		}
		if w.vault != nil {
			if !bytes.Equal(w.vault.Info().VaultID, loc.ID) {
				return pbxReply{}, errors.New("another workstation is unlocked")
			}
			return w.status, nil
		}
		vault, err := ldrvault.Unlock(loc.Path, ldrvault.Expect{Role: ldrvault.RoleWorkstation, VaultID: loc.ID}, r.Data)
		if err != nil {
			return pbxReply{}, err
		}
		reply, err := activeWorkstation(dir, vault)
		if err != nil {
			_ = vault.Lock(context.Background())
			return pbxReply{}, err
		}
		w.vault, w.status = vault, reply
		w.lifetime, w.cancel = context.WithCancel(context.Background())
	case "workstation-lock":
		if w.vault != nil {
			w.cancel()
			if err := w.vault.Lock(ctx); err != nil {
				return pbxReply{}, err
			}
			w.vault = nil
			w.status = pbxReply{}
		}
	case "workstation-status":
	default:
		return pbxReply{}, errors.New("unknown workstation operation")
	}
	if w.vault == nil {
		return pbxReply{Message: "Locked"}, nil
	}
	return w.status, nil
}
