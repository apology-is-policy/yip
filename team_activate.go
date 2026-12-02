package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/apology-is-policy/yip/internal/pbxipc"
	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
	"github.com/apology-is-policy/yip/ldrvault"
)

func (b *teamBoard) memberDir(j teamJoin) string {
	return filepath.Join(b.dir, fmt.Sprintf("member-%x-%x", j.Credential.Ref.Line, j.Credential.Ref.CredID))
}

// Activation also works when the pairing slot has expired. Only the signed,
// replayed enrollment and the workstation's own epoch wrap can make it active.
func (b *teamBoard) activateDesk(ctx context.Context, j teamJoin) error {
	req, d, err := ldrclient.DecodeJoinRequest(j.Request)
	if err != nil || d != j.Digest || j.Credential.Ref.CredID != req.CredID {
		return errors.New("the workstation's saved enrollment evidence does not match")
	}
	dir := b.memberDir(j)
	err = wizardInitDir(dir, func(tmp string) error {
		cl, e := ldrclient.InitClientDir(ldrclient.InitDirOptions{Dir: tmp, DirKind: ldrclient.DirKindMember, SignedDescriptor: j.Invitation.Descriptor, Vault: b.desk, VaultCredential: &j.Credential.Ref, ExpectedGrant: &req.Grant, ExpectedJoinReq: req.RequestID, ExpectedJoinReqDigest: &d})
		if e == nil {
			e = cl.Close()
		}
		return e
	})
	if err != nil {
		return err
	}
	ctx = ldrclient.WithWorkstationVault(ctx, b.desk)
	cl, err := ldrclient.OpenClientWait(ctx, dir)
	if err != nil {
		return err
	}
	defer cl.Close()
	if !bytes.Equal(cl.SignedDescriptor(), j.Invitation.Descriptor) {
		return errors.New("this workstation checkpoint belongs to a different Line")
	}
	sc, err := cl.Dial(ctx, ldrcrypto.PrincipalCredential)
	if err != nil {
		return err
	}
	defer sc.Close()
	if err = cl.VerifyEnrollmentAndActivate(ctx, sc); err != nil {
		return err
	}
	if err = cl.PrepareForMutation(ctx, sc, ldrcrypto.PrincipalCredential); err != nil {
		return err
	}
	action := "actor_declare:" + j.Actor
	for _, pending := range cl.OutboxSnapshot() {
		if pending.Action == action && pending.Status == ldrcore.OutPending {
			rep, e := cl.Send(ctx, sc, pending.OpID)
			if e != nil {
				return e
			}
			if rep.Outcome.Kind != ldrcore.Committed {
				return fmt.Errorf("assistant declaration returned %s", rep.Code)
			}
			if _, e = cl.Sync(ctx, sc); e != nil {
				return e
			}
		}
	}
	a := cl.State().Line.Actors[j.Actor]
	if a == nil {
		if _, err = cl.SubmitActorDeclare(ctx, sc, j.Actor, req.Grant.NamespaceID); err != nil {
			return err
		}
		a = cl.State().Line.Actors[j.Actor]
	}
	if a == nil || !a.Live || a.Cred != ldrrelay.CredToken(req.CredID) {
		return errors.New("the assistant name is already held or retired on this Line")
	}
	j.Status = "Active"
	if err = b.desk.Update(func(tx *ldrvault.Tx) error { return putTeamJoin(tx, j) }); err != nil {
		return err
	}
	b.join = j
	b.page = "desk-cards"
	if err = cl.Close(); err != nil {
		return err
	}
	return b.connectDesk(ctx, j)
}

func (b *teamBoard) workstationRPC(ctx context.Context, req pbxRequest) (pbxReply, error) {
	home, err := pbxipc.Home()
	if err != nil {
		return pbxReply{}, err
	}
	key, err := pbxAdminKey(home, false)
	if err != nil {
		return pbxReply{}, err
	}
	return pbxRPC(ctx, "/v2/admin", key, &req)
}

func (b *teamBoard) connectDesk(ctx context.Context, j teamJoin) error {
	home, err := pbxipc.Home()
	if err != nil {
		return err
	}
	if _, err = pbxStart(ctx, home, "team-workstation"); err != nil {
		return err
	}
	if b.desk != nil {
		if err = b.desk.Lock(ctx); err != nil {
			return err
		}
		b.desk = nil
	}
	pw := b.workstationPassword
	defer clear(pw)
	b.workstationPassword = nil
	reply, err := b.workstationRPC(ctx, pbxRequest{Op: "workstation-unlock", Data: pw})
	if err != nil {
		return err
	}
	if reply.WorkstationLine != j.Invitation.LineName || reply.WorkstationActor != j.Actor {
		return errors.New("the unlocked workstation belongs to a different enrollment")
	}
	return b.finishDesk(ctx, reply)
}

// A crash between the vault handover and Extension registration resumes from
// the authenticated PBX's enrollment. An already configured Line needs no dial.
func (b *teamBoard) finishDesk(ctx context.Context, reply pbxReply) error {
	home, err := pbxipc.Home()
	if err != nil {
		return err
	}
	var current pbxLine
	err = wizardLoad(pbxRegistry(filepath.Join(home, "lines", reply.WorkstationLine)), &current)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && (current.ClientDir != reply.WorkstationMember || !current.valid(reply.WorkstationLine)) {
		return errors.New("this Line name already belongs to another route")
	}
	if errors.Is(err, os.ErrNotExist) {
		if _, err = b.workstationRPC(ctx, pbxRequest{Op: "connect", Line: reply.WorkstationLine, ClientDir: reply.WorkstationMember}); err != nil {
			return err
		}
	}
	if _, exists := current.Extensions[reply.WorkstationActor]; !exists {
		_, err = b.workstationRPC(ctx, pbxRequest{Op: "add", Line: reply.WorkstationLine, Ext: reply.WorkstationActor})
	}
	if err != nil {
		return err
	}
	b.runningDesk = reply
	b.page = "desk-runtime"
	return nil
}
