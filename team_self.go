package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/apology-is-policy/yip/ldrcard"
	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
	"github.com/apology-is-policy/yip/ldrvault"
)

func (b *teamBoard) selfDeskPage(p *teamBoardPage) {
	host, _ := os.Hostname()
	host, _, _ = strings.Cut(strings.ToLower(host), ".")
	if !bayName(host) {
		host = "my-desk"
	}
	p.Title = "Add this desk"
	p.Detail = "Join this Line with a separate workstation credential. The administrator vault will approve this desk directly."
	p.field("Workstation name", host, false)
	p.field("First assistant name", host, false)
	if b.desk == nil {
		exists, err := wizardExists(b.deskVault())
		if err != nil {
			p.Error = err.Error()
			return
		}
		if exists {
			p.field("Workstation password", "", true)
		} else {
			p.field("New workstation password (12 or more characters)", "", true)
			p.field("Repeat password", "", true)
		}
	}
	p.button("add-self", "Add this desk")
}

func onlyTeamMembership(line string) error {
	return fmt.Errorf("this workstation already belongs to %s. This version supports one team Line per workstation. Open Workstation and cards to use it", line)
}

func (b *teamBoard) addThisDesk(ctx context.Context, l teamBoardLine, values []string) error {
	name, actor := strings.TrimSpace(values[0]), strings.TrimSpace(values[1])
	if !bayName(name) || !bayName(actor) {
		return errors.New("enter lowercase workstation and assistant names")
	}
	if b.desk == nil {
		action := "desk-unlock"
		if len(values) == 4 {
			action = "desk-create"
		}
		if err := b.openDeskVault(action, values[2:]); err != nil {
			return err
		}
	}
	if b.join.Status == "Active" {
		if !bytes.Equal(b.join.Invitation.Descriptor, l.Descriptor) {
			b.page = "desk-cards"
			return onlyTeamMembership(b.join.Invitation.LineName)
		}
		return b.connectDesk(ctx, b.join)
	}
	if b.join.Status != "" {
		if !b.join.Local || !bytes.Equal(b.join.Invitation.Descriptor, l.Descriptor) || b.join.Invitation.Namespace != name || b.join.Actor != actor {
			return errors.New("this workstation has another enrollment in progress; open Workstation and cards to view it")
		}
	} else {
		id, err := ldrcard.NewCardID()
		if err != nil {
			return err
		}
		tok, err := ldrrelay.KeyToken(l.Operator)
		if err != nil {
			return err
		}
		inv := wizardInvitation{Version: 2, LineName: l.Name, ID: id[:], Descriptor: l.Descriptor, Operator: tok, Namespace: name, Limit: 4, Reader: true}
		g, err := b.admin.Approve(l.ID, l.Operator, ldrvault.Scope{Purposes: []string{invitePurpose}, Max: 1})
		if err != nil {
			return err
		}
		err = inv.sign(g)
		g.Close()
		if err != nil {
			return err
		}
		if err = b.makeDeskCredential(teamJoin{Local: true, Invitation: inv}, actor); err != nil {
			return err
		}
	}
	return b.admitThisDesk(ctx, l)
}

func (b *teamBoard) admitThisDesk(ctx context.Context, l teamBoardLine) error {
	j := b.join
	if b.admin == nil || !j.Local || !bytes.Equal(j.Invitation.Descriptor, l.Descriptor) {
		return errors.New("open Add this desk from the administrator of the original Line")
	}
	if err := b.prepareReader(ctx, l); err != nil {
		return err
	}
	l = b.current()
	if len(j.Request) == 0 {
		if err := b.signDeskRequest(&j); err != nil {
			return err
		}
		j.Status = "Admitting this desk"
		if err := b.desk.Update(func(tx *ldrvault.Tx) error { return putTeamJoin(tx, j) }); err != nil {
			return err
		}
		b.join = j
	}
	req, d, err := ldrclient.DecodeJoinRequest(j.Request)
	if err != nil || d != j.Digest {
		return errors.New("saved request differs from this workstation")
	}
	cred, err := b.desk.Credential(j.Credential.Ref)
	if err != nil {
		return err
	}
	ch, secret, err := ldrcrypto.CreateJoinChallenge(l.Operator, req)
	if err != nil {
		return err
	}
	defer clear(secret)
	proof, err := cred.RespondJoinChallenge(l.Operator, req, ch)
	if err != nil {
		return err
	}
	if err = b.commitMembership(ctx, l, req, ch, secret, proof); err != nil {
		return err
	}
	if err = b.activateMembership(ctx, l, req); err != nil {
		return err
	}
	j.Status = "Activation pending"
	if err = b.desk.Update(func(tx *ldrvault.Tx) error { return putTeamJoin(tx, j) }); err != nil {
		return err
	}
	b.join = j
	b.page = "desk-cards"
	return b.activateDesk(ctx, j)
}
