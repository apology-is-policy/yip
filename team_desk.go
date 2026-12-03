package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/apology-is-policy/yip/internal/sealfile"
	"github.com/apology-is-policy/yip/ldrcard"
	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
	"github.com/apology-is-policy/yip/ldrvault"
)

// Recovery for the joining desk belongs to its workstation vault. It has
// neither an operator key nor a way to approve a request.
type teamJoin struct {
	Local                            bool
	Card                             ldrcard.RedCard
	Invitation                       wizardInvitation
	Credential                       ldrvault.CredentialInfo
	Actor                            string
	Request, Envelope, ProofEnvelope []byte
	Digest                           [32]byte
	Status                           string
}

func (b *teamBoard) closeDesk() {
	clear(b.workstationPassword)
	b.workstationPassword = nil
	b.runningDesk = pbxReply{}
	if b.desk != nil {
		_ = b.desk.Lock(context.Background())
		b.desk = nil
	}
	b.join = teamJoin{}
}
func (b *teamBoard) deskVault() string { return filepath.Join(b.dir, "workstation.vault") }
func (b *teamBoard) deskPage() teamBoardPage {
	p := teamBoardPage{Title: "Workstation and cards", Unlocked: b.admin != nil}
	if b.page == "desk-runtime" {
		p.Detail = "Workstation unlocked · " + b.runningDesk.WorkstationLine + "\nAssistant  " + b.runningDesk.WorkstationActor + "\n\nThis workstation supports one team Line. Closing Switchboard keeps your PBX connected. Lock workstation to stop use of its keys."
		p.ExtensionLine, p.ExtensionName = b.runningDesk.WorkstationLine, b.runningDesk.WorkstationActor
		p.button("@assistant", "Set up assistant")
		p.button("desk-lock-runtime", "Lock workstation")
		p.button("desk-close", "Close")
		return p
	}
	if b.desk == nil {
		exists, err := wizardExists(b.deskVault())
		if err != nil {
			p.Error = err.Error()
			return p
		}
		if exists {
			p.Detail = "Unlock your workstation vault to join or resume a Line."
			p.field("Workstation password", "", true)
			p.button("desk-unlock", "Unlock workstation")
		} else {
			p.Detail = fmt.Sprintf("This vault holds this workstation’s membership keys. Choose a password of at least %d characters.", ldrvault.MinPasswordChars)
			p.field("New workstation password", "", true)
			p.field("Repeat password", "", true)
			p.button("desk-create", "Create workstation vault")
		}
	} else if b.page == "desk-review" {
		inv := b.join.Invitation
		desc, _, err := inv.validate()
		if err != nil {
			p.Error = err.Error()
			return p
		}
		p.Detail = fmt.Sprintf("Relay  %s\nLine  %x\nWorkstation  %s\nUp to %d assistants · Receives encrypted conversations: %t", desc.RelayOrigin.URL, desc.LineID, inv.Namespace, inv.Limit, inv.Reader)
		p.field("First assistant name", inv.Namespace, false)
		p.button("desk-request", "Request to join")
	} else if b.join.Status == "Active" {
		p.button("desk-connect", "Connect workstation PBX")
		p.Detail = fmt.Sprintf("Active on the Line as %s. This workstation owns the assistant %s and has verified its encryption key.", b.join.Invitation.Namespace, b.join.Actor)
	} else if b.join.Local && b.join.Status != "" {
		p.Detail = "Workstation  " + b.join.Invitation.Namespace + "\nAssistant  " + b.join.Actor + "\nStatus  " + b.join.Status
		if b.join.Status == "Activation pending" {
			p.button("desk-activate", "Activate workstation")
			p.Poll = "desk-activate"
		} else if b.admin != nil {
			p.button("desk-self-resume", "Finish adding this desk")
		}
	} else if invitationEnded(b.join.Status) {
		p.Detail = b.join.Status + ". Ask the operator for a fresh invitation. You can open it with this workstation vault."
		p.button("desk-another", "Open another card")
	} else if b.join.Status == "Checking membership" {
		p.Detail = "The card closed after your proof was sent. Check whether the operator finished enrollment. Your keys and proof are saved."
		p.button("desk-check", "Check enrollment")
	} else if b.join.Status != "" {
		p.Detail = fmt.Sprintf("Workstation  %s\nAssistant  %s\nStatus  %s\n\nTell your operator this workstation code by a trusted channel:\n%s", b.join.Invitation.Namespace, b.join.Actor, b.join.Status, wizardCode(b.join.Digest))
		p.button("desk-check", "Check progress")
		p.Poll = "desk-check"
	} else {
		p.Detail = "Open the invitation file and enter the string your operator sent separately."
		p.field("Red card file", "", false)
		p.field("Card string", "", true)
		p.button("desk-inspect", "Review invitation")
	}
	p.button("desk-close", "Close workstation")
	if b.admin != nil {
		p.button("lock", "Lock admin")
	}
	return p
}

func putTeamJoin(tx *ldrvault.Tx, j teamJoin) error {
	raw, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return tx.PutState("pending-team-join", raw)
}

const (
	cardWithdrawn   = "Invitation declined or withdrawn"
	cardClaimed     = "Invitation already claimed by another workstation"
	cardUnavailable = "Invitation expired or no longer available"
)

func invitationEnded(s string) bool {
	return s == cardWithdrawn || s == cardClaimed || s == cardUnavailable
}

// These are terminal replies for this request, from the pinned relay. A
// missing slot after proof is ambiguous: membership may already be committed.
func endedInvitation(status int, rep ldrrelay.PairStatusReply, proof bool) string {
	switch {
	case status == http.StatusGone && rep.Class == ldrcore.Rejected && rep.Code == "cancelled":
		return cardWithdrawn
	case status == http.StatusConflict && rep.Class == ldrcore.Rejected && rep.Code == "already_claimed" && !proof:
		return cardClaimed
	case status == http.StatusNotFound && rep.Class == ldrcore.ClassAdmission && rep.Code == "pair_not_found":
		if proof {
			return "Checking membership"
		}
		return cardUnavailable
	}
	return ""
}

func fetchCardInvitation(ctx context.Context, c ldrcard.RedCard) (wizardInvitation, error) {
	var inv wizardInvitation
	t, err := ldrclient.ParsePairTicket(c.Ticket)
	if err != nil {
		return inv, err
	}
	pm, err := t.DeriveMaterial()
	if err != nil {
		return inv, err
	}
	pc, err := ldrrelay.DialPairClient(ctx, t.Origin, t.LineID, pm.SlotID, pm.Signer)
	if err != nil {
		return inv, err
	}
	defer pc.Close()
	status, rep, err := pc.Fetch(ctx)
	if err != nil {
		return inv, err
	}
	if msg := endedInvitation(status, rep, false); msg != "" {
		return inv, errors.New(msg + ". Ask the operator for a new card.")
	}
	if status != http.StatusOK || rep.Class != "ok" || rep.ExpiresMS != c.ExpiresMS {
		return inv, errors.New("the relay could not confirm this invitation; ask the operator whether it is still open")
	}
	if rep.HasRequest || rep.State != ldrrelay.PairStateOpen {
		return inv, errors.New("this card has already been used; ask the operator for a new card")
	}
	raw, err := pm.Open(ldrclient.PairStepInvitation, rep.Invitation)
	if err != nil {
		return inv, err
	}
	if err = wizardJSON(raw, &inv); err != nil {
		return inv, err
	}
	desc, _, err := inv.validate()
	if err != nil {
		return inv, err
	}
	var peer *[32]byte
	if hash, ok := pc.PeerSPKISHA256(); ok {
		peer = &hash
	}
	if err = t.VerifyDescriptorMatchesTicket(desc, peer); err != nil {
		return inv, err
	}
	if !bytes.Equal(c.CardID[:], inv.ID) || inv.Namespace != c.Grant.NamespaceID || inv.Limit != c.Grant.ActorLimit || inv.Reader != c.Grant.Reader || len(c.Grant.Capabilities) != 0 {
		return inv, errors.New("card differs from the signed invitation")
	}
	return inv, nil
}

func (b *teamBoard) deskAction(ctx context.Context, r teamBoardRequest) error {
	switch r.Action {
	case "desk-lock-runtime":
		if _, err := b.workstationRPC(ctx, pbxRequest{Op: "workstation-lock"}); err != nil {
			return err
		}
		b.closeDesk()
		b.page = "desk-cards"
		return nil
	case "desk-another":
		if !invitationEnded(b.join.Status) {
			return errors.New("this request can still be active")
		}
		// The relay closed this request before admitting it. Discard only
		// this request and its unused credential in one vault transaction.
		if err := b.desk.Update(func(tx *ldrvault.Tx) error {
			if err := tx.RemoveCredential(b.join.Credential.Ref); err != nil {
				return err
			}
			return tx.DeleteState("pending-team-join")
		}); err != nil {
			return err
		}
		b.join = teamJoin{}
		b.page = "desk-cards"
		return nil
	case "desk-connect":
		return b.connectDesk(ctx, b.join)
	case "desk-create", "desk-unlock":
		if err := b.openDeskVault(r.Action, r.Values); err != nil {
			return err
		}
		if b.join.Status == "Active" {
			return b.connectDesk(ctx, b.join)
		}
		return nil
	case "desk-inspect":
		file, err := wizardRead(expandTeamPath(strings.TrimSpace(r.Values[0])))
		if err != nil {
			return err
		}
		card, err := ldrcard.OpenRed(file, r.Values[1])
		if errors.Is(err, sealfile.ErrStringFormat) || errors.Is(err, sealfile.ErrStringMistyped) {
			return errors.New("check the card string from the operator and enter it again")
		}
		if errors.Is(err, ldrcard.ErrNotOpened) {
			return errors.New("this file and card string do not open together; check both with the operator")
		}
		if err != nil {
			return err
		}
		inv, err := fetchCardInvitation(ctx, card)
		if err != nil {
			return err
		}
		b.join = teamJoin{Card: card, Invitation: inv}
		b.page = "desk-review"
		return nil
	case "desk-request":
		j := b.join
		actor := strings.TrimSpace(r.Values[0])
		if !bayName(actor) {
			return errors.New("enter a lowercase assistant name")
		}
		if err := b.makeDeskCredential(j, actor); err != nil {
			return err
		}
		b.page = "desk-cards"
	case "desk-activate":
		return b.activateDesk(ctx, b.join)
	case "desk-self-resume":
		return b.admitThisDesk(ctx, b.current())
	case "desk-check":
	default:
		return errors.New("unknown workstation action")
	}
	j := b.join
	if j.Status == "Activation pending" || j.Status == "Checking membership" {
		return b.activateDesk(ctx, j)
	}
	t, err := ldrclient.ParsePairTicket(j.Card.Ticket)
	if err != nil {
		return err
	}
	pm, err := t.DeriveMaterial()
	if err != nil {
		return err
	}
	if j.Status == "Preparing request" {
		e := b.signDeskRequest(&j)
		if e != nil {
			return e
		}
		j.Envelope, e = pm.Seal(ldrclient.PairStepRequest, j.Request)
		if e != nil {
			return e
		}
		j.Status = "Sending request"
		if e = b.desk.Update(func(tx *ldrvault.Tx) error { return putTeamJoin(tx, j) }); e != nil {
			return e
		}
		b.join = j
	}
	pc, err := ldrrelay.DialPairClient(ctx, t.Origin, t.LineID, pm.SlotID, pm.Signer)
	if err != nil {
		return err
	}
	defer pc.Close()
	var status int
	var rep ldrrelay.PairStatusReply
	if j.Status == "Sending request" {
		status, rep, err = pc.SubmitRequest(ctx, j.Envelope)
	} else {
		status, rep, err = pc.Poll(ctx, 0, 0)
	}
	if err != nil {
		return err
	}
	if reason := endedInvitation(status, rep, len(j.ProofEnvelope) > 0); reason != "" {
		j.Status = reason
		if err = b.desk.Update(func(tx *ldrvault.Tx) error { return putTeamJoin(tx, j) }); err != nil {
			return err
		}
		b.join = j
		if reason == "Checking membership" {
			return b.activateDesk(ctx, j)
		}
		return nil
	}
	if status != http.StatusOK || rep.Class != "ok" {
		return fmt.Errorf("the relay could not confirm this request (%s); check progress to retry", rep.Code)
	}
	binding := sha256.Sum256(j.Envelope)
	if rep.ExpiresMS != t.ExpiresMS || !rep.HasRequest || rep.RequestSHA256 != binding {
		return errors.New("the relay has a different workstation request for this card")
	}
	switch rep.State {
	case ldrrelay.PairStateRequested:
		j.Status = "Waiting for operator review"
	case ldrrelay.PairStateChallenged:
		if len(j.ProofEnvelope) == 0 {
			raw, e := pm.Open(ldrclient.PairStepChallenge, rep.Challenge)
			if e != nil {
				return e
			}
			ch, e := ldrclient.DecodeJoinChallenge(raw)
			if e != nil {
				return e
			}
			req, d, e := ldrclient.DecodeJoinRequest(j.Request)
			if e != nil || d != j.Digest {
				return errors.New("saved workstation request could not be verified")
			}
			op, e := ldrrelay.ParseKeyToken(j.Invitation.Operator)
			if e != nil {
				return e
			}
			cred, e := b.desk.Credential(j.Credential.Ref)
			if e != nil {
				return e
			}
			proof, e := cred.RespondJoinChallenge(op, req, ch)
			if e != nil {
				return e
			}
			raw, e = ldrclient.EncodeJoinProof(proof)
			if e != nil {
				return e
			}
			j.ProofEnvelope, e = pm.Seal(ldrclient.PairStepProof, raw)
			if e != nil {
				return e
			}
			if e = b.desk.Update(func(tx *ldrvault.Tx) error { return putTeamJoin(tx, j) }); e != nil {
				return e
			}
			b.join = j
		}
		status, rep, err = pc.SubmitProof(ctx, binding, j.ProofEnvelope)
		if err != nil {
			return err
		}
		if status != http.StatusOK || rep.Class != "ok" || rep.RequestSHA256 != binding {
			return errors.New("the relay has not confirmed the proof; check again")
		}
		j.Status = "Proof delivered"
	case ldrrelay.PairStateProved, ldrrelay.PairStateAdmitting:
		j.Status = "Proof delivered"
	case ldrrelay.PairStateCompleted:
		receipt, e := pm.Open(ldrclient.PairStepComplete, rep.Complete)
		if e != nil || string(receipt) != fmt.Sprintf("%x\n", j.Digest) {
			return errors.New("the completion receipt differs from this workstation request")
		}
		j.Status = "Activation pending"
	default:
		return errors.New("the invitation is no longer waiting for this workstation")
	}
	if reflect.DeepEqual(b.join, j) {
		return nil
	}
	if err = b.desk.Update(func(tx *ldrvault.Tx) error { return putTeamJoin(tx, j) }); err == nil {
		b.join = j
	}
	if err == nil && j.Status == "Activation pending" {
		return b.activateDesk(ctx, j)
	}
	return err
}

func (b *teamBoard) openDeskVault(action string, values []string) error {
	var s *ldrvault.Session
	var err error
	locPath := filepath.Join(b.dir, "workstation-location.json")
	var loc teamVaultLocation
	if err = wizardLoad(locPath, &loc); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if action == "desk-create" {
		if len(loc.ID) > 0 {
			return errors.New("the previously registered workstation vault is missing; restore it before joining")
		}
		if values[0] != values[1] {
			return errors.New("the two passwords differ")
		}
		s, err = ldrvault.Create(b.deskVault(), ldrvault.RoleWorkstation, []byte(values[0]))
	} else {
		s, err = ldrvault.Unlock(b.deskVault(), ldrvault.Expect{Role: ldrvault.RoleWorkstation, VaultID: loc.ID}, []byte(values[0]))
	}
	if err != nil {
		return err
	}
	b.desk = s
	b.workstationPassword = []byte(values[0])
	err = writeState(locPath, teamVaultLocation{Path: b.deskVault(), ID: s.Info().VaultID})
	if err == nil {
		var raw []byte
		var ok bool
		raw, ok, err = s.ReadState("pending-team-join")
		if err == nil && ok {
			err = json.Unmarshal(raw, &b.join)
		}
	}
	if err != nil {
		b.closeDesk()
		return err
	}
	b.page = "desk-cards"
	return nil
}

func (b *teamBoard) makeDeskCredential(j teamJoin, actor string) error {
	desc, _, err := j.Invitation.validate()
	if err != nil {
		return err
	}
	j.Actor = actor
	j.Status = "Preparing request"
	err = b.desk.Update(func(tx *ldrvault.Tx) error {
		var e error
		j.Credential, e = tx.NewCredential(desc.LineID, ldrcrypto.AlgEd25519)
		if e != nil {
			return e
		}
		return putTeamJoin(tx, j)
	})
	if err != nil {
		return err
	}
	b.join = j
	return nil
}

func (b *teamBoard) signDeskRequest(j *teamJoin) error {
	desc, digest, e := j.Invitation.validate()
	if e != nil {
		return e
	}
	cred, e := b.desk.Credential(j.Credential.Ref)
	if e != nil {
		return e
	}
	req, e := ldrcrypto.SignJoinRequest(cred.Signer(), ldrcrypto.JoinRequest{RequestID: j.Invitation.ID, LineID: desc.LineID, Generation: desc.Generation, DescriptorDigest: digest, Grant: ldrcrypto.JoinGrant{NamespaceID: j.Invitation.Namespace, ActorLimit: j.Invitation.Limit, Reader: j.Invitation.Reader}, EncryptionKey: j.Credential.EncryptionKey})
	if e != nil {
		return e
	}
	j.Digest, e = ldrcrypto.VerifyJoinRequest(req)
	if e != nil {
		return e
	}
	j.Request, e = ldrclient.EncodeJoinRequest(req)
	if e != nil {
		return e
	}
	return nil
}
