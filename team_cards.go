package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/apology-is-policy/yip/ldrcard"
	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
	"github.com/apology-is-policy/yip/ldrvault"
)

type teamCardEntry struct{ ID, Desk string }

// Only the name and ID go into the Line's index. Each recoverable invitation,
// including the exact bytes for a lost PairOpen receipt, stays in the admin vault.
type teamIssuedCard struct {
	ID                                      ldrcard.CardID
	Desk, Ticket, Phrase, Path, State       string
	Expires                                 uint64
	Digest, Binding                         [32]byte
	Challenge                               ldrcrypto.JoinChallenge
	Secret, ChallengeEnvelope               []byte
	Approved                                bool
	Envelope, File                          []byte
	ReviewedRequest, VerifiedProof, Receipt []byte
}

func (c teamIssuedCard) key() string { return fmt.Sprintf("team-card-%x", c.ID[:]) }

func (b *teamBoard) cardPage(p *teamBoardPage) {
	if b.page == "issue-card" {
		p.Title = "Invite a new workstation"
		p.Detail = "Choose a name for your colleague’s desk. Their card will be valid for two days. You will review their request before they join."
		p.field("Workstation name", "", false)
		p.button("create-card", "Create red card")
		return
	}
	c := b.card
	p.Title = "Red card · " + c.Desk
	p.Detail = fmt.Sprintf("Line  %s\nWorkstation  %s\nExpires  %s\nStatus  %s", b.selected, c.Desk, time.UnixMilli(int64(c.Expires)).Local().Format("Mon 2 Jan 15:04 MST"), c.State)
	switch c.State {
	case "Preparing":
		p.button("publish-card", "Finish issuing card")
	case "Request received":
		p.Detail += "\n\nCompare this code with the workstation owner using a trusted channel:\n" + wizardCode(c.Digest) + "\n\nThis workstation can receive conversations and register up to four assistants."
		p.button("review-match", "The codes match")
		p.button("cancel-card", "Decline")
	case "Confirm approval":
		p.Detail += "\n\nAdmit " + c.Desk + " for this exact request?\n" + wizardCode(c.Digest)
		p.button("approve-card", "Approve this workstation")
		p.button("cancel-card", "Decline")
	case "Awaiting proof", "Proof verified":
		p.Detail += "\n\nThe operator approved this request. Waiting for the workstation and relay to finish."
		p.button("refresh-card", "Check progress")
		p.Poll = "refresh-card"
	case "Cancelled", "Expired", "Enrolled":
	default:
		p.Detail += "\n\nSend this file to your colleague:\n" + c.Path + "\n\nSend this string by a separate channel:\n" + c.Phrase
		p.button("refresh-card", "Check for request")
		p.Poll = "refresh-card"
		p.button("cancel-card", "Withdraw card")
	}
}

func (b *teamBoard) saveCard(l teamBoardLine, c teamIssuedCard) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	next := slices.Clone(b.lines)
	idx := slices.IndexFunc(next, func(x teamBoardLine) bool { return x.Name == l.Name })
	if idx < 0 {
		return errors.New("the selected Line is unavailable")
	}
	id := hex.EncodeToString(c.ID[:])
	if !slices.ContainsFunc(l.Cards, func(x teamCardEntry) bool { return x.ID == id }) {
		l.Cards = append(slices.Clone(l.Cards), teamCardEntry{id, c.Desk})
	}
	next[idx] = l
	err = b.admin.Update(func(tx *ldrvault.Tx) error {
		if e := tx.PutState(c.key(), raw); e != nil {
			return e
		}
		return b.saveLines(tx, next)
	})
	if err == nil {
		b.lines = next
		b.card = c
		b.page = "issued-card"
	}
	return err
}

func (b *teamBoard) cardAction(ctx context.Context, l teamBoardLine, r teamBoardRequest) error {
	if id, ok := strings.CutPrefix(r.Action, "card/"); ok {
		entry := slices.IndexFunc(l.Cards, func(x teamCardEntry) bool { return x.ID == id })
		if entry < 0 {
			return errors.New("that card does not belong to this Line")
		}
		raw, found, err := b.admin.ReadState("team-card-" + id)
		if err != nil {
			return err
		}
		if !found {
			return errors.New("the card record is missing")
		}
		var c teamIssuedCard
		if err = json.Unmarshal(raw, &c); err != nil {
			return err
		}
		if id != hex.EncodeToString(c.ID[:]) || c.Desk != l.Cards[entry].Desk {
			return errors.New("the card and Line index disagree")
		}
		if c.State == "Confirm approval" {
			c.State = "Request received"
		}
		b.card = c
		b.page = "issued-card"
		return nil
	}
	if r.Action == "issue-card" {
		b.page = "issue-card"
		return nil
	}
	var desk string
	if r.Action == "create-card" {
		desk = strings.TrimSpace(r.Values[0])
		if !bayName(desk) {
			return errors.New("use a lowercase workstation name with letters, digits, hyphens or underscores")
		}
		for _, e := range l.Cards {
			if e.Desk != desk {
				continue
			}
			raw, ok, err := b.admin.ReadState("team-card-" + e.ID)
			if err != nil {
				return err
			}
			var prior teamIssuedCard
			if !ok || json.Unmarshal(raw, &prior) != nil {
				return errors.New("an earlier invitation record is unavailable")
			}
			if prior.State != "Cancelled" && prior.State != "Expired" {
				return errors.New("open the existing card for this workstation")
			}
		}
	}
	if r.Action == "create-card" {
		if err := b.prepareReader(ctx, l); err != nil {
			return err
		}
		l = b.current()
	}

	// This grant cannot sign a line mutation. Creating an invitation gets
	// exactly one additional signature for the reviewed offered permissions.
	purposes := []string{ldrcrypto.PurposeSessionAuth, ldrcrypto.PurposeQuery, ldrcrypto.PurposeAnchorRequest}
	g, err := b.admin.Approve(l.ID, l.Operator, ldrvault.Scope{Purposes: purposes, Max: 8})
	if err != nil {
		return err
	}
	defer g.Close()
	cl, err := ldrclient.OpenClient(b.lineDir(l))
	if err != nil {
		return err
	}
	defer cl.Close()
	if !bytes.Equal(cl.SignedDescriptor(), l.Descriptor) {
		return errors.New("the administrator checkpoint belongs to a different Line")
	}
	cl.AttachOperatorKey(&ldrclient.SigningKeyMaterial{Alg: l.Operator.Alg, Signer: g})
	sc, err := cl.Dial(ctx, ldrcrypto.PrincipalOperator)
	if err != nil {
		return err
	}
	defer sc.Close()
	if _, err = cl.Anchor(ctx, sc); err != nil {
		return err
	}
	token, err := ldrrelay.KeyToken(l.Operator)
	if err != nil || !slices.Contains(cl.State().Line.Operators, token) {
		return errors.New("this operator is no longer active on the Line")
	}
	c := b.card
	if r.Action == "create-card" {
		for _, cred := range cl.State().Line.Credentials {
			if cred.Namespace == desk {
				return errors.New("that workstation name is already reserved on the Line")
			}
		}
		const ttl = 48 * time.Hour
		expiry, e := sc.PairDeadline(ctx, ttl)
		if e != nil {
			return e
		}
		if expiry <= uint64(ttl.Milliseconds()) {
			return errors.New("invalid deadline from the relay")
		}
		desc, _, _, _ := cl.Descriptor()
		t, e := ldrclient.NewPairTicket(desc, expiry)
		if e != nil {
			return e
		}
		c = teamIssuedCard{Desk: desk, Expires: expiry, State: "Preparing"}
		c.ID, e = ldrcard.NewCardID()
		if e != nil {
			return e
		}
		c.Ticket, e = t.EncodeTicket()
		if e != nil {
			return e
		}
		pm, e := t.DeriveMaterial()
		if e != nil {
			return e
		}
		inv := wizardInvitation{Version: 2, LineName: l.Name, ID: c.ID[:], Descriptor: l.Descriptor, Operator: token, Namespace: desk, Limit: 4, Reader: true}
		signing, e := b.admin.Approve(l.ID, l.Operator, ldrvault.Scope{Purposes: []string{invitePurpose}, Max: 1})
		if e != nil {
			return e
		}
		e = inv.sign(signing)
		signing.Close()
		if e != nil {
			return e
		}
		payload, e := json.Marshal(inv)
		if e != nil {
			return e
		}
		c.Envelope, e = pm.Seal(ldrclient.PairStepInvitation, payload)
		if e != nil {
			return e
		}
		c.File, c.Phrase, e = ldrcard.SealRed(ldrcard.RedCard{CardID: c.ID, Ticket: c.Ticket, Grant: ldrcrypto.JoinGrant{NamespaceID: desk, ActorLimit: inv.Limit, Reader: inv.Reader}, IssuedMS: expiry - uint64(ttl.Milliseconds()), ExpiresMS: expiry})
		if e != nil {
			return e
		}
		folder := filepath.Join(b.dir, "cards")
		if home, e := os.UserHomeDir(); e == nil {
			dl := filepath.Join(home, "Downloads")
			if st, e := os.Stat(dl); e == nil && st.IsDir() {
				folder = dl
			}
		}
		if e = os.MkdirAll(folder, 0700); e != nil {
			return e
		}
		c.Path = filepath.Join(folder, fmt.Sprintf("%s-%x.yipcard", desk, c.ID[:4]))
		if e = b.saveCard(l, c); e != nil {
			return e
		}
	}
	ticket, err := ldrclient.ParsePairTicket(c.Ticket)
	if err != nil {
		return err
	}
	pm, err := ticket.DeriveMaterial()
	if err != nil {
		return err
	}
	var rep ldrrelay.PairStatusReply
	switch r.Action {
	case "create-card", "publish-card":
		rep, err = sc.PairOpen(ctx, ldrrelay.PairOpenRequest{SlotID: pm.SlotID, PairPub: pm.Signer.PublicKey(), ExpiresMS: c.Expires, Invitation: c.Envelope})
	case "refresh-card", "review-match", "approve-card":
		rep, err = sc.PairOperatorPoll(ctx, pm.SlotID, 0, 0)
	case "cancel-card":
		rep, err = sc.PairCancel(ctx, pm.SlotID)
	default:
		return errors.New("unknown invitation action")
	}
	if err != nil {
		return err
	}
	if rep.Class != "ok" {
		if rep.Code == "pair_not_found" && currentUnixMS() >= c.Expires {
			if c.Approved && len(c.VerifiedProof) > 0 {
				req, d, e := ldrclient.DecodeJoinRequest(c.ReviewedRequest)
				if e != nil || d != c.Digest {
					return errors.New("saved admission evidence differs from the reviewed request")
				}
				matched, _ := cl.EnrollmentProgress(ldrrelay.CredToken(req.CredID), hex.EncodeToString(req.RequestID), hex.EncodeToString(d[:]))
				if matched {
					if e = cl.Close(); e != nil {
						return e
					}
					if e = b.activateMembership(ctx, l, req); e != nil {
						return e
					}
					c.State = "Enrolled"
					return b.saveCard(l, c)
				}
			}
			c.State = "Expired"
			return b.saveCard(l, c)
		}
		return fmt.Errorf("relay returned %s (%s); check this card again", rep.Code, rep.Class)
	}
	switch rep.State {
	case ldrrelay.PairStateCompleted:
		if !c.Approved || c.Binding != rep.RequestSHA256 || len(c.Receipt) == 0 || !bytes.Equal(rep.Complete, c.Receipt) {
			return errors.New("completion does not match the approved request")
		}
		c.State = "Enrolled"
	case ldrrelay.PairStateCancelled:
		c.State = "Cancelled"
	case ldrrelay.PairStateOpen:
		c.State = "Awaiting request"
	case ldrrelay.PairStateRequested, ldrrelay.PairStateChallenged, ldrrelay.PairStateProved, ldrrelay.PairStateAdmitting:
		if err = b.reviewRequest(ctx, l, &c, pm, cl, sc, rep, r.Action); err != nil {
			return err
		}
	default:
		c.State = rep.State
	}
	if r.Action == "create-card" || r.Action == "publish-card" {
		if rep.ExpiresMS != c.Expires || !bytes.Equal(rep.Invitation, c.Envelope) {
			return errors.New("relay invitation differs from the saved card")
		}
		if err = wizardSave(c.Path, c.File); err != nil {
			return err
		}
	}
	if reflect.DeepEqual(b.card, c) {
		return nil
	}
	return b.saveCard(l, c)
}

// Review the immutable request bytes again on both confirmation clicks. Only
// an approval saved for this exact request may send the challenge on retry.
func (b *teamBoard) reviewRequest(ctx context.Context, l teamBoardLine, c *teamIssuedCard, pm ldrclient.PairMaterial, cl *ldrclient.Client, sc *ldrrelay.SessionClient, rep ldrrelay.PairStatusReply, action string) error {
	if rep.ExpiresMS != c.Expires || !rep.HasRequest || len(rep.Request) == 0 || sha256.Sum256(rep.Request) != rep.RequestSHA256 {
		return errors.New("the relay returned an inconsistent request")
	}
	raw, err := pm.Open(ldrclient.PairStepRequest, rep.Request)
	if err != nil {
		return err
	}
	kind, body, _, err := ldrcard.DecodeRequest(raw)
	if err != nil {
		return err
	}
	if err = ldrcard.AcceptKind(ldrcard.ColorRed, kind); err != nil {
		return err
	}
	req, dig, err := ldrclient.DecodeJoinRequest(body)
	if err != nil {
		return err
	}
	desc, d, _, _, err := ldrcrypto.VerifyLineBootstrap(l.Descriptor)
	if err != nil {
		return err
	}
	if d != req.DescriptorDigest || !bytes.Equal(req.LineID, l.ID) || req.Generation != desc.Generation || !bytes.Equal(req.RequestID, c.ID[:]) || req.Grant.NamespaceID != c.Desk || req.Grant.ActorLimit != 4 || !req.Grant.Reader || len(req.Grant.Capabilities) != 0 {
		return errors.New("the signed request differs from the offered card")
	}
	if c.Digest != ([32]byte{}) && (c.Digest != dig || c.Binding != rep.RequestSHA256) {
		return errors.New("the request changed after review")
	}
	c.Digest = dig
	c.Binding = rep.RequestSHA256
	if action == "review-match" {
		c.State = "Confirm approval"
		return nil
	}
	if !c.Approved && action != "approve-card" {
		c.State = "Request received"
		return nil
	}
	if !c.Approved {
		if rep.State != ldrrelay.PairStateRequested || c.State != "Confirm approval" {
			return errors.New("review this request again before approving")
		}
		c.Challenge, c.Secret, err = ldrcrypto.CreateJoinChallenge(l.Operator, req)
		if err != nil {
			return err
		}
		payload, e := ldrclient.EncodeJoinChallenge(c.Challenge)
		if e != nil {
			return e
		}
		c.ChallengeEnvelope, e = pm.Seal(ldrclient.PairStepChallenge, payload)
		if e != nil {
			return e
		}
		c.Approved = true
		c.State = "Awaiting proof"
		if err = b.saveCard(l, *c); err != nil {
			return err
		}
	}
	if rep.State == ldrrelay.PairStateRequested {
		rep, err = sc.PairChallenge(ctx, pm.SlotID, c.Binding, c.ChallengeEnvelope)
		if err != nil {
			return err
		}
	}
	if rep.Class != "ok" || rep.RequestSHA256 != c.Binding || !bytes.Equal(rep.Challenge, c.ChallengeEnvelope) {
		return errors.New("the relay has not confirmed the approved challenge")
	}
	if rep.State == ldrrelay.PairStateChallenged {
		c.State = "Awaiting proof"
		return nil
	}
	if rep.State != ldrrelay.PairStateProved && rep.State != ldrrelay.PairStateAdmitting {
		return errors.New("waiting for a verified workstation proof")
	}
	proofBytes, err := pm.Open(ldrclient.PairStepProof, rep.Proof)
	if err != nil {
		return err
	}
	proof, err := ldrclient.DecodeJoinProof(proofBytes)
	if err != nil {
		return err
	}
	if err = ldrcrypto.VerifyJoinProof(l.Operator, req, c.Challenge, c.Secret, proof); err != nil {
		return err
	}
	if len(c.Receipt) == 0 {
		c.ReviewedRequest = body
		c.VerifiedProof = proofBytes
		c.Receipt, err = pm.Seal(ldrclient.PairStepComplete, []byte(fmt.Sprintf("%x\n", dig)))
		if err != nil {
			return err
		}
		c.State = "Proof verified"
		if err = b.saveCard(l, *c); err != nil {
			return err
		}
	}
	admit, err := sc.PairAdmit(ctx, pm.SlotID, c.Binding)
	if err != nil {
		return err
	}
	if admit.Class != "ok" || admit.State != ldrrelay.PairStateAdmitting || admit.RequestSHA256 != c.Binding {
		return errors.New("the relay has not authorized this exact request for admission")
	}
	if err = cl.Close(); err != nil {
		return err
	}
	if err = b.commitMembership(ctx, l, req, c.Challenge, c.Secret, proof); err != nil {
		return err
	}
	if err = b.activateMembership(ctx, l, req); err != nil {
		return err
	}
	done, err := sc.PairComplete(ctx, pm.SlotID, c.Binding, c.Receipt)
	if err != nil {
		return err
	}
	if done.Class != "ok" || done.State != ldrrelay.PairStateCompleted || done.RequestSHA256 != c.Binding || !bytes.Equal(done.Complete, c.Receipt) {
		return errors.New("the relay has not confirmed the completion receipt")
	}
	c.State = "Enrolled"
	return nil
}
