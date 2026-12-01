package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
)

const (
	defaultWizardWaitTimeout = 2 * time.Minute
	pairPollChunkMS          = uint64(5000)
	pairRetryBackoff         = 150 * time.Millisecond
)

type wizardPairApproval struct {
	RequestDigest     string `json:"request_digest"`
	RequestEnvelopeID string `json:"request_envelope_sha256"`
}

func redactPairTickets(s string) string {
	var out strings.Builder
	rem := s
	for {
		idx := strings.Index(rem, ldrclient.PairTicketScheme)
		if idx < 0 {
			out.WriteString(rem)
			break
		}
		out.WriteString(rem[:idx])
		rest := rem[idx:]
		end := strings.IndexFunc(rest, unicode.IsSpace)
		if end < 0 {
			out.WriteString("yip-pair://[saved in ticket.yip]")
			break
		}
		out.WriteString("yip-pair://[saved in ticket.yip]")
		rem = rest[end:]
	}
	return out.String()
}

func (w wizardArgs) emitProgress(msg string) {
	if w.progress == nil {
		return
	}
	clean := strings.TrimSpace(redactPairTickets(msg))
	if clean == "" {
		return
	}
	if os.Getenv("YIP_SWITCHBOARD_PROGRESS") == "1" {
		_, _ = io.WriteString(w.progress, "\x1e"+clean+"\x1e")
		return
	}
	_, _ = io.WriteString(w.progress, clean+"\n")
}

func clampPollWaitMS(rem time.Duration) uint64 {
	ms := rem.Milliseconds()
	if ms < 1 {
		return 1
	}
	if uint64(ms) > pairPollChunkMS {
		return pairPollChunkMS
	}
	return uint64(ms)
}

func currentUnixMS() uint64 {
	ms := time.Now().UnixMilli()
	if ms < 0 {
		return 0
	}
	return uint64(ms)
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (w wizardArgs) pairThroughRelay() (string, error) {
	switch w.step {
	case "pair-invite":
		return w.pairInvite()
	case "pair-cancel":
		return w.pairCancel()
	case "pair-join":
		return w.pairJoin()
	default:
		return "", fmt.Errorf("unknown pairing step %q", w.step)
	}
}

func parsePairTTL(raw string) (time.Duration, error) {
	if strings.TrimSpace(raw) == "" {
		return ldrrelay.DefaultPairTTL, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("invalid --ttl %q: %w", raw, err)
	}
	if d < time.Minute || d > ldrrelay.MaxPairTTL {
		return 0, fmt.Errorf("choose a --ttl between 1m and %s", ldrrelay.MaxPairTTL)
	}
	return d, nil
}

func dialOperatorPairSession(ctx context.Context, auth wizardAuthority) (*ldrclient.Client, *ldrclient.SigningKeyMaterial, *ldrrelay.SessionClient, error) {
	km, err := ldrclient.LoadSigningKey(auth.Key)
	if err != nil {
		return nil, nil, nil, err
	}
	cl, err := ldrclient.OpenClient(auth.Admin)
	if err != nil {
		return nil, nil, nil, err
	}
	cl.AttachOperatorKey(km)
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	sc, err := cl.Dial(dctx, ldrcrypto.PrincipalOperator)
	if err != nil {
		cl.Close()
		return nil, nil, nil, err
	}
	return cl, km, sc, nil
}

func wizardPairDeadline(ctx context.Context, auth wizardAuthority, ttl time.Duration) (uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cl, _, sc, err := dialOperatorPairSession(ctx, auth)
	if err != nil {
		return 0, err
	}
	defer cl.Close()
	defer sc.Close()
	expiry, err := sc.PairDeadline(ctx, ttl)
	// Older relays supported absolute tickets of up to two hours. Preserve
	// that workflow only when the authenticated relay lacks deadline support.
	if errors.Is(err, ldrrelay.ErrPairDeadlineUnsupported) && ttl <= 2*time.Hour {
		return uint64(time.Now().Add(ttl).UnixMilli()), nil
	}
	return expiry, err
}

func loadSavedReqSHA(path string) (*[32]byte, error) {
	exists, err := wizardExists(path)
	if err != nil || !exists {
		return nil, err
	}
	b, err := wizardRead(path)
	if err != nil {
		return nil, err
	}
	dec, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(dec) != 32 {
		return nil, errors.New("corrupt saved request envelope digest")
	}
	var out [32]byte
	copy(out[:], dec)
	return &out, nil
}

func (w wizardArgs) loadOrRecoverReviewedReqSHA(pm ldrclient.PairMaterial, wantReqDigest [32]byte, relayReqEnv []byte) (*[32]byte, error) {
	if saved, err := loadSavedReqSHA(w.path("reviewed.reqsha")); err != nil {
		return nil, err
	} else if saved != nil {
		return saved, nil
	}

	var candidates [][]byte
	if exists, err := wizardExists(w.path("reviewed.seal")); err != nil {
		return nil, err
	} else if exists {
		if b, err := wizardRead(w.path("reviewed.seal")); err == nil && len(b) > 0 {
			candidates = append(candidates, b)
		}
	}
	if len(relayReqEnv) > 0 {
		candidates = append(candidates, relayReqEnv)
	}

	for _, env := range candidates {
		plain, err := pm.Open(ldrclient.PairStepRequest, env)
		if err != nil {
			continue
		}
		tmpPath := w.path(".tmp-recover-req.cbor")
		if err := atomicReplace(tmpPath, plain); err != nil {
			return nil, err
		}
		_, gotDigest, loadErr := ldrclient.LoadJoinRequest(tmpPath)
		_ = os.Remove(tmpPath)
		if loadErr != nil || gotDigest != wantReqDigest {
			continue
		}
		sum := sha256.Sum256(env)
		if err := wizardSave(w.path("reviewed.seal"), env); err != nil {
			return nil, err
		}
		if err := wizardSave(w.path("reviewed.reqsha"), []byte(hex.EncodeToString(sum[:])+"\n")); err != nil {
			return nil, err
		}
		return &sum, nil
	}
	return nil, errors.New("missing reviewed request binding; wait for the workstation to resend its request")
}

func (w wizardArgs) deliverCompletionReceipt(
	auth wizardAuthority,
	pm ldrclient.PairMaterial,
	ticket ldrclient.PairTicket,
	namespace string,
	reqDigest [32]byte,
	expectedReqSHA [32]byte,
) (string, error) {
	compSealPath := w.path("complete.seal")
	var compSeal []byte
	if exists, err := wizardExists(compSealPath); err != nil {
		return "", err
	} else if !exists {
		receipt := []byte(fmt.Sprintf("%x\n", reqDigest))
		compSeal, err = pm.Seal(ldrclient.PairStepComplete, receipt)
		if err != nil {
			return "", err
		}
		if err := wizardSave(compSealPath, compSeal); err != nil {
			return "", err
		}
	} else {
		compSeal, err = wizardRead(compSealPath)
		if err != nil {
			return "", err
		}
	}

	cl, _, sc, err := dialOperatorPairSession(w.ctx, auth)
	if err != nil {
		return "", fmt.Errorf("workstation %q is enrolled on the line, but delivering the wakeup receipt failed (%w); repeat this step to finish notifying the workstation", namespace, err)
	}
	cctx, cancel := context.WithTimeout(w.ctx, 15*time.Second)
	cRep, cErr := sc.PairComplete(cctx, pm.SlotID, expectedReqSHA, compSeal)
	cancel()
	sc.Close()
	cl.Close()
	if cErr != nil {
		return "", fmt.Errorf("workstation %q is enrolled on the line, but delivering the wakeup receipt failed (%w); repeat this step to finish notifying the workstation", namespace, cErr)
	}
	if cRep.Class == "ok" && cRep.State == ldrrelay.PairStateCompleted {
		msg := fmt.Sprintf("Enrolled %q. The workstation will finish activation automatically (or when its owner runs Activate workstation).", namespace)
		if err := wizardSave(w.path("completed.txt"), []byte(msg+"\n")); err != nil {
			return "", err
		}
		return msg, nil
	}
	if cRep.Code == "pair_not_found" && currentUnixMS() >= ticket.ExpiresMS {
		msg := fmt.Sprintf("Enrolled %q. Pairing ticket expired before wakeup delivery; ask the workstation owner to run Activate workstation.", namespace)
		if err := wizardSave(w.path("completed.txt"), []byte(msg+"\n")); err != nil {
			return "", err
		}
		return msg, nil
	}
	return "", fmt.Errorf("workstation %q is enrolled on the line, but relay refused wakeup receipt (%s / %s); repeat this step to retry", namespace, cRep.Class, cRep.Code)
}

func isBareHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (w wizardArgs) verifyProofAgainstLocalSecret(opPub ldrcrypto.PublicKey, req ldrcrypto.JoinRequest, proof ldrcrypto.JoinProof) error {
	sec, ch, err := ldrclient.LoadJoinSecretWithChallenge(w.path("secret.cbor"))
	if err != nil {
		return err
	}
	return ldrcrypto.VerifyJoinProof(opPub, req, ch, sec, proof)
}

func (w wizardArgs) resolveCancelAuthority() (wizardAuthority, error) {
	if w.setupDir != "" {
		if w.admin != "" || w.operator != "" {
			return wizardAuthority{}, errors.New("choose either an operator setup folder or an existing administrative client and signing key")
		}
		var custody wizardCustody
		if err := wizardLoad(filepath.Join(w.setupDir, "custody.json"), &custody); err != nil {
			return wizardAuthority{}, err
		}
		admin, err := filepath.Abs(filepath.Join(w.setupDir, "admin"))
		if err != nil {
			return wizardAuthority{}, err
		}
		key, err := filepath.Abs(custody.Operator)
		if err != nil {
			return wizardAuthority{}, err
		}
		return wizardAuthority{Admin: admin, Key: key}, nil
	}
	if w.admin != "" || w.operator != "" {
		if w.admin == "" || w.operator == "" {
			return wizardAuthority{}, errors.New("provide both --admin-dir and --operator-key when overriding operator credentials")
		}
		admin, err := filepath.Abs(w.admin)
		if err != nil {
			return wizardAuthority{}, err
		}
		key, err := filepath.Abs(w.operator)
		if err != nil {
			return wizardAuthority{}, err
		}
		return wizardAuthority{Admin: admin, Key: key}, nil
	}
	var auth wizardAuthority
	if err := wizardLoad(w.path("authority.json"), &auth); err != nil {
		return wizardAuthority{}, err
	}
	return auth, nil
}

func (w wizardArgs) pairCancel() (string, error) {
	if completed, err := wizardExists(w.path("completed.txt")); err != nil {
		return "", err
	} else if completed {
		return "", errors.New("workstation membership is already committed; use Revoke credential to withdraw an enrolled workstation")
	}
	if enrolled, err := wizardExists(w.path("enrolled.txt")); err != nil {
		return "", err
	} else if enrolled {
		return "", errors.New("workstation membership is already committed; use Revoke credential to withdraw an enrolled workstation")
	}
	var inv wizardInvitation
	if err := wizardLoad(w.path("invitation.yip"), &inv); err != nil {
		return "", fmt.Errorf("no relay pairing invitation in this workspace: %w", err)
	}
	invDesc, invDescDigest, err := inv.validate()
	if err != nil {
		return "", err
	}
	rawTicket, err := wizardRead(w.path("ticket.yip"))
	if err != nil {
		return "", fmt.Errorf("no relay pairing invitation in this workspace: %w", err)
	}
	ticket, err := ldrclient.ParsePairTicket(string(rawTicket))
	if err != nil {
		return "", err
	}
	if err := ticket.VerifyDescriptorMatchesTicket(invDesc, nil); err != nil {
		return "", err
	}
	pm, err := ticket.DeriveMaterial()
	if err != nil {
		return "", err
	}
	auth, err := w.resolveCancelAuthority()
	if err != nil {
		return "", err
	}
	km, err := ldrclient.LoadSigningKey(auth.Key)
	if err != nil {
		return "", err
	}
	adminCl, err := ldrclient.OpenClient(auth.Admin)
	if err != nil {
		return "", err
	}
	adminDesc, adminDescDigest, _, _ := adminCl.Descriptor()
	adminCl.Close()
	if adminDescDigest != invDescDigest || !bytes.Equal(adminDesc.LineID, invDesc.LineID) {
		return "", errors.New("operator client directory belongs to a different line or descriptor than this invitation")
	}
	if cancelled, err := wizardExists(w.path("cancelled.txt")); err != nil {
		return "", err
	} else if cancelled {
		return "Pairing invitation already cancelled.", nil
	}
	if hasRev, err := wizardExists(w.path("reviewed.cbor")); err != nil {
		return "", err
	} else if hasRev {
		req, reqDigest, err := ldrclient.LoadJoinRequest(w.path("reviewed.cbor"))
		if err != nil {
			return "", err
		}
		enrolledOnLine, readyOnLine, err := wizardCommittedMembership(auth, km, req, reqDigest)
		if err != nil {
			return "", err
		}
		if enrolledOnLine {
			// Only mark receipt-ready when BOTH membership AND reader epoch activation have committed.
			if readyOnLine {
				_ = wizardSave(w.path("enrolled.txt"), []byte(fmt.Sprintf("%x\n", reqDigest)))
			}
			return "", errors.New("workstation membership is already committed; use Revoke credential to withdraw an enrolled workstation")
		}
	}
	cl, _, sc, err := dialOperatorPairSession(w.ctx, auth)
	if err != nil {
		return "", err
	}
	defer func() {
		sc.Close()
		cl.Close()
	}()
	cctx, cancel := context.WithTimeout(w.ctx, 15*time.Second)
	defer cancel()
	rep, err := sc.PairCancel(cctx, pm.SlotID)
	if err != nil {
		return "", err
	}
	switch {
	case rep.Class == "ok" && rep.State == ldrrelay.PairStateCancelled:
		if err := wizardSave(w.path("cancelled.txt"), []byte("cancelled\n")); err != nil {
			return "", err
		}
		return "Cancelled relay pairing invitation.", nil
	case rep.Code == "slot_closed":
		return "", errors.New("pairing admission is already in progress or completed; use Revoke credential to withdraw an enrolled workstation")
	case rep.Code == "pair_not_found":
		if currentUnixMS() >= ticket.ExpiresMS {
			return "", errors.New("pairing ticket has already expired; no active relay slot to cancel")
		}
		return "", errors.New("pairing slot was not found on the relay; withdrawal could not be confirmed")
	default:
		return "", fmt.Errorf("relay refused cancel (%s / %s)", rep.Class, rep.Code)
	}
}

func (w wizardArgs) pairInvite() (string, error) {
	if cancelled, err := wizardExists(w.path("cancelled.txt")); err != nil {
		return "", err
	} else if cancelled {
		return "", errors.New("this pairing invitation was cancelled; choose a fresh workspace for a new invitation")
	}
	ttl, err := parsePairTTL(w.ttlStr)
	if err != nil {
		return "", err
	}

	hasInvite, err := wizardExists(w.path("invitation.yip"))
	if err != nil {
		return "", err
	}
	if !hasInvite {
		if _, err := w.createInvite(); err != nil {
			return "", err
		}
	}
	var inv wizardInvitation
	if err := wizardLoad(w.path("invitation.yip"), &inv); err != nil {
		return "", err
	}
	desc, descDigest, err := inv.validate()
	if err != nil {
		return "", err
	}
	var auth wizardAuthority
	if err := wizardLoad(w.path("authority.json"), &auth); err != nil {
		return "", err
	}
	km, err := ldrclient.LoadSigningKey(auth.Key)
	if err != nil {
		return "", err
	}
	opToken, err := ldrrelay.KeyToken(km.Signer.PublicKey())
	if err != nil || opToken != inv.Operator {
		return "", errors.New("operator key differs from this invitation")
	}

	if completed, err := wizardExists(w.path("completed.txt")); err != nil {
		return "", err
	} else if completed {
		b, err := wizardRead(w.path("completed.txt"))
		if err != nil {
			return "", err
		}
		if msg := strings.TrimSpace(string(b)); msg != "" && !isBareHexSHA256(msg) {
			return msg, nil
		}
		return fmt.Sprintf("Enrolled %q. The workstation will finish activation automatically (or when its owner runs Activate workstation).", inv.Namespace), nil
	}

	ticketPath := w.path("ticket.yip")
	hasTicket, err := wizardExists(ticketPath)
	if err != nil {
		return "", err
	}
	var ticket ldrclient.PairTicket
	var encodedTicket string
	if !hasTicket {
		expiresMS, err := wizardPairDeadline(w.ctx, auth, ttl)
		if err != nil {
			return "", err
		}
		ticket, err = ldrclient.NewPairTicket(desc, expiresMS)
		if err != nil {
			return "", err
		}
		encodedTicket, err = ticket.EncodeTicket()
		if err != nil {
			return "", err
		}
		if err := wizardSave(ticketPath, []byte(encodedTicket+"\n")); err != nil {
			return "", err
		}
	} else {
		rawTicket, err := wizardRead(ticketPath)
		if err != nil {
			return "", err
		}
		encodedTicket = strings.TrimSpace(string(rawTicket))
		ticket, err = ldrclient.ParsePairTicket(encodedTicket)
		if err != nil {
			return "", err
		}
		if err := ticket.VerifyDescriptorMatchesTicket(desc, nil); err != nil {
			return "", err
		}
	}
	pm, err := ticket.DeriveMaterial()
	if err != nil {
		return "", err
	}

	// Reserve the post-expiry / no-PairOpen recovery path strictly for an ALREADY
	// committed membership on the line log (finishing any pending key_epoch_activate
	// and delivering/recording the wakeup receipt). First admission (!enrolledOnLine)
	// MUST fall through to verify an active, non-withdrawn relay slot via PairAdmit.
	hasEnrolled, err := wizardExists(w.path("enrolled.txt"))
	if err != nil {
		return "", err
	}
	hasApprovalOnDisk, err := wizardExists(w.path("approved.json"))
	if err != nil {
		return "", err
	}
	hasProofOnDisk, err := wizardExists(w.path("proof.cbor"))
	if err != nil {
		return "", err
	}
	if hasEnrolled || (hasApprovalOnDisk && hasProofOnDisk) {
		req, reqDigest, err := ldrclient.LoadJoinRequest(w.path("reviewed.cbor"))
		if err != nil {
			return "", err
		}
		savedReqSHA, err := w.loadOrRecoverReviewedReqSHA(pm, reqDigest, nil)
		if err != nil {
			return "", err
		}
		if hasApprovalOnDisk {
			var appr wizardPairApproval
			if err := wizardLoad(w.path("approved.json"), &appr); err != nil {
				return "", err
			}
			if appr.RequestDigest != hex.EncodeToString(reqDigest[:]) || appr.RequestEnvelopeID != hex.EncodeToString(savedReqSHA[:]) {
				return "", errors.New("saved approval does not match the reviewed workstation request")
			}
			code := wizardCode(reqDigest)
			if strings.TrimSpace(w.code) != "" && !strings.EqualFold(strings.TrimSpace(w.code), code) {
				return "", errors.New("entered code differs from the already approved workstation request")
			}
		}
		enrolledOnLine, readyOnLine, err := wizardCommittedMembership(auth, km, req, reqDigest)
		if err != nil {
			return "", err
		}
		if enrolledOnLine {
			if !readyOnLine {
				w.emitProgress(fmt.Sprintf("Completing reader epoch activation for %q…", inv.Namespace))
				if err := w.enroll(auth, w.path("reviewed.cbor"), w.path("proof.cbor")); err != nil {
					return "", err
				}
			}
			if err := wizardSave(w.path("enrolled.txt"), []byte(fmt.Sprintf("%x\n", reqDigest))); err != nil {
				return "", err
			}
			return w.deliverCompletionReceipt(auth, pm, ticket, inv.Namespace, reqDigest, *savedReqSHA)
		}
		if hasEnrolled {
			_ = os.Remove(w.path("enrolled.txt"))
		}
	}

	invSealPath := w.path("invitation.seal")
	var invSeal []byte
	if exists, err := wizardExists(invSealPath); err != nil {
		return "", err
	} else if !exists {
		invRaw, err := wizardRead(w.path("invitation.yip"))
		if err != nil {
			return "", err
		}
		invSeal, err = pm.Seal(ldrclient.PairStepInvitation, invRaw)
		if err != nil {
			return "", err
		}
		if err := wizardSave(invSealPath, invSeal); err != nil {
			return "", err
		}
	} else {
		invSeal, err = wizardRead(invSealPath)
		if err != nil {
			return "", err
		}
	}

	wasOpened, err := wizardExists(w.path("opened.txt"))
	if err != nil {
		return "", err
	}
	expectedReqSHA, err := loadSavedReqSHA(w.path("reviewed.reqsha"))
	if err != nil {
		return "", err
	}

	openOrReopen := func() (*ldrclient.Client, *ldrrelay.SessionClient, ldrrelay.PairStatusReply, error) {
		cl, _, sc, err := dialOperatorPairSession(w.ctx, auth)
		if err != nil {
			return nil, nil, ldrrelay.PairStatusReply{}, err
		}
		cctx, cancel := context.WithTimeout(w.ctx, 15*time.Second)
		defer cancel()
		rep, err := sc.PairOpen(cctx, ldrrelay.PairOpenRequest{
			SlotID:                pm.SlotID,
			PairPub:               pm.Signer.PublicKey(),
			ExpiresMS:             ticket.ExpiresMS,
			Invitation:            invSeal,
			ExpectedRequestSHA256: expectedReqSHA,
		})
		if err != nil {
			sc.Close()
			cl.Close()
			return nil, nil, ldrrelay.PairStatusReply{}, err
		}
		return cl, sc, rep, nil
	}

	cl, sc, rep, err := openOrReopen()
	if err != nil {
		return "", err
	}
	defer func() {
		if sc != nil {
			sc.Close()
		}
		if cl != nil {
			cl.Close()
		}
	}()

	if rep.Class != "ok" {
		switch rep.Code {
		case "ttl_too_long":
			return "", errors.New("the saved deadline exceeds the relay's current pairing window. Check the relay clock and retry in the same workspace. For a two-day invitation, check that the relay supports two-day tickets")
		case "expired":
			return "", errors.New("this pairing ticket has expired; create a new invitation in a fresh workspace")
		case "slot_closed":
			return "", errors.New("this pairing invitation is closed; use a fresh workspace for a new invitation")
		case "request_mismatch":
			return "", errors.New("relay pairing slot request disagrees with the reviewed workstation request")
		default:
			return "", fmt.Errorf("relay refused pairing slot (%s / %s)", rep.Class, rep.Code)
		}
	}
	if err := wizardSave(w.path("opened.txt"), []byte("opened\n")); err != nil {
		return "", err
	}

	expTime := time.UnixMilli(int64(ticket.ExpiresMS)).UTC().Format(time.RFC3339)
	if !wasOpened && !rep.HasRequest {
		return fmt.Sprintf(
			"Send this pairing ticket to the owner of %q over an authenticated channel (valid until %s, also saved in %s):\n%s\nNext, choose Approve relay workstation to wait for their signed request and compare codes.",
			inv.Namespace, expTime, ticketPath, encodedTicket,
		), nil
	}

	deadline := time.Now().Add(defaultWizardWaitTimeout)
	pollOperator := func(wantState func(ldrrelay.PairStatusReply) bool, waitingNote string) (ldrrelay.PairStatusReply, error) {
		if wantState(rep) || !w.wait {
			return rep, nil
		}
		w.emitProgress(waitingNote)
		for !wantState(rep) {
			if err := w.ctx.Err(); err != nil {
				return rep, err
			}
			rem := time.Until(deadline)
			if rem <= 0 {
				return rep, nil
			}
			if sc == nil {
				if err := sleepContext(w.ctx, pairRetryBackoff); err != nil {
					return rep, err
				}
				var rErr error
				cl, sc, rep, rErr = openOrReopen()
				if rErr != nil {
					continue
				}
				if rep.Class != "ok" {
					return rep, fmt.Errorf("relay pairing reopen refused (%s / %s)", rep.Class, rep.Code)
				}
				continue
			}
			waitMS := clampPollWaitMS(rem)
			pctx, cancel := context.WithTimeout(w.ctx, time.Duration(waitMS)*time.Millisecond+10*time.Second)
			nextRep, pErr := sc.PairOperatorPoll(pctx, pm.SlotID, rep.Rev, waitMS)
			cancel()
			if pErr != nil || (nextRep.Class == ldrcore.ClassAdmission && nextRep.Code == "overloaded") {
				if w.ctx.Err() != nil {
					return rep, w.ctx.Err()
				}
				sc.Close()
				cl.Close()
				sc, cl = nil, nil
				continue
			}
			if nextRep.Class != "ok" {
				return nextRep, fmt.Errorf("relay pairing poll refused (%s / %s)", nextRep.Class, nextRep.Code)
			}
			rep = nextRep
		}
		return rep, nil
	}

	hadReviewed, err := wizardExists(w.path("reviewed.cbor"))
	if err != nil {
		return "", err
	}

	if !hadReviewed {
		rep, err = pollOperator(func(s ldrrelay.PairStatusReply) bool {
			return s.HasRequest && len(s.Request) > 0
		}, fmt.Sprintf("Waiting for %q to submit its signed request through the relay…", inv.Namespace))
		if err != nil {
			return "", err
		}
		if !rep.HasRequest || len(rep.Request) == 0 {
			return fmt.Sprintf("Invitation active until %s. Waiting for %q to submit a signed request (ticket saved in %s).", expTime, inv.Namespace, ticketPath), nil
		}
		reqPlain, err := pm.Open(ldrclient.PairStepRequest, rep.Request)
		if err != nil {
			return "", fmt.Errorf("decrypt workstation request: %w", err)
		}
		tmpPath := w.path(".tmp-pair-req.cbor")
		if err := atomicReplace(tmpPath, reqPlain); err != nil {
			return "", err
		}
		req, _, loadErr := ldrclient.LoadJoinRequest(tmpPath)
		_ = os.Remove(tmpPath)
		if loadErr != nil {
			return "", loadErr
		}
		if req.DescriptorDigest != descDigest || !bytes.Equal(req.LineID, desc.LineID) || req.Generation != desc.Generation ||
			!bytes.Equal(req.RequestID, inv.ID) || req.Grant.NamespaceID != inv.Namespace || req.Grant.ActorLimit != inv.Limit ||
			req.Grant.Reader != inv.Reader || len(req.Grant.Capabilities) != 0 {
			return "", errors.New("request differs from this invitation or its offered permissions")
		}
		// Persist the authenticated request envelope and its digest BEFORE reviewed.cbor
		// commits the review step so an interrupted write never leaves an unbound request.
		reqSHA := sha256.Sum256(rep.Request)
		if err := wizardSave(w.path("reviewed.seal"), rep.Request); err != nil {
			return "", err
		}
		if err := wizardSave(w.path("reviewed.reqsha"), []byte(hex.EncodeToString(reqSHA[:])+"\n")); err != nil {
			return "", err
		}
		if err := ldrclient.SaveJoinRequest(w.path("reviewed.cbor"), req); err != nil {
			return "", err
		}
		expectedReqSHA = &reqSHA
	}

	req, reqDigest, err := ldrclient.LoadJoinRequest(w.path("reviewed.cbor"))
	if err != nil {
		return "", err
	}
	savedReqSHA, err := w.loadOrRecoverReviewedReqSHA(pm, reqDigest, rep.Request)
	if err != nil {
		return "", err
	}
	expectedReqSHA = savedReqSHA
	if rep.HasRequest && rep.RequestSHA256 != *expectedReqSHA {
		return "", errors.New("relay slot carries a different request than the reviewed workstation request")
	}

	code := wizardCode(reqDigest)
	reviewText := fmt.Sprintf(
		"Line %x at %s\nWorkstation %q · up to %d actors · receives encrypted content: %t\nWorkstation code %s\nConfirm the code with its owner over your trusted channel, then enter it to approve.",
		desc.LineID, desc.RelayOrigin.URL, inv.Namespace, inv.Limit, inv.Reader, code,
	)

	approvalPath := w.path("approved.json")
	hasApproval, err := wizardExists(approvalPath)
	if err != nil {
		return "", err
	}
	if !hasApproval {
		// Always show the reviewed request and comparison code before accepting approval.
		if !hadReviewed || strings.TrimSpace(w.code) == "" {
			return reviewText, nil
		}
		if !strings.EqualFold(strings.TrimSpace(w.code), code) {
			return "", errors.New("enter the matching code from the workstation owner")
		}
		if err := wizardRecord(approvalPath, wizardPairApproval{
			RequestDigest:     hex.EncodeToString(reqDigest[:]),
			RequestEnvelopeID: hex.EncodeToString(expectedReqSHA[:]),
		}); err != nil {
			return "", err
		}
	} else {
		var appr wizardPairApproval
		if err := wizardLoad(approvalPath, &appr); err != nil {
			return "", err
		}
		if appr.RequestDigest != hex.EncodeToString(reqDigest[:]) || appr.RequestEnvelopeID != hex.EncodeToString(expectedReqSHA[:]) {
			return "", errors.New("saved approval does not match the reviewed workstation request")
		}
		if strings.TrimSpace(w.code) != "" && !strings.EqualFold(strings.TrimSpace(w.code), code) {
			return "", errors.New("entered code differs from the already approved workstation request")
		}
	}

	if err := w.challenge(auth.Key, w.path("reviewed.cbor"), reqDigest); err != nil {
		return "", err
	}
	chSealPath := w.path("challenge.seal")
	var chSeal []byte
	if exists, err := wizardExists(chSealPath); err != nil {
		return "", err
	} else if !exists {
		chRaw, err := wizardRead(w.path("challenge.cbor"))
		if err != nil {
			return "", err
		}
		chSeal, err = pm.Seal(ldrclient.PairStepChallenge, chRaw)
		if err != nil {
			return "", err
		}
		if err := wizardSave(chSealPath, chSeal); err != nil {
			return "", err
		}
	} else {
		chSeal, err = wizardRead(chSealPath)
		if err != nil {
			return "", err
		}
	}

	if !rep.HasRequest {
		// If a volatile store restarted, wait for the workstation to re-post its bound request.
		rep, err = pollOperator(func(s ldrrelay.PairStatusReply) bool {
			return s.HasRequest
		}, fmt.Sprintf("Waiting for %q to reconnect its approved request…", inv.Namespace))
		if err != nil {
			return "", err
		}
		if !rep.HasRequest {
			return "Approval saved locally. Waiting for the workstation to reconnect to the relay.", nil
		}
	}
	if rep.State == ldrrelay.PairStateRequested {
		if sc == nil {
			cl, sc, rep, err = openOrReopen()
			if err != nil {
				return "", err
			}
			if rep.Class != "ok" {
				return "", fmt.Errorf("relay refused pairing reopen (%s / %s)", rep.Class, rep.Code)
			}
		}
		if rep.State == ldrrelay.PairStateRequested {
			cctx, cancel := context.WithTimeout(w.ctx, 15*time.Second)
			cRep, err := sc.PairChallenge(cctx, pm.SlotID, *expectedReqSHA, chSeal)
			cancel()
			if err != nil {
				return "", err
			}
			if cRep.Class != "ok" {
				return "", fmt.Errorf("relay refused challenge (%s / %s)", cRep.Class, cRep.Code)
			}
			rep = cRep
		}
	}

	proofPath := w.path("proof.cbor")
	hasProof, err := wizardExists(proofPath)
	if err != nil {
		return "", err
	}
	if !hasProof {
		rep, err = pollOperator(func(s ldrrelay.PairStatusReply) bool {
			return len(s.Proof) > 0
		}, fmt.Sprintf("Challenge delivered. Waiting for %q to prove possession of its keys…", inv.Namespace))
		if err != nil {
			return "", err
		}
		if len(rep.Proof) == 0 {
			return "Challenge delivered. Re-run with --wait (or click Apply) to complete enrollment once the workstation responds.", nil
		}
		proofPlain, err := pm.Open(ldrclient.PairStepProof, rep.Proof)
		if err != nil {
			return "", fmt.Errorf("decrypt workstation proof: %w", err)
		}
		tmpProof := w.path(".tmp-pair-proof.cbor")
		if err := atomicReplace(tmpProof, proofPlain); err != nil {
			return "", err
		}
		pr, pErr := ldrclient.LoadJoinProof(tmpProof)
		_ = os.Remove(tmpProof)
		if pErr != nil {
			return "", pErr
		}
		if err := w.verifyProofAgainstLocalSecret(km.Signer.PublicKey(), req, pr); err != nil {
			return "", fmt.Errorf("verify workstation proof: %w", err)
		}
		if err := ldrclient.SaveJoinProof(proofPath, pr); err != nil {
			return "", err
		}
	} else {
		pr, err := ldrclient.LoadJoinProof(proofPath)
		if err != nil {
			return "", err
		}
		if err := w.verifyProofAgainstLocalSecret(km.Signer.PublicKey(), req, pr); err != nil {
			return "", fmt.Errorf("verify workstation proof: %w", err)
		}
	}

	// Establish the relay-side admission decision point BEFORE first enrollment:
	// requires the approved pairing slot to be current (unexpired), proven, and
	// not cancelled, and transitions it to PairStateAdmitting so concurrent
	// PairCancel calls cannot claim withdrawal once admission begins.
	if rep.State != ldrrelay.PairStateProved && rep.State != ldrrelay.PairStateAdmitting && rep.State != ldrrelay.PairStateCompleted {
		rep, err = pollOperator(func(s ldrrelay.PairStatusReply) bool {
			return s.State == ldrrelay.PairStateProved || s.State == ldrrelay.PairStateAdmitting || s.State == ldrrelay.PairStateCompleted
		}, fmt.Sprintf("Waiting for %q to reconnect its proof on the relay…", inv.Namespace))
		if err != nil {
			return "", err
		}
		if rep.State != ldrrelay.PairStateProved && rep.State != ldrrelay.PairStateAdmitting && rep.State != ldrrelay.PairStateCompleted {
			return "Challenge delivered. Waiting for the workstation to reconnect its proof on the relay.", nil
		}
	}
	if rep.State != ldrrelay.PairStateAdmitting && rep.State != ldrrelay.PairStateCompleted {
		if sc == nil {
			cl, sc, rep, err = openOrReopen()
			if err != nil {
				return "", err
			}
			if rep.Class != "ok" {
				return "", fmt.Errorf("relay refused pairing reopen (%s / %s)", rep.Class, rep.Code)
			}
		}
		actx, cancel := context.WithTimeout(w.ctx, 15*time.Second)
		aRep, aErr := sc.PairAdmit(actx, pm.SlotID, *expectedReqSHA)
		cancel()
		if aErr != nil {
			return "", aErr
		}
		if aRep.Class != "ok" {
			switch aRep.Code {
			case "pair_not_found", "expired":
				return "", errors.New("this pairing ticket has expired; create a new invitation in a fresh workspace")
			case "slot_closed":
				return "", errors.New("this pairing invitation was cancelled or closed; use a fresh workspace for a new invitation")
			case "request_mismatch":
				return "", errors.New("relay pairing slot request disagrees with the reviewed workstation request")
			default:
				return "", fmt.Errorf("relay refused pairing admission (%s / %s)", aRep.Class, aRep.Code)
			}
		}
		rep = aRep
	}

	// Close any active operator session before w.enroll opens auth.Admin under its exclusive client lock.
	if sc != nil {
		sc.Close()
		sc = nil
	}
	if cl != nil {
		cl.Close()
		cl = nil
	}

	w.emitProgress(fmt.Sprintf("Proof verified. Enrolling %q and activating reader epoch…", inv.Namespace))
	if err := w.enroll(auth, w.path("reviewed.cbor"), proofPath); err != nil {
		return "", err
	}
	_ = req
	if err := wizardSave(w.path("enrolled.txt"), []byte(fmt.Sprintf("%x\n", reqDigest))); err != nil {
		return "", err
	}
	return w.deliverCompletionReceipt(auth, pm, ticket, inv.Namespace, reqDigest, *expectedReqSHA)
}

func validateDesiredActor(name string) (string, error) {
	a := strings.TrimSpace(name)
	if a == "" {
		return "", nil
	}
	if len(a) > 64 || strings.HasPrefix(a, "-") || strings.IndexFunc(a, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return "", errors.New("choose an actor name without spaces, control characters, or a leading '-'")
	}
	return a, nil
}

func (w wizardArgs) readJoinTicketInput() (ldrclient.PairTicket, error) {
	if w.ticketStdin && w.ticketFile != "" {
		return ldrclient.PairTicket{}, errors.New("choose either --ticket-stdin or --ticket-file")
	}
	var supplied string
	if w.ticketStdin {
		raw, err := io.ReadAll(io.LimitReader(w.in, 8192))
		if err != nil {
			return ldrclient.PairTicket{}, err
		}
		supplied = strings.TrimSpace(string(raw))
	} else if w.ticketFile != "" {
		raw, err := wizardRead(w.ticketFile)
		if err != nil {
			return ldrclient.PairTicket{}, err
		}
		supplied = strings.TrimSpace(string(raw))
	}

	ticketPath := w.path("ticket.yip")
	hasSaved, err := wizardExists(ticketPath)
	if err != nil {
		return ldrclient.PairTicket{}, err
	}
	if supplied == "" {
		if !hasSaved {
			return ldrclient.PairTicket{}, errors.New("provide the pairing ticket via standard input (--ticket-stdin) or --ticket-file")
		}
		raw, err := wizardRead(ticketPath)
		if err != nil {
			return ldrclient.PairTicket{}, err
		}
		return ldrclient.ParsePairTicket(string(raw))
	}
	ticket, err := ldrclient.ParsePairTicket(supplied)
	if err != nil {
		return ldrclient.PairTicket{}, err
	}
	encoded, err := ticket.EncodeTicket()
	if err != nil {
		return ldrclient.PairTicket{}, err
	}
	if err := wizardSave(ticketPath, []byte(encoded+"\n")); err != nil {
		return ldrclient.PairTicket{}, err
	}
	return ticket, nil
}

func (w wizardArgs) finishWorkstationActivation(clientDir string, desiredActor string) (string, error) {
	if err := wizardLDR("join", "activate", "--dir", clientDir); err != nil {
		return "", fmt.Errorf("activation needs a verified enrollment and any granted reader key: %w", err)
	}
	if err := wizardLDR("sync", "--dir", clientDir, "--project", "--scan"); err != nil {
		return "", err
	}
	if desiredActor != "" {
		cl, err := ldrclient.OpenClient(clientDir)
		if err != nil {
			return "", err
		}
		credID, haveCred := cl.CredID()
		existing := cl.State().Line.Actors[desiredActor]
		cl.Close()
		if !haveCred {
			return "", errors.New("missing workstation credential")
		}
		wantToken := ldrrelay.CredToken(credID)
		if existing == nil || !existing.Live {
			if err := wizardLDR("actor", "declare", "--dir", clientDir, "--actor", desiredActor); err != nil {
				return "", err
			}
		} else if existing.Cred != wantToken {
			return "", fmt.Errorf("actor %q already belongs to another credential on this line", desiredActor)
		}
	}
	cl, err := ldrclient.OpenClient(clientDir)
	if err != nil {
		return "", err
	}
	defer cl.Close()
	st := cl.Status()
	if err := wizardSave(w.path("activated.txt"), []byte("active\n")); err != nil {
		return "", err
	}
	if desiredActor != "" {
		return fmt.Sprintf(
			"Active on line %s at verified checkpoint %d with actor %q. Client directory: %s\nNext, choose Connect local seat to explicitly route a local line through this actor.",
			st.LineID, st.CheckpointSeq, desiredActor, clientDir,
		), nil
	}
	return fmt.Sprintf(
		"Active on line %s at verified checkpoint %d. Client directory: %s\nNext, declare an actor and choose Connect local seat to route a local line.",
		st.LineID, st.CheckpointSeq, clientDir,
	), nil
}

func (w wizardArgs) pairJoin() (string, error) {
	desiredActor, err := validateDesiredActor(w.actor)
	if err != nil {
		return "", err
	}
	actorPath := w.path("actor.txt")
	if desiredActor != "" {
		if err := wizardSave(actorPath, []byte(desiredActor+"\n")); err != nil {
			return "", err
		}
	} else if exists, err := wizardExists(actorPath); err != nil {
		return "", err
	} else if exists {
		b, err := wizardRead(actorPath)
		if err != nil {
			return "", err
		}
		desiredActor = strings.TrimSpace(string(b))
	}

	clientDir := w.path("client")
	if activated, err := wizardExists(w.path("activated.txt")); err != nil {
		return "", err
	} else if activated {
		return w.finishWorkstationActivation(clientDir, desiredActor)
	}

	ticket, err := w.readJoinTicketInput()
	if err != nil {
		return "", err
	}
	pm, err := ticket.DeriveMaterial()
	if err != nil {
		return "", err
	}
	dialJoiner := func(origin ldrcrypto.RelayOrigin) (*ldrrelay.PairClient, error) {
		dctx, cancel := context.WithTimeout(w.ctx, 15*time.Second)
		defer cancel()
		return ldrrelay.DialPairClient(dctx, origin, ticket.LineID, pm.SlotID, pm.Signer)
	}

	activeOrigin := ticket.Origin
	pc, err := dialJoiner(activeOrigin)
	if err != nil {
		return "", err
	}
	defer func() {
		if pc != nil {
			pc.Close()
		}
	}()

	invPath := w.path("invitation.yip")
	hasInv, err := wizardExists(invPath)
	if err != nil {
		return "", err
	}
	if !hasInv {
		fctx, cancel := context.WithTimeout(w.ctx, 15*time.Second)
		status, fRep, err := pc.Fetch(fctx)
		cancel()
		if err != nil {
			return "", err
		}
		if status == http.StatusGone || fRep.Code == "cancelled" {
			return "", errors.New("this pairing invitation was cancelled by the operator")
		}
		if status != http.StatusOK || fRep.Class != "ok" || len(fRep.Invitation) == 0 {
			return "", errors.New("invalid, expired, or closed pairing ticket")
		}
		if fRep.ExpiresMS != ticket.ExpiresMS {
			return "", errors.New("pairing ticket expiry differs from the relay invitation")
		}
		invRaw, err := pm.Open(ldrclient.PairStepInvitation, fRep.Invitation)
		if err != nil {
			return "", fmt.Errorf("authenticate invitation envelope: %w", err)
		}
		var inv wizardInvitation
		if err := wizardJSON(invRaw, &inv); err != nil {
			return "", err
		}
		desc, _, err := inv.validate()
		if err != nil {
			return "", err
		}
		var peerSPKI *[32]byte
		if spki, ok := pc.PeerSPKISHA256(); ok {
			peerSPKI = &spki
		}
		if err := ticket.VerifyDescriptorMatchesTicket(desc, peerSPKI); err != nil {
			return "", err
		}
		if err := wizardRecord(invPath, inv); err != nil {
			return "", err
		}
	}

	var inv wizardInvitation
	if err := wizardLoad(invPath, &inv); err != nil {
		return "", err
	}
	desc, descDigest, err := inv.validate()
	if err != nil {
		return "", err
	}
	if err := ticket.VerifyDescriptorMatchesTicket(desc, nil); err != nil {
		return "", err
	}
	activeOrigin = desc.RelayOrigin

	reqPath := filepath.Join(clientDir, "request.cbor")
	err = wizardInitDir(clientDir, func(tmp string) error {
		ck, e := ldrclient.GenerateCredentialKeys(ldrcrypto.AlgEd25519)
		if e != nil {
			return e
		}
		grant := ldrcrypto.JoinGrant{NamespaceID: inv.Namespace, ActorLimit: inv.Limit, Reader: inv.Reader}
		req, e := ldrcrypto.SignJoinRequest(ck.Signing.Signer, ldrcrypto.JoinRequest{
			RequestID:        inv.ID,
			LineID:           desc.LineID,
			Generation:       desc.Generation,
			DescriptorDigest: descDigest,
			Grant:            grant,
			EncryptionKey:    ck.Encryption.PublicKey(),
		})
		if e != nil {
			return e
		}
		digest, e := ldrcrypto.VerifyJoinRequest(req)
		if e != nil {
			return e
		}
		cl, e := ldrclient.InitClientDir(ldrclient.InitDirOptions{
			Dir:                   tmp,
			DirKind:               ldrclient.DirKindMember,
			SignedDescriptor:      inv.Descriptor,
			CredKeys:              ck,
			ExpectedGrant:         &grant,
			ExpectedJoinReq:       inv.ID,
			ExpectedJoinReqDigest: &digest,
		})
		if e != nil {
			return e
		}
		cl.Close()
		return ldrclient.SaveJoinRequest(filepath.Join(tmp, "request.cbor"), req)
	})
	if err != nil {
		return "", err
	}
	_, reqDigest, err := ldrclient.LoadJoinRequest(reqPath)
	if err != nil {
		return "", err
	}

	reqSealPath := w.path("request.seal")
	var reqSeal []byte
	if exists, err := wizardExists(reqSealPath); err != nil {
		return "", err
	} else if !exists {
		reqRaw, err := wizardRead(reqPath)
		if err != nil {
			return "", err
		}
		reqSeal, err = pm.Seal(ldrclient.PairStepRequest, reqRaw)
		if err != nil {
			return "", err
		}
		if err := wizardSave(reqSealPath, reqSeal); err != nil {
			return "", err
		}
	} else {
		reqSeal, err = wizardRead(reqSealPath)
		if err != nil {
			return "", err
		}
	}
	myReqSHA := sha256.Sum256(reqSeal)

	submitReqOnce := func() (int, ldrrelay.PairStatusReply, error) {
		sctx, cancel := context.WithTimeout(w.ctx, 15*time.Second)
		defer cancel()
		return pc.SubmitRequest(sctx, reqSeal)
	}
	status, rep, err := submitReqOnce()
	if err != nil {
		return "", err
	}
	if status == http.StatusConflict || rep.Code == "already_claimed" {
		return "", errors.New("this pairing ticket has already been claimed by another workstation")
	}
	if status == http.StatusGone || rep.Code == "cancelled" {
		return "", errors.New("this pairing invitation was cancelled by the operator")
	}
	if status != http.StatusOK || rep.Class != "ok" {
		return "", fmt.Errorf("relay refused join request (%s / %s)", rep.Class, rep.Code)
	}
	if rep.HasRequest && rep.RequestSHA256 != myReqSHA {
		return "", errors.New("this pairing ticket has already been claimed by another workstation")
	}

	code := wizardCode(reqDigest)
	codeSummary := fmt.Sprintf(
		"Joining %s as %q · up to %d actors · receives encrypted content: %t\nRequest delivered. Confirm workstation code %s with the operator.",
		desc.RelayOrigin.URL, inv.Namespace, inv.Limit, inv.Reader, code,
	)

	deadline := time.Now().Add(defaultWizardWaitTimeout)
	pollJoiner := func(wantState func(ldrrelay.PairStatusReply) bool, waitingNote string) (ldrrelay.PairStatusReply, error) {
		if wantState(rep) || !w.wait {
			return rep, nil
		}
		w.emitProgress(waitingNote)
		for !wantState(rep) {
			if err := w.ctx.Err(); err != nil {
				return rep, err
			}
			rem := time.Until(deadline)
			if rem <= 0 {
				return rep, nil
			}
			if pc == nil {
				if err := sleepContext(w.ctx, pairRetryBackoff); err != nil {
					return rep, err
				}
				var dErr error
				pc, dErr = dialJoiner(activeOrigin)
				if dErr != nil {
					continue
				}
				stCode, nextRep, pErr := submitReqOnce()
				if pErr != nil || stCode == http.StatusTooManyRequests || (nextRep.Class == ldrcore.ClassAdmission && nextRep.Code == "overloaded") {
					pc.Close()
					pc = nil
					continue
				}
				if stCode == http.StatusGone || nextRep.Code == "cancelled" {
					return nextRep, errors.New("this pairing invitation was cancelled by the operator")
				}
				if stCode == http.StatusConflict || nextRep.Code == "already_claimed" || (nextRep.HasRequest && nextRep.RequestSHA256 != myReqSHA) {
					return nextRep, errors.New("this pairing ticket was claimed by another workstation")
				}
				if stCode != http.StatusOK || nextRep.Class != "ok" {
					return nextRep, errors.New("pairing invitation expired or closed on the relay")
				}
				rep = nextRep
				continue
			}
			waitMS := clampPollWaitMS(rem)
			pctx, cancel := context.WithTimeout(w.ctx, time.Duration(waitMS)*time.Millisecond+10*time.Second)
			stCode, nextRep, pErr := pc.Poll(pctx, rep.Rev, waitMS)
			cancel()
			if pErr != nil || stCode == http.StatusTooManyRequests || (nextRep.Class == ldrcore.ClassAdmission && nextRep.Code == "overloaded") {
				if w.ctx.Err() != nil {
					return rep, w.ctx.Err()
				}
				pc.Close()
				pc = nil
				continue
			}
			if stCode == http.StatusGone || nextRep.Code == "cancelled" {
				return nextRep, errors.New("this pairing invitation was cancelled by the operator")
			}
			if stCode == http.StatusConflict || nextRep.Code == "already_claimed" || (nextRep.HasRequest && nextRep.RequestSHA256 != myReqSHA) {
				return nextRep, errors.New("this pairing ticket was claimed by another workstation")
			}
			if stCode != http.StatusOK || nextRep.Class != "ok" {
				return nextRep, errors.New("pairing invitation expired or closed on the relay")
			}
			rep = nextRep
		}
		return rep, nil
	}

	proofSealPath := w.path("proof.seal")
	hasProofSeal, err := wizardExists(proofSealPath)
	if err != nil {
		return "", err
	}
	if !hasProofSeal && rep.State != ldrrelay.PairStateCompleted {
		rep, err = pollJoiner(func(s ldrrelay.PairStatusReply) bool {
			return len(s.Challenge) > 0 || s.State == ldrrelay.PairStateCompleted
		}, codeSummary+"\nWaiting for operator approval…")
		if err != nil {
			return "", err
		}
		if len(rep.Challenge) == 0 && rep.State != ldrrelay.PairStateCompleted {
			return codeSummary + " Return to this step to finish pairing once approved.", nil
		}
		if len(rep.Challenge) > 0 {
			chPlain, err := pm.Open(ldrclient.PairStepChallenge, rep.Challenge)
			if err != nil {
				return "", fmt.Errorf("decrypt operator challenge: %w", err)
			}
			chPath := w.path("challenge.cbor")
			if err := wizardSave(chPath, chPlain); err != nil {
				return "", err
			}
			opPubBytes, err := hex.DecodeString(inv.Operator)
			if err != nil {
				return "", err
			}
			if err := wizardSave(w.path("operator.pub"), opPubBytes); err != nil {
				return "", err
			}
			proofPath := w.path("proof.cbor")
			if exists, err := wizardExists(proofPath); err != nil {
				return "", err
			} else if !exists {
				if err := wizardLDR("join", "prove", "--dir", clientDir, "--operator-pub", w.path("operator.pub"), "--request", reqPath, "--challenge", chPath, "--out", proofPath); err != nil {
					return "", err
				}
			}
			proofRaw, err := wizardRead(proofPath)
			if err != nil {
				return "", err
			}
			proofSeal, err := pm.Seal(ldrclient.PairStepProof, proofRaw)
			if err != nil {
				return "", err
			}
			if err := wizardSave(proofSealPath, proofSeal); err != nil {
				return "", err
			}
		}
	}

	if rep.State != ldrrelay.PairStateCompleted {
		if pc == nil {
			pc, err = dialJoiner(activeOrigin)
			if err != nil {
				return "", err
			}
		}
		proofSeal, err := wizardRead(proofSealPath)
		if err != nil {
			return "", err
		}
		pctx, cancel := context.WithTimeout(w.ctx, 15*time.Second)
		stCode, pRep, err := pc.SubmitProof(pctx, myReqSHA, proofSeal)
		cancel()
		if err != nil {
			return "", err
		}
		if stCode != http.StatusOK || pRep.Class != "ok" {
			return "", fmt.Errorf("relay refused proof (%s / %s)", pRep.Class, pRep.Code)
		}
		rep = pRep
	}

	if rep.State != ldrrelay.PairStateCompleted {
		rep, err = pollJoiner(func(s ldrrelay.PairStatusReply) bool {
			return s.State == ldrrelay.PairStateCompleted && len(s.Complete) > 0
		}, "Proof delivered. Waiting for the operator to complete enrollment…")
		if err != nil {
			return "", err
		}
		if rep.State != ldrrelay.PairStateCompleted {
			// Even if the wakeup hasn't landed yet, check if enrollment already committed on the log.
			if msg, aErr := w.finishWorkstationActivation(clientDir, desiredActor); aErr == nil {
				return msg, nil
			}
			return "Proof delivered. Re-run this step to finish activation once the operator completes enrollment.", nil
		}
	}

	if len(rep.Complete) > 0 {
		compPlain, err := pm.Open(ldrclient.PairStepComplete, rep.Complete)
		if err != nil {
			return "", fmt.Errorf("authenticate enrollment wakeup: %w", err)
		}
		if string(compPlain) != fmt.Sprintf("%x\n", reqDigest) {
			return "", errors.New("pairing wakeup receipt belongs to another workstation request")
		}
	}

	if pc != nil {
		pc.Close()
		pc = nil
	}
	w.emitProgress("Enrollment wakeup received. Replaying line log from genesis to verify membership…")
	return w.finishWorkstationActivation(clientDir, desiredActor)
}
