package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
	"github.com/apology-is-policy/yip/ldrvault"
)

// The first reader is a credential of the admin vault. Its actor limit is
// zero; Add this desk uses a different credential in the workstation vault.
func (b *teamBoard) prepareReader(ctx context.Context, l teamBoardLine) error {
	if l.Reader.Ref.Line == nil {
		for i, x := range b.lines {
			if x.Name != l.Name {
				continue
			}
			next := append([]teamBoardLine(nil), b.lines...)
			err := b.admin.Update(func(tx *ldrvault.Tx) error {
				var e error
				l.Reader, e = tx.NewCredential(l.ID, ldrcrypto.AlgEd25519)
				if e != nil {
					return e
				}
				l.ReaderRequestID = make([]byte, 16)
				if _, e = rand.Read(l.ReaderRequestID); e != nil {
					return e
				}
				next[i] = l
				return b.saveLines(tx, next)
			})
			if err != nil {
				return err
			}
			b.lines = next
			break
		}
	}
	cred, err := b.admin.Credential(l.Reader.Ref)
	if err != nil {
		return err
	}
	desc, d, _, _, err := ldrcrypto.VerifyLineBootstrap(l.Descriptor)
	if err != nil {
		return err
	}
	req, err := ldrcrypto.SignJoinRequest(cred.Signer(), ldrcrypto.JoinRequest{RequestID: l.ReaderRequestID, LineID: l.ID, Generation: desc.Generation, DescriptorDigest: d, EncryptionKey: l.Reader.EncryptionKey, Grant: ldrcrypto.JoinGrant{NamespaceID: "team-admin-reader", Reader: true}})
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
	return b.activateMembership(ctx, l, req)
}

func (b *teamBoard) commitMembership(ctx context.Context, l teamBoardLine, req ldrcrypto.JoinRequest, ch ldrcrypto.JoinChallenge, secret []byte, proof ldrcrypto.JoinProof) error {
	_, d, _, _, err := ldrcrypto.VerifyLineBootstrap(l.Descriptor)
	if err != nil {
		return err
	}
	if d != req.DescriptorDigest || !bytes.Equal(l.ID, req.LineID) {
		return errors.New("request belongs to another Line")
	}
	dig, err := ldrcrypto.VerifyJoinRequest(req)
	if err != nil {
		return err
	}
	if err = ldrcrypto.VerifyJoinProof(l.Operator, req, ch, secret, proof); err != nil {
		return err
	}
	fields := teamEnrollFields(req, dig)
	exact, err := ldrcrypto.MarshalCBOR(fields)
	if err != nil {
		return err
	}
	grant, err := b.admin.Approve(l.ID, l.Operator, ldrvault.Scope{Purposes: []string{ldrcrypto.PurposeSessionAuth, ldrcrypto.PurposeAnchorRequest, ldrcrypto.PurposeQuery}, OpTypes: []string{"credential_enroll"}, Max: 16, Require: func(info ldrvault.IntentInfo) error {
		if !bytes.Equal(info.Fields, exact) {
			return errors.New("admission differs from the reviewed request")
		}
		return nil
	}})
	if err != nil {
		return err
	}
	defer grant.Close()
	cl, err := ldrclient.OpenClient(b.lineDir(l))
	if err != nil {
		return err
	}
	defer cl.Close()
	if !bytes.Equal(cl.SignedDescriptor(), l.Descriptor) {
		return errors.New("Line checkpoint differs from this invitation")
	}
	km := &ldrclient.SigningKeyMaterial{Alg: l.Operator.Alg, Signer: grant}
	action := fmt.Sprintf("team-enroll-%x", dig)
	line, err := wizardAnchor(cl, km, false, action)
	if err != nil {
		return err
	}
	cid := ldrrelay.CredToken(req.CredID)
	matched := func() bool {
		ok, _ := cl.EnrollmentProgress(cid, hex.EncodeToString(req.RequestID), hex.EncodeToString(dig[:]))
		return ok
	}
	if cr := line.Credentials[cid]; cr != nil {
		if !cr.Revoked && matched() {
			return nil
		}
		return errors.New("credential was retired or enrolled under a different request")
	}
	sc, err := cl.Dial(ctx, ldrcrypto.PrincipalOperator)
	if err != nil {
		return err
	}
	defer sc.Close()
	op, err := cl.ComposeAndPersist(ldrclient.ComposeParams{Action: action, Origin: ldrcore.OriginOperator, OpType: "credential_enroll", Fields: fields})
	if err != nil {
		return err
	}
	rep, err := cl.Send(ctx, sc, op)
	if err != nil {
		return err
	}
	if rep.Outcome.Kind != ldrcore.Committed {
		return fmt.Errorf("admission did not commit (%s)", rep.Code)
	}
	if _, err = cl.Sync(ctx, sc); err != nil {
		return err
	}
	if !matched() {
		return errors.New("waiting for this request in the verified Line history")
	}
	return nil
}

func teamEnrollFields(req ldrcrypto.JoinRequest, digest [32]byte) ldrcrypto.Map {
	sk, _ := req.SigningKey.ToCBOR()
	ek, _ := req.EncryptionKey.ToCBOR()
	return ldrcrypto.Map{
		{Key: "cred_id", Value: req.CredID[:]}, {Key: "encryption_key", Value: ek},
		{Key: "grant", Value: ldrcrypto.Map{{Key: "actor_limit", Value: req.Grant.ActorLimit}, {Key: "namespace_id", Value: req.Grant.NamespaceID}, {Key: "reader", Value: req.Grant.Reader}}},
		{Key: "join_request_digest", Value: digest[:]}, {Key: "join_request_id", Value: req.RequestID}, {Key: "signing_key", Value: sk},
	}
}

// A fresh epoch for this admission is already present if verified history
// contains the exact enrollment and a later activation that includes this reader.
func (b *teamBoard) activateMembership(ctx context.Context, l teamBoardLine, req ldrcrypto.JoinRequest) error {
	dig, err := ldrcrypto.VerifyJoinRequest(req)
	if err != nil {
		return err
	}
	cid := ldrrelay.CredToken(req.CredID)
	g, err := b.admin.Approve(l.ID, l.Operator, ldrvault.Scope{Purposes: []string{ldrcrypto.PurposeSessionAuth, ldrcrypto.PurposeQuery, ldrcrypto.PurposeAnchorRequest}, OpTypes: []string{"key_epoch_activate"}, Max: 16})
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
		return errors.New("Line checkpoint differs from the workspace")
	}
	km := &ldrclient.SigningKeyMaterial{Alg: l.Operator.Alg, Signer: g}
	action := fmt.Sprintf("team-epoch-%x", dig)
	line, err := wizardAnchor(cl, km, false, action)
	if err != nil {
		return err
	}
	r := line.Credentials[cid]
	matched, active := cl.EnrollmentProgress(cid, hex.EncodeToString(req.RequestID), hex.EncodeToString(dig[:]))
	if !matched || r == nil || r.Revoked {
		return errors.New("the reviewed credential is missing or retired")
	}
	if active && slices.Contains(line.Readers[line.KeyEpoch], cid) {
		return nil
	}
	reader, err := b.admin.Credential(l.Reader.Ref)
	if err != nil {
		return err
	}
	sc, err := cl.Dial(ctx, ldrcrypto.PrincipalOperator)
	if err != nil {
		return err
	}
	defer sc.Close()
	op, err := cl.ComposeVaultEpochActivate(action, reader)
	if err != nil {
		return err
	}
	rep, err := cl.Send(ctx, sc, op)
	if err != nil {
		return err
	}
	if rep.Outcome.Kind != ldrcore.Committed {
		return fmt.Errorf("reader key activation did not commit (%s)", rep.Code)
	}
	if _, err = cl.Sync(ctx, sc); err != nil {
		return err
	}
	line = cl.State().Line
	if !slices.Contains(line.Readers[line.KeyEpoch], cid) {
		return errors.New("the workstation is waiting for its reader key activation")
	}
	return nil
}
