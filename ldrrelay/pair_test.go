package ldrrelay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

func bootstrapOperatorAndReaderForPairTest(t *testing.T, fx *relayFixture) (*ldrcrypto.Ed25519PrivateKey, *ldrcrypto.Ed25519PrivateKey) {
	t.Helper()
	ctx := context.Background()

	root1Prin := ldrcrypto.RootPrincipal(fx.root1.PublicKey())
	sRoot, err := DialSession(ctx, fx.origin, fx.lineID, fx.profDigest, 1, root1Prin, fx.root1)
	if err != nil {
		t.Fatalf("DialSession(root): %v", err)
	}
	defer sRoot.Close()

	sortedRoots, _ := ldrcrypto.CanonicalRootKeys([]ldrcrypto.PublicKey{fx.root1.PublicKey(), fx.root2.PublicKey()})
	rk0, _ := sortedRoots[0].ToCBOR()
	rk1, _ := sortedRoots[1].ToCBOR()
	profMap, _ := fx.desc.Profile.ToCBORMap()
	initEnv := signWireIntent(t, fx.root1, WireIntentInput{
		ProfileDigest: fx.profDigest, LineID: fx.lineID, Generation: 1,
		Origin: ldrcore.OriginRoot, Principal: root1Prin,
		OpID: "pair-init-1", OpType: "line_init",
		SeenSeq: 0, SeenHead: fx.genesis, ValidityMS: 0,
		PayloadCommit: ldrcrypto.EmptyPayloadCommit(),
		Fields: ldrcrypto.Map{
			{Key: "descriptor_digest", Value: fx.cd[:]},
			{Key: "profile", Value: profMap},
			{Key: "root_keys", Value: []any{rk0, rk1}},
		},
	})
	rep, err := sRoot.Submit(ctx, initEnv.RawBytes, nil, nil)
	if err != nil || rep.Outcome.Kind != ldrcore.Committed {
		t.Fatalf("line_init: %+v, %v", rep, err)
	}

	fx.clock.wall += 1000
	fx.clock.mono += 1000
	opKey, _ := ldrcrypto.GenerateEd25519Key()
	opCBOR, _ := opKey.PublicKey().ToCBOR()
	authOp := signWireIntent(t, fx.root1, WireIntentInput{
		ProfileDigest: fx.profDigest, LineID: fx.lineID, Generation: 1,
		Origin: ldrcore.OriginRoot, Principal: root1Prin,
		OpID: "pair-auth-op-1", OpType: "operator_key_authorize",
		AuthEpoch: 0, SeenSeq: 1, SeenHead: rep.Head, ValidityMS: 60_000,
		PayloadCommit: ldrcrypto.EmptyPayloadCommit(),
		Expect:        ldrcrypto.ExpectMap{"root_rev": 1},
		Fields:        ldrcrypto.Map{{Key: "operator_key", Value: opCBOR}},
	})
	rep, err = sRoot.Submit(ctx, authOp.RawBytes, nil, nil)
	if err != nil || rep.Outcome.Kind != ldrcore.Committed {
		t.Fatalf("operator_key_authorize: %+v, %v", rep, err)
	}

	opPrin := ldrcrypto.OperatorPrincipal(opKey.PublicKey())
	sOp, err := DialSession(ctx, fx.origin, fx.lineID, fx.profDigest, 1, opPrin, opKey)
	if err != nil {
		t.Fatalf("DialSession(op): %v", err)
	}
	defer sOp.Close()

	// Before any reader credential is enrolled, pair/open must refuse with no_active_reader.
	dummySigner, _ := ldrcrypto.GenerateEd25519Key()
	noReaderRep, err := sOp.PairOpen(ctx, PairOpenRequest{
		SlotID:     [16]byte{1},
		PairPub:    dummySigner.PublicKey(),
		ExpiresMS:  uint64(time.Now().Add(10 * time.Minute).UnixMilli()),
		Invitation: []byte("sealed-invite"),
	})
	if err != nil || noReaderRep.Code != "no_active_reader" {
		t.Fatalf("expected no_active_reader before admin reader enrollment, got %+v, %v", noReaderRep, err)
	}

	// Enroll admin reader credential.
	fx.clock.wall += 1000
	fx.clock.mono += 1000
	memSig, _ := ldrcrypto.GenerateEd25519Key()
	memEnc, _ := ldrcrypto.GenerateX25519Key()
	memCID, _ := ldrcrypto.DeriveCredID(memSig.PublicKey(), memEnc.PublicKey())
	skC, _ := memSig.PublicKey().ToCBOR()
	ekC, _ := memEnc.PublicKey().ToCBOR()
	enrollEnv := signWireIntent(t, opKey, WireIntentInput{
		ProfileDigest: fx.profDigest, LineID: fx.lineID, Generation: 1,
		Origin: ldrcore.OriginOperator, Principal: opPrin,
		OpID: "pair-enroll-admin", OpType: "credential_enroll",
		AuthEpoch: 1, SeenSeq: 2, SeenHead: rep.Head, ValidityMS: 60_000,
		PayloadCommit: ldrcrypto.EmptyPayloadCommit(),
		Fields: ldrcrypto.Map{
			{Key: "cred_id", Value: memCID[:]},
			{Key: "encryption_key", Value: ekC},
			{Key: "grant", Value: ldrcrypto.Map{
				{Key: "actor_limit", Value: uint64(2)},
				{Key: "namespace_id", Value: "admin"},
				{Key: "reader", Value: true},
			}},
			{Key: "join_request_digest", Value: bytes.Repeat([]byte{0x11}, 32)},
			{Key: "join_request_id", Value: bytes.Repeat([]byte{0x11}, 16)},
			{Key: "signing_key", Value: skC},
		},
	})
	rep, err = sOp.Submit(ctx, enrollEnv.RawBytes, nil, nil)
	if err != nil || rep.Outcome.Kind != ldrcore.Committed {
		t.Fatalf("credential_enroll: %+v, %v", rep, err)
	}

	// Non-operator principals (root and member credential) cannot open pairing slots.
	rootPairRep, err := sRoot.PairOpen(ctx, PairOpenRequest{
		SlotID:     [16]byte{2},
		PairPub:    dummySigner.PublicKey(),
		ExpiresMS:  uint64(time.Now().Add(10 * time.Minute).UnixMilli()),
		Invitation: []byte("sealed-invite"),
	})
	if err != nil || rootPairRep.Code != "unauthorized_principal" {
		t.Fatalf("root PairOpen should be unauthorized_principal, got %+v, %v", rootPairRep, err)
	}
	sMem, err := DialSession(ctx, fx.origin, fx.lineID, fx.profDigest, 1, ldrcrypto.CredentialPrincipal(memCID), memSig)
	if err != nil {
		t.Fatalf("DialSession(member): %v", err)
	}
	defer sMem.Close()
	memPairRep, err := sMem.PairOpen(ctx, PairOpenRequest{
		SlotID:     [16]byte{3},
		PairPub:    dummySigner.PublicKey(),
		ExpiresMS:  uint64(time.Now().Add(10 * time.Minute).UnixMilli()),
		Invitation: []byte("sealed-invite"),
	})
	if err != nil || memPairRep.Code != "unauthorized_principal" {
		t.Fatalf("member PairOpen should be unauthorized_principal, got %+v, %v", memPairRep, err)
	}
	return opKey, memSig
}

func TestPairMailboxSingleClaimRestartPersistenceAndClosedTombstones(t *testing.T) {
	fx := startRelayFixture(t)
	nowBase := time.UnixMilli(fx.clock.wall)
	fx.server.setTestSessionClock(func() time.Time { return time.UnixMilli(fx.clock.wall) }, 30*time.Minute)
	opKey, _ := bootstrapOperatorAndReaderForPairTest(t, fx)
	ctx := context.Background()

	opPrin := ldrcrypto.OperatorPrincipal(opKey.PublicKey())
	sOp, err := DialSession(ctx, fx.origin, fx.lineID, fx.profDigest, 1, opPrin, opKey)
	if err != nil {
		t.Fatal(err)
	}
	defer sOp.Close()

	pairSigner, _ := ldrcrypto.GenerateEd25519Key()
	wrongSigner, _ := ldrcrypto.GenerateEd25519Key()
	slotID := [16]byte{0xaa, 0xbb, 0xcc, 1}
	expiresMS := uint64(nowBase.Add(20 * time.Minute).UnixMilli())

	// Uninvited fetch on nonexistent slot gets uniform 404 pair_not_found.
	pcUnknown, err := DialPairClient(ctx, fx.origin, fx.lineID, slotID, pairSigner)
	if err != nil {
		t.Fatal(err)
	}
	if st, rep, err := pcUnknown.Fetch(ctx); err != nil || st != http.StatusNotFound || rep.Code != "pair_not_found" {
		t.Fatalf("unknown slot probe: status=%d rep=%+v err=%v", st, rep, err)
	}
	pcUnknown.Close()

	// Operator opens slot.
	openRep, err := sOp.PairOpen(ctx, PairOpenRequest{
		SlotID:     slotID,
		PairPub:    pairSigner.PublicKey(),
		ExpiresMS:  expiresMS,
		Invitation: []byte("sealed-invitation-v1"),
	})
	if err != nil || openRep.Class != "ok" || openRep.State != PairStateOpen {
		t.Fatalf("PairOpen: %+v, %v", openRep, err)
	}

	// Wrong signer still gets uniform 404 pair_not_found (no existence oracle).
	pcWrong, err := DialPairClient(ctx, fx.origin, fx.lineID, slotID, wrongSigner)
	if err != nil {
		t.Fatal(err)
	}
	if st, rep, err := pcWrong.Fetch(ctx); err != nil || st != http.StatusNotFound || rep.Code != "pair_not_found" {
		t.Fatalf("wrong signer probe: status=%d rep=%+v err=%v", st, rep, err)
	}
	pcWrong.Close()

	// Valid joiner fetches invitation and claims the slot (first-writer-wins).
	pc1, err := DialPairClient(ctx, fx.origin, fx.lineID, slotID, pairSigner)
	if err != nil {
		t.Fatal(err)
	}
	defer pc1.Close()
	if st, rep, err := pc1.Fetch(ctx); err != nil || st != http.StatusOK || !bytes.Equal(rep.Invitation, []byte("sealed-invitation-v1")) {
		t.Fatalf("valid Fetch: status=%d rep=%+v err=%v", st, rep, err)
	}
	req1 := []byte("sealed-join-request-legitimate")
	req1SHA := sha256.Sum256(req1)
	if st, rep, err := pc1.SubmitRequest(ctx, req1); err != nil || st != http.StatusOK || rep.RequestSHA256 != req1SHA {
		t.Fatalf("SubmitRequest(req1): status=%d rep=%+v err=%v", st, rep, err)
	}
	// Idempotent retry of req1 succeeds.
	if st, _, err := pc1.SubmitRequest(ctx, req1); err != nil || st != http.StatusOK {
		t.Fatalf("idempotent SubmitRequest(req1): status=%d err=%v", st, err)
	}
	// Rival request with same ticket fails with 409 already_claimed.
	if st, rep, err := pc1.SubmitRequest(ctx, []byte("sealed-join-request-rival")); err != nil || st != http.StatusConflict || rep.Code != "already_claimed" {
		t.Fatalf("rival SubmitRequest: status=%d rep=%+v err=%v", st, rep, err)
	}

	// Also open a second slot and cancel it before restart.
	cancelledSlot := [16]byte{0xdd, 0xee, 2}
	if rep, err := sOp.PairOpen(ctx, PairOpenRequest{
		SlotID:     cancelledSlot,
		PairPub:    pairSigner.PublicKey(),
		ExpiresMS:  expiresMS,
		Invitation: []byte("sealed-invitation-cancelled"),
	}); err != nil || rep.Class != "ok" {
		t.Fatalf("PairOpen(cancelledSlot): %+v, %v", rep, err)
	}
	if rep, err := sOp.PairCancel(ctx, cancelledSlot); err != nil || rep.State != PairStateCancelled {
		t.Fatalf("PairCancel: %+v, %v", rep, err)
	}

	// Restart relay and verify durable survival of:
	// 1. Absolute expires_ms
	// 2. Original request_sha256 binding on claimed slot (rejecting rival request & preserving claim on reopen)
	// 3. Cancelled slot stays closed!
	sOp.Close()
	pc1.Close()
	fx.restart(t)
	fx.server.setTestSessionClock(func() time.Time { return time.UnixMilli(fx.clock.wall) }, 30*time.Minute)

	sOp2, err := DialSession(ctx, fx.origin, fx.lineID, fx.profDigest, 1, opPrin, opKey)
	if err != nil {
		t.Fatal(err)
	}
	defer sOp2.Close()

	// Cancelled slot cannot be reopened after restart.
	if rep, err := sOp2.PairOpen(ctx, PairOpenRequest{
		SlotID:     cancelledSlot,
		PairPub:    pairSigner.PublicKey(),
		ExpiresMS:  expiresMS,
		Invitation: []byte("sealed-invitation-cancelled"),
	}); err != nil || rep.Code != "slot_closed" {
		t.Fatalf("reopening cancelled slot after restart must fail slot_closed, got %+v, %v", rep, err)
	}

	// Reopening claimed slot preserves state=requested and req1SHA, and rejects wrong ExpectedRequestSHA256.
	wrongSHA := [32]byte{0xff}
	if rep, err := sOp2.PairOpen(ctx, PairOpenRequest{
		SlotID:                slotID,
		PairPub:               pairSigner.PublicKey(),
		ExpiresMS:             expiresMS,
		Invitation:            []byte("sealed-invitation-v1"),
		ExpectedRequestSHA256: &wrongSHA,
	}); err != nil || rep.Code != "request_mismatch" {
		t.Fatalf("reopen with wrong expected request SHA: %+v, %v", rep, err)
	}
	reopenRep, err := sOp2.PairOpen(ctx, PairOpenRequest{
		SlotID:                slotID,
		PairPub:               pairSigner.PublicKey(),
		ExpiresMS:             expiresMS,
		Invitation:            []byte("sealed-invitation-v1"),
		ExpectedRequestSHA256: &req1SHA,
	})
	if err != nil || reopenRep.State != PairStateRequested || reopenRep.RequestSHA256 != req1SHA || reopenRep.ExpiresMS != expiresMS {
		t.Fatalf("reopen claimed slot after restart: %+v, %v", reopenRep, err)
	}

	// Complete challenge -> proof -> complete, then restart again and verify completed tombstone stays closed.
	if rep, err := sOp2.PairChallenge(ctx, slotID, req1SHA, []byte("sealed-challenge")); err != nil || rep.State != PairStateChallenged {
		t.Fatalf("PairChallenge: %+v, %v", rep, err)
	}
	pc2, err := DialPairClient(ctx, fx.origin, fx.lineID, slotID, pairSigner)
	if err != nil {
		t.Fatal(err)
	}
	defer pc2.Close()
	if st, rep, err := pc2.SubmitProof(ctx, req1SHA, []byte("sealed-proof")); err != nil || st != http.StatusOK || rep.State != PairStateProved {
		t.Fatalf("SubmitProof: st=%d rep=%+v err=%v", st, rep, err)
	}
	if rep, err := sOp2.PairComplete(ctx, slotID, req1SHA, []byte("sealed-complete")); err != nil || rep.State != PairStateCompleted {
		t.Fatalf("PairComplete: %+v, %v", rep, err)
	}

	sOp2.Close()
	pc2.Close()
	fx.restart(t)
	fx.server.setTestSessionClock(func() time.Time { return time.UnixMilli(fx.clock.wall) }, 30*time.Minute)

	sOp3, err := DialSession(ctx, fx.origin, fx.lineID, fx.profDigest, 1, opPrin, opKey)
	if err != nil {
		t.Fatal(err)
	}
	defer sOp3.Close()
	if rep, err := sOp3.PairOpen(ctx, PairOpenRequest{
		SlotID:     slotID,
		PairPub:    pairSigner.PublicKey(),
		ExpiresMS:  expiresMS,
		Invitation: []byte("sealed-invitation-v1"),
	}); err != nil || rep.Code != "slot_closed" {
		t.Fatalf("completed slot must remain closed after restart, got %+v, %v", rep, err)
	}

	// Advance clock past absolute expires_ms: slot expires deterministically.
	fx.clock.wall = int64(expiresMS) + 1
	pc3, err := DialPairClient(ctx, fx.origin, fx.lineID, slotID, pairSigner)
	if err != nil {
		t.Fatal(err)
	}
	defer pc3.Close()
	if st, rep, err := pc3.Fetch(ctx); err != nil || st != http.StatusNotFound || rep.Code != "pair_not_found" {
		t.Fatalf("expired slot must return 404 pair_not_found, got st=%d rep=%+v err=%v", st, rep, err)
	}
}

func TestPairWaiterBoundsGlobalPerSlotAndDisconnectRelease(t *testing.T) {
	fx := startRelayFixture(t)
	opKey, _ := bootstrapOperatorAndReaderForPairTest(t, fx)
	// Cap total waiters across relay to 2, and per-slot waiters to 1!
	fx.server.SetPairWaitLimits(2, 1)

	ctx := context.Background()
	opPrin := ldrcrypto.OperatorPrincipal(opKey.PublicKey())
	sOp, err := DialSession(ctx, fx.origin, fx.lineID, fx.profDigest, 1, opPrin, opKey)
	if err != nil {
		t.Fatal(err)
	}
	defer sOp.Close()

	expMS := uint64(time.Now().Add(10 * time.Minute).UnixMilli())
	var signers [3]*ldrcrypto.Ed25519PrivateKey
	var slots [3][16]byte
	for i := range 3 {
		signers[i], _ = ldrcrypto.GenerateEd25519Key()
		slots[i] = [16]byte{byte(i + 10)}
		if rep, err := sOp.PairOpen(ctx, PairOpenRequest{
			SlotID:     slots[i],
			PairPub:    signers[i].PublicKey(),
			ExpiresMS:  expMS,
			Invitation: []byte("inv"),
		}); err != nil || rep.Class != "ok" {
			t.Fatalf("PairOpen[%d]: %+v, %v", i, rep, err)
		}
	}

	// Park waiter 1 on slot 0 (rev=1, waiting for >1).
	w1Ctx, cancelW1 := context.WithCancel(ctx)
	defer cancelW1()
	pc1, err := DialPairClient(w1Ctx, fx.origin, fx.lineID, slots[0], signers[0])
	if err != nil {
		t.Fatal(err)
	}
	w1Done := make(chan struct{})
	go func() {
		defer close(w1Done)
		_, _, _ = pc1.Poll(w1Ctx, 1, 10_000)
	}()

	// Wait until slot 0 has 1 active waiter.
	deadline := time.Now().Add(2 * time.Second)
	for len(fx.server.pairWaitSlots) < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(fx.server.pairWaitSlots) != 1 {
		t.Fatalf("expected 1 active global waiter, got %d", len(fx.server.pairWaitSlots))
	}

	// Per-slot cap (1): a second waiter on slots[0] must be rejected with 429 overloaded immediately.
	pc1Dup, err := DialPairClient(ctx, fx.origin, fx.lineID, slots[0], signers[0])
	if err != nil {
		t.Fatal(err)
	}
	defer pc1Dup.Close()
	if st, rep, err := pc1Dup.Poll(ctx, 1, 5_000); err != nil || st != http.StatusTooManyRequests || rep.Code != "overloaded" {
		t.Fatalf("expected per-slot wait overload on slots[0], got st=%d rep=%+v err=%v", st, rep, err)
	}

	// Park waiter 2 on slot 1 -> hits global cap (2).
	w2Ctx, cancelW2 := context.WithCancel(ctx)
	pc2, err := DialPairClient(w2Ctx, fx.origin, fx.lineID, slots[1], signers[1])
	if err != nil {
		cancelW2()
		t.Fatal(err)
	}
	w2Done := make(chan struct{})
	defer func() {
		cancelW2()
		<-w2Done
		pc2.Close()
	}()
	go func() {
		defer close(w2Done)
		_, _, _ = pc2.Poll(w2Ctx, 1, 10_000)
	}()
	for len(fx.server.pairWaitSlots) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	// Global cap (2): waiter on slot 2 must be rejected with 429 overloaded immediately.
	pc3, err := DialPairClient(ctx, fx.origin, fx.lineID, slots[2], signers[2])
	if err != nil {
		t.Fatal(err)
	}
	defer pc3.Close()
	if st, rep, err := pc3.Poll(ctx, 1, 5_000); err != nil || st != http.StatusTooManyRequests || rep.Code != "overloaded" {
		t.Fatalf("expected global wait overload on slots[2], got st=%d rep=%+v err=%v", st, rep, err)
	}

	// Disconnect waiter 1 abruptly: both global and slot[0] wait slots must release immediately!
	cancelW1()
	pc1.Close()
	<-w1Done
	releaseDeadline := time.Now().Add(2 * time.Second)
	for len(fx.server.pairWaitSlots) != 1 && time.Now().Before(releaseDeadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(fx.server.pairWaitSlots) != 1 {
		t.Fatalf("disconnecting waiter 1 did not release global wait slot (got %d)", len(fx.server.pairWaitSlots))
	}

	// Now a brief 30ms wait on slots[0] succeeds cleanly!
	if st, rep, err := pc1Dup.Poll(ctx, 1, 30); err != nil || st != http.StatusOK || rep.Class != "ok" {
		t.Fatalf("slot[0] wait after disconnect failed: st=%d rep=%+v err=%v", st, rep, err)
	}
}
