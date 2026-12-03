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

func TestPairTerminalCapacityReservationAndOperatorOwnership(t *testing.T) {
	fx := startRelayFixture(t)
	fx.server.setTestSessionClock(func() time.Time { return time.UnixMilli(fx.clock.wall) }, 30*time.Minute)
	opKey1, _ := bootstrapOperatorAndReaderForPairTest(t, fx)
	fx.engine.SetMaxPairSlotsPerLine(2)
	ctx := context.Background()

	// Authorize a second operator on the same line to verify per-operator slot ownership vs shared cancel.
	fx.clock.wall += 1000
	fx.clock.mono += 1000
	opKey2, _ := ldrcrypto.GenerateEd25519Key()
	op2CBOR, _ := opKey2.PublicKey().ToCBOR()
	root1Prin := ldrcrypto.RootPrincipal(fx.root1.PublicKey())
	sRoot, err := DialSession(ctx, fx.origin, fx.lineID, fx.profDigest, 1, root1Prin, fx.root1)
	if err != nil {
		t.Fatal(err)
	}
	ar, err := sRoot.AnchorRequest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	authOp2 := signWireIntent(t, fx.root1, WireIntentInput{
		ProfileDigest: fx.profDigest, LineID: fx.lineID, Generation: 1,
		Origin: ldrcore.OriginRoot, Principal: root1Prin,
		OpID: "pair-auth-op-2", OpType: "operator_key_authorize",
		AuthEpoch: 2, SeenSeq: ar.Seq, SeenHead: ar.Head, ValidityMS: 60_000,
		PayloadCommit: ldrcrypto.EmptyPayloadCommit(),
		Expect:        ldrcrypto.ExpectMap{"root_rev": 2},
		Fields:        ldrcrypto.Map{{Key: "operator_key", Value: op2CBOR}},
	})
	if rep, err := sRoot.Submit(ctx, authOp2.RawBytes, nil, nil); err != nil || rep.Outcome.Kind != ldrcore.Committed {
		t.Fatalf("authorize op2: %+v, %v", rep, err)
	}
	if rep, err := sRoot.doPairOperatorCall(ctx, "pair/deadline", ldrcrypto.Map{{Key: "ttl_ms", Value: uint64(60_000)}}); err != nil || rep.Code != "unauthorized_principal" || rep.ExpiresMS != 0 {
		t.Fatalf("deadline for non-operator: %+v, %v", rep, err)
	}
	sRoot.Close()

	sOp1, err := DialSession(ctx, fx.origin, fx.lineID, fx.profDigest, 1, ldrcrypto.OperatorPrincipal(opKey1.PublicKey()), opKey1)
	if err != nil {
		t.Fatal(err)
	}
	defer sOp1.Close()
	sOp2, err := DialSession(ctx, fx.origin, fx.lineID, fx.profDigest, 1, ldrcrypto.OperatorPrincipal(opKey2.PublicKey()), opKey2)
	if err != nil {
		t.Fatal(err)
	}
	defer sOp2.Close()

	pairSignerA, _ := ldrcrypto.GenerateEd25519Key()
	pairSignerB, _ := ldrcrypto.GenerateEd25519Key()
	pairSignerC, _ := ldrcrypto.GenerateEd25519Key()
	slotA := [16]byte{0xa1}
	slotB := [16]byte{0xb2}
	slotC := [16]byte{0xc3}
	expShort := uint64(fx.clock.wall) + 5*60*1000
	expLong, err := sOp1.PairDeadline(ctx, 48*time.Hour)
	if want := uint64(fx.clock.wall) + uint64((48 * time.Hour).Milliseconds()); err != nil || expLong != want {
		t.Fatalf("48h deadline = %d, %v; want %d on the relay clock", expLong, err, want)
	}
	// A clock correction between quote and open must not stretch the window.
	fx.clock.wall--
	if rep, err := sOp1.PairOpen(ctx, PairOpenRequest{
		SlotID: slotB, PairPub: pairSignerB.PublicKey(), ExpiresMS: expLong, Invitation: []byte("inv-b"),
	}); err != nil || rep.Code != "ttl_too_long" {
		t.Fatalf("48h ticket after clock stepped back: %+v, %v", rep, err)
	}
	fx.clock.wall++ // The same slot and deadline succeed below once the clock catches up.
	for _, ttlMS := range []uint64{59_999, uint64(MaxPairTTL.Milliseconds()) + 1} {
		rep, err := sOp1.doPairOperatorCall(ctx, "pair/deadline", ldrcrypto.Map{{Key: "ttl_ms", Value: ttlMS}})
		if err != nil || rep.Code != "invalid_ttl" || rep.ExpiresMS != 0 {
			t.Fatalf("deadline for %d ms: %+v, %v", ttlMS, rep, err)
		}
	}

	// The longest supported invitation fits exactly. One millisecond more
	// must be rejected without reserving a slot on this Line.
	if rep, err := sOp1.PairOpen(ctx, PairOpenRequest{
		SlotID:     slotB,
		PairPub:    pairSignerB.PublicKey(),
		ExpiresMS:  expLong + 1,
		Invitation: []byte("inv-b"),
	}); err != nil || rep.Code != "ttl_too_long" {
		t.Fatalf("open beyond two days: %+v, %v", rep, err)
	}

	// Slot A opened by op1; op2 cannot poll/reopen/challenge/complete it, but CAN cancel it.
	if rep, err := sOp1.PairOpen(ctx, PairOpenRequest{
		SlotID:     slotA,
		PairPub:    pairSignerA.PublicKey(),
		ExpiresMS:  expShort,
		Invitation: []byte("inv-a"),
	}); err != nil || rep.Class != "ok" {
		t.Fatalf("open slotA: %+v, %v", rep, err)
	}
	if rep, err := sOp2.PairOperatorPoll(ctx, slotA, 0, 0); err != nil || rep.Code != "unauthorized_principal" {
		t.Fatalf("op2 poll on op1 slotA must fail unauthorized_principal, got %+v, %v", rep, err)
	}
	if rep, err := sOp2.PairOpen(ctx, PairOpenRequest{
		SlotID:     slotA,
		PairPub:    pairSignerA.PublicKey(),
		ExpiresMS:  expShort,
		Invitation: []byte("inv-a"),
	}); err != nil || rep.Code != "unauthorized_principal" {
		t.Fatalf("op2 reopen on op1 slotA must fail unauthorized_principal, got %+v, %v", rep, err)
	}
	// op2 cancels slotA -> terminal cancelled record #1 (unexpired until expShort).
	if rep, err := sOp2.PairCancel(ctx, slotA); err != nil || rep.State != PairStateCancelled {
		t.Fatalf("op2 PairCancel(slotA): %+v, %v", rep, err)
	}

	// Slot B opened and driven to completed -> terminal completed record #2 (unexpired until expLong).
	if rep, err := sOp1.PairOpen(ctx, PairOpenRequest{
		SlotID:     slotB,
		PairPub:    pairSignerB.PublicKey(),
		ExpiresMS:  expLong,
		Invitation: []byte("inv-b"),
	}); err != nil || rep.Class != "ok" {
		t.Fatalf("open slotB: %+v, %v", rep, err)
	}
	pcB, err := DialPairClient(ctx, fx.origin, fx.lineID, slotB, pairSignerB)
	if err != nil {
		t.Fatal(err)
	}
	defer pcB.Close()
	reqB := []byte("req-b")
	reqBSHA := sha256.Sum256(reqB)
	if st, _, err := pcB.SubmitRequest(ctx, reqB); err != nil || st != http.StatusOK {
		t.Fatalf("SubmitRequest(slotB): %d, %v", st, err)
	}
	if rep, err := sOp2.PairChallenge(ctx, slotB, reqBSHA, []byte("ch-b")); err != nil || rep.Code != "unauthorized_principal" {
		t.Fatalf("op2 PairChallenge on op1 slotB must fail unauthorized_principal, got %+v, %v", rep, err)
	}
	if rep, err := sOp1.PairChallenge(ctx, slotB, reqBSHA, []byte("ch-b")); err != nil || rep.State != PairStateChallenged {
		t.Fatalf("op1 PairChallenge(slotB): %+v, %v", rep, err)
	}
	if st, _, err := pcB.SubmitProof(ctx, reqBSHA, []byte("pr-b")); err != nil || st != http.StatusOK {
		t.Fatalf("SubmitProof(slotB): %d, %v", st, err)
	}
	if rep, err := sOp2.PairAdmit(ctx, slotB, reqBSHA); err != nil || rep.Code != "unauthorized_principal" {
		t.Fatalf("op2 PairAdmit on op1 slotB must fail unauthorized_principal, got %+v, %v", rep, err)
	}
	if rep, err := sOp1.PairAdmit(ctx, slotB, reqBSHA); err != nil || rep.State != PairStateAdmitting {
		t.Fatalf("op1 PairAdmit(slotB): %+v, %v", rep, err)
	}
	// Once PairAdmit crosses the admission decision point, co-operator PairCancel MUST refuse with slot_closed!
	if rep, err := sOp2.PairCancel(ctx, slotB); err != nil || rep.Code != "slot_closed" {
		t.Fatalf("op2 PairCancel on admitting slotB must fail slot_closed, got %+v, %v", rep, err)
	}
	// Idempotent PairAdmit retry succeeds cleanly.
	if rep, err := sOp1.PairAdmit(ctx, slotB, reqBSHA); err != nil || rep.State != PairStateAdmitting {
		t.Fatalf("op1 idempotent PairAdmit(slotB): %+v, %v", rep, err)
	}
	if rep, err := sOp2.PairComplete(ctx, slotB, reqBSHA, []byte("comp-b")); err != nil || rep.Code != "unauthorized_principal" {
		t.Fatalf("op2 PairComplete on op1 slotB must fail unauthorized_principal, got %+v, %v", rep, err)
	}
	if rep, err := sOp1.PairComplete(ctx, slotB, reqBSHA, []byte("comp-b")); err != nil || rep.State != PairStateCompleted {
		t.Fatalf("op1 PairComplete(slotB): %+v, %v", rep, err)
	}

	// Capacity (2) is now filled by 2 unexpired terminal records (slotA=cancelled, slotB=completed).
	if got, err := sOp1.PairDeadline(ctx, 5*time.Minute); err != nil || got != expShort {
		t.Fatalf("clock quote with all slots occupied = %d, %v; want %d", got, err, expShort)
	}
	// Opening slotC MUST return overloaded backpressure WITHOUT evicting slotA or slotB!
	if rep, err := sOp1.PairOpen(ctx, PairOpenRequest{
		SlotID:     slotC,
		PairPub:    pairSignerC.PublicKey(),
		ExpiresMS:  expLong,
		Invitation: []byte("inv-c"),
	}); err != nil || rep.Class != ldrcore.ClassAdmission || rep.Code != "overloaded" {
		t.Fatalf("expected overloaded backpressure when terminal records fill capacity, got %+v, %v", rep, err)
	}

	// Verify neither slotA nor slotB was evicted!
	pcA, err := DialPairClient(ctx, fx.origin, fx.lineID, slotA, pairSignerA)
	if err != nil {
		t.Fatal(err)
	}
	defer pcA.Close()
	if st, rep, err := pcA.Fetch(ctx); err != nil || st != http.StatusGone || rep.Code != "cancelled" {
		t.Fatalf("cancelled slotA must remain retained until expiry, got st=%d rep=%+v err=%v", st, rep, err)
	}
	if rep, err := sOp1.PairOpen(ctx, PairOpenRequest{
		SlotID:     slotB,
		PairPub:    pairSignerB.PublicKey(),
		ExpiresMS:  expLong,
		Invitation: []byte("inv-b"),
	}); err != nil || rep.Code != "slot_closed" {
		t.Fatalf("completed slotB must remain closed until expiry, got %+v, %v", rep, err)
	}

	// Advance clock past slotA's expiry (expShort) while slotB (expLong) remains unexpired:
	// slotA sweeps naturally, freeing capacity for slotC while keeping slotB closed!
	fx.clock.wall = int64(expShort) + 1
	if rep, err := sOp1.PairOpen(ctx, PairOpenRequest{
		SlotID:     slotC,
		PairPub:    pairSignerC.PublicKey(),
		ExpiresMS:  expLong + 60_000,
		Invitation: []byte("inv-c"),
	}); err != nil || rep.Class != "ok" || rep.State != PairStateOpen {
		t.Fatalf("slotC should succeed once slotA expires naturally, got %+v, %v", rep, err)
	}
	if rep, err := sOp1.PairOpen(ctx, PairOpenRequest{
		SlotID:     slotB,
		PairPub:    pairSignerB.PublicKey(),
		ExpiresMS:  expLong,
		Invitation: []byte("inv-b"),
	}); err != nil || rep.Code != "slot_closed" {
		t.Fatalf("slotB must still be retained and closed, got %+v, %v", rep, err)
	}

	fx.clock.wall = int64(expLong) - 1
	// Reconnect: the original operator session has a shorter lifetime than the card.
	nextSession, err := DialSession(ctx, fx.origin, fx.lineID, fx.profDigest, 1, ldrcrypto.OperatorPrincipal(opKey1.PublicKey()), opKey1)
	if err != nil {
		t.Fatal(err)
	}
	defer nextSession.Close()
	newSlot := PairOpenRequest{
		SlotID:     [16]byte{0xd4},
		PairPub:    pairSignerA.PublicKey(),
		ExpiresMS:  expLong + 60_000,
		Invitation: []byte("inv-d"),
	}
	if rep, err := nextSession.PairOpen(ctx, newSlot); err != nil || rep.Code != "overloaded" {
		t.Fatalf("capacity just before expiry: %+v, %v", rep, err)
	}
	fx.clock.wall = int64(expLong)
	if rep, err := nextSession.PairOpen(ctx, newSlot); err != nil || rep.State != PairStateOpen {
		t.Fatalf("capacity at expiry: %+v, %v", rep, err)
	}
}
