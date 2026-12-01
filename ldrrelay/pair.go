package ldrrelay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrstore"
)

const (
	// MaxPairSlotsPerLine bounds total retained pairing records per line
	// (active slots + unexpired completed/cancelled terminal records), so
	// admission reserves capacity to retain every terminal record until its
	// absolute ticket expiry without eviction.
	MaxPairSlotsPerLine  = 64
	MaxPairEnvelopeBytes = 16 * 1024
	maxPairHTTPBodyBytes = 32 * 1024
	maxPairStoreBytes    = 2 * 1024 * 1024

	DefaultPairTTL               = 30 * time.Minute
	MaxPairTTL                   = 48 * time.Hour
	MaxPairWaitDuration          = 25 * time.Second
	pairDeadlineCapabilityHeader = "Yip-Pair-Deadline"

	MaxPairWaitersTotal   = 64
	MaxPairWaitersPerSlot = 2

	PurposePairTurn = "yip.ldr.pair.turn"

	PairStateOpen       = "open"
	PairStateRequested  = "requested"
	PairStateChallenged = "challenged"
	PairStateProved     = "proved"
	PairStateAdmitting  = "admitting"
	PairStateCompleted  = "completed"
	PairStateCancelled  = "cancelled"
)

type pairSlot struct {
	slotID             [16]byte
	hexID              string
	operatorToken      string
	pairPub            ldrcrypto.PublicKey
	createdAtMS        uint64
	expiresMS          uint64
	state              string
	rev                uint64
	hasBoundRequest    bool
	boundRequestSHA256 [32]byte
	hasRequest         bool
	requestSHA256      [32]byte
	hasProof           bool
	proofSHA256        [32]byte

	invitation []byte
	request    []byte
	challenge  []byte
	proof      []byte
	complete   []byte

	waitCh  chan struct{}
	waiters int
}

func (ps *pairSlot) isTerminal() bool {
	return ps.state == PairStateCompleted || ps.state == PairStateCancelled
}

func (ps *pairSlot) cloneValue() pairSlot {
	cp := *ps
	cp.pairPub = ps.pairPub.Clone()
	cp.invitation = bytes.Clone(ps.invitation)
	cp.request = bytes.Clone(ps.request)
	cp.challenge = bytes.Clone(ps.challenge)
	cp.proof = bytes.Clone(ps.proof)
	cp.complete = bytes.Clone(ps.complete)
	return cp
}

// SetPairWaitLimits overrides the relay-wide and per-slot concurrent long-poll
// waiter caps (intended for deterministic admission and disconnect tests).
func (s *RelayServer) SetPairWaitLimits(total, perSlot int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if total <= 0 {
		total = MaxPairWaitersTotal
	}
	if perSlot <= 0 {
		perSlot = MaxPairWaitersPerSlot
	}
	s.pairWaitSlots = make(chan struct{}, total)
	s.pairMaxSlotWaiters = perSlot
}

func (s *RelayServer) maxSlotWaiters() int {
	s.mu.Lock()
	n := s.pairMaxSlotWaiters
	s.mu.Unlock()
	if n <= 0 {
		return MaxPairWaitersPerSlot
	}
	return n
}

func (s *RelayServer) nowUnixMS() uint64 {
	ms := s.now().UnixMilli()
	if ms < 0 {
		return 0
	}
	return uint64(ms)
}

func encodePairSlotCBOR(ps *pairSlot) (ldrcrypto.Map, error) {
	pkCBOR, err := ps.pairPub.ToCBOR()
	if err != nil {
		return nil, err
	}
	m := ldrcrypto.Map{
		{Key: "created_at_ms", Value: ps.createdAtMS},
		{Key: "expires_ms", Value: ps.expiresMS},
		{Key: "operator", Value: ps.operatorToken},
		{Key: "pair_pub", Value: pkCBOR},
		{Key: "rev", Value: ps.rev},
		{Key: "slot_id", Value: bytes.Clone(ps.slotID[:])},
		{Key: "state", Value: ps.state},
	}
	if ps.hasBoundRequest {
		m = append(m, ldrcrypto.MapEntry{Key: "bound_request_sha256", Value: bytes.Clone(ps.boundRequestSHA256[:])})
	}
	if ps.hasRequest {
		m = append(m, ldrcrypto.MapEntry{Key: "request_sha256", Value: bytes.Clone(ps.requestSHA256[:])})
	}
	if ps.hasProof {
		m = append(m, ldrcrypto.MapEntry{Key: "proof_sha256", Value: bytes.Clone(ps.proofSHA256[:])})
	}
	if len(ps.invitation) > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "invitation", Value: bytes.Clone(ps.invitation)})
	}
	if len(ps.request) > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "request", Value: bytes.Clone(ps.request)})
	}
	if len(ps.challenge) > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "challenge", Value: bytes.Clone(ps.challenge)})
	}
	if len(ps.proof) > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "proof", Value: bytes.Clone(ps.proof)})
	}
	if len(ps.complete) > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "complete", Value: bytes.Clone(ps.complete)})
	}
	return m, nil
}

func decodePairSlotCBOR(raw any) (*pairSlot, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("pair slot must be map")
	}
	if err := ldrcrypto.RequireExactKeys(m,
		[]string{"created_at_ms", "expires_ms", "operator", "pair_pub", "rev", "slot_id", "state"},
		"bound_request_sha256", "challenge", "complete", "invitation", "proof", "proof_sha256", "request", "request_sha256",
	); err != nil {
		return nil, err
	}
	sid, err := ldrcrypto.MapBytesLen(m, "slot_id", 16)
	if err != nil {
		return nil, err
	}
	pk, err := ldrcrypto.ParsePublicKey(m["pair_pub"])
	if err != nil {
		return nil, err
	}
	if err := pk.ValidateSigningKey(); err != nil {
		return nil, err
	}
	opTok, err := ldrcrypto.MapString(m, "operator")
	if err != nil || opTok == "" {
		return nil, errors.New("invalid pair slot operator")
	}
	createdAt, err := ldrcrypto.MapUint(m, "created_at_ms")
	if err != nil {
		return nil, err
	}
	expiresMS, err := ldrcrypto.MapUint(m, "expires_ms")
	if err != nil || expiresMS == 0 {
		return nil, errors.New("invalid pair slot expires_ms")
	}
	rev, err := ldrcrypto.MapUint(m, "rev")
	if err != nil || rev == 0 {
		return nil, errors.New("invalid pair slot rev")
	}
	st, err := ldrcrypto.MapString(m, "state")
	if err != nil {
		return nil, err
	}
	switch st {
	case PairStateOpen, PairStateRequested, PairStateChallenged, PairStateProved, PairStateAdmitting, PairStateCompleted, PairStateCancelled:
	default:
		return nil, fmt.Errorf("unknown pair slot state %q", st)
	}
	ps := &pairSlot{
		hexID:         hex.EncodeToString(sid),
		operatorToken: opTok,
		pairPub:       pk,
		createdAtMS:   createdAt,
		expiresMS:     expiresMS,
		state:         st,
		rev:           rev,
		waitCh:        make(chan struct{}),
	}
	copy(ps.slotID[:], sid)
	if b, has := m["bound_request_sha256"]; has {
		bs, ok := b.([]byte)
		if !ok || len(bs) != 32 {
			return nil, errors.New("invalid bound_request_sha256")
		}
		copy(ps.boundRequestSHA256[:], bs)
		ps.hasBoundRequest = true
	}
	if b, has := m["request_sha256"]; has {
		bs, ok := b.([]byte)
		if !ok || len(bs) != 32 {
			return nil, errors.New("invalid request_sha256")
		}
		copy(ps.requestSHA256[:], bs)
		ps.hasRequest = true
	}
	if b, has := m["proof_sha256"]; has {
		bs, ok := b.([]byte)
		if !ok || len(bs) != 32 {
			return nil, errors.New("invalid proof_sha256")
		}
		copy(ps.proofSHA256[:], bs)
		ps.hasProof = true
	}
	readEnv := func(key string) ([]byte, error) {
		if _, has := m[key]; !has {
			return nil, nil
		}
		b, err := ldrcrypto.MapBytes(m, key)
		if err != nil || len(b) == 0 || len(b) > MaxPairEnvelopeBytes {
			return nil, fmt.Errorf("invalid %s envelope", key)
		}
		return bytes.Clone(b), nil
	}
	if ps.invitation, err = readEnv("invitation"); err != nil {
		return nil, err
	}
	if ps.request, err = readEnv("request"); err != nil {
		return nil, err
	}
	if ps.challenge, err = readEnv("challenge"); err != nil {
		return nil, err
	}
	if ps.proof, err = readEnv("proof"); err != nil {
		return nil, err
	}
	if ps.complete, err = readEnv("complete"); err != nil {
		return nil, err
	}
	if len(ps.request) > 0 {
		sum := sha256.Sum256(ps.request)
		if !ps.hasRequest || ps.requestSHA256 != sum {
			return nil, errors.New("pair slot request digest mismatch")
		}
	}
	if len(ps.proof) > 0 {
		sum := sha256.Sum256(ps.proof)
		if !ps.hasProof || ps.proofSHA256 != sum {
			return nil, errors.New("pair slot proof digest mismatch")
		}
	}
	return ps, nil
}

func (e *RelayEngine) loadLinePairings(lineID []byte) (map[string]*pairSlot, error) {
	out := make(map[string]*pairSlot)
	ps, ok := e.store.(ldrstore.PairingStore)
	if !ok {
		return out, nil
	}
	raw, err := ps.LoadPairings(lineID)
	if err != nil || len(raw) == 0 {
		return out, err
	}
	dec, err := ldrcrypto.UnmarshalCBOR(raw, ldrcrypto.Limits{MaxBytes: maxPairStoreBytes, MaxDepth: 16, MaxItems: 16384})
	if err != nil {
		return nil, fmt.Errorf("ldrrelay: corrupt pairings snapshot: %w", err)
	}
	m, ok := dec.(map[string]any)
	if !ok {
		return nil, errors.New("ldrrelay: pairings snapshot must be CBOR map")
	}
	if err := ldrcrypto.RequireExactKeys(m, []string{"slots", "v"}); err != nil {
		return nil, fmt.Errorf("ldrrelay: invalid pairings snapshot keys: %w", err)
	}
	if v, err := ldrcrypto.MapUint(m, "v"); err != nil || v != 1 {
		return nil, errors.New("ldrrelay: unsupported pairings snapshot version")
	}
	arr, err := ldrcrypto.MapArray(m, "slots")
	if err != nil {
		return nil, err
	}
	nowMS := uint64(max(int64(0), e.nowFn().WallMS))
	for _, elem := range arr {
		slot, err := decodePairSlotCBOR(elem)
		if err != nil {
			return nil, fmt.Errorf("ldrrelay: invalid pairing slot: %w", err)
		}
		if nowMS > 0 && nowMS >= slot.expiresMS {
			continue
		}
		out[slot.hexID] = slot
	}
	return out, nil
}

func sweepExpiredPairingsMapLocked(slots map[string]*pairSlot, nowMS uint64) bool {
	changed := false
	for k, sl := range slots {
		if nowMS >= sl.expiresMS {
			if sl.waitCh != nil {
				close(sl.waitCh)
				sl.waitCh = make(chan struct{})
			}
			delete(slots, k)
			changed = true
		}
	}
	return changed
}

// SetMaxPairSlotsPerLine overrides the per-line pairing slot capacity
// (active + unexpired terminal records; <= 0 restores MaxPairSlotsPerLine).
func (e *RelayEngine) SetMaxPairSlotsPerLine(n int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.maxPairSlots = n
}

func (e *RelayEngine) maxPairSlotsCap() int {
	e.mu.RLock()
	n := e.maxPairSlots
	e.mu.RUnlock()
	if n <= 0 {
		return MaxPairSlotsPerLine
	}
	return n
}

// commitPairSlotUpdateLocked persists the prospective pairing map (when backed by
// ldrstore.PairingStore) BEFORE mutating rt.pairings or waking waiters. Unexpired
// terminal (completed/cancelled) records are never evicted before their expires_ms.
func (e *RelayEngine) commitPairSlotUpdateLocked(rt *lineRuntime, nowMS uint64, updated *pairSlot) error {
	sweepExpiredPairingsMapLocked(rt.pairings, nowMS)

	if ps, ok := e.store.(ldrstore.PairingStore); ok {
		keys := make([]string, 0, len(rt.pairings)+1)
		seenUpdated := false
		for k := range rt.pairings {
			if k == updated.hexID {
				seenUpdated = true
			}
			keys = append(keys, k)
		}
		if !seenUpdated {
			keys = append(keys, updated.hexID)
		}
		sort.Strings(keys)
		arr := make([]any, 0, len(keys))
		for _, k := range keys {
			sl := rt.pairings[k]
			if k == updated.hexID {
				sl = updated
			}
			em, err := encodePairSlotCBOR(sl)
			if err != nil {
				return err
			}
			arr = append(arr, em)
		}
		raw, err := ldrcrypto.MarshalCBORWithLimits(ldrcrypto.Map{
			{Key: "slots", Value: arr},
			{Key: "v", Value: uint64(1)},
		}, ldrcrypto.Limits{MaxBytes: maxPairStoreBytes, MaxDepth: 16, MaxItems: 16384})
		if err != nil {
			return err
		}
		if err := ps.SavePairings(rt.lineID, raw); err != nil {
			return err
		}
	}

	if prev := rt.pairings[updated.hexID]; prev != nil {
		updated.waiters = prev.waiters
		if prev.waitCh != nil {
			close(prev.waitCh)
		}
	}
	updated.waitCh = make(chan struct{})
	if rt.pairings == nil {
		rt.pairings = make(map[string]*pairSlot)
	}
	rt.pairings[updated.hexID] = updated
	return nil
}

func (rt *lineRuntime) checkOperatorForPairLocked(sessPrincipal ldrcrypto.Principal, requireReader bool) (string, uint64, string, string) {
	if rt.quarantined {
		return "", 0, ldrcore.ClassAdmission, "storage_quarantined"
	}
	_, stg := rt.resolveSignerKeyLocked(sessPrincipal)
	switch stg {
	case standingRevoked:
		return "", 0, ldrcore.ClassUnresolved, "revoked"
	case standingNever:
		return "", 0, ldrcore.ClassAdmission, "unknown_signer"
	}
	if sessPrincipal.Kind != ldrcrypto.PrincipalOperator || sessPrincipal.Key == nil {
		return "", 0, ldrcore.ClassAdmission, "unauthorized_principal"
	}
	opTok, err := KeyToken(*sessPrincipal.Key)
	if err != nil || !slices.Contains(rt.state.Line.Operators, opTok) {
		return "", 0, ldrcore.ClassAdmission, "unauthorized_principal"
	}
	if requireReader {
		hasReader := false
		for _, cr := range rt.state.Line.Credentials {
			if cr != nil && !cr.Revoked && cr.Reader {
				hasReader = true
				break
			}
		}
		if !hasReader {
			return "", 0, ldrcore.Rejected, "no_active_reader"
		}
	}
	gen := uint64(rt.state.Line.Generation)
	if gen == 0 {
		gen = 1
	}
	return opTok, gen, "", ""
}

// PairOpenRequest carries the operator's parameters to open or idempotently
// re-open a pairing ceremony slot.
type PairOpenRequest struct {
	SlotID                [16]byte
	PairPub               ldrcrypto.PublicKey
	ExpiresMS             uint64
	Invitation            []byte
	ExpectedRequestSHA256 *[32]byte
}

// PairStatusReply summarizes a pairing slot's state and envelopes.
type PairStatusReply struct {
	Class         string
	Code          string
	State         string
	Rev           uint64
	ExpiresMS     uint64
	HasRequest    bool
	RequestSHA256 [32]byte
	Invitation    []byte
	Request       []byte
	Challenge     []byte
	Proof         []byte
	Complete      []byte
}

func snapshotPairStatus(ps *pairSlot) PairStatusReply {
	return PairStatusReply{
		Class:         "ok",
		State:         ps.state,
		Rev:           ps.rev,
		ExpiresMS:     ps.expiresMS,
		HasRequest:    ps.hasRequest,
		RequestSHA256: ps.requestSHA256,
		Invitation:    bytes.Clone(ps.invitation),
		Request:       bytes.Clone(ps.request),
		Challenge:     bytes.Clone(ps.challenge),
		Proof:         bytes.Clone(ps.proof),
		Complete:      bytes.Clone(ps.complete),
	}
}

// pairDeadline quotes the relay clock without creating or refreshing a slot.
func (e *RelayEngine) pairDeadline(lineID []byte, principal ldrcrypto.Principal, nowMS, ttlMS uint64) PairStatusReply {
	rt, ok := e.getLine(lineID)
	if !ok {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "wrong_line"}
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if _, _, class, code := rt.checkOperatorForPairLocked(principal, true); code != "" {
		return PairStatusReply{Class: class, Code: code}
	}
	if ttlMS < uint64(time.Minute.Milliseconds()) || ttlMS > uint64(MaxPairTTL.Milliseconds()) {
		return PairStatusReply{Class: ldrcore.Rejected, Code: "invalid_ttl"}
	}
	if nowMS == 0 || nowMS > uint64(ldrcore.MaxCounter)-ttlMS {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "clock_unavailable"}
	}
	return PairStatusReply{Class: "ok", ExpiresMS: nowMS + ttlMS}
}

func (e *RelayEngine) pairOpen(lineID []byte, sessPrincipal ldrcrypto.Principal, nowMS uint64, req PairOpenRequest) PairStatusReply {
	rt, ok := e.getLine(lineID)
	if !ok {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "wrong_line"}
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()

	opTok, _, cls, code := rt.checkOperatorForPairLocked(sessPrincipal, true)
	if code != "" {
		return PairStatusReply{Class: cls, Code: code}
	}
	if err := req.PairPub.ValidateSigningKey(); err != nil {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}
	}
	if len(req.Invitation) == 0 || len(req.Invitation) > MaxPairEnvelopeBytes {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}
	}
	sweepExpiredPairingsMapLocked(rt.pairings, nowMS)
	if req.ExpiresMS <= nowMS {
		return PairStatusReply{Class: ldrcore.Rejected, Code: "expired"}
	}

	slotHex := hex.EncodeToString(req.SlotID[:])
	if existing, found := rt.pairings[slotHex]; found {
		if existing.isTerminal() {
			return PairStatusReply{Class: ldrcore.Rejected, Code: "slot_closed"}
		}
		if existing.operatorToken != opTok {
			return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "unauthorized_principal"}
		}
		if !existing.pairPub.Equal(req.PairPub) || existing.expiresMS != req.ExpiresMS || !bytes.Equal(existing.invitation, req.Invitation) {
			return PairStatusReply{Class: ldrcore.Rejected, Code: "slot_conflict"}
		}
		if req.ExpectedRequestSHA256 != nil {
			want := *req.ExpectedRequestSHA256
			if (existing.hasBoundRequest && existing.boundRequestSHA256 != want) ||
				(existing.hasRequest && existing.requestSHA256 != want) {
				return PairStatusReply{Class: ldrcore.Rejected, Code: "request_mismatch"}
			}
			if !existing.hasBoundRequest {
				cp := existing.cloneValue()
				cp.hasBoundRequest = true
				cp.boundRequestSHA256 = want
				cp.rev++
				if err := e.commitPairSlotUpdateLocked(rt, nowMS, &cp); err != nil {
					return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "storage_error"}
				}
				return snapshotPairStatus(rt.pairings[slotHex])
			}
		}
		return snapshotPairStatus(existing)
	}

	if req.ExpiresMS-nowMS > uint64(MaxPairTTL.Milliseconds()) {
		return PairStatusReply{Class: ldrcore.Rejected, Code: "ttl_too_long"}
	}
	if len(rt.pairings) >= e.maxPairSlotsCap() {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "overloaded"}
	}
	fresh := &pairSlot{
		slotID:        req.SlotID,
		hexID:         slotHex,
		operatorToken: opTok,
		pairPub:       req.PairPub.Clone(),
		createdAtMS:   nowMS,
		expiresMS:     req.ExpiresMS,
		state:         PairStateOpen,
		rev:           1,
		invitation:    bytes.Clone(req.Invitation),
	}
	if req.ExpectedRequestSHA256 != nil {
		fresh.hasBoundRequest = true
		fresh.boundRequestSHA256 = *req.ExpectedRequestSHA256
	}
	if err := e.commitPairSlotUpdateLocked(rt, nowMS, fresh); err != nil {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "storage_error"}
	}
	return snapshotPairStatus(rt.pairings[slotHex])
}

func (e *RelayEngine) pairOperatorSnapshotOrArmWait(lineID []byte, sessPrincipal ldrcrypto.Principal, nowMS uint64, slotID [16]byte, afterRev uint64, wantWait bool, maxSlotWaiters int) (PairStatusReply, <-chan struct{}, time.Duration, bool) {
	rt, ok := e.getLine(lineID)
	if !ok {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "wrong_line"}, nil, 0, false
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()

	opTok, _, cls, code := rt.checkOperatorForPairLocked(sessPrincipal, false)
	if code != "" {
		return PairStatusReply{Class: cls, Code: code}, nil, 0, false
	}
	sweepExpiredPairingsMapLocked(rt.pairings, nowMS)
	slotHex := hex.EncodeToString(slotID[:])
	sl, found := rt.pairings[slotHex]
	if !found {
		return PairStatusReply{Class: ldrcore.Rejected, Code: "pair_not_found"}, nil, 0, false
	}
	if sl.operatorToken != opTok {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "unauthorized_principal"}, nil, 0, false
	}
	if !wantWait || sl.isTerminal() || sl.rev > afterRev {
		return snapshotPairStatus(sl), nil, 0, false
	}
	if sl.waiters >= maxSlotWaiters {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "overloaded"}, nil, 0, false
	}
	sl.waiters++
	rem := time.Duration(sl.expiresMS-nowMS) * time.Millisecond
	return PairStatusReply{}, sl.waitCh, rem, true
}

func (e *RelayEngine) releasePairWaiter(lineID []byte, slotID [16]byte) {
	rt, ok := e.getLine(lineID)
	if !ok {
		return
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if sl, found := rt.pairings[hex.EncodeToString(slotID[:])]; found && sl.waiters > 0 {
		sl.waiters--
	}
}

func (e *RelayEngine) pairChallenge(lineID []byte, sessPrincipal ldrcrypto.Principal, nowMS uint64, slotID [16]byte, reqSHA256 [32]byte, challengeEnv []byte) PairStatusReply {
	rt, ok := e.getLine(lineID)
	if !ok {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "wrong_line"}
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()

	opTok, _, cls, code := rt.checkOperatorForPairLocked(sessPrincipal, true)
	if code != "" {
		return PairStatusReply{Class: cls, Code: code}
	}
	if len(challengeEnv) == 0 || len(challengeEnv) > MaxPairEnvelopeBytes {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}
	}
	sweepExpiredPairingsMapLocked(rt.pairings, nowMS)
	slotHex := hex.EncodeToString(slotID[:])
	sl, found := rt.pairings[slotHex]
	if !found {
		return PairStatusReply{Class: ldrcore.Rejected, Code: "pair_not_found"}
	}
	if sl.isTerminal() {
		return PairStatusReply{Class: ldrcore.Rejected, Code: "slot_closed"}
	}
	if sl.operatorToken != opTok {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "unauthorized_principal"}
	}
	if !sl.hasRequest || sl.requestSHA256 != reqSHA256 {
		return PairStatusReply{Class: ldrcore.Rejected, Code: "request_mismatch"}
	}
	switch sl.state {
	case PairStateChallenged, PairStateProved, PairStateAdmitting:
		if bytes.Equal(sl.challenge, challengeEnv) {
			return snapshotPairStatus(sl)
		}
		return PairStatusReply{Class: ldrcore.Rejected, Code: "challenge_conflict"}
	case PairStateRequested:
		cp := sl.cloneValue()
		cp.challenge = bytes.Clone(challengeEnv)
		cp.state = PairStateChallenged
		cp.rev++
		if err := e.commitPairSlotUpdateLocked(rt, nowMS, &cp); err != nil {
			return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "storage_error"}
		}
		return snapshotPairStatus(rt.pairings[slotHex])
	default:
		return PairStatusReply{Class: ldrcore.Rejected, Code: "invalid_state"}
	}
}

// pairAdmit establishes the relay-side admission decision point before first
// credential_enroll submission, verifying under rt.mu that the slot is current
// (unexpired) and has not been cancelled, and transitioning proved -> admitting
// so subsequent PairCancel calls serialize cleanly against ongoing admission.
func (e *RelayEngine) pairAdmit(lineID []byte, sessPrincipal ldrcrypto.Principal, nowMS uint64, slotID [16]byte, reqSHA256 [32]byte) PairStatusReply {
	rt, ok := e.getLine(lineID)
	if !ok {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "wrong_line"}
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()

	opTok, _, cls, code := rt.checkOperatorForPairLocked(sessPrincipal, true)
	if code != "" {
		return PairStatusReply{Class: cls, Code: code}
	}
	sweepExpiredPairingsMapLocked(rt.pairings, nowMS)
	slotHex := hex.EncodeToString(slotID[:])
	sl, found := rt.pairings[slotHex]
	if !found {
		return PairStatusReply{Class: ldrcore.Rejected, Code: "pair_not_found"}
	}
	if sl.isTerminal() {
		return PairStatusReply{Class: ldrcore.Rejected, Code: "slot_closed"}
	}
	if sl.operatorToken != opTok {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "unauthorized_principal"}
	}
	if !sl.hasRequest || sl.requestSHA256 != reqSHA256 {
		return PairStatusReply{Class: ldrcore.Rejected, Code: "request_mismatch"}
	}
	if sl.state == PairStateAdmitting {
		return snapshotPairStatus(sl)
	}
	if sl.state != PairStateProved {
		return PairStatusReply{Class: ldrcore.Rejected, Code: "invalid_state"}
	}
	cp := sl.cloneValue()
	cp.state = PairStateAdmitting
	cp.rev++
	if err := e.commitPairSlotUpdateLocked(rt, nowMS, &cp); err != nil {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "storage_error"}
	}
	return snapshotPairStatus(rt.pairings[slotHex])
}

func (e *RelayEngine) pairComplete(lineID []byte, sessPrincipal ldrcrypto.Principal, nowMS uint64, slotID [16]byte, reqSHA256 [32]byte, completeEnv []byte) PairStatusReply {
	rt, ok := e.getLine(lineID)
	if !ok {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "wrong_line"}
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()

	opTok, _, cls, code := rt.checkOperatorForPairLocked(sessPrincipal, true)
	if code != "" {
		return PairStatusReply{Class: cls, Code: code}
	}
	if len(completeEnv) == 0 || len(completeEnv) > MaxPairEnvelopeBytes {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}
	}
	sweepExpiredPairingsMapLocked(rt.pairings, nowMS)
	slotHex := hex.EncodeToString(slotID[:])
	sl, found := rt.pairings[slotHex]
	if !found {
		return PairStatusReply{Class: ldrcore.Rejected, Code: "pair_not_found"}
	}
	if sl.state == PairStateCancelled {
		return PairStatusReply{Class: ldrcore.Rejected, Code: "slot_closed"}
	}
	if sl.operatorToken != opTok {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "unauthorized_principal"}
	}
	if !sl.hasRequest || sl.requestSHA256 != reqSHA256 {
		return PairStatusReply{Class: ldrcore.Rejected, Code: "request_mismatch"}
	}
	if sl.state == PairStateCompleted {
		if bytes.Equal(sl.complete, completeEnv) {
			return snapshotPairStatus(sl)
		}
		return PairStatusReply{Class: ldrcore.Rejected, Code: "complete_conflict"}
	}
	if sl.state != PairStateProved && sl.state != PairStateAdmitting {
		return PairStatusReply{Class: ldrcore.Rejected, Code: "invalid_state"}
	}
	cp := sl.cloneValue()
	cp.state = PairStateCompleted
	cp.invitation = nil
	cp.request = nil
	cp.challenge = nil
	cp.proof = nil
	cp.complete = bytes.Clone(completeEnv)
	cp.rev++
	if err := e.commitPairSlotUpdateLocked(rt, nowMS, &cp); err != nil {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "storage_error"}
	}
	return snapshotPairStatus(rt.pairings[slotHex])
}

func (e *RelayEngine) pairCancel(lineID []byte, sessPrincipal ldrcrypto.Principal, nowMS uint64, slotID [16]byte) PairStatusReply {
	rt, ok := e.getLine(lineID)
	if !ok {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "wrong_line"}
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()

	_, _, cls, code := rt.checkOperatorForPairLocked(sessPrincipal, false)
	if code != "" {
		return PairStatusReply{Class: cls, Code: code}
	}
	sweepExpiredPairingsMapLocked(rt.pairings, nowMS)
	slotHex := hex.EncodeToString(slotID[:])
	sl, found := rt.pairings[slotHex]
	if !found {
		return PairStatusReply{Class: ldrcore.Rejected, Code: "pair_not_found"}
	}
	if sl.state == PairStateCancelled {
		return snapshotPairStatus(sl)
	}
	if sl.state == PairStateAdmitting || sl.state == PairStateCompleted {
		return PairStatusReply{Class: ldrcore.Rejected, Code: "slot_closed"}
	}
	cp := sl.cloneValue()
	cp.state = PairStateCancelled
	cp.invitation = nil
	cp.request = nil
	cp.challenge = nil
	cp.proof = nil
	cp.complete = nil
	cp.rev++
	if err := e.commitPairSlotUpdateLocked(rt, nowMS, &cp); err != nil {
		return PairStatusReply{Class: ldrcore.ClassAdmission, Code: "storage_error"}
	}
	return snapshotPairStatus(rt.pairings[slotHex])
}

func pairTurnSigningBytes(action string, lineID []byte, slotID [16]byte, cb [32]byte, payloadSHA [32]byte, afterRev, waitMS uint64) ([]byte, error) {
	return ldrcrypto.MarshalCBOR([]any{
		uint64(1),
		action,
		lineID,
		slotID[:],
		cb[:],
		payloadSHA[:],
		afterRev,
		waitMS,
	})
}

func (e *RelayEngine) verifyAndExecuteJoinerTurn(
	lineID []byte,
	cb [32]byte,
	nowMS uint64,
	action string,
	slotID [16]byte,
	payload []byte,
	reqBind *[32]byte,
	afterRev uint64,
	waitMS uint64,
	sig []byte,
	wantWait bool,
	maxSlotWaiters int,
) (int, PairStatusReply, <-chan struct{}, time.Duration, bool) {
	notFound := PairStatusReply{Class: ldrcore.ClassAdmission, Code: "pair_not_found"}
	rt, ok := e.getLine(lineID)
	if !ok {
		return http.StatusNotFound, notFound, nil, 0, false
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()

	if rt.quarantined {
		return http.StatusServiceUnavailable, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "storage_quarantined"}, nil, 0, false
	}
	sweepExpiredPairingsMapLocked(rt.pairings, nowMS)
	slotHex := hex.EncodeToString(slotID[:])
	sl, found := rt.pairings[slotHex]
	if !found {
		return http.StatusNotFound, notFound, nil, 0, false
	}
	payloadSHA := sha256.Sum256(payload)
	if reqBind != nil {
		h := sha256.New()
		h.Write(reqBind[:])
		h.Write(payload)
		copy(payloadSHA[:], h.Sum(nil))
	}
	signBytes, err := pairTurnSigningBytes(action, lineID, slotID, cb, payloadSHA, afterRev, waitMS)
	if err != nil {
		return http.StatusNotFound, notFound, nil, 0, false
	}
	if err := ldrcrypto.VerifyDomain(sl.pairPub, PurposePairTurn, 1, signBytes, sig); err != nil {
		// Uniform 404 prevents distinguishing valid from nonexistent/expired slots without k_pair.
		return http.StatusNotFound, notFound, nil, 0, false
	}
	if sl.state == PairStateCancelled {
		return http.StatusGone, PairStatusReply{Class: ldrcore.Rejected, Code: "cancelled"}, nil, 0, false
	}

	switch action {
	case "fetch":
		out := PairStatusReply{
			Class:         "ok",
			State:         sl.state,
			Rev:           sl.rev,
			ExpiresMS:     sl.expiresMS,
			HasRequest:    sl.hasRequest,
			RequestSHA256: sl.requestSHA256,
			Invitation:    bytes.Clone(sl.invitation),
			Complete:      bytes.Clone(sl.complete),
		}
		return http.StatusOK, out, nil, 0, false

	case "request":
		if len(payload) == 0 || len(payload) > MaxPairEnvelopeBytes {
			return http.StatusBadRequest, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}, nil, 0, false
		}
		reqSHA := sha256.Sum256(payload)
		if sl.hasBoundRequest && sl.boundRequestSHA256 != reqSHA {
			return http.StatusConflict, PairStatusReply{Class: ldrcore.Rejected, Code: "already_claimed"}, nil, 0, false
		}
		if sl.state == PairStateOpen {
			cp := sl.cloneValue()
			cp.request = bytes.Clone(payload)
			cp.hasRequest = true
			cp.requestSHA256 = reqSHA
			cp.hasBoundRequest = true
			cp.boundRequestSHA256 = reqSHA
			cp.state = PairStateRequested
			cp.rev++
			if err := e.commitPairSlotUpdateLocked(rt, nowMS, &cp); err != nil {
				return http.StatusServiceUnavailable, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "storage_error"}, nil, 0, false
			}
			cur := rt.pairings[slotHex]
			return http.StatusOK, PairStatusReply{
				Class:         "ok",
				State:         cur.state,
				Rev:           cur.rev,
				ExpiresMS:     cur.expiresMS,
				HasRequest:    cur.hasRequest,
				RequestSHA256: cur.requestSHA256,
			}, nil, 0, false
		}
		if sl.hasRequest && sl.requestSHA256 == reqSHA {
			return http.StatusOK, PairStatusReply{
				Class:         "ok",
				State:         sl.state,
				Rev:           sl.rev,
				ExpiresMS:     sl.expiresMS,
				HasRequest:    sl.hasRequest,
				RequestSHA256: sl.requestSHA256,
				Challenge:     bytes.Clone(sl.challenge),
				Complete:      bytes.Clone(sl.complete),
			}, nil, 0, false
		}
		return http.StatusConflict, PairStatusReply{Class: ldrcore.Rejected, Code: "already_claimed"}, nil, 0, false

	case "joiner-poll":
		if !wantWait || sl.isTerminal() || sl.rev > afterRev {
			return http.StatusOK, PairStatusReply{
				Class:         "ok",
				State:         sl.state,
				Rev:           sl.rev,
				ExpiresMS:     sl.expiresMS,
				HasRequest:    sl.hasRequest,
				RequestSHA256: sl.requestSHA256,
				Challenge:     bytes.Clone(sl.challenge),
				Complete:      bytes.Clone(sl.complete),
			}, nil, 0, false
		}
		if sl.waiters >= maxSlotWaiters {
			return http.StatusTooManyRequests, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "overloaded"}, nil, 0, false
		}
		sl.waiters++
		rem := time.Duration(sl.expiresMS-nowMS) * time.Millisecond
		return http.StatusOK, PairStatusReply{}, sl.waitCh, rem, true

	case "proof":
		if len(payload) == 0 || len(payload) > MaxPairEnvelopeBytes || reqBind == nil {
			return http.StatusBadRequest, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}, nil, 0, false
		}
		if !sl.hasRequest || sl.requestSHA256 != *reqBind {
			return http.StatusConflict, PairStatusReply{Class: ldrcore.Rejected, Code: "request_mismatch"}, nil, 0, false
		}
		proofSHA := sha256.Sum256(payload)
		if sl.state == PairStateProved || sl.state == PairStateAdmitting || sl.state == PairStateCompleted {
			if sl.hasProof && sl.proofSHA256 == proofSHA {
				return http.StatusOK, PairStatusReply{
					Class:         "ok",
					State:         sl.state,
					Rev:           sl.rev,
					ExpiresMS:     sl.expiresMS,
					HasRequest:    sl.hasRequest,
					RequestSHA256: sl.requestSHA256,
					Complete:      bytes.Clone(sl.complete),
				}, nil, 0, false
			}
			return http.StatusConflict, PairStatusReply{Class: ldrcore.Rejected, Code: "proof_conflict"}, nil, 0, false
		}
		if sl.state != PairStateChallenged {
			return http.StatusConflict, PairStatusReply{Class: ldrcore.Rejected, Code: "invalid_state"}, nil, 0, false
		}
		cp := sl.cloneValue()
		cp.proof = bytes.Clone(payload)
		cp.hasProof = true
		cp.proofSHA256 = proofSHA
		cp.state = PairStateProved
		cp.rev++
		if err := e.commitPairSlotUpdateLocked(rt, nowMS, &cp); err != nil {
			return http.StatusServiceUnavailable, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "storage_error"}, nil, 0, false
		}
		cur := rt.pairings[slotHex]
		return http.StatusOK, PairStatusReply{
			Class:         "ok",
			State:         cur.state,
			Rev:           cur.rev,
			ExpiresMS:     cur.expiresMS,
			HasRequest:    cur.hasRequest,
			RequestSHA256: cur.requestSHA256,
		}, nil, 0, false

	default:
		return http.StatusNotFound, notFound, nil, 0, false
	}
}

func (s *RelayServer) handlePairEndpoint(w http.ResponseWriter, r *http.Request, lineID []byte, cb [32]byte, endpoint string, body []byte, reqDigest [32]byte) {
	switch endpoint {
	case "pair/deadline", "pair/open", "pair/operator-poll", "pair/challenge", "pair/admit", "pair/complete", "pair/cancel":
		s.handlePairOperator(w, r, lineID, cb, endpoint, body, reqDigest)
	default:
		s.handlePairJoiner(w, r, lineID, cb, endpoint, body)
	}
}

func encodeBoundPairReply(lineID []byte, gen uint64, sid []byte, reqID uint64, reqDigest [32]byte, rep PairStatusReply) ldrcrypto.Map {
	m := ldrcrypto.Map{
		{Key: "class", Value: rep.Class},
		{Key: "line_id", Value: lineID},
		{Key: "req_digest", Value: reqDigest[:]},
		{Key: "req_id", Value: reqID},
		{Key: "session_gen", Value: gen},
		{Key: "session_id", Value: sid},
		{Key: "v", Value: uint64(1)},
	}
	if rep.Code != "" {
		m = append(m, ldrcrypto.MapEntry{Key: "code", Value: rep.Code})
	}
	if rep.State != "" {
		m = append(m, ldrcrypto.MapEntry{Key: "state", Value: rep.State})
	}
	if rep.Rev > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "rev", Value: rep.Rev})
	}
	if rep.ExpiresMS > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "expires_ms", Value: rep.ExpiresMS})
	}
	if rep.HasRequest {
		m = append(m, ldrcrypto.MapEntry{Key: "request_sha256", Value: rep.RequestSHA256[:]})
	}
	if len(rep.Invitation) > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "invitation", Value: rep.Invitation})
	}
	if len(rep.Request) > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "request", Value: rep.Request})
	}
	if len(rep.Challenge) > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "challenge", Value: rep.Challenge})
	}
	if len(rep.Proof) > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "proof", Value: rep.Proof})
	}
	if len(rep.Complete) > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "complete", Value: rep.Complete})
	}
	return m
}

func (s *RelayServer) handlePairOperator(w http.ResponseWriter, r *http.Request, lineID []byte, cb [32]byte, endpoint string, body []byte, reqDigest [32]byte) {
	dec, err := ldrcrypto.UnmarshalCBOR(body, ldrcrypto.Limits{MaxBytes: maxPairHTTPBodyBytes, MaxDepth: 16, MaxItems: 1024})
	if err != nil {
		writeCBOR(w, http.StatusBadRequest, ldrcrypto.Map{{Key: "class", Value: ldrcore.ClassAdmission}, {Key: "code", Value: "malformed"}, {Key: "v", Value: uint64(1)}})
		return
	}
	m, ok := dec.(map[string]any)
	if !ok {
		writeCBOR(w, http.StatusBadRequest, ldrcrypto.Map{{Key: "class", Value: ldrcore.ClassAdmission}, {Key: "code", Value: "malformed"}, {Key: "v", Value: uint64(1)}})
		return
	}
	if v, err := ldrcrypto.MapUint(m, "v"); err != nil || v != 1 {
		writeCBOR(w, http.StatusBadRequest, ldrcrypto.Map{{Key: "class", Value: ldrcore.ClassAdmission}, {Key: "code", Value: "malformed"}, {Key: "v", Value: uint64(1)}})
		return
	}
	sid, err1 := ldrcrypto.MapBytesLen(m, "session_id", 16)
	reqID, err2 := ldrcrypto.MapUint(m, "req_id")
	if err1 != nil || err2 != nil {
		writeCBOR(w, http.StatusBadRequest, ldrcrypto.Map{{Key: "class", Value: ldrcore.ClassAdmission}, {Key: "code", Value: "malformed"}, {Key: "v", Value: uint64(1)}})
		return
	}
	prin, gen, ok := s.validateSession(sid, lineID, cb, reqID, true)
	if !ok {
		writeCBOR(w, http.StatusUnauthorized, ldrcrypto.Map{{Key: "class", Value: ldrcore.ClassAdmission}, {Key: "code", Value: "invalid_session"}, {Key: "v", Value: uint64(1)}})
		return
	}
	nowMS := s.nowUnixMS()
	if endpoint == "pair/deadline" {
		ttlMS, err := ldrcrypto.MapUint(m, "ttl_ms")
		if err != nil || ldrcrypto.RequireExactKeys(m, []string{"req_id", "session_id", "ttl_ms", "v"}) != nil {
			writeCBOR(w, http.StatusBadRequest, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}))
			return
		}
		rep := s.engine.pairDeadline(lineID, prin, nowMS, ttlMS)
		writeCBOR(w, http.StatusOK, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, rep))
		return
	}
	slotSlice, err := ldrcrypto.MapBytesLen(m, "slot_id", 16)
	if err != nil {
		writeCBOR(w, http.StatusBadRequest, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}))
		return
	}
	slotID := [16]byte(slotSlice)

	switch endpoint {
	case "pair/open":
		if err := ldrcrypto.RequireExactKeys(m,
			[]string{"expires_ms", "invitation", "pair_pub", "req_id", "session_id", "slot_id", "v"},
			"expected_request_sha256",
		); err != nil {
			writeCBOR(w, http.StatusBadRequest, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}))
			return
		}
		pk, err1 := ldrcrypto.ParsePublicKey(m["pair_pub"])
		expMS, err2 := ldrcrypto.MapUint(m, "expires_ms")
		inv, err3 := ldrcrypto.MapBytes(m, "invitation")
		if err1 != nil || err2 != nil || err3 != nil {
			writeCBOR(w, http.StatusBadRequest, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}))
			return
		}
		var expReq *[32]byte
		if _, has := m["expected_request_sha256"]; has {
			b, err := ldrcrypto.MapBytesLen(m, "expected_request_sha256", 32)
			if err != nil {
				writeCBOR(w, http.StatusBadRequest, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}))
				return
			}
			var arr [32]byte
			copy(arr[:], b)
			expReq = &arr
		}
		rep := s.engine.pairOpen(lineID, prin, nowMS, PairOpenRequest{
			SlotID:                slotID,
			PairPub:               pk,
			ExpiresMS:             expMS,
			Invitation:            inv,
			ExpectedRequestSHA256: expReq,
		})
		writeCBOR(w, http.StatusOK, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, rep))

	case "pair/operator-poll":
		if err := ldrcrypto.RequireExactKeys(m, []string{"after_rev", "req_id", "session_id", "slot_id", "v", "wait_ms"}); err != nil {
			writeCBOR(w, http.StatusBadRequest, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}))
			return
		}
		afterRev, err1 := ldrcrypto.MapUint(m, "after_rev")
		waitMS, err2 := ldrcrypto.MapUint(m, "wait_ms")
		if err1 != nil || err2 != nil {
			writeCBOR(w, http.StatusBadRequest, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}))
			return
		}
		wantWait := waitMS > 0
		var acquiredGlobal bool
		if wantWait {
			select {
			case s.pairWaitSlots <- struct{}{}:
				acquiredGlobal = true
			default:
				s.overload.Add(1)
				writeCBOR(w, http.StatusOK, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "overloaded"}))
				return
			}
		}
		rep, waitCh, remExp, armed := s.engine.pairOperatorSnapshotOrArmWait(lineID, prin, nowMS, slotID, afterRev, wantWait, s.maxSlotWaiters())
		if !armed {
			if acquiredGlobal {
				<-s.pairWaitSlots
			}
			if rep.Code == "overloaded" {
				s.overload.Add(1)
			}
			writeCBOR(w, http.StatusOK, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, rep))
			return
		}
		if !s.blockPairWait(r, lineID, slotID, waitCh, waitMS, remExp) {
			return
		}
		rep, _, _, _ = s.engine.pairOperatorSnapshotOrArmWait(lineID, prin, s.nowUnixMS(), slotID, afterRev, false, s.maxSlotWaiters())
		writeCBOR(w, http.StatusOK, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, rep))

	case "pair/challenge":
		if err := ldrcrypto.RequireExactKeys(m, []string{"challenge", "req_id", "request_sha256", "session_id", "slot_id", "v"}); err != nil {
			writeCBOR(w, http.StatusBadRequest, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}))
			return
		}
		reqB, err1 := ldrcrypto.MapBytesLen(m, "request_sha256", 32)
		chB, err2 := ldrcrypto.MapBytes(m, "challenge")
		if err1 != nil || err2 != nil {
			writeCBOR(w, http.StatusBadRequest, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}))
			return
		}
		var reqSHA [32]byte
		copy(reqSHA[:], reqB)
		rep := s.engine.pairChallenge(lineID, prin, nowMS, slotID, reqSHA, chB)
		writeCBOR(w, http.StatusOK, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, rep))

	case "pair/admit":
		if err := ldrcrypto.RequireExactKeys(m, []string{"req_id", "request_sha256", "session_id", "slot_id", "v"}); err != nil {
			writeCBOR(w, http.StatusBadRequest, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}))
			return
		}
		reqB, err1 := ldrcrypto.MapBytesLen(m, "request_sha256", 32)
		if err1 != nil {
			writeCBOR(w, http.StatusBadRequest, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}))
			return
		}
		var reqSHA [32]byte
		copy(reqSHA[:], reqB)
		rep := s.engine.pairAdmit(lineID, prin, nowMS, slotID, reqSHA)
		writeCBOR(w, http.StatusOK, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, rep))

	case "pair/complete":
		if err := ldrcrypto.RequireExactKeys(m, []string{"complete", "req_id", "request_sha256", "session_id", "slot_id", "v"}); err != nil {
			writeCBOR(w, http.StatusBadRequest, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}))
			return
		}
		reqB, err1 := ldrcrypto.MapBytesLen(m, "request_sha256", 32)
		compB, err2 := ldrcrypto.MapBytes(m, "complete")
		if err1 != nil || err2 != nil {
			writeCBOR(w, http.StatusBadRequest, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}))
			return
		}
		var reqSHA [32]byte
		copy(reqSHA[:], reqB)
		rep := s.engine.pairComplete(lineID, prin, nowMS, slotID, reqSHA, compB)
		writeCBOR(w, http.StatusOK, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, rep))

	case "pair/cancel":
		if err := ldrcrypto.RequireExactKeys(m, []string{"req_id", "session_id", "slot_id", "v"}); err != nil {
			writeCBOR(w, http.StatusBadRequest, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, PairStatusReply{Class: ldrcore.ClassAdmission, Code: "malformed"}))
			return
		}
		rep := s.engine.pairCancel(lineID, prin, nowMS, slotID)
		writeCBOR(w, http.StatusOK, encodeBoundPairReply(lineID, gen, sid, reqID, reqDigest, rep))
	}
}

func (s *RelayServer) blockPairWait(r *http.Request, lineID []byte, slotID [16]byte, waitCh <-chan struct{}, waitMS uint64, remExp time.Duration) bool {
	defer func() {
		s.engine.releasePairWaiter(lineID, slotID)
		<-s.pairWaitSlots
	}()
	waitDur := min(time.Duration(waitMS)*time.Millisecond, MaxPairWaitDuration)
	if remExp > 0 && remExp < waitDur {
		waitDur = remExp
	}
	if waitDur <= 0 {
		return true
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()
	connClosed, _ := r.Context().Value(connClosedKey{}).(<-chan struct{})
	select {
	case <-waitCh:
		return true
	case <-timer.C:
		return true
	case <-r.Context().Done():
		return false
	case <-connClosed:
		return false
	}
}

func encodeJoinerPairReply(rep PairStatusReply) ldrcrypto.Map {
	m := ldrcrypto.Map{
		{Key: "class", Value: rep.Class},
		{Key: "v", Value: uint64(1)},
	}
	if rep.Code != "" {
		m = append(m, ldrcrypto.MapEntry{Key: "code", Value: rep.Code})
	}
	if rep.State != "" {
		m = append(m, ldrcrypto.MapEntry{Key: "state", Value: rep.State})
	}
	if rep.Rev > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "rev", Value: rep.Rev})
	}
	if rep.ExpiresMS > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "expires_ms", Value: rep.ExpiresMS})
	}
	if rep.HasRequest {
		m = append(m, ldrcrypto.MapEntry{Key: "request_sha256", Value: rep.RequestSHA256[:]})
	}
	if len(rep.Invitation) > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "invitation", Value: rep.Invitation})
	}
	if len(rep.Challenge) > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "challenge", Value: rep.Challenge})
	}
	if len(rep.Complete) > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "complete", Value: rep.Complete})
	}
	return m
}

func (s *RelayServer) handlePairJoiner(w http.ResponseWriter, r *http.Request, lineID []byte, cb [32]byte, endpoint string, body []byte) {
	action := strings.TrimPrefix(endpoint, "pair/")
	dec, err := ldrcrypto.UnmarshalCBOR(body, ldrcrypto.Limits{MaxBytes: maxPairHTTPBodyBytes, MaxDepth: 16, MaxItems: 1024})
	if err != nil {
		writeCBOR(w, http.StatusBadRequest, ldrcrypto.Map{{Key: "class", Value: ldrcore.ClassAdmission}, {Key: "code", Value: "malformed"}, {Key: "v", Value: uint64(1)}})
		return
	}
	m, ok := dec.(map[string]any)
	if !ok {
		writeCBOR(w, http.StatusBadRequest, ldrcrypto.Map{{Key: "class", Value: ldrcore.ClassAdmission}, {Key: "code", Value: "malformed"}, {Key: "v", Value: uint64(1)}})
		return
	}
	if err := ldrcrypto.RequireExactKeys(m,
		[]string{"action", "line_id", "sig", "slot_id", "v"},
		"after_rev", "payload", "request_sha256", "wait_ms",
	); err != nil {
		writeCBOR(w, http.StatusBadRequest, ldrcrypto.Map{{Key: "class", Value: ldrcore.ClassAdmission}, {Key: "code", Value: "malformed"}, {Key: "v", Value: uint64(1)}})
		return
	}
	if v, err := ldrcrypto.MapUint(m, "v"); err != nil || v != 1 {
		writeCBOR(w, http.StatusBadRequest, ldrcrypto.Map{{Key: "class", Value: ldrcore.ClassAdmission}, {Key: "code", Value: "malformed"}, {Key: "v", Value: uint64(1)}})
		return
	}
	gotAction, err1 := ldrcrypto.MapString(m, "action")
	gotLine, err2 := ldrcrypto.MapBytes(m, "line_id")
	slotSlice, err3 := ldrcrypto.MapBytesLen(m, "slot_id", 16)
	sig, err4 := ldrcrypto.MapBytes(m, "sig")
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || gotAction != action || !bytes.Equal(gotLine, lineID) {
		writeCBOR(w, http.StatusBadRequest, ldrcrypto.Map{{Key: "class", Value: ldrcore.ClassAdmission}, {Key: "code", Value: "malformed"}, {Key: "v", Value: uint64(1)}})
		return
	}
	var slotID [16]byte
	copy(slotID[:], slotSlice)

	var payload []byte
	if _, has := m["payload"]; has {
		payload, err = ldrcrypto.MapBytes(m, "payload")
		if err != nil {
			writeCBOR(w, http.StatusBadRequest, ldrcrypto.Map{{Key: "class", Value: ldrcore.ClassAdmission}, {Key: "code", Value: "malformed"}, {Key: "v", Value: uint64(1)}})
			return
		}
	}
	var reqBind *[32]byte
	if _, has := m["request_sha256"]; has {
		b, err := ldrcrypto.MapBytesLen(m, "request_sha256", 32)
		if err != nil {
			writeCBOR(w, http.StatusBadRequest, ldrcrypto.Map{{Key: "class", Value: ldrcore.ClassAdmission}, {Key: "code", Value: "malformed"}, {Key: "v", Value: uint64(1)}})
			return
		}
		var arr [32]byte
		copy(arr[:], b)
		reqBind = &arr
	}
	var afterRev, waitMS uint64
	if _, has := m["after_rev"]; has {
		if afterRev, err = ldrcrypto.MapUint(m, "after_rev"); err != nil {
			writeCBOR(w, http.StatusBadRequest, ldrcrypto.Map{{Key: "class", Value: ldrcore.ClassAdmission}, {Key: "code", Value: "malformed"}, {Key: "v", Value: uint64(1)}})
			return
		}
	}
	if _, has := m["wait_ms"]; has {
		if waitMS, err = ldrcrypto.MapUint(m, "wait_ms"); err != nil {
			writeCBOR(w, http.StatusBadRequest, ldrcrypto.Map{{Key: "class", Value: ldrcore.ClassAdmission}, {Key: "code", Value: "malformed"}, {Key: "v", Value: uint64(1)}})
			return
		}
	}

	wantWait := action == "joiner-poll" && waitMS > 0
	var acquiredGlobal bool
	if wantWait {
		select {
		case s.pairWaitSlots <- struct{}{}:
			acquiredGlobal = true
		default:
			s.overload.Add(1)
			writeCBOR(w, http.StatusTooManyRequests, ldrcrypto.Map{{Key: "class", Value: ldrcore.ClassAdmission}, {Key: "code", Value: "overloaded"}, {Key: "v", Value: uint64(1)}})
			return
		}
	}

	var status int
	var rep PairStatusReply
	var waitCh <-chan struct{}
	var remExp time.Duration
	var armed bool
	func() {
		select {
		case s.authSlots <- struct{}{}:
			defer func() { <-s.authSlots }()
		default:
			s.overload.Add(1)
			status = http.StatusTooManyRequests
			rep = PairStatusReply{Class: ldrcore.ClassAdmission, Code: "overloaded"}
			return
		}
		status, rep, waitCh, remExp, armed = s.engine.verifyAndExecuteJoinerTurn(
			lineID, cb, s.nowUnixMS(), action, slotID, payload, reqBind, afterRev, waitMS, sig, wantWait, s.maxSlotWaiters(),
		)
	}()

	if !armed {
		if acquiredGlobal {
			<-s.pairWaitSlots
		}
		if rep.Code == "overloaded" && status != http.StatusTooManyRequests {
			status = http.StatusTooManyRequests
		}
		if rep.Code == "overloaded" {
			s.overload.Add(1)
		}
		writeCBOR(w, status, encodeJoinerPairReply(rep))
		return
	}

	if !s.blockPairWait(r, lineID, slotID, waitCh, waitMS, remExp) {
		return
	}
	status, rep, _, _, _ = s.engine.verifyAndExecuteJoinerTurn(
		lineID, cb, s.nowUnixMS(), action, slotID, payload, reqBind, afterRev, waitMS, sig, false, s.maxSlotWaiters(),
	)
	writeCBOR(w, status, encodeJoinerPairReply(rep))
}

// --- SessionClient Operator Pairing Methods ---

func decodePairStatusMap(m map[string]any) (PairStatusReply, error) {
	var out PairStatusReply
	var err error
	if out.Class, err = ldrcrypto.MapString(m, "class"); err != nil {
		return PairStatusReply{}, err
	}
	out.Code, _ = ldrcrypto.MapString(m, "code")
	out.State, _ = ldrcrypto.MapString(m, "state")
	out.Rev, _ = ldrcrypto.MapUint(m, "rev")
	out.ExpiresMS, _ = ldrcrypto.MapUint(m, "expires_ms")
	if b, err := ldrcrypto.MapBytesLen(m, "request_sha256", 32); err == nil {
		copy(out.RequestSHA256[:], b)
		out.HasRequest = true
	}
	out.Invitation, _ = ldrcrypto.MapBytes(m, "invitation")
	out.Request, _ = ldrcrypto.MapBytes(m, "request")
	out.Challenge, _ = ldrcrypto.MapBytes(m, "challenge")
	out.Proof, _ = ldrcrypto.MapBytes(m, "proof")
	out.Complete, _ = ldrcrypto.MapBytes(m, "complete")
	return out, nil
}

func (c *SessionClient) doPairOperatorCall(ctx context.Context, endpoint string, extra ldrcrypto.Map) (PairStatusReply, error) {
	c.mu.Lock()
	c.nextReqID++
	reqID := c.nextReqID
	c.mu.Unlock()

	reqMap := make(ldrcrypto.Map, 0, len(extra)+3)
	reqMap = append(reqMap, extra...)
	reqMap = append(reqMap,
		ldrcrypto.MapEntry{Key: "req_id", Value: reqID},
		ldrcrypto.MapEntry{Key: "session_id", Value: c.sessionID},
		ldrcrypto.MapEntry{Key: "v", Value: uint64(1)},
	)
	rawReq, err := ldrcrypto.MarshalCBORWithLimits(reqMap, ldrcrypto.Limits{MaxBytes: maxPairHTTPBodyBytes, MaxDepth: 16, MaxItems: 1024})
	if err != nil {
		return PairStatusReply{}, err
	}
	reqDigest := sha256.Sum256(rawReq)
	resp, err := c.postRawCBOR(ctx, endpoint, rawReq)
	if err != nil {
		return PairStatusReply{}, err
	}
	if err := c.verifyReplyBinding(resp, reqID, reqDigest); err != nil {
		return PairStatusReply{}, err
	}
	return decodePairStatusMap(resp)
}

// ErrPairDeadlineUnsupported identifies a relay predating authoritative deadline quotes.
var ErrPairDeadlineUnsupported = errors.New("ldrrelay: update the relay to request pairing deadlines")

// PairDeadline returns an absolute deadline on the relay clock. Save it in
// the ticket before the first PairOpen and reuse that ticket for every retry.
func (c *SessionClient) PairDeadline(ctx context.Context, ttl time.Duration) (uint64, error) {
	if ttl < time.Minute || ttl > MaxPairTTL {
		return 0, errors.New("ldrrelay: pairing lifetime must be between one minute and two days")
	}
	if !c.canQuotePairDeadline {
		return 0, ErrPairDeadlineUnsupported
	}
	rep, err := c.doPairOperatorCall(ctx, "pair/deadline", ldrcrypto.Map{{Key: "ttl_ms", Value: uint64(ttl.Milliseconds())}})
	if err != nil {
		return 0, err
	}
	if rep.Class != "ok" {
		return 0, fmt.Errorf("ldrrelay: pairing deadline refused (%s / %s)", rep.Class, rep.Code)
	}
	if rep.ExpiresMS <= uint64(ttl.Milliseconds()) || rep.ExpiresMS > uint64(ldrcore.MaxCounter) {
		return 0, errors.New("ldrrelay: invalid pairing deadline in relay reply")
	}
	return rep.ExpiresMS, nil
}

func (c *SessionClient) PairOpen(ctx context.Context, req PairOpenRequest) (PairStatusReply, error) {
	pkCBOR, err := req.PairPub.ToCBOR()
	if err != nil {
		return PairStatusReply{}, err
	}
	m := ldrcrypto.Map{
		{Key: "expires_ms", Value: req.ExpiresMS},
		{Key: "invitation", Value: req.Invitation},
		{Key: "pair_pub", Value: pkCBOR},
		{Key: "slot_id", Value: req.SlotID[:]},
	}
	if req.ExpectedRequestSHA256 != nil {
		m = append(m, ldrcrypto.MapEntry{Key: "expected_request_sha256", Value: req.ExpectedRequestSHA256[:]})
	}
	rep, err := c.doPairOperatorCall(ctx, "pair/open", m)
	if err == nil && rep.Class == "ok" && rep.ExpiresMS != req.ExpiresMS {
		return PairStatusReply{}, errors.New("ldrrelay: open reply differs from the saved ticket expiry")
	}
	return rep, err
}

func (c *SessionClient) PairOperatorPoll(ctx context.Context, slotID [16]byte, afterRev, waitMS uint64) (PairStatusReply, error) {
	return c.doPairOperatorCall(ctx, "pair/operator-poll", ldrcrypto.Map{
		{Key: "after_rev", Value: afterRev},
		{Key: "slot_id", Value: slotID[:]},
		{Key: "wait_ms", Value: waitMS},
	})
}

func (c *SessionClient) PairChallenge(ctx context.Context, slotID [16]byte, reqSHA256 [32]byte, challengeEnv []byte) (PairStatusReply, error) {
	return c.doPairOperatorCall(ctx, "pair/challenge", ldrcrypto.Map{
		{Key: "challenge", Value: challengeEnv},
		{Key: "request_sha256", Value: reqSHA256[:]},
		{Key: "slot_id", Value: slotID[:]},
	})
}

func (c *SessionClient) PairAdmit(ctx context.Context, slotID [16]byte, reqSHA256 [32]byte) (PairStatusReply, error) {
	return c.doPairOperatorCall(ctx, "pair/admit", ldrcrypto.Map{
		{Key: "request_sha256", Value: reqSHA256[:]},
		{Key: "slot_id", Value: slotID[:]},
	})
}

func (c *SessionClient) PairComplete(ctx context.Context, slotID [16]byte, reqSHA256 [32]byte, completeEnv []byte) (PairStatusReply, error) {
	return c.doPairOperatorCall(ctx, "pair/complete", ldrcrypto.Map{
		{Key: "complete", Value: completeEnv},
		{Key: "request_sha256", Value: reqSHA256[:]},
		{Key: "slot_id", Value: slotID[:]},
	})
}

func (c *SessionClient) PairCancel(ctx context.Context, slotID [16]byte) (PairStatusReply, error) {
	return c.doPairOperatorCall(ctx, "pair/cancel", ldrcrypto.Map{
		{Key: "slot_id", Value: slotID[:]},
	})
}

// --- Channel-Bound Joiner PairClient ---

// PairClient binds joiner pairing requests to a single pinned TLS 1.3 connection
// (direct or WebSocket-tunneled inner TLS 1.3) and signs every turn over the
// RFC 9266 tls-exporter channel binding.
type PairClient struct {
	origin     ldrcrypto.RelayOrigin
	reqBaseURL string
	lineID     []byte
	lineHex    string
	slotID     [16]byte
	signer     ldrcrypto.Signer

	clientCtx  context.Context
	cancelAll  context.CancelFunc
	inFlight   sync.WaitGroup
	httpClient *http.Client
	transport  *http.Transport
	closeConn  func()
	cb         [32]byte
	peerSPKI   [32]byte
	hasSPKI    bool
}

// DialPairClient opens one pinned TLS 1.3 connection to origin, exports the
// RFC 9266 channel binding and peer leaf SPKI SHA-256, and returns a PairClient.
func DialPairClient(ctx context.Context, origin ldrcrypto.RelayOrigin, lineID []byte, slotID [16]byte, signer ldrcrypto.Signer) (*PairClient, error) {
	innerTLSCfg, err := ClientTLSConfig(origin)
	if err != nil {
		return nil, err
	}
	var outerTLSCfg *tls.Config
	var reqBaseURL string
	var forceH2 bool
	var dialAddr string

	switch origin.SessionBinding {
	case ldrcrypto.SessionBindingTLS13Exporter:
		innerTLSCfg.NextProtos = []string{"h2", "http/1.1"}
		dialAddr, err = resolveOriginDialAddr(origin.URL)
		if err != nil {
			return nil, err
		}
		reqBaseURL = strings.TrimRight(origin.URL, "/")
		forceH2 = true

	case ldrcrypto.SessionBindingWSTLS13Exporter:
		outerTLSCfg, err = ClientOuterTLSConfig(origin)
		if err != nil {
			return nil, err
		}
		innerTLSCfg.NextProtos = []string{"http/1.1"}
		reqBaseURL = "https://" + formatHostForURL(origin.InnerServerName)
		forceH2 = false

	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedTransport, origin.SessionBinding)
	}

	handshakeCtx, cancelHandshake := context.WithCancel(ctx)
	tc, err := dialOriginTLS(handshakeCtx, origin, innerTLSCfg, outerTLSCfg, dialAddr)
	if err != nil {
		cancelHandshake()
		return nil, err
	}
	cs := tc.ConnectionState()
	cb, err := ExportTLSChannelBinding(cs)
	if err != nil {
		_ = tc.Close()
		cancelHandshake()
		return nil, err
	}
	var peerSPKI [32]byte
	var hasSPKI bool
	if len(cs.PeerCertificates) > 0 {
		peerSPKI = sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
		hasSPKI = true
	}

	var dialMu sync.Mutex
	handedOff := false
	activeConn := net.Conn(tc)

	tr := &http.Transport{
		MaxConnsPerHost:     1,
		MaxIdleConnsPerHost: 1,
		DisableKeepAlives:   false,
		ForceAttemptHTTP2:   forceH2,
		DialTLSContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			dialMu.Lock()
			defer dialMu.Unlock()
			if handedOff || activeConn == nil {
				return nil, errors.New("ldrrelay: TLS pair connection dropped; re-dial required")
			}
			handedOff = true
			return activeConn, nil
		},
	}
	if !forceH2 {
		tr.TLSNextProto = map[string]func(authority string, c *tls.Conn) http.RoundTripper{}
	}
	hc := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("ldrrelay: HTTP redirects are forbidden")
		},
	}
	clientCtx, cancelAll := context.WithCancel(context.Background())
	return &PairClient{
		origin:     origin,
		reqBaseURL: reqBaseURL,
		lineID:     bytes.Clone(lineID),
		lineHex:    hex.EncodeToString(lineID),
		slotID:     slotID,
		signer:     signer,
		clientCtx:  clientCtx,
		cancelAll:  cancelAll,
		httpClient: hc,
		transport:  tr,
		closeConn: func() {
			cancelHandshake()
			dialMu.Lock()
			c := activeConn
			activeConn = nil
			dialMu.Unlock()
			if c != nil {
				_ = c.Close()
			}
		},
		cb:       cb,
		peerSPKI: peerSPKI,
		hasSPKI:  hasSPKI,
	}, nil
}

func (c *PairClient) Close() {
	if c.cancelAll != nil {
		c.cancelAll()
	}
	c.inFlight.Wait()
	c.transport.CloseIdleConnections()
	if c.closeConn != nil {
		c.closeConn()
	}
}

func (c *PairClient) ChannelBinding() [32]byte         { return c.cb }
func (c *PairClient) PeerSPKISHA256() ([32]byte, bool) { return c.peerSPKI, c.hasSPKI }

func (c *PairClient) doTurn(ctx context.Context, action string, payload []byte, reqBind *[32]byte, afterRev, waitMS uint64) (int, PairStatusReply, error) {
	if c.clientCtx.Err() != nil {
		return 0, PairStatusReply{}, c.clientCtx.Err()
	}
	c.inFlight.Add(1)
	defer c.inFlight.Done()

	turnCtx, cancelTurn := context.WithCancel(ctx)
	stopAfter := context.AfterFunc(c.clientCtx, cancelTurn)
	defer func() {
		stopAfter()
		cancelTurn()
	}()

	payloadSHA := sha256.Sum256(payload)
	if reqBind != nil {
		h := sha256.New()
		h.Write(reqBind[:])
		h.Write(payload)
		copy(payloadSHA[:], h.Sum(nil))
	}
	signBytes, err := pairTurnSigningBytes(action, c.lineID, c.slotID, c.cb, payloadSHA, afterRev, waitMS)
	if err != nil {
		return 0, PairStatusReply{}, err
	}
	sig, err := ldrcrypto.SignDomain(c.signer, PurposePairTurn, 1, signBytes)
	if err != nil {
		return 0, PairStatusReply{}, err
	}
	m := ldrcrypto.Map{
		{Key: "action", Value: action},
		{Key: "line_id", Value: c.lineID},
		{Key: "sig", Value: sig},
		{Key: "slot_id", Value: c.slotID[:]},
		{Key: "v", Value: uint64(1)},
	}
	if len(payload) > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "payload", Value: payload})
	}
	if reqBind != nil {
		m = append(m, ldrcrypto.MapEntry{Key: "request_sha256", Value: reqBind[:]})
	}
	if afterRev > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "after_rev", Value: afterRev})
	}
	if waitMS > 0 {
		m = append(m, ldrcrypto.MapEntry{Key: "wait_ms", Value: waitMS})
	}
	raw, err := ldrcrypto.MarshalCBORWithLimits(m, ldrcrypto.Limits{MaxBytes: maxPairHTTPBodyBytes, MaxDepth: 16, MaxItems: 1024})
	if err != nil {
		return 0, PairStatusReply{}, err
	}
	reqURL := c.reqBaseURL + "/v1/lines/" + c.lineHex + "/pair/" + action
	req, err := http.NewRequestWithContext(turnCtx, http.MethodPost, reqURL, bytes.NewReader(raw))
	if err != nil {
		return 0, PairStatusReply{}, err
	}
	req.Header.Set("Content-Type", "application/cbor")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, PairStatusReply{}, err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxPairHTTPBodyBytes+1))
	if err != nil {
		return resp.StatusCode, PairStatusReply{}, err
	}
	if len(respBytes) > maxPairHTTPBodyBytes {
		return resp.StatusCode, PairStatusReply{}, errors.New("ldrrelay: pair response exceeds transport bound")
	}
	dec, err := ldrcrypto.UnmarshalCBOR(respBytes, ldrcrypto.Limits{MaxBytes: maxPairHTTPBodyBytes, MaxDepth: 16, MaxItems: 1024})
	if err != nil {
		return resp.StatusCode, PairStatusReply{}, fmt.Errorf("ldrrelay: non-cbor pair response (status %d): %w", resp.StatusCode, err)
	}
	rm, ok := dec.(map[string]any)
	if !ok {
		return resp.StatusCode, PairStatusReply{}, errors.New("ldrrelay: pair response must be CBOR map")
	}
	st, err := decodePairStatusMap(rm)
	return resp.StatusCode, st, err
}

func (c *PairClient) Fetch(ctx context.Context) (int, PairStatusReply, error) {
	return c.doTurn(ctx, "fetch", nil, nil, 0, 0)
}

func (c *PairClient) SubmitRequest(ctx context.Context, sealedReq []byte) (int, PairStatusReply, error) {
	return c.doTurn(ctx, "request", sealedReq, nil, 0, 0)
}

func (c *PairClient) Poll(ctx context.Context, afterRev, waitMS uint64) (int, PairStatusReply, error) {
	return c.doTurn(ctx, "joiner-poll", nil, nil, afterRev, waitMS)
}

func (c *PairClient) SubmitProof(ctx context.Context, reqSHA256 [32]byte, sealedProof []byte) (int, PairStatusReply, error) {
	return c.doTurn(ctx, "proof", sealedProof, &reqSHA256, 0, 0)
}
