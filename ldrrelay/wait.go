package ldrrelay

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

const (
	waitCapabilityHeader      = "Yip-Wait-Line"
	MaxLineWait               = 20 * time.Second
	maxLineWaitsTotal         = 256
	maxLineWaitsPerLine       = 64
	maxLineWaitsPerCredential = 8
)

var ErrLineWaitBusy = errors.New("ldrrelay: line wait capacity reached")
var ErrLineWaitSession = errors.New("ldrrelay: line wait session expired")

// RegisterCursor identifies one advisory cache and its revision. A zero cursor
// requests an initial snapshot. A restart loses the cache and changes Epoch.
type RegisterCursor struct {
	Epoch    [16]byte
	Revision uint64
}

type LineHint struct {
	// Status is "changed", "resnapshot" or "idle". Seq is an unverified hint.
	Status    string
	Seq       uint64
	Registers RegisterCursor
}

func (rt *lineRuntime) signalLineLocked() {
	if rt.lineChanged != nil {
		close(rt.lineChanged)
		rt.lineChanged = nil
	}
}

func (rt *lineRuntime) advanceRegisterLocked() {
	if rt.registerCursor.Revision == uint64(ldrcore.MaxCounter) {
		rand.Read(rt.registerCursor.Epoch[:])
		rt.registerCursor.Revision = 0
	}
	rt.registerCursor.Revision++
	rt.signalLineLocked()
}

// Compare and subscribe under the same lock used to publish changes. A waiter
// that misses the broadcast between HTTP requests still sees the newer cursor.
func (rt *lineRuntime) observeLine(prin ldrcrypto.Principal, gen, after uint64, registers RegisterCursor, arm bool) (LineHint, <-chan struct{}, string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.quarantined {
		return LineHint{}, nil, "storage_quarantined"
	}
	_, standing := rt.resolveSignerKeyLocked(prin)
	if prin.Kind != ldrcrypto.PrincipalCredential || standing != standingActive || gen != uint64(rt.state.Line.Generation) {
		return LineHint{}, nil, "not_authorized"
	}
	h := LineHint{Seq: uint64(rt.state.Line.HeadSeq), Registers: rt.registerCursor}
	switch {
	case after > h.Seq:
		// A relay behind a verified checkpoint must never put the client to sleep.
		return LineHint{}, nil, "checkpoint_ahead"
	case registers.Epoch != h.Registers.Epoch || registers.Revision > h.Registers.Revision:
		h.Status = "resnapshot"
	case after != h.Seq || registers != h.Registers:
		h.Status = "changed"
	default:
		h.Status = "idle"
		if arm {
			if rt.lineChanged == nil {
				rt.lineChanged = make(chan struct{})
			}
			return h, rt.lineChanged, ""
		}
	}
	return h, nil, ""
}

type waitIdentity struct {
	line       string
	credential [32]byte
}

// All maps are bounded. Active entries disappear on return. The one-second
// request window includes cursor probes, even if no goroutine goes to sleep.
type waitAdmission struct {
	mu           sync.Mutex
	total        int
	byLine       map[string]int
	byCredential map[waitIdentity]int
	until        time.Time
	requests     int
	rates        map[waitIdentity]int
	lineRates    map[string]int
}

func (a *waitAdmission) enter(id waitIdentity, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !now.Before(a.until) {
		a.until = now.Add(time.Second)
		a.requests = 0
		a.rates = make(map[waitIdentity]int)
		a.lineRates = make(map[string]int)
	}
	if a.requests >= 1024 || a.lineRates[id.line] >= 256 || a.rates[id] >= 32 {
		return false
	}
	a.requests++
	a.lineRates[id.line]++
	a.rates[id]++
	if a.total >= maxLineWaitsTotal || a.byLine[id.line] >= maxLineWaitsPerLine || a.byCredential[id] >= maxLineWaitsPerCredential {
		return false
	}
	if a.byLine == nil {
		a.byLine = make(map[string]int)
		a.byCredential = make(map[waitIdentity]int)
	}
	a.total++
	a.byLine[id.line]++
	a.byCredential[id]++
	return true
}

func (a *waitAdmission) leave(id waitIdentity) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.total--
	a.byLine[id.line]--
	a.byCredential[id]--
	if a.byLine[id.line] == 0 {
		delete(a.byLine, id.line)
	}
	if a.byCredential[id] == 0 {
		delete(a.byCredential, id)
	}
}

func (s *RelayServer) handleLineWait(w http.ResponseWriter, r *http.Request, line []byte, cb [32]byte, body []byte, digest [32]byte) {
	raw, err := ldrcrypto.UnmarshalCBOR(body, ldrcrypto.Limits{MaxBytes: 512, MaxDepth: 2, MaxItems: 32})
	m, ok := raw.(map[string]any)
	keys := []string{"after_seq", "reg_epoch", "reg_rev", "req_id", "session_id", "v", "wait_ms"}
	if err != nil || !ok || ldrcrypto.RequireExactKeys(m, keys) != nil {
		http.Error(w, "malformed line wait", http.StatusBadRequest)
		return
	}
	v, e1 := ldrcrypto.MapUint(m, "v")
	sid, e2 := ldrcrypto.MapBytesLen(m, "session_id", 16)
	req, e3 := ldrcrypto.MapUint(m, "req_id")
	seq, e4 := ldrcrypto.MapUint(m, "after_seq")
	epoch, e5 := ldrcrypto.MapBytesLen(m, "reg_epoch", 16)
	revision, e6 := ldrcrypto.MapUint(m, "reg_rev")
	ms, e7 := ldrcrypto.MapUint(m, "wait_ms")
	if errors.Join(e1, e2, e3, e4, e5, e6, e7) != nil || v != 1 || req == 0 || seq > uint64(ldrcore.MaxCounter) || revision > uint64(ldrcore.MaxCounter) || ms > uint64(MaxLineWait.Milliseconds()) {
		http.Error(w, "malformed line wait", http.StatusBadRequest)
		return
	}
	prin, gen, ok := s.validateSession(sid, line, cb, req, true)
	if !ok {
		http.Error(w, "invalid session", http.StatusUnauthorized)
		return
	}
	bound := ldrcrypto.Map{
		{Key: "line_id", Value: line}, {Key: "req_digest", Value: digest[:]}, {Key: "req_id", Value: req},
		{Key: "session_gen", Value: gen}, {Key: "session_id", Value: sid}, {Key: "v", Value: uint64(1)},
	}
	refuse := func(status int, code string) {
		writeCBOR(w, status, append(bound, ldrcrypto.MapEntry{Key: "class", Value: "refused"}, ldrcrypto.MapEntry{Key: "code", Value: code}))
	}
	rt, ok := s.engine.getLine(line)
	if !ok || prin.Kind != ldrcrypto.PrincipalCredential {
		refuse(http.StatusForbidden, "not_authorized")
		return
	}
	id := waitIdentity{rt.hexID, prin.CredID}
	if !s.lineWaits.enter(id, time.Now()) {
		s.overload.Add(1)
		refuse(http.StatusTooManyRequests, "overloaded")
		return
	}
	defer s.lineWaits.leave(id)
	cursor := RegisterCursor{Epoch: [16]byte(epoch), Revision: revision}
	h, ch, code := rt.observeLine(prin, gen, seq, cursor, ms > 0)
	if ch != nil {
		timer := time.NewTimer(time.Duration(ms) * time.Millisecond)
		defer timer.Stop()
		closed, _ := r.Context().Value(connClosedKey{}).(<-chan struct{})
		select {
		case <-ch:
		case <-timer.C:
		case <-r.Context().Done():
			return
		case <-closed:
			return
		}
		if _, _, ok := s.validateSession(sid, line, cb, req, false); !ok {
			refuse(http.StatusUnauthorized, "invalid_session")
			return
		}
		h, _, code = rt.observeLine(prin, gen, seq, cursor, false)
	}
	if code != "" {
		refuse(http.StatusConflict, code)
		return
	}
	writeCBOR(w, http.StatusOK, append(bound, ldrcrypto.Map{
		{Key: "class", Value: "ok"}, {Key: "hint", Value: h.Status}, {Key: "seq", Value: h.Seq},
		{Key: "reg_epoch", Value: h.Registers.Epoch[:]}, {Key: "reg_rev", Value: h.Registers.Revision},
	}...))
}

// SupportsLineWait reports the capability on the authenticated inner connection.
// Older servers omit the header and continue to support ordinary verified sync.
func (c *SessionClient) SupportsLineWait() bool { return c.canWaitLine }

// WaitLine takes a locally verified sequence and the last register cursor.
// Never advance a client checkpoint from the returned hint.
func (c *SessionClient) WaitLine(ctx context.Context, after uint64, reg RegisterCursor, d time.Duration) (LineHint, error) {
	if !c.canWaitLine || d < 0 || d > MaxLineWait {
		return LineHint{}, errors.New("ldrrelay: unsupported line wait or duration")
	}
	c.mu.Lock()
	c.nextReqID++
	id := c.nextReqID
	c.mu.Unlock()
	body, err := ldrcrypto.MarshalCBOR(ldrcrypto.Map{
		{Key: "after_seq", Value: after}, {Key: "reg_epoch", Value: reg.Epoch[:]}, {Key: "reg_rev", Value: reg.Revision},
		{Key: "req_id", Value: id}, {Key: "session_id", Value: c.sessionID}, {Key: "v", Value: uint64(1)}, {Key: "wait_ms", Value: uint64(d.Milliseconds())},
	})
	if err != nil {
		return LineHint{}, err
	}
	m, err := c.postRawCBOR(ctx, "wait", body)
	if err != nil {
		return LineHint{}, err
	}
	if err := c.verifyReplyBinding(m, id, sha256.Sum256(body)); err != nil {
		return LineHint{}, err
	}
	class, err := ldrcrypto.MapString(m, "class")
	common := []string{"class", "line_id", "req_digest", "req_id", "session_gen", "session_id", "v"}
	if class == "refused" && ldrcrypto.RequireExactKeys(m, append(common, "code")) == nil {
		code, err := ldrcrypto.MapString(m, "code")
		if err == nil && code == "overloaded" {
			return LineHint{}, ErrLineWaitBusy
		}
		return LineHint{}, fmt.Errorf("ldrrelay: line wait refused (%s)", code)
	}
	if err != nil || class != "ok" || ldrcrypto.RequireExactKeys(m, append(common, "hint", "seq", "reg_epoch", "reg_rev")) != nil {
		return LineHint{}, errors.New("ldrrelay: malformed line hint")
	}
	status, e1 := ldrcrypto.MapString(m, "hint")
	seq, e2 := ldrcrypto.MapUint(m, "seq")
	epoch, e3 := ldrcrypto.MapBytesLen(m, "reg_epoch", 16)
	rev, e4 := ldrcrypto.MapUint(m, "reg_rev")
	if errors.Join(e1, e2, e3, e4) != nil || seq < after || seq > uint64(ldrcore.MaxCounter) || rev > uint64(ldrcore.MaxCounter) {
		return LineHint{}, errors.New("ldrrelay: invalid line cursor")
	}
	cursor := RegisterCursor{Epoch: [16]byte(epoch), Revision: rev}
	want := "idle"
	if cursor.Epoch != reg.Epoch || cursor.Revision < reg.Revision {
		want = "resnapshot"
	} else if seq != after || cursor != reg {
		want = "changed"
	}
	if status != want {
		return LineHint{}, errors.New("ldrrelay: inconsistent line hint")
	}
	return LineHint{status, seq, cursor}, nil
}
