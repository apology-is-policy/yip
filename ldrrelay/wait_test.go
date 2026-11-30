package ldrrelay

import (
	"context"
	"encoding/hex"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/ldrcrypto"
)

// Wait until the relay has actually armed its channel (or finished its last
// request). The peer can then commit without depending on scheduler timing.
func awaitLineWait(t *testing.T, fx *relayFixture, armed bool) {
	t.Helper()
	rt, _ := fx.engine.getLine(fx.lineID)
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		fx.server.lineWaits.mu.Lock()
		busy := fx.server.lineWaits.total > 0
		fx.server.lineWaits.mu.Unlock()
		rt.mu.Lock()
		subscribed := rt.lineChanged != nil
		rt.mu.Unlock()
		if armed && busy && subscribed || !armed && !busy {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("line wait did not reach armed=%t", armed)
}

func TestLineWaitRestartTimeoutAndDisconnect(t *testing.T) {
	fx := startRelayFixture(t)
	_, member := bootstrapOperatorAndReaderForPairTest(t, fx)
	var credID [32]byte
	rt, _ := fx.engine.getLine(fx.lineID)
	for id := range rt.state.Line.Credentials {
		raw, err := hex.DecodeString(id)
		if err != nil {
			t.Fatal(err)
		}
		credID = [32]byte(raw)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dial := func() *SessionClient {
		s, err := DialSession(ctx, fx.origin, fx.lineID, fx.profDigest, 1, ldrcrypto.CredentialPrincipal(credID), member)
		if err != nil {
			t.Fatal(err)
		}
		if !s.SupportsLineWait() {
			t.Fatal("missing wait capability")
		}
		return s
	}
	s := dial()
	defer s.Close()
	bootstrap, err := s.WaitLine(ctx, 3, RegisterCursor{}, MaxLineWait)
	if err != nil || bootstrap.Seq != 3 || bootstrap.Status != "resnapshot" {
		t.Fatalf("first cursor: %+v %v", bootstrap, err)
	}
	idle, err := s.WaitLine(ctx, 3, bootstrap.Registers, 10*time.Millisecond)
	if err != nil || idle.Status != "idle" {
		t.Fatalf("timeout: %+v %v", idle, err)
	}
	stale, err := s.WaitLine(ctx, 2, bootstrap.Registers, MaxLineWait)
	if err != nil || stale.Status != "changed" {
		t.Fatalf("commit before subscribe: %+v %v", stale, err)
	}
	if _, err := s.WaitLine(ctx, 4, bootstrap.Registers, 0); err == nil {
		t.Fatal("relay accepted a checkpoint ahead of its head")
	}
	short, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() { _, err := s.WaitLine(short, 3, bootstrap.Registers, MaxLineWait); done <- err }()
	awaitLineWait(t, fx, true)
	stop()
	if err := <-done; err == nil {
		t.Fatal("canceled wait succeeded")
	}
	awaitLineWait(t, fx, false)
	s.Close()
	fx.restart(t)
	fresh := dial()
	defer fresh.Close()
	reset, err := fresh.WaitLine(ctx, 3, bootstrap.Registers, MaxLineWait)
	if err != nil || reset.Status != "resnapshot" || reset.Registers.Epoch == bootstrap.Registers.Epoch || reset.Seq != 3 {
		t.Fatalf("restart: %+v %v", reset, err)
	}
}

func TestLineWaitAdmissionBounds(t *testing.T) {
	var a waitAdmission
	now := time.Now()
	var ids []waitIdentity
	for i := 0; i < maxLineWaitsTotal; i++ {
		id := waitIdentity{line: string(rune('a' + i/maxLineWaitsPerLine)), credential: [32]byte{byte(i / maxLineWaitsPerCredential)}}
		if !a.enter(id, now) {
			t.Fatalf("rejected slot %d", i)
		}
		ids = append(ids, id)
		if i == maxLineWaitsPerCredential-1 && a.enter(id, now) {
			t.Fatal("exceeded credential limit")
		}
		if i == maxLineWaitsPerLine-1 && a.enter(waitIdentity{line: id.line, credential: [32]byte{255}}, now) {
			t.Fatal("exceeded line limit")
		}
	}
	if a.enter(waitIdentity{line: "other"}, now) {
		t.Fatal("exceeded global limit")
	}
	for _, id := range ids {
		a.leave(id)
	}
	if a.total != 0 || len(a.byLine) != 0 || len(a.byCredential) != 0 {
		t.Fatal("leaked active slots")
	}
	id := waitIdentity{line: "rate"}
	for i := 0; i < 32; i++ {
		if !a.enter(id, now) {
			t.Fatalf("request %d", i)
		}
		a.leave(id)
	}
	if a.enter(id, now) || !a.enter(id, now.Add(time.Second)) {
		t.Fatal("credential request window")
	}
	a.leave(id)
	for _, window := range []struct {
		name    string
		limit   int
		perLine bool
	}{
		{"line", 256, true}, {"relay", 1024, false},
	} {
		t.Run(window.name, func(t *testing.T) {
			var budget waitAdmission
			for i := 0; i <= window.limit; i++ {
				key := waitIdentity{line: "shared", credential: [32]byte{byte(i), byte(i >> 8)}}
				if !window.perLine {
					key.line = string(rune(i + 1))
				}
				ok := budget.enter(key, now)
				if ok != (i < window.limit) {
					t.Fatalf("request %d: admitted=%t", i, ok)
				}
				if ok {
					budget.leave(key)
				}
			}
		})
	}

}
