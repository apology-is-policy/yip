package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

type withoutWaitCapability struct{ http.ResponseWriter }

func (w withoutWaitCapability) WriteHeader(code int) {
	w.Header().Del("Yip-Wait-Line")
	w.ResponseWriter.WriteHeader(code)
}

// Exercise the same two PBX bindings and private socket used by provider MCPs.
// Count at the CO so accidentally dialing a session per poll is observable.
func TestPBXSharedTrunk(t *testing.T) {
	var offline, legacy atomic.Bool
	var waits, parked, maxParked, traffic atomic.Int64
	fx := newLDRBridgeFixtureWithHandler(t, 32, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			traffic.Add(1)
			if offline.Load() {
				http.Error(w, "relay stopped", http.StatusServiceUnavailable)
				return
			}
			if legacy.Load() {
				w = withoutWaitCapability{w}
			}
			if strings.HasSuffix(r.URL.Path, "/wait") {
				waits.Add(1)
				n := parked.Add(1)
				for v := maxParked.Load(); v < n && !maxParked.CompareAndSwap(v, n); v = maxParked.Load() {
				}
				defer parked.Add(-1)
			}
			next.ServeHTTP(w, r)
		})
	})
	root, err := os.MkdirTemp("/tmp", "yip-trunk-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	t.Setenv("YIP_V2_HOME", filepath.Join(root, "v2"))
	member := filepath.Join(root, "member")
	remote := filepath.Join(root, "remote")
	ck, _ := ldrclient.GenerateCredentialKeys(ldrcrypto.AlgEd25519)
	rk, _ := ldrclient.GenerateCredentialKeys(ldrcrypto.AlgEd25519)
	g, id, dig := fx.enroll(t, "desk", ck, 4, 65)
	rg, rid, rdig := fx.enroll(t, "other", rk, 2, 66)
	fx.activateEpoch(t, "readers")
	fx.setupWorkstation(t, member, ck, g, id, dig)
	fx.setupWorkstation(t, remote, rk, rg, rid, rdig, "colleague")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var proc *exec.Cmd
	start := func() {
		proc = exec.Command(os.Args[0], "-test.run=^TestPBXDaemonProcess$")
		proc.Env = append(os.Environ(), "YIP_TEST_PBX_DAEMON=1")
		proc.Stderr = os.Stderr
		if err := proc.Start(); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "PBX socket", func() bool { h, err := pbxProbe(ctx); return err == nil && h.PID == proc.Process.Pid })
	}
	stop := func() {
		if proc != nil {
			proc.Process.Kill()
			proc.Wait()
			proc = nil
		}
	}
	defer stop()
	start()
	cli := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := pbxCLI(args, strings.NewReader("hello from the PBX"), &out, io.Discard)
		return out.String(), err
	}
	run := func(args ...string) string {
		t.Helper()
		out, err := cli(args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out
	}
	// A manual sync can begin during a background replica update.
	lock, err := ldrclient.OpenClient(member)
	if err != nil {
		t.Fatal(err)
	}
	synced := make(chan error, 1)
	go func() { synced <- ldrSyncCLI([]string{"--dir", member}, io.Discard) }()
	select {
	case err := <-synced:
		lock.Close()
		t.Fatalf("sync returned while the replica was locked: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	lock.Close()
	if err := <-synced; err != nil {
		t.Fatal(err)
	}
	connect := []string{"line", "connect", "team", "--client-dir", member}
	run(connect...)
	run(connect...)
	if _, err := cli("line", "connect", "alias", "--client-dir", member); err == nil {
		t.Fatal("duplicate route accepted")
	}
	if _, err := cli("line", "create", "team"); err == nil {
		t.Fatal("connected Line reported as offline-authority Line")
	}
	bind := func(ext string) pbxSession {
		t.Helper()
		run("ext", "add", "team", ext)
		f := filepath.Join(root, ext+".json")
		run("ext", "bind", "team", ext, "--out", f)
		s, err := readPBXSession(f)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	alice, bob := bind("alice"), bind("bob")
	notices := func(s pbxSession) []pbxNotice {
		t.Helper()
		rep, err := s.rpc(ctx, pbxRequest{Op: "deliveries"})
		if err != nil {
			t.Fatal(err)
		}
		return rep.Notices
	}
	waitFor(t, "one parked upstream wait", func() bool { return parked.Load() == 1 })
	token, err := pbxAdminKey(os.Getenv("YIP_V2_HOME"), false)
	if err != nil {
		t.Fatal(err)
	}
	boardReq := pbxRequest{Op: "observe", Line: "team"}
	board, err := pbxRPC(ctx, "/v2/admin", token, &boardReq)
	if err != nil || board.Board == nil || !strings.Contains(strings.Join(board.Board.Topology, " "), "colleague") {
		t.Fatalf("Trunk topology: %v", err)
	}
	boardReq.Expect = board.Tag
	before := traffic.Load()
	for i := 0; i < 6; i++ {
		if len(notices(alice))+len(notices(bob)) != 0 {
			t.Fatal("unexpected call notices")
		}
	}
	board, err = pbxRPC(ctx, "/v2/admin", token, &boardReq)
	if err != nil || board.Board != nil || board.Tag != boardReq.Expect {
		t.Fatal("unchanged board did not reuse its snapshot", err)
	}
	if got := traffic.Load() - before; got != 0 {
		t.Fatalf("idle extensions produced %d CO requests", got)
	}

	rc, err := ldrclient.OpenClient(remote)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	rs, err := rc.Dial(ctx, ldrcrypto.PrincipalCredential)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	if err = rc.PrepareForMutation(ctx, rs, ldrcrypto.PrincipalCredential); err != nil {
		t.Fatal(err)
	}
	localWait, cancelWait := context.WithCancel(ctx)
	defer cancelWait()
	aliceWake, bobWake := make(chan struct{}, 1), make(chan struct{}, 1)
	listen := func(s pbxSession, ch chan struct{}) {
		go s.watchDeliveries(localWait, ch)
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatal("Ringer subscription failed")
		}
	}
	listen(alice, aliceWake)
	listen(bob, bobWake)
	call := rc.NextCallID("shared subscription")
	op, err := rc.ComposeCallOpen("dial", "colleague", "alice", call, "shared subscription", "hello alice", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = rc.Send(ctx, rs, op); err != nil {
		t.Fatal(err)
	}
	select {
	case <-aliceWake:
	case <-time.After(5 * time.Second):
		t.Fatal("addressed Ringer failed to wake")
	}
	select {
	case <-bobWake:
		t.Fatal("another Extension woke on Alice's call")
	default:
	}
	cancelWait()
	var first []pbxNotice
	waitFor(t, "addressed notice", func() bool { first = notices(alice); return len(first) > 0 })
	if first[0].Call != call || len(notices(bob)) != 0 {
		t.Fatal("misrouted notice")
	}
	if _, err = bob.rpc(ctx, pbxRequest{Op: "delivery_ack", NoticeID: first[0].ID}); err == nil {
		t.Fatal("wrong Extension acknowledged")
	}
	if got := run("inbox", "--session", filepath.Join(root, "alice.json")); !strings.Contains(got, call) {
		t.Fatal(got)
	}
	if got, err := bob.rpc(ctx, pbxRequest{Op: "wait", Call: call}); err == nil {
		t.Fatal("unaddressed wait returned", got)
	}
	// Polling the floor must never occupy the command slot needed by the peer.
	if msg := run("say", call, "--session", filepath.Join(root, "alice.json")); !strings.Contains(msg, "Committed") {
		t.Fatal(msg)
	}
	if msg := run("call", "colleague", "return call", "--session", filepath.Join(root, "bob.json")); !strings.Contains(msg, "Committed") {
		t.Fatal(msg)
	}
	stop()
	offline.Store(true)
	start()
	waitFor(t, "reported relay outage", func() bool { return strings.Contains(run("line", "info", "team"), "reconnecting") })
	if _, err := alice.rpc(ctx, pbxRequest{Op: "deliveries"}); err == nil {
		t.Fatal("released cached notices during outage")
	}
	// Exercise the real session endpoints while the CO is unavailable.
	// These local operations must not depend on sync or relay authorization.
	bayReq := pbxRequest{Op: "hold", Bay: "workstation", Body: "Trunk outage build"}
	held, err := alice.rpc(ctx, bayReq)
	if err != nil || held.BayQueued || held.BayTicket == "" {
		t.Fatalf("offline Bay hold: %+v %v", held, err)
	}
	queuedBay, err := bob.rpc(ctx, bayReq)
	if err != nil || !queuedBay.BayQueued {
		t.Fatalf("offline Bay queue: %+v %v", queuedBay, err)
	}
	if _, err := alice.rpc(ctx, pbxRequest{Op: "release", Bay: bayReq.Bay, Ticket: held.BayTicket}); err != nil {
		t.Fatal(err)
	}
	bob.bays = true
	offers, err := bob.rpc(ctx, pbxRequest{Op: "deliveries"})
	if err != nil || len(offers.Notices) != 1 || offers.Notices[0].Kind != "bay_offer" || !strings.Contains(offers.Message, "unavailable") {
		t.Fatalf("host offer during CO outage: %+v %v", offers, err)
	}
	if _, err = bob.rpc(ctx, pbxRequest{Op: "delivery_ack", NoticeID: offers.Notices[0].ID}); err != nil {
		t.Fatal(err)
	}
	bayReq.Ticket = queuedBay.BayTicket
	if next, err := bob.rpc(ctx, bayReq); err != nil || next.BayQueued || next.BayTicket != queuedBay.BayTicket {
		t.Fatal(next, err)
	}
	run("line", "create", "solo")
	offline.Store(false)
	// The subscriber can be between jittered retries (capped at 10 s) when
	// the offline Line ceremony finishes and we bring the CO back.
	deadline := time.Now().Add(20 * time.Second)
	for {
		info := run("line", "info", "team")
		if strings.Contains(info, "connected · shared wait") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Trunk did not recover: %s", info)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got := notices(alice); len(got) == 0 || got[0].ID != first[0].ID {
		t.Fatal("unacknowledged notice lost on restart")
	}
	if _, err = alice.rpc(ctx, pbxRequest{Op: "delivery_ack", NoticeID: first[0].ID}); err != nil {
		t.Fatal(err)
	}
	for _, n := range notices(alice) {
		if n.ID == first[0].ID {
			t.Fatal("acknowledgement not visible")
		}
	}
	run("line", "disconnect", "team")
	waitFor(t, "CO wait released", func() bool { return parked.Load() == 0 })
	stop()
	start()
	if !strings.Contains(run("line", "info", "team"), "disconnected") {
		t.Fatal("disconnect lost on restart")
	}
	if _, err = alice.rpc(ctx, pbxRequest{Op: "deliveries"}); err == nil {
		t.Fatal("served disconnected notices")
	}
	run(connect...)
	waitFor(t, "one restored wait", func() bool { return parked.Load() == 1 })
	if maxParked.Load() != 1 || waits.Load() < 2 {
		t.Fatalf("CO wait concurrency %d, requests %d", maxParked.Load(), waits.Load())
	}
	// Both the PBX and a separately enrolled workstation use the same signed records.
	if err := rc.PrepareForMutation(ctx, rs, ldrcrypto.PrincipalCredential); err != nil {
		t.Fatal(err)
	}
	if _, err := rc.SubmitCallNote(ctx, rs, "colleague", call, "From the other workstation"); err != nil {
		t.Fatal(err)
	}
	if msg := run("read", call, "--session", filepath.Join(root, "alice.json")); !strings.Contains(msg, "From the other workstation") {
		t.Fatal(msg)
	}
	boardReq = pbxRequest{Op: "observe", Line: "team", Roadmaps: true, RoadmapWidth: 72}
	board, err = pbxRPC(ctx, "/v2/admin", token, &boardReq)
	if err != nil || board.Board == nil {
		t.Fatalf("roadmap observation: %v", err)
	}
	boardReq.Expect = board.Tag
	post := []byte(`{"roadmap":{"agent":"colleague","arc":"Remote orchard","stations":[{"name":"Seeds","id":"seeds"}],"active":"seeds"}}`)
	if _, err := rc.PublishRegister(ctx, rs, "colleague", "roadmap", post); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "register-only Trunk roadmap update", func() bool {
		b, err := pbxRPC(ctx, "/v2/admin", token, &boardReq)
		return err == nil && b.Board != nil && strings.Contains(strings.Join(b.Board.Roadmaps, " "), "Remote orchard")
	})
	if msg := run("roadmaps", "colleague", "--session", filepath.Join(root, "bob.json")); !strings.Contains(msg, "Remote orchard") {
		t.Fatal(msg)
	}
	req := pbxRequest{Op: "create-broadcast", Line: "team", Call: "status", Kind: "briefing", Body: "Two desks are ready", Recipients: []string{"colleague", "alice"}}
	if _, err := pbxRPC(ctx, "/v2/admin", token, &req); err == nil {
		t.Fatal("Trunk accepted a broadcast without operator credentials")
	}
	req.AdminDir = filepath.Join(root, "v2", "lines", "solo", "admin")
	req.OperatorKey = filepath.Join(root, "operator.key")
	if _, err := pbxRPC(ctx, "/v2/admin", token, &req); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("wrong operator Line: %v", err)
	}
	if err := ldrclient.SaveSigningKey(req.OperatorKey, fx.opKey); err != nil {
		t.Fatal(err)
	}
	if err := fx.admin.Close(); err != nil {
		t.Fatal(err)
	}
	req.AdminDir = fx.adminDir
	sent, err := pbxRPC(ctx, "/v2/admin", token, &req)
	if err != nil {
		t.Fatal(err)
	}
	req.Recipients = []string{"alice", "colleague"}
	again, err := pbxRPC(ctx, "/v2/admin", token, &req)
	if err != nil || sent.Message != again.Message {
		t.Fatalf("broadcast replay: %+v %v", again, err)
	}
	if msg := run("broadcast", "read", "status", "--session", filepath.Join(root, "alice.json")); !strings.Contains(msg, req.Body) {
		t.Fatal(msg)
	}
	if msg := run("broadcasts", "--all", "--session", filepath.Join(root, "bob.json")); strings.Contains(msg, req.Body) {
		t.Fatal(msg)
	}
	if _, err := rc.Sync(ctx, rs); err != nil {
		t.Fatal(err)
	}
	b, err := rc.ReadBroadcast(ctx, rs, "colleague", "status")
	if err != nil || b.Body != req.Body {
		t.Fatalf("remote recipient: %+v, %v", b, err)
	}

	run("line", "disconnect", "team")
	legacy.Store(true)
	run(connect...)
	waitFor(t, "older CO fallback", func() bool { return strings.Contains(run("line", "info", "team"), "connected · polling") })
	prev := waits.Load()
	if err := rc.PrepareForMutation(ctx, rs, ldrcrypto.PrincipalCredential); err != nil {
		t.Fatal(err)
	}
	legacyCall := rc.NextCallID("older relay")
	op, err = rc.ComposeCallOpen("legacy", "colleague", "bob", legacyCall, "older relay", "hello bob", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = rc.Send(ctx, rs, op); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "shared fallback delivery", func() bool {
		for _, n := range notices(bob) {
			if n.Call == legacyCall {
				return true
			}
		}
		return false
	})
	if waits.Load() != prev {
		t.Fatal("sent unsupported wait to legacy CO")
	}

	// A watcher or a Ringer poll must not reset an unrelated sender's resolution pass.
	cl, err := ldrclient.OpenClientWait(ctx, member)
	if err != nil {
		t.Fatal(err)
	}
	pending := cl.NextCallID("pending send")
	_, err = cl.ComposeCallOpen("held-for-send", "alice", "colleague", pending, "pending send", "staged only", "", "")
	cl.Close()
	if err != nil {
		t.Fatal(err)
	}
	_ = notices(alice)
	run(connect...)
	obs, err := ldrclient.OpenObserver(ctx, member)
	if err != nil {
		t.Fatal(err)
	}
	defer obs.Close()
	if obs.Status().MustResolve {
		t.Fatal("observation restarted pending outbox recovery")
	}

}

// Continue from the real pairing wizard's activated WebSocket member directory.
func checkPairedPBXTrunk(t *testing.T, member string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	p := &pbxService{ctx: ctx, home: t.TempDir(), trunks: map[string]*pbxTrunk{}}
	defer func() { cancel(); p.waitTrunks() }()
	dir := filepath.Join(p.home, "lines", "tunneled")
	_, err := p.connectTrunk(ctx, dir, pbxLine{}, pbxRequest{Line: "tunneled", ClientDir: member})
	if err != nil {
		t.Fatal(err)
	}
	var line pbxLine
	if err = wizardLoad(pbxRegistry(dir), &line); err != nil {
		t.Fatal(err)
	}
	for _, ext := range []string{"ws-peer", "desk"} {
		if _, err = pbxAdd(ctx, dir, &line, ext); err != nil {
			t.Fatal(err)
		}
	}
	req := pbxRequest{Op: "call", Ext: "ws-peer", Peer: "desk", Body: "test over the tunnel", Subject: "Shared WS Trunk", RequestID: strings.Repeat("c", 32)}
	if _, err = pbxOperation(ctx, dir, line, req, &pbxReply{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "addressed WebSocket Trunk delivery", func() bool {
		notices, err := p.trunkDeliveries(ctx, line, "desk")
		return err == nil && len(notices) > 0 && strings.Contains(notices[0].Call, "shared-ws-trunk")
	})
}
