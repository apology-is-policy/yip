package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
	"github.com/apology-is-policy/yip/ldrstore"
)

func TestPairTicketLifetime(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  time.Duration
	}{
		{"", 30 * time.Minute},
		{"2h", 2 * time.Hour},
		{"48h", 48 * time.Hour},
	} {
		got, err := parsePairTTL(tc.input)
		if err != nil || got != tc.want {
			t.Errorf("parsePairTTL(%q) = %v, %v; want %v", tc.input, got, err, tc.want)
		}
	}
	if _, err := parsePairTTL("48h1ms"); err == nil {
		t.Error("accepted a pairing lifetime beyond two days")
	}
}

func extractTicketLine(t *testing.T, output string) string {
	t.Helper()
	for _, line := range strings.Split(output, "\n") {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, ldrclient.PairTicketScheme) {
			return s
		}
	}
	t.Fatalf("no yip-pair:// ticket found in output:\n%s", output)
	return ""
}

func TestWizardPairThroughRelayRestartAfterApprovalAndEncryptedCall(t *testing.T) {
	base := t.TempDir()
	path := func(parts ...string) string { return filepath.Join(append([]string{base}, parts...)...) }

	wizard := func(ok bool, role, step, stdin string, args ...string) (string, string) {
		t.Helper()
		var out, prog bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		err := wizardCLIWithIO(ctx, append([]string{step, "--workspace", path(role)}, args...), strings.NewReader(stdin), &out, &prog)
		if (err == nil) != ok {
			t.Fatalf("%s/%s (want ok=%v): err=%v\nout=%s\nprog=%s", role, step, ok, err, out.String(), prog.String())
		}
		return out.String(), prog.String()
	}
	runLDR := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := LDRCLI(args, &out); err != nil {
			t.Fatalf("ldr %v: %v", args, err)
		}
		return out.String()
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relayAddr := rawLn.Addr().String()
	wizard(true, "host", "host", "", "--url", "https://"+relayAddr)
	wizard(true, "operator", "prepare", "", "--in", path("host", "share", "host.yip"))
	wizard(true, "host", "provision", "", "--in", path("operator", "share", "line.desc.cbor"))

	relayDir := path("host", "relay")
	tlsCfg, err := ldrrelay.ServerTLSConfig(filepath.Join(relayDir, "tls", "server.crt"), filepath.Join(relayDir, "tls", "server.key"))
	if err != nil {
		t.Fatal(err)
	}

	var legacyPairing atomic.Bool
	startRelayOn := func(ln net.Listener) (*ldrstore.FileStore, *ldrrelay.RelayEngine, *ldrrelay.RelayServer, *http.Server) {
		st, err := ldrstore.OpenFileStore(relayDir)
		if err != nil {
			t.Fatal(err)
		}
		eng, err := ldrrelay.NewRelayEngine(st, ldrrelay.DefaultClockConfig(), nil)
		if err != nil {
			st.Close()
			t.Fatal(err)
		}
		rs := ldrrelay.NewRelayServer(eng)
		hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if legacyPairing.Load() && strings.HasSuffix(r.URL.Path, "/session/auth") {
				rec := httptest.NewRecorder()
				rs.ServeHTTP(rec, r)
				for key, values := range rec.Header() {
					w.Header()[key] = values
				}
				w.Header().Del("Yip-Pair-Deadline")
				w.WriteHeader(rec.Code)
				_, _ = w.Write(rec.Body.Bytes())
				return
			}
			rs.ServeHTTP(w, r)
		})}
		rs.TrackConnections(hs)
		go func() { _ = hs.Serve(tls.NewListener(ln, tlsCfg)) }()
		return st, eng, rs, hs
	}

	_, eng, _, hs := startRelayOn(rawLn)
	stopRelay := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = hs.Shutdown(ctx)
		if err := eng.Shutdown(); err != nil {
			t.Fatalf("engine Shutdown: %v", err)
		}
	}
	defer func() {
		if eng != nil {
			stopRelay()
		}
	}()

	wizard(true, "operator", "initialize", "")

	legacyPairing.Store(true)
	wizard(false, "legacy-invite", "pair-invite", "", "--setup", path("operator"), "--namespace", "legacy", "--ttl", "48h")
	if _, err := os.Stat(path("legacy-invite", "ticket.yip")); !os.IsNotExist(err) {
		t.Fatalf("expected no ticket on unsupported long lifetime, got %v", err)
	}
	legacyOutput, _ := wizard(true, "legacy-invite", "pair-invite", "")
	extractTicketLine(t, legacyOutput)
	legacyPairing.Store(false)

	// 1. Live concurrent pairing for Alice + ticket redaction + rival single-claim check.
	invOut, _ := wizard(true, "alice-invite", "pair-invite", "", "--setup", path("operator"), "--namespace", "alice")
	aliceTicket := extractTicketLine(t, invOut)
	_, aliceSecretFrag, _ := strings.Cut(aliceTicket, "#")

	altered, err := ldrclient.ParsePairTicket(aliceTicket)
	if err != nil {
		t.Fatal(err)
	}
	altered.ExpiresMS++
	alteredTicket, err := altered.EncodeTicket()
	if err != nil {
		t.Fatal(err)
	}
	wizard(false, "wrong-expiry", "pair-join", alteredTicket, "--ticket-stdin")
	if _, err := os.Stat(path("wrong-expiry", "client")); !os.IsNotExist(err) {
		t.Fatalf("expected no credentials for a ticket with a different deadline, got %v", err)
	}

	// `wizard status` (next.txt) must redact the ticket secret.
	statusOut, _ := wizard(true, "alice-invite", "status", "")
	if strings.Contains(statusOut, aliceSecretFrag) || !strings.Contains(statusOut, "yip-pair://[saved in ticket.yip]") {
		t.Fatalf("wizard status leaked or omitted redacted ticket:\n%s", statusOut)
	}

	var aliceJoinOut, aliceJoinProg string
	var aliceJoinErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var out, prog bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		aliceJoinErr = wizardCLIWithIO(ctx, []string{"pair-join", "--workspace", path("alice"), "--ticket-stdin", "--actor", "alice", "--wait"}, strings.NewReader(aliceTicket), &out, &prog)
		aliceJoinOut = out.String()
		aliceJoinProg = prog.String()
	}()

	// Operator waits for Alice's request, sees comparison code, then approves & enrolls.
	revOut, revProg := wizard(true, "alice-invite", "pair-invite", "", "--wait")
	if strings.Contains(revProg, aliceSecretFrag) {
		t.Fatalf("operator progress leaked ticket secret:\n%s", revProg)
	}
	_, aliceReqDigest, err := ldrclient.LoadJoinRequest(path("alice-invite", "reviewed.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	aliceCode := wizardCode(aliceReqDigest)
	if !strings.Contains(revOut, aliceCode) {
		t.Fatalf("review output missing code %s:\n%s", aliceCode, revOut)
	}

	// Rival workstation trying to claim Alice's ticket must be rejected.
	rivalOut, _ := wizard(false, "rival", "pair-join", aliceTicket, "--ticket-stdin")
	_ = rivalOut

	// Operator approves Alice with confirmed code -> completes challenge/proof/enroll/epoch/complete.
	wizard(true, "alice-invite", "pair-invite", "", "--code", aliceCode, "--wait")
	wg.Wait()
	if aliceJoinErr != nil {
		t.Fatalf("alice pair-join --wait failed: %v\nout=%s\nprog=%s", aliceJoinErr, aliceJoinOut, aliceJoinProg)
	}
	if strings.Contains(aliceJoinProg, aliceSecretFrag) || !strings.Contains(aliceJoinProg, aliceCode) {
		t.Fatalf("alice progress missing code or leaked ticket:\n%s", aliceJoinProg)
	}
	if !strings.Contains(aliceJoinOut, `with actor "alice"`) {
		t.Fatalf("alice activation missing actor declaration:\n%s", aliceJoinOut)
	}

	// 2. Restart-after-approval acceptance test for Bob (preserving exact workstation keys & ciphertext).
	bobInvOut, _ := wizard(true, "bob-invite", "pair-invite", "", "--setup", path("operator"), "--namespace", "bob")
	bobTicket := extractTicketLine(t, bobInvOut)

	// Bob posts signed JoinRequest without --wait.
	bobStep1, _ := wizard(true, "bob", "pair-join", bobTicket, "--ticket-stdin", "--actor", "bob")
	bobReq, bobReqDigest, err := ldrclient.LoadJoinRequest(path("bob", "client", "request.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	bobCode := wizardCode(bobReqDigest)
	if !strings.Contains(bobStep1, bobCode) {
		t.Fatalf("bob step 1 missing code %s:\n%s", bobCode, bobStep1)
	}
	bobInitialReqSeal, err := os.ReadFile(path("bob", "request.seal"))
	if err != nil {
		t.Fatal(err)
	}

	// Passing --code before reviewing must STILL review first without approving prematurely!
	prematureOut, _ := wizard(true, "bob-invite", "pair-invite", "", "--code", bobCode)
	if !strings.Contains(prematureOut, bobCode) {
		t.Fatalf("expected review code on first operator inspection:\n%s", prematureOut)
	}
	if exists, _ := wizardExists(path("bob-invite", "approved.json")); exists {
		t.Fatal("premature --code approved before operator reviewed request")
	}

	// Wrong code must fail closed.
	wizard(false, "bob-invite", "pair-invite", "", "--code", "000000-000000-000000-000000")

	// Valid code records approval and delivers challenge (without --wait yet).
	wizard(true, "bob-invite", "pair-invite", "", "--code", bobCode)
	bobInitialChSeal, err := os.ReadFile(path("bob-invite", "challenge.seal"))
	if err != nil {
		t.Fatal(err)
	}

	// RESTART RELAY right after approval!
	stopRelay()
	eng = nil
	rawLn2, err := net.Listen("tcp", relayAddr)
	if err != nil {
		t.Fatalf("re-listen %s: %v", relayAddr, err)
	}
	_, eng, _, hs = startRelayOn(rawLn2)

	// Resume both Bob (with empty stdin, reusing saved ticket.yip & client keys) and Operator (with empty --code, reusing approved.json).
	var bobResumeOut string
	var bobResumeErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		var out, prog bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		bobResumeErr = wizardCLIWithIO(ctx, []string{"pair-join", "--workspace", path("bob"), "--wait"}, strings.NewReader(""), &out, &prog)
		bobResumeOut = out.String()
	}()

	wizard(true, "bob-invite", "pair-invite", "", "--wait")
	wg.Wait()
	if bobResumeErr != nil {
		t.Fatalf("bob resume after relay restart failed: %v (%s)", bobResumeErr, bobResumeOut)
	}
	if !strings.Contains(bobResumeOut, `with actor "bob"`) {
		t.Fatalf("bob resume did not activate with actor bob:\n%s", bobResumeOut)
	}

	// Verify exact ciphertext reuse across restart and identical workstation credential ID!
	afterReqSeal, _ := os.ReadFile(path("bob", "request.seal"))
	afterChSeal, _ := os.ReadFile(path("bob-invite", "challenge.seal"))
	if !bytes.Equal(bobInitialReqSeal, afterReqSeal) || !bytes.Equal(bobInitialChSeal, afterChSeal) {
		t.Fatal("outgoing encrypted pairing envelopes were re-encrypted instead of reusing persisted bytes")
	}
	bobCl, err := ldrclient.OpenClient(path("bob", "client"))
	if err != nil {
		t.Fatal(err)
	}
	bobCredID, ok := bobCl.CredID()
	bobCl.Close()
	if !ok || bobCredID != bobReq.CredID {
		t.Fatalf("bob credential ID changed across restart: got %x, want %x", bobCredID, bobReq.CredID)
	}

	// Completed slot must reject reopen and cancel.
	wizard(false, "bob-invite", "pair-cancel", "")

	// 3. Cancel workflow: cancelled invitation stays closed across relay restart.
	cancelOut, _ := wizard(true, "cancel-invite", "pair-invite", "", "--setup", path("operator"), "--namespace", "temp-station")
	cancelTicket := extractTicketLine(t, cancelOut)
	wizard(true, "cancel-invite", "pair-cancel", "")
	wizard(false, "temp-station", "pair-join", cancelTicket, "--ticket-stdin")

	// 4. Verify live encrypted call AND reply between Alice and Bob after relay-mediated pairing!
	runLDR("call", "open", "--dir", path("alice", "client"), "--from", "alice", "--to", "bob", "--call", "paired-call", "--subject", "Relay pairing check", "--body", "Hello Bob over LDR")
	if syncRes := runLDR("sync", "--dir", path("bob", "client"), "--project", "--scan"); !strings.Contains(syncRes, `"notices_added":1`) {
		t.Fatalf("bob did not receive call notice: %s", syncRes)
	}
	runLDR("call", "say", "--dir", path("bob", "client"), "--from", "bob", "--call", "paired-call", "--body", "Reply from restarted Bob")
	if transcript := runLDR("call", "read", "--dir", path("alice", "client"), "--actor", "alice", "--call", "paired-call"); !strings.Contains(transcript, "Reply from restarted Bob") {
		t.Fatalf("alice did not decrypt Bob's reply:\n%s", transcript)
	}
}

func TestWizardPairThroughWebSocketTunnelAndDescriptorMismatchRejection(t *testing.T) {
	base := t.TempDir()
	path := func(parts ...string) string { return filepath.Join(append([]string{base}, parts...)...) }

	// Set up an outer HTTPS edge WebSocket proxy (pinned to custom CA so ClientOuterTLSConfig succeeds locally)
	// forwarding /v1/tunnel to a loopback plaintext WS tunnel server carrying inner TLS 1.3!
	relayDir := path("relay")
	innerCert := filepath.Join(relayDir, "tls", "inner.crt")
	innerKey := filepath.Join(relayDir, "tls", "inner.key")
	innerPin, err := ldrrelay.InitSelfSignedCert(innerCert, innerKey, []string{"origin.internal"})
	if err != nil {
		t.Fatal(err)
	}
	innerTLSCfg, err := ldrrelay.InnerTunnelServerTLSConfig(innerCert, innerKey)
	if err != nil {
		t.Fatal(err)
	}

	outerCert := filepath.Join(relayDir, "tls", "outer.crt")
	outerKey := filepath.Join(relayDir, "tls", "outer.key")
	outerPin, err := ldrrelay.InitSelfSignedCert(outerCert, outerKey, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	outerTLSCfg, err := ldrrelay.ServerTLSConfig(outerCert, outerKey)
	if err != nil {
		t.Fatal(err)
	}

	st, err := ldrstore.OpenFileStore(relayDir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	eng, err := ldrrelay.NewRelayEngine(st, ldrrelay.DefaultClockConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	rs := ldrrelay.NewRelayServer(eng)
	wsTunnelSrv, err := ldrrelay.NewWSTunnelServer(rs, innerTLSCfg, "/v1/tunnel", 16)
	if err != nil {
		t.Fatal(err)
	}
	outerLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	edgeHTTPSrv := &http.Server{Handler: wsTunnelSrv}
	rs.TrackConnections(edgeHTTPSrv)
	go func() { _ = edgeHTTPSrv.Serve(tls.NewListener(outerLn, outerTLSCfg)) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = edgeHTTPSrv.Shutdown(ctx)
		_ = wsTunnelSrv.Shutdown(ctx)
	}()

	// Sign descriptor for ws_tls13_exporter line and bootstrap root + operator + admin reader.
	runLDR := func(args ...string) {
		t.Helper()
		var out bytes.Buffer
		if err := LDRCLI(args, &out); err != nil {
			t.Fatalf("ldr %v: %v (%s)", args, err, out.String())
		}
	}
	custodyDir := path("custody")
	if err := os.MkdirAll(custodyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	r1Key, r1Pub := filepath.Join(custodyDir, "r1.key"), filepath.Join(custodyDir, "r1.pub")
	r2Key, r2Pub := filepath.Join(custodyDir, "r2.key"), filepath.Join(custodyDir, "r2.pub")
	opKey, opPub := filepath.Join(custodyDir, "op.key"), filepath.Join(custodyDir, "op.pub")
	runLDR("root", "keygen", "--out", r1Key, "--pub", r1Pub)
	runLDR("root", "keygen", "--out", r2Key, "--pub", r2Pub)
	runLDR("root", "keygen", "--out", opKey, "--pub", opPub)

	descPath := filepath.Join(custodyDir, "line.desc.cbor")
	runLDR("root", "descriptor",
		"--line-id", "auto",
		"--root1", r1Pub, "--root2", r2Pub,
		"--url", "https://"+outerLn.Addr().String()+"/v1/tunnel",
		"--session-binding", ldrcrypto.SessionBindingWSTLS13Exporter,
		"--inner-server-name", "origin.internal",
		"--tls-policy", ldrcrypto.TLSPolicyPinSPKISHA256,
		"--tls-pin", hex.EncodeToString(innerPin[:]),
		"--outer-tls-policy", ldrcrypto.TLSPolicyPinSPKISHA256,
		"--outer-tls-pin", hex.EncodeToString(outerPin[:]),
		"--signer", r1Key,
		"--out", descPath,
	)
	descRaw, err := os.ReadFile(descPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Provision(descRaw); err != nil {
		t.Fatal(err)
	}

	adminDir := path("admin")
	runLDR("root", "init-line", "--dir", adminDir, "--descriptor", descPath, "--root-key", r1Key)
	runLDR("root", "authorize-operator", "--dir", adminDir, "--root-key", r2Key, "--operator-pub", opPub)
	admReq := filepath.Join(custodyDir, "admin.req")
	admCh := filepath.Join(custodyDir, "admin.ch")
	admSec := filepath.Join(custodyDir, "admin.sec")
	admPr := filepath.Join(custodyDir, "admin.pr")
	runLDR("root", "reader-request", "--dir", adminDir, "--namespace", "operator", "--out", admReq)
	runLDR("join", "challenge", "--operator-key", opKey, "--request", admReq, "--out-challenge", admCh, "--out-secret", admSec)
	runLDR("join", "prove", "--dir", adminDir, "--operator-pub", opPub, "--request", admReq, "--challenge", admCh, "--out", admPr)
	runLDR("join", "enroll", "--dir", adminDir, "--operator-key", opKey, "--request", admReq, "--challenge", admCh, "--secret", admSec, "--proof", admPr)
	runLDR("epoch", "activate", "--dir", adminDir, "--operator-key", opKey)

	// Pair a workstation end-to-end through the WebSocket tunnel!
	var invOut bytes.Buffer
	if err := wizardCLIWithIO(context.Background(), []string{"pair-invite", "--workspace", path("ws-invite"), "--admin-dir", adminDir, "--operator-key", opKey, "--namespace", "tunneled"}, nil, &invOut, nil); err != nil {
		t.Fatal(err)
	}
	wsTicket := extractTicketLine(t, invOut.String())

	var joinOut bytes.Buffer
	if err := wizardCLIWithIO(context.Background(), []string{"pair-join", "--workspace", path("tunneled"), "--ticket-stdin"}, strings.NewReader(wsTicket), &joinOut, nil); err != nil {
		t.Fatalf("ws tunnel pair-join step 1: %v", err)
	}
	var revOut bytes.Buffer
	if err := wizardCLIWithIO(context.Background(), []string{"pair-invite", "--workspace", path("ws-invite")}, nil, &revOut, nil); err != nil {
		t.Fatal(err)
	}
	_, reqDig, err := ldrclient.LoadJoinRequest(path("ws-invite", "reviewed.cbor"))
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	var finalJoinErr error
	var finalJoinOut bytes.Buffer
	wg.Add(1)
	go func() {
		defer wg.Done()
		finalJoinErr = wizardCLIWithIO(context.Background(), []string{"pair-join", "--workspace", path("tunneled"), "--wait"}, strings.NewReader(""), &finalJoinOut, nil)
	}()
	if err := wizardCLIWithIO(context.Background(), []string{"pair-invite", "--workspace", path("ws-invite"), "--code", wizardCode(reqDig), "--wait"}, nil, &revOut, nil); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if finalJoinErr != nil || !strings.Contains(finalJoinOut.String(), "verified checkpoint") {
		t.Fatalf("ws tunnel activation failed: %v (%s)", finalJoinErr, finalJoinOut.String())
	}
	t.Run("AuthenticatedWait", func(t *testing.T) {
		// Two independently authenticated inner connections on the paired workstation:
		// a wait observes a declaration even when the commit wins the subscription race.
		workstation, err := ldrclient.OpenClient(path("tunneled", "client"))
		if err != nil {
			t.Fatal(err)
		}
		defer workstation.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		waiter, err := workstation.Dial(ctx, ldrcrypto.PrincipalCredential)
		if err != nil {
			t.Fatal(err)
		}
		defer waiter.Close()
		sender, err := workstation.Dial(ctx, ldrcrypto.PrincipalCredential)
		if err != nil {
			t.Fatal(err)
		}
		defer sender.Close()
		seq := workstation.Status().CheckpointSeq
		cursor, err := waiter.WaitLine(ctx, seq, ldrrelay.RegisterCursor{}, 0)
		if err != nil || cursor.Status != "resnapshot" {
			t.Fatalf("initial WS wait: %+v %v", cursor, err)
		}
		result := make(chan error, 1)
		go func() {
			h, err := waiter.WaitLine(ctx, seq, cursor.Registers, ldrrelay.MaxLineWait)
			if err == nil && (h.Status != "changed" || h.Seq <= seq) {
				err = fmt.Errorf("unexpected hint %+v", h)
			}
			result <- err
		}()
		if _, err := workstation.SubmitActorDeclare(ctx, sender, "ws-peer", ""); err != nil {
			t.Fatal(err)
		}
		if err := <-result; err != nil {
			t.Fatal(err)
		}

	})
	t.Run("PairedPBXTrunk", func(t *testing.T) { checkPairedPBXTrunk(t, path("tunneled", "client")) })
}

type swallowResponseWriter struct {
	hdr http.Header
}

func (s *swallowResponseWriter) Header() http.Header {
	if s.hdr == nil {
		s.hdr = make(http.Header)
	}
	return s.hdr
}
func (s *swallowResponseWriter) WriteHeader(int)             {}
func (s *swallowResponseWriter) Write(b []byte) (int, error) { return len(b), nil }

func TestWizardPairRecoveryRegressions(t *testing.T) {
	// Preparing proofs and syncing both stores can take several seconds under
	// the race detector. Give the ceremony time to reach the chosen boundary,
	// then wait for that ticket's actual expiration before exercising recovery.
	const expirySetupWindow = 15 * time.Second
	waitForExpiry := func(ticket ldrclient.PairTicket) {
		time.Sleep(time.Until(time.UnixMilli(int64(ticket.ExpiresMS))))
	}
	base := t.TempDir()
	path := func(parts ...string) string { return filepath.Join(append([]string{base}, parts...)...) }

	wizard := func(ok bool, role, step, stdin string, args ...string) (string, error) {
		t.Helper()
		var out, prog bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		err := wizardCLIWithIO(ctx, append([]string{step, "--workspace", path(role)}, args...), strings.NewReader(stdin), &out, &prog)
		if (err == nil) != ok {
			t.Fatalf("%s/%s (want ok=%v): err=%v\nout=%s\nprog=%s", role, step, ok, err, out.String(), prog.String())
		}
		return out.String(), err
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relayAddr := rawLn.Addr().String()
	wizard(true, "host", "host", "", "--url", "https://"+relayAddr)
	wizard(true, "operator", "prepare", "", "--in", path("host", "share", "host.yip"))
	wizard(true, "host", "provision", "", "--in", path("operator", "share", "line.desc.cbor"))

	relayDir := path("host", "relay")
	tlsCfg, err := ldrrelay.ServerTLSConfig(filepath.Join(relayDir, "tls", "server.crt"), filepath.Join(relayDir, "tls", "server.key"))
	if err != nil {
		t.Fatal(err)
	}

	// Fault injection on /pair/complete:
	// mode 1: fail BEFORE relay processes request (network drop post-enroll, pre-complete).
	// mode 2: let relay commit PairStateCompleted, then abort HTTP stream BEFORE client receives ack!
	var completeFaultMode atomic.Int32
	var dropOpenReply atomic.Bool
	var deadlineRequests atomic.Int32
	// Fault injection between credential_enroll (/submit #1) and key_epoch_activate:
	// state 1 -> armed: wait for next /submit to complete, then transition to state 2;
	// state 2 -> fail the very next /session/challenge with 503 so key_epoch_activate fails before outbox prepare!
	var epochDialFault atomic.Int32
	// Fault injection for first-admission decision boundaries:
	// admitFaultOnce: fail /pair/admit BEFORE relay processes it (leaves approved.json + proof.cbor with enrolledOnLine == false).
	// preSubmitFaultOnce: fail /submit BEFORE relay processes credential_enroll (after /pair/admit committed PairStateAdmitting!).
	var admitFaultOnce atomic.Bool
	var preSubmitFaultOnce atomic.Bool
	var submitCount atomic.Int64

	operatorPoll, joinerPoll := make(chan struct{}), make(chan struct{})
	sawOperatorPoll := sync.OnceFunc(func() { close(operatorPoll) })
	sawJoinerPoll := sync.OnceFunc(func() { close(joinerPoll) })

	startServer := func(ln net.Listener) (*ldrrelay.RelayEngine, *http.Server) {
		st, err := ldrstore.OpenFileStore(relayDir)
		if err != nil {
			t.Fatal(err)
		}
		eng, err := ldrrelay.NewRelayEngine(st, ldrrelay.DefaultClockConfig(), nil)
		if err != nil {
			st.Close()
			t.Fatal(err)
		}
		rs := ldrrelay.NewRelayServer(eng)
		hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/pair/deadline") {
				deadlineRequests.Add(1)
			}
			if strings.HasSuffix(r.URL.Path, "/pair/open") && dropOpenReply.CompareAndSwap(true, false) {
				rs.ServeHTTP(&swallowResponseWriter{}, r)
				panic(http.ErrAbortHandler)
			}
			if strings.HasSuffix(r.URL.Path, "/pair/operator-poll") {
				sawOperatorPoll()
			}
			if strings.HasSuffix(r.URL.Path, "/pair/joiner-poll") {
				sawJoinerPoll()
			}
			if strings.HasSuffix(r.URL.Path, "/submit") {
				submitCount.Add(1)
			}
			if strings.HasSuffix(r.URL.Path, "/session/challenge") && epochDialFault.CompareAndSwap(2, 0) {
				http.Error(w, "simulated dial failure before key_epoch_activate", http.StatusServiceUnavailable)
				return
			}
			if strings.HasSuffix(r.URL.Path, "/pair/admit") && admitFaultOnce.CompareAndSwap(true, false) {
				http.Error(w, "simulated network failure before pair/admit", http.StatusServiceUnavailable)
				return
			}
			if strings.HasSuffix(r.URL.Path, "/submit") && preSubmitFaultOnce.CompareAndSwap(true, false) {
				http.Error(w, "simulated network failure before credential_enroll submit", http.StatusServiceUnavailable)
				return
			}
			if strings.HasSuffix(r.URL.Path, "/pair/complete") {
				switch completeFaultMode.Load() {
				case 1:
					completeFaultMode.Store(0)
					http.Error(w, "simulated network failure before complete", http.StatusServiceUnavailable)
					return
				case 2:
					completeFaultMode.Store(0)
					rs.ServeHTTP(&swallowResponseWriter{}, r)
					panic(http.ErrAbortHandler)
				}
			}
			rs.ServeHTTP(w, r)
			if strings.HasSuffix(r.URL.Path, "/submit") {
				epochDialFault.CompareAndSwap(1, 2)
			}
		})}
		rs.TrackConnections(hs)
		go func() { _ = hs.Serve(tls.NewListener(ln, tlsCfg)) }()
		return eng, hs
	}

	eng, hs := startServer(rawLn)
	stopServer := func() {
		if eng == nil {
			return
		}
		// Cut active polls as well as the listener, so both clients observe
		// the outage before the replacement server can accept a connection.
		if err := hs.Close(); err != nil {
			t.Fatal(err)
		}
		if err := eng.Shutdown(); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		eng, hs = nil, nil
	}
	defer stopServer()

	wizard(true, "operator", "initialize", "")

	// Regression 1: Sustained relay outage (>3x pairRetryBackoff) while BOTH pollOperator
	// and pollJoiner are disconnected (sc == nil, pc == nil) must retry cleanly without panicking!
	dropOpenReply.Store(true)
	lostOutput, _ := wizard(false, "inv-outage", "pair-invite", "", "--setup", path("operator"), "--namespace", "outage-ws", "--ttl", "48h")
	if strings.Contains(lostOutput, ldrclient.PairTicketScheme) {
		t.Fatal("displayed the ticket before receiving the relay's open confirmation")
	}
	savedTicket, err := os.ReadFile(path("inv-outage", "ticket.yip"))
	if err != nil {
		t.Fatal(err)
	}
	inv1Out, _ := wizard(true, "inv-outage", "pair-invite", "", "--ttl", "1m")
	tk1 := extractTicketLine(t, inv1Out)
	if tk1 != strings.TrimSpace(string(savedTicket)) || deadlineRequests.Load() != 1 {
		t.Fatal("retry after a lost open reply must reuse the exact ticket and its original relay deadline")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	waitPoll := func(seen <-chan struct{}, role string) {
		t.Helper()
		select {
		case <-seen:
		case <-ctx.Done():
			t.Fatalf("%s never reached its poll: %v", role, ctx.Err())
		}
	}
	opDone := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		var out bytes.Buffer
		opDone <- wizardCLIWithIO(ctx, []string{"pair-invite", "--workspace", path("inv-outage"), "--wait"}, nil, &out, nil)
	}()
	waitPoll(operatorPoll, "operator")
	stopServer()
	time.Sleep(4 * pairRetryBackoff)

	lnAfterOutage, err := net.Listen("tcp", relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	eng, hs = startServer(lnAfterOutage)

	var joinWaitOut bytes.Buffer
	var joinWaitErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		joinWaitErr = wizardCLIWithIO(ctx, []string{"pair-join", "--workspace", path("outage-ws"), "--ticket-stdin", "--wait"}, strings.NewReader(tk1), &joinWaitOut, nil)
	}()
	waitPoll(joinerPoll, "joiner")
	select {
	case err := <-opDone:
		if err != nil {
			t.Fatalf("operator review after reconnect: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("operator did not finish review after reconnect")
	}
	stopServer()
	time.Sleep(4 * pairRetryBackoff)

	lnAfterOutage2, err := net.Listen("tcp", relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	eng, hs = startServer(lnAfterOutage2)

	_, outageDig, err := ldrclient.LoadJoinRequest(path("inv-outage", "reviewed.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	wizard(true, "inv-outage", "pair-invite", "", "--code", wizardCode(outageDig), "--wait")
	wg.Wait()
	if joinWaitErr != nil || !strings.Contains(joinWaitOut.String(), "verified checkpoint") {
		t.Fatalf("pollJoiner failed across outage: %v (%s)", joinWaitErr, joinWaitOut.String())
	}

	// Regression 2 & 3:
	// - Torn review state (reviewed.cbor present while reviewed.reqsha AND reviewed.seal removed) recovers binding from relay envelope!
	// - Fault 1 on /pair/complete leaves enrolled.txt without completed.txt; pair-cancel accurately reports committed membership!
	// - Fault 2 on /pair/complete commits PairStateCompleted on relay and drops HTTP ack; retry resends exact complete.seal and succeeds!
	inv2Out, _ := wizard(true, "inv-faults", "pair-invite", "", "--setup", path("operator"), "--namespace", "fault-ws")
	tk2 := extractTicketLine(t, inv2Out)

	wizard(true, "fault-ws", "pair-join", tk2, "--ticket-stdin")
	wizard(true, "inv-faults", "pair-invite", "")
	_, faultDig, err := ldrclient.LoadJoinRequest(path("inv-faults", "reviewed.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	faultCode := wizardCode(faultDig)

	// Simulate an interrupted write that left reviewed.cbor without reviewed.reqsha (and even without reviewed.seal).
	_ = os.Remove(path("inv-faults", "reviewed.reqsha"))
	_ = os.Remove(path("inv-faults", "reviewed.seal"))

	// Operator approval recovers reviewed.reqsha from the authenticated relay request envelope and issues challenge!
	wizard(true, "inv-faults", "pair-invite", "", "--code", faultCode)
	if exists, _ := wizardExists(path("inv-faults", "reviewed.reqsha")); !exists {
		t.Fatal("expected reviewed.reqsha to be recovered before approval")
	}

	// Workstation answers challenge and submits proof (without waiting yet).
	wizard(true, "fault-ws", "pair-join", "")

	// Fault 1: fail /pair/complete BEFORE relay receives it (right after enrollment commits on line!).
	completeFaultMode.Store(1)
	if _, err := wizard(false, "inv-faults", "pair-invite", ""); err == nil || !strings.Contains(err.Error(), "enrolled on the line") {
		t.Fatalf("expected wakeup delivery error after enrollment commit, got %v", err)
	}
	if exists, _ := wizardExists(path("inv-faults", "enrolled.txt")); !exists {
		t.Fatal("enrolled.txt must be persisted when enrollment commits")
	}
	if exists, _ := wizardExists(path("inv-faults", "completed.txt")); exists {
		t.Fatal("completed.txt must not be written before relay confirms PairComplete")
	}
	savedCompSeal1, err := os.ReadFile(path("inv-faults", "complete.seal"))
	if err != nil {
		t.Fatal(err)
	}

	// Cancellation after membership is committed (even if enrolled.txt were missing!) must refuse and report committed membership!
	_ = os.Remove(path("inv-faults", "enrolled.txt"))
	if _, cancelErr := wizard(false, "inv-faults", "pair-cancel", ""); cancelErr == nil || !strings.Contains(cancelErr.Error(), "already committed") {
		t.Fatalf("pair-cancel after committed enrollment should report committed membership, got %v", cancelErr)
	}
	// Restore/verify enrolled.txt was re-recorded by pair-cancel's live membership check!
	if exists, _ := wizardExists(path("inv-faults", "enrolled.txt")); !exists {
		t.Fatal("pair-cancel should record enrolled.txt upon observing committed membership")
	}

	// Fault 2: relay commits PairStateCompleted, then drops the HTTP acknowledgment!
	completeFaultMode.Store(2)
	wizard(false, "inv-faults", "pair-invite", "")
	if exists, _ := wizardExists(path("inv-faults", "completed.txt")); exists {
		t.Fatal("completed.txt must not be written when PairComplete acknowledgment is lost")
	}

	// Final retry: resends exact saved complete.seal, receives idempotent confirmation from PairStateCompleted slot, and writes completed.txt!
	wizard(true, "inv-faults", "pair-invite", "")
	savedCompSeal2, err := os.ReadFile(path("inv-faults", "complete.seal"))
	if err != nil || !bytes.Equal(savedCompSeal1, savedCompSeal2) {
		t.Fatal("complete.seal was not reused identically across retries")
	}
	if exists, _ := wizardExists(path("inv-faults", "completed.txt")); !exists {
		t.Fatal("completed.txt missing after confirmed PairComplete retry")
	}

	// Joiner now receives the confirmed wakeup receipt and completes O25 activation!
	finOut, _ := wizard(true, "fault-ws", "pair-join", "", "--wait")
	if !strings.Contains(finOut, "verified checkpoint") {
		t.Fatalf("fault-ws did not finish activation:\n%s", finOut)
	}

	runLDR := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := LDRCLI(args, &out); err != nil {
			t.Fatalf("ldr %v: %v (%s)", args, err, out.String())
		}
		return out.String()
	}

	// Regression 4 (Turn 6): Mid-enroll boundary where credential_enroll commits
	// on the relay while key_epoch_activate has NOT committed yet (enrolled && !ready).
	// - pair-cancel must refuse ("already committed") WITHOUT writing enrolled.txt;
	// - even if a stale enrolled.txt is present, pair-invite must verify readyOnLine,
	//   finish key_epoch_activate via w.enroll, deliver complete.seal, and allow the
	//   workstation to decrypt an encrypted call!
	invEpochOut, _ := wizard(true, "inv-epoch", "pair-invite", "", "--setup", path("operator"), "--namespace", "epoch-ws")
	tkEpoch := extractTicketLine(t, invEpochOut)
	wizard(true, "epoch-ws", "pair-join", tkEpoch, "--ticket-stdin", "--actor", "epoch-actor")
	wizard(true, "inv-epoch", "pair-invite", "")
	_, epochDig, err := ldrclient.LoadJoinRequest(path("inv-epoch", "reviewed.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	wizard(true, "inv-epoch", "pair-invite", "", "--code", wizardCode(epochDig))
	wizard(true, "epoch-ws", "pair-join", "")

	// Arm fault so credential_enroll commits on /submit, then key_epoch_activate fails on Dial!
	epochDialFault.Store(1)
	wizard(false, "inv-epoch", "pair-invite", "")
	epochDialFault.Store(0)

	if exists, _ := wizardExists(path("inv-epoch", "enrolled.txt")); exists {
		t.Fatal("enrolled.txt must not be written before key_epoch_activate commits")
	}
	if _, cancelErr := wizard(false, "inv-epoch", "pair-cancel", ""); cancelErr == nil || !strings.Contains(cancelErr.Error(), "already committed") {
		t.Fatalf("pair-cancel after credential_enroll should report committed membership, got %v", cancelErr)
	}
	if exists, _ := wizardExists(path("inv-epoch", "enrolled.txt")); exists {
		t.Fatal("pair-cancel must NOT write enrolled.txt while reader epoch activation is still incomplete")
	}

	// Even if a stale enrolled.txt were present, pair-invite must check readyOnLine and finish key_epoch_activate!
	if err := wizardSave(path("inv-epoch", "enrolled.txt"), []byte(hex.EncodeToString(epochDig[:])+"\n")); err != nil {
		t.Fatal(err)
	}
	wizard(true, "inv-epoch", "pair-invite", "")
	epochJoinOut, _ := wizard(true, "epoch-ws", "pair-join", "", "--wait")
	if !strings.Contains(epochJoinOut, `with actor "epoch-actor"`) {
		t.Fatalf("epoch-ws did not activate with actor epoch-actor:\n%s", epochJoinOut)
	}

	// Declare an actor on fault-ws and verify epoch-ws decrypts a call opened in the newly activated epoch!
	runLDR("actor", "declare", "--dir", path("fault-ws", "client"), "--actor", "fault-actor")
	runLDR("call", "open", "--dir", path("fault-ws", "client"), "--from", "fault-actor", "--to", "epoch-actor", "--call", "epoch-check", "--subject", "Epoch readiness", "--body", "Reader epoch key verified!")
	runLDR("sync", "--dir", path("epoch-ws", "client"), "--project", "--scan")
	if transcript := runLDR("call", "read", "--dir", path("epoch-ws", "client"), "--actor", "epoch-actor", "--call", "epoch-check"); !strings.Contains(transcript, "Reader epoch key verified!") {
		t.Fatalf("epoch-ws failed to decrypt call after resumed key_epoch_activate:\n%s", transcript)
	}

	// Regression 5 (Turn 6): When a pairing ticket expires after proof verification
	// (before PairComplete delivers wakeup), pair-invite still finishes w.enroll,
	// persists the manual Activate instruction in completed.txt, and preserves that
	// exact guidance on repeated pair-invite runs!
	wizard(true, "inv-exp", "invite", "", "--setup", path("operator"), "--namespace", "exp-ws")
	var expInv wizardInvitation
	if err := wizardLoad(path("inv-exp", "invitation.yip"), &expInv); err != nil {
		t.Fatal(err)
	}
	expDesc, _, err := expInv.validate()
	if err != nil {
		t.Fatal(err)
	}
	shortTicket, err := ldrclient.NewPairTicket(expDesc, uint64(time.Now().Add(expirySetupWindow).UnixMilli()))
	if err != nil {
		t.Fatal(err)
	}
	shortEncoded, err := shortTicket.EncodeTicket()
	if err != nil {
		t.Fatal(err)
	}
	if err := wizardSave(path("inv-exp", "ticket.yip"), []byte(shortEncoded+"\n")); err != nil {
		t.Fatal(err)
	}
	wizard(true, "inv-exp", "pair-invite", "")
	wizard(true, "exp-ws", "pair-join", shortEncoded, "--ticket-stdin")
	wizard(true, "inv-exp", "pair-invite", "")
	_, expDig, err := ldrclient.LoadJoinRequest(path("inv-exp", "reviewed.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	wizard(true, "inv-exp", "pair-invite", "", "--code", wizardCode(expDig))
	wizard(true, "exp-ws", "pair-join", "")

	// Fetch proof.cbor onto disk, failing right after credential_enroll, then let the ticket expire!
	epochDialFault.Store(1)
	wizard(false, "inv-exp", "pair-invite", "")
	epochDialFault.Store(0)
	waitForExpiry(shortTicket)

	// Ticket is now expired: pair-invite still finishes key_epoch_activate and returns manual Activate guidance!
	expMsg1, _ := wizard(true, "inv-exp", "pair-invite", "")
	if !strings.Contains(expMsg1, "Activate workstation") {
		t.Fatalf("expected manual Activate workstation guidance on expired ticket, got:\n%s", expMsg1)
	}
	expMsg2, _ := wizard(true, "inv-exp", "pair-invite", "")
	if expMsg2 != expMsg1 {
		t.Fatalf("repeated pair-invite lost manual Activate workstation guidance:\ngot:  %s\nwant: %s", expMsg2, expMsg1)
	}
	actOut, _ := wizard(true, "exp-ws", "activate", "")
	if !strings.Contains(actOut, "verified checkpoint") {
		t.Fatalf("manual Activate workstation failed after expired wakeup:\n%s", actOut)
	}

	// Regression 6 (Turn 6): Co-operator / rotated operator can cancel a pending
	// invitation slot via pair-cancel --admin-dir ... --operator-key ...!
	coopOut, _ := wizard(true, "inv-coop", "pair-invite", "", "--setup", path("operator"), "--namespace", "coop-ws")
	coopTicket := extractTicketLine(t, coopOut)
	op2Key := path("op2.key")
	op2Pub := path("op2.pub")
	runLDR("root", "keygen", "--out", op2Key, "--pub", op2Pub)
	var custody wizardCustody
	if err := wizardLoad(path("operator", "custody.json"), &custody); err != nil {
		t.Fatal(err)
	}
	runLDR("root", "authorize-operator", "--dir", path("operator", "admin"), "--root-key", custody.RootA, "--operator-pub", op2Pub)
	cancelCoopOut, _ := wizard(true, "inv-coop", "pair-cancel", "", "--admin-dir", path("operator", "admin"), "--operator-key", op2Key)
	if !strings.Contains(cancelCoopOut, "Cancelled") {
		t.Fatalf("unexpected co-operator cancel output: %s", cancelCoopOut)
	}
	if _, joinErr := wizard(false, "coop-ws", "pair-join", coopTicket, "--ticket-stdin"); joinErr == nil || !strings.Contains(joinErr.Error(), "cancelled") {
		t.Fatalf("expected cancelled error after co-operator pair-cancel, got: %v", joinErr)
	}

	// Regression 7 (Turn 8): First admission (!enrolledOnLine) with durable approved.json + proof.cbor
	// MUST be refused after ticket expiry OR co-operator withdrawal, while PairStateAdmitting
	// serializes against PairCancel once admission crosses the relay decision point!
	// 7a. First admission after ticket expiry -> refused, credential NEVER enrolled.
	wizard(true, "inv-first-exp", "invite", "", "--setup", path("operator"), "--namespace", "first-exp-ws")
	var feInv wizardInvitation
	if err := wizardLoad(path("inv-first-exp", "invitation.yip"), &feInv); err != nil {
		t.Fatal(err)
	}
	feDesc, _, err := feInv.validate()
	if err != nil {
		t.Fatal(err)
	}
	feTicket, err := ldrclient.NewPairTicket(feDesc, uint64(time.Now().Add(expirySetupWindow).UnixMilli()))
	if err != nil {
		t.Fatal(err)
	}
	feEncoded, err := feTicket.EncodeTicket()
	if err != nil {
		t.Fatal(err)
	}
	if err := wizardSave(path("inv-first-exp", "ticket.yip"), []byte(feEncoded+"\n")); err != nil {
		t.Fatal(err)
	}
	wizard(true, "inv-first-exp", "pair-invite", "")
	wizard(true, "first-exp-ws", "pair-join", feEncoded, "--ticket-stdin")
	wizard(true, "inv-first-exp", "pair-invite", "")
	_, feDig, err := ldrclient.LoadJoinRequest(path("inv-first-exp", "reviewed.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	wizard(true, "inv-first-exp", "pair-invite", "", "--code", wizardCode(feDig))
	wizard(true, "first-exp-ws", "pair-join", "")
	// Save proof.cbor locally, but fail BEFORE /pair/admit & credential_enroll!
	admitFaultOnce.Store(true)
	wizard(false, "inv-first-exp", "pair-invite", "")
	admitFaultOnce.Store(false)
	if exists, _ := wizardExists(path("inv-first-exp", "proof.cbor")); !exists {
		t.Fatal("expected proof.cbor to be saved on disk before expiry")
	}
	waitForExpiry(feTicket)
	if _, expAdmitErr := wizard(false, "inv-first-exp", "pair-invite", ""); expAdmitErr == nil || !strings.Contains(expAdmitErr.Error(), "expired") {
		t.Fatalf("first admission after ticket expiry must fail closed, got: %v", expAdmitErr)
	}
	if exists, _ := wizardExists(path("inv-first-exp", "enrolled.txt")); exists {
		t.Fatal("enrolled.txt must not be written when first admission is refused after expiry")
	}
	wizard(false, "first-exp-ws", "activate", "")

	// 7b. Co-operator pair-cancel BEFORE PairAdmit blocks first admission even with saved approved.json + proof.cbor!
	withdrawnOut, _ := wizard(true, "inv-withdrawn", "pair-invite", "", "--setup", path("operator"), "--namespace", "withdrawn-ws")
	withdrawnTicket := extractTicketLine(t, withdrawnOut)
	wizard(true, "withdrawn-ws", "pair-join", withdrawnTicket, "--ticket-stdin")
	wizard(true, "inv-withdrawn", "pair-invite", "")
	_, wdDig, err := ldrclient.LoadJoinRequest(path("inv-withdrawn", "reviewed.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	wizard(true, "inv-withdrawn", "pair-invite", "", "--code", wizardCode(wdDig))
	wizard(true, "withdrawn-ws", "pair-join", "")
	admitFaultOnce.Store(true)
	wizard(false, "inv-withdrawn", "pair-invite", "")
	admitFaultOnce.Store(false)
	wizard(true, "inv-withdrawn", "pair-cancel", "", "--admin-dir", path("operator", "admin"), "--operator-key", op2Key)
	// Remove local cancelled.txt to simulate co-operator cancelling from another workstation!
	_ = os.Remove(path("inv-withdrawn", "cancelled.txt"))
	if _, wdErr := wizard(false, "inv-withdrawn", "pair-invite", ""); wdErr == nil || !strings.Contains(wdErr.Error(), "closed") {
		t.Fatalf("first admission after co-operator withdrawal must fail closed, got: %v", wdErr)
	}
	wizard(false, "withdrawn-ws", "activate", "")

	// 7c. Once PairAdmit commits PairStateAdmitting on the relay (even if /submit fails before credential_enroll commits),
	// co-operator pair-cancel refuses with "already in progress or completed" and resuming pair-invite completes enrollment!
	admittingOut, _ := wizard(true, "inv-admitting", "pair-invite", "", "--setup", path("operator"), "--namespace", "admitting-ws")
	admittingTicket := extractTicketLine(t, admittingOut)
	wizard(true, "admitting-ws", "pair-join", admittingTicket, "--ticket-stdin")
	wizard(true, "inv-admitting", "pair-invite", "")
	_, admDig, err := ldrclient.LoadJoinRequest(path("inv-admitting", "reviewed.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	wizard(true, "inv-admitting", "pair-invite", "", "--code", wizardCode(admDig))
	wizard(true, "admitting-ws", "pair-join", "")
	preSubmitFaultOnce.Store(true)
	wizard(false, "inv-admitting", "pair-invite", "")
	preSubmitFaultOnce.Store(false)
	if _, cancelAdmErr := wizard(false, "inv-admitting", "pair-cancel", "", "--admin-dir", path("operator", "admin"), "--operator-key", op2Key); cancelAdmErr == nil || !strings.Contains(cancelAdmErr.Error(), "already in progress or completed") {
		t.Fatalf("pair-cancel after PairAdmit must refuse, got: %v", cancelAdmErr)
	}
	if exists, _ := wizardExists(path("inv-admitting", "cancelled.txt")); exists {
		t.Fatal("cancelled.txt must not be written when pair-cancel is refused")
	}
	wizard(true, "inv-admitting", "pair-invite", "")
	wizard(true, "admitting-ws", "activate", "")

	// Regression 8 (Turn 8): Wrong-line --admin-dir override and unknown-slot pair-cancel refusal!
	wizard(true, "operator-other", "prepare", "", "--in", path("host", "share", "host.yip"))
	otherDescRaw, err := os.ReadFile(path("operator-other", "share", "line.desc.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Provision(otherDescRaw); err != nil {
		t.Fatal(err)
	}
	wizard(true, "operator-other", "initialize", "")
	var otherCustody wizardCustody
	if err := wizardLoad(path("operator-other", "custody.json"), &otherCustody); err != nil {
		t.Fatal(err)
	}

	liveOut, _ := wizard(true, "inv-live", "pair-invite", "", "--setup", path("operator"), "--namespace", "live-ws")
	liveTicket := extractTicketLine(t, liveOut)
	if _, wrongLineErr := wizard(false, "inv-live", "pair-cancel", "", "--admin-dir", path("operator-other", "admin"), "--operator-key", otherCustody.Operator); wrongLineErr == nil || !strings.Contains(wrongLineErr.Error(), "different line or descriptor") {
		t.Fatalf("pair-cancel with another line's --admin-dir must fail closed, got: %v", wrongLineErr)
	}
	if exists, _ := wizardExists(path("inv-live", "cancelled.txt")); exists {
		t.Fatal("wrong-line pair-cancel must NOT write cancelled.txt")
	}
	// Verify inv-live remains genuinely live on line 1!
	wizard(true, "live-ws", "pair-join", liveTicket, "--ticket-stdin")

	// Unknown slot (never opened on relay) must NOT claim confirmed withdrawal or write cancelled.txt!
	wizard(true, "inv-unopened", "invite", "", "--setup", path("operator"), "--namespace", "unopened-ws")
	unopenedTicket, err := ldrclient.NewPairTicket(feDesc, uint64(time.Now().Add(10*time.Minute).UnixMilli()))
	if err != nil {
		t.Fatal(err)
	}
	unopenedEncoded, err := unopenedTicket.EncodeTicket()
	if err != nil {
		t.Fatal(err)
	}
	if err := wizardSave(path("inv-unopened", "ticket.yip"), []byte(unopenedEncoded+"\n")); err != nil {
		t.Fatal(err)
	}
	if _, unopenErr := wizard(false, "inv-unopened", "pair-cancel", ""); unopenErr == nil || !strings.Contains(unopenErr.Error(), "withdrawal could not be confirmed") {
		t.Fatalf("unknown-slot pair-cancel must fail unconfirmed, got: %v", unopenErr)
	}
	if exists, _ := wizardExists(path("inv-unopened", "cancelled.txt")); exists {
		t.Fatal("unknown-slot pair-cancel must NOT write cancelled.txt")
	}

	// Regression 9 (Turn 8): Legacy bare-hex completed.txt (from dd83215) formats readable guidance instead of printing raw hex!
	legacyHex := hex.EncodeToString(epochDig[:])
	if err := os.WriteFile(path("inv-epoch", "completed.txt"), []byte(legacyHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyRepeatOut, _ := wizard(true, "inv-epoch", "pair-invite", "")
	if strings.Contains(legacyRepeatOut, legacyHex) || !strings.Contains(legacyRepeatOut, "Activate workstation") {
		t.Fatalf("legacy bare-hex completed.txt printed raw hex or omitted readable guidance:\n%s", legacyRepeatOut)
	}

	// Regression 10 (Turn 10): Read-only committed-membership lookup in pairCancel and
	// the pairInvite resume precheck MUST NOT submit pending outbox enrollment/epoch ops!
	// 10a. Original operator calling pair-cancel with a pending wizard-enroll outbox entry sends ZERO /submit calls.
	pcOut, _ := wizard(true, "inv-pend-cancel", "pair-invite", "", "--setup", path("operator-other"), "--namespace", "pend-cancel-ws")
	pcTicket := extractTicketLine(t, pcOut)
	wizard(true, "pend-cancel-ws", "pair-join", pcTicket, "--ticket-stdin")
	wizard(true, "inv-pend-cancel", "pair-invite", "")
	_, pcDig, err := ldrclient.LoadJoinRequest(path("inv-pend-cancel", "reviewed.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	wizard(true, "inv-pend-cancel", "pair-invite", "", "--code", wizardCode(pcDig))
	wizard(true, "pend-cancel-ws", "pair-join", "")
	admitFaultOnce.Store(true)
	wizard(false, "inv-pend-cancel", "pair-invite", "")
	admitFaultOnce.Store(false)
	// Stage an OutPending wizard-enroll:<pcDig> entry in operator-other/admin under the ORIGINAL operator!
	preSubmitFaultOnce.Store(true)
	if stageErr := ldrJoinAction([]string{
		"enroll",
		"--dir", path("operator-other", "admin"),
		"--operator-key", otherCustody.Operator,
		"--request", path("inv-pend-cancel", "reviewed.cbor"),
		"--challenge", path("inv-pend-cancel", "challenge.cbor"),
		"--secret", path("inv-pend-cancel", "secret.cbor"),
		"--proof", path("inv-pend-cancel", "proof.cbor"),
	}, bytes.NewBuffer(nil), "wizard-enroll:"+hex.EncodeToString(pcDig[:])); stageErr == nil {
		t.Fatal("expected preSubmitFaultOnce to block credential_enroll send")
	}
	preSubmitFaultOnce.Store(false)

	submitsBeforeCancel := submitCount.Load()
	wizard(true, "inv-pend-cancel", "pair-cancel", "")
	if got := submitCount.Load(); got != submitsBeforeCancel {
		t.Fatalf("pair-cancel as original operator sent %d /submit request(s); want 0", got-submitsBeforeCancel)
	}
	wizard(false, "pend-cancel-ws", "activate", "")

	// 10b. pair-invite resume precheck with an OutPending wizard-enroll entry MUST NOT promote/submit
	// that pending enrollment before checking slot validity (refused after expiry with ZERO /submit calls).
	wizard(true, "inv-pend-exp", "invite", "", "--setup", path("operator-other"), "--namespace", "pend-exp-ws")
	var peInv wizardInvitation
	if err := wizardLoad(path("inv-pend-exp", "invitation.yip"), &peInv); err != nil {
		t.Fatal(err)
	}
	peDesc, _, err := peInv.validate()
	if err != nil {
		t.Fatal(err)
	}
	peTicket, err := ldrclient.NewPairTicket(peDesc, uint64(time.Now().Add(expirySetupWindow).UnixMilli()))
	if err != nil {
		t.Fatal(err)
	}
	peEncoded, err := peTicket.EncodeTicket()
	if err != nil {
		t.Fatal(err)
	}
	if err := wizardSave(path("inv-pend-exp", "ticket.yip"), []byte(peEncoded+"\n")); err != nil {
		t.Fatal(err)
	}
	wizard(true, "inv-pend-exp", "pair-invite", "")
	wizard(true, "pend-exp-ws", "pair-join", peEncoded, "--ticket-stdin")
	wizard(true, "inv-pend-exp", "pair-invite", "")
	_, peDig, err := ldrclient.LoadJoinRequest(path("inv-pend-exp", "reviewed.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	wizard(true, "inv-pend-exp", "pair-invite", "", "--code", wizardCode(peDig))
	wizard(true, "pend-exp-ws", "pair-join", "")
	admitFaultOnce.Store(true)
	wizard(false, "inv-pend-exp", "pair-invite", "")
	admitFaultOnce.Store(false)
	preSubmitFaultOnce.Store(true)
	if stageErr := ldrJoinAction([]string{
		"enroll",
		"--dir", path("operator-other", "admin"),
		"--operator-key", otherCustody.Operator,
		"--request", path("inv-pend-exp", "reviewed.cbor"),
		"--challenge", path("inv-pend-exp", "challenge.cbor"),
		"--secret", path("inv-pend-exp", "secret.cbor"),
		"--proof", path("inv-pend-exp", "proof.cbor"),
	}, bytes.NewBuffer(nil), "wizard-enroll:"+hex.EncodeToString(peDig[:])); stageErr == nil {
		t.Fatal("expected preSubmitFaultOnce to block credential_enroll send")
	}
	preSubmitFaultOnce.Store(false)

	waitForExpiry(peTicket)
	submitsBeforeResume := submitCount.Load()
	if _, peErr := wizard(false, "inv-pend-exp", "pair-invite", ""); peErr == nil || !strings.Contains(peErr.Error(), "expired") {
		t.Fatalf("expected expired error on resume with pending outbox enroll, got: %v", peErr)
	}
	if got := submitCount.Load(); got != submitsBeforeResume {
		t.Fatalf("resume precheck promoted/sent %d /submit request(s); want 0", got-submitsBeforeResume)
	}
	wizard(false, "pend-exp-ws", "activate", "")

	// Regression 11 (Turn 10): Invalid JoinProof is rejected BEFORE PairAdmit (both live and on resume),
	// leaving the relay slot cancellable and the credential absent!
	bpOut, _ := wizard(true, "inv-badproof", "pair-invite", "", "--setup", path("operator"), "--namespace", "badproof-ws")
	bpTicketRaw := extractTicketLine(t, bpOut)
	bpTicket, err := ldrclient.ParsePairTicket(bpTicketRaw)
	if err != nil {
		t.Fatal(err)
	}
	bpMat, err := bpTicket.DeriveMaterial()
	if err != nil {
		t.Fatal(err)
	}
	wizard(true, "badproof-ws", "pair-join", bpTicketRaw, "--ticket-stdin")
	wizard(true, "inv-badproof", "pair-invite", "")
	bpReq, bpDig, err := ldrclient.LoadJoinRequest(path("inv-badproof", "reviewed.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	wizard(true, "inv-badproof", "pair-invite", "", "--code", wizardCode(bpDig))
	bpCh, err := ldrclient.LoadJoinChallenge(path("inv-badproof", "challenge.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	// Craft a well-formed JoinProof with a bad signature so LoadJoinProof succeeds while VerifyJoinProof fails!
	_ = bpReq
	forgedProof := ldrcrypto.JoinProof{
		ChallengeID:   bytes.Clone(bpCh.ChallengeID),
		RequestDigest: bpCh.RequestDigest,
		SecretCommit:  [32]byte{0x42},
		Sig:           make([]byte, 64),
	}
	forgedProofPath := path("forged-proof.cbor")
	if err := ldrclient.SaveJoinProof(forgedProofPath, forgedProof); err != nil {
		t.Fatal(err)
	}
	forgedRaw, err := os.ReadFile(forgedProofPath)
	if err != nil {
		t.Fatal(err)
	}
	forgedSeal, err := bpMat.Seal(ldrclient.PairStepProof, forgedRaw)
	if err != nil {
		t.Fatal(err)
	}
	bpReqSeal, err := os.ReadFile(path("badproof-ws", "request.seal"))
	if err != nil {
		t.Fatal(err)
	}
	var bpReqSHA [32]byte
	if savedSHA, err := loadSavedReqSHA(path("inv-badproof", "reviewed.reqsha")); err != nil || savedSHA == nil {
		t.Fatalf("load reviewed.reqsha: %v", err)
	} else {
		bpReqSHA = *savedSHA
	}
	_ = bpReqSeal
	pcBad, err := ldrrelay.DialPairClient(context.Background(), bpTicket.Origin, bpTicket.LineID, bpMat.SlotID, bpMat.Signer)
	if err != nil {
		t.Fatal(err)
	}
	if st, _, err := pcBad.SubmitProof(context.Background(), bpReqSHA, forgedSeal); err != nil || st != http.StatusOK {
		pcBad.Close()
		t.Fatalf("SubmitProof(forged): st=%d err=%v", st, err)
	}
	pcBad.Close()

	// Live receive rejects invalid proof BEFORE saving proof.cbor or calling PairAdmit!
	if _, bpErr := wizard(false, "inv-badproof", "pair-invite", ""); bpErr == nil || !strings.Contains(bpErr.Error(), "verify workstation proof") {
		t.Fatalf("expected verify workstation proof error on live invalid proof, got: %v", bpErr)
	}
	if exists, _ := wizardExists(path("inv-badproof", "proof.cbor")); exists {
		t.Fatal("invalid proof must not be saved to proof.cbor")
	}

	// Resume path ALSO rejects a corrupt/forged proof.cbor on disk BEFORE calling PairAdmit!
	if err := ldrclient.SaveJoinProof(path("inv-badproof", "proof.cbor"), forgedProof); err != nil {
		t.Fatal(err)
	}
	if _, bpResErr := wizard(false, "inv-badproof", "pair-invite", ""); bpResErr == nil || !strings.Contains(bpResErr.Error(), "verify workstation proof") {
		t.Fatalf("expected verify workstation proof error on resumed invalid proof, got: %v", bpResErr)
	}

	// Slot was NEVER moved to PairStateAdmitting, so pair-cancel succeeds cleanly and credential is absent!
	wizard(true, "inv-badproof", "pair-cancel", "")
	wizard(false, "badproof-ws", "activate", "")
}
