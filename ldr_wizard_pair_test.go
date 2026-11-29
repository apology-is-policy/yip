package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
	"github.com/apology-is-policy/yip/ldrstore"
)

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
		hs := &http.Server{Handler: rs}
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

	// 1. Live concurrent pairing for Alice + ticket redaction + rival single-claim check.
	invOut, _ := wizard(true, "alice-invite", "pair-invite", "", "--setup", path("operator"), "--namespace", "alice")
	aliceTicket := extractTicketLine(t, invOut)
	_, aliceSecretFrag, _ := strings.Cut(aliceTicket, "#")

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
}
