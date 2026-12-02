package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
	"github.com/apology-is-policy/yip/ldrstore"
	"github.com/apology-is-policy/yip/ldrvault"
)

// The operations of the agent, one by one: what each does, in which stage, and
// what it leaves in the folder. The hand-over to a real relay is in
// relay_agent_handover_test.go.

// rawConn is a connection made with the board's vault key, for requests the
// board's own code never sends.
func (r *riaRunning) rawConn(b *riaBoard) *tls.Conn {
	r.t.Helper()
	cert, err := b.hc.TLSCertificate()
	if err != nil {
		r.t.Fatal(err)
	}
	_, fp, _ := strings.Cut(r.line, "#")
	pin, _ := hex.DecodeString(fp)
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", r.addr, riaClientTLS(cert, [sha256.Size]byte(pin)))
	if err != nil {
		r.t.Fatalf("a connection with the owner's key: %v", err)
	}
	r.t.Cleanup(func() { _ = c.Close() })
	return c
}

// riaReadAnswer reads one HTTP answer and returns its status and the agent's
// error code, if it carries one.
func riaReadAnswer(c net.Conn, method string, wait time.Duration) (status int, code string, err error) {
	_ = c.SetReadDeadline(time.Now().Add(wait))
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var e riaErrorBody
	_ = json.Unmarshal(raw, &e)
	return resp.StatusCode, e.Code, nil
}

// riaClosedWithin requires that the other end closes c within d, and returns
// how long it took.
func riaClosedWithin(t *testing.T, what string, c net.Conn, d time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	_ = c.SetReadDeadline(start.Add(d))
	_, err := io.Copy(io.Discard, c)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("%s: still open after %s", what, d)
	}
	return time.Since(start)
}

// riaNames lists a folder, sorted.
func riaNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if e.Name() != ".tmp" {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

func riaExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// riaHookProvision puts hook in front of the store's provisioning: an error
// from it is the line failing to install. Call it before starting an agent.
func riaHookProvision(t *testing.T, hook func(lineID string) error) {
	t.Helper()
	orig := riaProvision
	riaProvision = func(eng *ldrrelay.RelayEngine, raw []byte) (ldrstore.ProvisionedLine, error) {
		d, _, _, _, err := ldrcrypto.VerifyCreationDescriptor(raw)
		if err != nil {
			return ldrstore.ProvisionedLine{}, err
		}
		if err := hook(hex.EncodeToString(d.LineID)); err != nil {
			return ldrstore.ProvisionedLine{}, err
		}
		return orig(eng, raw)
	}
	t.Cleanup(func() { riaProvision = orig })
}

// riaAgentWithIdentity starts an agent and has it make a relay identity at the
// agent's own address, so that the relay takes over the same port.
func riaAgentWithIdentity(t *testing.T, ws string, b *riaBoard, change func(*riaOpts)) (*riaRunning, *riaConn, wizardHost) {
	t.Helper()
	r := startRIA(t, ws, b.owner, change)
	c := r.dial(b)
	host, err := c.Identity(context.Background(), "https://"+r.addr, false)
	if err != nil {
		t.Fatalf("Identity: %v", err)
	}
	return r, c, host
}

func riaMustState(t *testing.T, c *riaConn) riaState {
	t.Helper()
	st, err := c.State(context.Background())
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	return st
}

func riaSameLines(got []riaLine, want ...riaLine) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// Every path and method outside the five operations is refused, changes
// nothing, and does not end the agent.
func TestRIAHasNoOperationOutsideItsList(t *testing.T) {
	ws := riaShortDir(t)
	b := newRIABoard(t)
	r := startRIA(t, ws, b.owner, nil)
	c := r.dial(b)
	ctx := context.Background()
	var out json.RawMessage

	for _, path := range []string{
		"/", "/v1", "/v1/", "/v1/state/", "/v1/state?x=1", "/v1/abort?x=1", "/V1/STATE", "/v1/lines",
		"/v1/../v1/state", "//v1/state", "/v1/state%2F", "/v1/identity/x", "/v2/state",
		"/v1/owner", "/v1/exec", "/v1/file", "/v1/shutdown", "/debug/pprof/", "/admin/v1/status",
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			riaRefused(t, method+" "+path, c.do(ctx, method, path, "", nil, &out), http.StatusNotFound, "not-found")
		}
	}
	own := map[string]string{
		"/v1/state": http.MethodGet, "/v1/identity": http.MethodPost, "/v1/line": http.MethodPost,
		"/v1/finish": http.MethodPost, "/v1/abort": http.MethodPost,
	}
	for path, method := range own {
		for _, other := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions} {
			if other == method {
				continue
			}
			riaRefused(t, other+" "+path, c.do(ctx, other, path, "", nil, &out), http.StatusMethodNotAllowed, "method")
		}
	}
	// HEAD carries no body in its answer, so only the status says it.
	for path := range own {
		conn := r.rawConn(b)
		fmt.Fprintf(conn, "HEAD %s HTTP/1.1\r\nHost: agent\r\nConnection: close\r\n\r\n", path)
		if status, _, err := riaReadAnswer(conn, http.MethodHead, 5*time.Second); err != nil || status != http.StatusMethodNotAllowed {
			t.Fatalf("HEAD %s: %d, %v", path, status, err)
		}
	}
	// The library would answer this one by itself if it were left to.
	conn := r.rawConn(b)
	fmt.Fprint(conn, "OPTIONS * HTTP/1.1\r\nHost: agent\r\nConnection: close\r\n\r\n")
	if status, code, err := riaReadAnswer(conn, http.MethodOptions, 5*time.Second); err != nil || status != http.StatusNotFound || code != "not-found" {
		t.Fatalf("OPTIONS *: %d %s, %v", status, code, err)
	}

	// None of it did anything.
	if st := riaMustState(t, c); st.Stage != riaStageFresh || st.Relay != nil {
		t.Fatalf("the state afterwards: %+v", st)
	}
	if got := riaNames(t, ws); strings.Join(got, " ") != ".wizard.lock agent role" {
		t.Fatalf("the folder afterwards holds %v", got)
	}
	if got := riaNames(t, riaAgentDir(ws)); strings.Join(got, " ") != "identity" {
		t.Fatalf("the agent's folder afterwards holds %v", got)
	}
	select {
	case err := <-r.done:
		t.Fatalf("the agent ended: %v", err)
	default:
	}
}

// Each operation is refused in the stages it does not belong to, and the
// refusal changes nothing.
func TestRIAEveryOperationHasItsStages(t *testing.T) {
	riaHookProvision(t, func(string) error { return errors.New("the disk is full") })
	ws := riaShortDir(t)
	b := newRIABoard(t)
	ctx := context.Background()
	r := startRIA(t, ws, b.owner, nil)
	c := r.dial(b)

	// fresh: there is no relay identity a line could name, and nothing to finish.
	elsewhere := wizardHost{Version: 1, URL: "https://127.0.0.1:9", Pin: strings.Repeat("ab", 32)}
	anyLine, anyID := riaTestLine(t, elsewhere, 0x55)
	_, _, err := c.Line(ctx, anyLine)
	riaRefused(t, "a line in fresh", err, http.StatusConflict, "stage")
	_, err = c.Finish(ctx, elsewhere, []riaLine{anyID})
	riaRefused(t, "finish in fresh", err, http.StatusConflict, "stage")
	if st := riaMustState(t, c); st.Stage != riaStageFresh {
		t.Fatalf("stage %q after refusals in fresh", st.Stage)
	}

	// identity: nothing is staged, so there is nothing to finish.
	host, err := c.Identity(ctx, "https://"+r.addr, false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Finish(ctx, host, []riaLine{anyID})
	riaRefused(t, "finish in identity", err, http.StatusConflict, "stage")
	if riaExists(riaMarkerPath(ws)) {
		t.Fatal("a refused finish left its marker")
	}
	if st := riaMustState(t, c); st.Stage != riaStageIdentity {
		t.Fatalf("stage %q after a refused finish", st.Stage)
	}

	// staged allows all five. Go on to committing with a line that cannot be
	// installed, which is where the agent stays.
	raw, line := riaTestLine(t, host, 0x01)
	if _, _, err := c.Line(ctx, raw); err != nil {
		t.Fatal(err)
	}
	h, err := c.Finish(ctx, host, []riaLine{line})
	if err != nil || h.Done || len(h.Failed) != 1 || h.Failed[0].LineID != line.LineID || !strings.Contains(h.Failed[0].Error, "the disk is full") {
		t.Fatalf("finish with a line that fails: %+v, %v", h, err)
	}
	st := riaMustState(t, c)
	if st.Stage != riaStageCommitting || len(st.Installed) != 0 || !riaSameLines(st.Staged, line) {
		t.Fatalf("the state in committing: %+v", st)
	}
	_, err = c.Identity(ctx, host.URL, false)
	riaRefused(t, "identity in committing", err, http.StatusConflict, "stage")
	// A line is taken in committing only if it is one of the run's own, with
	// the descriptor it was confirmed with (TestRIAConfirmedLineIsSentAgain).
	other, _ := riaTestLine(t, host, 0x02)
	_, _, err = c.Line(ctx, other)
	riaRefused(t, "a line that is not the run's, in committing", err, http.StatusConflict, "other-lines")
	riaRefused(t, "abort in committing", c.Abort(ctx), http.StatusConflict, "stage")
	if got := riaNames(t, riaStagedDir(ws)); len(got) != 1 || got[0] != line.LineID+".cbor" || !riaExists(riaMarkerPath(ws)) {
		t.Fatalf("after refusals in committing the staged folder holds %v, marker %v", got, riaExists(riaMarkerPath(ws)))
	}
	select {
	case err := <-r.done:
		t.Fatalf("the agent ended: %v", err)
	default:
	}
}

// While one changing operation runs, another is answered busy and does
// nothing. Reading the state stays possible.
func TestRIAOneOperationAtATime(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	riaHookProvision(t, func(string) error {
		once.Do(func() { close(entered) })
		<-release
		return errors.New("stopped by the test")
	})
	ws := riaShortDir(t)
	b := newRIABoard(t)
	ctx := context.Background()
	_, c, host := riaAgentWithIdentity(t, ws, b, nil)
	raw, line := riaTestLine(t, host, 0x01)
	if _, _, err := c.Line(ctx, raw); err != nil {
		t.Fatal(err)
	}
	type answer struct {
		h   riaHandover
		err error
	}
	first := make(chan answer, 1)
	go func() {
		h, err := c.Finish(ctx, host, []riaLine{line})
		first <- answer{h, err}
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("finish did not begin to install")
	}

	other, _ := riaTestLine(t, host, 0x02)
	_, _, err := c.Line(ctx, other)
	riaRefused(t, "a line while finish runs", err, http.StatusServiceUnavailable, "busy")
	_, err = c.Identity(ctx, host.URL, false)
	riaRefused(t, "identity while finish runs", err, http.StatusServiceUnavailable, "busy")
	riaRefused(t, "abort while finish runs", c.Abort(ctx), http.StatusServiceUnavailable, "busy")
	_, err = c.Finish(ctx, host, []riaLine{line})
	riaRefused(t, "a second finish while finish runs", err, http.StatusServiceUnavailable, "busy")
	if st := riaMustState(t, c); st.Stage != riaStageCommitting || !riaSameLines(st.Staged, line) {
		t.Fatalf("the state while finish runs: %+v", st)
	}

	close(release)
	select {
	case a := <-first:
		if a.err != nil || a.h.Done || len(a.h.Failed) != 1 {
			t.Fatalf("the first finish: %+v, %v", a.h, a.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the first finish did not answer")
	}
	// The line that was refused while busy was not staged.
	if got := riaNames(t, riaStagedDir(ws)); len(got) != 1 {
		t.Fatalf("staged: %v", got)
	}
}

// The identity operation makes the relay's TLS identity once, for one address.
func TestRIAIdentityOperation(t *testing.T) {
	ws := riaShortDir(t)
	b := newRIABoard(t)
	ctx := context.Background()
	r := startRIA(t, ws, b.owner, nil)
	c := r.dial(b)
	url := "https://" + r.addr
	var out json.RawMessage

	for name, body := range map[string]string{
		"nothing":                  ``,
		"not JSON":                 `url=https://127.0.0.1:9`,
		"a list":                   `[]`,
		"null":                     `null`,
		"a key too many":           `{"url":"` + url + `","tunnel":false,"dir":"/etc"}`,
		"something after it":       `{"url":"` + url + `","tunnel":false} {"url":"` + url + `"}`,
		"no address":               `{"url":"","tunnel":false}`,
		"not https":                `{"url":"http://` + r.addr + `","tunnel":false}`,
		"a direct URL with a path": `{"url":"` + url + `/v1/tunnel","tunnel":false}`,
		"no host":                  `{"url":"https://:8443","tunnel":false}`,
		"a tunnel flag as text":    `{"url":"` + url + `","tunnel":"no"}`,
	} {
		riaRefused(t, name, c.do(ctx, http.MethodPost, "/v1/identity", "application/json", []byte(body), &out), http.StatusBadRequest, "bad-request")
	}
	if riaExists(riaHostPath(ws)) || riaExists(riaRelayDir(ws)) {
		t.Fatalf("refused requests left something: %v", riaNames(t, ws))
	}
	if st := riaMustState(t, c); st.Stage != riaStageFresh || st.Relay != nil {
		t.Fatalf("the state after refused requests: %+v", st)
	}

	host, err := c.Identity(ctx, url, false)
	if err != nil {
		t.Fatalf("Identity: %v", err)
	}
	if host.Version != 1 || host.URL != url || host.Tunnel || len(host.Pin) != 64 {
		t.Fatalf("the relay identity: %+v", host)
	}
	// The pin is the SHA-256 of the public key info of the certificate on disk.
	certPEM, err := os.ReadFile(filepath.Join(riaRelayDir(ws), "tls", "server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("no certificate on disk")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo); hex.EncodeToString(sum[:]) != host.Pin {
		t.Fatal("the pin is not that of the certificate on disk")
	}
	if fi, err := os.Stat(filepath.Join(riaRelayDir(ws), "tls", "server.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the relay's key file: %v, %v", fi, err)
	}
	// What is recorded is what was answered.
	recorded, found, err := riaLoadHost(ws)
	if err != nil || !found || recorded != host {
		t.Fatalf("host.yip: %+v, %v, %v", recorded, found, err)
	}
	if st := riaMustState(t, c); st.Stage != riaStageIdentity || st.Relay == nil || *st.Relay != host {
		t.Fatalf("the state with an identity: %+v", st)
	}
	// Nothing is in the relay's store yet.
	if riaExists(filepath.Join(riaRelayDir(ws), "lines")) {
		t.Fatal("the identity operation touched the relay's store")
	}

	// The same address again: the same answer.
	if again, err := c.Identity(ctx, url, false); err != nil || again != host {
		t.Fatalf("the same address again: %+v, %v", again, err)
	}
	// Another address, or the same as a tunnel: refused.
	_, err = c.Identity(ctx, "https://127.0.0.1:9", false)
	riaRefused(t, "another address", err, http.StatusConflict, "other-address")
	_, err = c.Identity(ctx, url+"/v1/tunnel", true)
	riaRefused(t, "the same host as a tunnel", err, http.StatusConflict, "other-address")
	// A tunnel needs a path, whatever is recorded.
	_, err = c.Identity(ctx, url, true)
	riaRefused(t, "a tunnel without a path", err, http.StatusBadRequest, "bad-request")
	if recorded, _, _ := riaLoadHost(ws); recorded != host {
		t.Fatal("a refused address changed the record")
	}

	// A restart finds it, and still gives the same answer.
	r.stop()
	r2 := startRIA(t, ws, b.owner, nil)
	c2 := r2.dial(b)
	if st := riaMustState(t, c2); st.Stage != riaStageIdentity || st.Relay == nil || *st.Relay != host {
		t.Fatalf("the state after a restart: %+v", st)
	}
	if again, err := c2.Identity(ctx, url, false); err != nil || again != host {
		t.Fatalf("the same address after a restart: %+v, %v", again, err)
	}

	// A relay behind a reverse proxy has a path and the tunnel flag.
	ws2 := riaShortDir(t)
	r3 := startRIA(t, ws2, b.owner, nil)
	c3 := r3.dial(b)
	tunnel, err := c3.Identity(ctx, "https://relay.example.org/v1/tunnel", true)
	if err != nil || !tunnel.Tunnel || tunnel.URL != "https://relay.example.org/v1/tunnel" {
		t.Fatalf("a tunnel identity: %+v, %v", tunnel, err)
	}
	if _, err := tunnel.origin(); err != nil {
		t.Fatalf("the tunnel identity is not usable: %v", err)
	}
}

// The line operation stages a verified signed line that names this relay.
func TestRIALineOperation(t *testing.T) {
	ws := riaShortDir(t)
	b := newRIABoard(t)
	ctx := context.Background()
	r, c, host := riaAgentWithIdentity(t, ws, b, nil)
	var out json.RawMessage
	raw1, line1 := riaTestLine(t, host, 0x01)

	// Not a signed line.
	flipped := bytes.Clone(raw1)
	flipped[len(flipped)-1] ^= 1
	for name, body := range map[string][]byte{
		"nothing":        nil,
		"text":           []byte("a line, please"),
		"JSON":           []byte(`{"line_id":"01"}`),
		"one bit off":    flipped,
		"cut short":      raw1[:len(raw1)/2],
		"with a byte on": append(bytes.Clone(raw1), 0),
	} {
		riaRefused(t, name, c.do(ctx, http.MethodPost, "/v1/line", "application/cbor", body, &out), http.StatusBadRequest, "invalid-line")
	}
	// The board does not send what it cannot verify itself.
	if _, _, err := c.Line(ctx, flipped); err == nil || !strings.Contains(err.Error(), "not a signed line") {
		t.Fatalf("the board with a bad line: %v", err)
	}
	// A good signature on a line for another relay.
	otherPin := host
	otherPin.Pin = strings.Repeat("cd", 32)
	foreign, _ := riaTestLine(t, otherPin, 0x03)
	_, _, err := c.Line(ctx, foreign)
	riaRefused(t, "a line for another pin", err, http.StatusConflict, "other-relay")
	otherURL := host
	otherURL.URL = "https://127.0.0.1:9"
	foreign, _ = riaTestLine(t, otherURL, 0x03)
	_, _, err = c.Line(ctx, foreign)
	riaRefused(t, "a line for another address", err, http.StatusConflict, "other-relay")
	if st := riaMustState(t, c); st.Stage != riaStageIdentity || len(st.Staged) != 0 || len(riaNames(t, riaStagedDir(ws))) != 0 {
		t.Fatalf("refused lines left something: %+v", st)
	}

	// A good one.
	id, digest, err := c.Line(ctx, raw1)
	if err != nil || hex.EncodeToString(id) != line1.LineID || hex.EncodeToString(digest[:]) != line1.Digest {
		t.Fatalf("Line: %x %x %v", id, digest, err)
	}
	path1 := filepath.Join(riaStagedDir(ws), line1.LineID+".cbor")
	if on, err := os.ReadFile(path1); err != nil || !bytes.Equal(on, raw1) {
		t.Fatalf("the staged file: %v", err)
	}
	if st := riaMustState(t, c); st.Stage != riaStageStaged || !riaSameLines(st.Staged, line1) || len(st.Installed) != 0 {
		t.Fatalf("the state with one line staged: %+v", st)
	}
	// Staging is outside the relay's store.
	if riaExists(filepath.Join(riaRelayDir(ws), "lines")) {
		t.Fatal("staging touched the relay's store")
	}
	// The same bytes again change nothing.
	if _, _, err := c.Line(ctx, raw1); err != nil {
		t.Fatalf("the same line again: %v", err)
	}
	// Another descriptor for the same line is refused and replaces nothing.
	raw1b, line1b := riaTestLine(t, host, 0x01)
	if line1b.Digest == line1.Digest {
		t.Fatal("the test made the same descriptor twice")
	}
	_, _, err = c.Line(ctx, raw1b)
	riaRefused(t, "another descriptor for a staged line", err, http.StatusConflict, "line-exists")
	if on, _ := os.ReadFile(path1); !bytes.Equal(on, raw1) {
		t.Fatal("a refused descriptor replaced the staged one")
	}
	// A second line.
	raw2, line2 := riaTestLine(t, host, 0x02)
	if _, _, err := c.Line(ctx, raw2); err != nil {
		t.Fatal(err)
	}
	if st := riaMustState(t, c); !riaSameLines(st.Staged, line1, line2) {
		t.Fatalf("two lines staged: %+v", st.Staged)
	}
	// The identity operation still answers in this stage.
	if again, err := c.Identity(ctx, host.URL, false); err != nil || again != host {
		t.Fatalf("identity in staged: %+v, %v", again, err)
	}

	// A restart keeps what was staged.
	r.stop()
	if !strings.Contains(r.out.String(), "Stopped. Nothing that was staged has been removed") {
		t.Fatalf("a stopped agent said:\n%s", r.out.String())
	}
	r2 := startRIA(t, ws, b.owner, nil)
	c2 := r2.dial(b)
	if st := riaMustState(t, c2); st.Stage != riaStageStaged || !riaSameLines(st.Staged, line1, line2) {
		t.Fatalf("the state after a restart: %+v", st)
	}

	// A staged file is not trusted because of where it lies: one that went bad
	// stops the state and finish, and abort can still discard it.
	foreign, foreignLine := riaTestLine(t, otherPin, 0x04)
	foreignPath := filepath.Join(riaStagedDir(ws), foreignLine.LineID+".cbor")
	if err := os.WriteFile(foreignPath, foreign, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = c2.State(ctx)
	riaRefused(t, "state with a staged file for another relay", err, http.StatusInternalServerError, "internal")
	_, err = c2.Finish(ctx, host, []riaLine{line1, line2})
	riaRefused(t, "finish with a staged file for another relay", err, http.StatusConflict, "bad-staged")
	if riaExists(riaMarkerPath(ws)) {
		t.Fatal("a refused finish left its marker")
	}
	if err := os.Remove(foreignPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path1, raw2, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = c2.State(ctx)
	riaRefused(t, "state with a staged file that names another line", err, http.StatusInternalServerError, "internal")
	_, err = c2.Finish(ctx, host, []riaLine{line1, line2})
	riaRefused(t, "finish with a staged file that names another line", err, http.StatusConflict, "bad-staged")
	if riaExists(riaMarkerPath(ws)) || riaExists(filepath.Join(riaRelayDir(ws), "lines")) {
		t.Fatal("a refused finish went past the point of no return")
	}
	if err := os.WriteFile(path1, flipped, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = c2.Finish(ctx, host, []riaLine{line1, line2})
	riaRefused(t, "finish with a staged file that does not verify", err, http.StatusConflict, "bad-staged")
	if riaExists(riaMarkerPath(ws)) {
		t.Fatal("a refused finish left its marker")
	}
	if err := c2.Abort(ctx); err != nil {
		t.Fatalf("abort with a bad staged file: %v", err)
	}
	if err := r2.wait(10 * time.Second); err != nil {
		t.Fatalf("the aborted agent: %v", err)
	}
	if got := riaNames(t, riaStagedDir(ws)); len(got) != 0 {
		t.Fatalf("abort left %v", got)
	}
}

// Sizes: a body one byte over its bound is refused, a body at its bound is
// read. The head has its own bound.
func TestRIABoundsOnSize(t *testing.T) {
	ws := riaShortDir(t)
	b := newRIABoard(t)
	ctx := context.Background()
	r, c, _ := riaAgentWithIdentity(t, ws, b, nil)
	var out json.RawMessage

	riaRefused(t, "an identity body of 4 KiB", c.do(ctx, http.MethodPost, "/v1/identity", "application/json", bytes.Repeat([]byte{' '}, riaMaxSmallBody), &out), http.StatusBadRequest, "bad-request")
	riaRefused(t, "an identity body one byte over", c.do(ctx, http.MethodPost, "/v1/identity", "application/json", bytes.Repeat([]byte{' '}, riaMaxSmallBody+1), &out), http.StatusRequestEntityTooLarge, "too-large")
	riaRefused(t, "a line body of 1 MiB", c.do(ctx, http.MethodPost, "/v1/line", "application/cbor", make([]byte, riaMaxLineBody), &out), http.StatusBadRequest, "invalid-line")
	riaRefused(t, "a line body one byte over", c.do(ctx, http.MethodPost, "/v1/line", "application/cbor", make([]byte, riaMaxLineBody+1), &out), http.StatusRequestEntityTooLarge, "too-large")

	// A body sent in pieces has no length to look at beforehand.
	conn := r.rawConn(b)
	fmt.Fprint(conn, "POST /v1/identity HTTP/1.1\r\nHost: agent\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
	chunk := strings.Repeat("x", 1024)
	go func() {
		for i := 0; i < 8; i++ {
			if _, err := fmt.Fprintf(conn, "%x\r\n%s\r\n", len(chunk), chunk); err != nil {
				return
			}
		}
		fmt.Fprint(conn, "0\r\n\r\n")
	}()
	if status, code, err := riaReadAnswer(conn, http.MethodPost, 10*time.Second); err != nil || status != http.StatusRequestEntityTooLarge || code != "too-large" {
		t.Fatalf("a chunked identity body of 8 KiB: %d %s, %v", status, code, err)
	}

	// A head far over its bound.
	conn = r.rawConn(b)
	go fmt.Fprintf(conn, "GET /v1/state HTTP/1.1\r\nHost: agent\r\nX-Pad: %s\r\nConnection: close\r\n\r\n", strings.Repeat("a", 64<<10))
	if status, _, err := riaReadAnswer(conn, http.MethodGet, 10*time.Second); err == nil && status != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("a head of 64 KiB was answered %d", status)
	}
	if st := riaMustState(t, c); st.Stage != riaStageIdentity || len(st.Staged) != 0 {
		t.Fatalf("the state afterwards: %+v", st)
	}
}

// Time: a connection that stops talking is closed, in whichever part of a
// request it stops.
func TestRIABoundsOnTime(t *testing.T) {
	b := newRIABoard(t)
	slow := 30 * time.Second // a bound that must not be the one that acts
	short := 300 * time.Millisecond
	within := 3 * time.Second

	t.Run("a head that does not arrive", func(t *testing.T) {
		r := startRIA(t, riaShortDir(t), b.owner, func(o *riaOpts) { o.Times.Head, o.Times.Body, o.Times.ConnIdle = short, slow, slow })
		conn := r.rawConn(b)
		riaClosedWithin(t, "a connection that sent nothing", conn, within)
		conn = r.rawConn(b)
		fmt.Fprint(conn, "GET /v1/st")
		riaClosedWithin(t, "a connection that sent half a request line", conn, within)
	})
	t.Run("a body that does not arrive", func(t *testing.T) {
		r := startRIA(t, riaShortDir(t), b.owner, func(o *riaOpts) { o.Times.Head, o.Times.Body, o.Times.ConnIdle = slow, short, slow })
		conn := r.rawConn(b)
		fmt.Fprint(conn, "POST /v1/identity HTTP/1.1\r\nHost: agent\r\nContent-Length: 100\r\n\r\n{\"url\":")
		status, code, err := riaReadAnswer(conn, http.MethodPost, within)
		if err != nil || status != http.StatusBadRequest || code != "bad-request" {
			t.Fatalf("a body that stopped: %d %s, %v", status, code, err)
		}
		riaClosedWithin(t, "the connection after a body that stopped", conn, within)
	})
	t.Run("a body nobody asked for", func(t *testing.T) {
		r := startRIA(t, riaShortDir(t), b.owner, func(o *riaOpts) { o.Times.Head, o.Times.Body, o.Times.ConnIdle = short, short, slow })
		conn := r.rawConn(b)
		// State reads no body. One is announced and never sent.
		fmt.Fprint(conn, "GET /v1/state HTTP/1.1\r\nHost: agent\r\nContent-Length: 100\r\n\r\n")
		if status, _, err := riaReadAnswer(conn, http.MethodGet, within); err != nil || status != http.StatusOK {
			t.Fatalf("state with an announced body: %d, %v", status, err)
		}
		riaClosedWithin(t, "the connection whose announced body never came", conn, within)
	})
	t.Run("a connection between requests", func(t *testing.T) {
		r := startRIA(t, riaShortDir(t), b.owner, func(o *riaOpts) { o.Times.Head, o.Times.Body, o.Times.ConnIdle = slow, slow, short })
		conn := r.rawConn(b)
		fmt.Fprint(conn, "GET /v1/state HTTP/1.1\r\nHost: agent\r\n\r\n")
		_ = conn.SetReadDeadline(time.Now().Add(within))
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("state: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		// A second request on the same connection is served.
		fmt.Fprint(conn, "GET /v1/state HTTP/1.1\r\nHost: agent\r\n\r\n")
		resp, err = http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("a second request on the connection: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		riaClosedWithin(t, "an idle connection", conn, within)
	})
}

// At most four connections exist at a time, counted from accept. One more is
// closed at once; the four are freed when their handshake time is over.
func TestRIABoundOnConnections(t *testing.T) {
	b := newRIABoard(t)
	handshake := 2 * time.Second
	r := startRIA(t, riaShortDir(t), b.owner, func(o *riaOpts) { o.Times.Handshake = handshake })
	var silent []net.Conn
	for i := 0; i < riaMaxConns; i++ {
		conn, err := net.DialTimeout("tcp", r.addr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		silent = append(silent, conn)
	}
	opened := time.Now()
	// The fifth, and with it the owner, as long as the four are held.
	fifth, err := net.DialTimeout("tcp", r.addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer fifth.Close()
	if took := riaClosedWithin(t, "a fifth connection", fifth, handshake/2); took > handshake/2 {
		t.Fatalf("a fifth connection was held for %s", took)
	}
	if _, err := riaDial(context.Background(), r.line, b.hc); err == nil && time.Since(opened) < handshake/2 {
		t.Fatal("the owner got in while four connections were held")
	}
	// The four are closed when their handshake time is over, not later.
	for i, conn := range silent {
		riaClosedWithin(t, fmt.Sprintf("silent connection %d", i+1), conn, handshake+3*time.Second-time.Since(opened))
	}
	if time.Since(opened) < handshake/2 {
		t.Fatalf("silent connections were closed after %s, before their handshake time", time.Since(opened))
	}
	// Then the owner gets in, and more than four times in a row: a finished
	// connection gives its place back.
	c := r.dial(b)
	for i := 0; i < 3*riaMaxConns; i++ {
		riaMustState(t, c)
	}
	// Four connections that did prove the owner's key count as well.
	var held []*tls.Conn
	for i := 0; i < riaMaxConns; i++ {
		held = append(held, r.rawConn(b))
	}
	extra, err := net.DialTimeout("tcp", r.addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	riaClosedWithin(t, "a fifth connection beside four of the owner's", extra, handshake/2)
	for _, conn := range held {
		conn.Close()
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := c.State(context.Background()); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("the owner did not get in after its connections were closed: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// One program at a time writes in a workspace.
func TestRIAOneAgentPerWorkspace(t *testing.T) {
	ws := riaShortDir(t)
	b := newRIABoard(t)
	first := startRIA(t, ws, b.owner, nil)
	if _, err := tryStartRIA(t, ws, b.owner, nil); err == nil || !strings.Contains(err.Error(), "another yip program is working in this folder") {
		t.Fatalf("a second agent on the folder: %v", err)
	}
	var out bytes.Buffer
	if err := riaStartWorkspace(ws, time.Second, &out); err == nil || !strings.Contains(err.Error(), "another yip program is working in this folder") {
		t.Fatalf("relay start beside a running agent: %v", err)
	}
	// The first is not disturbed by either.
	riaMustState(t, first.dial(b))
	first.stop()
	second := startRIA(t, ws, b.owner, nil)
	riaMustState(t, second.dial(b))
}

// The agent works in a folder that is private and its own.
func TestRIAWorkspaceMustBeItsOwn(t *testing.T) {
	b := newRIABoard(t)

	// A folder that does not exist yet is made, private.
	fresh := filepath.Join(riaShortDir(t), "relay")
	r := startRIA(t, fresh, b.owner, nil)
	if fi, err := os.Stat(fresh); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("the made folder: %v, %v", fi, err)
	}
	if role, err := os.ReadFile(filepath.Join(fresh, "role")); err != nil || string(role) != "host" {
		t.Fatalf("the folder's mark: %q, %v", role, err)
	}
	r.stop()

	// The agent says where it writes, and says "home folder only" only when
	// that is so.
	if want := "· only in " + fresh + ", "; !strings.Contains(r.out.String(), want) {
		t.Fatalf("an agent outside the home folder said:\n%s", r.out.String())
	}
	home := riaShortDir(t)
	t.Setenv("HOME", home)
	inHome := startRIA(t, filepath.Join(home, "yip-relay"), b.owner, nil)
	if !strings.Contains(inHome.out.String(), "· home folder only, ") {
		t.Fatalf("an agent in the home folder said:\n%s", inHome.out.String())
	}
	inHome.stop()
	// A link in the home folder that leads out of it is not the home folder.
	outside := riaShortDir(t)
	if err := os.Symlink(outside, filepath.Join(home, "elsewhere")); err != nil {
		t.Fatal(err)
	}
	linked := startRIA(t, filepath.Join(home, "elsewhere"), b.owner, nil)
	if strings.Contains(linked.out.String(), "home folder only") {
		t.Fatalf("an agent behind a link out of the home folder said:\n%s", linked.out.String())
	}
	linked.stop()

	// A folder others can read.
	open := riaShortDir(t)
	if err := os.Chmod(open, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := tryStartRIA(t, open, b.owner, nil); err == nil || !strings.Contains(err.Error(), "chmod 700") {
		t.Fatalf("a folder others can read: %v", err)
	}
	if got := riaNames(t, open); len(got) != 0 {
		t.Fatalf("a refused start left %v", got)
	}
	// A folder that already holds something else.
	used := riaShortDir(t)
	if err := os.WriteFile(filepath.Join(used, "notes.txt"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tryStartRIA(t, used, b.owner, nil); err == nil || !strings.Contains(err.Error(), "is not empty") {
		t.Fatalf("a folder with something in it: %v", err)
	}
	if got := riaNames(t, used); strings.Join(got, " ") != ".wizard.lock notes.txt" {
		t.Fatalf("a refused start left %v", got)
	}
	// A folder of another yip workflow.
	member := riaShortDir(t)
	if err := os.WriteFile(filepath.Join(member, "role"), []byte("operator"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tryStartRIA(t, member, b.owner, nil); err == nil || !strings.Contains(err.Error(), "belongs to another yip workflow") {
		t.Fatalf("another workflow's folder: %v", err)
	}
	if riaExists(riaAgentDir(member)) {
		t.Fatal("a refused start made an agent identity in another workflow's folder")
	}
	// Something that is not a folder.
	file := filepath.Join(riaShortDir(t), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tryStartRIA(t, file, b.owner, nil); err == nil {
		t.Fatal("started in a file")
	}
}

// riaCLI runs `yip relay …` as a person would and returns its error. A command
// that should have been refused and serves instead is not waited for; it is
// told to listen on loopback, so it can do no more than fail the test.
func riaCLI(args ...string) error {
	done := make(chan error, 1)
	go func() {
		var out bytes.Buffer
		done <- RelayCLI(args, &out)
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		return errors.New("the command was not refused: it is still running")
	}
}

// What the agent is told on its command line.
func TestRIACommandLine(t *testing.T) {
	b := newRIABoard(t)
	ws := riaShortDir(t)
	agent := func(args ...string) []string {
		return append([]string{"agent", "--listen", "127.0.0.1:0", "--workspace", ws}, args...)
	}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"nothing":             {[]string{"agent"}, "use: yip relay agent --owner"},
		"no address":          {agent("--owner", b.owner), "use: yip relay agent --owner"},
		"no owner":            {agent("--address", "127.0.0.1:1"), "use: yip relay agent --owner"},
		"something extra":     {agent("--owner", b.owner, "--address", "127.0.0.1:1", "now"), "unexpected arguments"},
		"replace, and more":   {agent("--replace-owner", b.owner, "--owner", b.owner), "--replace-owner is a command of its own"},
		"replace, shortened":  {[]string{"agent", "--replace-owner", "yip-admin:9f3c51d2", "--workspace", ws}, "64 hex digits"},
		"replace, no agent":   {[]string{"agent", "--replace-owner", b.owner, "--workspace", ws}, "has no agent yet"},
		"a shortened owner":   {agent("--owner", "yip-admin:9f3c51d2", "--address", "127.0.0.1:1"), "64 hex digits"},
		"an address, no port": {agent("--owner", b.owner, "--address", "rhel-build"), "must be host:port"},
		"an address, a space": {agent("--owner", b.owner, "--address", "rhel build:8443"), "must be host:port"},
		"an address, a path":  {agent("--owner", b.owner, "--address", "rhel-build/x:8443"), "must be host:port"},
		"an address, a user":  {agent("--owner", b.owner, "--address", "me@rhel-build:8443"), "must be host:port"},
		"an address, a name":  {agent("--owner", b.owner, "--address", "rhel-build:https"), "must be host:port"},
		"start, extra":        {[]string{"start", "--workspace", ws, "now"}, "unexpected arguments"},
		"start, no folder":    {[]string{"start", "--workspace", filepath.Join(ws, "missing")}, "is not a relay folder"},
		"start, empty":        {[]string{"start", "--workspace", ws}, "has no relay identity"},
	} {
		if err := riaCLI(tc.args...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v, want an error with %q", name, err, tc.want)
		}
	}
	if got := riaNames(t, ws); len(got) != 0 && strings.Join(got, " ") != ".wizard.lock" {
		t.Fatalf("refused commands left %v", got)
	}
	// Without --workspace both commands use yip-relay in the home folder.
	home := riaShortDir(t)
	t.Setenv("HOME", home)
	if err := riaCLI("start"); err == nil || !strings.Contains(err.Error(), filepath.Join(home, "yip-relay")+" is not a relay folder") {
		t.Fatalf("start without a folder: %v", err)
	}
	var out bytes.Buffer
	if err := RelayCLI(nil, &out); err != nil || !strings.Contains(out.String(), "yip relay agent --owner") || !strings.Contains(out.String(), "yip relay start") {
		t.Fatalf("the usage text: %v\n%s", err, out.String())
	}
}

// The vault locks while a handshake is under way. The board's call says that
// the vault was locked, at once, and not that the agent could not be reached.
func TestRIAVaultLockedDuringTheHandshake(t *testing.T) {
	b := newRIABoard(t)
	slowAgent := 1500 * time.Millisecond
	line, asked := riaFakeAgentTLS(t, b, func(c *tls.Config) {
		c.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			time.Sleep(slowAgent)
			return nil, nil
		}
	}, func(*http.Request, []byte) (int, string) { return http.StatusOK, "{}" })
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = b.session.Lock(context.Background())
	}()
	begun := time.Now()
	_, err := riaDial(context.Background(), line, b.hc)
	if !errors.Is(err, ldrvault.ErrLocked) || time.Since(begun) >= slowAgent || asked.Load() != 0 {
		t.Fatalf("a dial while the vault locks: %v after %s, %d request(s) sent", err, time.Since(begun), asked.Load())
	}
}

// Fifteen minutes without the owner end the agent. Before finish that discards
// what was staged; the relay's identity stays.
func TestRIAIdleExit(t *testing.T) {
	ws := riaShortDir(t)
	b := newRIABoard(t)
	ctx := context.Background()
	idle := 1500 * time.Millisecond
	r, c, host := riaAgentWithIdentity(t, ws, b, func(o *riaOpts) { o.Times.Idle = idle })
	raw, _ := riaTestLine(t, host, 0x01)
	if _, _, err := c.Line(ctx, raw); err != nil {
		t.Fatal(err)
	}
	// The owner's requests keep it running for longer than its idle time.
	for begun := time.Now(); time.Since(begun) < 2*idle; time.Sleep(idle / 5) {
		riaMustState(t, c)
	}
	select {
	case err := <-r.done:
		t.Fatalf("the agent ended while its owner was asking: %v\n%s", err, r.out.String())
	default:
	}
	// Someone who is not the owner does not.
	stopKnocking := make(chan struct{})
	var knocked sync.WaitGroup
	knocked.Add(1)
	go func() {
		defer knocked.Done()
		for {
			select {
			case <-stopKnocking:
				return
			case <-time.After(idle / 10):
			}
			if conn, err := net.DialTimeout("tcp", r.addr, time.Second); err == nil {
				fmt.Fprint(conn, "GET /v1/state HTTP/1.1\r\nHost: agent\r\n\r\n")
				conn.Close()
			}
		}
	}()
	err := r.wait(idle + 10*time.Second)
	close(stopKnocking)
	knocked.Wait()
	if err != nil {
		t.Fatalf("the idle agent: %v", err)
	}
	if !strings.Contains(r.out.String(), "Idle for "+idle.String()+". Staged lines were discarded; the relay's identity is kept.") {
		t.Fatalf("the idle agent said:\n%s", r.out.String())
	}
	if got := riaNames(t, riaStagedDir(ws)); len(got) != 0 {
		t.Fatalf("the idle exit left %v staged", got)
	}
	if recorded, found, _ := riaLoadHost(ws); !found || recorded != host {
		t.Fatal("the idle exit did not keep the relay's identity")
	}
	r2 := startRIA(t, ws, b.owner, nil)
	if st := riaMustState(t, r2.dial(b)); st.Stage != riaStageIdentity || len(st.Staged) != 0 {
		t.Fatalf("the state after an idle exit: %+v", st)
	}
}

// Once finish was accepted nothing is discarded any more: an idle agent leaves
// the lines where they are and says what to run.
func TestRIAIdleExitWhileCommittingKeepsTheLines(t *testing.T) {
	riaHookProvision(t, func(string) error { return errors.New("the disk is full") })
	ws := riaShortDir(t)
	b := newRIABoard(t)
	ctx := context.Background()
	idle := 800 * time.Millisecond
	r, c, host := riaAgentWithIdentity(t, ws, b, func(o *riaOpts) { o.Times.Idle = idle })
	raw, line := riaTestLine(t, host, 0x01)
	if _, _, err := c.Line(ctx, raw); err != nil {
		t.Fatal(err)
	}
	if h, err := c.Finish(ctx, host, []riaLine{line}); err != nil || h.Done {
		t.Fatalf("finish: %+v, %v", h, err)
	}
	if err := r.wait(idle + 10*time.Second); err != nil {
		t.Fatalf("the idle agent: %v", err)
	}
	if !strings.Contains(r.out.String(), "with lines still to install. Run: yip relay start --workspace "+shellQuote(ws)) {
		t.Fatalf("the idle agent said:\n%s", r.out.String())
	}
	if got := riaNames(t, riaStagedDir(ws)); len(got) != 1 || got[0] != line.LineID+".cbor" || !riaExists(riaMarkerPath(ws)) {
		t.Fatalf("the idle exit in committing left %v, marker %v", got, riaExists(riaMarkerPath(ws)))
	}
	if riaExists(riaResultPath(ws)) || riaRelayRunning(ws) {
		t.Fatal("an idle agent with lines to install recorded a hand-over or started a relay")
	}
}

// Abort discards what was staged and ends the agent. The relay's identity is
// the host's and stays.
func TestRIAAbort(t *testing.T) {
	ws := riaShortDir(t)
	b := newRIABoard(t)
	ctx := context.Background()
	r, c, host := riaAgentWithIdentity(t, ws, b, nil)
	for _, tag := range []byte{1, 2} {
		raw, _ := riaTestLine(t, host, tag)
		if _, _, err := c.Line(ctx, raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Abort(ctx); err != nil {
		t.Fatalf("Abort: %v", err)
	}
	if err := r.wait(10 * time.Second); err != nil {
		t.Fatalf("the aborted agent: %v", err)
	}
	if !strings.Contains(r.out.String(), "Aborted by the administrator. Staged lines were discarded; the relay's identity is kept.") {
		t.Fatalf("the aborted agent said:\n%s", r.out.String())
	}
	if got := riaNames(t, riaStagedDir(ws)); len(got) != 0 {
		t.Fatalf("abort left %v staged", got)
	}
	if riaExists(riaMarkerPath(ws)) || riaExists(riaResultPath(ws)) || riaExists(filepath.Join(riaRelayDir(ws), "lines")) || riaRelayRunning(ws) {
		t.Fatal("abort left a marker, a result, a store or a relay")
	}
	// The agent no longer listens.
	if _, err := c.State(ctx); err == nil {
		t.Fatal("an aborted agent still answers")
	}
	r2 := startRIA(t, ws, b.owner, nil)
	c2 := r2.dial(b)
	if st := riaMustState(t, c2); st.Stage != riaStageIdentity || st.Relay == nil || *st.Relay != host || len(st.Staged) != 0 {
		t.Fatalf("the state after an abort: %+v", st)
	}
	// Staged lines whose relay identity record is gone are not served from: the
	// agent does not start, and removes nothing.
	orphan := riaShortDir(t)
	ro, co, hostO := riaAgentWithIdentity(t, orphan, b, nil)
	rawO, lineO := riaTestLine(t, hostO, 0x01)
	if _, _, err := co.Line(ctx, rawO); err != nil {
		t.Fatal(err)
	}
	ro.stop()
	if err := os.Remove(riaHostPath(orphan)); err != nil {
		t.Fatal(err)
	}
	if _, err := tryStartRIA(t, orphan, b.owner, nil); err == nil || !strings.Contains(err.Error(), "no relay identity") {
		t.Fatalf("an agent in a folder with staged lines and no relay identity: %v", err)
	}
	if got := riaNames(t, riaStagedDir(orphan)); len(got) != 1 || got[0] != lineO.LineID+".cbor" {
		t.Fatalf("the refused start left %v staged", got)
	}
	var startOut bytes.Buffer
	if err := riaStartWorkspace(orphan, time.Second, &startOut); err == nil || !strings.Contains(err.Error(), "has no relay identity") {
		t.Fatalf("relay start in that folder: %v", err)
	}

	// With nothing staged it is an exit and nothing else.
	if err := c2.Abort(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r2.wait(10 * time.Second); err != nil {
		t.Fatal(err)
	}
	if recorded, found, _ := riaLoadHost(ws); !found || recorded != host {
		t.Fatal("abort did not keep the relay's identity")
	}
	// And in a folder that has no relay identity yet.
	ws3 := riaShortDir(t)
	r3 := startRIA(t, ws3, b.owner, nil)
	if err := r3.dial(b).Abort(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r3.wait(10 * time.Second); err != nil {
		t.Fatal(err)
	}
	if st := riaMustState(t, startRIA(t, ws3, b.owner, nil).dial(b)); st.Stage != riaStageFresh {
		t.Fatalf("the stage after an abort in fresh: %q", st.Stage)
	}
}

// riaFakeAgent holds an agent's key and answers what the test tells it to. It
// stands for an agent of another version, or a broken one. A status of 0 closes
// the connection without an answer.
func riaFakeAgent(t *testing.T, b *riaBoard, answer func(r *http.Request, body []byte) (status int, reply string)) (line string, requests *atomic.Int32) {
	t.Helper()
	return riaFakeAgentTLS(t, b, nil, answer)
}

// riaFakeAgentTLS is riaFakeAgent with a transport the real agent never offers.
func riaFakeAgentTLS(t *testing.T, b *riaBoard, change func(*tls.Config), answer func(r *http.Request, body []byte) (status int, reply string)) (line string, requests *atomic.Int32) {
	t.Helper()
	owner, err := riaParseOwner(b.owner)
	if err != nil {
		t.Fatal(err)
	}
	id, err := riaLoadOrCreateIdentity(filepath.Join(t.TempDir(), "agent"), owner)
	if err != nil {
		t.Fatal(err)
	}
	cfg, fingerprint, err := riaServerTLS(id)
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(cfg)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	requests = new(atomic.Int32)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				tc := tls.Server(raw, cfg)
				_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
				if tc.Handshake() != nil {
					return
				}
				req, err := http.ReadRequest(bufio.NewReader(tc))
				if err != nil {
					return
				}
				body, _ := io.ReadAll(req.Body)
				requests.Add(1)
				status, reply := answer(req, body)
				if status == 0 {
					return
				}
				fmt.Fprintf(tc, "HTTP/1.1 %d Answer\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, len(reply), reply)
				_ = tc.Close()
			}()
		}
	}()
	return riaScheme + ln.Addr().String() + "#" + fingerprint, requests
}

// The board does not take an agent's answer on trust: it compares each with
// what it asked for, and names an answer that did not arrive as unknown.
func TestRIABoardChecksEveryAnswer(t *testing.T) {
	b := newRIABoard(t)
	ctx := context.Background()
	goodState, _ := json.Marshal(riaState{AgentProtocol: riaProtocol, RelayProtocol: ldrcrypto.ProtocolVersion, TeamSetupProfile: riaTeamSetupProfile, Stage: riaStageFresh})
	host := wizardHost{Version: 1, URL: "https://127.0.0.1:9", Pin: strings.Repeat("ab", 32)}
	raw, line := riaTestLine(t, host, 0x01)
	_, otherLine := riaTestLine(t, host, 0x02)
	js := func(v any) string {
		out, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	// with returns a board connected to an agent that answers one path as told.
	with := func(path string, status int, reply string) *riaConn {
		t.Helper()
		ln, _ := riaFakeAgent(t, b, func(r *http.Request, _ []byte) (int, string) {
			if r.URL.Path == path {
				return status, reply
			}
			return http.StatusOK, string(goodState)
		})
		c, err := riaDial(ctx, ln, b.hc)
		if err != nil {
			t.Fatalf("riaDial: %v", err)
		}
		return c
	}

	// An agent of another protocol number is not dialled past its state.
	old := riaState{AgentProtocol: riaProtocol + 1, RelayProtocol: ldrcrypto.ProtocolVersion, TeamSetupProfile: riaTeamSetupProfile}
	ln, _ := riaFakeAgent(t, b, func(*http.Request, []byte) (int, string) { return http.StatusOK, js(old) })
	if _, err := riaDial(ctx, ln, b.hc); !errors.Is(err, errRIAIncompatible) {
		t.Fatalf("an agent of another protocol: %v", err)
	}
	// Nor is anything dialled without a key.
	if _, err := riaDial(ctx, ln, nil); err == nil {
		t.Fatal("dialled without a host-control key")
	}
	// Something that holds the agent's key and does not speak the agent's
	// protocol name, or speaks an older TLS, gets no request.
	good := func(*http.Request, []byte) (int, string) { return http.StatusOK, string(goodState) }
	ln, asked := riaFakeAgentTLS(t, b, func(c *tls.Config) { c.NextProtos, c.VerifyConnection = nil, nil }, good)
	if _, err := riaDial(ctx, ln, b.hc); err == nil || asked.Load() != 0 {
		t.Fatalf("an agent without the protocol name: %v, %d request(s) sent", err, asked.Load())
	}
	ln, asked = riaFakeAgentTLS(t, b, func(c *tls.Config) {
		c.MinVersion, c.MaxVersion, c.VerifyConnection = tls.VersionTLS12, tls.VersionTLS12, nil
	}, good)
	if _, err := riaDial(ctx, ln, b.hc); err == nil || asked.Load() != 0 {
		t.Fatalf("an agent on TLS 1.2: %v, %d request(s) sent", err, asked.Load())
	}

	// Identity.
	other := host
	other.URL = "https://127.0.0.1:10"
	if _, err := with("/v1/identity", 200, js(other)).Identity(ctx, host.URL, false); !errors.Is(err, errRIAOutcomeUnknown) || !strings.Contains(err.Error(), "another relay identity") {
		t.Fatalf("an answer with another address: %v", err)
	}
	tunnel := wizardHost{Version: 1, URL: "https://relay.example.org/v1/tunnel", Pin: host.Pin, Tunnel: true}
	if _, err := tunnel.origin(); err != nil {
		t.Fatal(err)
	}
	if _, err := with("/v1/identity", 200, js(tunnel)).Identity(ctx, tunnel.URL, false); err == nil || !strings.Contains(err.Error(), "another relay identity") {
		t.Fatalf("an answer with the tunnel flag: %v", err)
	}
	noPin := host
	noPin.Pin = "zz"
	if _, err := with("/v1/identity", 200, js(noPin)).Identity(ctx, host.URL, false); err == nil || !strings.Contains(err.Error(), "another relay identity") {
		t.Fatalf("an answer without a usable pin: %v", err)
	}
	if got, err := with("/v1/identity", 200, js(host)).Identity(ctx, host.URL, false); err != nil || got != host {
		t.Fatalf("a good answer: %+v, %v", got, err)
	}

	// Line.
	wrongID := line
	wrongID.LineID = otherLine.LineID
	if _, _, err := with("/v1/line", 200, js(wrongID)).Line(ctx, raw); !errors.Is(err, errRIAOutcomeUnknown) || !strings.Contains(err.Error(), "staged another line") {
		t.Fatalf("an answer naming another line: %v", err)
	}
	wrongDigest := line
	wrongDigest.Digest = otherLine.Digest
	if _, _, err := with("/v1/line", 200, js(wrongDigest)).Line(ctx, raw); err == nil || !strings.Contains(err.Error(), "staged another line") {
		t.Fatalf("an answer with another digest: %v", err)
	}
	if id, digest, err := with("/v1/line", 200, js(line)).Line(ctx, raw); err != nil || hex.EncodeToString(id) != line.LineID || hex.EncodeToString(digest[:]) != line.Digest {
		t.Fatalf("a good answer: %x %x %v", id, digest, err)
	}
	// What is not a signed line is not sent at all.
	ln, requests := riaFakeAgent(t, b, func(*http.Request, []byte) (int, string) { return http.StatusOK, string(goodState) })
	c, err := riaDial(ctx, ln, b.hc)
	if err != nil {
		t.Fatal(err)
	}
	before := requests.Load()
	if _, _, err := c.Line(ctx, []byte("not a line")); err == nil || requests.Load() != before {
		t.Fatalf("a bad line: %v, %d request(s) sent", err, requests.Load()-before)
	}

	// Finish. The answer is compared with the relay identity and the lines
	// this side asked to confirm; the order they are given in does not matter.
	want := []riaLine{line, otherLine}
	earlier := riaLine{LineID: strings.Repeat("0e", 16), Digest: strings.Repeat("ee", 32)}
	done := riaHandover{Done: true, Relay: host, Confirmed: want, Lines: want}
	partial := riaHandover{Relay: host, Confirmed: want, Lines: []riaLine{line}, Failed: []riaFailure{{LineID: otherLine.LineID, Error: "full"}}}
	finish := func(h riaHandover) (riaHandover, error) {
		t.Helper()
		return with("/v1/finish", 200, js(h)).Finish(ctx, host, []riaLine{otherLine, line})
	}
	if h, err := finish(done); err != nil || !h.Done || h.Relay != host || !riaSameLines(h.Lines, want...) || !riaSameLines(h.Confirmed, want...) {
		t.Fatalf("a good hand-over: %+v, %v", h, err)
	}
	// The relay may hold lines of earlier runs.
	withEarlier := done
	withEarlier.Lines = []riaLine{earlier, line, otherLine}
	if h, err := finish(withEarlier); err != nil || !h.Done || len(h.Lines) != 3 {
		t.Fatalf("a hand-over with a line of an earlier run: %+v, %v", h, err)
	}
	if h, err := finish(partial); err != nil || h.Done || len(h.Failed) != 1 || h.Failed[0].LineID != otherLine.LineID {
		t.Fatalf("an answer with a failed line: %+v, %v", h, err)
	}
	// A line that failed because it is installed with another descriptor is
	// in the store and is not installed as asked.
	overAnother := partial
	overAnother.Lines = []riaLine{line, {LineID: otherLine.LineID, Digest: line.Digest}}
	if h, err := finish(overAnother); err != nil || h.Done {
		t.Fatalf("an answer with a line installed under another descriptor: %+v, %v", h, err)
	}
	var refusal *riaError
	for name, h := range map[string]riaHandover{
		"another relay pin":        func() riaHandover { h := done; h.Relay.Pin = strings.Repeat("cd", 32); return h }(),
		"another relay address":    func() riaHandover { h := done; h.Relay = other; return h }(),
		"the tunnel flag":          func() riaHandover { h := done; h.Relay.Tunnel = true; return h }(),
		"no relay identity":        func() riaHandover { h := done; h.Relay = wizardHost{}; return h }(),
		"a confirmed line missing": func() riaHandover { h := done; h.Confirmed = want[:1]; return h }(),
		"one more line confirmed":  func() riaHandover { h := done; h.Confirmed = []riaLine{earlier, line, otherLine}; return h }(),
		"another descriptor confirmed": func() riaHandover {
			h := done
			h.Confirmed = []riaLine{line, {LineID: otherLine.LineID, Digest: line.Digest}}
			return h
		}(),
		"nothing confirmed":                 func() riaHandover { h := done; h.Confirmed = nil; return h }(),
		"a line confirmed twice":            func() riaHandover { h := done; h.Confirmed = []riaLine{line, line, otherLine}; return h }(),
		"done with a line not installed":    func() riaHandover { h := done; h.Lines = want[:1]; return h }(),
		"done with another descriptor":      func() riaHandover { h := done; h.Lines = overAnother.Lines; return h }(),
		"done with a failed line":           func() riaHandover { h := done; h.Lines = partial.Lines; h.Failed = partial.Failed; return h }(),
		"done and installed and failed":     func() riaHandover { h := done; h.Failed = partial.Failed; return h }(),
		"a line listed twice":               func() riaHandover { h := done; h.Lines = []riaLine{line, line, otherLine}; return h }(),
		"not done and nothing failed":       func() riaHandover { h := partial; h.Failed = nil; return h }(),
		"not done and everything installed": func() riaHandover { h := done; h.Done = false; return h }(),
		"a failure for a line not asked for": func() riaHandover {
			h := partial
			h.Failed = []riaFailure{{LineID: otherLine.LineID, Error: "full"}, {LineID: earlier.LineID, Error: "full"}}
			return h
		}(),
		"a failure reported twice": func() riaHandover {
			h := partial
			h.Failed = []riaFailure{{LineID: otherLine.LineID, Error: "full"}, {LineID: otherLine.LineID, Error: "full"}}
			return h
		}(),
		"a line installed and failed":         func() riaHandover { h := partial; h.Lines = want; return h }(),
		"a line neither installed nor failed": func() riaHandover { h := partial; h.Lines = nil; return h }(),
	} {
		got, err := finish(h)
		if !errors.Is(err, errRIAOutcomeUnknown) || errors.As(err, &refusal) || got.Done || got.Lines != nil {
			t.Errorf("finish answered with %s: %+v, %v", name, got, err)
		}
	}
	// What the board sends: the lines, sorted, and nothing else.
	var sent atomic.Value
	ln, requests = riaFakeAgent(t, b, func(r *http.Request, body []byte) (int, string) {
		if r.URL.Path == "/v1/finish" {
			sent.Store(r.Header.Get("Content-Type") + " " + string(body))
			return http.StatusOK, js(done)
		}
		return http.StatusOK, string(goodState)
	})
	if c, err = riaDial(ctx, ln, b.hc); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Finish(ctx, host, []riaLine{otherLine, line}); err != nil {
		t.Fatal(err)
	}
	if got, wantBody := sent.Load(), "application/json "+js(map[string]any{"lines": want}); got != wantBody {
		t.Fatalf("finish sent %q, want %q", got, wantBody)
	}
	// What cannot be a run is not sent at all.
	before = requests.Load()
	upper := riaLine{LineID: strings.Repeat("AB", 16), Digest: line.Digest}
	for name, try := range map[string]func() error{
		"no relay identity":       func() error { _, err := c.Finish(ctx, wizardHost{}, want); return err },
		"an unusable relay":       func() error { _, err := c.Finish(ctx, noPin, want); return err },
		"no line":                 func() error { _, err := c.Finish(ctx, host, nil); return err },
		"a line twice":            func() error { _, err := c.Finish(ctx, host, []riaLine{line, line}); return err },
		"a line without a digest": func() error { _, err := c.Finish(ctx, host, []riaLine{{LineID: line.LineID}}); return err },
		"a line ID in capitals":   func() error { _, err := c.Finish(ctx, host, []riaLine{upper}); return err },
	} {
		if err := try(); err == nil || riaNeedsReconciling(err) || requests.Load() != before {
			t.Errorf("finish with %s: %v, %d request(s) sent", name, err, requests.Load()-before)
		}
	}
	if got := riaLineOf(bytes.Repeat([]byte{1}, 16), sha256.Sum256(nil)); got.LineID != strings.Repeat("01", 16) || got.Digest != hex.EncodeToString(sha256.New().Sum(nil)) {
		t.Fatalf("riaLineOf: %+v", got)
	}

	// Abort.
	if err := with("/v1/abort", 200, `{"aborted":false}`).Abort(ctx); !errors.Is(err, errRIAOutcomeUnknown) || !strings.Contains(err.Error(), "did not confirm") {
		t.Fatalf("an abort that was not confirmed: %v", err)
	}
	if err := with("/v1/abort", 200, `{"aborted":true}`).Abort(ctx); err != nil {
		t.Fatalf("a confirmed abort: %v", err)
	}

	// Answers that are no answers. For an operation that changes something,
	// only a refusal the agent sends before it has changed anything says
	// "not done"; everything else is an outcome to reconcile.
	if err := with("/v1/abort", 409, `{"error":"stage","message":"not possible"}`).Abort(ctx); !errors.As(err, &refusal) || refusal.Status != 409 || refusal.Code != "stage" || refusal.Message != "not possible" || riaNeedsReconciling(err) {
		t.Fatalf("a refusal: %v", err)
	}
	for code, status := range riaRefusals {
		err := with("/v1/abort", status, js(riaErrorBody{Code: code, Message: "no"})).Abort(ctx)
		if !errors.As(err, &refusal) || refusal.Status != status || refusal.Code != code || riaNeedsReconciling(err) {
			t.Errorf("the refusal %d %s: %v", status, code, err)
		}
	}
	incomplete := with("/v1/finish", 500, `{"error":"incomplete","message":"the store is held"}`)
	if _, err := incomplete.Finish(ctx, host, want); !errors.Is(err, errRIAIncomplete) || errors.Is(err, errRIAOutcomeUnknown) || errors.As(err, &refusal) || !strings.Contains(err.Error(), "the store is held") || !riaNeedsReconciling(err) {
		t.Fatalf("an operation the agent did not complete: %v", err)
	}
	for name, answer := range map[string]struct {
		status int
		reply  string
	}{
		"an error without a code":            {500, `oops`},
		"an internal error":                  {500, `{"error":"internal","message":"the disk"}`},
		"a code this board does not know":    {409, `{"error":"something-new","message":"x"}`},
		"a refusal with another status":      {500, `{"error":"stage","message":"x"}`},
		"busy with another status":           {409, `{"error":"busy","message":"x"}`},
		"incomplete with a refusal's status": {409, `{"error":"incomplete","message":"x"}`},
		"an answer that is not JSON":         {200, `oops`},
		"an answer over 1 MiB":               {200, `{"aborted":true,"pad":"` + strings.Repeat("a", riaMaxReply) + `"}`},
		"an abort that was not confirmed":    {200, `{"aborted":false}`},
	} {
		err := with("/v1/abort", answer.status, answer.reply).Abort(ctx)
		if !errors.Is(err, errRIAOutcomeUnknown) || errors.Is(err, errRIAIncomplete) || errors.As(err, &refusal) || !riaNeedsReconciling(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := with("/v1/abort", 500, `oops`).Abort(ctx); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("an error without a code: %v", err)
	}
	if err := with("/v1/abort", 200, `oops`).Abort(ctx); err == nil || !strings.Contains(err.Error(), "cannot be read") {
		t.Fatalf("an answer that is not JSON: %v", err)
	}
	if err := with("/v1/abort", 200, `{"aborted":true,"pad":"`+strings.Repeat("a", riaMaxReply)+`"}`).Abort(ctx); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("an answer over 1 MiB: %v", err)
	}
	if riaNeedsReconciling(nil) || riaNeedsReconciling(errors.New("something else")) || riaNeedsReconciling(&riaError{Status: 409, Code: "stage"}) {
		t.Fatal("riaNeedsReconciling is true for an error that leaves nothing to reconcile")
	}
	// Reading the state changes nothing, so there is no outcome to be unknown
	// about: a state that cannot be had is an error and no more.
	stateAfterDial := func(status int, reply string) *riaConn {
		t.Helper()
		var asked atomic.Int32
		ln, _ := riaFakeAgent(t, b, func(*http.Request, []byte) (int, string) {
			if asked.Add(1) == 1 {
				return http.StatusOK, string(goodState)
			}
			return status, reply
		})
		c, err := riaDial(ctx, ln, b.hc)
		if err != nil {
			t.Fatalf("riaDial: %v", err)
		}
		return c
	}
	if _, err := stateAfterDial(500, `{"error":"internal","message":"a staged file"}`).State(ctx); !errors.As(err, &refusal) || refusal.Code != "internal" || riaNeedsReconciling(err) {
		t.Fatalf("a state the agent could not give: %v", err)
	}
	for name, answer := range map[string]struct {
		status int
		reply  string
	}{
		"an error without a code":    {500, `oops`},
		"an answer that is not JSON": {200, `oops`},
	} {
		if _, err := stateAfterDial(answer.status, answer.reply).State(ctx); err == nil || riaNeedsReconciling(err) || errors.As(err, &refusal) {
			t.Errorf("a state answered with %s: %v", name, err)
		}
	}
	// A request that was sent and never answered: the outcome is unknown.
	if err := with("/v1/abort", 0, "").Abort(ctx); !errors.Is(err, errRIAOutcomeUnknown) || !strings.Contains(err.Error(), "no answer arrived") {
		t.Fatalf("a request without an answer: %v", err)
	}
	if _, err := with("/v1/finish", 0, "").Finish(ctx, host, want); !errors.Is(err, errRIAOutcomeUnknown) {
		t.Fatalf("a finish without an answer: %v", err)
	}
	// The same when the caller gives up while waiting, and when the vault locks.
	slow := func() *riaConn {
		ln, _ := riaFakeAgent(t, b, func(r *http.Request, _ []byte) (int, string) {
			if r.URL.Path == "/v1/finish" {
				time.Sleep(3 * time.Second)
				return 0, ""
			}
			return http.StatusOK, string(goodState)
		})
		c, err := riaDial(ctx, ln, b.hc)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c = slow()
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	begun := time.Now()
	if _, err := c.Finish(short, host, want); !errors.Is(err, errRIAOutcomeUnknown) || !errors.Is(err, context.DeadlineExceeded) || time.Since(begun) > 2*time.Second {
		t.Fatalf("a finish given up on: %v after %s", err, time.Since(begun))
	}
	c = slow()
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = b.session.Lock(context.Background())
	}()
	begun = time.Now()
	if _, err := c.Finish(ctx, host, want); !errors.Is(err, errRIAOutcomeUnknown) || !errors.Is(err, ldrvault.ErrLocked) || time.Since(begun) > 2*time.Second {
		t.Fatalf("a finish while the vault locks: %v after %s", err, time.Since(begun))
	}
}
