package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
	"github.com/apology-is-policy/yip/ldrvault"
)

// Everything here runs in temporary folders on loopback, with a vault made for
// the test. No real host and no real key is touched.

var riaTestPassword = []byte("a test password, long enough")

// riaShortDir returns a private folder with a short path. The relay's local
// admin socket lies inside the workspace, and a Unix socket's path is limited
// to about a hundred bytes.
func riaShortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ria")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// The tests do not depend on where they are run. A test run on a CI runner
// lies in the control group of a service, and so does every relay it starts,
// which the agent rightly does not pause. So in the tests the agent reads no
// control-group record, unless a test plants one or, where a service manager
// is at hand, asks for the system's own. This holds in the helper processes
// as well, which are this same executable.
func init() {
	riaControlGroups = func(int) (string, error) { return "", nil }
}

// riaBoard is an administrator: an admin vault with one host-control key.
type riaBoard struct {
	session *ldrvault.Session
	hc      ldrvault.HostControl
	owner   string
}

func newRIABoard(t *testing.T) *riaBoard {
	t.Helper()
	s, err := ldrvault.Create(filepath.Join(t.TempDir(), "admin.yipvault"), ldrvault.RoleAdmin, riaTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Lock(context.Background()) })
	var ref ldrvault.HostRef
	var pub ldrcrypto.PublicKey
	if err := s.Update(func(tx *ldrvault.Tx) (err error) {
		ref, pub, err = tx.NewHostControl()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	hc, err := s.HostControl(ref)
	if err != nil {
		t.Fatal(err)
	}
	return &riaBoard{session: s, hc: hc, owner: riaOwnerPrefix + hex.EncodeToString(pub.Bytes)}
}

func riaTestTimes() riaTimes {
	t := riaDefaultTimes()
	t.RelayUp = 20 * time.Second
	t.Drain = 2 * time.Second
	return t
}

// riaRunning is an agent started inside the test.
type riaRunning struct {
	t      *testing.T
	ws     string
	line   string // as the board is given it
	addr   string
	out    *riaOutput
	done   chan error
	cancel context.CancelFunc
}

type riaOutput struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *riaOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}
func (o *riaOutput) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

// startRIA starts an agent on loopback and waits until it listens. change may
// adjust its options first.
func startRIA(t *testing.T, ws, owner string, change func(*riaOpts)) *riaRunning {
	t.Helper()
	r, err := tryStartRIA(t, ws, owner, change)
	if err != nil {
		t.Fatalf("the agent did not start: %v", err)
	}
	return r
}

func tryStartRIA(t *testing.T, ws, owner string, change func(*riaOpts)) (*riaRunning, error) {
	t.Helper()
	ready := make(chan riaReady, 1)
	o := riaOpts{Workspace: ws, Owner: owner, Address: "127.0.0.1:1", Listen: "127.0.0.1:0", Times: riaTestTimes(), Ready: ready}
	if change != nil {
		change(&o)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &riaRunning{t: t, ws: ws, out: &riaOutput{}, done: make(chan error, 1), cancel: cancel}
	go func() { r.done <- riaRun(ctx, o, r.out) }()
	select {
	case rd := <-ready:
		r.addr = rd.Addr
		_, fp, _ := strings.Cut(rd.Line, "#")
		r.line = riaScheme + rd.Addr + "#" + fp
	case err := <-r.done:
		cancel()
		if err == nil {
			err = errors.New("the agent ended before it listened")
		}
		// What a refused start said is in r.out.
		return r, err
	case <-time.After(40 * time.Second):
		cancel()
		return r, errors.New("the agent did not listen within 40 s")
	}
	t.Cleanup(func() { r.stop() })
	return r, nil
}

// stop ends the agent as a signal would and waits for it.
func (r *riaRunning) stop() error {
	r.cancel()
	select {
	case err := <-r.done:
		r.done <- err
		return err
	case <-time.After(15 * time.Second):
		r.t.Error("the agent did not stop")
		return errors.New("timeout")
	}
}

// wait waits for the agent to end by itself.
func (r *riaRunning) wait(d time.Duration) error {
	r.t.Helper()
	select {
	case err := <-r.done:
		r.done <- err
		return err
	case <-time.After(d):
		r.t.Fatalf("the agent did not end within %s; it said:\n%s", d, r.out.String())
		return nil
	}
}

func (r *riaRunning) dial(b *riaBoard) *riaConn {
	r.t.Helper()
	c, err := riaDial(context.Background(), r.line, b.hc)
	if err != nil {
		r.t.Fatalf("riaDial: %v", err)
	}
	return c
}

// riaRefused requires a refusal by the agent with this status and code.
func riaRefused(t *testing.T, what string, err error, status int, code string) {
	t.Helper()
	var re *riaError
	if !errors.As(err, &re) {
		t.Fatalf("%s: got %v, want the agent's refusal %d %s", what, err, status, code)
	}
	if re.Status != status || re.Code != code {
		t.Fatalf("%s: refused with %d %s (%s), want %d %s", what, re.Status, re.Code, re.Message, status, code)
	}
}

// riaFreeAddr returns a loopback address nothing listens on at this moment.
func riaFreeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// riaTestLine makes a root-signed creation descriptor for a relay identity.
func riaTestLine(t *testing.T, host wizardHost, tag byte) (raw []byte, line riaLine) {
	t.Helper()
	origin, err := host.origin()
	if err != nil {
		t.Fatal(err)
	}
	r1, _ := ldrcrypto.GenerateEd25519Key()
	r2, _ := ldrcrypto.GenerateECDSAP256Key()
	signed, err := ldrcrypto.SignCreationDescriptor(r1, ldrcrypto.CreationDescriptor{
		Version:     1,
		LineID:      bytes.Repeat([]byte{tag}, 16),
		Generation:  1,
		RootKeys:    []ldrcrypto.PublicKey{r1.PublicKey(), r2.PublicKey()},
		RelayOrigin: origin,
		Profile:     ldrcrypto.ProfileV1(),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err = signed.MarshalCanonical()
	if err != nil {
		t.Fatal(err)
	}
	_, cd, _, _, err := ldrcrypto.VerifyCreationDescriptor(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, riaLine{LineID: hex.EncodeToString(bytes.Repeat([]byte{tag}, 16)), Digest: hex.EncodeToString(cd[:])}
}

func TestRIAParsesOwnerAndLine(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	good := riaOwnerPrefix + hex.EncodeToString(pub)
	if got, err := riaParseOwner(" " + good + "\n"); err != nil || !bytes.Equal(got, pub) {
		t.Fatalf("a whole key: %x, %v", got, err)
	}
	for name, s := range map[string]string{
		"no prefix":      hex.EncodeToString(pub),
		"another prefix": "yip-ria:" + hex.EncodeToString(pub),
		"cut short":      good[:len(good)-2],
		"too long":       good + "00",
		"shortened":      riaOwnerPrefix + "9f3c51d2…a07e",
		"not hex":        riaOwnerPrefix + strings.Repeat("zz", 32),
		"empty":          "",
	} {
		if _, err := riaParseOwner(s); err == nil {
			t.Errorf("%s: accepted %q", name, s)
		}
	}

	fp := strings.Repeat("ab", 32)
	addr, pin, err := riaParseLine("  yip-ria://rhel-build:8443#" + fp + "\n")
	if err != nil || addr != "rhel-build:8443" || hex.EncodeToString(pin[:]) != fp {
		t.Fatalf("a whole line: %q %x %v", addr, pin, err)
	}
	if addr, _, err := riaParseLine("yip-ria://[::1]:8443#" + fp); err != nil || addr != "[::1]:8443" {
		t.Fatalf("an IPv6 address: %q %v", addr, err)
	}
	for name, s := range map[string]string{
		"another scheme":      "https://rhel-build:8443#" + fp,
		"no scheme":           "rhel-build:8443#" + fp,
		"no fingerprint":      "yip-ria://rhel-build:8443",
		"a short fingerprint": "yip-ria://rhel-build:8443#" + fp[:62],
		"a shortened one":     "yip-ria://rhel-build:8443#b41e77a0…3c96",
		"no port":             "yip-ria://rhel-build#" + fp,
		"a port that is text": "yip-ria://rhel-build:https#" + fp,
		"a path":              "yip-ria://rhel-build:8443/x#" + fp,
		"a user":              "yip-ria://me@rhel-build:8443#" + fp,
		"no host":             "yip-ria://:8443#" + fp,
	} {
		if _, _, err := riaParseLine(s); err == nil {
			t.Errorf("%s: accepted %q", name, s)
		}
	}
}

// The agent's key and its owner are one file, made once. A later start with
// another owner is refused and changes nothing.
func TestRIAIdentityIsMadeOnceWithItsOwner(t *testing.T) {
	ws := riaShortDir(t)
	a, b := newRIABoard(t), newRIABoard(t)

	first := startRIA(t, ws, a.owner, nil)
	if !strings.Contains(first.out.String(), "Accepting one administrator: "+a.owner) || !strings.Contains(first.out.String(), "yip-ria://127.0.0.1:1#") {
		t.Fatalf("the agent said:\n%s", first.out.String())
	}
	path := filepath.Join(riaAgentDir(ws), "identity")
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("identity file: %v, mode %v", err, fi.Mode())
	}
	before, _ := os.ReadFile(path)
	if err := first.stop(); err != nil {
		t.Fatalf("stopping: %v", err)
	}

	// Another owner on the same folder: refused, and the file is untouched.
	if _, err := tryStartRIA(t, ws, b.owner, nil); err == nil || !strings.Contains(err.Error(), "accepts another administrator") {
		t.Fatalf("a start with another owner: %v", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("a refused start changed the identity file")
	}
	// The same owner again: the same agent, with the same line.
	second := startRIA(t, ws, a.owner, nil)
	if first.line[strings.Index(first.line, "#"):] != second.line[strings.Index(second.line, "#"):] {
		t.Fatal("a restart changed the agent's fingerprint")
	}
	second.stop()

	// An identity file others can read is not used.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := tryStartRIA(t, ws, a.owner, nil); err == nil {
		t.Fatal("an identity file readable by others was used")
	}
	os.Chmod(path, 0o600)
	// Nor is something that is not an identity.
	otherVersion := strings.Replace(string(before), `"v":1`, `"v":2`, 1)
	if otherVersion == string(before) {
		t.Fatalf("the identity file has no version to change: %s", before)
	}
	for _, junk := range []string{"", "{}", otherVersion, `{"v":1,"agent_key":"zz","owner":"zz"}`, string(before) + "x"} {
		if err := os.WriteFile(path, []byte(junk), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := tryStartRIA(t, ws, a.owner, nil); err == nil {
			t.Fatalf("started with %q as its identity", junk)
		}
	}
}

// A first start that was killed before its identity file had a name leaves
// nothing a different owner would have to respect.
func TestRIAFirstStartKilledBeforeTheIdentityIsLinked(t *testing.T) {
	ws := riaShortDir(t)
	a, b := newRIABoard(t), newRIABoard(t)
	link := riaLinkIdentity
	riaLinkIdentity = func(string, string) error { return errors.New("killed here") }
	_, err := tryStartRIA(t, ws, a.owner, nil)
	riaLinkIdentity = link
	if err == nil {
		t.Fatal("the agent started without an identity file")
	}
	if _, err := os.Stat(filepath.Join(riaAgentDir(ws), "identity")); !os.IsNotExist(err) {
		t.Fatalf("an identity file exists after the failed start: %v", err)
	}
	// A scratch file as a dead process would leave it.
	if err := os.WriteFile(filepath.Join(riaAgentDir(ws), riaIdentityTmp+"0011223344556677"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := startRIA(t, ws, b.owner, nil)
	if !strings.Contains(r.out.String(), b.owner) {
		t.Fatal("the next start did not take its own owner")
	}
	entries, _ := os.ReadDir(riaAgentDir(ws))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), riaIdentityTmp) {
			t.Fatalf("a scratch file was left: %s", e.Name())
		}
	}
}

// riaRawClient is a TLS client configuration made by hand, for the cases the
// board's own code never produces.
func riaRawClient(t *testing.T, key ed25519.PrivateKey, pin string, change func(*tls.Config)) *tls.Config {
	t.Helper()
	cert, err := riaSelfSigned(key, "test", x509.ExtKeyUsageClientAuth)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := hex.DecodeString(pin)
	cfg := riaClientTLS(cert, [sha256.Size]byte(raw))
	if change != nil {
		change(cfg)
	}
	return cfg
}

// riaRawState sends GET /v1/state over a connection made with cfg and returns
// the HTTP status, or an error if no answer came.
func riaRawState(addr string, cfg *tls.Config) (int, tls.ConnectionState, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: cfg}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		return 0, tls.ConnectionState{}, err
	}
	defer c.Close()
	tc := c.(*tls.Conn)
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	req, _ := http.NewRequest(http.MethodGet, "https://agent/v1/state", nil)
	req.Close = true
	if err := req.Write(c); err != nil {
		return 0, tc.ConnectionState(), err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), req)
	if err != nil {
		return 0, tc.ConnectionState(), err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, tc.ConnectionState(), nil
}

// Who gets in: the owner's key, over TLS 1.3, with the protocol name, in a
// full handshake. Everyone and everything else gets no answer.
func TestRIATransportAcceptsOnlyItsOwner(t *testing.T) {
	ws := riaShortDir(t)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	owner := riaOwnerPrefix + hex.EncodeToString(key.Public().(ed25519.PublicKey))
	r := startRIA(t, ws, owner, nil)
	_, pin, _ := strings.Cut(r.line, "#")

	// The owner.
	status, cs, err := riaRawState(r.addr, riaRawClient(t, key, pin, nil))
	if err != nil || status != http.StatusOK {
		t.Fatalf("the owner: status %d, %v", status, err)
	}
	if cs.Version != tls.VersionTLS13 || cs.NegotiatedProtocol != riaALPN || cs.DidResume {
		t.Fatalf("the owner's connection: %+v", cs)
	}

	// Another key, however good the rest is.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if status, _, err := riaRawState(r.addr, riaRawClient(t, other, pin, nil)); err == nil {
		t.Fatalf("another key got an answer: %d", status)
	}
	// No client key at all.
	if status, _, err := riaRawState(r.addr, riaRawClient(t, key, pin, func(c *tls.Config) { c.Certificates = nil })); err == nil {
		t.Fatalf("a client without a key got an answer: %d", status)
	}
	// The owner's key, offering no protocol name. Go's server completes that
	// handshake, so the agent has to refuse it itself.
	noName := riaRawClient(t, key, pin, func(c *tls.Config) {
		c.NextProtos = nil
		c.VerifyConnection = nil
	})
	if status, _, err := riaRawState(r.addr, noName); err == nil {
		t.Fatalf("a client offering no protocol name got an answer: %d", status)
	}
	// Another protocol name.
	otherName := riaRawClient(t, key, pin, func(c *tls.Config) {
		c.NextProtos = []string{"h2", "http/1.1"}
		c.VerifyConnection = nil
	})
	if status, _, err := riaRawState(r.addr, otherName); err == nil {
		t.Fatalf("a client offering another protocol name got an answer: %d", status)
	}
	// TLS 1.2.
	old := riaRawClient(t, key, pin, func(c *tls.Config) {
		c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		c.VerifyConnection = nil
	})
	if status, _, err := riaRawState(r.addr, old); err == nil {
		t.Fatalf("a TLS 1.2 client got an answer: %d", status)
	}
	// Plain HTTP on the port.
	if conn, err := net.DialTimeout("tcp", r.addr, 5*time.Second); err == nil {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprint(conn, "GET /v1/state HTTP/1.1\r\nHost: agent\r\n\r\n")
		if resp, err := http.ReadResponse(bufio.NewReader(conn), nil); err == nil {
			t.Fatalf("plain HTTP got an answer: %d", resp.StatusCode)
		}
		conn.Close()
	}

	// A client that keeps sessions is still given a full handshake every time:
	// the agent hands out no tickets.
	keeps := riaRawClient(t, key, pin, func(c *tls.Config) { c.ClientSessionCache = tls.NewLRUClientSessionCache(4) })
	for i := 0; i < 3; i++ {
		status, cs, err := riaRawState(r.addr, keeps)
		if err != nil || status != http.StatusOK || cs.DidResume {
			t.Fatalf("connection %d of a client with a session cache: status %d, resumed %v, %v", i+1, status, cs.DidResume, err)
		}
	}

	// The board refuses an agent whose key is not the pasted one.
	wrongPin := strings.Repeat("00", 32)
	if _, _, err := riaRawState(r.addr, riaRawClient(t, key, wrongPin, nil)); err == nil || !strings.Contains(err.Error(), errRIAWrongAgent.Error()) {
		t.Fatalf("a wrong pin on the board: %v", err)
	}
	// After all of that the owner still gets in: nothing was used up.
	if status, _, err := riaRawState(r.addr, riaRawClient(t, key, pin, nil)); err != nil || status != http.StatusOK {
		t.Fatalf("the owner afterwards: %d, %v", status, err)
	}
}

// The same with the keys where they will be: the host-control key in an admin
// vault, which signs the handshake and nothing else.
func TestRIABoardConnectsWithAVaultKey(t *testing.T) {
	ws := riaShortDir(t)
	board, stranger := newRIABoard(t), newRIABoard(t)
	r := startRIA(t, ws, board.owner, nil)

	c := r.dial(board)
	st, err := c.State(context.Background())
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	if st.AgentProtocol != riaProtocol || st.RelayProtocol != ldrcrypto.ProtocolVersion || st.TeamSetupProfile != riaTeamSetupProfile || st.Stage != riaStageFresh || st.RelayRunning || st.Relay != nil || len(st.Installed) != 0 || len(st.Staged) != 0 {
		t.Fatalf("a fresh agent's state: %+v", st)
	}
	// Another administrator's vault key does not get in.
	if _, err := riaDial(context.Background(), r.line, stranger.hc); err == nil {
		t.Fatal("another administrator's key was accepted")
	}
	// A line with another fingerprint: this is not the agent that was pasted.
	wrong := riaScheme + r.addr + "#" + strings.Repeat("11", 32)
	if _, err := riaDial(context.Background(), wrong, board.hc); !errors.Is(err, errRIAWrongAgent) {
		t.Fatalf("a line with another fingerprint: %v", err)
	}
	// Nobody listening.
	if _, err := riaDial(context.Background(), riaScheme+riaFreeAddr(t)+"#"+strings.Repeat("11", 32), board.hc); err == nil {
		t.Fatal("dialled an address nothing listens on")
	}
	// Once the vault is locked the key signs nothing, and the reason is given
	// as the lock and not as a failed handshake.
	if err := board.session.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.State(context.Background()); !errors.Is(err, ldrvault.ErrLocked) {
		t.Fatalf("State with a locked vault: %v", err)
	}
}

// The numbers a board and an agent compare, and what they stand for.
func TestRIACompatibilityIsDecidedByWhatTheOtherEndCanDo(t *testing.T) {
	// Profile 1 promises a relay-quoted pairing deadline with a ceiling of 48
	// hours. If either goes, the number has to change with it.
	if riaTeamSetupProfile != 1 || ldrrelay.MaxPairTTL != 48*time.Hour {
		t.Fatalf("profile %d with a pairing ceiling of %s", riaTeamSetupProfile, ldrrelay.MaxPairTTL)
	}
	var sc *ldrrelay.SessionClient
	_ = sc.PairDeadline // the relay-quoted deadline exists in this build
	good := riaState{AgentProtocol: riaProtocol, RelayProtocol: ldrcrypto.ProtocolVersion, TeamSetupProfile: riaTeamSetupProfile, Build: "ci"}
	if err := riaCompatible(good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*riaState){
		"another agent protocol": func(s *riaState) { s.AgentProtocol++ },
		"another relay protocol": func(s *riaState) { s.RelayProtocol++ },
		"an older relay profile": func(s *riaState) { s.TeamSetupProfile-- },
		"a newer relay profile":  func(s *riaState) { s.TeamSetupProfile++ },
	} {
		s := good
		change(&s)
		if err := riaCompatible(s); !errors.Is(err, errRIAIncompatible) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The build stamp decides nothing.
	other := good
	other.Build, other.Revision = "another build", "abcdef"
	if err := riaCompatible(other); err != nil {
		t.Fatalf("a different build stamp was refused: %v", err)
	}
}

// riaRelayHelpers are the relay processes the tests started, to stop them.
var riaRelayHelpers struct {
	sync.Mutex
	cmds []*exec.Cmd
}

// useHelperRelay makes the agent start this test binary as the relay.
func useHelperRelay(t *testing.T) {
	t.Helper()
	orig := riaRelayCommand
	riaRelayCommand = func(serveArgs []string) (*exec.Cmd, error) {
		args, err := json.Marshal(serveArgs)
		if err != nil {
			return nil, err
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestRIAHelperRelay$")
		cmd.Env = append(os.Environ(), "YIP_RIA_HELPER=1", "YIP_RIA_HELPER_ARGS="+string(args))
		riaRelayHelpers.Lock()
		riaRelayHelpers.cmds = append(riaRelayHelpers.cmds, cmd)
		riaRelayHelpers.Unlock()
		return cmd, nil
	}
	t.Cleanup(func() {
		riaRelayCommand = orig
		stopHelperRelays()
	})
}

// stopHelperRelays stops every relay a test started and waits until each has
// ended, as a reboot would.
func stopHelperRelays() {
	riaRelayHelpers.Lock()
	cmds := riaRelayHelpers.cmds
	riaRelayHelpers.cmds = nil
	riaRelayHelpers.Unlock()
	for _, cmd := range cmds {
		if cmd.Process == nil {
			continue
		}
		_ = cmd.Process.Signal(syscall.SIGTERM)
		for i := 0; i < 100; i++ {
			if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		_ = cmd.Process.Kill()
	}
}

// riaStandInRelay stands for a relay in a process of its own: it answers on a
// folder's local admin socket as a relay of this build does, and serves
// nothing. how says in what it differs from a relay that can be paused:
//
//   - "polite" ends when it is asked to stop.
//   - "stubborn" says yes to the request and goes on serving.
//   - "lingers" says yes, stops answering, and its process stays.
//   - "restarted" says yes and ends once another stand-in answers in its
//     place, as a relay does that a service manager starts again. The next
//     one is "polite", or what YIP_RIA_STANDIN_NEXT says.
//   - "silent" ends on the request without answering it.
//   - "refuses" answers the request as a relay does that its launcher keeps.
//   - "garbled" answers the request with HTTP 200 and half a receipt, and
//     then ends; "garbled-stays" answers the same and goes on serving.
//   - "error" answers the request with HTTP 500 and then ends; "error-stays"
//     answers the same and goes on serving.
//   - "fickle" reports another instance every time it is asked.
//   - "old" answers as a relay of a build before the request to stop existed.
//   - "by-hand" reports that this build's launcher did not start it.
//   - "liar" reports another process than its own.
//
// With YIP_RIA_STANDIN_INSTANCE set it reports that instance, as a process
// would that passes itself off as a relay that ran before it.
//
// It handles no signal, so one that is sent a stop signal ends, and a test
// that finds it running knows that none was sent. It ends in any case when the
// test run that started it is gone.
func riaStandInRelay(sock, how string) {
	ln, err := net.Listen("unix", sock)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	// The test run is this process's parent, or, for a stand-in that another
	// stand-in started, the process named in the environment.
	alive := func() bool { return true }
	if owner, err := strconv.Atoi(os.Getenv("YIP_RIA_STANDIN_OWNER")); err == nil {
		alive = func() bool { return syscall.Kill(owner, 0) == nil }
	} else {
		parent := os.Getppid()
		alive = func() bool { return os.Getppid() == parent }
	}
	go func() {
		for alive() {
			time.Sleep(200 * time.Millisecond)
		}
		os.Exit(3)
	}()
	var asked atomic.Int32
	instance := func() string {
		if fixed := os.Getenv("YIP_RIA_STANDIN_INSTANCE"); fixed != "" {
			return fixed
		}
		n := int32(0)
		if how == "fickle" {
			n = asked.Add(1)
		}
		return fmt.Sprintf("%016x%016x", os.Getpid(), n)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/v1/status", func(w http.ResponseWriter, _ *http.Request) {
		st := map[string]any{"lines": []any{}, "pid": os.Getpid(), "launch": "detached", "instance": instance()}
		switch how {
		case "old":
			st = map[string]any{"lines": []any{}}
		case "by-hand":
			st["launch"] = ""
		case "liar":
			st["pid"] = os.Getppid()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)
	})
	mux.HandleFunc("/admin/v1/stop", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Instance string `json:"instance"`
		}
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&req) != nil || req.Instance != instance() {
			http.Error(w, "the running relay differs from the reviewed instance", http.StatusConflict)
			return
		}
		switch how {
		case "old", "by-hand", "refuses":
			http.Error(w, "this relay is managed by its launcher", http.StatusConflict)
			return
		case "silent":
			os.Exit(0)
		case "garbled", "garbled-stays", "error", "error-stays":
			if strings.HasPrefix(how, "garbled") {
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"ok":true,"pid":%d,"inst`, os.Getpid())
			} else {
				http.Error(w, "something went wrong", http.StatusInternalServerError)
			}
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			if !strings.HasSuffix(how, "-stays") {
				go func() {
					// Once the answer is on its way.
					time.Sleep(50 * time.Millisecond)
					os.Exit(0)
				}()
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if how == "short-receipt" {
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		} else {
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "pid": os.Getpid(), "instance": req.Instance})
		}
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		go func() {
			// Once the answer is on its way.
			time.Sleep(50 * time.Millisecond)
			switch how {
			case "stubborn":
			case "lingers":
				_ = ln.Close()
			case "restarted":
				_ = ln.Close()
				next := exec.Command(os.Args[0], "-test.run=^TestRIAHelperRelay$")
				how := "polite"
				if as := os.Getenv("YIP_RIA_STANDIN_NEXT"); as != "" {
					how = as
				}
				next.Env = append(os.Environ(), "YIP_RIA_STANDIN="+how, "YIP_RIA_STANDIN_NEXT=", fmt.Sprintf("YIP_RIA_STANDIN_OWNER=%d", os.Getppid()))
				if err := next.Start(); err != nil {
					fmt.Fprintln(os.Stderr, err)
					os.Exit(2)
				}
				// This one ends only when the next one answers, so the socket
				// is never quiet while this process is gone.
				for {
					if c, err := net.Dial("unix", sock); err == nil {
						_ = c.Close()
						os.Exit(0)
					}
					time.Sleep(10 * time.Millisecond)
				}
			default:
				os.Exit(0)
			}
		}()
	})
	_ = http.Serve(ln, mux)
	select {}
}

// TestRIAHelperRelay is not a test. Started by useHelperRelay, it is the
// relay: `yip relay serve …` with the arguments the agent chose.
func TestRIAHelperRelay(t *testing.T) {
	if os.Getenv("YIP_RIA_HELPER") != "1" {
		t.Skip("only as a helper process")
	}
	if how := os.Getenv("YIP_RIA_STANDIN"); how != "" {
		riaStandInRelay(os.Getenv("YIP_RIA_STANDIN_SOCK"), how)
	}
	var args []string
	if err := json.Unmarshal([]byte(os.Getenv("YIP_RIA_HELPER_ARGS")), &args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	// The relay is detached, as it has to be. If the test run that started it
	// dies without stopping it, nobody else will, so it stops itself. The test
	// run is this process's parent, or, for a relay that a helper agent
	// started, the process named in the environment.
	alive := func() bool { return true }
	if owner, err := strconv.Atoi(os.Getenv("YIP_RIA_HELPER_OWNER")); err == nil {
		alive = func() bool { return syscall.Kill(owner, 0) == nil }
	} else {
		parent := os.Getppid()
		alive = func() bool { return os.Getppid() == parent }
	}
	go func() {
		for alive() {
			time.Sleep(500 * time.Millisecond)
		}
		os.Exit(3)
	}()
	if err := RelayCLI(args, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}
