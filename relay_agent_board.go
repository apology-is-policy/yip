package main

// The board's side of the agent's transport. Codex's board calls these
// between its own steps; nothing here starts a program or decides anything
// about a line.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
	"github.com/apology-is-policy/yip/ldrvault"
)

// riaError is a refusal the agent sent: the request was understood and not
// carried out, and nothing in the folder changed. For a changing operation it
// is only ever one of the refusals in riaRefusals; any other answer is an
// outcome that has to be reconciled, and comes as one of the errors below.
type riaError struct {
	Status  int
	Code    string
	Message string
}

func (e *riaError) Error() string {
	return fmt.Sprintf("the agent refused (%s): %s", e.Code, e.Message)
}

// riaRefusals are the answers that mean "not carried out, nothing changed",
// each with the status it comes with. The agent sends each of them before it
// has changed anything.
var riaRefusals = map[string]int{
	"bad-request":   http.StatusBadRequest,
	"invalid-line":  http.StatusBadRequest,
	"not-found":     http.StatusNotFound,
	"method":        http.StatusMethodNotAllowed,
	"stage":         http.StatusConflict,
	"other-address": http.StatusConflict,
	"other-relay":   http.StatusConflict,
	"line-exists":   http.StatusConflict,
	"too-many":      http.StatusConflict,
	"bad-staged":    http.StatusConflict,
	"other-lines":   http.StatusConflict,
	"too-large":     http.StatusRequestEntityTooLarge,
	"busy":          http.StatusServiceUnavailable,
}

// riaCodeIncomplete is the agent's own word that it accepted an operation and
// did not complete it.
const riaCodeIncomplete = "incomplete"

var (
	// errRIAOutcomeUnknown reports a changing request that was sent and whose
	// outcome this side cannot tell: no answer arrived, or the answer was not
	// one to rely on (not readable, too large, not consistent with what was
	// asked, or an error that is not a refusal). The agent may have acted.
	// Ask its State and reconcile; every operation is safe to send again, and
	// after Finish the relay is tried first.
	errRIAOutcomeUnknown = errors.New("yip-ria: the request was sent and its outcome is unknown")
	// errRIAIncomplete reports the agent's own word that it accepted Finish
	// and did not complete it. The run is past the point of no return: State
	// reports the stage committing and the confirmed lines, and Finish with
	// the same lines goes on where it stopped.
	errRIAIncomplete = errors.New("yip-ria: the agent accepted the request and did not complete it")
	// errRIAIncompatible reports an agent of another protocol number, or one
	// that would start a relay this board cannot work with.
	errRIAIncompatible = errors.New("yip-ria: the agent on the host is not compatible with this Switchboard")
)

const riaMaxReply = 1 << 20

// riaConn is a board's way to one agent. It holds no open connection: every
// request makes its own, with a full handshake in which both keys are checked
// against the same two pins. A reconnection is therefore never a shortcut.
type riaConn struct {
	addr  string
	pin   [sha256.Size]byte
	hc    ldrvault.HostControl
	times riaTimes
}

// riaDial reads the line the agent printed, connects once, and requires an
// agent this board can work with. hc is the host-control key from the admin
// vault; its private key stays there.
func riaDial(ctx context.Context, line string, hc ldrvault.HostControl) (*riaConn, error) {
	addr, pin, err := riaParseLine(line)
	if err != nil {
		return nil, err
	}
	if hc == nil {
		return nil, errors.New("yip-ria: no host-control key")
	}
	c := &riaConn{addr: addr, pin: pin, hc: hc, times: riaDefaultTimes()}
	st, err := c.State(ctx)
	if err != nil {
		return nil, err
	}
	if err := riaCompatible(st); err != nil {
		return nil, err
	}
	return c, nil
}

// riaCompatible decides by what the other end says it can do, never by its
// build stamp.
func riaCompatible(st riaState) error {
	switch {
	case st.AgentProtocol != riaProtocol:
		return fmt.Errorf("%w: agent protocol %d, this Switchboard speaks %d", errRIAIncompatible, st.AgentProtocol, riaProtocol)
	case st.RelayProtocol != ldrcrypto.ProtocolVersion:
		return fmt.Errorf("%w: its relay speaks protocol %d, this Switchboard %d", errRIAIncompatible, st.RelayProtocol, ldrcrypto.ProtocolVersion)
	case st.TeamSetupProfile != riaTeamSetupProfile:
		return fmt.Errorf("%w: its relay has team setup profile %d, this Switchboard needs %d", errRIAIncompatible, st.TeamSetupProfile, riaTeamSetupProfile)
	}
	return nil
}

// connect makes one connection and finishes its handshake. The connection is
// closed when ctx ends or when the vault session that holds the host-control
// key begins to lock.
func (c *riaConn) connect(ctx context.Context) (*tls.Conn, func(), error) {
	cert, err := c.hc.TLSCertificate()
	if err != nil {
		return nil, nil, err
	}
	d := net.Dialer{Timeout: c.times.Handshake}
	raw, err := d.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return nil, nil, fmt.Errorf("the agent at %s cannot be reached: %w", c.addr, err)
	}
	tc := tls.Client(raw, riaClientTLS(cert, c.pin))
	stop := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = raw.Close()
		case <-c.hc.Done():
			_ = raw.Close()
		case <-stop:
		}
	}()
	release := func() { close(stop); _ = tc.Close() }
	_ = raw.SetDeadline(time.Now().Add(c.times.Handshake))
	if err := tc.HandshakeContext(ctx); err != nil {
		release()
		// A failed handshake does not carry the vault's error, so ask the
		// session itself whether it is the reason.
		select {
		case <-c.hc.Done():
			return nil, nil, fmt.Errorf("%w: the admin vault was locked", ldrvault.ErrLocked)
		default:
		}
		if errors.Is(err, errRIAWrongAgent) {
			return nil, nil, errRIAWrongAgent
		}
		return nil, nil, fmt.Errorf("the handshake with the agent at %s failed: %w", c.addr, err)
	}
	if _, err := riaCheckTransport(tc.ConnectionState()); err != nil {
		release()
		return nil, nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return tc, release, nil
}

// do sends one request and reads its answer into out.
func (c *riaConn) do(ctx context.Context, method, path, contentType string, body []byte, out any) error {
	conn, release, err := c.connect(ctx)
	if err != nil {
		return err
	}
	defer release()
	req, err := http.NewRequestWithContext(ctx, method, "https://agent"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Close = true
	if body != nil {
		req.Header.Set("Content-Type", contentType)
	}
	_ = conn.SetDeadline(time.Now().Add(c.times.Head + c.times.Body + c.times.Reply))
	if err := req.Write(conn); err != nil {
		return c.lost(ctx, err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return c.lost(ctx, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, riaMaxReply+1))
	if err != nil {
		return c.lost(ctx, err)
	}
	// From here an answer arrived. For a request that changes something, only
	// a well-formed answer of a known kind says what happened.
	changing := method != http.MethodGet
	if len(raw) > riaMaxReply {
		return riaUnusable(changing, "the agent's answer is too large")
	}
	if resp.StatusCode != http.StatusOK {
		var e riaErrorBody
		if json.Unmarshal(raw, &e) != nil || e.Code == "" {
			return riaUnusable(changing, fmt.Sprintf("the agent answered HTTP %d", resp.StatusCode))
		}
		switch {
		case !changing, riaRefusals[e.Code] == resp.StatusCode:
			return &riaError{Status: resp.StatusCode, Code: e.Code, Message: e.Message}
		case e.Code == riaCodeIncomplete && resp.StatusCode == http.StatusInternalServerError:
			return fmt.Errorf("%w: %s", errRIAIncomplete, e.Message)
		}
		return riaUnusable(changing, fmt.Sprintf("the agent answered HTTP %d %s: %s", resp.StatusCode, e.Code, e.Message))
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return riaUnusable(changing, "the agent's answer cannot be read: "+err.Error())
	}
	return nil
}

// riaUnusable names an answer that cannot be relied on. For a request that
// changes something that is an unknown outcome, never a refusal.
func riaUnusable(changing bool, what string) error {
	if changing {
		return fmt.Errorf("%w: %s", errRIAOutcomeUnknown, what)
	}
	return errors.New("yip-ria: " + what)
}

// riaNeedsReconciling reports whether an error from a changing operation
// leaves the agent's folder in a state this side does not know: the next step
// is to ask State, and never to treat the operation as not done.
func riaNeedsReconciling(err error) bool {
	return errors.Is(err, errRIAOutcomeUnknown) || errors.Is(err, errRIAIncomplete)
}

// lost names a failure after the request may have reached the agent.
func (c *riaConn) lost(ctx context.Context, err error) error {
	select {
	case <-c.hc.Done():
		return fmt.Errorf("%w: no answer arrived, the admin vault was locked (%w)", errRIAOutcomeUnknown, ldrvault.ErrLocked)
	default:
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("%w: no answer arrived (%w)", errRIAOutcomeUnknown, ctxErr)
	}
	return fmt.Errorf("%w: no answer arrived (%v)", errRIAOutcomeUnknown, err)
}

// State asks the agent what it is and where its run stands. It changes
// nothing.
func (c *riaConn) State(ctx context.Context) (riaState, error) {
	var st riaState
	err := c.do(ctx, http.MethodGet, "/v1/state", "", nil, &st)
	return st, err
}

// Identity has the agent make the relay's TLS identity for an address, and
// returns the address and the pin. The same address again gives the same
// answer; another address is refused.
func (c *riaConn) Identity(ctx context.Context, url string, tunnel bool) (wizardHost, error) {
	body, err := json.Marshal(map[string]any{"url": url, "tunnel": tunnel})
	if err != nil {
		return wizardHost{}, err
	}
	var h wizardHost
	if err := c.do(ctx, http.MethodPost, "/v1/identity", "application/json", body, &h); err != nil {
		return wizardHost{}, err
	}
	if _, err := h.origin(); err != nil || h.URL != url || h.Tunnel != tunnel {
		return wizardHost{}, riaUnusable(true, "the agent answered with another relay identity than was asked for")
	}
	return h, nil
}

// Line hands the agent a signed creation descriptor to stage. The agent
// verifies it and requires that it names this host's relay. The answer is
// compared with what this side computes from the same bytes.
//
// Once Finish was accepted (the stage committing) the set of lines is fixed,
// and Line does one thing only: it sends a confirmed line's own descriptor
// again. That is for a line that State lists under Confirmed and neither
// under Staged nor under Installed, whose staged descriptor was lost or
// damaged on the host. The agent writes it again, and Finish with the same
// lines then installs it. Sending it twice is harmless. Any other line, and
// any other descriptor for a confirmed line, is refused with "other-lines".
func (c *riaConn) Line(ctx context.Context, signedDescriptor []byte) (lineID []byte, digest [32]byte, err error) {
	d, cd, _, _, err := ldrcrypto.VerifyCreationDescriptor(signedDescriptor)
	if err != nil {
		return nil, digest, fmt.Errorf("not a signed line: %w", err)
	}
	var got riaLine
	if err := c.do(ctx, http.MethodPost, "/v1/line", "application/cbor", signedDescriptor, &got); err != nil {
		return nil, digest, err
	}
	if got.LineID != hex.EncodeToString(d.LineID) || got.Digest != hex.EncodeToString(cd[:]) {
		return nil, digest, riaUnusable(true, "the agent staged another line than was sent")
	}
	return bytes.Clone(d.LineID), cd, nil
}

// riaLineOf names a line as Line returned it, for Finish.
func riaLineOf(lineID []byte, digest [32]byte) riaLine {
	return riaLine{LineID: hex.EncodeToString(lineID), Digest: hex.EncodeToString(digest[:])}
}

// Finish confirms a run: relay is the identity the Identity operation
// returned, and lines is every line of this run, as Line returned them
// (riaLineOf). The agent refuses unless that list is exactly what its folder
// holds for the run, records it, and installs it.
//
// With Done set in the answer, every line in lines is installed and the agent
// is about to start the relay; the relay is not up yet. Lines may name more
// than was asked for: the relay's store can hold lines of earlier runs. With
// Done unset, Failed says which of the lines are not installed and why, the
// agent stays, and Finish may be sent again with the same lines.
//
// The answer is compared with relay and lines before it is returned. The
// errors, and what each means for the run:
//
//   - *riaError: this request was refused. An earlier request may already
//     have committed a run. State reports its confirmed lines. "other-lines"
//     means the list differs. "bad-staged" means a staged descriptor failed
//     verification while Abort can still discard it.
//   - errRIAIncomplete: the agent accepted the run and could not carry it out,
//     for example because the relay's store was held. The stage is committing.
//     Ask State, then send Finish again with the same lines.
//   - errRIAOutcomeUnknown: no answer, or one that cannot be relied on. Try the
//     relay with riaAwaitRelay; if it does not answer, ask State.
func (c *riaConn) Finish(ctx context.Context, relay wizardHost, lines []riaLine) (riaHandover, error) {
	if _, err := relay.origin(); err != nil {
		return riaHandover{}, errors.New("yip-ria: finish needs the relay identity this run was made for")
	}
	want, err := riaCheckLines(lines)
	if err != nil {
		return riaHandover{}, fmt.Errorf("yip-ria: finish needs the lines of this run: %w", err)
	}
	body, err := json.Marshal(map[string]any{"lines": want})
	if err != nil {
		return riaHandover{}, err
	}
	var h riaHandover
	if err := c.do(ctx, http.MethodPost, "/v1/finish", "application/json", body, &h); err != nil {
		return riaHandover{}, err
	}
	if err := riaCheckHandover(h, relay, want); err != nil {
		return riaHandover{}, riaUnusable(true, "the agent's answer to finish "+err.Error())
	}
	return h, nil
}

// riaCheckHandover compares an answer to Finish with what was asked. want is
// checked and sorted.
func riaCheckHandover(h riaHandover, relay wizardHost, want []riaLine) error {
	if h.Relay != relay {
		return errors.New("names another relay identity than this run's")
	}
	// A confirmed list that is not a list of lines comes back empty, which is
	// not what was asked for either.
	if confirmed, _ := riaCheckLines(h.Confirmed); !riaSameLineSet(confirmed, want) {
		return errors.New("confirms other lines than were asked for")
	}
	asked := map[string]bool{}
	for _, l := range want {
		asked[l.LineID] = true
	}
	installed := map[string]string{}
	for _, l := range h.Lines {
		if _, twice := installed[l.LineID]; twice {
			return fmt.Errorf("lists line %s twice", l.LineID)
		}
		installed[l.LineID] = l.Digest
	}
	failed := map[string]bool{}
	for _, f := range h.Failed {
		if !asked[f.LineID] || failed[f.LineID] {
			return fmt.Errorf("reports a failure for line %s, which was not asked for or is reported twice", f.LineID)
		}
		failed[f.LineID] = true
	}
	if h.Done == (len(failed) > 0) {
		return errors.New("does not say whether the run is complete: done and failed lines contradict each other")
	}
	for _, l := range want {
		// Each line that was asked for is installed with its descriptor, or
		// it is reported as failed. Not both, and not neither.
		if (installed[l.LineID] == l.Digest) == failed[l.LineID] {
			return fmt.Errorf("does not say what became of line %s", l.LineID)
		}
	}
	return nil
}

// Abort has the agent discard what is staged and exit. It is refused once
// Finish has been accepted.
func (c *riaConn) Abort(ctx context.Context) error {
	var ok struct {
		Aborted bool `json:"aborted"`
	}
	if err := c.do(ctx, http.MethodPost, "/v1/abort", "", nil, &ok); err != nil {
		return err
	}
	if !ok.Aborted {
		return riaUnusable(true, "the agent did not confirm the abort")
	}
	return nil
}

// riaAwaitRelay waits until the relay named in a hand-over is reachable: a
// fresh connection pinned to the relay's own TLS key, which is not the
// agent's. nil means the relay is reachable, and nothing about any line. It
// returns ctx's error when ctx ends first; the outcome is then unknown and
// the next check is on the host.
func riaAwaitRelay(ctx context.Context, expect riaHandover) error {
	origin, err := expect.Relay.origin()
	if err != nil {
		return err
	}
	var last error
	for {
		probe, cancel := context.WithTimeout(ctx, 5*time.Second)
		last = ldrrelay.ProbeOrigin(probe, origin)
		cancel()
		if last == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the relay at %s did not answer (%v): %w", expect.Relay.URL, last, ctx.Err())
		case <-time.After(250 * time.Millisecond):
		}
	}
}
