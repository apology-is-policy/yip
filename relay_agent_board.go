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

// riaError is a refusal the agent sent.
type riaError struct {
	Status  int
	Code    string
	Message string
}

func (e *riaError) Error() string {
	return fmt.Sprintf("the agent refused (%s): %s", e.Code, e.Message)
}

var (
	// errRIAOutcomeUnknown reports a request that was sent and whose answer
	// did not arrive. Whether the agent acted on it is not known. Every
	// operation is safe to send again; after Finish, try the relay first.
	errRIAOutcomeUnknown = errors.New("yip-ria: the request was sent and no answer arrived; its outcome is unknown")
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
	if len(raw) > riaMaxReply {
		return errors.New("yip-ria: the agent's answer is too large")
	}
	if resp.StatusCode != http.StatusOK {
		var e riaErrorBody
		if json.Unmarshal(raw, &e) != nil || e.Code == "" {
			return fmt.Errorf("yip-ria: the agent answered HTTP %d", resp.StatusCode)
		}
		return &riaError{Status: resp.StatusCode, Code: e.Code, Message: e.Message}
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("yip-ria: the agent's answer cannot be read: %w", err)
	}
	return nil
}

// lost names a failure after the request may have reached the agent.
func (c *riaConn) lost(ctx context.Context, err error) error {
	select {
	case <-c.hc.Done():
		return fmt.Errorf("%w: the admin vault was locked (%w)", errRIAOutcomeUnknown, ldrvault.ErrLocked)
	default:
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("%w (%w)", errRIAOutcomeUnknown, ctxErr)
	}
	return fmt.Errorf("%w (%v)", errRIAOutcomeUnknown, err)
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
		return wizardHost{}, errors.New("yip-ria: the agent answered with another relay identity than was asked for")
	}
	return h, nil
}

// Line hands the agent a signed creation descriptor to stage. The agent
// verifies it and requires that it names this host's relay. The answer is
// compared with what this side computes from the same bytes.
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
		return nil, digest, errors.New("yip-ria: the agent staged another line than was sent")
	}
	return bytes.Clone(d.LineID), cd, nil
}

// Finish has the agent install what is staged. With Done set in the answer,
// every line is installed and the agent is about to start the relay; the relay
// is not up yet. With Done unset, Failed says which lines could not be
// installed, and Finish may be sent again.
//
// If the answer is lost the error is errRIAOutcomeUnknown: try the relay with
// riaAwaitRelay, and if it does not answer, ask the agent's State again.
func (c *riaConn) Finish(ctx context.Context) (riaHandover, error) {
	var h riaHandover
	if err := c.do(ctx, http.MethodPost, "/v1/finish", "", nil, &h); err != nil {
		return riaHandover{}, err
	}
	if h.Done {
		if _, err := h.Relay.origin(); err != nil {
			return riaHandover{}, errors.New("yip-ria: the agent's hand-over names no usable relay identity")
		}
	}
	return h, nil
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
		return errors.New("yip-ria: the agent did not confirm the abort")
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
