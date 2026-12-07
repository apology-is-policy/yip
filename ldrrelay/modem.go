package ldrrelay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apology-is-policy/yip/internal/modem"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

const modemProtocol = "yip-modem-v1"
const modemWireLimit = int64(270 << 20)

type ModemRoute struct {
	Caller          string
	Receiver        string
	CallerBinding   uint64
	ReceiverBinding uint64
	Profile         string
}
type modemRequest struct {
	Route   ModemRoute
	Dial    bool
	Session []byte
	Request uint64
}
type modemKey struct {
	line       string
	generation uint64
	route      ModemRoute
}
type modemLeg struct {
	conn       net.Conn
	credential [32]byte
}
type modemMeeting struct {
	sides    [2]*modemLeg
	ready    chan struct{}
	ctx      context.Context
	cancel   context.CancelFunc
	last     atomic.Int64
	answered atomic.Int32
}
type modemExchange struct {
	mu       sync.Mutex
	meetings map[modemKey]*modemMeeting
	attempts waitAdmission
}

func (x *modemExchange) join(key modemKey, first bool, cred [32]byte, conn net.Conn) (*modemMeeting, int, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	i := 0
	if !first {
		i = 1
	}
	m := x.meetings[key]
	if m != nil && m.sides[i] != nil {
		return nil, 0, errors.New("Modem role already occupied")
	}
	lines, holders := 0, 0
	for k, other := range x.meetings {
		if k.line != key.line {
			continue
		}
		lines++
		for _, s := range other.sides {
			if s != nil && s.credential == cred {
				holders++
			}
		}
	}
	if holders >= 4 || m == nil && (len(x.meetings) >= 64 || lines >= 8) {
		return nil, 0, errors.New("Modem capacity reached")
	}
	if m == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		m = &modemMeeting{ctx: ctx, cancel: cancel, ready: make(chan struct{})}
		if x.meetings == nil {
			x.meetings = make(map[modemKey]*modemMeeting)
		}
		x.meetings[key] = m
	}
	m.sides[i] = &modemLeg{conn: conn, credential: cred}
	return m, i, nil
}

// answer writes a leg's own HTTP response, and the meeting opens when both
// legs have theirs. Opening it when the second leg merely joined let the first
// handler forward its client's waiting bytes onto the second connection ahead
// of that leg's response, and the second client then read them as its HTTP
// status line. Each handler holds one role and calls this once.
func (m *modemMeeting) answer(w *bufio.Writer) error {
	if _, err := fmt.Fprintf(w, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", modemProtocol); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if m.answered.Add(1) == 2 {
		m.last.Store(time.Now().Unix())
		close(m.ready)
	}
	return nil
}
func (x *modemExchange) leave(k modemKey, m *modemMeeting) {
	x.mu.Lock()
	if x.meetings[k] != m {
		x.mu.Unlock()
		return
	}
	delete(x.meetings, k)
	legs := m.sides
	m.cancel()
	x.mu.Unlock()
	for _, leg := range legs {
		if leg != nil {
			leg.conn.Close()
		}
	}
}

// Hijacked HTTP connections are owned by the exchange during shutdown.
func (x *modemExchange) shutdown() {
	x.mu.Lock()
	defer x.mu.Unlock()
	for k, m := range x.meetings {
		delete(x.meetings, k)
		m.cancel()
		for _, leg := range m.sides {
			if leg != nil {
				leg.conn.Close()
			}
		}
	}
}

// Both actor bindings must still be live when a circuit opens and throughout
// transfer. A moved actor cannot inherit an earlier consent.
func (s *RelayServer) modemAllowed(line []byte, gen uint64, p ldrcrypto.Principal, r ModemRoute, dial bool) bool {
	rt, ok := s.engine.getLine(line)
	if !ok {
		return false
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.quarantined || uint64(rt.state.Line.Generation) != gen || p.Kind != ldrcrypto.PrincipalCredential {
		return false
	}
	actors := rt.state.Line.Actors
	for _, id := range []string{r.Caller, r.Receiver} {
		a := actors[id]
		if a == nil || !a.Live {
			return false
		}
		own, g := dial, r.CallerBinding
		if id == r.Receiver {
			own, g = !dial, r.ReceiverBinding
		}
		c := rt.state.Line.Credentials[a.Cred]
		if c == nil || !c.Reader || c.Revoked || g != uint64(a.BindingGen) || own && a.Cred != CredToken(p.CredID) {
			return false
		}
	}
	return true
}
func (s *RelayServer) handleModem(w http.ResponseWriter, r *http.Request, line []byte, cb [32]byte, body []byte) {
	var q modemRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if r.ProtoMajor != 1 || r.Header.Get("Upgrade") != modemProtocol || dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || len(q.Session) != 16 || q.Request == 0 || q.Route.Caller == q.Route.Receiver || !modem.ValidProfile(q.Route.Profile) {
		http.Error(w, "invalid Modem request", 400)
		return
	}
	p, gen, ok := s.validateSession(q.Session, line, cb, q.Request, true)
	if !ok || !s.modemAllowed(line, gen, p, q.Route, q.Dial) {
		http.Error(w, "Modem binding unavailable", 403)
		return
	}
	key := modemKey{hex.EncodeToString(line), gen, q.Route}
	id := waitIdentity{key.line, p.CredID}
	if !s.modems.attempts.enter(id, time.Now()) {
		http.Error(w, "Modem busy", 429)
		return
	}
	defer s.modems.attempts.leave(id)
	hijack, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Modem carrier unavailable", 501)
		return
	}
	conn, rw, err := hijack.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	m, i, err := s.modems.join(key, q.Dial, p.CredID, conn)
	if err != nil {
		io.WriteString(conn, "HTTP/1.1 409 Conflict\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer s.modems.leave(key, m)
	conn.SetDeadline(time.Now().Add(10 * time.Minute))
	if m.answer(rw.Writer) != nil {
		return
	}
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	select {
	case <-m.ready:
	case <-m.ctx.Done():
		return
	case <-timer.C:
		return
	}
	if !s.modemAllowed(line, gen, p, q.Route, q.Dial) {
		return
	}
	// The ready channel publishes both immutable legs, each with its response
	// already written. Each handler pumps one direction. Closing either
	// connection unblocks a stopped writer.
	done := make(chan struct{})
	go func() {
		defer close(done)
		to := m.sides[1-i].conn
		buf := make([]byte, 32<<10)
		var total int64
		for {
			n, err := rw.Read(buf)
			if n > 0 {
				total += int64(n)
				if total > modemWireLimit {
					return
				}
				if _, werr := to.Write(buf[:n]); werr != nil {
					return
				}
				m.last.Store(time.Now().Unix())
			}
			if err != nil {
				return
			}
		}
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	defer func() { s.modems.leave(key, m); <-done }()
	for {
		select {
		case <-done:
			return
		case <-m.ctx.Done():
			return
		case <-tick.C:
			if time.Now().Unix()-m.last.Load() > 60 || !s.modemAllowed(line, gen, p, q.Route, q.Dial) {
				return
			}
		}
	}
}

// UpgradeModem consumes this dedicated, authenticated HTTP/1.1 session.
func (c *SessionClient) UpgradeModem(ctx context.Context, route ModemRoute, dial bool) (net.Conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nextReqID++
	q, err := json.Marshal(modemRequest{route, dial, c.sessionID, c.nextReqID})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.reqBaseURL+"/v1/lines/"+c.lineHex+"/modem", bytes.NewReader(q))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", modemProtocol)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	rw, ok := resp.Body.(io.ReadWriteCloser)
	if !ok || resp.StatusCode != 101 || resp.Header.Get("Upgrade") != modemProtocol {
		resp.Body.Close()
		return nil, fmt.Errorf("relay refused Modem (HTTP %d)", resp.StatusCode)
	}
	return &modemConn{Conn: c.raw, rw: rw}, nil
}

type modemConn struct {
	net.Conn
	rw io.ReadWriteCloser
}

func (c *modemConn) Read(p []byte) (int, error)  { return c.rw.Read(p) }
func (c *modemConn) Write(p []byte) (int, error) { return c.rw.Write(p) }
func (c *modemConn) Close() error                { return c.rw.Close() }
