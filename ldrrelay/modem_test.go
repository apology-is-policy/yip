package ldrrelay

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// heldWriter keeps a write waiting until the test lets it through, as a slow
// connection would.
type heldWriter struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	mu      sync.Mutex
	got     bytes.Buffer
}

func (w *heldWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.release
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.got.Write(p)
}

func (w *heldWriter) text() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.got.String()
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("connection lost") }

func modemOpen(m *modemMeeting) bool {
	select {
	case <-m.ready:
		return true
	default:
		return false
	}
}

func modemTestLegs(t *testing.T, x *modemExchange, key modemKey) *modemMeeting {
	t.Helper()
	a, a2 := net.Pipe()
	b, b2 := net.Pipe()
	t.Cleanup(func() {
		for _, c := range []net.Conn{a, a2, b, b2} {
			c.Close()
		}
	})
	first, i, err := x.join(key, true, [32]byte{1}, a)
	if err != nil || i != 0 {
		t.Fatalf("the dialer joined as %d: %v", i, err)
	}
	second, j, err := x.join(key, false, [32]byte{2}, b)
	if err != nil || j != 1 || second != first {
		t.Fatalf("the acceptor joined as %d in another meeting (%v): %v", j, second != first, err)
	}
	t.Cleanup(func() { x.leave(key, first) })
	return first
}

// A handler starts forwarding its client's bytes to the other leg when the
// meeting opens. The dialer's client sends at once, so a meeting that opens
// before the acceptor's own response is on its connection puts the dialer's
// bytes ahead of it, and the acceptor's client reads them as an HTTP status
// line. That happened in a test run on a loaded machine.
func TestModemMeetingOpensAfterBothResponses(t *testing.T) {
	const response = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + modemProtocol + "\r\n\r\n"
	var x modemExchange
	key := modemKey{line: "0123456789abcdef", generation: 1, route: ModemRoute{Caller: "alice", Receiver: "bob", CallerBinding: 1, ReceiverBinding: 1, Profile: "parcel"}}
	m := modemTestLegs(t, &x, key)
	if modemOpen(m) {
		t.Fatal("the meeting opened when the second leg joined, before either response was written")
	}

	var dialer bytes.Buffer
	if err := m.answer(bufio.NewWriter(&dialer)); err != nil || dialer.String() != response {
		t.Fatalf("the dialer's response: %q, %v", dialer.String(), err)
	}
	if modemOpen(m) {
		t.Fatal("the meeting opened with only the dialer's response written")
	}

	acceptor := &heldWriter{entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- m.answer(bufio.NewWriter(acceptor)) }()
	select {
	case <-acceptor.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the acceptor's response was never written")
	}
	// The write is in progress and held. Nothing may be forwarded yet.
	if modemOpen(m) {
		t.Fatal("the meeting opened while the acceptor's response was still being written")
	}
	close(acceptor.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !modemOpen(m) {
		t.Fatal("the meeting stayed closed after both responses were written")
	}
	if got := acceptor.text(); got != response {
		t.Fatalf("the acceptor's response when the meeting opened: %q", got)
	}
	if m.last.Load() == 0 {
		t.Fatal("an open meeting has no activity time, so its first idle check would end it")
	}
}

func TestModemMeetingStaysClosedWhenAResponseFails(t *testing.T) {
	var x modemExchange
	key := modemKey{line: "0123456789abcdef", generation: 1, route: ModemRoute{Caller: "alice", Receiver: "bob", CallerBinding: 1, ReceiverBinding: 1, Profile: "parcel"}}
	m := modemTestLegs(t, &x, key)
	if err := m.answer(bufio.NewWriter(new(bytes.Buffer))); err != nil {
		t.Fatal(err)
	}
	if err := m.answer(bufio.NewWriter(failingWriter{})); err == nil {
		t.Fatal("a response that could not be written was reported as written")
	}
	if modemOpen(m) {
		t.Fatal("the meeting opened although one leg has no response")
	}
}
