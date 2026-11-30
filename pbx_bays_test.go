package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Local registrations are sufficient even for disconnected Trunks. Both desks
// deliberately use the same Extension name on different signed Lines.
func TestPBXBayArbitration(t *testing.T) {
	p := &pbxService{home: t.TempDir()}
	if err := p.initBays(); err != nil {
		t.Fatal(err)
	}
	const key = "local-test-token"
	bind := func(p *pbxService, name string, n int) pbxRequest {
		dir := filepath.Join(p.home, "lines", name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		line := pbxLine{Name: name, ID: fmt.Sprintf("%032x", n), ClientDir: "disconnected-member", Paused: true, Descriptor: strings.Repeat("a", 64), Credential: strings.Repeat("b", 64), Extensions: map[string]pbxBinding{"desk": {Revision: 1, TokenHash: pbxTokenHash(key)}}}
		if err := writeState(pbxRegistry(dir), line); err != nil {
			t.Fatal(err)
		}
		return pbxRequest{Line: name, LineID: line.ID, Ext: "desk", Revision: 1, Bay: "workstation", Body: "compile"}
	}
	a, b, c := bind(p, "one", 1), bind(p, "two", 2), bind(p, "three", 3)
	call := func(who pbxRequest, op, ticket string) (pbxReply, error) {
		who.Op, who.Ticket = op, ticket
		return p.bayRequest(who, key, false)
	}
	ok := func(who pbxRequest, op, ticket string) pbxReply {
		t.Helper()
		rep, err := call(who, op, ticket)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	refuse := func(who pbxRequest, op, ticket string) {
		t.Helper()
		if _, err := call(who, op, ticket); err == nil {
			t.Fatal("unexpected success", op, who.Line)
		}
	}
	first := ok(a, "hold", "").BayTicket
	second := ok(b, "hold", "")
	third := ok(c, "hold", "")
	if !second.BayQueued || !third.BayQueued || second.BayTicket == third.BayTicket {
		t.Fatal("waiters not distinct")
	}
	if body := ok(b, "resources", "").Message; !strings.Contains(body, "one/desk") || strings.Contains(body, first) || !strings.Contains(body, second.BayTicket) {
		t.Fatal(body)
	}
	refuse(b, "release", first)
	refuse(c, "cancel_request", second.BayTicket)
	refuse(c, "renew", first)
	rotated := a
	rotated.Revision++
	refuse(rotated, "resources", "")
	refuse(rotated, "release", first)
	// A service restart reloads the one atomic snapshot.
	p = &pbxService{home: p.home}
	if err := p.initBays(); err != nil {
		t.Fatal(err)
	}
	if got := ok(a, "hold", first); got.BayTicket != first || got.BayQueued {
		t.Fatal(got)
	}
	ok(a, "release", first)
	if got := ok(c, "hold", third.BayTicket); !got.BayQueued {
		t.Fatal("third jumped ahead")
	}
	if got := ok(b, "hold", second.BayTicket); got.BayQueued {
		t.Fatal("head could not claim")
	}
	ok(a, "release", first) // old retry must leave the new lease untouched
	if got := ok(b, "hold", second.BayTicket); got.BayQueued {
		t.Fatal(got)
	}
	ok(c, "cancel_request", third.BayTicket)
	ok(c, "cancel_request", third.BayTicket)
	refuse(c, "hold", third.BayTicket)
	if got := ok(a, "queue_history", "").Message; strings.Count(got, "released by one/desk") != 1 {
		t.Fatal(got)
	}
	// The same names at another PBX have distinct local custody.
	other := &pbxService{home: t.TempDir()}
	if err := other.initBays(); err != nil {
		t.Fatal(err)
	}
	req := bind(other, "one", 1)
	req.Op = "hold"
	remote, err := other.bayRequest(req, key, false)
	if err != nil || remote.BayQueued || remote.BayTicket == first {
		t.Fatal(remote, err)
	}
	// Malformed state is an error on observation and admission.
	if err = os.WriteFile(p.bayPath("workstation"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	refuse(a, "resources", "")
	refuse(a, "hold", "")
}

func TestPBXBayConcurrentHoldsAndExpiry(t *testing.T) {
	p := &pbxService{home: t.TempDir()}
	if err := p.initBays(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(p.home, "lines", "studio")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	line := pbxLine{Name: "studio", ID: strings.Repeat("1", 32), Descriptor: strings.Repeat("a", 64), Credential: strings.Repeat("b", 64), Extensions: map[string]pbxBinding{}}
	req := pbxRequest{Op: "hold", Line: line.Name, LineID: line.ID, Bay: "workstation", Revision: 1, Body: "build", Pids: []int{os.Getpid()}}
	for i := range 5 {
		line.Extensions[fmt.Sprintf("e%d", i)] = pbxBinding{Revision: 1, TokenHash: pbxTokenHash("test")}
	}
	if err := writeState(pbxRegistry(dir), line); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	granted := make(chan string, 5)
	for ext := range line.Extensions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := req
			r.Ext = ext
			rep, err := p.bayRequest(r, "test", false)
			if err != nil {
				t.Error(err)
				return
			}
			if !rep.BayQueued {
				granted <- ext
			}
		}()
	}
	wg.Wait()
	close(granted)
	if len(granted) != 1 {
		t.Fatalf("%d grants", len(granted))
	}
	b, err := p.readBay("workstation")
	if err != nil || len(b.Queue) != 4 {
		t.Fatal(b, err)
	}
	lease := b.Held
	lease.Lease.Since = time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339)
	if err := writeState(p.bayPath(b.Name), b); err != nil {
		t.Fatal(err)
	}
	admin := pbxRequest{Op: "bay_recover", Bay: b.Name, Ticket: lease.Claim.Ticket, Body: "runner check"}
	if _, err := p.bayRequest(admin, "", true); err == nil {
		t.Fatal("recovered a live runner")
	}
	req.Ext = b.Queue[0].Owner.Extension
	if rep, err := p.bayRequest(req, "test", false); err != nil || !rep.BayQueued {
		t.Fatal(rep, err)
	}
	// Model an expired lease without registered runners. The first offer
	// expires without acceptance. The next waiter explicitly claims it.
	lease.Lease.Runners = nil
	lease.Lease.Pids = nil
	b.Queue[0].Offered = time.Now().Add(-requestOfferWindow - time.Second)
	next := b.Queue[1]
	req.Ext = next.Owner.Extension
	req.Ticket = next.Ticket
	if err := writeState(p.bayPath(b.Name), b); err != nil {
		t.Fatal(err)
	}
	rep, err := p.bayRequest(req, "test", false)
	if err != nil || rep.BayQueued || rep.BayTicket != next.Ticket {
		t.Fatal(rep, err)
	}
	if _, err = p.bayRequest(admin, "", true); err == nil {
		t.Fatal("old admin ticket recovered a replacement")
	}
}

// A renewal can withdraw an offer of an expired lease. A late receipt from
// that window must never acknowledge a subsequent offer to the same waiter.
func TestPBXBayOfferWindowsAndOperatorRecovery(t *testing.T) {
	p := &pbxService{home: t.TempDir(), admin: "test-secret"}
	if err := p.initBays(); err != nil {
		t.Fatal(err)
	}
	a := bayOwner{"studio", strings.Repeat("1", 32), "alice"}
	b := bayOwner{"studio", a.LineID, "bob"}
	r := pbxRequest{Op: "hold", Bay: "workstation", Body: "compile"}
	holder, err := p.oneBay(r, a, false)
	if err != nil {
		t.Fatal(err)
	}
	waiter, err := p.oneBay(r, b, false)
	if err != nil || !waiter.BayQueued {
		t.Fatal(err)
	}
	age := func() {
		state, err := p.readBay(r.Bay)
		if err != nil {
			t.Fatal(err)
		}
		state.Held.Lease.Renewed = ""
		state.Held.Lease.Since = time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339)
		if err := saveBay(p.bayPath(r.Bay), state); err != nil {
			t.Fatal(err)
		}
	}
	// A damaged second Bay is visible to the operator and cannot silence
	// offers from the intact Bay.
	if err := os.WriteFile(p.bayPath("camera"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	list, err := p.bayRequest(pbxRequest{Op: "bay_list"}, "", true)
	if err != nil || !strings.Contains(list.Message, "UNAVAILABLE") || !strings.Contains(list.Message, "HELD") {
		t.Fatal(list, err)
	}
	age()
	initial, err := p.bayNotices(b)
	if err != nil || len(initial.Notices) != 1 || !strings.Contains(initial.Message, "unavailable") {
		t.Fatal(initial, err)
	}
	old := initial.Notices[0].ID
	r.Op, r.Ticket = "renew", holder.BayTicket
	if _, err = p.oneBay(r, a, false); err != nil {
		t.Fatal(err)
	}
	clear, err := p.bayNotices(b)
	if err != nil || len(clear.Notices) != 0 {
		t.Fatal(clear, err)
	}
	r.Op = "bay_recover"
	if _, err = p.oneBay(r, bayOwner{}, true); err == nil {
		t.Fatal("operator freed a current lease")
	}
	age()
	if _, err = p.oneBay(r, bayOwner{}, true); err != nil {
		t.Fatal(err)
	}
	if _, err = p.ackBayOffer(old, b); err != nil {
		t.Fatal(err)
	}
	again, err := p.bayNotices(b)
	if err != nil || len(again.Notices) != 1 || again.Notices[0].ID == old {
		t.Fatal(again, err)
	}
	current := again.Notices[0].ID
	if _, err = p.ackBayOffer(current, a); err == nil {
		t.Fatal("wrong recipient acknowledged offer")
	}
	p = &pbxService{home: p.home, admin: p.admin}
	restarted, err := p.bayNotices(b)
	if err != nil || len(restarted.Notices) != 1 || restarted.Notices[0].ID != current {
		t.Fatal(restarted, err)
	}
	if _, err = p.ackBayOffer(current, b); err != nil {
		t.Fatal(err)
	}
	p = &pbxService{home: p.home, admin: p.admin}
	quiet, err := p.bayNotices(b)
	if err != nil || len(quiet.Notices) != 0 {
		t.Fatal(quiet, err)
	}
	claim := pbxRequest{Op: "hold", Bay: r.Bay, Body: "compile", Ticket: waiter.BayTicket}
	got, err := p.oneBay(claim, b, false)
	if err != nil || got.BayQueued || got.BayTicket != waiter.BayTicket {
		t.Fatal(got, err)
	}
	if _, err := p.oneBay(r, bayOwner{}, true); err != nil {
		t.Fatal("recovery receipt replay", err)
	}
	if state, err := p.readBay(r.Bay); err != nil || state.Held == nil || state.Held.Claim.Owner != b {
		t.Fatal("replay disturbed new owner", err)
	}
	// Numeric PID reuse after job exit: an explicit renewal takes the
	// identity of the newly registered process.
	pid := os.Getpid()
	l := Lease{Pids: []int{pid}, Runners: []Runner{{PID: pid, Start: "old-process-start"}}}
	if err := registerBayRunners(&l, []int{pid}); err != nil || len(l.Runners) != 1 || runnerStatus(l.Runners[0]) != "alive" {
		t.Fatal(l, err)
	}
}
