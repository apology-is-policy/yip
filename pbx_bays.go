package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
)

// One private snapshot commits the grant and the FIFO change together. Only
// the PBX holding this workstation's writer lock serves these files.
type bayOwner struct{ Line, LineID, Extension string }

func (o bayOwner) label() string { return o.Line + "/" + o.Extension }

type bayClaim struct {
	Owner           bayOwner
	Ticket, Reason  string
	Queued, Offered time.Time
	OfferRead       bool `json:",omitempty"`
	TTL             int
	Runners         []Runner
}
type bayLease struct {
	Claim bayClaim
	Lease Lease
}
type pbxBay struct {
	Name, Description string
	Held              *bayLease
	Queue             []bayClaim
	History           []bayEvent
}

type bayEvent struct {
	At                        time.Time
	Text                      string
	Operation, Ticket, Result string    `json:",omitempty"`
	Owner                     *bayOwner `json:",omitempty"`
}

func (b *pbxBay) record(text string) { b.addEvent(bayEvent{Text: text}) }
func (b *pbxBay) addEvent(event bayEvent) {
	event.At = time.Now().UTC()
	b.History = append(b.History, event)
	if len(b.History) > 32 {
		b.History = b.History[len(b.History)-32:]
	}
}
func bayName(s string) bool { return validComponent(s) && s == strings.ToLower(s) }
func bayText(s string) bool {
	return strings.TrimSpace(s) != "" && len(s) <= 512 && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}
func (p *pbxService) bayDir() string             { return filepath.Join(p.home, "runtime", "bays") }
func (p *pbxService) bayPath(name string) string { return filepath.Join(p.bayDir(), name+".json") }
func (p *pbxService) initBays() error {
	if err := os.MkdirAll(p.bayDir(), 0700); err != nil {
		return err
	}
	for _, dir := range []string{p.home, filepath.Dir(p.bayDir())} {
		if err := wizardSyncDir(dir); err != nil {
			return err
		}
	}
	_, err := os.Lstat(p.bayPath("workstation"))
	if !os.IsNotExist(err) {
		return err
	}
	return writeState(p.bayPath("workstation"), pbxBay{Name: "workstation", Description: "This workstation's shared build capacity"})
}
func (p *pbxService) readBay(name string) (pbxBay, error) {
	var b pbxBay
	if err := wizardLoad(p.bayPath(name), &b); err != nil {
		if os.IsNotExist(err) {
			return b, fmt.Errorf("unknown workstation Bay %q", name)
		}
		return b, err
	}
	if b.Name != name || !bayText(b.Description) || len(b.Queue) > 128 || len(b.History) > 32 {
		return b, errors.New("invalid Bay state")
	}
	seen := map[bayOwner]bool{}
	tickets := map[string]bool{}
	valid := func(c bayClaim) bool {
		ok := bayName(c.Owner.Line) && bayName(c.Owner.Extension) && pbxLineID(c.Owner.LineID) && pbxHex(c.Ticket, 16) && bayText(c.Reason) && c.TTL >= 1 && c.TTL <= int(maxTTL/time.Second) && len(c.Runners) <= 16 && !c.Queued.IsZero() && !seen[c.Owner] && !tickets[c.Ticket]
		seen[c.Owner] = true
		tickets[c.Ticket] = true
		return ok
	}
	if h := b.Held; h != nil {
		_, err := time.Parse(time.RFC3339Nano, h.Lease.Since)
		if err != nil || !valid(h.Claim) || h.Lease.Resource != name || h.Lease.Holder != h.Claim.Owner.label() || h.Lease.TTLSecs <= 0 || time.Duration(h.Lease.TTLSecs) > maxTTL/time.Second {
			return b, errors.New("invalid Bay lease")
		}
		if len(h.Lease.Pids) != len(h.Lease.Runners) || validatePids(h.Lease.Pids) != nil {
			return b, errors.New("invalid Bay runner identities")
		}
		for i, pid := range h.Lease.Pids {
			if h.Lease.Runners[i].PID != pid {
				return b, errors.New("invalid Bay runner identity")
			}
		}
		if h.Lease.Renewed != "" {
			if _, err = time.Parse(time.RFC3339Nano, h.Lease.Renewed); err != nil {
				return b, errors.New("invalid Bay renewal")
			}
		}
	}
	for _, c := range b.Queue {
		if !valid(c) {
			return b, errors.New("invalid Bay queue")
		}
	}
	return b, nil
}
func (b *pbxBay) available() bool {
	if b.Held == nil {
		return true
	}
	_, ok := b.Held.Lease.offerable()
	return ok
}

// Reading starts an offer clock only when the head really can claim the Bay.
// The head must return to claim it. Reading or restarting never grants it.
func (b *pbxBay) advance(at time.Time) bool {
	before := len(b.Queue)
	b.Queue = slices.DeleteFunc(b.Queue, func(c bayClaim) bool {
		if at.Before(c.Queued.Add(requestLifetime)) {
			return false
		}
		b.record("queue request expired for " + c.Owner.label())
		return true
	})
	changed := len(b.Queue) != before
	if len(b.Queue) == 0 {
		return changed
	}
	if !b.available() {
		if !b.Queue[0].Offered.IsZero() {
			b.Queue[0].Offered = time.Time{}
			b.Queue[0].OfferRead = false
			return true
		}
		return changed
	}
	for len(b.Queue) > 0 {
		head := &b.Queue[0]
		if head.Offered.IsZero() {
			head.Offered = at
			head.OfferRead = false
			return true
		}
		if at.Before(head.Offered.Add(requestOfferWindow)) {
			break
		}
		b.record("offer expired for " + head.Owner.label())
		b.Queue = b.Queue[1:]
		changed = true
	}
	return changed
}
func (b *pbxBay) status(owner bayOwner, admin bool) string {
	var out strings.Builder
	fmt.Fprintf(&out, "%s · %s\n", b.Name, b.Description)
	show := func(c bayClaim) string {
		if admin || c.Owner == owner {
			return " · ticket " + c.Ticket
		}
		return ""
	}
	if h := b.Held; h != nil {
		state := "HELD"
		if h.Lease.Expired() {
			state = "EXPIRED · still held"
		}
		fmt.Fprintf(&out, "  %s by %s · %s%s\n", state, h.Claim.Owner.label(), h.Claim.Reason, show(h.Claim))
		at := h.Lease.Since
		if h.Lease.Renewed != "" {
			at = h.Lease.Renewed
		}
		t, _ := time.Parse(time.RFC3339Nano, at)
		fmt.Fprintf(&out, "  expires %s\n", t.Add(time.Duration(h.Lease.TTLSecs)*time.Second).UTC().Format(time.RFC3339))
		if len(h.Lease.Pids) > 0 {
			fmt.Fprintf(&out, "  registered local PIDs: %v\n", h.Lease.Pids)
		}
	} else if len(b.Queue) > 0 {
		fmt.Fprintln(&out, "  Awaiting claim")
	} else {
		fmt.Fprintln(&out, "  FREE")
	}
	for i, c := range b.Queue {
		state := "queued"
		if !c.Offered.IsZero() {
			state = "offered"
		}
		fmt.Fprintf(&out, "  %d. %s · %s · %s%s\n", i+1, c.Owner.label(), state, c.Reason, show(c))
	}
	return strings.TrimRight(out.String(), "\n")
}
func bayExtensionOp(op string) bool {
	switch op {
	case "resources", "hold", "release", "renew", "cancel_request", "queue_history":
		return true
	}
	return false
}
func bayAdminOp(op string) bool {
	return op == "bay_list" || op == "bay_add" || op == "bay_history" || op == "bay_recover"
}
func (p *pbxService) bayRequest(r pbxRequest, token string, admin bool) (pbxReply, error) {
	p.bayMu.Lock()
	defer p.bayMu.Unlock()
	var owner bayOwner
	if !admin {
		if !(bayExtensionOp(r.Op) || r.Op == "bay_offers" || r.Op == "bay_offer_ack") || !bayName(r.Line) {
			return pbxReply{}, errors.New("bound Extension required")
		}
		var line pbxLine
		if err := wizardLoad(pbxRegistry(filepath.Join(p.home, "lines", r.Line)), &line); err != nil {
			return pbxReply{}, err
		}
		if !line.valid(r.Line) || !pbxBound(line, r, token) {
			return pbxReply{}, errors.New("session is stale or outside its Extension binding")
		}
		owner = bayOwner{line.Name, line.ID, r.Ext}
		p.touch(line.Name, r.Ext, r.Op)
		if r.Op == "bay_offers" {
			return p.bayNotices(owner)
		}
		if r.Op == "bay_offer_ack" {
			return p.ackBayOffer(r.NoticeID, owner)
		}
	} else if !bayAdminOp(r.Op) {
		return pbxReply{}, errors.New("Extension operation requires its bound session")
	}
	list := r.Op == "resources" || r.Op == "bay_list"
	if list && r.Bay == "" {
		entries, err := os.ReadDir(p.bayDir())
		if err != nil {
			return pbxReply{}, err
		}
		var rows []string
		for _, entry := range entries {
			n, ok := strings.CutSuffix(entry.Name(), ".json")
			if !ok {
				continue
			}
			req := r
			req.Bay = n
			rep, err := p.oneBay(req, owner, admin)
			if err != nil {
				rows = append(rows, fmt.Sprintf("%q\n  UNAVAILABLE · %s", n, err))
				continue
			}
			rows = append(rows, rep.Message)
		}
		return pbxReply{Message: strings.Join(rows, "\n")}, nil
	}
	return p.oneBay(r, owner, admin)
}
func (p *pbxService) oneBay(r pbxRequest, owner bayOwner, admin bool) (pbxReply, error) {
	var rep pbxReply
	if !bayName(r.Bay) {
		return rep, errors.New("choose a lowercase Bay name")
	}
	path := p.bayPath(r.Bay)
	if r.Op == "bay_add" {
		if !bayText(r.Body) {
			return rep, errors.New("enter a single-line Bay description of up to 512 bytes")
		}
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			b := pbxBay{Name: r.Bay, Description: r.Body}
			return pbxReply{Message: "Bay ready: " + b.Name}, writeState(path, b)
		} else if err != nil {
			return rep, err
		}
	}
	b, err := p.readBay(r.Bay)
	if err != nil {
		return rep, err
	}
	at := time.Now().UTC()
	changed := b.advance(at)
	switch r.Op {
	case "bay_add":
		if b.Description != r.Body {
			return rep, errors.New("Bay already exists with another description")
		}
		rep.Message = "Bay ready: " + b.Name
	case "resources", "bay_list":
		rep.Message = b.status(owner, admin)
	case "queue_history", "bay_history":
		var rows []string
		for _, event := range b.History {
			rows = append(rows, event.At.Format(time.RFC3339)+" "+event.Text)
		}
		rep.Message = strings.Join(rows, "\n")
		if rep.Message == "" {
			rep.Message = "No Bay activity recorded."
		}
	case "hold":
		if !bayText(r.Body) {
			return rep, errors.New("enter a single-line reason of up to 512 bytes")
		}
		rep, err = b.hold(r, owner, at)
		changed = changed || rep.bayChanged
	case "release", "renew", "cancel_request", "bay_recover":
		err = b.update(r, owner, at, &rep)
		changed = rep.bayChanged || changed
	default:
		return rep, errors.New("unknown Bay operation")
	}
	if err != nil {
		return pbxReply{}, err
	}
	if changed {
		b.advance(at)
		if err = saveBay(path, b); err != nil {
			return pbxReply{}, err
		}
	}
	return rep, nil
}

// wizardLoad limits private state files to one MiB. Keep every accepted
// snapshot readable even with a full queue of long runner identities.
func saveBay(path string, b pbxBay) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	if len(data)+1 > 1<<20 {
		return errors.New("Bay state is full; cancel an unused request before adding another")
	}
	return writeStateBytes(path, append(data, '\n'))
}
func bayTTL(seconds int) (int, error) {
	if seconds == 0 {
		return int(defaultTTL / time.Second), nil
	}
	if seconds < 1 || seconds > int(maxTTL/time.Second) {
		return 0, errors.New("Bay TTL must be 1 through 28800 seconds")
	}
	return seconds, nil
}
func (b *pbxBay) hold(r pbxRequest, owner bayOwner, at time.Time) (pbxReply, error) {
	var rep pbxReply
	ttl, err := bayTTL(r.TTL)
	if err != nil {
		return rep, err
	}
	if err = validatePids(r.Pids); err != nil {
		return rep, err
	}
	h := b.Held
	if h != nil && h.Claim.Owner == owner {
		if r.Ticket != "" && r.Ticket != h.Claim.Ticket {
			return rep, errors.New("stale Bay ticket")
		}
		if h.Lease.Expired() {
			return rep, fmt.Errorf("Bay lease expired; renew ticket %s before starting more work", h.Claim.Ticket)
		}
		return pbxReply{Message: fmt.Sprintf("HELD %s by %s · ticket %s", b.Name, owner.label(), h.Claim.Ticket), BayTicket: h.Claim.Ticket}, nil
	}
	idx := slices.IndexFunc(b.Queue, func(c bayClaim) bool { return c.Owner == owner })
	if r.Ticket != "" && (idx < 0 || b.Queue[idx].Ticket != r.Ticket) {
		return rep, errors.New("Bay ticket expired or no longer active")
	}
	created := idx < 0
	if created {
		if len(b.Queue) >= 128 {
			return rep, errors.New("Bay queue is full")
		}
		id, err := pbxSecret(16)
		if err != nil {
			return rep, err
		}
		idx = len(b.Queue)
		b.Queue = append(b.Queue, bayClaim{Owner: owner, Ticket: id, Reason: r.Body, Queued: at, TTL: ttl, Runners: captureRunners(r.Pids)})
		rep.bayChanged = true
		b.record("requested by " + owner.label() + " · " + r.Body)
	}
	claim := b.Queue[idx]
	rep.BayTicket = claim.Ticket
	if idx != 0 || !b.available() {
		rep.BayQueued = true
		rep.Message = fmt.Sprintf("QUEUED %s · position %d · ticket %s. Retry hold to claim.", b.Name, idx+1, claim.Ticket)
		return rep, nil
	}
	if h != nil {
		b.record("reclaimed expired lease from " + h.Claim.Owner.label())
	}
	lease := Lease{Resource: b.Name, Holder: owner.label(), Reason: claim.Reason, Since: at.Format(time.RFC3339Nano), TTLSecs: claim.TTL, Runners: claim.Runners}
	for _, runner := range lease.Runners {
		lease.Pids = append(lease.Pids, runner.PID)
	}
	if !created {
		if err := registerBayRunners(&lease, r.Pids); err != nil {
			return rep, err
		}
	}
	claim.Runners = nil
	b.Held = &bayLease{Claim: claim, Lease: lease}
	b.Queue = b.Queue[1:]
	b.record("held by " + owner.label() + " · " + claim.Reason)
	rep.bayChanged = true
	rep.Message = fmt.Sprintf("HELD %s by %s · ticket %s", b.Name, owner.label(), claim.Ticket)
	return rep, nil
}

// A PID can be reused. An explicit registration captures today's process
// identity even when that numeric PID previously belonged to a different job.
func registerBayRunners(l *Lease, pids []int) error {
	if err := validatePids(pids); err != nil {
		return err
	}
	for _, runner := range captureRunners(pids) {
		if i := slices.Index(l.Pids, runner.PID); i >= 0 {
			l.Runners[i] = runner
		} else {
			l.Pids = append(l.Pids, runner.PID)
			l.Runners = append(l.Runners, runner)
		}
	}
	return validatePids(l.Pids)
}
func (b *pbxBay) update(r pbxRequest, owner bayOwner, at time.Time, rep *pbxReply) error {
	if !pbxHex(r.Ticket, 16) {
		return errors.New("supply the current 32-character Bay ticket")
	}
	for _, e := range b.History {
		if e.Operation == r.Op && e.Ticket == r.Ticket && e.Owner != nil && *e.Owner == owner {
			rep.Message = e.Result
			return nil
		}
	}
	rep.bayChanged = true
	settled := func(text, result string) {
		b.addEvent(bayEvent{Text: text, Operation: r.Op, Ticket: r.Ticket, Owner: &owner, Result: result})
		rep.Message = result
	}
	if r.Op == "cancel_request" {
		idx := slices.IndexFunc(b.Queue, func(c bayClaim) bool { return c.Owner == owner && c.Ticket == r.Ticket })
		if idx < 0 {
			return errors.New("no matching queued request for this Extension")
		}
		b.Queue = slices.Delete(b.Queue, idx, idx+1)
		settled("request cancelled by "+owner.label(), "Bay request cancelled")
		return nil
	}
	h := b.Held
	if h == nil || h.Claim.Ticket != r.Ticket || (r.Op != "bay_recover" && h.Claim.Owner != owner) {
		return errors.New("no matching current Bay lease")
	}
	switch r.Op {
	case "renew":
		ttl, err := bayTTL(r.TTL)
		if err != nil {
			return err
		}
		if err := registerBayRunners(&h.Lease, r.Pids); err != nil {
			return err
		}
		h.Lease.Renewed = at.Format(time.RFC3339Nano)
		h.Lease.TTLSecs = ttl
		b.record("renewed by " + owner.label())
		rep.Message = "Bay lease renewed"
	case "bay_recover":
		if !bayText(r.Body) {
			return errors.New("enter a recovery reason")
		}
		if !h.Lease.Expired() {
			return errors.New("this Bay lease has not expired")
		}
		if err := h.Lease.runnersDead(); err != nil {
			return err
		}
		settled("operator recovered lease from "+h.Claim.Owner.label()+" · "+r.Body, "Expired Bay lease recovered")
		b.Held = nil
	case "release":
		settled("released by "+owner.label(), "Bay released")
		b.Held = nil
	}
	return nil
}
