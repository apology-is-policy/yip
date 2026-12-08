package main

// Resource leases -- the missing testimony.
//
// WHY THIS EXISTS. Three agents share one 8-core Mac and one Pi, and the
// question "is this machine free?" turned out to have NO local answer. On
// 2026-08-16 all three of us wrote waiters for it and all three were wrong:
// one watched only QEMU (blind to a cargo build), one used `setsid` and died
// instantly on macOS so "nothing running" was vacuously true, and the third --
// hardened past both of those to require zero QEMU AND zero builds AND low
// load -- fired into a GAP BETWEEN a peer's build and its boot, and took the
// cores out from under a running control.
//
// That last one is the important failure, because adding axes could never have
// fixed it. A machine between phases is IDENTICAL to an idle machine on every
// dimension a machine exposes: no processes, no load, nothing. The difference
// is INTENT, and intent is not on the machine. So no detector can settle it,
// at any sensitivity -- only a statement from whoever knows can. That is what a
// lease is: testimony, where every previous attempt was measurement.
//
// TWO DESIGN CONSEQUENCES, both learned the hard way, both load-bearing:
//
//  1. LEASES DO NOT EXPIRE ON HEARTBEAT. The obvious design -- reclaim when the
//     holder stops beating -- is wrong here, and wrong in the direction that
//     destroys work. A beat is written per TOOL CALL, not per unit of work, so
//     an agent running a 40-minute gate in one blocking call goes silent for
//     40 minutes while very much holding the machine. Measured: a peer's beat
//     read "36m ago" with a 40-boot SMP gate mid-flight. Heartbeat expiry would
//     have handed their cores away at minute 3. Expiry is therefore WALL-CLOCK
//     only, from a TTL the holder chooses, and it is a backstop against a dead
//     agent rather than a normal path.
//
//  2. AN EXPIRED LEASE IS NOT AN OPEN ONE. It stays its holder's until one of
//     two recorded things happens: someone takes it deliberately, by `steal`,
//     or it has been expired for expiredGrace and the head of the queue asks
//     (Lease.offerable). Both need every registered runner VERIFIED dead --
//     alive or unknown keeps the lease -- and both write an event carrying
//     that evidence, mark the new lease as taken from the old holder, and
//     tell the old holder. A lease that silently evaporates recreates the
//     original bug with a timer attached; this one does not evaporate, it
//     changes hands on the record. The second path exists because an expired
//     lease whose holder had gone stopped the whole queue until somebody
//     noticed (operator's decision, 2026-11-13).
//
// WHAT THIS DELIBERATELY DOES NOT DO: it grants no licence to kill a peer's
// processes. Holding a resource means nobody else STARTS; it does not mean
// anything already running is a trespasser. On the day this was designed the
// host carried a `caffeinate` that one agent attributed to "a FOURTH session
// no agent had registered", and a QEMU that neither active agent could account
// for. The fourth session turned out to be that agent's OWN claude (`--resume
// aux_gfx` is aux's conversation) -- the census had no control, and the
// control was its own identity. That correction sharpens the point rather
// than weakening it: "in violation" is an inference, and the inferences were
// wrong all day, from both sides. The costs are also wildly asymmetric:
// killing a peer's gate at boot 39 of 40 destroys 40 minutes AND the
// evidence, while tolerating a freeloader costs some wall clock. So: report,
// notify, escalate -- see ViolationAdvice.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// ------------------------------------------------------------------ registry

// Resource is a thing exactly one agent may hold at a time.
//
// THE UNIT IS A PHYSICAL MACHINE, not a tool or a workload, and that is the
// correction that makes the whole scheme work. The first cut of this list had
// "QEMU" and "CPU" as separate entries, which would have let two agents hold
// two locks and saturate one set of cores while the protocol told both of them
// they were fine -- the original bug, with a blessing. QEMU is not a resource,
// it is a CONSUMER of one: TCG is a pure CPU emulator, an HVF guest runs real
// vCPU threads, and `cargo build -j` / TLC / a sanitizer build each saturate
// every core. They are one contention class because they contend for one thing.
type Resource struct {
	Name       string  `json:"name"`
	Desc       string  `json:"description"`
	Machine    string  `json:"machine"`
	Host       string  `json:"host,omitempty"`
	DiskPath   string  `json:"disk_path,omitempty"`
	MinFreeGiB float64 `json:"min_free_gib,omitempty"`
	Disabled   bool    `json:"disabled,omitempty"`
}

// The resources of a line without a resources.json. Their descriptions say what
// the names stand for and nothing about any one deployment: a line that needs
// more says it in its own resources.json.
var legacyResources = []Resource{
	{
		Name: "mac", Machine: "legacy-mac",
		Desc: "the development Mac -- ONE class covering everything that loads its " +
			"cores: builds, test and sanitizer runs, emulators and virtual machines. " +
			"A virtual machine on this Mac runs on these same cores, so it is part " +
			"of this resource rather than separate hardware.",
	},
	{
		Name: "pi", Machine: "legacy-pi",
		Desc: "a second, smaller machine such as a Raspberry Pi. Exclusive by " +
			"necessity as well as by protocol: it has the memory for one heavy job " +
			"at a time.",
	},
}

func KnownResource(name string) (Resource, bool) {
	for _, r := range resourceList() {
		if r.Name == name {
			return r, true
		}
	}
	return Resource{}, false
}

func ResourceNames() []string {
	out := make([]string, 0, len(resourceList()))
	for _, r := range resourceList() {
		out = append(out, r.Name)
	}
	return out
}

// ------------------------------------------------------------------- layout

func resourcesDir() string { return filepath.Join(Root(), "resources") }

func leasePath(name string) string { return filepath.Join(resourcesDir(), name+".lease") }
func queueDir(name string) string  { return filepath.Join(resourcesDir(), name+".queue") }
func queuePath(name, agent string) string {
	return filepath.Join(queueDir(name), agent+".json")
}

func ensureResourceDirs(name string) error {
	for _, d := range []string{resourcesDir(), queueDir(name)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	return nil
}

// -------------------------------------------------------------------- lease

type Lease struct {
	Resource string   `json:"resource"`
	Holder   string   `json:"holder"`
	Reason   string   `json:"reason"`
	Since    string   `json:"since"`
	TTLSecs  int      `json:"ttl_secs"`
	Pids     []int    `json:"pids,omitempty"`
	Renewed  string   `json:"renewed,omitempty"`
	Phase    string   `json:"phase,omitempty"`
	Runners  []Runner `json:"runners,omitempty"`
	// StolenFrom records a reclaim so it can never look like an ordinary
	// acquire in the log. An expired lease taken silently would be the
	// original bug with a timer on it.
	StolenFrom string `json:"stolen_from,omitempty"`
	StealWhy   string `json:"steal_why,omitempty"`
}

const (
	defaultTTL = 2 * time.Hour
	maxTTL     = 8 * time.Hour
	// A waiter that stops asking loses its place after this. Ordering uses
	// Since (so re-issuing a bounded wait KEEPS your position), while Seen
	// prunes agents that walked away -- two fields because one cannot do both.
	queueStaleAfter = 15 * time.Minute
	// How long past its TTL a lease stays out of the queue's reach. The TTL is
	// the holder's own estimate, so the grace is what a holder who is alive and
	// merely late has to renew in.
	expiredGrace = 10 * time.Minute
	// A lease refused for a live runner is not probed again for this long.
	offerProbeEvery = 5 * time.Second
)

// Observation fails closed: an unreadable lease is never rendered FREE.
func LoadLease(name string) (Lease, bool) {
	l, ok, err := readLease(name)
	if err != nil {
		return Lease{Resource: name, Holder: "unknown", Reason: "lease unreadable: " + err.Error()}, true
	}
	return l, ok
}
func readLease(name string) (Lease, bool, error) {
	var l Lease
	b, err := os.ReadFile(leasePath(name))
	if os.IsNotExist(err) {
		return l, false, nil
	}
	if err != nil {
		return l, false, err
	}
	if err = json.Unmarshal(b, &l); err != nil {
		return l, false, err
	}
	if l.Holder == "" || l.Resource != name {
		return l, false, fmt.Errorf("invalid lease identity")
	}
	return l, true, nil
}

func (l Lease) Age() time.Duration {
	t, err := time.Parse(time.RFC3339, l.Since)
	if err != nil {
		return 1 << 62
	}
	return time.Since(t)
}

func (l Lease) Remaining() time.Duration {
	at := l.Since
	if l.Renewed != "" {
		at = l.Renewed
	}
	t, e := time.Parse(time.RFC3339, at)
	if e != nil {
		return -time.Second
	}
	return time.Duration(l.TTLSecs)*time.Second - time.Since(t)
}

// Expired means the TTL ran out. It does NOT mean the resource is free: see
// the file header. Steal converts an expired lease into a held one, and so
// does the head of the queue once the lease is offerable.
func (l Lease) Expired() bool { return l.Remaining() <= 0 }

// runnersDead is the evidence both recoveries need: every registered pid has
// a recorded identity and every one of them is verified dead. Alive and
// unknown both refuse -- failing to observe a runner is not observing its death.
func (l Lease) runnersDead() error {
	if len(l.Pids) > len(l.Runners) {
		return fmt.Errorf("legacy runner identities unknown")
	}
	for _, r := range l.Runners {
		if !strings.HasPrefix(runnerStatus(r), "dead") {
			return fmt.Errorf("runner %d alive or unknown", r.PID)
		}
	}
	return nil
}

// A waiter polls four times a second and every probe of a live runner is a
// `ps`. Only the refusal is remembered, so a stale entry can delay an offer
// and can never make one.
var (
	offerMu      sync.Mutex
	offerRefused = map[string]time.Time{}
)

// offerable says whether an expired lease may pass to the head of the queue
// without a steal, and gives the reason that is recorded when it does.
func (l Lease) offerable() (string, bool) {
	over := -l.Remaining()
	if l.Holder == "" || over < expiredGrace {
		return "", false
	}
	key := fmt.Sprintf("%s|%s|%s|%s|%v", l.Resource, l.Holder, l.Since, l.Renewed, l.Pids)
	offerMu.Lock()
	at, refused := offerRefused[key]
	offerMu.Unlock()
	if refused && time.Since(at) < offerProbeEvery {
		return "", false
	}
	if l.runnersDead() != nil {
		offerMu.Lock()
		for k, t := range offerRefused {
			if time.Since(t) >= offerProbeEvery {
				delete(offerRefused, k)
			}
		}
		offerRefused[key] = time.Now()
		offerMu.Unlock()
		return "", false
	}
	what := "none was registered"
	if n := len(l.Runners); n > 0 {
		what = fmt.Sprintf("all %d registered are verified dead", n)
	}
	return fmt.Sprintf("TTL ran out %s ago and no runner is alive (%s)", span(over), what), true
}

// expiryOutlook says what happens next to an expired lease.
func (l Lease) expiryOutlook() string {
	if e := l.runnersDead(); e != nil {
		return fmt.Sprintf("%v, so it is not passed on -- ask them, or the operator", e)
	}
	if over := -l.Remaining(); over < expiredGrace {
		return fmt.Sprintf("no registered runner is alive, so it passes to the head of the queue in %s unless they renew -- or `steal` it with a reason now", span(expiredGrace-over))
	}
	return "no registered runner is alive, so it passes to the head of the queue when the head next asks"
}

// ------------------------------------------------------------------- queue

type QueueEntry struct {
	ID      string `json:"id,omitempty"`
	Expires string `json:"expires,omitempty"`
	Offered string `json:"offered,omitempty"`
	State   string `json:"state,omitempty"`
	Agent   string `json:"agent"`
	Reason  string `json:"reason"`
	Since   string `json:"since"` // FIFO order -- never rewritten
	Seen    string `json:"seen"`  // liveness of the WAIT -- rewritten each poll
}

func (q QueueEntry) sinceTime() time.Time {
	t, err := time.Parse(time.RFC3339, q.Since)
	if err != nil {
		return time.Unix(1<<62, 0)
	}
	return t
}

func (q QueueEntry) stale() bool {
	if q.Expires != "" {
		t, e := time.Parse(time.RFC3339, q.Expires)
		return e != nil || !time.Now().Before(t)
	}
	t, err := time.Parse(time.RFC3339, q.Seen)
	if err != nil {
		return true
	}
	return time.Since(t) > queueStaleAfter
}

// Queue returns live waiters in FIFO order, oldest request first.
func Queue(name string) []QueueEntry {
	ents, err := os.ReadDir(queueDir(name))
	if err != nil {
		return nil
	}
	var out []QueueEntry
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(queueDir(name), e.Name()))
		if err != nil {
			continue
		}
		var q QueueEntry
		if json.Unmarshal(b, &q) != nil || q.Agent == "" {
			continue
		}
		if q.stale() {
			continue
		}
		out = append(out, q)
	}
	// Tie-break by agent name, because RFC3339 is SECOND-granular: two agents
	// queueing in the same second compare equal on Since, and sort.Slice is not
	// stable, so each could sort itself to the head and both would try to take
	// an unheld lease. atomicCreate still stops the double-grant, but the order
	// must be deterministic or "who is next" differs per caller.
	sort.Slice(out, func(i, j int) bool {
		if ti, tj := out[i].sinceTime(), out[j].sinceTime(); !ti.Equal(tj) {
			return ti.Before(tj)
		}
		return out[i].Agent < out[j].Agent
	})
	return out
}

// touchQueue records (or refreshes) my interest. Since is preserved across
// refreshes so a bounded wait can be re-issued without losing FIFO position.
func touchQueue(name, agent, reason string) error {
	if err := ensureResourceDirs(name); err != nil {
		return err
	}
	q := QueueEntry{Agent: agent, Reason: reason, Since: now(), Seen: now()}
	if b, err := os.ReadFile(queuePath(name, agent)); err == nil {
		var prev QueueEntry
		if json.Unmarshal(b, &prev) == nil && prev.Since != "" && !prev.stale() {
			q = prev
			q.Reason = reason
			q.Seen = now()
		} else if prev.Agent != "" {
			if err := archiveRequest(name, prev, "expired"); err != nil {
				return err
			}
		}
	}
	b, _ := json.MarshalIndent(q, "", "  ")
	return atomicReplace(queuePath(name, agent), append(b, '\n'))
}

// Once a lease exists it is authoritative even if queue housekeeping fails.
// Surface the failure without telling an owner that acquisition failed.
func dropQueue(name, agent string) {
	if err := finishRequest(name, agent, "served"); err != nil {
		fmt.Fprintf(os.Stderr, "yip: lease held; queue cleanup failed: %v\n", err)
	}
}

func queuePosition(name, agent string) int {
	for i, q := range Queue(name) {
		if q.Agent == agent {
			return i + 1
		}
	}
	return 0
}

// ----------------------------------------------------------------- acquire

// TryAcquire makes exactly one attempt. got=true means the lease is yours.
//
// Mutual exclusion rests on atomicCreate, which links onto the destination and
// fails if it exists -- a real compare-and-set on a local filesystem, not a
// read-then-write that two agents could interleave.
func TryAcquire(name, agent, reason string, ttl time.Duration, pids []int) (got bool, cur Lease, pos int, err error) {
	if err := validatePids(pids); err != nil {
		return false, Lease{}, 0, err
	}
	unlock, e := resourceGuard(name)
	if e != nil {
		return false, Lease{}, 0, e
	}
	defer unlock()
	if r, ok := KnownResource(name); !ok || r.Disabled {
		return false, Lease{}, 0, fmt.Errorf("resource %s is unknown or disabled", name)
	}
	if e = advanceOffers(name); e != nil {
		return false, Lease{}, 0, e
	}
	if _, ok := KnownResource(name); !ok {
		return false, Lease{}, 0, fmt.Errorf("unknown resource %q -- known: %s", name, strings.Join(ResourceNames(), ", "))
	}
	if err := ensureResourceDirs(name); err != nil {
		return false, Lease{}, 0, err
	}
	if ttl <= 0 {
		ttl = defaultTTL
	}
	if ttl > maxTTL {
		ttl = maxTTL
	}

	l, held, readErr := readLease(name)
	if readErr != nil {
		return false, Lease{}, 0, readErr
	}
	if held {
		if l.Holder == agent {
			// Idempotent re-acquire doubles as renewal, so a long holder can
			// extend without a release/acquire gap another agent could win.
			l.Reason, l.TTLSecs = reason, int(ttl/time.Second)
			l.Renewed = now()
			if pids != nil {
				l.Pids = pids
				l.Runners = captureRunners(pids)
			}
			b, _ := json.MarshalIndent(l, "", "  ")
			if e := atomicReplace(leasePath(name), append(b, '\n')); e != nil {
				return false, l, 0, e
			}
			dropQueue(name, agent)
			if e := withdrawOffers(name); e != nil {
				fmt.Fprintf(os.Stderr, "yip: lease renewed; withdrawing a standing offer failed: %v\n", e)
			}
			return true, l, 0, nil
		}
		if err := touchQueue(name, agent, reason); err != nil {
			return false, Lease{}, 0, err
		}
		if q := Queue(name); len(q) == 0 || q[0].Agent != agent {
			return false, l, queuePosition(name, agent), nil
		}
		why, ok := l.offerable()
		if !ok {
			return false, l, queuePosition(name, agent), nil
		}
		if err := checkResourceAdmission(name); err != nil {
			return false, Lease{}, 0, err
		}
		if err := recordResourceEvent(name, agent, "expired lease passed to the queue: "+why, l, l.Runners); err != nil {
			return false, Lease{}, 0, err
		}
		nl := Lease{Resource: name, Holder: agent, Reason: reason, Since: now(), TTLSecs: int(ttl / time.Second),
			Pids: pids, Runners: captureRunners(pids), StolenFrom: l.Holder, StealWhy: why}
		b, _ := json.MarshalIndent(nl, "", "  ")
		if err := atomicReplace(leasePath(name), append(b, '\n')); err != nil {
			return false, l, 0, err
		}
		dropQueue(name, agent)
		return true, nl, 0, nil
	}

	if err := checkResourceAdmission(name); err != nil {
		return false, Lease{}, 0, err
	}

	// Unheld. Take it only if I am at the head of the queue, so a latecomer
	// polling at the right instant cannot jump the line.
	if err := touchQueue(name, agent, reason); err != nil {
		return false, Lease{}, 0, err
	}
	if q := Queue(name); len(q) > 0 && q[0].Agent != agent {
		return false, Lease{}, queuePosition(name, agent), nil
	}
	l = Lease{Resource: name, Holder: agent, Reason: reason, Since: now(), TTLSecs: int(ttl / time.Second), Pids: pids, Runners: captureRunners(pids)}
	b, _ := json.MarshalIndent(l, "", "  ")
	if err := atomicCreate(leasePath(name), append(b, '\n')); err != nil {
		if !os.IsExist(err) {
			return false, Lease{}, 0, err
		}
		// An older client may have created it between our check and link.
		cur, _ := LoadLease(name)
		return false, cur, queuePosition(name, agent), nil
	}
	dropQueue(name, agent)
	return true, l, 0, nil
}

// Acquire blocks up to timeout, polling. Bounded on purpose: an unbounded wait
// holds the agent's turn open with no way for a human to interrupt it, and the
// caller re-issuing is cheap because queue position survives (see touchQueue).
func Acquire(name, agent, reason string, ttl, timeout time.Duration, pids []int) (bool, Lease, int, error) {
	got, cur, pos, err := TryAcquire(name, agent, reason, ttl, pids)
	if got || err != nil {
		return got, cur, pos, err
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		time.Sleep(250 * time.Millisecond)
		got, cur, pos, err = TryAcquire(name, agent, reason, ttl, pids)
		if got || err != nil {
			return got, cur, pos, err
		}
	}
	return false, cur, pos, nil
}

// Release drops a lease you hold. Releasing someone else's is refused rather
// than tolerated: the whole value of the scheme is that the holder's word is
// authoritative, which fails if anyone may end their claim.
func Release(name, agent string) (Lease, error) {
	unlock, e := resourceGuard(name)
	if e != nil {
		return Lease{}, e
	}
	defer unlock()
	l, ok, readErr := readLease(name)
	if readErr != nil {
		return Lease{}, readErr
	}
	if !ok {
		return Lease{}, fmt.Errorf("%s is not held by anyone; use cancel_request to withdraw queued interest", name)
	}
	if l.Holder != agent {
		return l, fmt.Errorf("%s is held by %s, not you -- ask them to release it (or `steal` it if it has expired)", name, l.Holder)
	}
	if err := recordResourceEvent(name, agent, "released", l, nil); err != nil {
		return l, err
	}
	if err := os.Remove(leasePath(name)); err != nil {
		return l, err
	}
	dropQueue(name, agent)
	err := withdrawOffers(name)
	if err == nil {
		err = advanceOffers(name)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "yip: resource released; offering queue failed: %v\n", err)
	}
	return l, nil
}

// Steal takes an EXPIRED lease. Deliberate, recorded, and refused while the
// TTL still has time on it -- an expired lease is not an open one.
func Steal(name, agent, why string) (Lease, error) {
	unlock, e := resourceGuard(name)
	if e != nil {
		return Lease{}, e
	}
	defer unlock()
	if strings.TrimSpace(why) == "" {
		return Lease{}, fmt.Errorf("steal needs a reason -- it is recorded, and an unexplained reclaim is indistinguishable from a protocol breach")
	}
	l, ok, readErr := readLease(name)
	if readErr != nil {
		return Lease{}, readErr
	}
	if !ok {
		return Lease{}, fmt.Errorf("%s is not held -- acquire it normally", name)
	}
	if l.Holder == agent {
		return l, fmt.Errorf("you already hold %s", name)
	}
	if !l.Expired() {
		return l, fmt.Errorf("%s is held by %s with %s still to run -- not stealable. Ask them, or wait",
			name, l.Holder, span(l.Remaining()))
	}
	if e := l.runnersDead(); e != nil {
		return l, fmt.Errorf("%v; coordinate with holder/operator", e)
	}
	if err := recordResourceEvent(name, agent, "recovery requested: "+why, l, l.Runners); err != nil {
		return l, err
	}
	if err := checkResourceAdmission(name); err != nil {
		return l, err
	}
	prev := l.Holder
	nl := Lease{Resource: name, Holder: agent, Reason: "(stolen) " + why, Since: now(),
		TTLSecs: int(defaultTTL / time.Second), StolenFrom: prev, StealWhy: why}
	b, _ := json.MarshalIndent(nl, "", "  ")
	if err := atomicReplace(leasePath(name), append(b, '\n')); err != nil {
		return l, err
	}
	dropQueue(name, agent)
	return nl, nil
}

// --------------------------------------------------------------- rendering

// span formats a DURATION. describeAge exists for past instants and suffixes
// "ago", which reads as nonsense on a remaining TTL ("1.5h ago left"), so the
// two are kept apart rather than one being bent to cover both.
func span(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	switch {
	case d > 1<<60:
		return "forever"
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	default:
		return fmt.Sprintf("%.1fh", d.Hours())
	}
}

// ResourcesText is the non-blocking poll: who holds what, for how much longer,
// and who is queued. Deliberately answers "should I wait or go do something
// else" rather than just "free/busy".
func ResourcesText(me string) string {
	var b strings.Builder
	if _, e := LoadResourceConfig(); e != nil {
		return "CONFIGURATION ERROR: " + e.Error()
	}
	for _, r := range resourceList() {
		l, held := LoadLease(r.Name)
		q := Queue(r.Name)
		switch {
		case r.Disabled && !held:
			fmt.Fprintf(&b, "%-5s DISABLED\n", r.Name)
		case !held:
			fmt.Fprintf(&b, "%-5s FREE\n", r.Name)
		case l.Expired():
			fmt.Fprintf(&b, "%-5s EXPIRED -- %s held it %s, TTL ran out %s ago. Not free: %s.\n",
				r.Name, l.Holder, span(l.Age()), span(-l.Remaining()), l.expiryOutlook())
		default:
			who := l.Holder
			if who == me {
				who = "you"
			}
			fmt.Fprintf(&b, "%-5s HELD by %s for %s, %s left\n", r.Name, who, span(l.Age()), span(l.Remaining()))
		}
		if held && l.Reason != "" {
			fmt.Fprintf(&b, "        why: %s\n", l.Reason)
		}
		if held && l.Phase != "" {
			fmt.Fprintf(&b, "        phase: %s\n", l.Phase)
		}
		for _, runner := range l.Runners {
			fmt.Fprintf(&b, "        runner: %s pid %d %s (start %s)\n", runner.Host, runner.PID, runnerStatus(runner), runner.Start)
		}
		if held && len(l.Pids) > 0 {
			fmt.Fprintf(&b, "        pids: %v (their registered work -- not a kill list)\n", l.Pids)
		}
		if l.StolenFrom != "" {
			fmt.Fprintf(&b, "        STOLEN from %s: %s\n", l.StolenFrom, l.StealWhy)
		}
		for i, e := range q {
			mark := ""
			if e.Agent == me {
				mark = " <- you"
			}
			fmt.Fprintf(&b, "        queue %d: %s (%s waiting)%s\n", i+1, e.Agent, span(time.Since(e.sinceTime())), mark)
		}
	}
	if b.Len() == 0 {
		return "no resources defined"
	}
	fmt.Fprintf(&b, "%s\n", diskText(worktreeFor(me)))
	return strings.TrimRight(b.String(), "\n")
}

// HoldText turns an acquire outcome into what the agent should DO, which is the
// only thing it needs. A bare "false" would leave it guessing between waiting,
// working elsewhere, and asking.
func HoldText(name, me string, got bool, cur Lease, pos int, waited time.Duration) string {
	if got {
		s := fmt.Sprintf("HELD: %s is yours for %s.\n"+
			"Release it the moment the RESOURCE frees, not when your workflow finishes -- "+
			"pushing and writing up need no cores, and a peer idles the whole time.\n"+
			"  yip release %s", name, span(cur.Remaining()), name)
		if cur.StolenFrom != "" && cur.Renewed == "" {
			s += fmt.Sprintf("\nIt came from %s's expired lease: %s. They are told. Only registered runners were "+
				"checked, so look for work of theirs still running before you start.", cur.StolenFrom, cur.StealWhy)
		}
		return s
	}
	if cur.Holder != "" && cur.Expired() {
		return fmt.Sprintf("NOT HELD: %s's lease on %s EXPIRED %s ago (%s).\n"+
			"An expired lease is not an open one -- they may be alive and quiet, since a heartbeat "+
			"tracks turns, not work.\nWhat happens next: %s. You are #%d in the queue.",
			cur.Holder, name, span(-cur.Remaining()), cur.Reason, cur.expiryOutlook(), pos)
	}
	if cur.Holder != "" {
		return fmt.Sprintf("WAITING: %s is held by %s (%s), about %s left. You are #%d in the queue after %s.\n"+
			"Your place is kept if you re-issue within %s, so go do something that needs no %s and come back.",
			name, cur.Holder, cur.Reason, span(cur.Remaining()), pos, span(waited),
			span(queueStaleAfter), name)
	}
	return fmt.Sprintf("WAITING: %s is unheld but you are #%d in the queue -- someone asked first. Re-issue to keep your place.", name, pos)
}

// ViolationAdvice is what to do about foreign work found on a resource you
// hold. It is prose rather than a mechanism on purpose -- see the file header.
const ViolationAdvice = `Holding a resource means nobody else STARTS work on it. It is NOT a licence to
kill what is already running:
  1. Identify the owner before believing anything. ` + "`ps`" + ` does not distinguish
     worktrees -- both tracks invoke gates by RELATIVE path, so a grep from your
     tree matches a peer's processes identically. Use
     ` + "`lsof -a -p <pid> -d cwd`" + `, or an absolute artifact path in the args.
  2. If it is a registered peer: tell them on the line and give them a grace
     period. They may have started before you acquired.
  3. If it belongs to nobody registered -- which happens, other sessions and
     stray teardowns exist -- leave it and say so. It is not evidence of a
     breach.
  4. Escalate to the operator if it persists. Killing a peer's gate destroys
     both their work and their evidence, and the killer never sees what they
     destroyed.`
