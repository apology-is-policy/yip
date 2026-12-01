package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"syscall"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
)

type trunkPlan struct {
	LocalLine, Root, Roster               string
	Dir, LineID, Descriptor, Credential   string
	Origin, Carrier, TLSPolicy, Namespace string
	Generation, RelayGeneration           uint64
	Actors                                map[string]string
	History                               trunkHistory
}
type trunkReview struct {
	Plan            trunkPlan
	Create          []string
	Occupied, Limit int64
}
type trunkJournal struct {
	Version       int
	Review, State string
	Plan          trunkPlan
	Verified      []string
	Declaring     string
}

func trunkJournalPath() string { return filepath.Join(Root(), "trunk.json") }
func trunkHash(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	} // only JSON data structs
	return fmt.Sprintf("%x", sha256.Sum256(b))
}
func digestHex(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func readTrunkJournal() (trunkJournal, error) {
	var j trunkJournal
	if _, err := os.Stat(trunkJournalPath()); os.IsNotExist(err) {
		return j, nil
	}
	err := readState(trunkJournalPath(), &j)
	if err == nil && (j.Version != 1 || !digestHex(j.Review) || j.Plan.Generation == 0 || !digestHex(j.Plan.History.Digest)) {
		err = errors.New("invalid Trunk journal")
	}
	return j, err
}
func trunkRoster(overrides map[string]string) (map[string]string, string, error) {
	var m Members
	if err := readState(membersPath(), &m); err != nil {
		return nil, "", err
	}
	s, err := loadSeatsStrict()
	if err != nil {
		return nil, "", err
	}
	b, err := loadBindingsStrict()
	if err != nil {
		return nil, "", err
	}
	actors := map[string]string{}
	for _, a := range m.Members {
		actors[a] = a
	}
	for a := range s.Seats {
		actors[a] = a
	}
	for a, bd := range b.Bindings {
		if procAlive(bd.Session) {
			actors[a] = a
		}
	}
	if len(actors) == 0 {
		return nil, "", errors.New("add an Extension to this local Line first")
	}
	for a, r := range overrides {
		if _, ok := actors[a]; !ok {
			return nil, "", fmt.Errorf("unknown local Extension %q", a)
		}
		actors[a] = r
	}
	names := map[string]string{}
	for a, r := range actors {
		if !validComponent(a) || !validComponent(r) {
			return nil, "", fmt.Errorf("invalid Extension or actor name %q → %q", a, r)
		}
		if other, ok := names[r]; ok {
			return nil, "", fmt.Errorf("%s and %s both map to %s; choose distinct actor names", other, a, r)
		}
		names[r] = a
	}
	return actors, trunkHash([]any{m, s, b, actors}), nil
}

func assessTrunk(cl *ldrclient.Client, p trunkPlan) (trunkReview, error) {
	r := trunkReview{Plan: p}
	st, _, err := validateLDRClientAndActor(cl, p.Dir, "", "")
	if err != nil {
		return r, err
	}
	line := cl.State().Line
	cred := line.Credentials[st.CredID]
	if cred == nil || cred.Revoked || !cred.Reader || !slices.Contains(st.HasEpochKeys, uint64(st.KeyEpoch)) || line.RekeyPending {
		return r, errors.New("workstation needs an active reader grant and the current epoch key; sync or finish activation first")
	}
	desc, d, _, _ := cl.Descriptor()
	r.Plan.LineID = st.LineID
	r.Plan.Credential = st.CredID
	r.Plan.Descriptor = fmt.Sprintf("%x", d)
	r.Plan.Origin = desc.RelayOrigin.URL
	r.Plan.Carrier = desc.RelayOrigin.SessionBinding
	r.Plan.TLSPolicy = desc.RelayOrigin.TLSPolicy
	r.Plan.RelayGeneration = st.Generation
	r.Plan.Namespace = cred.Namespace
	r.Limit = cred.ActorLimit
	for _, a := range line.Actors {
		if a.Live && a.Namespace == cred.Namespace {
			r.Occupied++
		}
	}
	for _, actor := range p.Actors {
		a := line.Actors[actor]
		switch {
		case slices.Contains(line.Tombstones.Actors, actor) || (a != nil && !a.Live):
			return r, fmt.Errorf("actor %q has been retired or reserved; choose another relay name for this Extension", actor)
		case a != nil && (a.Cred != st.CredID || a.Namespace != cred.Namespace):
			return r, fmt.Errorf("actor %q belongs to another workstation; choose another relay name for this Extension", actor)
		case a == nil:
			r.Create = append(r.Create, actor)
		}
	}
	sort.Strings(r.Create)
	if r.Occupied+int64(len(r.Create)) > r.Limit {
		return r, fmt.Errorf("grant has %d slots, %d occupied; these Extensions need %d new slots. Ask the operator about capacity or use a separate local Line with fewer Extensions", r.Limit, r.Occupied, len(r.Create))
	}
	return r, nil
}
func showTrunkReview(w io.Writer, r trunkReview) {
	p := r.Plan
	fmt.Fprintf(w, "Plan %s\n%s → %s\nCarrier %s · origin TLS %s\nRelay Line %s\nDescriptor %s\nWorkstation %s · namespace %s\nActor grant: %d occupied of %d, %d to declare.\n", trunkHash(r), p.LocalLine, p.Origin, p.Carrier, p.TLSPolicy, p.LineID, p.Descriptor, p.Credential, p.Namespace, r.Occupied, r.Limit, len(r.Create))
	for _, a := range slices.Sorted(maps.Keys(p.Actors)) {
		verb := "reuse"
		if slices.Contains(r.Create, p.Actors[a]) {
			verb = "declare"
		}
		fmt.Fprintf(w, "  %s → %s (%s)\n", a, p.Actors[a], verb)
	}
	fmt.Fprintf(w, "Local archive: %d calls, %d broadcast files, %d roadmap files; %d files, %d bytes.\n", len(p.History.Calls), p.History.Broadcasts, p.History.Roadmaps, p.History.Files, p.History.Bytes)
	for _, c := range p.History.Calls {
		fmt.Fprintln(w, "  "+terminalText(c))
	}
	fmt.Fprintf(w, "Archive on this machine: %s\nAfter Apply, new conversations use the relay. Earlier history and resource leases stay on this machine.\n", trunkArchivePath(p.Generation, p.History.Digest))
}

func runTrunk(ctx context.Context, dir string, overrides map[string]string, expect string, out io.Writer, afterDeclare func(string) error) error {
	if dir == "" {
		return errors.New("choose the enrolled client directory (--dir)")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	abs, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return err
	}
	if _, err = os.Stat(Root()); err != nil {
		return err
	}
	unlock, err := fileGuard(membersPath())
	if err != nil {
		return err
	}
	defer unlock()
	j, err := readTrunkJournal()
	if err != nil {
		return err
	}
	att, active, err := loadLDRAttachment()
	if err != nil {
		return err
	}
	if active {
		if att.Version == 2 && expect != "" && att.Review == expect && sameDir(att.ClientDir, abs) {
			if j.Review != expect || !maps.Equal(att.Actors, j.Plan.Actors) {
				return errors.New("active route has changed since this plan was applied; inspect trunk status")
			}
			if err := wizardSyncDir(Root()); err != nil {
				return err
			}
			for k, v := range overrides {
				if att.Actors[k] != v {
					return errors.New("mapping differs from the applied plan")
				}
			}
			fmt.Fprintf(out, "Trunk already connected to %s (routing generation %d).\n", att.LineID, att.RoutingGeneration)
			return nil
		}
		return errors.New("this Line already routes to a relay; inspect its connection in Relays or trunk status")
	}
	actors, revision, err := trunkRoster(overrides)
	if err != nil {
		return err
	}
	g := j.Plan.Generation + 1
	if j.State == "pending" {
		g = j.Plan.Generation
	}
	if g == 0 {
		return errors.New("routing generation exhausted")
	}
	h, err := scanTrunkHistory(nil)
	if err != nil {
		return err
	}
	p := trunkPlan{LocalLine: activeLine, Root: Root(), Dir: abs, Roster: revision, Actors: actors, Generation: g, History: h}
	cl, err := ldrclient.OpenClientWait(ctx, abs)
	if err != nil {
		return err
	}
	defer cl.Close()
	sess, err := cl.Dial(ctx, ldrcrypto.PrincipalCredential)
	if err != nil {
		return err
	}
	defer sess.Close()
	if _, err = cl.Sync(ctx, sess); err != nil {
		return err
	}
	r, err := assessTrunk(cl, p)
	if err != nil {
		return err
	}
	if j.State == "pending" && (j.Plan.LineID != r.Plan.LineID || j.Plan.Descriptor != r.Plan.Descriptor || j.Plan.Credential != r.Plan.Credential || j.Plan.Dir != abs) {
		return errors.New("a different Trunk is pending; inspect trunk status and cancel that plan first")
	}
	if expect == "" {
		showTrunkReview(out, r)
		return nil
	}
	resuming := j.State == "pending" && expect == j.Review && trunkHash(j.Plan) == trunkHash(r.Plan)
	if !resuming && expect != trunkHash(r) {
		return errors.New("review is stale; review again before applying")
	}
	if !resuming {
		var declaring string
		var previous []string
		if j.State == "pending" {
			previous = j.Verified
			declaring = j.Declaring
		}
		j = trunkJournal{Version: 1, Review: expect, State: "pending", Plan: r.Plan, Verified: previous, Declaring: declaring}
		if err := writeState(trunkJournalPath(), j); err != nil {
			return err
		}
	}
	if err := prepareTrunkActors(ctx, cl, sess, &j, trunkJournalPath(), afterDeclare); err != nil {
		return err
	}
	// Never wait here while holding a client lock. A local writer which
	// started before the switch must finish, then a new review can see its work.
	finish, err := fileGuardMode(trunkRouteLock(), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		return fmt.Errorf("could not fence local history; retry after active writers finish: %w", err)
	}
	defer finish()
	_, revision, err = trunkRoster(overrides)
	if err != nil {
		return err
	}
	if revision != p.Roster {
		return errors.New("Extension registrations changed; review again")
	}
	if err = stageTrunkArchive(g, h.Digest); err != nil {
		return err
	}
	// An operator may have changed the relay while a large archive was
	// being written. Re-read the authenticated roster before exposing it.
	if _, err = cl.Sync(ctx, sess); err != nil {
		return err
	}
	final, err := assessTrunk(cl, p)
	if err != nil {
		return err
	}
	if len(final.Create) != 0 || trunkHash(final.Plan) != trunkHash(j.Plan) {
		return errors.New("relay mappings or identity changed before cutover; review again")
	}
	att = LDRAttachment{Version: 2, ClientDir: abs, CredID: j.Plan.Credential, Actors: actors, LineID: j.Plan.LineID, Descriptor: j.Plan.Descriptor, RoutingGeneration: g, Review: expect, ArchiveDigest: h.Digest}
	if err = writeState(ldrAttachmentPath(), att); err != nil {
		return err
	}
	// The attachment is the commit record. Status and retries recognize it
	// even if execution ended immediately after its rename.
	fmt.Fprintf(out, "Connected %d Extensions to %s at %s. Routing generation %d.\nLocal archive: %s\n", len(actors), att.LineID, j.Plan.Origin, g, trunkArchivePath(g, h.Digest))
	return nil
}

func prepareTrunkActors(ctx context.Context, cl *ldrclient.Client, sess *ldrrelay.SessionClient, j *trunkJournal, journalPath string, afterDeclare func(string) error) error {
	// Reconcile a lost reply before issuing another signed operation. The
	// verified roster is authoritative even if the process died before journaling.
	for {
		if err := cl.PrepareForMutation(ctx, sess, ldrcrypto.PrincipalCredential); err != nil {
			return err
		}
		next, err := assessTrunk(cl, j.Plan)
		if err != nil {
			return err
		}
		if trunkHash(next.Plan) != trunkHash(j.Plan) {
			return errors.New("target identity or recovery generation changed; review again")
		}
		if j.Declaring != "" {
			a := cl.State().Line.Actors[j.Declaring]
			if a != nil && a.Live && a.Cred == j.Plan.Credential && !slices.Contains(j.Verified, j.Declaring) {
				j.Verified = append(j.Verified, j.Declaring)
			}
			j.Declaring = ""
			if err := writeState(journalPath, j); err != nil {
				return err
			}
		}
		if len(next.Create) == 0 {
			break
		}
		actor := next.Create[0]
		j.Declaring = actor
		if err := writeState(journalPath, j); err != nil {
			return err
		}
		if _, err := cl.SubmitActorDeclare(ctx, sess, actor, next.Plan.Namespace); err != nil {
			return fmt.Errorf("declare %s: %w", actor, err)
		}
		// A lost response or a process exit here leaves the proposed actor
		// in the journal. On restart, verified relay state settles its outcome.
		if afterDeclare != nil {
			if err := afterDeclare(actor); err != nil {
				return err
			}
		}
		j.Declaring = ""
		j.Verified = append(j.Verified, actor)
		if err := writeState(journalPath, j); err != nil {
			return err
		}
	}
	return nil
}

func trunkRouteLock() string            { return filepath.Join(Root(), "trunk-route") }
func trunkWriterGuard() (func(), error) { return fileGuardMode(trunkRouteLock(), syscall.LOCK_SH) }
