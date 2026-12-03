package ldrvault

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/apology-is-policy/yip/internal/sealfile"
)

// walkFS is a set of file operations for the random walk: the n-th operation
// does not happen (it fails, or with stop the walk's process "dies" there),
// and syncs do nothing, since nothing here survives the test anyway. With
// n == 0 nothing ever fails.
func walkFS(n int, stop bool) *fsys {
	ops := 0
	hit := func() bool {
		ops++
		if ops == n && stop {
			panic(errInjected)
		}
		return ops == n
	}
	return &fsys{
		syncFile: func(*os.File) error {
			if hit() {
				return errInjected
			}
			return nil
		},
		syncDir: func(string) error {
			if hit() {
				return errInjected
			}
			return nil
		},
		rename: func(from, to string) error {
			if hit() {
				return errInjected
			}
			return os.Rename(from, to)
		},
		link: func(from, to string) error {
			if hit() {
				return errInjected
			}
			return os.Link(from, to)
		},
		remove: func(name string) error {
			if hit() {
				return errInjected
			}
			return os.Remove(name)
		},
		readFile: func(k sealfile.Kind, name string) ([]byte, error) {
			if hit() {
				return nil, errInjected
			}
			return sealfile.ReadFile(k, name)
		},
		lstat: func(name string) (os.FileInfo, error) {
			if hit() {
				return nil, errInjected
			}
			return os.Lstat(name)
		},
		readDir: func(name string) ([]os.DirEntry, error) {
			if hit() {
				return nil, errInjected
			}
			return os.ReadDir(name)
		},
	}
}

// walk drives one vault through a random sequence of saves, password changes,
// restores, undos and unlocks, any of which may be interrupted, and holds the
// files to what must be true after every step.
type walk struct {
	t    *testing.T
	rng  *rand.Rand
	path string
	want Expect
	// passwords maps a salt to the password that opens files with that salt.
	passwords map[string][]byte
	// pending is the password of a change that is being attempted.
	pending []byte
	// undoable is what the vault held before the restore whose result is
	// still in place; nil when there is none or the vault has changed since.
	undoable []byte
	n        int
	trace    []string
	// seen counts what the walks ran into, so that the test can show it
	// reached the cases it is there for.
	seen map[string]int
}

func (w *walk) failf(format string, args ...any) {
	w.t.Helper()
	w.t.Fatalf("%s\nsteps so far:\n  %s", fmt.Sprintf(format, args...), strings.Join(w.trace, "\n  "))
}

func (w *walk) read(suffix string) []byte {
	raw, err := os.ReadFile(w.path + suffix)
	if err != nil {
		return nil
	}
	return raw
}

// kept returns the vault file inside the replaced file, or nil when there is
// no replaced file.
func (w *walk) kept() []byte {
	w.t.Helper()
	raw := w.read(replacedSuffix)
	if raw == nil {
		return nil
	}
	_, inner, ok := unpackReplaced(raw)
	if !ok {
		w.failf("the file at the replaced file's name is not a replaced file")
	}
	return inner
}

// password returns the password for a managed file, learning the password of
// a change in progress when a new salt appears.
func (w *walk) password(raw []byte, what string) []byte {
	w.t.Helper()
	h, _, _, err := parseVault(raw)
	if err != nil {
		w.failf("%s is not a whole vault file: %v", what, err)
	}
	pw, ok := w.passwords[string(h.salt)]
	if !ok {
		if w.pending == nil {
			w.failf("%s is under a password setting nobody chose", what)
		}
		pw = w.pending
		w.passwords[string(h.salt)] = pw
	}
	return pw
}

// opens requires that a managed file is a whole vault file that opens with
// the password of its own setting.
func (w *walk) opens(raw []byte, what string) {
	w.t.Helper()
	if raw == nil {
		return
	}
	_, master, b, err := openVault(raw, Expect{Role: RoleAdmin, VaultID: w.want.VaultID}, w.password(raw, what))
	if err != nil {
		w.failf("%s does not open with the password of its own setting: %v", what, err)
	}
	b.wipe()
	for i := range master {
		master[i] = 0
	}
}

// invariants holds after every step, however the step ended.
func (w *walk) invariants() {
	w.t.Helper()
	if w.read("") == nil {
		w.failf("the vault is gone")
	}
	w.opens(w.read(""), "the vault")
	w.opens(w.read(bakSuffix), "the backup")
	w.opens(w.kept(), "the replaced file")
	// As long as an undo is owed, the file it needs is there. Nothing may
	// remove it but a change of the vault or the undo itself.
	if w.undoable != nil && !bytes.Equal(w.kept(), w.undoable) {
		w.failf("the file the last restore replaced is gone, and the vault has not changed since")
	}
}

// faulty picks where, if anywhere, the next operation is interrupted.
func (w *walk) faulty() (fs *fsys, desc string) {
	if w.rng.IntN(100) < 55 {
		return walkFS(0, false), "undisturbed"
	}
	n, stop := 1+w.rng.IntN(16), w.rng.IntN(2) == 0
	if stop {
		return walkFS(n, true), fmt.Sprintf("stopped dead at file operation %d", n)
	}
	return walkFS(n, false), fmt.Sprintf("file operation %d fails", n)
}

// inSession unlocks cleanly, runs fn with the faulty operations, and locks.
func (w *walk) inSession(faults *fsys, fn func(s *Session) error) (stopped bool, err error) {
	w.t.Helper()
	fs := walkFS(0, false)
	cur := w.read("")
	s, err := unlockWith(fs, w.path, w.want, w.password(cur, "the vault"))
	if err != nil {
		w.failf("a clean unlock failed: %v", err)
	}
	w.afterCleanUnlock()
	*fs = *faults
	stopped, err = stoppedAt(func() error { return fn(s) })
	*fs = *walkFS(0, false)
	if lerr := s.Lock(bg); lerr != nil {
		w.failf("Lock: %v", lerr)
	}
	return stopped, err
}

// afterCleanUnlock holds what a successful unlock promises about the files.
func (w *walk) afterCleanUnlock() {
	w.t.Helper()
	if left, _ := leftovers(w.path); len(left) != 0 {
		w.failf("scratch files remain after an unlock: %v", left)
	}
	cur, bak, rep := w.read(""), w.read(bakSuffix), w.read(replacedSuffix)
	if bak != nil {
		ch, _, _, _ := parseVault(cur)
		bh, _, _, err := parseVault(bak)
		if err != nil || !bytes.Equal(ch.salt, bh.salt) {
			w.failf("after an unlock the backup is not under the vault's password setting")
		}
	}
	if rep != nil && !undoes(rep, sha256.Sum256(cur)) {
		w.failf("after an unlock a replaced file lies beside a vault it cannot be put back over")
	}
	if (rep != nil) != (w.undoable != nil) {
		w.failf("after an unlock: a replaced file is there = %v, an undo is owed = %v", rep != nil, w.undoable != nil)
	}
}

func (w *walk) step() {
	w.t.Helper()
	before, bakBefore := w.read(""), w.read(bakSuffix)
	faults, how := w.faulty()
	switch op := w.rng.IntN(10); {
	case op < 3: // save
		w.n++
		value := fmt.Sprintf("value %d", w.n)
		w.trace = append(w.trace, "save, "+how)
		stopped, err := w.inSession(faults, func(s *Session) error {
			return s.Update(func(tx *Tx) error { return tx.PutState("k", []byte(value)) })
		})
		after := w.read("")
		switch {
		case stopped, errors.Is(err, ErrUncertain):
		case err == nil:
			if bytes.Equal(after, before) {
				w.failf("a save reported success and the vault did not change")
			}
			w.seen["a save"]++
		case errors.Is(err, ErrNotSaved):
			if !bytes.Equal(after, before) {
				w.failf("a save reported as not saved changed the vault")
			}
		default:
			w.failf("save: %v", err)
		}
		if !bytes.Equal(after, before) {
			if w.undoable != nil {
				w.seen["a save that ends the chance to undo"]++
			}
			w.undoable = nil
		}
		if stopped {
			w.seen["a save stopped dead"]++
		}

	case op < 5: // change the password
		w.n++
		oldSalt := saltOf(before)
		old := w.password(before, "the vault")
		w.pending = []byte(fmt.Sprintf("password number %d", w.n))
		w.trace = append(w.trace, "change the password, "+how)
		stopped, err := w.inSession(faults, func(s *Session) error { return s.ChangePassword(old, w.pending) })
		after := w.read("")
		if !bytes.Equal(after, before) {
			w.undoable = nil
		}
		w.invariants() // learns the new salt while the change is still pending
		w.pending = nil
		if stopped {
			w.seen["a password change stopped dead"]++
		}
		if errors.Is(err, ErrCleanupIncomplete) {
			w.seen["a password change with its cleanup interrupted"]++
		}
		if !stopped && err == nil {
			w.seen["a password change"]++
			// The change is complete: nothing managed is under the old setting.
			for name, raw := range map[string][]byte{"the vault": w.read(""), "the backup": w.read(bakSuffix), "the replaced file": w.kept()} {
				if raw != nil && bytes.Equal(saltOf(raw), oldSalt) {
					w.failf("after a completed password change %s is still under the old password", name)
				}
			}
			if left, _ := leftovers(w.path); len(left) != 0 {
				w.failf("after a completed password change scratch files remain: %v", left)
			}
		} else if !stopped && !errors.Is(err, ErrNotSaved) && !errors.Is(err, ErrUncertain) && !errors.Is(err, ErrCleanupIncomplete) {
			w.failf("change the password: %v", err)
		}

	case op < 7: // restore the backup
		if bakBefore == nil {
			return
		}
		w.trace = append(w.trace, "restore, "+how)
		stopped, err := stoppedAt(func() error {
			_, err := restoreWith(faults, w.path, w.want, w.password(bakBefore, "the backup"), RestoreOptions{AcceptOtherPassword: true})
			return err
		})
		after := w.read("")
		if !bytes.Equal(w.read(bakSuffix), bakBefore) {
			w.failf("a restore changed the backup")
		}
		switch {
		case !bytes.Equal(after, before):
			if !bytes.Equal(after, bakBefore) {
				w.failf("a restore put something other than the backup at the vault's name")
			}
			if !bytes.Equal(w.kept(), before) {
				w.failf("a restore replaced the vault without keeping what was there")
			}
			w.undoable = before
			w.seen["a restore"]++
			if !bytes.Equal(saltOf(before), saltOf(bakBefore)) {
				w.seen["a restore across a password change"]++
			}
			if stopped || err != nil {
				w.seen["a restore interrupted after it replaced the vault"]++
			}
		case !stopped && err == nil && !bytes.Equal(before, bakBefore):
			w.failf("a restore reported success and the vault is not the backup")
		case stopped || err != nil:
			w.seen["a restore interrupted before it replaced the vault"]++
			if errors.Is(err, ErrUnreadable) {
				w.seen["a restore that could not read a file"]++
			}
		default:
			w.seen["a restore that found its work done"]++
		}
		if !stopped && err != nil && !errors.Is(err, ErrNotSaved) && !errors.Is(err, ErrUncertain) && !errors.Is(err, ErrUnreadable) {
			w.failf("restore: %v", err)
		}

	case op < 9: // undo the restore
		rep := w.kept()
		pw := testPassword
		if rep != nil {
			pw = w.password(rep, "the replaced file")
		}
		w.trace = append(w.trace, "undo, "+how)
		stopped, err := stoppedAt(func() error {
			_, err := undoWith(faults, w.path, w.want, pw)
			return err
		})
		after := w.read("")
		if !bytes.Equal(w.read(bakSuffix), bakBefore) {
			w.failf("an undo changed the backup")
		}
		if !bytes.Equal(after, before) {
			// The one thing an undo may put at the vault's name is what the
			// last restore replaced, and only while nothing has changed since.
			if w.undoable == nil {
				w.failf("an undo changed the vault although there was nothing to undo")
			}
			if !bytes.Equal(after, w.undoable) {
				w.failf("an undo put back something other than what the last restore replaced")
			}
			w.undoable = nil
			w.seen["an undo"]++
			if stopped || err != nil {
				w.seen["an undo interrupted after it put the vault back"]++
			}
		} else if rep == nil && !stopped && !errors.Is(err, ErrNoUndo) && !errors.Is(err, ErrUnreadable) {
			w.failf("an undo with no replaced file: %v", err)
		} else if rep != nil && errors.Is(err, ErrNoUndo) {
			w.seen["an undo refused although a replaced file lay there"]++
		} else if errors.Is(err, ErrUnreadable) {
			w.seen["an undo that could not read a file"]++
		}
		if !stopped && err != nil && !errors.Is(err, ErrNoUndo) && !errors.Is(err, ErrNotSaved) &&
			!errors.Is(err, ErrUncertain) && !errors.Is(err, ErrCleanupIncomplete) && !errors.Is(err, ErrUnreadable) {
			w.failf("undo: %v", err)
		}

	default: // unlock with faults in the tidying, then lock
		w.trace = append(w.trace, "unlock, "+how)
		var s *Session
		stopped, err := stoppedAt(func() (err error) {
			s, err = unlockWith(faults, w.path, w.want, w.password(before, "the vault"))
			return err
		})
		if !stopped && err == nil {
			w.afterCleanUnlock()
			*faults = *walkFS(0, false)
			if err := s.Lock(bg); err != nil {
				w.failf("Lock: %v", err)
			}
		} else if !stopped && !errors.Is(err, errInjected) {
			w.failf("unlock: %v", err)
		} else {
			w.seen["an unlock interrupted while tidying"]++
			if errors.Is(err, ErrUnreadable) {
				w.seen["an unlock that could not read a file"]++
			}
		}
		if !bytes.Equal(w.read(""), before) {
			w.failf("an unlock changed the vault")
		}
	}
	w.invariants()
}

func saltOf(raw []byte) []byte {
	h, _, _, err := parseVault(raw)
	if err != nil {
		return nil
	}
	return h.salt
}

// A seeded random walk over everything that touches the vault's files. It is
// the check for mistakes in how the operations fit together, which is where
// the defects in the first build were: after any sequence, interrupted
// anywhere, the vault, the backup and the replaced file are whole files that
// open with their own passwords; a restore never changes the backup; and an
// undo puts back what the last restore replaced or nothing at all.
//
// YIP_VAULT_WALKS sets the number of sequences; the default keeps the test
// short.
func TestFilesStayWholeOverRandomSequences(t *testing.T) {
	walks, steps := 40, 40
	if v := os.Getenv("YIP_VAULT_WALKS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			t.Fatalf("YIP_VAULT_WALKS=%q", v)
		}
		walks = n
	}
	seen := map[string]int{}
	for seed := uint64(1); seed <= uint64(walks); seed++ {
		path := vaultPath(t)
		s := mustCreate(t, path, RoleAdmin)
		w := &walk{
			t:         t,
			rng:       rand.New(rand.NewPCG(seed, 0x9e3779b97f4a7c15)),
			path:      path,
			want:      Expect{Role: RoleAdmin, VaultID: s.Info().VaultID},
			passwords: map[string][]byte{},
			seen:      seen,
		}
		w.passwords[string(saltOf(mustRead(t, path)))] = testPassword
		putState(t, s, "k", "value 0")
		mustLock(t, s)
		w.trace = append(w.trace, fmt.Sprintf("seed %d", seed))
		for i := 0; i < steps; i++ {
			w.step()
		}
		// At the end a clean unlock still works, and leaves things tidy.
		if _, err := w.inSession(walkFS(0, false), func(*Session) error { return nil }); err != nil {
			w.failf("the last unlock: %v", err)
		}
	}
	// A walk that never reached these would be checking nothing. (An undo
	// refused beside a stale replaced file is counted too, but is too rare to
	// require here; TestNothingToUndoOnceTheVaultHasChanged sets it up.)
	for _, what := range []string{
		"a save", "a save stopped dead", "a save that ends the chance to undo",
		"a password change", "a password change stopped dead", "a password change with its cleanup interrupted",
		"a restore", "a restore across a password change", "a restore that found its work done",
		"a restore interrupted before it replaced the vault", "a restore interrupted after it replaced the vault",
		"an undo", "an undo interrupted after it put the vault back",
		"an unlock interrupted while tidying",
		"a restore that could not read a file", "an undo that could not read a file", "an unlock that could not read a file",
	} {
		if seen[what] == 0 {
			t.Errorf("the walks never ran into %s", what)
		}
	}
	t.Logf("%d sequences of %d steps ran into: %v", walks, steps, seen)
}
