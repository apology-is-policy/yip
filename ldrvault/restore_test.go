package ldrvault

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/apology-is-policy/yip/internal/sealfile"
)

var errInjected = errors.New("injected")

func mustRead(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", filepath.Base(name), err)
	}
	return raw
}

// kept returns the vault file that a restore kept beside the vault at path,
// or nil when there is none.
func kept(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path + replacedSuffix)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("read the replaced file: %v", err)
	}
	_, inner, ok := unpackReplaced(raw)
	if !ok {
		t.Fatal("the file at the replaced file's name is not a replaced file")
	}
	return inner
}

func mustWrite(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", filepath.Base(name), err)
	}
}

// threeGenerations makes a locked vault at generation 3 holding "three", with
// its backup at generation 2 holding "two". It returns the bytes of both.
func threeGenerations(t *testing.T) (path string, want Expect, gen2, gen3 []byte) {
	t.Helper()
	path = vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	want = Expect{Role: RoleAdmin, VaultID: s.Info().VaultID}
	putState(t, s, "k", "two")
	putState(t, s, "k", "three")
	mustLock(t, s)
	return path, want, mustRead(t, path+bakSuffix), mustRead(t, path)
}

// failingFS returns file operations of which the n-th does not happen,
// counted from one over all kinds together, reads included, and the number of
// operations that were asked for. With stop set, the n-th operation panics
// instead of returning an error: nothing after it runs, not even the tidying
// that follows a reported failure, which is what the files look like when the
// process dies at that point.
//
// A read that does not happen fails the way a disk error or a refused
// permission does. It is not "no such file".
//
// Syncs are counted and can be the operation that fails, but they do not go
// to the disk: nothing here has to survive the test, and a real sync costs
// more than everything else in these tests together.
func failingFS(n int, stop bool) (*fsys, *int) {
	ops := new(int)
	hit := func() bool {
		*ops++
		if *ops == n && stop {
			panic(errInjected)
		}
		return *ops == n
	}
	d := defaultFS()
	return &fsys{
		syncFile: func(f *os.File) error {
			if hit() {
				return errInjected
			}
			return nil
		},
		syncDir: func(dir string) error {
			if hit() {
				return errInjected
			}
			return nil
		},
		rename: func(from, to string) error {
			if hit() {
				return errInjected
			}
			return d.rename(from, to)
		},
		link: func(from, to string) error {
			if hit() {
				return errInjected
			}
			return d.link(from, to)
		},
		remove: func(name string) error {
			if hit() {
				return errInjected
			}
			return d.remove(name)
		},
		readFile: func(k sealfile.Kind, name string) ([]byte, error) {
			if hit() {
				return nil, errInjected
			}
			return d.readFile(k, name)
		},
		lstat: func(name string) (os.FileInfo, error) {
			if hit() {
				return nil, errInjected
			}
			return d.lstat(name)
		},
		readDir: func(name string) ([]os.DirEntry, error) {
			if hit() {
				return nil, errInjected
			}
			return d.readDir(name)
		},
	}, ops
}

// quietFS returns file operations that never fail and whose syncs do not go
// to the disk, for the many repetitions of the tests that break an operation
// at each step.
func quietFS() *fsys {
	fs, _ := failingFS(0, false)
	return fs
}

// cloneVault copies the files beside a vault, the lock file aside, into a
// fresh folder and returns the vault's path there. Nothing in a vault's files
// depends on where they lie.
func cloneVault(t *testing.T, path string) string {
	t.Helper()
	dir := filepath.Dir(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	to := t.TempDir()
	for _, e := range entries {
		if e.Name() == filepath.Base(path)+lockSuffix {
			continue
		}
		mustWrite(t, filepath.Join(to, e.Name()), mustRead(t, filepath.Join(dir, e.Name())))
	}
	return filepath.Join(to, filepath.Base(path))
}

// stoppedAt runs fn and reports whether it ended in the panic of a failingFS
// that was told to stop.
func stoppedAt(fn func() error) (stopped bool, err error) {
	defer func() {
		if r := recover(); r != nil {
			if r != errInjected {
				panic(r)
			}
			stopped = true
		}
	}()
	return false, fn()
}

var faultModes = []struct {
	name string
	stop bool
}{
	{"the operation fails", false},
	{"the process stops", true},
}

// restoreSetup is one starting point for a restore: a backup at generation 2
// under testPassword, and something at the vault's name.
type restoreSetup struct {
	path   string
	want   Expect
	gen2   []byte
	before []byte // what is at the vault's name; nil for no file
	kept   bool   // a restore keeps it as the replaced file
}

var restoreSetups = []struct {
	name  string
	build func(t *testing.T) restoreSetup
}{
	{"over a healthy newer generation", func(t *testing.T) restoreSetup {
		path, want, gen2, gen3 := threeGenerations(t)
		return restoreSetup{path, want, gen2, gen3, true}
	}},
	{"over a damaged file", func(t *testing.T) restoreSetup {
		path, want, gen2, gen3 := threeGenerations(t)
		gen3[len(gen3)-1] ^= 1
		mustWrite(t, path, gen3)
		return restoreSetup{path, want, gen2, gen3, false}
	}},
	{"over an empty file", func(t *testing.T) restoreSetup {
		path, want, gen2, _ := threeGenerations(t)
		mustWrite(t, path, []byte{})
		return restoreSetup{path, want, gen2, []byte{}, false}
	}},
	{"over a file beyond the size limit", func(t *testing.T) restoreSetup {
		path, want, gen2, _ := threeGenerations(t)
		big := make([]byte, vaultKind.MaxFile+1)
		mustWrite(t, path, big)
		return restoreSetup{path, want, gen2, big, false}
	}},
	{"with no file at the vault's name", func(t *testing.T) restoreSetup {
		path, want, gen2, _ := threeGenerations(t)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		return restoreSetup{path, want, gen2, nil, false}
	}},
	{"over a generation under a newer password", func(t *testing.T) restoreSetup {
		path, want, gen2, gen3 := otherPasswordGenerations(t)
		return restoreSetup{path, want, gen2, gen3, true}
	}},
}

// otherPasswordGenerations makes a locked vault at generation 3 under
// otherPassword whose backup is generation 2 under testPassword: someone put
// an old backup back next to a vault whose password has changed since.
func otherPasswordGenerations(t *testing.T) (path string, want Expect, gen2, gen3 []byte) {
	t.Helper()
	path = vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	want = Expect{Role: RoleAdmin, VaultID: s.Info().VaultID}
	putState(t, s, "k", "two")
	gen2 = mustRead(t, path)
	if err := s.ChangePassword(testPassword, otherPassword); err != nil {
		t.Fatal(err)
	}
	mustLock(t, s)
	mustWrite(t, path+bakSuffix, gen2)
	return path, want, gen2, mustRead(t, path)
}

// check holds what must be true at every moment of a restore, however it
// ends: the backup is untouched, the vault's name holds a whole file, and a
// file worth keeping exists somewhere.
func (st restoreSetup) check(t *testing.T, when string) {
	t.Helper()
	if bak, err := os.ReadFile(st.path + bakSuffix); err != nil || !bytes.Equal(bak, st.gen2) {
		t.Fatalf("%s: the backup is no longer the file that was to be restored (%v)", when, err)
	}
	cur, err := os.ReadFile(st.path)
	switch {
	case err != nil && (!os.IsNotExist(err) || st.before != nil):
		t.Fatalf("%s: the vault's name: %v", when, err)
	case err == nil && !bytes.Equal(cur, st.gen2) && (st.before == nil || !bytes.Equal(cur, st.before)):
		t.Fatalf("%s: the vault's name holds neither the old file nor the restored one", when)
	}
	if st.kept {
		if !bytes.Equal(cur, st.before) && !bytes.Equal(kept(t, st.path), st.before) {
			t.Fatalf("%s: the file being replaced is gone from both names", when)
		}
	}
}

// Break a restore at each of its file operations in turn, once by a reported
// failure and once by stopping dead. Whatever happens, the backup stays what
// it was, and asking for the same restore again gives the generation that was
// asked for.
func TestRestoreInterruptedAtEachStep(t *testing.T) {
	opt := RestoreOptions{AcceptOtherPassword: true}
	for _, setup := range restoreSetups {
		for _, mode := range faultModes {
			t.Run(setup.name+", "+mode.name, func(t *testing.T) {
				built := setup.build(t)
				for n := 1; ; n++ {
					if n > 40 {
						t.Fatal("the restore never ran to its end")
					}
					st := built
					st.path = cloneVault(t, built.path)
					when := fmt.Sprintf("fault at operation %d", n)
					fs, ops := failingFS(n, mode.stop)
					stopped, err := stoppedAt(func() error {
						_, err := restoreWith(fs, st.path, st.want, testPassword, opt)
						return err
					})
					st.check(t, when)
					if *ops < n {
						// The fault was never reached: this was a whole restore.
						if err != nil {
							t.Fatalf("an undisturbed restore: %v", err)
						}
						if !bytes.Equal(mustRead(t, st.path), st.gen2) {
							t.Fatal("an undisturbed restore did not put the backup at the vault's name")
						}
						if n < 4 {
							t.Fatalf("a restore of only %d file operations: the walk is not testing what it should", n-1)
						}
						return
					}
					switch {
					case stopped, errors.Is(err, ErrNotSaved), errors.Is(err, ErrUncertain):
					case errors.Is(err, ErrUnreadable):
						// A file could not be read. That is no reason to treat it
						// as absent or bad: nothing may have changed.
						if !errors.Is(err, errInjected) {
							t.Fatalf("%s: the cause is missing from %v", when, err)
						}
						if cur, _ := os.ReadFile(st.path); !bytes.Equal(cur, st.before) {
							t.Fatalf("%s: a restore that could not read a file changed the vault", when)
						}
						if present(st.path + replacedSuffix) {
							t.Fatalf("%s: a restore that could not read a file wrote a replaced file", when)
						}
					default:
						t.Fatalf("%s: reported as %v", when, err)
					}
					info, err := restoreWith(quietFS(), st.path, st.want, testPassword, opt)
					if err != nil || !info.Restored || info.Generation != 2 {
						t.Fatalf("%s: asking again: %+v, %v", when, info, err)
					}
					st.check(t, when+", after asking again")
					if !bytes.Equal(mustRead(t, st.path), st.gen2) {
						t.Fatalf("%s: asking again did not restore the backup", when)
					}
					rep := kept(t, st.path)
					if st.kept && !bytes.Equal(rep, st.before) {
						t.Fatalf("%s: the replaced file did not survive the fault and the retry", when)
					}
					if !st.kept && rep != nil {
						t.Fatalf("%s: a file that was not worth keeping is kept as the replaced file", when)
					}
					if info.HasReplaced != st.kept {
						t.Fatalf("%s: HasReplaced = %v", when, info.HasReplaced)
					}
					s, err := unlockWith(quietFS(), st.path, Expect{Role: RoleAdmin}, testPassword)
					if err != nil {
						t.Fatalf("%s: unlock after the retry: %v", when, err)
					}
					if got := readState(t, s, "k"); got != "two" {
						t.Fatalf("%s: the restored vault holds %q", when, got)
					}
					mustLock(t, s)
					if left, _ := leftovers(st.path); len(left) != 0 {
						t.Fatalf("%s: scratch files remain after an unlock: %v", when, left)
					}
				}
			})
		}
	}
}

// The failure Codex's review found. With a healthy generation 3 and a backup
// at generation 2, a restore whose rename over the vault failed used to leave
// generation 3 as the backup, and the retry then "restored" generation 3.
func TestFailedRestoreDoesNotChangeWhatARetryRestores(t *testing.T) {
	path, want, gen2, gen3 := threeGenerations(t)
	fs := defaultFS()
	fs.rename = func(from, to string) error {
		if to == path {
			return errInjected
		}
		return os.Rename(from, to)
	}
	_, err := restoreWith(fs, path, want, testPassword, RestoreOptions{})
	wantErr(t, "a restore whose rename fails", err, ErrUncertain)
	if !bytes.Equal(mustRead(t, path+bakSuffix), gen2) {
		t.Fatal("the failed restore replaced the backup it was restoring")
	}
	if !bytes.Equal(mustRead(t, path), gen3) {
		t.Fatal("the failed restore changed the vault")
	}
	info, err := RestoreBackup(path, want, testPassword, RestoreOptions{})
	if err != nil || info.Generation != 2 || info.Replaced != ReplacedKept || info.ReplacedGen != 3 {
		t.Fatalf("the retry: %+v, %v", info, err)
	}
	if !bytes.Equal(mustRead(t, path), gen2) || !bytes.Equal(mustRead(t, path+bakSuffix), gen2) {
		t.Fatal("the retry did not restore generation 2")
	}
	if !bytes.Equal(kept(t, path), gen3) {
		t.Fatal("generation 3 was not kept")
	}
}

func TestRestoreSaysWhatItReplaced(t *testing.T) {
	type outcome struct {
		replaced    Replaced
		replacedGen uint64
		other       bool
		unknown     bool
		refusal     error // without AcceptOtherPassword; nil when it is not needed
	}
	wants := map[string]outcome{
		"over a healthy newer generation":          {ReplacedKept, 3, false, false, nil},
		"over a damaged file":                      {ReplacedDiscarded, 3, false, false, nil},
		"over an empty file":                       {ReplacedDiscarded, 0, false, true, ErrBackupPasswordUnknown},
		"over a file beyond the size limit":        {ReplacedDiscarded, 0, false, true, ErrBackupPasswordUnknown},
		"with no file at the vault's name":         {ReplacedNothing, 0, false, false, nil},
		"over a generation under a newer password": {ReplacedKept, 3, true, false, ErrBackupOtherPassword},
	}
	for _, setup := range restoreSetups {
		t.Run(setup.name, func(t *testing.T) {
			w, ok := wants[setup.name]
			if !ok {
				t.Fatal("no expectation for this setup")
			}
			st := setup.build(t)
			opt := RestoreOptions{}
			if w.refusal != nil {
				// A restore that may bring an older password back is refused
				// until the caller accepts that, and changes nothing.
				_, err := RestoreBackup(st.path, st.want, testPassword, opt)
				wantErr(t, "without the option", err, w.refusal)
				if cur, _ := os.ReadFile(st.path); !bytes.Equal(cur, st.before) {
					t.Fatal("a refused restore changed the vault")
				}
				if present(st.path + replacedSuffix) {
					t.Fatal("a refused restore left a replaced file")
				}
				opt.AcceptOtherPassword = true
			}
			info, err := RestoreBackup(st.path, st.want, testPassword, opt)
			if err != nil {
				t.Fatalf("restore: %v", err)
			}
			got := outcome{info.Replaced, info.ReplacedGen, info.OtherPasswordSet, info.PasswordSetUnknown, w.refusal}
			if got != w {
				t.Fatalf("restore reports %+v, want %+v", got, w)
			}
			if !info.Restored || info.Generation != 2 || !info.HasBackup || info.HasReplaced != st.kept {
				t.Fatalf("info = %+v", info)
			}
			if st.kept != (w.replaced == ReplacedKept) {
				t.Fatal("the setup and the expectation disagree about keeping")
			}
			rep := kept(t, st.path)
			if st.kept && !bytes.Equal(rep, st.before) {
				t.Fatal("the replaced file was not kept")
			}
			if !st.kept && rep != nil {
				t.Fatal("a file not worth keeping was kept")
			}
			if !bytes.Equal(mustRead(t, st.path+bakSuffix), st.gen2) {
				t.Fatal("the restore changed the backup")
			}

			// Asked for once more, the restore finds its work done and keeps
			// what it kept.
			again, err := RestoreBackup(st.path, st.want, testPassword, RestoreOptions{})
			if err != nil || again.Replaced != ReplacedSame || again.Generation != 2 || again.HasReplaced != st.kept {
				t.Fatalf("a second restore: %+v, %v", again, err)
			}
			if !bytes.Equal(kept(t, st.path), rep) {
				t.Fatal("a second restore changed the replaced file")
			}
		})
	}
}

func TestUndoRestorePutsBackWhatWasReplaced(t *testing.T) {
	path, want, gen2, gen3 := threeGenerations(t)
	_, err := UndoRestore(path, want, testPassword)
	wantErr(t, "undo with nothing restored", err, ErrNoUndo)

	if _, err := RestoreBackup(path, want, testPassword, RestoreOptions{}); err != nil {
		t.Fatal(err)
	}
	if info, err := Inspect(path); err != nil || !info.HasReplaced || info.Generation != 2 {
		t.Fatalf("Inspect after a restore: %+v, %v", info, err)
	}
	// Unlocking keeps the replaced file: the vault has not changed.
	s := mustUnlock(t, path, RoleAdmin, testPassword)
	if got := readState(t, s, "k"); got != "two" {
		t.Fatalf("the restored vault holds %q", got)
	}
	if !s.Info().HasReplaced {
		t.Fatal("unlocking removed the file the restore replaced")
	}
	// The vault is open: an undo has to wait.
	_, err = UndoRestore(path, want, testPassword)
	wantErr(t, "undo while the vault is open", err, ErrInUse)
	mustLock(t, s)
	if !bytes.Equal(kept(t, path), gen3) {
		t.Fatal("the replaced file changed")
	}

	_, err = UndoRestore(path, Expect{Role: RoleAdmin}, testPassword)
	wantErr(t, "undo without a vault ID", err, ErrInvalid)
	_, err = UndoRestore(path, Expect{Role: RoleWorkstation, VaultID: want.VaultID}, testPassword)
	wantErr(t, "undo with the wrong role", err, ErrWrongRole)
	_, err = UndoRestore(path, want, otherPassword)
	wantErr(t, "undo with the wrong password", err, ErrOpenFailed)
	if !bytes.Equal(mustRead(t, path), gen2) || !bytes.Equal(kept(t, path), gen3) {
		t.Fatal("a refused undo changed a file")
	}

	info, err := UndoRestore(path, want, testPassword)
	if err != nil {
		t.Fatalf("undo: %v", err)
	}
	if !info.Restored || info.Generation != 3 || info.Replaced != ReplacedIsBackup || info.ReplacedGen != 2 ||
		info.OtherPasswordSet || info.HasReplaced || !info.HasBackup {
		t.Fatalf("undo info = %+v", info)
	}
	// Exactly as before the restore.
	if !bytes.Equal(mustRead(t, path), gen3) || !bytes.Equal(mustRead(t, path+bakSuffix), gen2) || present(path+replacedSuffix) {
		t.Fatal("after the undo the files are not as they were before the restore")
	}
	_, err = UndoRestore(path, want, testPassword)
	wantErr(t, "a second undo", err, ErrNoUndo)
	if got := readState(t, mustUnlock(t, path, RoleAdmin, testPassword), "k"); got != "three" {
		t.Fatalf("after the undo the vault holds %q", got)
	}
}

// Break an undo at each of its file operations in turn, both ways. The backup
// never changes, and the generation being put back is never lost.
func TestUndoInterruptedAtEachStep(t *testing.T) {
	for _, mode := range faultModes {
		t.Run(mode.name, func(t *testing.T) {
			built, want, gen2, gen3 := threeGenerations(t)
			if _, err := RestoreBackup(built, want, testPassword, RestoreOptions{}); err != nil {
				t.Fatal(err)
			}
			for n := 1; ; n++ {
				if n > 40 {
					t.Fatal("the undo never ran to its end")
				}
				path := cloneVault(t, built)
				check := func(when string) {
					t.Helper()
					if !bytes.Equal(mustRead(t, path+bakSuffix), gen2) {
						t.Fatalf("%s: the backup changed", when)
					}
					cur := mustRead(t, path)
					rep := kept(t, path)
					if !bytes.Equal(cur, gen2) && !bytes.Equal(cur, gen3) {
						t.Fatalf("%s: the vault's name holds neither generation", when)
					}
					if !bytes.Equal(cur, gen3) && !bytes.Equal(rep, gen3) {
						t.Fatalf("%s: generation 3 is gone from both names", when)
					}
				}
				when := fmt.Sprintf("fault at operation %d", n)
				fs, ops := failingFS(n, mode.stop)
				stopped, err := stoppedAt(func() error {
					_, err := undoWith(fs, path, want, testPassword)
					return err
				})
				check(when)
				if *ops < n {
					if err != nil {
						t.Fatalf("an undisturbed undo: %v", err)
					}
					if !bytes.Equal(mustRead(t, path), gen3) || present(path+replacedSuffix) {
						t.Fatal("an undisturbed undo did not finish")
					}
					if n < 4 {
						t.Fatalf("an undo of only %d file operations: the walk is not testing what it should", n-1)
					}
					return
				}
				switch {
				case stopped:
				case errors.Is(err, ErrNotSaved), errors.Is(err, ErrUnreadable):
					if !bytes.Equal(mustRead(t, path), gen2) {
						t.Fatalf("%s: reported as %v, but the vault changed", when, err)
					}
					if !bytes.Equal(kept(t, path), gen3) {
						t.Fatalf("%s: reported as %v, but the replaced file is gone", when, err)
					}
				case errors.Is(err, ErrUncertain):
				case errors.Is(err, ErrCleanupIncomplete):
					if !bytes.Equal(mustRead(t, path), gen3) {
						t.Fatalf("%s: reported as done but for the cleanup, and the vault is not put back", when)
					}
				default:
					t.Fatalf("%s: reported as %v", when, err)
				}
				// Asked for again, the undo completes, or finds it has nothing
				// left to do.
				_, err = undoWith(quietFS(), path, want, testPassword)
				if err != nil && !(errors.Is(err, ErrNoUndo) && bytes.Equal(mustRead(t, path), gen3)) {
					t.Fatalf("%s: asking again: %v", when, err)
				}
				check(when + ", after asking again")
				if !bytes.Equal(mustRead(t, path), gen3) || present(path+replacedSuffix) {
					t.Fatalf("%s: asking again did not finish the undo", when)
				}
				s, err := unlockWith(quietFS(), path, Expect{Role: RoleAdmin}, testPassword)
				if err != nil {
					t.Fatalf("%s: unlock after the retry: %v", when, err)
				}
				mustLock(t, s)
				if left, _ := leftovers(path); len(left) != 0 {
					t.Fatalf("%s: scratch files remain after an unlock: %v", when, left)
				}
			}
		})
	}
}

// What a restore replaced can be put back only until the vault next changes.
func TestNothingToUndoOnceTheVaultHasChanged(t *testing.T) {
	t.Run("a save removes the replaced file", func(t *testing.T) {
		path, want, _, _ := threeGenerations(t)
		if _, err := RestoreBackup(path, want, testPassword, RestoreOptions{}); err != nil {
			t.Fatal(err)
		}
		s := mustUnlock(t, path, RoleAdmin, testPassword)
		putState(t, s, "k", "after the restore")
		if present(path+replacedSuffix) || s.Info().HasReplaced {
			t.Fatal("the replaced file outlived a save")
		}
		mustLock(t, s)
		_, err := UndoRestore(path, want, testPassword)
		wantErr(t, "undo after a save", err, ErrNoUndo)
	})
	t.Run("a replaced file that a save could not remove is not used", func(t *testing.T) {
		path, want, _, _ := threeGenerations(t)
		if _, err := RestoreBackup(path, want, testPassword, RestoreOptions{}); err != nil {
			t.Fatal(err)
		}
		fs := defaultFS()
		fs.remove = func(name string) error {
			if name == path+replacedSuffix {
				return errInjected
			}
			return os.Remove(name)
		}
		s, err := unlockWith(fs, path, Expect{Role: RoleAdmin}, testPassword)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Update(func(tx *Tx) error { return tx.PutState("k", []byte("after the restore")) }); err != nil {
			t.Fatalf("the save itself must not fail over this: %v", err)
		}
		mustLock(t, s)
		if !present(path + replacedSuffix) {
			t.Fatal("test setup: the replaced file should still be there")
		}
		saved := mustRead(t, path)
		_, err = UndoRestore(path, want, testPassword)
		wantErr(t, "undo with a stale replaced file", err, ErrNoUndo)
		if !bytes.Equal(mustRead(t, path), saved) {
			t.Fatal("a refused undo changed the vault")
		}
		// The next unlock removes it.
		s2 := mustUnlock(t, path, RoleAdmin, testPassword)
		if present(path + replacedSuffix) {
			t.Fatal("unlock left a replaced file beside a vault that has changed")
		}
		if got := readState(t, s2, "k"); got != "after the restore" {
			t.Fatalf("the vault holds %q", got)
		}
	})
	t.Run("a password change removes the replaced file", func(t *testing.T) {
		path, want, _, _ := threeGenerations(t)
		if _, err := RestoreBackup(path, want, testPassword, RestoreOptions{}); err != nil {
			t.Fatal(err)
		}
		// The save inside the change cannot remove it; the step that retires
		// the old password must.
		fs := defaultFS()
		refused := 0
		fs.remove = func(name string) error {
			if name == path+replacedSuffix {
				if refused++; refused == 1 {
					return errInjected
				}
			}
			return os.Remove(name)
		}
		s, err := unlockWith(fs, path, Expect{Role: RoleAdmin}, testPassword)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Lock(bg) })
		if err := s.ChangePassword(testPassword, otherPassword); err != nil {
			t.Fatalf("ChangePassword: %v", err)
		}
		if refused != 2 {
			t.Fatalf("the replaced file was asked to go %d times, want 2", refused)
		}
		if present(path + replacedSuffix) {
			t.Fatal("a file under the old password outlived the password change")
		}
	})
}

// The whole way there and back across a password change.
func TestRestoreAcrossAPasswordChangeAndBack(t *testing.T) {
	path, want, gen2, gen3 := otherPasswordGenerations(t)
	_, err := RestoreBackup(path, want, testPassword, RestoreOptions{})
	wantErr(t, "restore across a password change", err, ErrBackupOtherPassword)
	if !opensWith(path, otherPassword) {
		t.Fatal("a refused restore changed the vault")
	}
	info, err := RestoreBackup(path, want, testPassword, RestoreOptions{AcceptOtherPassword: true})
	if err != nil || !info.OtherPasswordSet || info.Generation != 2 || info.ReplacedGen != 3 || info.Replaced != ReplacedKept {
		t.Fatalf("explicit restore: %+v, %v", info, err)
	}
	// The older password is in force, and unlocking keeps what was replaced.
	s := mustUnlock(t, path, RoleAdmin, testPassword)
	if got := readState(t, s, "k"); got != "two" {
		t.Fatalf("restored vault holds %q", got)
	}
	mustLock(t, s)
	if !bytes.Equal(kept(t, path), gen3) || !bytes.Equal(mustRead(t, path+bakSuffix), gen2) {
		t.Fatal("unlocking after the restore changed the kept files")
	}

	// The replaced file opens with its own password, the newer one.
	_, err = UndoRestore(path, want, testPassword)
	wantErr(t, "undo with the backup's password", err, ErrOpenFailed)
	info, err = UndoRestore(path, want, otherPassword)
	if err != nil || info.Generation != 3 || info.ReplacedGen != 2 || !info.OtherPasswordSet || info.Replaced != ReplacedIsBackup {
		t.Fatalf("undo: %+v, %v", info, err)
	}
	if !opensWith(path, otherPassword) || !opensWith(path+bakSuffix, testPassword) {
		t.Fatal("after the undo the files are not as they were before the restore")
	}
	// The vault is under the newer password again, with a backup under the
	// older one beside it. The next unlock retires that backup.
	mustLock(t, mustUnlock(t, path, RoleAdmin, otherPassword))
	if opensWith(path+bakSuffix, testPassword) || !opensWith(path+bakSuffix, otherPassword) {
		t.Fatal("unlock left a managed backup that opens with the older password")
	}
}

// A backup that no longer opens is of no use as a backup. Unlock replaces it
// with a copy of the vault, going by whether it opens and not by what its
// header says.
func TestUnlockReplacesABackupThatDoesNotOpen(t *testing.T) {
	t.Run("damaged", func(t *testing.T) {
		path, _, gen2, gen3 := threeGenerations(t)
		gen2[len(gen2)-1] ^= 1
		mustWrite(t, path+bakSuffix, gen2)
		mustLock(t, mustUnlock(t, path, RoleAdmin, testPassword))
		if !bytes.Equal(mustRead(t, path+bakSuffix), gen3) {
			t.Fatal("unlock left a backup that does not open")
		}
	})
	t.Run("a good backup is left alone", func(t *testing.T) {
		path, _, gen2, _ := threeGenerations(t)
		mustLock(t, mustUnlock(t, path, RoleAdmin, testPassword))
		if !bytes.Equal(mustRead(t, path+bakSuffix), gen2) {
			t.Fatal("unlock replaced a backup that opens")
		}
	})
	t.Run("its header claims the vault's own password setting", func(t *testing.T) {
		// A backup sealed under the old password whose header was rewritten to
		// name the vault's current salt. Going by the header it would stay.
		path, _, gen2, _ := otherPasswordGenerations(t)
		cur, _, _, err := parseVault(mustRead(t, path))
		if err != nil {
			t.Fatal(err)
		}
		old, _, _, err := parseVault(gen2)
		if err != nil {
			t.Fatal(err)
		}
		forged := bytes.Replace(gen2, old.salt, cur.salt, 1)
		if bytes.Equal(forged, gen2) {
			t.Fatal("test setup: the salt was not found in the file")
		}
		mustWrite(t, path+bakSuffix, forged)
		mustLock(t, mustUnlock(t, path, RoleAdmin, otherPassword))
		if !opensWith(path+bakSuffix, otherPassword) {
			t.Fatal("unlock kept a backup that does not open with the vault's password")
		}
	})
}

func TestCreateRefusesBesideAnEarlierBackup(t *testing.T) {
	for _, suffix := range []string{bakSuffix, replacedSuffix} {
		path, _, gen2, _ := threeGenerations(t)
		if suffix == replacedSuffix {
			if err := os.Rename(path+bakSuffix, path+replacedSuffix); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		_, err := Create(path, RoleAdmin, testPassword)
		wantErr(t, "create beside "+suffix, err, ErrBackupPresent)
		if present(path) {
			t.Fatal("a refused creation made a vault")
		}
		if !bytes.Equal(mustRead(t, path+suffix), gen2) {
			t.Fatal("a refused creation changed the earlier vault's file")
		}
		// Moved away, it no longer stands in the way.
		if err := os.Rename(path+suffix, path+".moved-away"); err != nil {
			t.Fatal(err)
		}
		mustLock(t, mustCreate(t, path, RoleAdmin))
	}
}

// Only files with exactly a scratch name are this package's to remove. The
// case Codex's review found: unlocking deleted "<vault>.tmp-notes".
func TestOnlyOwnScratchFilesAreRemoved(t *testing.T) {
	path, want, _, _ := threeGenerations(t)
	dir, base := filepath.Dir(path), filepath.Base(path)
	foreign := []string{
		base + ".tmp-notes",
		base + ".tmp-",
		base + ".tmp-0123456789abcde",   // one digit short
		base + ".tmp-0123456789abcdef0", // one digit long
		base + ".tmp-0123456789ABCDEE",  // upper case (and not the owned name on a file system that ignores case)
		base + ".tmp-0123456789abcdeg",  // not hexadecimal
		base + ".tmp-0123456789abcdef.txt",
		base + ".bak.new.txt",
		base + ".bak.newer",
		"x" + base + ".tmp-0123456789abcdef", // another vault's scratch file
		"x" + base + ".bak.new",
	}
	for _, name := range foreign {
		mustWrite(t, filepath.Join(dir, name), []byte("not yours: "+name))
	}
	// A folder is not a scratch file, whatever it is called.
	folder := filepath.Join(dir, base+".tmp-00000000000000ff")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	owned := []string{
		filepath.Join(dir, base+".bak.new"),
		filepath.Join(dir, base+".tmp-0123456789abcdef"),
	}
	plant := func() {
		t.Helper()
		for _, name := range owned {
			mustWrite(t, name, []byte("scratch"))
		}
	}
	check := func(after string, ownedGone bool) {
		t.Helper()
		for _, name := range foreign {
			got, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil || string(got) != "not yours: "+name {
				t.Fatalf("after %s: %s was touched (%v)", after, name, err)
			}
		}
		if st, err := os.Stat(folder); err != nil || !st.IsDir() {
			t.Fatalf("after %s: the folder with a scratch-like name was touched (%v)", after, err)
		}
		for _, name := range owned {
			if ownedGone && present(name) {
				t.Fatalf("after %s: the scratch file %s is still there", after, filepath.Base(name))
			}
		}
	}

	plant()
	info, err := Inspect(path)
	if err != nil || !slices.Equal(info.Leftovers, owned) {
		t.Fatalf("Inspect lists leftovers %v, want %v (%v)", info.Leftovers, owned, err)
	}
	s := mustUnlock(t, path, RoleAdmin, testPassword)
	check("unlock", true)

	plant()
	if err := s.ChangePassword(testPassword, otherPassword); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	check("a password change", true)
	putState(t, s, "k", "four")
	putState(t, s, "k", "five")
	mustLock(t, s)
	check("saves and lock", false)

	plant()
	if _, err := RestoreBackup(path, want, otherPassword, RestoreOptions{}); err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}
	check("a restore", false)
	if _, err := UndoRestore(path, want, otherPassword); err != nil {
		t.Fatalf("UndoRestore: %v", err)
	}
	check("an undo", false)
	mustLock(t, mustUnlock(t, path, RoleAdmin, otherPassword))
	check("the last unlock", true)
}

// A vault may not be given a name that this package uses beside another
// vault. So two vaults in one folder never share a file.
func TestVaultNameMayNotBeAManagedName(t *testing.T) {
	dir := t.TempDir()
	want := Expect{Role: RoleAdmin, VaultID: make([]byte, vaultIDSize)}
	for _, base := range []string{
		"a.lock", "a.bak", "a.bak.new", "a.replaced", "a.tmp-0123456789abcdef", ".bak",
		// The same names in another case: one file with the first ones on a
		// file system that ignores case.
		"a.LOCK", "a.Bak", "a.bak.NEW", "a.Replaced", "a.TMP-0123456789ABCDEF",
	} {
		path := filepath.Join(dir, base)
		_, err := Create(path, RoleAdmin, testPassword)
		wantErr(t, "Create "+base, err, ErrInvalid)
		_, err = Unlock(path, Expect{Role: RoleAdmin}, testPassword)
		wantErr(t, "Unlock "+base, err, ErrInvalid)
		_, err = RestoreBackup(path, want, testPassword, RestoreOptions{})
		wantErr(t, "RestoreBackup "+base, err, ErrInvalid)
		_, err = UndoRestore(path, want, testPassword)
		wantErr(t, "UndoRestore "+base, err, ErrInvalid)
	}
	_, err := Create("", RoleAdmin, testPassword)
	wantErr(t, "Create with no path", err, ErrInvalid)
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("refused names left files behind: %v", entries)
	}

	// Names that only look similar are ordinary names, and each vault keeps
	// to its own files.
	names := []string{"a", "a.tmp-notes", "a.bak.yipvault", "a.locked", "a.tmp-0123456789abcdeg"}
	ids := map[string][]byte{}
	for _, base := range names {
		s := mustCreate(t, filepath.Join(dir, base), RoleAdmin)
		ids[base] = s.Info().VaultID
		putState(t, s, "name", base)
		putState(t, s, "name", base)
		mustLock(t, s)
	}
	for _, base := range names {
		path := filepath.Join(dir, base)
		for _, file := range []string{path, path + bakSuffix} {
			h, _, _, err := parseVault(mustRead(t, file))
			if err != nil || !bytes.Equal(h.vaultID, ids[base]) {
				t.Fatalf("%s holds another vault (%v)", filepath.Base(file), err)
			}
		}
		if got := readState(t, mustUnlock(t, path, RoleAdmin, testPassword), "name"); got != base {
			t.Fatalf("vault %s holds %q", base, got)
		}
	}
}
