package ldrvault

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/apology-is-policy/yip/internal/sealfile"
)

// noRead takes away every permission on a file and returns a function that
// gives them back. The tests that use it need an ordinary account on a system
// where permissions stop the owner from reading.
func noRead(t *testing.T, name string) (restore func()) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs an ordinary account on a system where a mode of 000 stops the owner from reading")
	}
	if err := os.Chmod(name, 0); err != nil {
		t.Fatal(err)
	}
	if f, err := os.Open(name); err == nil {
		_ = f.Close()
		_ = os.Chmod(name, 0o600)
		t.Skip("a mode of 000 does not stop this account from reading")
	}
	done := false
	restore = func() {
		if !done {
			done = true
			if err := os.Chmod(name, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Cleanup(restore)
	return restore
}

// files returns the content of every file beside the vault except its lock
// file, by name.
func files(t *testing.T, path string) map[string]string {
	t.Helper()
	dir := filepath.Dir(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		if e.Name() == filepath.Base(path)+lockSuffix {
			continue
		}
		out[e.Name()] = string(mustRead(t, filepath.Join(dir, e.Name())))
	}
	return out
}

func sameFiles(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for name, content := range a {
		if other, ok := b[name]; !ok || other != content {
			return false
		}
	}
	return true
}

// wantUnreadable requires the error of an operation that could not read a
// file: ErrUnreadable, with the system's own reason still in the chain.
func wantUnreadable(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, ErrUnreadable) {
		t.Fatalf("%s: %v, want ErrUnreadable", what, err)
	}
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("%s: the reason is missing from the error: %v", what, err)
	}
}

// The first of the two failures Codex found in its second review. The vault
// holds generation 3 and cannot be read for the moment. A restore that was
// allowed to bring an older password back took "cannot be read" for "not a
// vault", installed generation 2 and kept nothing.
func TestRestoreDoesNotDiscardAVaultItCannotRead(t *testing.T) {
	path, want, gen2, gen3 := threeGenerations(t)
	readable := noRead(t, path)
	for _, opt := range []RestoreOptions{{}, {AcceptOtherPassword: true}} {
		_, err := RestoreBackup(path, want, testPassword, opt)
		wantUnreadable(t, fmt.Sprintf("restore over an unreadable vault, %+v", opt), err)
	}
	readable()
	if !bytes.Equal(mustRead(t, path), gen3) || !bytes.Equal(mustRead(t, path+bakSuffix), gen2) || present(path+replacedSuffix) {
		t.Fatal("a restore that could not read the vault changed a file")
	}
	if left, _ := leftovers(path); len(left) != 0 {
		t.Fatalf("a restore that could not read the vault left scratch files: %v", left)
	}
	// With the permissions back, the same call restores and keeps generation 3.
	info, err := RestoreBackup(path, want, testPassword, RestoreOptions{AcceptOtherPassword: true})
	if err != nil || info.Replaced != ReplacedKept || info.ReplacedGen != 3 || !info.HasReplaced {
		t.Fatalf("the retry: %+v, %v", info, err)
	}
	if !bytes.Equal(mustRead(t, path), gen2) || !bytes.Equal(kept(t, path), gen3) {
		t.Fatal("the retry did not restore generation 2 and keep generation 3")
	}
}

// The second. After a restore, the backup cannot be read for the moment. An
// unlock took "cannot be compared" for "differs" and removed the file the
// restore had kept, the only copy of generation 3.
func TestUnlockDoesNotRemoveTheReplacedFileOverAnUnreadableBackup(t *testing.T) {
	path, want, gen2, gen3 := threeGenerations(t)
	if _, err := RestoreBackup(path, want, testPassword, RestoreOptions{}); err != nil {
		t.Fatal(err)
	}
	before := files(t, path)
	readable := noRead(t, path+bakSuffix)
	_, err := Unlock(path, want, testPassword)
	wantUnreadable(t, "unlock beside an unreadable backup", err)
	readable()
	if !sameFiles(files(t, path), before) {
		t.Fatal("an unlock that could not read the backup changed a file")
	}
	// The lock was given up, the vault unlocks once the backup can be read, and
	// the replaced file is still there to be put back.
	s := mustUnlock(t, path, RoleAdmin, testPassword)
	if !s.Info().HasReplaced {
		t.Fatal("after the retry the replaced file is no longer on offer")
	}
	mustLock(t, s)
	if !bytes.Equal(kept(t, path), gen3) || !bytes.Equal(mustRead(t, path+bakSuffix), gen2) {
		t.Fatal("the retry changed the kept files")
	}
	info, err := UndoRestore(path, want, testPassword)
	if err != nil || info.Generation != 3 {
		t.Fatalf("undo: %+v, %v", info, err)
	}
	if !bytes.Equal(mustRead(t, path), gen3) {
		t.Fatal("generation 3 did not come back")
	}
}

// The same rule for every file an operation looks at before it decides.
func TestAnUnreadableFileStopsTheOperationAndChangesNothing(t *testing.T) {
	restored := func(t *testing.T) (path string, want Expect) {
		path, want, _, _ = threeGenerations(t)
		if _, err := RestoreBackup(path, want, testPassword, RestoreOptions{}); err != nil {
			t.Fatal(err)
		}
		return path, want
	}
	t.Run("unlock, the replaced file", func(t *testing.T) {
		path, want := restored(t)
		before := files(t, path)
		readable := noRead(t, path+replacedSuffix)
		_, err := Unlock(path, want, testPassword)
		wantUnreadable(t, "unlock", err)
		readable()
		if !sameFiles(files(t, path), before) {
			t.Fatal("the unlock changed a file")
		}
		mustLock(t, mustUnlock(t, path, RoleAdmin, testPassword))
		if !sameFiles(files(t, path), before) {
			t.Fatal("the retry changed a file, and there was nothing to tidy")
		}
	})
	t.Run("unlock, the vault itself", func(t *testing.T) {
		path, want, _, _ := threeGenerations(t)
		before := files(t, path)
		readable := noRead(t, path)
		_, err := Unlock(path, want, testPassword)
		wantUnreadable(t, "unlock", err)
		readable()
		if !sameFiles(files(t, path), before) {
			t.Fatal("the unlock changed a file")
		}
		mustLock(t, mustUnlock(t, path, RoleAdmin, testPassword))
	})
	t.Run("restore, the backup", func(t *testing.T) {
		path, want, _, _ := threeGenerations(t)
		before := files(t, path)
		readable := noRead(t, path+bakSuffix)
		_, err := RestoreBackup(path, want, testPassword, RestoreOptions{AcceptOtherPassword: true})
		wantUnreadable(t, "restore", err)
		readable()
		if !sameFiles(files(t, path), before) {
			t.Fatal("the restore changed a file")
		}
	})
	for _, suffix := range []string{"", bakSuffix, replacedSuffix} {
		t.Run("undo, <vault>"+suffix, func(t *testing.T) {
			path, want := restored(t)
			before := files(t, path)
			gen3 := kept(t, path)
			readable := noRead(t, path+suffix)
			_, err := UndoRestore(path, want, testPassword)
			wantUnreadable(t, "undo", err)
			readable()
			if !sameFiles(files(t, path), before) {
				t.Fatal("the undo changed a file")
			}
			if _, err := UndoRestore(path, want, testPassword); err != nil {
				t.Fatalf("the retry: %v", err)
			}
			if !bytes.Equal(mustRead(t, path), gen3) {
				t.Fatal("the retry did not put generation 3 back")
			}
		})
	}
	t.Run("save, the vault it is about to replace", func(t *testing.T) {
		path, _, gen2, gen3 := threeGenerations(t)
		s := mustUnlock(t, path, RoleAdmin, testPassword)
		readable := noRead(t, path)
		err := s.Update(func(tx *Tx) error { return tx.PutState("k", []byte("four")) })
		wantErr(t, "a save over an unreadable vault", err, ErrNotSaved)
		wantUnreadable(t, "a save over an unreadable vault", err)
		readable()
		// Generation 3 was not replaced without a copy, and the backup is still
		// generation 2.
		if !bytes.Equal(mustRead(t, path), gen3) || !bytes.Equal(mustRead(t, path+bakSuffix), gen2) {
			t.Fatal("the refused save changed a file")
		}
		if got := readState(t, s, "k"); got != "three" {
			t.Fatalf("after the refused save the session holds %q", got)
		}
		putState(t, s, "k", "four")
		if !bytes.Equal(mustRead(t, path+bakSuffix), gen3) {
			t.Fatal("the retried save did not make generation 3 the backup")
		}
		mustLock(t, s)
	})
}

// unlockSetup is one state of the files for an unlock to tidy.
type unlockSetup struct {
	path    string
	vault   []byte // the vault; an unlock never changes it
	owed    []byte // what an undo must still be able to put back; nil for none
	backup  []byte // what the backup must be after a clean unlock
	scratch bool   // scratch files lie there for the unlock to remove
}

var unlockSetups = []struct {
	name  string
	build func(t *testing.T) unlockSetup
}{
	{"after a restore", func(t *testing.T) unlockSetup {
		path, want, gen2, gen3 := threeGenerations(t)
		if _, err := RestoreBackup(path, want, testPassword, RestoreOptions{}); err != nil {
			t.Fatal(err)
		}
		return unlockSetup{path: path, vault: gen2, owed: gen3, backup: gen2}
	}},
	{"after a restore, with the backup damaged since", func(t *testing.T) unlockSetup {
		path, want, gen2, gen3 := threeGenerations(t)
		if _, err := RestoreBackup(path, want, testPassword, RestoreOptions{}); err != nil {
			t.Fatal(err)
		}
		damaged := bytes.Clone(gen2)
		damaged[len(damaged)-1] ^= 1
		mustWrite(t, path+bakSuffix, damaged)
		return unlockSetup{path: path, vault: gen2, owed: gen3, backup: gen2}
	}},
	{"a replaced file the vault has moved on from", func(t *testing.T) unlockSetup {
		path, want, gen2, _ := threeGenerations(t)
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
		putState(t, s, "k", "after the restore")
		mustLock(t, s)
		if !present(path + replacedSuffix) {
			t.Fatal("test setup: the replaced file should still be there")
		}
		return unlockSetup{path: path, vault: mustRead(t, path), backup: gen2}
	}},
	{"a backup that does not open, and scratch files", func(t *testing.T) unlockSetup {
		path, _, gen2, gen3 := threeGenerations(t)
		gen2[len(gen2)-1] ^= 1
		mustWrite(t, path+bakSuffix, gen2)
		mustWrite(t, path+bakNewSuffix, []byte("half a backup"))
		mustWrite(t, path+tmpInfix+"0123456789abcdef", []byte("half a save"))
		return unlockSetup{path: path, vault: gen3, backup: gen3, scratch: true}
	}},
}

// Break an unlock at each of its file operations in turn, reads included,
// once by a reported failure and once by stopping dead. The vault never
// changes, a file that an undo still needs is never removed, an unlock that
// could not read a file has changed nothing at all, and a clean unlock
// afterwards leaves the files as an undisturbed one would have.
func TestUnlockInterruptedAtEachStep(t *testing.T) {
	for _, setup := range unlockSetups {
		for _, mode := range faultModes {
			t.Run(setup.name+", "+mode.name, func(t *testing.T) {
				built := setup.build(t)
				for n := 1; ; n++ {
					if n > 40 {
						t.Fatal("the unlock never ran to its end")
					}
					st := built
					st.path = cloneVault(t, built.path)
					start := files(t, st.path)
					when := fmt.Sprintf("fault at operation %d", n)
					check := func(when string) {
						t.Helper()
						if !bytes.Equal(mustRead(t, st.path), st.vault) {
							t.Fatalf("%s: the unlock changed the vault", when)
						}
						if st.owed != nil && !bytes.Equal(kept(t, st.path), st.owed) {
							t.Fatalf("%s: the file an undo needs is gone", when)
						}
					}
					fs, ops := failingFS(n, mode.stop)
					var s *Session
					stopped, err := stoppedAt(func() (err error) {
						s, err = unlockWith(fs, st.path, Expect{Role: RoleAdmin}, testPassword)
						return err
					})
					if s != nil {
						*fs = *quietFS()
						mustLock(t, s)
					}
					check(when)
					switch {
					case *ops < n:
						if err != nil {
							t.Fatalf("an undisturbed unlock: %v", err)
						}
						if n < 5 {
							t.Fatalf("an unlock of only %d file operations: the walk is not testing what it should", n-1)
						}
					case stopped:
					case errors.Is(err, ErrUnreadable):
						if !sameFiles(files(t, st.path), start) {
							t.Fatalf("%s: an unlock that could not read a file changed one", when)
						}
					case err == nil:
						t.Fatalf("%s: the unlock reported success", when)
					case !errors.Is(err, errInjected):
						t.Fatalf("%s: reported as %v", when, err)
					}
					// A clean unlock now tidies what there is to tidy.
					clean, err := unlockWith(quietFS(), st.path, Expect{Role: RoleAdmin}, testPassword)
					if err != nil {
						t.Fatalf("%s: a clean unlock afterwards: %v", when, err)
					}
					mustLock(t, clean)
					check(when + ", after a clean unlock")
					if !bytes.Equal(mustRead(t, st.path+bakSuffix), st.backup) {
						t.Fatalf("%s: after a clean unlock the backup is not what it should be", when)
					}
					if st.owed == nil && present(st.path+replacedSuffix) {
						t.Fatalf("%s: a clean unlock left a replaced file that cannot be put back", when)
					}
					if left, _ := leftovers(st.path); len(left) != 0 {
						t.Fatalf("%s: scratch files remain after a clean unlock: %v", when, left)
					}
					if *ops < n {
						return
					}
				}
			})
		}
	}
}

// The replaced file says which vault file it can be put back over, so nothing
// about it is concluded from the backup.
func TestReplacedFileBelongsToTheVaultFileThatReplacedIt(t *testing.T) {
	restored := func(t *testing.T) (path string, want Expect, gen2, gen3 []byte) {
		path, want, gen2, gen3 = threeGenerations(t)
		if _, err := RestoreBackup(path, want, testPassword, RestoreOptions{}); err != nil {
			t.Fatal(err)
		}
		return path, want, gen2, gen3
	}
	undoGivesGen3 := func(t *testing.T, path string, want Expect, gen3 []byte) {
		t.Helper()
		if _, err := UndoRestore(path, want, testPassword); err != nil {
			t.Fatalf("undo: %v", err)
		}
		if !bytes.Equal(mustRead(t, path), gen3) || present(path+replacedSuffix) {
			t.Fatal("the undo did not put generation 3 back")
		}
	}

	t.Run("restoring again after the vault was lost keeps the undo", func(t *testing.T) {
		path, want, _, gen3 := restored(t)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		info, err := RestoreBackup(path, want, testPassword, RestoreOptions{})
		if err != nil || info.Replaced != ReplacedNothing || !info.HasReplaced {
			t.Fatalf("the second restore: %+v, %v", info, err)
		}
		if !bytes.Equal(kept(t, path), gen3) {
			t.Fatal("a restore with nothing to keep removed what the earlier restore had kept")
		}
		undoGivesGen3(t, path, want, gen3)
	})
	t.Run("restoring again after the vault was damaged keeps the undo", func(t *testing.T) {
		path, want, gen2, gen3 := restored(t)
		damaged := bytes.Clone(gen2)
		damaged[len(damaged)-1] ^= 1
		mustWrite(t, path, damaged)
		if info, err := Inspect(path); err != nil || info.HasReplaced {
			t.Fatalf("Inspect offers an undo over a vault file the restore did not install: %+v, %v", info, err)
		}
		info, err := RestoreBackup(path, want, testPassword, RestoreOptions{})
		if err != nil || info.Replaced != ReplacedDiscarded || !info.HasReplaced {
			t.Fatalf("the second restore: %+v, %v", info, err)
		}
		if !bytes.Equal(kept(t, path), gen3) {
			t.Fatal("a restore with nothing to keep removed what the earlier restore had kept")
		}
		undoGivesGen3(t, path, want, gen3)
	})
	t.Run("a backup damaged after the restore does not cost the undo", func(t *testing.T) {
		path, want, gen2, gen3 := restored(t)
		damaged := bytes.Clone(gen2)
		damaged[len(damaged)-1] ^= 1
		mustWrite(t, path+bakSuffix, damaged)
		// Not yet: putting generation 3 back would replace generation 2, and its
		// only whole copy is the vault itself.
		before := files(t, path)
		_, err := UndoRestore(path, want, testPassword)
		wantErr(t, "undo beside a damaged backup", err, ErrNoUndo)
		if !sameFiles(files(t, path), before) {
			t.Fatal("the refused undo changed a file")
		}
		// An unlock replaces the damaged backup with a copy of the vault and
		// leaves the replaced file, which still belongs to this vault file.
		mustLock(t, mustUnlock(t, path, RoleAdmin, testPassword))
		if !bytes.Equal(mustRead(t, path+bakSuffix), gen2) || !bytes.Equal(kept(t, path), gen3) {
			t.Fatal("the unlock did not repair the backup and keep the replaced file")
		}
		undoGivesGen3(t, path, want, gen3)
		if !bytes.Equal(mustRead(t, path+bakSuffix), gen2) {
			t.Fatal("the undo changed the backup")
		}
	})
	t.Run("a backup that is another generation refuses the undo", func(t *testing.T) {
		path, want, gen2, gen3 := restored(t)
		// Someone put generation 3 at the backup's name. The undo would replace
		// generation 2, which then exists nowhere else.
		mustWrite(t, path+bakSuffix, gen3)
		before := files(t, path)
		_, err := UndoRestore(path, want, testPassword)
		wantErr(t, "undo beside a backup of another generation", err, ErrNoUndo)
		if !sameFiles(files(t, path), before) || !bytes.Equal(mustRead(t, path), gen2) {
			t.Fatal("the refused undo changed a file")
		}
	})
	t.Run("a backup that went missing refuses the undo", func(t *testing.T) {
		path, want, gen2, gen3 := restored(t)
		if err := os.Remove(path + bakSuffix); err != nil {
			t.Fatal(err)
		}
		// Generation 2 is now in the vault file alone, and the undo would
		// replace it.
		before := files(t, path)
		_, err := UndoRestore(path, want, testPassword)
		wantErr(t, "undo without a backup", err, ErrNoUndo)
		if !sameFiles(files(t, path), before) {
			t.Fatal("the refused undo changed a file")
		}
		// An unlock makes no backup, so the undo stays refused. The kept file
		// stays where it is until the vault is saved.
		mustLock(t, mustUnlock(t, path, RoleAdmin, testPassword))
		if present(path+bakSuffix) || !bytes.Equal(kept(t, path), gen3) || !bytes.Equal(mustRead(t, path), gen2) {
			t.Fatal("an unlock without a backup changed what lies beside the vault")
		}
		_, err = UndoRestore(path, want, testPassword)
		wantErr(t, "undo without a backup, after an unlock", err, ErrNoUndo)
	})
	t.Run("the vault was exchanged for another file", func(t *testing.T) {
		path, want, _, gen3 := restored(t)
		mustWrite(t, path, gen3)
		if info, err := Inspect(path); err != nil || info.HasReplaced {
			t.Fatalf("Inspect: %+v, %v", info, err)
		}
		// The vault already is the kept file, which is all an undo would do.
		info, err := UndoRestore(path, want, testPassword)
		if err != nil || info.Replaced != ReplacedSame || present(path+replacedSuffix) {
			t.Fatalf("undo over a vault that already is the kept file: %+v, %v", info, err)
		}
	})
	t.Run("something else lies at the replaced file's name", func(t *testing.T) {
		for name, build := range map[string]func(gen2, gen3 []byte) []byte{
			"a vault file with no note": func(_, gen3 []byte) []byte { return gen3 },
			"a note with no file behind it": func(gen2, _ []byte) []byte {
				file, err := packReplaced(gen2, nil)
				if err != nil {
					t.Fatal(err)
				}
				return file
			},
			"a note of the wrong length": func(gen2, gen3 []byte) []byte {
				prefix, err := sealfile.Prefix(replacedKind, []byte("short"))
				if err != nil {
					t.Fatal(err)
				}
				return append(prefix, gen3...)
			},
			"a note that is too long": func(gen2, gen3 []byte) []byte {
				// The right 32 bytes, and four more.
				good, err := packReplaced(gen2, gen3)
				if err != nil {
					t.Fatal(err)
				}
				note, _, _, err := sealfile.Split(replacedKind, good)
				if err != nil {
					t.Fatal(err)
				}
				prefix, err := sealfile.Prefix(replacedKind, append(bytes.Clone(note), 1, 2, 3, 4))
				if err != nil {
					t.Fatal(err)
				}
				return append(prefix, gen3...)
			},
			"an empty file": func(_, _ []byte) []byte { return []byte{} },
			"other bytes":   func(_, _ []byte) []byte { return []byte("not ours") },
			"a file over the size limit": func(_, _ []byte) []byte {
				return make([]byte, replacedKind.MaxFile+1)
			},
		} {
			path, want, gen2, gen3 := threeGenerations(t)
			mustWrite(t, path+replacedSuffix, build(gen2, gen3))
			mustWrite(t, path, gen2)
			_, err := UndoRestore(path, want, testPassword)
			wantErr(t, name+": undo", err, ErrNoUndo)
			if !bytes.Equal(mustRead(t, path), gen2) {
				t.Fatalf("%s: the refused undo changed the vault", name)
			}
			if info, err := Inspect(path); err != nil || info.HasReplaced {
				t.Fatalf("%s: Inspect: %+v, %v", name, info, err)
			}
			s := mustUnlock(t, path, RoleAdmin, testPassword)
			if present(path+replacedSuffix) || s.Info().HasReplaced {
				t.Fatalf("%s: an unlock left it at the replaced file's name", name)
			}
			mustLock(t, s)
		}
	})
	t.Run("a note for another vault file", func(t *testing.T) {
		// Built by hand: generation 3 kept, with a note that names generation 3
		// itself as the file it was replaced by. The vault is generation 2.
		path, want, gen2, gen3 := threeGenerations(t)
		file, err := packReplaced(gen3, gen3)
		if err != nil {
			t.Fatal(err)
		}
		mustWrite(t, path+replacedSuffix, file)
		mustWrite(t, path, gen2)
		_, err = UndoRestore(path, want, testPassword)
		wantErr(t, "undo with a note for another file", err, ErrNoUndo)
		if !bytes.Equal(mustRead(t, path), gen2) {
			t.Fatal("the refused undo changed the vault")
		}
		// A restore with nothing to keep leaves that file alone and does not
		// offer it: it does not belong to the vault file this restore installs.
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		info, err := RestoreBackup(path, want, testPassword, RestoreOptions{})
		if err != nil || info.Replaced != ReplacedNothing || info.HasReplaced {
			t.Fatalf("restore beside a replaced file for another vault file: %+v, %v", info, err)
		}
		if !bytes.Equal(kept(t, path), gen3) {
			t.Fatal("the restore removed or changed the replaced file")
		}
		mustLock(t, mustUnlock(t, path, RoleAdmin, testPassword))
		if present(path + replacedSuffix) {
			t.Fatal("an unlock left a replaced file that cannot be put back")
		}
	})
	t.Run("a session offers no undo once it has saved", func(t *testing.T) {
		// The replaced file cannot be removed, so it outlives the save and the
		// password change. Neither may go on offering it.
		for _, change := range []string{"a save", "a password change"} {
			path, want, _, _ := restored(t)
			fs := defaultFS()
			fs.remove = func(name string) error {
				if name == path+replacedSuffix {
					return errInjected
				}
				return os.Remove(name)
			}
			s, err := unlockWith(fs, path, want, testPassword)
			if err != nil {
				t.Fatal(err)
			}
			if !s.Info().HasReplaced {
				t.Fatalf("%s: before it, the undo should be on offer", change)
			}
			if change == "a save" {
				putState(t, s, "k", "after the restore")
			} else {
				err := s.ChangePassword(testPassword, otherPassword)
				wantErr(t, "a password change that cannot remove the replaced file", err, ErrCleanupIncomplete)
			}
			if !present(path + replacedSuffix) {
				t.Fatalf("%s: test setup: the replaced file should still be there", change)
			}
			if s.Info().HasReplaced {
				t.Fatalf("%s: the session still offers the undo", change)
			}
			mustLock(t, s)
		}
	})
	t.Run("a backup over the size limit is replaced at unlock", func(t *testing.T) {
		path, _, _, gen3 := threeGenerations(t)
		mustWrite(t, path+bakSuffix, make([]byte, vaultKind.MaxFile+1))
		mustLock(t, mustUnlock(t, path, RoleAdmin, testPassword))
		if !bytes.Equal(mustRead(t, path+bakSuffix), gen3) {
			t.Fatal("the unlock left something at the backup's name that is not a backup")
		}
	})
}

// A vault file that went missing under an open session is written again by
// the next save. There is nothing to copy to the backup, which stays.
func TestSaveWritesTheVaultAgainWhenItsFileWentMissing(t *testing.T) {
	path, _, gen2, _ := threeGenerations(t)
	s := mustUnlock(t, path, RoleAdmin, testPassword)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	putState(t, s, "k", "four")
	mustLock(t, s)
	if !bytes.Equal(mustRead(t, path+bakSuffix), gen2) {
		t.Fatal("the save changed a backup it had nothing to replace with")
	}
	s = mustUnlock(t, path, RoleAdmin, testPassword)
	if got := readState(t, s, "k"); got != "four" || s.Info().Generation != 4 {
		t.Fatalf("the vault holds %q at generation %d", got, s.Info().Generation)
	}
	mustLock(t, s)
}

// A restore puts the file it replaces at its own name, and has the folder
// record that, before it changes the vault's name. Otherwise a power loss just
// after could leave the restored vault without the file it replaced.
func TestRestoreSettlesTheReplacedFileBeforeItChangesTheVault(t *testing.T) {
	path, want, _, _ := threeGenerations(t)
	var order []string
	fs := defaultFS()
	fs.rename = func(from, to string) error {
		order = append(order, "rename to "+filepath.Base(to))
		return os.Rename(from, to)
	}
	sync := fs.syncDir
	fs.syncDir = func(dir string) error {
		order = append(order, "sync the folder")
		return sync(dir)
	}
	if _, err := restoreWith(fs, path, want, testPassword, RestoreOptions{}); err != nil {
		t.Fatal(err)
	}
	base := filepath.Base(path)
	wantOrder := []string{"rename to " + base + replacedSuffix, "sync the folder", "rename to " + base, "sync the folder"}
	if fmt.Sprint(order) != fmt.Sprint(wantOrder) {
		t.Fatalf("a restore did %v, want %v", order, wantOrder)
	}
}

// A new vault is not created beside a backup that could not be looked at: the
// first save would replace it.
func TestCreateStopsWhenANeighbourCannotBeExamined(t *testing.T) {
	for _, suffix := range []string{"", bakSuffix, replacedSuffix} {
		path := vaultPath(t)
		fs := defaultFS()
		fs.lstat = func(name string) (os.FileInfo, error) {
			if name == path+suffix {
				return nil, errInjected
			}
			return os.Lstat(name)
		}
		_, err := createWith(fs, path, RoleAdmin, testPassword)
		if !errors.Is(err, ErrUnreadable) || !errors.Is(err, errInjected) {
			t.Fatalf("create when <vault>%s cannot be examined: %v", suffix, err)
		}
		if present(path) {
			t.Fatalf("create when <vault>%s cannot be examined made a vault", suffix)
		}
	}
}
