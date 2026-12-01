package ldrvault

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/internal/sealfile"
)

// Most tests use a small password-hardening profile so that hundreds of
// unlocks stay fast. TestRealProfileRoundTrip uses the real one.
var fastProfile = profile{mKiB: 64, t: 1, p: 1}
var realProfiles = acceptedProfiles

func TestMain(m *testing.M) {
	acceptedProfiles = []profile{fastProfile}
	os.Exit(m.Run())
}

var (
	testPassword  = []byte("correct horse battery")
	otherPassword = []byte("another long password")
	lineA         = bytes.Repeat([]byte{0xa1}, 16)
	lineB         = bytes.Repeat([]byte{0xb2}, 32)
	bg            = context.Background()
)

func vaultPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "admin.yipvault")
}

func mustCreate(t *testing.T, path string, role Role) *Session {
	t.Helper()
	s, err := Create(path, role, testPassword)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	t.Cleanup(func() { _ = s.Lock(bg) })
	return s
}

func mustUnlock(t *testing.T, path string, role Role, password []byte) *Session {
	t.Helper()
	s, err := Unlock(path, Expect{Role: role}, password)
	if err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	t.Cleanup(func() { _ = s.Lock(bg) })
	return s
}

func mustLock(t *testing.T, s *Session) {
	t.Helper()
	if err := s.Lock(bg); err != nil {
		t.Fatalf("Lock: %v", err)
	}
}

func putState(t *testing.T, s *Session, name, value string) {
	t.Helper()
	if err := s.Update(func(tx *Tx) error { return tx.PutState(name, []byte(value)) }); err != nil {
		t.Fatalf("Update: %v", err)
	}
}

func readState(t *testing.T, s *Session, name string) string {
	t.Helper()
	v, ok, err := s.ReadState(name)
	if err != nil {
		t.Fatalf("ReadState: %v", err)
	}
	if !ok {
		return ""
	}
	return string(v)
}

func fileGen(t *testing.T, path string) uint64 {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	h, _, _, err := parseVault(raw)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return h.gen
}

func TestRealProfileRoundTrip(t *testing.T) {
	acceptedProfiles = realProfiles
	defer func() { acceptedProfiles = []profile{fastProfile} }()
	if p := writeProfile(); p != (profile{mKiB: 65536, t: 3, p: 4}) {
		t.Fatalf("the write profile is %+v, not 64 MiB, 3 passes, 4 lanes", p)
	}
	path := vaultPath(t)
	s, err := Create(path, RoleAdmin, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	putState(t, s, "note", "kept")
	id := s.Info().VaultID
	mustLock(t, s)

	s2, err := Unlock(path, Expect{Role: RoleAdmin, VaultID: id}, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Lock(bg)
	if got := readState(t, s2, "note"); got != "kept" {
		t.Fatalf("state after reopen = %q", got)
	}
	if info := s2.Info(); info.Generation != 2 || info.Role != RoleAdmin || !bytes.Equal(info.VaultID, id) {
		t.Fatalf("info after reopen = %+v", info)
	}
}

func TestOpenRefusals(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	id := s.Info().VaultID
	mustLock(t, s)

	if _, err := Unlock(path, Expect{Role: RoleAdmin}, otherPassword); !errors.Is(err, ErrOpenFailed) {
		t.Errorf("wrong password: %v", err)
	}
	if _, err := Unlock(path, Expect{Role: RoleWorkstation}, testPassword); !errors.Is(err, ErrWrongRole) {
		t.Errorf("wrong role: %v", err)
	}
	wrongID := bytes.Clone(id)
	wrongID[0] ^= 1
	if _, err := Unlock(path, Expect{Role: RoleAdmin, VaultID: wrongID}, testPassword); !errors.Is(err, ErrWrongVault) {
		t.Errorf("wrong vault ID: %v", err)
	}
	if _, err := Unlock(filepath.Join(filepath.Dir(path), "missing"), Expect{Role: RoleAdmin}, testPassword); !os.IsNotExist(err) {
		t.Errorf("missing vault: %v", err)
	}
	if _, err := RestoreBackup(filepath.Join(filepath.Dir(path), "missing"), Expect{Role: RoleAdmin, VaultID: id}, testPassword, RestoreOptions{}); !os.IsNotExist(err) {
		t.Errorf("restore of a missing backup: %v", err)
	}
	// Asking for a vault that is not there creates nothing, not even a lock file.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "missing") {
			t.Errorf("a file was created for a vault that does not exist: %s", e.Name())
		}
	}
	// Each refusal released the lock file: the vault still opens.
	mustLock(t, mustUnlock(t, path, RoleAdmin, testPassword))
}

func TestPasswordFloor(t *testing.T) {
	path := vaultPath(t)
	if _, err := Create(path, RoleAdmin, []byte("elevenchars")); !errors.Is(err, ErrPasswordTooShort) {
		t.Fatalf("11 characters accepted: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("a refused creation left a file")
	}
	// Twelve characters that are more than twelve bytes.
	s, err := Create(path, RoleAdmin, []byte("éééééééééééé"))
	if err != nil {
		t.Fatalf("12 non-ASCII characters refused: %v", err)
	}
	if err := s.ChangePassword([]byte("éééééééééééé"), []byte("short")); !errors.Is(err, ErrPasswordTooShort) {
		t.Fatalf("short new password: %v", err)
	}
	mustLock(t, s)
	if _, err := Create(vaultPath(t), Role("root"), testPassword); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown role: %v", err)
	}
}

func TestEveryChangedByteStopsTheOpen(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	putState(t, s, "k", "v")
	mustLock(t, s)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := range good {
		mut := bytes.Clone(good)
		mut[i] ^= 0x01
		if err := os.WriteFile(path, mut, 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Unlock(path, Expect{Role: RoleAdmin}, testPassword)
		if err == nil {
			s.Lock(bg)
			t.Fatalf("byte %d of %d changed and the vault still opened", i, len(good))
		}
	}
	for n := 0; n < len(good); n += 7 {
		if err := os.WriteFile(path, good[:n], 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := Unlock(path, Expect{Role: RoleAdmin}, testPassword); err == nil {
			s.Lock(bg)
			t.Fatalf("vault truncated to %d bytes still opened", n)
		}
	}
	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	mustLock(t, mustUnlock(t, path, RoleAdmin, testPassword))
}

func TestOversizeAndForeignFilesRefused(t *testing.T) {
	path := vaultPath(t)
	if err := os.WriteFile(path, make([]byte, vaultKind.MaxFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Unlock(path, Expect{Role: RoleAdmin}, testPassword); !errors.Is(err, sealfile.ErrTooLarge) {
		t.Fatalf("oversize file: %v", err)
	}
	if err := os.WriteFile(path, []byte("YIPCARD\x00\x01\x00\x00\x00\x01x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Unlock(path, Expect{Role: RoleAdmin}, testPassword); !errors.Is(err, sealfile.ErrFormat) {
		t.Fatalf("a file of another kind: %v", err)
	}
}

// A header may claim any password-hardening parameters. One that is not a
// listed profile must be refused before any work is done.
func TestUnlistedProfileRefusedWithoutWork(t *testing.T) {
	path := vaultPath(t)
	mustLock(t, mustCreate(t, path, RoleAdmin))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	h, sealed, _, err := parseVault(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []profile{
		{mKiB: 1 << 20, t: 10, p: 16}, // 1 GiB, 10 passes
		{mKiB: 8, t: 1, p: 1},         // weaker than anything listed
		{mKiB: fastProfile.mKiB, t: fastProfile.t + 1, p: fastProfile.p},
	} {
		h2 := h
		h2.prof = p
		hdr, err := h2.encode()
		if err != nil {
			t.Fatal(err)
		}
		prefix, err := sealfile.Prefix(vaultKind, hdr)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(prefix, sealed...), 0o600); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		_, err = Unlock(path, Expect{Role: RoleAdmin}, testPassword)
		if !errors.Is(err, ErrUnsupportedProfile) {
			t.Fatalf("profile %+v: %v", p, err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("profile %+v took %v to refuse: work was done", p, d)
		}
		info, err := Inspect(path)
		if err != nil || info.ProfileSupported {
			t.Fatalf("Inspect of profile %+v: %+v, %v", p, info, err)
		}
	}
}

func TestOneDerivationAtATime(t *testing.T) {
	kdfGate <- struct{}{} // someone is deriving
	done := make(chan struct{})
	go func() {
		deriveMaster(testPassword, bytes.Repeat([]byte{1}, saltSize), fastProfile)
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("a second derivation ran while one was in progress")
	case <-time.After(100 * time.Millisecond):
	}
	<-kdfGate
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the waiting derivation never ran")
	}
}

func TestBackupRotationOverManySaves(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	if _, err := os.Stat(path + bakSuffix); !os.IsNotExist(err) {
		t.Fatal("a backup exists before the first save")
	}
	lockInfo, err := os.Stat(path + lockSuffix)
	if err != nil {
		t.Fatal(err)
	}
	for i := 2; i <= 6; i++ {
		putState(t, s, "n", string(rune('0'+i)))
		if g := fileGen(t, path); g != uint64(i) {
			t.Fatalf("after save %d the vault is generation %d", i, g)
		}
		if g := fileGen(t, path+bakSuffix); g != uint64(i-1) {
			t.Fatalf("after save %d the backup is generation %d, want %d", i, g, i-1)
		}
		if left, _ := leftovers(path); len(left) != 0 {
			t.Fatalf("after save %d leftovers remain: %v", i, left)
		}
	}
	after, err := os.Stat(path + lockSuffix)
	if err != nil || !os.SameFile(lockInfo, after) {
		t.Fatal("the lock file was replaced during saves")
	}
	if info := s.Info(); info.Generation != 6 || !info.HasBackup {
		t.Fatalf("info = %+v", info)
	}
}

func TestSecondOpenerRefused(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	putState(t, s, "k", "v") // so that a backup exists for the restore below
	if _, err := Unlock(path, Expect{Role: RoleAdmin}, testPassword); !errors.Is(err, ErrInUse) {
		t.Fatalf("second opener: %v", err)
	}
	if _, err := Create(path, RoleAdmin, testPassword); !errors.Is(err, ErrInUse) {
		t.Fatalf("create while open: %v", err)
	}
	if _, err := RestoreBackup(path, Expect{Role: RoleAdmin, VaultID: s.Info().VaultID}, testPassword, RestoreOptions{}); !errors.Is(err, ErrInUse) {
		t.Fatalf("restore while open: %v", err)
	}
	mustLock(t, s)
	mustLock(t, mustUnlock(t, path, RoleAdmin, testPassword))
}

func TestCreateNeverOverwrites(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	putState(t, s, "k", "original")
	mustLock(t, s)
	before, _ := os.ReadFile(path)
	if _, err := Create(path, RoleAdmin, otherPassword); !errors.Is(err, ErrExists) {
		t.Fatalf("create over an existing vault: %v", err)
	}
	// Even a file that is not a vault is left alone.
	junk := filepath.Join(filepath.Dir(path), "junk")
	if err := os.WriteFile(junk, []byte("not a vault"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(junk, RoleAdmin, testPassword); !errors.Is(err, ErrExists) {
		t.Fatalf("create over a foreign file: %v", err)
	}
	after, _ := os.ReadFile(path)
	if got, _ := os.ReadFile(junk); !bytes.Equal(before, after) || string(got) != "not a vault" {
		t.Fatal("a refused creation changed a file")
	}
}

func TestInterruptedCreationLeavesNoVault(t *testing.T) {
	boom := errors.New("injected")
	for name, breakIt := range map[string]func(*fsys){
		"sync of the temporary file": func(fs *fsys) { fs.syncFile = func(*os.File) error { return boom } },
		"link to the final name":     func(fs *fsys) { fs.link = func(string, string) error { return boom } },
	} {
		path := vaultPath(t)
		fs := defaultFS()
		breakIt(fs)
		if _, err := createWith(fs, path, RoleAdmin, testPassword); !errors.Is(err, boom) {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s: a vault exists after a failed creation", name)
		}
		if left, _ := leftovers(path); len(left) != 0 {
			t.Fatalf("%s: leftovers %v", name, left)
		}
		// And the path is free for a real creation.
		mustLock(t, mustCreate(t, path, RoleAdmin))
	}
}

// A save has four steps. Break each one and check what the caller is told,
// what the session then allows, and what a fresh open finds.
func TestSaveInterruptedAtEachStep(t *testing.T) {
	boom := errors.New("injected")
	type tc struct {
		name      string
		breakIt   func(fs *fsys, path string)
		want      error
		wantGen   uint64 // generation a fresh open finds
		wantValue string
	}
	cases := []tc{
		{"1 sync of the new generation", func(fs *fsys, _ string) { fs.syncFile = func(*os.File) error { return boom } }, ErrNotSaved, 2, "old"},
		{"2 sync of the backup copy", func(fs *fsys, _ string) {
			calls := 0
			fs.syncFile = func(f *os.File) error {
				if calls++; calls == 2 {
					return boom
				}
				return f.Sync()
			}
		}, ErrNotSaved, 2, "old"},
		{"2 rename of the backup", func(fs *fsys, path string) {
			fs.rename = func(o, n string) error {
				if n == path+bakSuffix {
					return boom
				}
				return os.Rename(o, n)
			}
		}, ErrNotSaved, 2, "old"},
		{"3 rename over the vault", func(fs *fsys, path string) {
			fs.rename = func(o, n string) error {
				if n == path {
					return boom
				}
				return os.Rename(o, n)
			}
		}, ErrUncertain, 2, "old"},
		{"4 sync of the directory", func(fs *fsys, _ string) { fs.syncDir = func(string) error { return boom } }, ErrUncertain, 3, "new"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := vaultPath(t)
			s0 := mustCreate(t, path, RoleAdmin)
			putState(t, s0, "k", "old") // generation 2
			mustLock(t, s0)

			fs := defaultFS()
			s, err := unlockWith(fs, path, Expect{Role: RoleAdmin}, testPassword)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Lock(bg)
			c.breakIt(fs, path)
			err = s.Update(func(tx *Tx) error { return tx.PutState("k", []byte("new")) })
			if !errors.Is(err, c.want) {
				t.Fatalf("Update error = %v, want %v", err, c.want)
			}
			if errors.Is(c.want, ErrNotSaved) {
				// Nothing changed and the session carries on.
				if got := readState(t, s, "k"); got != "old" {
					t.Fatalf("after a save that did not happen, memory holds %q", got)
				}
				*fs = *defaultFS()
				putState(t, s, "k", "later")
				if g := fileGen(t, path); g != 3 {
					t.Fatalf("the next save wrote generation %d", g)
				}
				return
			}
			// Uncertain: everything but Lock is refused.
			if _, _, err := s.ReadState("k"); !errors.Is(err, ErrUncertain) {
				t.Fatalf("ReadState after an uncertain save: %v", err)
			}
			if err := s.Update(func(*Tx) error { return nil }); !errors.Is(err, ErrUncertain) {
				t.Fatalf("Update after an uncertain save: %v", err)
			}
			if err := s.ChangePassword(testPassword, otherPassword); !errors.Is(err, ErrUncertain) {
				t.Fatalf("ChangePassword after an uncertain save: %v", err)
			}
			mustLock(t, s)
			s2 := mustUnlock(t, path, RoleAdmin, testPassword)
			if g := s2.Info().Generation; g != c.wantGen {
				t.Fatalf("a fresh open finds generation %d, want %d", g, c.wantGen)
			}
			if got := readState(t, s2, "k"); got != c.wantValue {
				t.Fatalf("a fresh open finds %q, want %q", got, c.wantValue)
			}
			if left, _ := leftovers(path); len(left) != 0 {
				t.Fatalf("leftovers after reopening: %v", left)
			}
		})
	}
}

func TestSaveWithoutHardLinks(t *testing.T) {
	path := vaultPath(t)
	fs := defaultFS()
	fs.link = func(string, string) error { return &os.LinkError{Op: "link", Err: syscall.ENOTSUP} }
	s, err := createWith(fs, path, RoleAdmin, testPassword)
	if err != nil {
		t.Fatalf("create without hard links: %v", err)
	}
	defer s.Lock(bg)
	for i := 2; i <= 4; i++ {
		if err := s.Update(func(tx *Tx) error { return tx.PutState("k", []byte{byte(i)}) }); err != nil {
			t.Fatalf("save %d without hard links: %v", i, err)
		}
		if g := fileGen(t, path+bakSuffix); g != uint64(i-1) {
			t.Fatalf("backup generation %d after save %d", g, i)
		}
	}
	if _, err := createWith(fs, path+"2", RoleAdmin, testPassword); err != nil {
		t.Fatalf("second create without hard links: %v", err)
	}
}

func TestBackupIsNeverUsedUnasked(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	id := s.Info().VaultID
	putState(t, s, "k", "two")
	putState(t, s, "k", "three")
	mustLock(t, s)

	raw, _ := os.ReadFile(path)
	raw[len(raw)-1] ^= 1
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Unlock(path, Expect{Role: RoleAdmin}, testPassword); !errors.Is(err, ErrOpenFailed) {
		t.Fatalf("damaged vault: %v", err)
	}
	if g := fileGen(t, path+bakSuffix); g != 2 {
		t.Fatalf("backup generation %d", g)
	}
	damaged, _ := os.ReadFile(path)
	if !bytes.Equal(damaged, raw) {
		t.Fatal("a failed open changed the damaged vault")
	}

	// Restoring is explicit and bound to the role and the vault ID.
	if _, err := RestoreBackup(path, Expect{Role: RoleAdmin}, testPassword, RestoreOptions{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("restore without a vault ID: %v", err)
	}
	if _, err := RestoreBackup(path, Expect{Role: RoleWorkstation, VaultID: id}, testPassword, RestoreOptions{}); !errors.Is(err, ErrWrongRole) {
		t.Fatalf("restore with the wrong role: %v", err)
	}
	other := bytes.Clone(id)
	other[3] ^= 1
	if _, err := RestoreBackup(path, Expect{Role: RoleAdmin, VaultID: other}, testPassword, RestoreOptions{}); !errors.Is(err, ErrWrongVault) {
		t.Fatalf("restore with the wrong vault ID: %v", err)
	}
	if _, err := RestoreBackup(path, Expect{Role: RoleAdmin, VaultID: id}, otherPassword, RestoreOptions{}); !errors.Is(err, ErrOpenFailed) {
		t.Fatalf("restore with the wrong password: %v", err)
	}
	info, err := RestoreBackup(path, Expect{Role: RoleAdmin, VaultID: id}, testPassword, RestoreOptions{})
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if !info.Restored || info.Generation != 2 || info.ReplacedGen != 3 || info.OtherPasswordSet {
		t.Fatalf("restore info = %+v", info)
	}
	s2 := mustUnlock(t, path, RoleAdmin, testPassword)
	if got := readState(t, s2, "k"); got != "two" {
		t.Fatalf("after restore the vault holds %q", got)
	}
	// What was replaced is the backup now, bytes unchanged.
	if bak, _ := os.ReadFile(path + bakSuffix); !bytes.Equal(bak, raw) {
		t.Fatal("the replaced generation did not become the backup")
	}
}

func TestRestoreWhenTheVaultIsGone(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	id := s.Info().VaultID
	putState(t, s, "k", "two")
	putState(t, s, "k", "three")
	mustLock(t, s)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := Unlock(path, Expect{Role: RoleAdmin}, testPassword); !os.IsNotExist(err) {
		t.Fatalf("a missing vault was opened from somewhere: %v", err)
	}
	info, err := RestoreBackup(path, Expect{Role: RoleAdmin, VaultID: id}, testPassword, RestoreOptions{})
	if err != nil || info.Generation != 2 || info.ReplacedGen != 0 {
		t.Fatalf("restore: %+v, %v", info, err)
	}
	if got := readState(t, mustUnlock(t, path, RoleAdmin, testPassword), "k"); got != "two" {
		t.Fatalf("restored vault holds %q", got)
	}
}

func opensWith(path string, password []byte) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	_, master, b, err := openVault(raw, Expect{Role: RoleAdmin}, password)
	if err != nil {
		return false
	}
	b.wipe()
	sealfile.Wipe(master)
	return true
}

func TestPasswordChangeLeavesNoManagedFileUnderTheOldPassword(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	putState(t, s, "k", "v")
	// A leftover from an interrupted save, sealed under the old password.
	cur, _ := os.ReadFile(path)
	stray := path + tmpInfix + "0123456789abcdef"
	if err := os.WriteFile(stray, cur, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+bakNewSuffix, cur, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := s.ChangePassword(otherPassword, []byte("a third long password")); !errors.Is(err, ErrOpenFailed) {
		t.Fatalf("change with a wrong old password: %v", err)
	}
	if err := s.ChangePassword(testPassword, otherPassword); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if opensWith(path, testPassword) || !opensWith(path, otherPassword) {
		t.Fatal("the vault does not answer to the new password only")
	}
	if opensWith(path+bakSuffix, testPassword) || !opensWith(path+bakSuffix, otherPassword) {
		t.Fatal("the managed backup still opens with the old password")
	}
	if left, _ := leftovers(path); len(left) != 0 {
		t.Fatalf("leftovers under the old password remain: %v", left)
	}
	// The session carries on under the new password.
	putState(t, s, "k", "after")
	mustLock(t, s)
	if _, err := Unlock(path, Expect{Role: RoleAdmin}, testPassword); !errors.Is(err, ErrOpenFailed) {
		t.Fatalf("old password after the change: %v", err)
	}
	if got := readState(t, mustUnlock(t, path, RoleAdmin, otherPassword), "k"); got != "after" {
		t.Fatalf("state after the change = %q", got)
	}
}

func TestInterruptedPasswordChangeIsCompletedAtUnlock(t *testing.T) {
	path := vaultPath(t)
	s0 := mustCreate(t, path, RoleAdmin)
	id := s0.Info().VaultID
	putState(t, s0, "k", "v")
	mustLock(t, s0)

	fs := defaultFS()
	s, err := unlockWith(fs, path, Expect{Role: RoleAdmin}, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	// Let the save through, then fail the step that retires the old backup.
	boom := errors.New("injected")
	backups := 0
	fs.rename = func(o, n string) error {
		if n == path+bakSuffix {
			if backups++; backups > 1 {
				return boom
			}
		}
		return os.Rename(o, n)
	}
	if err := s.ChangePassword(testPassword, otherPassword); !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("interrupted change: %v", err)
	}
	if !opensWith(path, otherPassword) {
		t.Fatal("the password did not change")
	}
	if !opensWith(path+bakSuffix, testPassword) {
		t.Fatal("test setup: the backup should still be under the old password here")
	}
	mustLock(t, s)

	// A restore now would bring the old password back. It is refused unless
	// the caller says so explicitly.
	want := Expect{Role: RoleAdmin, VaultID: id}
	if _, err := RestoreBackup(path, want, testPassword, RestoreOptions{}); !errors.Is(err, ErrBackupOtherPassword) {
		t.Fatalf("restore across a password change: %v", err)
	}
	if !opensWith(path, otherPassword) {
		t.Fatal("a refused restore changed the vault")
	}

	// The next successful unlock completes the change.
	mustLock(t, mustUnlock(t, path, RoleAdmin, otherPassword))
	if opensWith(path+bakSuffix, testPassword) || !opensWith(path+bakSuffix, otherPassword) {
		t.Fatal("unlock did not retire the backup under the old password")
	}
}

func TestRestoreAcrossPasswordChangeNeedsTheOption(t *testing.T) {
	path := vaultPath(t)
	s0 := mustCreate(t, path, RoleAdmin)
	id := s0.Info().VaultID
	putState(t, s0, "k", "before")
	mustLock(t, s0)
	oldBak, _ := os.ReadFile(path) // generation 2 under the old password

	s := mustUnlock(t, path, RoleAdmin, testPassword)
	if err := s.ChangePassword(testPassword, otherPassword); err != nil {
		t.Fatal(err)
	}
	mustLock(t, s)
	// Someone puts an old backup back next to the vault.
	if err := os.WriteFile(path+bakSuffix, oldBak, 0o600); err != nil {
		t.Fatal(err)
	}
	want := Expect{Role: RoleAdmin, VaultID: id}
	if _, err := RestoreBackup(path, want, testPassword, RestoreOptions{}); !errors.Is(err, ErrBackupOtherPassword) {
		t.Fatalf("restore: %v", err)
	}
	info, err := RestoreBackup(path, want, testPassword, RestoreOptions{AcceptOtherPassword: true})
	if err != nil || !info.OtherPasswordSet || info.Generation != 2 {
		t.Fatalf("explicit restore: %+v, %v", info, err)
	}
	if info.ReplacedGen != 3 {
		t.Fatalf("the restore says it replaced generation %d, want 3", info.ReplacedGen)
	}
	restored := mustUnlock(t, path, RoleAdmin, testPassword)
	if got := readState(t, restored, "k"); got != "before" {
		t.Fatalf("restored vault holds %q", got)
	}
	mustLock(t, restored)

	// The generation the restore replaced is the backup now, under the newer
	// password. Unlocking did not remove it, so this restore can be undone.
	if !opensWith(path+bakSuffix, otherPassword) || fileGen(t, path+bakSuffix) != 3 {
		t.Fatal("unlocking after the restore removed the generation it replaced")
	}
	if _, err := RestoreBackup(path, want, otherPassword, RestoreOptions{}); !errors.Is(err, ErrBackupOtherPassword) {
		t.Fatalf("undoing the restore without the option: %v", err)
	}
	info, err = RestoreBackup(path, want, otherPassword, RestoreOptions{AcceptOtherPassword: true})
	if err != nil || info.Generation != 3 || info.ReplacedGen != 2 || !info.OtherPasswordSet {
		t.Fatalf("undoing the restore: %+v, %v", info, err)
	}
	// Now the vault is under the newer password again and the backup is the
	// older file under the older password. The next unlock retires that one.
	if !opensWith(path+bakSuffix, testPassword) {
		t.Fatal("test setup: the backup should be under the older password here")
	}
	mustLock(t, mustUnlock(t, path, RoleAdmin, otherPassword))
	if opensWith(path+bakSuffix, testPassword) || !opensWith(path+bakSuffix, otherPassword) {
		t.Fatal("unlock left a managed backup that opens with the older password")
	}
}

func TestInspectIsUnlockedAndUnverified(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleWorkstation)
	putState(t, s, "k", "v")
	// Inspect works while the vault is open elsewhere: it takes no lock.
	info, err := Inspect(path)
	if err != nil || info.Role != RoleWorkstation || info.Generation != 2 || !info.HasBackup || !info.ProfileSupported {
		t.Fatalf("Inspect = %+v, %v", info, err)
	}
	if !bytes.Equal(info.VaultID, s.Info().VaultID) {
		t.Fatal("Inspect reports another vault ID")
	}
	if _, err := Inspect(filepath.Join(filepath.Dir(path), "none")); !os.IsNotExist(err) {
		t.Fatalf("Inspect of a missing file: %v", err)
	}
}

// The backup is a copy, never a second name for the vault's file: writing to
// one must not change the other.
func TestBackupAndVaultNeverShareAFile(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	putState(t, s, "k", "v")
	check := func(when string) {
		t.Helper()
		a, err1 := os.Stat(path)
		b, err2 := os.Stat(path + bakSuffix)
		if err1 != nil || err2 != nil {
			t.Fatalf("%s: %v %v", when, err1, err2)
		}
		if os.SameFile(a, b) {
			t.Fatalf("%s: the backup and the vault are the same file", when)
		}
	}
	check("after a save")
	if err := s.ChangePassword(testPassword, otherPassword); err != nil {
		t.Fatal(err)
	}
	check("after a password change")
	mustLock(t, s)
	mustLock(t, mustUnlock(t, path, RoleAdmin, otherPassword))
	check("after an unlock")
}

// A vault file that no longer opens is not copied over a good backup.
func TestDamagedVaultDoesNotReplaceTheBackup(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	putState(t, s, "k", "two")
	putState(t, s, "k", "three") // vault at 3, backup at 2
	raw, _ := os.ReadFile(path)
	raw[len(raw)-1] ^= 1
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	putState(t, s, "k", "four")
	if g := fileGen(t, path); g != 4 {
		t.Fatalf("the vault is at generation %d", g)
	}
	if g := fileGen(t, path+bakSuffix); g != 2 {
		t.Fatalf("the backup is at generation %d: a damaged file replaced it", g)
	}
	if !opensWith(path+bakSuffix, testPassword) {
		t.Fatal("the backup no longer opens")
	}
	mustLock(t, s)
	if got := readState(t, mustUnlock(t, path, RoleAdmin, testPassword), "k"); got != "four" {
		t.Fatalf("after the save the vault holds %q", got)
	}
}

// The step that publishes a new vault refuses an existing name by itself,
// whatever was checked before it, with hard links and without.
func TestPublishingANewVaultNeverReplacesAFile(t *testing.T) {
	noLinks := defaultFS()
	noLinks.link = func(string, string) error { return &os.LinkError{Op: "link", Err: syscall.ENOTSUP} }
	for name, fs := range map[string]*fsys{"hard links": defaultFS(), "no hard links": noLinks} {
		path := vaultPath(t)
		if err := os.WriteFile(path, []byte("somebody's file"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := fs.createNew(path, []byte("a new vault")); !errors.Is(err, ErrExists) {
			t.Errorf("%s: publishing over an existing file: got %v, want ErrExists", name, err)
		}
		if got, _ := os.ReadFile(path); string(got) != "somebody's file" {
			t.Errorf("%s: the existing file was replaced: %q", name, got)
		}
		if left, _ := leftovers(path); len(left) != 0 {
			t.Errorf("%s: the refused publish left %v", name, left)
		}
	}
}

func TestManagedFilesArePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are not Unix modes here")
	}
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	putState(t, s, "k", "1")
	putState(t, s, "k", "2")
	if err := s.ChangePassword(testPassword, otherPassword); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, path + bakSuffix, path + lockSuffix} {
		st, err := os.Lstat(name)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v, want a regular file with 0600", filepath.Base(name), st.Mode())
		}
	}
}

// A change that would take the vault over its size limit is refused as a
// whole, and the vault stays as it was and stays usable.
func TestVaultOverItsSizeLimitIsNotSaved(t *testing.T) {
	path := vaultPath(t)
	s := mustCreate(t, path, RoleAdmin)
	putState(t, s, "k", "kept")
	gen := fileGen(t, path)
	big := make([]byte, maxStateData)
	err := s.Update(func(tx *Tx) error {
		for i := 0; i < 17; i++ {
			if err := tx.PutState("big/"+string(rune('a'+i)), big); err != nil {
				return err
			}
		}
		return tx.PutState("k", []byte("lost"))
	})
	if !errors.Is(err, ErrNotSaved) {
		t.Fatalf("a vault over its limit: got %v, want ErrNotSaved", err)
	}
	if fileGen(t, path) != gen || readState(t, s, "k") != "kept" {
		t.Fatal("the refused change left a trace")
	}
	putState(t, s, "k", "next")
	mustLock(t, s)
	if got := readState(t, mustUnlock(t, path, RoleAdmin, testPassword), "k"); got != "next" {
		t.Fatalf("after the refused change the vault holds %q", got)
	}
}
