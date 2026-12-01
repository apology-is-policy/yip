package ldrvault

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/apology-is-policy/yip/internal/sealfile"
	"github.com/apology-is-policy/yip/ldrstore"
)

// Files this package manages for a vault at <vault>:
//
//	<vault>           the vault; a new file after every save
//	<vault>.lock      the lock file; created once, never renamed or removed
//	<vault>.bak       the generation before the newest save
//	<vault>.replaced  what the last restore replaced, until the vault next changes
//	<vault>.bak.new   scratch: the backup while it is being refreshed
//	<vault>.tmp-<16 lowercase hex digits>
//	                  scratch: a file while it is being written
//
// The two scratch names are the only files this package ever removes as
// leftovers. A file beside the vault whose name merely begins the same way,
// such as <vault>.tmp-notes, is not this package's and is never touched.
//
// The vault, the backup and the replaced file are each changed in one way
// only: a complete, synced scratch file is renamed over the name. None of them
// is ever open for writing.
const (
	lockSuffix     = ".lock"
	bakSuffix      = ".bak"
	bakNewSuffix   = ".bak.new"
	replacedSuffix = ".replaced"
	tmpInfix       = ".tmp-"
	tmpRandomLen   = 16
)

// checkPath refuses a vault path whose name is one this package would use
// beside another vault. With that rule the files of two vaults in one folder
// never coincide: no vault can sit at another vault's backup name, and no two
// vaults share a lock, backup or scratch name.
//
// The comparison ignores case, because on a file system that does (the usual
// one on a Mac) "a.BAK" and "a.bak" are one file.
func checkPath(path string) error {
	if path == "" {
		return fmt.Errorf("%w: no vault path", ErrInvalid)
	}
	base := strings.ToLower(filepath.Base(path))
	for _, suf := range []string{lockSuffix, bakSuffix, bakNewSuffix, replacedSuffix} {
		if strings.HasSuffix(base, suf) {
			return fmt.Errorf("%w: a vault's file name may not end in %q", ErrInvalid, suf)
		}
	}
	if i := strings.LastIndex(base, tmpInfix); i >= 0 && isScratchRandom(base[i+len(tmpInfix):]) {
		return fmt.Errorf("%w: a vault's file name may not have the form of a scratch file", ErrInvalid)
	}
	return nil
}

// isScratchRandom reports whether s is what tmpName puts after ".tmp-":
// exactly 16 lowercase hexadecimal digits.
func isScratchRandom(s string) bool {
	if len(s) != tmpRandomLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// isScratch reports whether name is a scratch file of the vault called base.
func isScratch(base, name string) bool {
	if name == base+bakNewSuffix {
		return true
	}
	rest, ok := strings.CutPrefix(name, base+tmpInfix)
	return ok && isScratchRandom(rest)
}

// fsys is the set of file operations a save is made of. Tests replace single
// operations to interrupt a save at a chosen step.
type fsys struct {
	syncFile func(*os.File) error
	syncDir  func(string) error
	rename   func(oldpath, newpath string) error
	link     func(oldpath, newpath string) error
	remove   func(string) error
}

func defaultFS() *fsys {
	return &fsys{
		syncFile: ldrstore.SyncFile,
		syncDir:  ldrstore.SyncDir,
		rename:   os.Rename,
		link:     os.Link,
		remove:   os.Remove,
	}
}

func tmpName(path string) (string, error) {
	var rnd [tmpRandomLen / 2]byte
	if _, err := io.ReadFull(rand.Reader, rnd[:]); err != nil {
		return "", err
	}
	return path + tmpInfix + hex.EncodeToString(rnd[:]), nil
}

// writeNew writes data to a file that must not exist yet, and syncs it.
func (fs *fsys) writeNew(name string, data []byte) error {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = fs.remove(name)
		return err
	}
	if err := fs.syncFile(f); err != nil {
		_ = f.Close()
		_ = fs.remove(name)
		return err
	}
	if err := f.Close(); err != nil {
		_ = fs.remove(name)
		return err
	}
	return nil
}

// writeScratch writes data to a fresh scratch file of the vault at path, syncs
// it and returns its name.
func (fs *fsys) writeScratch(path string, data []byte) (string, error) {
	tmp, err := tmpName(path)
	if err != nil {
		return "", err
	}
	if err := fs.writeNew(tmp, data); err != nil {
		return "", err
	}
	return tmp, nil
}

// removeIfPresent removes name and reports whether there was something to
// remove.
func (fs *fsys) removeIfPresent(name string) (bool, error) {
	if _, err := os.Lstat(name); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if err := fs.remove(name); err != nil && !os.IsNotExist(err) {
		return false, err
	}
	return true, nil
}

func present(name string) bool {
	_, err := os.Lstat(name)
	return err == nil
}

// linkUnsupported reports an error that means the file system has no hard
// links, as opposed to a link that failed for another reason.
func linkUnsupported(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EXDEV)
}

// createNew publishes a new vault at path. It never overwrites: the whole file
// is built under a scratch name and linked to path, which fails if path
// exists. An interrupted creation leaves no vault or a whole one.
func (fs *fsys) createNew(path string, file []byte) error {
	dir := filepath.Dir(path)
	tmp, err := fs.writeScratch(path, file)
	if err != nil {
		return err
	}
	err = fs.link(tmp, path)
	if err != nil && linkUnsupported(err) {
		// No hard links here. Create the final name directly, still refusing an
		// existing file. A crash inside this write can leave a partial file,
		// which then fails to open and is never overwritten.
		_ = fs.remove(tmp)
		if err := fs.writeNew(path, file); err != nil {
			if os.IsExist(err) {
				return ErrExists
			}
			return err
		}
		return fs.syncDir(dir)
	}
	_ = fs.remove(tmp)
	if err != nil {
		if os.IsExist(err) {
			return ErrExists
		}
		return err
	}
	return fs.syncDir(dir)
}

// refreshBackup makes <vault>.bak a copy of the current vault file: write the
// copy to <vault>.bak.new, sync it, rename it over <vault>.bak.
//
// It is a copy and not a second name for the same file. Two names for one
// file would mean that damage to one is damage to both, and that writing to
// the backup in place would rewrite the vault.
//
// keep decides whether the current file deserves to replace the backup. A
// current file that no longer opens is not copied: the older backup is worth
// more than a copy of a damaged file.
func (fs *fsys) refreshBackup(path string, keep func(current []byte) bool) error {
	bakNew := path + bakNewSuffix
	if err := fs.remove(bakNew); err != nil && !os.IsNotExist(err) {
		return err
	}
	cur, err := sealfile.ReadFile(vaultKind, path)
	if err != nil {
		return err
	}
	if keep != nil && !keep(cur) {
		return nil
	}
	if err := fs.writeNew(bakNew, cur); err != nil {
		return err
	}
	return fs.rename(bakNew, path+bakSuffix)
}

// save installs file as the next generation of the vault at path.
//
//  1. Write a scratch file, sync, close.
//  2. Refresh the backup: a synced copy of the current file.
//  3. Rename the scratch file over the vault. This is the commit point.
//  4. Sync the directory.
//
// A failure in steps 1 or 2 is ErrNotSaved: the vault is as it was. A failure
// in step 3 or 4 is ErrUncertain: the new generation may or may not survive.
func (fs *fsys) save(path string, file []byte, keep func(current []byte) bool) error {
	tmp, err := fs.writeScratch(path, file)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotSaved, err)
	}
	if err := fs.refreshBackup(path, keep); err != nil {
		_ = fs.remove(tmp)
		_ = fs.remove(path + bakNewSuffix)
		return fmt.Errorf("%w: %v", ErrNotSaved, err)
	}
	if err := fs.rename(tmp, path); err != nil {
		return fmt.Errorf("%w: %v", ErrUncertain, err)
	}
	if err := fs.syncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("%w: %v", ErrUncertain, err)
	}
	// The vault has changed, so what a restore replaced can no longer be put
	// back. This removal may fail without harm: the file is usable only while
	// the vault equals its backup, which it no longer does, and the next unlock
	// removes it.
	_, _ = fs.removeIfPresent(path + replacedSuffix)
	return nil
}

// publish puts a complete file at the vault's name without touching the
// backup: write a scratch file and sync it, rename it over the vault, sync the
// directory. A failure before the rename is ErrNotSaved, from the rename on
// ErrUncertain.
func (fs *fsys) publish(path string, file []byte) error {
	tmp, err := fs.writeScratch(path, file)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotSaved, err)
	}
	if err := fs.rename(tmp, path); err != nil {
		return fmt.Errorf("%w: %v", ErrUncertain, err)
	}
	if err := fs.syncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("%w: %v", ErrUncertain, err)
	}
	return nil
}

// leftovers lists the scratch files that interrupted work left next to the
// vault. Only regular files with exactly a scratch name count.
func leftovers(path string) ([]string, error) {
	dir, base := filepath.Dir(path), filepath.Base(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.Type().IsRegular() && isScratch(base, e.Name()) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out, nil
}

// removeLeftovers deletes the scratch files that interrupted work left behind.
// The caller holds the vault's lock, so nothing is being written.
func (fs *fsys) removeLeftovers(path string) (removed bool, err error) {
	names, err := leftovers(path)
	if err != nil {
		return false, err
	}
	for _, n := range names {
		if err := fs.remove(n); err != nil && !os.IsNotExist(err) {
			return removed, err
		}
		removed = true
	}
	return removed, nil
}

// tidyAfterOpen runs after the vault has opened. vault is the file that
// opened, and opens reports whether a file opens under the same password
// setting. Nothing here goes by what a file claims about itself.
//
//   - Scratch files of interrupted work are removed.
//   - The file a restore replaced is kept only while the vault still equals
//     its backup, which is how a restore leaves them. Once the vault has
//     changed, that file can no longer be put back and is removed.
//   - A backup that does not open under this password setting is replaced by
//     a copy of the vault. It is what an interrupted password change leaves,
//     or a damaged file; either way it is of no use and may open with an older
//     password.
func (fs *fsys) tidyAfterOpen(path string, vault []byte, opens func([]byte) bool) error {
	dir := filepath.Dir(path)
	changed, err := fs.removeLeftovers(path)
	if err != nil {
		return err
	}
	bak, bakErr := sealfile.ReadFile(vaultKind, path+bakSuffix)
	if present(path+replacedSuffix) && (bakErr != nil || !bytes.Equal(bak, vault)) {
		if _, err := fs.removeIfPresent(path + replacedSuffix); err != nil {
			return err
		}
		// Gone for good before the backup can become a copy of the vault below:
		// a replaced file beside a vault that equals its backup is taken for
		// what the last restore replaced.
		if err := fs.syncDir(dir); err != nil {
			return err
		}
	}
	if bakErr == nil && !opens(bak) {
		if err := fs.refreshBackup(path, nil); err != nil {
			return err
		}
		changed = true
	}
	if changed {
		return fs.syncDir(dir)
	}
	return nil
}

// retireOldPassword runs after a password change has been saved. What a
// restore replaced goes first, then the backup becomes a copy of the new file,
// scratch files go, and the directory is synced.
func (fs *fsys) retireOldPassword(path string) error {
	dir := filepath.Dir(path)
	removed, err := fs.removeIfPresent(path + replacedSuffix)
	if err != nil {
		return err
	}
	if removed {
		if err := fs.syncDir(dir); err != nil {
			return err
		}
	}
	if err := fs.refreshBackup(path, nil); err != nil {
		return err
	}
	if _, err := fs.removeLeftovers(path); err != nil {
		return err
	}
	return fs.syncDir(dir)
}

// installRestore makes source, the backup's bytes, the vault. The backup is
// not touched at any step, so the file being restored stays at its own name
// whatever happens here.
//
//  1. keep, the file being replaced, is put at <vault>.replaced. With nothing
//     to keep, an older replaced file is removed. The directory is synced, so
//     that this is settled before the vault's name changes.
//  2. source is written to a scratch file, synced, and renamed over the vault.
//     The directory is synced.
//
// A failure in step 1 or in the write of step 2 is ErrNotSaved. From the
// rename on it is ErrUncertain. In both cases the same restore can simply be
// asked for again.
func (fs *fsys) installRestore(path string, source, keep []byte) error {
	replaced := path + replacedSuffix
	if keep != nil {
		tmp, err := fs.writeScratch(path, keep)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrNotSaved, err)
		}
		if err := fs.rename(tmp, replaced); err != nil {
			_ = fs.remove(tmp)
			return fmt.Errorf("%w: %v", ErrNotSaved, err)
		}
	} else if _, err := fs.removeIfPresent(replaced); err != nil {
		return fmt.Errorf("%w: %v", ErrNotSaved, err)
	}
	if err := fs.syncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("%w: %v", ErrNotSaved, err)
	}
	return fs.publish(path, source)
}
