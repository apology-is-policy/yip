package ldrvault

import (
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
//	<vault>          the vault; a new inode after every save
//	<vault>.lock     the lock file; created once, never renamed or removed
//	<vault>.bak      the generation before the newest save
//	<vault>.bak.new  the backup while it is being refreshed
//	<vault>.tmp-*    a generation while it is being written
const (
	lockSuffix   = ".lock"
	bakSuffix    = ".bak"
	bakNewSuffix = ".bak.new"
	tmpInfix     = ".tmp-"
)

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
	var rnd [8]byte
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

// linkUnsupported reports an error that means the file system has no hard
// links, as opposed to a link that failed for another reason.
func linkUnsupported(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EXDEV)
}

// createNew publishes a new vault at path. It never overwrites: the whole file
// is built under a temporary name and linked to path, which fails if path
// exists. An interrupted creation leaves no vault or a whole one.
func (fs *fsys) createNew(path string, file []byte) error {
	dir := filepath.Dir(path)
	tmp, err := tmpName(path)
	if err != nil {
		return err
	}
	if err := fs.writeNew(tmp, file); err != nil {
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
//  1. Write <vault>.tmp-<random>, sync, close.
//  2. Refresh the backup: a synced copy of the current file.
//  3. Rename the temporary file over the vault. This is the commit point.
//  4. Sync the directory.
//
// A failure in steps 1 or 2 is ErrNotSaved: the vault is as it was. A failure
// in step 3 or 4 is ErrUncertain: the new generation may or may not survive.
func (fs *fsys) save(path string, file []byte, keep func(current []byte) bool) error {
	tmp, err := tmpName(path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotSaved, err)
	}
	if err := fs.writeNew(tmp, file); err != nil {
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
	return nil
}

// leftovers lists what interrupted saves left next to the vault.
func leftovers(path string) ([]string, error) {
	dir, base := filepath.Dir(path), filepath.Base(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if name == base+bakNewSuffix || strings.HasPrefix(name, base+tmpInfix) {
			out = append(out, filepath.Join(dir, name))
		}
	}
	sort.Strings(out)
	return out, nil
}

// removeLeftovers deletes what interrupted saves left behind. The caller holds
// the vault's lock, so nothing is being written.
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

// backupClaims returns the salt and the generation the managed backup claims,
// if there is a readable backup.
func backupClaims(path string) (salt []byte, gen uint64, ok bool) {
	raw, err := sealfile.ReadFile(vaultKind, path+bakSuffix)
	if err != nil {
		return nil, 0, false
	}
	h, _, _, err := parseVault(raw)
	if err != nil {
		return nil, 0, false
	}
	return h.salt, h.gen, true
}

// tidyAfterOpen runs after a vault has opened. Leftovers of interrupted saves
// are removed.
//
// A backup under another password setting that is not newer than the vault is
// what an interrupted password change leaves. It is replaced by a copy of the
// vault, so no managed file keeps opening with the older password.
//
// A backup under another password setting that is newer than the vault is
// what a restore across a password change leaves: the generation the restore
// replaced. It stays until the next save, as after any restore, so the restore
// can still be undone.
func (fs *fsys) tidyAfterOpen(path string, salt []byte, gen uint64) error {
	changed, err := fs.removeLeftovers(path)
	if err != nil {
		return err
	}
	if bs, bgen, ok := backupClaims(path); ok && string(bs) != string(salt) && bgen <= gen {
		if err := fs.refreshBackup(path, nil); err != nil {
			return err
		}
		changed = true
	}
	if changed {
		return fs.syncDir(filepath.Dir(path))
	}
	return nil
}

// retireOldPassword runs after a password change has been saved: the backup
// becomes the new file, leftovers go, and the directory is synced.
func (fs *fsys) retireOldPassword(path string) error {
	if err := fs.refreshBackup(path, nil); err != nil {
		return err
	}
	if _, err := fs.removeLeftovers(path); err != nil {
		return err
	}
	return fs.syncDir(filepath.Dir(path))
}

// installRestore makes the backup's bytes the vault, by the same four steps as
// a save, so the generation it replaces becomes the backup.
func (fs *fsys) installRestore(path string, backup []byte) error {
	if _, err := os.Lstat(path); err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		// No vault to keep as a backup: publish the backup's bytes, never
		// overwriting.
		tmp, err := tmpName(path)
		if err != nil {
			return err
		}
		if err := fs.writeNew(tmp, backup); err != nil {
			return err
		}
		if err := fs.rename(tmp, path); err != nil {
			return fmt.Errorf("%w: %v", ErrUncertain, err)
		}
		return fs.syncDir(filepath.Dir(path))
	}
	return fs.save(path, backup, nil)
}
