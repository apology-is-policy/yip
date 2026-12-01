package ldrvault

import (
	"crypto/rand"
	"crypto/sha256"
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
//	<vault>.replaced  what a restore replaced, with a note of the vault file it
//	                  can be put back over; kept until the vault next changes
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
//
// A file that could not be read is never taken for a file that is absent,
// damaged or different. Every decision about these files is made by look, which
// keeps the three apart, and an operation that cannot read a file it needs
// stops with ErrUnreadable before it has changed anything.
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

// fsys is the set of file operations this package is made of, reads included.
// Tests replace single operations to interrupt the work at a chosen step.
type fsys struct {
	syncFile func(*os.File) error
	syncDir  func(string) error
	rename   func(oldpath, newpath string) error
	link     func(oldpath, newpath string) error
	remove   func(string) error
	readFile func(k sealfile.Kind, name string) ([]byte, error)
	lstat    func(name string) (os.FileInfo, error)
	readDir  func(name string) ([]os.DirEntry, error)
}

func defaultFS() *fsys {
	return &fsys{
		syncFile: ldrstore.SyncFile,
		syncDir:  ldrstore.SyncDir,
		rename:   os.Rename,
		link:     os.Link,
		remove:   os.Remove,
		readFile: sealfile.ReadFile,
		lstat:    os.Lstat,
		readDir:  os.ReadDir,
	}
}

// found is what look saw at a name.
type found int

const (
	// foundNothing: there is no file at the name.
	foundNothing found = iota
	// foundFile: a regular file within the size limit, read in full.
	foundFile
	// foundOther: something that cannot be a file of the kind asked for. It is
	// over the size limit, or it is not a regular file.
	foundOther
)

// unreadable marks a failure to examine a file. The cause stays in the chain,
// so errors.Is(err, os.ErrPermission) still answers.
func unreadable(err error) error {
	return fmt.Errorf("%w: %w", ErrUnreadable, err)
}

// look reads the file at name and says which of three things is there. Any
// other outcome is an error: the file could not be examined, and the caller
// knows nothing about it. That is not the same as a file that is absent or
// bad, and no caller may treat it as one.
func (fs *fsys) look(k sealfile.Kind, name string) ([]byte, found, error) {
	raw, err := fs.readFile(k, name)
	switch {
	case err == nil:
		return raw, foundFile, nil
	case errors.Is(err, os.ErrNotExist):
		return nil, foundNothing, nil
	case errors.Is(err, sealfile.ErrTooLarge), errors.Is(err, sealfile.ErrFormat):
		return nil, foundOther, nil
	default:
		return nil, foundNothing, unreadable(err)
	}
}

// read reads a file that the caller needs in order to go on. A missing file,
// and one that is over the size limit or not a regular file, are reported as
// what they are; any other failure is ErrUnreadable.
func (fs *fsys) read(k sealfile.Kind, name string) ([]byte, error) {
	raw, err := fs.readFile(k, name)
	switch {
	case err == nil:
		return raw, nil
	case errors.Is(err, os.ErrNotExist), errors.Is(err, sealfile.ErrTooLarge), errors.Is(err, sealfile.ErrFormat):
		return nil, err
	default:
		return nil, unreadable(err)
	}
}

// exists reports whether anything is at name, without following a link.
func (fs *fsys) exists(name string) (bool, error) {
	_, err := fs.lstat(name)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	default:
		return false, unreadable(err)
	}
}

// The replaced file is a vault file with a short note in front of it:
//
//	"YIPUNDO\0" ‖ version ‖ hlen ‖ SHA-256 of the vault file it was replaced by ‖ the replaced vault file
//
// The note is what makes the file usable. It can be put back only over the
// exact vault file the restore installed, so "has the vault changed since the
// restore" is answered from the vault itself and from this file, and from
// nothing else. The note is not secret and not authenticated: someone who can
// write here can also delete the vault.
var replacedKind = sealfile.Kind{
	Magic:   [8]byte{'Y', 'I', 'P', 'U', 'N', 'D', 'O', 0},
	Version: 1,
	MaxFile: vaultKind.MaxFile + sealfile.MaxHeader + 64,
}

// packReplaced builds the replaced file: kept is the vault file a restore is
// about to replace, and installed is the vault file it is replaced by.
func packReplaced(installed, kept []byte) ([]byte, error) {
	sum := sha256.Sum256(installed)
	prefix, err := sealfile.Prefix(replacedKind, sum[:])
	if err != nil {
		return nil, err
	}
	return append(prefix, kept...), nil
}

// unpackReplaced takes a replaced file apart. ok is false for bytes that are
// not a replaced file this package wrote.
func unpackReplaced(raw []byte) (installedSum [sha256.Size]byte, kept []byte, ok bool) {
	hdr, kept, _, err := sealfile.Split(replacedKind, raw)
	if err != nil || len(hdr) != sha256.Size || len(kept) == 0 {
		return installedSum, nil, false
	}
	return [sha256.Size]byte(hdr), kept, true
}

// undoes reports whether raw is a replaced file that can be put back over the
// vault file with this SHA-256: the restore that wrote it installed exactly
// those bytes.
func undoes(raw []byte, vaultSum [sha256.Size]byte) bool {
	sum, _, ok := unpackReplaced(raw)
	return ok && sum == vaultSum
}

// undoOnOffer is for descriptions only (Info): whether a replaced file lies
// beside the vault that can be put back over the vault file with this SHA-256.
// Nothing is decided by it, and a file that cannot be read is reported as none.
func undoOnOffer(path string, vaultSum [sha256.Size]byte) bool {
	raw, err := sealfile.ReadFile(replacedKind, path+replacedSuffix)
	return err == nil && undoes(raw, vaultSum)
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
	there, err := fs.exists(name)
	if err != nil || !there {
		return false, err
	}
	if err := fs.remove(name); err != nil && !os.IsNotExist(err) {
		return false, err
	}
	return true, nil
}

// present is for descriptions only (Info). Nothing is decided by it: a name
// that could not be examined is reported as absent.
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

// setBackup makes <vault>.bak a file holding data: write it to
// <vault>.bak.new, sync it, rename it over <vault>.bak.
//
// The backup is a copy and not a second name for the vault's file. Two names
// for one file would mean that damage to one is damage to both, and that
// writing to the backup in place would rewrite the vault.
func (fs *fsys) setBackup(path string, data []byte) error {
	bakNew := path + bakNewSuffix
	if err := fs.remove(bakNew); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := fs.writeNew(bakNew, data); err != nil {
		return err
	}
	return fs.rename(bakNew, path+bakSuffix)
}

// backUpCurrent makes the vault file that a save is about to replace the
// backup, if it deserves that.
//
// keep decides. A current file that no longer opens is not copied: the older
// backup is worth more than a copy of a damaged file. The same goes for a
// name that holds no file, or something that is not a vault file. A current
// file that cannot be read stops the save: it may be the newest generation
// there is, and the save would replace it without a copy.
func (fs *fsys) backUpCurrent(path string, keep func(current []byte) bool) error {
	cur, what, err := fs.look(vaultKind, path)
	if err != nil {
		return err
	}
	if what != foundFile || !keep(cur) {
		return nil
	}
	return fs.setBackup(path, cur)
}

// save installs file as the next generation of the vault at path.
//
//  1. Write a scratch file, sync, close.
//  2. Make the current file the backup: a synced copy, if it still opens.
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
	if err := fs.backUpCurrent(path, keep); err != nil {
		_ = fs.remove(tmp)
		_ = fs.remove(path + bakNewSuffix)
		return fmt.Errorf("%w: %w", ErrNotSaved, err)
	}
	if err := fs.rename(tmp, path); err != nil {
		return fmt.Errorf("%w: %v", ErrUncertain, err)
	}
	if err := fs.syncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("%w: %v", ErrUncertain, err)
	}
	// The vault has changed, so what a restore replaced can no longer be put
	// back. This removal may fail without harm: the file names the vault file
	// it belongs to, which is no longer the vault, so nothing will use it, and
	// the next unlock removes it.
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
	return listLeftovers(os.ReadDir, path)
}

func listLeftovers(readDir func(string) ([]os.DirEntry, error), path string) ([]string, error) {
	dir, base := filepath.Dir(path), filepath.Base(path)
	entries, err := readDir(dir)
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

// removeAll deletes the scratch files in names. The caller holds the vault's
// lock, so nothing is being written.
func (fs *fsys) removeAll(names []string) error {
	for _, n := range names {
		if err := fs.remove(n); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// tidyAfterOpen runs after the vault has opened. vault is the file that
// opened, and opens reports whether a file opens under the same password
// setting. Nothing here goes by what a file claims about itself, and nothing
// is concluded from a file that could not be read.
//
//   - Scratch files of interrupted work are removed.
//   - The file a restore replaced is kept while it names this very vault file
//     as the one it can be put back over. If it names another, the vault has
//     changed since that restore and the file is removed. So is a file at that
//     name which is not a replaced file at all.
//   - A backup that does not open under this password setting is replaced by
//     a copy of the vault. It is what an interrupted password change leaves,
//     or a damaged file; either way it is of no use and may open with an older
//     password.
//
// Everything is looked at first and changed afterwards. If one of the files
// cannot be read, the tidying stops with ErrUnreadable and nothing has been
// removed or replaced.
func (fs *fsys) tidyAfterOpen(path string, vault []byte, opens func([]byte) bool) error {
	dir := filepath.Dir(path)
	scratch, err := listLeftovers(fs.readDir, path)
	if err != nil {
		return unreadable(err)
	}
	rep, repIs, err := fs.look(replacedKind, path+replacedSuffix)
	if err != nil {
		return err
	}
	bak, bakIs, err := fs.look(vaultKind, path+bakSuffix)
	if err != nil {
		return err
	}
	dropReplaced := repIs == foundOther || (repIs == foundFile && !undoes(rep, sha256.Sum256(vault)))
	newBackup := bakIs == foundOther || (bakIs == foundFile && !opens(bak))

	if err := fs.removeAll(scratch); err != nil {
		return err
	}
	if dropReplaced {
		if err := fs.remove(path + replacedSuffix); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if newBackup {
		if err := fs.setBackup(path, vault); err != nil {
			return err
		}
	}
	if len(scratch) > 0 || dropReplaced || newBackup {
		return fs.syncDir(dir)
	}
	return nil
}

// retireOldPassword runs after a password change has been saved as file. What
// a restore replaced goes first, then the backup becomes a copy of the new
// file, scratch files go, and the directory is synced.
func (fs *fsys) retireOldPassword(path string, file []byte) error {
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
	if err := fs.setBackup(path, file); err != nil {
		return err
	}
	scratch, err := listLeftovers(fs.readDir, path)
	if err != nil {
		return err
	}
	if err := fs.removeAll(scratch); err != nil {
		return err
	}
	return fs.syncDir(dir)
}

// installRestore makes source, the backup's bytes, the vault. Nothing is
// removed at any step, and the backup is not touched, so the file being
// restored stays at its own name whatever happens here.
//
//  1. keep, the file being replaced, is put at <vault>.replaced with a note of
//     the file it is replaced by. The directory is synced, so that this is
//     settled before the vault's name changes. With nothing to keep, a
//     replaced file from an earlier restore stays as it is: it remains usable
//     exactly if that restore installed the same bytes, and otherwise the next
//     unlock removes it.
//  2. source is written to a scratch file, synced, and renamed over the vault.
//     The directory is synced.
//
// A failure in step 1 or in the write of step 2 is ErrNotSaved. From the
// rename on it is ErrUncertain. In both cases the same restore can simply be
// asked for again.
func (fs *fsys) installRestore(path string, source, keep []byte) error {
	if keep != nil {
		file, err := packReplaced(source, keep)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrNotSaved, err)
		}
		tmp, err := fs.writeScratch(path, file)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrNotSaved, err)
		}
		if err := fs.rename(tmp, path+replacedSuffix); err != nil {
			_ = fs.remove(tmp)
			return fmt.Errorf("%w: %v", ErrNotSaved, err)
		}
		if err := fs.syncDir(filepath.Dir(path)); err != nil {
			return fmt.Errorf("%w: %v", ErrNotSaved, err)
		}
	}
	return fs.publish(path, source)
}
