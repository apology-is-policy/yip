// Package ldrvault keeps the private keys of one role on one desk in a single
// file sealed under a master password.
//
// No function returns a private key or an epoch key. A caller gets a handle
// whose methods perform the operation, and every handle asks its session on
// every use and refuses once locking has begun.
//
// The design, and what the package does not protect against, is written down
// in docs/TEAM-SETUP-TECHNICAL.md sections 2 and 6.
package ldrvault

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"github.com/apology-is-policy/yip/internal/sealfile"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

// Role says whose secrets a vault holds. It is in the authenticated header, so
// a vault of one role cannot be opened as the other even with its password.
type Role string

const (
	RoleAdmin       Role = "admin"
	RoleWorkstation Role = "workstation"
)

const (
	// MinPasswordChars is the least number of characters a master password may
	// have. It is a floor, not a judgment of strength.
	MinPasswordChars = 12

	kdfName       = "argon2id-v19"
	vaultIDSize   = 16
	saltSize      = 16
	masterSize    = 32
	labelBodyKey  = "yip.vault.v1.body"
	labelEpochChk = "yip.vault.v1.epoch-check"
	maxGeneration = ldrcrypto.MaxCounter
)

var vaultKind = sealfile.Kind{
	Magic:   [8]byte{'Y', 'I', 'P', 'V', 'A', 'U', 'L', 'T'},
	Version: 1,
	MaxFile: 16 << 20,
}

var bodyLimits = ldrcrypto.Limits{MaxBytes: 16 << 20, MaxDepth: 8, MaxItems: 65536}
var headerLimits = ldrcrypto.Limits{MaxBytes: sealfile.MaxHeader, MaxDepth: 2, MaxItems: 32}

var (
	ErrExists              = errors.New("ldrvault: a vault already exists at this path")
	ErrInUse               = errors.New("ldrvault: the vault is open in another process")
	ErrOpenFailed          = errors.New("ldrvault: wrong password or damaged vault file")
	ErrWrongRole           = errors.New("ldrvault: the vault has a different role")
	ErrWrongVault          = errors.New("ldrvault: this is not the vault this desk expects")
	ErrUnsupportedProfile  = errors.New("ldrvault: the vault names password hardening parameters this build does not accept")
	ErrPasswordTooShort    = errors.New("ldrvault: the master password is too short")
	ErrLocked              = errors.New("ldrvault: the vault is locked or locking")
	ErrLocking             = errors.New("ldrvault: locking has begun and is waiting for running work")
	ErrTxDone              = errors.New("ldrvault: the transaction has ended")
	ErrForeignTx           = errors.New("ldrvault: the transaction belongs to another session")
	ErrNotSaved            = errors.New("ldrvault: the change was not saved; the vault is as it was")
	ErrUncertain           = errors.New("ldrvault: the last save may or may not have survived; lock and unlock to find out")
	ErrBadWrap             = errors.New("ldrvault: the wrapped epoch key does not open for this credential and context")
	ErrContextMismatch     = errors.New("ldrvault: the wrap context does not belong to this reference or credential")
	ErrEpochConflict       = errors.New("ldrvault: a different key is already stored for this epoch")
	ErrScope               = errors.New("ldrvault: outside what this handle may sign")
	ErrNotFound            = errors.New("ldrvault: no such entry")
	ErrBackupOtherPassword = errors.New("ldrvault: the backup was sealed under another password setting")
	ErrInvalid             = errors.New("ldrvault: invalid argument")

	// ErrBackupPresent refuses the creation of a vault where the backup of an
	// earlier vault still lies. Creating there would let the first save replace
	// that backup.
	ErrBackupPresent = errors.New("ldrvault: a backup of an earlier vault is at this path; restore it or move it away")
	// ErrBackupPasswordUnknown refuses a restore over a file that cannot be read
	// as a vault, when the caller has not accepted that the backup may be under
	// an older password.
	ErrBackupPasswordUnknown = errors.New("ldrvault: the vault file cannot be read, so it is not known whether the backup is under an older password")
	// ErrNoUndo reports that there is no restore to undo: nothing was replaced,
	// or the vault has changed since.
	ErrNoUndo = errors.New("ldrvault: there is no restore to undo")
	// ErrUnreadable reports that a file of the vault could not be examined, for
	// example because permission was refused or the disk reported an error. It
	// says nothing about what the file holds. The operation stopped before it
	// changed anything and can be asked for again; the cause is in the chain.
	ErrUnreadable = errors.New("ldrvault: a file of the vault could not be read; nothing was changed")
	// ErrCleanupIncomplete reports a change that is in place, with a file it
	// should have removed possibly still there until the next unlock.
	ErrCleanupIncomplete = errors.New("ldrvault: the change is in place, but a file it should have removed may remain until the next unlock")
)

// profile is one accepted set of Argon2id parameters. A file whose numbers are
// not a listed profile is refused before any work is done, so a header cannot
// make a small desk run a large job.
type profile struct {
	mKiB uint32
	t    uint32
	p    uint8
}

// The second recommended parameter set of RFC 9106: 64 MiB, 3 passes, 4 lanes.
var acceptedProfiles = []profile{{mKiB: 64 * 1024, t: 3, p: 4}}

func writeProfile() profile { return acceptedProfiles[0] }

func profileAccepted(p profile) bool {
	for _, a := range acceptedProfiles {
		if a == p {
			return true
		}
	}
	return false
}

// One derivation at a time in a process, so repeated attempts cannot stack
// memory allocations.
var kdfGate = make(chan struct{}, 1)

func deriveMaster(password, salt []byte, p profile) []byte {
	kdfGate <- struct{}{}
	defer func() { <-kdfGate }()
	return argon2.IDKey(password, salt, p.t, p.mKiB, p.p, masterSize)
}

type header struct {
	role    Role
	vaultID []byte
	prof    profile
	salt    []byte
	gen     uint64
	nonce   []byte
}

func (h header) encode() ([]byte, error) {
	return ldrcrypto.MarshalCBORWithLimits(ldrcrypto.Map{
		{Key: "gen", Value: h.gen},
		{Key: "kdf", Value: kdfName},
		{Key: "m_kib", Value: uint64(h.prof.mKiB)},
		{Key: "nonce", Value: h.nonce},
		{Key: "p", Value: uint64(h.prof.p)},
		{Key: "role", Value: string(h.role)},
		{Key: "salt", Value: h.salt},
		{Key: "t", Value: uint64(h.prof.t)},
		{Key: "vault_id", Value: h.vaultID},
	}, headerLimits)
}

func decodeHeader(raw []byte) (header, error) {
	var h header
	dec, err := ldrcrypto.UnmarshalCBOR(raw, headerLimits)
	if err != nil {
		return h, fmt.Errorf("%w: header: %v", sealfile.ErrFormat, err)
	}
	m, ok := dec.(map[string]any)
	if !ok {
		return h, fmt.Errorf("%w: header is not a map", sealfile.ErrFormat)
	}
	if err := ldrcrypto.RequireExactKeys(m, []string{"gen", "kdf", "m_kib", "nonce", "p", "role", "salt", "t", "vault_id"}); err != nil {
		return h, fmt.Errorf("%w: header: %v", sealfile.ErrFormat, err)
	}
	kdf, e1 := ldrcrypto.MapString(m, "kdf")
	role, e2 := ldrcrypto.MapString(m, "role")
	gen, e3 := ldrcrypto.MapUint(m, "gen")
	mKiB, e4 := ldrcrypto.MapUint(m, "m_kib")
	t, e5 := ldrcrypto.MapUint(m, "t")
	p, e6 := ldrcrypto.MapUint(m, "p")
	nonce, e7 := ldrcrypto.MapBytesLen(m, "nonce", sealfile.NonceSize)
	salt, e8 := ldrcrypto.MapBytesLen(m, "salt", saltSize)
	vid, e9 := ldrcrypto.MapBytesLen(m, "vault_id", vaultIDSize)
	if err := errors.Join(e1, e2, e3, e4, e5, e6, e7, e8, e9); err != nil {
		return h, fmt.Errorf("%w: header: %v", sealfile.ErrFormat, err)
	}
	if kdf != kdfName {
		return h, fmt.Errorf("%w: unknown password function %q", ErrUnsupportedProfile, kdf)
	}
	if role != string(RoleAdmin) && role != string(RoleWorkstation) {
		return h, fmt.Errorf("%w: unknown role", sealfile.ErrFormat)
	}
	if gen == 0 || gen > maxGeneration {
		return h, fmt.Errorf("%w: generation out of range", sealfile.ErrFormat)
	}
	if mKiB > 1<<31 || t > 1<<31 || p > 255 {
		return h, fmt.Errorf("%w: parameters out of range", ErrUnsupportedProfile)
	}
	h = header{
		role:    Role(role),
		vaultID: bytes.Clone(vid),
		prof:    profile{mKiB: uint32(mKiB), t: uint32(t), p: uint8(p)},
		salt:    bytes.Clone(salt),
		gen:     gen,
		nonce:   bytes.Clone(nonce),
	}
	return h, nil
}

// bodyKey derives the key of one generation. One key per generation: a
// generation is sealed once, and a retried save seals it again under a fresh
// nonce, so the number of seals under any one key stays small.
func bodyKey(master, vaultID []byte, gen uint64) ([]byte, error) {
	info, err := ldrcrypto.MarshalCBOR([]any{labelBodyKey, gen})
	if err != nil {
		return nil, err
	}
	return sealfile.DeriveKey(master, vaultID, string(info), sealfile.KeySize)
}

// sealVault builds the complete file for a header and a body.
func sealVault(h header, master []byte, b *body) ([]byte, error) {
	hdr, err := h.encode()
	if err != nil {
		return nil, err
	}
	prefix, err := sealfile.Prefix(vaultKind, hdr)
	if err != nil {
		return nil, err
	}
	plain, err := b.encode()
	if err != nil {
		return nil, err
	}
	defer sealfile.Wipe(plain)
	key, err := bodyKey(master, h.vaultID, h.gen)
	if err != nil {
		return nil, err
	}
	defer sealfile.Wipe(key)
	sealed, err := sealfile.Seal(key, h.nonce, prefix, plain)
	if err != nil {
		return nil, err
	}
	file := append(prefix, sealed...)
	if int64(len(file)) > vaultKind.MaxFile {
		return nil, fmt.Errorf("%w: the vault would exceed its size limit", ErrInvalid)
	}
	return file, nil
}

// parseVault reads the claims of a vault file without any secret.
func parseVault(raw []byte) (h header, sealed, aad []byte, err error) {
	hdrBytes, sealed, aad, err := sealfile.Split(vaultKind, raw)
	if err != nil {
		return h, nil, nil, err
	}
	h, err = decodeHeader(hdrBytes)
	if err != nil {
		return h, nil, nil, err
	}
	return h, sealed, aad, nil
}

// openVault checks the claims against what the desk expects, runs the
// password function and opens the body.
func openVault(raw []byte, want Expect, password []byte) (h header, master []byte, b *body, err error) {
	h, sealed, aad, err := parseVault(raw)
	if err != nil {
		return h, nil, nil, err
	}
	if h.role != want.Role {
		return h, nil, nil, ErrWrongRole
	}
	if want.VaultID != nil && !bytes.Equal(want.VaultID, h.vaultID) {
		return h, nil, nil, ErrWrongVault
	}
	if !profileAccepted(h.prof) {
		return h, nil, nil, ErrUnsupportedProfile
	}
	master = deriveMaster(password, h.salt, h.prof)
	key, err := bodyKey(master, h.vaultID, h.gen)
	if err != nil {
		sealfile.Wipe(master)
		return h, nil, nil, err
	}
	plain, err := sealfile.Open(key, h.nonce, aad, sealed)
	sealfile.Wipe(key)
	if err != nil {
		sealfile.Wipe(master)
		return h, nil, nil, ErrOpenFailed
	}
	b, err = decodeBody(plain, h.role)
	sealfile.Wipe(plain)
	if err != nil {
		sealfile.Wipe(master)
		return h, nil, nil, fmt.Errorf("%w: %v", ErrOpenFailed, err)
	}
	return h, master, b, nil
}

func checkPassword(password []byte) error {
	if !utf8.Valid(password) {
		// Bytes that are not text still count, one per byte.
		if len(password) < MinPasswordChars {
			return ErrPasswordTooShort
		}
		return nil
	}
	if utf8.RuneCount(password) < MinPasswordChars {
		return ErrPasswordTooShort
	}
	return nil
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, err
	}
	return b, nil
}

// Expect is what a desk already knows about its vault. Both values are public
// and are kept outside the vault.
type Expect struct {
	Role Role
	// VaultID is nil only on a desk that has never recorded one.
	VaultID []byte
}

// Info describes a vault file. From Inspect these are claims read without a
// password; from a session they are authenticated.
type Info struct {
	Role       Role
	VaultID    []byte
	Generation uint64
	// ProfileSupported is false when the file names password hardening
	// parameters this build refuses.
	ProfileSupported bool
	// HasBackup reports whether the managed backup file exists.
	HasBackup bool
	// HasReplaced reports whether UndoRestore has something to put back: a
	// file that a restore replaced lies beside the vault, and it belongs to
	// the vault file as it is now.
	HasReplaced bool
	// Leftovers lists scratch files left by interrupted work. They are never
	// read as a vault.
	Leftovers []string

	// The rest is set by RestoreBackup and UndoRestore.
	Restored bool
	// Replaced says what was at the vault's name before.
	Replaced Replaced
	// ReplacedGen is the generation that file claimed, or zero when it was
	// absent or not a vault file.
	ReplacedGen uint64
	// OtherPasswordSet says that file was under another password setting than
	// the vault now is.
	OtherPasswordSet bool
	// PasswordSetUnknown says that what was there is not a vault file, so
	// whether the restore brought an older password back is not known.
	PasswordSetUnknown bool
}

// Replaced says what a restore found at the vault's name.
type Replaced string

const (
	// ReplacedNothing: there was no file.
	ReplacedNothing Replaced = "nothing"
	// ReplacedSame: the vault already held exactly the bytes asked for, and
	// nothing was written. It is what a repeated call finds after an earlier
	// one was interrupted late.
	ReplacedSame Replaced = "same"
	// ReplacedKept: a vault file, now kept beside the vault until the vault
	// next changes. UndoRestore puts it back.
	ReplacedKept Replaced = "kept"
	// ReplacedDiscarded: a file that was read and is not a vault file, or that
	// provably does not open under the backup's password setting. It was not
	// kept. A file that could not be read is never discarded: the restore
	// stops with ErrUnreadable.
	ReplacedDiscarded Replaced = "discarded"
	// ReplacedIsBackup: set by UndoRestore. The file it replaced is the same
	// as the managed backup, which stays.
	ReplacedIsBackup Replaced = "backup"
)

// Create makes a new vault. It refuses a path that already exists and never
// overwrites one. It also refuses a path beside which the backup of an earlier
// vault lies (ErrBackupPresent), and a file name that another vault's backup,
// lock or scratch file could have.
func Create(path string, role Role, password []byte) (*Session, error) {
	return createWith(defaultFS(), path, role, password)
}

func createWith(fs *fsys, path string, role Role, password []byte) (*Session, error) {
	if err := checkPath(path); err != nil {
		return nil, err
	}
	if role != RoleAdmin && role != RoleWorkstation {
		return nil, fmt.Errorf("%w: unknown role", ErrInvalid)
	}
	if err := checkPassword(password); err != nil {
		return nil, err
	}
	lock, err := acquireLock(path + lockSuffix)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			releaseLock(lock)
		}
	}()
	if there, err := fs.exists(path); err != nil {
		return nil, err
	} else if there {
		return nil, ErrExists
	}
	// The first save of the new vault would replace these.
	for _, suf := range []string{bakSuffix, replacedSuffix} {
		if there, err := fs.exists(path + suf); err != nil {
			return nil, err
		} else if there {
			return nil, ErrBackupPresent
		}
	}
	vid, err := randomBytes(vaultIDSize)
	if err != nil {
		return nil, err
	}
	salt, err := randomBytes(saltSize)
	if err != nil {
		return nil, err
	}
	nonce, err := sealfile.NewNonce()
	if err != nil {
		return nil, err
	}
	h := header{role: role, vaultID: vid, prof: writeProfile(), salt: salt, gen: 1, nonce: nonce}
	master := deriveMaster(password, salt, h.prof)
	b := newBody()
	file, err := sealVault(h, master, b)
	if err != nil {
		sealfile.Wipe(master)
		return nil, err
	}
	if err := fs.createNew(path, file); err != nil {
		sealfile.Wipe(master)
		return nil, err
	}
	ok = true
	return newSession(fs, path, h, master, b, lock, sha256.Sum256(file)), nil
}

// Unlock opens an existing vault. It reads the vault's own name only: it never
// falls back to the backup, and a vault that fails to open is never replaced
// or repaired.
func Unlock(path string, want Expect, password []byte) (*Session, error) {
	return unlockWith(defaultFS(), path, want, password)
}

func unlockWith(fs *fsys, path string, want Expect, password []byte) (*Session, error) {
	if err := checkPath(path); err != nil {
		return nil, err
	}
	// Nothing is created for a path that holds no vault, not even a lock file.
	if there, err := fs.exists(path); err != nil {
		return nil, err
	} else if !there {
		return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}
	}
	lock, err := acquireLock(path + lockSuffix)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			releaseLock(lock)
		}
	}()
	raw, err := fs.read(vaultKind, path)
	if err != nil {
		return nil, err
	}
	h, master, b, err := openVault(raw, want, password)
	if err != nil {
		return nil, err
	}
	// The vault opened, so whatever an interrupted save or an interrupted
	// password change left behind is of no use and may still open with an
	// older password. Deal with it now. If a neighbouring file cannot be read,
	// the unlock fails with ErrUnreadable and has changed nothing.
	if err := fs.tidyAfterOpen(path, raw, opensUnder(master)); err != nil {
		b.wipe()
		sealfile.Wipe(master)
		return nil, err
	}
	ok = true
	return newSession(fs, path, h, master, b, lock, sha256.Sum256(raw)), nil
}

// Inspect reads what a vault file claims about itself, without a password and
// without taking the lock. Nothing it returns has been verified.
func Inspect(path string) (Info, error) {
	raw, err := defaultFS().read(vaultKind, path)
	if err != nil {
		return Info{}, err
	}
	h, _, _, err := parseVault(raw)
	if err != nil {
		return Info{}, err
	}
	info := Info{Role: h.role, VaultID: bytes.Clone(h.vaultID), Generation: h.gen, ProfileSupported: profileAccepted(h.prof)}
	info.HasBackup = present(path + bakSuffix)
	info.HasReplaced = undoOnOffer(path, sha256.Sum256(raw))
	info.Leftovers, _ = leftovers(path)
	return info, nil
}

// RestoreOptions qualifies RestoreBackup.
type RestoreOptions struct {
	// AcceptOtherPassword allows a restore that may bring an older password
	// back: the backup is under another password setting than the file it
	// replaces (refused as ErrBackupOtherPassword without this), or what it
	// replaces was read and is not a vault file, so its setting is not known
	// (refused as ErrBackupPasswordUnknown). A restore never undoes a password
	// change silently.
	//
	// It does not allow a restore over a file that could not be read. That is
	// ErrUnreadable with or without this option.
	AcceptOtherPassword bool
}

// RestoreBackup makes the managed backup the vault. It is the only way the
// backup is ever used. want.VaultID is required, and the backup must open with
// password.
//
// A restore removes nothing. The backup is not changed, moved or removed at
// any step, so an interrupted restore leaves it where it was and the same call
// can be made again.
//
// The file being replaced is kept beside the vault as <vault>.replaced when
// it is a vault file that may still open: one that opens with password, or
// one under another password setting, which cannot be checked here. It stays
// until the vault next changes, and UndoRestore puts it back. A file that was
// read and is not a vault file, or that provably does not open, is not kept.
// Info.Replaced says which it was. If the file cannot be read at all, for
// example for lack of permission, the restore stops with ErrUnreadable and has
// changed nothing: that file may be the newest generation there is.
//
// With nothing to keep, a replaced file from an earlier restore is left as it
// is. Info.HasReplaced says whether it can be put back over the vault as this
// restore leaves it.
//
// After a restore, everything callers kept as state in the vault is a hint to
// be checked against the line and the relay, never a fact.
func RestoreBackup(path string, want Expect, password []byte, opt RestoreOptions) (Info, error) {
	return restoreWith(defaultFS(), path, want, password, opt)
}

func restoreWith(fs *fsys, path string, want Expect, password []byte, opt RestoreOptions) (Info, error) {
	if err := checkPath(path); err != nil {
		return Info{}, err
	}
	if len(want.VaultID) != vaultIDSize {
		return Info{}, fmt.Errorf("%w: the expected vault ID is required", ErrInvalid)
	}
	// Nothing is created for a path without a backup, not even a lock file.
	if there, err := fs.exists(path + bakSuffix); err != nil {
		return Info{}, err
	} else if !there {
		return Info{}, &os.PathError{Op: "open", Path: path + bakSuffix, Err: os.ErrNotExist}
	}
	lock, err := acquireLock(path + lockSuffix)
	if err != nil {
		return Info{}, err
	}
	defer releaseLock(lock)

	src, err := fs.read(vaultKind, path+bakSuffix)
	if err != nil {
		return Info{}, err
	}
	sh, master, b, err := openVault(src, want, password)
	if err != nil {
		return Info{}, err
	}
	b.wipe()
	defer sealfile.Wipe(master)

	info := Info{Role: sh.role, VaultID: bytes.Clone(sh.vaultID), Generation: sh.gen, ProfileSupported: true, HasBackup: true, Restored: true}

	// What is at the vault's name now, and is it worth keeping? A file that
	// cannot be read may be the newest generation there is, so the restore
	// stops there and has changed nothing.
	var keep []byte
	cur, curIs, err := fs.look(vaultKind, path)
	switch {
	case err != nil:
		return Info{}, err
	case curIs == foundNothing:
		info.Replaced = ReplacedNothing
	case curIs == foundOther:
		// Over the size limit or not a regular file: not a vault file.
		info.Replaced, info.PasswordSetUnknown = ReplacedDiscarded, true
	case bytes.Equal(cur, src):
		info.Replaced, info.ReplacedGen = ReplacedSame, sh.gen
	default:
		ch, _, _, perr := parseVault(cur)
		switch {
		case perr != nil:
			info.Replaced, info.PasswordSetUnknown = ReplacedDiscarded, true
		case !bytes.Equal(ch.salt, sh.salt):
			// Another password setting. Whether it opens cannot be checked with
			// this password, so it is kept.
			info.Replaced, info.ReplacedGen, info.OtherPasswordSet = ReplacedKept, ch.gen, true
			keep = cur
		case opensUnder(master)(cur):
			info.Replaced, info.ReplacedGen = ReplacedKept, ch.gen
			keep = cur
		default:
			// The same password setting, and it does not open: damaged.
			info.Replaced, info.ReplacedGen = ReplacedDiscarded, ch.gen
		}
	}
	if !opt.AcceptOtherPassword {
		if info.OtherPasswordSet {
			return Info{}, ErrBackupOtherPassword
		}
		if info.PasswordSetUnknown {
			return Info{}, ErrBackupPasswordUnknown
		}
	}
	if info.Replaced == ReplacedSame {
		// Nothing to write. An earlier call may have renamed the file into
		// place without being able to sync the directory; settle that now.
		if err := fs.syncDir(filepath.Dir(path)); err != nil {
			return Info{}, fmt.Errorf("%w: %v", ErrUncertain, err)
		}
	} else if err := fs.installRestore(path, src, keep); err != nil {
		return Info{}, err
	}
	info.HasReplaced = undoOnOffer(path, sha256.Sum256(src))
	return info, nil
}

// UndoRestore puts back the file a RestoreBackup replaced. want.VaultID is
// required, and that file must open with password, which is its own password
// and not necessarily the backup's.
//
// It works only while the vault is still exactly the file that restore
// installed. The replaced file carries a note of which file that was, so this
// is checked against the vault itself. After any save or password change
// there is nothing to undo (ErrNoUndo). The undo is also refused when the
// backup is not a copy of the vault as it is now, because the undo replaces
// that file and would then destroy its only copy. Afterwards the vault and the
// backup are as they were before the restore.
//
// If one of the three files cannot be read, the undo stops with ErrUnreadable
// and has changed nothing.
//
// ErrCleanupIncomplete means the vault was put back and the kept file could
// not be removed; the next unlock removes it.
func UndoRestore(path string, want Expect, password []byte) (Info, error) {
	return undoWith(defaultFS(), path, want, password)
}

func undoWith(fs *fsys, path string, want Expect, password []byte) (Info, error) {
	if err := checkPath(path); err != nil {
		return Info{}, err
	}
	if len(want.VaultID) != vaultIDSize {
		return Info{}, fmt.Errorf("%w: the expected vault ID is required", ErrInvalid)
	}
	replaced := path + replacedSuffix
	// Nothing is created where nothing was replaced, not even a lock file.
	if there, err := fs.exists(replaced); err != nil {
		return Info{}, err
	} else if !there {
		return Info{}, ErrNoUndo
	}
	lock, err := acquireLock(path + lockSuffix)
	if err != nil {
		return Info{}, err
	}
	defer releaseLock(lock)

	// Look at all three files before deciding anything. One that cannot be read
	// ends the undo with ErrUnreadable.
	rep, repIs, err := fs.look(replacedKind, replaced)
	if err != nil {
		return Info{}, err
	}
	cur, curIs, err := fs.look(vaultKind, path)
	if err != nil {
		return Info{}, err
	}
	bak, bakIs, err := fs.look(vaultKind, path+bakSuffix)
	if err != nil {
		return Info{}, err
	}
	installed, src, ok := unpackReplaced(rep)
	if repIs != foundFile || !ok {
		return Info{}, fmt.Errorf("%w: what lies at the replaced file's name is not a replaced file", ErrNoUndo)
	}
	sh, master, b, err := openVault(src, want, password)
	if err != nil {
		return Info{}, err
	}
	b.wipe()
	sealfile.Wipe(master)

	info := Info{Role: sh.role, VaultID: bytes.Clone(sh.vaultID), Generation: sh.gen, ProfileSupported: true, Restored: true}
	switch {
	case curIs == foundFile && bytes.Equal(cur, src):
		// The vault already is that file: an earlier undo was interrupted after
		// it had been put back, or a restore before it replaced anything.
		info.Replaced, info.ReplacedGen = ReplacedSame, sh.gen
		if err := fs.syncDir(filepath.Dir(path)); err != nil {
			return Info{}, fmt.Errorf("%w: %v", ErrUncertain, err)
		}
	case curIs != foundFile || sha256.Sum256(cur) != installed:
		// The vault is no longer the file that restore installed.
		return Info{}, ErrNoUndo
	case bakIs != foundFile || !bytes.Equal(bak, cur):
		// Putting the file back replaces the vault as it is now. After a
		// restore that is the backup's own content, so nothing is lost. Here
		// the backup is not a copy of it, and the undo would destroy the only
		// one.
		return Info{}, fmt.Errorf("%w: the backup is not a copy of the vault as it is now, which the undo would replace", ErrNoUndo)
	default:
		info.Replaced = ReplacedIsBackup
		if ch, _, _, err := parseVault(cur); err == nil {
			info.ReplacedGen = ch.gen
			info.OtherPasswordSet = !bytes.Equal(ch.salt, sh.salt)
		}
		if err := fs.publish(path, src); err != nil {
			return Info{}, err
		}
	}
	info.HasBackup = bakIs != foundNothing
	// The vault holds the file now, so the kept copy has done its work.
	_, err = fs.removeIfPresent(replaced)
	if err == nil {
		err = fs.syncDir(filepath.Dir(path))
	}
	if err != nil {
		return info, ErrCleanupIncomplete
	}
	return info, nil
}
