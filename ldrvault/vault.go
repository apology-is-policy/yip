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
	"errors"
	"fmt"
	"io"
	"os"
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
	ErrCleanupIncomplete   = errors.New("ldrvault: the password was changed, but an older managed file may remain until the next unlock")
	ErrInvalid             = errors.New("ldrvault: invalid argument")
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
	// Leftovers lists files left by interrupted saves. They are never read as
	// a vault.
	Leftovers []string
	// Restored is set by RestoreBackup. ReplacedGen is the generation that was
	// replaced, or zero when the replaced file could not be read.
	// OtherPasswordSet says the vault is now under another password setting
	// than the file it replaced.
	Restored         bool
	ReplacedGen      uint64
	OtherPasswordSet bool
}

// Create makes a new vault. It refuses a path that already exists and never
// overwrites one.
func Create(path string, role Role, password []byte) (*Session, error) {
	return createWith(defaultFS(), path, role, password)
}

func createWith(fs *fsys, path string, role Role, password []byte) (*Session, error) {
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
	if _, err := os.Lstat(path); err == nil {
		return nil, ErrExists
	} else if !os.IsNotExist(err) {
		return nil, err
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
	return newSession(fs, path, h, master, b, lock), nil
}

// Unlock opens an existing vault. It reads the vault's own name only: it never
// falls back to the backup, and a vault that fails to open is never replaced
// or repaired.
func Unlock(path string, want Expect, password []byte) (*Session, error) {
	return unlockWith(defaultFS(), path, want, password)
}

func unlockWith(fs *fsys, path string, want Expect, password []byte) (*Session, error) {
	// Nothing is created for a path that holds no vault, not even a lock file.
	if _, err := os.Lstat(path); err != nil {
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
	raw, err := sealfile.ReadFile(vaultKind, path)
	if err != nil {
		return nil, err
	}
	h, master, b, err := openVault(raw, want, password)
	if err != nil {
		return nil, err
	}
	// The vault opened, so whatever an interrupted save or an interrupted
	// password change left behind is of no use and may still open with an
	// older password. Deal with it now.
	if err := fs.tidyAfterOpen(path, h.salt, h.gen); err != nil {
		b.wipe()
		sealfile.Wipe(master)
		return nil, err
	}
	ok = true
	return newSession(fs, path, h, master, b, lock), nil
}

// Inspect reads what a vault file claims about itself, without a password and
// without taking the lock. Nothing it returns has been verified.
func Inspect(path string) (Info, error) {
	raw, err := sealfile.ReadFile(vaultKind, path)
	if err != nil {
		return Info{}, err
	}
	h, _, _, err := parseVault(raw)
	if err != nil {
		return Info{}, err
	}
	info := Info{Role: h.role, VaultID: bytes.Clone(h.vaultID), Generation: h.gen, ProfileSupported: profileAccepted(h.prof)}
	if _, err := os.Lstat(path + bakSuffix); err == nil {
		info.HasBackup = true
	}
	info.Leftovers, _ = leftovers(path)
	return info, nil
}

// RestoreOptions qualifies RestoreBackup.
type RestoreOptions struct {
	// AcceptOtherPassword allows restoring a backup that was sealed under a
	// different password setting than the vault it replaces. Without it such a
	// restore is refused, so a restore never undoes a password change silently.
	AcceptOtherPassword bool
}

// RestoreBackup replaces the vault with its managed backup. It is the only way
// the backup is ever used. want.VaultID is required. The replaced generation
// becomes the new backup, so one restore can be undone by another until the
// next save refreshes the backup.
//
// After a restore, everything callers kept as state in the vault is a hint to
// be checked against the line and the relay, never a fact.
func RestoreBackup(path string, want Expect, password []byte, opt RestoreOptions) (Info, error) {
	return restoreWith(defaultFS(), path, want, password, opt)
}

func restoreWith(fs *fsys, path string, want Expect, password []byte, opt RestoreOptions) (Info, error) {
	if len(want.VaultID) != vaultIDSize {
		return Info{}, fmt.Errorf("%w: the expected vault ID is required", ErrInvalid)
	}
	if _, err := os.Lstat(path + bakSuffix); err != nil {
		return Info{}, err
	}
	lock, err := acquireLock(path + lockSuffix)
	if err != nil {
		return Info{}, err
	}
	defer releaseLock(lock)

	bakRaw, err := sealfile.ReadFile(vaultKind, path+bakSuffix)
	if err != nil {
		return Info{}, err
	}
	bh, master, b, err := openVault(bakRaw, want, password)
	if err != nil {
		return Info{}, err
	}
	b.wipe()
	sealfile.Wipe(master)

	info := Info{Role: bh.role, VaultID: bytes.Clone(bh.vaultID), Generation: bh.gen, ProfileSupported: true, Restored: true}
	if curRaw, err := sealfile.ReadFile(vaultKind, path); err == nil {
		if ch, _, _, err := parseVault(curRaw); err == nil {
			info.ReplacedGen = ch.gen
			if !bytes.Equal(ch.salt, bh.salt) {
				if !opt.AcceptOtherPassword {
					return Info{}, ErrBackupOtherPassword
				}
				info.OtherPasswordSet = true
			}
		}
	}
	if err := fs.installRestore(path, bakRaw); err != nil {
		return Info{}, err
	}
	info.HasBackup = true
	return info, nil
}
