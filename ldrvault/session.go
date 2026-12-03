package ldrvault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/apology-is-policy/yip/internal/sealfile"
)

const (
	stOpen = iota
	stUncertain
	stLocking
	stLocked
)

// Session is an unlocked vault. One process holds one at a time.
//
// A Session value is a reference to the unlocked vault, not the vault itself.
// A copy of one refers to the same vault: it locks when the original locks,
// and there is no second set of keys or counters behind it. The zero Session
// is a locked one.
type Session struct{ *session }

// session is the one state behind every reference to an unlocked vault.
type session struct {
	fs   *fsys
	path string
	role Role // never changes

	// updMu serializes transactions and password changes.
	updMu sync.Mutex

	mu     sync.Mutex
	state  int
	active int // operations in flight, each counted from enter to leave
	hdr    header
	// fileSum is the SHA-256 of the vault file this session last read or
	// wrote, for telling whether a replaced file still belongs to it.
	fileSum [sha256.Size]byte
	master  []byte
	cur     *body
	retired []*body // bodies replaced by a transaction, wiped once nothing is in flight
	grants  map[*grantState]struct{}
	lock    *os.File
	done    chan struct{}
	locked  chan struct{}
}

func newSession(fs *fsys, path string, h header, master []byte, b *body, lock *os.File, fileSum [sha256.Size]byte) *Session {
	return &Session{&session{
		fs:      fs,
		path:    path,
		role:    h.role,
		hdr:     h,
		fileSum: fileSum,
		master:  master,
		cur:     b,
		grants:  map[*grantState]struct{}{},
		lock:    lock,
		done:    make(chan struct{}),
		locked:  make(chan struct{}),
	}}
}

// closedChan is what Done and Locked return for a Session that refers to no
// vault.
var closedChan = func() chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}()

// enter admits one operation. Every handle method and every transaction is
// between an enter and a leave, so a lock can wait for exactly the work that
// had already begun.
func (s *session) enter() error {
	if s == nil {
		return ErrLocked
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch s.state {
	case stOpen:
		s.active++
		return nil
	case stUncertain:
		return ErrUncertain
	default:
		return ErrLocked
	}
}

func (s *session) leave() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active--
	if s.active > 0 {
		return
	}
	for _, b := range s.retired {
		b.wipe()
	}
	s.retired = nil
	if s.state == stLocking {
		s.finishLockLocked()
	}
}

// body returns the published body. It is never changed after publication, so
// a caller between enter and leave may read it without holding the mutex.
func (s *session) body() *body {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur
}

func (s *session) finishLockLocked() {
	if s.cur != nil {
		s.cur.wipe()
		s.cur = nil
	}
	for _, b := range s.retired {
		b.wipe()
	}
	s.retired = nil
	sealfile.Wipe(s.master)
	s.master = nil
	releaseLock(s.lock)
	s.lock = nil
	s.state = stLocked
	close(s.locked)
}

// Lock ends the session.
//
//  1. Admission closes at once: Done closes, grants end and every new
//     operation is refused.
//  2. Operations already running finish. No timer cuts them off: wiping a key
//     under a running signature, or releasing the lock file under a running
//     save, would be worse than waiting.
//  3. When none is left, key bytes are overwritten, the lock file is released
//     and Locked closes.
//
// Lock returns nil when step 3 is done. If ctx ends first it returns
// ErrLocking; locking carries on, and the session owns the file until Locked
// closes.
func (s *Session) Lock(ctx context.Context) error {
	if s == nil || s.session == nil {
		return nil
	}
	s.mu.Lock()
	if s.state == stOpen || s.state == stUncertain {
		s.state = stLocking
		close(s.done)
		for g := range s.grants {
			g.left = 0
			g.closed = true
		}
		s.grants = nil
		if s.active == 0 {
			s.finishLockLocked()
		}
	}
	s.mu.Unlock()
	select {
	case <-s.locked:
		return nil
	default:
	}
	select {
	case <-s.locked:
		return nil
	case <-ctx.Done():
		return ErrLocking
	}
}

// Done is closed when locking begins. Whoever made a connection with a key
// from this vault closes it when Done closes: a finished handshake outlives
// its signer.
func (s *Session) Done() <-chan struct{} {
	if s == nil || s.session == nil {
		return closedChan
	}
	return s.done
}

// Locked is closed when the keys have been overwritten and the lock file
// released.
func (s *Session) Locked() <-chan struct{} {
	if s == nil || s.session == nil {
		return closedChan
	}
	return s.locked
}

// Info returns the authenticated description of the open vault.
func (s *Session) Info() Info {
	if s == nil || s.session == nil {
		return Info{}
	}
	s.mu.Lock()
	h, sum := s.hdr, s.fileSum
	s.mu.Unlock()
	info := Info{Role: h.role, VaultID: bytes.Clone(h.vaultID), Generation: h.gen, ProfileSupported: true}
	info.HasBackup = present(s.path + bakSuffix)
	info.HasReplaced = undoOnOffer(s.path, sum)
	info.Leftovers, _ = leftovers(s.path)
	return info
}

// Tx is a transaction: a private copy of the vault's contents that becomes the
// vault if the callback returns nil and the save succeeds. It is valid until
// the callback returns or panics.
//
// A Tx value is a reference to the transaction. A copy of one ends when the
// transaction ends.
type Tx struct{ *txState }

// txState is the one state behind every reference to a transaction.
type txState struct {
	s    *session
	mu   sync.Mutex
	live bool
	cand *body
}

// do runs one transaction method. It holds the transaction's own lock, so a
// transaction used from two goroutines stays consistent, and it refuses once
// the callback has returned.
func (tx *Tx) do(fn func(b *body) error) error {
	if tx == nil || tx.txState == nil {
		return ErrTxDone
	}
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if !tx.live {
		return ErrTxDone
	}
	return fn(tx.cand)
}

// end closes the transaction to every reference. It waits for a transaction
// method that is running, so nothing is using the candidate afterwards.
func (tx *Tx) end() {
	tx.mu.Lock()
	tx.live = false
	tx.mu.Unlock()
}

// Update runs fn on a copy of the vault's contents. If fn returns nil the copy
// is sealed as the next generation and is on disk before Update returns nil.
// If fn returns an error or panics nothing changes, in memory or on disk; a
// panic is passed on after the transaction has been ended and its copy of the
// keys overwritten.
//
// A failed save returns ErrNotSaved (nothing changed) or ErrUncertain (the new
// generation may or may not survive; the session then refuses everything
// except Lock).
//
// Neither Update nor ChangePassword may be called from inside fn.
func (s *Session) Update(fn func(*Tx) error) error {
	if err := s.enter(); err != nil {
		return err
	}
	defer s.leave()
	s.updMu.Lock()
	defer s.updMu.Unlock()

	s.mu.Lock()
	if s.state != stOpen {
		st := s.state
		s.mu.Unlock()
		if st == stUncertain {
			return ErrUncertain
		}
		return ErrLocked
	}
	base := s.cur
	h := s.hdr
	master := s.master
	s.mu.Unlock()

	tx := &Tx{&txState{s: s.session, live: true, cand: base.clone()}}
	published := false
	// On every way out, a panic in fn included: the transaction is ended, and
	// a copy that did not become the vault is overwritten. The panic itself is
	// not caught here and goes on to the caller.
	defer func() {
		tx.end()
		if !published {
			tx.cand.wipe()
		}
	}()
	err := fn(tx)
	tx.end()
	if err != nil {
		return err
	}
	if h.gen >= maxGeneration {
		return ErrNotSaved
	}
	h.gen++
	if h.nonce, err = sealfile.NewNonce(); err != nil {
		return ErrNotSaved
	}
	file, err := sealVault(h, master, tx.cand)
	if err != nil {
		// For example a vault that would exceed its size limit.
		return fmt.Errorf("%w: %v", ErrNotSaved, err)
	}
	if err := s.fs.save(s.path, file, opensUnder(master)); err != nil {
		s.failSave(err)
		return err
	}
	s.mu.Lock()
	s.retired = append(s.retired, s.cur)
	s.cur = tx.cand
	s.hdr = h
	s.fileSum = sha256.Sum256(file)
	published = true
	s.mu.Unlock()
	return nil
}

func isUncertain(err error) bool { return errors.Is(err, ErrUncertain) }

// opensUnder reports whether a vault file still opens under master. A save
// uses it to decide whether the file on disk deserves to become the backup.
func opensUnder(master []byte) func([]byte) bool {
	return func(raw []byte) bool {
		h, sealed, aad, err := parseVault(raw)
		if err != nil {
			return false
		}
		key, err := bodyKey(master, h.vaultID, h.gen)
		if err != nil {
			return false
		}
		defer sealfile.Wipe(key)
		plain, err := sealfile.Open(key, h.nonce, aad, sealed)
		if err != nil {
			return false
		}
		sealfile.Wipe(plain)
		return true
	}
}

// failSave records an uncertain save. From then on the session refuses
// everything except Lock: what is in memory may not be what is on disk.
func (s *session) failSave(err error) {
	if !isUncertain(err) {
		return
	}
	s.mu.Lock()
	if s.state == stOpen {
		s.state = stUncertain
	}
	s.mu.Unlock()
}

// ChangePassword seals the vault under a new master password.
//
// Afterwards no file this package manages still opens with the old password:
// the backup is replaced by the new file, a file that a restore replaced and
// the scratch files of interrupted work are removed, and the directory is
// synced before the call returns. If that last part fails the password has
// still changed and the call returns ErrCleanupIncomplete; the next successful
// unlock completes it.
//
// Copies made outside this package still open with the old password and hold
// the same keys. If the old password may be known to someone else, the keys
// have to be replaced on their lines.
func (s *Session) ChangePassword(old, new []byte) error {
	if err := checkPassword(new); err != nil {
		return err
	}
	if err := s.enter(); err != nil {
		return err
	}
	defer s.leave()
	s.updMu.Lock()
	defer s.updMu.Unlock()

	s.mu.Lock()
	if s.state != stOpen {
		s.mu.Unlock()
		return ErrLocked
	}
	h := s.hdr
	master := s.master
	b := s.cur
	s.mu.Unlock()

	check := deriveMaster(old, h.salt, h.prof)
	same := subtle.ConstantTimeCompare(check, master) == 1
	sealfile.Wipe(check)
	if !same {
		return ErrOpenFailed
	}
	if h.gen >= maxGeneration {
		return ErrNotSaved
	}
	salt, err := randomBytes(saltSize)
	if err != nil {
		return ErrNotSaved
	}
	nonce, err := sealfile.NewNonce()
	if err != nil {
		return ErrNotSaved
	}
	h.salt, h.nonce, h.prof = salt, nonce, writeProfile()
	h.gen++
	newMaster := deriveMaster(new, salt, h.prof)
	file, err := sealVault(h, newMaster, b)
	if err != nil {
		sealfile.Wipe(newMaster)
		return fmt.Errorf("%w: %v", ErrNotSaved, err)
	}
	if err := s.fs.save(s.path, file, opensUnder(master)); err != nil {
		sealfile.Wipe(newMaster)
		s.failSave(err)
		return err
	}
	s.mu.Lock()
	oldMaster := s.master
	s.master = newMaster
	s.hdr = h
	s.fileSum = sha256.Sum256(file)
	s.mu.Unlock()
	sealfile.Wipe(oldMaster)

	if err := s.fs.retireOldPassword(s.path, file); err != nil {
		return ErrCleanupIncomplete
	}
	return nil
}

// PutState stores opaque caller state. State is a separate collection from
// keys: no state function can name, read, replace or delete a key.
func (tx *Tx) PutState(name string, data []byte) error {
	if err := validStateName(name); err != nil {
		return err
	}
	if len(data) > maxStateData {
		return ErrInvalid
	}
	return tx.do(func(b *body) error {
		if old, ok := b.state[name]; ok {
			sealfile.Wipe(old)
		}
		b.state[name] = bytes.Clone(data)
		return nil
	})
}

// State returns a copy of a state entry as the transaction sees it.
func (tx *Tx) State(name string) (data []byte, ok bool, err error) {
	err = tx.do(func(b *body) error {
		var v []byte
		if v, ok = b.state[name]; ok {
			data = bytes.Clone(v)
		}
		return nil
	})
	return data, ok, err
}

// DeleteState removes a state entry. Removing one that is absent is not an
// error.
func (tx *Tx) DeleteState(name string) error {
	return tx.do(func(b *body) error {
		if old, ok := b.state[name]; ok {
			sealfile.Wipe(old)
			delete(b.state, name)
		}
		return nil
	})
}

// ReadState returns a copy of a state entry of the open vault.
func (s *Session) ReadState(name string) ([]byte, bool, error) {
	if s == nil {
		return nil, false, ErrLocked
	}
	if err := s.enter(); err != nil {
		return nil, false, err
	}
	defer s.leave()
	v, ok := s.body().state[name]
	if !ok {
		return nil, false, nil
	}
	return bytes.Clone(v), true, nil
}
