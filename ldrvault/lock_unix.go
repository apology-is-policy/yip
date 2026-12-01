//go:build unix

package ldrvault

import (
	"errors"
	"os"
	"syscall"
)

// acquireLock takes an exclusive, non-blocking lock on the vault's lock file.
// The lock file is created once and never renamed, replaced or removed, so its
// inode is stable; the vault file itself is a new inode after every save and
// cannot carry the lock.
func acquireLock(name string) (*os.File, error) {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrInUse
		}
		return nil, err
	}
	return f, nil
}

func releaseLock(f *os.File) {
	if f == nil {
		return
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	_ = f.Close()
}
