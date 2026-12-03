//go:build !unix

package ldrvault

import (
	"errors"
	"os"
)

// A vault needs an advisory lock that a second process respects. This build
// has none, so it refuses to open a vault instead of opening one unguarded.
func acquireLock(name string) (*os.File, error) {
	return nil, errors.New("ldrvault: vaults are not supported on this platform yet")
}

func releaseLock(f *os.File) {}
