//go:build !unix

package sealfile

import (
	"fmt"
	"os"
)

// openForRead opens path for reading. Without a non-blocking open on this
// system, what the path names is looked at first and anything that is not a
// regular file is refused. That leaves a moment between the look and the open
// in which the name can change; the guarantee that an open never waits holds
// on Unix only.
func openForRead(path string) (*os.File, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: not a regular file", ErrFormat)
	}
	return os.Open(path)
}
