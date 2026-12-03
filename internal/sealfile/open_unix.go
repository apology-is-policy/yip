//go:build unix

package sealfile

import (
	"os"
	"syscall"
)

// openForRead opens path for reading without ever waiting. Opening a named
// pipe for reading normally waits until a writer comes; with O_NONBLOCK the
// open returns at once whatever the path names, also when the name was
// changed a moment before. ReadFile then looks at the open descriptor and
// refuses anything that is not a regular file. For a regular file the flag
// changes nothing about reading.
func openForRead(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
