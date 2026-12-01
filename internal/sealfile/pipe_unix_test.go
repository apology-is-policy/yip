//go:build unix

package sealfile

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A named pipe where a file is expected is refused at once. Opening it would
// wait for a writer that never comes.
func TestReadFileDoesNotWaitOnANamedPipe(t *testing.T) {
	pipe := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skipf("cannot make a named pipe here: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ReadFile(testKind, pipe)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrFormat) {
			t.Fatalf("a named pipe: got %v, want ErrFormat", err)
		}
	case <-time.After(5 * time.Second):
		// Let the reader go, so the test can end.
		if fd, err := syscall.Open(pipe, syscall.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = syscall.Close(fd)
		}
		t.Fatal("ReadFile is waiting on a named pipe")
	}
}
