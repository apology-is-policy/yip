package pbxipc

import (
	"errors"
	"syscall"
	"unsafe"
)

func peerUID(fd uintptr) (uint32, error) {
	// Darwin SOL_LOCAL/LOCAL_PEERCRED returns struct xucred. Its first two
	// fields are the 32-bit version and effective UID on both supported ABIs.
	var cred [32]uint32
	size := uint32(unsafe.Sizeof(cred))
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, 0, 1, uintptr(unsafe.Pointer(&cred)), uintptr(unsafe.Pointer(&size)), 0)
	if errno != 0 {
		return 0, errno
	}
	if size < 8 || cred[0] != 0 {
		return 0, errors.New("unsupported local peer credential format")
	}
	return cred[1], nil
}
