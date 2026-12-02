package main

import (
	"net"
	"syscall"
)

// From <sys/un.h>: the level for local-socket options, and the option that
// returns the process ID of the peer.
const (
	riaSolLocal     = 0
	riaLocalPeerPID = 2
)

// riaPeerPID returns the process at the other end of a Unix socket, as the
// kernel recorded it. Whose process it is, is not asked here: the socket lies
// in a folder only this login can enter.
func riaPeerPID(c *net.UnixConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var pid int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		pid, sockErr = syscall.GetsockoptInt(int(fd), riaSolLocal, riaLocalPeerPID)
	}); err != nil {
		return 0, err
	}
	return pid, sockErr
}

// riaCgroupRecord has nothing to read on macOS: there are no control groups.
// What decides there is whether the relay says that this build's own launcher
// started it.
func riaCgroupRecord(int) (string, error) { return "", nil }
