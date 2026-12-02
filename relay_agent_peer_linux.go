package main

import (
	"fmt"
	"net"
	"os"
	"syscall"
)

// riaPeerPID returns the process at the other end of a Unix socket, as the
// kernel recorded it when that process began to listen. A listener of another
// login is not this folder's relay.
func riaPeerPID(c *net.UnixConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		cred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if sockErr != nil {
		return 0, sockErr
	}
	if int(cred.Uid) != os.Getuid() {
		return 0, errRIAOtherLogin
	}
	return int(cred.Pid), nil
}

// riaCgroupRecord returns the system's record of the control groups a process
// is in. A record that cannot be read is an error, and never taken for "the
// process is in none".
func riaCgroupRecord(pid int) (string, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	return string(raw), err
}
