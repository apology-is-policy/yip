//go:build darwin || linux

// Package pbxipc locates the two account-private PBX sockets. A descriptor
// selects the local carrier; it never supplies a socket path.
package pbxipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const API = "pbx.sock"
const Engine = "engine.sock"

func Home() (string, error) {
	p := os.Getenv("YIP_V2_HOME")
	if p == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		p = filepath.Join(h, ".yip", "v2")
	}
	if !filepath.IsAbs(p) {
		return "", errors.New("YIP_V2_HOME must be an absolute path")
	}
	return filepath.Clean(p), nil
}

func ownerOnly(p string, mode os.FileMode) error {
	info, err := os.Lstat(p)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || info.Mode().Type() != mode.Type() || info.Mode().Perm() != mode.Perm() {
		return fmt.Errorf("%s must be owned by this account and have mode %s", p, mode)
	}
	return nil
}

// Walk the path from a trusted ancestor. A sticky temporary directory can
// contain an account-owned directory, but an ordinary shared writable parent
// would allow the socket directory to be renamed. Check symlink targets too.
func trustedDirectory(path string, create bool, links int) error {
	if links > 32 {
		return errors.New("too many links in PBX directory path")
	}
	parent := filepath.Dir(path)
	if parent != path {
		if err := trustedDirectory(parent, create, links); err != nil {
			return err
		}
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) && create {
		if err = os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
			return err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) {
		return fmt.Errorf("untrusted PBX directory owner at %s", path)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		if err != nil {
			return err
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(parent, target)
		}
		return trustedDirectory(filepath.Clean(target), false, links+1)
	}
	if !info.IsDir() || (info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0) {
		return fmt.Errorf("untrusted PBX directory permissions at %s", path)
	}
	return nil
}

func CheckHome(home string) error {
	if err := trustedDirectory(filepath.Dir(home), false, 0); err != nil {
		return err
	}
	return ownerOnly(home, os.ModeDir|0700)
}
func EnsureHome(home string) error {
	if err := trustedDirectory(filepath.Dir(home), true, 0); err != nil {
		return err
	}
	if err := os.Mkdir(home, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	return ownerOnly(home, os.ModeDir|0700)
}
func PrivateFile(p string) error {
	parent, err := filepath.Abs(filepath.Dir(p))
	if err != nil {
		return err
	}
	if err := trustedDirectory(parent, false, 0); err != nil {
		return err
	}
	return ownerOnly(p, 0600)
}

func EnsureFileParent(path string) error {
	dir, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return err
	}
	return trustedDirectory(dir, true, 0)
}

func checkPeer(c *net.UnixConn) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var uid uint32
	var sockErr error
	err = raw.Control(func(fd uintptr) { uid, sockErr = peerUID(fd) })
	if err != nil {
		return err
	}
	if sockErr != nil {
		return sockErr
	}
	if uid != uint32(os.Geteuid()) {
		return errors.New("PBX socket peer belongs to another OS account")
	}
	return nil
}
func Dial(ctx context.Context, name string) (net.Conn, error) {
	home, err := Home()
	if err != nil {
		return nil, err
	}
	if err = CheckHome(home); err != nil {
		return nil, err
	}
	path := filepath.Join(home, name)
	if err = ownerOnly(path, os.ModeSocket|0600); err != nil {
		return nil, err
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	if err = checkPeer(c.(*net.UnixConn)); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

type listener struct{ *net.UnixListener }

func (l listener) Accept() (net.Conn, error) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		if checkPeer(c) == nil {
			return c, nil
		}
		c.Close()
	}
}

// Listen is called under the service's lifetime lock. Never replace a file,
// symlink or an active endpoint.
func Listen(home, name string) (net.Listener, error) {
	if err := CheckHome(home); err != nil {
		return nil, err
	}
	path := filepath.Join(home, name)
	if err := ownerOnly(path, os.ModeSocket|0600); err == nil {
		c, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			c.Close()
			return nil, fmt.Errorf("PBX socket already listening at %s", path)
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, err
		}
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		l.Close()
		return nil, err
	}
	return listener{l}, nil
}
