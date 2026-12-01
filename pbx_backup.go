package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/apology-is-policy/yip/ldrrelay"
	"github.com/apology-is-policy/yip/ldrstore"
)

// Replay a cold copy with the real recovery engine. The scratch store omits
// TLS identity, custody, pairing mailboxes, client keys and Extension sessions.
// Recovery may repair a torn tail, so it must never run against the backup.
func checkLineBackup(args []string, out io.Writer) error {
	args, path := takeFlag(args, "--store", "")
	args, head := takeFlag(args, "--expect-head", "")
	if len(args) != 1 || !pbxLineID(args[0]) || path == "" || !digestHex(head) {
		return errors.New("use yip line check-backup LINE_ID --store COPIED_ENGINE_DIR --expect-head TRUSTED_HEAD")
	}
	id := args[0]
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer root.Close()
	src, err := root.OpenRoot("lines/" + id)
	if err != nil {
		return err
	}
	defer src.Close()
	temp, err := os.MkdirTemp("", "yip-log-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	dest := filepath.Join(temp, "lines", id)
	if err := copyColdLine(src, dest); err != nil {
		return err
	}
	store, err := ldrstore.OpenFileStore(temp)
	if err != nil {
		return err
	}
	defer store.Close()
	engine, err := ldrrelay.NewRelayEngine(store, ldrrelay.DefaultClockConfig(), nil)
	if err != nil {
		return err
	}
	lines := engine.Status()
	if len(lines) != 1 || lines[0].LineID != id || lines[0].Head != head {
		return errors.New("backup does not match the trusted Line checkpoint")
	}
	st := lines[0]
	if st.Quarantined || st.RecoveredTornTail || st.HeadSeq == 0 {
		return errors.New("backup needs recovery before it can qualify as a complete signed log")
	}
	_, err = fmt.Fprintf(out, "Verified signed log for Line %s · generation %d · sequence %d\nHead %s\n", id, st.Generation, st.HeadSeq, st.Head)
	return err
}

func copyColdLine(src *os.Root, dest string) error {
	if err := os.MkdirAll(filepath.Join(dest, "sidecars"), 0700); err != nil {
		return err
	}
	for _, file := range []string{"provision.cbor", "wal.log"} {
		if err := copyBackupFile(src, dest, file); err != nil {
			return err
		}
	}
	entries, err := fs.ReadDir(src.FS(), "sidecars")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		kind, digest, ok := strings.Cut(entry.Name(), "-")
		if !ok || (kind != ldrstore.SidecarPayload && kind != ldrstore.SidecarWrap) || !digestHex(digest) {
			continue
		}
		if err := copyBackupFile(src, dest, filepath.Join("sidecars", entry.Name())); err != nil {
			return err
		}
	}
	return errors.Join(ldrstore.SyncDir(filepath.Join(dest, "sidecars")), ldrstore.SyncDir(dest))
}

func copyBackupFile(src *os.Root, dest, name string) error {
	f, err := src.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("expected a regular backup file at %s", name)
	}
	target, err := os.OpenFile(filepath.Join(dest, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(target, io.LimitReader(f, info.Size()))
	if copyErr == nil {
		copyErr = ldrstore.SyncFile(target)
	}
	err = errors.Join(copyErr, target.Close())
	if err == nil && n != info.Size() {
		return fmt.Errorf("backup file changed during copy: %s", name)
	}
	return err
}
