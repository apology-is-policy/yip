//go:build darwin || linux

package pbxipc

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAccountPrivateEndpoints(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "pbx-ipc-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	home := filepath.Join(base, "state", "v2")
	if err := EnsureHome(home); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, API)
	if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if l, err := Listen(home, API); err == nil {
		l.Close()
		t.Fatal("regular file replaced")
	}
	if data, _ := os.ReadFile(path); string(data) != "keep" {
		t.Fatal("regular file changed")
	}
	link := filepath.Join(base, "linked")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	if err := EnsureHome(link); err == nil {
		t.Fatal("accepted symbolic link as private root")
	}
	if err := os.Chmod(home, 0755); err != nil {
		t.Fatal(err)
	}
	if err := EnsureHome(home); err == nil {
		t.Fatal("accepted shared home")
	}
	if err := os.Chmod(filepath.Dir(home), 0777); err != nil {
		t.Fatal(err)
	}
	if err := EnsureHome(filepath.Join(filepath.Dir(home), "other")); err == nil {
		t.Fatal("created state under writable parent")
	}
}
