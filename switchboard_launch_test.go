package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The launcher replaces its process with the renderer, so it runs in a
// process of its own: this test binary, started again.
func TestSwitchboardLaunchProcess(t *testing.T) {
	if os.Getenv("YIP_TEST_SWITCHBOARD_LAUNCH") != "1" {
		t.Skip("subprocess fixture")
	}
	err := launchSwitchboard(flag.Args())
	fmt.Fprintln(os.Stderr, "launch:", err)
	os.Exit(4)
}

// The room asked for with --room reaches the renderer, which knows its rooms.
func TestSwitchboardLaunchPassesTheRoom(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if bin, err = filepath.EvalSymlinks(bin); err != nil {
		t.Fatal(err)
	}
	// A stand-in for the renderer, beside the test binary where the launcher
	// looks for it. It says what it was started with.
	renderer := filepath.Join(filepath.Dir(bin), switchboardRenderer)
	if _, err := os.Lstat(renderer); err == nil {
		t.Skipf("%s is there already", renderer)
	}
	stub := "#!/bin/sh\nprintf '%s\\n' \"room=${YIP_SWITCHBOARD_ROOM-unset}\" \"pbx=${YIP_SWITCHBOARD_PBX-unset}\" \"$@\"\n"
	if err := os.WriteFile(renderer, []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(renderer) })
	launch := func(room string, args ...string) (string, error) {
		cmd := exec.Command(bin, append([]string{"-test.run=^TestSwitchboardLaunchProcess$", "--"}, args...)...)
		cmd.Env = []string{"YIP_TEST_SWITCHBOARD_LAUNCH=1", "HOME=" + t.TempDir(), "PATH=" + os.Getenv("PATH"), "USER=fixture"}
		if room != "" {
			cmd.Env = append(cmd.Env, "YIP_SWITCHBOARD_ROOM="+room)
		}
		cmd.Dir = t.TempDir()
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	for _, c := range []struct {
		env  string
		args []string
		want string
	}{
		{"", []string{"--room", "pair"}, "room=pair\npbx=unset\n"},
		{"", []string{"--pbx", "shop-login", "--room=frame", "--check"}, "room=frame\npbx=shop-login\n--check\n"},
		// Without the flag the room of the environment stands, and with it the flag's.
		{"team", nil, "room=team\npbx=unset\n"},
		{"team", []string{"--room", "roadmaps"}, "room=roadmaps\npbx=unset\n"},
		{"", nil, "room=\npbx=unset\n"},
	} {
		if got, err := launch(c.env, c.args...); err != nil || got != c.want {
			t.Fatalf("yip switchboard %q with the room %q in the environment started the renderer with %q, %v; want %q", c.args, c.env, got, err, c.want)
		}
	}
	// A flag without its value is not taken for a room.
	if got, err := launch("", "--room"); err == nil || !strings.Contains(got, "unknown Switchboard arguments: [--room]") {
		t.Fatalf("yip switchboard --room: %q, %v", got, err)
	}
}
