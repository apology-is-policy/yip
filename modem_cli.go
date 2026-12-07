package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/apology-is-policy/yip/internal/modem"
	"github.com/apology-is-policy/yip/internal/pbxipc"
)

const modemHelp = `yip modem send PEER FILE
yip modem receive PEER
yip modem dial PEER --proto pipe:NAME
yip modem accept PEER --proto pipe:NAME
yip modem export PEER DEDICATED_BARE_REPOSITORY
yip modem fetch PEER BRANCH
Select a bound Extension with --session FILE or YIP_PBX_SESSION.
Start the two complementary commands within 30 seconds. A parcel is limited to
256 MiB. Completed parcels are saved under the receiving PBX's private drops.
`

func modemCLI(args []string, in io.Reader, out, diag io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		fmt.Fprint(out, modemHelp)
		return nil
	}
	home, err := pbxipc.Home()
	if err != nil {
		return err
	}
	var file string
	if args, file, err = pbxShellSession(home, args); err != nil {
		return err
	}
	s, err := readPBXSession(file)
	if err != nil {
		return err
	}
	return modemCommand(s, args, in, out, diag)
}
func modemCommand(s pbxSession, args []string, in io.Reader, out, diag io.Writer) error {
	args, profile := takeFlag(args, "--proto", "")
	if len(args) < 2 || !validComponent(args[1]) {
		return errors.New(modemHelp)
	}
	op, peer := args[0], args[1]
	need := 2
	dial := false
	switch op {
	case "dial", "accept":
		if !strings.HasPrefix(profile, "pipe:") || !modem.ValidProfile(profile) {
			return errors.New("choose --proto pipe:NAME")
		}
		dial = op == "dial"
	case "send", "receive", "export", "fetch":
		if profile != "" {
			return errors.New(modemHelp)
		}
		profile = "parcel"
		if op == "fetch" || op == "export" {
			profile = "git-ro"
		}
		dial = op == "send" || op == "fetch"
		if op != "receive" {
			need = 3
		}
	default:
		return errors.New(modemHelp)
	}
	if len(args) != need {
		return errors.New(modemHelp)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if op == "fetch" {
		return modemFetch(ctx, s, peer, args[2], out, diag)
	}
	if op == "export" {
		repo, err := filepath.Abs(args[2])
		if err != nil {
			return err
		}
		flag, err := exec.CommandContext(ctx, "git", "--git-dir="+repo, "rev-parse", "--is-bare-repository").Output()
		if err != nil || strings.TrimSpace(string(flag)) != "true" {
			return errors.New("select a dedicated bare export repository")
		}
		return withGitExport(ctx, s, peer, repo, diag)
	}
	var src *os.File
	if op == "send" {
		var err error
		src, err = openModemFile(args[2])
		if err != nil {
			return err
		}
		defer src.Close()
	}
	rw, err := openModem(ctx, s, peer, profile, dial)
	if err != nil {
		return err
	}
	defer rw.Close()
	switch op {
	case "send":
		sum, err := modem.Send(rw, src)
		if err != nil {
			return err
		}
		var receipt [33]byte
		if _, err = io.ReadFull(rw, receipt[:]); err != nil {
			return fmt.Errorf("parcel receipt unavailable: %w", err)
		}
		if receipt[0] != 1 || !bytes.Equal(sum[:], receipt[1:]) {
			return errors.New("parcel receipt mismatch")
		}
		fmt.Fprintf(out, "Delivered · SHA-256 %x\n", sum)
		return nil
	case "receive":
		path, sum, err := modemDrop(rw, s)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Received %s · SHA-256 %x\n", path, sum)
		_, err = rw.Write(append([]byte{1}, sum[:]...))
		return err
	default:
		return modemDuplex(rw, in, out, nil)
	}
}
func openModemFile(path string) (*os.File, error) {
	// Only files in the caller's checkout can be offered by an agent.
	root, err := os.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if filepath.IsAbs(path) {
		cwd, err := os.Getwd()
		if err != nil {
			return nil, err
		}
		path, err = filepath.Rel(cwd, path)
		if err != nil {
			return nil, err
		}
	}
	f, err := root.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > modem.MaxBytes {
		f.Close()
		return nil, errors.New("choose a regular file in this checkout of at most 256 MiB")
	}
	return f, nil
}
func modemDrop(src io.Reader, s pbxSession) (string, [32]byte, error) {
	var zero [32]byte
	home, err := pbxipc.Home()
	if err != nil {
		return "", zero, err
	}
	base := filepath.Join(home, "drops")
	if err = os.MkdirAll(base, 0700); err != nil {
		return "", zero, err
	}
	if err = pbxipc.CheckHome(base); err != nil {
		return "", zero, err
	}
	unlock, err := pbxGuard(filepath.Join(base, "quota"), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		return "", zero, errors.New("another parcel is using this inbox")
	}
	defer unlock()
	entries, err := os.ReadDir(base)
	if err != nil {
		return "", zero, err
	}
	var used int64
	for _, de := range entries {
		st, err := de.Info()
		if err != nil {
			return "", zero, err
		}
		used += st.Size()
	}
	if used > int64(1<<30)-modem.MaxBytes || len(entries) > 1024 {
		return "", zero, errors.New("parcel inbox full; move received files out of the PBX drops directory")
	}
	f, err := os.CreateTemp(base, ".partial-")
	if err != nil {
		return "", zero, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	sum, err := modem.Receive(f, src)
	if err != nil {
		return "", zero, err
	}
	if err = f.Sync(); err != nil {
		return "", zero, err
	}
	if err = f.Close(); err != nil {
		return "", zero, err
	}
	name := filepath.Join(base, s.Ext+"-"+strings.TrimPrefix(filepath.Base(f.Name()), ".partial-")+"-"+hex.EncodeToString(sum[:6])+".parcel")
	if err = os.Link(f.Name(), name); err != nil {
		return "", zero, err
	}
	if err = wizardSyncDir(base); err != nil {
		return "", zero, err
	}
	return name, sum, nil
}

// Each direction has an authenticated end record. Once both streams finish,
// each endpoint acknowledges the other's digest before reporting success.
func modemDuplex(rw io.ReadWriteCloser, src io.Reader, dst io.Writer, closeOutput func() error) error {
	type result struct {
		sum [32]byte
		err error
	}
	sent := make(chan result, 1)
	got := make(chan result, 1)
	go func() { s, e := modem.Send(rw, src); sent <- result{s, e} }()
	go func() {
		s, e := modem.Receive(dst, rw)
		if closeOutput != nil {
			e = errors.Join(e, closeOutput())
		}
		got <- result{s, e}
	}()
	var tx, rx result
	for sent != nil || got != nil {
		select {
		case tx = <-sent:
			if tx.err != nil {
				return tx.err
			}
			sent = nil
		case rx = <-got:
			if rx.err != nil {
				return rx.err
			}
			got = nil
		}
	}
	if _, err := rw.Write(rx.sum[:]); err != nil {
		return err
	}
	var ack [32]byte
	if _, err := io.ReadFull(rw, ack[:]); err != nil {
		return err
	}
	if ack != tx.sum {
		return errors.New("duplex completion mismatch")
	}
	return nil
}
func withGitExport(ctx context.Context, s pbxSession, peer, repo string, diag io.Writer) error {
	rw, err := openModem(ctx, s, peer, "git-ro", false)
	if err != nil {
		return err
	}
	defer rw.Close()
	proc := exec.CommandContext(ctx, "git", "upload-pack", "--strict", repo)
	proc.Stderr = diag
	input, err := proc.StdinPipe()
	if err != nil {
		return err
	}
	output, err := proc.StdoutPipe()
	if err != nil {
		return err
	}
	if err = proc.Start(); err != nil {
		return err
	}
	err = modemDuplex(rw, output, input, input.Close)
	if err != nil {
		input.Close()
		output.Close()
		proc.Process.Kill()
	}
	return errors.Join(err, proc.Wait())
}
func modemFetch(ctx context.Context, s pbxSession, peer, branch string, out, diag io.Writer) error {
	if branch == "" || strings.HasPrefix(branch, "-") || exec.CommandContext(ctx, "git", "check-ref-format", "refs/heads/"+branch).Run() != nil {
		return errors.New("choose a valid branch name")
	}
	helper, err := os.MkdirTemp("", "yip-git-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(helper)
	file := filepath.Join(helper, "session")
	if err := writeState(file, s); err != nil {
		return err
	}
	bin, err := os.Executable()
	if err != nil {
		return err
	}
	if err = os.Symlink(bin, filepath.Join(helper, "git-remote-yip")); err != nil {
		return err
	}
	dest := "refs/yip/" + peer + "/" + branch
	cmd := exec.CommandContext(ctx, "git", "-c", "protocol.yip.allow=always", "fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head", "--no-auto-maintenance", "yip://"+s.Line+"/"+peer, "+refs/heads/"+branch+":"+dest)
	cmd.Env = append(os.Environ(), "PATH="+helper+string(os.PathListSeparator)+os.Getenv("PATH"), "YIP_PBX_SESSION="+file)
	cmd.Stdout = out
	cmd.Stderr = diag
	return cmd.Run()
}
func modemGitHelper(args []string, input io.Reader, output, diag io.Writer) error {
	if len(args) != 2 {
		return errors.New("Git supplies a remote name and yip://LINE/EXTENSION")
	}
	u, err := url.Parse(args[1])
	if err != nil {
		return err
	}
	peer := strings.TrimPrefix(u.Path, "/")
	file := os.Getenv("YIP_PBX_SESSION")
	s, err := readPBXSession(file)
	if err != nil {
		return err
	}
	if u.Scheme != "yip" || u.Host != s.Line || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !validComponent(peer) {
		return errors.New("choose yip://BOUND-LINE/PEER")
	}
	in := bufio.NewReaderSize(input, 4096)
	for {
		line, err := in.ReadSlice('\n')
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch string(line) {
		case "capabilities\n":
			if _, err = io.WriteString(output, "connect\n\n"); err != nil {
				return err
			}
		case "connect git-upload-pack\n":
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			rw, err := openModem(ctx, s, peer, "git-ro", true)
			if err != nil {
				return err
			}
			defer rw.Close()
			if _, err = io.WriteString(output, "\n"); err != nil {
				return err
			}
			return modemDuplex(rw, in, output, nil)
		case "\n":
			return nil
		default:
			return errors.New("this Git remote supports fetch only")
		}
	}
}
