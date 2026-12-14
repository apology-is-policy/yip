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
	"strconv"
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
yip modem offer PEER BRANCH
yip modem fetch PEER BRANCH
Select a bound Extension with --session FILE or YIP_PBX_SESSION.
Start the two complementary commands within 30 seconds, or give the first one
--wait SECONDS (up to 300) to keep offering the meeting that long.
offer exports one branch of the checkout in the current directory, with its
history, through a fresh export that is removed afterwards. A parcel is limited
to 256 MiB. Completed parcels are saved under the receiving PBX's private drops.
`

// An unmatched request waits 30 seconds at the relay. An attempt that ended
// after at least modemMissed without a circuit met no one, and with time left
// the next one starts at once. An attempt refused sooner is not the peer's
// absence and is reported.
const modemWaitLimit = 300

var (
	modemMissed = 25 * time.Second
	modemClock  = time.Now
)

func modemMeet(until time.Time, attempt func() error) error {
	for {
		began := modemClock()
		err := attempt()
		now := modemClock()
		if err == nil || now.Sub(began) < modemMissed || !now.Before(until) {
			return err
		}
	}
}

func modemBranch(ctx context.Context, branch string) error {
	if branch == "" || strings.HasPrefix(branch, "-") || exec.CommandContext(ctx, "git", "check-ref-format", "refs/heads/"+branch).Run() != nil {
		return errors.New("choose a valid branch name")
	}
	return nil
}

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
	args, waitText := takeFlag(args, "--wait", "")
	var wait time.Duration
	if waitText != "" {
		n, err := strconv.Atoi(waitText)
		if err != nil || n < 0 || n > modemWaitLimit {
			return fmt.Errorf("choose --wait from 0 to %d seconds", modemWaitLimit)
		}
		wait = time.Duration(n) * time.Second
	}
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
	case "send", "receive", "export", "offer", "fetch":
		if profile != "" {
			return errors.New(modemHelp)
		}
		profile = "parcel"
		if op != "send" && op != "receive" {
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
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute+wait)
	defer cancel()
	until := modemClock().Add(wait)
	// The journal keeps each request that was valid enough to offer a meeting,
	// with how it ended.
	rec := modemRecord{Peer: peer, Op: op}
	journal := func(err error) error {
		if err != nil {
			rec.Error = terminalText(strings.TrimSpace(err.Error()))
		}
		if jerr := recordModem(s, rec); jerr != nil {
			fmt.Fprintf(diag, "Yip: the Modem journal was not written: %v\n", jerr)
		}
		return err
	}
	switch op {
	case "fetch", "offer":
		branch := args[2]
		if err := modemBranch(ctx, branch); err != nil {
			return err
		}
		rec.Name = branch
		if op == "offer" {
			return modemOffer(ctx, s, peer, branch, until, out, diag, &rec, journal)
		}
		err := modemMeet(until, func() error { return modemFetch(ctx, s, peer, branch, out, diag) })
		if err == nil {
			rec.Commit = gitCommit(ctx, "refs/yip/"+peer+"/"+branch)
		}
		return journal(err)
	case "export":
		repo, err := filepath.Abs(args[2])
		if err != nil {
			return err
		}
		flag, err := exec.CommandContext(ctx, "git", "--git-dir="+repo, "rev-parse", "--is-bare-repository").Output()
		if err != nil || strings.TrimSpace(string(flag)) != "true" {
			return errors.New("select a dedicated bare export repository")
		}
		rec.Name = filepath.Base(repo)
		if err = withGitExport(ctx, s, peer, repo, until, diag); err != nil {
			return journal(err)
		}
		fmt.Fprintf(out, "Served the Git export %s to %s\n", rec.Name, peer)
		return journal(nil)
	}
	var src *os.File
	switch op {
	case "send":
		var err error
		src, err = openModemFile(args[2])
		if err != nil {
			return err
		}
		defer src.Close()
		if info, err := src.Stat(); err == nil {
			rec.Bytes = info.Size()
		}
		rec.Name = filepath.Clean(args[2])
		if filepath.IsAbs(rec.Name) {
			rec.Name = filepath.Base(rec.Name)
		}
	case "receive":
	default:
		rec.Name = strings.TrimPrefix(profile, "pipe:")
	}
	var rw io.ReadWriteCloser
	err := modemMeet(until, func() (err error) {
		rw, err = openModem(ctx, s, peer, profile, dial)
		return err
	})
	if err != nil {
		return journal(err)
	}
	defer rw.Close()
	switch op {
	case "send":
		sum, err := modem.Send(rw, src)
		if err != nil {
			return journal(err)
		}
		rec.SHA256 = hex.EncodeToString(sum[:])
		var receipt [33]byte
		if _, err = io.ReadFull(rw, receipt[:]); err != nil {
			return journal(fmt.Errorf("parcel receipt unavailable: %w", err))
		}
		if receipt[0] != 1 || !bytes.Equal(sum[:], receipt[1:]) {
			return journal(errors.New("parcel receipt mismatch"))
		}
		fmt.Fprintf(out, "Delivered · SHA-256 %x\n", sum)
		return journal(nil)
	case "receive":
		path, sum, err := modemDrop(rw, s)
		if err != nil {
			return journal(err)
		}
		rec.Name, rec.SHA256 = filepath.Base(path), hex.EncodeToString(sum[:])
		if info, err := os.Stat(path); err == nil {
			rec.Bytes = info.Size()
		}
		fmt.Fprintf(out, "Received %s · SHA-256 %x\n", path, sum)
		_, err = rw.Write(append([]byte{1}, sum[:]...))
		return journal(err)
	default:
		return journal(modemDuplex(rw, in, out, nil))
	}
}

// gitCommit names the commit a ref of the checkout in the current directory
// points at, or nothing.
func gitCommit(ctx context.Context, ref string) string {
	head, err := exec.CommandContext(ctx, "git", "rev-parse", "--verify", "--quiet", "--short=12", ref+"^{commit}").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(head))
}

// modemOffer exports one branch of the checkout in the current directory. A
// fresh bare repository receives that branch and its history, serves one
// fetch and is removed; nothing else of the checkout is within reach.
func modemOffer(ctx context.Context, s pbxSession, peer, branch string, until time.Time, out, diag io.Writer, rec *modemRecord, journal func(error) error) error {
	rec.Commit = gitCommit(ctx, "refs/heads/"+branch)
	if rec.Commit == "" {
		return fmt.Errorf("this checkout has no branch %s", branch)
	}
	dir, err := os.MkdirTemp("", "yip-offer-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	repo := filepath.Join(dir, "export.git")
	// No hooks run: neither the checkout's pre-push nor any in the export.
	steps := [][]string{
		{"git", "init", "--quiet", "--bare", "--template=", repo},
		{"git", "-c", "core.hooksPath=" + os.DevNull, "push", "--quiet", "--no-verify", repo, "refs/heads/" + branch + ":refs/heads/" + branch},
	}
	for _, step := range steps {
		if text, err := exec.CommandContext(ctx, step[0], step[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("the branch could not be prepared for export: %s", strings.TrimSpace(terminalText(string(text))))
		}
	}
	if err = withGitExport(ctx, s, peer, repo, until, diag); err != nil {
		return journal(err)
	}
	fmt.Fprintf(out, "Served branch %s at %s to %s\n", branch, rec.Commit, peer)
	return journal(nil)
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
func withGitExport(ctx context.Context, s pbxSession, peer, repo string, until time.Time, diag io.Writer) error {
	var rw io.ReadWriteCloser
	err := modemMeet(until, func() (err error) {
		rw, err = openModem(ctx, s, peer, "git-ro", false)
		return err
	})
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
