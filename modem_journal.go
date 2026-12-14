package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/apology-is-policy/yip/internal/pbxipc"
)

// The Modem journal is this workstation's private record of the transfers its
// Extensions made: who, with whom, what and how it ended. It holds names,
// sizes and digests, never the bytes. The Board shows a transfer in the
// conversation of the two Extensions that made it.

const modemJournalLimit = 256 << 10 // bytes; past this the older half goes

type modemRecord struct {
	At     string `json:"at"`
	LineID string `json:"line_id"`
	Line   string `json:"line"`
	Ext    string `json:"extension"`
	Peer   string `json:"peer"`
	Op     string `json:"op"`
	Name   string `json:"name,omitempty"`
	Bytes  int64  `json:"bytes,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Commit string `json:"commit,omitempty"`
	Error  string `json:"error,omitempty"`
}

func modemJournalPath(home string) string {
	return filepath.Join(home, "modem", "journal.jsonl")
}

// recordModem notes one transfer made by session s. A journal that cannot be
// written does not undo the transfer, so the caller only reports the failure.
func recordModem(s pbxSession, r modemRecord) error {
	home, err := pbxipc.Home()
	if err != nil {
		return err
	}
	r.At = time.Now().UTC().Format(time.RFC3339Nano)
	r.LineID, r.Line, r.Ext = s.LineID, s.Line, s.Ext
	if len(r.Error) > 300 {
		r.Error = r.Error[:300] + "…"
	}
	return appendModemJournal(home, r)
}

func appendModemJournal(home string, r modemRecord) error {
	path := modemJournalPath(home)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := pbxipc.CheckHome(dir); err != nil {
		return err
	}
	unlock, err := pbxGuard(filepath.Join(dir, "journal"), syscall.LOCK_EX)
	if err != nil {
		return err
	}
	defer unlock()
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if len(data)+len(line) <= modemJournalLimit {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
		if err != nil {
			return err
		}
		_, err = f.Write(line)
		return errors.Join(err, f.Close())
	}
	// Keep the newer half from a record boundary.
	if cut := len(data) - modemJournalLimit/2; cut > 0 {
		if i := bytes.IndexByte(data[cut:], '\n'); i >= 0 {
			data = data[cut+i+1:]
		} else {
			data = nil
		}
	}
	tmp, err := os.CreateTemp(dir, ".journal-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(data, line...))
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// readModemJournal returns the transfers recorded on the Line with this ID,
// oldest first, and a tag that changes whenever they do.
func readModemJournal(home, lineID string) ([]modemRecord, string) {
	data, err := os.ReadFile(modemJournalPath(home))
	if err != nil {
		return nil, ""
	}
	var out []modemRecord
	sum := sha256.New()
	for _, row := range bytes.Split(data, []byte{'\n'}) {
		var r modemRecord
		if len(row) == 0 || json.Unmarshal(row, &r) != nil || r.LineID != lineID || !validComponent(r.Ext) || !validComponent(r.Peer) {
			continue
		}
		out = append(out, r)
		sum.Write(row)
	}
	if len(out) == 0 {
		return nil, ""
	}
	return out, hex.EncodeToString(sum.Sum(nil))
}

// modemEntryText says what one journal record did, from the side that made it.
// A failed transfer names what was tried, then why it ended.
func modemEntryText(r modemRecord) (kind, body string) {
	failed := r.Error != ""
	pick := func(done, tried string) string {
		if failed {
			return tried
		}
		return done
	}
	switch r.Op {
	case "send":
		body = fmt.Sprintf(pick("Sent %s to %s", "Send %s to %s"), r.Name, r.Peer)
	case "receive":
		body = pick(fmt.Sprintf("Received a parcel from %s as %s", r.Peer, r.Name), "Receive a parcel from "+r.Peer)
	case "offer":
		body = fmt.Sprintf(pick("Offered branch %s to %s", "Offer branch %s to %s"), r.Name, r.Peer)
	case "export":
		body = fmt.Sprintf(pick("Offered the Git export %s to %s", "Offer the Git export %s to %s"), r.Name, r.Peer)
	case "fetch":
		body = fmt.Sprintf(pick("Fetched branch %s from %s", "Fetch branch %s from %s"), r.Name, r.Peer)
		if !failed {
			body += fmt.Sprintf(" into refs/yip/%s/%s", r.Peer, r.Name)
		}
	default:
		body = fmt.Sprintf(pick("Joined the pipe %s with %s", "Join the pipe %s with %s"), r.Name, r.Peer)
	}
	if r.Bytes > 0 {
		body += " · " + modemSize(r.Bytes)
	}
	if len(r.SHA256) >= 16 {
		body += " · SHA-256 " + r.SHA256[:16] + "…"
	}
	if r.Commit != "" {
		body += " · commit " + r.Commit
	}
	if failed {
		return "MODEM FAILED", body + "\n" + r.Error
	}
	return "MODEM", body
}

func modemSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}

// addModemEntries puts the Line's transfers into the conversations shown. A
// transfer belongs to the newest call between its two Extensions that was
// open by then; it stands among that call's entries by time.
func addModemEntries(st *sbState, records []modemRecord) {
	for _, r := range records {
		at, err := time.Parse(time.RFC3339Nano, r.At)
		if err != nil {
			continue
		}
		at = at.Truncate(time.Second)
		var conv *sbCall
		var opened time.Time
		for _, c := range st.calls {
			if c.call == nil || c.broadcast != nil {
				continue
			}
			pair := c.call.From == r.Ext && c.call.To == r.Peer || c.call.From == r.Peer && c.call.To == r.Ext
			start, err := time.Parse(time.RFC3339, c.call.Opened)
			if !pair || err != nil || start.After(at) || conv != nil && start.Before(opened) {
				continue
			}
			conv, opened = c, start
		}
		// Only the conversation on view carries its entries.
		if conv == nil || conv.entries == nil {
			continue
		}
		kind, body := modemEntryText(r)
		entry := sbEntry{kind: kind, from: r.Ext, at: at.Format(time.RFC3339), body: body}
		i := len(conv.entries)
		for i > 0 {
			prev, err := time.Parse(time.RFC3339, conv.entries[i-1].at)
			if err != nil || !prev.After(at) {
				break
			}
			i--
		}
		conv.entries = slices.Insert(conv.entries, i, entry)
	}
}
