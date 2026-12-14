package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestModemJournalKeepsTheNewerHalfPrivately(t *testing.T) {
	home := t.TempDir()
	if err := os.Chmod(home, 0700); err != nil {
		t.Fatal(err)
	}
	line := strings.Repeat("ab", 16)
	n := 0
	for ; n < 4000; n++ {
		r := modemRecord{At: fmt.Sprint(n), LineID: line, Ext: "alice", Peer: "bob", Op: "send", Name: fmt.Sprintf("file-%d", n)}
		if err := appendModemJournal(home, r); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(modemJournalPath(home))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > modemJournalLimit || len(data) < modemJournalLimit/2 {
		t.Fatalf("journal holds %d bytes", len(data))
	}
	rows := bytes.Split(bytes.TrimSuffix(data, []byte{'\n'}), []byte{'\n'})
	for _, row := range rows {
		var r modemRecord
		if err := json.Unmarshal(row, &r); err != nil {
			t.Fatalf("cut through a record: %q", row)
		}
	}
	var last modemRecord
	json.Unmarshal(rows[len(rows)-1], &last)
	if last.Name != fmt.Sprintf("file-%d", n-1) || bytes.Contains(data, []byte(`"file-0"`)) {
		t.Fatalf("newest %q kept; oldest present %v", last.Name, bytes.Contains(data, []byte(`"file-0"`)))
	}
	for path, want := range map[string]os.FileMode{modemJournalPath(home): 0600, filepath.Dir(modemJournalPath(home)): 0700} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
			t.Fatalf("%s: %v %v", path, info.Mode(), err)
		}
	}
}

func TestModemJournalReadsOneLine(t *testing.T) {
	home := t.TempDir()
	os.Chmod(home, 0700)
	one, two := strings.Repeat("ab", 16), strings.Repeat("cd", 16)
	appendModemJournal(home, modemRecord{LineID: one, Ext: "alice", Peer: "bob", Op: "send", Name: "a"})
	appendModemJournal(home, modemRecord{LineID: two, Ext: "alice", Peer: "bob", Op: "send", Name: "b"})
	got, tag := readModemJournal(home, one)
	if len(got) != 1 || got[0].Name != "a" || tag == "" {
		t.Fatalf("%v %q", got, tag)
	}
	appendModemJournal(home, modemRecord{LineID: two, Ext: "alice", Peer: "bob", Op: "send", Name: "c"})
	if _, again := readModemJournal(home, one); again != tag {
		t.Fatal("another Line's transfer changed this Line's tag")
	}
	appendModemJournal(home, modemRecord{LineID: one, Ext: "bob", Peer: "alice", Op: "receive", Name: "d"})
	if got, again := readModemJournal(home, one); len(got) != 2 || again == tag {
		t.Fatal("this Line's new transfer left the tag unchanged")
	}
	if got, tag := readModemJournal(t.TempDir(), one); got != nil || tag != "" {
		t.Fatal("a missing journal reads as transfers")
	}
}

func TestModemMeetRepeatsOnlyMissedMeetings(t *testing.T) {
	now := time.Unix(1000, 0)
	defer func(c func() time.Time) { modemClock = c }(modemClock)
	modemClock = func() time.Time { return now }
	missed := errors.New("PBX Modem: EOF (409)")
	run := func(until time.Duration, steps ...time.Duration) (int, error) {
		attempts := 0
		err := modemMeet(now.Add(until), func() error {
			if attempts == len(steps) {
				return nil
			}
			now = now.Add(steps[attempts])
			attempts++
			return missed
		})
		return attempts, err
	}
	// Two missed half-minute meetings, then the peer arrives.
	if n, err := run(90*time.Second, 30*time.Second, 30*time.Second); n != 2 || err != nil {
		t.Fatalf("%d attempts, %v", n, err)
	}
	// Without a wait, one meeting is offered.
	if n, err := run(0, 30*time.Second, 30*time.Second); n != 1 || err != missed {
		t.Fatalf("%d attempts, %v", n, err)
	}
	// A refusal before the meeting could expire is reported at once.
	if n, err := run(300*time.Second, time.Second, time.Second); n != 1 || err != missed {
		t.Fatalf("%d attempts, %v", n, err)
	}
	// The wait ends at its deadline.
	if n, err := run(70*time.Second, 30*time.Second, 30*time.Second, 30*time.Second, 30*time.Second); n != 3 || err != missed {
		t.Fatalf("%d attempts, %v", n, err)
	}
}

func TestModemTransfersStandInTheirConversation(t *testing.T) {
	line := strings.Repeat("ab", 16)
	at := func(clock string) string { return "2026-12-14T" + clock + ":00Z" }
	entry := func(clock, from, body string) sbEntry {
		return sbEntry{kind: "TURN", from: from, at: at(clock), body: body}
	}
	first := &sbCall{call: &Call{ID: "first", From: "alice", To: "bob", Opened: at("10:00")},
		entries: []sbEntry{entry("10:00", "alice", "I will send the photo"), entry("10:05", "bob", "Ready"), entry("10:10", "alice", "Sent")}}
	later := &sbCall{call: &Call{ID: "later", From: "bob", To: "alice", Opened: at("11:00")}}
	other := &sbCall{call: &Call{ID: "other", From: "alice", To: "carol", Opened: at("09:00")}}
	earliest := &sbCall{call: &Call{ID: "earliest", From: "alice", To: "bob", Opened: at("08:00")}}
	st := sbState{calls: []*sbCall{other, first, earliest, later}}
	rec := func(clock, ext, peer, op, name, failure string) modemRecord {
		return modemRecord{At: at(clock), LineID: line, Ext: ext, Peer: peer, Op: op, Name: name, Bytes: 150000, SHA256: strings.Repeat("5a", 32), Error: failure}
	}
	addModemEntries(&st, []modemRecord{
		rec("10:07", "alice", "bob", "send", "photo.png", ""),
		rec("10:07", "bob", "alice", "receive", "alice-1-5a5a.parcel", ""),
		rec("10:08", "alice", "bob", "send", "big.bin", "PBX Modem: EOF (409)"),
		rec("09:30", "alice", "carol", "send", "for-carol", ""),
		rec("11:30", "bob", "alice", "send", "after-the-later-call", ""),
		rec("09:59", "alice", "bob", "send", "before-any-call", ""),
	})
	var got []string
	for _, e := range first.entries {
		got = append(got, e.kind+" "+e.from+" "+strings.SplitN(e.body, "\n", 2)[0])
	}
	want := []string{
		"TURN alice I will send the photo",
		"TURN bob Ready",
		"MODEM alice Sent photo.png to bob · 146.5 KiB · SHA-256 5a5a5a5a5a5a5a5a…",
		"MODEM bob Received a parcel from alice as alice-1-5a5a.parcel · 146.5 KiB · SHA-256 5a5a5a5a5a5a5a5a…",
		"MODEM FAILED alice Send big.bin to bob · 146.5 KiB · SHA-256 5a5a5a5a5a5a5a5a…",
		"TURN alice Sent",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("transcript:\n%s", strings.Join(got, "\n"))
	}
	if later.entries != nil || other.entries != nil || earliest.entries != nil {
		t.Fatal("a conversation not on view gained entries")
	}
	var snap switchboardSnapshot
	fillBoardConversations(&snap, &view{st: st}, "first", "Workstation PBX", switchboardPalette())
	rows := strings.Split(snap.Transcript, "\n")
	if len(rows) != len(snap.TranscriptInks) {
		t.Fatalf("%d rows, %d inks", len(rows), len(snap.TranscriptInks))
	}
	for i, row := range rows {
		ink := snap.TranscriptInks[i]
		switch {
		case strings.HasPrefix(row, "alice · MODEM FAILED"):
			if ink != 'r' {
				t.Fatalf("failed transfer ink %q", ink)
			}
		case strings.HasPrefix(row, "alice · MODEM"), strings.HasPrefix(row, "bob · MODEM"):
			if ink != 'y' {
				t.Fatalf("transfer ink %q", ink)
			}
		}
	}
	if !strings.Contains(snap.Transcript, "PBX Modem: EOF (409)") {
		t.Fatal("the failure's reason is not shown")
	}
}

func TestModemWaitIsBounded(t *testing.T) {
	for _, wait := range []string{"301", "-1", "soon"} {
		err := modemCommand(pbxSession{}, []string{"send", "bob", "photo", "--wait", wait}, nil, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "choose --wait from 0 to 300 seconds") {
			t.Fatalf("--wait %s: %v", wait, err)
		}
	}
}
