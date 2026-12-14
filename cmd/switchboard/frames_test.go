package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestEveryFormHasACardInTheFrameRoom(t *testing.T) {
	seen := map[string]bool{}
	perShelf := make([]int, len(shelves))
	for _, a := range actions {
		key := a.group + "/" + a.label
		if seen[key] {
			t.Errorf("two forms are named %q", key)
		}
		seen[key] = true
		c, ok := a.card()
		if !ok {
			t.Errorf("no card for %q", key)
			continue
		}
		if c.shelf < 0 || c.shelf >= len(shelves) {
			t.Errorf("%q stands on shelf %d", key, c.shelf)
			continue
		}
		perShelf[c.shelf]++
		if len(c.about) < 20 || !strings.HasSuffix(c.about, ".") {
			t.Errorf("%q says %q", key, c.about)
		}
		if c.reads && a.job() {
			t.Errorf("%q is a job and cannot run without a review", key)
		}
	}
	for key := range frameCards {
		if !seen[key] {
			t.Errorf("card %q has no form", key)
		}
	}
	for shelf, n := range perShelf {
		if n == 0 {
			t.Errorf("shelf %q is empty", shelves[shelf])
		}
	}
}

// A form that runs without a review must be one that changes nothing.
func TestFormsThatRunAtOnceOnlyRead(t *testing.T) {
	reading := []string{"list", "read", "status", "show", "info", "inspect", "history", "validate", "doctor", "mcp-config"}
	for _, a := range actions {
		c, _ := a.card()
		if !c.reads {
			continue
		}
		words := a.words()
		if len(words) == 0 {
			t.Errorf("%s/%s runs no command", a.group, a.label)
			continue
		}
		ok := false
		for _, w := range words {
			for _, r := range reading {
				ok = ok || w == r
			}
		}
		if !ok {
			t.Errorf("%s/%s runs %q at once; is it only reading?", a.group, a.label, strings.Join(words, " "))
		}
	}
}

// A secret goes in on standard input. The command line has no place for one.
func TestSecretsNeverReachTheCommandLine(t *testing.T) {
	for _, a := range actions {
		for i, f := range a.fields {
			if !f.secret {
				continue
			}
			if f.flag != "@stdin" {
				t.Fatalf("%s/%s passes the secret %q as an argument", a.group, a.label, f.label)
			}
			values := make([]string, len(a.fields))
			values[i] = "hunter2-ticket"
			if strings.Contains(a.commandText(values), "hunter2") {
				t.Fatalf("%s/%s shows a secret", a.group, a.label)
			}
		}
	}
}

// What "This runs" shows is what the form runs.
// The Bays window left the menus; its full list stays a form on the shelf.
func TestBaysAreListedOnTheirShelf(t *testing.T) {
	for _, a := range actions {
		if c, ok := a.card(); ok && c.shelf == shelfBays && c.reads && strings.Join(a.words(), " ") == "pbx bay list" {
			if args, _, err := a.arguments([]string{""}); err != nil || len(args) != 3 {
				t.Fatalf("List Bays with no name runs %q, %v", args, err)
			}
			return
		}
	}
	t.Fatal("no form on the shelf Bays lists the Bays")
}

func TestCommandLineShowsWhatRuns(t *testing.T) {
	t.Setenv("YIP_SWITCHBOARD_BY", "")
	for _, a := range actions {
		if a.job() || a.command == "@monitor" || a.command == "@launch-pbx" {
			continue
		}
		values := make([]string, len(a.fields))
		held := make([]string, len(a.fields))
		for i, f := range a.fields {
			switch {
			case f.toggle:
				values[i] = "1"
			case f.path:
				values[i] = "/fixture/value-" + string(rune('a'+i))
			default:
				values[i] = "value-" + string(rune('a'+i))
			}
			held[i] = values[i]
			if f.secret {
				held[i] = "1"
			}
		}
		args, _, err := a.arguments(values)
		if err != nil {
			t.Errorf("%s/%s: %v", a.group, a.label, err)
			continue
		}
		// These two give the terminal to the command; the board runs them itself.
		switch a.command {
		case "@wizard-serve", "@serve":
			args = append(a.words(), args[1:]...)
		}
		var shown []string
		for _, w := range a.commandLine(held) {
			if w.kind == 'm' {
				t.Errorf("%s/%s: %s is missing though every value is given", a.group, a.label, w.text)
			}
			if w.kind == 'a' {
				shown = append(shown, w.text)
			}
			if strings.Contains(w.text, "value-") && w.kind != 'a' {
				t.Errorf("%s/%s: a value in a remark: %q", a.group, a.label, w.text)
			}
		}
		if len(shown) == 0 || shown[0] != "yip" || !reflect.DeepEqual(shown[1:], args) {
			t.Errorf("%s/%s shows %q and runs %q", a.group, a.label, shown, args)
		}
	}
}

func TestCommandLineMarksWhatIsMissingAndHidesSecrets(t *testing.T) {
	find := func(group, label string) boardAction {
		for _, a := range actions {
			if a.group == group && a.label == label {
				return a
			}
		}
		t.Fatalf("missing form %s/%s", group, label)
		return boardAction{}
	}
	inspect := find("Connect to relay", "Inspect signed descriptor")
	text := inspect.commandText([]string{""})
	if text != "\x1eayip\x1faldr\x1fainspect\x1fa--descriptor\x1fm<Signed descriptor file>" {
		t.Fatalf("empty form: %q", text)
	}
	text = inspect.commandText([]string{"~/Downloads/my line.cbor"})
	want := "yip ldr inspect --descriptor ~/'Downloads/my line.cbor'"
	if !strings.HasPrefix(text, want+"\x1e") {
		t.Fatalf("quoted path: %q", text)
	}
	// The ticket is a secret: the board passes only whether it is set.
	join := find("Join a line", "Pair through relay")
	text = join.commandText([]string{"/ws", "1", ""})
	if !strings.HasPrefix(text, "yip ldr wizard pair-join --wait --workspace /ws --ticket-stdin\x1e") ||
		!strings.Contains(text, "nPairing ticket from operator goes in on standard input.") {
		t.Fatalf("pairing: %q", text)
	}
	seat := find("Join a line", "Connect local seat")
	text = seat.commandText([]string{"/tmp/station one/", "office", "codex", "alice"})
	if !strings.HasPrefix(text, "yip ldr attach --dir '/tmp/station one/client' --line office --as codex --actor alice\x1e") {
		t.Fatalf("seat: %q", text)
	}
	// A body goes in on standard input; while it is empty the form is not complete.
	note := find("Calls", "Note as operator")
	text = note.commandText([]string{"office", "0007", "", ""})
	if !strings.HasPrefix(text, "\x1e") || !strings.Contains(text, "m<Message>") {
		t.Fatalf("empty body: %q", text)
	}
	for word, want := range map[string]string{"plain-1.2/x": "plain-1.2/x", "it's": `'it'\''s'`, "two words": "'two words'", "$HOME": "'$HOME'", "~/a b": "~/'a b'", "~/ok": "~/ok", "": "''"} {
		if got := shellWord(word); got != want {
			t.Errorf("shellWord(%q) = %q, want %q", word, got, want)
		}
	}
	if job := find("Add Extension", "Add Extension"); !strings.HasPrefix(job.commandText(make([]string, len(job.fields))), "\x1en") {
		t.Fatal("a job shows a command line")
	}
}
