package main

// #include <stdlib.h>
// #include "bridge.h"
import "C"

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
	"unsafe"
)

// What the board does beside showing: it opens in the room it was started
// for, and in a tmux pane it hands the keyboard to the pane of an assistant.

// say puts a sentence on the line under the room, for a few seconds.
func say(text string) {
	c := C.CString(terminalCells(text))
	defer C.free(unsafe.Pointer(c))
	C.board_announce(c)
}

// roomNamed is the room that --room names by its word, or -1.
func roomNamed(word string) int {
	c := C.CString(strings.ToLower(strings.TrimSpace(word)))
	defer C.free(unsafe.Pointer(c))
	return int(C.board_room_named(c))
}

// roomWish is the room the board was started for with --room. It is entered
// once, when a snapshot has said which rooms the Line has. An operator who
// went to a room before that stays there.
type roomWish struct {
	index int // -1 where there is none, or none any more
	word  string
}

func wishFor(word string) (roomWish, error) {
	if strings.TrimSpace(word) == "" {
		return roomWish{index: -1}, nil
	}
	index := roomNamed(word)
	if index < 0 {
		return roomWish{index: -1}, fmt.Errorf("the Switchboard has no room called %q. Its rooms: %s", word, C.GoString(C.board_room_words()))
	}
	return roomWish{index, strings.ToLower(strings.TrimSpace(word))}, nil
}

func (w *roomWish) enter() {
	index := w.index
	w.index = -1
	if index < 0 || C.board_room_current() != 0 {
		return
	}
	if C.board_room(C.int(index)); int(C.board_room_current()) != index {
		say("Not there — the room asked for with --room " + w.word + ". This Line does not have it.")
	}
}

var tmuxPane = regexp.MustCompile(`^%[0-9]+$`)

// tmux runs one tmux command, on the server the board runs in. Tests
// replace it.
var tmux = func(ctx context.Context, args ...string) error {
	out, err := exec.CommandContext(ctx, "tmux", args...).CombinedOutput()
	if text := strings.TrimSpace(string(out)); err != nil && text != "" {
		return errors.New(text)
	}
	return err
}

// goToPane puts the keyboard in a pane: the pane is selected in its window,
// and a client that looks at another window or session is brought to it.
func goToPane(ctx context.Context, pane string) error {
	if !tmuxPane.MatchString(pane) {
		return fmt.Errorf("%q does not name a pane", pane)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := tmux(ctx, "select-pane", "-t", pane); err != nil {
		return err
	}
	// A session nobody is attached to has no client to bring.
	_ = tmux(ctx, "switch-client", "-t", pane)
	return nil
}
