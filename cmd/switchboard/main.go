package main

// #cgo CXXFLAGS: -std=c++11 -DIMGUI_USE_WCHAR32 -I${SRCDIR}/../../third_party/imtui
// #include <stdlib.h>
// #include "bridge.h"
import "C"

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unsafe"

	"github.com/gdamore/tcell/v2"
)

type input struct {
	x, y                    int
	down                    bool
	wheel                   float32
	toggleCalls, toggleChat bool
}

var foreground, background [256]tcell.Color

func initBoard() {
	// ImTUI positions each code point in one cell. Reserve the trailing
	// cell before passing wide text through its glyph renderer.
	sample := C.CString(terminalCells("界  東京  🐦"))
	defer C.free(unsafe.Pointer(sample))
	var inks, grounds [256]C.uint32_t
	C.board_init(sample, &inks[0], &grounds[0])
	registerActions()
	registerFrames()
	for i := range inks {
		foreground[i], background[i] = tcell.PaletteColor(i), tcell.PaletteColor(i)
		if rgb := inks[i]; rgb != 0 {
			foreground[i] = tcell.NewHexColor(int32(rgb))
		}
		if rgb := grounds[i]; rgb != 0 {
			background[i] = tcell.NewHexColor(int32(rgb))
		}
	}
}

func frame(screen tcell.Screen, in input, elapsed time.Duration) bool {
	width, height := screen.Size()
	if width < 40 || height < 10 {
		screen.Clear()
		for x, r := range []rune("Resize to at least 40 × 10") {
			if x < width && height > 0 {
				screen.SetContent(x, 0, r, nil, tcell.StyleDefault)
			}
		}
		screen.Show()
		return false
	}

	var colors, glyphs *C.uint32_t
	var down, calls, chat C.int
	if in.down {
		down = 1
	}
	if in.toggleCalls {
		calls = 1
	}
	if in.toggleChat {
		chat = 1
	}
	quit := C.board_frame(C.int(width), C.int(height), C.float(elapsed.Seconds()),
		C.int(in.x), C.int(in.y), down, C.float(in.wheel), calls, chat, &colors, &glyphs)
	palette := unsafe.Slice(colors, width*height)
	text := unsafe.Slice(glyphs, width*height)
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			i := y*width + x
			ink := uint32(palette[i])
			r := rune(text[i])
			if !unicode.IsPrint(r) {
				r = ' '
			}
			style := tcell.StyleDefault.Background(background[ink>>24])
			if r != ' ' {
				style = style.Foreground(foreground[ink>>16&0xff])
			}
			screen.SetContent(x, y, r, nil, style)
			_, _, _, cells := screen.GetContent(x, y)
			x += max(0, cells-1)
		}
	}
	screen.Show()
	return quit != 0
}

func run(screen tcell.Screen, yip, dir string, wish roomWish) (foregroundArgs []string) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if os.Getenv("TMUX") != "" {
		C.board_in_tmux(1)
	}
	team := boardTeamSession{ctx: ctx, bin: yip, dir: dir}
	defer team.stop()
	var selected, kept atomic.Value
	selected.Store("")
	kept.Store("")
	var updates <-chan boardSnapshot
	var current boardSnapshot
	var views atomic.Uint32
	var stopObserver context.CancelFunc
	startObserver := func() {
		if yip == "" {
			return
		}
		var observeCtx context.Context
		observeCtx, stopObserver = context.WithCancel(ctx)
		updates = snapshots(observeCtx, yip, dir, &selected, &kept, &views)
	}
	if yip != "" {
		applySnapshot(boardSnapshot{Error: "Connecting to Yip..."}, "")
	} else {
		// The demonstration has its rooms from the start.
		wish.enter()
	}
	startObserver()
	defer func() {
		if stopObserver != nil {
			stopObserver()
		}
		if updates != nil {
			for range updates {
			}
		}
	}()
	type completion struct {
		message     string
		err         error
		canceled    bool
		reviewID    string
		actionIndex int
	}
	finished := make(chan completion, 1)
	progressCh := make(chan string, 8)
	reviewedPlans := map[int]string{}
	var cancelAction context.CancelFunc
	defer func() {
		if cancelAction != nil {
			cancelAction()
		}
	}()
	screen.EnableMouse()
	events := make(chan tcell.Event)
	done := make(chan struct{})
	defer close(done)
	go screen.ChannelEvents(events, done)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	in := input{x: -1, y: -1}
	last := time.Now().Add(-time.Millisecond)
	for {
		now := time.Now()
		if frame(screen, in, max(time.Millisecond, now.Sub(last))) {
			return
		}
		team.frame(screen, now)
		if text := C.GoString(C.board_take_clipboard()); text != "" {
			screen.SetClipboard([]byte(text))
		}
		if pane := C.GoString(C.board_take_pane()); pane != "" {
			if err := goToPane(ctx, pane); err != nil {
				say("tmux — it did not go to the pane: " + err.Error())
			}
		}
		if C.board_take_cancel() != 0 && cancelAction != nil {
			cancelAction()
		}
		if index := int(C.board_selected()); index >= 0 && index < len(current.Calls) {
			selected.Store(current.Calls[index].ID)
		}
		views.Store(uint32(C.board_views()))
		kept.Store(C.GoString(C.board_kept_wanted()))
		if index := int(C.board_take_action()); index >= 0 && index < len(actions) {
			a := actions[index]
			values := make([]string, len(a.fields))
			for i := range values {
				values[i] = C.GoString(C.board_value(C.int(i)))
			}
			C.board_clear_secrets(C.int(index))
			extTask := int(C.board_extension_task())
			priorReview := reviewedPlans[index]
			delete(reviewedPlans, index)
			identityStep := a.command == "@agent" && extTask == int(C.EXT_NEXT)
			var args []string
			var body string
			var err error
			if identityStep {
				err = validateExtensionIdentity(strings.TrimSpace(values[C.EXT_LINE]), strings.TrimSpace(values[C.EXT_NAME]))
			} else {
				args, body, err = a.arguments(values)
			}
			if err != nil {
				actionStatus(err.Error(), false, true)
			} else if identityStep {
				actionStatus("", false, false)
			} else if a.command == "@launch-pbx" && os.Getenv("YIP_SWITCHBOARD_PBX") != "" {
				return []string{"pbx", "ext", "launch", os.Getenv("YIP_SWITCHBOARD_PBX"), values[0]}
			} else if a.command == "@launch-pbx" {
				actionStatus("Select a workstation PBX Line first.", false, true)
			} else if a.command == "@agent" && extTask == int(C.EXT_LAUNCH) && args[0] == "pbx" {
				return []string{"pbx", "ext", "launch", args[3], args[4]}
			} else if strings.HasPrefix(a.command, "pbx launch ") {
				return args
			} else if a.command == "@wizard-serve" {
				return append([]string{"ldr", "wizard", "serve"}, args[1:]...)
			} else if a.command == "@serve" {
				return append([]string{"relay", "serve"}, args[1:]...)
			} else if a.command == "@line" && os.Getenv("YIP_ROOT") != "" && !strings.HasPrefix(values[0], pbxLabel) && os.Getenv("YIP_SWITCHBOARD_PBX") == "" {
				actionStatus("YIP_ROOT fixes this session to one directory.", false, true)
			} else if os.Getenv("YIP_SWITCHBOARD_PBX") != "" && !availableOnPBX(a) {
				actionStatus("This action uses a project Line. Choose one with the Line at the right of the menu bar first.", false, true)
			} else {
				if stopObserver != nil {
					stopObserver()
				}
				old := updates
				updates = nil
				actCtx, stopAct := context.WithCancel(ctx)
				cancelAction = stopAct
				actionStatus(a.label+"…", true, false)
				go func() {
					// Drain the observer before an action opens the same client directory.
					if old != nil {
						for range old {
						}
					}
					if a.command == "@monitor" {
						err := os.Setenv("YIP_RELAY_ADMIN_SOCKET", args[2])
						finished <- completion{message: "Relay health now reads " + args[2] + ". Choose Health in Line status on the Board to see it.", err: err}
						return
					}
					if a.command == "@line" {
						var err error
						if name, ok := strings.CutPrefix(values[0], pbxLabel); ok {
							if _, err = runAction(actCtx, yip, dir, []string{"pbx", "line", "info", name}, ""); err == nil {
								err = os.Setenv("YIP_SWITCHBOARD_PBX", name)
							}
						} else {
							err = os.Setenv("YIP_LINE", values[0])
							if err == nil {
								err = os.Unsetenv("YIP_SWITCHBOARD_PBX")
							}
						}
						finished <- completion{message: "Selected line " + values[0], err: err}
						return
					}
					var msg, reviewID string
					var err error
					if a.command == "@agent" {
						msg, reviewID, err = runExtension(actCtx, yip, dir, args, values, extTask, priorReview)
					} else if a.command == "@trunk" {
						msg, reviewID, err = runTrunkAction(actCtx, yip, dir, values, extTask, priorReview)
					} else if a.command == "@workspace" {
						msg, reviewID, err = runWorkspaceSettings(actCtx, yip, dir, args, extTask, priorReview)
					} else {
						msg, err = runActionWithProgress(actCtx, yip, dir, args, body, func(status string) {
							select {
							case progressCh <- status:
							default:
								select {
								case <-progressCh:
								default:
								}
								select {
								case progressCh <- status:
								default:
								}
							}
						})
					}
					if err == nil && a.command == "switchboard --create-line" {
						err = os.Setenv("YIP_LINE", strings.TrimSpace(values[0]))
						if err == nil {
							err = os.Unsetenv("YIP_SWITCHBOARD_PBX")
						}
						msg = "Created line " + values[0] + ". Add its first agent."
					}
					if err == nil && (a.command == "pbx line create" || a.command == "pbx line connect") {
						err = os.Setenv("YIP_SWITCHBOARD_PBX", args[3])
					}
					if err == nil && a.command == "@agent" && args[0] == "pbx" && extTask == extApply && values[C.EXT_WORKSPACE] != "New worktree" {
						err = os.Setenv("YIP_SWITCHBOARD_PBX", args[3])
					}
					if msg == "" && err == nil {
						msg = a.label + " completed"
					}
					finished <- completion{message: msg, err: err, canceled: actCtx.Err() == context.Canceled && ctx.Err() == nil, reviewID: reviewID, actionIndex: index}
				}()
			}
		}
		last = now
		in.wheel, in.toggleCalls, in.toggleChat = 0, false, false
		select {
		case <-ctx.Done():
			return
		case prog := <-progressCh:
			if cancelAction != nil && prog != "" {
				actionStatus(prog, true, false)
			}
		case r := <-finished:
			if r.reviewID != "" {
				reviewedPlans[r.actionIndex] = r.reviewID
			}
			if cancelAction != nil {
				cancelAction()
				cancelAction = nil
			}
			for {
				select {
				case <-progressCh:
				default:
					goto drained
				}
			}
		drained:
			if r.canceled {
				r.message = "Operation cancelled. Repeat this step to resume."
				r.err = nil
			} else if r.err != nil {
				r.message = strings.TrimSpace(r.message + "\n" + r.err.Error())
			}
			actionStatus(r.message, false, r.err != nil || r.canceled)
			projectLine := os.Getenv("YIP_LINE")
			current = boardSnapshot{Line: projectLine, Lines: []string{projectLine}, Error: "Refreshing line…"}
			if name := os.Getenv("YIP_SWITCHBOARD_PBX"); name != "" {
				current.Line = pbxLabel + name
				current.PBXLines = []string{current.Line}
			}
			selected.Store(applySnapshot(current, ""))
			startObserver()
		case <-ticker.C:
		case next, ok := <-updates:
			if !ok {
				updates = nil
				continue
			}
			if next.Line == "" && next.Error != "" {
				current.Error = next.Error
			} else {
				current = next
			}
			selected.Store(applySnapshot(current, selected.Load().(string)))
			if current.Error == "" {
				wish.enter()
			}
		case e, ok := <-events:
			if !ok {
				return
			}
			switch e := e.(type) {
			case *tcell.EventKey:
				team.touch(time.Now())
				// F2 to F7 are the rooms, in the order of their tabs.
				switch e.Key() {
				case tcell.KeyF2:
					C.board_room(0)
					continue
				case tcell.KeyF3:
					C.board_room(1)
					continue
				case tcell.KeyF4:
					C.board_room(2)
					continue
				case tcell.KeyF5:
					C.board_room(3)
					continue
				case tcell.KeyF6:
					C.board_room(4)
					continue
				case tcell.KeyF7:
					pressF7()
					continue
				case tcell.KeyF8:
					if yip != "" {
						C.board_toggle_view(6) // Add Extension
					}
					continue
				case tcell.KeyF9, tcell.KeyF10:
					C.board_extension_shortcut(C.int(9 + e.Key() - tcell.KeyF9))
					continue
				case tcell.KeyF12:
					C.board_jobs()
					continue
				}
				if e.Key() == tcell.KeyCtrlC || (e.Rune() == 'q' && C.board_editing() == 0) {
					return
				}
				if e.Key() == tcell.KeyF1 {
					C.board_help()
					continue
				}
				editing := C.board_editing() != 0
				if editing && e.Key() == tcell.KeyEscape {
					C.board_leave_field()
					continue
				}
				if !editing && e.Key() == tcell.KeyEscape && C.board_dismiss() != 0 {
					continue
				}
				code := map[tcell.Key]int{tcell.KeyBackspace: 8, tcell.KeyBackspace2: 8, tcell.KeyEnter: 13, tcell.KeyEscape: 27, tcell.KeyLeft: 256, tcell.KeyRight: 257, tcell.KeyHome: 258, tcell.KeyEnd: 259, tcell.KeyDelete: 260, tcell.KeyTab: 9, tcell.KeyUp: 261, tcell.KeyDown: 262, tcell.KeyPgUp: 263, tcell.KeyPgDn: 264}[e.Key()]
				if e.Rune() == ' ' {
					code = 32
				}
				if !editing && C.board_room_key(C.int(code), C.uint(e.Rune())) != 0 {
					continue
				}
				if editing || code != 0 {
					C.board_key(C.int(code), C.uint(e.Rune()))
				} else if C.board_room_current() == 0 {
					// The Board's own keys: n and p for the call, 1 and 2 to fold.
					if n := len(current.Calls); n > 0 {
						i := int(C.board_selected())
						if e.Rune() == 'n' {
							C.board_select(C.int((i + 1) % n))
						}
						if e.Rune() == 'p' {
							C.board_select(C.int((i + n - 1) % n))
						}
					}
					in.toggleCalls, in.toggleChat = e.Rune() == '1', e.Rune() == '2'
				}
			case *tcell.EventMouse:
				if e.Buttons() != tcell.ButtonNone {
					team.touch(time.Now())
				}
				in.x, in.y = e.Position()
				buttons := e.Buttons()
				in.down = buttons&tcell.Button1 != 0
				if buttons&tcell.WheelUp != 0 {
					in.wheel = 1
				}
				if buttons&tcell.WheelDown != 0 {
					in.wheel = -1
				}
			case *tcell.EventResize:
				screen.Sync()
			}
		}
	}
}

// F7 is the Pair room on the Line of a pair. On any other Line it does
// nothing: the diagnostics it once opened are in the Frame room.
func pressF7() {
	C.board_room(5)
}

// Project-scoped commands must never fall through to an underlying local Line
// while an operator is viewing its namesake on the workstation PBX.
func availableOnPBX(a boardAction) bool {
	switch a.command {
	case "co accept-handover", "@line", "@agent", "@trunk", "switchboard --create-line", "@wizard-serve", "@serve", "@monitor":
		return true
	}
	if a.command == "ldr attach" || a.command == "ldr detach" {
		return false
	}
	return strings.HasPrefix(a.command, "modem ") || strings.HasPrefix(a.command, "pbx ") || strings.HasPrefix(a.command, "ldr ")
}
func start() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if len(os.Args) == 2 && os.Args[1] == "--check" {
		return check()
	}
	wish, err := wishFor(os.Getenv("YIP_SWITCHBOARD_ROOM"))
	if err != nil {
		return err
	}
	screen, err := tcell.NewScreen()
	if err != nil {
		return err
	}
	if err := screen.Init(); err != nil {
		return err
	}
	yip := os.Getenv("YIP_SWITCHBOARD_BIN")
	if len(os.Args) == 2 && os.Args[1] == "--demo" {
		yip = ""
	}
	args := func() []string {
		defer screen.Fini()
		initBoard()
		defer C.board_close()
		return run(screen, yip, os.Getenv("YIP_SWITCHBOARD_DIR"), wish)
	}()
	if len(args) > 0 {
		return syscall.Exec(yip, append([]string{yip}, args...), os.Environ())
	}
	return nil
}

func main() {
	if err := start(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
