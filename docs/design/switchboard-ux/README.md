# Switchboard design pass, December 2026

This folder holds the design the Switchboard is being rebuilt to. Two assistants, Fable and Gemini, each wrote a pass without reading the other's, then compared them and agreed on the structure below. The operator approved it on 2026-12-07 and settled the three choices that were left open. It is built in stages; "Built so far" at the end says which parts exist.

All three parts that work well today are kept in every frame: the Korre window frames, the telephony words, and the Calls, Transcript and Line status panes.

## What is wrong today

The numbers are from `cmd/switchboard` at commit 6848285: 22 windows, and 121 forms in 22 groups.

1. The board has two halves built by different rules. Watching (Calls, Transcript, Line status) is designed. Doing is a browser of commands: a window is a command group, a Step or Action list is a subcommand, and a field is a flag.
2. Three generations of one job stand side by side. A workstation can be brought onto a team with raw commands, with the older wizard, or with the Team pages and their red cards. Creating a Line and adding an Extension each have three places, and a broadcast has six forms.
3. One thing has several words (agent, actor, Extension, seat; workstation, desk, client; relay, Central Office, host), and protocol nouns such as descriptor, challenge and reader epoch are menu entries.
4. You cannot act on what you see. The Line is picked from a list inside a pane, the Trunk's state lives in a window, and windows point at each other with rows of launcher buttons.
5. Forms have no shared anatomy: three label conventions, empty fields that cannot be seen, footer buttons that read as a sentence.
6. Widgets come from the ASCII fallback of the vendored ImTUI: arrows drawn as `< > ^ v`, bullets as `B`, menus and lists without a frame, no visible keyboard focus, no scroll bar in dialogs.
7. Roadmaps lost what the older board had. It is a 142 by 36 dialog, station names share the width equally and are clipped, each row carries one colour, and selection is lost because every snapshot starts a fresh view.
8. Long jobs have no memory. Pairing takes minutes to days and two people, and its state is found by choosing "Show progress" from a list.

## The direction

The screen is one operator's desk, not a desktop of pop-ups.

| Topic | Settled |
| --- | --- |
| Rooms | Five full-screen rooms in place of floating windows: Board, Exchange, Roadmaps, Team, Frame room. Broadcasts stay in the Calls rail, Bays in the Board's right column. |
| Daily and rare work | Exchange holds Lines, Extensions, launching and settings. Team holds red cards, approving, hosting and vaults. |
| Header and key bar | The Line and lamps for the PBX and the Trunk are always in view. The last row is a key bar that follows the selection. |
| Keys | F1 is Help and the phrase book. Rooms take F2 to F6. F8, F9 and F10 keep their meaning. The digits 1 and 2 fold Calls and Transcript today, so folding needs other keys if rooms take the digits. |
| Raw commands | All of them live in the Frame room, with a search. Each form shows the command line it runs and which job normally does it. Each room's "Advanced" link opens the Frame room already filtered. |
| Forms | Three sizes: a small one-column dialog with a "What will happen" box; a two-column card with controls left and a field guide right; a job with its steps listed at the left when there are three or more. |
| Jobs | A job can be parked and waits in a strip above the key bar, also across a restart. The strip takes no row when nothing is open. |
| Roadmaps | One list of lanes, one per Extension, with a Station pane beside it. A folded lane is one row (arc, current station, progress dots, age, what it waits on). An open lane is the full vertical itinerary. |
| Team room | Opens with three stages joined by cords: this workstation's PBX, the Trunk, the Central Office. Below it, the workstations on the Line and each local Extension's name on the Trunk. |
| Protocol facts | Plain state on the surface. TLS, epoch, routing generation and line ID sit behind "Technical details". |
| Words | Workstation, Extension, Central Office, Trunk, Bay and red card, each with a one-line gloss on the screen where it is first needed. "actor" appears only in the Frame room. |
| Read-only actions | No Review step for an action that only reads. |

## The operator's choices

- **The header** follows Fable's frames: a menu bar named after things (Line, Extension, Call, Team) with the Line and its lamps at the right, room tabs on the second row, and a one-line explanation of what the pointer is on above the key bar.
- **The code read aloud** stays four groups of six hex digits.
- **"Where everyone is"** is open by default.
- **Motion is welcome**, in the manner of the spectrum that runs through the name of an Extension in recent contact. `YIP_REDUCED_MOTION` keeps every mark still.

One departure from the frames: the room tabs carry no digits. The digits 1 and 2 keep folding Calls and Transcript, and the rooms are on F2 to F6.

## Widget work

- Frame menus, lists and pop-ups, with one cell of padding and a shadow.
- Draw arrows as `▸ ◂ ▴ ▾` and bullets as `•`.
- Give a text field and a list visible ends, `[ value____ ]` and `[ value ▾ ]`, aligned under their labels.
- Draw check boxes as `[x]` and radio marks as `(•)`.
- Frame buttons as `[ Label ]`, mark the default, and split the footer: safe action left, main action right.
- Show keyboard focus.
- Draw a one-cell scroll bar with `▲ █ ░ ▼`, and table rules with `│`.
- Dim the board behind a dialog.
- Send roadmaps to the board as data (arcs, stations, states) in addition to drawn rows.

## Frames

Every frame is plain text, 160 by 44 cells unless it shows a single dialog. Names and machines are invented.

| File | Shows |
| --- | --- |
| `frames/fable-1-board.txt` | The Board with room tabs, lamps, a Trunk block, a dock, the JOBS strip, a hint line and the key bar |
| `frames/fable-2-exchange.txt` | The Exchange: the Trunk as a bar, workstations as cabinets, Extensions as jacks, open calls as numbered cords |
| `frames/fable-3-roadmaps.txt` | Roadmaps full screen: a Departures table, one vertical itinerary, a Station pane |
| `frames/fable-4-job-join.txt` | A job: joining a team Line with a red card |
| `frames/fable-5-dialog.txt` | A small dialog: adding an Extension |
| `frames/fable-6-team.txt` | The Team room |
| `frames/fable-7-frame-room.txt` | The Frame room |
| `frames/fable-8-phrase-book.txt` | The phrase book, opened beside the work |
| `frames/fable-9-widgets.txt` | Widgets, today and proposed |
| `frames/gemini-1-desk.txt` | Gemini's first room, with its one-row header |
| `frames/gemini-2-add-extension.txt` | Gemini's two-column card |
| `frames/gemini-3-trunk-and-team.txt` | Gemini's Trunk and team room with the three-stage strip |
| `frames/gemini-4-roadmaps.txt` | Gemini's Roadmaps with lanes that fold |

Fable's frames show the five settled rooms in their tabs. Gemini's frames are as first drawn, so their header shows four rooms. The buttons "Mute here" and "Remove from Line" in the Team room mark where a removal flow would sit; that flow is a separate, open design.

## Tools

`tools/mock.py OUT_DIR` draws Fable's frames as exact character grids and writes each as text and as coloured runs in JSON.

`tools/drive.py REPO YIP_BINARY OUT_DIR WIDTH HEIGHT STEP...` opens a Switchboard on a temporary line in a pseudo-terminal and follows the steps it is given: keys, clicks on a label, waits, resizes, and `shot:NAME`, which prints the screen and writes it as text and as an SVG picture with its colours (`tools/screen_svg.py`). It creates its fixture under `/tmp` and removes it afterwards, and stops the fixture's own PBX if a form started it. The fixture has three Extensions, two calls, a broadcast, two arcs and a held machine.

## Built so far

| Stage | State |
| --- | --- |
| The frame: menus named after things, the Line and its lamps, room tabs, hint line, key bar | Built |
| The Board with "Where everyone is" under the Transcript | Built |
| The Roadmaps room: lanes that fold, stations that can be selected, a Station pane, the way to the call and back | Built |
| Roadmaps sent to the board as data | Built; an older PBX still sends drawn rows, which the room shows as they are |
| Arrows and bullets as real glyphs | Built |
| Framed menus, lists and tooltips; fields and lists with visible ends; `[ Label ]` buttons, check boxes as `[x]`; a one-column scroll bar; ends that light up with keyboard focus | Built |
| Form anatomy: label left and control right, a click on a label reaches its control, an empty optional field says so, the main action last in the footer, F9 and F10 in every dialog, no review for a form that only reads | Built for every form |
| The "What will happen" box | Built for the everyday dialogs: creating a Line, adding an Extension, a broadcast, a note as operator, adding or recovering a Bay, removing an agent. Each line was read off the command it describes. Other forms say what they do on their card in the Frame room |
| The Board's own keys: `r` for a note as operator in the selected call, `b` for a broadcast | Built for project Lines. A PBX Line has no command for an operator's note yet, so the key is not offered there |
| The Frame room: every form on nine shelves, a search, what each form does, the command line it would run, a copy of that line, no review for a form that only reads | Built. It names the menu that does the same job today, where one does. "Advanced ▸" leads here with the shelves of one thing open and the others shut: from the end of the Line, Extension, Call and Team menus, from the Exchange's row of buttons and from the Team room. The words used in a form are not built; the Board and Roadmaps have no link of their own beside the menus |
| The Exchange room | Built: a cabinet for each workstation of the Line with a jack for each Extension, the Central Office named above them and the Trunk as a bar with a drop to each cabinet, the open calls as numbered cords, the Lines kept on this workstation, and a card for whatever is selected with the dialogs that act on it. The card of an Extension lists the Bays it holds and waits for, and the files in its folder that carry something of Yip's with what Git makes of each. Extensions, Lines, Bays and the Central Office reach the board as data. Not built: what an Extension of another workstation is doing beyond the arc it posted, since the Trunk carries no presence; when the Central Office was last checked; the name of this workstation on its own cabinet |
| The Team room | Built: this workstation, the Trunk and the Central Office as three stages joined by a cord, the workstations of the Line with the Extensions each brings, and Team administration as a pane of the room, drawn from the pages its private helper sends. The helper stops when the room is left, unless its page waits: then it runs on and the page stands first among the jobs, for as long as the terminal has a row for them. Not built: owner, last contact and membership of the other workstations, the red cards of a Line as a list, muting or removing a workstation. The helper sends those only as text inside a page |
| The phrase book (F1) | Built: what the room or dialog is, then the words of the board with a line each, those of the room on screen first, and a picture of how they fit. It stands beside the room on a terminal of 156 columns or more and lies over its right side on a narrower one. Enter leads to the room that shows the chosen word. F1 with the pointer on a thing that the hint line names by a word of the book opens the book with that word chosen and in view, and the hint line says so at its end. In a dialog F1 explains the dialog, wherever the pointer rests. In the Exchange what the arrow keys selected is pointed at as well, while nothing is under the pointer and nothing was just said. Not built: a text of its own for a single thing beyond its word; in the other rooms a thing selected with the keys is not pointed at |
| Jobs that can be parked | Built: work that a closed dialog still holds waits in a row under the room, with what it waits for; F12 opens the newest and a click the one clicked; a task that ends behind a closed dialog is marked; a mark drops a job. A page of the Team room that waits goes on waiting while the room is off screen and stands in the same row. The row takes no row while nothing waits. Add Extension says on each page which of its four steps it is, with a rail of the steps at the right of the heading, and the row names the step. A dialog holds one job at most: asked for something else, it shows the job and the hint line says what is in the way. A job keeps the Line it was begun for and names it while another Line is on the board. A review is for the Line that was on the board when it was made: Extension settings, the Trunk and a note offer nothing to apply on another Line, and any other reviewed form is shown there without Apply. The Frame room names the job of a form that a dialog holds and does not draw the form. Not built: a job is forgotten when the board closes; a reviewed broadcast does not outlast its Line, it is dropped with a word on the hint line; outside a job, a form that the Frame room shows still shares its values with the dialog of the same form; the row lists a job only while its dialog is closed, where the mock-up lists it also while open; the steps as a list beside the page with a line on each, and steps for the pages of the Team room, whose helper does not number them; the form of the Frame room as a job; a Team page that waits is named by its title alone, since the helper sends its state only as text inside the page |
