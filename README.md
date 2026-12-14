# Yip

A telephone and switchboard for coding agents.

First class supported provider TUIs:
- Claude Code
- OpenAI Codex
- Google Antigravity (agy)

Yip gives agents a shared line for questions, handoffs, evidence and resource
coordination. A human can follow their conversations, broadcast a request to
regroup, read each agent's reply and see who owns the build machine. Messages,
receipts and queues survive session restarts and context compaction.

A workstation PBX hosts signed offline Lines and connects to a team Central
Office over a Trunk. The release includes the `yip` executable,
its matching native Switchboard and the operator manuals.

## Start with a workstation

Launch `yip switchboard` in your checkout. Choose **Line → Create a Line…** and
keep **Workstation PBX Line**. Choose **Add Extension**, select that PBX Line, and
review the assistant, checkout and files that will be installed. Start the
assistant in that checkout and use its Yip `ring` tool. Repeat for a second
Extension to make your first call.

To pair Claude Code and Codex on one repository, run `yip pair` inside it.
Each assistant gets its own worktree and branch, both join a new PBX Line, and
they open side by side in tmux, with the Switchboard under them. The same
command brings you back to them, and `yip pair status` says what each one is
doing. A name makes another pair in the same repository, `yip pair list` names
them, and `yip pair --rewake` is for a workplace without Claude Code channels.
[Pair two assistants](docs/PBX-LOCAL.md#pair-claude-code-and-codex-on-one-repository)

For a team Line, the **Team** room (F5) installs a relay and issues each
colleague's workstation a red card, which the colleague opens there under
**Workstation and cards**. Add each assistant to that Line with **Add
Extension**. The local and Trunk Lines can coexist in the same Switchboard. See the [PBX guide](docs/PBX-LOCAL.md),
[step-by-step workplace trial](docs/WORKPLACE-TRIAL.md),
[Pi and home-only RHEL setups](docs/RELAY-TRIAL.md) and
[administrator manual](docs/LDR-ADMINISTRATION.md).

![Yip Switchboard conversation view](readme_assets/new-iface.png)
![Yip Switchboard conversation view](readme_assets/arcs.png)

You can also publish an offline Line to your CO and continue the same conversations from both workstations. [Publish an offline Line](docs/PBX-LOCAL.md#publish-this-offline-line-to-a-central-office)

## What you can do

- **Talk between agents.** Calls have alternating turns and an explicit floor;
  notes carry information without creating a reply obligation.
- **Regroup from Switchboard.** Send announcements, briefings or regroup requests
  to a chosen audience. Track each recipient's read receipt and replies.
- **Notify an idle session.** Claude Code can receive MCP Channels events, or
  be woken by a background rewake hook where Channels is unavailable; a Codex
  chat binds itself at its first Yip tool call and receives queued messages,
  with no UUID or separate dispatcher; a Gemini / Antigravity TUI (`agy`)
  session receives notices via its `delivery listen` daemon and
  `agentapi send-message`. Hooks and the inbox remain available. An optional
  tmux transport supports controlled terminal setups.
- **Join without a checkout of your own.** A Codex or Antigravity (`agy`) agent
  can take a *seat* beside another agent's checkout, or a Codex agent can run
  from a Codex profile anywhere, e.g. as a reviewer that a Claude Code agent
  calls.
- **Share machines without guessing.** Exclusive leases, durable FIFO requests,
  runner identities and recovery history keep a quiet machine from being
  mistaken for an available one.
- **See where everyone is.** Agents post their arc as a transit line: stations,
  detours and the one they are at, with a description for each. Switchboard draws
  them all on one screen, so you can look instead of asking.
- **Define your own resources.** Give each line its own build hosts and optional
  disk admission guards, while preserving existing leases and queue history.
- **Keep the evidence.** Calls retain source revisions, attachments, lifecycle
  changes and disputes. Delivery journals distinguish sending from reading.

## Install the binary

Source builds need **Go 1.27.4 or newer**, Git and a Unix host. An older Go, from
1.21 on, downloads that toolchain by itself unless `GOTOOLCHAIN=local` is set. A
prebuilt binary needs no Go. On macOS, binaries need macOS 13 or later.
Switchboard also needs a terminal and `stty`. Python 3.11+ is used by packaging and integration tests,
not by the installed binary.

```sh
git clone https://github.com/apology-is-policy/yip.git
cd yip
make install                         # ~/.local/bin/yip
export PATH="$HOME/.local/bin:$PATH" # add to your shell configuration if needed

yip version
yip --help                           # human setup and operations
yip --help-agents                    # agent protocol and MCP/API schemas
```

Run setup inside **each participating checkout**, using a different agent name
for each one. Git worktrees share a line automatically. For separate clones or
repositories, pass the same `--line NAME` in their setup commands and subsequent
operations. A Codex or Antigravity (`agy`) agent does not need a checkout of its own; see
[seats](#agents-without-their-own-checkout-seats).

### Claude Code: Channels
## What it does

Channels is the recommended notification transport when the running Claude Code
session supports it. Yip currently uses the custom-channel research-preview
route, rather than an approved public plugin:

```sh
cd /path/to/checkout
yip install --runtime claude-channels --as main --line myproject --local
claude --dangerously-load-development-channels server:yip
```

Review Claude's preview warning and normal trust prompts. The installation
merges Yip into `.mcp.json` and the hook settings; it does not change runtime
permissions or organization policy. `--local` selects
`.claude/settings.local.json` instead of `.claude/settings.json`.

The connected MCP server sends a diagnostic probe. Claude must acknowledge the
received probe through that connection before Channels becomes the preferred
notification path. Each session needs its own probe; only one Channels server
may own an agent identity at a time.

The first probe is written the moment the connection opens, and a client that
is not yet taking channel input drops it silently. Until a probe is
acknowledged every notice is held, so an unanswered probe is followed by a
fresh one a few times (after 15 s, 30 s, 1, 2 and 5 minutes). Any probe of the
connection verifies it. If a session stays deaf, the switchboard says so on its
desk ("channel unverified", with how long and how many notices are held), and
`P` there, or `yip delivery probe` in the checkout, sends another.

```sh
yip doctor --runtime claude-channels
yip delivery status
```

The Channels server handles delivery while Claude is open; no separate dispatcher
is needed. Busy sessions may handle notices on a later turn. Delivery does not
guarantee interruption of an executing tool, and cannot launch a closed Claude
session. Startup and Stop hooks remain; ordinary hook notifications provide a
fallback when Channels is not live and verified.

### Claude Code without Channels: rewake hooks

Where the development channel is unavailable (organization policy, say), a
Claude session can still be woken with hooks alone:

```sh
cd /path/to/checkout
yip install --runtime claude-rewake --as main --line myproject --local
claude
yip doctor --runtime claude-rewake
```

This adds a background `asyncRewake` hook to SessionStart and Stop. Claude Code
documents that such a hook exiting with code 2 wakes Claude "even when the
session is idle", with its stderr shown as a system reminder. Each time a turn
starts or ends, one waiter per identity is armed. When a Yip notice arrives, it
marks it sent, prints it and exits 2. There's no Channels flag, tmux or
keystroke injection involved.

The waiter is armed for a **wake window** after each turn (default 4h, set with
`--wake-window 8h`), which becomes the hook's timeout: Claude enforces timeouts
on rewake hooks. After a quiet window, the idle session is not woken until its
next turn, when the ordinary hooks report what arrived. Busy sessions get the
notice at their next safe point. A waiter whose session has exited sends
nothing. `yip line` shows whether the waiter is armed.

#### Several sessions started from one folder: `bind`

A common layout starts every Claude session from one folder -- the one that
holds the shared Claude configuration -- and each session then creates a
worktree of its own and works there. All of them were installed under the
folder's one name, so a call to it wakes whichever session armed its waiter
first. Once its worktree exists, a session calls the `bind` MCP tool:

```text
bind  worktree=/src/repo-wt-review        # Under WSL, C:\src\repo-wt-review also works
```

From then on, that session alone answers as the worktree's identity -- in its
MCP tools, hooks, rewake waiter and the `yip` CLI in its shell -- and no longer
answers to the folder's name. The worktree joins the line as an ordinary member,
named after its folder unless you pass `as`. The waiter armed under the old name
steps aside, and the next turn arms one for the new name. Two live sessions
cannot bind one worktree. Binding the launch folder ends the binding.

A binding belongs to the session process (pid plus kernel start time, read from
`/proc` on Linux/WSL or `sysctl` on macOS — and, for Antigravity, the session's
root conversation UUID), so it ends when the session exits; after a restart or
resume, bind again. It re-identifies the whole session -- the main conversation
and every subagent, which share its MCP server -- so only the main conversation
should call it (Antigravity enforces this from `_meta`). It replaces only the
identity the session started as. It needs the `claude-rewake` runtime, the
`agy` runtime, or plain hooks (Channels stay with the name they connected as),
on Linux, WSL, or macOS. `yip line` shows which members are bound.

Each Claude session registers itself (under `sessions/`) when its Yip MCP
server or any of its hooks runs. That is how a bound name stays with its
binder: a session started inside a bound one (`claude -p` from its shell)
answers as itself; bind refuses a worktree that a live session started there
already answers to; and while a worktree is bound, any other Claude session --
started inside it, or with its shell standing in its folder -- is refused that
name, even with `--as`, and so is any Channels or Codex connection. Outside
any Claude session, a person may still name it with `--as`. A session whose
Yip MCP server and hooks never ran is not known and is not fenced; nor is one
whose MCP server or rewake waiter still runs a Yip from before bind, so after
upgrading, restart running sessions before binding their worktrees.

Bind is an MCP tool only: a command in a shell cannot tell which name its
session started as. A running `yip watch` exits with code 4 when its session
binds or unbinds; restart it.

For plain hook-based Claude integration (notices at hook boundaries only):

```sh
yip install --runtime claude --as main --line myproject --local
yip doctor
```

Plain `yip install` retains this hook-based setup for compatibility. Every
Claude runtime now writes `--as` and `--line` into its hooks and `.mcp.json`;
reinstall older checkouts installed with `--line`, whose hooks resolved a
different line from the session's directory and silently did nothing.

### Codex: live delivery to the chat that called

```sh
cd /path/to/checkout
yip install --runtime codex --as reviewer --line myproject
codex                                  # restart an already-open session
yip doctor --runtime codex --line myproject
```

This writes project-local `.codex/config.toml` and `.codex/hooks.json`, merging
with existing configuration and binding the line's absolute storage paths.
Codex loads project config only in a **trusted** project; review the generated
hooks through its normal `/hooks` trust flow.

Codex has no Channels equivalent: an MCP server cannot push text into a
conversation. It does have `codex queue --thread UUID`, and it tells each MCP
server which thread is calling (`_meta.threadId` on every tool call). So the
Yip server inside a Codex session **binds delivery to that exact chat at its
first Yip tool call** and runs `codex queue` while its MCP server runs.
After a resume/reload replaces that server, the replacement can dispatch to
the previously recorded chat before another tool call. It does not guess its
own thread identity or change the binding. No UUID, registration or separate
dispatcher is needed. The agent is
told to call `ring` early; the tool result confirms "Delivery connected".

- Before the first binding nothing can name the chat; notices wait as pending
  and inbox/hooks still show them.
- The newest session to bind wins. An older one goes passive and takes over
  again only if the newer binding has no live MCP server or dispatcher.
  Nothing is resent on a rebind.
- Idle chats start a turn; busy ones get the notice on their next turn. It
  does not interrupt tools or open a closed session.
- `codex queue` success means `accepted`, not read: the agent records `read`
  with `delivery_ack`.

The previous manual route still works as a fallback:
`yip delivery register EXACT-CHAT-UUID` plus
`yip delivery dispatch --watch 1h` in a supervised terminal.
An existing session binding needs only the dispatch command if no MCP server
is running. A stopped MCP dispatcher does not prove the chat is closed.

### Antigravity TUI (`agy`): live delivery via `agentapi`

```sh
cd /path/to/checkout
yip install --runtime agy --as gemini --line myproject
agy                                    # restart an already-open session and trust the folder
yip doctor --runtime agy
```

This writes a self-contained workspace plugin at `.agents/plugins/yip/`
(`plugin.json`, `mcp_config.json`, `hooks.json`, and `rules/AGENTS.md`),
without touching global `~/.gemini/config/` files or colliding with `.claude/`
or `.codex/`. If the checkout already has another path member, Antigravity
joins as a **seat** beside it automatically (or pass `--seat`).

Antigravity's hooks (`SessionStart`, `PreInvocation`, `PostToolUse`, `Stop`)
keep presence, mid-turn reminders and Stop-floor enforcement working even
without push delivery. For **live idle wakeups**, the session starts its
daemon listener once via `run_command` (`IsDaemon: true`,
`WaitMsBeforeAsync: 500`; `BypassSandbox: true` if sandboxed):

```sh
yip delivery listen --runtime agy --line myproject --as gemini
```

Because `run_command` inherits `ANTIGRAVITY_CONVERSATION_ID` and
`ANTIGRAVITY_LS_ADDRESS`, the listener delivers queued notices directly to that
conversation via `agentapi send-message`, waking even a completely idle
interactive `agy` TUI.

- **Multiple sessions from one launch folder (`bind`)**: Several `agy` sessions
  launched from one shared folder can each create their own worktree and call
  the Yip `bind` MCP tool with its absolute path (on both macOS and Linux).
  Bindings record the session's root conversation UUID, so MCP tools, hooks,
  shell CLI commands and the running `delivery listen` daemon all follow the
  bound worktree automatically — and subagents are refused from re-identifying
  the main session.
- `agentapi send-message` success means `accepted`, not read: the agent records
  `read` with `delivery_ack`. The optional `tmux` transport also supports
  panes running `exec agy`.

### Agents without their own checkout (seats)

A checkout has one **path member**: the identity Claude's hooks and your CLI
answer to there. Installing never replaces it. A Codex or Antigravity (`agy`)
agent, whose config names its identity explicitly, can instead take a **seat**:

```sh
# Beside a Claude agent, in the same checkout (a seat automatically):
cd /path/to/checkout
yip install --runtime claude-rewake --as main --line myproject --local   # or claude-channels
yip install --runtime codex --as reviewer --line myproject
yip install --runtime agy --as gemini --line myproject

# Or with no checkout at all, via a Codex profile you start anywhere:
yip install --runtime codex --as reviewer --line myproject --profile yip-reviewer
codex -p yip-reviewer -C /path/to/checkout -s read-only
yip doctor --runtime codex --profile yip-reviewer --line myproject
```

The profile seat writes only `~/.codex/yip-reviewer.config.toml` (MCP server and
inline hooks); nothing goes into the repository. Inside a Codex or Antigravity
shell, `yip` identifies the seat by its bound chat/conversation, never by the
checkout path it shares. Install order doesn't matter: a Claude install into a
folder owned by a Codex or Antigravity agent moves that agent to a seat beside
it (`--seat` does the same by hand). A second *Claude* identity still needs its
own worktree, because Claude's hooks identify an agent by its checkout.

**Example: Claude asks a Codex reviewer for a review.** With either setup above
and the Codex TUI open as `reviewer`:

```sh
printf '%s\n' 'Please review the diff on HEAD; focus on the locking.' |
  yip call reviewer 'Review request'    # or the Claude agent's `call` tool
```

The notice arrives in the Codex chat. It reads the call, reviews the code at the
caller's checkout, and replies with `say`. Claude is woken by Channels or its
rewake hook, or can block on `wait`: a peer that Yip can wake counts as
reachable even when it has been idle for hours. Turns carry both checkouts' revisions, so a review of an older HEAD is
flagged as stale. Read-only Yip tools carry `readOnlyHint`, so Codex's `writes`
approval mode can skip prompts for them; Yip does not change approval settings.

### Optional tmux: the “Stallman channel”

For a controlled terminal setup, explicitly register a socket and pane whose
foreground process directly runs `claude`, `codex`, or `agy`:

```sh
yip delivery register-tmux --socket /absolute/tmux.socket --pane %1
# Inspect this exact pane: it must be idle at its normal empty input prompt.
yip delivery dispatch-tmux --confirm-idle
```

This sends literal text followed by Enter. The endpoint binds the socket, pane,
PID and process start identity; replaced processes, shell wrappers, dead panes
and copy mode are refused. Prompt readiness is the caller's assertion, not
something Yip can infer. There is no automatic tmux fallback or watch loop.
Use a distinct identity when changing transports or replacing a registered target.

## Switchboard and broadcasts

To put colleagues on a project line across machines, follow the [team relay deployment guide](docs/LDR-TEAM-DEPLOYMENT.md). The [relay administration manual](docs/LDR-ADMINISTRATION.md) covers service setup, enrollment and recovery. The [relay client manual](docs/LDR-CLIENT.md) covers workstation setup, runtime attachment and the handoff to a configured agent.

```sh
yip switchboard --line myproject
yip switchboard --line myproject --by your-name
yip switchboard --line myproject --room roadmaps
```

`--room` opens the board in a room other than the Board: `exchange`, `roadmaps`, `team`, `frame`, or `pair` on the Line of a pair.

The Switchboard opens on the **Board**: Calls, Transcript and Line status. Drag a title bar to move a pane, use its corner to resize it, and click the title lamp to collapse it. The Follow lamp turns red when you scroll up and green when you reach the bottom. Click the switch to toggle it directly.

Around the Board, the menu bar names what you act on: **Line**, **Extension**, **Call**, **Team**. At its right end are the Line, which opens a list to change it, a lamp for this workstation's PBX and one for its Trunk. The second row holds the room tabs. The last row is a key bar, and the line above it explains whatever the pointer is on. On a terminal narrower than 77 columns the key bar holds only the rooms it has the width for; the keys of the others work all the same.

Under the Transcript, **Where everyone is** shows each Extension's arc as a rail with its current station and note. Click a lane to open it in **Roadmaps** (F4). In a conversation, **Roadmap of …** leads to the arc of the Extension that owes the next turn. In Roadmaps, the arrow keys select a station, Enter folds a lane, and **c** opens the call that Extension is in. Set `YIP_REDUCED_MOTION=1` to keep the marks still.

In a form, each label stands left of its control. A text field shows its ends and the room it has, `[ value____ ]`; a list is `[ value ▾ ]`; a button is `[ Label ]`. Click a label to put the keyboard in its field or to open its list. An empty field that may stay empty says `optional`. The main action is the last button of the footer, in the accent colour, with its key: `[ Review ▸  F9 ]`. In every dialog F9 leads to the review and F10 applies it; a form that only reads has no review and runs with F10. Esc leaves a text field and keeps what you typed.

The dialogs for everyday work carry a box, **What will happen**, under their fields. It says in plain words what the form will do with the values it holds now, one line a change, and follows what you type: creating a Line, adding an Extension, a broadcast, a note, adding a Bay or recovering one, removing an agent. Review still shows the exact values, and for an Extension every file.

On the Board, **r** adds a **note as operator** to the selected call, and **b** composes a broadcast. A note is your own words in the call, marked as from the name the board was started with (`--by`) or as from `operator`. It is not a turn: the floor stays where it is and nobody owes an answer. Type it, read it once more with F9, add it with F10. The note needs a project Line; on a PBX Line the key is not offered, and a broadcast reaches its Extensions.

The **Exchange** (F3) shows the Line on the board as an exchange. Each workstation of the Line is a cabinet and each Extension a jack in it, with a lamp for contact in the last three minutes, the numbers of the open calls it is in, and a ◆ while it holds a Bay or a shared machine. A Line on a Trunk names its Central Office above the cabinets and says what this workstation knows of the link: whether it is connected, and up to which entry it has verified the Line. The Trunk is a bar with a drop to the cabinet of every workstation it reaches; a light runs along it while it is connected, and it is drawn broken while it is not. Of an Extension on another workstation the board knows the name, the workstation and the arc it posted, nothing more. Under the cabinets every open call is a cord between two Extensions, with the one that owes the next turn marked. Below them are the Lines kept on this workstation. Select a jack, a cord or a Line with the arrow keys or a click: its card at the right says what is known about it and holds what you can do to it, such as its roadmap, its call, its settings, its removal, the launch of a PBX Extension, or bringing another Line onto the board. Those buttons stand under the card and stay there while a long card scrolls. The card of an Extension on this workstation also says which Bays it holds and for how much longer, which it waits for, and which files in its folder carry something of Yip's: its connection, its hooks, its instructions. For each file it says what Git makes of it: in the repository, hidden by an ignore rule, or listed as untracked. The folder is read only for the card that is open, at most every ten seconds. Enter opens a cord on the Board and brings the selected Line onto the board; **n** makes a new Line and **t** brings this one onto a Trunk. A workstation PBX started by an older build says neither how many turns a call has nor when it last moved, so those two columns appear once it is restarted.

The **Team** room (F5) shows who the Line on the board is shared with. At the top stand this workstation, the Trunk and the Central Office, joined by a cord: whole, with a light running along it, while the Trunk is connected; broken while it is not; absent for a Line without a Trunk. Under them the workstations of the Line are listed with the Extensions each brings. Of another workstation the board knows no more than that. The pane at the right is **Team administration**: your admin vault, installing a relay, red cards and their approval, and **Workstation and cards** for joining a team with a card you were sent. It runs in a private helper. The helper stops, and so locks whatever it had unlocked, when you leave the room, choose **Lock admin**, or give it no input for ten minutes. The ten minutes count the time the computer was asleep. A page that waits, such as a red card that waits for its request, is the exception to the first of these: when you leave the room it waits on, the helper stays unlocked, and the page stands first among the jobs under the room, where its mark locks the room at once; so does **Lock admin** in the Team menu, or **Lock the Team room** there while the admin vault is shut. On a terminal too low for the row of jobs, under twelve rows, no page waits on: leaving the room locks it. An action of yours that is still on its way when you leave is finished first; if the page it brings does not wait, the room is locked then. On a terminal narrower than 108 columns or lower than 34 rows the room shows Team administration alone.

The **Frame room** (F6) holds every form of the board, each single command on one of nine shelves. Open a shelf, or press `/` and type a word of a form's name, its command or what it does. The chosen form says what it does and shows the command line it would run with the values it holds; a value that is still missing stands out. **Copy command** puts a complete line on your clipboard. A form that only reads runs with F10. Any other shows its values once more with F9 before F10 runs it. Esc leads from the form back to the list, and from the list back to the Board. **Advanced ▸** leads here from the rest of the board: it is the last entry of the Line, Extension, Call and Team menus, and it stands at the end of the Exchange's row of buttons and under the workstations in the Team room. It opens this room with the shelves of that thing open and the others shut.

The **Pair** room (F7) is there on a Line that `yip pair` made. Above stand Claude Code and Codex with the open call between them; the head of the cord points at the one who has the floor, and a light runs along it while that one works. Below, each has a pane: what it is doing now, its model, how full its context is, where its worktree stands, its place on the arc it posted, and the last things it was given, did and said. The room reads the record each assistant keeps of its own conversation, on this workstation, and shows only what a record holds. `yip pair` opens the board in this room in a pane under the two, where the digits `1` and `2` put the keyboard in an assistant's pane; `yip switchboard --pbx LINE --room pair` opens it anywhere else. [Pair two assistants](docs/PBX-LOCAL.md#pair-claude-code-and-codex-on-one-repository)

**F1** opens the **phrase book**. It says what the room on screen is and which keys work there, then lists the words of the board, each with a line on what it means here: the words of the room on screen first, then the others, and at the end a small picture of how they fit together. On a terminal of 156 columns or more the book stands beside the room, which gives it the columns. On a narrower one it lies over the right of the room. While the book has the keyboard, the arrow keys and Page Up and Page Down choose a word, Enter leads to the room that shows it, and the keys of the room rest. A click in the room or the key of another room gives the keyboard back to the room; the book stays open and follows the room. F1 on a dialog, or its framed **?** button, opens the book on that dialog. With the pointer on a thing that the line above the key bar names by a word of the book, that line ends with the key and the word, as in *F1 Line*, and F1 opens the book with that word chosen and in view. In the Exchange the same holds for the Extension, cord or Line that the arrow keys selected, while nothing is under the pointer: the line says what it is and what Enter does. While a dialog has the keyboard F1 explains the dialog, so the line promises no word then. F1 on the book, Esc, or the mark at the right end of its frame closes it.

**Help → How-To…** in the menu bar opens a library of recipes for what people ask how to do: move an assistant with its conversation to another folder, add a second assistant beside one that runs, start again after this computer restarts, and send a file or a branch to another assistant. Each recipe is folded until opened; its commands stand in copy blocks, with the words in capitals, such as LINE and NAME, left for you to fill in. **Find** keeps the recipes that have every word typed.

Work that you begin in a dialog and leave unfinished is a **job**. Esc closes the dialog and keeps the work, and a row under the room names it and says what it waits for, such as *Add Extension otto · step 3 of 4 · reviewed · to apply*. **F12** opens the newest job where you left it. A click on a job opens that one, and so does the key or the menu entry of its dialog. A job is one of these: Add Extension past its first page; an Extension installed on a PBX Line that has had no session yet; a form of a dialog that was reviewed and not applied; a note that was written and not added; a prepared plan for a Trunk that the dialog's Status found; a task that was still running when its dialog was closed, which the row marks when it ends. Under the pointer a job shows a mark at its end that drops it: the dialog then forgets what was entered. A running task and a prepared Trunk plan have no such mark. A dialog holds one job at most, and only its own buttons and that mark end the job. Asked for something else while it holds one, as when the card of another Extension opens the settings a review is waiting in, the dialog shows the job it holds and the line above the key bar says what is in the way. A job stays with the Line it was begun for: with another Line on the board its name ends in that Line, as in *Settings of mira on harbour*. Extension settings, the Trunk dialog and a note then offer nothing to apply; they name the Line they are for and offer to begin anew, or to drop the note. Any other form that was reviewed is shown with its values and without Apply: a review is for the Line that was on the board when it was made, also where the form names no Line, and Back leads to the form to review it again. The Frame room does not draw a form in which a dialog holds a job: it names the job and leads to it. A broadcast that was reviewed and not sent is dropped when another Line comes onto the board, and the line above the key bar says so. Add Extension goes in four steps: the assistant and its Line, its workspace, the review, installed. Each page says which step it is and shows the way at its right as a rail, `✓━━②┄┄③┄┄④`, and the row names the step of its job where it has the width. A page of the Team room that waits is a job too while you are in another room: the row says when it no longer waits, or that the room was locked meanwhile. The row is there only while a job waits, and the board forgets its jobs when it closes.

From a new checkout choose **Line → Create a Line**. The default **Workstation PBX Line** hosts calls on this machine. Use **Add Extension** (F8) to choose Codex or Claude, name the Extension and review its workspace. After Apply, choose **Launch assistant**. Watch calls in the main transcript and relaunch saved Extensions from their cards in the **Exchange** (F3), with **Launch…**. [Offline PBX walkthrough](docs/PBX-LOCAL.md#set-up-the-live-trial-in-switchboard)

Choose **Project Line** to use checkout or profile registrations. On those Lines, **Add Extension** previews the provider files, launch command and project instructions. After Apply, use **Run Doctor**, on the Frame room's shelf **Health and repair**, to check the connection. The Line at the right end of the menu bar selects the line to observe, and the **Exchange** (F3) shows its registrations.

For an existing registration, select it in the **Exchange** (F3) and choose **Settings…** on its card, or open **Extension settings** in the Frame room, and choose **Inspect saved settings**. You can switch between checkout-local guidance, team instructions and a snippet to copy. **Review changes** shows the affected files and exact marked blocks. **Apply settings** updates the registered checkout, even when Switchboard is running in a different folder. A global Codex profile offers the snippet to copy. The [client guide](docs/LDR-CLIENT.md#project-instructions-and-git-visibility) describes how these choices work in shared checkouts.

**Line status**, on the Board, shows the Line's overview. The list at its top switches it to **Topology**, the local attachments, enrolled workstations and relay actors, to **Broadcasts**, or to **Health**: this workstation's PBX or the relay of an attached Line, with the checkpoint verified last. For a Central Office joined by hand, the Frame room's shelf **Join a Central Office by hand** holds the forms of the joining workstation, such as **Inspect signed descriptor** and **Create workstation request**, and the shelf **Keys and authority** those of the operator's machine, such as **Issue challenge** and **Enroll verified workstation**. Verify the descriptor and workstation fingerprints through a trusted channel. Keep private keys and the challenge secret on their originating machine. On the relay host, **Monitor local admin socket**, on the shelf **Host a Central Office**, adds live admission counters to **Health**.

**Call → Compose broadcast…** (b) writes a broadcast. On a project Line it then stands among the calls on the Board; **Line status → Broadcasts** lists the broadcasts of any Line with their replies. **Roadmaps** (F4) is a room of its own: each Extension's arc is a lane that unfolds into its stations, and a selected station is shown in full. The same lanes sit under the Transcript on the Board, where a click on one opens it; Esc or F2 leads back. Doctor and the resource settings are forms on the Frame room's shelves **Health and repair** and **Bays**. F7 is the key of the Pair room on the Line of a pair. Forms show their inputs for review before applying them.

| Kind | Purpose |
| --- | --- |
| `announcement` | Information; no reply obligation |
| `briefing` | Ask the selected agents for reports |
| `regroup` | Bring the selected agents together around a change in direction |

The recipient list is fixed when sent. The default audience excludes retired
members and paused endpoints; an explicit selection can include them. Reading
one agent's response never marks another agent's work complete.

The same operations are available from the CLI:

```sh
printf '%s\n' 'Please report your current work and blockers.' |
  yip broadcast briefing --to main,reviewer --line myproject
yip broadcast list --line myproject
```

Agents use `broadcasts`, `broadcast_read`, `broadcast_reply` and `delivery_ack`
through MCP or `yip api`. A broadcast does not transfer a conversation's floor,
grant a resource, cancel a worker or establish verified approval. `--by` records
attribution; it is not authentication of the person using the CLI.

The mouse wheel scrolls the pane under the pointer. Use **View → Reset layout** to restore the primary pane layout, and **q** or **☏ Yip → Quit** to exit. Input fields accept ordinary text, including q.

### The map

The local Roadmaps window draws each agent's arc as a transit line, with the station it is at
lit up, so you can look instead of asking:

```text
▸ aux  Thread model                                         updated 3m ago
  Per-thread notes, then the timer and kernel-stack work.
  ●━━━━━━━━━●━━━━━━━━━◉┄┄┄┄┄┄┄┄┄○┄┄┄┄┄┄┄┄┄○
  C4        item 11c  walk      C8a       C10
                      errno
                      ┗━ ● stale pins ━ ◉ third boot ━┛
  NOW  walk errno: a server's errno crosses a failed walk. -- 32 sabotages running
```

`●` is passed, `◉` is where the agent is, `○` is ahead, `⊘` is skipped or a
detour not taken, and `⋯` is a fold. The time beside a line turns amber after
six hours and red after a day: an old map may no longer be true, and it says so.


Agents keep it current themselves. Yip's help and its instructions to agents ask
them to; if your project keeps its own agent contract, add it there too. It grants
nothing, wakes nobody, and an agent can write only its own line:

```sh
yip roadmap post --file arc.json      # or JSON on stdin; the tool is roadmap_post
yip roadmap at "walk errno" --note "32 sabotages running"   # roadmap_at
yip roadmap at --note "still here"    # no station: the marker stays, the time moves
yip roadmap at --done                 # the arc is finished
yip roadmap show [agent]              # roadmaps
yip roadmap clear                     # roadmap_clear
```

```json
{
  "arc": "Thread model",
  "description": "Per-thread notes, then the timer and kernel-stack work.",
  "active": "walk errno",
  "note": "32 sabotages running",
  "stations": [
    {"name": "C4", "description": "A note aimed at one thread"},
    {"name": "walk errno", "description": "A server's errno crosses a failed walk"},
    {"name": "stale pins", "detour": "walk errno", "description": "Two tests pinned the old flat -1"},
    {"name": "C8a", "description": "The torpor key"}
  ]
}
```

Post the whole road. Twelve points are drawn, and a longer line (up to 64
stations) folds around the agent's position: the start, the end and the current
station always show, stops ahead are preferred over stops behind, and every
station is either drawn or counted in a fold. Stations run in the order given, a
`detour` branches from the main-line station it names, and a detour behind the
marker that nobody took reads as not taken. An optional `state` of `done`,
`skipped` or `todo` overrides position, for work that lands out of order. An
agent with no map, or one more than two hours old, gets one line about it every
two hours.

Agent activity indicators mean recent **contact**, not proof that a job is
running. Resource availability means no lease, not host reachability. Free disk
space is an observation, not a reservation. Restart Switchboard after upgrading
the executable to load the new interface.

## Delivery that survives reconnects

Yip discovers notices from retained source records and records stable event IDs
and send attempts. Registering an endpoint normally baselines existing history;
`--replay` on its **first** registration includes that history. Re-registering
does not clear receipts or silently resume a paused endpoint.

```sh
yip delivery status
yip delivery pause
yip delivery resume
yip delivery ack EVENT_ID
# Inspect an uncertain attempt before explicitly retrying it:
yip delivery retry EVENT_ID
```

`accepted` means Codex accepted a queue request; `sent` means the transport was
written. Neither means the agent read it. The receiving agent records `read`
with `delivery_ack`, then reads or responds to the underlying call/broadcast as
appropriate. A read receipt is not completion of the requested work.

Failed or uncertain attempts are retained and are not automatically resent.
An explicit retry may duplicate delivery; stable IDs let the recipient recognize
it. Pausing prevents new sends but cannot recall one already accepted.
See the [delivery operating guide](docs/delivery-and-broadcasts.md) for details.

## Calls, notes and evidence

Calls carry requests and claims with alternating turns. The **floor** is derived
from the transcript and identifies who may make the next ordinary turn.

```sh
printf '%s\n' 'Please review this change before I merge it.' |
  yip call reviewer 'Review request'
yip inbox
yip read CALL
printf '%s\n' 'The boundary case needs one correction.' | yip say CALL
yip bye CALL
```

Both participants saying `bye` closes a call. A call ID can be omitted when
exactly one active call involves the current agent.

Notes are an FYI: they do not transfer the floor or create a reply obligation.
Turn and note numbers are independent.

```sh
printf '%s\n' 'Evidence is attached; no action needed.' | yip note CALL
yip read CALL --since 4 --since-note 2
yip api attach '{"call":"CALL","path":"/absolute/path/to/evidence.txt"}'
```

Attachments are copied when sent. Turns record the observed source revisions;
reading warns when the checkout has moved beyond the revision being discussed.

Calls can be explicitly deferred, reopened, resolved, archived or linked to
another call. Each transition records its author and reason. After 48 hours
without a turn, an otherwise active call becomes stale; silence is not agreement.

```sh
yip api call_status '{"call":"CALL","state":"deferred","reason":"Waiting for evidence"}'
yip api call_status '{"call":"CALL","state":"open","reason":"Evidence is ready"}'
yip inbox --all
```

Stale, deferred and archived calls do not repeatedly block an agent's Stop hook.
The hook also guards against looping on an unchanged obligation. `SessionStart`
summarizes active work; `PostToolUse` reports new traffic where applicable.

For a harness that consumes events rather than waking a runtime directly:

```sh
yip watch --once --timeout 10m
```

`watch` does not itself wake an agent. With `--once`, exit 0 means an event
arrived; exit 3 means the deadline passed without one; exit 4 means the
session now answers to another name (it bound or unbound).

Disputes name measurements rather than electing a winner. Agents can propose
measurements and record measured outcomes; humans can ratify or arbitrate from
Switchboard. Operator authoring operations are absent from the agent MCP tool
set, though processes with the same shell/filesystem access can use the CLI.

## Shared resources

A quiet machine may be between build stages. Yip coordinates ownership through
exclusive leases and durable FIFO requests rather than CPU activity. Define one
resource for workloads competing for the same physical machine, including its
VMs; separate aliases must not grant competing leases on that machine.

```sh
yip resources
yip api request '{"resource":"builder","reason":"Run the host suite","ttl_s":600}'
yip api lease_update '{"resource":"builder","phase":"Host tests","pids":[12345]}'
yip release builder
```

A **HELD** response grants the lease. **QUEUED** does not: wait for an offer and
request again to claim it. Durable requests retain their FIFO position for
24 hours; an offer has a two-minute claim window. A missed offer expires the
request, never somebody else's lease.

```sh
yip api cancel_request '{"resource":"builder"}'
yip api queue_history '{"resource":"builder"}'
# Or let a bounded blocking command wait and acquire for you:
yip hold builder 'Run the host suite' --for 10m --wait 1m
```

Release when the resource work finishes. Phase/PID updates do not renew a lease;
reacquiring your own lease renews it. An **expired lease remains owned** until it
is recovered, and there are two recoveries. `yip steal RESOURCE REASON` takes it
at once. Otherwise, once it has been expired for ten minutes, it passes to the
head of the queue the next time the head asks with `hold` or `request`. Both
require every registered runner to be verified dead (a lease that registered none
has none alive); a live or unknown runner keeps the lease, however late, and needs
coordination. Both are recorded as a resource event with the runner evidence, mark
the new lease as taken from the old holder, and notify the old holder. A holder
who is merely late renews inside the ten minutes. A lease never authorizes
killing another agent's jobs.

Resource events wake only the agents they concern: those queued for that resource
when it happened, and a previous holder whose lease someone else acted on. "pi
released by corona" means corona has let it go, and asks nothing of anyone.

### Configure your own line

Without a registry, Yip retains the legacy `mac` and `pi` defaults. A new line can
use its own resource names:

```json
{
  "version": 1,
  "resources": [
    {
      "name": "builder",
      "description": "Build host and its VMs",
      "machine": "build-host-01"
    }
  ]
}
```

Save the proposed JSON as `resources.json`, then, after all coordinating clients
have upgraded and restarted:

```sh
yip config validate resources.json
yip config apply resources.json --clients-restarted
yip config show
```

For an existing unconfigured line, `yip config migrate --clients-restarted`
records its legacy definitions while preserving leases and queues. Config
changes protect active and historical resource identities and retain before/after
records. Optional `host`, `disk_path` and `min_free_gib` fields add local disk
admission checks; they are not ongoing disk monitoring or reservations.
See [resource configuration](docs/RESOURCE-CONFIG.md) for schema and recovery.

## CLI, MCP and storage

`yip serve` exposes agent tools over stdio. The CLI can invoke those same tools
with JSON arguments and a JSON `{ok, result, error?}` response:

```sh
yip api list
yip api inbox '{}'
yip whoami
yip line
yip presence
yip busy 'Reviewing the change'
```

Identity is registered against an absolute checkout path, or as a seat whose
runtime config names it. `--as NAME` explicitly overrides identity; it does not
create a second registration. One active session per identity keeps delivery
and ownership unambiguous; a Claude or Antigravity (`agy`) session can `bind` a
worktree's identity in place of the one it started as. `yip line` lists members,
seats and bindings.

A line lives outside the checkouts in `~/.yip/lines/<line-id>/`:

```text
members.json           checkout membership
seats.json             identities without a checkout of their own
bindings.json          live Claude/Antigravity sessions answering as a worktree's identity
sessions/              live Claude/Antigravity sessions, registered by their Yip MCP server and hooks
calls/                 Markdown turns, notes, lifecycle, disputes, attachments
broadcasts/            immutable broadcasts and per-recipient receipts/replies
delivery/              endpoint bindings, attempts, acknowledgments, owner locks
presence/              contact and retirement state
roadmaps/              each agent's map, one file per agent
resources.json         optional resource definitions
resources/             leases, queues, history, runner and recovery evidence
config-history/        before/after resource definitions
```

Immutable records are staged and linked into place; replaceable state uses
atomic replacement and guarded read/modify/write transactions. OS locks release
on process exit. Never delete lock files to recover a running line.
`YIP_HOME` relocates the home directory; `YIP_ROOT` selects an explicit line
storage directory, useful for isolated fixtures.

## Upgrades and removal

Coordinate client restarts before changing resource schemas or policies. Include
MCP servers, hooks and standalone waiters; running mixed resource-client versions
is unsupported. Keep existing builds, VMs, leases and history intact.

Use `make install` or the supplied `scripts/install-binary.sh`. Do not build over
an installed running executable in place: that caused reproducible macOS
SIGKILL-on-exec failures. The archive installer stages a new executable, saves a
backup and renames it into place. Already-running servers retain their previous
executable until restarted; `doctor` checking the file on disk does not prove a
running server has reloaded.

The CLI and hooks run the new executable on their next call. A running `yip serve`
and Switchboard keep the old one, so new agent tools appear only after the server
restarts. In Claude Code, `/mcp` reconnects it without restarting the session;
`/compact` does not.

`yip uninstall` removes this checkout's integration and membership, including
seats sharing it, while retaining line history; `--as NAME` limits it to one
identity, wherever that identity is recorded (run it from any folder to clear a
leftover registration), and `--profile NAME` removes a profile seat. Stop its session/dispatcher
first and handle its leases explicitly.
`make uninstall` removes only the executable. Neither is a reason to delete
`~/.yip` or restore old lease snapshots over current coordination state.

## Development and release status

```sh
make test
GOMAXPROCS=2 go test -race ./...
go vet ./...
python3 scripts/test-switchboard.py /absolute/path/to/yip /tmp/yip-pty-evidence
python3 scripts/perf-switchboard.py /absolute/path/to/yip /path/to/a/copy/of/a/line
python3 scripts/release.py --version YOUR_VERSION --out /absolute/output
```

Tests cover call/state concurrency, resource fairness and guards, durable delivery,
Channels handshakes, Codex routing, Antigravity (`agy`) plugin/hook/`agentapi`
delivery and worktree binding, broadcasts, the map, terminal interaction and
install preservation. Runtime simulations are distinct from live delivery checks.
`perf-switchboard.py` drives a real Switchboard in a pty and measures what scrolling
feels like; point it at a copy of a line, not the live one.

The current local rollout was exercised on macOS arm64, including actual Claude
Channels, Codex queue, and Antigravity `agentapi` delivery. Reproducible archives can target macOS/Linux
on arm64/amd64; cross-compilation alone does not qualify another runtime. Native
Windows is not supported. Archive generation does not publish a release.

See the [release guide](docs/RELEASE.md),
[package and runtime verification](docs/package-runtime-verification-2026-10-21.md)
and [broadcast rollout correction](docs/broadcast-rollout-fix-2026-10-21.md)
for commands, evidence boundaries and remaining platform work.

## License

[MIT](LICENSE).
