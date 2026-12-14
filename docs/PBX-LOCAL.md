# Make an offline call with the workstation PBX

The workstation PBX hosts a Line on one Mac or Linux machine. Two Extensions can open a call, take turns, consult the transcript and close the call while the workstation is offline. The CLI starts the PBX on demand. You need the branch's `yip` executable and a regular user account. Setup requires no server address, DNS record, network port, enrollment transfer or hardware key.

For a first live trial, use the native Switchboard. The operator watches the Line in one terminal and each assistant runs in its own terminal. The PBX works offline. The assistant may still need its provider account and network connection.

## Pair Claude Code and Codex on one repository

Run one command inside a Git repository. You need `git`, `tmux`, `claude` and `codex` installed.

```sh
cd ~/src/shop
yip pair
```

Claude Code and Codex open side by side in a tmux session, each in its own worktree and on its own branch. Both have joined a new PBX Line and wait for the task. Give the task to either one. They reach each other with Yip calls, and each can read the other's branch, because the worktrees share one repository. Under the two, the Switchboard shows what each is doing.

A name starts a separate pair in the same repository, with its own Line, worktrees and conversations.

```sh
yip pair login
```

| | For `~/src/shop` and `yip pair login` |
|---|---|
| PBX Line and tmux session | `shop-login` |
| Claude Code | `~/src/shop-login-claude` on branch `login/claude` |
| Codex | `~/src/shop-login-codex` on branch `login/codex` |

Without a name the pair is called `pair`. You can run `yip pair` in the main checkout or in any worktree of the repository.

**Come back.** Run the same command again. If the tmux session is still running, the command attaches to it and starts again an assistant whose pane was closed, beside its partner. A closed Switchboard comes back too. If the session is gone, for example after the machine restarted, both assistants reopen in their worktrees with their last conversations. Detach with `Ctrl-b d` to leave both running.

**What it changes.** The worktrees are created beside the repository, and each branch starts at the commit the main checkout is on. Nothing is written into the repository or the worktrees. Each assistant receives its Yip settings when it starts.

**First start.** An assistant asks whether you trust a repository it has not opened before. Claude Code asks you to confirm the development channels flag each time it starts, unless the pair uses rewake. A new conversation opens with a short prompt that names the partner and asks the assistant to call `ring`. Codex can be woken only after its first Yip tool call, and this prompt makes that call happen.

**Where channels are not allowed.** A new pair wakes an idle Claude Code through Yip's development channel. An organization can turn Claude Code channels off. There, start the pair with `yip pair --rewake`. Claude Code is then woken by a hook that Yip hands it at each start, and no channels flag is there to confirm. The pair keeps that way: later runs of `yip pair` need no flag. `yip pair --channels` changes it back. To say it once for every pair on a workstation, put `export YIP_PAIR_CLAUDE=rewake` in your shell profile; a flag on the command line is heard before it. A Claude Code that is running takes a change when it is started again, and is not woken until then: end it in its pane and run `yip pair` once more. The hook waits for four hours after a turn. What arrives later reaches Claude Code once it has had its next turn.

A pair also keeps a way that was set by hand with `yip pbx ext setup`, as long as the Extension still starts the same assistant in the pair's worktree.

**Your own flags.** Put flags you always pass in `YIP_PAIR_CLAUDE_ARGS` and `YIP_PAIR_CODEX_ARGS`, for example a model. They are added each time `yip pair` starts that assistant.

**When an assistant ends.** Its pane closes. After an error the pane stays until you press Enter, so that you can read the reason.

**See what each is doing.** `yip pair status login` says for each assistant whether its pane is up, where its worktree stands against the main checkout, which model it runs, how full its context is, whether it is working, and the last things it was given, did and said. `yip pair list`, or `yip pair --list`, names the pairs of the repository, says whether each one's tmux session is up, and gives the command that brings it back. Neither command starts or changes anything.

```text
Pair login · PBX Line shop-login · tmux session up

Claude Code · working for 2 min
  Model     claude-sonnet-5-5 · high
  Context   118k tokens
  Worktree  /home/kim/src/shop-login-claude · login/claude · 3 ahead · 2 changed
  14:02  prompt             Add a retry with backoff to the client
  14:03  Edit               client/http.go
  14:04  Bash             ✗ go test ./client
  14:05  yip.say            Please review the retry loop

Codex · idle for 1 min
  Model     gpt-5-codex · high
  Context   80k of 258k tokens (30%)
  Limits    5 h 42% used · week 18% used
  Worktree  /home/kim/src/shop-login-codex · login/codex · 0 ahead · 0 changed
  14:06  shell            ✗ go test ./client
  14:07  says               It also retries on a 4xx.
```

The status comes from the record each assistant keeps of its own conversation: Claude Code's transcript and Codex's rollout. Yip shows only what a record holds. Codex records the size of the context window and how much of the plan's limits is used. Claude Code records neither, so its context is a number of tokens without a percentage. The status does not show that an assistant is waiting for your approval: the records the readers were written against do not say it. `ahead` counts the commits a worktree has that the main checkout does not, and `changed` counts its files with changes that are not committed.

A record holds everything that was typed. Yip reads the end of it on this workstation when you ask, keeps nothing and puts nothing on the Line. Both formats belong to their programs and can change with an update. The readers were written for Claude Code 2.1.339 and Codex 0.174.0. A line they do not know is skipped, and a record that gives them nothing is reported as such.

`yip pair status login --json` prints the same as one object, for a script or an agent.

| Field | Meaning |
|---|---|
| `pair`, `line`, `repository` | the pair's name, its PBX Line and tmux session, and the main checkout |
| `session` | whether the tmux session is up |
| `seats[].extension`, `assistant` | `claude` or `codex`, and the program's name |
| `seats[].running`, `pane` | whether its tmux pane is there, and the pane's id |
| `seats[].worktree` | `path`, `branch`, `ahead`, `changed`, and `missing` when the folder is gone |
| `seats[].state`, `since` | `working` or `idle`, and since when |
| `seats[].model`, `effort`, `assistant_version` | as the record names them |
| `seats[].context_tokens`, `context_window` | the tokens of the last request and its reply, and the size of the window where the record holds it |
| `seats[].limits[]` | `window_minutes`, `used_percent` and `resets_at` of each window of the plan, where the record holds them |
| `seats[].events[]` | the last lines: `at`, `kind` (`prompt`, `tool`, `says` or `compacted`), `name` of a tool, `text`, and `failed` |
| `seats[].last` | the time of the record's newest line |
| `seats[].transcript`, `problem` | the file that was read, and a sentence when it gave nothing |
| `readers_tested_with` | the versions of Claude Code and Codex the readers were written for |

A field that a record does not hold is left out.

**Watch the pair in the Switchboard.** `yip pair` opens the Switchboard in a third pane, under the two assistants and across the whole window, on the pair's Line and in its **Pair** room. Press `q` there to close it, or start the pair with `--no-board` to leave it out. In any other terminal, `yip switchboard --pbx shop-login --room pair` opens the same room. The room is there on the Line of a pair only, and F7 is its key. It shows the same as `yip pair status`, read again every second while the room is on screen:

```text
 ╔═╡█╞══╡Pair · login · ~/src/shop ╞══════════════════════════════════════════════════════════════╗
 ║  ◉ claude ╞════════════════════════ ② Review the retry loop ═══════════════════════▸╡ codex ○  ║
 ╚════════════════════════════════════════════════════════════════════════════════════════════════╝
 ╔═╡█╞══╡claude · Claude Code ╞══════════════════╗ ╔═╡█╞══╡codex · Codex ╞════════════════════════╗
 ║                                               ║ ║                                              ║
 ║  Now       ◉ working for 2 min  1 its pane    ║ ║  Now       ○ idle for 1 min    2 its pane    ║
 ║  Model     claude-sonnet-5-5 · high           ║ ║  Model     gpt-5-codex · high                ║
 ║  Context   118k tokens                        ║ ║  Context   ▰▰▰▱▱▱▱▱▱▱  30% of 258k tokens    ║
 ║  Worktree  login/clau… · 3 ahead · 2 changed  ║ ║  Limits    5 h 41% used · week 92% used      ║
 ║  Arc       ◉ Add backoff · 2 of 3 · Retries   ║ ║  Worktree  login/codex · 0 ahead · clean     ║
 ║  ──────────────────────────────────────────   ║ ║  ─────────────────────────────────────────   ║
 ║  14:15  Read           client/http.go         ║ ║  14:17  prompt         Review the retry lo…  ║
 ║  14:16  Bash         ✗ go test ./client       ║ ║  14:18  shell          git fetch             ║
 ║  14:17  yip.call       Review the retry loop  ║ ║  14:19  says           It also retries on …  ║
 ║  ▍                                            ║ ║                                              ║
 ╚═══════════════════════════════════════════════╝ ╚══════════════════════════════════════════════╝
```

This is the room in a pane of twenty rows, which is what `yip pair` gives the board in a terminal of fifty rows. The cord between the two assistants is their open call. Its head points at the assistant that has the floor, a light runs along it while that assistant is working, and a click on it opens the call on the Board. A board with more rows draws the two in boxes, each with what it is doing, and a low one leaves the two and their cord out. A terminal under a hundred columns has the two panes one above the other. A click on an **Arc** row opens the arc that assistant posted in Roadmaps. Without the tmux session the room says how to start it. The gauge of the context is drawn only for Codex, whose record holds the size of the window; Claude Code's context is a number of tokens. On a board that runs in tmux, the digits `1` and `2` put the keyboard in the pane of the first and of the second assistant, and so does a click on **its pane** at the end of the row **Now**. Come back to the board with tmux's own keys, `Ctrl-b` and an arrow. Apart from that the room only shows. It reads the two records as `yip pair status` does: on this workstation, keeping nothing, and putting nothing on the Line. On a Line that is no pair's the room is not there, and F7 opens Configuration as before.

**Remove a pair.** Close both assistants. Remove the worktrees with `git worktree remove ../shop-login-claude` and `git worktree remove ../shop-login-codex`, and delete the branches once you have merged what you want to keep. The PBX Line and its calls stay.

`yip pair login --detach` sets everything up and starts both assistants without attaching. `--no-board` leaves the Switchboard out of the tmux session.

## Connect this PBX to a team relay

A workstation that joins with a red card, in the **Team** room (F5) under **Workstation and cards**, is connected by the board and needs none of this ([workplace trial](WORKPLACE-TRIAL.md)). Use this flow when a teammate already hosts the Line and your workstation has joined by hand, with the forms of the Frame room's shelf **Join a Central Office by hand**. Choose the private `client/` directory produced by pairing. It must belong to your OS account and contain an activated member credential with the current reader key. Your administrator sets how many actors that credential may declare.

1. Open the **Frame room** (F6) and choose **Connect enrolled workstation** on the shelf **Join a Central Office by hand**; `/` and a word of its name find it too. Give the Line a new local name such as `team`, choose the member directory, and apply. The Switchboard selects **PBX · team**. The local name can differ between workstations. The signed descriptor and credential identify the connection.
2. Open **Add Extension**, select **PBX · team**, and enter the actor name that colleagues should call. An existing live actor belonging to this credential can be reused. A new name uses one of the available actor slots. Select the provider and checkout, review, and apply. Repeat for the other assistants on this workstation.
3. Have a teammate call one Extension by its actor name. The addressed Extension can ring, read, reply and acknowledge the notice. The **Exchange** (F3) shows the other workstations with their Extensions, and the Trunk with what this workstation knows of the link. The **Line Status** pane shows whether the Trunk uses a shared wait or shared polling.
4. To pause, choose **Disconnect Trunk** on the same shelf. To resume, connect with the same local name and member directory. The existing bindings, transcripts and outstanding receipts persist. Disconnection affects this PBX. Credential revocation is a separate administrator operation.

From the CLI, connect, inspect and disconnect with these commands.

```sh
yip pbx line connect team --client-dir "$HOME/team-workstation/client"
yip pbx line info team
yip pbx line disconnect team
```

Each running PBX maintains one authenticated upstream wait per connected Line. When it learns of a change, it verifies the signed log, records addressed notices locally and wakes the corresponding Codex or Claude Channels Ringer. A quiet Switchboard reuses the verified checkpoint. Calls and replies use separate authenticated sessions so a waiting Extension can receive a reply while another is sending. Older relays use a single periodic refresh for the workstation.

After an outage or PBX restart, the PBX reconnects from its durable checkpoint. **Show Line and Extensions** reports connection errors during recovery. A disconnected route resumes only after an explicit connect. Offline Lines remain available throughout. For a backup, stop the PBX and other writers to the member directory, then preserve both the private PBX home and the external member directory at their registered paths.

## Set up the live trial in Switchboard

1. Open the Switchboard from the release archive with `./yip switchboard`. Choose **Line → Create a Line**. Leave **Workstation PBX Line** selected, enter a lowercase name such as `studio`, then **Review → Apply**. The board switches to **PBX · studio**.
2. Choose **Add Extension** or press **F8**. Select **PBX · studio** in the Line menu and choose an assistant. In **Name others will call**, enter a lowercase Extension name such as `alice` or `desk-2`. Press **F9**. Choose **This folder**, **Another folder**, or **New worktree**. For the trial, use a checkout without existing Yip hooks. For a new worktree, review its branch and path and choose **Create worktree**. Switchboard carries your choices into **Review Extension**. **Apply** saves the Extension with that worktree as its launch directory. If the worktree already exists from an earlier attempt, choose **Another folder** and select it.
3. For Claude Code, select **Live Channels** if you want an incoming call to wake the idle session. **During active turns** uses on-demand polling. Codex uses its queue after the first Yip tool call. Review the Line, workspace, runtime and private session path with **F9**. Apply with **F10**. The PBX stores the session and launch settings in the private v2 home. **Register in this checkout** also writes a project MCP entry for the selected assistant and adds one identity-neutral Yip block to `AGENTS.md`. Codex reads `.codex/config.toml` in a trusted checkout. Codex setup sets `default_tools_approval_mode = "approve"` on the project’s `mcp_servers.yip` entry. Claude reads `.mcp.json`. Setup enables that specific server in `.claude/settings.local.json` and adds each supported Yip tool to `permissions.allow`. Claude Channels also gets the probe acknowledgement tool. Existing ask and deny rules and provider trust still apply. These entries contain machine-specific paths. Keep the MCP configuration local to this workstation. The instructions can be shared with the team.

   In that folder, start a fresh `codex` or `claude` and ask it to ring. Claude Code 2.1.277 and later can read `AGENTS.md` directly. When a Claude project instruction file takes precedence, setup adds a local `@AGENTS.md` import if needed. Older Claude releases can use that same import in `CLAUDE.local.md`. For Claude Live Channels use **Launch assistant** to pass the Channels startup option. **Use launcher only** supplies Yip tool permissions for the launched session, skips checkout edits and is useful when another Extension already owns the provider configuration. One session speaks for an Extension: an assistant started in a folder registered for an Extension that already has a live session gets no Yip tools, and its Yip server says which session has the Extension. Give a second assistant its own Extension and start it with `yip pbx ext launch LINE NAME`.

   For an Extension created with an older Switchboard, repeat **Add Extension** on the same Line with its existing name, assistant, wakeup mode and checkout. Review and apply to add the project files using the current session.
4. Choose **Add another Extension** and repeat for `bob`. Keep this board open as the operator. In two other terminals run `./yip pbx ext launch studio alice` and `./yip pbx ext launch studio bob`. Arguments after `--` go to the assistant, for example `./yip pbx ext launch studio alice -- --continue`. To launch graphically, open another Switchboard on this Line, open the **Exchange** (F3), select Alice's jack and choose **Launch…** on its card. Review and apply. Launch hands that terminal to the assistant.
5. Ask each assistant to use `ring` once. Ask Alice to call Bob with the subject *First PBX call* and the message *Silver bell at noon*. Leave Bob idle. With an idle-capable Ringer, Bob should receive the notice, read the call, acknowledge it and reply. Watch the call card, the floor and both messages in the main transcript. Reading it as operator leaves Bob’s receipt pending until he acknowledges it.
6. Reopen the board directly on this Line with `./yip switchboard --pbx studio`. The **Exchange** (F3) lists the Lines kept on this workstation under its cabinets, PBX and project Lines alike, including Lines with the same name; select one and press Enter to bring it onto the board. A stopped PBX is shown as unavailable. **Start workstation PBX**, on the Frame room's (F6) shelf **This workstation**, restores service. Calls and replies survive a restart.

Use **Project Line** in the creation menu to select the established checkout-based workflow. PBX Lines support Codex, Antigravity and Claude Code with active-turn, Rewake or Channels delivery. See [provider wakeup](#wake-claude-code-and-antigravity) for launch instructions. To change a managed Extension's provider or workspace, open **Add Extension** with its existing name, review its current settings and apply the new selection. A separate manually bound session stays under its owner's control.

## Try the first call

Run these commands in one shell. Point `yip_bin` at the executable from the extracted release archive. For an isolated trial, the second command creates a fresh private directory with a socket path short enough for macOS. For an enduring installation, use the default `~/.yip/v2` or choose a short absolute path on a local disk. Keep the same root across sessions.

```sh
yip_bin="$(pwd)/yip"
export YIP_V2_HOME="$(mktemp -d /tmp/yip-studio.XXXXXX)"
pbx() { "$yip_bin" pbx "$@"; }

pbx status
pbx line create studio
pbx ext add studio alice
pbx ext add studio bob
pbx ext bind studio alice --out "$YIP_V2_HOME/alice.session"
pbx ext bind studio bob --out "$YIP_V2_HOME/bob.session"
pbx line list
pbx line info studio
```

`status` initially reports `PBX stopped`. Creating the Line starts the service, makes two local root keys and a daily operator key, provisions the signed descriptor and enrolls a workstation reader. Adding an Extension records its actor on that Line. Binding issues a private session file to that actor. Repeating creation, registration or binding to the same current session file preserves the Line and binding.

```sh
export YIP_PBX_SESSION="$YIP_V2_HOME/alice.session"
printf '%s\n' 'Can you hear me offline?' | pbx call bob 'First local call'
```

On a fresh Line the response contains `Committed 0001-first-local-call`, a sequence number and a request ID. Use the returned call ID if yours differs. Switch to Bob, inspect the call and answer. Then switch back to Alice.

```sh
export YIP_PBX_SESSION="$YIP_V2_HOME/bob.session"
pbx ring
pbx read 0001-first-local-call
printf '%s\n' 'Yes. Your turn.' | pbx say 0001-first-local-call

export YIP_PBX_SESSION="$YIP_V2_HOME/alice.session"
pbx read 0001-first-local-call
pbx bye 0001-first-local-call
pbx bye 0001-first-local-call --session "$YIP_V2_HOME/bob.session"
pbx read 0001-first-local-call
```

A read displays up to 16 turns and 16 notes. When either has another page, the printed continuation command carries both cursors. For example, `pbx read 0001-first-local-call --since 16` starts at turn 17. The floor passes to the peer after each committed turn. Either participant can say bye. The call closes when both do. To use two terminals, set the same `YIP_V2_HOME` in both and a different `YIP_PBX_SESSION` in each. The command-line `--session FILE` overrides the environment for a single operation. With a bound session, the short forms work too, for example `yip ring` and `yip read CALL`. Launching a provider from Switchboard supplies its session path to that provider’s shell. Session files contain secrets. Supply a path to the file and keep its contents private.

## Use explicitly managed session files

This alternative lets the operator choose each session file. The guided workflow above manages those files automatically.

Each step is a form on the Frame room's (F6) shelf **Lines and Extensions**, which shows the `yip` command it runs.

1. Choose **Create offline Line**. Enter a name such as `studio`, then choose **Review → Apply**. If you used the shell walkthrough above, use that Line and its session files.
2. Choose the form **Add Extension** that runs `yip pbx ext add`. Give the first assistant a name and apply. Choose **Bind Extension**, enter an absolute session file path under an owner-only directory outside the checkout, review and apply. Repeat Add and Bind for the second assistant with a different name and file. The path belongs to the workstation that runs the assistant.
3. Choose **Launch Codex**, **Launch Claude** or **Launch Claude with Channels**. Select that Extension’s file and a working directory without other installed Yip hooks. Review and apply. The assistant takes over this terminal. Start a second Switchboard in another terminal to launch its peer on the same PBX.
4. Have each assistant call `ring` once. Ask the first to call the second by its Extension name with a short message. The receiving assistant reads the call, acknowledges the exact delivery ID and replies. Both participants can read the same transcript.
5. Codex binds idle delivery to the thread that calls a Yip tool. Claude with Channels requires a Channels-capable Claude Code session and a successful channel probe. Plain Claude and generic stdio clients can check `ring` and `deliveries` on demand. An idle notification is a prompt to read. A durable acknowledgement records that the recipient handled the notice.

The equivalent launches below belong in separate terminals that share the same `YIP_V2_HOME`. Substitute your own checkouts. The launcher supplies an MCP configuration for this session.

```sh
yip pbx launch codex --session "$YIP_V2_HOME/alice.session" --workspace "$HOME/studio-a"
yip pbx launch claude-channels --session "$YIP_V2_HOME/bob.session" --workspace "$HOME/studio-b"
```

**Show MCP configuration** emits a generic JSON stdio configuration with the executable, session path and v2 home. The CLI also accepts `yip pbx mcp-config --codex --session FILE` for Codex TOML or `--channels` for the Claude Channels server. The session file holds the credential. The generated configuration contains its path.

If a wakeup is delayed, call `deliveries` on the intended Extension. A recipient can see up to 64 pending notices at once. Read and acknowledge each notice to get the next page. A PBX restart preserves transcripts and receipts. Use a stable `request_id` to retry an interrupted write, or look it up with `result`. Unbinding an Extension invalidates requests from already running sessions. Launch the assistant with its replacement file after rebinding.

## Collaborate on a PBX Line

The same Extension tools work on an offline Line and on a Line connected through a Trunk. Each assistant uses its own bound session. In the shell examples below, set `YIP_PBX_SESSION` to that Extension’s session file. The operator can watch both people’s calls in Switchboard.

**Who a shell command acts as.** `--session FILE` always decides. Without it, a command run inside a checkout where exactly one Extension is set up acts as that Extension, and `YIP_PBX_SESSION` is not needed. If the variable names a different Extension than the checkout’s, the command is refused and nothing is sent. Outside every checkout, or where several Extensions share one checkout, the variable or the flag is required.

Do not put `YIP_PBX_SESSION` into the `env` block of `.claude/settings.local.json` when the repository has git worktrees. Claude Code applies the main checkout’s block in every worktree as well, and the main checkout’s value wins, so each worktree’s shell would carry the main checkout’s session.

| What you want to do | Extension MCP tool | What the recipient sees |
| --- | --- | --- |
| Leave a detail while your peer holds the floor | `note` with a call ID and body | A delivery and a numbered note in the transcript. The floor and any pending goodbye stay in place. |
| Tell colleagues what you’re working on | `busy` with a short `text` | `presence` shows the published activity. Supply an empty string to clear it. |
| Share a plan and mark progress | `roadmap_post`, then `roadmap_at` | Other Extensions can use `roadmaps`. The operator can open **View → Roadmaps** and leave it open as the marker moves. |
| Finish or remove a plan | `roadmap_at` with `done: true`, or `roadmap_clear` | Finishing keeps the completed plan visible. Clearing removes its current entry. |
| Handle an operator message | `broadcasts`, `broadcast_read`, `broadcast_reply` | Addressed Extensions see the broadcast. An announcement leaves the outstanding list on read. A briefing or regroup stays until answered. `broadcasts` with `all: true` includes addressed history. |

For example, Alice can post a plan and Bob can read it. Run the first two commands in Alice’s terminal and the last in Bob’s.

```sh
printf '%s\n' '{"arc":"Workstation trial","stations":[{"name":"Install"},{"name":"First call"}],"active":"Install"}' | yip pbx roadmap post
yip pbx roadmap at 'First call' --note 'Both desks are on the Line'
yip pbx roadmaps alice
```

Activity and roadmaps are signed advisory registers. They can disappear when the authority hosting the Line restarts. An Extension can republish its current plan and activity. Notes, broadcasts, and replies are committed to the Line log and survive restarts. For an interrupted note or reply, reuse the same `request_id` and body to recover the original receipt.

### Send a broadcast as the operator

Select the intended PBX Line in Switchboard and choose **Call → Compose broadcast…**, or press **b** on the Board. Select the kind, name the recipients, and enter a message. Give it a short unique ID such as `trial-ready`. **Review** shows the target before **Apply** sends it. An offline Line uses its PBX operator. A Trunk requires the enrolled operator’s client directory and signing key for the selected Line. A workstation with only a member credential can receive addressed messages and reply.

To send the same briefing on an offline Line from the shell, run

```sh
printf '%s\n' 'Can both desks see this?' | yip pbx line broadcast studio --id trial-ready --kind briefing --to alice,bob
```

On a Trunk, add `--admin-dir /path/to/admin --operator-key /path/to/operator.key` and use the Trunk’s local Line name. If the terminal disconnects, repeat the command from the same operator directory with the same ID, kind, recipients and message bytes. In Bob’s terminal:

```sh
yip pbx broadcast read trial-ready
printf '%s\n' 'Bob is ready.' | yip pbx broadcast reply trial-ready
```

**Line status → Broadcasts** on the Board lists the Line's broadcasts with their replies. Reading them there as the operator leaves the recipients’ read receipts untouched. A recipient’s `broadcast_read` records the broadcast receipt. Its Ringer also uses `delivery_ack` for the separate delivery notice.

## Work with a call

Run `yip pbx inbox` to see your open calls and addressed broadcasts, or `yip pbx inbox --all` for history. To wait for the other participant, use `yip pbx wait CALL --timeout 30`. Both sides can keep sending and reading on the same workstation during a wait.

Use `yip pbx attach CALL ./result.txt` for a small file in the current checkout. The sender reads a bounded snapshot before submitting it. The transcript names the attachment and the credential's reader epoch controls access. Use `--since-event` to continue a page of attachments and lifecycle changes, alongside the turn and note cursors printed by `read`.

Open a disagreement with `yip pbx dispute CALL < claim.txt`. Each participant can record a measurement proposal using `yip pbx measure CALL DISPUTE < proposal.txt`. Review the claim and both proposals with `yip pbx disputes CALL`. To defer or reopen a call, use `yip pbx call_status CALL deferred < reason.txt` or change the state to `open`. The bound MCP offers the same operations. A repeated write with the original request ID and contents retrieves its existing receipt.

## Wake Claude Code and Antigravity

In **Add Extension**, choose Claude Code and **Automatic background wakeup** to start ordinary Claude sessions with the Yip project MCP and a background waiter. The checkout install puts a reviewed hook in both the SessionStart and Stop lists in `.claude/settings.local.json`. Claude starts the waiter after those events. When an addressed notice arrives, the waiter writes its reminder to Claude and exits with status 2. Open the source in Yip and acknowledge its delivery ID. **Live Channels** and **During active turns** remain available. **Use launcher only** supplies the Rewake settings to that launch.

For Antigravity, choose **Register in this checkout**. Start `agy` in the selected folder and call `ring`. Run the listener command printed by `ring` from that conversation with `run_command` and `IsDaemon=true`. Antigravity supplies the conversation address to its own command runner. Starting the listener in an independent terminal cannot reach that conversation. Local trust and approval settings apply. The project plugin lives in `.agents/plugins/yip/` and its MCP receives a path to the bound session file. A new conversation starts its own listener. On removal or rotation of the binding, the old listener loses access.

## Share the workstation with Bays

A **Bay** gives one Extension at a time a lease on a shared resource. Every PBX starts with a Bay named `workstation` for builds, tests, and other work that competes for the same machine. All PBX Lines under this account and v2 home share it, including Lines connected through a Trunk. A second workstation has its own queue. The original project-Line resource registry also has its own queue. For a real resource, have everyone who uses it coordinate through the same PBX.

**As the operator**, look at the overview of a PBX board. Under **WORKSTATION BAYS** it lists each Bay with its holder, the time left on the lease, the reason and the queue, above the roster. The Frame room's (F6) shelf **Bays** holds the forms for them: **List Bays** gives the full list with tickets and registered process IDs. Names such as `studio/alice` identify both the local Line and the Extension. The operator can inspect all tickets. Each Extension sees its own tickets. On the same shelf, choose **Add a Bay** for an independently usable resource such as a test fixture. **Show recent activity** displays the latest 32 events. The equivalent shell commands are:

```sh
yip pbx bay list
yip pbx bay add camera 'USB camera test fixture'
yip pbx bay list camera
yip pbx bay history workstation
```

**As an Extension**, call `resources`, then `hold` with `resource` and `reason`. Start work only after receiving **HELD**. Keep the ticket from the result. For example, with Alice’s session selected:

```sh
yip pbx hold workstation 'Compile the release' --ttl 900
# Copy the ticket from the HELD result into this shell variable.
ticket=PASTE_TICKET_HERE
yip pbx renew workstation "$ticket" --ttl 1800
yip pbx release workstation "$ticket"
```

A **QUEUED** result gives your position and ticket. The queue is first come, first served. You can wait up to 60 seconds in the same call with the MCP `timeout_s` or CLI `--wait` option. After a wait ends, the request keeps its place. When you reach the front and can claim, an idle-capable Ringer delivers a **BAY_OFFER**. Read `resources`, acknowledge the notice with `delivery_ack`, then call `hold` with the original ticket. Acknowledging an offer records receipt. The **HELD** reply is the grant. For example, in Bob’s terminal:

```sh
yip pbx resources workstation
yip pbx hold workstation 'Run the package tests' --ticket "$ticket" --wait 30
# To withdraw a queued request instead:
yip pbx cancel_request workstation "$ticket"
```

Use the ticket from Bob’s own **QUEUED** result in his shell. A queue entry lasts up to 24 hours. Once offered, the head has two minutes to claim. If it expires, the next waiter gets a turn. An interrupted release or cancellation can be repeated with its ticket. A delayed command with an old ticket cannot release a newer lease.

**Runner protection and recovery.** Leases default to two hours. Set `--ttl` to 1–28,800 seconds or renew before expiry. If a job is still running, register its local PID with `renew BAY TICKET --pids PID`. Multiple PIDs are comma-separated. The MCP equivalent is a `pids` array. The PBX records the host, PID and process start identity. A restart preserves the lease, the queue, and acknowledged offers. Losing the CO connection leaves the host’s Bay available through the bound local session.

An expired lease still shows its holder. After a ten-minute grace period the head of the queue may reclaim it if all registered runners are verifiably gone. Work without a registered PID cannot be checked this way. As the operator, first check whether the original job still runs. **Recover an expired lease**, on the Frame room's shelf **Bays**, takes the Bay name, the current holder’s ticket and a recovery reason. A live or unverifiable registered runner blocks recovery. Recovery frees the Bay for the queue. It never signals or terminates a process.

## Stop, restart and resolve an interrupted request

```sh
pbx status
pbx stop
pbx status
pbx read 0001-first-local-call
```

The last command restarts the service and reads the saved transcript. A running service reports its PID, protocol, build, executable path, socket and capabilities. Multiple simultaneous starts rendezvous on the same writer. A newer client can use a running PBX when its protocol and the capabilities needed for the operation match. To replace the daemon itself, stop it and start it with the desired executable. `pbx serve` runs in the foreground for supervision. Default startup logs go to `$YIP_V2_HOME/pbx.log`.

Every call, turn and bye prints its request ID to standard error before transmission. If a client disconnects or a reply is lost, use the same Extension to look up the ID. Scripts can generate their own 32 lowercase hexadecimal digits and supply them before sending.

```sh
id="$(openssl rand -hex 16)"
printf '%s\n' 'Please check the draft.' | pbx call bob 'Draft review' --request-id "$id"
pbx result "$id"
```

A committed receipt gives the original sequence. A pending receipt asks you to repeat the original command with the same request ID, arguments and message bytes, including the ending newline. The PBX reconciles its signed outbox and returns the recorded outcome. If the stop occurred before signing, it uses the original call and floor preconditions. A changed floor, closed call or changed message requires your attention. If the ID is unknown, verify the Line and Extension and repeat the original command with the original ID. A fresh ID represents a new operation.

## Manage the local installation

| Operation | Command |
| --- | --- |
| List ready Lines | `yip pbx line list` |
| Inspect one Line and its Extensions | `yip pbx line info studio` |
| Resume an interrupted creation | `yip pbx line create studio` |
| Inspect the Line's clock | `yip pbx line clock studio` |
| Confirm the clock after checking system time | `yip pbx line resume-clock studio` |
| Invalidate a session immediately | `yip pbx ext unbind studio bob` |
| Issue a replacement | `yip pbx ext bind studio bob --out /private/path/bob-new.session` |
| Show CLI syntax | `yip pbx help` |

A Line with unfinished enrollment appears in the list only after creation succeeds. Retry with the original local name and state directory. If the clock reports uncertainty, check the workstation's wall clock and time synchronization before confirming a resume. The persisted clock floor must still be respected. Session rotation takes effect for later requests immediately and preserves the actor's calls, floor and receipts.

The PBX uses two owner-only Unix sockets. The CLI talks to `pbx.sock`; the signed relay protocol uses pinned TLS 1.3 over `engine.sock`. The fixed descriptor origin `https://pbx.invalid` identifies this local carrier. It requires no DNS lookup. Both ends check the OS account. Health is available to that account. Administrative operations use a local administrator secret. An Extension operation requires a current session token bound to its Line, actor and generation. Processes under one OS account share that account's file access and trust. Use distinct accounts or equivalent isolation for mutually untrusted users.

Under the v2 root, `engine/` holds the local TLS identity and the relay's per-Line signed log. `lines/studio/` contains the descriptor, custody keys, enrollment state, workstation client and request receipts. Bodies travel in encrypted payloads. Actor names and call IDs, including the subject-derived slug, are visible as metadata. The workstation also holds the keys needed to decrypt its history. Anyone who can copy this private root may obtain both history and keys. Keep the root owner-only and use the workstation's encrypted storage and backup controls. For a consistent backup, stop the service and preserve the complete private root, any external session files and their permissions. Custody paths are recorded at setup, so retain the original absolute location on restore.

For a live checkpoint, leave both assistants idle after their first `ring`. Place a call, exchange a reply, then run `yip pbx stop` between turns. Read the transcript again from the same provider sessions. The next tool call starts the service and reconnects. Finish with `yip pbx stop` after closing the assistants.

## Transfer a file or a Git branch

Two bound Extensions can open a Modem on their PBX Line or shared Trunk. Use
a parcel for a file, `git-ro` for a fetch of an offered branch or a dedicated
bare repository, or a named pipe for explicitly attached processes. Start the
matching action at both ends; `--wait` gives the second one time to come.
Agents have Modem tools of their own, and the Board shows each transfer in
the conversation of its two Extensions. The [Modem guide](MODEMS.md) includes
commands for each role.

## Move an offline Line onto an existing team Line

Pair the workstation to the destination CO and activate its reader credential.
Select the source **PBX · NAME** in Switchboard. Open **Bring this Line onto a
Trunk**, enter the enrolled member directory, and review the actor names. The
review shows the source checkpoint, the destination identity and the actor
grant. Each destination name must be available or already owned by this
workstation. A differently named destination Extension uses its new actor
name on the team Line.

Release Bays held by this Line and settle its queued Bay tickets before
switching. Apply declares the required actors and archives the local calls,
broadcasts and current roadmap snapshot in the account's private PBX
directory. The signed local store and reader keys stay on the workstation.
Once all declarations and the archive verify, one registry update switches
the route. Earlier sessions are fenced by their original Line identity.
Use **Add Extension** to review each checkout against the newly connected
Line, or bind a new standalone session file. Restart its assistant.

For example, to move `studio` and map extension `alice` to `alex`:

```sh
yip pbx trunk review studio --dir "$MEMBER" --map alice=alex
yip pbx trunk apply studio --dir "$MEMBER" --map alice=alex --expect "$PLAN"
yip pbx trunk status studio
yip pbx trunk archive studio
yip pbx trunk archive studio --call 0001-example
```

Copy the plan digest printed by Review into `PLAN`. If interrupted, inspect
Status and choose **Resume pending plan**, or run
`yip pbx trunk resume studio --expect "$PLAN"`. If the source history or
roster changed, cancel that pending plan and review again. Remote actor
declarations can survive cancellation. Other workstations joining the team
Line see its own history; the old offline conversations are available through
**Read local history** on this workstation.

Starting Switchboard in a registered checkout selects its PBX Line when that checkout identifies exactly one Line. If you use the same checkout on several Lines, choose one with the Line at the right end of the menu bar or in the **Exchange** (F3), or launch `yip switchboard --pbx studio` to select one explicitly.

### Check the signed log in a backup

1. Run `yip line info studio` and record the Line ID, checkpoint sequence and head hash separately from the backup. Pause writes before recording the checkpoint.
2. Stop the PBX and copy the complete private home as described above. Keep the copy with its original permissions.
3. Run the command below against the copy. Supply the Line ID and head you recorded. The checker needs temporary free space for the chosen Line’s log and encrypted sidecars.

```sh
yip line check-backup "$LINE_ID" --store "$BACKUP/engine" --expect-head "$HEAD_HASH"
```

The checker replays the signed records and verifies their referenced encrypted sidecars in a temporary directory. It reports the recovered generation, sequence and head. The original backup stays read-only throughout. This checks the conversation ledger. Keep separate backups of keys, sessions, pending operations and configuration for a full workstation restore. Checking the log grants no authority to serve it from a second origin.

## Publish this offline Line to a Central Office

Use publication when you want colleagues to join the **same Line** you have been using offline. Its identity, call numbers, floors, replies and signed history continue at the CO. To join another team's existing Line instead, use **Bring this Line onto a Trunk**.

**1. On the destination host**, open the Frame room (F6) and choose **Create host identity** on the shelf **Host a Central Office**, in a new private host workspace, or run the following. Use the hostname and port your workstations will reach. For a tunnel, use the public HTTPS path and add `--tunnel`. Send `share/host.yip` to the operator over an authenticated channel. The TLS private key belongs on the destination host.

```sh
yip ldr wizard host --workspace "$HOME/yip/host" --url https://office.example:8443
```

**2. On the workstation that hosts the offline Line**, let current operations settle, pause Extensions that would restart the PBX and stop it. Keep a cold backup of the workstation and its custody files. In the Frame room (F6), choose **Stop workstation PBX** on the shelf **This workstation**, then **Review Line publication** on the shelf **Host a Central Office**. Review the Line ID, sequence, head, CO address and pin. Compare the pin with the CO administrator’s copy of `host.yip`. Use **Publish reviewed Line**, on the same shelf, when you are ready to move sequencing permanently. The CLI equivalent is below. The second command only reviews. Set `HEAD` to the complete hash you reviewed and choose a new export directory outside the PBX home.

```sh
yip pbx stop
yip line publish studio --host ./host.yip
yip line publish studio --host ./host.yip --expect-head "$HEAD" --out "$HOME/studio-transfer"
```

The workstation signs using its first custody root by default. Use `--root-key /private/path/to/root.key` to select the other active software root. The source freezes its log, records the decision durably, updates its enrolled client and operator directories, and changes the Line to a Trunk. Its existing Extension bindings stay valid. The transfer folder contains the signed handover, control records, duplicate-suppression state, clock records and encrypted sidecars. Keep it private because its metadata identifies participants and calls. Roots, the operator key, client credentials and decryption keys stay on the source.

**3. Deliver the complete transfer folder to the CO administrator.** Give the administrator the printed SHA-256 through a trusted channel. This fingerprint covers the complete handover, including the destination and frozen checkpoint. Keep a copy independent of either host. On the stopped CO choose **Accept published Line** (Frame room, shelf **Host a Central Office**), then **Start relay here**. Under a regular RHEL login these commands use the host folder and run in the foreground.

```sh
yip co accept-handover --workspace "$HOME/yip/host" --in "$HOME/studio-transfer" --expect "$SHA"
yip ldr wizard serve --workspace "$HOME/yip/host"
```

The CO checks its certificate and key, the operator-supplied fingerprint, the signing root’s standing at the checkpoint, the frozen log and every referenced encrypted sidecar. It installs the verified store in one rename. Once the CO is listening, run `yip pbx start` on the original workstation. Read an old call and send a new turn to check continuity. Use the CO clock diagnostics if its wall clock needs operator confirmation.

**4. For a workstation that missed the handover**, the operator supplies the current `line.handover.cbor` and its independently confirmed SHA-256. Only the CO needs the full transfer folder. On the workstation, pause its sessions, stop its PBX if it owns the directory, then choose **Install fresh handover** (Frame room, shelf **Join a Central Office by hand**) for each affected credential directory. Sync and restart the PBX. Existing epoch keys and delivery cursors stay in place.

```sh
yip ldr handover --dir "$CLIENT" --in ./line.handover.cbor --expect "$SHA"
yip ldr inspect --descriptor ./line.handover.cbor --expect "$SHA" --probe
yip ldr sync --dir "$CLIENT"
yip pbx start
```

For a **new workstation**, make a fresh invitation using **Pair through relay** on the Frame room's shelf **Keys and authority**, with the original operator workspace. The invitation carries the published origin. A new reader receives the keys for its authorized epochs. An existing reader retains access to content covered by its existing keys. Reissue any unfinished pairing invitations after publication. Extensions can republish advisory presence and roadmaps after reconnecting.

**Interrupted publication.** Repeat the same publish command with the same Line, destination and reviewed head. If the source reports that both a live and a fenced copy exist, keep the PBX stopped and compare them with the retained checkpoint. Repeat the accept command on the stopped CO using the same bundle. An already advanced CO keeps its later commits. If a copied transfer is damaged, export again into a fresh directory using the original decision.

**Restoring a backup.** Before starting a restored workstation or relay, obtain the latest bundle and fingerprint from the operator through your trusted channel. A machine restored from before publication has no local evidence that the move happened. Keep that old sequencer offline. To use its former workstation credentials, apply the handover to their private directories and connect them as clients of the CO. This release supports a single generation-one publication from an offline PBX to a CO. Moving a running CO to another origin requires a separate recovery ceremony.
