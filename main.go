package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const usage = `yip -- a telephone between agents working the same tree.

SETTING UP A LINE

  Run this in each checkout that should be able to talk:

    yip install

  It joins the line, writes .mcp.json and .claude/settings.json (MERGING
  into whatever is already there), and records who lives where. Worktrees
  of one repository land on the same line automatically. Separate clones
  need --line <name> to be grouped. Then restart Claude Code.

    yip install --as reviewer      name this checkout explicitly
    yip install --line myproject   group checkouts that share no repo
    yip install --local            use .claude/settings.local.json instead
    yip uninstall                  remove the config and leave the line

DELIVERY AND BROADCASTS

  yip install --runtime claude-rewake   Claude woken by hooks, no Channels needed
      --wake-window 4h          how long an idle session stays wakeable per turn
  yip install --runtime codex    Codex MCP + hooks; the chat binds delivery itself
      --seat | --profile NAME   share a checkout, or no checkout (codex -p NAME)
  yip install --runtime agy      Antigravity TUI plugin (.agents/plugins/yip/)
      --seat                    share a checkout alongside Claude/Codex
  yip delivery listen --runtime agy   daemon listener for idle wake via agentapi
  yip delivery register UUID    manual fallback: one exact Codex chat
  yip delivery dispatch --watch 1h   bounded external dispatcher for that
  yip delivery pause|resume|status   control/inspect the registered endpoint
  yip delivery ack ID            acknowledge read (also MCP delivery_ack)
  yip delivery retry ID          explicit retry; duplicate delivery possible
  yip broadcast briefing --to a,b    body on stdin; CLI/operator attribution
  yip broadcast announcement|regroup --to a,b    same recipient snapshot
  yip api broadcasts             addressed broadcasts, including reply requests
  yip relay init|provision|serve|status   operator-hosted LDR TLS 1.3 relay
  yip ldr root|join|epoch|sync|actor|call|status   LDR client & ceremonies

COMMANDS

  yip call PEER SUBJECT     open a call; body on stdin
  yip inbox [--all]         compact turns + notes + lifecycle digest
  yip api TOOL [JSON]       all agent operations, JSON result (api list)
  yip retire [--undo]       retire this identity from active views
  yip serve                 MCP server over stdio (what the agents use)
  yip hook <event>          hook handler: posttooluse | stop | sessionstart
  yip ring                  what is waiting for me
  yip read [call]           print a transcript
  yip say  [call]           speak; body on stdin
  yip note [call]           one-way; no floor, no reply owed; body on stdin
  yip bye  [call]           propose hanging up
  yip presence [peer]       what everyone is doing
  yip busy <text> [pids..]  declare what I am doing ("" clears)

SHARED MACHINES -- take the lock, do not measure the machine

  yip resources             who holds what, how long left, who is queued
  yip hold <res> <reason>   take it, blocking until free (--wait 60s, --now)
                            --for 2h sets the TTL; trailing pids register work
  yip release <res>         give it back; the next waiter's block resolves
  yip steal <res> <why>     recover expired lease only after runner checks.

  A quiet machine is NOT a free one: an idle host and one BETWEEN PHASES of
  a peer's gate are identical on every dimension you can measure. Only the
  holder's word ends a claim -- so leases expire on WALL CLOCK, never on a
  heartbeat, because a 40-minute gate in one call beats not at all.

  Holding means nobody else STARTS. It is not a licence to kill what runs.
  yip beat                  stamp a heartbeat
  yip calls                 list calls
  yip line                  the line and everyone on it
  yip whoami                which agent this checkout is
  yip setup                 print the config (for pasting by hand)
  yip doctor                check the setup

WAITING WITHOUT POLLING

  yip watch                 one line per event, forever (for a monitor)
  yip watch --once          exit after the first event (for a background wait)
  yip watch --replay        include what is already there
  yip watch --interval 5s   how often to look (default 2s)
  yip watch --timeout 30s   give up waiting (default 10m with --once, else never)

  Exit 0 = an event arrived. Exit 3 = the deadline passed with nothing, which
  is NOT the same as success and must not be read as it. Exit 4 = the session
  now answers to another name (it bound or unbound): restart the watch.

  Nobody should poll in a shell. Arm it and be woken:

    Monitor(command: "yip watch --timeout 25m", timeout_ms: 1500000)
    Bash(run_in_background: true, command: "yip watch --once")

WHEN YOU DISAGREE -- name a measurement, not a winner

  yip dispute "<claim>"     open one
  yip dispute               list them, with what to do next
  yip measure [id] "<cmd>"  say what would settle it ("none" is a real answer)
  yip settled [id] "<how>"  record that it is over

  If both sides name the SAME measurement, run it -- no human needed. If
  NEITHER can name one, the disagreement is not factual: it is a value or
  scope call, and that is the human's by right.

THE HUMAN SEAT

  yip ratify [call]         speak into the call AS THE HUMAN; body on stdin
                            (--by <name>, defaults to $USER)
  yip switchboard           watch the exchange live; ratify and arbitrate from
                            it. No key speaks as an agent -- an assertion has
                            to stay expensive, so there is no fast lane for one.

  CLI-only attribution is not human authentication: a process with shell/file
  access as the same OS user can produce these notes. Do not use the label
  alone as proof of operator approval.

Every command takes --as <agent> to override recorded membership.
The transcript is plain markdown under $YIP_ROOT/calls/<id>/turns/ --
readable with cat, so nothing here is ever required to read a message.
`

func main() {
	args := os.Args[1:]
	if filepath.Base(os.Args[0]) == "git-remote-yip" {
		check(modemGitHelper(args, os.Stdin, os.Stdout, os.Stderr))
		return
	}
	if first(args) == "modem" {
		check(modemCLI(args[1:], os.Stdin, os.Stdout, os.Stderr))
		return
	}
	if len(args) > 0 && (args[0] == "co" || args[0] == "relay") {
		check(RelayCLI(args[1:], os.Stdout))
		return
	}
	if first(args) == "pair" {
		check(pairCLI(args[1:], os.Stdout))
		return
	}
	if commands := workstationCommands(args); commands != nil {
		err := pbxCLI(commands, os.Stdin, os.Stdout, os.Stderr)
		if errors.Is(err, errPBXRewake) {
			os.Exit(2)
		}
		check(err)
		return
	}
	if printHelp(os.Args[1:], os.Stdout) {
		return
	}
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	// --as may appear anywhere, INCLUDING before the subcommand. Strip it
	// from the whole argv first; whatever is left starts with the command.
	var as string
	var rest []string
	all := os.Args[1:]
	for i := 0; i < len(all); i++ {
		switch {
		case all[i] == "--as" && i+1 < len(all):
			as = all[i+1]
			i++
		case strings.HasPrefix(all[i], "--as="):
			as = strings.TrimPrefix(all[i], "--as=")
		default:
			rest = append(rest, all[i])
		}
	}
	// --line groups checkouts that share no repository.
	var line string
	var local bool
	var rest2 []string
	for i := 0; i < len(rest); i++ {
		switch {
		case rest[i] == "--line" && i+1 < len(rest):
			line = rest[i+1]
			i++
		case strings.HasPrefix(rest[i], "--line="):
			line = strings.TrimPrefix(rest[i], "--line=")
		case rest[i] == "--local":
			local = true
		default:
			rest2 = append(rest2, rest[i])
		}
	}
	rest = rest2

	if len(rest) == 0 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := rest[0], rest[1:]
	installPreview := cmd == "install-preview"
	var expectedPlan string
	if cmd == "install-reviewed" {
		expectedPlan = first(args)
		if len(expectedPlan) != 64 || strings.Trim(expectedPlan, "0123456789abcdef") != "" {
			check(fmt.Errorf("install-reviewed requires the fingerprint from install-preview"))
		}
		args = args[1:]
		cmd = "install"
	}
	if installPreview {
		cmd = "install"
	}
	var runtime, profile string
	args, runtime = takeFlag(args, "--runtime", "claude")
	var seat bool
	var wakeWindow time.Duration
	var ldrDir, ldrActor, workspaceInstructionsMode string
	if cmd == "install" {
		args, workspaceInstructionsMode = takeFlag(args, "--instructions", "")
	}
	if cmd == "install" || cmd == "uninstall" || cmd == "doctor" {
		args, profile = takeFlag(args, "--profile", "")
		seat = hasFlag(args, "--seat")
		args, ldrDir = takeFlag(args, "--ldr-dir", "")
		args, ldrActor = takeFlag(args, "--ldr-actor", "")
		var ww string
		args, ww = takeFlag(args, "--wake-window", "")
		if ww != "" {
			d, err := time.ParseDuration(ww)
			check(err)
			wakeWindow = d
		}
	}

	// Every command but install, relay, and standalone ldr needs to know which local line it is on.
	if cmd == "relay" {
		check(RelayCLI(args, os.Stdout))
		return
	}
	if cmd == "ldr" && first(args) != "attach" && first(args) != "detach" {
		check(LDRCLI(args, os.Stdout))
		return
	}
	if cmd != "install" {
		switch {
		case line != "":
			activeLine = slugify(line)
		case os.Getenv("YIP_LINE") != "":
			activeLine = slugify(os.Getenv("YIP_LINE"))
		default:
			id, err := resolveLine("")
			if err == nil {
				activeLine = id
			}
		}
	}
	if cmd == "trunk" {
		check(trunkCLI(args, os.Stdout))
		return
	}
	switch cmd {
	case "bye", "note", "ratify", "dispute", "measure", "settled", "roadmap", "broadcast":
		release, err := trunkWriterGuard()
		check(err)
		defer release()
	}
	if cmd == "ext" {
		check(extensionSettings(args, as, os.Stdout))
		return
	}
	if cmd == "ldr" {
		if as != "" && first(args) == "attach" {
			args = append(args, "--as", as)
		}
		check(LDRCLI(args, os.Stdout))
		return
	}

	// A human observer does not beat as the agent registered at this checkout.
	if cmd != "config" && cmd != "doctor" && cmd != "version" && cmd != "serve" && cmd != "hook" && cmd != "switchboard" && cmd != "ratify" && cmd != "settled" && cmd != "install" && cmd != "retire" && cmd != "broadcast" && cmd != "delivery" {
		if me, err := WhoAmI(as, ""); err == nil {
			_ = Beat(me, cmd)
		}
	}
	switch cmd {
	case "config":
		check(ResourceConfigCLI(args))
	case "broadcast":
		if _, ok, err := loadLDRAttachment(); err != nil {
			check(err)
		} else if ok {
			check(fmt.Errorf("local `yip broadcast` is not supported on LDR-attached lines; operator broadcasts require the operator key via `yip ldr broadcast create --dir <client-dir> --operator-key <key> ...`"))
		}
		check(BroadcastCLI(args))
	case "delivery":
		if first(args) == "listen" {
			launch := must(launchIdentity(as, ""))
			_, ivs := takeFlag(args[1:], "--interval", "2s")
			iv, err := time.ParseDuration(ivs)
			check(err)
			if runtime != "agy" && runtime != "claude" {
				check(fmt.Errorf("delivery listen supports --runtime agy"))
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			check(RunAgyListen(ctx, launch, os.Getenv("ANTIGRAVITY_CONVERSATION_ID"), "", nil, iv, os.Stdout))
			return
		}
		check(DeliveryCLI(args, must(WhoAmI(as, ""))))
	case "api":
		me := must(WhoAmI(as, ""))
		if len(args) == 0 {
			check(fmt.Errorf("usage: yip api TOOL [JSON]; api list lists agent tools"))
		}
		if args[0] == "list" {
			b, _ := json.MarshalIndent(tools(), "", "  ")
			fmt.Println(string(b))
			return
		}
		var a map[string]any
		var raw []byte
		if len(args) > 1 {
			raw = []byte(args[1])
		} else {
			raw, _ = io.ReadAll(os.Stdin)
		}
		if len(strings.TrimSpace(string(raw))) == 0 {
			raw = []byte("{}")
		}
		check(json.Unmarshal(raw, &a))
		out, err := (&server{me: me, cli: true}).call(args[0], a)
		result := map[string]any{"ok": err == nil, "result": out}
		if err != nil {
			result["error"] = err.Error()
		}
		b, _ := json.Marshal(result)
		fmt.Println(string(b))
		if err != nil {
			os.Exit(1)
		}
	case "call":
		me := must(WhoAmI(as, ""))
		if len(args) < 2 {
			check(fmt.Errorf("usage: yip call PEER SUBJECT < body.txt"))
		}
		b, err := io.ReadAll(os.Stdin)
		check(err)
		out, err := (&server{me: me}).call("call", map[string]any{"peer": args[0], "subject": strings.Join(args[1:], " "), "body": string(b)})
		check(err)
		fmt.Println(out)
	case "inbox":
		me := must(WhoAmI(as, ""))
		if _, ok, err := loadLDRAttachment(); err != nil {
			check(err)
		} else if ok {
			out, err := (&server{me: me}).call("inbox", map[string]any{"all": first(args) == "--all"})
			check(err)
			fmt.Println(out)
			return
		}
		out, err := Inbox(me, first(args) == "--all")
		check(err)
		fmt.Println(out)
	case "retire":
		me := must(WhoAmI(as, ""))
		if _, ok, err := loadLDRAttachment(); err != nil {
			check(err)
		} else if ok {
			out, err := (&server{me: me}).call("retire", map[string]any{"undo": first(args) == "--undo"})
			check(err)
			fmt.Println(out)
			return
		}
		check(Retire(me, first(args) != "--undo"))
		fmt.Println("retirement updated")
	case "install":
		preview := installPreview || hasFlag(args, "--preview")
		res, err := InstallWith("", line, as, local, runtime, InstallOptions{
			Instructions: workspaceInstructionsMode, ExcludeLocal: hasFlag(args, "--exclude-local"),
			Seat:         seat,
			Preview:      preview,
			ExpectedPlan: expectedPlan,
			Profile:      profile,
			WakeWindow:   wakeWindow,
			LDRDir:       ldrDir,
			LDRActor:     ldrActor,
		})
		check(err)
		if preview {
			fmt.Printf("Plan %s\n%s\n", res.PlanID, res.Plan)
			return
		}
		verb := "joined"
		if res.Reinstall {
			verb = "rejoined"
		}
		fmt.Printf("%s line %q as %q\n", verb, res.Line, res.Agent)
		if res.Seat != "" {
			fmt.Printf("  seat:     %s\n", res.Seat)
		}
		fmt.Printf("  line dir: %s\n", res.LineDir)
		fmt.Printf("  binary:   %s\n", res.Bin)
		fmt.Printf("  wrote:    %s\n", res.McpPath)
		fmt.Printf("  wrote:    %s\n", res.HookPath)
		if len(res.Peers) > 0 {
			fmt.Printf("  peers:    %s\n", strings.Join(res.Peers, ", "))
		} else {
			fmt.Printf("  peers:    none yet -- run `yip install` in another checkout\n")
		}
		for _, note := range res.Notes {
			fmt.Printf("  note:     %s\n", note)
		}
		lineHint := ""
		if line != "" {
			lineHint = " --line " + res.Line
		}
		switch {
		case runtime == "claude-channels":
			fmt.Println("\nStart Claude here with: claude --dangerously-load-development-channels server:yip")
			fmt.Printf("Accept the preview warning yourself; organization policy still applies. After Claude acknowledges the probe, run yip doctor --runtime claude-channels%s.\n", lineHint)
		case runtime == "claude-rewake":
			window := wakeWindow
			if window == 0 {
				window = defaultWakeWindow
			}
			fmt.Printf("\nRestart Claude here. Each time a turn starts or ends, a background hook stays armed for %s:\n", window)
			fmt.Println("a Yip notice then wakes the idle session (no Channels or tmux). Review new hooks in /hooks if asked.")
			fmt.Printf("Then: yip doctor --runtime claude-rewake%s\n", lineHint)
		case runtime == "codex":
			start, doc := "codex", "yip doctor --runtime codex"
			if profile != "" {
				start, doc = "codex -p "+profile+" -C /path/to/the/code", doc+" --profile "+profile
			}
			doc += lineHint
			fmt.Printf("\nStart Codex with: %s   (restart an already-open session)\n", start)
			fmt.Println("Review and trust the Yip hooks in /hooks. Delivery binds to the chat at its first Yip tool call;")
			fmt.Printf("no UUID or separate dispatcher is needed. Then: %s\n", doc)
		case runtime == "agy":
			fmt.Println("\nStart Antigravity here with: agy   (restart an already-open session and trust the folder)")
			fmt.Println("Live idle wakeups connect when the session runs its daemon listener via run_command (IsDaemon=true):")
			fmt.Printf("  %s\n", agyListenCommand(res.Bin, res.Line, res.Agent))
			fmt.Println("Multiple sessions from one launch folder can each call the Yip `bind` MCP tool with their own worktree;")
			fmt.Printf("the running listener follows the binding automatically. Then: yip doctor --runtime agy%s\n", lineHint)
		default:
			fmt.Printf("\nRestart %s here, then yip doctor --runtime %s%s. Review and trust new hooks in the runtime.\n", runtime, runtime, lineHint)
		}
	case "uninstall":
		// Without an explicit line, leave the lines this checkout actually
		// joined -- not the one derived from its folder, which differs after
		// an install with --line and used to leave the membership behind.
		lines := []string{activeLine}
		if line == "" && os.Getenv("YIP_LINE") == "" && os.Getenv("YIP_ROOT") == "" && profile == "" {
			if hosting := linesHosting(checkoutRoot("")); len(hosting) > 0 {
				lines = hosting
			}
		}
		for _, l := range lines {
			activeLine = l
			where, err := UninstallFrom("", as, profile)
			if err != nil {
				// --as narrows to one identity: skip lines it is not on.
				if as != "" && len(lines) > 1 && strings.Contains(err.Error(), "is not on line") {
					continue
				}
				check(err)
			}
			who := "this checkout"
			if as != "" {
				who = as
			}
			fmt.Printf("removed %s from line %q (%s); history kept\n", who, l, where)
		}
	case "line":
		fmt.Printf("line:     %s\n", activeLine)
		fmt.Printf("line dir: %s\n", Root())
		m := LoadMembers()
		seats := LoadSeats()
		if len(m.Members) == 0 && len(seats.Seats) == 0 {
			fmt.Println("members:  none -- run `yip install`")
			return
		}
		fmt.Println("members:")
		for _, name := range m.Names() {
			delivery := ""
			if endpointExists(name) {
				delivery = " -- " + EndpointStatus(name)
			}
			if b, ok, _ := liveBinding(name); ok {
				kind := "Claude"
				if b.ConvID != "" {
					kind = "Antigravity"
				}
				delivery += fmt.Sprintf(" -- bound by the %s session (pid %d) launched as %s", kind, b.Session.PID, b.Launch)
			}
			fmt.Printf("  %-16s %s%s\n", name, m.PathOf(name), delivery)
		}
		if len(seats.Seats) > 0 {
			fmt.Println("seats:")
			for _, name := range LineNames() {
				if s, ok := seats.Seats[name]; ok {
					fmt.Printf("  %-16s %s -- %s\n", name, seatDescription(s), EndpointStatus(name))
				}
			}
		}
	case "serve":
		me := must(launchIdentity(as, ""))
		var err error
		if len(args) == 1 && args[0] == "--channels" {
			err = ServeChannels(me)
		} else if len(args) == 1 && args[0] == "--codex" {
			err = ServeCodex(me)
		} else if len(args) == 1 && args[0] == "--agy" {
			err = ServeAgy(me)
		} else if len(args) == 0 {
			err = Serve(me)
		} else {
			err = fmt.Errorf("serve [--channels | --codex | --agy]")
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "hook":
		if len(args) < 1 {
			os.Exit(0) // a malformed hook invocation must not break a session
		}
		if args[0] == "rewake" {
			// Exit 2 is the wake; anything unexpected is a quiet 0.
			_, forS := takeFlag(args[1:], "--for", "")
			wait, _ := time.ParseDuration(forS)
			os.Exit(RunRewakeHook(as, wait))
		}
		RunHookRuntime(args[0], as, runtime)
	case "ring":
		me := must(WhoAmI(as, ""))
		if _, ok, err := loadLDRAttachment(); err != nil {
			check(err)
		} else if ok {
			out, err := (&server{me: me}).call("ring", nil)
			check(err)
			fmt.Println(out)
			return
		}
		out, err := RingText(me)
		check(err)
		fmt.Println(out)
	case "read":
		me := must(WhoAmI(as, ""))
		a := map[string]any{"call": first(args)}
		for i := 1; i+1 < len(args); i++ {
			if args[i] == "--since" || args[i] == "--since-note" {
				n, err := strconv.Atoi(args[i+1])
				check(err)
				key := "since"
				if args[i] == "--since-note" {
					key = "since_note"
				}
				a[key] = float64(n)
				i++
			}
		}
		out, err := (&server{me: me}).call("read", a)
		check(err)
		fmt.Print(strings.TrimRight(out, "\n") + "\n")
	case "say":
		me := must(WhoAmI(as, ""))
		b, err := io.ReadAll(os.Stdin)
		check(err)
		out, err := (&server{me: me}).call("say", map[string]any{"call": first(args), "body": string(b)})
		check(err)
		fmt.Println(out)
	case "bye":
		me := must(WhoAmI(as, ""))
		if _, ok, err := loadLDRAttachment(); err != nil {
			check(err)
		} else if ok {
			out, err := (&server{me: me}).call("bye", map[string]any{"call": first(args)})
			check(err)
			fmt.Println(out)
			return
		}
		c, err := ResolveCall(first(args), me)
		check(err)
		check(SetBye(c, me))
		if IsClosed(c) {
			fmt.Printf("call %s closed\n", c.ID)
		} else {
			fmt.Printf("bye proposed on %s; waiting for %s\n", c.ID, c.Peer(me))
		}
	case "presence":
		me, _ := WhoAmI(as, "")
		if _, ok, err := loadLDRAttachment(); err != nil {
			check(err)
		} else if ok {
			out, err := (&server{me: me}).call("presence", map[string]any{"peer": first(args)})
			check(err)
			fmt.Println(out)
			return
		}
		out, err := presenceText(first(args), me)
		check(err)
		fmt.Println(out)
	case "roadmap":
		me := must(WhoAmI(as, ""))
		check(RoadmapCLI(args, me))
	case "busy":
		me := must(WhoAmI(as, ""))
		if len(args) < 1 {
			check(fmt.Errorf("usage: yip busy <text> [pid...]"))
		}
		var pids []int
		for _, a := range args[1:] {
			if n, err := strconv.Atoi(a); err == nil {
				pids = append(pids, n)
			}
		}
		if _, ok, err := loadLDRAttachment(); err != nil {
			check(err)
		} else if ok {
			rawPids := make([]any, len(pids))
			for i, p := range pids {
				rawPids[i] = float64(p)
			}
			out, err := (&server{me: me}).call("busy", map[string]any{"text": args[0], "pids": rawPids})
			check(err)
			fmt.Println(out)
			return
		}
		check(SetBusy(me, args[0], pids))
		fmt.Println("ok")
	case "resources":
		me, _ := WhoAmI(as, "")
		fmt.Println(ResourcesText(me))
	case "hold":
		me := must(WhoAmI(as, ""))
		var ttlS, waitS string
		args, ttlS = takeFlag(args, "--for", "2h")
		args, waitS = takeFlag(args, "--wait", "60s")
		for i, a := range args {
			if a == "--now" {
				args = append(args[:i:i], args[i+1:]...)
				waitS = "0s"
				break
			}
		}
		if len(args) < 2 {
			check(fmt.Errorf("usage: yip hold <%s> <reason> [--for 2h] [--wait 60s] [--now] [pid...]",
				strings.Join(ResourceNames(), "|")))
		}
		name := args[0]
		reason := ""
		var pids []int
		for _, a := range args[1:] {
			if n, err := strconv.Atoi(a); err == nil {
				pids = append(pids, n)
				continue
			}
			if reason != "" {
				reason += " "
			}
			reason += a
		}
		if strings.TrimSpace(reason) == "" {
			check(fmt.Errorf("hold needs a reason -- a lease nobody can read is a lock with the legibility of a stale flag"))
		}
		ttl, err := time.ParseDuration(ttlS)
		check(err)
		wait, err := time.ParseDuration(waitS)
		check(err)
		start := time.Now()
		got, cur, pos, err := Acquire(name, me, reason, ttl, wait, pids)
		check(err)
		fmt.Println(HoldText(name, me, got, cur, pos, time.Since(start)))
		if !got {
			os.Exit(1)
		}
	case "release":
		me := must(WhoAmI(as, ""))
		if len(args) < 1 {
			check(fmt.Errorf("usage: yip release <%s>", strings.Join(ResourceNames(), "|")))
		}
		l, err := Release(args[0], me)
		check(err)
		if q := Queue(args[0]); len(q) > 0 {
			fmt.Printf("released %s after %s -- %s is next and their wait will resolve.\n",
				args[0], span(l.Age()), q[0].Agent)
		} else {
			fmt.Printf("released %s after %s -- nobody is waiting.\n", args[0], span(l.Age()))
		}
	case "steal":
		me := must(WhoAmI(as, ""))
		if len(args) < 2 {
			check(fmt.Errorf("usage: yip steal <resource> <why>   (EXPIRED leases only; recorded)"))
		}
		l, err := Steal(args[0], me, strings.Join(args[1:], " "))
		check(err)
		fmt.Printf("STOLE %s from %s. Recorded, and it is on you to tell them.\nwhy: %s\n", args[0], l.StolenFrom, l.StealWhy)
	case "beat":
		me := must(WhoAmI(as, ""))
		check(Beat(me, ""))
	case "calls":
		me, _ := WhoAmI(as, "")
		if att, ok, err := loadLDRAttachment(); err != nil {
			check(err)
		} else if ok {
			out, err := ldrCallsListText(att, me)
			check(err)
			fmt.Println(out)
			return
		}
		calls, err := ListCalls()
		check(err)
		if len(calls) == 0 {
			fmt.Println("no calls")
			return
		}
		for _, c := range calls {
			turns, _ := Turns(c)
			state := CallStatus(c, turns)
			mark := "  "
			if me != "" && c.Involves(me) && state == "open" && FloorHolder(c, turns) == me {
				mark = "* "
			}
			fmt.Printf("%s%-40s %s->%s  %d turns  %s  %s\n", mark, c.ID, c.From, c.To, len(turns), state, c.Subject)
		}
	case "note":
		me := must(WhoAmI(as, ""))
		if _, ok, err := loadLDRAttachment(); err != nil {
			check(err)
		} else if ok {
			out, err := (&server{me: me}).call("note", map[string]any{"call": first(args), "body": stdinBody()})
			check(err)
			fmt.Println(out)
			return
		}
		c, err := ResolveCall(first(args), me)
		check(err)
		body := stdinBody()
		n, err := AppendNote(c, me, AuthorAgent, body)
		check(err)
		fmt.Printf("note %d on %s (floor unchanged: %s)\n", n, c.ID, floorOf(c))
	case "ratify":
		if _, ok, err := loadLDRAttachment(); err != nil {
			check(err)
		} else if ok {
			check(fmt.Errorf("local `yip ratify` is not supported on LDR-attached lines; human ratification requires the operator key via `yip ldr call ratify --dir <client-dir> --operator-key <key> --call <id> --body ...`"))
		}
		// The human seat. No MCP tool exists for this on purpose.
		by := os.Getenv("USER")
		args, by = takeFlag(args, "--by", by)
		if by == "" {
			by = "human"
		}
		who := must(WhoAmI(as, ""))
		c, err := ResolveCall(first(args), who)
		check(err)
		n, err := AppendNote(c, by, AuthorHuman, stdinBody())
		check(err)
		fmt.Printf("ratification %d recorded on %s as %s (human)\n", n, c.ID, by)
	case "watch":
		if _, ok, err := loadLDRAttachment(); err != nil {
			check(err)
		} else if ok {
			check(fmt.Errorf("local `yip watch` is not supported on LDR-attached lines; use `yip delivery listen` or `yip api wait`"))
		}
		me := must(WhoAmI(as, ""))
		launch := must(launchIdentity(as, ""))
		explicit := as != "" || os.Getenv("YIP_AGENT") != ""
		still := func() bool { cur, err := identityFor(launch, explicit); return err == nil && cur == me }
		var ivs, dls string
		args, ivs = takeFlag(args, "--interval", "2s")
		once := hasFlag(args, "--once")
		// A one-shot wait is bounded by default; an explicit stream is not,
		// because something else (a persistent monitor, a human) stops it.
		def := "0"
		if once {
			def = "10m"
		}
		args, dls = takeFlag(args, "--timeout", def)
		iv, err := time.ParseDuration(ivs)
		check(err)
		dl, err := time.ParseDuration(dls)
		check(err)
		if err := Watch(me, still, iv, dl, once, hasFlag(args, "--replay")); err != nil {
			fmt.Fprintln(os.Stderr, "yip:", err)
			if errors.Is(err, errWatchIdentity) {
				os.Exit(4)
			}
			// 3 = nothing happened, which is not the same as a failure and
			// must not read as success either.
			os.Exit(3)
		}
	case "dispute":
		me := must(WhoAmI(as, ""))
		var callID string
		args, callID = takeFlag(args, "--call", "")
		if _, ok, err := loadLDRAttachment(); err != nil {
			check(err)
		} else if ok {
			out, err := (&server{me: me}).call("dispute", map[string]any{"call": callID, "claim": first(args)})
			check(err)
			fmt.Println(out)
			return
		}
		c, err := ResolveCall(callID, me)
		check(err)
		if claim := first(args); claim != "" {
			d, err := NewDispute(c, me, claim)
			check(err)
			fmt.Printf("dispute %s opened on %s\n  %s\n\nBoth sides now name a measurement:\n  yip measure %s \"<cmd>\"\n",
				d.ID, c.ID, d.Claim, d.ID)
			return
		}
		ds, err := ListDisputes(c)
		check(err)
		if len(ds) == 0 {
			fmt.Printf("no disputes on %s\n", c.ID)
			return
		}
		for _, d := range ds {
			fmt.Printf("%s  %s\n  %s\n", d.ID, d.Claim, DisputeStatus(c, d))
			for a, m := range Measurements(c, d) {
				fmt.Printf("    %-10s %s\n", a+":", m.Cmd)
			}
		}
	case "measure":
		me := must(WhoAmI(as, ""))
		var callID string
		args, callID = takeFlag(args, "--call", "")
		id, cmdStr := "", first(args)
		if len(args) > 1 {
			id, cmdStr = args[0], args[1]
		}
		if _, ok, err := loadLDRAttachment(); err != nil {
			check(err)
		} else if ok {
			out, err := (&server{me: me}).call("measure", map[string]any{"call": callID, "dispute": id, "cmd": cmdStr})
			check(err)
			fmt.Println(out)
			return
		}
		c, err := ResolveCall(callID, me)
		check(err)
		d, err := ResolveDispute(c, id)
		check(err)
		check(SetMeasurement(c, d, me, cmdStr))
		fmt.Printf("%s recorded for %s\n%s\n", me, d.ID, DisputeStatus(c, d))
	case "settled":
		if _, ok, err := loadLDRAttachment(); err != nil {
			check(err)
		} else if ok {
			check(fmt.Errorf("local `yip settled` is not supported on LDR-attached lines; use `yip ldr call resolve --dir <client-dir> --from <actor> --call <id> --dispute <id> --detail ...`"))
		}
		me := must(WhoAmI(as, ""))
		var callID string
		args, callID = takeFlag(args, "--call", "")
		c, err := ResolveCall(callID, me)
		check(err)
		id, how := "", first(args)
		if len(args) > 1 {
			id, how = args[0], args[1]
		}
		d, err := ResolveDispute(c, id)
		check(err)
		check(SetResolution(c, d, Resolution{By: me, Kind: "measured", Detail: how, At: now()}))
		fmt.Printf("%s resolved\n", d.ID)
	case "whoami":
		me, err := WhoAmI(as, "")
		check(err)
		sha, br := GitTip(me)
		fmt.Printf("%s  (%s  %s %s)\n", me, worktreeFor(me), br, sha)
	case "init":
		check(EnsureRoot())
		fmt.Println(Root())
	case "setup":
		me := must(WhoAmI(as, ""))
		printSetup(me)
	case "switchboard":
		if hasFlag(args, "--snapshot-stream") {
			check(serveSwitchboardSnapshots(context.Background(), os.Stdin, os.Stdout))
			return
		}
		if first(args) == "--renderer-name" {
			fmt.Println(switchboardRenderer)
			return
		}
		switch first(args) {
		case "--create-line":
			check(createSwitchboardLine(args[1:]))
		case "--arbitrate", "--reprobe", "--note":
			message, err := switchboardOperator(args[0], args[1:])
			check(err)
			fmt.Println(message)
		case "--reference":
			check(Switchboard(parseSwitchboardArgs(args)))
		default:
			if line == "" && os.Getenv("YIP_LINE") == "" && os.Getenv("YIP_ROOT") == "" {
				root := checkoutRoot("")
				if name := checkoutPBXLine(root); name != "" && os.Getenv("YIP_SWITCHBOARD_PBX") == "" {
					check(os.Setenv("YIP_SWITCHBOARD_PBX", name))
				} else if hosts := linesHosting(root); len(hosts) == 1 {
					activeLine = hosts[0]
				}
			}
			check(launchSwitchboard(args))
		}
	case "doctor":
		doctorExplicitLine = line
		defer func() { doctorExplicitLine = "" }()
		if runtime == "codex" {
			check(CodexDoctor("", profile))
			return
		}
		if runtime == "agy" {
			check(AgyDoctor(""))
			return
		}
		check(resolveDoctorLine(mcpConfiguredLine(checkoutRoot("")), filepath.Join(checkoutRoot(""), ".mcp.json")))
		if runtime == "claude-channels" {
			me := must(WhoAmI(as, ""))
			ldrSummary, ldrErr := checkLDRDoctor(me)
			fmt.Println(EndpointStatus(me))
			if ldrSummary != "" {
				fmt.Printf("ldr: %s\n", ldrSummary)
			}
			check(ldrErr)
			if !channelPreferred(me) {
				os.Exit(1)
			}
			return
		}
		if runtime == "claude-rewake" {
			me := must(WhoAmI(as, ""))
			_, hooksIn := hookInstalled(checkoutRoot(""))
			if !strings.Contains(strings.Join(hooksIn, " "), "rewake (2/2)") {
				check(fmt.Errorf("claude-rewake hooks missing for %s (found: %s); re-run yip install --runtime claude-rewake", me, orDash(strings.Join(hooksIn, ", "))))
			}
			ldrSummary, ldrErr := checkLDRDoctor(me)
			check(ldrErr)
			fmt.Printf("hooks: %s\ndelivery: %s\n", strings.Join(hooksIn, ", "), EndpointStatus(me))
			if ldrSummary != "" {
				fmt.Printf("ldr: %s\n", ldrSummary)
			}
			fmt.Println("Armed means a background waiter is running; it re-arms each time a turn starts or ends. This does not prove Claude woke: verify a notice is received and acknowledged.")
			return
		}
		doctor(as)
	case "version":
		fmt.Println(serverVersion)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

func first(a []string) string {
	if len(a) > 0 {
		return a[0]
	}
	return ""
}

// takeFlag pulls "--name value" (or "--name=value") out of args and returns
// what is left, so positional parsing downstream stays simple.
func takeFlag(args []string, name, def string) ([]string, string) {
	val, out := def, args[:0:0]
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == name && i+1 < len(args):
			val = args[i+1]
			i++
		case strings.HasPrefix(args[i], name+"="):
			val = strings.TrimPrefix(args[i], name+"=")
		default:
			out = append(out, args[i])
		}
	}
	return out, val
}

func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == name {
			return true
		}
	}
	return false
}

func stdinBody() string {
	b, err := io.ReadAll(os.Stdin)
	check(err)
	if len(strings.TrimSpace(string(b))) == 0 {
		check(fmt.Errorf("nothing on stdin"))
	}
	return string(b)
}

func floorOf(c *Call) string {
	turns, _ := Turns(c)
	return FloorHolder(c, turns)
}

func must(s string, err error) string {
	check(err)
	return s
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "yip:", err)
		os.Exit(1)
	}
}

func binPath() string {
	if v := os.Getenv("YIP_BIN"); v != "" {
		return v
	}
	if p, err := os.Executable(); err == nil {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return r
		}
		return p
	}
	return "yip"
}

func printSetup(me string) {
	bin := binPath()
	fmt.Printf("# %s -- paste into %s\n\n", me, worktreeFor(me))
	fmt.Printf("## .mcp.json\n\n")
	fmt.Printf(`{
  "mcpServers": {
    "yip": { "command": %q, "args": ["serve", "--as", %q, "--line", %q] }
  }
}
`, bin, me, activeLine)
	fmt.Printf("\n## .claude/settings.json  (merge the hooks block into what is there)\n\n")
	// Guarded so the config is harmless where the binary is absent: a missing
	// yip means the hook does nothing, rather than erroring every tool call.
	// Identity and line are named so the hooks cannot resolve another line.
	g := func(event string) string { return claudeHookCommand(bin, event, activeLine, me) }
	fmt.Printf(`{
  "hooks": {
    "PostToolUse": [
      { "hooks": [ { "type": "command", "command": %q } ] }
    ],
    "Stop": [
      { "hooks": [ { "type": "command", "command": %q } ] }
    ],
    "SessionStart": [
      { "matcher": "startup|resume|compact",
        "hooks": [ { "type": "command", "command": %q } ] }
    ]
  }
}
`, g("posttooluse"), g("stop"), g("sessionstart"))
}

func doctor(as string) {
	ok := true
	say := func(good bool, f string, a ...any) {
		mark := "FAIL"
		if good {
			mark = "ok  "
		} else {
			ok = false
		}
		fmt.Printf("%s %s\n", mark, fmt.Sprintf(f, a...))
	}

	root := checkoutRoot("")
	me, err := WhoAmI(as, "")
	say(err == nil, "identity: %v", orErr(me, err))
	if launch, lerr := launchIdentity(as, ""); err == nil && lerr == nil && launch != me {
		say(true, "bound: this Claude session answers as %s in place of %s", me, launch)
	}
	say(true, "line: %s", activeLine)
	say(fileExists(Root()), "line dir: %s", Root())

	// "wrote the file" and "the file says what we meant" are different
	// claims, so check the config CONTENT, not that install ran.
	mcpOK, hooksIn := hookInstalled(root)
	say(mcpOK, "mcp server declared in %s/.mcp.json", root)
	say(len(hooksIn) > 0, "hooks declared in .claude/%s", orDash(strings.Join(hooksIn, ", ")))
	// One checkout, one registration. Two files each carrying a full set means
	// every event fires twice, at paths that can name different builds.
	if len(hooksIn) < 2 {
		say(true, "single registration")
	} else {
		say(false, "TWO registrations (%s) -- every event fires twice; re-run `yip install`",
			strings.Join(hooksIn, " + "))
	}

	// And the third claim, which nothing used to check: the thing the config
	// NAMES actually runs. A binary overwritten in place while something is
	// running from it can end up permanently SIGKILLed at exec, and the only
	// symptom is `Killed: 9` inside a hook error that never mentions yip.
	// And the FOURTH claim, which "runs" cannot make: the wired binary is THIS
	// build. Two installs at two paths, three weeks apart, both ran and both
	// answered "0.1.0" -- so a checkout wired to the old one passed doctor and
	// still had no lease tools after a restart. Compare what the wired binary
	// SAYS its version is against what this one says. Different answers mean a
	// stale install: re-run `yip install [--local]` from the current binary and
	// restart Claude Code (the running server keeps its old inode).
	self := binPath()
	for _, bin := range configuredBins(root) {
		runs, why := BinRuns(bin)
		if !runs {
			say(false, "binary DOES NOT RUN: %s -- %s", bin, why)
			continue
		}
		v := BinVersion(bin)
		switch {
		case v == serverVersion:
			say(true, "binary runs, current (%s): %s", v, bin)
		case v == "":
			say(false, "binary runs but reports no version: %s -- older than `yip version`; reinstall", bin)
		default:
			say(false, "binary STALE: %s reports %s, this yip (%s) is %s -- re-run `yip install` from the current binary, then restart Claude Code",
				bin, v, self, serverVersion)
		}
	}

	m := LoadMembers()
	for _, peer := range m.Names() {
		if peer == me {
			continue
		}
		wt := m.PathOf(peer)
		sha, br := GitTip(peer)
		p, seen := LoadPresence(peer)
		state := "no presence yet"
		if seen {
			state = fmt.Sprintf("last beat %s", describeAge(p.Age()))
		}
		if sha == "" {
			say(fileExists(wt), "peer %s: %s -- %s", peer, wt, state)
		} else {
			say(true, "peer %s: %s %s -- %s", peer, br, sha, state)
		}
	}
	seats := LoadSeats()
	for _, peer := range LineNames() {
		if s, ok := seats.Seats[peer]; ok && peer != me {
			say(true, "peer %s: %s -- %s", peer, seatDescription(s), EndpointStatus(peer))
		}
	}
	if len(LineNames()) < 2 {
		say(true, "peers: none yet -- run `yip install` in another checkout")
	}
	if err == nil {
		ldrSummary, ldrErr := checkLDRDoctor(me)
		if ldrErr != nil {
			say(false, "ldr: %v", ldrErr)
		} else if ldrSummary != "" {
			say(true, "ldr: %s", ldrSummary)
		} else if rings, rerr := RingFor(me); rerr == nil {
			say(true, "ringing: %d", len(rings))
		}
	}
	if !ok {
		os.Exit(1)
	}
}

var doctorExplicitLine string

func resolveDoctorLine(configuredLine, source string) error {
	configuredLine = strings.TrimSpace(configuredLine)
	if configuredLine == "" {
		return nil
	}
	want := slugify(configuredLine)
	if doctorExplicitLine != "" && slugify(doctorExplicitLine) != want {
		return fmt.Errorf("%s is configured for line %q, not --line %q", source, want, slugify(doctorExplicitLine))
	}
	if doctorExplicitLine == "" && os.Getenv("YIP_ROOT") == "" && os.Getenv("YIP_LINE") == "" {
		activeLine = want
	}
	return nil
}

func mcpConfiguredLine(root string) string {
	if m, err := readJSON(filepath.Join(root, ".mcp.json")); err == nil {
		if servers, ok := m["mcpServers"].(map[string]any); ok {
			if yipSrv, ok := servers["yip"].(map[string]any); ok {
				rawArgs, _ := yipSrv["args"].([]any)
				for i := 0; i+1 < len(rawArgs); i++ {
					flag, _ := rawArgs[i].(string)
					val, _ := rawArgs[i+1].(string)
					if flag == "--line" && val != "" {
						return val
					}
				}
			}
		}
	}
	if doctorExplicitLine == "" && os.Getenv("YIP_ROOT") == "" && os.Getenv("YIP_LINE") == "" {
		if hosts := linesHosting(root); len(hosts) == 1 {
			return hosts[0]
		}
	}
	return ""
}

func orDash(s string) string {
	if s == "" {
		return "(none found)"
	}
	return s
}

func orErr(s string, err error) string {
	if err != nil {
		return err.Error()
	}
	return s
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
