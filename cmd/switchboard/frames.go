package main

// #include "bridge.h"
// #include <stdlib.h>
import "C"

import (
	"os"
	"regexp"
	"strings"
	"unsafe"
)

// The Frame room shows every form of the board, each on one of nine shelves,
// with a line that says what it does and the command line it would run.
const (
	shelfLines = iota
	shelfCalls
	shelfBays
	shelfStation
	shelfJoin
	shelfHost
	shelfKeys
	shelfFiles
	shelfHealth
)

var shelves = []string{
	"Lines and Extensions",
	"Calls and broadcasts",
	"Bays",
	"This workstation",
	"Join a Central Office by hand",
	"Host a Central Office",
	"Keys and authority",
	"Move files between workstations",
	"Health and repair",
}

// Where the board does the same thing for you today.
const (
	viaCreate  = "Line › Create a Line…"
	viaAdd     = "Extension › Add Extension… (F8)"
	viaCompose = "Call › Compose broadcast…"
	viaNote    = "Call › Note as operator… (r)"
	viaTeam    = "Team › Administration (F5)"
	viaCards   = "Team › Workstation and cards"
)

type frameCard struct {
	shelf        int
	about, usual string
	reads        bool // it changes nothing, so it runs without a review
}

func card(shelf int, about string) frameCard { return frameCard{shelf: shelf, about: about} }
func look(shelf int, about string) frameCard {
	return frameCard{shelf: shelf, about: about, reads: true}
}
func (c frameCard) via(usual string) frameCard { c.usual = usual; return c }

// One card for each form, by its group and label.
var frameCards = map[string]frameCard{
	"Workstation PBX/Create offline Line":          card(shelfLines, "Creates a Line on this workstation's PBX. Its Extensions can call each other without a Central Office.").via(viaCreate),
	"Workstation PBX/Connect enrolled workstation": card(shelfJoin, "Opens a Trunk: brings a team's Line onto this workstation's PBX under a local name, with the folder this workstation was enrolled in."),
	"Workstation PBX/Disconnect Trunk":             card(shelfJoin, "Pauses this workstation's link to the Central Office for one Line. Connect again with the same name and folder to resume."),
	"Workstation PBX/Add Extension":                card(shelfLines, "Adds a name to a Line of this workstation's PBX. Bind Extension then gives an assistant the right to use it.").via(viaAdd),
	"Workstation PBX/Bind Extension":               card(shelfLines, "Writes the private session file with which an assistant acts as this Extension. A new file replaces the one before.").via(viaAdd),
	"Workstation PBX/Launch Codex":                 card(shelfLines, "Starts Codex in a folder as the Extension of a session file. This terminal goes to the assistant and the board closes.").via(viaAdd),
	"Workstation PBX/Launch Claude":                card(shelfLines, "Starts Claude Code in a folder as the Extension of a session file. This terminal goes to the assistant and the board closes.").via(viaAdd),
	"Workstation PBX/Launch Claude with Channels":  card(shelfLines, "Starts Claude Code with the Yip channel, which wakes it when it is idle. This terminal goes to the assistant and the board closes.").via(viaAdd),
	"Workstation PBX/Send a parcel":                card(shelfFiles, "Sends one file, up to 256 MiB, to another Extension. Its side must choose Receive a parcel within 30 seconds."),
	"Workstation PBX/Receive a parcel":             card(shelfFiles, "Takes the file another Extension is sending and saves it in this PBX's private drops folder."),
	"Workstation PBX/Offer a Git export":           card(shelfFiles, "Offers the branches of a dedicated bare repository to one other Extension. Its side must choose Fetch a Git branch within 30 seconds."),
	"Workstation PBX/Fetch a Git branch":           card(shelfFiles, "Fetches a branch another Extension is offering. It arrives as refs/yip/PEER/BRANCH in this checkout."),
	"Workstation PBX/Show MCP configuration":       look(shelfLines, "Prints the settings an assistant needs to reach Yip's tools with a session file, for pasting into its configuration by hand."),
	"Workstation PBX/Show Line and Extensions":     look(shelfLines, "Shows one Line of this workstation's PBX with its Extensions."),
	"Workstation PBX/List PBX Lines":               look(shelfLines, "Lists the Lines this workstation's PBX carries."),
	"Workstation PBX/Start workstation PBX":        card(shelfStation, "Starts this workstation's exchange in the background. Every Extension here connects to it."),
	"Workstation PBX/PBX status":                   look(shelfStation, "Says whether this workstation's exchange is running."),
	"Workstation PBX/Stop workstation PBX":         card(shelfStation, "Stops this workstation's exchange. Every Extension here loses its connection until it starts again."),
	"Workstation PBX/Review Line publication":      card(shelfHost, "Shows what moving a Line to a Central Office would do: the host it would go to and the checkpoint it would start from."),
	"Workstation PBX/Publish reviewed Line":        card(shelfHost, "Moves a Line to a Central Office for good and writes the transfer folder to send to its host. From then on the Central Office keeps the Line's order."),

	"Workstation Bays/List Bays":                look(shelfBays, "Lists the Bays of this workstation with their holders, leases, tickets and queues. With a name, that Bay alone."),
	"Workstation Bays/Add a Bay":                card(shelfBays, "Names a thing on this workstation that one assistant at a time may use, such as a build machine or a test device."),
	"Workstation Bays/Show recent activity":     look(shelfBays, "Shows who held a Bay and who waited for it."),
	"Workstation Bays/Recover an expired lease": card(shelfBays, "Frees a Bay whose lease ran out and was never given back. Check first that the work has really stopped."),

	"Set up a relay/Create host identity":       card(shelfHost, "First step, on the machine that will be the Central Office: creates its certificate and the file host.yip to send to the administrator.").via(viaTeam),
	"Set up a relay/Prepare keys and sign line": card(shelfHost, "On the administrator's workstation: creates the root keys and the operator key, and signs the Line for that host.").via(viaTeam),
	"Set up a relay/Provision on relay host":    card(shelfHost, "Back on the host: accepts the signed Line the administrator sent.").via(viaTeam),
	"Set up a relay/Start relay here":           card(shelfHost, "Runs the Central Office in this terminal until Ctrl-C. The board closes.").via(viaTeam),
	"Set up a relay/Initialize line":            card(shelfHost, "On the administrator's workstation: writes the Line's first entries to the running Central Office.").via(viaTeam),
	"Set up a relay/Show setup progress":        look(shelfHost, "Shows which setup steps are done in this folder and which comes next."),
	"Set up a relay/Accept published Line":      card(shelfHost, "On the host: takes over a Line that a workstation published, after checking the transfer folder against the fingerprint you were given."),

	"Invite a workstation/Pair through relay":            card(shelfKeys, "Opens a place at the Central Office for one new workstation and prints the secret pairing ticket to send to its owner.").via(viaTeam),
	"Invite a workstation/Approve relay workstation":     card(shelfKeys, "Waits for the new workstation's request and shows its code. Enter the code its owner confirms, and it is admitted.").via(viaTeam),
	"Invite a workstation/Cancel relay invitation":       card(shelfKeys, "Closes the place of an invitation that is no longer wanted."),
	"Invite a workstation/Create invitation":             card(shelfKeys, "Writes an invitation file for one new workstation, for a team that passes files by hand.").via(viaTeam),
	"Invite a workstation/Review workstation request":    card(shelfKeys, "Reads the request the workstation sent back and shows what it asks for.").via(viaTeam),
	"Invite a workstation/Approve workstation":           card(shelfKeys, "Confirms the request with the code its owner read to you and writes the challenge to send back.").via(viaTeam),
	"Invite a workstation/Complete enrollment":           card(shelfKeys, "Checks the workstation's proof and admits it to the Line.").via(viaTeam),
	"Invite a workstation/Pair using an exchange folder": card(shelfKeys, "Does the invitation steps through a folder both sides can reach, such as a synced one, so that no file is sent by hand."),
	"Invite a workstation/Show invitation progress":      look(shelfKeys, "Shows which steps of this invitation are done and which comes next."),

	"Join a line/Pair through relay":            card(shelfJoin, "Joins a team's Line with the secret pairing ticket its administrator sent. Creates this workstation's keys and waits to be approved.").via(viaCards),
	"Join a line/Open invitation":               card(shelfJoin, "Starts joining with an invitation file: creates this workstation's keys and the request to send back.").via(viaCards),
	"Join a line/Answer operator challenge":     card(shelfJoin, "Proves that this workstation holds its keys by answering the administrator's challenge.").via(viaCards),
	"Join a line/Activate workstation":          card(shelfJoin, "Last step, once the administrator has admitted this workstation: reads the Line's history and makes the membership usable.").via(viaCards),
	"Join a line/Declare workstation actor":     card(shelfJoin, "Registers an actor: a name on the team's Line that an Extension of this workstation speaks as."),
	"Join a line/Install fresh handover":        card(shelfJoin, "Installs the handover file of a Line that moved to a Central Office, after checking it against the fingerprint you were given."),
	"Join a line/Connect local seat":            card(shelfJoin, "Sends a project Line's calls through this workstation's membership, with one local assistant speaking as an actor."),
	"Join a line/Join using an exchange folder": card(shelfJoin, "Does the joining steps through a folder both sides can reach, such as a synced one, so that no file is sent by hand."),
	"Join a line/Show workstation progress":     look(shelfJoin, "Shows which joining steps are done in this folder and which comes next."),

	"Connect to relay/Inspect signed descriptor":  look(shelfJoin, "Reads the file a Central Office publishes about itself and shows its fingerprint, so that you can compare it with its administrator before you trust it.").via(viaCards),
	"Connect to relay/Verify relay connection":    look(shelfJoin, "Connects to the Central Office a descriptor names and checks that it is the one described."),
	"Connect to relay/Create workstation request": card(shelfJoin, "Creates this workstation's keys in a new folder and writes its request to join the Line.").via(viaCards),
	"Connect to relay/Prove workstation keys":     card(shelfJoin, "Answers the operator's challenge and writes the proof to send back.").via(viaCards),
	"Connect to relay/Activate workstation":       card(shelfJoin, "Once enrolled: reads the Line's history and makes this membership usable.").via(viaCards),
	"Connect to relay/Declare actor":              card(shelfJoin, "Registers an actor: a name on the team's Line that this workstation speaks as."),
	"Connect to relay/Remove actor":               card(shelfJoin, "Withdraws an actor this workstation registered on the team's Line."),
	"Connect to relay/Attach local line":          card(shelfJoin, "Sends a project Line's calls through a membership folder."),
	"Connect to relay/Detach local line":          card(shelfJoin, "Returns a project Line to this workstation alone. The membership stays enrolled."),

	"Enroll workstation/Inspect signed request":      look(shelfKeys, "Shows what a workstation's request asks for: the Line, its name, how many actors, and whether it may read content."),
	"Enroll workstation/Issue challenge":             card(shelfKeys, "Writes a challenge for a workstation whose request and key fingerprints you have checked, and a secret that stays here.").via(viaTeam),
	"Enroll workstation/Enroll verified workstation": card(shelfKeys, "Admits a workstation to the Line once its proof answers the challenge.").via(viaTeam),
	"Enroll workstation/Activate reader epoch":       card(shelfKeys, "Starts a new reader epoch: from now on content is encrypted for the workstations that are members today."),
	"Enroll workstation/Revoke credential":           card(shelfKeys, "Withdraws a workstation's membership of the Line."),

	"Create a Line/Workstation PBX Line": card(shelfLines, "Creates a Line on this workstation's PBX. Its Extensions can call each other without a Central Office."),
	"Create a Line/Project Line":         card(shelfLines, "Creates a Line of the older kind, which belongs to a checkout, and shows it on the board."),

	"Add Extension/Add Extension":                               card(shelfLines, "Adds an assistant to a Line as an Extension: registers its name, installs its settings in a folder and shows how to start it."),
	"Bring this Line onto a Trunk/Bring this Line onto a Trunk": card(shelfJoin, "Moves a project Line's calls to a Central Office, with an actor for each of its Extensions."),
	"Manage Lines/View another line":                            card(shelfLines, "Shows another Line on the board. The Line at the top right does the same."),
	"Extension settings/Extension settings":                     card(shelfLines, "Shows and changes where an Extension's instructions are kept and whether its local files show in Git."),

	"Manage Agents/Launch PBX Extension": card(shelfLines, "Starts the assistant of an Extension that is set up on this Line. This terminal goes to the assistant and the board closes."),
	"Manage Agents/Remove agent":         card(shelfLines, "Removes an assistant's Yip settings from its checkout and takes it off a project Line."),

	"Diagnostics/Run Doctor":                       look(shelfHealth, "Checks an assistant's setup in this folder: its settings, its hooks and its place on the Line."),
	"Diagnostics/Re-probe overdue local endpoints": card(shelfHealth, "Sends a new delivery check to each local assistant whose last one was never answered."),

	"Client tools/Client status":         look(shelfStation, "Shows a membership folder: its Line, the Central Office it uses and the last checkpoint it verified."),
	"Client tools/Sync client":           card(shelfStation, "Fetches and verifies what the Central Office has recorded since the last time."),
	"Client tools/List actors":           look(shelfStation, "Lists the actors on the team's Line: the names its workstations speak as."),
	"Client tools/Set actor addressing":  card(shelfStation, "Sets whether an actor is among the recipients when a message names none."),
	"Client tools/List registers":        look(shelfStation, "Lists the registers on the team's Line: small records, such as presence and roadmaps, that each actor keeps current."),
	"Client tools/Update actor register": card(shelfStation, "Writes a new value into one register of an actor."),

	"Relay calls/List calls":         look(shelfCalls, "Lists the calls on the team's Line that an actor takes part in, or all of them."),
	"Relay calls/Read call":          look(shelfCalls, "Prints one call on the team's Line."),
	"Relay calls/Open call":          card(shelfCalls, "Opens a call on the team's Line from one actor to another, with its first message."),
	"Relay calls/Send turn":          card(shelfCalls, "Speaks in a call as an actor. Barge speaks without holding the floor."),
	"Relay calls/Say bye":            card(shelfCalls, "Proposes to end a call as an actor."),
	"Relay calls/Add actor note":     card(shelfCalls, "Adds a note to a call as an actor. A note takes no floor and asks for no reply."),
	"Relay calls/Set call status":    card(shelfCalls, "Sets the state of a call as an actor, with a reason."),
	"Relay calls/Attach file":        card(shelfCalls, "Attaches a file to a call as an actor."),
	"Relay calls/Ratify as operator": card(shelfCalls, "Adds your note to a call on the team's Line, signed with the operator key."),
	"Relay calls/Record dispute":     card(shelfCalls, "Records a disagreement in a call: the claim that is in doubt."),
	"Relay calls/Record measurement": card(shelfCalls, "Names the command that would settle a dispute, for the participants to review."),
	"Relay calls/Resolve dispute":    card(shelfCalls, "Records how a dispute ended."),

	"Relay broadcasts/List broadcasts":    look(shelfCalls, "Lists the broadcasts on the team's Line that are addressed to an actor, or all of them."),
	"Relay broadcasts/Read broadcast":     card(shelfCalls, "Prints one broadcast as an actor."),
	"Relay broadcasts/Reply to broadcast": card(shelfCalls, "Answers a briefing or a regroup as an actor."),

	"Resources/Inspect resource configuration":    look(shelfBays, "Shows the shared resources of a project Line: the machines its assistants take turns on."),
	"Resources/Initialize resource configuration": card(shelfBays, "Gives a new project Line an empty list of shared resources. Restart every assistant on the Line first."),
	"Resources/Migrate resource configuration":    card(shelfBays, "Turns a project Line's older, built-in resources into a list you can change. Restart every assistant on the Line first."),
	"Resources/Validate configuration":            look(shelfBays, "Checks a resource file without applying it."),
	"Resources/Apply configuration":               card(shelfBays, "Replaces a project Line's shared resources with those in a file. Restart every assistant on the Line first."),

	"Host a line/Generate relay certificate": card(shelfHost, "Creates the Central Office's certificate and key in its data folder and prints the pin that the Line's descriptor will carry.").via(viaTeam),
	"Host a line/Provision signed line":      card(shelfHost, "Checks a descriptor signed by a root key and makes the Central Office carry that Line.").via(viaTeam),
	"Host a line/Serve in this terminal":     card(shelfHost, "Runs the Central Office in this terminal until Ctrl-C. The board closes.").via(viaTeam),
	"Host a line/Inspect live relay":         look(shelfHost, "Asks a running Central Office on this machine for its Lines and the state of its clock."),
	"Host a line/Inspect offline store":      look(shelfHost, "Verifies what a Central Office has stored and prints the state of its Lines. It does not need the Central Office to run."),
	"Host a line/Resume relay clock":         card(shelfHost, "Confirms that the host's clock is right again, so that a Central Office which stopped accepting entries goes on."),
	"Host a line/Monitor local admin socket": card(shelfHost, "Tells this board where a Central Office on this machine answers, so that its health shows in Line status."),

	"Line administration/Generate signing key":           card(shelfKeys, "Creates a private key and its public half, for a root or for an operator."),
	"Line administration/Sign line descriptor":           card(shelfKeys, "Writes and signs the descriptor: the file that names a Line, its two root keys and the Central Office that carries it."),
	"Line administration/Create operator reader request": card(shelfKeys, "Writes the administrator's own request to read the Line's content."),
	"Line administration/Replace root key":               card(shelfKeys, "Puts a new root key in the place of one of the two, signed with a root key."),
	"Line administration/Initialize provisioned line":    card(shelfKeys, "Writes a Line's first entry to its Central Office, signed with a root key.").via(viaTeam),
	"Line administration/Authorize operator":             card(shelfKeys, "Gives an operator key the right to admit and remove workstations, signed with a root key."),
	"Line administration/Revoke operator":                card(shelfKeys, "Takes that right away from an operator key, signed with a root key."),

	"Broadcasts/Send local briefing":     card(shelfCalls, "Sends a briefing on a project Line: a message that asks each recipient for a reply.").via(viaCompose),
	"Broadcasts/Send local announcement": card(shelfCalls, "Sends an announcement on a project Line: a message that asks for no reply.").via(viaCompose),
	"Broadcasts/Send local regroup":      card(shelfCalls, "Sends a regroup on a project Line: it asks each recipient to stop at a safe point and reply.").via(viaCompose),
	"Broadcasts/Send PBX broadcast":      card(shelfCalls, "Sends a broadcast on a Line of this workstation's PBX. Sending the same ID and text again delivers it once.").via(viaCompose),
	"Broadcasts/Send Trunk broadcast":    card(shelfCalls, "Sends a broadcast on a team's Line through this workstation's PBX, signed with the operator key.").via(viaCompose),
	"Broadcasts/Send relay broadcast":    card(shelfCalls, "Sends a broadcast on a team's Line from a membership folder, signed with the operator key."),

	"Calls/Note as operator":        card(shelfCalls, "Adds your note to a call on a project Line, marked as the operator's. The floor stays where it is.").via(viaNote),
	"Calls/Signed note as operator": card(shelfCalls, "Adds your note to a call on the team's Line, signed with the operator key.").via(viaNote),
	"Calls/Arbitrate local dispute": card(shelfCalls, "Settles a dispute on a project Line as the person at the board."),
}

func (a boardAction) card() (frameCard, bool) {
	c, ok := frameCards[a.group+"/"+a.label]
	return c, ok
}

// A job runs several commands of its own and has a dialog for them.
func (a boardAction) job() bool {
	switch a.command {
	case "@agent", "@trunk", "@workspace", "@line":
		return true
	}
	return false
}

// The words that follow "yip" when the form runs.
func (a boardAction) words() []string {
	switch a.command {
	case "@wizard-serve":
		return []string{"ldr", "wizard", "serve"}
	case "@serve":
		return []string{"relay", "serve"}
	case "@wizard-declare":
		return []string{"ldr", "actor", "declare"}
	case "@wizard-attach":
		return []string{"ldr", "attach"}
	case "@launch-pbx":
		return []string{"pbx", "ext", "launch"}
	}
	if strings.HasPrefix(a.command, "@") {
		return nil
	}
	return strings.Fields(a.command)
}

// One word of a command line as the Frame room shows it.
type frameWord struct {
	kind byte // 'a' as typed, 'm' a value the form still needs, 'n' a remark
	text string
}

var shellPlain = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

// A value as a shell would need it. A leading ~/ stays outside the quotes.
func shellWord(s string) string {
	if shellPlain.MatchString(s) {
		return s
	}
	if rest, ok := strings.CutPrefix(s, "~/"); ok && rest != "" {
		return "~/" + shellWord(rest)
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// commandLine says what the form would run with the values it holds now. A
// secret goes in on standard input, so it is given here as set or empty only.
func (a boardAction) commandLine(values []string) []frameWord {
	remark := func(text string) []frameWord { return []frameWord{{'n', text}} }
	if len(values) != len(a.fields) {
		return nil
	}
	switch a.command {
	case "@agent", "@trunk", "@workspace":
		return remark("A job in several steps, with a review before anything is changed.")
	case "@line":
		return remark("Runs no command. The board shows the Line you choose.")
	case "@monitor":
		return remark("Runs no command. This board reads the Central Office's health from that socket.")
	}
	out := []frameWord{{'a', "yip"}}
	for _, w := range a.words() {
		out = append(out, frameWord{'a', w})
	}
	if a.command == "@launch-pbx" {
		if line := os.Getenv("YIP_SWITCHBOARD_PBX"); line != "" {
			out = append(out, frameWord{'a', shellWord(line)})
		} else {
			out = append(out, frameWord{'m', "<a Line of this workstation's PBX>"})
		}
	}
	var notes []frameWord
	for i, f := range a.fields {
		v := strings.TrimSpace(values[i])
		flag := f.flag
		if i == 0 && (a.command == "@wizard-declare" || a.command == "@wizard-attach") {
			// The membership is in the folder's client directory.
			flag = "--dir"
			if v != "" {
				v = strings.TrimRight(v, "/") + "/client"
			}
		}
		if f.flag == "@stdin" {
			if v == "" && !f.optional {
				notes = append(notes, frameWord{'m', "<" + f.label + ">"})
			}
			if v != "" {
				if f.secret && strings.HasPrefix(a.command, "ldr wizard pair-join") {
					out = append(out, frameWord{'a', "--ticket-stdin"})
				}
				notes = append(notes, frameWord{'n', f.label + " goes in on standard input."})
			}
			continue
		}
		if v == "" {
			if f.flag == "--by" && os.Getenv("YIP_SWITCHBOARD_BY") != "" {
				out = append(out, frameWord{'a', f.flag}, frameWord{'a', shellWord(os.Getenv("YIP_SWITCHBOARD_BY"))})
				continue
			}
			if f.optional {
				continue
			}
			if flag != "" {
				out = append(out, frameWord{'a', flag})
			}
			out = append(out, frameWord{'m', "<" + f.label + ">"})
			continue
		}
		if f.toggle {
			out = append(out, frameWord{'a', flag})
			continue
		}
		if flag != "" {
			out = append(out, frameWord{'a', flag})
		}
		if f.flag == "--to" {
			// Names are divided by commas alone when the command gets them.
			v = strings.Join(recipients(v), ",")
		}
		out = append(out, frameWord{'a', shellWord(v)})
	}
	return append(out, notes...)
}

// The command of a form as its row in the Frame room shows it.
func (a boardAction) shown() string {
	if a.job() {
		return "a job in steps"
	}
	if a.command == "@monitor" {
		return "a board setting"
	}
	return "yip " + strings.Join(a.words(), " ")
}

func registerFrames() {
	for _, name := range shelves {
		s, free := cstrings(name)
		C.board_shelf(s[0])
		free()
	}
	for i, a := range actions {
		c, _ := a.card()
		var flags C.int
		if c.reads {
			flags |= 1
		}
		if a.job() {
			flags |= 2
		}
		s, free := cstrings(c.about, c.usual, a.shown())
		C.board_frame_card(C.int(i), C.int(c.shelf), s[0], s[1], s[2], flags)
		free()
	}
}

// The command line of a form for the values given, as the board reads it: the
// text to copy, which is empty while a value is missing, a record separator,
// then each word with its kind in front.
func (a boardAction) commandText(values []string) string {
	var copyText, shown []string
	complete := true
	for _, w := range a.commandLine(values) {
		switch w.kind {
		case 'a':
			copyText = append(copyText, w.text)
		case 'm':
			complete = false
		}
		shown = append(shown, string(w.kind)+strings.ReplaceAll(w.text, "\n", "↵"))
	}
	if !complete {
		// A placeholder in angle brackets is not for a shell.
		copyText = nil
	}
	return strings.Join(copyText, " ") + "\x1e" + strings.Join(shown, "\x1f")
}

// The caller frees the answer.
//
//export board_command_line
func board_command_line(index C.int, values **C.char, count C.int) *C.char {
	if index < 0 || int(index) >= len(actions) {
		return nil
	}
	given := make([]string, int(count))
	for i, p := range unsafe.Slice(values, int(count)) {
		given[i] = C.GoString(p)
	}
	return C.CString(actions[index].commandText(given))
}
