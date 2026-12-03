package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/apology-is-policy/yip/internal/pbxipc"
	"github.com/apology-is-policy/yip/ldrvault"
)

// A Switchboard owns one helper through private inherited pipes. Vault handles
// and signing operations stay in this process for the lifetime of the board.
type teamBoardRequest struct {
	Action string
	Values []string
}
type teamBoardField struct {
	Label, Value string
	Secret       bool
}
type teamBoardButton struct{ ID, Label string }
type teamBoardPage struct {
	Title, Detail, Error, Copy, Poll string
	ExtensionLine, ExtensionName     string
	Fields                           []teamBoardField
	Buttons                          []teamBoardButton
	Unlocked                         bool
}

func (p *teamBoardPage) button(id, label string) {
	p.Buttons = append(p.Buttons, teamBoardButton{id, label})
}
func (p *teamBoardPage) field(label, value string, secret bool) {
	p.Fields = append(p.Fields, teamBoardField{label, value, secret})
}

type teamVaultLocation struct {
	Path string
	ID   []byte
}
type teamBoard struct {
	workstationPassword []byte
	runningDesk         pbxReply
	dir, page, selected string
	location            teamVaultLocation
	admin               *ldrvault.Session
	lines               []teamBoardLine
	desk                *ldrvault.Session
	join                teamJoin
	card                teamIssuedCard
	pair                *ldrvault.RecoveryPair
	phrases             [2]string
	recoveryPaths       [2]string
}

func runTeamBoard(in io.Reader, out io.Writer) error {
	home, err := pbxipc.Home()
	if err != nil {
		return err
	}
	b := &teamBoard{dir: filepath.Join(home, "team-board")}
	if err = pbxipc.EnsureHome(home); err != nil {
		return err
	}
	if err = pbxipc.EnsureHome(b.dir); err != nil {
		return err
	}
	if err = b.loadLocation(); err != nil {
		return err
	}
	defer b.lock()
	scan := bufio.NewScanner(in)
	scan.Buffer(make([]byte, 4096), 128<<10)
	enc := json.NewEncoder(out)
	for scan.Scan() {
		var r teamBoardRequest
		if err := json.Unmarshal(scan.Bytes(), &r); err != nil {
			return errors.New("invalid Switchboard request")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		page := b.step(ctx, r)
		cancel()
		if err := enc.Encode(page); err != nil {
			return err
		}
	}
	return scan.Err()
}
func (b *teamBoard) loadLocation() error {
	path := filepath.Join(b.dir, "admin-location.json")
	err := wizardLoad(path, &b.location)
	if errors.Is(err, os.ErrNotExist) {
		b.location = teamVaultLocation{Path: filepath.Join(b.dir, "admin.vault")}
		return nil
	}
	if err != nil {
		return err
	}
	if len(b.location.ID) != 16 || !filepath.IsAbs(b.location.Path) {
		return errors.New("invalid recorded admin vault location")
	}
	return nil
}
func (b *teamBoard) forgetRecovery() {
	if b.pair != nil {
		b.pair.Close()
		b.pair = nil
	}
	b.phrases = [2]string{}
	b.recoveryPaths = [2]string{}
}
func (b *teamBoard) lock() {
	b.forgetRecovery()
	b.closeDesk()
	if b.admin != nil {
		_ = b.admin.Lock(context.Background())
		b.admin = nil
	}
	b.card = teamIssuedCard{}
	b.lines = nil
	b.selected = ""
	b.page = ""
}
func (b *teamBoard) vaultPage() teamBoardPage {
	p := teamBoardPage{Title: "Team administration"}
	exists, err := wizardExists(b.location.Path)
	if err != nil {
		p.Error = err.Error()
		return p
	}
	if !exists && len(b.location.ID) > 0 {
		p.Detail = "Your recorded admin vault is missing. Locate it to reconnect this desk to the same administrator."
		p.field("Admin vault file", b.location.Path, false)
		p.field("Master password", "", true)
		p.button("locate", "Locate and unlock")
		return p
	}
	if exists {
		p.Detail = "Admin locked. Unlock this desk to manage your teams."
		p.field("Master password", "", true)
		p.button("unlock", "Unlock")
		return p
	}
	if b.page != "create" {
		p.Detail = "This desk has no admin vault. Create one to install a relay and manage who can join."
		p.button("new", "Create an admin vault")
		return p
	}
	p.Detail = fmt.Sprintf("Choose a master password of at least %d characters. Store it somewhere safe. You will need it to unlock this desk.", ldrvault.MinPasswordChars)
	p.field("Master password", "", true)
	p.field("Repeat master password", "", true)
	p.button("create", "Create vault")
	p.button("back", "Back")
	return p
}
func (b *teamBoard) unlock(action string, values []string) error {
	path := b.location.Path
	password := values[0]
	if action == "locate" {
		path = expandTeamPath(values[0])
		password = values[1]
	}
	var session *ldrvault.Session
	var err error
	if action == "create" {
		if password != values[1] {
			return errors.New("the two passwords differ")
		}
		session, err = ldrvault.Create(path, ldrvault.RoleAdmin, []byte(password))
	} else {
		session, err = ldrvault.Unlock(path, ldrvault.Expect{Role: ldrvault.RoleAdmin, VaultID: b.location.ID}, []byte(password))
	}
	if err != nil {
		return err
	}
	loc := teamVaultLocation{Path: path, ID: session.Info().VaultID}
	err = writeState(filepath.Join(b.dir, "admin-location.json"), loc)
	if err != nil {
		_ = session.Lock(context.Background())
		return err
	}
	b.location = loc
	b.admin = session
	b.page = "team"
	data, ok, err := session.ReadState("team-lines")
	if err == nil && ok {
		err = json.Unmarshal(data, &b.lines)
	}
	if err != nil {
		b.lock()
	}
	return err
}
func expandTeamPath(path string) string {
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}
func (b *teamBoard) pageView() teamBoardPage {
	if strings.HasPrefix(b.page, "desk-") {
		return b.deskPage()
	}
	if b.admin == nil {
		p := b.vaultPage()
		if b.page != "create" {
			p.button("open-desk", "Workstation and cards")
		}
		return p
	}
	p := b.installPage()
	p.Unlocked = true
	p.button("lock", "Lock admin")
	return p
}
func (b *teamBoard) step(ctx context.Context, r teamBoardRequest) teamBoardPage {
	if r.Action == "open-desk" {
		b.forgetRecovery()
		b.page = "desk-cards"
		if b.desk == nil {
			if reply, e := b.workstationRPC(ctx, pbxRequest{Op: "workstation-status"}); e == nil && reply.Message == "Unlocked" {
				if err := b.finishDesk(ctx, reply); err != nil {
					page := b.pageView()
					page.Error = err.Error()
					page.button("open-desk", "Retry connection")
					return page
				}
			}
		}
		return b.pageView()
	}
	old := b.pageView()
	if r.Action == "" || r.Action == "status" {
		return old
	}
	if !slices.ContainsFunc(old.Buttons, func(v teamBoardButton) bool { return v.ID == r.Action }) {
		old.Error = "This screen has changed. Review it again."
		return old
	}
	if r.Action != "lock" && r.Action != "back" && len(r.Values) != len(old.Fields) {
		old.Error = "Complete the fields shown on this screen."
		return old
	}
	var err error
	switch r.Action {
	case "lock":
		b.lock()
	case "desk-close":
		b.closeDesk()
		b.page = "team"
	case "back":
		b.card = teamIssuedCard{}
		b.forgetRecovery()
		b.page = "team"
		if b.admin == nil {
			b.page = ""
		}
	case "new":
		b.page = "create"
	case "create", "locate", "unlock":
		err = b.unlock(r.Action, r.Values)
	default:
		if strings.HasPrefix(b.page, "desk-") {
			err = b.deskAction(ctx, r)
		} else {
			err = b.installAction(ctx, r)
		}
	}
	p := b.pageView()
	if err != nil {
		p.Error = err.Error()
		var network *net.OpError
		if errors.As(err, &network) && network.Op == "dial" && strings.HasPrefix(network.Net, "tcp") {
			p.Error = "The host could not be reached. Check the address and port, confirm the relay or host agent is running, then retry."
		}
		for i := range p.Fields {
			if i < len(old.Fields) && i < len(r.Values) && !p.Fields[i].Secret && old.Fields[i].Label == p.Fields[i].Label {
				p.Fields[i].Value = r.Values[i]
			}
		}
	}
	return p
}
func (b *teamBoard) saveLines(tx *ldrvault.Tx, lines []teamBoardLine) error {
	raw, err := json.Marshal(lines)
	if err != nil {
		return err
	}
	return tx.PutState("team-lines", raw)
}
func (b *teamBoard) saveLine(line teamBoardLine) error {
	next := slices.Clone(b.lines)
	i := slices.IndexFunc(next, func(l teamBoardLine) bool { return l.Name == line.Name })
	if i < 0 {
		next = append(next, line)
	} else {
		next[i] = line
	}
	if err := b.admin.Update(func(tx *ldrvault.Tx) error { return b.saveLines(tx, next) }); err != nil {
		return err
	}
	b.lines = next
	return nil
}
func (b *teamBoard) current() teamBoardLine {
	for _, l := range b.lines {
		if l.Name == b.selected {
			return l
		}
	}
	return teamBoardLine{}
}
func (b *teamBoard) lineDir(l teamBoardLine) string {
	return filepath.Join(b.dir, fmt.Sprintf("line-%x", l.ID))
}
