package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
	"github.com/apology-is-policy/yip/ldrvault"
)

type teamBoardLine struct {
	Name, URL, Stage, Agent string
	ID, Descriptor          []byte
	HostRef                 ldrvault.HostRef
	Operator                ldrcrypto.PublicKey
	Host                    wizardHost
	Recovery                [2]string
	ProposedRoots           []ldrcrypto.PublicKey
	Cards                   []teamCardEntry
	Reader                  ldrvault.CredentialInfo
	ReaderRequestID         []byte
}

// Team setup accepts direct HTTPS origins. The path "/" and the default
// HTTPS port do not distinguish two host agents.
func teamHostPort(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port)
}

func (b *teamBoard) installPage() teamBoardPage {
	l := b.current()
	p := teamBoardPage{Title: "Team"}
	switch b.page {
	case "install":
		p.Title = "Install a relay"
		p.Detail = "Use the hostname and port your desks can reach. The relay runs in the host account’s home folder."
		p.field("Relay HTTPS address", "", false)
		p.field("First Line name", "", false)
		p.button("host", "Next")
	case "agent":
		p.Title = "Start the host agent"
		h, err := b.admin.HostControl(l.HostRef)
		if err != nil {
			p.Error = err.Error()
			break
		}
		addr := teamHostPort(l.URL)
		p.Copy = fmt.Sprintf("./yip relay agent --owner yip-admin:%x --address %s", h.PublicKey().Bytes, shellQuote(addr))
		p.Detail = "On the host, in the folder containing the verified Yip executable, run the command below. Paste the connection line it prints."
		for _, other := range b.lines {
			if other.Name != l.Name && other.HostRef == l.HostRef && other.Stage == "Ready" {
				p.Copy += " --maintenance"
				p.Detail = "This host already serves a Line. The host command asks you to confirm a brief relay pause before adding this Line. Paste its connection line here."
				break
			}
		}
		p.field("Line from the host agent", l.Agent, false)
		p.button("inspect", "Review connection")
	case "review":
		p.Title = "Review relay installation"
		p.Detail = fmt.Sprintf("Line %s\nRelay %s\n\nThe host agent is authenticated. Install will create the relay identity on the host. You will save two separately encrypted recovery keys before the Line is sent to the agent.", l.Name, l.URL)
		p.button("identity", "Install")
	case "recovery", "new-pair":
		p.Title = "Save two recovery keys"
		p.Detail = "Choose two new filenames. Each key can recover this Line and has a separate phrase. Keep the files and phrases apart."
		if b.page == "new-pair" {
			p.Detail += " Only the new pair you confirm will recover this Line. Keep any earlier files separate."
		}
		p.field("First recovery file", "", false)
		p.field("Second recovery file", "", false)
		p.button("export", "Save recovery keys")
	case "recover-export":
		p.Title = "Resume saving recovery keys"
		p.Detail = "Setup stopped before the two recovery phrases were confirmed. If you recorded both, open the original files below to keep that pair. If a file or phrase is missing, choose a new pair. The host is still waiting for this Line."
		p.field("First recovery file", l.Recovery[0], false)
		p.field("First recovery phrase", "", true)
		p.field("Second recovery file", l.Recovery[1], false)
		p.field("Second recovery phrase", "", true)
		p.button("verify-export", "Confirm saved pair and continue")
		p.button("replace-export", "Choose a new pair")
	case "phrases":
		p.Title = "Record the recovery phrases"
		p.Detail = fmt.Sprintf("Both files were saved and verified. Record each phrase separately now.\n\n%s\n%s\n\n%s\n%s", b.recoveryPaths[0], b.phrases[0], b.recoveryPaths[1], b.phrases[1])
		p.button("confirm", "I saved both phrases · continue")
	case "resume":
		p.Title = "Finish relay installation"
		p.Detail = "Unlock one recovery file for this Line to resume. The signed descriptor and the daily operator key are already saved."
		p.field("Recovery file", l.Recovery[0], false)
		p.field("Recovery phrase", "", true)
		p.button("finish", "Finish setup")
	case "issue-card", "issued-card":
		b.cardPage(&p)
	case "self-desk":
		b.selfDeskPage(&p)
	case "line":
		p.Title = "Team · " + l.Name
		p.Detail = "Relay   " + l.URL + "\nLine    " + l.Name + "\nStatus  " + l.Stage
		if l.Stage != "Ready" {
			p.button("resume", "Resume setup")
		} else {
			p.button("self-desk", "Add this desk")
			p.button("issue-card", "Issue a red card")
			for _, entry := range l.Cards {
				p.button("card/"+entry.ID, entry.Desk)
			}
		}
	default:
		p.Detail = "Admin unlocked. Install a relay or open a team on this desk."
		for _, t := range b.lines {
			p.button("line/"+t.Name, t.Name)
		}
		p.button("install", "Install a relay")
		p.button("open-desk", "Workstation and cards")
		return p
	}
	p.button("back", "Team")
	return p
}
func (b *teamBoard) installAction(ctx context.Context, r teamBoardRequest) error {
	l := b.current()
	if strings.HasPrefix(r.Action, "line/") {
		b.selected = strings.TrimPrefix(r.Action, "line/")
		b.page = "line"
		return nil
	}
	if strings.HasPrefix(r.Action, "card/") || b.page == "issue-card" || b.page == "issued-card" || r.Action == "issue-card" {
		return b.cardAction(ctx, l, r)
	}
	switch r.Action {
	case "self-desk":
		if reply, e := b.workstationRPC(ctx, pbxRequest{Op: "workstation-status"}); e == nil && reply.Message == "Unlocked" {
			if reply.WorkstationLine != l.Name || reply.WorkstationDescriptorSHA256 != fmt.Sprintf("%x", sha256.Sum256(l.Descriptor)) {
				return onlyTeamMembership(reply.WorkstationLine)
			}
			return b.finishDesk(ctx, reply)
		}
		b.page = "self-desk"
		return nil
	case "add-self":
		return b.addThisDesk(ctx, l, r.Values)
	case "install":
		b.page = "install"
		return nil
	case "host":
		name := strings.TrimSpace(r.Values[1])
		if !bayName(name) {
			return errors.New("enter a lowercase Line name with letters, digits, hyphens or underscores")
		}
		address := strings.TrimSpace(r.Values[0])
		if !strings.Contains(address, "://") {
			address = "https://" + address
		}
		h := wizardHost{Version: 1, URL: address, Pin: strings.Repeat("01", 32)}
		if _, err := h.origin(); err != nil {
			return fmt.Errorf("relay HTTPS address: %w", err)
		}
		for _, other := range b.lines {
			if other.Name == name {
				return errors.New("that Line already exists on this desk; open it from Team")
			}
		}
		l = teamBoardLine{Name: name, URL: address, Stage: "Awaiting host agent", ID: make([]byte, 16)}
		if _, err := rand.Read(l.ID); err != nil {
			return err
		}
		next := slices.Clone(b.lines)
		err := b.admin.Update(func(tx *ldrvault.Tx) error {
			for _, prior := range next {
				if strings.EqualFold(teamHostPort(prior.URL), teamHostPort(address)) {
					l.URL = prior.URL
					l.HostRef = prior.HostRef
					break
				}
			}
			var err error
			if l.HostRef == (ldrvault.HostRef{}) {
				l.HostRef, _, err = tx.NewHostControl()
				if err != nil {
					return err
				}
			}
			l.Operator, err = tx.NewOperatorKey(l.ID, ldrcrypto.AlgEd25519)
			if err != nil {
				return err
			}
			next = append(next, l)
			return b.saveLines(tx, next)
		})
		if err != nil {
			return err
		}
		b.lines = next
		b.selected = name
		b.page = "agent"
		return nil
	case "resume":
		switch {
		case len(l.Descriptor) > 0:
			b.page = "resume"
		case len(l.ProposedRoots) == 2:
			b.page = "recover-export"
		case l.Host.URL != "":
			b.page = "new-pair"
		default:
			b.page = "agent"
		}
		return nil
	case "inspect":
		line := strings.TrimSpace(r.Values[0])
		addr, _, err := riaParseLine(line)
		if err != nil {
			return err
		}
		if !strings.EqualFold(addr, teamHostPort(l.URL)) {
			return errors.New("the agent address differs from the relay host and port you entered")
		}
		if l.Agent != "" && l.Agent != line {
			return errors.New("this host already has a different pinned agent; check the host identity")
		}
		l.Agent = line
		if _, err = b.dialHost(ctx, l); err != nil {
			return err
		}
		if err = b.saveLine(l); err != nil {
			return err
		}
		b.page = "review"
		return nil
	case "identity":
		c, err := b.dialHost(ctx, l)
		if err != nil {
			return err
		}
		h, err := c.Identity(ctx, l.URL, false)
		if err != nil {
			return err
		}
		l.Host = h
		l.Stage = "Awaiting recovery keys"
		if err = b.saveLine(l); err != nil {
			return err
		}
		b.page = "recovery"
		return nil
	case "replace-export":
		// The replacement is persisted only when the operator exports it.
		b.page = "new-pair"
		return nil
	case "verify-export":
		if len(l.ProposedRoots) != 2 {
			return errors.New("no recorded pair to confirm")
		}
		var keys [2]ldrvault.RecoverySigner
		for i, label := range []string{ldrvault.RecoveryLabelA, ldrvault.RecoveryLabelB} {
			path := expandTeamPath(r.Values[2*i])
			data, e := wizardRead(path)
			if e != nil {
				return e
			}
			k, e := ldrvault.OpenRecoveryKey(data, r.Values[2*i+1])
			if e != nil {
				return fmt.Errorf("recovery file %d could not be opened with that phrase", i+1)
			}
			defer k.Close()
			if !bytes.Equal(k.LineID(), l.ID) || k.Label() != label || !l.ProposedRoots[i].Equal(k.PublicKey()) {
				return fmt.Errorf("recovery file %d differs from the pair recorded for this Line", i+1)
			}
			l.Recovery[i] = path
			keys[i] = k
		}
		return b.confirmRecovery(ctx, l, keys[0])
	case "export":
		paths := [2]string{expandTeamPath(r.Values[0]), expandTeamPath(r.Values[1])}
		for _, p := range paths {
			if !filepath.IsAbs(p) {
				return errors.New("choose an absolute filename or a path beginning with ~/ for each key")
			}
		}
		pair, err := ldrvault.NewRecoveryPair(ldrcrypto.AlgEd25519)
		if err != nil {
			return err
		}
		defer func() {
			if b.pair != pair {
				pair.Close()
			}
		}()
		for _, path := range paths {
			exists, e := wizardExists(path)
			if e != nil {
				return e
			}
			if exists {
				return fmt.Errorf("a file already exists at %s; choose a new recovery filename", path)
			}
		}
		if filepath.Clean(paths[0]) == filepath.Clean(paths[1]) {
			return errors.New("choose two different recovery filenames")
		}
		first, second := pair.PublicKeys()
		l.ProposedRoots = []ldrcrypto.PublicKey{first, second}
		l.Recovery = paths
		if err = b.saveLine(l); err != nil {
			return err
		}
		b.page = "recover-export"
		a, z, err := pair.Export(l.ID, paths[0], paths[1])
		if err != nil {
			return err
		}
		b.forgetRecovery()
		b.pair = pair
		b.phrases = [2]string{a, z}
		b.recoveryPaths = paths
		b.page = "phrases"
		return nil
	case "confirm":
		if b.pair == nil {
			return errors.New("save the two recovery keys first")
		}
		root, _ := b.pair.Signers()
		defer b.forgetRecovery()
		b.page = "recover-export"
		return b.confirmRecovery(ctx, l, root)
	case "finish":
		data, err := wizardRead(expandTeamPath(r.Values[0]))
		if err != nil {
			return err
		}
		key, err := ldrvault.OpenRecoveryKey(data, r.Values[1])
		if err != nil {
			return err
		}
		defer key.Close()
		desc, _, _, _, err := ldrcrypto.VerifyCreationDescriptor(l.Descriptor)
		if err != nil {
			return err
		}
		if !bytes.Equal(key.LineID(), l.ID) || !slices.ContainsFunc(desc.RootKeys, key.PublicKey().Equal) {
			return errors.New("this recovery key belongs to a different Line")
		}
		return b.finishHost(ctx, l, key)
	}
	return errors.New("unknown Team action")
}
func (b *teamBoard) confirmRecovery(ctx context.Context, l teamBoardLine, root ldrcrypto.Signer) error {
	origin, err := l.Host.origin()
	if err != nil {
		return err
	}
	signed, err := ldrcrypto.SignCreationDescriptor(root, ldrcrypto.CreationDescriptor{Version: 1, Generation: 1, LineID: l.ID, RootKeys: l.ProposedRoots, RelayOrigin: origin, Profile: ldrcrypto.ProfileV1()})
	if err != nil {
		return err
	}
	l.Descriptor, err = signed.MarshalCanonical()
	if err != nil {
		return err
	}
	l.ProposedRoots = nil
	l.Stage = "Recovery keys saved"
	if err = b.saveLine(l); err != nil {
		return err
	}
	b.page = "resume"
	return b.finishHost(ctx, l, root)
}

func (b *teamBoard) dialHost(ctx context.Context, l teamBoardLine) (*riaConn, error) {
	h, err := b.admin.HostControl(l.HostRef)
	if err != nil {
		return nil, err
	}
	return riaDial(ctx, l.Agent, h)
}
func (b *teamBoard) finishHost(ctx context.Context, l teamBoardLine, root ldrcrypto.Signer) error {
	origin, err := l.Host.origin()
	if err != nil {
		return err
	}
	probe, cancel := context.WithTimeout(ctx, 2*time.Second)
	reachable := ldrrelay.ProbeOrigin(probe, origin) == nil
	cancel()
	if !reachable {
		c, err := b.dialHost(ctx, l)
		if err != nil {
			return fmt.Errorf("the pinned relay and its installation agent could not be reached; check the host and resume: %w", err)
		}
		id, d, err := c.Line(ctx, l.Descriptor)
		if err != nil {
			return err
		}
		h, err := c.Finish(ctx, l.Host, []riaLine{riaLineOf(id, d)})
		// When the receipt was lost, only a connection to the pinned relay
		// followed by authenticated Line initialization can establish success.
		if err != nil && !riaNeedsReconciling(err) {
			return err
		}
		if err != nil {
			h = riaHandover{Relay: l.Host}
		}
		wait, done := context.WithTimeout(ctx, 12*time.Second)
		err = riaAwaitRelay(wait, h)
		done()
		if err != nil {
			return err
		}
	}
	dir := b.lineDir(l)
	cl, err := openTeamAdmin(dir, l.Descriptor)
	if err != nil {
		return err
	}
	defer cl.Close()
	km := &ldrclient.SigningKeyMaterial{Alg: root.PublicKey().Alg, Signer: root}
	if err = resumeTeamGenesis(ctx, cl, dir, l.Descriptor, km); err != nil {
		return err
	}
	_, err = wizardAnchor(cl, km, true, authAction)
	if err != nil {
		return err
	}
	tok, err := ldrrelay.KeyToken(l.Operator)
	if err != nil {
		return err
	}
	if !slices.Contains(cl.State().Line.Operators, tok) {
		s, err := cl.Dial(ctx, ldrcrypto.PrincipalRoot)
		if err != nil {
			return err
		}
		defer s.Close()
		key, err := l.Operator.ToCBOR()
		if err != nil {
			return err
		}
		op, err := cl.ComposeAndPersist(ldrclient.ComposeParams{Action: authAction, Origin: ldrcore.OriginRoot, OpType: "operator_key_authorize", Expect: ldrcrypto.ExpectMap{"root_rev": uint64(cl.State().Line.RootRev)}, Fields: ldrcrypto.Map{{Key: "operator_key", Value: key}}})
		if err != nil {
			return err
		}
		rep, err := cl.Send(ctx, s, op)
		if err != nil {
			return err
		}
		if rep.Outcome.Kind != ldrcore.Committed {
			return fmt.Errorf("operator authorization did not commit: %s", rep.Code)
		}
		if _, err = cl.Sync(ctx, s); err != nil {
			return err
		}
	}
	if !slices.Contains(cl.State().Line.Operators, tok) {
		return errors.New("the relay has not confirmed this operator yet")
	}
	l.Stage = "Ready"
	if err = b.saveLine(l); err != nil {
		return err
	}
	b.page = "line"
	return nil
}
