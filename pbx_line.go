package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
)

// The registry is published only after verified enrollment and epoch activation.
// The signed log is authoritative for actors and conversations.
type pbxLine struct {
	Archive    *pbxArchive           `json:"archive,omitempty"`
	ClientDir  string                `json:"client_dir,omitempty"`
	Paused     bool                  `json:"paused,omitempty"`
	Name       string                `json:"name"`
	ID         string                `json:"line_id"`
	Descriptor string                `json:"descriptor_digest"`
	Credential string                `json:"credential"`
	Extensions map[string]pbxBinding `json:"extensions"`
}
type pbxBinding struct {
	Revision  uint64 `json:"revision"`
	TokenHash string `json:"token_hash,omitempty"`
	Provider  string `json:"provider,omitempty"`
	Workspace string `json:"workspace,omitempty"`
	SetupPlan string `json:"setup_plan,omitempty"`
}
type pbxRequest struct {
	Mappings     map[string]string `json:"mappings,omitempty"`
	AfterEvent   int               `json:"after_event,omitempty"`
	Related      string            `json:"related,omitempty"`
	Dispute      string            `json:"dispute,omitempty"`
	Filename     string            `json:"filename,omitempty"`
	Data         []byte            `json:"data,omitempty"`
	Bay          string            `json:"bay,omitempty"`
	Ticket       string            `json:"ticket,omitempty"`
	TTL          int               `json:"ttl_seconds,omitempty"`
	Pids         []int             `json:"pids,omitempty"`
	waitSeconds  int
	AdminDir     string   `json:"admin_dir,omitempty"`
	OperatorKey  string   `json:"operator_key,omitempty"`
	Recipients   []string `json:"recipients,omitempty"`
	Kind         string   `json:"kind,omitempty"`
	AfterNote    int      `json:"after_note,omitempty"`
	Roadmap      *Roadmap `json:"roadmap,omitempty"`
	Station      string   `json:"station,omitempty"`
	Done         bool     `json:"done,omitempty"`
	All          bool     `json:"all,omitempty"`
	Broadcasts   bool     `json:"broadcasts,omitempty"`
	Roadmaps     bool     `json:"roadmaps,omitempty"`
	RoadmapWidth int      `json:"roadmap_width,omitempty"`
	ClientDir    string   `json:"client_dir,omitempty"`
	Op           string   `json:"op"`
	Line         string   `json:"line,omitempty"`
	LineID       string   `json:"line_id,omitempty"`
	Ext          string   `json:"extension,omitempty"`
	Revision     uint64   `json:"revision,omitempty"`
	TokenHash    string   `json:"token_hash,omitempty"`
	Peer         string   `json:"peer,omitempty"`
	Subject      string   `json:"subject,omitempty"`
	Body         string   `json:"body,omitempty"`
	Call         string   `json:"call,omitempty"`
	RequestID    string   `json:"request_id,omitempty"`
	After        int      `json:"after_turn,omitempty"`
	NoticeID     string   `json:"notice_id,omitempty"`
	Provider     string   `json:"provider,omitempty"`
	Workspace    string   `json:"workspace,omitempty"`
	Expect       string   `json:"expect,omitempty"`
}

func pbxMember(dir string) string   { return filepath.Join(dir, "client") }
func pbxRegistry(dir string) string { return filepath.Join(dir, "line.json") }

func (p *pbxService) createLine(ctx context.Context, name, dir string) (string, error) {
	w := wizardArgs{workspace: dir, ctx: ctx, in: bytes.NewReader(nil), progress: io.Discard}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	if _, err := w.prepareOrigin(ldrcrypto.RelayOrigin{URL: ldrcrypto.LocalPBXURL, TLSPolicy: ldrcrypto.TLSPolicyPinSPKISHA256, TLSPin: p.pin[:], SessionBinding: ldrcrypto.SessionBindingLocalPBX}); err != nil {
		return "", err
	}
	raw, err := wizardRead(w.path("line.desc.cbor"))
	if err != nil {
		return "", err
	}
	desc, digest, _, _, err := ldrcrypto.VerifyCreationDescriptor(raw)
	if err != nil {
		return "", err
	}
	if desc.RelayOrigin.SessionBinding != ldrcrypto.SessionBindingLocalPBX || !bytes.Equal(desc.RelayOrigin.TLSPin, p.pin[:]) {
		return "", errors.New("local descriptor differs from the PBX origin")
	}
	if _, existing, _, ok := p.engine.LineDescriptor(desc.LineID); ok {
		if existing != digest {
			return "", errors.New("different descriptor already provisioned for Line")
		}
	} else if _, err = p.engine.Provision(raw); err != nil {
		return "", err
	}
	if _, err = w.initialize(); err != nil {
		return "", err
	}
	client := pbxMember(dir)
	if err = wizardInitDir(client, func(tmp string) error {
		return wizardLDR("join", "request", "--dir", tmp, "--descriptor", w.path("line.desc.cbor"), "--namespace", "extensions", "--reader", "--actor-limit", "32", "--out", filepath.Join(tmp, "request.cbor"))
	}); err != nil {
		return "", err
	}
	reqPath := filepath.Join(client, "request.cbor")
	_, reqDigest, err := ldrclient.LoadJoinRequest(reqPath)
	if err != nil {
		return "", err
	}
	enroll := wizardArgs{workspace: w.path("enrollment"), ctx: ctx}
	if err = os.MkdirAll(enroll.workspace, 0700); err != nil {
		return "", err
	}
	var custody wizardCustody
	if err = wizardLoad(w.path("custody.json"), &custody); err != nil {
		return "", err
	}
	if err = enroll.challenge(custody.Operator, reqPath, reqDigest); err != nil {
		return "", err
	}
	proof := enroll.path("proof.cbor")
	exists, err := wizardExists(proof)
	if err != nil {
		return "", err
	}
	if !exists {
		if err = wizardLDR("join", "prove", "--dir", client, "--operator-pub", w.path("operator.pub"), "--request", reqPath, "--challenge", enroll.path("challenge.cbor"), "--out", proof); err != nil {
			return "", err
		}
	}
	if err = enroll.enroll(wizardAuthority{Admin: w.path("admin"), Key: custody.Operator}, reqPath, proof); err != nil {
		return "", err
	}
	if err = wizardLDR("join", "activate", "--dir", client); err != nil {
		return "", err
	}
	cl, err := ldrclient.OpenClient(client)
	if err != nil {
		return "", err
	}
	defer cl.Close()
	st := cl.Status()
	if !st.Activated || !slices.Contains(st.HasEpochKeys, uint64(st.KeyEpoch)) || st.LineID != hex.EncodeToString(desc.LineID) {
		return "", errors.New("local workstation has no verified active reader epoch")
	}
	line := pbxLine{Name: name, ID: st.LineID, Credential: st.CredID, Descriptor: hex.EncodeToString(digest[:]), Extensions: map[string]pbxBinding{}}
	if err = writeState(pbxRegistry(dir), line); err != nil {
		return "", err
	}
	if err = wizardSyncDir(filepath.Dir(dir)); err != nil {
		return "", err
	}
	return fmt.Sprintf("Local Line %s ready · %s", name, line.ID), nil
}

// A persisted Trunk always names one specific signed descriptor and credential.
func openPBXReplica(ctx context.Context, dir string, line pbxLine, open func(context.Context, string) (*ldrclient.Client, error)) (*ldrclient.Client, error) {
	if line.Paused {
		return nil, errors.New("Trunk disconnected")
	}
	path := pbxMember(dir)
	if line.ClientDir != "" {
		path = line.ClientDir
		if err := checkTrunkPath(path); err != nil {
			return nil, err
		}
	}
	cl, err := open(ctx, path)
	if err != nil {
		return nil, err
	}
	desc, digest, _, _ := cl.Descriptor()
	st := cl.Status()
	carrier := desc.RelayOrigin.SessionBinding
	validCarrier := carrier == ldrcrypto.SessionBindingLocalPBX
	if line.ClientDir != "" {
		validCarrier = pbxRemoteCarrier(carrier) && st.DirKind == ldrclient.DirKindMember
	}
	if !validCarrier || hex.EncodeToString(digest[:]) != line.Descriptor || st.LineID != line.ID || st.CredID != line.Credential {
		cl.Close()
		return nil, errors.New("PBX client and Line registry disagree")
	}
	return cl, nil
}
func openPBXClient(ctx context.Context, dir string, line pbxLine) (*ldrclient.Client, *ldrrelay.SessionClient, error) {
	return dialPBXReplica(ctx, dir, line, ldrclient.OpenClientWait)
}

func dialPBXReplica(ctx context.Context, dir string, line pbxLine, open func(context.Context, string) (*ldrclient.Client, error)) (*ldrclient.Client, *ldrrelay.SessionClient, error) {
	cl, err := openPBXReplica(ctx, dir, line, open)
	if err != nil {
		return nil, nil, err
	}
	s, err := cl.Dial(ctx, ldrcrypto.PrincipalCredential)
	if err != nil {
		cl.Close()
		return nil, nil, err
	}
	return cl, s, nil
}
func pbxRequests(dir string, line pbxLine) string {
	if line.Archive != nil {
		return filepath.Join(dir, "requests-"+line.ID)
	}
	return filepath.Join(dir, "requests")
}
func pbxReceiptDir(dir string, line pbxLine, ext string) error {
	requests := pbxRequests(dir, line)
	if err := os.MkdirAll(filepath.Join(requests, ext), 0700); err != nil {
		return err
	}
	return wizardSyncDir(requests)
}
func pbxAdd(ctx context.Context, dir string, line *pbxLine, ext string) (string, error) {
	cl, s, err := openPBXClient(ctx, dir, *line)
	if err != nil {
		return "", err
	}
	defer cl.Close()
	defer s.Close()
	if err = cl.PrepareForMutation(ctx, s, ldrcrypto.PrincipalCredential); err != nil {
		return "", err
	}
	a := cl.State().Line.Actors[ext]
	if a == nil {
		if _, err = cl.SubmitActorDeclare(ctx, s, ext, ""); err != nil {
			return "", err
		}
		a = cl.State().Line.Actors[ext]
	}
	if a == nil || !a.Live || a.Cred != line.Credential {
		return "", errors.New("actor is unavailable for this workstation")
	}
	// Publish the receipt directory before the registration. A durable signed
	// outbox operation must never outlive the directory naming its request.
	if err := pbxReceiptDir(dir, *line, ext); err != nil {
		return "", err
	}
	if _, ok := line.Extensions[ext]; !ok {
		line.Extensions[ext] = pbxBinding{}
		if err = writeState(pbxRegistry(dir), line); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("Extension %s on %s", ext, line.Name), nil
}

type pbxWriteReceipt struct {
	Dispute      string
	MeasureRev   int64
	Digest       string
	Call         string
	TurnCount    int64
	LifecycleRev int64
}

func pbxOperation(ctx context.Context, dir string, line pbxLine, r pbxRequest, reply *pbxReply) (string, error) {
	open := ldrclient.OpenObserver
	mutation := false
	switch r.Op {
	case "dispute", "measure", "attach", "call_status", "call", "say", "bye", "note", "broadcast_reply", "broadcast_read", "busy", "roadmap_post", "roadmap_at", "roadmap_clear":
		open = ldrclient.OpenClientWait
		mutation = true
	case "wait", "inbox", "disputes", "ring", "read", "result", "deliveries", "delivery_ack", "presence", "roadmaps", "broadcasts":
	default:
		return "", errors.New("unknown Extension operation")
	}
	cl, s, err := dialPBXReplica(ctx, dir, line, open)
	if err != nil {
		return "", err
	}
	defer cl.Close()
	defer s.Close()
	if mutation {
		err = cl.PrepareForMutation(ctx, s, ldrcrypto.PrincipalCredential)
	} else {
		_, err = cl.Sync(ctx, s)
	}
	if err != nil {
		return "", err
	}
	actor := cl.State().Line.Actors[r.Ext]
	if actor == nil || !actor.Live || actor.Cred != line.Credential {
		return "", errors.New("Extension no longer owns a live actor")
	}
	switch r.Op {
	case "wait", "disputes", "inbox":
		return pbxCallSummary(ctx, cl, s, r, reply)
	case "presence", "busy", "roadmaps", "roadmap_post", "roadmap_at", "roadmap_clear", "broadcasts", "broadcast_read":
		return pbxCollaboration(ctx, cl, s, r)
	case "deliveries", "delivery_ack":
		if _, err := cl.ScanDelivery(); err != nil {
			return "", err
		}
		prefix := "pbx:" + line.ID + ":"
		if r.Op == "delivery_ack" {
			id, ok := strings.CutPrefix(r.NoticeID, prefix)
			if !ok {
				return "", errors.New("delivery ID belongs to a different Line")
			}
			return "Read receipt recorded", cl.AckActorNotice(r.Ext, id)
		}
		reply.Notices = pbxActorNotices(cl, line.ID, r.Ext)
		return "", nil
	case "ring":
		calls, err := cl.ListCallSummaries(ctx, s, r.Ext, false)
		if err != nil {
			return "", err
		}
		var b bytes.Buffer
		for _, call := range calls {
			if call.Floor == r.Ext || call.PeerBye {
				fmt.Fprintf(&b, "%s  %s → %s  %s\n", call.ID, call.From, call.To, terminalText(call.Subject))
				if call.PeerBye {
					fmt.Fprintf(&b, "  %s has said bye.\n", call.Peer)
				}
			}
		}
		if b.Len() == 0 {
			return "nothing ringing.", nil
		}
		return b.String(), nil
	case "read":
		id := r.Call
		call := cl.State().Calls[id]
		if call == nil || !call.Involves(r.Ext) {
			return "", errors.New("no such call for this Extension")
		}
		const pageSize = 16
		if r.AfterEvent < 0 {
			return "", errors.New("invalid event cursor")
		}
		tr, err := cl.ReadCallEventPage(ctx, s, id, r.After, r.AfterNote, uint64(r.AfterEvent), pageSize)
		if err != nil {
			return "", err
		}
		msg := terminalText(formatLDRTranscript(tr, r.Ext, "", 0, 0))
		turn, note := r.After, r.AfterNote
		if len(tr.Turns) > 0 {
			turn = tr.Turns[len(tr.Turns)-1].Number
		}
		if len(tr.Notes) > 0 {
			note = tr.Notes[len(tr.Notes)-1].Number
		}
		if int64(turn) < call.TurnCount || int64(note) < call.NoteCount || tr.MoreEvents {
			msg += fmt.Sprintf("Continue: yip pbx read %s --since %d --since-note %d --since-event %d\n", id, turn, note, tr.EventCursor)
		}
		return msg, nil
	}
	if !pbxHex(r.RequestID, 16) {
		return "", errors.New("expected a 32-character request ID")
	}
	receipt, entry, err := pbxStageWrite(dir, line, r, cl)
	if err != nil {
		return "", err
	}
	switch {
	case entry.Status == ldrcore.OutPending:
		if r.Op == "result" {
			return fmt.Sprintf("Pending %s · request %s. Repeat the original command to reconcile.", receipt.Call, r.RequestID), nil
		}
		rep, err := cl.Send(ctx, s, entry.OpID)
		if err != nil {
			return "", err
		}
		if rep.Class != ldrcore.ClassOutcome || rep.Outcome.Kind != ldrcore.Committed {
			return "", fmt.Errorf("request %s: %s %s %s", r.RequestID, rep.Class, rep.Code, rep.Outcome.Reason)
		}
		if _, err = cl.Sync(ctx, s); err != nil {
			return "", err
		}
		return pbxCommitted(receipt.Call, r.RequestID, rep.Outcome.Seq), nil
	case entry.Status == ldrcore.OutDone && entry.OutcomeKind == ldrcore.Committed:
		return pbxCommitted(receipt.Call, r.RequestID, entry.OutcomeSeq), nil
	default:
		return "", fmt.Errorf("request %s: %s %s %s", r.RequestID, entry.Status, entry.LastCode, entry.OutcomeReason)
	}
}

func pbxActorNotices(cl *ldrclient.Client, lineID, ext string) []pbxNotice {
	var notices []pbxNotice
	for _, n := range cl.DeliverableNotices() {
		if n.Actor == ext {
			notices = append(notices, pbxNotice{ID: "pbx:" + lineID + ":" + n.ID, Kind: n.Kind, Call: n.Target, Seq: n.Seq})
			if len(notices) == pbxNoticeBatch {
				break
			}
		}
	}
	return notices
}

func pbxStageWrite(dir string, line pbxLine, r pbxRequest, cl *ldrclient.Client) (pbxWriteReceipt, ldrclient.OutboxEntry, error) {
	var receipt pbxWriteReceipt
	var entry ldrclient.OutboxEntry
	action := "pbx:" + r.Ext + ":" + r.RequestID
	path := filepath.Join(pbxRequests(dir, line), r.Ext, r.RequestID+".json")
	exists, err := wizardExists(path)
	if err != nil {
		return receipt, entry, err
	}
	for _, e := range cl.OutboxSnapshot() {
		if e.Action == action {
			if !exists {
				return receipt, entry, errors.New("signed request has lost its local receipt")
			}
			entry = e
			break
		}
	}
	if exists {
		if err = wizardLoad(path, &receipt); err != nil {
			return receipt, entry, err
		}
	}
	if r.Op != "result" {
		if r.Op != "attach" && r.Op != "bye" && (r.Body == "" || uint64(len(r.Body)) > ldrcrypto.ProfileV1().MaxPlaintextBytes) {
			return receipt, entry, errors.New("supply a nonempty message within the turn size limit")
		}
		if r.Op == "call" && (!validComponent(r.Peer) || r.Subject == "" || len(r.Subject) > 1024 || r.Peer == r.Ext) {
			return receipt, entry, errors.New("choose another Extension and a subject of up to 1024 bytes")
		}
		data := pbxCallFingerprint(line.ID, r)
		digest := fmt.Sprintf("%x", sha256.Sum256(data))
		if exists && receipt.Digest != digest {
			return receipt, entry, errors.New("request ID already belongs to another message")
		}
		if !exists {
			receipt.Digest = digest
			if r.Op == "call" {
				peer := cl.State().Line.Actors[r.Peer]
				_, local := line.Extensions[r.Peer]
				if peer == nil || !peer.Live || (line.ClientDir == "" && !local) {
					return receipt, entry, errors.New("unknown peer Extension")
				}
				receipt.Call = cl.NextCallID(r.Subject)
			} else if r.Op == "broadcast_reply" {
				bc := cl.State().Broadcasts[r.Call]
				if bc == nil || !slices.Contains(bc.Recipients, r.Ext) {
					return receipt, entry, errors.New("no addressed broadcast with that ID")
				}
				receipt.Call = r.Call
			} else {
				call := cl.State().Calls[r.Call]
				if call == nil || !call.Involves(r.Ext) || (r.Op != "note" && r.Op != "call_status" && call.Status() != "open") {
					return receipt, entry, errors.New("no such open call for this Extension")
				}
				if r.Op == "say" && call.Floor() != r.Ext {
					return receipt, entry, errors.New("this Extension does not hold the floor")
				}
				if r.Op == "bye" && slices.Contains(call.Byes, r.Ext) {
					return receipt, entry, errors.New("this Extension has already said bye")
				}
				receipt.Call = r.Call
				if r.Op == "measure" {
					disp := r.Dispute
					if disp == "" {
						for name, d := range call.Disputes {
							if !d.Resolved {
								if disp != "" {
									return receipt, entry, errors.New("choose which open dispute to measure")
								}
								disp = name
							}
						}
					}
					d := call.Disputes[disp]
					if d == nil || d.Resolved {
						return receipt, entry, errors.New("choose an open dispute on this call")
					}
					receipt.Dispute, receipt.MeasureRev = disp, d.MeasureRev[r.Ext]
				}
				receipt.TurnCount = call.TurnCount
				receipt.LifecycleRev = call.LifecycleRev
			}
			if err = writeState(path, receipt); err != nil {
				return receipt, entry, err
			}
		}
	} else if !exists {
		return receipt, entry, errors.New("no saved request with that ID")
	}
	if entry.OpID != "" {
		return receipt, entry, nil
	}
	if r.Op == "result" {
		return receipt, entry, errors.New("recorded before signing; repeat the original command with the same ID and body")
	}
	var opID string
	switch r.Op {
	case "call":
		if cl.State().Calls[receipt.Call] != nil {
			return receipt, entry, errors.New("saved call number is occupied; start a fresh request")
		}
		opID, err = cl.ComposeCallOpen(action, r.Ext, r.Peer, receipt.Call, r.Subject, r.Body, "", "")
	case "attach":
		if filepath.Base(r.Filename) != r.Filename || r.Filename == "" {
			return receipt, entry, errors.New("invalid attachment filename")
		}
		opID, err = cl.ComposeCallAttach(action, r.Ext, receipt.Call, r.Filename, r.Data)
	case "dispute":
		opID, err = cl.ComposeDisputeOpen(action, r.Ext, receipt.Call, r.Body)
	case "measure":
		call := cl.State().Calls[receipt.Call]
		if call == nil || call.Disputes[receipt.Dispute] == nil || call.Disputes[receipt.Dispute].Resolved || call.Disputes[receipt.Dispute].MeasureRev[r.Ext] != receipt.MeasureRev {
			return receipt, entry, errors.New("dispute changed before signing. Read it again")
		}
		opID, err = cl.ComposeDisputeMeasure(action, r.Ext, receipt.Call, receipt.Dispute, r.Body)
	case "call_status":
		call := cl.State().Calls[receipt.Call]
		if call == nil || call.TurnCount != receipt.TurnCount || call.LifecycleRev != receipt.LifecycleRev {
			return receipt, entry, errors.New("call changed before signing. Read it again")
		}
		opID, err = cl.ComposeCallStatus(action, r.Ext, receipt.Call, r.Kind, r.Body, r.Related)
	case "note":
		opID, err = cl.ComposeCallNote(action, r.Ext, receipt.Call, r.Body)
	case "broadcast_reply":
		opID, err = cl.ComposeBroadcastReply(action, r.Ext, receipt.Call, r.Body)
	case "say", "bye":
		call := cl.State().Calls[receipt.Call]
		if call == nil || call.TurnCount != receipt.TurnCount || call.LifecycleRev != receipt.LifecycleRev {
			return receipt, entry, errors.New("call changed before this request was signed; read the call again")
		}
		if r.Op == "say" {
			opID, err = cl.ComposeCallTurn(action, r.Ext, receipt.Call, r.Body, false, "", "")
		} else {
			opID, err = cl.ComposeCallBye(action, r.Ext, receipt.Call)
		}
	default:
		return receipt, entry, errors.New("unknown write operation")
	}
	return receipt, ldrclient.OutboxEntry{OpID: opID, Status: ldrcore.OutPending}, err
}

func pbxCommitted(call, id string, seq uint64) string {
	return fmt.Sprintf("Committed %s · sequence %d · request %s", call, seq, id)
}
