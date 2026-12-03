package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

// Only the workstation administration socket dispatches this operation.
func pbxCreateBroadcast(ctx context.Context, dir string, line pbxLine, r pbxRequest) (string, error) {
	if !validComponent(r.Call) || !slices.Contains([]string{"announcement", "briefing", "regroup"}, r.Kind) || strings.TrimSpace(r.Body) == "" || len(r.Recipients) == 0 {
		return "", errors.New("enter a broadcast ID, a kind (announcement, briefing or regroup), recipients and a message")
	}
	recipients := slices.Clone(r.Recipients)
	slices.Sort(recipients)
	for i, ext := range recipients {
		if !validComponent(ext) || i > 0 && recipients[i-1] == ext {
			return "", errors.New("enter distinct Extension names for recipients")
		}
	}
	if line.Paused {
		return "", errors.New("Trunk disconnected")
	}
	admin, key := r.AdminDir, r.OperatorKey
	if line.ClientDir == "" {
		if admin != "" || key != "" {
			return "", errors.New("offline Lines use this PBX's local operator")
		}
		var custody wizardCustody
		if err := wizardLoad(filepath.Join(dir, "custody.json"), &custody); err != nil {
			return "", err
		}
		admin, key = filepath.Join(dir, "admin"), custody.Operator
	} else if !filepath.IsAbs(admin) || !filepath.IsAbs(key) {
		return "", errors.New("a Trunk broadcast requires an operator client directory and operator signing key")
	}
	cl, err := ldrclient.OpenClientWait(ctx, admin)
	if err != nil {
		return "", err
	}
	defer cl.Close()
	desc, digest, _, _ := cl.Descriptor()
	st := cl.Status()
	carrier := desc.RelayOrigin.SessionBinding
	if st.DirKind != ldrclient.DirKindAdmin || st.LineID != line.ID || hex.EncodeToString(digest[:]) != line.Descriptor ||
		(line.ClientDir == "" && carrier != ldrcrypto.SessionBindingLocalPBX) || (line.ClientDir != "" && !pbxRemoteCarrier(carrier)) {
		return "", errors.New("operator directory does not match the selected PBX Line")
	}
	signer, err := ldrclient.LoadSigningKey(key)
	if err != nil {
		return "", err
	}
	cl.AttachOperatorKey(signer)
	s, err := cl.Dial(ctx, ldrcrypto.PrincipalOperator)
	if err != nil {
		return "", err
	}
	defer s.Close()
	if err = cl.PrepareForMutation(ctx, s, ldrcrypto.PrincipalOperator); err != nil {
		return "", err
	}
	prefix := "pbx-broadcast:" + r.Call + ":"
	raw, _ := json.Marshal([]any{r.Kind, recipients, r.Body})
	action := prefix + pbxTokenHash(string(raw))
	committed := func(seq uint64) string { return fmt.Sprintf("Broadcast %s committed at sequence %d", r.Call, seq) }
	var opID string
	for _, entry := range cl.OutboxSnapshot() {
		if !strings.HasPrefix(entry.Action, prefix) {
			continue
		}
		if entry.Action != action {
			return "", errors.New("broadcast ID already used with different contents")
		}
		if entry.Status == ldrcore.OutDone && entry.OutcomeKind == ldrcore.Committed {
			return committed(entry.OutcomeSeq), nil
		}
		if entry.Status != ldrcore.OutPending {
			return "", fmt.Errorf("broadcast %s: %s %s %s", r.Call, entry.Status, entry.LastCode, entry.OutcomeReason)
		}
		opID = entry.OpID
		break
	}
	if opID == "" {
		state := cl.State()
		if state.Broadcasts[r.Call] != nil {
			return "", errors.New("broadcast ID already exists on this Line")
		}
		for _, ext := range recipients {
			if a := state.Line.Actors[ext]; a == nil || !a.Live {
				return "", fmt.Errorf("no live Extension named %q on this Line", ext)
			}
		}
		opID, err = cl.ComposeBroadcastCreate(action, r.Call, r.Kind, "operator", r.Body, recipients, false)
		if err != nil {
			return "", err
		}
	}
	rep, err := cl.Send(ctx, s, opID)
	if err != nil {
		return "", err
	}
	if rep.Class != ldrcore.ClassOutcome || rep.Outcome.Kind != ldrcore.Committed {
		return "", fmt.Errorf("broadcast %s: %s %s %s", r.Call, rep.Class, rep.Code, rep.Outcome.Reason)
	}
	if _, err = cl.Sync(ctx, s); err != nil {
		return "", err
	}
	return committed(rep.Outcome.Seq), nil
}
