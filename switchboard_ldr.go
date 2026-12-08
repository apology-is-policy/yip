package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/apology-is-policy/yip/ldrclient"
)

const sbRelayKeys = "1 chat · 2 relay · 3 calls · 5 topology · n/p select · j/k scroll · q quit"

type sbRelay struct {
	ldrclient.CallObservation
	endpoints []string
}

func loadRelayBoard(ctx context.Context, att LDRAttachment, selected string, previous sbState) sbState {
	return loadRelayViews(ctx, att, selected, previous, ldrclient.ObservationViews{})
}
func loadRelayViews(ctx context.Context, att LDRAttachment, selected string, previous sbState, views ldrclient.ObservationViews) sbState {
	// An attachment can be removed or replaced while the terminal is open.
	current, ok, err := loadLDRAttachment()
	if err != nil {
		return sbState{relay: &sbRelay{}, err: err.Error()}
	}
	if !ok || current.ClientDir != att.ClientDir {
		return sbState{relay: &sbRelay{}, err: "Line attachment changed. Reopen Switchboard."}
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	snapshot, err := ldrclient.ObserveSwitchboard(ctx, att.ClientDir, selected, &previous.relay.CallObservation, views)
	if err != nil {
		if previous.relay.VerifiedAt.IsZero() || (snapshot.Status.LineID != "" &&
			(snapshot.Status.LineID != previous.relay.Status.LineID || snapshot.Status.CredID != previous.relay.Status.CredID)) {
			previous = sbState{relay: &sbRelay{CallObservation: snapshot}}
		}
		previous.relay.Stage = snapshot.Stage
		previous.err = err.Error()
		return previous
	}

	r := &sbRelay{CallObservation: snapshot}
	for _, local := range LineNames() {
		ep, err := readEndpoint(local)
		r.endpoints = append(r.endpoints, current.actorFor(local)+" · "+endpointStatusFrom(local, ep, err))
	}
	return observedCallState(r)
}

func observedCallState(r *sbRelay) sbState {
	st := sbState{relay: r}
	for _, summary := range r.Calls {
		sc := &sbCall{
			call:  &Call{ID: summary.ID, Subject: summary.Subject, From: summary.From, To: summary.To, Opened: fmtMS(summary.OpenedMS)},
			floor: summary.Floor, status: summary.Status, closed: summary.Status == "resolved",
			lastAt: fmtMS(summary.LastTimeMS), turns: summary.TurnCount,
		}
		if tr := r.Transcript; tr != nil && tr.ID == summary.ID {
			sc.entries = relayBoardEntries(tr)
		}
		st.calls = append(st.calls, sc)
	}
	return st
}

func relayBoardEntries(tr *ldrclient.CallTranscript) []sbEntry {
	// Relay sequences also order entries recorded within the same millisecond.
	type item struct {
		seq   uint64
		entry sbEntry
	}
	var items []item
	add := func(seq, ms uint64, kind, from, body string, n int) {
		items = append(items, item{seq, sbEntry{kind, from, fmtMS(ms), body, n}})
	}
	for _, t := range tr.Turns {
		kind := "TURN"
		if t.Barge {
			kind = "BARGE"
		}
		add(t.Seq, t.SeqTimeMS, kind, t.From, t.Body, t.Number)
	}
	for _, n := range tr.Notes {
		kind := "NOTE"
		if n.Kind == "human" {
			kind = "HUMAN"
		}
		add(n.Seq, n.SeqTimeMS, kind, n.From, n.Body, n.Number)
	}
	for _, e := range tr.Events {
		add(e.Seq, e.SeqTimeMS, "STATE", e.By, strings.TrimSpace(e.State+" "+e.Reason), int(e.Seq))
	}
	for _, a := range tr.Attachments {
		label := a.Name
		if label == "" {
			label = a.ReadStatus
		}
		add(a.Seq, a.SeqTimeMS, "ATTACHMENT", a.From, label, int(a.Seq))
	}
	sort.Slice(items, func(i, j int) bool { return items[i].seq < items[j].seq })
	entries := make([]sbEntry, 0, len(items))
	for _, it := range items {
		entries = append(entries, it.entry)
	}
	return entries
}

func (v *view) relayDashboard(w int, p palette) []string {
	r := v.st.relay
	out := []string{p.text(p.cyan, "RELAY STATUS")}
	add := func(style, s string) {
		for _, line := range wrap(s, w) {
			out = append(out, p.text(style, line))
		}
	}
	if r.Origin.URL != "" {
		add(p.ink, r.Origin.URL)
		add(p.muted, r.Origin.SessionBinding)
	}
	if v.st.err != "" {
		add(p.red, "! Refresh failed")
		add(p.muted, v.st.err)
	}
	if r.VerifiedAt.IsZero() {
		if v.st.err == "" {
			add(p.amber, "○ Connecting…")
		}
		return out
	}
	stampStyle := p.green
	if v.st.err != "" {
		stampStyle = p.muted
	}
	add(stampStyle, "✓ Last verified "+r.VerifiedAt.Local().Format("15:04:05 MST"))
	add(p.ink, fmt.Sprintf("Checkpoint %d · epoch %d", r.Status.CheckpointSeq, r.Status.KeyEpoch))
	add(p.muted, "Line "+r.Status.LineID)
	if len(r.endpoints) > 0 {
		out = append(out, "", p.text(p.violet, "LOCAL DELIVERY"))
		for _, e := range r.endpoints {
			add(p.ink, e)
		}
	}
	return out
}

func (v *view) relayTopology(p palette) []string {
	r := v.st.relay
	if r.VerifiedAt.IsZero() {
		return []string{"Awaiting verified line state"}
	}
	out := []string{p.text(p.cyan, "⇄ "+r.Origin.URL), p.text(p.line, "└─ ") + p.text(p.ink, "Line "+r.Status.LineID)}
	sc := v.selectedCall()
	for i, cred := range r.Credentials {
		branch, indent := "├─ ", "│  "
		if i == len(r.Credentials)-1 {
			branch, indent = "└─ ", "   "
		}
		label := fmt.Sprintf("%s · %s", cred.Namespace, cred.ID[:min(12, len(cred.ID))])
		color := p.violet
		if cred.ID == r.Status.CredID {
			label += " · this client"
		}
		if cred.Revoked {
			label += " · revoked"
			color = p.red
		}
		out = append(out, p.text(p.line, "   "+branch)+p.text(color, "◇ "+label))
		var actors []string
		for _, a := range r.Actors {
			if a.Cred != cred.ID {
				continue
			}
			name, style, glyph := a.ID, p.ink, "○"
			if sc != nil && (a.ID == sc.call.From || a.ID == sc.call.To) {
				name += " · selected call"
				style, glyph = p.cyan, "●"
			}
			if !a.Live {
				name += " · retired"
				style = p.muted
			}
			addressing := "direct address"
			if a.DefaultAddressed {
				addressing = "default audience"
			}
			name += fmt.Sprintf(" · %s · binding %d", addressing, a.BindingGen)
			actors = append(actors, p.text(style, glyph+" "+name))
		}
		for j, name := range actors {
			twig := "├─ "
			if j == len(actors)-1 {
				twig = "└─ "
			}
			out = append(out, p.text(p.line, "   "+indent+twig)+name)
		}
	}
	return out
}
