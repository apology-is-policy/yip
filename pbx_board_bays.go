package main

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The overview of a PBX board lists the workstation's Bays: who holds each
// one, for how much longer, why, and who waits. The classic board shows its
// shared machines in the same place. The Workstation Bays window has the full
// list, with tickets and process IDs.

type boardBayClaim struct{ Owner, State string }

type boardBay struct {
	Name, State, Holder, Reason string
	Expires                     time.Time
	Queue                       []boardBayClaim
}

const (
	bayFree        = "FREE"
	bayHeld        = "HELD"
	bayExpired     = "EXPIRED"
	bayAwaiting    = "AWAITING CLAIM"
	bayUnavailable = "UNAVAILABLE"
)

var (
	bayTicketRE = regexp.MustCompile(` · ticket [0-9a-f]+$`)
	bayQueueRE  = regexp.MustCompile(`^  \d+\. (\S+) · (queued|offered) · `)
)

// parseBayList reads the administrator's Bay list, which is the text of
// (*pbxBay).status for each Bay. A row it does not know is skipped, so a Bay
// is still listed by name when its detail has changed shape.
func parseBayList(text string) []boardBay {
	var bays []boardBay
	for _, row := range strings.Split(text, "\n") {
		if !strings.HasPrefix(row, "  ") {
			if strings.TrimSpace(row) == "" {
				continue
			}
			name, _, _ := strings.Cut(row, " · ")
			// A Bay whose record cannot be read is listed by its quoted name.
			if plain, err := strconv.Unquote(name); err == nil {
				name = plain
			}
			bays = append(bays, boardBay{Name: name})
			continue
		}
		if len(bays) == 0 {
			continue
		}
		b := &bays[len(bays)-1]
		detail := row[2:]
		switch {
		case detail == "FREE":
			b.State = bayFree
		case detail == "Awaiting claim":
			b.State = bayAwaiting
		case strings.HasPrefix(detail, "UNAVAILABLE"):
			b.State = bayUnavailable
			_, b.Reason, _ = strings.Cut(detail, " · ")
		case strings.HasPrefix(detail, "HELD by "), strings.HasPrefix(detail, "EXPIRED · still held by "):
			b.State = bayHeld
			if strings.HasPrefix(detail, "EXPIRED") {
				b.State = bayExpired
			}
			_, rest, _ := strings.Cut(detail, " by ")
			b.Holder, b.Reason, _ = strings.Cut(rest, " · ")
			b.Reason = bayTicketRE.ReplaceAllString(b.Reason, "")
		case strings.HasPrefix(detail, "expires "):
			b.Expires, _ = time.Parse(time.RFC3339, strings.TrimPrefix(detail, "expires "))
		default:
			if m := bayQueueRE.FindStringSubmatch(row); m != nil {
				b.Queue = append(b.Queue, boardBayClaim{Owner: m[1], State: m[2]})
			}
		}
	}
	return bays
}

// bayOverview is the block for the overview: its rows and one ink for each.
// Bays are shared by every Line of the workstation. An Extension of the
// board's own Line is shown by its name, another Line's as line/extension.
func bayOverview(bays []boardBay, problem, line string, now time.Time) ([]string, string) {
	rows, inks := []string{"", "WORKSTATION BAYS"}, []byte(" b")
	add := func(ink byte, row string) {
		rows = append(rows, row)
		inks = append(inks, ink)
	}
	if problem != "" {
		add('r', problem)
		return rows, string(inks)
	}
	if len(bays) == 0 {
		add(' ', "No Bays on this workstation.")
	}
	who := func(owner string) string { return strings.TrimPrefix(owner, line+"/") }
	for _, b := range bays {
		switch b.State {
		case bayFree:
			add('g', "◆ "+b.Name+"  "+b.State)
		case bayHeld:
			add('y', "◆ "+b.Name+"  "+b.State+" · "+who(b.Holder))
		case bayExpired:
			add('r', "◆ "+b.Name+"  "+b.State+" · "+who(b.Holder))
		case bayAwaiting:
			add('y', "◆ "+b.Name+"  "+b.State)
		case bayUnavailable:
			add('r', "◆ "+b.Name+"  "+b.State)
		default:
			add(' ', "◆ "+b.Name)
		}
		if b.Holder != "" && !b.Expires.IsZero() {
			if left := b.Expires.Sub(now); left > 0 {
				add(' ', "  "+span(left)+" left")
			} else {
				add(' ', "  lease ran out "+span(left)+" ago")
			}
		}
		if b.Reason != "" {
			add(' ', "  "+trunc(b.Reason, 96))
		}
		for i, c := range b.Queue {
			add('y', "  ↳ "+strconv.Itoa(i+1)+" "+who(c.Owner)+" · "+c.State)
		}
	}
	return rows, string(inks)
}

// withBayOverview places the block above the roster. The snapshot it is
// given may be the reader's cached one, so the rows go into a new slice.
func (s switchboardSnapshot) withBayOverview(rows []string, inks string) switchboardSnapshot {
	at := slices.Index(s.Overview, "ON THE LINE")
	switch {
	case at < 0:
		at = len(s.Overview)
	case at > 0 && s.Overview[at-1] == "":
		at-- // the blank row above the roster's heading stays with it
	}
	old := s.OverviewInks
	if missing := len(s.Overview) - len(old); missing > 0 {
		old += strings.Repeat(" ", missing)
	}
	overview := make([]string, 0, len(s.Overview)+len(rows))
	overview = append(overview, s.Overview[:at]...)
	overview = append(overview, rows...)
	s.Overview = append(overview, s.Overview[at:]...)
	s.OverviewInks = old[:at] + inks + old[at:]
	return s
}
