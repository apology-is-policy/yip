package main

import (
	"os"
	"testing"
)

// Probe only, not for merging. It leaves a relay folder with one installed
// line and no relay running, for the shell steps of the probe's workflow.
func TestRIAProbePrepareFolder(t *testing.T) {
	ws := os.Getenv("YIP_PROBE_WS")
	if ws == "" {
		t.Skip("probe only")
	}
	useHelperRelay(t)
	b := newRIABoard(t)
	host, lines, addr, _ := riaRunningRelay(t, ws, b, 1)
	stopHelperRelays()
	t.Logf("relay at %s, listening on %s, line %s", host.URL, addr, lines[0].LineID)
}
