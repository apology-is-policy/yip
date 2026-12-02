package main

import (
	"net/http"
	"testing"

	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrrelay"
)

func TestClosedInvitationBeforeAndAfterProof(t *testing.T) {
	for _, tc := range []struct {
		status      int
		class, code string
		proof       bool
		want        string
	}{
		{http.StatusGone, ldrcore.Rejected, "cancelled", false, cardWithdrawn},
		{http.StatusConflict, ldrcore.Rejected, "already_claimed", false, cardClaimed},
		{http.StatusConflict, ldrcore.Rejected, "already_claimed", true, ""},
		{http.StatusNotFound, ldrcore.ClassAdmission, "pair_not_found", false, cardUnavailable},
		{http.StatusNotFound, ldrcore.ClassAdmission, "pair_not_found", true, "Checking membership"},
		{http.StatusServiceUnavailable, ldrcore.ClassAdmission, "clock_unavailable", false, ""},
		{http.StatusNotFound, "", "", false, ""},
	} {
		got := endedInvitation(tc.status, ldrrelay.PairStatusReply{Class: tc.class, Code: tc.code}, tc.proof)
		if got != tc.want {
			t.Errorf("%d %s %s (proof %t): got %q, want %q", tc.status, tc.class, tc.code, tc.proof, got, tc.want)
		}
	}
}
