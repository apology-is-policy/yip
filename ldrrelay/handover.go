package ldrrelay

import (
	"errors"
	"slices"

	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

// VerifyHandoverFrame is shared by both independent replayers. Only a root
// active at the frozen checkpoint can move that checkpoint to another origin.
func VerifyHandoverFrame(h *ldrcrypto.OriginHandover, seq uint64, head [32]byte, state ldrcore.State) error {
	if h == nil || seq != h.Seq {
		return nil
	}
	key, err := KeyToken(h.Signer)
	if err != nil || head != h.Head || !slices.Contains(state.Line.RootKeys, key) {
		return errors.New("handover checkpoint or active root differs from verified history")
	}
	return nil
}
