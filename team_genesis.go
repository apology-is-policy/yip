package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

const initAction = "team-line-init"
const authAction = "team-authorize-operator"

func openTeamAdmin(dir string, descriptor []byte) (*ldrclient.Client, error) {
	err := wizardInitDir(dir, func(stage string) error {
		cl, err := ldrclient.InitClientDir(ldrclient.InitDirOptions{Dir: stage, DirKind: ldrclient.DirKindAdmin, SignedDescriptor: descriptor, Activated: true})
		if err != nil {
			return err
		}
		return cl.Close()
	})
	if err != nil {
		return nil, err
	}
	cl, err := ldrclient.OpenClient(dir)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(cl.SignedDescriptor(), descriptor) {
		cl.Close()
		return nil, errors.New("local checkpoint belongs to another Line")
	}
	return cl, nil
}

// Before genesis a provisioned root can query and submit only its own intent.
// If the other root left an uncertain first send, keep its journal intact.
// The supplied root can initialize this exact descriptor independently. The
// relay serializes genesis, and the normal replica resolves the old receipt
// after genesis, when both roots have standing to reconcile it.
func resumeTeamGenesis(ctx context.Context, cl *ldrclient.Client, dir string, descriptor []byte, root *ldrclient.SigningKeyMaterial) error {
	st := cl.Status()
	if st.Suspect || st.Halted != "" {
		return ldrclient.ErrFailClosed
	}
	if st.CheckpointSeq != 0 {
		return nil
	}
	principal := ldrcrypto.RootPrincipal(root.Signer.PublicKey())
	foreign := false
	for _, entry := range cl.OutboxSnapshot() {
		if entry.Status != ldrcore.OutPending && entry.Status != ldrcore.OutReconcile {
			continue
		}
		if entry.Action != initAction || entry.OpType != "line_init" || entry.Principal.Kind != ldrcrypto.PrincipalRoot || entry.SeenSeq != 0 || entry.Gen != 1 {
			return ldrclient.ErrMustResolve
		}
		foreign = foreign || !entry.Principal.Equal(principal)
	}
	cl.AttachRootKey(root)
	session, err := cl.Dial(ctx, ldrcrypto.PrincipalRoot)
	if err != nil {
		return err
	}
	defer session.Close()
	// A prior process may have initialized the relay before it saved the
	// local checkpoint. Read the relay before retrying any first send.
	reply, err := cl.Anchor(ctx, session)
	if err == nil {
		return nil
	}
	if reply.Class != ldrcore.ClassAdmission || reply.Code != "no_line" {
		return err
	}
	if !foreign {
		return finishTeamGenesis(cl, root)
	}
	pub, err := root.Signer.PublicKey().CanonicalBytes()
	if err != nil {
		return err
	}
	recovery, err := openTeamAdmin(filepath.Join(dir, fmt.Sprintf("genesis-%x", sha256.Sum256(pub))), descriptor)
	if err != nil {
		return err
	}
	defer recovery.Close()
	if err = finishTeamGenesis(recovery, root); err != nil {
		return err
	}
	if _, err = cl.Anchor(ctx, session); err != nil {
		return err
	}
	gen, seq, head := recovery.Checkpoint()
	if !cl.HasVerifiedCheckpoint(gen, seq, head) {
		return errors.New("the relay and recovery journal disagree on the Line history")
	}
	return nil
}

func finishTeamGenesis(cl *ldrclient.Client, root *ldrclient.SigningKeyMaterial) error {
	line, err := wizardAnchor(cl, root, true, initAction)
	if err != nil || line.Generation != 0 {
		return err
	}
	return ldrInitializeClient(cl, root, io.Discard, initAction)
}
