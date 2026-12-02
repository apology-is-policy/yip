package ldrclient

import (
	"bytes"
	"context"
	"testing"

	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

// Older builds could mark an unsent genesis operation as needing
// reconciliation when the second root opened the interrupted setup.
func TestOriginalRootRecoversStoredGenesisAfterOtherRootQuery(t *testing.T) {
	env := startTestRelay(t)
	ctx := context.Background()
	dir := t.TempDir()
	cl, err := InitClientDir(InitDirOptions{Dir: dir, DirKind: DirKindAdmin, SignedDescriptor: env.rawDesc, Activated: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { cl.Close() }()
	cl.AttachRootKey(env.root1)
	desc, cd, _, _ := cl.Descriptor()
	a, _ := desc.RootKeys[0].ToCBOR()
	b, _ := desc.RootKeys[1].ToCBOR()
	prof, _ := desc.Profile.ToCBORMap()
	id, err := cl.ComposeAndPersist(ComposeParams{
		Action: "setup", OpType: "line_init", Origin: ldrcore.OriginRoot,
		Fields: ldrcrypto.Map{
			{Key: "descriptor_digest", Value: cd[:]},
			{Key: "profile", Value: prof},
			{Key: "root_keys", Value: []any{a, b}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	saved := cl.OutboxSnapshot()[0]
	cl.AttachRootKey(env.root2)
	other, err := cl.Dial(ctx, ldrcrypto.PrincipalRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := cl.ResolveAll(ctx, other, ldrcrypto.RootPrincipal(env.root2.Signer.PublicKey())); err != nil {
		t.Fatal(err)
	}
	entry := cl.OutboxSnapshot()[0]
	if entry.Status != ldrcore.OutReconcile || entry.LastCode != "no_line" {
		t.Fatalf("unexpected result for second root: %s %s", entry.Status, entry.LastCode)
	}
	if err = cl.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenClient(dir)
	if err != nil {
		t.Fatal(err)
	}
	cl = reopened
	cl.AttachRootKey(env.root1)
	original, err := cl.Dial(ctx, ldrcrypto.PrincipalRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	if err := cl.ResolveAll(ctx, original, ldrcrypto.RootPrincipal(env.root1.Signer.PublicKey())); err != nil {
		t.Fatal(err)
	}
	entry = cl.OutboxSnapshot()[0]
	if entry.Status != ldrcore.OutPending || entry.NeedsResolve || cl.Status().MustResolve ||
		entry.OpID != id || !bytes.Equal(entry.IntentBytes, saved.IntentBytes) || entry.Slot != saved.Slot {
		t.Fatal("original signer did not regain the original pending operation")
	}
	rep, err := cl.Send(ctx, original, id)
	if err != nil || rep.Outcome.Kind != ldrcore.Committed || rep.Outcome.Seq != 1 {
		t.Fatalf("genesis retry: %+v, %v", rep.Outcome, err)
	}
	if _, err := cl.Sync(ctx, original); err != nil || !cl.HasVerifiedCheckpoint(1, 1, rep.Head) {
		t.Fatalf("committed genesis missing from local history: %v", err)
	}
}
