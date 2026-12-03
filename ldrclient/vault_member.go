package ldrclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"

	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrvault"
)

type vaultContextKey struct{}

// WithWorkstationVault supplies a local, unlocked member vault to scoped
// operations. File-based clients still get their keys from their own directory.
func WithWorkstationVault(ctx context.Context, vault *ldrvault.Session) context.Context {
	return context.WithValue(ctx, vaultContextKey{}, vault)
}
func workstationVaultFrom(ctx context.Context) *ldrvault.Session {
	vault, _ := ctx.Value(vaultContextKey{}).(*ldrvault.Session)
	return vault
}

type vaultEpochRecord struct {
	Generation uint64
	Check      [16]byte
	Bad        bool
}
type vaultMember struct {
	session    *ldrvault.Session
	credential ldrvault.Credential
	inventory  map[uint64]vaultEpochRecord
	keys       map[uint64]ldrvault.EpochKey
}

func (c *Client) inventoryPath() string { return filepath.Join(c.dir, "vault-epochs.json") }

func (c *Client) bindVault(s *ldrvault.Session) error {
	if s == nil {
		return errors.New("ldrclient: unlock the workstation vault in Switchboard")
	}
	if c.cfg.DirKind != DirKindMember || c.cfg.ExpectedCredID == nil || s.Info().Role != ldrvault.RoleWorkstation || !bytes.Equal(s.Info().VaultID, c.cfg.VaultID) {
		return ErrEnrollmentCheck
	}
	if _, err := os.Lstat(c.credKeyPath()); !errors.Is(err, os.ErrNotExist) {
		return errors.New("ldrclient: a vault member directory must not contain a credential key file")
	}
	if len(c.epochs.Keys) > 0 || len(c.epochs.BadWraps) > 0 {
		return ldrvault.ErrEpochConflict
	}
	cred, err := s.Credential(ldrvault.CredRef{Line: c.cfg.LineID, CredID: *c.cfg.ExpectedCredID})
	if err != nil {
		return err
	}
	c.custody = &vaultMember{session: s, credential: cred}
	c.credKeys = &CredentialKeyBundle{CredID: *c.cfg.ExpectedCredID, Signing: &SigningKeyMaterial{Alg: cred.Info().SigningKey.Alg, Signer: cred.Signer()}}
	return nil
}

func (c *Client) encryptionPublic() ldrcrypto.PublicKey {
	if c.custody != nil {
		return c.custody.credential.Info().EncryptionKey
	}
	return c.credKeys.Encryption.PublicKey()
}

// Only a wrap in verified history can supply a key for this replica. If the
// vault was restored without a key, Sync fetches that exact committed wrap.
func (c *Client) matchVaultInventory() error {
	v := c.custody
	inv := make(map[uint64]vaultEpochRecord)
	path := c.inventoryPath()
	if err := syncOutboxBarrier(path, c.syncFileFn, c.syncDirFn); err != nil {
		return err
	}
	raw, err := os.ReadFile(path)
	if err == nil {
		if err = json.Unmarshal(raw, &inv); err != nil || inv == nil {
			return ldrvault.ErrEpochConflict
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	all, err := v.credential.Epochs()
	if err != nil {
		return err
	}
	available := map[uint64]ldrvault.EpochInfo{}
	for _, i := range all {
		if record, ok := inv[i.Ref.Epoch]; ok && record.Generation == i.Ref.Generation {
			if record.Bad || record.Check != i.Check {
				return ldrvault.ErrEpochConflict
			}
			available[i.Ref.Epoch] = i
		}
	}
	keys := map[uint64]ldrvault.EpochKey{}
	seen := map[uint64]bool{}
	for _, entry := range c.entries {
		dec := entry.decoded
		if dec == nil || dec.OpType != "key_epoch_activate" || dec.Record.Expect.KeyEpoch == nil {
			continue
		}
		epoch := uint64(*dec.Record.Expect.KeyEpoch) + 1
		record, ok := inv[epoch]
		if !ok {
			continue
		}
		if record.Generation != dec.Generation {
			return ldrvault.ErrEpochConflict
		}
		for _, w := range dec.Manifest {
			if w.CredID != c.credKeys.CredID {
				continue
			}
			seen[epoch] = true
			if info, ok := available[epoch]; ok {
				k, e := v.credential.Epoch(info.Ref)
				if e != nil {
					return e
				}
				keys[epoch] = k
			}
		}
	}
	if len(seen) != len(inv) {
		return ldrvault.ErrEpochConflict
	}
	for ep, old := range v.inventory {
		if inv[ep] != old {
			return ldrvault.ErrEpochConflict
		}
	}
	v.inventory = inv
	v.keys = keys
	return nil
}

func vaultUnavailable(err error) bool {
	return errors.Is(err, ldrvault.ErrLocked) || errors.Is(err, ldrvault.ErrLocking) || errors.Is(err, ldrvault.ErrUncertain)
}

type fileEpoch []byte

func (k fileEpoch) Seal(ctx, p []byte) ([]byte, error) { return ldrcrypto.SealPayload(k, ctx, p) }
func (k fileEpoch) Open(ctx, p []byte) ([]byte, error) { return ldrcrypto.OpenPayload(k, ctx, p) }

func (c *Client) payloadKey(epoch uint64) (ldrvault.EpochKey, bool) {
	if c.custody != nil {
		k, ok := c.custody.keys[epoch]
		return k, ok
	}
	k, ok := c.epochs.Keys[epoch]
	return fileEpoch(k), ok
}
func (c *Client) hasEpoch(ep uint64) bool { _, ok := c.payloadKey(ep); return ok }
func (c *Client) epochNumbers() []uint64 {
	var out []uint64
	if c.custody != nil {
		for ep := range c.custody.keys {
			out = append(out, ep)
		}
	} else {
		for ep := range c.epochs.Keys {
			out = append(out, ep)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
func (c *Client) vaultBadWrap(ep, gen uint64) bool {
	if c.custody == nil {
		return false
	}
	r := c.custody.inventory[ep]
	return r.Bad && r.Generation == gen
}

func (c *Client) acceptVaultWrap(w ldrcrypto.EpochWrapContext, raw []byte) error {
	if c.epochsUncertain {
		return ErrEpochsUncertain
	}
	v := c.custody
	ref := ldrvault.EpochRef{Line: w.LineID, Generation: w.Generation, Epoch: w.NewEpoch}
	old, known := v.inventory[ref.Epoch]
	if known && old.Generation != ref.Generation {
		return ldrvault.ErrEpochConflict
	}
	err := v.session.Update(func(tx *ldrvault.Tx) error { return v.credential.AcceptEpochKey(tx, ref, raw, w) })
	record := vaultEpochRecord{Generation: ref.Generation}
	var key ldrvault.EpochKey
	if errors.Is(err, ldrvault.ErrBadWrap) {
		record.Bad = true
	} else if err != nil {
		return err
	} else {
		infos, e := v.credential.Epochs()
		if e != nil {
			return e
		}
		found := false
		for _, i := range infos {
			if i.Ref.Epoch == ref.Epoch && i.Ref.Generation == ref.Generation {
				record.Check = i.Check
				found = true
				break
			}
		}
		if !found {
			return ldrvault.ErrEpochConflict
		}
		key, e = v.credential.Epoch(ref)
		if e != nil {
			return e
		}
	}
	if known && record != old {
		return ldrvault.ErrEpochConflict
	}
	next := make(map[uint64]vaultEpochRecord, len(v.inventory)+1)
	for ep, r := range v.inventory {
		next[ep] = r
	}
	next[ref.Epoch] = record
	data, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err = atomicWriteFileWithHooks(c.inventoryPath(), data, 0600, c.syncFileFn, c.syncDirFn); err != nil {
		c.markEpochsUncertainOnErrLocked(err)
		return err
	}
	v.inventory = next
	if key != nil {
		v.keys[ref.Epoch] = key
	}
	return nil
}
