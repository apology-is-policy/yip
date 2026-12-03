package ldrclient

import (
	"bytes"
	"errors"

	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
)

func (c *Client) awaitingHandoverLocked() bool {
	return c.desc.Handover != nil && c.ckSeq < c.desc.Handover.Seq
}

// ApplyOriginHandover changes only the authenticated route. Verified frames,
// local epoch keys, cursors and original operation identities stay in place.
// OpenClient holds the directory lock. Invoke before opening a network session.
func (c *Client) ApplyOriginHandover(raw []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	desc, err := c.checkOriginHandoverLocked(raw)
	if err != nil {
		return err
	}
	if bytes.Equal(c.cfg.SignedDescriptor, raw) {
		return nil
	}
	next := c.cfg
	next.SignedDescriptor = bytes.Clone(raw)
	if err = saveConfig(c.configPath(), next); err != nil {
		return err
	}
	c.cfg = next
	c.desc = desc
	return nil
}

func (c *Client) CheckOriginHandover(raw []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.checkOriginHandoverLocked(raw)
	return err
}
func (c *Client) checkOriginHandoverLocked(raw []byte) (ldrcrypto.CreationDescriptor, error) {
	desc, cd, gen, _, err := ldrcrypto.VerifyLineBootstrap(raw)
	if err != nil {
		return desc, err
	}
	h := desc.Handover
	if h == nil || cd != c.cfg.DescriptorDigest || gen != c.cfg.GenesisAnchor {
		return desc, errors.New("handover belongs to another Line")
	}
	if bytes.Equal(c.cfg.SignedDescriptor, raw) {
		return desc, nil
	}
	if !bytes.Equal(c.cfg.SignedDescriptor, h.Genesis) || c.ckSeq > h.Seq {
		return desc, errors.New("another handover or later checkpoint already installed")
	}
	if c.outbox.Suspect || c.outbox.Halted != "" {
		return desc, ErrFailClosed
	}
	if err = ldrrelay.VerifyHandoverFrame(h, c.ckSeq, c.ckHead, c.state); err != nil {
		return desc, err
	}
	return desc, nil
}
