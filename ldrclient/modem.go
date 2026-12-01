package ldrclient

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net"
	"time"

	"github.com/apology-is-policy/yip/internal/modem"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
)

// ModemEndpoint carries the narrow, reviewed peer proof for one circuit.
// Preparing an endpoint requires a synced reader. Release the replica lock
// before waiting for a human to accept the circuit.
type ModemEndpoint struct {
	circuit modem.Circuit
	route   ldrrelay.ModemRoute
	origin  ldrcrypto.RelayOrigin
	lineID  []byte
	profile [32]byte
	signer  ldrcrypto.Signer
	own     ldrcrypto.Principal
	dial    bool
}

func (c *Client) PrepareModem(me, peer, profile string, dial bool) (*ModemEndpoint, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.outboxUncertain || c.outbox.Halted != "" || c.outbox.Suspect {
		return nil, ErrFailClosed
	}
	if err := c.verifyEnrolledMemberLocked(true, false); err != nil {
		return nil, err
	}
	if me == peer || !modem.ValidProfile(profile) {
		return nil, errors.New("choose another Extension and a supported Modem profile")
	}
	own := ldrcrypto.CredentialPrincipal(c.credKeys.CredID)
	tok, err := ldrrelay.PrincipalToken(own)
	if err != nil {
		return nil, err
	}
	if c.signsNoMoreLocked(tok) {
		return nil, ErrKeyRevoked
	}
	party := func(name string) (modem.Party, error) {
		a := c.state.Line.Actors[name]
		if a == nil || !a.Live {
			return modem.Party{}, errors.New("Modem actor is unavailable")
		}
		cr := c.state.Line.Credentials[a.Cred]
		if cr == nil || !cr.Reader || cr.Revoked {
			return modem.Party{}, errors.New("Modem peer needs an enrolled reader credential")
		}
		key, err := ldrrelay.ParseKeyToken(cr.SigningKey)
		return modem.Party{Actor: name, Binding: uint64(a.BindingGen), Credential: a.Cred, Key: key}, err
	}
	a, err := party(me)
	if err != nil {
		return nil, err
	}
	b, err := party(peer)
	if err != nil {
		return nil, err
	}
	if a.Credential != ldrrelay.CredToken(own.CredID) {
		return nil, errors.New("Modem actor belongs to another workstation")
	}
	if !dial {
		a, b = b, a
	}
	return &ModemEndpoint{circuit: modem.Circuit{Line: hex.EncodeToString(c.cfg.LineID), Generation: c.ckGen, Profile: profile, Dialer: a, Acceptor: b}, route: ldrrelay.ModemRoute{Caller: a.Actor, Receiver: b.Actor, CallerBinding: a.Binding, ReceiverBinding: b.Binding, Profile: profile}, origin: c.desc.RelayOrigin, lineID: bytes.Clone(c.cfg.LineID), profile: c.profDigest, signer: c.credKeys.Signing.Signer, own: own, dial: dial}, nil
}
func (e *ModemEndpoint) Connect(ctx context.Context) (net.Conn, error) {
	s, err := ldrrelay.DialModemSession(ctx, e.origin, e.lineID, e.profile, e.circuit.Generation, e.own, e.signer)
	if err != nil {
		return nil, err
	}
	raw, err := s.UpgradeModem(ctx, e.route, e.dial)
	if err != nil {
		s.Close()
		return nil, err
	}
	// Bound the initial wait for the independently consenting peer. Context
	// cancellation also interrupts a proof exchange already past the TLS hello.
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	raw.SetDeadline(time.Now().Add(35 * time.Second))
	ch, err := e.circuit.Authenticate(ctx, raw, e.dial, e.signer)
	if err != nil {
		raw.Close()
		s.Close()
		return nil, err
	}
	raw.SetDeadline(time.Time{})
	return ch, nil
}
