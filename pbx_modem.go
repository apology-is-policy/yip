package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/apology-is-policy/yip/internal/modem"
	"github.com/apology-is-policy/yip/internal/pbxipc"
)

const pbxModemProtocol = "yip-pbx-modem-v1"

func (p *pbxService) handleModem(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !pbxHex(token, 32) {
		http.Error(w, "private Extension session required", 403)
		return
	}
	if r.Method != "POST" || r.Header.Get("Upgrade") != pbxModemProtocol {
		http.Error(w, "invalid Modem transport", 400)
		return
	}
	var req pbxRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || !validComponent(req.Line) || !validComponent(req.Ext) || !validComponent(req.Peer) || req.Peer == req.Ext || !modem.ValidProfile(req.Kind) || (req.Op != "dial" && req.Op != "accept") {
		http.Error(w, "invalid Modem endpoint", 400)
		return
	}
	select {
	case p.modemSlots <- struct{}{}:
		defer func() { <-p.modemSlots }()
	default:
		http.Error(w, "workstation Modems busy", 429)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	end := context.AfterFunc(p.ctx, cancel)
	defer end()
	dir := filepath.Join(p.home, "lines", req.Line)
	authorized := func() (pbxLine, bool) {
		var line pbxLine
		ok := wizardLoad(pbxRegistry(dir), &line) == nil && line.valid(req.Line) && !line.Paused && pbxBound(line, req, token)
		return line, ok
	}
	line, ok := authorized()
	if !ok {
		http.Error(w, "stale Extension binding", 403)
		return
	}
	// A team Line's keys are in the unlocked workstation vault, which the PBX
	// holds. Locking the workstation ends the circuit, as it ends that
	// member's other connections.
	ctx, release := p.workstation.subscription(ctx, line.ClientDir)
	defer release()
	cl, sess, err := openPBXClient(ctx, dir, line)
	if err != nil {
		http.Error(w, err.Error(), 409)
		return
	}
	_, err = cl.Sync(ctx, sess)
	sess.Close()
	if err != nil {
		cl.Close()
		http.Error(w, err.Error(), 409)
		return
	}
	ep, err := cl.PrepareModem(req.Ext, req.Peer, req.Kind, req.Op == "dial")
	cl.Close()
	if err != nil {
		http.Error(w, err.Error(), 409)
		return
	}
	circuit, err := ep.Connect(ctx)
	if err != nil {
		http.Error(w, err.Error(), 409)
		return
	}
	defer circuit.Close()
	if _, ok := authorized(); !ok {
		http.Error(w, "Extension binding changed during consent", 403)
		return
	}
	local, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer local.Close()
	local.SetDeadline(time.Now().Add(10 * time.Minute))
	if _, err = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", pbxModemProtocol); err != nil || rw.Flush() != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(circuit, rw.Reader); done <- struct{}{} }()
	go func() { io.Copy(local, circuit); done <- struct{}{} }()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	transferred := 0
loop:
	for {
		select {
		case <-done:
			transferred++
			break loop
		case <-ctx.Done():
			break loop
		case <-ticker.C:
			if _, ok := authorized(); !ok {
				break loop
			}
		}
	}
	local.Close()
	circuit.SetDeadline(time.Now())
	circuit.Close()
	for transferred < 2 {
		<-done
		transferred++
	}
}

func openModem(ctx context.Context, binding pbxSession, peer, profile string, dial bool) (io.ReadWriteCloser, error) {
	home, err := pbxipc.Home()
	if err != nil {
		return nil, err
	}
	if _, err = pbxStart(ctx, home, "modem"); err != nil {
		return nil, err
	}
	op := "accept"
	if dial {
		op = "dial"
	}
	body, err := json.Marshal(pbxRequest{Op: op, Line: binding.Line, LineID: binding.LineID, Ext: binding.Ext, Revision: binding.Revision, Peer: peer, Kind: profile})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://pbx/v2/extension/modem", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Upgrade", pbxModemProtocol)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Authorization", "Bearer "+binding.Token)
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return pbxipc.Dial(ctx, pbxipc.API) }}
	client := http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("PBX Modem redirects forbidden") }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	rw, ok := resp.Body.(io.ReadWriteCloser)
	if !ok || resp.StatusCode != 101 || resp.Header.Get("Upgrade") != pbxModemProtocol {
		defer resp.Body.Close()
		text, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("PBX Modem: %s (%d)", strings.TrimSpace(string(text)), resp.StatusCode)
	}
	return rw, nil
}
