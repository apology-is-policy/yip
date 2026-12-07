package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/apology-is-policy/yip/internal/pbxipc"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
	"github.com/apology-is-policy/yip/ldrstore"
)

const pbxProtocol = 1
const pbxBodyLimit = 2 * 1024 * 1024

type pbxHealth struct {
	Protocol     int      `json:"protocol"`
	Build        string   `json:"build"`
	PID          int      `json:"pid"`
	Executable   string   `json:"executable"`
	Capabilities []string `json:"capabilities"`
}
type pbxReply struct {
	WorkstationMember           string `json:"workstation_member,omitempty"`
	WorkstationLine             string `json:"workstation_line,omitempty"`
	WorkstationDescriptorSHA256 string `json:"workstation_descriptor_sha256,omitempty"`
	WorkstationActor            string `json:"workstation_actor,omitempty"`
	Modem                       bool   `json:"modem,omitempty"`
	CallTools                   bool   `json:"call_tools,omitempty"`
	Waiting                     bool   `json:"waiting,omitempty"`
	Bays                        bool   `json:"bays,omitempty"`
	BayQueued                   bool   `json:"bay_queued,omitempty"`
	BayTicket                   string `json:"bay_ticket,omitempty"`
	bayChanged                  bool
	Collaboration               bool                 `json:"collaboration,omitempty"`
	Trunk                       bool                 `json:"trunk,omitempty"`
	Message                     string               `json:"message,omitempty"`
	Error                       string               `json:"error,omitempty"`
	Health                      *pbxHealth           `json:"health,omitempty"`
	LineID                      string               `json:"line_id,omitempty"`
	Revision                    uint64               `json:"revision,omitempty"`
	Board                       *switchboardSnapshot `json:"board,omitempty"`
	Tag                         string               `json:"tag,omitempty"`
	Provider                    string               `json:"provider,omitempty"`
	Workspace                   string               `json:"workspace,omitempty"`
	SessionFile                 string               `json:"session_file,omitempty"`
	Notices                     []pbxNotice          `json:"notices,omitempty"`
}
type pbxService struct {
	workstation pbxWorkstation
	modemSlots  chan struct{}
	bayMu       sync.Mutex
	ctx         context.Context
	publishMu   sync.Mutex
	trunkMu     sync.Mutex
	trunks      map[string]*pbxTrunk
	home, admin string
	pin         [32]byte
	engine      *ldrrelay.RelayEngine
	stop        context.CancelFunc
	slots       chan struct{}
	watchSlots  chan struct{}
	lineMu      sync.Mutex
	lines       map[string]*pbxLineLock
	contacts    sync.Map // Line and Extension → time of the last request that was not waiting
}

func pbxSecret(size int) (string, error) {
	b := make([]byte, size)
	_, err := rand.Read(b)
	return hex.EncodeToString(b), err
}
func pbxHex(s string, size int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == size && hex.EncodeToString(b) == s
}
func pbxTokenHash(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
func pbxEqual(a, b string) bool    { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
func pbxAdminKey(home string, create bool) (string, error) {
	path := filepath.Join(home, "admin.key")
	if err := pbxipc.PrivateFile(path); err != nil {
		if !create || !os.IsNotExist(err) {
			return "", err
		}
		key, err := pbxSecret(32)
		if err != nil {
			return "", err
		}
		if err = wizardSave(path, []byte(key)); err != nil {
			return "", err
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if !pbxHex(string(raw), 32) {
		return "", errors.New("invalid PBX administrator key")
	}
	return string(raw), nil
}
func pbxHTTP(handler http.Handler) *http.Server {
	return &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 2 * time.Minute, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 8192}
}

// The private home and persistent lock inode together identify the writer.
func pbxGuard(path string, mode int) (func(), error) {
	if err := pbxipc.PrivateFile(path + ".lock"); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return fileGuardMode(path, mode)
}

func pbxServe(parent context.Context, home string) (result error) {
	// serve runs in its own process. Protect sockets from their very first
	// appearance and apply the same private defaults to bootstrap artifacts.
	previousMask := syscall.Umask(0077)
	defer syscall.Umask(previousMask)
	if err := pbxipc.EnsureHome(home); err != nil {
		return err
	}
	unlock, err := pbxGuard(filepath.Join(home, "instance"), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		return fmt.Errorf("PBX writer lock: %w", err)
	}
	defer unlock()
	ctx, cancel := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer cancel()
	admin, err := pbxAdminKey(home, true)
	if err != nil {
		return err
	}
	engdir := filepath.Join(home, "engine")
	cert, key := filepath.Join(engdir, "tls", "origin.crt"), filepath.Join(engdir, "tls", "origin.key")
	pin, err := ldrrelay.InitSelfSignedCert(cert, key, []string{"pbx.invalid"})
	if err != nil {
		return err
	}
	cfg, err := ldrrelay.ServerTLSConfig(cert, key)
	if err != nil {
		return err
	}
	store, err := ldrstore.OpenFileStore(engdir)
	if err != nil {
		return err
	}
	engine, err := ldrrelay.NewRelayEngine(store, ldrrelay.DefaultClockConfig(), ldrrelay.RealClockSource())
	if err != nil {
		store.Close()
		return err
	}
	defer func() { result = errors.Join(result, engine.Shutdown()) }()
	inner, err := pbxipc.Listen(home, pbxipc.Engine)
	if err != nil {
		return err
	}
	defer inner.Close()
	r := ldrrelay.NewRelayServer(engine)
	transport := pbxHTTP(r)
	transport.ConnContext = func(ctx context.Context, _ net.Conn) context.Context { return ldrrelay.WithLocalPBXCarrier(ctx) }
	r.TrackConnections(transport)
	api, err := pbxipc.Listen(home, pbxipc.API)
	if err != nil {
		return err
	}
	defer api.Close()
	p := &pbxService{modemSlots: make(chan struct{}, 8), ctx: ctx, trunks: make(map[string]*pbxTrunk), home: home, admin: admin, pin: pin, engine: engine, stop: cancel, slots: make(chan struct{}, 32), watchSlots: make(chan struct{}, 96)}
	if err = p.initBays(); err != nil {
		return err
	}
	p.lines = make(map[string]*pbxLineLock)
	if err = p.restoreTrunks(); err != nil {
		cancel()
		p.waitTrunks()
		return err
	}
	server := pbxHTTP(p)
	server.BaseContext = func(net.Listener) context.Context { return ctx }
	failed := make(chan error, 2)
	go func() { failed <- transport.Serve(tls.NewListener(inner, cfg)) }()
	go func() { failed <- server.Serve(api) }()
	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-failed:
	}
	// Drain public operations before closing their internal TLS sessions or WAL.
	// Every operation has a deadline, including clients suspended mid-request.
	cancel()
	server.Shutdown(context.Background())
	p.waitTrunks()
	_, _ = p.workstation.operation(context.Background(), home, pbxRequest{Op: "workstation-lock"})
	transport.Shutdown(context.Background())
	return serveErr
}

func (p *pbxService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v2/extension/modem" {
		p.handleModem(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet && r.URL.Path == "/v2/health" {
		exe, _ := os.Executable()
		json.NewEncoder(w).Encode(pbxReply{Health: &pbxHealth{Protocol: pbxProtocol, Build: serverVersion, PID: os.Getpid(), Executable: exe, Capabilities: []string{"local-lines", "extension-calls", "extension-delivery", "extension-setup", "switchboard-observe", "shared-trunk", "extension-collaboration", "host-bays", "provider-ringers", "call-tools", "modem", "line-cutover", "team-workstation"}}})
		return
	}
	fail := func(code int, err error) {
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(pbxReply{Error: err.Error()})
	}
	admin := r.URL.Path == "/v2/admin"
	watch := r.URL.Path == "/v2/extension/wait"
	if r.Method != http.MethodPost || (!admin && !watch && r.URL.Path != "/v2/extension") {
		fail(404, errors.New("unknown PBX request"))
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !pbxHex(token, 32) || (admin && !pbxEqual(token, p.admin)) {
		fail(403, errors.New("PBX authority required"))
		return
	}
	slots := p.slots
	if watch {
		slots = p.watchSlots
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		fail(429, errors.New("PBX busy; retry this request"))
		return
	}
	var req pbxRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, pbxBodyLimit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.Decode(new(any)) != io.EOF {
		fail(400, errors.New("invalid PBX request body"))
		return
	}
	if watch != (req.Op == "watch-deliveries") {
		fail(400, errors.New("unexpected PBX operation"))
		return
	}
	if strings.HasPrefix(req.Op, "workstation-") {
		if !admin {
			fail(403, errors.New("PBX administration is required"))
			return
		}
		reply, err := p.workstation.operation(r.Context(), p.home, req)
		clear(req.Data)
		if err != nil {
			fail(409, err)
			return
		}
		json.NewEncoder(w).Encode(reply)
		return
	}
	if admin && req.Op == "stop" {
		json.NewEncoder(w).Encode(pbxReply{Message: "PBX stopping"})
		p.stop()
		return
	}
	if admin && req.Op == "list" {
		names, err := pbxLineNames(p.home)
		if err != nil {
			fail(409, err)
			return
		}
		json.NewEncoder(w).Encode(pbxReply{Message: strings.Join(names, "\n")})
		return
	}
	if bayExtensionOp(req.Op) || bayAdminOp(req.Op) || req.Op == "bay_offers" || req.Op == "bay_offer_ack" {
		resp, err := p.bayRequest(req, token, admin)
		if err != nil {
			fail(409, err)
			return
		}
		json.NewEncoder(w).Encode(resp)
		return
	}
	if !validComponent(req.Line) || strings.ToLower(req.Line) != req.Line {
		fail(400, errors.New("choose a lowercase Line name (letters, digits, hyphens or underscores)"))
		return
	}
	ctx, cancel := context.WithTimeout(p.workstation.context(r.Context()), 90*time.Second)
	defer cancel()
	// Serialize enrollment, binding rotation and request replay for each Line.
	// Only requests for this exact Line contend, even when a CO is offline.
	unlock, err := p.lockLine(ctx, req.Line)
	if err != nil {
		fail(408, err)
		return
	}
	defer unlock()
	dir := filepath.Join(p.home, "lines", req.Line)
	var line pbxLine
	// A long shutdown can trip the clock during initial enrollment. Resolve the
	// clock against the signed, provisioned descriptor even before publication.
	if admin && (req.Op == "clock" || req.Op == "resume-clock") {
		resp, err := p.lineClock(dir, req.Op == "resume-clock")
		if err != nil {
			fail(409, err)
			return
		}
		json.NewEncoder(w).Encode(resp)
		return
	}
	err = wizardLoad(pbxRegistry(dir), &line)
	if admin && req.Op == "connect" && (err == nil || os.IsNotExist(err)) {
		if err == nil && !line.valid(req.Line) {
			fail(409, errors.New("invalid PBX Line registry"))
			return
		}
		resp, err := p.connectTrunk(ctx, dir, line, req)
		if err != nil {
			fail(409, err)
			return
		}
		json.NewEncoder(w).Encode(resp)
		return
	}
	if os.IsNotExist(err) && admin && req.Op == "create" {
		msg, err := p.createLine(ctx, req.Line, dir)
		if err != nil {
			fail(409, err)
			return
		}
		json.NewEncoder(w).Encode(pbxReply{Message: msg})
		return
	}
	if err != nil {
		if os.IsNotExist(err) {
			fail(404, errors.New("unknown or unfinished local Line"))
		} else {
			fail(409, err)
		}
		return
	}
	if !line.valid(req.Line) {
		fail(409, errors.New("invalid PBX Line registry"))
		return
	}
	if line.ClientDir == "" {
		id, _ := hex.DecodeString(line.ID)
		_, digest, _, found := p.engine.LineDescriptor(id)
		if !found || fmt.Sprintf("%x", digest) != line.Descriptor {
			fail(409, errors.New("registered Line is missing from the verified PBX store"))
			return
		}
	}
	var resp pbxReply
	if admin {
		resp, err = p.adminOperation(ctx, dir, &line, req)
	} else {
		b := line.Extensions[req.Ext]
		if !pbxBound(line, req, token) {
			fail(403, errors.New("session is stale or outside its Extension binding"))
			return
		}
		if !watch {
			p.touch(line.Name, req.Ext, req.Op)
		}
		if watch {
			t := p.trunk(line.Name)
			unlock()
			resp.Tag, err = t.wait(ctx, req.Ext, req.Expect)
			if err == nil {
				var latest pbxLine
				if err = wizardLoad(pbxRegistry(dir), &latest); err == nil && (latest.Paused || !pbxBound(latest, req, token)) {
					err = errors.New("Extension binding changed")
				}
			}
		} else if req.Op == "check" {
			resp.Trunk = line.ClientDir != ""
			resp.Collaboration = true
			resp.Bays = true
			resp.CallTools = true
			resp.Modem = true
			resp.Message = "Bound to " + line.Name + " as " + req.Ext
			resp.Workspace, resp.Provider = b.Workspace, b.Provider
		} else if req.Op == "deliveries" && line.ClientDir != "" {
			resp.Notices, err = p.trunkDeliveries(ctx, line, req.Ext)
		} else {
			resp.Message, err = pbxOperation(ctx, dir, line, req, &resp)
		}
	}
	// All reply data is owned by this request. A slow board must not hold
	// the Line while its transcript is being written to the socket.
	unlock()
	if err != nil {
		fail(409, err)
		return
	}
	json.NewEncoder(w).Encode(resp)
}

func (p *pbxService) lineClock(dir string, resume bool) (pbxReply, error) {
	raw, err := wizardRead(filepath.Join(dir, "line.desc.cbor"))
	if err != nil {
		return pbxReply{}, err
	}
	desc, digest, _, _, err := ldrcrypto.VerifyCreationDescriptor(raw)
	if err != nil {
		return pbxReply{}, err
	}
	_, stored, _, found := p.engine.LineDescriptor(desc.LineID)
	if !found || stored != digest || desc.RelayOrigin.SessionBinding != ldrcrypto.SessionBindingLocalPBX || !bytes.Equal(desc.RelayOrigin.TLSPin, p.pin[:]) {
		return pbxReply{}, errors.New("descriptor does not match a provisioned PBX Line")
	}
	guard, ok := p.engine.ClockGuardFor(desc.LineID)
	if !ok {
		return pbxReply{}, errors.New("Line clock unavailable")
	}
	status := guard.Status()
	if resume {
		status, err = p.engine.ConfirmClockResume(desc.LineID)
		if err != nil {
			return pbxReply{}, err
		}
	}
	data, err := json.Marshal(status)
	return pbxReply{LineID: hex.EncodeToString(desc.LineID), Message: string(data)}, err
}

// Unfinished bootstraps have no published registry and do not appear in the list.
func pbxLineNames(home string) ([]string, error) {
	lines, err := pbxRegistries(home)
	var names []string
	for _, line := range lines {
		names = append(names, line.Name)
	}
	return names, err
}

func pbxRegistries(home string) ([]pbxLine, error) {
	base := filepath.Join(home, "lines")
	entries, err := os.ReadDir(base)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var lines []pbxLine
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		var line pbxLine
		if err := wizardLoad(pbxRegistry(filepath.Join(base, entry.Name())), &line); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		if !line.valid(entry.Name()) {
			return nil, errors.New("invalid local Line registry")
		}
		lines = append(lines, line)
	}
	return lines, nil
}

func (p *pbxService) adminOperation(ctx context.Context, dir string, line *pbxLine, r pbxRequest) (pbxReply, error) {
	out := pbxReply{LineID: line.ID}
	if strings.HasPrefix(r.Op, "join-") {
		return p.joinLine(ctx, dir, *line, r)
	}
	switch r.Op {
	case "create-broadcast":
		msg, err := pbxCreateBroadcast(ctx, dir, *line, r)
		out.Message = msg
		return out, err
	case "observe":
		return p.observe(ctx, dir, *line, r)
	case "disconnect":
		if line.ClientDir == "" {
			return out, errors.New("this Line is hosted by the local PBX")
		}
		line.Paused = true
		if err := writeState(pbxRegistry(dir), line); err != nil {
			return out, err
		}
		p.stopTrunk(line.Name)
		out.Message = "Trunk disconnected · " + line.Name
		return out, nil
	case "create", "info":
		if r.Op == "create" && line.ClientDir != "" {
			return out, errors.New("Line name already belongs to a Trunk")
		}
		var names []string
		for n := range line.Extensions {
			names = append(names, n)
		}
		sort.Strings(names)
		out.Message = fmt.Sprintf("Local Line %s · %s\nExtensions: %s", line.Name, line.ID, strings.Join(names, ", "))
		if line.ClientDir != "" {
			detail := "disconnected"
			if t := p.trunk(line.Name); t != nil {
				_, detail = t.status()
			}
			out.Message = fmt.Sprintf("Trunk %s · %s · %s\nExtensions: %s", line.Name, line.ID, detail, strings.Join(names, ", "))
		} else if r.Op == "info" {
			for _, st := range p.engine.Status() {
				if st.LineID == line.ID {
					out.Message += fmt.Sprintf("\nCheckpoint %d · %s", st.HeadSeq, st.Head)
					break
				}
			}
		}
		return out, nil
	}
	if !validComponent(r.Ext) || strings.ToLower(r.Ext) != r.Ext {
		return out, errors.New("choose a lowercase Extension name (letters, digits, hyphens or underscores)")
	}
	if r.Op == "review-setup" || r.Op == "apply-setup" || r.Op == "launch-info" {
		return pbxExtensionSetup(ctx, dir, line, r)
	}
	if r.Op == "add" {
		msg, err := pbxAdd(ctx, dir, line, r.Ext)
		out.Message = msg
		return out, err
	}
	b, ok := line.Extensions[r.Ext]
	if !ok {
		return out, errors.New("register the Extension first")
	}
	switch r.Op {
	case "unbind":
		if b.TokenHash != "" {
			// Fence both the old handle and any bind prepared against it.
			if b.Revision < ^uint64(0) {
				b.Revision++
			}
			b.TokenHash, b.Provider, b.Workspace, b.SetupPlan = "", "", "", ""
			line.Extensions[r.Ext] = b
			if err := writeState(pbxRegistry(dir), line); err != nil {
				return out, err
			}
		}
		out.Message = "Session unbound"
		return out, nil
	case "binding":
		out.Revision = b.Revision
		return out, nil
	case "bind":
		if r.LineID != line.ID || !pbxHex(r.TokenHash, 32) || r.Revision == 0 {
			return out, errors.New("invalid session binding")
		}
		if r.Revision == b.Revision && pbxEqual(b.TokenHash, r.TokenHash) {
			out.Message = "Session bound"
			return out, nil
		}
		if r.Revision != b.Revision+1 {
			return out, errors.New("binding changed; choose a new session file")
		}
		line.Extensions[r.Ext] = pbxBinding{Revision: r.Revision, TokenHash: r.TokenHash}
		out.Message = "Session bound"
		return out, writeState(pbxRegistry(dir), line)
	default:
		return out, errors.New("unknown PBX administrator operation")
	}
}

func pbxRPC(ctx context.Context, path, token string, req *pbxRequest) (pbxReply, error) {
	var out pbxReply
	method := http.MethodGet
	var body io.Reader
	if req != nil {
		method = http.MethodPost
		data, err := json.Marshal(req)
		if err != nil {
			return out, err
		}
		body = bytes.NewReader(data)
	}
	r, err := http.NewRequestWithContext(ctx, method, "http://pbx"+path, body)
	if err != nil {
		return out, err
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return pbxipc.Dial(ctx, pbxipc.API) }}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("PBX redirects are forbidden") }}
	res, err := client.Do(r)
	if err != nil {
		return out, err
	}
	defer res.Body.Close()
	// A selected transcript can exceed the single-tool display limit. This
	// stream comes from our authenticated local administrator observation.
	if res.StatusCode == 200 && path == "/v2/admin" && req != nil && req.Op == "observe" {
		err := json.NewDecoder(res.Body).Decode(&out)
		return out, err
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, (8<<20)+1))
	if err != nil {
		return out, err
	}
	if len(raw) > 8<<20 {
		return out, errors.New("PBX response exceeds the display limit")
	}
	if err = json.Unmarshal(raw, &out); err != nil {
		return out, err
	}
	if res.StatusCode != 200 {
		return out, fmt.Errorf("PBX: %s", out.Error)
	}
	return out, nil
}

func pbxBound(line pbxLine, req pbxRequest, token string) bool {
	b := line.Extensions[req.Ext]
	return req.LineID == line.ID && validComponent(req.Ext) && req.Revision != 0 && req.Revision == b.Revision && pbxEqual(b.TokenHash, pbxTokenHash(token))
}

type pbxLineLock struct {
	held  chan struct{}
	users int
}

// References count holders and waiters. The request slot limits bound the map
// even when clients supply a long sequence of unknown Line names.
func (p *pbxService) lockLine(ctx context.Context, name string) (func(), error) {
	p.lineMu.Lock()
	lock := p.lines[name]
	if lock == nil {
		lock = &pbxLineLock{held: make(chan struct{}, 1)}
		p.lines[name] = lock
	}
	lock.users++
	p.lineMu.Unlock()
	drop := func() {
		p.lineMu.Lock()
		defer p.lineMu.Unlock()
		lock.users--
		if lock.users == 0 {
			delete(p.lines, name)
		}
	}
	select {
	case lock.held <- struct{}{}:
		return sync.OnceFunc(func() { <-lock.held; drop() }), nil
	case <-ctx.Done():
		drop()
		return nil, ctx.Err()
	}
}
