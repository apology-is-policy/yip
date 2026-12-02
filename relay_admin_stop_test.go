package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apology-is-policy/yip/ldrrelay"
)

func TestRelayAdminCooperativeStop(t *testing.T) {
	dir := riaShortDir(t)
	_, err := ldrrelay.InitSelfSignedCert(filepath.Join(dir, "tls/server.crt"), filepath.Join(dir, "tls/server.key"), []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	var previous string
	for _, launch := range []string{"detached", "detached", "external"} {
		t.Run(launch, func(t *testing.T) {
			t.Setenv("YIP_RELAY_LAUNCH", launch)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			ready := make(chan relayServeReady, 1)
			done := make(chan struct{})
			var serveErr error
			go func() {
				defer close(done)
				serveErr = runRelayServe(ctx, relayServeOpts{
					Dir: dir, Listen: "127.0.0.1:0", ClockCfg: ldrrelay.DefaultClockConfig(), ReadyCh: ready,
				}, io.Discard)
			}()
			t.Cleanup(func() {
				cancel()
				select {
				case <-done:
					if serveErr != nil {
						t.Errorf("serve: %v", serveErr)
					}
				case <-time.After(5 * time.Second):
					t.Error("relay did not exit")
				}
			})
			var host relayServeReady
			select {
			case host = <-ready:
			case <-done:
				t.Fatalf("relay exited during startup: %v", serveErr)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}

			st, err := ldrrelay.ReadAdminStatus(ctx, host.AdminSock)
			if err != nil {
				t.Fatal(err)
			}
			id, err := hex.DecodeString(st.Instance)
			if err != nil || len(id) != 16 || hex.EncodeToString(id) != st.Instance || st.Instance == previous || st.PID != os.Getpid() || st.Admission == nil {
				t.Fatalf("unexpected live status: %+v", st)
			}
			transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", host.AdminSock)
			}}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport}
			stop := func(method, body string, want int) {
				t.Helper()
				req, err := http.NewRequestWithContext(ctx, method, "http://relay.local/admin/v1/stop", strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				raw, err := io.ReadAll(resp.Body)
				if err != nil || resp.StatusCode != want {
					t.Fatalf("stop: got %d %q (%v), want %d", resp.StatusCode, raw, err, want)
				}
				if want == http.StatusOK {
					var reply struct {
						OK       bool
						PID      int
						Instance string
					}
					if err := json.Unmarshal(raw, &reply); err != nil || !reply.OK || reply.PID != st.PID || reply.Instance != st.Instance {
						t.Fatalf("stop receipt %q: %v", raw, err)
					}
				}
			}
			body := `{"instance":"` + st.Instance + `"}`
			if launch != "detached" {
				if st.Launch != "" {
					t.Fatalf("foreground launch reported %q", st.Launch)
				}
				stop(http.MethodPost, body, http.StatusConflict)
				if _, err := ldrrelay.ReadAdminStatus(ctx, host.AdminSock); err != nil {
					t.Fatal(err)
				}
				return
			}
			if st.Launch != launch {
				t.Fatalf("detached launch reported %q", st.Launch)
			}
			if previous != "" {
				stop(http.MethodPost, `{"instance":"`+previous+`"}`, http.StatusConflict)
			}
			stop(http.MethodGet, "", http.StatusMethodNotAllowed)
			stop(http.MethodPost, "{}", http.StatusBadRequest)
			stop(http.MethodPost, strings.Repeat("x", 4097), http.StatusRequestEntityTooLarge)
			stop(http.MethodPost, body, http.StatusOK)
			select {
			case <-done:
				if ctx.Err() != nil || serveErr != nil {
					t.Fatalf("shutdown: %v (parent context: %v)", serveErr, ctx.Err())
				}
			case <-ctx.Done():
				t.Fatal("accepted stop left the relay running")
			}
			if _, err := os.Stat(host.AdminSock); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("admin socket after shutdown: %v", err)
			}
			previous = st.Instance
		})
	}
}
