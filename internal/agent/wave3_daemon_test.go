package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-common/protocol"
)

func TestDaemonControllerPauseReloadAndLocalApprovals(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	tokPath := filepath.Join(dir, "agent.token")
	if err := os.WriteFile(tokPath, []byte(protocol.AgentTokenPrefix+"daemontesttoken12345\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.TokenFile = tokPath
	cfg.ConsoleURL = "https://console.example.com"
	cfg.AgentID = "agt_daemon1"
	cfg.MaxMode = "write"
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	gitStore, err := NewGitHostStore(filepath.Join(cfg.DataDir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	api, err := NewLocalAPIServer(cfgPath, "local-bearer-token-123456", "1.2.0", false, gitStore)
	if err != nil {
		t.Fatal(err)
	}
	dc := NewDaemonController(cfgPath, cfg, nil, nil)
	dc.SetApprovalTimeout(2 * time.Second)
	var reloaded bool
	dc.SetReloadHandler(func(Config) { reloaded = true })
	api.SetDaemonController(dc)

	ts := httptest.NewServer(api.Handler())
	defer ts.Close()
	authHdr := "Bearer local-bearer-token-123456"

	doAPI := func(method, path string, body any) *http.Response {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rdr)
		req.Header.Set("Authorization", authHdr)
		req.Header.Set("Content-Type", "application/json")
		resp, dErr := http.DefaultClient.Do(req)
		if dErr != nil {
			t.Fatalf("%s %s: %v", method, path, dErr)
		}
		return resp
	}

	// 1. Pause/Resume via /down and /up.
	rDown := doAPI(http.MethodPost, "/local/v1/down", nil)
	_ = rDown.Body.Close()
	if !dc.IsPaused() || dc.Snapshot().State != "paused" {
		t.Fatalf("expected paused state after /down")
	}
	rUp := doAPI(http.MethodPost, "/local/v1/up", nil)
	_ = rUp.Body.Close()
	if dc.IsPaused() {
		t.Fatalf("expected resumed after /up")
	}

	// 2. /reload succeeds on safe change, rejects forbidden token_file change with 403.
	cfg.MaxMode = "read"
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	rRel := doAPI(http.MethodPost, "/local/v1/reload", nil)
	_ = rRel.Body.Close()
	if rRel.StatusCode != http.StatusOK || !reloaded {
		t.Fatalf("expected reload 200, got %d reloaded=%v", rRel.StatusCode, reloaded)
	}
	cfg.TokenFile = filepath.Join(dir, "other.token")
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	rForb := doAPI(http.MethodPost, "/local/v1/reload", nil)
	_ = rForb.Body.Close()
	if rForb.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on forbidden token_file reload, got %d", rForb.StatusCode)
	}

	// 3. Local EffectAsk approval fails closed with zero /watch subscribers.
	if dc.RequestApproval(context.Background(), protocol.CallRequest{Tool: "run_command"}, &PermissionRule{Action: "exec", Resource: "go"}) {
		t.Fatalf("expected fail-closed denial without /watch subscriber")
	}

	// 4. With /watch subscribed, approval_request streams and /approvals/{id}/decide allows it.
	watchCtx, watchCancel := context.WithCancel(context.Background())
	defer watchCancel()
	wReq, _ := http.NewRequestWithContext(watchCtx, http.MethodGet, ts.URL+"/local/v1/watch", nil)
	wReq.Header.Set("Authorization", authHdr)
	wResp, err := http.DefaultClient.Do(wReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = wResp.Body.Close() }()

	decidedCh := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(wResp.Body)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "data: ") && strings.Contains(line, "lapr_") {
				var p PendingLocalApproval
				if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &p) == nil && p.ApprovalID != "" {
					rDec := doAPI(http.MethodPost, "/local/v1/approvals/"+p.ApprovalID+"/decide", map[string]string{"decision": "allow"})
					_ = rDec.Body.Close()
					decidedCh <- (rDec.StatusCode == http.StatusOK)
					return
				}
			}
		}
	}()

	// Wait briefly for /watch registration.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		dc.mu.Lock()
		n := len(dc.subscribers)
		dc.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !dc.RequestApproval(context.Background(), protocol.CallRequest{CallID: "call_w3", Tool: "run_command"}, &PermissionRule{Action: "exec", Resource: "go"}) {
		t.Fatalf("expected local approval to succeed when /watch decides allow")
	}
	select {
	case ok := <-decidedCh:
		if !ok {
			t.Fatalf("expected /approvals/{id}/decide HTTP 200")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for decision goroutine")
	}
}

func TestLocalIPCUnixSocketRoundTrip(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix domain socket test runs on linux/darwin")
	}
	sockPath := filepath.Join(t.TempDir(), "graft-agent.sock")
	ln, err := ListenLocalSocket(sockPath)
	if err != nil {
		t.Fatalf("ListenLocalSocket: %v", err)
	}
	defer func() { _ = ln.Close() }()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /ping", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("pong"))
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	cli := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
	resp, err := cli.Get("http://unix/ping")
	if err != nil {
		t.Fatalf("GET over unix socket: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 over unix socket, got %d", resp.StatusCode)
	}
}
