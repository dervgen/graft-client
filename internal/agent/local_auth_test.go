package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/atomicfile"
	"github.com/dervgen/graft-common/deviceauth"
)

func TestPairingManagerApproveDenyCancelAndNoSecretLeak(t *testing.T) {
	var approved atomic.Bool
	var denied atomic.Bool
	var revoked atomic.Bool

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent/device/code", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.DeviceCodeResponse{
			DeviceCode:      "dc_secret_value_001",
			UserCode:        "GRFT-2345",
			VerificationURI: "http://127.0.0.1/console/pair?code=GRFT-2345",
			ExpiresIn:       120,
			Interval:        1,
		})
	})
	mux.HandleFunc("POST /api/v1/agent/device/token", func(w http.ResponseWriter, _ *http.Request) {
		if denied.Load() {
			deviceauth.WriteDeviceError(w, deviceauth.ErrDenied)
			return
		}
		if !approved.Load() {
			deviceauth.WriteDeviceError(w, deviceauth.ErrPending)
			return
		}
		_ = json.NewEncoder(w).Encode(protocol.DeviceTokenResponse{
			Token:     "gagt1_" + "pair_test_secret_123456",
			TokenType: "Bearer",
			DeviceID:  "agt_0123456789ab",
			UserID:    "usr_0123456789abcdef",
		})
	})
	mux.HandleFunc("POST /api/v1/agent/logout", func(w http.ResponseWriter, _ *http.Request) {
		revoked.Store(true)
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /api/v1/agent/policy", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer gagt1_"+"pair_test_secret_123456" {
			_ = json.NewEncoder(w).Encode(map[string]any{"revision": 1})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized", "message": "revoked"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.TokenFile = filepath.Join(dir, "agent.token")
	cfg.ConsoleURL = srv.URL
	cfg.AgentName = "pair-test-box"
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	pm := NewPairingManager(cfgPath, "1.2.0-test", false, nil)
	snap, err := pm.Start(context.Background(), StartPairingInput{ConsoleURL: srv.URL, AgentName: "pair-test-box"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if snap.State != "pending" || snap.UserCode != "GRFT-2345" {
		t.Fatalf("unexpected start snapshot: %+v", snap)
	}
	rawSnap, _ := json.Marshal(snap)
	if strings.Contains(string(rawSnap), "dc_secret_value_001") {
		t.Fatalf("pairing snapshot leaked device_code: %s", string(rawSnap))
	}

	// Approve and wait for completion.
	approved.Store(true)
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		cur := pm.Status()
		if cur.State == "approved" {
			rawCur, _ := json.Marshal(cur)
			if strings.Contains(string(rawCur), "pair_test_secret_123456") {
				t.Fatalf("pairing snapshot leaked device token: %s", string(rawCur))
			}
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if pm.Status().State != "approved" {
		t.Fatalf("expected approved state, got %+v", pm.Status())
	}

	loadedCfg, err := LoadConfig(cfgPath)
	if err != nil || loadedCfg.AgentID != "agt_0123456789ab" {
		t.Fatalf("expected saved agent_id, got %+v (%v)", loadedCfg, err)
	}
	verifyOK := VerifyAgentToken(context.Background(), loadedCfg)
	if !verifyOK.Reachable || !verifyOK.Valid {
		t.Fatalf("expected valid remote verify, got %+v", verifyOK)
	}

	// Logout revokes remotely, deletes token, and clears agent_id while preserving console_url.
	out, err := LogoutAgent(context.Background(), cfgPath, nil)
	if err != nil || out.RevokeErr != nil || !revoked.Load() {
		t.Fatalf("LogoutAgent unexpected result: %+v err=%v revoked=%v", out, err, revoked.Load())
	}
	afterCfg, _ := LoadConfig(cfgPath)
	if afterCfg.AgentID != "" || afterCfg.ConsoleURL != srv.URL {
		t.Fatalf("expected cleared agent_id and preserved console_url, got %+v", afterCfg)
	}
	if _, err := LoadToken(afterCfg.TokenFile); err == nil {
		t.Fatal("expected token file removed after logout")
	}

	// Denied pairing transitions to denied.
	approved.Store(false)
	denied.Store(true)
	if _, err := pm.Start(context.Background(), StartPairingInput{ConsoleURL: srv.URL}); err != nil {
		t.Fatalf("Start denied test: %v", err)
	}
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if pm.Status().State == "denied" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if pm.Status().State != "denied" {
		t.Fatalf("expected denied state, got %+v", pm.Status())
	}

	// Cancel resets pending to idle.
	denied.Store(false)
	if _, err := pm.Start(context.Background(), StartPairingInput{ConsoleURL: srv.URL}); err != nil {
		t.Fatalf("Start cancel test: %v", err)
	}
	if st := pm.Cancel(); st.State != "idle" {
		t.Fatalf("expected idle after cancel, got %+v", st)
	}
}

func TestRunnerFatalAuthAndQuotaFailFast(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		body      string
		wantState string
	}{
		{"unauthorized", http.StatusUnauthorized, `{"error":"unauthorized","message":"token revoked"}`, "auth_required"},
		{"disabled", http.StatusForbidden, `{"error":"account_disabled","message":"account disabled"}`, "auth_required"},
		{"quota", http.StatusPaymentRequired, `{"error":"plan_limit_exceeded","message":"session limit reached"}`, "quota_exceeded"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("GET /api/v1/agent/stream", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			mux.HandleFunc("POST /api/v1/agent/heartbeat", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			cfg := DefaultConfig()
			cfg.ConsoleURL = srv.URL
			r, err := NewRunner(cfg, "gagt1_"+"testtoken1234567890", "1.2.0-test", stubExec{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			runErr := r.Run(ctx)
			if !deviceauth.IsFatalAuthError(runErr) {
				t.Fatalf("expected fatal auth error, got %v", runErr)
			}
			if r.StreamState() != tc.wantState {
				t.Fatalf("StreamState = %q, want %q", r.StreamState(), tc.wantState)
			}
		})
	}
}

func TestTunnelManagerLockConflictAndFatalAuth(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/agent/stream", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized","message":"revoked"}`))
	})
	mux.HandleFunc("POST /api/v1/agent/heartbeat", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.TokenFile = filepath.Join(dir, "agent.token")
	cfg.ConsoleURL = srv.URL
	if err := SavePairedCredentials(cfgPath, cfg, "gagt1_"+"tunnel_test_tok_12345"); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(cfg.DataDir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lock, err := atomicfile.AcquireDirLock(filepath.Join(stateDir, "agent.lock"))
	if err != nil {
		t.Fatal(err)
	}

	tm := NewTunnelManager(cfgPath, "1.2.0-test", false, nil)
	t.Cleanup(tm.Stop)
	if err := tm.Start(); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("expected ErrAlreadyRunning when agent.lock is held, got %v", err)
	}
	_ = lock.Close()

	if err := tm.Start(); err != nil {
		t.Fatalf("expected Start to succeed after lock released, got %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := tm.Status()
		if !st.Running && st.State == "auth_required" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	st := tm.Status()
	if st.Running || st.State != "auth_required" {
		t.Fatalf("expected stopped auth_required after 401, got %+v", st)
	}
}

func TestPairingManagerPreservesConcurrentConfigAndIgnoresStalePoll(t *testing.T) {
	gate := make(chan struct{})
	var calls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent/device/code", func(w http.ResponseWriter, _ *http.Request) {
		n := calls.Add(1)
		code := "dc_stale"
		uc := "STLE-0001"
		if n > 1 {
			code = "dc_fresh"
			uc = "FRSH-0002"
		}
		_ = json.NewEncoder(w).Encode(protocol.DeviceCodeResponse{
			DeviceCode:      code,
			UserCode:        uc,
			VerificationURI: "http://127.0.0.1/console/pair?code=" + uc,
			ExpiresIn:       120,
			Interval:        1,
		})
	})
	mux.HandleFunc("POST /api/v1/agent/device/token", func(w http.ResponseWriter, r *http.Request) {
		var req protocol.DeviceTokenRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.DeviceCode == "dc_stale" {
			<-gate
			_ = json.NewEncoder(w).Encode(protocol.DeviceTokenResponse{
				Token:     "gagt1_" + "stale_token_should_not_persist",
				TokenType: "Bearer",
				DeviceID:  "agt_stale0000001",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(protocol.DeviceTokenResponse{
			Token:     "gagt1_" + "fresh_token_should_persist_123",
			TokenType: "Bearer",
			DeviceID:  "agt_fresh0000002",
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.TokenFile = filepath.Join(dir, "agent.token")
	cfg.ConsoleURL = srv.URL
	cfg.AgentName = "review-test"
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	var cfgMu sync.Mutex
	pm := NewPairingManager(cfgPath, "1.2.0-test", false, nil)
	pm.SetConfigMutex(&cfgMu)
	if _, err := pm.Start(context.Background(), StartPairingInput{ConsoleURL: srv.URL}); err != nil {
		t.Fatal(err)
	}
	// User edits allowed_roots while waiting for browser approval.
	extraRoot := filepath.Join(dir, "extra-root")
	cfgMu.Lock()
	edited, _ := LoadConfig(cfgPath)
	edited.AllowedRoots = []string{extraRoot}
	if err := SaveConfig(cfgPath, edited); err != nil {
		cfgMu.Unlock()
		t.Fatal(err)
	}
	cfgMu.Unlock()

	// Cancel stale flow and start a fresh pairing flow; then unblock stale response.
	pm.Cancel()
	if _, err := pm.Start(context.Background(), StartPairingInput{ConsoleURL: srv.URL}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if pm.Status().State == "approved" {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	close(gate)
	time.Sleep(100 * time.Millisecond)

	finalCfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if finalCfg.AgentID != "agt_fresh0000002" {
		t.Fatalf("expected fresh agent_id, got %q", finalCfg.AgentID)
	}
	if len(finalCfg.AllowedRoots) != 1 || finalCfg.AllowedRoots[0] != extraRoot {
		t.Fatalf("concurrent allowed_roots edit was clobbered: %+v", finalCfg.AllowedRoots)
	}
	tok, err := LoadToken(finalCfg.TokenFile)
	if err != nil || !strings.Contains(tok, "fresh_token_should_persist") {
		t.Fatalf("expected fresh token persisted, got %q (%v)", tok, err)
	}
}

func TestDaemonLogoutAndRepairRestartHooks(t *testing.T) {
	revokedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agent/logout" {
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
			return
		}
		deviceauth.WriteDeviceError(w, deviceauth.ErrExpired)
	}))
	defer revokedSrv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.TokenFile = filepath.Join(dir, "agent.token")
	cfg.ConsoleURL = revokedSrv.URL
	cfg.AgentID = "agt_daemon_old"
	if err := SavePairedCredentials(cfgPath, cfg, "gagt1_"+"daemon_old_tok_12345"); err != nil {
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
	var stopped, restarted atomic.Int32
	dc.SetTunnelControl(
		func() { stopped.Add(1) },
		func() error {
			restarted.Add(1)
			dc.SetLastError("")
			return nil
		},
	)
	dc.SetLastError("HTTP 401: revoked")
	api.SetDaemonController(dc)

	ts := httptest.NewServer(api.Handler())
	defer ts.Close()

	// Empty/whitespace POST /local/v1/pair/start must not fail JSON decoding.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/local/v1/pair/start", strings.NewReader("   "))
	req.Header.Set("Authorization", "Bearer local-bearer-token-123456")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var pairBody map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&pairBody)
	_ = resp.Body.Close()
	if pairBody["error"] == "invalid_json" {
		t.Fatalf("whitespace body must not fail JSON decode: %+v", pairBody)
	}

	// Logout triggers StopTunnel and clears last_error.
	loReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/local/v1/logout", nil)
	loReq.Header.Set("Authorization", "Bearer local-bearer-token-123456")
	loResp, err := http.DefaultClient.Do(loReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = loResp.Body.Close()
	if loResp.StatusCode != http.StatusOK || stopped.Load() != 1 || dc.Snapshot().LastError != "" {
		t.Fatalf("unexpected logout outcome: code=%d stopped=%d lastErr=%q", loResp.StatusCode, stopped.Load(), dc.Snapshot().LastError)
	}

	// Triggering onPaired callback calls RestartTunnel.
	api.getPairing().mu.Lock()
	cb := api.getPairing().onPaired
	api.getPairing().mu.Unlock()
	if cb == nil {
		t.Fatal("expected SetDaemonController to wire pairing onPaired callback")
	}
	cb()
	if restarted.Load() != 1 {
		t.Fatalf("expected RestartTunnel called once on pair completion, got %d", restarted.Load())
	}
}

func TestTunnelManagerConcurrentStartAndStopDuringStart(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/agent/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("event: ping\ndata: {}\n\n"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
	})
	mux.HandleFunc("POST /api/v1/agent/heartbeat", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.AgentHeartbeatResponse{OK: true})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.TokenFile = filepath.Join(dir, "agent.token")
	cfg.ConsoleURL = srv.URL
	if err := SavePairedCredentials(cfgPath, cfg, "gagt1_"+"concurrent_start_tok_12"); err != nil {
		t.Fatal(err)
	}
	tm := NewTunnelManager(cfgPath, "1.2.0-test", false, nil)
	t.Cleanup(tm.Stop)

	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- tm.Start()
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatalf("concurrent Start returned unexpected error: %v", e)
		}
	}
	st := tm.Status()
	if !st.Running {
		t.Fatalf("expected tunnel running after concurrent Start, got %+v", st)
	}
	tm.Stop()
	if st2 := tm.Status(); st2.Running {
		t.Fatalf("expected tunnel stopped after Stop, got %+v", st2)
	}
	// Immediate restart must succeed because lock was released before marking stopped.
	if err := tm.Start(); err != nil {
		t.Fatalf("immediate restart after Stop failed: %v", err)
	}
	tm.Stop()
}

func TestTunnelManagerStopDuringStartupWaitsForLockRelease(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.TokenFile = filepath.Join(dir, "agent.token")
	cfg.ConsoleURL = "http://127.0.0.1:1"
	if err := SavePairedCredentials(cfgPath, cfg, "gagt1_"+"startup_stop_race_1234"); err != nil {
		t.Fatal(err)
	}

	enteredBuild := make(chan struct{})
	releaseBuild := make(chan struct{})
	var buildFinished atomic.Bool

	tm := NewTunnelManager(cfgPath, "1.11.0-test", false, nil)
	tm.buildRuntimeFn = func(ctx context.Context, _ RuntimeOptions) (*Runtime, error) {
		close(enteredBuild)
		// Wait until Stop cancels ctx, then keep holding lock slightly longer to verify Stop waits on tm.done.
		<-ctx.Done()
		<-releaseBuild
		buildFinished.Store(true)
		return nil, ctx.Err()
	}

	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- tm.Start()
	}()

	<-enteredBuild
	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		tm.Stop()
	}()

	// Stop MUST NOT return while BuildRuntime is still finishing and holding agent.lock.
	select {
	case <-stopDone:
		t.Fatal("Stop() returned before Start() finished BuildRuntime and released agent.lock")
	case <-time.After(80 * time.Millisecond):
	}

	close(releaseBuild)
	select {
	case <-stopDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Stop() did not return after BuildRuntime exited")
	}
	if !buildFinished.Load() {
		t.Fatal("expected BuildRuntime to have completed before Stop returned")
	}
	if startErr := <-startErrCh; !errors.Is(startErr, context.Canceled) {
		t.Fatalf("expected context.Canceled from aborted Start, got %v", startErr)
	}

	// agent.lock must already be released immediately after Stop returns.
	lockPath := filepath.Join(cfg.DataDir, "state", "agent.lock")
	lock, err := atomicfile.AcquireDirLock(lockPath)
	if err != nil {
		t.Fatalf("expected agent.lock to be released after Stop during startup: %v", err)
	}
	_ = lock.Close()
}
