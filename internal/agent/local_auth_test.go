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
