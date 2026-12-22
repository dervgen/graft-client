package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/graft-client/protocol"
)

type noopLocalExec struct{}

func (noopLocalExec) Execute(context.Context, protocol.CallRequest, func(string, string)) protocol.CallResult {
	return protocol.CallResult{}
}
func (noopLocalExec) SandboxTier() protocol.SandboxTier     { return protocol.SandboxUnsandboxedTrusted }
func (noopLocalExec) Workspaces() []protocol.WorkspaceBrief { return nil }
func (noopLocalExec) RunningTaskIDs() []string              { return nil }

func TestWaveADaemonStopTunnelStateAndRestartSerialization(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	cfg := Config{ConsoleURL: "https://console.example.com", AgentName: "box", MaxMode: "read"}
	r, err := NewRunner(cfg, "gagt1_test_token_123456", "1.2.0", noopLocalExec{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dc := NewDaemonController(cfgPath, cfg, r, nil)
	var inflight atomic.Int32
	var maxInflight atomic.Int32
	dc.SetTunnelControl(func() {
		n := inflight.Add(1)
		for {
			cur := maxInflight.Load()
			if n <= cur || maxInflight.CompareAndSwap(cur, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		inflight.Add(-1)
	}, func() error {
		n := inflight.Add(1)
		for {
			cur := maxInflight.Load()
			if n <= cur || maxInflight.CompareAndSwap(cur, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		inflight.Add(-1)
		return nil
	})

	dc.StopTunnel()
	if snap := dc.Snapshot(); snap.State != "auth_required" || snap.Paused {
		t.Fatalf("StopTunnel masked auth_required: %+v", snap)
	}

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(2)
		go func() { defer wg.Done(); dc.StopTunnel() }()
		go func() { defer wg.Done(); _ = dc.RestartTunnel() }()
	}
	wg.Wait()
	if got := maxInflight.Load(); got > 1 {
		t.Fatalf("expected serialized tunnel lifecycle calls, maxInflight=%d", got)
	}
}

func TestWaveAPairWithAuthKeyRespectsConcurrentCancel(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agent/register/auth-key" {
			close(started)
			<-release
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_id": "agt_race",
				"token":     "gagt1_race_token_1234567890",
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	cfg := DefaultConfig()
	cfg.ConsoleURL = srv.URL
	cfg.AgentName = "race-agent"
	cfg.TokenFile = filepath.Join(dir, "state", "agent.token")
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	var pairedCalled atomic.Bool
	pm := NewPairingManager(cfgPath, "1.2.0", false, nil)
	pm.SetOnPaired(func() { pairedCalled.Store(true) })

	errCh := make(chan error, 1)
	go func() {
		_, err := pm.PairWithAuthKey(context.Background(), AuthKeyPairingInput{
			ConsoleURL: srv.URL,
			AgentName:  "race-agent",
			MaxMode:    "read",
			AuthKey:    "gkey1_race_key_1234567890",
		})
		errCh <- err
	}()
	<-started
	pm.Cancel()
	close(release)
	if err := <-errCh; err == nil {
		t.Fatal("expected PairWithAuthKey canceled by concurrent Cancel()")
	}
	if pairedCalled.Load() {
		t.Fatal("onPaired must not fire after concurrent Cancel()")
	}
	if _, err := LoadToken(cfg.TokenFile); err == nil {
		t.Fatal("token must not be persisted after concurrent Cancel()")
	}
}
