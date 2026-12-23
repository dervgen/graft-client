package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/dervgen/graft-client/protocol"
)

func TestSummarizeUpdateStateSanitizesPathsAndErrors(t *testing.T) {
	// Completely empty update state produces nil summary.
	if got := SummarizeUpdateState(UpdateState{}, "stable"); got != nil {
		t.Fatalf("expected nil for zero state, got %+v", got)
	}

	// Rolled-back state with raw file path error is classified into a bounded error code.
	got := SummarizeUpdateState(UpdateState{
		Phase:          "rolled_back",
		ToVersion:      "v2.1.0",
		Track:          "canary",
		BackupPath:     "/Users/alice/.graft/bin/graft-agent.old",
		LastError:      "verify failed: signature mismatch at /Users/alice/.graft/tmp/pkg.tar.gz",
		FailedVersions: []string{"v2.1.0"},
		CrashCount:     3,
	}, "stable")
	if got == nil {
		t.Fatal("expected summary, got nil")
	}
	if got.Track != "canary" {
		t.Fatalf("track = %q, want canary", got.Track)
	}
	if got.Phase != protocol.UpdatePhaseRolledBack {
		t.Fatalf("phase = %q, want %q", got.Phase, protocol.UpdatePhaseRolledBack)
	}
	if got.TargetVersion != "v2.1.0" {
		t.Fatalf("target_version = %q, want v2.1.0", got.TargetVersion)
	}
	if got.LastErrorCode != "e_signature_invalid" {
		t.Fatalf("last_error_code = %q, want e_signature_invalid", got.LastErrorCode)
	}
	if got.FailedCount != 3 {
		t.Fatalf("failed_count = %d, want 3", got.FailedCount)
	}

	// Deferred rollout status maps cleanly to deferred phase + enum error code.
	deferred := SummarizeUpdateState(UpdateState{
		Phase:         "idle",
		LatestVersion: "v2.2.0",
		LastStatus:    "deferred_rollout",
	}, "stable")
	if deferred == nil {
		t.Fatal("expected deferred summary, got nil")
	}
	if deferred.Phase != protocol.UpdatePhaseDeferred || deferred.LastErrorCode != "deferred_rollout" {
		t.Fatalf("unexpected deferred summary: %+v", deferred)
	}
}

func TestRunnerHeartbeatReportsUpdateStatusAndHandlesPausedCap(t *testing.T) {
	var (
		mu       sync.Mutex
		gotHB    protocol.AgentHeartbeatRequest
		gotCaps  map[string]any
		capsDone = make(chan struct{}, 1)
	)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		var req protocol.AgentHeartbeatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		gotHB = req
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(protocol.AgentHeartbeatResponse{
			OK:         true,
			ServerTime: time.Now().UTC(),
			ServerCaps: map[string]any{
				"update_track":          "canary",
				"update_paused":         true,
				"update_paused_version": "v2.1.0",
			},
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "state")
	if err := SaveUpdateState(stateDir, UpdateState{
		Phase:          "rolled_back",
		ToVersion:      "v2.1.0",
		Track:          "canary",
		LastError:      "worker crash-loop after upgrade; rollback executed",
		FailedVersions: []string{"v2.1.0"},
	}); err != nil {
		t.Fatalf("SaveUpdateState: %v", err)
	}

	cfg := DefaultConfig()
	cfg.ConsoleURL = srv.URL
	cfg.DataDir = tmp
	runner, err := NewRunner(cfg, "gagt1_"+"testtoken1234567890", "2.0.0", killingStubExec{}, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	runner.SetServerCapsHandler(func(caps map[string]any) {
		mu.Lock()
		gotCaps = caps
		mu.Unlock()
		select {
		case capsDone <- struct{}{}:
		default:
		}
	})

	runner.sendHeartbeat(context.Background())

	select {
	case <-capsDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SetServerCapsHandler")
	}

	mu.Lock()
	defer mu.Unlock()
	if gotHB.UpdateStatus == nil {
		t.Fatal("expected heartbeat UpdateStatus to be populated from update_state.json")
	}
	if gotHB.UpdateStatus.Track != "canary" || gotHB.UpdateStatus.Phase != protocol.UpdatePhaseRolledBack ||
		gotHB.UpdateStatus.TargetVersion != "v2.1.0" || gotHB.UpdateStatus.LastErrorCode != "e_verify_rollback" ||
		gotHB.UpdateStatus.FailedCount != 1 {
		t.Fatalf("unexpected heartbeat UpdateStatus: %+v", gotHB.UpdateStatus)
	}
	if paused, _ := gotCaps["update_paused"].(bool); !paused {
		t.Fatalf("expected ServerCaps update_paused=true, got %+v", gotCaps)
	}
}
