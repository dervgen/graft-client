package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/clock"
)

type killingStubExec struct {
	stubExec
	killed chan string
}

func (k killingStubExec) KillTask(taskID string) bool {
	select {
	case k.killed <- taskID:
	default:
	}
	return true
}

func TestRunnerWatchdogReconnectsOnSilentStreamAndResetsBackoff(t *testing.T) {
	fc := clock.NewFake(time.Date(2026, 12, 22, 3, 0, 0, 0, time.UTC))
	var conns atomic.Int32
	reconnected := make(chan struct{}, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent/heartbeat", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.AgentHeartbeatResponse{OK: true, ServerTime: time.Now().UTC()})
	})
	mux.HandleFunc("GET /api/v1/agent/stream", func(w http.ResponseWriter, r *http.Request) {
		n := conns.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_ = protocol.WriteSSEJSON(w, "", protocol.EventPing, map[string]any{"n": n})
		if flusher != nil {
			flusher.Flush()
		}
		if n >= 2 {
			select {
			case reconnected <- struct{}{}:
			default:
			}
		}
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.ConsoleURL = srv.URL
	cfg.DataDir = t.TempDir()
	runner, err := NewRunner(cfg, "gagt1_"+"testtoken1234567890", "1.1.0-test", stubExec{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner.SetClock(fc)
	runner.SetWatchdogTimeout(45 * time.Second)
	runner.SetHealthyResetWindow(30 * time.Second)
	runner.SetNetmonInterval(0)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()

	waitCtx, waitCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer waitCancel()
	if err := fc.AwaitWaiters(waitCtx, 2); err != nil {
		t.Fatalf("AwaitWaiters(heartbeat + watchdog): %v", err)
	}

	// Advance fake clock past 45s silent watchdog window; stream #1 must be canceled.
	fc.Advance(46 * time.Second)
	// Advance past jittered backoff (<= 1.25s) so stream #2 establishes.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		fc.Advance(2 * time.Second)
		select {
		case <-reconnected:
			goto ok
		default:
			time.Sleep(15 * time.Millisecond)
		}
	}
	t.Fatal("timed out waiting for watchdog-triggered reconnect")
ok:
	// Backoff was reset after stream #1 stayed up 46s (>= 30s healthy reset window),
	// so after 1 reconnect attempt Attempt() == 1.
	if got := runner.bo.Attempt(); got != 1 {
		t.Fatalf("expected backoff Attempt() == 1 after healthy reset + 1 reconnect, got %d", got)
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("runner exit: %v", err)
	}
}

func TestRunnerHelloPullPolicyPersistTaskKillAndTelemetry(t *testing.T) {
	var (
		mu         sync.Mutex
		gotHB      protocol.AgentHeartbeatRequest
		gotCapHdr  string
		gotPull    atomic.Bool
		hbReceived = make(chan struct{}, 1)
	)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		var req protocol.AgentHeartbeatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		gotHB = req
		mu.Unlock()
		select {
		case hbReceived <- struct{}{}:
		default:
		}
		_ = json.NewEncoder(w).Encode(protocol.AgentHeartbeatResponse{
			OK:             true,
			ServerTime:     time.Now().UTC().Add(2 * time.Minute),
			PolicyRevision: 5,
		})
	})
	mux.HandleFunc("GET /api/v1/agent/policy", func(w http.ResponseWriter, _ *http.Request) {
		gotPull.Store(true)
		_ = json.NewEncoder(w).Encode(protocol.PolicyDocument{Revision: 5, DefaultMode: "ask"})
	})
	mux.HandleFunc("GET /api/v1/agent/stream", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotCapHdr = r.Header.Get(protocol.HeaderCapVer)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_ = protocol.WriteSSEJSON(w, "", protocol.EventHello, protocol.HelloEvent{
			BootEpoch:      "ep_unit1234",
			PingIntervalMS: 15000,
			ServerTime:     time.Now().UTC().Add(2 * time.Minute),
			PolicyRevision: 5,
		})
		_ = protocol.WriteSSEJSON(w, "ep_unit1234:1", protocol.EventTaskKill, protocol.TaskKillEvent{
			TaskID: "tsk_999",
			Reason: "user_stop",
		})
		if flusher != nil {
			flusher.Flush()
		}
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tmp := t.TempDir()
	policyPath := filepath.Join(tmp, "policy.json")
	cfg := DefaultConfig()
	cfg.ConsoleURL = srv.URL
	cfg.DataDir = tmp
	exec := killingStubExec{killed: make(chan string, 1)}
	runner, err := NewRunner(cfg, "gagt1_"+"testtoken1234567890", "1.1.0-test", exec, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner.SetPolicyPath(policyPath)
	runner.SetNetmonInterval(0)

	act, err := NewActivityStore(tmp, LoggingConfig{RetentionDays: 7, MaxFileMB: 2, PayloadMode: "preview", Level: "info"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = act.Close() }()
	runner.SetActivityStore(act)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()

	select {
	case tid := <-exec.killed:
		if tid != "tsk_999" {
			t.Fatalf("KillTask got %q, want tsk_999", tid)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for EventTaskKill")
	}
	select {
	case <-hbReceived:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for heartbeat")
	}
	// Wait briefly for policy pull & persistence.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && runner.PolicyRevision() < 5 {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("runner exit: %v", err)
	}

	mu.Lock()
	capHdr := gotCapHdr
	hb := gotHB
	mu.Unlock()
	if capHdr != strconv.Itoa(protocol.CapVerCurrent) {
		t.Fatalf("expected X-Graft-Cap-Ver=%d, got %q", protocol.CapVerCurrent, capHdr)
	}
	if !gotPull.Load() || runner.PolicyRevision() != 5 {
		t.Fatalf("expected pulled policy revision 5 (gotPull=%v rev=%d)", gotPull.Load(), runner.PolicyRevision())
	}
	if runner.BootEpoch() != "ep_unit1234" {
		t.Fatalf("BootEpoch = %q, want ep_unit1234", runner.BootEpoch())
	}
	if hb.CapVer != protocol.CapVerCurrent || hb.FreeDiskBytes == 0 || !slices.Contains(hb.CapabilitiesExt, protocol.CapTaskKillV1) {
		t.Fatalf("heartbeat missing Wave 1 metadata: %+v", hb)
	}
	if !slices.Contains(runner.HealthWarnings(), "clock-skew") {
		t.Fatalf("expected clock-skew warning, got %v", runner.HealthWarnings())
	}

	// Verify persisted policy.json reloads monotonically on a new Runner instance.
	r2, err := NewRunner(cfg, "gagt1_"+"testtoken1234567890", "1.1.0-test", stubExec{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	r2.SetPolicyPath(policyPath)
	if r2.PolicyRevision() != 5 {
		t.Fatalf("reloaded PolicyRevision() = %d, want 5", r2.PolicyRevision())
	}
}

func TestCaptivePortalDetection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agent/stream" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<!DOCTYPE html><html><body>Login Portal</body></html>"))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>portal</html>"))
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.ConsoleURL = srv.URL
	runner, err := NewRunner(cfg, "gagt1_"+"testtoken1234567890", "1.1.0-test", stubExec{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner.SetNetmonInterval(0)
	if _, err := runner.runStreamOnce(context.Background()); err == nil {
		t.Fatal("expected captive portal stream error")
	}
	if !slices.Contains(runner.HealthWarnings(), "captive-portal") {
		t.Fatalf("expected captive-portal warning, got %v", runner.HealthWarnings())
	}
}

func TestRunnerHelloPingIntervalTightensWatchdogWithoutDroppingUpdate(t *testing.T) {
	fc := clock.NewFake(time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC))
	var conns atomic.Int32
	reconn := make(chan struct{}, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent/heartbeat", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.AgentHeartbeatResponse{OK: true, ServerTime: time.Now().UTC()})
	})
	mux.HandleFunc("GET /api/v1/agent/stream", func(w http.ResponseWriter, r *http.Request) {
		n := conns.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_ = protocol.WriteSSEJSON(w, "", protocol.EventHello, protocol.HelloEvent{
			BootEpoch:      "ep_tight",
			PingIntervalMS: 2000, // 3*2s = 6s watchdog (must override 45s default)
		})
		if flusher != nil {
			flusher.Flush()
		}
		if n >= 2 {
			select {
			case reconn <- struct{}{}:
			default:
			}
		}
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.ConsoleURL = srv.URL
	cfg.DataDir = t.TempDir()
	runner, err := NewRunner(cfg, "gagt1_"+"testtoken1234567890", "1.1.0-test", stubExec{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner.SetClock(fc)
	runner.SetWatchdogTimeout(45 * time.Second)
	runner.SetNetmonInterval(0)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && runner.BootEpoch() == "" {
		time.Sleep(10 * time.Millisecond)
	}
	if runner.BootEpoch() != "ep_tight" {
		t.Fatalf("did not receive hello frame; BootEpoch=%q", runner.BootEpoch())
	}

	// Advancing only 7s (far below 45s default!) must trigger reconnect via 6s hello watchdog.
	fc.Advance(7 * time.Second)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		fc.Advance(2 * time.Second)
		select {
		case <-reconn:
			cancel()
			if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
				t.Fatalf("runner exit: %v", err)
			}
			return
		default:
			time.Sleep(15 * time.Millisecond)
		}
	}
	t.Fatal("watchdog did not tighten to hello ping_interval_ms*3 (6s)")
}
