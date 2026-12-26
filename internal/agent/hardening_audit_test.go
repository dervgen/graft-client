package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/graft-common/protocol"
)

type killableStubExec struct {
	mu     sync.Mutex
	killed []string
	onExec func(ctx context.Context, req protocol.CallRequest, emitChunk func(stream, data string)) protocol.CallResult
}

func (k *killableStubExec) Execute(ctx context.Context, req protocol.CallRequest, emitChunk func(stream, data string)) protocol.CallResult {
	if k.onExec != nil {
		return k.onExec(ctx, req, emitChunk)
	}
	return protocol.CallResult{Text: "ok"}
}

func (k *killableStubExec) SandboxTier() protocol.SandboxTier {
	return protocol.SandboxUnsandboxedTrusted
}
func (k *killableStubExec) Workspaces() []protocol.WorkspaceBrief { return nil }
func (k *killableStubExec) RunningTaskIDs() []string              { return nil }
func (k *killableStubExec) KillTask(taskID string) bool {
	k.mu.Lock()
	k.killed = append(k.killed, taskID)
	k.mu.Unlock()
	return true
}

func TestB07_ConfigSyncOffSSELoopCancelTaskFallbackAndAckChunkLogs(t *testing.T) {
	var ackHits, chunkHits, cfgAckHits atomic.Int32
	cfgStarted := make(chan struct{})
	var cfgStartOnce sync.Once
	cfgRelease := make(chan struct{})
	streamEventsDone := make(chan struct{})
	var streamDoneOnce sync.Once

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent/heartbeat", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.AgentHeartbeatResponse{OK: true})
	})
	mux.HandleFunc("POST /api/v1/agent/config/ack", func(w http.ResponseWriter, _ *http.Request) {
		cfgAckHits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /api/v1/agent/calls/{id}/ack", func(w http.ResponseWriter, _ *http.Request) {
		ackHits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"ack_fail","message":"simulated ack failure"}`))
	})
	mux.HandleFunc("POST /api/v1/agent/calls/{id}/chunk", func(w http.ResponseWriter, _ *http.Request) {
		chunkHits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"chunk_fail","message":"simulated chunk failure"}`))
	})
	mux.HandleFunc("POST /api/v1/agent/calls/{id}/result", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /api/v1/agent/stream", func(w http.ResponseWriter, r *http.Request) {
		fl, _ := w.(http.Flusher)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_ = protocol.WriteSSEJSON(w, "1", protocol.EventConfigSync, protocol.ConfigSyncEvent{Revision: 7})
		fl.Flush()
		// Wait until slow config_sync starts, then send pings & call_cancel while config_sync is still blocked!
		select {
		case <-cfgStarted:
		case <-r.Context().Done():
			return
		}
		for i := range 4 {
			time.Sleep(40 * time.Millisecond)
			_ = protocol.WriteSSEJSON(w, "", protocol.EventPing, map[string]int{"i": i})
			fl.Flush()
		}
		// Send EventCallCancel with unknown call_id but valid task_id -> must fall back to taskKiller.KillTask.
		_ = protocol.WriteSSEJSON(w, "2", protocol.EventCallCancel, protocol.CallCancelEvent{
			CallID: "call_already_detached",
			TaskID: "task_bg_99",
			Reason: "user_abort",
		})
		// Trigger a tool_call whose /ack and /chunk fail so warnings are logged.
		_ = protocol.WriteSSEJSON(w, "3", protocol.EventToolCall, protocol.CallRequest{
			CallID:        "call_0123456789abcdef",
			Tool:          "read_file",
			CallerMaxMode: "read",
		})
		fl.Flush()
		streamDoneOnce.Do(func() { close(streamEventsDone) })
		ticker := time.NewTicker(40 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
				_ = protocol.WriteSSEJSON(w, "", protocol.EventPing, map[string]string{"keep": "alive"})
				fl.Flush()
			}
		}
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	logger := slog.New(slog.NewTextHandler(&lockedWriter{mu: &logMu, w: &logBuf}, &slog.HandlerOptions{Level: slog.LevelDebug}))

	exec := &killableStubExec{
		onExec: func(_ context.Context, _ protocol.CallRequest, emitChunk func(stream, data string)) protocol.CallResult {
			emitChunk("stdout", "preview-chunk")
			return protocol.CallResult{Text: "done"}
		},
	}
	cfg := DefaultConfig()
	cfg.ConsoleURL = srv.URL
	cfg.DataDir = t.TempDir()
	r, err := NewRunner(cfg, "gagt1_"+"b07_regression_tok_123", "1.11.0", exec, logger)
	if err != nil {
		t.Fatal(err)
	}
	// Short watchdog (120ms): if EventConfigSync blocked the SSE read loop for 200ms+, watchdog would trip!
	r.SetWatchdogTimeout(120 * time.Millisecond)
	r.SetNetmonInterval(0)
	r.SetRemoteConfigSupport("", false, nil, func(_ context.Context, ev protocol.ConfigSyncEvent) protocol.ConfigAckRequest {
		cfgStartOnce.Do(func() { close(cfgStarted) })
		<-cfgRelease
		return protocol.ConfigAckRequest{Revision: ev.Revision, Status: "applied"}
	}, nil, nil)

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- r.Run(ctx)
	}()

	select {
	case <-streamEventsDone:
	case <-time.After(4 * time.Second):
		cancel()
		t.Fatal("timed out waiting for SSE events while slow config_sync was blocked")
	}

	// Verify watchdog did NOT fire while config_sync was running off-loop.
	if slices.Contains(r.HealthWarnings(), "sse-read-timeout") {
		cancel()
		t.Fatalf("slow EventConfigSync triggered sse-read-timeout on SSE loop: warnings=%v", r.HealthWarnings())
	}

	close(cfgRelease)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		exec.mu.Lock()
		hasKill := slices.Contains(exec.killed, "task_bg_99")
		exec.mu.Unlock()
		if hasKill && cfgAckHits.Load() >= 1 && ackHits.Load() >= 1 && chunkHits.Load() >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	cancel()
	if runErr := <-runDone; runErr != nil && !errors.Is(runErr, context.Canceled) {
		t.Fatalf("unexpected Runner.Run exit error: %v", runErr)
	}

	exec.mu.Lock()
	killed := slices.Clone(exec.killed)
	exec.mu.Unlock()
	if !slices.Contains(killed, "task_bg_99") {
		t.Fatalf("expected EventCallCancel TaskID fallback to call KillTask(task_bg_99), got %v", killed)
	}
	if cfgAckHits.Load() < 1 {
		t.Fatal("expected config_sync worker to POST /config/ack")
	}

	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()
	if !strings.Contains(logs, "failed to submit call ack") {
		t.Fatalf("expected warning log for failed /ack POST, got logs:\n%s", logs)
	}
	if !strings.Contains(logs, "failed to submit call chunk") {
		t.Fatalf("expected warning log for failed /chunk POST, got logs:\n%s", logs)
	}
}

func TestB07_RejectSemBoundsPausedAndDrainingRejections(t *testing.T) {
	blockResult := make(chan struct{})
	var inFlight, maxInFlight atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/result") {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			<-blockResult
			inFlight.Add(-1)
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.ConsoleURL = srv.URL
	cfg.DataDir = t.TempDir()
	r, err := NewRunner(cfg, "gagt1_"+"rejectsem_test_tok_123", "1.11.0", stubExec{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// Fire 6 paused/draining rejections while /result blocks: rejectSem cap is 2 so at most 2 may run concurrently.
	for i := range 3 {
		r.rejectCallAsync(ctx, "reject_paused", "call_p_"+string(rune('a'+i)), srv.URL, protocol.CallResult{IsError: true})
		r.rejectCallAsync(ctx, "reject_draining", "call_d_"+string(rune('a'+i)), srv.URL, protocol.CallResult{IsError: true})
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && inFlight.Load() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if got := maxInFlight.Load(); got > 2 {
		close(blockResult)
		t.Fatalf("expected rejectSem to bound concurrent rejections to <= 2, observed %d", got)
	}
	close(blockResult)
	r.callWG.Wait()
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
