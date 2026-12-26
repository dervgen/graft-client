package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/dervgen/graft-common/protocol"
)

type stubExec struct{}

func (stubExec) Execute(_ context.Context, req protocol.CallRequest, emit func(string, string)) protocol.CallResult {
	if emit != nil {
		emit("stdout", "chunk-"+req.Tool)
	}
	return protocol.CallResult{Text: "done:" + req.Tool}
}
func (stubExec) SandboxTier() protocol.SandboxTier { return protocol.SandboxLinuxBwrap }
func (stubExec) Workspaces() []protocol.WorkspaceBrief {
	return []protocol.WorkspaceBrief{{ID: "ws_demo", Mode: "read", Kind: "baseline"}}
}
func (stubExec) RunningTaskIDs() []string { return nil }

func TestStandaloneRunnerPairHeartbeatAndCall(t *testing.T) {
	var (
		mu       sync.Mutex
		gotAck   bool
		gotChunk bool
		gotRes   protocol.CallResult
		resCh    = make(chan struct{}, 1)
	)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent/device/code", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.DeviceCodeResponse{
			DeviceCode: "dc_123", UserCode: "GRFT-AAAA", VerificationURI: "http://127.0.0.1/pair", ExpiresIn: 600, Interval: 1,
		})
	})
	mux.HandleFunc("POST /api/v1/agent/device/token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.DeviceTokenResponse{
			Token: "gagt1_" + "testtoken1234567890", TokenType: "Bearer", DeviceID: "agt_0123456789ab", UserID: "usr_0123456789abcdef",
		})
	})
	mux.HandleFunc("POST /api/v1/agent/heartbeat", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.AgentHeartbeatResponse{OK: true, ServerTime: time.Now().UTC()})
	})
	mux.HandleFunc("GET /api/v1/agent/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_ = protocol.WriteSSEJSON(w, "1", protocol.EventToolCall, protocol.CallRequest{
			CallID:        "call_0123456789abcdef",
			UserID:        "usr_0123456789abcdef",
			AgentID:       "agt_0123456789ab",
			Tool:          "list_workspaces",
			CallerMaxMode: "read",
		})
		<-r.Context().Done()
	})
	mux.HandleFunc("POST /api/v1/agent/calls/{id}/ack", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		gotAck = true
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /api/v1/agent/calls/{id}/chunk", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		gotChunk = true
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /api/v1/agent/calls/{id}/result", func(w http.ResponseWriter, r *http.Request) {
		var res protocol.CallResult
		_ = json.NewDecoder(r.Body).Decode(&res)
		mu.Lock()
		gotRes = res
		mu.Unlock()
		select {
		case resCh <- struct{}{}:
		default:
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dc, err := StartDevicePairing(ctx, srv.URL, protocol.DeviceCodeRequest{Name: "laptop"})
	if err != nil || dc.UserCode != "GRFT-AAAA" {
		t.Fatalf("StartDevicePairing: (%+v, %v)", dc, err)
	}
	tok, err := PollDevicePairing(ctx, srv.URL, dc.DeviceCode, 10*time.Millisecond)
	if err != nil || tok.DeviceID == "" {
		t.Fatalf("PollDevicePairing: (%+v, %v)", tok, err)
	}

	cfg := DefaultConfig()
	cfg.ConsoleURL = srv.URL
	runner, err := NewRunner(cfg, tok.Token, "0.7.1", stubExec{}, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()

	select {
	case <-resCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for standalone agent result")
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("runner exit: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !gotAck || !gotChunk || gotRes.Text != "done:list_workspaces" {
		t.Fatalf("unexpected state ack=%v chunk=%v res=%+v", gotAck, gotChunk, gotRes)
	}
}
