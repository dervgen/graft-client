//go:build ignore

// Command demo_mock_console starts a tiny loopback-only mock graft-console server
// so developers and AI assistants (such as Antigravity) can run a complete local
// end-to-end demo of graft-agent without provisioning an external server.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/deviceauth"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:18790", "Loopback-only HTTP listen address (e.g. 127.0.0.1:18790 or 127.0.0.1:0)")
	autoApprove := flag.Bool("auto-approve", true, "Automatically approve device pairing requests")
	stay := flag.Bool("stay", false, "Keep running after demo tool calls finish")
	flag.Parse()

	host, _, err := net.SplitHostPort(strings.TrimSpace(*listen))
	if err != nil {
		host = strings.TrimSpace(*listen)
	}
	h := strings.Trim(strings.ToLower(host), "[]")
	ip := net.ParseIP(h)
	if h != "localhost" && (ip == nil || !ip.IsLoopback()) {
		fmt.Fprintf(os.Stderr, "refusing non-loopback bind %q (demo mock console is loopback-only)\n", *listen)
		os.Exit(2)
	}

	var (
		mu         sync.Mutex
		approved   = make(map[string]bool)
		results    = make(map[string]protocol.CallResult)
		acks       = make(map[string]bool)
		chunks     = make(map[string]int)
		demoDoneCh = make(chan struct{}, 1)
	)

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen failed: %v\n", err)
		os.Exit(1)
	}
	baseURL := "http://" + ln.Addr().String()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/meta", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Graft-Protocol", protocol.ProtocolVersion)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"server_version":   "demo-mock-0.1",
			"protocol_version": protocol.ProtocolVersion,
			"plans": []map[string]any{
				{"id": "free", "name": "Free", "max_sessions": 1, "trial_duration_days": 7, "monthly_call_limit": 0},
				{"id": "starter", "name": "Starter", "max_sessions": 2, "price_monthly_cents": 490, "trial_duration_days": 0, "monthly_call_limit": 0},
				{"id": "pro", "name": "Pro", "max_sessions": 5, "price_monthly_cents": 990, "trial_duration_days": 0, "monthly_call_limit": 0},
				{"id": "ultra", "name": "Ultra", "max_sessions": 0, "trial_duration_days": 0, "monthly_call_limit": 0, "hidden": true},
			},
		})
	})
	mux.HandleFunc("POST /api/v1/agent/device/code", func(w http.ResponseWriter, _ *http.Request) {
		dc := "dc_demo_local_001"
		mu.Lock()
		approved[dc] = *autoApprove
		mu.Unlock()
		fmt.Printf("PAIR_REQUEST user_code=GRFT-DEMO auto_approve=%v\n", *autoApprove)
		_ = json.NewEncoder(w).Encode(protocol.DeviceCodeResponse{
			DeviceCode:      dc,
			UserCode:        "GRFT-DEMO",
			VerificationURI: deviceauth.FormatVerificationURI(baseURL, "/console/pair", "GRFT-DEMO"),
			ExpiresIn:       600,
			Interval:        1,
		})
	})
	mux.HandleFunc("POST /api/v1/agent/device/token", func(w http.ResponseWriter, r *http.Request) {
		var req protocol.DeviceTokenRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		ok := approved[req.DeviceCode]
		mu.Unlock()
		if !ok {
			deviceauth.WriteDeviceError(w, deviceauth.ErrPending)
			return
		}
		fmt.Println("PAIR_APPROVED device_id=agt_000000000001")
		_ = json.NewEncoder(w).Encode(protocol.DeviceTokenResponse{
			Token:     "gagt1_demo_local_token_not_for_production",
			TokenType: "Bearer",
			DeviceID:  "agt_000000000001",
			UserID:    "usr_0000000000000001",
			MaxMode:   "exec",
		})
	})
	mux.HandleFunc("POST /api/v1/agent/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		var hb protocol.AgentHeartbeatRequest
		_ = json.NewDecoder(r.Body).Decode(&hb)
		fmt.Printf("HEARTBEAT sandbox_tier=%s max_mode=%s workspaces=%d\n", hb.SandboxTier, hb.MaxMode, len(hb.Workspaces))
		_ = json.NewEncoder(w).Encode(protocol.AgentHeartbeatResponse{
			OK:         true,
			ServerTime: time.Now().UTC(),
		})
	})
	mux.HandleFunc("GET /api/v1/agent/stream", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_ = protocol.WriteSSEJSON(w, "", protocol.EventPing, map[string]any{"ts": time.Now().UnixMilli()})
		flusher.Flush()
		fmt.Println("AGENT_CONNECTED")

		demoCalls := []protocol.CallRequest{
			{
				CallID:        "call_0000000000000001",
				SessionID:     "sess_demo_001",
				UserID:        "usr_0000000000000001",
				AgentID:       "agt_000000000001",
				Tool:          "list_workspaces",
				CallerMaxMode: "read",
				RiskTier:      "A",
				Idempotent:    true,
			},
			{
				CallID:        "call_0000000000000002",
				SessionID:     "sess_demo_001",
				UserID:        "usr_0000000000000001",
				AgentID:       "agt_000000000001",
				Tool:          "list_files",
				Arguments:     map[string]any{"workspace_id": "ws_demo_missing"},
				CallerMaxMode: "read",
				RiskTier:      "A",
				Idempotent:    true,
			},
		}
		for idx, call := range demoCalls {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(300 * time.Millisecond):
			}
			call.DispatchedAtMS = time.Now().UnixMilli()
			fmt.Printf("DISPATCH call_id=%s tool=%s\n", call.CallID, call.Tool)
			_ = protocol.WriteSSEJSON(w, fmt.Sprintf("%d", idx+1), protocol.EventToolCall, call)
			flusher.Flush()
		}
		<-r.Context().Done()
	})
	mux.HandleFunc("POST /api/v1/agent/calls/{id}/ack", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		acks[id] = true
		mu.Unlock()
		fmt.Printf("ACK call_id=%s\n", id)
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /api/v1/agent/calls/{id}/chunk", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		chunks[id]++
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /api/v1/agent/calls/{id}/result", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var res protocol.CallResult
		_ = json.NewDecoder(r.Body).Decode(&res)
		mu.Lock()
		results[id] = res
		doneCount := len(results)
		mu.Unlock()
		fmt.Printf("RESULT call_id=%s is_error=%v error_code=%s bytes=%d\n", id, res.IsError, res.Telemetry.ErrorCode, len(res.Text))
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		if doneCount >= 2 {
			select {
			case demoDoneCh <- struct{}{}:
			default:
			}
		}
	})
	mux.HandleFunc("POST /api/v1/agent/logout", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Println("AGENT_LOGOUT")
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		_ = srv.Serve(ln)
	}()

	fmt.Printf("READY addr=%s url=%s\n", ln.Addr().String(), baseURL)
	if !*stay {
		select {
		case <-demoDoneCh:
			fmt.Println("DEMO_COMPLETE results=2")
		case <-ctx.Done():
		}
	} else {
		<-ctx.Done()
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
}
