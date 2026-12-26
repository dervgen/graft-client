package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dervgen/graft-common/protocol"
)

func TestWave1CRotateUsesReadOnlyPolicyEndpointAndProbeBlocksRedirect(t *testing.T) {
	oldTok := protocol.AgentTokenPrefix + "old_tok_val"
	newTok := protocol.AgentTokenPrefix + "rotated_tok_val"
	var heartbeatCalls atomic.Int32
	var policyCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/token/rotate":
			_ = json.NewEncoder(w).Encode(protocol.TokenRotateResponse{Token: newTok})
		case "/api/v1/agent/heartbeat":
			heartbeatCalls.Add(1)
			http.Error(w, "heartbeat must not be called", http.StatusInternalServerError)
		case "/api/v1/agent/policy":
			if r.Header.Get("Authorization") != "Bearer "+newTok {
				http.Error(w, "wrong token", http.StatusUnauthorized)
				return
			}
			policyCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"revision": 1})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tokPath := filepath.Join(t.TempDir(), "agent.token")
	if err := os.WriteFile(tokPath, []byte(oldTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rot, err := RotateTokenWithVerify(context.Background(), srv.URL, tokPath, oldTok, srv.Client())
	if err != nil {
		t.Fatalf("RotateTokenWithVerify: %v", err)
	}
	if rot.Token != newTok {
		t.Fatalf("unexpected rotated token: %q", rot.Token)
	}
	if heartbeatCalls.Load() != 0 || policyCalls.Load() != 1 {
		t.Fatalf("heartbeat=%d policy=%d, want 0 and 1", heartbeatCalls.Load(), policyCalls.Load())
	}

	// ProbePluginBridge must NOT follow HTTP redirects (returns 302 response directly without hitting target).
	var targetHit atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHit.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/secret", http.StatusFound)
	}))
	defer redir.Close()
	u, _ := url.Parse(redir.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)
	if err := ProbePluginBridge(context.Background(), &PluginBridgeConfig{
		Protocol: "http",
		Host:     host,
		Port:     port,
		Path:     "/",
	}); err != nil {
		t.Fatalf("ProbePluginBridge: %v", err)
	}
	if targetHit.Load() != 0 {
		t.Fatalf("ProbePluginBridge followed redirect and hit target %d time(s)", targetHit.Load())
	}

	// Protocol validate.go parity check: uppercase Windows path stripped before matching lowercase rule.
	act := protocol.EvaluateCommandRules([]string{`C:/Windows/SysWOW64/CMD.EXE`, "/c", "dir"}, []protocol.CommandRule{
		{Program: "cmd", Effect: "deny"},
	})
	if act != "deny" {
		t.Fatalf("EvaluateCommandRules uppercase Windows path = %q, want deny", act)
	}
	if _, err := ListenLocalSocket(""); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected empty socket/pipe rejected, got %v", err)
	}
}
