package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-common/protocol"
)

func TestHealthTrackerAndCompareSemVer(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ht := NewHealthTracker(func() time.Time { return now })
	ht.Set(protocol.HealthClockSkew, "skew detected")
	ht.SetWithSeverity(protocol.HealthCaptivePortal, "error", "html returned")
	if got := ht.Codes(); !slices.Equal(got, []string{"captive-portal", "clock-skew"}) {
		t.Fatalf("unexpected codes: %v", got)
	}
	ht.Clear(protocol.HealthClockSkew)
	snap := ht.Snapshot()
	if len(snap) != 1 || snap[0].Severity != "error" || !snap[0].Since.Equal(now) {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	if CompareSemVer("1.1.0-dev", "1.2.0") >= 0 {
		t.Fatalf("expected 1.1.0-dev < 1.2.0")
	}
	if CompareSemVer("v1.2.3", "1.2.3") != 0 {
		t.Fatalf("expected v1.2.3 == 1.2.3")
	}
	if CompareSemVer("1.3.0", "1.2.9") <= 0 {
		t.Fatalf("expected 1.3.0 > 1.2.9")
	}
}

func TestRunNetcheckHealthyCaptivePortalAndBufferedSSE(t *testing.T) {
	// 1. Healthy console with outdated client hint + fast unbuffered SSE probe.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/v1/meta":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"server_version":            "1.1.1",
				"min_agent_version":         "1.2.0",
				"recommended_agent_version": "1.3.0",
				"cap_ver":                   3,
			})
		case "/api/v1/agent/netcheck-stream":
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("X-Accel-Buffering", "no")
			w.WriteHeader(http.StatusOK)
			_ = protocol.WriteSSEJSON(w, "1", protocol.EventPing, map[string]any{
				"server_time": time.Now().UTC().Add(45 * time.Second),
			})
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	rep := RunNetcheck(context.Background(), NetcheckOptions{
		ConsoleURL:    ts.URL,
		Token:         "gagt1_testtoken",
		ClientVersion: "1.1.0",
		Timeout:       5 * time.Second,
	})
	if !rep.Healthz.OK || !rep.Meta.OK || !rep.SSE.OK {
		t.Fatalf("expected all probes OK: %+v", rep)
	}
	if !rep.Meta.ClientOutdated || !rep.ClockSkewWarning {
		t.Fatalf("expected outdated & clock-skew warnings: %+v", rep)
	}
	if !slices.Contains(rep.Warnings, protocol.HealthClientOutdated) || !slices.Contains(rep.Warnings, protocol.HealthClockSkew) {
		t.Fatalf("missing expected warnings: %v", rep.Warnings)
	}

	// 2. Captive portal returning 200 HTML.
	cpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><body>Wi-Fi Login</body></html>"))
	}))
	defer cpSrv.Close()
	cpRep := RunNetcheck(context.Background(), NetcheckOptions{
		ConsoleURL:    cpSrv.URL,
		ClientVersion: "1.2.0",
		Timeout:       5 * time.Second,
	})
	if !cpRep.Healthz.CaptivePortal || !slices.Contains(cpRep.Warnings, protocol.HealthCaptivePortal) {
		t.Fatalf("expected captive portal detection: %+v", cpRep)
	}

	// 3. Simulated buffered proxy delaying SSE first frame.
	bufSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agent/netcheck-stream" {
			time.Sleep(80 * time.Millisecond)
			w.Header().Set("Content-Type", "text/event-stream")
			_ = protocol.WriteSSEJSON(w, "1", protocol.EventPing, map[string]any{"server_time": time.Now().UTC()})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer bufSrv.Close()
	bufRep := RunNetcheck(context.Background(), NetcheckOptions{
		ConsoleURL:         bufSrv.URL,
		Token:              "gagt1_testtoken",
		ClientVersion:      "1.2.0",
		Timeout:            5 * time.Second,
		SSEBufferThreshold: 30 * time.Millisecond,
	})
	if !bufRep.SSE.BufferedSuspect || !slices.Contains(bufRep.Warnings, "sse-proxy-buffered") {
		t.Fatalf("expected sse-proxy-buffered warning: %+v", bufRep)
	}
}

func TestGenerateBugreportRedactsSecretsAndWrites0600(t *testing.T) {
	dir := t.TempDir()
	fakeAgentTok := "gagt1_" + "supersecretvalue1234567890"
	fakeGitHubPAT := "ghp_" + "1234567890abcdefghij"
	logPath := filepath.Join(dir, "agent.log")
	var logLines []string
	for i := range 220 {
		logLines = append(logLines, "line "+string(rune('0'+(i%10)))+" token="+fakeAgentTok+" pat="+fakeGitHubPAT)
	}
	if err := os.WriteFile(logPath, []byte(strings.Join(logLines, "\n")), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}
	outPath := filepath.Join(dir, "bugreport.txt")
	res, err := GenerateBugreport(BugreportInput{
		Config: Config{
			AgentID:    "agt_1",
			AgentName:  "devbox",
			ConsoleURL: "https://console.example.com",
			MaxMode:    "read",
		},
		ClientVersion: "1.2.0",
		SandboxTier:   "linux_bwrap",
		Warnings:      []string{protocol.HealthClockSkew},
		RecentCalls: []OperationRecord{
			{Timestamp: time.Now().UTC(), Event: "tool_call", CallID: "call_1", Tool: "read_file", Status: "ok"},
		},
		LogPath:      logPath,
		ExtraSecrets: []string{fakeAgentTok},
		OutPath:      outPath,
	})
	if err != nil {
		t.Fatalf("GenerateBugreport: %v", err)
	}
	if !strings.HasPrefix(res.ReportID, "BUG-") {
		t.Fatalf("unexpected report ID: %q", res.ReportID)
	}
	if strings.Contains(res.Content, fakeAgentTok) || strings.Contains(res.Content, fakeGitHubPAT) {
		t.Fatalf("bugreport leaked raw secret:\n%s", res.Content)
	}
	if !strings.Contains(res.Content, "call_1") || !strings.Contains(res.Content, "clock-skew") {
		t.Fatalf("bugreport missing expected metadata:\n%s", res.Content)
	}
	rawOut, err := os.ReadFile(outPath)
	if err != nil || string(rawOut) != res.Content {
		t.Fatalf("bugreport file mismatch err=%v", err)
	}
}

func TestRunnerHeartbeatReportsHealthCodesAndVersionOutdated(t *testing.T) {
	var gotHB protocol.AgentHeartbeatRequest
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agent/heartbeat" {
			_ = json.NewDecoder(r.Body).Decode(&gotHB)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(protocol.AgentHeartbeatResponse{
				OK:                     true,
				ServerTime:             time.Now().UTC(),
				RotateTokenRecommended: true,
				TokenExpiresAt:         time.Now().UTC().Add(48 * time.Hour),
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	execStub := stubExec{}
	runner, err := NewRunner(Config{ConsoleURL: ts.URL, MaxMode: "read", DataDir: t.TempDir()}, "gagt1_"+"validtoken123", "1.1.0", execStub, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	runner.checkServerVersionHints("1.2.0", "")
	runner.sendHeartbeat(context.Background())
	if !slices.Contains(gotHB.HealthCodes, protocol.HealthClientOutdated) {
		t.Fatalf("expected heartbeat health_codes to include client-outdated, got %v", gotHB.HealthCodes)
	}
	if !slices.Contains(runner.HealthWarnings(), protocol.HealthTokenExpiringSoon) {
		t.Fatalf("expected token-expiring-soon warning after heartbeat, got %v", runner.HealthWarnings())
	}
}
