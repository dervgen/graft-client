package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/telemetry"
	"github.com/dervgen/graft-client/protocol"
)

func TestActivityStoreRedactionFiltersRotationAndClear(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	red := telemetry.NewRedactor()
	red.RegisterSecret("gagt1_super_secret_token_999")

	st, err := NewActivityStore(dir, LoggingConfig{
		RetentionDays: 30,
		MaxFileMB:     1,
		PayloadMode:   "preview",
		Level:         "debug",
	}, red)
	if err != nil {
		t.Fatalf("NewActivityStore: %v", err)
	}

	// Record operations including a secret value and sensitive arg key.
	if err := st.RecordOperation(OperationRecord{
		Event:         "tool_call",
		CallID:        "call_1",
		SessionID:     "sess_a",
		Tool:          "read_file",
		Status:        "completed",
		DurationMS:    42,
		ArgsPreview:   FormatArgsPreview(map[string]any{"path": "README.md", "token": "plain-secret-abc"}, red, 2048),
		ResultPreview: "token=gagt1_super_secret_token_999 ok",
	}); err != nil {
		t.Fatalf("RecordOperation 1: %v", err)
	}
	if err := st.RecordOperation(OperationRecord{
		Event:         "tool_call",
		CallID:        "call_2",
		SessionID:     "sess_b",
		Tool:          "run_command",
		Status:        "error",
		IsError:       true,
		ErrorCode:     "E_KILLED",
		ArgvPreview:   "go test ./... --token=gagt1_super_secret_token_999",
		ResultPreview: "canceled",
	}); err != nil {
		t.Fatalf("RecordOperation 2: %v", err)
	}

	ops, total, err := st.QueryOperations(OperationFilter{Limit: 10})
	if err != nil {
		t.Fatalf("QueryOperations: %v", err)
	}
	if total != 2 || len(ops) != 2 || ops[0].CallID != "call_2" || ops[1].CallID != "call_1" {
		t.Fatalf("unexpected ops ordering/count: total=%d ops=%+v", total, ops)
	}
	if strings.Contains(ops[1].ResultPreview, "gagt1_super_secret_token_999") || strings.Contains(ops[1].ArgsPreview, "plain-secret-abc") {
		t.Fatalf("operation record leaked secret: %+v", ops[1])
	}
	if strings.Contains(ops[0].ArgvPreview, "gagt1_super_secret_token_999") {
		t.Fatalf("argv preview leaked secret: %+v", ops[0])
	}

	errOps, errTotal, err := st.QueryOperations(OperationFilter{Status: "error", Tool: "run_command"})
	if err != nil || errTotal != 1 || errOps[0].CallID != "call_2" {
		t.Fatalf("filtered query failed: total=%d ops=%+v err=%v", errTotal, errOps, err)
	}

	// Structured log handler persists redacted logs and mirrors safely.
	var mirror bytes.Buffer
	logger := slog.New(st.NewLogHandler(&mirror))
	logger.With("api_key", "top-secret-key").Info("agent started gagt1_super_secret_token_999", "detail", "hello")
	logger.Warn("reconnecting", "attempt", 2)

	if strings.Contains(mirror.String(), "gagt1_super_secret_token_999") || strings.Contains(mirror.String(), "top-secret-key") {
		t.Fatalf("mirror stdout leaked secret: %s", mirror.String())
	}
	logs, logTotal, err := st.QueryLogs(LogFilter{Limit: 10, Level: "info"})
	if err != nil || logTotal != 2 || logs[0].Level != "WARN" {
		t.Fatalf("QueryLogs failed: total=%d logs=%+v err=%v", logTotal, logs, err)
	}
	if strings.Contains(logs[1].Msg, "gagt1_super_secret_token_999") || logs[1].Attrs["api_key"] != "[REDACTED]" {
		t.Fatalf("persisted log leaked secret: %+v", logs[1])
	}
	warns, warnTotal, err := st.QueryLogs(LogFilter{Limit: 10, Level: "warn"})
	if err != nil || warnTotal != 1 || warns[0].Msg != "reconnecting" {
		t.Fatalf("level filter failed: total=%d warns=%+v err=%v", warnTotal, warns, err)
	}

	opsCnt, logsCnt := st.Stats()
	if opsCnt != 2 || logsCnt != 2 {
		t.Fatalf("unexpected stats ops=%d logs=%d", opsCnt, logsCnt)
	}

	// Metadata mode strips args/result preview.
	metaStore, err := NewActivityStore(filepath.Join(t.TempDir(), "meta"), LoggingConfig{PayloadMode: "metadata"}, red)
	if err != nil {
		t.Fatal(err)
	}
	_ = metaStore.RecordOperation(OperationRecord{
		Event:         "tool_call",
		CallID:        "call_meta",
		Tool:          "read_file",
		ArgsPreview:   `{"path":"secret.txt"}`,
		ResultPreview: "sensitive contents",
	})
	metaOps, _, _ := metaStore.QueryOperations(OperationFilter{Limit: 5})
	if len(metaOps) != 1 || metaOps[0].ArgsPreview != "" || metaOps[0].ResultPreview != "" {
		t.Fatalf("metadata mode must strip previews: %+v", metaOps)
	}

	// Clear operations & logs.
	if err := st.ClearOperations(); err != nil {
		t.Fatal(err)
	}
	if err := st.ClearLogs(); err != nil {
		t.Fatal(err)
	}
	opsCnt, logsCnt = st.Stats()
	if opsCnt != 0 || logsCnt != 0 {
		t.Fatalf("expected zero stats after clear, got ops=%d logs=%d", opsCnt, logsCnt)
	}
}

func TestLocalAPIOperationsLogsAndRunnerRecording(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	gitStore, err := NewGitHostStore(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	red := telemetry.NewRedactor()
	act, err := NewActivityStore(filepath.Join(dir, "logs"), LoggingConfig{Level: "info", PayloadMode: "preview"}, red)
	if err != nil {
		t.Fatal(err)
	}
	tok := "local-ephemeral-token-0123456789"
	api, err := NewLocalAPIServer(cfgPath, tok, "0.7.1", true, gitStore)
	if err != nil {
		t.Fatal(err)
	}
	api.SetActivityStore(act)
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()

	// Config update creates an operation record.
	cfg := DefaultConfig()
	if st, b := localReq(t, http.MethodPut, srv.URL+"/local/v1/config", tok, cfg); st != http.StatusOK {
		t.Fatalf("PUT config failed %d: %s", st, string(b))
	}
	// Verify operations endpoint.
	stOps, rawOps := localReq(t, http.MethodGet, srv.URL+"/local/v1/operations?limit=10", tok, nil)
	if stOps != http.StatusOK || !strings.Contains(string(rawOps), `"event":"config_update"`) {
		t.Fatalf("GET operations unexpected %d: %s", stOps, string(rawOps))
	}

	// Runner logs tool call into ActivityStore.
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/agent/calls/"):
			_, _ = io.Copy(io.Discard, r.Body)
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent/heartbeat":
			_ = json.NewEncoder(w).Encode(protocol.AgentHeartbeatResponse{OK: true, ServerTime: time.Now().UTC()})
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer mockSrv.Close()

	cfg.ConsoleURL = mockSrv.URL
	cfg.AgentID = "agt_demo"
	runner, err := NewRunner(cfg, "gagt1_testtoken1234567890", "0.7.1", stubExec{}, slog.New(act.NewLogHandler(nil)))
	if err != nil {
		t.Fatal(err)
	}
	runner.SetActivityStore(act)
	runner.handleToolCall(context.Background(), protocol.CallRequest{
		CallID:        "call_rec_1",
		SessionID:     "sess_demo",
		AgentID:       "agt_demo",
		Tool:          "list_workspaces",
		CallerMaxMode: "read",
	})

	ops, total, err := act.QueryOperations(OperationFilter{Tool: "list_workspaces"})
	if err != nil || total != 1 || ops[0].CallID != "call_rec_1" || ops[0].Status != "completed" {
		t.Fatalf("expected recorded runner tool_call, got total=%d ops=%+v err=%v", total, ops, err)
	}
	stLogs, rawLogs := localReq(t, http.MethodGet, srv.URL+"/local/v1/logs?limit=10", tok, nil)
	if stLogs != http.StatusOK || !strings.Contains(string(rawLogs), "tool call finished") {
		t.Fatalf("GET logs unexpected %d: %s", stLogs, string(rawLogs))
	}
	if stDel, _ := localReq(t, http.MethodDelete, srv.URL+"/local/v1/operations", tok, nil); stDel != http.StatusOK {
		t.Fatalf("DELETE operations failed: %d", stDel)
	}
	if stDel, _ := localReq(t, http.MethodDelete, srv.URL+"/local/v1/logs", tok, nil); stDel != http.StatusOK {
		t.Fatalf("DELETE logs failed: %d", stDel)
	}
	opsCnt, logsCnt := act.Stats()
	if opsCnt != 0 || logsCnt != 0 {
		t.Fatalf("expected empty logs after DELETE, got ops=%d logs=%d", opsCnt, logsCnt)
	}
}
