package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/redact"
)

func TestActivityStoreRedactionFiltersRotationAndClear(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	red := redact.NewRedactor()
	fakeTok := "gagt1_" + "super_secret_token_999"
	red.RegisterSecret(fakeTok)

	st, err := NewActivityStore(dir, LoggingConfig{
		RetentionDays: 3,
		MaxFileMB:     1,
		PayloadMode:   "preview",
		Level:         "debug",
	}, red)
	if err != nil {
		t.Fatalf("NewActivityStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Record operations including a secret value and sensitive arg key.
	if err := st.RecordOperation(OperationRecord{
		Event:         "tool_call",
		CallID:        "call_1",
		SessionID:     "sess_a",
		Tool:          "read_file",
		Status:        "completed",
		DurationMS:    42,
		ArgsPreview:   FormatArgsPreview(map[string]any{"path": "README.md", "token": "plain-secret-abc"}, red, 2048),
		ResultPreview: "token=" + fakeTok + " ok",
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
		ArgvPreview:   "go test ./... --token=" + fakeTok,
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
	if strings.Contains(ops[1].ResultPreview, fakeTok) || strings.Contains(ops[1].ArgsPreview, "plain-secret-abc") {
		t.Fatalf("operation record leaked secret: %+v", ops[1])
	}
	if strings.Contains(ops[0].ArgvPreview, fakeTok) {
		t.Fatalf("argv preview leaked secret: %+v", ops[0])
	}

	errOps, errTotal, err := st.QueryOperations(OperationFilter{Status: "error", Tool: "run_command"})
	if err != nil || errTotal != 1 || errOps[0].CallID != "call_2" {
		t.Fatalf("filtered query failed: total=%d ops=%+v err=%v", errTotal, errOps, err)
	}

	// Structured log handler persists redacted logs and mirrors safely.
	var mirror bytes.Buffer
	logger := slog.New(st.NewLogHandler(&mirror))
	logger.With("api_key", "top-secret-key").Info("agent started "+fakeTok, "detail", "hello")
	logger.Warn("reconnecting", "attempt", 2)

	if strings.Contains(mirror.String(), fakeTok) || strings.Contains(mirror.String(), "top-secret-key") {
		t.Fatalf("mirror stdout leaked secret: %s", mirror.String())
	}
	logs, logTotal, err := st.QueryLogs(LogFilter{Limit: 10, Level: "info"})
	if err != nil || logTotal != 2 || logs[0].Level != "WARN" {
		t.Fatalf("QueryLogs failed: total=%d logs=%+v err=%v", logTotal, logs, err)
	}
	if strings.Contains(logs[1].Msg, fakeTok) || logs[1].Attrs["api_key"] != "[REDACTED]" {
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
	defer func() { _ = metaStore.Close() }()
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

func TestLogRetentionDefaultClampAndPeriodicPrune(t *testing.T) {
	def := DefaultConfig()
	if def.Logging.RetentionDays != DefaultLogRetentionDays || DefaultLogRetentionDays != 3 {
		t.Fatalf("expected default retention 3, got %d", def.Logging.RetentionDays)
	}
	def.Logging.RetentionDays = 4
	if err := ValidateConfig(def); err == nil {
		t.Fatal("expected ValidateConfig to reject retention_days > 3")
	}

	// Legacy agent.json with retention_days=30 clamps cleanly to 3 on LoadConfig.
	cfgPath := filepath.Join(t.TempDir(), "agent.json")
	rawLegacy := `{"console_url":"https://graft.example.com","agent_name":"legacy","max_mode":"exec","max_exec_concurrency":2,"resources":{"max_memory_mb":2048,"tmpfs_mb":512,"max_disk_gb":20,"command_timeout_seconds":120},"logging":{"retention_days":30,"max_file_mb":10,"payload_mode":"preview","level":"info"}}`
	if err := os.WriteFile(cfgPath, []byte(rawLegacy), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig legacy: %v", err)
	}
	if loaded.Logging.RetentionDays != 3 {
		t.Fatalf("expected legacy retention_days=30 clamped to 3, got %d", loaded.Logging.RetentionDays)
	}
	if err := ValidateConfig(loaded); err != nil {
		t.Fatalf("clamped legacy config should pass ValidateConfig: %v", err)
	}

	// ActivityStore clamps >3 to 3 and PruneExpired removes records older than 3 days.
	st, err := NewActivityStore(filepath.Join(t.TempDir(), "logs"), LoggingConfig{RetentionDays: 30}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if got := st.LoggingConfig().RetentionDays; got != 3 {
		t.Fatalf("expected ActivityStore retention_days clamped to 3, got %d", got)
	}
	baseNow := time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return baseNow }
	if err := st.RecordOperation(OperationRecord{
		ID:        "op_expired_4d",
		Timestamp: baseNow.AddDate(0, 0, -4),
		Event:     "tool_call",
		SessionID: "sess_old_4d",
		Status:    "ok",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordOperation(OperationRecord{
		ID:        "op_keep_2d",
		Timestamp: baseNow.AddDate(0, 0, -2),
		Event:     "tool_call",
		SessionID: "sess_fresh_2d",
		Status:    "ok",
	}); err != nil {
		t.Fatal(err)
	}
	st.PruneExpired()
	ops, total, err := st.QueryOperations(OperationFilter{Limit: 10})
	if err != nil || total != 1 || ops[0].ID != "op_keep_2d" {
		t.Fatalf("expected only op_keep_2d after 3-day prune, total=%d ops=%+v err=%v", total, ops, err)
	}

	// Shared protocol SSOT bounds match agent constants.
	if protocol.MinLogRetentionDays != 1 || protocol.DefaultLogRetentionDays != 3 || protocol.MaxLogRetentionDays != 3 {
		t.Fatalf("unexpected protocol retention constants: min=%d def=%d max=%d",
			protocol.MinLogRetentionDays, protocol.DefaultLogRetentionDays, protocol.MaxLogRetentionDays)
	}

	// Active agent.log streams out expired JSONL lines while preserving fresh ones and removing when all expire.
	oldLog, _ := json.Marshal(LogEntry{Time: baseNow.AddDate(0, 0, -5), Level: "INFO", Msg: "expired-line"})
	freshLog, _ := json.Marshal(LogEntry{Time: baseNow.Add(-2 * time.Hour), Level: "INFO", Msg: "fresh-line"})
	if err := os.WriteFile(st.LogPath(), append(append(oldLog, '\n'), append(freshLog, '\n')...), 0o600); err != nil {
		t.Fatal(err)
	}
	st.PruneExpired()
	logsAfter, logTotal, err := st.QueryLogs(LogFilter{Limit: 10})
	if err != nil || logTotal != 1 || logsAfter[0].Msg != "fresh-line" {
		t.Fatalf("expected only fresh-line after active agent.log prune, total=%d logs=%+v err=%v", logTotal, logsAfter, err)
	}
	// Fast-path skip keeps fresh file intact.
	st.PruneExpired()
	if logsFast, fastTotal, err := st.QueryLogs(LogFilter{Limit: 10}); err != nil || fastTotal != 1 || logsFast[0].Msg != "fresh-line" {
		t.Fatalf("expected fresh-line intact after fast-path prune, total=%d logs=%+v err=%v", fastTotal, logsFast, err)
	}
	// Advance clock past retention window so active agent.log is removed completely.
	st.now = func() time.Time { return baseNow.AddDate(0, 0, 5) }
	st.PruneExpired()
	if _, err := os.Stat(st.LogPath()); !os.IsNotExist(err) {
		t.Fatalf("expected fully expired agent.log to be removed, stat err=%v", err)
	}

	// Async prune triggered from RecordOperation drains cleanly in Close().
	st.now = func() time.Time { return baseNow }
	st.mu.Lock()
	st.lastPrunedAt = time.Time{}
	st.mu.Unlock()
	if err := st.RecordOperation(OperationRecord{
		ID:        "op_async_prune",
		Timestamp: baseNow,
		Event:     "tool_call",
		SessionID: "sess_async",
		Status:    "ok",
	}); err != nil {
		t.Fatal(err)
	}
}

func TestLocalAPIOperationsLogsAndRunnerRecording(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	gitStore, err := NewGitHostStore(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	red := redact.NewRedactor()
	act, err := NewActivityStore(filepath.Join(dir, "logs"), LoggingConfig{Level: "info", PayloadMode: "preview"}, red)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = act.Close() }()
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
	runner, err := NewRunner(cfg, "gagt1_"+"testtoken1234567890", "0.7.1", stubExec{}, slog.New(act.NewLogHandler(nil)))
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

func TestGraftDomainRedactionRegression(t *testing.T) {
	// X382-01: Default graft-common/redact.NewRedactor() (with zero RegisterSecret calls)
	// must redact all 6 Graft credential classes across strings, ActivityStore, and slog.
	red := redact.NewRedactor()

	// Construct synthetic tokens dynamically so OSS hygiene scanners do not flag literal fixtures.
	cases := []struct {
		name   string
		input  string
		secret string
	}{
		{
			name:   "graft_client_secret",
			input:  "client_secret=" + "gcs_" + "AbCdEfGhIjKlMnOpQrSt",
			secret: "AbCdEfGhIjKlMnOpQrSt",
		},
		{
			name:   "graft_agent_token",
			input:  "bearer " + "gagt1_" + "AgentSecretVal123456",
			secret: "AgentSecretVal123456",
		},
		{
			name:   "graft_plugin_token",
			input:  "bearer " + "gplg1_" + "PluginSecretVal12345",
			secret: "PluginSecretVal12345",
		},
		{
			name:   "graft_api_key",
			input:  "x-api-key=" + "gkey1_" + "ApiKeySecretVal12345",
			secret: "ApiKeySecretVal12345",
		},
		{
			name:   "graft_access_token",
			input:  "jwt=" + "grft1." + "eyJzdWIiOiJ1c2VyIn0." + "SignAturePayload9876",
			secret: "SignAturePayload9876",
		},
		{
			name:   "graft_refresh_token",
			input:  "refresh=" + "grftr1_" + "RefreshSecretToken123456",
			secret: "RefreshSecretToken123456",
		},
		{
			name:   "oauth_auth_code",
			input:  "code=" + "code_" + "0123456789abcdef01234567",
			secret: "0123456789abcdef01234567",
		},
		{
			name:   "oauth_redirect_ticket",
			input:  "ticket=" + "rdt_" + "fedcba9876543210fedcba98",
			secret: "fedcba9876543210fedcba98",
		},
		{
			name:   "oidc_session_cookie",
			input:  "Cookie: graft_oidc_sess=SessCookieVal987654321; theme=dark",
			secret: "SessCookieVal987654321",
		},
		{
			name:   "oidc_tx_cookie",
			input:  "Set-Cookie: graft_oidc_tx=TxCookieVal123456789; HttpOnly",
			secret: "TxCookieVal123456789",
		},
	}

	dir := filepath.Join(t.TempDir(), "logs")
	st, err := NewActivityStore(dir, LoggingConfig{
		RetentionDays: 3,
		MaxFileMB:     1,
		PayloadMode:   "preview",
		Level:         "info",
	}, red)
	if err != nil {
		t.Fatalf("NewActivityStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	var logBuf bytes.Buffer
	logger := slog.New(st.NewLogHandler(&logBuf))

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scrubbed := red.RedactString(tc.input)
			if strings.Contains(scrubbed, tc.secret) {
				t.Fatalf("RedactString leaked %s secret: %q", tc.name, scrubbed)
			}
			if !strings.Contains(scrubbed, "[REDACTED]") {
				t.Fatalf("RedactString missing [REDACTED] marker for %s: %q", tc.name, scrubbed)
			}
			if err := st.RecordOperation(OperationRecord{
				Event:         "tool_call",
				CallID:        "call_redact_" + tc.name,
				SessionID:     "sess_redact",
				Tool:          "read_file",
				Status:        "completed",
				ArgvPreview:   tc.input,
				ResultPreview: tc.input,
			}); err != nil {
				t.Fatalf("RecordOperation %d (%s): %v", i, tc.name, err)
			}
			logger.Info("redaction check "+tc.input, "case", tc.name)
		})
	}

	ops, total, err := st.QueryOperations(OperationFilter{Limit: len(cases) + 5})
	if err != nil || total != len(cases) {
		t.Fatalf("QueryOperations: total=%d want=%d err=%v", total, len(cases), err)
	}
	for _, op := range ops {
		for _, tc := range cases {
			if strings.Contains(op.ArgvPreview, tc.secret) || strings.Contains(op.ResultPreview, tc.secret) {
				t.Fatalf("ActivityStore persisted unredacted %s secret: %+v", tc.name, op)
			}
		}
	}
	logOut := logBuf.String()
	for _, tc := range cases {
		if strings.Contains(logOut, tc.secret) {
			t.Fatalf("slog handler leaked %s secret: %s", tc.name, logOut)
		}
	}
}
