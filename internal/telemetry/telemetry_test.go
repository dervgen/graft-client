package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type stubAuth struct{ ok bool }

func (s stubAuth) Authenticate(r *http.Request) bool {
	return s.ok && r.Header.Get("Authorization") == "Bearer admin-ok"
}

func TestRedactorAndLoggerTraceInjection(t *testing.T) {
	red := NewRedactor("super-secret-passphrase", "my-hmac-key-material-32bytes")
	raw := "Bearer tok_abc github_pat_1234567890abcdef token=abc123&code_verifier=xyz789 passphrase=super-secret-passphrase"
	clean := red.RedactString(raw)
	for _, leak := range []string{"tok_abc", "1234567890abcdef", "abc123", "xyz789", "super-secret-passphrase"} {
		if strings.Contains(clean, leak) {
			t.Fatalf("redactor leaked %q in %q", leak, clean)
		}
	}

	var buf bytes.Buffer
	logger := NewLogger(LogConfig{Level: "info", Format: "json"}, &buf, red, "0.1.0-test")
	ctx := ContextWithTrace(context.Background(), TraceContext{
		TraceID:   "4bf92f3577b34da6a3ce929d0e0e4736",
		SpanID:    "00f067aa0ba902b7",
		RequestID: "req_1234",
	})
	ctx = ContextWithSession(ctx, "mcp_sess1")
	ctx = ContextWithWorkspace(ctx, "wt_demo")

	logger.InfoContext(ctx, "oauth failure with ghp_abcdef123456", "token", "raw-token-value", "workspace", "wt_demo")

	var row map[string]any
	if err := json.Unmarshal(buf.Bytes(), &row); err != nil {
		t.Fatalf("decode slog json: %v (raw=%s)", err, buf.String())
	}
	if row["trace_id"] != "4bf92f3577b34da6a3ce929d0e0e4736" || row["session_id"] != "mcp_sess1" || row["workspace_id"] != "wt_demo" {
		t.Fatalf("missing injected trace/session/workspace fields: %#v", row)
	}
	if row["token"] != redactedMarker {
		t.Fatalf("expected redacted token attr, got %#v", row["token"])
	}
	if strings.Contains(buf.String(), "ghp_abcdef123456") {
		t.Fatalf("log leaked GitHub token: %s", buf.String())
	}
}

func TestHTTPMiddlewareMetricsAccessAndPanicRecovery(t *testing.T) {
	m := NewMetrics()
	var logBuf bytes.Buffer
	logger := NewLogger(LogConfig{Level: "debug", Format: "json"}, &logBuf, NewRedactor(), "test")

	_, trustedLoopback, _ := net.ParseCIDR("127.0.0.1/32")
	_, trustedMesh, _ := net.ParseCIDR("100.64.0.0/10")

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/workspaces/{id}/sync", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /panic", func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	})
	mux.Handle("GET /metrics", MetricsHandler(m, []*net.IPNet{trustedLoopback, trustedMesh}, []*net.IPNet{trustedLoopback}, stubAuth{ok: true}))

	handler := HTTPMiddleware(HTTPOptions{
		Logger:       logger,
		Metrics:      m,
		TrustProxies: []*net.IPNet{trustedLoopback},
	})(mux)

	// 1. W3C traceparent propagates and route normalizes.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/workspaces/wt_pr98/sync", nil)
	req.RemoteAddr = "127.0.0.1:41234"
	req.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET sync status = %d", rec.Code)
	}
	if rec.Header().Get("X-Trace-Id") != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("X-Trace-Id = %q", rec.Header().Get("X-Trace-Id"))
	}

	// 2. Panic recovers safely without crashing and increments panic metric.
	pReq := httptest.NewRequest(http.MethodGet, "/panic", nil)
	pReq.RemoteAddr = "127.0.0.1:41234"
	pRec := httptest.NewRecorder()
	handler.ServeHTTP(pRec, pReq)
	if pRec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on panic, got %d", pRec.Code)
	}

	// 2b. Expected Streamable HTTP GET /mcp 405 probe logs at INFO while 401 and other 4xx log WARN.
	probeMux := http.NewServeMux()
	probeMux.HandleFunc("/gemini-dev", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Allow", "POST, DELETE")
			w.WriteHeader(http.StatusMethodNotAllowed)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	probeHandler := HTTPMiddleware(HTTPOptions{
		Logger:   logger,
		BasePath: "/gemini-dev",
	})(probeMux)

	logBuf.Reset()
	authedGet := httptest.NewRequest(http.MethodGet, "/gemini-dev", nil)
	authedGet.Header.Set("Authorization", "Bearer ok")
	probeHandler.ServeHTTP(httptest.NewRecorder(), authedGet)
	if !strings.Contains(logBuf.String(), `"level":"INFO"`) || !strings.Contains(logBuf.String(), `"status":405`) {
		t.Fatalf("expected GET /mcp 405 to log INFO, got: %s", logBuf.String())
	}

	logBuf.Reset()
	unauthGet := httptest.NewRequest(http.MethodGet, "/gemini-dev", nil)
	probeHandler.ServeHTTP(httptest.NewRecorder(), unauthGet)
	if !strings.Contains(logBuf.String(), `"level":"WARN"`) || !strings.Contains(logBuf.String(), `"status":401`) {
		t.Fatalf("expected unauthenticated GET /mcp 401 to log WARN, got: %s", logBuf.String())
	}

	logBuf.Reset()
	badMethod := httptest.NewRequest(http.MethodDelete, "/gemini-dev", nil)
	probeHandler.ServeHTTP(httptest.NewRecorder(), badMethod)
	if !strings.Contains(logBuf.String(), `"level":"WARN"`) || !strings.Contains(logBuf.String(), `"status":405`) {
		t.Fatalf("expected non-GET 405 on /mcp to log WARN, got: %s", logBuf.String())
	}

	logBuf.Reset()
	badDelete := httptest.NewRequest(http.MethodDelete, "/gemini-dev/api/v1/workspaces/ws_1", nil)
	probeHandler.ServeHTTP(httptest.NewRecorder(), badDelete)
	if !strings.Contains(logBuf.String(), `"level":"WARN"`) || !strings.Contains(logBuf.String(), `"status":404`) {
		t.Fatalf("expected 404 on non-MCP route to log WARN, got: %s", logBuf.String())
	}

	// 3. Public IP forwarded through trusted Caddy proxy is rejected from /metrics.
	pubReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	pubReq.RemoteAddr = "127.0.0.1:50000"
	pubReq.Header.Set("X-Forwarded-For", "203.0.113.55")
	pubRec := httptest.NewRecorder()
	handler.ServeHTTP(pubRec, pubReq)
	if pubRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for forwarded public IP on /metrics, got %d", pubRec.Code)
	}

	// 4. Direct Headscale mesh IP succeeds and renders normalized metrics + Go runtime metrics.
	meshReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	meshReq.RemoteAddr = "100.64.0.5:50000"
	meshRec := httptest.NewRecorder()
	handler.ServeHTTP(meshRec, meshReq)
	if meshRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for Headscale IP on /metrics, got %d", meshRec.Code)
	}
	body := meshRec.Body.String()
	for _, want := range []string{
		`http_requests_total{service="graft",method="GET",route="/api/v1/workspaces/{id}/sync",status_code="200"} 1`,
		`graft_panics_total{component="http"} 1`,
		`go_goroutines `,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics output missing %q:\n%s", want, body)
		}
	}
}

func TestRecorderInteractionsSignalsEvalAndRotation(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	m := NewMetrics()
	rec, err := NewRecorder(RecorderConfig{
		Enabled:         true,
		Dir:             dir,
		PayloadMode:     PayloadPreview,
		MaxPayloadBytes: 128,
		RetentionDays:   30,
		Redactor:        NewRedactor("my-top-secret-key"),
		Metrics:         m,
		Logger:          slog.Default(),
		Now:             clock,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := ContextWithTrace(context.Background(), TraceContext{
		TraceID: "11112222333344445555666677778888",
		SpanID:  "aaaabbbbccccdddd",
	})
	sid := "mcp_test_session_1"
	rec.RecordSessionStart(ctx, SessionEvent{
		SessionID:        sid,
		ClientName:       "gemini-web",
		ClientVersion:    "1.0",
		ProtocolVersion:  "2025-06-18",
		PrincipalSubject: "oauth:cl_1",
	})
	rec.RecordMCPRPC(ctx, MCPRPCEvent{
		SessionID:  sid,
		RPCID:      "2",
		Method:     "prompts/get",
		PromptName: "test_and_fix",
		PromptArgs: map[string]string{"workspace_id": "wt_1", "token": "secret"},
		Status:     "ok",
		DurationMS: 3,
	})

	wsSnap := WorkspaceSnapshot{ID: "wt_1", Repo: "graft", Branch: "main", BaseSHA: "abc123", Mode: "exec", EffectiveMode: "exec"}

	// Turn 1: workspace_context (rules-first compliant)
	rec.RecordToolTurn(ctx, ToolTurnInput{
		Workspace:    wsSnap,
		Args:         map[string]any{"workspace_id": "wt_1"},
		SessionID:    sid,
		ToolName:     "workspace_context",
		Outcome:      "ok",
		ErrorCode:    "E_OK",
		ResponseText: `{"rules":[]}`,
		DurationMS:   20,
	})
	// Turn 2: git_inspect truncated
	rec.RecordToolTurn(ctx, ToolTurnInput{
		Workspace:    wsSnap,
		Args:         map[string]any{"workspace_id": "wt_1", "action": "diff", "offset": 0},
		SessionID:    sid,
		ToolName:     "git_inspect",
		Action:       "diff",
		Outcome:      "ok",
		ErrorCode:    "E_OK",
		Truncated:    true,
		TotalBytes:   90000,
		ResponseText: strings.Repeat("d", 300),
		DurationMS:   35,
	})
	// Turn 3: paginated follow-up
	rec.RecordToolTurn(ctx, ToolTurnInput{
		Workspace:    wsSnap,
		Args:         map[string]any{"workspace_id": "wt_1", "action": "diff", "offset": 49152},
		SessionID:    sid,
		ToolName:     "git_inspect",
		Action:       "diff",
		Outcome:      "ok",
		ErrorCode:    "E_OK",
		Paginated:    true,
		ResponseText: `{"diff":"tail"}`,
		DurationMS:   15,
	})
	// Turn 4: run_command fails
	t4 := rec.RecordToolTurn(ctx, ToolTurnInput{
		Workspace:    wsSnap,
		Args:         map[string]any{"workspace_id": "wt_1", "argv": []string{"go", "test", "./..."}},
		SessionID:    sid,
		ToolName:     "run_command",
		Action:       "run",
		Outcome:      "tool_is_error",
		IsError:      true,
		ErrorCode:    "E_CMD_NONZERO_EXIT",
		ErrorSummary: "FAIL pkg",
		ExitCode:     1,
		TaskStatus:   "failed",
		ResponseText: "FAIL",
		DurationMS:   250,
	})
	// Turn 5: edit_file hits E_EDIT_NO_MATCH
	t5 := rec.RecordToolTurn(ctx, ToolTurnInput{
		Workspace:    wsSnap,
		Args:         map[string]any{"workspace_id": "wt_1", "path": "a.go", "edits": []any{map[string]any{"old_text": "bad", "new_text": "good"}}},
		SessionID:    sid,
		ToolName:     "edit_file",
		Outcome:      "tool_is_error",
		IsError:      true,
		ErrorCode:    "E_EDIT_NO_MATCH",
		ErrorSummary: "old_text not found",
		ResponseText: "old_text not found",
		DurationMS:   10,
	})
	// Turn 6: edit_file retry succeeds -> follows_error_ix_id == t5.InteractionID
	t6 := rec.RecordToolTurn(ctx, ToolTurnInput{
		Workspace:    wsSnap,
		Args:         map[string]any{"workspace_id": "wt_1", "path": "a.go", "edits": []any{map[string]any{"old_text": "ok", "new_text": "fixed"}}},
		SessionID:    sid,
		ToolName:     "edit_file",
		Outcome:      "ok",
		ErrorCode:    "E_OK",
		ResponseText: `{"edits_applied":1}`,
		DurationMS:   12,
	})
	if t6.Signals.FollowsErrorIxID != t5.InteractionID {
		t.Fatalf("expected t6.FollowsErrorIxID=%q, got %q (t4=%q)", t5.InteractionID, t6.Signals.FollowsErrorIxID, t4.InteractionID)
	}
	// Turn 7: run_command passes (completes test-fix-pass convergence!)
	rec.RecordToolTurn(ctx, ToolTurnInput{
		Workspace:    wsSnap,
		Args:         map[string]any{"workspace_id": "wt_1", "argv": []string{"go", "test", "./..."}},
		SessionID:    sid,
		ToolName:     "run_command",
		Action:       "run",
		Outcome:      "ok",
		ErrorCode:    "E_OK",
		ExitCode:     0,
		TaskStatus:   "completed",
		ResponseText: "PASS",
		DurationMS:   200,
	})
	// Turn 8: sensitive path blocked -> zero payload/args content stored
	t8 := rec.RecordToolTurn(ctx, ToolTurnInput{
		Workspace:    wsSnap,
		Args:         map[string]any{"workspace_id": "wt_1", "path": ".env"},
		SessionID:    sid,
		ToolName:     "read_file",
		Outcome:      "denied",
		IsError:      true,
		ErrorCode:    "E_SENSITIVE_PATH",
		ErrorSummary: "access to sensitive file is denied",
		ResponseText: "SECRET_SHOULD_NOT_BE_CAPTURED",
		DurationMS:   2,
	})
	if t8.Payload.ResponsePreview != "" || t8.Tool.Args["path"] != nil {
		t.Fatalf("sensitive path turn retained args/preview: %#v", t8)
	}

	rec.RecordOutcome(ctx, WorkspaceOutcomeEvent{
		WorkspaceID:   "wt_1",
		Repo:          "graft",
		OutcomeAction: "pull_apply",
	})
	if _, err := rec.RecordFeedback(ctx, FeedbackEvent{
		TargetType: "session",
		TargetID:   sid,
		Rating:     "good",
		Tags:       []string{"clean_fix"},
		Reviewer:   "yanglei",
	}); err != nil {
		t.Fatal(err)
	}
	rec.RecordSessionEnd(ctx, sid, "client_delete", false)
	rec.Close(context.Background())

	// Re-open recorder from disk to verify persistence, summary, timeline, and eval export.
	reader, err := NewRecorder(RecorderConfig{Enabled: true, Dir: dir, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close(context.Background())

	sum, err := reader.Summary(24*time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	if sum.SessionsTotal != 1 || sum.ToolCallsTotal != 8 || sum.TestConvergenceCount != 1 {
		t.Fatalf("unexpected summary: %#v", sum)
	}
	if sum.RulesFirstCompliantSessions != 1 || sum.PostTruncationPaginations != 1 || sum.EditRetrySuccessCount != 1 {
		t.Fatalf("unexpected derived metrics: %#v", sum)
	}

	var evalBuf bytes.Buffer
	exported, err := reader.ExportEval(24*time.Hour, "", "", "eval", &evalBuf)
	if err != nil || exported != 1 {
		t.Fatalf("ExportEval = %d, err=%v", exported, err)
	}
	if !strings.Contains(evalBuf.String(), `"outcome:pull_apply"`) || !strings.Contains(evalBuf.String(), `"test_converged"`) {
		t.Fatalf("exported eval missing labels: %s", evalBuf.String())
	}

	// Verify prior-day JSONL compression on MaintainStorage.
	yesterdayFile := filepath.Join(dir, "interactions-2026-12-16.jsonl")
	if err := os.WriteFile(yesterdayFile, []byte(`{"event_type":"session_start"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reader.MaintainStorage()
	if _, err := os.Stat(yesterdayFile); !os.IsNotExist(err) {
		t.Fatalf("expected yesterday raw jsonl to be replaced by .gz")
	}
	if _, err := os.Stat(yesterdayFile + ".gz"); err != nil {
		t.Fatalf("expected compressed archive %s.gz: %v", yesterdayFile, err)
	}
}

func TestLoadDatasetDeduplicatesDiskAndRingEvents(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	rec, err := NewRecorder(RecorderConfig{
		Enabled: true,
		Dir:     dir,
		Now:     clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close(context.Background())

	sid := "mcp_dedup_1"
	ctx := ContextWithTrace(context.Background(), TraceContext{TraceID: "0123456789abcdef0123456789abcdef"})
	rec.RecordSessionStart(ctx, SessionEvent{
		SessionID:  sid,
		ClientName: "gemini-web",
	})
	rec.RecordMCPRPC(ctx, MCPRPCEvent{
		SessionID: sid,
		RPCID:     "1",
		Method:    "tools/list",
		Status:    "ok",
	})
	rec.RecordToolTurn(ctx, ToolTurnInput{
		SessionID: sid,
		ToolName:  "list_workspaces",
		Outcome:   "ok",
		ErrorCode: "E_OK",
	})

	// Trigger a flush via RequestMaintain and wait briefly for writeLoop to persist events while they remain in memory ring.
	rec.RequestMaintain()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, written, _ := rec.Stats()
		if written >= 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	tl, ok, err := rec.GetSessionTimeline(sid)
	if err != nil || !ok {
		t.Fatalf("GetSessionTimeline failed: ok=%v err=%v", ok, err)
	}
	if len(tl.Events) != 3 {
		t.Fatalf("expected exactly 3 deduplicated timeline events (session_start, mcp_rpc, llm_tool_turn), got %d", len(tl.Events))
	}
	if got := NormalizeRoute("/gemini-dev", "/gemini-dev/api/v1/workspaces/fork"); got != "/api/v1/workspaces/fork" {
		t.Fatalf("NormalizeRoute fork = %q", got)
	}
}

func TestRecorderAndOTLPConcurrentCloseSafety(t *testing.T) {
	dir := t.TempDir()
	rec, err := NewRecorder(RecorderConfig{Enabled: true, Dir: dir, QueueSize: 16})
	if err != nil {
		t.Fatal(err)
	}
	otlp := NewOTLPExporter("http://127.0.0.1:1/v1/traces", "graft", "test", slog.Default())

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				rec.RecordToolTurn(context.Background(), ToolTurnInput{
					SessionID: "mcp_race_sess",
					ToolName:  "list_workspaces",
					Outcome:   "ok",
					ErrorCode: "E_OK",
				})
				otlp.Emit(SpanRecord{
					TraceID:   "0123456789abcdef0123456789abcdef",
					SpanID:    "0123456789abcdef",
					Name:      "GET /healthz",
					Kind:      2,
					StartTime: time.Now(),
					EndTime:   time.Now(),
				})
				if i%5 == 0 {
					flushCtx, cancel := context.WithTimeout(context.Background(), time.Second)
					_ = rec.Flush(flushCtx)
					cancel()
				}
				if i == 10 && worker == 0 {
					rec.Close(context.Background())
					otlp.Close(context.Background())
				}
			}
		}(g)
	}
	wg.Wait()
	rec.Close(context.Background())
	otlp.Close(context.Background())
}

func TestExportJSONLWorkspaceIsolationRepoFeedbackAndMonthlyProtection(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	rec, err := NewRecorder(RecorderConfig{
		Enabled:       true,
		Dir:           dir,
		RetentionDays: 30,
		MaxBytes:      1, // Force aggressive size eviction on non-active files.
		Now:           clock,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	rec.RecordSessionStart(ctx, SessionEvent{SessionID: "sess_alpha"})
	tAlpha := rec.RecordToolTurn(ctx, ToolTurnInput{
		SessionID: "sess_alpha",
		Workspace: WorkspaceSnapshot{ID: "ws_alpha", Repo: "repo-a"},
		ToolName:  "read_file",
		Outcome:   "ok",
		ErrorCode: "E_OK",
	})
	rec.RecordSessionStart(ctx, SessionEvent{SessionID: "sess_beta"})
	tBeta := rec.RecordToolTurn(ctx, ToolTurnInput{
		SessionID: "sess_beta",
		Workspace: WorkspaceSnapshot{ID: "ws_beta", Repo: "repo-b"},
		ToolName:  "read_file",
		Outcome:   "ok",
		ErrorCode: "E_OK",
	})
	if _, err := rec.RecordFeedback(ctx, FeedbackEvent{TargetType: "session", TargetID: "sess_alpha", Rating: "good"}); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.RecordFeedback(ctx, FeedbackEvent{TargetType: "interaction", TargetID: tAlpha.InteractionID, Rating: "good"}); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.RecordFeedback(ctx, FeedbackEvent{TargetType: "session", TargetID: "sess_beta", Rating: "bad"}); err != nil {
		t.Fatal(err)
	}
	rec.RecordOutcome(ctx, WorkspaceOutcomeEvent{WorkspaceID: "ws_alpha", Repo: "repo-a", OutcomeAction: "git_push"})
	_ = tBeta
	rec.Close(ctx)

	reader, err := NewRecorder(RecorderConfig{Enabled: true, Dir: dir, MaxBytes: 1, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close(ctx)

	// 1. jsonl export filtered by workspace must not include unrelated sessions.
	var jsonlOut bytes.Buffer
	n, err := reader.ExportEval(24*time.Hour, "", "ws_alpha", "jsonl", &jsonlOut)
	if err != nil || n != 2 {
		t.Fatalf("ExportEval jsonl ws_alpha = %d, err=%v\n%s", n, err, jsonlOut.String())
	}
	if strings.Contains(jsonlOut.String(), "sess_beta") {
		t.Fatalf("ExportEval jsonl leaked unrelated session sess_beta:\n%s", jsonlOut.String())
	}

	// 2. Summary repo filter must only count matching repo feedback and timeline must correlate interaction feedback.
	sumA, err := reader.Summary(24*time.Hour, "repo-a")
	if err != nil {
		t.Fatal(err)
	}
	if sumA.FeedbackCounts["good"] != 2 || sumA.FeedbackCounts["bad"] != 0 {
		t.Fatalf("repo-filtered FeedbackCounts = %#v, want good=2 bad=0", sumA.FeedbackCounts)
	}
	tlA, ok, err := reader.GetSessionTimeline("sess_alpha")
	if err != nil || !ok || len(tlA.Feedback) != 2 {
		t.Fatalf("expected 2 correlated feedbacks (session + interaction) for sess_alpha, got %#v (err=%v)", tlA.Feedback, err)
	}

	// 3. MaintainStorage preserves current-day interactions and current-month outcomes/feedback despite tight MaxBytes.
	reader.MaintainStorage()
	for _, keep := range []string{"interactions-2026-12-17.jsonl", "outcomes-2026-12.jsonl", "feedback-2026-12.jsonl"} {
		if _, err := os.Stat(filepath.Join(dir, keep)); err != nil {
			t.Fatalf("expected active telemetry file %s to be preserved: %v", keep, err)
		}
	}
}

func TestRulesFirstComplianceWithForkAndExportRouteNormalization(t *testing.T) {
	if got := NormalizeRoute("/gemini-dev", "/gemini-dev/api/v1/telemetry/export"); got != "/api/v1/telemetry/export" {
		t.Fatalf("NormalizeRoute export = %q", got)
	}

	forkTurn := LLMToolTurn{
		Workspace: WorkspaceSnapshot{ID: "ws_sess_1"},
		Tool:      ToolCallMeta{Name: "fork_workspace"},
	}
	ctxTurn := LLMToolTurn{
		Workspace: WorkspaceSnapshot{ID: "ws_sess_1"},
		Tool:      ToolCallMeta{Name: "workspace_context"},
	}
	editTurn := LLMToolTurn{
		Workspace: WorkspaceSnapshot{ID: "ws_sess_1"},
		Tool:      ToolCallMeta{Name: "edit_file"},
	}

	if !checkRulesFirstCompliant([]LLMToolTurn{forkTurn, ctxTurn, editTurn}) {
		t.Fatal("expected fork_workspace -> workspace_context -> edit_file to satisfy rules-first compliance")
	}
	if checkRulesFirstCompliant([]LLMToolTurn{forkTurn, editTurn}) {
		t.Fatal("expected fork_workspace -> edit_file without workspace_context to fail rules-first compliance")
	}
	if checkRulesFirstCompliant([]LLMToolTurn{forkTurn}) {
		t.Fatal("expected standalone fork_workspace without workspace_context to fail rules-first compliance")
	}
}

func TestMaintainStorageMonthlyGzipAndActiveShardQuotaEnforcement(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// Seed prior-month outcomes & feedback JSONL that must get gzipped.
	oldOutcome := filepath.Join(dir, "outcomes-2026-11.jsonl")
	oldFeedback := filepath.Join(dir, "feedback-2026-11.jsonl")
	if err := os.WriteFile(oldOutcome, []byte("{\"event_type\":\"workspace_outcome_event\",\"ts\":\"2026-11-20T00:00:00Z\",\"workspace_id\":\"wt1\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldFeedback, []byte("{\"event_type\":\"feedback_event\",\"ts\":\"2026-11-20T00:00:00Z\",\"feedback_id\":\"fb1\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	metrics := NewMetrics()
	rec, err := NewRecorder(RecorderConfig{
		Enabled:       true,
		Dir:           dir,
		PayloadMode:   PayloadFull,
		RetentionDays: 30,
		MaxBytes:      8192, // Trigger shard rollover and cap enforcement on active burst.
		Metrics:       metrics,
		Now:           clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close(context.Background())

	bigText := strings.Repeat("telemetry-burst-line-", 120)
	for i := 0; i < 12; i++ {
		rec.RecordToolTurn(context.Background(), ToolTurnInput{
			SessionID:    "mcp_burst",
			ToolName:     "read_file",
			Outcome:      "ok",
			ErrorCode:    "E_OK",
			ResponseText: bigText,
		})
	}
	if err := rec.Maintain(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Prior-month files were compressed to .jsonl.gz (or evicted under tight quota).
	if _, err := os.Stat(oldOutcome); !os.IsNotExist(err) {
		t.Fatalf("expected old uncompressed %s to be compressed/evicted", oldOutcome)
	}
	if _, err := os.Stat(oldFeedback); !os.IsNotExist(err) {
		t.Fatalf("expected old uncompressed %s to be compressed/evicted", oldFeedback)
	}

	var dirBytes int64
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		if info, iErr := ent.Info(); iErr == nil {
			dirBytes += info.Size()
		}
	}
	if dirBytes > 8192 {
		t.Fatalf("expected telemetry dir size <= MaxBytes (8192), got %d", dirBytes)
	}
}

func TestLoadDatasetSkipsOutOfWindowShardsAndRedactorConcurrentSafe(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// Seed an out-of-window shard from 2026-10-01 that contains invalid JSON; a 24h query must skip it cleanly.
	oldShard := filepath.Join(dir, "interactions-2026-10-01.jsonl")
	if err := os.WriteFile(oldShard, []byte("this-old-shard-must-be-skipped-before-read\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rec, err := NewRecorder(RecorderConfig{
		Enabled: true,
		Dir:     dir,
		Now:     clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close(context.Background())

	rec.RecordToolTurn(context.Background(), ToolTurnInput{
		SessionID: "sess_win",
		Workspace: WorkspaceSnapshot{ID: "ws_win", Repo: "graft"},
		ToolName:  "read_file",
		Outcome:   "ok",
		ErrorCode: "E_OK",
	})
	if err := rec.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}

	sum, err := rec.Summary(24*time.Hour, "")
	if err != nil {
		t.Fatalf("Summary(24h) failed: %v", err)
	}
	if sum.ToolCallsTotal != 1 {
		t.Fatalf("ToolCallsTotal = %d, want 1", sum.ToolCallsTotal)
	}

	// Verify concurrent RegisterSecret + RedactString does not race on slice sorting.
	red := NewRedactor("seed-secret-val")
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				sec := "dyn_secret_" + string(rune('a'+id)) + "_token123"
				red.RegisterSecret(sec)
				got := red.RedactString("leak=" + sec + " seed=seed-secret-val")
				if strings.Contains(got, "seed-secret-val") {
					t.Errorf("failed redacting seed secret: %q", got)
				}
			}
		}(g)
	}
	wg.Wait()

	if out := red.RedactString("client_secret=gcs_0123456789abcdefABCDEF"); strings.Contains(out, "0123456789abcdefABCDEF") {
		t.Fatalf("failed redacting gcs_ OAuth client secret: %q", out)
	}

	if qOut := red.RedactString("?api_key=my_api_key_value&secret=top_secret_val"); strings.Contains(qOut, "my_api_key_value") || strings.Contains(qOut, "top_secret_val") {
		t.Fatalf("failed redacting api_key/secret query params: %q", qOut)
	}

	if gotRoute := NormalizeRoute("/gemini-dev", "/gemini-dev/oauth/random-attacker-id-12345"); gotRoute != "/oauth/*" {
		t.Fatalf("NormalizeRoute unknown /oauth/ path = %q, want /oauth/*", gotRoute)
	}
	if gotAuthRoute := NormalizeRoute("/gemini-dev", "/gemini-dev/api/v1/auth/attacker-uuid"); gotAuthRoute != "/api/v1/auth/*" {
		t.Fatalf("NormalizeRoute unknown /api/v1/auth/ path = %q, want /api/v1/auth/*", gotAuthRoute)
	}
	if gotRevRoute := NormalizeRoute("/gemini-dev", "/gemini-dev/api/v1/oauth/clients/cl_1/revoke-tokens"); gotRevRoute != "/api/v1/oauth/clients/{id}/revoke-tokens" {
		t.Fatalf("NormalizeRoute revoke-tokens = %q", gotRevRoute)
	}
	if gotSkillRoute := NormalizeRoute("/gemini-dev", "/gemini-dev/api/v1/gemini-skill"); gotSkillRoute != "/api/v1/gemini-skill" {
		t.Fatalf("NormalizeRoute gemini-skill = %q", gotSkillRoute)
	}

	emptySum, err := rec.Summary(time.Hour, "nonexistent-repo")
	if err != nil {
		t.Fatalf("Summary empty repo failed: %v", err)
	}
	sumJSON, _ := json.Marshal(emptySum)
	if !strings.Contains(string(sumJSON), `"by_tool":[]`) {
		t.Fatalf("expected non-null by_tool:[] JSON, got %s", string(sumJSON))
	}

	rec.RecordToolTurn(context.Background(), ToolTurnInput{
		SessionID:    "sess_sens_err",
		ToolName:     "read_file",
		Outcome:      "error",
		ErrorCode:    "E_SENSITIVE_PATH",
		ErrorSummary: "denied access to /work/secret.key",
	})
	tl, ok, err := rec.GetSessionTimeline("sess_sens_err")
	if err != nil || !ok {
		t.Fatalf("GetSessionTimeline: ok=%v err=%v", ok, err)
	}
	tlJSON, _ := json.Marshal(tl)
	if tl.Outcomes == nil || tl.Feedback == nil || strings.Contains(string(tlJSON), `"outcomes":null`) || strings.Contains(string(tlJSON), `"feedback":null`) {
		t.Fatalf("expected non-null outcomes/feedback slices in timeline JSON: %s", string(tlJSON))
	}
	if strings.Contains(string(tlJSON), "secret.key") {
		t.Fatalf("ErrorSummary leaked sensitive path on E_SENSITIVE_PATH: %s", string(tlJSON))
	}
}

func TestPRCOverflowPreservesServiceAndExpandedRedaction(t *testing.T) {
	ov := overflowLabelValues([]string{"service", "method", "route", "status_code"}, []string{"graft", "GET", "/x", "500"})
	if ov[0] != "graft" || ov[1] != overflowLabel || ov[2] != overflowLabel || ov[3] != overflowLabel {
		t.Fatalf("overflowLabelValues must preserve service label, got %v", ov)
	}
	m := NewMetrics()
	if got := len(m.HTTPRequestDuration.labels); got != 3 {
		t.Fatalf("HTTPRequestDuration should drop status_code label (want 3 labels), got %v", m.HTTPRequestDuration.labels)
	}

	red := NewRedactor()
	for _, sample := range []string{
		"Authorization: Token tok_supersecret123456",
		"Cookie: session=abcDEF123456",
		"Set-Cookie: sid=xyzXYZ789012; HttpOnly",
		"{'refresh_token': '1//0gFAKE_REFRESH_TOKEN_123456'}",
		"url=https://oauth.example/?refresh_token=1%2F%2F0gENCODED_REFRESH_1234",
		"glpat-" + "abcdef0123456789ABCD",
		"AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQ",
		"-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\nsecretbody\n-----END PGP PRIVATE KEY BLOCK-----",
	} {
		out := red.RedactString(sample)
		if strings.Contains(out, "supersecret") || strings.Contains(out, "abcDEF123456") ||
			strings.Contains(out, "xyzXYZ789012") || strings.Contains(out, "FAKE_REFRESH_TOKEN") ||
			strings.Contains(out, "ENCODED_REFRESH") || strings.Contains(out, "abcdef0123456789") ||
			strings.Contains(out, "QQQQQQQQQQQQ") || strings.Contains(out, "secretbody") {
			t.Fatalf("failed redacting %q -> %q", sample, out)
		}
	}
	rawJSON := json.RawMessage(`{"token":"raw_json_secret_12345"}`)
	redAny, ok := red.RedactAny(rawJSON).(json.RawMessage)
	if !ok || strings.Contains(string(redAny), "raw_json_secret_12345") {
		t.Fatalf("RedactAny(json.RawMessage) leaked secret: %T %q", redAny, string(redAny))
	}
}
