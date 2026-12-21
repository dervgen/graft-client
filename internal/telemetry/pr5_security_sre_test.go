package telemetry

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRedactorPR5PatternsKeysAndTypes(t *testing.T) {
	red := NewRedactor()
	// Build sample tokens dynamically so static scanners don't flag synthetic test fixtures.
	jwtTok := "eyJhbGciOiJSUzI1NiJ9" + "." + "eyJzdWIiOiJ1MSIsInJvbGUiOiJhZG1pbiJ9" + ".sig_1234567890abcdef"
	googleKey := "AIza" + strings.Repeat("A", 35)
	skKey := "sk-proj-" + strings.Repeat("b", 28)
	awsKey := "AKIA" + strings.Repeat("1", 16)
	slackTok := "xoxb-" + strings.Repeat("2", 16)
	escJSON := `{\"access_token\":\"nested_secret_value\",\"ok\":true}`

	raw := strings.Join([]string{jwtTok, googleKey, skKey, awsKey, slackTok, escJSON}, " ")
	out := red.RedactString(raw)
	for _, leak := range []string{"eyJzdWIiOiJ1MSIsInJvbGUiOiJhZG1pbiJ9", googleKey, skKey, awsKey, slackTok, "nested_secret_value"} {
		if strings.Contains(out, leak) {
			t.Fatalf("redactor leaked %q in %q", leak, out)
		}
	}

	for _, k := range []string{"x-api-key", "accessToken", "clientSecret", "X-Client-Secret", "oauthHmacSecret"} {
		if !IsSensitiveKey(k) {
			t.Fatalf("expected IsSensitiveKey(%q) == true", k)
		}
	}
	if IsSensitiveKey("author_name") {
		t.Fatal("unexpected false positive for author_name")
	}

	sliceAny := red.RedactAny([]map[string]any{{"apiKey": "secret1", "msg": "hi " + awsKey}}).([]map[string]any)
	if sliceAny[0]["apiKey"] != redactedMarker || strings.Contains(sliceAny[0]["msg"].(string), awsKey) {
		t.Fatalf("[]map[string]any not redacted: %#v", sliceAny)
	}
	sliceStr := red.RedactAny([]map[string]string{{"client-secret": "s1", "note": slackTok}}).([]map[string]string)
	if sliceStr[0]["client-secret"] != redactedMarker || strings.Contains(sliceStr[0]["note"], slackTok) {
		t.Fatalf("[]map[string]string not redacted: %#v", sliceStr)
	}
	hdrMap := red.RedactAny(map[string][]string{"Authorization": {"Bearer abc"}, "X-Custom": {skKey}}).(map[string][]string)
	if hdrMap["Authorization"][0] != redactedMarker || strings.Contains(hdrMap["X-Custom"][0], skKey) {
		t.Fatalf("map[string][]string not redacted: %#v", hdrMap)
	}
}

func TestHTTPMiddlewarePanicHeadersMethodAndRoutes(t *testing.T) {
	m := NewMetrics()
	mw := HTTPMiddleware(HTTPOptions{BasePath: "/gemini-dev", Metrics: m})
	h := mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	}))
	req := httptest.NewRequest("CUSTOMVERB", "/gemini-dev/api/v1/colab-leases/cl_1/release", nil)
	req.Header.Set("X-Request-Id", "bad\u202ereqid")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing security headers on panic response: %#v", rec.Header())
	}
	if rid := rec.Header().Get("X-Request-Id"); !strings.HasPrefix(rid, "req_") {
		t.Fatalf("expected non-ASCII X-Request-Id to be replaced, got %q", rid)
	}
	if got := NormalizeRoute("/gemini-dev", "/gemini-dev/api/v1/colab-leases/cl_1/release"); got != "/api/v1/colab-leases/{id}/release" {
		t.Fatalf("NormalizeRoute colab release = %q", got)
	}
	if got := NormalizeRoute("/gemini-dev", "/gemini-dev/oauth/revoke"); got != "/oauth/revoke" {
		t.Fatalf("NormalizeRoute oauth revoke = %q", got)
	}
}

func TestMetricsInfGuardFloatGaugeAndOTLPDropCounter(t *testing.T) {
	m := NewMetrics()
	m.HTTPRequestDuration.Observe(math.Inf(1), "graft", "GET", "/mcp", "200")
	m.FilesystemUsedPercent.Set(42.5)
	m.FilesystemUsedPercent.Set(math.NaN())
	m.SetBuildInfo("0.5.0", "deadbeef")

	var buf bytes.Buffer
	if err := m.Registry.RenderText(&buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "+Inf\n") || !strings.Contains(out, "graft_filesystem_used_percent 42.5") || !strings.Contains(out, `graft_build_info{version="0.5.0",commit="deadbeef"} 1`) {
		t.Fatalf("unexpected metrics render:\n%s", out)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()
	exp := NewOTLPExporter(ts.URL, "graft", "0.5.0", nil)
	exp.SetMetrics(m)
	now := time.Now().UTC()
	exp.Emit(SpanRecord{TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", Name: "GET /x", Kind: 2, StatusCode: 200, StartTime: now, EndTime: now})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	exp.Close(ctx)
	if exp.DroppedCount() != 1 {
		t.Fatalf("DroppedCount = %d, want 1", exp.DroppedCount())
	}
}

func TestCorruptShardIsolationAndReadOnlySummary(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	// Write a valid shard and a corrupt .jsonl.gz shard.
	validTurn := LLMToolTurn{
		TS:            now,
		EventType:     EventLLMToolTurn,
		SessionID:     "sess_good",
		InteractionID: "ix_good",
		SessionSeq:    1,
		Tool:          ToolCallMeta{Name: "read_file"},
		Execution:     ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK", DurationMS: 12},
	}
	rawTurn, _ := json.Marshal(validTurn)
	if err := os.WriteFile(filepath.Join(dir, "interactions-2026-12-18.jsonl"), append(rawTurn, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	// Truncated gzip header/body.
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write([]byte(`{"event_type":"llm_tool_turn"`))
	_ = gzw.Close()
	corruptBytes := gzBuf.Bytes()[:len(gzBuf.Bytes())/2]
	if err := os.WriteFile(filepath.Join(dir, "interactions-2026-12-17.jsonl.gz"), corruptBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Read-only LoadSummaryFromDir must succeed despite corrupt shard and not create missing dirs.
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	if _, err := LoadSummaryFromDir(missingDir, 0, ""); err != nil {
		t.Fatalf("LoadSummaryFromDir on missing dir failed: %v", err)
	}
	if _, err := os.Stat(missingDir); !os.IsNotExist(err) {
		t.Fatal("LoadSummaryFromDir must not create directories")
	}

	sum, err := LoadSummaryFromDir(dir, 0, "")
	if err != nil {
		t.Fatalf("LoadSummaryFromDir failed on corrupt sibling shard: %v", err)
	}
	if sum.ToolCallsTotal != 1 {
		t.Fatalf("ToolCallsTotal = %d, want 1", sum.ToolCallsTotal)
	}

	rec := &Recorder{cfg: RecorderConfig{Dir: dir}}
	turn, ok, err := rec.GetInteraction("ix_good")
	if err != nil || !ok || turn.SessionID != "sess_good" {
		t.Fatalf("GetInteraction = (%+v, %v, %v)", turn, ok, err)
	}
	// Early-stop newest-first scan must locate ix_good without reading the older corrupt shard.
	if rec.CorruptShards() != 0 {
		t.Fatalf("expected early-stop GetInteraction to skip older corrupt shard, got CorruptShards=%d", rec.CorruptShards())
	}
	tl, ok, err := rec.GetSessionTimeline("sess_good")
	if err != nil || !ok || len(tl.Events) != 1 {
		t.Fatalf("GetSessionTimeline = (%+v, %v, %v)", tl, ok, err)
	}
	if rec.CorruptShards() != 1 {
		t.Fatalf("CorruptShards = %d, want 1", rec.CorruptShards())
	}
}
