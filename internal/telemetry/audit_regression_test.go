package telemetry

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestMetricsCardinalityCapAndMethodNormalization(t *testing.T) {
	m := NewMetrics()

	// Arbitrary HTTP methods must normalize to OTHER to prevent unauthenticated cardinality OOM.
	mw := HTTPMiddleware(HTTPOptions{
		BasePath: "/gemini-dev",
		Metrics:  m,
	})
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for i := 0; i < 50; i++ {
		req := httptest.NewRequest("CUSTOMMETHOD"+strconv.Itoa(i), "/gemini-dev/api/v1/workspaces/wt_1/rebase", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	}
	var promBuf bytes.Buffer
	_ = m.Registry.RenderText(&promBuf)
	rendered := promBuf.String()
	if strings.Contains(rendered, "CUSTOMMETHOD") {
		t.Fatalf("unbounded raw HTTP method leaked into Prometheus metrics:\n%s", rendered)
	}
	if !strings.Contains(rendered, `method="OTHER",route="/api/v1/workspaces/{id}/rebase"`) {
		t.Fatalf("expected normalized method=OTHER and /rebase route in metrics:\n%s", rendered)
	}

	// Hard series cap on CounterVec and HistogramVec prevents unbounded memory growth.
	for i := 0; i < maxMetricSeries+50; i++ {
		m.SecurityDenialsTotal.Inc("reason_" + strconv.Itoa(i))
	}
	m.SecurityDenialsTotal.mu.RLock()
	seriesCount := len(m.SecurityDenialsTotal.series)
	m.SecurityDenialsTotal.mu.RUnlock()
	if seriesCount > maxMetricSeries+1 {
		t.Fatalf("CounterVec series count = %d, exceeded cap %d+1", seriesCount, maxMetricSeries)
	}
	promBuf.Reset()
	_ = m.Registry.RenderText(&promBuf)
	if !strings.Contains(promBuf.String(), `reason="_overflow"`) {
		t.Fatalf("expected _overflow bucket when exceeding maxMetricSeries")
	}

	// http.ErrAbortHandler must be re-panicked rather than swallowed as a 500.
	abortHandler := mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	didRepanicAbort := false
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				if errVal, ok := rec.(error); ok && errors.Is(errVal, http.ErrAbortHandler) {
					didRepanicAbort = true
				}
			}
		}()
		abortHandler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/healthz", nil))
	}()
	if !didRepanicAbort {
		t.Fatal("expected HTTPMiddleware to re-panic http.ErrAbortHandler")
	}
}

func TestRedactorTruncatedPEMJSONBase64AndAny(t *testing.T) {
	pat := "super_secret_pat_value_99999"
	red := NewRedactor(pat)

	truncatedPEM := "key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890truncated"
	if got := red.RedactString(truncatedPEM); strings.Contains(got, "MIIEowIBAAKCAQEA") {
		t.Fatalf("truncated PEM private key was not redacted: %q", got)
	}

	jsonLine := `{"access_token":"eyJhbGciOiJSUzI1NiJ9.secret.sig","ok":true}`
	if got := red.RedactString(jsonLine); strings.Contains(got, "eyJhbGciOiJSUzI1NiJ9") {
		t.Fatalf("JSON access_token was not redacted: %q", got)
	}

	b64Git := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + pat))
	if got := red.RedactString("Authorization: Basic " + b64Git + " raw=" + b64Git); strings.Contains(got, b64Git) {
		t.Fatalf("Base64 PAT variant was not redacted: %q", got)
	}

	if got, ok := red.RedactAny([]byte("tok=" + pat)).(string); !ok || strings.Contains(got, pat) {
		t.Fatalf("[]byte was not redacted in RedactAny: %#v", got)
	}
	if got, ok := red.RedactAny(errors.New("failed with " + pat)).(string); !ok || strings.Contains(got, pat) {
		t.Fatalf("error was not redacted in RedactAny: %#v", got)
	}

	dir := t.TempDir()
	rec, err := NewRecorder(RecorderConfig{
		Enabled:  true,
		Dir:      dir,
		Redactor: red,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close(context.Background())

	fb, err := rec.RecordFeedback(context.Background(), FeedbackEvent{
		TargetID: "sess_" + pat,
		Rating:   "bad",
		Tags:     []string{"leak_" + pat},
		Comment:  "contains " + pat,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(fb.TargetID, pat) || strings.Contains(fb.Tags[0], pat) || strings.Contains(fb.Comment, pat) {
		t.Fatalf("feedback fields leaked secret: %+v", fb)
	}
}

func TestOTLPExporterSerializesNanoStrings(t *testing.T) {
	var (
		mu      sync.Mutex
		gotBody []byte
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf json.RawMessage
		_ = json.NewDecoder(r.Body).Decode(&buf)
		mu.Lock()
		gotBody = buf
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	exp := NewOTLPExporter(ts.URL, "graft", "test", nil)
	now := time.Now().UTC()
	exp.Emit(SpanRecord{
		TraceID:    "0123456789abcdef0123456789abcdef",
		SpanID:     "0123456789abcdef",
		Name:       "GET /healthz",
		Kind:       2,
		StatusCode: 200,
		StartTime:  now,
		EndTime:    now.Add(10 * time.Millisecond),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	exp.Close(ctx)

	mu.Lock()
	raw := string(gotBody)
	mu.Unlock()
	if raw == "" {
		t.Fatal("expected OTLP exporter to POST spans on Close")
	}
	wantStart := `"startTimeUnixNano":"` + strconv.FormatInt(now.UnixNano(), 10) + `"`
	if !strings.Contains(raw, wantStart) {
		t.Fatalf("expected OTLP startTimeUnixNano encoded as JSON string %s, got %s", wantStart, raw)
	}
}

func TestExtractEffectiveIPMultiHeaderXFFRejectsSpoof(t *testing.T) {
	_, trustedProxy, _ := net.ParseCIDR("127.0.0.1/32")
	_, allowCIDR, _ := net.ParseCIDR("127.0.0.1/32")

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "127.0.0.1:42000"
	// Attacker supplies spoofed first XFF header; proxy appends real external IP as a second header.
	req.Header.Add("X-Forwarded-For", "127.0.0.1")
	req.Header.Add("X-Forwarded-For", "203.0.113.55")

	got := ExtractEffectiveIP(req, []*net.IPNet{trustedProxy})
	if got == nil || got.String() != "203.0.113.55" {
		t.Fatalf("ExtractEffectiveIP multi-header XFF = %v, want 203.0.113.55", got)
	}
	if IsAuthorizedInternalRequest(req, []*net.IPNet{allowCIDR}, []*net.IPNet{trustedProxy}, nil) {
		t.Fatal("IsAuthorizedInternalRequest allowed spoofed multi-header X-Forwarded-For request!")
	}
	// Malformed right-hand XFF hop must fail closed (nil -> denied even when loopback is trusted).
	badReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	badReq.RemoteAddr = "127.0.0.1:42000"
	badReq.Header.Set("X-Forwarded-For", "100.64.0.9, not-an-ip")
	if gotBad := ExtractEffectiveIP(badReq, []*net.IPNet{trustedProxy}); gotBad != nil {
		t.Fatalf("ExtractEffectiveIP malformed XFF = %v, want nil", gotBad)
	}
	if IsAuthorizedInternalRequest(badReq, []*net.IPNet{allowCIDR}, []*net.IPNet{trustedProxy}, nil) {
		t.Fatal("IsAuthorizedInternalRequest allowed malformed XFF via trusted loopback proxy!")
	}
	// Trailing empty XFF element must be skipped cleanly instead of failing open to remoteIP.
	trailReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	trailReq.RemoteAddr = "127.0.0.1:42000"
	trailReq.Header.Set("X-Forwarded-For", "203.0.113.55, ")
	if gotTrail := ExtractEffectiveIP(trailReq, []*net.IPNet{trustedProxy}); gotTrail == nil || gotTrail.String() != "203.0.113.55" {
		t.Fatalf("ExtractEffectiveIP trailing-empty XFF = %v, want 203.0.113.55", gotTrail)
	}
	if IsAuthorizedInternalRequest(trailReq, []*net.IPNet{allowCIDR}, []*net.IPNet{trustedProxy}, nil) {
		t.Fatal("IsAuthorizedInternalRequest allowed trailing-empty XFF external client!")
	}
}

func TestNormalizeRouteDevEnvTruncateTokenUTF8AndParseDurationWithDays(t *testing.T) {
	cases := map[string]string{
		"/gemini-dev/api/v1/workspaces/ws_1/init-env": "/api/v1/workspaces/{id}/init-env",
		"/gemini-dev/api/v1/env/status":               "/api/v1/env/status",
		"/gemini-dev/api/v1/env/toolchains/install":   "/api/v1/env/toolchains/install",
		"/gemini-dev/api/v1/env/cache/gc":             "/api/v1/env/cache/gc",
	}
	for raw, want := range cases {
		if got := NormalizeRoute("/gemini-dev", raw); got != want {
			t.Fatalf("NormalizeRoute(%q) = %q, want %q", raw, got, want)
		}
	}

	gotToken := truncateToken("abc日本語def", 5)
	if !utf8.ValidString(gotToken) || gotToken != "abc" {
		t.Fatalf("truncateToken invalid UTF-8 split: got %q valid=%v", gotToken, utf8.ValidString(gotToken))
	}

	if d, err := ParseDurationWithDays("7d"); err != nil || d != 7*24*time.Hour {
		t.Fatalf("ParseDurationWithDays(7d) = (%v, %v), want 168h", d, err)
	}
	for _, bad := range []string{"", "NaNd", "Infd", "-1d", "100000d"} {
		if d, err := ParseDurationWithDays(bad); err == nil {
			t.Fatalf("ParseDurationWithDays(%q) succeeded with %v, want error", bad, d)
		}
	}
}

func TestSummarizeArgsBatchEditsMetadataAndPreview(t *testing.T) {
	dir := t.TempDir()
	rec, err := NewRecorder(RecorderConfig{
		Enabled:     true,
		Dir:         dir,
		PayloadMode: PayloadMetadata,
		Redactor:    NewRedactor(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close(context.Background())

	args := map[string]any{
		"workspace_id": "ws_1",
		"batch_edits": []any{
			map[string]any{
				"path":           "a.go",
				"create_content": "super-secret-body-text",
				"extra_secret":   "do-not-leak-extra",
				"nested":         map[string]any{"token": "nested-secret"},
			},
			map[string]any{
				"path": "b.go",
				"edits": []any{
					map[string]any{"old_text": "old-secret-123", "new_text": "new-secret-456"},
				},
			},
		},
	}
	got := rec.sanitizeArgs("edit_file", args, false)
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	s := string(encoded)
	for _, forbidden := range []string{"super-secret-body-text", "old-secret-123", "new-secret-456", "do-not-leak-extra", "nested-secret", "extra_secret"} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("PayloadMetadata leaked %q in %s", forbidden, s)
		}
	}
	if !strings.Contains(s, `"batch_edits_count":2`) || !strings.Contains(s, `"create_content_sha256"`) || !strings.Contains(s, `"edits_count":1`) {
		t.Fatalf("unexpected PayloadMetadata summary: %s", s)
	}

	previewRec, err := NewRecorder(RecorderConfig{
		Enabled:         true,
		Dir:             t.TempDir(),
		PayloadMode:     PayloadPreview,
		MaxPayloadBytes: 64,
		Redactor:        NewRedactor(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer previewRec.Close(context.Background())
	pRaw, _ := json.Marshal(previewRec.sanitizeArgs("edit_file", args, false))
	if !strings.Contains(string(pRaw), `"create_content_preview"`) || !strings.Contains(string(pRaw), `"old_preview"`) {
		t.Fatalf("unexpected PayloadPreview summary: %s", string(pRaw))
	}

	fullRec, err := NewRecorder(RecorderConfig{
		Enabled:     true,
		Dir:         t.TempDir(),
		PayloadMode: PayloadFull,
		Redactor:    NewRedactor(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer fullRec.Close(context.Background())
	fRaw, _ := json.Marshal(fullRec.sanitizeArgs("edit_file", args, false))
	if !strings.Contains(string(fRaw), "super-secret-body-text") {
		t.Fatalf("expected PayloadFull to keep content, got %s", string(fRaw))
	}
}
