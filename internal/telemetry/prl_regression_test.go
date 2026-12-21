package telemetry

import (
	"strings"
	"testing"
)

func TestPRL_RedactAuditAndRunnerJobRoutes(t *testing.T) {
	// 1. Redaction covers camelCase keys, *_key/csrf, URL-encoded OIDC cookies, and generic URL userinfo.
	r := NewRedactor()
	in := `{"accessToken":"tok123456","clientSecret":"sec123456","csrf":"csrf999"} cookie=graft_oidc_sess%3Dabc123def https://alice:superpass@example.com/repo.git`
	out := r.RedactString(in)
	for _, secret := range []string{"tok123456", "sec123456", "csrf999", "abc123def", "superpass"} {
		if strings.Contains(out, secret) {
			t.Fatalf("expected secret %q redacted in %q", secret, out)
		}
	}
	if !strings.Contains(out, "https://alice:[REDACTED]@example.com/repo.git") {
		t.Fatalf("expected URL user prefix preserved while password redacted, got %q", out)
	}
	singleUser := r.RedactString("git clone https://secretpat123@gitlab.example.com/org/repo.git")
	if strings.Contains(singleUser, "secretpat123") {
		t.Fatalf("expected single-part URL userinfo redacted, got %q", singleUser)
	}
	queryURL := r.RedactString("https://example.com?a=1:2@c.com")
	if strings.Contains(queryURL, "[REDACTED]") {
		t.Fatalf("expected query string not falsely redacted as URL userinfo, got %q", queryURL)
	}

	// 2. Audit trivial checks catch attached -cpass, python3.12, .exe, and constant assert variants,
	// without falsely rejecting compound real checks.
	if !isTrivialAuditArgv(map[string]any{"argv": []any{"python3", "-cpass"}}) {
		t.Fatal("expected python3 -cpass classified as trivial")
	}
	if !isTrivialAuditArgv(map[string]any{"argv": []any{"python3.12", "-c", "assert True"}}) {
		t.Fatal("expected python3.12 -c 'assert True' classified as trivial")
	}
	if !isTrivialAuditArgv(map[string]any{"argv": []any{"python3.12", "-c", "assert (True)"}}) {
		t.Fatal("expected python3.12 -c 'assert (True)' classified as trivial")
	}
	if !isTrivialAuditArgv(map[string]any{"argv": []any{"python3.12", "-c", "assert True, 'msg'"}}) {
		t.Fatal("expected python3.12 -c 'assert True, msg' classified as trivial")
	}
	if !isTrivialAuditArgv(map[string]any{"argv": []any{"python3.12", "-c", "pass; assert True"}}) {
		t.Fatal("expected python3.12 -c 'pass; assert True' classified as trivial")
	}
	if !isTrivialAuditArgv(map[string]any{"argv": []any{"python3.12", "-c", "assert True # ok"}}) {
		t.Fatal("expected python3.12 -c 'assert True # ok' classified as trivial")
	}
	if !isTrivialAuditArgv(map[string]any{"argv": []any{"python3.12", "-c", "assert (True)\r\n"}}) {
		t.Fatal("expected python3.12 -c 'assert (True)\\r\\n' classified as trivial")
	}
	if !isTrivialAuditArgv(map[string]any{"argv": []any{"echo.exe", "ok"}}) {
		t.Fatal("expected echo.exe classified as trivial")
	}
	if isTrivialAuditArgv(map[string]any{"argv": []any{"python3.12", "-c", "if True: assert x == 1"}}) {
		t.Fatal("expected compound if: assert check to count as real verification")
	}
	if isTrivialAuditArgv(map[string]any{"argv": []any{"python3.12", "-c", "for i in xs: assert i > 0"}}) {
		t.Fatal("expected compound for: assert check to count as real verification")
	}
	if isTrivialAuditArgv(map[string]any{"argv": []any{"python3.12", "-c", "assert True; assert x == 1"}}) {
		t.Fatal("expected compound assert with real check to count as real verification")
	}
	if isTrivialAuditArgv(map[string]any{"argv": []any{"python3.12", "-c", "assert 2 == 1 + 1"}}) {
		t.Fatal("expected non-constant assert to count as real verification")
	}

	// 3. NormalizeRoute preserves /api/v1/runners/jobs* so alerts.yml latency exclusions match.
	cases := map[string]string{
		"/api/v1/runners/jobs":                   "/api/v1/runners/jobs",
		"/api/v1/runners/jobs/job_123":           "/api/v1/runners/jobs/{id}",
		"/api/v1/runners/jobs/job_123/cancel":    "/api/v1/runners/jobs/{id}/cancel",
		"/api/v1/runners/jobs/job_123/artifacts": "/api/v1/runners/jobs/{id}/artifacts",
	}
	for raw, want := range cases {
		if got := NormalizeRoute("", raw); got != want {
			t.Fatalf("NormalizeRoute(%q) = %q, want %q", raw, got, want)
		}
	}
}
