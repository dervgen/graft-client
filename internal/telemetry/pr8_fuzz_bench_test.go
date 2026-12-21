package telemetry

import (
	"testing"
)

func FuzzRedactString(f *testing.F) {
	f.Add("Bearer abc123 github_pat_1234567890abcdef")
	f.Add(`{"access_token":"tok_xyz","ok":true}`)
	f.Add(`{\"client_secret\":\"nested_secret\"}`)
	f.Add("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----")
	f.Add("?code=abc&state=xyz&ticket=rdt_0123456789abcdef")

	red := NewRedactor("my-runtime-secret-token")
	f.Fuzz(func(t *testing.T, input string) {
		out := red.RedactString(input)
		if len(input) > 0 && len(out) == 0 {
			t.Fatalf("RedactString collapsed non-empty input %q to empty string", input)
		}
	})
}

func FuzzNormalizeRoute(f *testing.F) {
	f.Add("/gemini-dev", "/gemini-dev/api/v1/workspaces/ws_1/sync")
	f.Add("/gemini-dev", "/gemini-dev/api/v1/colab-leases/cl_1/release")
	f.Add("", "/oauth/revoke")
	f.Add("/gemini-dev", "/.well-known/oauth-authorization-server/gemini-dev")
	f.Add("", "//weird//path/../../../etc/passwd")

	f.Fuzz(func(t *testing.T, basePath, rawPath string) {
		got := NormalizeRoute(basePath, rawPath)
		if got == "" {
			t.Fatalf("NormalizeRoute(%q, %q) returned empty route", basePath, rawPath)
		}
	})
}

func FuzzParseDurationWithDays(f *testing.F) {
	f.Add("7d")
	f.Add("1.5d")
	f.Add("24h")
	f.Add("NaNd")
	f.Add("-1d")
	f.Add("999999d")

	f.Fuzz(func(t *testing.T, raw string) {
		d, err := ParseDurationWithDays(raw)
		if err == nil && d < 0 && raw != "" && raw[0] != '-' {
			t.Fatalf("ParseDurationWithDays(%q) returned negative duration %v", raw, d)
		}
	})
}

func BenchmarkRedactString(b *testing.B) {
	red := NewRedactor("super-secret-passphrase-12345")
	sample := "GET /gemini-dev/oauth/authorize?code=code_0123456789abcdef0123456789abcdef&state=s1 Authorization: Bearer grft1.eyJzdWIiOiJ1MSJ9.sig1234567890 {\"api_key\":\"k123456\",\"note\":\"ok\"}"
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = red.RedactString(sample)
	}
}
