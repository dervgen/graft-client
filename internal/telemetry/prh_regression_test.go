package telemetry

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedactQuotedCookieHeaders(t *testing.T) {
	r := NewRedactor()
	cases := []struct {
		in   string
		want string
	}{
		{
			in:   `Cookie: pref="dark"; session=SUPER_SECRET`,
			want: `Cookie: [REDACTED]`,
		},
		{
			in:   `Cookie: a=1; pref="dark"; session=SUPER_SECRET`,
			want: `Cookie: [REDACTED]`,
		},
		{
			in:   `Set-Cookie: sid="abc;def"; HttpOnly; Secure`,
			want: `Set-Cookie: [REDACTED]`,
		},
		{
			in:   `{"x": "Cookie: a=1", "y": "hello"}`,
			want: `{"x": "Cookie: [REDACTED]", "y": "hello"}`,
		},
	}
	for _, tc := range cases {
		got := r.RedactString(tc.in)
		if got != tc.want {
			t.Fatalf("RedactString(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestMetricsOverflowCorruptShardsAndColabError(t *testing.T) {
	m := NewMetrics()
	for i := 0; i < maxMetricSeries+5; i++ {
		m.SecurityDenialsTotal.Inc(string(rune('a'+(i%26))) + "_" + strings.Repeat("x", i%17) + string(rune(0x4e00+(i/26))))
	}
	var buf bytes.Buffer
	if err := m.Registry.RenderText(&buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"graft_metrics_overflow_total 6",
		"graft_telemetry_corrupt_shards_total 0",
		"graft_colab_leases_error 0",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in metrics output:\n%s", want, out)
		}
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "interactions-2026-12-20.jsonl.gz"), []byte("not-gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec, err := NewRecorder(RecorderConfig{Enabled: false, Dir: dir, Metrics: m})
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close(context.Background())
	if _, err := rec.Summary(0, ""); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := m.Registry.RenderText(&buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "graft_telemetry_corrupt_shards_total 1") {
		t.Fatalf("expected corrupt shards counter incremented, got:\n%s", buf.String())
	}
}

func TestAuditIsTrivialPythonFlagsAndTripleQuotes(t *testing.T) {
	if !isTrivialAuditArgv(map[string]any{"argv": []any{"python3", "-W", "ignore", "-c", "pass"}}) {
		t.Fatal("expected -W ignore -c pass trivial")
	}
	if !isTrivialAuditArgv(map[string]any{"argv": []any{"python3", "-O", "-c", "assert False"}}) {
		t.Fatal("expected -O -c assert False trivial")
	}
	if !isTrivialAuditArgv(map[string]any{"argv": []any{"python3", "-c", `print("""a " assert 1 " b""")`}}) {
		t.Fatal("expected triple-quoted assert spoof trivial")
	}
	if isTrivialAuditArgv(map[string]any{"argv": []any{"python3", "-c", "import os; assert os.path.exists('x')"}}) {
		t.Fatal("expected real inline assertion non-trivial")
	}
}
