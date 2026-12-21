package telemetry

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPlan0013_NormalizeRouteFleetsAndReviews(t *testing.T) {
	cases := map[string]string{
		"/api/v1/fleets":                        "/api/v1/fleets",
		"/api/v1/fleets/core":                   "/api/v1/fleets/{id}",
		"/api/v1/fleets/core/import":            "/api/v1/fleets/{id}/import",
		"/api/v1/fleets/core/sync":              "/api/v1/fleets/{id}/sync",
		"/api/v1/fleets/core/sync-status":       "/api/v1/fleets/{id}/sync-status",
		"/api/v1/fleets/core/overview":          "/api/v1/fleets/{id}/overview",
		"/api/v1/fleets/a/b/sync":               "/api/v1/fleets/{id}/*",
		"/api/v1/reviews":                       "/api/v1/reviews",
		"/api/v1/reviews/rev_1":                 "/api/v1/reviews/{id}",
		"/api/v1/reviews/rev_1/summary":         "/api/v1/reviews/{id}/summary",
		"/api/v1/reviews/rev_1/export":          "/api/v1/reviews/{id}/export",
		"/api/v1/reviews/rev_1/repos":           "/api/v1/reviews/{id}/repos",
		"/api/v1/reviews/rev_1/findings":        "/api/v1/reviews/{id}/findings",
		"/api/v1/reviews/rev_1/findings/f_123":  "/api/v1/reviews/{id}/findings/{finding_id}",
		"/api/v1/reviews/a/b/findings/f1/extra": "/api/v1/reviews/{id}/*",
	}
	for input, want := range cases {
		if got := NormalizeRoute("", input); got != want {
			t.Errorf("NormalizeRoute(%q) = %q, want %q", input, got, want)
		}
		if got := NormalizeRoute("/gemini-dev", "/gemini-dev"+input); got != want {
			t.Errorf("NormalizeRoute(/gemini-dev, %q) = %q, want %q", "/gemini-dev"+input, got, want)
		}
	}
}

func TestPlan0013_RandomHexID(t *testing.T) {
	id1 := randomHexID(16)
	id2 := randomHexID(16)
	if len(id1) != 32 || !isHexLower(id1) {
		t.Fatalf("unexpected randomHexID format: %q", id1)
	}
	if id1 == id2 {
		t.Fatalf("expected distinct random IDs, both were %q", id1)
	}
	if id1 == "00000000000000000000000000000000" {
		t.Fatalf("expected non-zero random ID")
	}
}

func TestPlan0013_NoFollowRejectsSymlinkFIFOAndLogsGzipWarning(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("O_NOFOLLOW/FIFO test runs on linux")
	}
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.jsonl")
	if err := os.WriteFile(realFile, []byte(`{"event_type":"test"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(dir, "interactions-2026-01-01.jsonl")
	if err := os.Symlink(realFile, symPath); err != nil {
		t.Fatal(err)
	}
	if _, err := readJSONLLinesLimited(symPath, 4096, func([]byte) {}); err == nil {
		t.Fatal("expected readJSONLLinesLimited to reject symlink via O_NOFOLLOW")
	}
	if _, _, err := gzipToTemp(symPath); err == nil {
		t.Fatal("expected gzipToTemp to reject symlink via O_NOFOLLOW")
	}

	fifoPath := filepath.Join(dir, "pipe.jsonl")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readJSONLLinesLimited(fifoPath, 4096, func([]byte) {}); err == nil {
		t.Fatal("expected readJSONLLinesLimited to reject FIFO without blocking")
	}
	if _, _, err := gzipToTemp(fifoPath); err == nil {
		t.Fatal("expected gzipFileAtomic to reject FIFO without blocking")
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	rec, err := NewRecorder(RecorderConfig{
		Enabled: true,
		Dir:     dir,
		Logger:  logger,
		Now:     func() time.Time { return time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	rec.MaintainStorage()
	rec.Close(context.Background())

	if !strings.Contains(logBuf.String(), "failed to gzip closed telemetry jsonl") {
		t.Fatalf("expected warning log when gzip fails on closed symlink jsonl, got:\n%s", logBuf.String())
	}
}
