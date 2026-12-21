//go:build unix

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
