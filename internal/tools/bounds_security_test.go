package tools

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dervgen/graft-client/internal/telemetry"
	"github.com/dervgen/graft-client/internal/workspace"
)

func TestOptionalIntBounds(t *testing.T) {
	if got := optionalInt(map[string]any{"n": math.NaN()}, "n", 7); got != 7 {
		t.Fatalf("NaN => %d, want 7", got)
	}
	if got := optionalInt(map[string]any{"n": math.Inf(1)}, "n", 7); got != 7 {
		t.Fatalf("+Inf => %d, want 7", got)
	}
	if got := optionalInt(map[string]any{"n": math.Inf(-1)}, "n", 7); got != 7 {
		t.Fatalf("-Inf => %d, want 7", got)
	}
	if got := optionalInt(map[string]any{"n": float64(math.MaxInt) * 10}, "n", 7); got != math.MaxInt {
		t.Fatalf("huge positive => %d, want MaxInt", got)
	}
	if got := optionalInt(map[string]any{"n": float64(math.MaxInt)}, "n", 7); got != math.MaxInt {
		t.Fatalf("exact float64(MaxInt) => %d, want MaxInt", got)
	}
	belowMax := math.Nextafter(float64(math.MaxInt), 0)
	if got := optionalInt(map[string]any{"n": belowMax}, "n", 7); got != int(belowMax) {
		t.Fatalf("Nextafter(MaxInt, 0) => %d, want %d", got, int(belowMax))
	}
	if got := optionalInt(map[string]any{"n": float64(math.MinInt) * 10}, "n", 7); got != math.MinInt {
		t.Fatalf("huge negative => %d, want MinInt", got)
	}
}

func TestReadLinesWindowNearMaxIntNoOverflow(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("line1\nline2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, code, err := readLinesWindow(dir, "a.txt", 1, math.MaxInt, true, 5, 4096)
	if err != nil || code != ErrCodeOK {
		t.Fatalf("readLinesWindow failed: code=%s err=%v", code, err)
	}
	if res.StartLine != 1 || res.LinesRead != 2 {
		t.Fatalf("unexpected window result: %+v", res)
	}
	ws := workspace.Workspace{ID: "ws_max", Root: dir, Mode: workspace.ModeRead}
	reg := workspace.NewRegistry()
	if err := reg.Register(ws); err != nil {
		t.Fatal(err)
	}
	exec, err := NewExecutor(ExecutorConfig{Registry: reg, Metrics: telemetry.NewMetrics()})
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Close()

	// Verify integer start_line near MaxInt does not wrap negative and reject end_line.
	callRes := exec.Execute(t.Context(), "read_file", map[string]any{
		"workspace_id": "ws_max",
		"path":         "a.txt",
		"start_line":   math.MaxInt - 2,
	}, workspace.ModeRead)
	if callRes.IsError {
		t.Fatalf("expected overflow-safe default end_line near MaxInt, got error: %s", callRes.Text)
	}

	// Verify JSON float64 start_line strictly below MaxInt, explicit MaxInt/MaxInt, and omitted end_line in batch read.
	belowMax := math.Nextafter(float64(math.MaxInt), 0)
	for _, args := range []map[string]any{
		{"workspace_id": "ws_max", "path": "a.txt", "start_line": belowMax},
		{"workspace_id": "ws_max", "path": "a.txt", "start_line": math.MaxInt, "end_line": math.MaxInt},
		{"workspace_id": "ws_max", "files": []any{map[string]any{"path": "a.txt", "start_line": belowMax}}},
	} {
		if r := exec.Execute(t.Context(), "read_file", args, workspace.ModeRead); r.IsError {
			t.Fatalf("read_file(%+v) failed unexpectedly: %s", args, r.Text)
		}
	}

	// Verify execGitBlame near MaxInt and start_line <= 0 bounds.
	blameRes := exec.execGitBlame(t.Context(), ws, "", "a.txt", map[string]any{
		"start_line": float64(math.MaxInt),
	})
	if !blameRes.IsError || !strings.Contains(blameRes.Text, "exceeds file total_lines") {
		t.Fatalf("expected blame start_line exceeds total_lines error without overflow, got isError=%v text=%q", blameRes.IsError, blameRes.Text)
	}
	blameZero := exec.execGitBlame(t.Context(), ws, "", "a.txt", map[string]any{
		"start_line": 0,
	})
	if !blameZero.IsError || !strings.Contains(blameZero.Text, "start_line must be >= 1") {
		t.Fatalf("expected blame start_line >= 1 error, got isError=%v text=%q", blameZero.IsError, blameZero.Text)
	}
}
