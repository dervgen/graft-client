package telemetry

import (
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPRJ_LatePriorDayShardPreservesExistingGzipArchive(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 21, 0, 1, 0, 0, time.UTC)
	rec, err := NewRecorder(RecorderConfig{
		Dir:           dir,
		RetentionDays: 30,
		MaxBytes:      16 << 20,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close(context.Background())

	priorName := "interactions-2026-12-20.jsonl"
	gzPath := filepath.Join(dir, priorName+".gz")
	f, err := os.Create(gzPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	if _, err := zw.Write([]byte("{\"id\":\"orig_1\"}\n{\"id\":\"orig_2\"}\n")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate a late prior-day event written after midnight archive already exists.
	latePath := filepath.Join(dir, priorName)
	if err := os.WriteFile(latePath, []byte("{\"id\":\"late_1\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Seed an orphaned temp gzip artifact to confirm Phase 1 sweeps it.
	orphanTmp := filepath.Join(dir, ".telemetry-gz-orphan")
	if err := os.WriteFile(orphanTmp, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}

	rec.MaintainStorage()

	if _, err := os.Stat(orphanTmp); !os.IsNotExist(err) {
		t.Fatal("expected orphaned .telemetry-gz-* temp file removed")
	}
	rawOrig, err := readGzipAll(t, gzPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rawOrig, "orig_1") || !strings.Contains(rawOrig, "orig_2") {
		t.Fatalf("existing archive was overwritten: %q", rawOrig)
	}
	// Verify late event was preserved in a separate -part-*.jsonl.gz shard.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	foundPart := false
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), "interactions-2026-12-20-part-") && strings.HasSuffix(ent.Name(), ".jsonl.gz") {
			foundPart = true
			partContent, pErr := readGzipAll(t, filepath.Join(dir, ent.Name()))
			if pErr != nil {
				t.Fatal(pErr)
			}
			if !strings.Contains(partContent, "late_1") {
				t.Fatalf("expected late_1 in %s, got %q", ent.Name(), partContent)
			}
		}
	}
	if !foundPart {
		t.Fatalf("expected rotated -part-*.jsonl.gz shard for late event; dir entries=%v", entries)
	}

	// Verify already-rotated -part- shard is compressed in place (never nests -part-...-part-)
	// and externally deleted entries are pruned from unremovableShards.
	partFile := filepath.Join(dir, "interactions-2026-12-19-part-1-1-0.jsonl")
	if err := os.WriteFile(partFile, []byte("{\"id\":\"p1\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec.maintainMu.Lock()
	rec.unremovableShards = map[string]struct{}{filepath.Join(dir, "gone-shard.jsonl"): {}}
	rec.maintainMu.Unlock()
	rec.MaintainStorage()

	if _, err := os.Stat(partFile + ".gz"); err != nil {
		t.Fatalf("expected in-place gzip %s.gz without nested -part-, err=%v", partFile, err)
	}
	rec.maintainMu.Lock()
	_, stillTracked := rec.unremovableShards[filepath.Join(dir, "gone-shard.jsonl")]
	rec.maintainMu.Unlock()
	if stillTracked {
		t.Fatal("expected deleted shard key pruned from unremovableShards")
	}
}

func readGzipAll(t *testing.T, p string) (string, error) {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	defer func() { _ = zr.Close() }()
	b, err := io.ReadAll(zr)
	return string(b), err
}
