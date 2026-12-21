package devenv

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPlan0013_CacheGCBackoffInterval(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	dataDir := t.TempDir()
	mgr, err := NewManager(Config{
		DataDir:            dataDir,
		MaxCacheBytes:      1,
		CacheRetentionDays: 1,
		CacheGCInterval:    30 * time.Minute,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := mgr.EnsureLayout(); err != nil {
		t.Fatalf("EnsureLayout: %v", err)
	}
	paths := mgr.CachePaths()
	staleFile := filepath.Join(paths["go_gocache"], "old.a")
	if err := os.WriteFile(staleFile, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldTime := now.Add(-48 * time.Hour)
	_ = os.Chtimes(staleFile, oldTime, oldTime)

	rep, ran1, err1 := mgr.MaybePeriodicGC(context.Background())
	if err1 != nil || !ran1 {
		t.Fatalf("first MaybePeriodicGC ran=%v err=%v", ran1, err1)
	}
	if rep.DeletedFiles < 1 {
		t.Fatalf("expected stale cache file deleted, got rep=%+v", rep)
	}

	// Advance clock by only 5 minutes (< 30m CacheGCInterval): must back off and NOT re-run.
	now = now.Add(5 * time.Minute)
	_, ran2, err2 := mgr.MaybePeriodicGC(context.Background())
	if err2 != nil || ran2 {
		t.Fatalf("expected second MaybePeriodicGC within interval to skip (ran=%v err=%v)", ran2, err2)
	}
}
