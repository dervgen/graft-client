package devenv

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIsWithinDirRejectsSymlinkParentWithMissingLeaf(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	link := filepath.Join(base, "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if isWithinDir(base, filepath.Join(link, "nonexistent", "leaf")) {
		t.Fatal("expected symlink parent pointing outside base with missing leaf to be rejected")
	}
	if !isWithinDir(base, filepath.Join(base, "missing", "leaf")) {
		t.Fatal("expected missing leaf directly under base to remain allowed")
	}
}

func TestStripFirstPathSegmentAndHardlinkValidation(t *testing.T) {
	if got := stripFirstPathSegment("pkg"); got != "" {
		t.Fatalf("stripFirstPathSegment(pkg) = %q, want empty", got)
	}
	if got := stripFirstPathSegment("pkg/../../etc/passwd"); got != "" {
		t.Fatalf("stripFirstPathSegment(pkg/../../etc/passwd) = %q, want empty", got)
	}
	if got := stripFirstPathSegment("pkg/bin/go"); got != "bin/go" {
		t.Fatalf("stripFirstPathSegment(pkg/bin/go) = %q, want bin/go", got)
	}

	valid := strings.Join([]string{
		"drwxr-xr-x 0/0 0 2026-01-01 00:00 pkg/",
		"-rwxr-xr-x 0/0 10 2026-01-01 00:00 pkg/bin/a",
		"hrwxr-xr-x 0/0 0 2026-01-01 00:00 pkg/bin/b link to pkg/bin/a",
	}, "\n") + "\n"
	if err := inspectTarXzVerboseManifest(valid); err != nil {
		t.Fatalf("expected valid hardlink manifest accepted, got %v", err)
	}

	for _, bad := range []string{
		"lrwxrwxrwx 0/0 0 2026-01-01 00:00 toplink -> other\n",
		"-rwxr-xr-x 0/0 10 2026-01-01 00:00 other/a\nhrwxr-xr-x 0/0 0 2026-01-01 00:00 pkg/bin/b link to other/a\n",
		"hrwxr-xr-x 0/0 0 2026-01-01 00:00 pkg/bin/b link to pkg/bin/missing\n",
		"drwxr-xr-x 0/0 0 2026-01-01 00:00 pkg/d/\nhrwxr-xr-x 0/0 0 2026-01-01 00:00 pkg/bin/b link to pkg/d/\n",
		"-rwxr-xr-x user name 10 2026-01-01 00:00 pkg/bin/a\n",
	} {
		if err := inspectTarXzVerboseManifest(bad); err == nil {
			t.Fatalf("expected manifest rejected: %q", bad)
		}
	}
}

func TestAcquireCacheReadLockBlocksMaybePeriodicGC(t *testing.T) {
	mgr, err := NewManager(Config{
		DataDir:         t.TempDir(),
		CacheGCInterval: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	release := mgr.AcquireCacheReadLock()
	_, ran, err := mgr.MaybePeriodicGC(context.Background())
	if err != nil {
		release()
		t.Fatal(err)
	}
	if ran {
		release()
		t.Fatal("expected MaybePeriodicGC to skip while cache read lock is held")
	}
	release()
	_, ran, err = mgr.MaybePeriodicGC(context.Background())
	if err != nil || !ran {
		t.Fatalf("expected MaybePeriodicGC to run after read lock release, ran=%v err=%v", ran, err)
	}
}
