package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTieredGC_DiskWatermarkLRUAndHardThreshold(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	layout, err := EnsureSandboxLayout(tmp)
	if err != nil {
		t.Fatalf("EnsureSandboxLayout: %v", err)
	}
	snaps, err := NewHeadSnapshotStore(layout)
	if err != nil {
		t.Fatalf("NewHeadSnapshotStore: %v", err)
	}
	mgr, err := NewWorkdirManager(layout, snaps, StorageCapabilities{
		DefaultBackend: StorageBackendGitWorktree,
	})
	if err != nil {
		t.Fatalf("NewWorkdirManager: %v", err)
	}

	baseTime := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	mgr.now = func() time.Time { return baseTime }
	freeBytes := uint64(50) << 30
	mgr.diskFreeFn = func(string) (uint64, error) { return freeBytes, nil }

	wdOld, err := mgr.CreateWorkdir(ctx, CreateWorkdirRequest{Purpose: "oldest"})
	if err != nil {
		t.Fatalf("CreateWorkdir oldest: %v", err)
	}
	mgr.now = func() time.Time { return baseTime.Add(5 * time.Minute) }
	wdPinned, err := mgr.CreateWorkdir(ctx, CreateWorkdirRequest{Purpose: "pinned", Pinned: true})
	if err != nil {
		t.Fatalf("CreateWorkdir pinned: %v", err)
	}
	mgr.now = func() time.Time { return baseTime.Add(10 * time.Minute) }
	wdNew, err := mgr.CreateWorkdir(ctx, CreateWorkdirRequest{Purpose: "newest"})
	if err != nil {
		t.Fatalf("CreateWorkdir newest: %v", err)
	}

	// Simulate soft disk watermark breach (< 10 GiB) and verify LRU evicts wdOld first,
	// skips wdPinned, and preserves wdNew once free space rises above soft watermark.
	freeBytes = uint64(5) << 30
	evictions := 0
	res, err := mgr.RunTieredGC(ctx, baseTime.Add(15*time.Minute), TieredGCOptions{
		SoftDiskFreeBytes: defaultSoftDiskFreeBytes,
		DiskFreeFn: func(string) (uint64, error) {
			if evictions > 0 {
				return uint64(12) << 30, nil
			}
			evictions++
			return freeBytes, nil
		},
	}, nil)
	if err != nil {
		t.Fatalf("RunTieredGC: %v", err)
	}
	if len(res.LRUEvicted) != 1 || res.LRUEvicted[0] != wdOld.ID {
		t.Fatalf("expected LRU eviction of %q, got %v", wdOld.ID, res.LRUEvicted)
	}
	if _, err := mgr.GetWorkdir(wdPinned.ID); err != nil {
		t.Fatalf("expected pinned workdir %q preserved, got err=%v", wdPinned.ID, err)
	}
	if _, err := mgr.GetWorkdir(wdNew.ID); err != nil {
		t.Fatalf("expected newest workdir %q preserved, got err=%v", wdNew.ID, err)
	}

	// Simulate hard disk watermark breach (< 2 GiB) -> CreateWorkdir fails closed with ErrSandboxDiskLow.
	freeBytes = uint64(1) << 30
	if _, err := mgr.CreateWorkdir(ctx, CreateWorkdirRequest{Purpose: "blocked"}); !errors.Is(err, ErrSandboxDiskLow) {
		t.Fatalf("expected ErrSandboxDiskLow, got %v", err)
	}
}

func TestTieredGC_TrashRetentionPurgesExpiredPatches(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	layout, err := EnsureSandboxLayout(tmp)
	if err != nil {
		t.Fatalf("EnsureSandboxLayout: %v", err)
	}
	snaps, err := NewHeadSnapshotStore(layout)
	if err != nil {
		t.Fatalf("NewHeadSnapshotStore: %v", err)
	}
	mgr, err := NewWorkdirManager(layout, snaps, StorageCapabilities{
		DefaultBackend: StorageBackendGitWorktree,
	})
	if err != nil {
		t.Fatalf("NewWorkdirManager: %v", err)
	}
	mgr.diskFreeFn = func(string) (uint64, error) { return uint64(50) << 30, nil }

	oldPatch := filepath.Join(layout.TrashDir, "wd_old_app_1.patch.gz")
	newPatch := filepath.Join(layout.TrashDir, "wd_new_app_2.patch.gz")
	if err := os.WriteFile(oldPatch, []byte("old"), 0o600); err != nil {
		t.Fatalf("write old patch: %v", err)
	}
	if err := os.WriteFile(newPatch, []byte("new"), 0o600); err != nil {
		t.Fatalf("write new patch: %v", err)
	}
	now := time.Now().UTC()
	oldTime := now.Add(-72 * time.Hour)
	if err := os.Chtimes(oldPatch, oldTime, oldTime); err != nil {
		t.Fatalf("chtimes old patch: %v", err)
	}

	res, err := mgr.RunTieredGC(ctx, now, TieredGCOptions{
		TrashRetention: 48 * time.Hour,
	}, nil)
	if err != nil {
		t.Fatalf("RunTieredGC trash: %v", err)
	}
	if len(res.PurgedTrashFiles) != 1 || res.PurgedTrashFiles[0] != oldPatch {
		t.Fatalf("expected only old patch purged, got %v", res.PurgedTrashFiles)
	}
	if _, err := os.Stat(oldPatch); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected old patch removed, stat err=%v", err)
	}
	if _, err := os.Stat(newPatch); err != nil {
		t.Fatalf("expected recent patch preserved, stat err=%v", err)
	}
}

type fakeDirtyBackend struct {
	dirtyByRoot map[string]bool
}

func (f fakeDirtyBackend) Kind() StorageBackendKind { return StorageBackendGitWorktree }
func (f fakeDirtyBackend) Create(context.Context, WorktreeMaterializeRequest) (WorktreeMaterializeResult, error) {
	return WorktreeMaterializeResult{}, nil
}
func (f fakeDirtyBackend) Remove(context.Context, ManagedWorktree, bool) error { return nil }
func (f fakeDirtyBackend) Status(_ context.Context, wt ManagedWorktree) (WorktreeStatus, error) {
	if f.dirtyByRoot[wt.Root] {
		return WorktreeStatus{Dirty: true, DirtyFiles: 1}, nil
	}
	return WorktreeStatus{}, nil
}

func TestTieredGC_DryRunTier4SkipsDirtyWorkdir(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	layout, err := EnsureSandboxLayout(tmp)
	if err != nil {
		t.Fatalf("EnsureSandboxLayout: %v", err)
	}
	snaps, err := NewHeadSnapshotStore(layout)
	if err != nil {
		t.Fatalf("NewHeadSnapshotStore: %v", err)
	}
	mgr, err := NewWorkdirManager(layout, snaps, StorageCapabilities{
		DefaultBackend: StorageBackendGitWorktree,
	})
	if err != nil {
		t.Fatalf("NewWorkdirManager: %v", err)
	}
	baseTime := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	mgr.now = func() time.Time { return baseTime }
	mgr.diskFreeFn = func(string) (uint64, error) { return uint64(50) << 30, nil }

	wdDirty, err := mgr.CreateWorkdir(ctx, CreateWorkdirRequest{Purpose: "dirty-oldest"})
	if err != nil {
		t.Fatalf("CreateWorkdir dirty: %v", err)
	}
	mgr.now = func() time.Time { return baseTime.Add(5 * time.Minute) }
	wdClean, err := mgr.CreateWorkdir(ctx, CreateWorkdirRequest{Purpose: "clean-newer"})
	if err != nil {
		t.Fatalf("CreateWorkdir clean: %v", err)
	}

	// Attach one dirty worktree to wdDirty and one clean worktree to wdClean.
	dirtyRoot := filepath.Join(wdDirty.Root, "repos", "app")
	cleanRoot := filepath.Join(wdClean.Root, "repos", "app")
	mgr.mu.Lock()
	wdD := mgr.workdirs[wdDirty.ID]
	wdD.Worktrees["app"] = ManagedWorktree{ID: "wt_d", Alias: "app", Backend: StorageBackendGitWorktree, Root: dirtyRoot}
	mgr.workdirs[wdDirty.ID] = wdD
	wdC := mgr.workdirs[wdClean.ID]
	wdC.Worktrees["app"] = ManagedWorktree{ID: "wt_c", Alias: "app", Backend: StorageBackendGitWorktree, Root: cleanRoot}
	mgr.workdirs[wdClean.ID] = wdC
	mgr.backends[StorageBackendGitWorktree] = fakeDirtyBackend{
		dirtyByRoot: map[string]bool{dirtyRoot: true},
	}
	mgr.mu.Unlock()

	res, err := mgr.RunTieredGC(ctx, baseTime.Add(10*time.Minute), TieredGCOptions{
		DryRun:            true,
		SoftDiskFreeBytes: defaultSoftDiskFreeBytes,
		DiskFreeFn:        func(string) (uint64, error) { return uint64(5) << 30, nil },
	}, nil)
	if err != nil {
		t.Fatalf("RunTieredGC dry-run: %v", err)
	}
	if len(res.LRUEvicted) != 1 || res.LRUEvicted[0] != wdClean.ID {
		t.Fatalf("expected dry-run Tier 4 to skip dirty %q and only select clean %q, got %v", wdDirty.ID, wdClean.ID, res.LRUEvicted)
	}
}
