package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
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

	// Simulate soft disk watermark breach (< 10 GiB) after wdOld exceeds the 30m active grace
	// window and verify LRU evicts wdOld first, skips wdPinned, and preserves wdNew.
	freeBytes = uint64(5) << 30
	evictions := 0
	res, err := mgr.RunTieredGC(ctx, baseTime.Add(45*time.Minute), TieredGCOptions{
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
func (f fakeDirtyBackend) Create(context.Context, WorktreeCreateSpec) (WorktreeMaterialized, error) {
	return WorktreeMaterialized{}, nil
}
func (f fakeDirtyBackend) Remove(context.Context, ManagedWorktree, bool) error { return nil }
func (f fakeDirtyBackend) Status(_ context.Context, wt ManagedWorktree) (WorktreeGitStatus, error) {
	if f.dirtyByRoot[wt.Root] {
		return WorktreeGitStatus{Dirty: true, DirtyFiles: 1}, nil
	}
	return WorktreeGitStatus{}, nil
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

	res, err := mgr.RunTieredGC(ctx, baseTime.Add(45*time.Minute), TieredGCOptions{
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

func TestPruneWorkdirsCrossSessionIsolationAndCleanScopePreservesDirty(t *testing.T) {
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
	baseTime := time.Now().UTC()
	mgr.now = func() time.Time { return baseTime }
	mgr.diskFreeFn = func(string) (uint64, error) { return uint64(50) << 30, nil }

	ctxA := tools.WithSessionOwner(ctx, tools.SessionOwner{SessionID: "sess-a"})
	ctxB := tools.WithSessionOwner(ctx, tools.SessionOwner{SessionID: "sess-b"})

	wdA, err := mgr.CreateWorkdir(ctxA, CreateWorkdirRequest{Purpose: "session-a-expired", TTL: time.Minute})
	if err != nil {
		t.Fatalf("CreateWorkdir A: %v", err)
	}
	wdBDirty, err := mgr.CreateWorkdir(ctxB, CreateWorkdirRequest{Purpose: "session-b-dirty", TTL: time.Minute})
	if err != nil {
		t.Fatalf("CreateWorkdir B dirty: %v", err)
	}
	wdBClean, err := mgr.CreateWorkdir(ctxB, CreateWorkdirRequest{Purpose: "session-b-clean", TTL: time.Minute})
	if err != nil {
		t.Fatalf("CreateWorkdir B clean: %v", err)
	}

	// Place an old global trash patch that must NOT be purged by an MCP session call.
	oldTrash := filepath.Join(layout.TrashDir, "wd_foreign_app_1.patch.gz")
	if err := os.WriteFile(oldTrash, []byte("old-patch"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := baseTime.Add(-72 * time.Hour)
	if err := os.Chtimes(oldTrash, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	// Mark all three expired and attach dirty worktrees to wdA and wdBDirty, clean worktree to wdBClean.
	dirtyRootA := filepath.Join(wdA.Root, "repos", "app")
	dirtyRootB := filepath.Join(wdBDirty.Root, "repos", "app")
	cleanRootB := filepath.Join(wdBClean.Root, "repos", "app")
	expired := baseTime.Add(-10 * time.Minute)
	mgr.mu.Lock()
	for id, root := range map[string]string{wdA.ID: dirtyRootA, wdBDirty.ID: dirtyRootB, wdBClean.ID: cleanRootB} {
		wd := mgr.workdirs[id]
		wd.ExpiresAt = expired
		wd.Worktrees["app"] = ManagedWorktree{ID: "wt_" + id, Alias: "app", Backend: StorageBackendGitWorktree, Root: root}
		mgr.workdirs[id] = wd
	}
	mgr.backends[StorageBackendGitWorktree] = fakeDirtyBackend{
		dirtyByRoot: map[string]bool{dirtyRootA: true, dirtyRootB: true},
	}
	mgr.mu.Unlock()

	adapter := &workdirToolsAdapter{mgr: mgr}

	// 1. Session B scope="clean" dry_run must ONLY report wdBClean (never leak wdA, never select dirty wdBDirty, never touch global trash).
	cleanDryAny, err := adapter.PruneWorkdirs(ctxB, tools.PruneWorkdirsInput{Scope: "clean", DryRun: true})
	if err != nil {
		t.Fatalf("PruneWorkdirs clean dry_run: %v", err)
	}
	cleanDry := cleanDryAny.(TieredGCResult)
	if len(cleanDry.RemovedWorkdirs) != 1 || cleanDry.RemovedWorkdirs[0] != wdBClean.ID {
		t.Fatalf("scope=clean dry_run got %v, want [%s]", cleanDry.RemovedWorkdirs, wdBClean.ID)
	}
	if len(cleanDry.PurgedTrashFiles) != 0 {
		t.Fatalf("MCP session scope=clean dry_run must not purge global trash, got %v", cleanDry.PurgedTrashFiles)
	}

	// 2. Session B scope="clean" live execution removes wdBClean, preserves dirty wdBDirty, preserves foreign wdA, and leaves global trash intact.
	cleanLiveAny, err := adapter.PruneWorkdirs(ctxB, tools.PruneWorkdirsInput{Scope: "clean", DryRun: false})
	if err != nil {
		t.Fatalf("PruneWorkdirs clean live: %v", err)
	}
	cleanLive := cleanLiveAny.(TieredGCResult)
	if len(cleanLive.RemovedWorkdirs) != 1 || cleanLive.RemovedWorkdirs[0] != wdBClean.ID {
		t.Fatalf("scope=clean live got %v, want [%s]", cleanLive.RemovedWorkdirs, wdBClean.ID)
	}
	mgr.mu.RLock()
	_, hasA := mgr.workdirs[wdA.ID]
	_, hasBDirty := mgr.workdirs[wdBDirty.ID]
	_, hasBClean := mgr.workdirs[wdBClean.ID]
	mgr.mu.RUnlock()
	if !hasA || !hasBDirty || hasBClean {
		t.Fatalf("unexpected state after scope=clean: hasA=%v hasBDirty=%v hasBClean=%v", hasA, hasBDirty, hasBClean)
	}
	if _, err := os.Stat(oldTrash); err != nil {
		t.Fatalf("global trash must remain intact after MCP session prune: %v", err)
	}

	// 3. Session B scope="all" dry_run and live execution force-deletes caller-owned dirty wdBDirty but NEVER leaks or deletes foreign wdA.
	allDryAny, err := adapter.PruneWorkdirs(ctxB, tools.PruneWorkdirsInput{Scope: "all", DryRun: true})
	if err != nil {
		t.Fatalf("PruneWorkdirs all dry_run: %v", err)
	}
	allDry := allDryAny.(TieredGCResult)
	if len(allDry.RemovedWorkdirs) != 1 || allDry.RemovedWorkdirs[0] != wdBDirty.ID {
		t.Fatalf("scope=all dry_run leaked or mismatched: got %v, want [%s]", allDry.RemovedWorkdirs, wdBDirty.ID)
	}

	allLiveAny, err := adapter.PruneWorkdirs(ctxB, tools.PruneWorkdirsInput{Scope: "all", DryRun: false})
	if err != nil {
		t.Fatalf("PruneWorkdirs all live: %v", err)
	}
	allLive := allLiveAny.(TieredGCResult)
	if len(allLive.RemovedWorkdirs) != 1 || allLive.RemovedWorkdirs[0] != wdBDirty.ID {
		t.Fatalf("scope=all live mismatch: got %v, want [%s]", allLive.RemovedWorkdirs, wdBDirty.ID)
	}
	mgr.mu.RLock()
	_, hasAAfterAll := mgr.workdirs[wdA.ID]
	_, hasBDirtyAfterAll := mgr.workdirs[wdBDirty.ID]
	mgr.mu.RUnlock()
	if !hasAAfterAll {
		t.Fatalf("Session A workdir %q must survive Session B scope=all", wdA.ID)
	}
	if hasBDirtyAfterAll {
		t.Fatalf("Session B dirty workdir %q should have been removed by scope=all", wdBDirty.ID)
	}
}
