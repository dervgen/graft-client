package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
)

func TestProbeStorageCapabilities(t *testing.T) {
	layout, err := EnsureSandboxLayout(t.TempDir())
	if err != nil {
		t.Fatalf("EnsureSandboxLayout: %v", err)
	}
	caps := ProbeStorageCapabilities(layout.Root)
	if !caps.DefaultBackend.Valid() {
		t.Fatalf("expected concrete default backend, got %q", caps.DefaultBackend)
	}
	if _, err := os.Stat(filepath.Join(layout.Root, ".probe")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected .probe directory to be cleaned up, stat err=%v", err)
	}
}

func TestWorkdirManagerMultiRepoLifecycleAndRoUpgrade(t *testing.T) {
	ctx := context.Background()
	repoA, shaA := initTestGitRepo(t)
	repoB, shaB := initTestGitRepo(t)

	layout, err := EnsureSandboxLayout(t.TempDir())
	if err != nil {
		t.Fatalf("EnsureSandboxLayout: %v", err)
	}
	makeSnapshotsWritableOnCleanup(t, layout)
	snaps, err := NewHeadSnapshotStore(layout)
	if err != nil {
		t.Fatalf("NewHeadSnapshotStore: %v", err)
	}
	// Force git_worktree default so test behaves identically across ext4/XFS/APFS.
	caps := StorageCapabilities{DefaultBackend: StorageBackendGitWorktree}
	mgr, err := NewWorkdirManager(layout, snaps, caps)
	if err != nil {
		t.Fatalf("NewWorkdirManager: %v", err)
	}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	mgr.now = func() time.Time { return now }
	snaps.now = func() time.Time { return now }

	// 1. Create a multi-repo workdir with repo-a writable and repo-b mounted read-only.
	wd, err := mgr.CreateWorkdir(ctx, CreateWorkdirRequest{
		Purpose: "multi-repo-rfc0026",
		Mode:    workspace.ModeExec,
		RoMounts: []RoMountInput{
			{Alias: "repo-b", Repo: "dervgen/repo-b", SourceGitDir: repoB},
		},
		Worktrees: []WorktreeInput{
			{Alias: "repo-a", Repo: "dervgen/repo-a", SourceGitDir: repoA, Backend: StorageBackendGitWorktree},
		},
	})
	if err != nil {
		t.Fatalf("CreateWorkdir: %v", err)
	}
	if len(wd.Worktrees) != 1 || len(wd.RoMounts) != 1 {
		t.Fatalf("expected 1 worktree and 1 ro_mount, got wt=%d ro=%d", len(wd.Worktrees), len(wd.RoMounts))
	}
	if recA, ok := snaps.GetSnapshot("repo-a", shaA); !ok || recA.RefCount != 1 {
		t.Fatalf("expected repo-a RefCount=1, got (%+v, %v)", recA, ok)
	}
	if recB, ok := snaps.GetSnapshot("repo-b", shaB); !ok || recB.RefCount != 1 {
		t.Fatalf("expected repo-b RefCount=1, got (%+v, %v)", recB, ok)
	}

	// 2. Upgrade repo-b from read-only mount to a writable worktree via AddWorktree.
	wd, wtB, err := mgr.AddWorktree(ctx, wd.ID, WorktreeInput{
		Alias:        "repo-b",
		Repo:         "dervgen/repo-b",
		SourceGitDir: repoB,
		Backend:      StorageBackendSharedClone,
	})
	if err != nil {
		t.Fatalf("AddWorktree upgrade repo-b: %v", err)
	}
	if _, stillRO := wd.RoMounts["repo-b"]; stillRO {
		t.Fatal("expected repo-b to be removed from RoMounts after upgrade")
	}
	if wtB.Backend != StorageBackendSharedClone {
		t.Fatalf("wtB.Backend = %q, want shared_clone", wtB.Backend)
	}
	// RefCount for repo-b should remain 1 (old RO ref released, new WT ref held).
	if recB, ok := snaps.GetSnapshot("repo-b", shaB); !ok || recB.RefCount != 1 {
		t.Fatalf("expected repo-b RefCount=1 after upgrade, got (%+v, %v)", recB, ok)
	}

	// 3. ResolveWorkdirMounts returns both writable repos in sorted order.
	mounts, tmpDir, err := mgr.ResolveWorkdirMounts(wd.ID)
	if err != nil {
		t.Fatalf("ResolveWorkdirMounts: %v", err)
	}
	if len(mounts) != 2 || mounts[0].Alias != "repo-a" || mounts[1].Alias != "repo-b" || mounts[0].ReadOnly || mounts[1].ReadOnly || tmpDir == "" {
		t.Fatalf("unexpected mounts: %+v tmpDir=%q", mounts, tmpDir)
	}

	// 4. Dirty worktree guardrail: editing repo-a blocks RemoveWorktree(force=false).
	wtA := wd.Worktrees["repo-a"]
	if err := os.WriteFile(filepath.Join(wtA.Root, "dirty.txt"), []byte("uncommitted\n"), 0o600); err != nil {
		t.Fatalf("write dirty file: %v", err)
	}
	if _, _, err := mgr.RemoveWorktree(ctx, wd.ID, "repo-a", false, true, nil); !errors.Is(err, ErrWorktreeDirty) {
		t.Fatalf("expected ErrWorktreeDirty on dirty worktree, got %v", err)
	}
	// Busy task guardrail blocks RemoveWorktree.
	if _, _, err := mgr.RemoveWorktree(ctx, wd.ID, "repo-a", true, true, func(string) bool { return true }); !errors.Is(err, ErrWorkdirBusy) {
		t.Fatalf("expected ErrWorkdirBusy when tasks running, got %v", err)
	}
	// Force remove succeeds and releases repo-a snapshot RefCount to 0.
	if _, _, err := mgr.RemoveWorktree(ctx, wd.ID, "repo-a", true, true, nil); err != nil {
		t.Fatalf("RemoveWorktree(force=true): %v", err)
	}
	if recA, ok := snaps.GetSnapshot("repo-a", shaA); !ok || recA.RefCount != 0 {
		t.Fatalf("expected repo-a RefCount=0 after remove, got (%+v, %v)", recA, ok)
	}

	// 5. Reload WorkdirManager from disk and verify persistence, then DeleteWorkdir.
	reloaded, err := NewWorkdirManager(layout, snaps, caps)
	if err != nil {
		t.Fatalf("reload NewWorkdirManager: %v", err)
	}
	reloaded.now = func() time.Time { return now }
	summaries := reloaded.ListWorkdirs(ctx, true)
	if len(summaries) != 1 || len(summaries[0].Worktrees) != 1 || summaries[0].Worktrees[0].Alias != "repo-b" {
		t.Fatalf("unexpected reloaded ListWorkdirs: %+v", summaries)
	}
	if _, err := reloaded.DeleteWorkdir(ctx, wd.ID, false, true, nil); err != nil {
		t.Fatalf("DeleteWorkdir: %v", err)
	}
	if recB, ok := snaps.GetSnapshot("repo-b", shaB); !ok || recB.RefCount != 0 {
		t.Fatalf("expected repo-b RefCount=0 after DeleteWorkdir, got (%+v, %v)", recB, ok)
	}
	if _, err := os.Stat(wd.Root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected workdir root %q to be deleted, stat err=%v", wd.Root, err)
	}
}

func TestWorkdirManagerReflinkUnavailableError(t *testing.T) {
	ctx := context.Background()
	repoA, _ := initTestGitRepo(t)
	layout, err := EnsureSandboxLayout(t.TempDir())
	if err != nil {
		t.Fatalf("EnsureSandboxLayout: %v", err)
	}
	snaps, err := NewHeadSnapshotStore(layout)
	if err != nil {
		t.Fatalf("NewHeadSnapshotStore: %v", err)
	}
	mgr, err := NewWorkdirManager(layout, snaps, StorageCapabilities{
		ReflinkSupported: false,
		ReflinkError:     "ext4 does not support FICLONE",
		DefaultBackend:   StorageBackendGitWorktree,
	})
	if err != nil {
		t.Fatalf("NewWorkdirManager: %v", err)
	}
	_, err = mgr.CreateWorkdir(ctx, CreateWorkdirRequest{
		Purpose: "explicit-reflink-fail",
		Worktrees: []WorktreeInput{
			{Alias: "repo-a", Repo: "dervgen/repo-a", SourceGitDir: repoA, Backend: StorageBackendReflinkShared},
		},
	})
	if !errors.Is(err, ErrStorageBackendUnavailable) {
		t.Fatalf("expected ErrStorageBackendUnavailable, got %v", err)
	}
}

func TestWorkdirManagerSessionOwnerIsolationAndLegacyFallback(t *testing.T) {
	ctx := context.Background()
	repoA, _ := initTestGitRepo(t)
	repoB, _ := initTestGitRepo(t)

	layout, err := EnsureSandboxLayout(t.TempDir())
	if err != nil {
		t.Fatalf("EnsureSandboxLayout: %v", err)
	}
	makeSnapshotsWritableOnCleanup(t, layout)
	snaps, err := NewHeadSnapshotStore(layout)
	if err != nil {
		t.Fatalf("NewHeadSnapshotStore: %v", err)
	}
	caps := StorageCapabilities{DefaultBackend: StorageBackendGitWorktree}
	mgr, err := NewWorkdirManager(layout, snaps, caps)
	if err != nil {
		t.Fatalf("NewWorkdirManager: %v", err)
	}

	ownerA := tools.SessionOwner{SessionID: "mcp_a", ClientSessionID: "gem_a"}
	ownerAReconnect := tools.SessionOwner{SessionID: "mcp_a2", ClientSessionID: "gem_a"}
	ownerB := tools.SessionOwner{SessionID: "mcp_b", ClientSessionID: "gem_b"}
	ctxA := tools.WithSessionOwner(ctx, ownerA)
	ctxAReconnect := tools.WithSessionOwner(ctx, ownerAReconnect)
	ctxB := tools.WithSessionOwner(ctx, ownerB)

	wd, err := mgr.CreateWorkdir(ctxA, CreateWorkdirRequest{
		Purpose: "owned-by-a",
		Mode:    workspace.ModeExec,
		Owner:   ownerA,
		Worktrees: []WorktreeInput{
			{Alias: "repo-a", Repo: "dervgen/repo-a", SourceGitDir: repoA, Backend: StorageBackendGitWorktree},
		},
	})
	if err != nil {
		t.Fatalf("CreateWorkdir: %v", err)
	}
	if wd.SessionID != "gem_a" || wd.Owner.ClientSessionID != "gem_a" {
		t.Fatalf("expected owner persisted as gem_a, got session_id=%q owner=%+v", wd.SessionID, wd.Owner)
	}

	// Make repo-a dirty and simulate busy task: Session B MUST receive ErrSessionMismatch
	// (NOT ErrWorktreeDirty / ErrWorkdirBusy) so no workdir state leaks across sessions.
	wtA := wd.Worktrees["repo-a"]
	if err := os.WriteFile(filepath.Join(wtA.Root, "dirty.txt"), []byte("secret\n"), 0o600); err != nil {
		t.Fatalf("write dirty file: %v", err)
	}
	busy := func(string) bool { return true }

	if err := mgr.CheckOwner(wd.ID, ownerB); !errors.Is(err, tools.ErrSessionMismatch) {
		t.Fatalf("CheckOwner(ownerB) = %v, want ErrSessionMismatch", err)
	}
	if _, _, err := mgr.AddWorktree(ctxB, wd.ID, WorktreeInput{Alias: "repo-b", Repo: "dervgen/repo-b", SourceGitDir: repoB}); !errors.Is(err, tools.ErrSessionMismatch) {
		t.Fatalf("AddWorktree(ctxB) = %v, want ErrSessionMismatch", err)
	}
	if _, _, err := mgr.RemoveWorktree(ctxB, wd.ID, "repo-a", false, true, busy); !errors.Is(err, tools.ErrSessionMismatch) {
		t.Fatalf("RemoveWorktree(ctxB) = %v, want ErrSessionMismatch (before busy/dirty)", err)
	}
	if _, err := mgr.DeleteWorkdir(ctxB, wd.ID, false, true, busy); !errors.Is(err, tools.ErrSessionMismatch) {
		t.Fatalf("DeleteWorkdir(ctxB) = %v, want ErrSessionMismatch (before busy/dirty)", err)
	}

	// Owner reconnect with same ClientSessionID succeeds, and stateless empty caller (CLI/LocalAPI) succeeds.
	if err := mgr.CheckOwner(wd.ID, ownerAReconnect); err != nil {
		t.Fatalf("CheckOwner(ownerAReconnect) unexpected err: %v", err)
	}
	if err := mgr.CheckOwner(wd.ID, tools.SessionOwner{}); err != nil {
		t.Fatalf("CheckOwner(empty) unexpected err: %v", err)
	}
	if _, _, err := mgr.AddWorktree(ctxAReconnect, wd.ID, WorktreeInput{Alias: "repo-b", Repo: "dervgen/repo-b", SourceGitDir: repoB, Backend: StorageBackendSharedClone}); err != nil {
		t.Fatalf("AddWorktree(ctxAReconnect) unexpected err: %v", err)
	}

	// Reload from disk and verify owner survives restart; then verify legacy SessionID-only record also blocks ownerB.
	reloaded, err := NewWorkdirManager(layout, snaps, caps)
	if err != nil {
		t.Fatalf("reload NewWorkdirManager: %v", err)
	}
	if err := reloaded.CheckOwner(wd.ID, ownerB); !errors.Is(err, tools.ErrSessionMismatch) {
		t.Fatalf("reloaded CheckOwner(ownerB) = %v, want ErrSessionMismatch", err)
	}

	reloaded.mu.Lock()
	legacy := reloaded.workdirs[wd.ID]
	legacy.Owner = tools.SessionOwner{}
	legacy.SessionID = "gem_a"
	reloaded.workdirs[wd.ID] = legacy
	reloaded.mu.Unlock()
	if err := reloaded.CheckOwner(wd.ID, ownerB); !errors.Is(err, tools.ErrSessionMismatch) {
		t.Fatalf("legacy CheckOwner(ownerB) = %v, want ErrSessionMismatch", err)
	}
	if err := reloaded.CheckOwner(wd.ID, ownerAReconnect); err != nil {
		t.Fatalf("legacy CheckOwner(ownerAReconnect) unexpected err: %v", err)
	}

	// Host-local caller (empty context owner) can force delete cleanly.
	if _, err := reloaded.DeleteWorkdir(ctx, wd.ID, true, true, nil); err != nil {
		t.Fatalf("host-local DeleteWorkdir unexpected err: %v", err)
	}
}
