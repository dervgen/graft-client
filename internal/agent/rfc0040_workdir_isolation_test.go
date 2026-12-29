package agent

import (
	"context"
	"testing"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
)

func TestRFC0040_ListOwnedWorkdirsFailClosedOnEmptyOwner(t *testing.T) {
	dataDir := t.TempDir()
	layout, err := EnsureSandboxLayout(dataDir)
	if err != nil {
		t.Fatalf("EnsureSandboxLayout: %v", err)
	}
	snaps, err := NewHeadSnapshotStore(layout)
	if err != nil {
		t.Fatalf("NewHeadSnapshotStore: %v", err)
	}
	mgr, err := NewWorkdirManager(layout, snaps, StorageCapabilities{DefaultBackend: StorageBackendGitWorktree})
	if err != nil {
		t.Fatalf("NewWorkdirManager: %v", err)
	}
	// Keep unit test hermetic on low-disk CI/dev runners (< 10 GiB soft watermark).
	mgr.diskFreeFn = func(string) (uint64, error) { return 100 << 30, nil }

	ctx := context.Background()
	wdA, err := mgr.CreateWorkdir(ctx, CreateWorkdirRequest{
		Purpose: "secret-branch-a",
		Mode:    workspace.ModeExec,
		Owner:   tools.SessionOwner{SessionID: "mcp_sess_a"},
	})
	if err != nil {
		t.Fatalf("CreateWorkdir A: %v", err)
	}
	wdB, err := mgr.CreateWorkdir(ctx, CreateWorkdirRequest{
		Purpose: "secret-branch-b",
		Mode:    workspace.ModeExec,
		Owner:   tools.SessionOwner{SessionID: "mcp_sess_b"},
	})
	if err != nil {
		t.Fatalf("CreateWorkdir B: %v", err)
	}
	wdUnowned, err := mgr.CreateWorkdir(ctx, CreateWorkdirRequest{
		Purpose: "shared-unowned",
		Mode:    workspace.ModeRead,
	})
	if err != nil {
		t.Fatalf("CreateWorkdir unowned: %v", err)
	}

	if !mgr.IsOwnedWorkdir(wdA.ID) || !mgr.IsOwnedWorkdir(wdB.ID) {
		t.Fatal("expected wdA and wdB to report IsOwnedWorkdir=true")
	}
	if mgr.IsOwnedWorkdir(wdUnowned.ID) {
		t.Fatal("expected unowned workdir to report IsOwnedWorkdir=false")
	}
	if mgr.IsOwnedWorkdir("wd_does_not_exist") {
		t.Fatal("expected nonexistent workdir to report IsOwnedWorkdir=false")
	}

	adapter := &workdirToolsAdapter{mgr: mgr}

	// 1. Empty SessionOwner (stateless/missing header) must hide owned workdirs (fail-closed).
	rawEmpty, err := adapter.ListOwnedWorkdirs(ctx, false)
	if err != nil {
		t.Fatalf("ListOwnedWorkdirs empty: %v", err)
	}
	emptyList, ok := rawEmpty.([]WorkdirSummary)
	if !ok {
		t.Fatalf("unexpected type %T", rawEmpty)
	}
	for _, wd := range emptyList {
		if wd.ID == wdA.ID || wd.ID == wdB.ID {
			t.Fatalf("RFC-0040 violation: empty-owner ListOwnedWorkdirs leaked owned workdir %q (%s)", wd.ID, wd.Purpose)
		}
	}
	if len(emptyList) != 1 || emptyList[0].ID != wdUnowned.ID {
		t.Fatalf("expected only unowned workdir %q for empty owner, got %+v", wdUnowned.ID, emptyList)
	}

	// 2. Session A sees only wdA (plus unowned), never wdB.
	ctxA := tools.WithSessionOwner(ctx, tools.SessionOwner{SessionID: "mcp_sess_a"})
	rawA, err := adapter.ListOwnedWorkdirs(ctxA, false)
	if err != nil {
		t.Fatalf("ListOwnedWorkdirs A: %v", err)
	}
	listA := rawA.([]WorkdirSummary)
	seenA := make(map[string]bool, len(listA))
	for _, wd := range listA {
		seenA[wd.ID] = true
	}
	if !seenA[wdA.ID] || seenA[wdB.ID] {
		t.Fatalf("expected Session A to see %q and not %q, got %v", wdA.ID, wdB.ID, seenA)
	}

	// 3. ListAllActiveWorkdirs (used by list_workspaces(all=true)) returns all 3 workdirs with wdA marked is_current and placed first.
	rawAll, totalAll, truncAll, err := adapter.ListAllActiveWorkdirs(ctxA, false, "", 50)
	if err != nil {
		t.Fatalf("ListAllActiveWorkdirs: %v", err)
	}
	listAll := rawAll.([]WorkdirSummary)
	if len(listAll) != 3 || totalAll != 3 || truncAll {
		t.Fatalf("expected 3 workdirs (total=3, truncated=false) in ListAllActiveWorkdirs, got len=%d total=%d trunc=%v", len(listAll), totalAll, truncAll)
	}
	if listAll[0].ID != wdA.ID || !listAll[0].IsCurrent {
		t.Fatalf("expected Session A workdir %q first with is_current=true, got %+v", wdA.ID, listAll[0])
	}
	for _, wd := range listAll[1:] {
		if wd.IsCurrent {
			t.Fatalf("non-current workdir %q unexpectedly marked is_current=true", wd.ID)
		}
	}

	// 4. ListAllActiveWorkdirs honors limit truncation and repoFilter symmetry.
	rawLim, totalLim, truncLim, err := adapter.ListAllActiveWorkdirs(ctxA, false, "", 1)
	if err != nil {
		t.Fatalf("ListAllActiveWorkdirs limit=1: %v", err)
	}
	listLim := rawLim.([]WorkdirSummary)
	if len(listLim) != 1 || totalLim != 3 || !truncLim || listLim[0].ID != wdA.ID {
		t.Fatalf("expected limit=1 to truncate 3->1 keeping current %q, got len=%d total=%d trunc=%v items=%+v", wdA.ID, len(listLim), totalLim, truncLim, listLim)
	}
	rawRepoMiss, totalRepoMiss, truncRepoMiss, err := adapter.ListAllActiveWorkdirs(ctxA, false, "nonexistent-repo", 50)
	if err != nil {
		t.Fatalf("ListAllActiveWorkdirs repoFilter: %v", err)
	}
	if len(rawRepoMiss.([]WorkdirSummary)) != 0 || totalRepoMiss != 0 || truncRepoMiss {
		t.Fatalf("expected 0 workdirs for unmatched repoFilter, got total=%d trunc=%v", totalRepoMiss, truncRepoMiss)
	}

	// 5. Positive repoFilter match against attached worktrees & ro_mounts excludes unrelated workdirs.
	mgr.mu.Lock()
	if cur, ok := mgr.workdirs[wdA.ID]; ok {
		if cur.Worktrees == nil {
			cur.Worktrees = make(map[string]ManagedWorktree)
		}
		cur.Worktrees["alpha"] = ManagedWorktree{ID: "wt_alpha", Repo: "org/alpha-svc", Alias: "alpha"}
		mgr.workdirs[wdA.ID] = cur
	}
	if cur, ok := mgr.workdirs[wdB.ID]; ok {
		if cur.RoMounts == nil {
			cur.RoMounts = make(map[string]ManagedRoMount)
		}
		cur.RoMounts["beta"] = ManagedRoMount{Repo: "org/beta-lib", Alias: "beta"}
		mgr.workdirs[wdB.ID] = cur
	}
	mgr.mu.Unlock()

	rawAlpha, totalAlpha, truncAlpha, err := adapter.ListAllActiveWorkdirs(ctxA, false, "ALPHA", 50)
	if err != nil {
		t.Fatalf("ListAllActiveWorkdirs repo=ALPHA: %v", err)
	}
	listAlpha := rawAlpha.([]WorkdirSummary)
	if len(listAlpha) != 1 || totalAlpha != 1 || truncAlpha || listAlpha[0].ID != wdA.ID || !listAlpha[0].IsCurrent {
		t.Fatalf("expected only %q (is_current=true) for repo=ALPHA, got len=%d total=%d trunc=%v items=%+v", wdA.ID, len(listAlpha), totalAlpha, truncAlpha, listAlpha)
	}
	rawBeta, totalBeta, truncBeta, err := adapter.ListAllActiveWorkdirs(ctxA, false, "beta-lib", 50)
	if err != nil {
		t.Fatalf("ListAllActiveWorkdirs repo=beta-lib: %v", err)
	}
	listBeta := rawBeta.([]WorkdirSummary)
	if len(listBeta) != 1 || totalBeta != 1 || truncBeta || listBeta[0].ID != wdB.ID || listBeta[0].IsCurrent {
		t.Fatalf("expected only %q (is_current=false) for repo=beta-lib, got len=%d total=%d trunc=%v items=%+v", wdB.ID, len(listBeta), totalBeta, truncBeta, listBeta)
	}

	// 6. Consecutive CreateWorkdir calls under the same SessionOwner with different purposes
	// always allocate distinct isolated workdirs with zero ErrSessionMismatch.
	wdA2, err := mgr.CreateWorkdir(ctx, CreateWorkdirRequest{
		Purpose: "second-independent-task",
		Mode:    workspace.ModeExec,
		Owner:   tools.SessionOwner{SessionID: "mcp_sess_a"},
	})
	if err != nil {
		t.Fatalf("second CreateWorkdir for Session A failed: %v", err)
	}
	if wdA2.ID == wdA.ID {
		t.Fatalf("expected distinct workdir ID for second CreateWorkdir, got duplicate %q", wdA2.ID)
	}
	rawOwnedA2, err := adapter.ListOwnedWorkdirs(ctxA, false)
	if err != nil {
		t.Fatalf("ListOwnedWorkdirs after second create: %v", err)
	}
	ownedA2 := rawOwnedA2.([]WorkdirSummary)
	seenA2 := make(map[string]bool, len(ownedA2))
	for _, wd := range ownedA2 {
		seenA2[wd.ID] = true
	}
	if !seenA2[wdA.ID] || !seenA2[wdA2.ID] || seenA2[wdB.ID] {
		t.Fatalf("expected Session A to see both %q and %q (and never %q), got %v", wdA.ID, wdA2.ID, wdB.ID, seenA2)
	}
}
