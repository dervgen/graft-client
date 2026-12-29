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
}
