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
}
