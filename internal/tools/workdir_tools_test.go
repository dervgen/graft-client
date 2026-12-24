package tools

import (
	"context"
	"testing"

	"github.com/dervgen/graft-common/workspace"
)

type stubWorkdirBridge struct {
	lastCreate CreateWorkdirInput
	lastAdd    AddWorktreeInput
	lastRemove RemoveWorktreeInput
	lastDelete DeleteWorkdirInput
	lastPrune  PruneWorkdirsInput
	nextErr    error
}

func (s *stubWorkdirBridge) ResolveWorkdirSandbox(string, string) (WorkdirSandboxSpec, error) {
	return WorkdirSandboxSpec{}, nil
}

func (s *stubWorkdirBridge) CreateWorkdir(_ context.Context, req CreateWorkdirInput) (any, error) {
	s.lastCreate = req
	if s.nextErr != nil {
		return nil, s.nextErr
	}
	return map[string]any{"workdir_id": "wd_test_1", "purpose": req.Purpose}, nil
}

func (s *stubWorkdirBridge) AddWorktree(_ context.Context, req AddWorktreeInput) (any, error) {
	s.lastAdd = req
	if s.nextErr != nil {
		return nil, s.nextErr
	}
	return map[string]any{"workdir_id": req.WorkdirID, "alias": req.Worktree.Alias}, nil
}

func (s *stubWorkdirBridge) RemoveWorktree(_ context.Context, req RemoveWorktreeInput) (any, error) {
	s.lastRemove = req
	if s.nextErr != nil {
		return nil, s.nextErr
	}
	return map[string]any{"removed": true, "alias": req.AliasOrID}, nil
}

func (s *stubWorkdirBridge) DeleteWorkdir(_ context.Context, req DeleteWorkdirInput) (any, error) {
	s.lastDelete = req
	if s.nextErr != nil {
		return nil, s.nextErr
	}
	return map[string]any{"deleted": true, "workdir_id": req.WorkdirID}, nil
}

func (s *stubWorkdirBridge) PruneWorkdirs(_ context.Context, req PruneWorkdirsInput) (any, error) {
	s.lastPrune = req
	if s.nextErr != nil {
		return nil, s.nextErr
	}
	return map[string]any{"scope": req.Scope, "dry_run": req.DryRun}, nil
}

func TestExecutor_WorkdirLifecycleTools(t *testing.T) {
	reg := workspace.NewRegistry()
	stub := &stubWorkdirBridge{}
	exec, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		Workdirs: stub,
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer exec.Close()

	// 1. Read-only caller is denied write-level workdir mutations.
	denied := exec.Execute(context.Background(), "create_workdir", map[string]any{"purpose": "test"}, workspace.ModeRead)
	if !denied.IsError || denied.Telemetry.ErrorCode != ErrCodeModeDenied {
		t.Fatalf("expected ErrCodeModeDenied for read ceiling, got %+v", denied.Telemetry)
	}

	// 2. create_workdir forwards purpose, session_id, pinned, and mounts.
	ctx := WithSessionOwner(context.Background(), SessionOwner{SessionID: "sess_abc"})
	res := exec.Execute(ctx, "create_workdir", map[string]any{
		"purpose":     "multi-repo-fix",
		"pinned":      true,
		"ttl_seconds": float64(3600),
		"ro_mounts":   []any{"ws_base"},
		"worktrees": []any{
			map[string]any{"source_workspace_id": "ws_app", "alias": "app", "branch": "feat/x"},
		},
	}, workspace.ModeExec)
	if res.IsError {
		t.Fatalf("create_workdir unexpected error: %s", res.Text)
	}
	if stub.lastCreate.Purpose != "multi-repo-fix" || stub.lastCreate.SessionID != "sess_abc" || !stub.lastCreate.Pinned {
		t.Fatalf("unexpected create input: %+v", stub.lastCreate)
	}
	if len(stub.lastCreate.RoMounts) != 1 || len(stub.lastCreate.Worktrees) != 1 {
		t.Fatalf("expected 1 ro_mount and 1 worktree, got %+v", stub.lastCreate)
	}

	// 3. add_worktree, remove_worktree, delete_workdir, prune_workdirs dispatch cleanly.
	if r := exec.Execute(ctx, "add_worktree", map[string]any{
		"workdir_id":          "wd_test_1",
		"source_workspace_id": "ws_lib",
		"alias":               "lib",
	}, workspace.ModeWrite); r.IsError {
		t.Fatalf("add_worktree unexpected error: %s", r.Text)
	}
	if stub.lastAdd.WorkdirID != "wd_test_1" || stub.lastAdd.Worktree.Alias != "lib" {
		t.Fatalf("unexpected add input: %+v", stub.lastAdd)
	}

	if r := exec.Execute(ctx, "remove_worktree", map[string]any{
		"workdir_id":  "wd_test_1",
		"alias":       "lib",
		"keep_branch": true,
	}, workspace.ModeWrite); r.IsError {
		t.Fatalf("remove_worktree unexpected error: %s", r.Text)
	}
	if stub.lastRemove.DeleteBranch {
		t.Fatalf("expected keep_branch=true to set DeleteBranch=false")
	}

	if r := exec.Execute(ctx, "delete_workdir", map[string]any{
		"workdir_id": "wd_test_1",
		"force":      true,
	}, workspace.ModeWrite); r.IsError {
		t.Fatalf("delete_workdir unexpected error: %s", r.Text)
	}
	if !stub.lastDelete.Force || !stub.lastDelete.DeleteBranches {
		t.Fatalf("unexpected delete input: %+v", stub.lastDelete)
	}

	if r := exec.Execute(ctx, "prune_workdirs", map[string]any{
		"scope":   "all",
		"dry_run": true,
	}, workspace.ModeWrite); r.IsError {
		t.Fatalf("prune_workdirs unexpected error: %s", r.Text)
	}
	if stub.lastPrune.Scope != "all" || !stub.lastPrune.DryRun {
		t.Fatalf("unexpected prune input: %+v", stub.lastPrune)
	}

	// 4. Bridge errors preserve RFC-0026 ErrorCode.
	stub.nextErr = &WorkdirToolError{Code: ErrCodeWorktreeDirty, Msg: "dirty files"}
	dirtyRes := exec.Execute(ctx, "delete_workdir", map[string]any{"workdir_id": "wd_test_1"}, workspace.ModeWrite)
	if !dirtyRes.IsError || dirtyRes.Telemetry.ErrorCode != ErrCodeWorktreeDirty {
		t.Fatalf("expected ErrCodeWorktreeDirty, got %+v", dirtyRes.Telemetry)
	}

	// 5. HasRunningTask reports false when idle.
	if exec.HasRunningTask("wd_test_1") {
		t.Fatalf("expected HasRunningTask=false for idle workdir")
	}
}
