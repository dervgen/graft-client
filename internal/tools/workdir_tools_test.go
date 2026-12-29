package tools

import (
	"context"
	"testing"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

type stubWorkdirBridge struct {
	lastCreate CreateWorkdirInput
	lastAdd    AddWorktreeInput
	lastRemove RemoveWorktreeInput
	lastDelete DeleteWorkdirInput
	lastPrune  PruneWorkdirsInput
	accessErr  error
	resolveErr error
	nextErr    error
}

func (s *stubWorkdirBridge) CheckWorkdirAccess(context.Context, string) error {
	return s.accessErr
}

func (s *stubWorkdirBridge) ResolveWorkdirSandbox(string, string) (WorkdirSandboxSpec, error) {
	if s.resolveErr != nil {
		return WorkdirSandboxSpec{}, s.resolveErr
	}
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
	if !denied.IsError || denied.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied {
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
	stub.nextErr = &WorkdirToolError{Code: toolspec.ErrCodeWorktreeDirty, Msg: "dirty files"}
	dirtyRes := exec.Execute(ctx, "delete_workdir", map[string]any{"workdir_id": "wd_test_1"}, workspace.ModeWrite)
	if !dirtyRes.IsError || dirtyRes.Telemetry.ErrorCode != toolspec.ErrCodeWorktreeDirty {
		t.Fatalf("expected ErrCodeWorktreeDirty, got %+v", dirtyRes.Telemetry)
	}

	// 5. HasRunningTask reports false when idle.
	if exec.HasRunningTask("wd_test_1") {
		t.Fatalf("expected HasRunningTask=false for idle workdir")
	}

	// 6. Spoofed args["session_id"] must NOT override authoritative context SessionOwner.
	stub.nextErr = nil
	spoofRes := exec.Execute(ctx, "create_workdir", map[string]any{
		"purpose":    "spoof-check",
		"session_id": "victim_session",
	}, workspace.ModeWrite)
	if spoofRes.IsError {
		t.Fatalf("create_workdir spoof-check unexpected error: %s", spoofRes.Text)
	}
	if stub.lastCreate.SessionID != "sess_abc" || stub.lastCreate.Owner.SessionID != "sess_abc" {
		t.Fatalf("expected context owner sess_abc to prevail over spoofed session_id, got %+v", stub.lastCreate)
	}

	// 7. Stateless create_workdir retains optional legacy session_id fallback only when ctx owner is empty.
	if r := exec.Execute(context.Background(), "create_workdir", map[string]any{
		"purpose":    "legacy-stateless",
		"session_id": "legacy_id",
	}, workspace.ModeWrite); r.IsError {
		t.Fatalf("create_workdir legacy-stateless error: %s", r.Text)
	}
	if stub.lastCreate.SessionID != "legacy_id" || !stub.lastCreate.Owner.IsEmpty() {
		t.Fatalf("unexpected legacy fallback input: %+v", stub.lastCreate)
	}

	// 8. reserveRunCommandTask enforces CheckWorkdirAccess and preserves E_WORKDIR_NOT_FOUND.
	wsRoot := t.TempDir()
	if err := reg.Register(workspace.Workspace{
		ID:     "ws_wd_exec",
		Repo:   "demo",
		Branch: "main",
		Root:   wsRoot,
		Mode:   workspace.ModeExec,
		Kind:   workspace.KindSession,
	}); err != nil {
		t.Fatalf("register workspace: %v", err)
	}
	stub.accessErr = &WorkdirToolError{Code: toolspec.ErrCodeSessionMismatch, Msg: "owned by another session"}
	if _, errRes, ok := exec.reserveRunCommandTask(ctx, "ws_wd_exec", map[string]any{"workdir_id": "wd_foreign"}, []string{"echo", "hi"}, workspace.ModeExec, 0, 5, time.Now().Add(time.Second), time.Now().Add(time.Second)); ok || !errRes.IsError || errRes.Telemetry.ErrorCode != toolspec.ErrCodeSessionMismatch {
		t.Fatalf("expected E_SESSION_MISMATCH from reserveRunCommandTask, got ok=%v res=%+v", ok, errRes.Telemetry)
	}
	stub.accessErr = nil
	stub.resolveErr = &WorkdirToolError{Code: toolspec.ErrCodeWorkdirNotFound, Msg: "workdir missing"}
	if _, errRes, ok := exec.reserveRunCommandTask(ctx, "ws_wd_exec", map[string]any{"workdir_id": "wd_missing"}, []string{"echo", "hi"}, workspace.ModeExec, 0, 5, time.Now().Add(time.Second), time.Now().Add(time.Second)); ok || !errRes.IsError || errRes.Telemetry.ErrorCode != toolspec.ErrCodeWorkdirNotFound {
		t.Fatalf("expected E_WORKDIR_NOT_FOUND from reserveRunCommandTask, got ok=%v res=%+v", ok, errRes.Telemetry)
	}

	// 9. Canonical graft-common v0.7.3 parameter aliases (ttl, storage_backend, repo, merged_only).
	stub.resolveErr = nil
	if r := exec.Execute(ctx, "create_workdir", map[string]any{
		"purpose": "canonical-aliases",
		"ttl":     "2h",
		"worktrees": []any{
			map[string]any{"repo": "dervgen/app", "storage_backend": "git_worktree"},
		},
	}, workspace.ModeWrite); r.IsError {
		t.Fatalf("create_workdir canonical aliases error: %s", r.Text)
	}
	if stub.lastCreate.TTL != 2*time.Hour || len(stub.lastCreate.Worktrees) != 1 || stub.lastCreate.Worktrees[0].Backend != "git_worktree" {
		t.Fatalf("unexpected canonical create input: %+v", stub.lastCreate)
	}
	if r := exec.Execute(ctx, "add_worktree", map[string]any{
		"workdir_id":      "wd_test_1",
		"repo":            "dervgen/lib",
		"storage_backend": "shared_clone",
	}, workspace.ModeWrite); r.IsError {
		t.Fatalf("add_worktree canonical alias error: %s", r.Text)
	}
	if stub.lastAdd.Worktree.Backend != "shared_clone" {
		t.Fatalf("expected storage_backend=shared_clone, got %+v", stub.lastAdd.Worktree)
	}
	if r := exec.Execute(ctx, "remove_worktree", map[string]any{
		"workdir_id": "wd_test_1",
		"repo":       "lib",
	}, workspace.ModeWrite); r.IsError {
		t.Fatalf("remove_worktree repo alias error: %s", r.Text)
	}
	if stub.lastRemove.AliasOrID != "lib" {
		t.Fatalf("expected remove_worktree repo alias mapped to lib, got %+v", stub.lastRemove)
	}
	if r := exec.Execute(ctx, "prune_workdirs", map[string]any{
		"merged_only": true,
		"dry_run":     true,
	}, workspace.ModeWrite); r.IsError {
		t.Fatalf("prune_workdirs merged_only alias error: %s", r.Text)
	}
	if stub.lastPrune.Scope != "merged" || !stub.lastPrune.DryRun {
		t.Fatalf("expected prune scope=merged dry_run=true, got %+v", stub.lastPrune)
	}

	// 10. create_workdir ro_mounts parses optional '<workspace_id>:<alias>' syntax and rejects malformed colons.
	if r := exec.Execute(ctx, "create_workdir", map[string]any{
		"purpose":   "ro-mount-alias",
		"ro_mounts": []any{"ws_base", "ws_graft_common:graft-common"},
	}, workspace.ModeWrite); r.IsError {
		t.Fatalf("create_workdir ro_mounts alias error: %s", r.Text)
	}
	if len(stub.lastCreate.RoMounts) != 2 ||
		stub.lastCreate.RoMounts[0].SourceWorkspaceID != "ws_base" || stub.lastCreate.RoMounts[0].Alias != "" ||
		stub.lastCreate.RoMounts[1].SourceWorkspaceID != "ws_graft_common" || stub.lastCreate.RoMounts[1].Alias != "graft-common" {
		t.Fatalf("unexpected parsed ro_mounts: %+v", stub.lastCreate.RoMounts)
	}
	for _, bad := range []string{":alias", "ws_base:", "ws_base:a:b"} {
		if r := exec.Execute(ctx, "create_workdir", map[string]any{
			"purpose":   "ro-mount-bad",
			"ro_mounts": []any{bad},
		}, workspace.ModeWrite); !r.IsError {
			t.Fatalf("expected error for malformed ro_mounts entry %q, got ok", bad)
		}
	}

	// 11. RFC-0041: create_workdir and add_worktree forward ref and fetch parameters cleanly.
	if r := exec.Execute(ctx, "create_workdir", map[string]any{
		"purpose": "rfc0041-ref-fetch",
		"ro_mounts": []any{
			map[string]any{"repo": "dervgen/common", "ref": "HEAD", "fetch": true},
		},
		"worktrees": []any{
			map[string]any{"repo": "dervgen/app", "ref": "origin/main", "fetch": true},
		},
	}, workspace.ModeWrite); r.IsError {
		t.Fatalf("create_workdir ref/fetch error: %s", r.Text)
	}
	if len(stub.lastCreate.RoMounts) != 1 || stub.lastCreate.RoMounts[0].Ref != "HEAD" || !stub.lastCreate.RoMounts[0].Fetch {
		t.Fatalf("expected ro_mounts ref/fetch forwarded, got %+v", stub.lastCreate.RoMounts)
	}
	if len(stub.lastCreate.Worktrees) != 1 || stub.lastCreate.Worktrees[0].Ref != "origin/main" || !stub.lastCreate.Worktrees[0].Fetch {
		t.Fatalf("expected worktrees ref/fetch forwarded, got %+v", stub.lastCreate.Worktrees)
	}
	if r := exec.Execute(ctx, "add_worktree", map[string]any{
		"workdir_id": "wd_test_1",
		"repo":       "dervgen/lib",
		"ref":        "HEAD",
		"fetch":      true,
	}, workspace.ModeWrite); r.IsError {
		t.Fatalf("add_worktree ref/fetch error: %s", r.Text)
	}
	if stub.lastAdd.Worktree.Ref != "HEAD" || !stub.lastAdd.Worktree.Fetch {
		t.Fatalf("expected add_worktree ref/fetch forwarded, got %+v", stub.lastAdd.Worktree)
	}
	if r := exec.Execute(ctx, "add_worktree", map[string]any{
		"workdir_id": "wd_test_1",
		"repo":       "dervgen/lib",
		"fetch":      "not-a-bool",
	}, workspace.ModeWrite); !r.IsError {
		t.Fatalf("expected error for non-boolean fetch in add_worktree")
	}
}
