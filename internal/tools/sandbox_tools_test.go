package tools

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

type fakeSandboxBridge struct {
	maxWS        int
	lastList     SandboxListRequest
	lastCleanup  SandboxCleanupRequest
	lastPinID    string
	lastPinVal   bool
	lastTTLID    string
	lastTTL      time.Duration
	lastLimits   SandboxLimitsPatch
	lastPurgeDry bool
}

func (f *fakeSandboxBridge) Status(_ context.Context) (any, error) {
	return map[string]any{"workspaces_active": 3, "max_workspaces": f.maxWS}, nil
}

func (f *fakeSandboxBridge) List(_ context.Context, req SandboxListRequest) (any, error) {
	f.lastList = req
	return map[string]any{"workspaces": []any{}, "count": 0, "max_workspaces": f.maxWS}, nil
}

func (f *fakeSandboxBridge) Cleanup(_ context.Context, req SandboxCleanupRequest) (any, error) {
	f.lastCleanup = req
	return map[string]any{"scope": req.Scope, "removed_workspaces": req.WorkspaceIDs, "dry_run": req.DryRun}, nil
}

func (f *fakeSandboxBridge) SetPinned(_ context.Context, targetID string, pinned bool) (any, error) {
	f.lastPinID = targetID
	f.lastPinVal = pinned
	return map[string]any{"workspace_id": targetID, "pinned": pinned}, nil
}

func (f *fakeSandboxBridge) ExtendTTL(_ context.Context, targetID string, ttl time.Duration) (any, error) {
	f.lastTTLID = targetID
	f.lastTTL = ttl
	return map[string]any{"workspace_id": targetID, "ttl_seconds": int(ttl.Seconds())}, nil
}

func (f *fakeSandboxBridge) GetLimits(_ context.Context) (any, error) {
	return map[string]any{"limits": map[string]any{"max_workspaces": f.maxWS}}, nil
}

func (f *fakeSandboxBridge) SetLimits(_ context.Context, patch SandboxLimitsPatch) (any, error) {
	f.lastLimits = patch
	if patch.MaxWorkspaces != nil && !patch.DryRun {
		f.maxWS = *patch.MaxWorkspaces
	}
	return map[string]any{"updated": !patch.DryRun, "max_workspaces": f.maxWS}, nil
}

func (f *fakeSandboxBridge) ListTrash(_ context.Context) (any, error) {
	return map[string]any{"files": []any{}, "count": 0}, nil
}

func (f *fakeSandboxBridge) PurgeTrash(_ context.Context, dryRun bool) (any, error) {
	f.lastPurgeDry = dryRun
	return map[string]any{"purged_files": []string{}, "dry_run": dryRun}, nil
}

func (f *fakeSandboxBridge) MaxWorkspaces() int {
	return f.maxWS
}

func TestSandboxManageMCPDispatchAndModeGuardrails(t *testing.T) {
	ctx := context.Background()
	reg := workspace.NewRegistry()
	sb := &fakeSandboxBridge{maxWS: 128}
	exec, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		Sandbox:  sb,
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Close()

	// Read-only actions succeed in ModeRead.
	for _, action := range []string{"status", "list", "get_limits", "list_trash"} {
		res := exec.Execute(ctx, "sandbox_manage", map[string]any{"action": action}, workspace.ModeRead)
		if res.IsError {
			t.Fatalf("sandbox_manage(%s) failed in ModeRead: %s", action, res.Text)
		}
	}

	// Mutating actions fail closed with E_MODE_DENIED in ModeRead.
	for _, args := range []map[string]any{
		{"action": "cleanup", "scope": "auto"},
		{"action": "delete", "workspace_id": "ws_abc123"},
		{"action": "pin", "workspace_id": "ws_abc123"},
		{"action": "unpin", "workspace_id": "ws_abc123"},
		{"action": "extend_ttl", "workspace_id": "ws_abc123", "ttl_hours": float64(24)},
		{"action": "gc_now"},
		{"action": "set_limits", "max_workspaces": float64(192)},
		{"action": "purge_trash"},
	} {
		res := exec.Execute(ctx, "sandbox_manage", args, workspace.ModeRead)
		if !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied {
			t.Fatalf("expected E_MODE_DENIED for %v in ModeRead, got isErr=%v code=%s text=%s", args["action"], res.IsError, res.Telemetry.ErrorCode, res.Text)
		}
	}

	// Valid write-mode operations.
	res := exec.Execute(ctx, "sandbox_manage", map[string]any{
		"action":                   "set_limits",
		"max_workspaces":           float64(256),
		"auto_gc_interval_minutes": float64(5),
		"auto_cleanup_merged_pr":   true,
	}, workspace.ModeWrite)
	if res.IsError {
		t.Fatalf("set_limits failed: %s", res.Text)
	}
	if sb.lastLimits.MaxWorkspaces == nil || *sb.lastLimits.MaxWorkspaces != 256 {
		t.Fatalf("expected MaxWorkspaces=256, got %+v", sb.lastLimits)
	}

	// Bounds check fails closed.
	badRes := exec.Execute(ctx, "sandbox_manage", map[string]any{
		"action":         "set_limits",
		"max_workspaces": float64(999),
	}, workspace.ModeWrite)
	if !badRes.IsError || badRes.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams {
		t.Fatalf("expected E_INVALID_PARAMS for max_workspaces=999, got %+v", badRes)
	}

	// list_workspaces surfaces workspace_limit.
	lwRes := exec.Execute(ctx, "list_workspaces", map[string]any{}, workspace.ModeRead)
	if lwRes.IsError {
		t.Fatalf("list_workspaces failed: %s", lwRes.Text)
	}
	var lwPayload map[string]any
	if err := json.Unmarshal([]byte(lwRes.Text), &lwPayload); err != nil {
		t.Fatal(err)
	}
	if got, _ := lwPayload["workspace_limit"].(float64); int(got) != 256 {
		t.Fatalf("list_workspaces workspace_limit = %v, want 256", lwPayload["workspace_limit"])
	}
}
