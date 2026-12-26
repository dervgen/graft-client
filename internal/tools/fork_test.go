package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

type stubForker struct {
	fn func(ctx context.Context, req ForkRequest) (workspace.Workspace, error)
}

func (s stubForker) ForkWorkspace(ctx context.Context, req ForkRequest) (workspace.Workspace, error) {
	return s.fn(ctx, req)
}

func TestListWorkspacesHidesSessionAndImmutableBaselineGuard(t *testing.T) {
	baseDir := t.TempDir()
	sessDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:        "wt_base",
		Repo:      "graft",
		Branch:    "main",
		Root:      baseDir,
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindBaseline,
		Immutable: true,
		Purpose:   "shared baseline",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_secret_sess_1a2b3c4d",
		Repo:      "graft",
		Branch:    "main",
		Root:      sessDir,
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindSession,
		ParentID:  "wt_base",
		Purpose:   "private chat task",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:         reg,
		MaxMode:          workspace.ModeExec,
		Capabilities:     toolspec.CapabilityPolicy{AllowMCPFork: true},
		UnsafeNoSandbox:  true,
		IsLoopbackListen: true,
		Forker: stubForker{fn: func(_ context.Context, req ForkRequest) (workspace.Workspace, error) {
			if req.SourceWorkspaceID == "wt_ro" && req.Mode == workspace.ModeExec {
				return workspace.Workspace{}, fmt.Errorf("%w: cannot upgrade read source", ErrForkModeDenied)
			}
			if req.Purpose == "quota-full" {
				return workspace.Workspace{}, fmt.Errorf("%w: limit reached", ErrForkQuotaExceeded)
			}
			if req.Purpose == "busy-src" {
				return workspace.Workspace{}, fmt.Errorf("%w: task_abc active", ErrForkBusy)
			}
			ws := workspace.Workspace{
				ID:       "ws_forked_1234abcd",
				Repo:     "graft",
				Branch:   "main",
				Root:     sessDir,
				Mode:     workspace.ModeExec,
				Kind:     workspace.KindSession,
				ParentID: req.SourceWorkspaceID,
				Purpose:  req.Purpose,
			}
			_ = reg.Register(ws)
			return ws, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	ctx := context.Background()

	// 1. list_workspaces shows only baseline workspaces and hides session IDs.
	listRes := execSvc.Execute(ctx, "list_workspaces", nil, workspace.ModeExec)
	if listRes.IsError {
		t.Fatalf("list_workspaces failed: %s", listRes.Text)
	}
	if !strings.Contains(listRes.Text, "wt_base") {
		t.Fatalf("list_workspaces missing baseline: %s", listRes.Text)
	}
	if strings.Contains(listRes.Text, "ws_secret_sess_1a2b3c4d") || strings.Contains(listRes.Text, "private chat task") {
		t.Fatalf("list_workspaces leaked session workspace: %s", listRes.Text)
	}
	var listPayload struct {
		Count              int `json:"count"`
		ActiveSessionCount int `json:"active_session_count"`
	}
	if err := json.Unmarshal([]byte(listRes.Text), &listPayload); err != nil {
		t.Fatal(err)
	}
	if listPayload.Count != 1 || listPayload.ActiveSessionCount != 1 {
		t.Fatalf("unexpected list_workspaces counts: %+v", listPayload)
	}

	// 2. Immutable baseline allows read_file but blocks edit_file and run_command(run).
	readRes := execSvc.Execute(ctx, "read_file", map[string]any{"workspace_id": "wt_base", "path": "main.go"}, workspace.ModeExec)
	if readRes.IsError {
		t.Fatalf("read_file on immutable baseline failed: %s", readRes.Text)
	}
	editRes := execSvc.Execute(ctx, "edit_file", map[string]any{
		"workspace_id":   "wt_base",
		"path":           "new.txt",
		"create_content": "nope",
	}, workspace.ModeExec)
	if !editRes.IsError || editRes.Telemetry.ErrorCode != toolspec.ErrCodeBaselineImmutable {
		t.Fatalf("expected E_BASELINE_IMMUTABLE on edit_file, got isErr=%v code=%s text=%s", editRes.IsError, editRes.Telemetry.ErrorCode, editRes.Text)
	}
	runRes := execSvc.Execute(ctx, "run_check", map[string]any{
		"workspace_id": "wt_base",
		"tool":         "go",
		"targets":      []any{"version"},
	}, workspace.ModeExec)
	if !runRes.IsError || runRes.Telemetry.ErrorCode != toolspec.ErrCodeBaselineImmutable {
		t.Fatalf("expected E_BASELINE_IMMUTABLE on run_check, got isErr=%v code=%s text=%s", runRes.IsError, runRes.Telemetry.ErrorCode, runRes.Text)
	}

	// 3. fork_workspace validates args and translates error codes cleanly.
	missingPurpose := execSvc.Execute(ctx, "fork_workspace", map[string]any{"source_workspace_id": "wt_base"}, workspace.ModeExec)
	if !missingPurpose.IsError || missingPurpose.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams {
		t.Fatalf("expected E_INVALID_PARAMS for missing purpose, got %+v", missingPurpose)
	}
	deniedRes := execSvc.Execute(ctx, "fork_workspace", map[string]any{
		"source_workspace_id": "wt_ro",
		"purpose":             "try escalate",
		"mode":                "exec",
	}, workspace.ModeExec)
	if !deniedRes.IsError || deniedRes.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied {
		t.Fatalf("expected E_MODE_DENIED for escalation, got %+v", deniedRes)
	}
	quotaRes := execSvc.Execute(ctx, "fork_workspace", map[string]any{
		"source_workspace_id": "wt_base",
		"purpose":             "quota-full",
	}, workspace.ModeExec)
	if !quotaRes.IsError || quotaRes.Telemetry.ErrorCode != toolspec.ErrCodeQuotaExceeded {
		t.Fatalf("expected E_QUOTA_EXCEEDED, got %+v", quotaRes)
	}
	busyRes := execSvc.Execute(ctx, "fork_workspace", map[string]any{
		"source_workspace_id": "wt_base",
		"purpose":             "busy-src",
	}, workspace.ModeExec)
	if !busyRes.IsError || busyRes.Telemetry.ErrorCode != toolspec.ErrCodeBusyTask {
		t.Fatalf("expected E_BUSY_TASK, got %+v", busyRes)
	}

	okRes := execSvc.Execute(ctx, "fork_workspace", map[string]any{
		"source_workspace_id": "wt_base",
		"purpose":             "fix oauth",
	}, workspace.ModeExec)
	if okRes.IsError || !strings.Contains(okRes.Text, "ws_forked_1234abcd") {
		t.Fatalf("expected successful fork_workspace, got isErr=%v text=%s", okRes.IsError, okRes.Text)
	}

	// 4. DisableMCPFork blocks fork_workspace cleanly.
	noForkExec, err := NewExecutor(ExecutorConfig{
		Registry:     reg,
		MaxMode:      workspace.ModeExec,
		Capabilities: toolspec.CapabilityPolicy{AllowMCPFork: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer noForkExec.Close()
	disabledRes := noForkExec.Execute(ctx, "fork_workspace", map[string]any{
		"source_workspace_id": "wt_base",
		"purpose":             "blocked",
	}, workspace.ModeExec)
	if !disabledRes.IsError || disabledRes.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied {
		t.Fatalf("expected E_MODE_DENIED when DisableMCPFork=true, got %+v", disabledRes)
	}
}

func TestBaselineKindAlwaysEnforcesReadOnlyHead(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "README.md"), []byte("head\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:        "wt_kind_base",
		Repo:      "demo",
		Branch:    "main",
		Root:      baseDir,
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindBaseline,
		Immutable: false, // Even if Immutable is false, KindBaseline must stay read-only.
	}); err != nil {
		t.Fatal(err)
	}
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	// Read-only tools work directly on baseline HEAD.
	if readRes := execSvc.Execute(ctx, "read_file", map[string]any{
		"workspace_id": "wt_kind_base",
		"path":         "README.md",
	}, workspace.ModeExec); readRes.IsError {
		t.Fatalf("read_file on KindBaseline failed: %s", readRes.Text)
	}

	// Mutating tools fail closed with ErrCodeBaselineImmutable.
	if editRes := execSvc.Execute(ctx, "edit_file", map[string]any{
		"workspace_id":   "wt_kind_base",
		"path":           "README.md",
		"create_content": "mutated",
	}, workspace.ModeExec); !editRes.IsError || editRes.Telemetry.ErrorCode != toolspec.ErrCodeBaselineImmutable {
		t.Fatalf("expected ErrCodeBaselineImmutable on edit_file, got %+v", editRes)
	}
	if testRes := execSvc.Execute(ctx, "run_tests", map[string]any{
		"workspace_id": "wt_kind_base",
	}, workspace.ModeExec); !testRes.IsError || testRes.Telemetry.ErrorCode != toolspec.ErrCodeBaselineImmutable {
		t.Fatalf("expected ErrCodeBaselineImmutable on run_tests, got %+v", testRes)
	}
}
