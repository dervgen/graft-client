package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestToolErrorCodesAndCallTelemetry(t *testing.T) {
	wsDir := t.TempDir()
	roDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wsDir, "dup.txt"), []byte("repeat\nrepeat\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, ".env"), []byte("SECRET=123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(roDir, "ro.txt"), []byte("read only\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:     "wt_exec",
		Repo:   "graft",
		Branch: "main",
		Root:   wsDir,
		Mode:   workspace.ModeExec,
		Kind:   workspace.KindSession,
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{
		ID:     "wt_ro",
		Repo:   "graft",
		Branch: "main",
		Root:   roDir,
		Mode:   workspace.ModeRead,
	}); err != nil {
		t.Fatal(err)
	}

	metrics := NewExecutorMetrics()
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:           reg,
		Metrics:            metrics,
		MaxMode:            workspace.ModeExec,
		MaxExecConcurrency: 2,
		AllowedCommands:    []string{"go"},
		Capabilities:       toolspec.CapabilityPolicy{},
		UnsafeNoSandbox:    true,
		IsLoopbackListen:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	if inUse, limit := execSvc.ExecSlots(); inUse != 0 || limit != 2 {
		t.Fatalf("ExecSlots = (%d, %d), want (0, 2)", inUse, limit)
	}

	ctx := context.Background()

	cases := []struct {
		name     string
		tool     string
		args     map[string]any
		wantErr  bool
		wantCode toolspec.ErrorCode
	}{
		{
			name:     "unknown tool",
			tool:     "nonexistent_tool",
			args:     map[string]any{},
			wantErr:  true,
			wantCode: toolspec.ErrCodeUnknownTool,
		},
		{
			name:     "missing workspace_id",
			tool:     "read_file",
			args:     map[string]any{"path": "dup.txt"},
			wantErr:  true,
			wantCode: toolspec.ErrCodeInvalidParams,
		},
		{
			name:     "workspace not found",
			tool:     "read_file",
			args:     map[string]any{"workspace_id": "wt_missing", "path": "dup.txt"},
			wantErr:  true,
			wantCode: toolspec.ErrCodeWSNotFound,
		},
		{
			name:     "mode denied",
			tool:     "edit_file",
			args:     map[string]any{"workspace_id": "wt_ro", "path": "ro.txt", "create_content": "x"},
			wantErr:  true,
			wantCode: toolspec.ErrCodeModeDenied,
		},
		{
			name:     "path escape",
			tool:     "read_file",
			args:     map[string]any{"workspace_id": "wt_exec", "path": "../etc/passwd"},
			wantErr:  true,
			wantCode: toolspec.ErrCodePathJail,
		},
		{
			name:     "git internal",
			tool:     "read_file",
			args:     map[string]any{"workspace_id": "wt_exec", "path": ".GIT/config"},
			wantErr:  true,
			wantCode: toolspec.ErrCodeGitInternal,
		},
		{
			name:     "sensitive path",
			tool:     "read_file",
			args:     map[string]any{"workspace_id": "wt_exec", "path": ".env"},
			wantErr:  true,
			wantCode: toolspec.ErrCodeSensitivePath,
		},
		{
			name:     "file not found",
			tool:     "read_file",
			args:     map[string]any{"workspace_id": "wt_exec", "path": "missing.go"},
			wantErr:  true,
			wantCode: toolspec.ErrCodeNotFound,
		},
		{
			name: "edit no match",
			tool: "edit_file",
			args: map[string]any{
				"workspace_id": "wt_exec",
				"path":         "dup.txt",
				"edits":        []any{map[string]any{"old_text": "absent", "new_text": "x"}},
			},
			wantErr:  true,
			wantCode: toolspec.ErrCodeEditNoMatch,
		},
		{
			name: "edit ambiguous",
			tool: "edit_file",
			args: map[string]any{
				"workspace_id": "wt_exec",
				"path":         "dup.txt",
				"edits":        []any{map[string]any{"old_text": "repeat", "new_text": "once"}},
			},
			wantErr:  true,
			wantCode: toolspec.ErrCodeEditAmbiguous,
		},
		{
			name: "command allowlist denied",
			tool: "run_check",
			args: map[string]any{
				"workspace_id": "wt_exec",
				"tool":         "ruff",
				"targets":      []any{"check"},
			},
			wantErr:  true,
			wantCode: toolspec.ErrCodeCmdAllowlist,
		},
		{
			name: "command nonzero exit",
			tool: "run_tests",
			args: map[string]any{
				"workspace_id": "wt_exec",
				"runner":       "go",
				"targets":      []any{"./nonexistent-pkg"},
			},
			wantErr:  true,
			wantCode: toolspec.ErrCodeCmdNonZeroExit,
		},
		{
			name:     "valid read",
			tool:     "read_file",
			args:     map[string]any{"workspace_id": "wt_exec", "path": "dup.txt"},
			wantErr:  false,
			wantCode: toolspec.ErrCodeOK,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := execSvc.Execute(ctx, tc.tool, tc.args, workspace.ModeExec)
			if res.IsError != tc.wantErr {
				t.Fatalf("IsError = %v, want %v (text=%s)", res.IsError, tc.wantErr, res.Text)
			}
			if res.Telemetry.ErrorCode != tc.wantCode {
				t.Fatalf("ErrorCode = %q, want %q (text=%s)", res.Telemetry.ErrorCode, tc.wantCode, res.Text)
			}
		})
	}

	// Verify workspace_context marks UntrustedWorkspace.
	ctxRes := execSvc.Execute(ctx, "workspace_context", map[string]any{"workspace_id": "wt_exec"}, workspace.ModeExec)
	if ctxRes.IsError || !ctxRes.Telemetry.UntrustedWorkspace {
		t.Fatalf("expected UntrustedWorkspace=true on workspace_context, got %+v", ctxRes.Telemetry)
	}

	// Verify read_file start_line > 1 marks Paginated=true.
	pageRes := execSvc.Execute(ctx, "read_file", map[string]any{"workspace_id": "wt_exec", "path": "dup.txt", "start_line": 2}, workspace.ModeExec)
	if pageRes.IsError || !pageRes.Telemetry.Paginated {
		t.Fatalf("expected Paginated=true when start_line > 1, got %+v", pageRes.Telemetry)
	}

	// Verify slot saturation reports E_EXEC_SLOTS_FULL cleanly when wait_seconds=0.
	for range 2 {
		if !execSvc.execSem.TryAcquire() {
			t.Fatal("failed to saturate execSem")
		}
	}
	fullRes := execSvc.Execute(ctx, "run_check", map[string]any{
		"workspace_id": "wt_exec",
		"tool":         "go",
		"targets":      []any{"version"},
		"wait_seconds": 0,
	}, workspace.ModeExec)
	execSvc.execSem.Release()
	execSvc.execSem.Release()
	if !fullRes.IsError || fullRes.Telemetry.ErrorCode != toolspec.ErrCodeExecSlotsFull {
		t.Fatalf("expected E_EXEC_SLOTS_FULL, got %+v", fullRes.Telemetry)
	}

	if got := toolspec.SecurityDenialReason(toolspec.ErrCodeBaselineImmutable); got != "baseline_immutable" {
		t.Fatalf("SecurityDenialReason(ErrCodeBaselineImmutable) = %q", got)
	}
	if got := toolspec.SecurityDenialReason(toolspec.ErrCodeSessionMismatch); got != "session_mismatch" {
		t.Fatalf("SecurityDenialReason(ErrCodeSessionMismatch) = %q", got)
	}

	// Verify MaxWorkspaceBytes rejects oversized writes and edits with E_QUOTA_EXCEEDED.
	quotaExec, err := NewExecutor(ExecutorConfig{
		Registry:          reg,
		MaxMode:           workspace.ModeExec,
		MaxWorkspaceBytes: 128,
		UnsafeNoSandbox:   true,
		IsLoopbackListen:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer quotaExec.Close()
	qRes := quotaExec.Execute(ctx, "edit_file", map[string]any{
		"workspace_id":   "wt_exec",
		"path":           "huge.txt",
		"create_content": strings.Repeat("Z", 512),
	}, workspace.ModeExec)
	if !qRes.IsError || qRes.Telemetry.ErrorCode != toolspec.ErrCodeQuotaExceeded {
		t.Fatalf("expected E_QUOTA_EXCEEDED for oversized create_content, got %+v (%s)", qRes.Telemetry, qRes.Text)
	}

	_ = time.Millisecond
}
