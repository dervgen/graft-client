package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/workspace"
)

// TestActionAsyncHelperProcess acts as a cross-platform subprocess for workspace-less async
// run_action polling and cancellation regression tests.
func TestActionAsyncHelperProcess(t *testing.T) {
	mode := os.Getenv("ACTION_TEST_ASYNC_MODE")
	if mode == "" {
		return
	}
	switch mode {
	case "quick":
		fmt.Println("async-action-output-ok")
		os.Exit(0)
	case "sleep":
		fmt.Println("async-action-sleeping")
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
}

func TestActionWorkspaceLessAsyncPollAndCancel(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	dataDir := t.TempDir()
	wsDir := t.TempDir()
	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:   "ws-other",
		Root: wsDir,
		Repo: "github.com/example/other",
		Mode: workspace.ModeExec,
		Kind: workspace.KindSession,
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	prov := newStubActionProvider()
	prov.SetExtensions([]ActionExtensionSpec{
		{
			ID:             "quick-host-job",
			Category:       "diag",
			RiskTier:       "A",
			Network:        "host",
			Command:        exe,
			FixedArgs:      []string{"-test.run=^TestActionAsyncHelperProcess$"},
			AllowedEnvKeys: []string{"ACTION_TEST_ASYNC_MODE"},
		},
		{
			ID:             "slow-host-job",
			Category:       "diag",
			RiskTier:       "A",
			Network:        "host",
			Command:        exe,
			FixedArgs:      []string{"-test.run=^TestActionAsyncHelperProcess$"},
			AllowedEnvKeys: []string{"ACTION_TEST_ASYNC_MODE"},
		},
	})

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:        reg,
		DataDir:         dataDir,
		Actions:         prov,
		Redactor:        redact.NewRedactor(),
		MaxMode:         workspace.ModeExec,
		UnsafeNoSandbox: true,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	// 1. Start workspace-less async host action and poll via task_status without workspace_id.
	t.Setenv("ACTION_TEST_ASYNC_MODE", "quick")
	startRes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"action_id": "host:quick-host-job",
		"dry_run":   false,
		"async":     true,
	}, workspace.ModeExec)
	if startRes.IsError {
		t.Fatalf("run_action async quick failed: %s", startRes.Text)
	}
	var startPayload struct {
		TaskID string `json:"task_id"`
	}
	if err := json.Unmarshal([]byte(startRes.Text), &startPayload); err != nil || startPayload.TaskID == "" {
		t.Fatalf("missing task_id in async response: %s", startRes.Text)
	}

	// Cross-workspace isolation: polling with a different workspace_id must NOT see the workspace-less task.
	wrongWSRes := execSvc.Execute(context.Background(), "task_status", map[string]any{
		"workspace_id": "ws-other",
		"task_id":      startPayload.TaskID,
	}, workspace.ModeExec)
	if !wrongWSRes.IsError {
		t.Fatalf("expected cross-workspace task_status to fail, got: %s", wrongWSRes.Text)
	}

	// Polling without workspace_id must succeed and reach completed state.
	var lastPoll CallResult
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		lastPoll = execSvc.Execute(context.Background(), "task_status", map[string]any{
			"task_id": startPayload.TaskID,
		}, workspace.ModeExec)
		if lastPoll.IsError {
			t.Fatalf("workspace-less task_status failed: %s", lastPoll.Text)
		}
		if lastPoll.Telemetry.Engine != "action_async" {
			t.Fatalf("expected Engine=action_async, got %q", lastPoll.Telemetry.Engine)
		}
		if strings.Contains(lastPoll.Text, `"status": "completed"`) || strings.Contains(lastPoll.Text, `"status":"completed"`) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(lastPoll.Text, "async-action-output-ok") {
		t.Fatalf("expected completed output from workspace-less task_status, got: %s", lastPoll.Text)
	}

	// 2. Start long-running workspace-less async host action and cancel via task_cancel without workspace_id.
	t.Setenv("ACTION_TEST_ASYNC_MODE", "sleep")
	slowRes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"action_id": "host:slow-host-job",
		"dry_run":   false,
		"async":     true,
	}, workspace.ModeExec)
	if slowRes.IsError {
		t.Fatalf("run_action async sleep failed: %s", slowRes.Text)
	}
	var slowPayload struct {
		TaskID string `json:"task_id"`
	}
	if err := json.Unmarshal([]byte(slowRes.Text), &slowPayload); err != nil || slowPayload.TaskID == "" {
		t.Fatalf("missing task_id in slow async response: %s", slowRes.Text)
	}

	cancelRes := execSvc.Execute(context.Background(), "task_cancel", map[string]any{
		"task_id": slowPayload.TaskID,
	}, workspace.ModeExec)
	if cancelRes.IsError {
		t.Fatalf("workspace-less task_cancel failed: %s", cancelRes.Text)
	}
	if cancelRes.Telemetry.Engine != "action_async" {
		t.Fatalf("expected task_cancel Engine=action_async, got %q", cancelRes.Telemetry.Engine)
	}
}

func TestActionBwrapNonDefaultDataDirMaskAndRunCachePerms(t *testing.T) {
	// Cross-platform unit checks for actionBwrapDirContains.
	base := t.TempDir()
	nested := filepath.Join(base, "sub", "ws")
	sibling := filepath.Join(filepath.Dir(base), filepath.Base(base)+"-other")
	if !actionBwrapDirContains(base, base) {
		t.Fatal("expected dir to contain itself")
	}
	if !actionBwrapDirContains(base, nested) {
		t.Fatal("expected dir to contain nested child")
	}
	if actionBwrapDirContains(base, sibling) {
		t.Fatal("expected sibling prefix not to be treated as contained")
	}

	// Unix-only run-cache permission rejection (0755 rejected; 0700 accepted).
	if runtime.GOOS != "windows" {
		badDataDir := t.TempDir()
		badCache := filepath.Join(badDataDir, "run-cache")
		if err := os.MkdirAll(badCache, 0o755); err != nil {
			t.Fatalf("mkdir badCache: %v", err)
		}
		if err := os.Chmod(badCache, 0o755); err != nil {
			t.Fatalf("chmod badCache: %v", err)
		}
		if _, _, err := stageVerifiedScriptInRunCache(badDataDir, strings.Repeat("a", 64), []byte("#!/bin/sh\necho ok\n")); err == nil || !strings.Contains(err.Error(), "too permissive") {
			t.Fatalf("expected 0755 run-cache rejection, got err=%v", err)
		}
	}

	// Linux-only offline bwrap non-default DataDir masking order verification.
	if runtime.GOOS == "linux" {
		origLookPath := actionLookPath
		actionLookPath = func(file string) (string, error) {
			if file == "bwrap" {
				return "/usr/bin/bwrap", nil
			}
			return origLookPath(file)
		}
		defer func() { actionLookPath = origLookPath }()

		customDataDir := t.TempDir()
		workDir := t.TempDir()
		runCacheDir := filepath.Join(customDataDir, "run-cache")
		if err := os.MkdirAll(runCacheDir, 0o700); err != nil {
			t.Fatalf("mkdir run-cache: %v", err)
		}

		cmd, engine, err := buildActionExecCommand(context.Background(), actionExecSpec{
			ActionID:    "repo:offline-test",
			WorkDir:     workDir,
			DataDir:     customDataDir,
			RunCacheDir: runCacheDir,
			Network:     "offline",
			Argv:        []string{"/bin/sh", filepath.Join(runCacheDir, "deadbeef")},
		}, []string{"PATH=/usr/bin:/bin"}, false)
		if err != nil {
			t.Fatalf("buildActionExecCommand: %v", err)
		}
		if engine != "action_bwrap_offline" {
			t.Fatalf("engine = %q, want action_bwrap_offline", engine)
		}

		findPair := func(flag, val string) int {
			for i := 0; i+1 < len(cmd.Args); i++ {
				if cmd.Args[i] == flag && cmd.Args[i+1] == val {
					return i
				}
			}
			return -1
		}
		tmpfsIdx := findPair("--tmpfs", customDataDir)
		bindIdx := findPair("--bind", workDir)
		roBindIdx := findPair("--ro-bind", runCacheDir)
		if tmpfsIdx < 0 || bindIdx < 0 || roBindIdx < 0 {
			t.Fatalf("expected --tmpfs %s, --bind %s, --ro-bind %s in args: %v", customDataDir, workDir, runCacheDir, cmd.Args)
		}
		if tmpfsIdx >= bindIdx || tmpfsIdx >= roBindIdx {
			t.Fatalf("expected --tmpfs DataDir (%d) before --bind WorkDir (%d) and --ro-bind RunCacheDir (%d): %v", tmpfsIdx, bindIdx, roBindIdx, cmd.Args)
		}

		// When DataDir contains WorkDir, --tmpfs DataDir must NOT be emitted.
		nestedWorkDir := filepath.Join(customDataDir, "workspaces", "ws1")
		if err := os.MkdirAll(nestedWorkDir, 0o755); err != nil {
			t.Fatalf("mkdir nestedWorkDir: %v", err)
		}
		cmd2, _, err := buildActionExecCommand(context.Background(), actionExecSpec{
			ActionID: "repo:nested-test",
			WorkDir:  nestedWorkDir,
			DataDir:  customDataDir,
			Network:  "offline",
			Argv:     []string{"/bin/echo", "hi"},
		}, []string{"PATH=/usr/bin:/bin"}, false)
		if err != nil {
			t.Fatalf("buildActionExecCommand nested: %v", err)
		}
		if slices.Contains(cmd2.Args, customDataDir) {
			for i := 0; i+1 < len(cmd2.Args); i++ {
				if cmd2.Args[i] == "--tmpfs" && cmd2.Args[i+1] == customDataDir {
					t.Fatalf("DataDir containing WorkDir must not be masked with --tmpfs: %v", cmd2.Args)
				}
			}
		}
	}
}
