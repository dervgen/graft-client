package tools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func newTestSemanticExecutor(t *testing.T, caps toolspec.CapabilityPolicy, custom []CustomCommandSpec) (*Executor, string, string) {
	t.Helper()
	reg := workspace.NewRegistry()
	now := time.Now().UTC()
	wsDir := t.TempDir()
	baseDir := t.TempDir()
	for _, ws := range []workspace.Workspace{
		{ID: "ws_dev", Repo: "demo", Branch: "feat/x", Root: wsDir, Mode: workspace.ModeExec, Kind: workspace.KindSession, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		{ID: "ws_base", Repo: "demo", Branch: "main", Root: baseDir, Mode: workspace.ModeExec, Kind: workspace.KindBaseline, Immutable: true, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		{ID: "ws_read", Repo: "demo", Branch: "main", Root: baseDir, Mode: workspace.ModeRead, Kind: workspace.KindSession, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
	} {
		if err := reg.Register(ws); err != nil {
			t.Fatalf("register %s: %v", ws.ID, err)
		}
	}
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:         reg,
		MaxMode:          workspace.ModeExec,
		Capabilities:     caps,
		CustomCommands:   custom,
		UnsafeNoSandbox:  true,
		IsLoopbackListen: true,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	t.Cleanup(execSvc.Close)
	return execSvc, wsDir, baseDir
}

func TestInspectFileActionsAndSecurity(t *testing.T) {
	execSvc, wsDir, _ := newTestSemanticExecutor(t, toolspec.CapabilityPolicy{}, nil)
	sample := "alpha beta\ngamma delta\n"
	if err := os.WriteFile(filepath.Join(wsDir, "a.txt"), []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "b.txt"), []byte("alpha beta\ngamma changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "pkg.json"), []byte(`{"scripts":{"test":"vitest"},"items":[{"name":"first"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "cfg.yaml"), []byte("server:\n  port: 8080\ntags:\n  - alpha\n  - beta\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, ".env"), []byte("SECRET=123\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// stat
	statRes := execSvc.Execute(context.Background(), "inspect_file", map[string]any{
		"workspace_id": "ws_dev", "action": "stat", "path": "a.txt",
	}, workspace.ModeRead)
	if statRes.IsError || !strings.Contains(statRes.Text, `"kind": "file"`) {
		t.Fatalf("stat failed: %+v", statRes)
	}

	// wc
	wcRes := execSvc.Execute(context.Background(), "inspect_file", map[string]any{
		"workspace_id": "ws_dev", "action": "wc", "path": "a.txt",
	}, workspace.ModeRead)
	if wcRes.IsError {
		t.Fatalf("wc failed: %+v", wcRes)
	}
	var wcDoc map[string]any
	if err := json.Unmarshal([]byte(wcRes.Text), &wcDoc); err != nil {
		t.Fatal(err)
	}
	if wcDoc["lines"] != float64(2) || wcDoc["words"] != float64(4) {
		t.Fatalf("unexpected wc doc: %+v", wcDoc)
	}

	// sha256
	sum := sha256.Sum256([]byte(sample))
	wantHex := hex.EncodeToString(sum[:])
	shaRes := execSvc.Execute(context.Background(), "inspect_file", map[string]any{
		"workspace_id": "ws_dev", "action": "sha256", "path": "a.txt",
	}, workspace.ModeRead)
	if shaRes.IsError || !strings.Contains(shaRes.Text, wantHex) {
		t.Fatalf("sha256 failed (want %s): %+v", wantHex, shaRes)
	}

	// diff_files
	diffRes := execSvc.Execute(context.Background(), "inspect_file", map[string]any{
		"workspace_id": "ws_dev", "action": "diff_files", "path": "a.txt", "compare_path": "b.txt",
	}, workspace.ModeRead)
	if diffRes.IsError || !strings.Contains(diffRes.Text, "-gamma delta") || !strings.Contains(diffRes.Text, "+gamma changed") {
		t.Fatalf("diff_files unexpected: %+v", diffRes)
	}

	// json_query
	jqRes := execSvc.Execute(context.Background(), "inspect_file", map[string]any{
		"workspace_id": "ws_dev", "action": "json_query", "path": "pkg.json", "query": "items[0].name",
	}, workspace.ModeRead)
	if jqRes.IsError || !strings.Contains(jqRes.Text, `"first"`) {
		t.Fatalf("json_query failed: %+v", jqRes)
	}

	// yaml_query
	yqRes := execSvc.Execute(context.Background(), "inspect_file", map[string]any{
		"workspace_id": "ws_dev", "action": "yaml_query", "path": "cfg.yaml", "query": "server.port",
	}, workspace.ModeRead)
	if yqRes.IsError || !strings.Contains(yqRes.Text, `8080`) {
		t.Fatalf("yaml_query failed: %+v", yqRes)
	}

	// sensitive path rejected
	secRes := execSvc.Execute(context.Background(), "inspect_file", map[string]any{
		"workspace_id": "ws_dev", "action": "stat", "path": ".env",
	}, workspace.ModeRead)
	if !secRes.IsError || secRes.Telemetry.ErrorCode != toolspec.ErrCodeSensitivePath {
		t.Fatalf("expected E_SENSITIVE_PATH, got %+v", secRes)
	}
}

func TestLegacyRunCommandHiddenAndSemanticGuards(t *testing.T) {
	execSvc, wsDir, _ := newTestSemanticExecutor(t, toolspec.CapabilityPolicy{}, []CustomCommandSpec{
		{Name: "custom-lint", Categories: []CommandCategory{CategoryCheck}, RiskTier: "B"},
	})
	if err := os.WriteFile(filepath.Join(wsDir, "justfile"), []byte("check:\n\t@echo ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "package.json"), []byte(`{"scripts":{"lint":"eslint ."}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Generic run_command fails closed by default.
	legacyRes := execSvc.Execute(context.Background(), "run_command", map[string]any{
		"workspace_id": "ws_dev", "argv": []string{"go", "version"},
	}, workspace.ModeExec)
	if !legacyRes.IsError || legacyRes.Telemetry.ErrorCode != toolspec.ErrCodeUnknownTool {
		t.Fatalf("expected E_UNKNOWN_TOOL for disabled run_command, got %+v", legacyRes)
	}

	// Immutable baseline blocks semantic mutating/exec tools.
	for _, toolName := range []string{"run_tests", "run_check", "format_code", "build_project", "run_recipe", "manage_deps", "run_custom"} {
		args := map[string]any{"workspace_id": "ws_base"}
		switch toolName {
		case "run_recipe":
			args["runner"] = "just"
			args["recipe"] = "check"
		case "manage_deps":
			args["action"] = "verify"
		case "run_custom":
			args["name"] = "custom-lint"
		}
		res := execSvc.Execute(context.Background(), toolName, args, workspace.ModeExec)
		if !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeBaselineImmutable {
			t.Fatalf("%s on immutable baseline = %+v, want E_BASELINE_IMMUTABLE", toolName, res)
		}
	}

	// run_check rejects diag-only binary (jq) with E_CATEGORY_DENIED.
	catErr := execSvc.Execute(context.Background(), "run_check", map[string]any{
		"workspace_id": "ws_dev", "tool": "jq",
	}, workspace.ModeExec)
	if !catErr.IsError || catErr.Telemetry.ErrorCode != toolspec.ErrCodeCategoryDenied {
		t.Fatalf("run_check(tool=jq) = %+v, want E_CATEGORY_DENIED", catErr)
	}

	// D-04: run_check blocks make/just/task and '=' variable overrides, guiding users to run_recipe.
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"make_var_override", map[string]any{"workspace_id": "ws_dev", "tool": "make", "targets": []any{"SHELL=/bin/sh", "all"}}},
		{"make_plain", map[string]any{"workspace_id": "ws_dev", "tool": "make", "targets": []any{"check"}}},
		{"just_runner", map[string]any{"workspace_id": "ws_dev", "tool": "just", "targets": []any{"check"}}},
		{"task_runner", map[string]any{"workspace_id": "ws_dev", "tool": "task", "targets": []any{"lint"}}},
		{"generic_eq_target", map[string]any{"workspace_id": "ws_dev", "tool": "go", "targets": []any{"GOFLAGS=evil"}}},
	} {
		r := execSvc.Execute(context.Background(), "run_check", tc.args, workspace.ModeExec)
		if !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams || !strings.Contains(r.Text, "run_recipe") {
			t.Fatalf("run_check(%s) = %+v, want E_INVALID_PARAMS mentioning run_recipe", tc.name, r)
		}
	}

	// run_recipe rejects undeclared recipes and leading dashes.
	badRecipe := execSvc.Execute(context.Background(), "run_recipe", map[string]any{
		"workspace_id": "ws_dev", "runner": "just", "recipe": "not-declared",
	}, workspace.ModeExec)
	if !badRecipe.IsError || badRecipe.Telemetry.ErrorCode != toolspec.ErrCodeRecipeNotFound {
		t.Fatalf("undeclared recipe = %+v, want E_RECIPE_NOT_FOUND", badRecipe)
	}
	flagRecipe := execSvc.Execute(context.Background(), "run_recipe", map[string]any{
		"workspace_id": "ws_dev", "runner": "just", "recipe": "--eval",
	}, workspace.ModeExec)
	if !flagRecipe.IsError || flagRecipe.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams {
		t.Fatalf("flag-like recipe = %+v, want E_INVALID_PARAMS", flagRecipe)
	}

	// Semantic exec tools reject flag-like targets and positional cargo filter flags.
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"run_tests", map[string]any{"workspace_id": "ws_dev", "runner": "go", "targets": []any{"-exec=/bin/sh"}}},
		{"run_tests", map[string]any{"workspace_id": "ws_dev", "runner": "go", "targets": []any{"-toolexec=/bin/sh"}}},
		{"run_tests", map[string]any{"workspace_id": "ws_dev", "runner": "cargo", "filter": "--ignored"}},
		{"run_check", map[string]any{"workspace_id": "ws_dev", "tool": "go", "targets": []any{"-tags=evil"}}},
		{"build_project", map[string]any{"workspace_id": "ws_dev", "tool": "go", "targets": []any{"-toolexec=/bin/sh"}}},
		{"build_project", map[string]any{"workspace_id": "ws_dev", "tool": "cmake", "targets": []any{"--target"}}},
		{"format_code", map[string]any{"workspace_id": "ws_dev", "tool": "gofmt", "paths": []any{"-w"}}},
	} {
		r := execSvc.Execute(context.Background(), tc.tool, tc.args, workspace.ModeExec)
		if !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams {
			t.Fatalf("%s(%v) = %+v, want E_INVALID_PARAMS", tc.tool, tc.args, r)
		}
	}
	if _, err := buildTestArgv("", "go", []string{"./internal/tools/..."}, "TestFoo", true, false, false); err != nil {
		t.Fatalf("legitimate go test target rejected: %v", err)
	}
	if _, err := buildTestArgv("", "bazel", []string{"//tests:test_core"}, "", false, false, false); err != nil {
		t.Fatalf("legitimate bazel test target rejected: %v", err)
	}
	if _, err := buildProjectArgv("", "cmake", []string{"build"}, "release"); err != nil {
		t.Fatalf("legitimate cmake build dir rejected: %v", err)
	}

	// run_custom rejects unregistered command alias.
	badCustom := execSvc.Execute(context.Background(), "run_custom", map[string]any{
		"workspace_id": "ws_dev", "name": "bash",
	}, workspace.ModeExec)
	if !badCustom.IsError || badCustom.Telemetry.ErrorCode != toolspec.ErrCodeCustomCmdNotFound {
		t.Fatalf("unregistered custom cmd = %+v, want E_CUSTOM_CMD_NOT_FOUND", badCustom)
	}

	// workspace_context surfaces recipes and custom_commands aliases.
	ctxRes := execSvc.Execute(context.Background(), "workspace_context", map[string]any{
		"workspace_id": "ws_dev", "include": []any{"toolchain"},
	}, workspace.ModeRead)
	if ctxRes.IsError || !strings.Contains(ctxRes.Text, `"recipes"`) || !strings.Contains(ctxRes.Text, `"custom-lint"`) {
		t.Fatalf("workspace_context missing recipes/custom_commands: %+v", ctxRes)
	}
}

func TestTaskCancelIsolationAndAction(t *testing.T) {
	execSvc, _, _ := newTestSemanticExecutor(t, toolspec.CapabilityPolicy{}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	task, busyID, err := execSvc.tasks.Reserve("ws_dev", []string{"go", "test", "./..."}, cancel)
	if err != nil || busyID != "" {
		t.Fatalf("reserve: busy=%q err=%v", busyID, err)
	}

	// Cross-workspace cancel rejected.
	cross := execSvc.Execute(context.Background(), "task_cancel", map[string]any{
		"workspace_id": "ws_base", "task_id": task.id, "runner": "local",
	}, workspace.ModeExec)
	if !cross.IsError || cross.Telemetry.ErrorCode != toolspec.ErrCodeNotFound {
		t.Fatalf("cross-workspace task_cancel = %+v, want E_NOT_FOUND", cross)
	}

	// Complete task asynchronously when context cancels.
	go func() {
		<-ctx.Done()
		execSvc.tasks.Complete(task, commandExecResult{ExitCode: -1, Killed: true, DurationMS: 10}, nil)
	}()

	okRes := execSvc.Execute(context.Background(), "task_cancel", map[string]any{
		"workspace_id": "ws_dev", "task_id": task.id, "runner": "local",
	}, workspace.ModeExec)
	if okRes.IsError || !strings.Contains(okRes.Text, `"killed"`) {
		t.Fatalf("task_cancel failed: %+v", okRes)
	}
}

func TestLegacyExecDeprecationTelemetryAndWarnings(t *testing.T) {
	reg := workspace.NewRegistry()
	now := time.Now().UTC()
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_dev",
		Repo:      "demo",
		Branch:    "feat/legacy",
		Root:      t.TempDir(),
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindSession,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("register workspace: %v", err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	execMetrics := NewExecutorMetrics()
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		MaxMode:  workspace.ModeExec,
		Capabilities: toolspec.CapabilityPolicy{
			AllowMCPSSH:   true,
			AllowMCPColab: true,
		},
		Logger:           logger,
		Metrics:          execMetrics,
		UnsafeNoSandbox:  true,
		IsLoopbackListen: true,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	t.Cleanup(execSvc.Close)

	for _, tc := range []struct {
		tool    string
		surface string
		args    map[string]any
	}{
		{
			tool:    "run_command",
			surface: "legacy_run_command",
			args:    map[string]any{"workspace_id": "ws_dev", "action": "invalid"},
		},
		{
			tool:    "ssh_exec",
			surface: "legacy_ssh_exec",
			args:    map[string]any{"target_id": "t1", "argv": []any{"uname"}},
		},
		{
			tool:    "colab_exec",
			surface: "legacy_colab_exec",
			args:    map[string]any{"lease_id": "l1", "argv": []any{"python3"}},
		},
	} {
		ctx, warnCol := WithExecutionPolicy(context.Background(), &ExecutionPolicy{Posture: "ux_first"})
		res := execSvc.Execute(ctx, tc.tool, tc.args, workspace.ModeExec)
		if !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeUnknownTool {
			t.Fatalf("%s result = %+v, want E_UNKNOWN_TOOL", tc.tool, res)
		}
		warnings := warnCol.Snapshot()
		if len(warnings) != 1 || warnings[0].Code != "W_DEPRECATED_LEGACY_EXEC" {
			t.Fatalf("%s policy warnings = %+v, want W_DEPRECATED_LEGACY_EXEC", tc.tool, warnings)
		}
		var metricsBuf bytes.Buffer
		if err := execMetrics.Registry.RenderText(&metricsBuf); err != nil {
			t.Fatalf("RenderText: %v", err)
		}
		wantLine := `graft_deprecated_compat_hits_total{surface="` + tc.surface + `"} 1`
		if !strings.Contains(metricsBuf.String(), wantLine) {
			t.Fatalf("metrics missing %q in:\n%s", wantLine, metricsBuf.String())
		}
	}
	if !strings.Contains(logBuf.String(), `"deprecated_since":"v1.15"`) || !strings.Contains(logBuf.String(), `"removal_version":"v2.0"`) {
		t.Fatalf("expected runtime deprecation warnings in logs, got: %s", logBuf.String())
	}
}
