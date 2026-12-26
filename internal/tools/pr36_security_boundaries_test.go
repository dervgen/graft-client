package tools

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestRunRecipeBlocksFlagAndVariableInjection(t *testing.T) {
	execSvc, wsDir, _ := newTestSemanticExecutor(t, toolspec.CapabilityPolicy{}, nil)
	if err := os.WriteFile(filepath.Join(wsDir, "justfile"), []byte("check:\n\t@echo ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "Makefile"), []byte("check:\n\t@echo ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "Taskfile.yml"), []byte("version: '3'\ntasks:\n  check:\n    cmds:\n      - echo ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		runner string
		args   []any
	}{
		{"make", []any{"-E", "$(shell id)"}},
		{"make", []any{"SHELL=/bin/sh"}},
		{"make", []any{"-f", "/tmp/evil.mk"}},
		{"just", []any{"--justfile", "/tmp/evil.just"}},
		{"just", []any{"--evaluate"}},
		{"just", []any{"FOO=bar"}},
		{"task", []any{"--taskfile=/tmp/evil.yml"}},
		{"task", []any{"CLI_ARGS=1"}},
	}
	for _, tc := range cases {
		res := execSvc.Execute(context.Background(), "run_recipe", map[string]any{
			"workspace_id": "ws_dev",
			"runner":       tc.runner,
			"recipe":       "check",
			"args":         tc.args,
		}, workspace.ModeExec)
		if !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams {
			t.Fatalf("run_recipe(%s, %v) expected E_INVALID_PARAMS, got %+v", tc.runner, tc.args, res)
		}
	}
}

func TestPackagePublishEnforcesAllowedCommandsAndDockerConfirm(t *testing.T) {
	ctx := context.Background()
	dir := initTempGitRepo(t)
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"demo","version":"1.0.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM scratch\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "ws_pub_sec", Repo: "demo", Root: dir, Mode: workspace.ModeExec, Kind: workspace.KindSession})

	// Restrict allowed_commands to go only; npm and docker Stage 2 must be blocked.
	ex, err := NewExecutor(ExecutorConfig{
		Registry:        reg,
		MaxMode:         workspace.ModeExec,
		AllowedCommands: []string{"go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()

	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_pub_sec", "action": "stage", "paths": []any{"package.json", "Dockerfile"}}, workspace.ModeExec); r.IsError {
		t.Fatalf("stage failed: %s", r.Text)
	}
	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_pub_sec", "action": "commit", "message": "init"}, workspace.ModeExec); r.IsError {
		t.Fatalf("commit failed: %s", r.Text)
	}

	// 1. npm Stage 2 blocked by allowed_commands even when confirm=true.
	r := ex.Execute(ctx, "package_publish", map[string]any{
		"workspace_id": "ws_pub_sec",
		"ecosystem":    "npm",
		"action":       "publish",
		"confirm":      true,
	}, workspace.ModeExec)
	if !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeCmdAllowlist {
		t.Fatalf("expected E_CMD_ALLOWLIST for npm publish when allowed_commands=[go], got %+v", r)
	}

	// 2. docker publish refuses ux_first bypass when confirm=false.
	uxCtx, _ := WithExecutionPolicy(ctx, &ExecutionPolicy{
		Posture:         "ux_first",
		HighRiskConfirm: "warn_and_allow",
	})
	r = ex.Execute(uxCtx, "package_publish", map[string]any{
		"workspace_id": "ws_pub_sec",
		"ecosystem":    "docker",
		"action":       "publish",
		"version":      "1.0.0",
		"confirm":      false,
	}, workspace.ModeExec)
	if !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeConfirmRequired {
		t.Fatalf("expected docker publish to require confirm=true even under ux_first, got %+v", r)
	}

	// 3. Default AllowedCommands does not include docker, so docker publish fails with E_CMD_ALLOWLIST.
	exDef, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer exDef.Close()
	r = exDef.Execute(ctx, "package_publish", map[string]any{
		"workspace_id": "ws_pub_sec",
		"ecosystem":    "docker",
		"action":       "publish",
		"version":      "1.0.0",
		"confirm":      true,
	}, workspace.ModeExec)
	if !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeCmdAllowlist {
		t.Fatalf("expected default docker publish to be blocked by allowed_commands, got %+v", r)
	}
}

func TestImmutableAgentSecretPathsIncludeVaultKeysAndPluginOAuth(t *testing.T) {
	uxCtx, _ := WithExecutionPolicy(context.Background(), &ExecutionPolicy{
		Posture:                 "ux_first",
		WorkspaceSensitiveFiles: "warn_and_allow",
	})
	for _, p := range []string{
		"git-hosts.key",
		"state/git-hosts.key",
		".master.key",
		"dir\\.master.key",
		"remote-runners.enc",
		"plugin-oauth/linear.enc",
		"state/plugin-oauth/token.json",
		"STATE\\PLUGIN-OAUTH\\foo.enc",
	} {
		if AllowSensitivePathOrWarn(uxCtx, p) {
			t.Fatalf("expected immutable agent secret %q to remain blocked even in ux_first", p)
		}
	}
}
