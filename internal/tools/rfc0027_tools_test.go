package tools

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func initTempGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	run("init", "-b", "main")
	run("config", "user.name", "tester")
	run("config", "user.email", "tester@example.com")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "README.md")
	run("commit", "-m", "initial")
	return dir
}

func TestGitManageGuardrailsAndWorkflow(t *testing.T) {
	ctx := context.Background()
	repoDir := initTempGitRepo(t)
	baseDir := initTempGitRepo(t)
	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "ws_gm", Repo: "demo", Root: repoDir, Mode: workspace.ModeWrite, Kind: workspace.KindSession})
	_ = reg.Register(workspace.Workspace{ID: "ws_base", Repo: "demo", Root: baseDir, Mode: workspace.ModeWrite, Kind: workspace.KindBaseline, Immutable: true})
	ex, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeExec})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()

	// Immutable baseline refused.
	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_base", "action": "branch_create", "branch": "feat/x"}, workspace.ModeWrite); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeBaselineImmutable {
		t.Fatalf("expected E_BASELINE_IMMUTABLE, got %+v", r)
	}
	// Protected branch delete refused.
	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_gm", "action": "branch_delete", "branch": "main"}, workspace.ModeWrite); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeProtectedBranch {
		t.Fatalf("expected E_PROTECTED_BRANCH, got %+v", r)
	}
	// Force delete without confirm refused.
	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_gm", "action": "branch_delete", "branch": "feat/tmp", "force": true}, workspace.ModeWrite); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeConfirmRequired {
		t.Fatalf("expected E_CONFIRM_REQUIRED on force delete, got %+v", r)
	}
	// Hard reset without confirm refused.
	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_gm", "action": "reset", "mode": "hard"}, workspace.ModeWrite); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeConfirmRequired {
		t.Fatalf("expected E_CONFIRM_REQUIRED on reset --hard, got %+v", r)
	}
	// Create feature branch, stage sensitive path rejected, stage normal file + commit + tag + list.
	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_gm", "action": "branch_create", "branch": "feat/rfc27"}, workspace.ModeWrite); r.IsError {
		t.Fatalf("branch_create failed: %s", r.Text)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".env"), []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_gm", "action": "stage", "paths": []any{".env"}}, workspace.ModeWrite); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeSensitivePath {
		t.Fatalf("expected E_SENSITIVE_PATH for .env, got %+v", r)
	}
	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_gm", "action": "stage", "paths": []any{"."}}, workspace.ModeWrite); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeSensitivePath {
		t.Fatalf("expected E_SENSITIVE_PATH for staging dot with untracked .env, got %+v", r)
	}
	_ = os.Remove(filepath.Join(repoDir, ".env"))
	// Verify leading-space modified entry (" M sub/.env") is also caught after initial commit.
	if err := os.MkdirAll(filepath.Join(repoDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "sub", "id_rsa"), []byte("KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_gm", "action": "stage", "paths": []any{"sub"}}, workspace.ModeWrite); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeSensitivePath {
		t.Fatalf("expected E_SENSITIVE_PATH for staging dir containing id_rsa, got %+v", r)
	}
	_ = os.RemoveAll(filepath.Join(repoDir, "sub"))
	if err := os.WriteFile(filepath.Join(repoDir, "app.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_gm", "action": "stage", "paths": []any{"app.txt"}}, workspace.ModeWrite); r.IsError {
		t.Fatalf("stage failed: %s", r.Text)
	}
	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_gm", "action": "commit", "message": "add app"}, workspace.ModeWrite); r.IsError {
		t.Fatalf("commit failed: %s", r.Text)
	}
	if wsSnap, gErr := reg.Get("ws_gm"); gErr != nil || wsSnap.Branch != "feat/rfc27" || wsSnap.BaseSHA == "" {
		t.Fatalf("expected Registry synced to feat/rfc27 with BaseSHA, got ws=%+v err=%v", wsSnap, gErr)
	}
	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_gm", "action": "branch_list"}, workspace.ModeWrite); r.IsError || !strings.Contains(r.Text, "feat/rfc27") {
		t.Fatalf("branch_list unexpected: %+v", r)
	}
	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_gm", "action": "tag_create", "tag": "v0.1.0", "message": "init"}, workspace.ModeWrite); r.IsError {
		t.Fatalf("tag_create failed: %s", r.Text)
	}
	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_gm", "action": "tag_delete", "tag": "v0.1.0"}, workspace.ModeWrite); r.IsError {
		t.Fatalf("tag_delete failed: %s", r.Text)
	}
}

func TestPackagePublishGuardrailsAndPreflight(t *testing.T) {
	ctx := context.Background()
	dir := initTempGitRepo(t)
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/demo\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "MODULE.bazel"), []byte("module(name = \"demo\", version = \"0.1.0\")\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "ws_pub", Repo: "demo", Root: dir, Mode: workspace.ModeExec, Kind: workspace.KindSession})
	ex, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeExec})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()

	// Publish without confirm rejected.
	if r := ex.Execute(ctx, "package_publish", map[string]any{"workspace_id": "ws_pub", "ecosystem": "go", "action": "publish", "version": "v1.0.0"}, workspace.ModeExec); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeConfirmRequired {
		t.Fatalf("expected E_CONFIRM_REQUIRED, got %+v", r)
	}
	// Unsafe registry_url rejected.
	if r := ex.Execute(ctx, "package_publish", map[string]any{"workspace_id": "ws_pub", "ecosystem": "npm", "action": "preflight", "registry_url": "https://user:pass@registry.example.com"}, workspace.ModeExec); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams {
		t.Fatalf("expected E_INVALID_PARAMS for userinfo registry_url, got %+v", r)
	}
	// Missing manifest rejected.
	if r := ex.Execute(ctx, "package_publish", map[string]any{"workspace_id": "ws_pub", "ecosystem": "crates", "action": "preflight"}, workspace.ModeExec); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodePreflightFailed {
		t.Fatalf("expected E_PREFLIGHT_FAILED for missing Cargo.toml, got %+v", r)
	}
	// Go preflight succeeds and reports git_clean=false (uncommitted go.mod).
	if r := ex.Execute(ctx, "package_publish", map[string]any{"workspace_id": "ws_pub", "ecosystem": "go", "action": "preflight", "version": "v1.0.0"}, workspace.ModeExec); r.IsError || !strings.Contains(r.Text, `"git_clean": false`) {
		t.Fatalf("unexpected go preflight: %+v", r)
	}
	// BCR dry_run succeeds, publish fails honestly.
	if r := ex.Execute(ctx, "package_publish", map[string]any{"workspace_id": "ws_pub", "ecosystem": "bcr", "action": "dry_run", "version": "0.1.0"}, workspace.ModeExec); r.IsError || !strings.Contains(r.Text, "module_bazel_sha256") {
		t.Fatalf("unexpected bcr dry_run: %+v", r)
	}
	// Commit manifests so dirty check passes, then verify npm publish without NPM_TOKEN fails closed.
	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_pub", "action": "stage", "paths": []any{"go.mod", "MODULE.bazel"}}, workspace.ModeExec); r.IsError {
		t.Fatalf("stage manifests failed: %s", r.Text)
	}
	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_pub", "action": "commit", "message": "manifests"}, workspace.ModeExec); r.IsError {
		t.Fatalf("commit manifests failed: %s", r.Text)
	}
	if r := ex.Execute(ctx, "package_publish", map[string]any{"workspace_id": "ws_pub", "ecosystem": "bcr", "action": "publish", "version": "0.1.0", "confirm": true}, workspace.ModeExec); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodePublishDenied {
		t.Fatalf("expected E_PUBLISH_DENIED for bcr publish, got %+v", r)
	}
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"demo","version":"1.0.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_pub", "action": "stage", "paths": []any{"package.json"}}, workspace.ModeExec); r.IsError {
		t.Fatalf("stage package.json failed: %s", r.Text)
	}
	if r := ex.Execute(ctx, "git_manage", map[string]any{"workspace_id": "ws_pub", "action": "commit", "message": "pkg"}, workspace.ModeExec); r.IsError {
		t.Fatalf("commit package.json failed: %s", r.Text)
	}
	t.Setenv("NPM_TOKEN", "")
	if r := ex.Execute(ctx, "package_publish", map[string]any{"workspace_id": "ws_pub", "ecosystem": "npm", "action": "publish", "confirm": true}, workspace.ModeExec); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodePublishDenied {
		t.Fatalf("expected E_PUBLISH_DENIED when NPM_TOKEN empty, got %+v", r)
	}
	// Verify cleanPublishEnv strips unrelated host secrets.
	t.Setenv("UNRELATED_HOST_SECRET", "must-not-leak")
	pubEnv := strings.Join(cleanPublishEnv("npm", []string{"NPM_TOKEN=only-this"}), "\n")
	if strings.Contains(pubEnv, "UNRELATED_HOST_SECRET") || !strings.Contains(pubEnv, "NPM_TOKEN=only-this") {
		t.Fatalf("cleanPublishEnv leaked unrelated secret or dropped NPM_TOKEN: %s", pubEnv)
	}
	// Verify monorepo package_filter helper and flag-injection rejection.
	if err := validatePackageFilter("--exec=evil"); err == nil {
		t.Fatal("expected validatePackageFilter to reject leading dash")
	}
	if got := strings.Join(applyPackageFilter([]string{"pnpm", "test"}, "pnpm", "@dervgen/app"), " "); got != "pnpm --filter @dervgen/app test" {
		t.Fatalf("applyPackageFilter(pnpm) = %q", got)
	}
	if got := strings.Join(applyPackageFilter([]string{"cargo", "build"}, "cargo", "core"), " "); got != "cargo build -p core" {
		t.Fatalf("applyPackageFilter(cargo) = %q", got)
	}
	if got, err := buildTestArgv(dir, "pnpm", nil, "", false, false, false); err != nil || strings.Join(got, " ") != "pnpm test" {
		t.Fatalf("buildTestArgv(pnpm) = %v err=%v", got, err)
	}
}

type stubDevEnvBridge struct {
	lastReq DevEnvRequest
}

func (s *stubDevEnvBridge) HandleDevEnv(_ context.Context, req DevEnvRequest) (any, error) {
	s.lastReq = req
	return map[string]any{"ok": true, "action": req.Action}, nil
}

type stubWorkflowGitHubBridge struct {
	fakeGitHubBridge
	lastAction  string
	lastIssue   GitHubIssueManageRequest
	lastPR      GitHubPRManageRequest
	lastReview  GitHubPRReviewRequest
	lastRelease GitHubReleaseRequest
}

func (s *stubWorkflowGitHubBridge) Actions(_ context.Context, req GitHubActionsRequest) (any, error) {
	s.lastAction = req.Action
	return map[string]any{"ok": true, "action": req.Action}, nil
}

func (s *stubWorkflowGitHubBridge) Search(_ context.Context, req GitHubSearchRequest) (any, error) {
	return map[string]any{"ok": true, "scope": req.Scope}, nil
}

func (s *stubWorkflowGitHubBridge) IssueManage(_ context.Context, req GitHubIssueManageRequest) (any, error) {
	s.lastIssue = req
	return map[string]any{"ok": true, "action": req.Action}, nil
}

func (s *stubWorkflowGitHubBridge) PRManage(_ context.Context, req GitHubPRManageRequest) (any, error) {
	s.lastPR = req
	return map[string]any{"ok": true, "action": req.Action}, nil
}

func (s *stubWorkflowGitHubBridge) PRReview(_ context.Context, req GitHubPRReviewRequest) (any, error) {
	s.lastReview = req
	return map[string]any{"ok": true, "action": req.Action}, nil
}

func (s *stubWorkflowGitHubBridge) Release(_ context.Context, req GitHubReleaseRequest) (any, error) {
	s.lastRelease = req
	return map[string]any{"ok": true, "action": req.Action}, nil
}

func TestDevEnvAndGitHubRFC0027DispatchAndConfirmGates(t *testing.T) {
	ctx := context.Background()
	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "ws_wf", Repo: "dervgen/app", Root: t.TempDir(), Mode: workspace.ModeExec, Kind: workspace.KindSession})
	de := &stubDevEnvBridge{}
	gh := &stubWorkflowGitHubBridge{}
	ex, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		MaxMode:  workspace.ModeExec,
		DevEnv:   de,
		GitHub:   gh,
		Capabilities: toolspec.CapabilityPolicy{
			AllowMCPInitEnv: true,
			AllowMCPGitHub:  true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()

	// dev_env list_catalog, proxy_set confirm gate, install mode gate.
	if r := ex.Execute(ctx, "dev_env", map[string]any{"action": "list_catalog"}, workspace.ModeRead); r.IsError || !strings.Contains(r.Text, "cpp-clang-llvm") {
		t.Fatalf("dev_env list_catalog unexpected: %+v", r)
	}
	if r := ex.Execute(ctx, "dev_env", map[string]any{"action": "proxy_set", "https_proxy": "https://proxy.example.com"}, workspace.ModeWrite); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeConfirmRequired {
		t.Fatalf("expected E_CONFIRM_REQUIRED on proxy_set, got %+v", r)
	}
	if r := ex.Execute(ctx, "dev_env", map[string]any{"action": "install", "toolchains": []any{"go"}}, workspace.ModeWrite); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied {
		t.Fatalf("expected E_MODE_DENIED on install in write mode, got %+v", r)
	}
	if r := ex.Execute(ctx, "dev_env", map[string]any{"action": "doctor"}, workspace.ModeRead); r.IsError || de.lastReq.Action != "doctor" {
		t.Fatalf("dev_env doctor unexpected: %+v req=%+v", r, de.lastReq)
	}

	// GitHub Tier C confirm gates.
	if r := ex.Execute(ctx, "github_actions", map[string]any{"action": "dispatch_workflow", "workflow": "ci.yml", "ref": "main"}, workspace.ModeWrite); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeConfirmRequired {
		t.Fatalf("expected E_CONFIRM_REQUIRED on dispatch_workflow, got %+v", r)
	}
	if r := ex.Execute(ctx, "github_actions", map[string]any{"action": "list_runs", "repo_url": "dervgen/app"}, workspace.ModeRead); r.IsError || gh.lastAction != "list_runs" {
		t.Fatalf("github_actions list_runs unexpected: %+v", r)
	}
	if r := ex.Execute(ctx, "github_search", map[string]any{"scope": "prs", "query": "rfc0027"}, workspace.ModeRead); r.IsError {
		t.Fatalf("github_search failed: %s", r.Text)
	}
	if r := ex.Execute(ctx, "github_issue_manage", map[string]any{"action": "close", "issue_number": 5}, workspace.ModeWrite); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeConfirmRequired {
		t.Fatalf("expected E_CONFIRM_REQUIRED on issue close, got %+v", r)
	}
	if r := ex.Execute(ctx, "github_pr_manage", map[string]any{"workspace_id": "ws_wf", "action": "close", "pull_number": 9}, workspace.ModeWrite); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeConfirmRequired {
		t.Fatalf("expected E_CONFIRM_REQUIRED on pr close, got %+v", r)
	}
	if r := ex.Execute(ctx, "github_pr_review", map[string]any{"workspace_id": "ws_wf", "action": "submit_review", "pull_number": 9, "event": "APPROVE"}, workspace.ModeWrite); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeConfirmRequired {
		t.Fatalf("expected E_CONFIRM_REQUIRED on PR APPROVE, got %+v", r)
	}
	if r := ex.Execute(ctx, "github_pr_review", map[string]any{
		"workspace_id": "ws_wf",
		"action":       "submit_review",
		"pull_number":  9,
		"event":        "COMMENT",
		"comments":     []any{map[string]any{"path": "a.go", "line": 3, "body": "nit"}},
	}, workspace.ModeWrite); r.IsError || len(gh.lastReview.Comments) != 1 {
		t.Fatalf("github_pr_review submit_review unexpected: %+v", r)
	}
	if r := ex.Execute(ctx, "github_release", map[string]any{"action": "publish", "release_id": 42}, workspace.ModeWrite); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeConfirmRequired {
		t.Fatalf("expected E_CONFIRM_REQUIRED on release publish, got %+v", r)
	}
	if r := ex.Execute(ctx, "github_release", map[string]any{"action": "list", "repo_url": "dervgen/app"}, workspace.ModeWrite); r.IsError || gh.lastRelease.Action != "list" {
		t.Fatalf("github_release list unexpected: %+v", r)
	}
}
