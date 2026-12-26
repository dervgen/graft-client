package tools

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

type fakeGitHubBridge struct {
	listReposFn func(context.Context, GitHubListReposRequest) ([]GitHubRepoSummary, error)
	cloneFn     func(context.Context, GitHubCloneRequest) (workspace.Workspace, error)
	prStatusFn  func(context.Context, GitHubPRStatusRequest) (*GitHubPRInfo, workspace.Workspace, error)
	submitPRFn  func(context.Context, GitHubSubmitPRRequest) (GitHubSubmitPRResult, error)
	mergePRFn   func(context.Context, GitHubMergePRRequest) (GitHubMergePRResult, error)
	rebaseFn    func(context.Context, GitHubRebaseRequest) (GitHubRebaseResult, error)
	mergeCalls  int
	rebaseCalls int
}

func (f *fakeGitHubBridge) ListRepos(ctx context.Context, req GitHubListReposRequest) ([]GitHubRepoSummary, error) {
	if f.listReposFn != nil {
		return f.listReposFn(ctx, req)
	}
	return []GitHubRepoSummary{{FullName: "acme/demo-core", Owner: "acme", Name: "demo-core", DefaultBranch: "main", Private: true}}, nil
}

func (f *fakeGitHubBridge) CloneRepo(ctx context.Context, req GitHubCloneRequest) (workspace.Workspace, error) {
	return f.cloneFn(ctx, req)
}

func (f *fakeGitHubBridge) PRStatus(ctx context.Context, req GitHubPRStatusRequest) (*GitHubPRInfo, workspace.Workspace, error) {
	return f.prStatusFn(ctx, req)
}

func (f *fakeGitHubBridge) SubmitPR(ctx context.Context, req GitHubSubmitPRRequest) (GitHubSubmitPRResult, error) {
	if f.submitPRFn != nil {
		return f.submitPRFn(ctx, req)
	}
	return GitHubSubmitPRResult{Pushed: true, Branch: req.Branch}, nil
}

func (f *fakeGitHubBridge) MergePR(ctx context.Context, req GitHubMergePRRequest) (GitHubMergePRResult, error) {
	f.mergeCalls++
	return f.mergePRFn(ctx, req)
}

func (f *fakeGitHubBridge) Rebase(ctx context.Context, req GitHubRebaseRequest) (GitHubRebaseResult, error) {
	f.rebaseCalls++
	if f.rebaseFn != nil {
		return f.rebaseFn(ctx, req)
	}
	return GitHubRebaseResult{WorkspaceID: req.WorkspaceID, Action: req.Action, Status: "clean"}, nil
}

func (f *fakeGitHubBridge) Issues(context.Context, GitHubIssuesRequest) (GitHubIssuesResult, error) {
	return GitHubIssuesResult{}, nil
}

func (f *fakeGitHubBridge) PostPRComment(_ context.Context, req GitHubPostPRCommentRequest) (GitHubPostPRCommentResult, error) {
	return GitHubPostPRCommentResult{WorkspaceID: req.WorkspaceID, PullNumber: req.PullNumber, CommentID: 1, Body: req.Body}, nil
}

func TestGitHubCatalogAndToolGuards(t *testing.T) {
	if got := len(toolspec.DefaultCatalog()); got != 28 {
		t.Fatalf("DefaultCatalog() len = %d, want 28", got)
	}
	full := toolspec.CatalogWithCapabilityOptions(toolspec.CapabilityPolicy{
		AllowMCPGitHub: true,
	})
	if len(full) != 42 {
		t.Fatalf("CatalogWithCapabilityOptions len = %d, want 42", len(full))
	}
	for _, spec := range full {
		if spec.Annotations.Title == "" || spec.Annotations.ReadOnlyHint == nil || spec.Annotations.DestructiveHint == nil {
			t.Fatalf("tool %q missing MCP annotations", spec.Name)
		}
	}

	reg := workspace.NewRegistry()
	now := time.Now().UTC()
	if err := reg.Register(workspace.Workspace{
		ID:        "wt_base_imm",
		Repo:      "graft",
		Branch:    "main",
		Root:      t.TempDir(),
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindBaseline,
		Immutable: true,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_ro",
		Repo:      "graft",
		Branch:    "main",
		Root:      t.TempDir(),
		Mode:      workspace.ModeRead,
		Kind:      workspace.KindSession,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_wr",
		Repo:      "graft",
		Branch:    "feat/mcp-gh",
		Root:      t.TempDir(),
		Mode:      workspace.ModeWrite,
		Kind:      workspace.KindSession,
		PRNumber:  42,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// Disabled AllowMCPGitHub must reject github_clone cleanly.
	disabledExec, err := NewExecutor(ExecutorConfig{
		Registry:     reg,
		MaxMode:      workspace.ModeExec,
		Capabilities: toolspec.CapabilityPolicy{AllowMCPGitHub: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer disabledExec.Close()
	disRes := disabledExec.Execute(context.Background(), "github_clone", map[string]any{"repo_url": "example-org/sample-repo"}, workspace.ModeExec)
	if !disRes.IsError || disRes.Telemetry.ErrorCode != toolspec.ErrCodeUnknownTool {
		t.Fatalf("expected ErrCodeUnknownTool when AllowMCPGitHub=false, got %+v", disRes)
	}

	headSHA := strings.Repeat("a", 40)
	bridge := &fakeGitHubBridge{
		cloneFn: func(_ context.Context, req GitHubCloneRequest) (workspace.Workspace, error) {
			if req.Mode != "write" || req.Kind != "session" || req.Immutable {
				return workspace.Workspace{}, fmt.Errorf("%w: unexpected clone req %+v", ErrGitHubInvalid, req)
			}
			ws := workspace.Workspace{
				ID:        "gh_graft_1234",
				Repo:      "example-org--sample-repo",
				Branch:    "main",
				BaseSHA:   headSHA,
				Root:      t.TempDir(),
				Mode:      workspace.ModeWrite,
				Kind:      workspace.KindSession,
				Purpose:   req.Purpose,
				CreatedAt: now,
				ExpiresAt: now.Add(time.Hour),
			}
			_ = reg.Register(ws)
			return ws, nil
		},
		prStatusFn: func(_ context.Context, req GitHubPRStatusRequest) (*GitHubPRInfo, workspace.Workspace, error) {
			ws, _ := reg.Get(req.WorkspaceID)
			return &GitHubPRInfo{
				Number:        42,
				Title:         "feat: demo PR",
				State:         "open",
				HeadBranch:    "feat/mcp-gh",
				BaseBranch:    "main",
				HeadSHA:       headSHA,
				ChecksSummary: "3 passed, 0 pending, 0 failed",
			}, ws, nil
		},
		submitPRFn: func(_ context.Context, req GitHubSubmitPRRequest) (GitHubSubmitPRResult, error) {
			if req.Branch == "main" {
				return GitHubSubmitPRResult{}, fmt.Errorf("%w: main is protected", ErrGitHubProtectedBranch)
			}
			ws, _ := reg.Get(req.WorkspaceID)
			return GitHubSubmitPRResult{
				Pushed:  true,
				Branch:  "graft/" + ws.ID,
				HeadSHA: headSHA,
				PR: GitHubPRInfo{
					Number:  42,
					Title:   req.Title,
					State:   "open",
					HTMLURL: "https://github.com/dervgen/graft-client/pull/42",
				},
				Workspace: ws,
			}, nil
		},
		mergePRFn: func(_ context.Context, req GitHubMergePRRequest) (GitHubMergePRResult, error) {
			ws, _ := reg.Get(req.WorkspaceID)
			return GitHubMergePRResult{
				Merged:    true,
				SHA:       req.SHA,
				Message:   "Pull Request successfully merged",
				Workspace: ws,
			}, nil
		},
		rebaseFn: func(_ context.Context, req GitHubRebaseRequest) (GitHubRebaseResult, error) {
			ws, _ := reg.Get(req.WorkspaceID)
			if req.Action == "start" && req.Onto == "origin/conflict" {
				return GitHubRebaseResult{
					WorkspaceID:   ws.ID,
					Action:        "start",
					Status:        "conflict",
					Onto:          req.Onto,
					ConflictFiles: []string{"pkg/calc.go"},
					Workspace:     ws,
				}, nil
			}
			if req.Action == "continue" {
				return GitHubRebaseResult{}, fmt.Errorf("%w: conflict markers remain in pkg/calc.go", ErrGitHubConflictUnresolved)
			}
			return GitHubRebaseResult{
				WorkspaceID: ws.ID,
				Action:      req.Action,
				Status:      "clean",
				HeadSHA:     headSHA,
				Workspace:   ws,
			}, nil
		},
	}

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:     reg,
		MaxMode:      workspace.ModeExec,
		Capabilities: toolspec.CapabilityPolicy{AllowMCPGitHub: true},
		GitHub:       bridge,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	// 1. github_clone blocks mode escalation above caller ceiling, succeeds within ceiling.
	escRes := execSvc.Execute(context.Background(), "github_clone", map[string]any{
		"repo_url": "example-org/sample-repo",
		"mode":     "exec",
	}, workspace.ModeRead)
	if !escRes.IsError || escRes.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied {
		t.Fatalf("expected ErrCodeModeDenied on mode escalation, got %+v", escRes)
	}

	cloneRes := execSvc.Execute(context.Background(), "github_clone", map[string]any{
		"repo_url": "example-org/sample-repo",
		"mode":     "write",
		"purpose":  "fix-auth",
	}, workspace.ModeWrite)
	if cloneRes.IsError || !strings.Contains(cloneRes.Text, "gh_graft_1234") {
		t.Fatalf("github_clone failed: %+v", cloneRes)
	}

	// 2. github_pr_status works on read-only workspace.
	stRes := execSvc.Execute(context.Background(), "github_pr_status", map[string]any{
		"workspace_id": "ws_ro",
	}, workspace.ModeRead)
	if stRes.IsError || !strings.Contains(stRes.Text, "3 passed") {
		t.Fatalf("github_pr_status failed: %+v", stRes)
	}

	// 3. github_submit_pr blocks immutable baseline, read-only workspace, and protected branches.
	immRes := execSvc.Execute(context.Background(), "github_submit_pr", map[string]any{
		"workspace_id": "wt_base_imm",
		"title":        "feat: blocked",
	}, workspace.ModeExec)
	if !immRes.IsError || immRes.Telemetry.ErrorCode != toolspec.ErrCodeBaselineImmutable {
		t.Fatalf("expected ErrCodeBaselineImmutable on baseline submit_pr, got %+v", immRes)
	}

	roSubmitRes := execSvc.Execute(context.Background(), "github_submit_pr", map[string]any{
		"workspace_id": "ws_ro",
		"title":        "feat: blocked",
	}, workspace.ModeExec)
	if !roSubmitRes.IsError || roSubmitRes.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied {
		t.Fatalf("expected ErrCodeModeDenied on read-only submit_pr, got %+v", roSubmitRes)
	}

	protRes := execSvc.Execute(context.Background(), "github_submit_pr", map[string]any{
		"workspace_id": "ws_wr",
		"title":        "feat: protected",
		"branch":       "main",
	}, workspace.ModeExec)
	if !protRes.IsError || protRes.Telemetry.ErrorCode != toolspec.ErrCodeProtectedBranch {
		t.Fatalf("expected ErrCodeProtectedBranch, got %+v", protRes)
	}

	okSubmitRes := execSvc.Execute(context.Background(), "github_submit_pr", map[string]any{
		"workspace_id": "ws_wr",
		"title":        "feat(mcp): add graft commands",
	}, workspace.ModeExec)
	if okSubmitRes.IsError || !strings.Contains(okSubmitRes.Text, "pull/42") {
		t.Fatalf("github_submit_pr failed: %+v", okSubmitRes)
	}

	// 4. github_merge_pr blocks immutable baselines, read-only workspaces, bad SHA, and confirm=false before touching bridge.
	immMergeRes := execSvc.Execute(context.Background(), "github_merge_pr", map[string]any{
		"workspace_id": "wt_base_imm",
		"sha":          headSHA,
		"confirm":      true,
		"pull_number":  42,
	}, workspace.ModeExec)
	if !immMergeRes.IsError || immMergeRes.Telemetry.ErrorCode != toolspec.ErrCodeBaselineImmutable || bridge.mergeCalls != 0 {
		t.Fatalf("expected ErrCodeBaselineImmutable on immutable github_merge_pr, got mergeCalls=%d res=%+v", bridge.mergeCalls, immMergeRes)
	}

	roMergeRes := execSvc.Execute(context.Background(), "github_merge_pr", map[string]any{
		"workspace_id": "ws_ro",
		"sha":          headSHA,
		"confirm":      true,
		"pull_number":  42,
	}, workspace.ModeExec)
	if !roMergeRes.IsError || roMergeRes.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied || bridge.mergeCalls != 0 {
		t.Fatalf("expected ErrCodeModeDenied on read-only github_merge_pr, got mergeCalls=%d res=%+v", bridge.mergeCalls, roMergeRes)
	}

	badSHARes := execSvc.Execute(context.Background(), "github_merge_pr", map[string]any{
		"workspace_id": "ws_wr",
		"sha":          "not-a-sha",
		"confirm":      true,
	}, workspace.ModeExec)
	if !badSHARes.IsError || badSHARes.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams {
		t.Fatalf("expected ErrCodeInvalidParams for invalid sha, got %+v", badSHARes)
	}

	unconfirmedRes := execSvc.Execute(context.Background(), "github_merge_pr", map[string]any{
		"workspace_id": "ws_wr",
		"sha":          headSHA,
		"confirm":      false,
	}, workspace.ModeExec)
	if !unconfirmedRes.IsError || unconfirmedRes.Telemetry.ErrorCode != toolspec.ErrCodeConfirmRequired || bridge.mergeCalls != 0 {
		t.Fatalf("expected ErrCodeConfirmRequired with 0 bridge merge calls, got mergeCalls=%d res=%+v", bridge.mergeCalls, unconfirmedRes)
	}

	confirmedRes := execSvc.Execute(context.Background(), "github_merge_pr", map[string]any{
		"workspace_id": "ws_wr",
		"sha":          headSHA,
		"confirm":      true,
		"merge_method": "squash",
	}, workspace.ModeExec)
	if confirmedRes.IsError || !strings.Contains(confirmedRes.Text, `"merged": true`) || bridge.mergeCalls != 1 {
		t.Fatalf("confirmed github_merge_pr failed: mergeCalls=%d res=%+v", bridge.mergeCalls, confirmedRes)
	}

	// 5. github_rebase blocks immutable baseline, read-only workspace, bad refs, and propagates conflict codes.
	immRebase := execSvc.Execute(context.Background(), "github_rebase", map[string]any{
		"workspace_id": "wt_base_imm",
		"action":       "start",
	}, workspace.ModeExec)
	if !immRebase.IsError || immRebase.Telemetry.ErrorCode != toolspec.ErrCodeBaselineImmutable || bridge.rebaseCalls != 0 {
		t.Fatalf("expected ErrCodeBaselineImmutable on immutable github_rebase, got calls=%d res=%+v", bridge.rebaseCalls, immRebase)
	}

	roRebase := execSvc.Execute(context.Background(), "github_rebase", map[string]any{
		"workspace_id": "ws_ro",
		"action":       "start",
	}, workspace.ModeExec)
	if !roRebase.IsError || roRebase.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied || bridge.rebaseCalls != 0 {
		t.Fatalf("expected ErrCodeModeDenied on read-only github_rebase, got calls=%d res=%+v", bridge.rebaseCalls, roRebase)
	}

	badOnto := execSvc.Execute(context.Background(), "github_rebase", map[string]any{
		"workspace_id": "ws_wr",
		"action":       "start",
		"onto":         "--exec=touch /tmp/pwn",
	}, workspace.ModeExec)
	if !badOnto.IsError || badOnto.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams || bridge.rebaseCalls != 0 {
		t.Fatalf("expected ErrCodeInvalidParams for flag-like onto, got %+v", badOnto)
	}

	conflictRes := execSvc.Execute(context.Background(), "github_rebase", map[string]any{
		"workspace_id": "ws_wr",
		"action":       "start",
		"onto":         "origin/conflict",
	}, workspace.ModeExec)
	if !conflictRes.IsError || conflictRes.Telemetry.ErrorCode != toolspec.ErrCodeRebaseConflict || !strings.Contains(conflictRes.Text, "pkg/calc.go") {
		t.Fatalf("expected ErrCodeRebaseConflict structured JSON error, got %+v", conflictRes)
	}

	unresolvedRes := execSvc.Execute(context.Background(), "github_rebase", map[string]any{
		"workspace_id": "ws_wr",
		"action":       "continue",
	}, workspace.ModeExec)
	if !unresolvedRes.IsError || unresolvedRes.Telemetry.ErrorCode != toolspec.ErrCodeConflictUnresolved {
		t.Fatalf("expected ErrCodeConflictUnresolved, got %+v", unresolvedRes)
	}

	cleanRebase := execSvc.Execute(context.Background(), "github_rebase", map[string]any{
		"workspace_id": "ws_wr",
		"action":       "start",
		"onto":         "origin/main",
	}, workspace.ModeExec)
	if cleanRebase.IsError || cleanRebase.Telemetry.ErrorCode != toolspec.ErrCodeOK || !strings.Contains(cleanRebase.Text, `"status": "clean"`) {
		t.Fatalf("clean github_rebase failed: %+v", cleanRebase)
	}
}

func TestGitHubReadWriteCapabilitySplit(t *testing.T) {
	reg := workspace.NewRegistry()
	wsDir := t.TempDir()
	initTestGitRepo(t, wsDir)
	_ = reg.Register(workspace.Workspace{
		ID: "ws_wr", Repo: "graft", Branch: "feat/split", BaseSHA: strings.Repeat("a", 40), Root: wsDir, Mode: workspace.ModeWrite, Kind: workspace.KindSession,
	})

	boolFalse := false
	boolTrue := true
	bridge := &fakeGitHubBridge{}

	// Read enabled, Write disabled.
	roExec, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		MaxMode:  workspace.ModeExec,
		Capabilities: toolspec.CapabilityPolicy{
			AllowMCPGitHub:      true,
			AllowMCPGitHubWrite: &boolFalse,
		},
		GitHub: bridge,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer roExec.Close()

	if res := roExec.Execute(context.Background(), "github_list_repos", map[string]any{}, workspace.ModeRead); res.IsError {
		t.Fatalf("expected github_list_repos allowed when read=true write=false, got %+v", res)
	}
	if res := roExec.Execute(context.Background(), "github_submit_pr", map[string]any{
		"workspace_id": "ws_wr", "title": "feat: blocked",
	}, workspace.ModeExec); !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeUnknownTool {
		t.Fatalf("expected ErrCodeUnknownTool for disabled write tool github_submit_pr, got %+v", res)
	}
	if res := roExec.Execute(context.Background(), "github_merge_pr", map[string]any{
		"workspace_id": "ws_wr", "sha": strings.Repeat("b", 40), "confirm": true,
	}, workspace.ModeExec); !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeUnknownTool {
		t.Fatalf("expected ErrCodeUnknownTool for disabled write tool github_merge_pr, got %+v", res)
	}
	if res := roExec.Execute(context.Background(), "github_rebase", map[string]any{
		"workspace_id": "ws_wr", "action": "start",
	}, workspace.ModeExec); !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeUnknownTool {
		t.Fatalf("expected ErrCodeUnknownTool for disabled write tool github_rebase, got %+v", res)
	}

	// Read disabled (master false), Write explicitly enabled.
	woExec, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		MaxMode:  workspace.ModeExec,
		Capabilities: toolspec.CapabilityPolicy{
			AllowMCPGitHub:      false,
			AllowMCPGitHubWrite: &boolTrue,
		},
		GitHub: bridge,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer woExec.Close()

	if res := woExec.Execute(context.Background(), "github_clone", map[string]any{"repo_url": "example-org/sample-repo"}, workspace.ModeRead); !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeUnknownTool {
		t.Fatalf("expected ErrCodeUnknownTool for disabled read tool github_clone, got %+v", res)
	}
	if res := woExec.Execute(context.Background(), "github_submit_pr", map[string]any{
		"workspace_id": "ws_wr", "title": "feat(test): write enabled [agent-antigravity]",
	}, workspace.ModeExec); res.IsError {
		t.Fatalf("expected github_submit_pr allowed when write=true read=false, got %+v", res)
	}
}
