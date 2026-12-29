package tools

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestRFC0039FleetInspectReadOnlyAndReviewBatchRecord(t *testing.T) {
	dir := t.TempDir()
	reg := workspace.NewRegistry()
	repoRoot := filepath.Join(dir, "repo-a")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	shaA := "1111111111111111111111111111111111111111"
	if err := reg.Register(workspace.Workspace{
		ID:      "base_a",
		Root:    repoRoot,
		Repo:    "org/repo-a",
		Mode:    workspace.ModeRead,
		Kind:    workspace.KindBaseline,
		BaseSHA: shaA,
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	fleets, err := workspace.NewFleetStore(filepath.Join(dir, "fleets"))
	if err != nil {
		t.Fatalf("NewFleetStore: %v", err)
	}
	reviews, err := workspace.NewReviewStore(filepath.Join(dir, "reviews"))
	if err != nil {
		t.Fatalf("NewReviewStore: %v", err)
	}
	notes, err := workspace.NewNotesStore(filepath.Join(dir, "notes"))
	if err != nil {
		t.Fatalf("NewNotesStore: %v", err)
	}
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		Fleets:   fleets,
		Reviews:  reviews,
		Notes:    notes,
		MaxMode:  workspace.ModeExec,
		Capabilities: toolspec.CapabilityPolicy{
			AllowMCPFleet: true,
		},
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()
	ctx := context.Background()

	// Seed fleet and review campaign.
	if res := execSvc.Execute(ctx, "fleet_manage", map[string]any{
		"action":   "upsert",
		"fleet_id": "core",
		"name":     "Core Fleet",
		"repos":    []any{map[string]any{"repo": "org/repo-a", "workspace_id": "base_a"}},
	}, workspace.ModeWrite); res.IsError {
		t.Fatalf("fleet_manage(upsert): %s", res.Text)
	}
	if res := execSvc.Execute(ctx, "review_ledger", map[string]any{
		"action":    "create",
		"review_id": "sota-audit",
		"fleet_id":  "core",
		"title":     "SOTA Audit",
	}, workspace.ModeWrite); res.IsError {
		t.Fatalf("review_ledger(create): %s", res.Text)
	}

	// 1. Read-only fleet_inspect handles default action ('overview'), fleet_list, fleet_get, review_list, review_next_batch in ModeRead.
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"default_overview", map[string]any{"fleet_id": "core"}},
		{"fleet_list", map[string]any{"action": "fleet_list"}},
		{"fleet_get", map[string]any{"action": "fleet_get", "fleet_id": "core"}},
		{"review_list", map[string]any{"action": "review_list"}},
		{"review_next_batch", map[string]any{"action": "review_next_batch", "review_id": "sota-audit", "batch_size": 5}},
		{"review_summary", map[string]any{"action": "review_summary", "review_id": "sota-audit"}},
	} {
		res := execSvc.Execute(ctx, "fleet_inspect", tc.args, workspace.ModeRead)
		if res.IsError {
			t.Fatalf("fleet_inspect(%s) failed in ModeRead: %s", tc.name, res.Text)
		}
	}

	// list_workspaces surfaces explicit error fields instead of silent drop when sandbox is unconfigured.
	lwRes := execSvc.Execute(ctx, "list_workspaces", map[string]any{
		"include_sandbox_status": true,
		"include_limits":         true,
	}, workspace.ModeRead)
	if lwRes.IsError {
		t.Fatalf("list_workspaces failed: %s", lwRes.Text)
	}
	var lwPayload map[string]any
	if err := json.Unmarshal([]byte(lwRes.Text), &lwPayload); err != nil {
		t.Fatalf("unmarshal list_workspaces: %v", err)
	}
	if lwPayload["sandbox_status_error"] == nil || lwPayload["sandbox_limits_error"] == nil {
		t.Fatalf("expected explicit sandbox_status_error and sandbox_limits_error, got %+v", lwPayload)
	}

	// 2. review_ledger(batch_record) denied in ModeRead.
	if res := execSvc.Execute(ctx, "review_ledger", map[string]any{
		"action":    "batch_record",
		"review_id": "sota-audit",
		"findings":  []any{map[string]any{"repo": "org/repo-a", "title": "Should fail"}},
	}, workspace.ModeRead); !res.IsError {
		t.Fatalf("expected ModeRead denial on batch_record")
	}

	// 3. review_ledger(batch_record) atomically saves multiple findings + auto-stamps reviewed_sha in one call.
	batchRes := execSvc.Execute(ctx, "review_ledger", map[string]any{
		"action":    "batch_record",
		"review_id": "sota-audit",
		"findings": []any{
			map[string]any{"repo": "org/repo-a", "severity": "P0", "category": "arch", "path": "a.go", "line": 12, "title": "Finding 1"},
			map[string]any{"repo": "org/repo-a", "severity": "P1", "category": "perf", "path": "b.go", "line": 34, "title": "Finding 2"},
		},
		"repo_updates": []any{
			map[string]any{"repo": "org/repo-a", "status": "reviewed", "summary": "Audited in batch"},
		},
	}, workspace.ModeWrite)
	if batchRes.IsError {
		t.Fatalf("review_ledger(batch_record) failed: %s", batchRes.Text)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(batchRes.Text), &payload); err != nil {
		t.Fatalf("unmarshal batch_record response: %v", err)
	}
	if payload["saved"] != true {
		t.Fatalf("expected saved=true, got %v", payload["saved"])
	}
	if got := int(payload["saved_count"].(float64)); got != 2 {
		t.Fatalf("saved_count = %d, want 2", got)
	}

	// Verify read-only review_get & review_export reflect the committed batch and auto-filled reviewed_sha.
	getRes := execSvc.Execute(ctx, "fleet_inspect", map[string]any{
		"action":    "review_get",
		"review_id": "sota-audit",
	}, workspace.ModeRead)
	if getRes.IsError {
		t.Fatalf("fleet_inspect(review_get) failed: %s", getRes.Text)
	}
	var gotCampaign workspace.ReviewCampaign
	if err := json.Unmarshal([]byte(getRes.Text), &gotCampaign); err != nil {
		t.Fatalf("unmarshal review_get: %v", err)
	}
	if len(gotCampaign.Findings) != 2 {
		t.Fatalf("persisted findings = %d, want 2", len(gotCampaign.Findings))
	}
	if len(gotCampaign.Repos) != 1 || gotCampaign.Repos[0].ReviewedSHA != shaA {
		t.Fatalf("expected auto-filled reviewed_sha=%s, got %+v", shaA, gotCampaign.Repos)
	}

	expRes := execSvc.Execute(ctx, "fleet_inspect", map[string]any{
		"action":    "review_export",
		"review_id": "sota-audit",
	}, workspace.ModeRead)
	if expRes.IsError {
		t.Fatalf("fleet_inspect(review_export) failed: %s", expRes.Text)
	}
}

func TestRFC0039WorkspaceNotesAppendFindingsAndGitReadOnlyAndCompoundCommit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}
	dir := t.TempDir()
	repoDir := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "Tester")
	runGit("config", "user.email", "tester@example.com")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "init")

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:   "ws_git1",
		Root: repoDir,
		Repo: "org/repo",
		Mode: workspace.ModeWrite,
		Kind: workspace.KindSession,
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	notes, err := workspace.NewNotesStore(filepath.Join(dir, "notes"))
	if err != nil {
		t.Fatalf("NewNotesStore: %v", err)
	}
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		Notes:    notes,
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()
	ctx := context.Background()

	// 1. workspace_notes append_findings batch + rejects all-whitespace batch.
	noteRes := execSvc.Execute(ctx, "workspace_notes", map[string]any{
		"workspace_id":    "ws_git1",
		"action":          "set",
		"append_findings": []any{"item-1", "item-2", "item-3"},
	}, workspace.ModeWrite)
	if noteRes.IsError {
		t.Fatalf("workspace_notes(append_findings) failed: %s", noteRes.Text)
	}
	blankNoteRes := execSvc.Execute(ctx, "workspace_notes", map[string]any{
		"workspace_id":    "ws_git1",
		"action":          "set",
		"append_findings": []any{"   ", "\t"},
	}, workspace.ModeWrite)
	if !blankNoteRes.IsError {
		t.Fatalf("expected error on all-whitespace append_findings")
	}

	// 2. git_inspect branch_list and stash_list in ModeRead.
	for _, act := range []string{"branch_list", "stash_list"} {
		res := execSvc.Execute(ctx, "git_inspect", map[string]any{
			"workspace_id": "ws_git1",
			"action":       act,
		}, workspace.ModeRead)
		if res.IsError {
			t.Fatalf("git_inspect(%s) failed in ModeRead: %s", act, res.Text)
		}
	}

	// 2b. Compound commit rejects explicit empty stage_paths and rolls back created branch when commit fails (nothing to commit).
	emptyStageRes := execSvc.Execute(ctx, "git_manage", map[string]any{
		"workspace_id": "ws_git1",
		"action":       "commit",
		"stage_paths":  []any{},
		"message":      "empty stage_paths",
	}, workspace.ModeWrite)
	if !emptyStageRes.IsError {
		t.Fatalf("expected error on empty stage_paths")
	}
	failCommitRes := execSvc.Execute(ctx, "git_manage", map[string]any{
		"workspace_id":  "ws_git1",
		"action":        "commit",
		"create_branch": "feat/should-rollback",
		"message":       "nothing staged so commit fails",
	}, workspace.ModeWrite)
	if !failCommitRes.IsError {
		t.Fatalf("expected commit failure with nothing staged")
	}
	blAfterFail := execSvc.Execute(ctx, "git_inspect", map[string]any{
		"workspace_id": "ws_git1",
		"action":       "branch_list",
	}, workspace.ModeRead)
	var blOut map[string]any
	if err := json.Unmarshal([]byte(blAfterFail.Text), &blOut); err != nil {
		t.Fatalf("unmarshal branch_list: %v", err)
	}
	if blOut["branch"] != "main" {
		t.Fatalf("expected rollback back to main after failed compound commit, got branch=%v (%s)", blOut["branch"], failCommitRes.Text)
	}

	// 3. Compound git_manage(commit) with create_branch + stage_paths in one call.
	if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("content\n"), 0o644); err != nil {
		t.Fatalf("WriteFile a.txt: %v", err)
	}
	commitRes := execSvc.Execute(ctx, "git_manage", map[string]any{
		"workspace_id":  "ws_git1",
		"action":        "commit",
		"create_branch": "feat/compound-commit",
		"stage_paths":   []any{"a.txt"},
		"message":       "feat: single-call branch stage commit",
	}, workspace.ModeWrite)
	if commitRes.IsError {
		t.Fatalf("git_manage compound commit failed: %s", commitRes.Text)
	}
	var commitOut map[string]any
	if err := json.Unmarshal([]byte(commitRes.Text), &commitOut); err != nil {
		t.Fatalf("unmarshal commit output: %v", err)
	}
	if commitOut["branch"] != "feat/compound-commit" {
		t.Fatalf("branch = %v, want feat/compound-commit", commitOut["branch"])
	}

	// 4. Compound commit rejects sensitive path smuggling under stage_all.
	if err := os.WriteFile(filepath.Join(repoDir, ".env"), []byte("SECRET=1\n"), 0o644); err != nil {
		t.Fatalf("WriteFile .env: %v", err)
	}
	sensRes := execSvc.Execute(ctx, "git_manage", map[string]any{
		"workspace_id": "ws_git1",
		"action":       "commit",
		"stage_all":    true,
		"message":      "should fail on .env",
	}, workspace.ModeWrite)
	if !sensRes.IsError {
		t.Fatalf("expected sensitive path denial on compound commit stage_all")
	}
}
