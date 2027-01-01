package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
)

func TestMergePRCleanupWorktreeAndCrossRepoCarrierProtection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls/42"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"head": map[string]any{"ref": "feat/target-pr"},
				"base": map[string]any{"ref": "main"},
			})
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/pulls/42/merge"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"merged":  true,
				"sha":     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"message": "Pull Request successfully merged",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	store, err := NewGitHostStore(tmp)
	if err != nil {
		t.Fatal(err)
	}
	acc, err := store.Add(AddGitAccountInput{
		Provider:      ProviderGitHub,
		Host:          srv.URL,
		Label:         "Test",
		Token:         "ghp_" + "mergecleanuptesttoken123",
		RepoAllowlist: []string{"acme/*"},
		IsDefault:     true,
	})
	if err != nil {
		t.Fatal(err)
	}

	makeCleanRepo := func(name string) string {
		dir := filepath.Join(tmp, "workspaces", name)
		initFixtureGitRepo(t, dir, "v1\n")
		return dir
	}

	carrierDir := makeCleanRepo("carrier-repo-a")
	otherSamePRDir := makeCleanRepo("other-repo-c")
	targetDir := makeCleanRepo("target-repo-b")

	reg := workspace.NewRegistry()
	now := time.Now().UTC()
	for _, ws := range []workspace.Workspace{
		{
			ID:         "ws_carrier_a",
			Repo:       "acme/repo-a",
			RepoURL:    srv.URL + "/acme/repo-a",
			BoundKeyID: acc.ID,
			Branch:     "main",
			Root:       carrierDir,
			Mode:       workspace.ModeWrite,
			Kind:       workspace.KindSession,
			CreatedAt:  now,
			ExpiresAt:  now.Add(time.Hour),
		},
		{
			ID:         "ws_other_c",
			Repo:       "acme/repo-c",
			RepoURL:    srv.URL + "/acme/repo-c",
			BoundKeyID: acc.ID,
			Branch:     "feat/unrelated",
			PRNumber:   42, // same PR number on a DIFFERENT repo must NEVER be cleaned
			Root:       otherSamePRDir,
			Mode:       workspace.ModeWrite,
			Kind:       workspace.KindSession,
			CreatedAt:  now,
			ExpiresAt:  now.Add(time.Hour),
		},
		{
			ID:           "ws_target_b",
			Repo:         "acme/repo-b",
			RepoURL:      srv.URL + "/acme/repo-b",
			BoundKeyID:   acc.ID,
			Branch:       "feat/target-pr",
			PRHeadBranch: "feat/target-pr",
			PRNumber:     42,
			Root:         targetDir,
			Mode:         workspace.ModeWrite,
			Kind:         workspace.KindSession,
			CreatedAt:    now,
			ExpiresAt:    now.Add(time.Hour),
		},
	} {
		if err := reg.Register(ws); err != nil {
			t.Fatal(err)
		}
	}

	autoTrue := true
	sandboxMgr := NewSandboxManager(tmp, reg, nil, nil, StorageCapabilities{}, ResourceConfig{AutoCleanupMergedPR: &autoTrue}, nil)
	gh := newLocalGitHubBridge(tmp, reg, store)
	gh.onPRMerged = func(ctx context.Context, workspaceID, repo, branch string, prNumber int, cleanupWorktree *bool) []string {
		return sandboxMgr.CleanupMergedPRWithMode(ctx, workspaceID, repo, branch, prNumber, cleanupWorktree)
	}

	// 1. Explicit cleanup_worktree=false suppresses cleanup even when auto_cleanup_merged_pr=true.
	cleanupFalse := false
	res1, err := gh.MergePR(context.Background(), tools.GitHubMergePRRequest{
		WorkspaceID:     "ws_carrier_a",
		RepoURL:         srv.URL + "/acme/repo-b",
		PullNumber:      42,
		SHA:             "1111111111111111111111111111111111111111",
		CleanupWorktree: &cleanupFalse,
	})
	if err != nil {
		t.Fatalf("MergePR(cleanup_worktree=false) failed: %v", err)
	}
	if res1.WorkspaceCleaned || len(res1.CleanedWorkspaces) != 0 {
		t.Fatalf("expected zero cleaned workspaces when cleanup_worktree=false, got %+v", res1)
	}
	if _, err := reg.Get("ws_carrier_a"); err != nil {
		t.Fatalf("carrier workspace ws_carrier_a was unexpectedly removed: %v", err)
	}
	if _, err := reg.Get("ws_target_b"); err != nil {
		t.Fatalf("target workspace ws_target_b should remain when cleanup_worktree=false: %v", err)
	}

	// 2. Cross-repo merge with nil cleanup_worktree (auto_cleanup_merged_pr=true) MUST clean only ws_target_b,
	// preserving both ws_carrier_a (different repo) and ws_other_c (different repo with same PR #42).
	res2, err := gh.MergePR(context.Background(), tools.GitHubMergePRRequest{
		WorkspaceID: "ws_carrier_a",
		RepoURL:     srv.URL + "/acme/repo-b",
		PullNumber:  42,
		SHA:         "1111111111111111111111111111111111111111",
	})
	if err != nil {
		t.Fatalf("MergePR(cross-repo auto) failed: %v", err)
	}
	if !res2.WorkspaceCleaned || len(res2.CleanedWorkspaces) != 1 || res2.CleanedWorkspaces[0] != "ws_target_b" {
		t.Fatalf("expected only [ws_target_b] cleaned, got %+v", res2.CleanedWorkspaces)
	}
	if _, err := reg.Get("ws_carrier_a"); err != nil {
		t.Fatalf("carrier workspace ws_carrier_a must NOT be cleaned on cross-repo merge: %v", err)
	}
	if _, err := reg.Get("ws_other_c"); err != nil {
		t.Fatalf("unrelated repo workspace ws_other_c (same PR #42) must NOT be cleaned: %v", err)
	}
	if _, err := reg.Get("ws_target_b"); err == nil {
		t.Fatal("expected ws_target_b to be cleaned after cross-repo merge")
	}

	// 3. Explicit cleanup_worktree=true cleans matching workspace even when policy auto_cleanup_merged_pr=false.
	autoFalse := false
	sandboxMgrOff := NewSandboxManager(tmp, reg, nil, nil, StorageCapabilities{}, ResourceConfig{AutoCleanupMergedPR: &autoFalse}, nil)
	gh.onPRMerged = func(ctx context.Context, workspaceID, repo, branch string, prNumber int, cleanupWorktree *bool) []string {
		return sandboxMgrOff.CleanupMergedPRWithMode(ctx, workspaceID, repo, branch, prNumber, cleanupWorktree)
	}
	sameRepoDir := makeCleanRepo("same-repo-a")
	if err := reg.Register(workspace.Workspace{
		ID:           "ws_same_a",
		Repo:         "acme/repo-a",
		RepoURL:      srv.URL + "/acme/repo-a",
		BoundKeyID:   acc.ID,
		Branch:       "feat/target-pr",
		PRHeadBranch: "feat/target-pr",
		PRNumber:     42,
		Root:         sameRepoDir,
		Mode:         workspace.ModeWrite,
		Kind:         workspace.KindSession,
		CreatedAt:    now,
		ExpiresAt:    now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	cleanupTrue := true
	res3, err := gh.MergePR(context.Background(), tools.GitHubMergePRRequest{
		WorkspaceID:     "ws_same_a",
		PullNumber:      42,
		SHA:             "1111111111111111111111111111111111111111",
		CleanupWorktree: &cleanupTrue,
	})
	if err != nil {
		t.Fatalf("MergePR(cleanup_worktree=true) failed: %v", err)
	}
	if !res3.WorkspaceCleaned || len(res3.CleanedWorkspaces) != 1 || res3.CleanedWorkspaces[0] != "ws_same_a" {
		t.Fatalf("expected [ws_same_a] cleaned when cleanup_worktree=true, got %+v", res3.CleanedWorkspaces)
	}
}

func TestBaselineReuseUpgradesForkCeilingAndFleetSyncRefreshesSiblings(t *testing.T) {
	tmp := t.TempDir()
	bareDir := filepath.Join(tmp, "alpha.git")
	workDir := filepath.Join(tmp, "work")
	baseReadDir := filepath.Join(tmp, "base-read")
	baseExecDir := filepath.Join(tmp, "base-exec")
	if err := os.MkdirAll(bareDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGitAt(t, bareDir, "init", "--bare", "-b", "main")
	initFixtureGitRepo(t, workDir, "v1\n")
	runGitAt(t, workDir, "remote", "add", "origin", bareDir)
	runGitAt(t, workDir, "push", "-u", "origin", "main")
	runGitAt(t, tmp, "clone", bareDir, baseReadDir)
	runGitAt(t, tmp, "clone", bareDir, baseExecDir)
	sha1 := runGitAt(t, baseReadDir, "rev-parse", "HEAD")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/info/refs") && r.URL.Query().Get("service") == "git-upload-pack":
			w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
			header := "# service=git-upload-pack\n"
			_, _ = w.Write([]byte("001e" + header + "0000"))
			cmd := exec.Command("git", "upload-pack", "--stateless-rpc", "--advertise-refs", bareDir)
			cmd.Stdout = w
			_ = cmd.Run()
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git-upload-pack"):
			w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
			cmd := exec.Command("git", "upload-pack", "--stateless-rpc", bareDir)
			cmd.Stdin = r.Body
			cmd.Stdout = w
			_ = cmd.Run()
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	store, err := NewGitHostStore(tmp)
	if err != nil {
		t.Fatal(err)
	}
	acc, err := store.Add(AddGitAccountInput{
		Provider:      ProviderGitHub,
		Host:          srv.URL,
		Label:         "Mock",
		Token:         "ghp_" + "siblingtestsync123456789",
		RepoAllowlist: []string{"acme/*"},
		IsDefault:     true,
	})
	if err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	now := time.Now().UTC()
	if err := reg.Register(workspace.Workspace{
		ID:          "ws_alpha_read",
		Repo:        "acme/alpha",
		RepoURL:     srv.URL + "/acme/alpha",
		BoundKeyID:  acc.ID,
		Branch:      "main",
		BaseSHA:     sha1,
		Root:        baseReadDir,
		Mode:        workspace.ModeRead,
		ForkCeiling: workspace.ModeRead,
		Kind:        workspace.KindBaseline,
		Immutable:   true,
		CreatedAt:   now,
		ExpiresAt:   now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	gh := newLocalGitHubBridge(tmp, reg, store)

	// 1. Reusing existing read baseline with mode=exec must upgrade BOTH Mode and ForkCeiling.
	reused, err := gh.CloneRepo(context.Background(), tools.GitHubCloneRequest{
		RepoURL:       srv.URL + "/acme/alpha",
		Ref:           "main",
		KeyID:         acc.ID,
		Mode:          string(workspace.ModeExec),
		Kind:          string(workspace.KindBaseline),
		CallerMaxMode: workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("CloneRepo baseline reuse failed: %v", err)
	}
	if reused.ID != "ws_alpha_read" || reused.Mode != workspace.ModeExec || reused.EffectiveForkCeiling() != workspace.ModeExec {
		t.Fatalf("expected upgraded ForkCeiling=exec on reused baseline, got id=%s mode=%s ceiling=%s", reused.ID, reused.Mode, reused.EffectiveForkCeiling())
	}

	// 2. Register a second explicitly Pinned sibling baseline for the same repo and push v2;
	// PLAN-0059 (ARCH-59-03): fleet sync refreshes additional siblings only when explicitly Pinned.
	if err := reg.Register(workspace.Workspace{
		ID:          "ws_alpha_exec_dup",
		Repo:        "acme/alpha",
		RepoURL:     srv.URL + "/acme/alpha",
		BoundKeyID:  acc.ID,
		Branch:      "main",
		BaseSHA:     sha1,
		Root:        baseExecDir,
		Mode:        workspace.ModeExec,
		ForkCeiling: workspace.ModeExec,
		Kind:        workspace.KindBaseline,
		Immutable:   true,
		Pinned:      true,
		CreatedAt:   now,
		ExpiresAt:   now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitAt(t, workDir, "add", "README.md")
	runGitAt(t, workDir, "commit", "-m", "v2")
	runGitAt(t, workDir, "push", "origin", "main")
	sha2 := runGitAt(t, workDir, "rev-parse", "HEAD")

	fleets, err := workspace.NewFleetStore(filepath.Join(tmp, "fleets"))
	if err != nil {
		t.Fatal(err)
	}
	fb := newLocalFleetSyncBridge(tmp, fleets, reg, gh, gh)
	defer fb.Close()

	syncRes := fb.syncOneRepo(
		context.Background(),
		"flt_sib",
		workspace.FleetRepo{
			Repo:        "acme/alpha",
			RepoURL:     srv.URL + "/acme/alpha",
			WorkspaceID: "ws_alpha_read",
		},
		"main",
		tools.FleetSyncRequest{CallerMax: workspace.ModeWrite},
		time.Hour,
	)
	if syncRes.Status != "synced" || syncRes.BaseSHA != sha2 {
		t.Fatalf("syncOneRepo failed: res=%+v want sha=%s", syncRes, sha2)
	}
	sibWS, err := reg.Get("ws_alpha_exec_dup")
	if err != nil {
		t.Fatal(err)
	}
	if sibWS.BaseSHA != sha2 {
		t.Fatalf("expected sibling baseline ws_alpha_exec_dup refreshed to %s, got %s", sha2, sibWS.BaseSHA)
	}
}
