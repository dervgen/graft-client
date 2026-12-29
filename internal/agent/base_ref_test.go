package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
)

func runTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	res, err := gitx.Run(context.Background(), gitx.Options{
		Dir:                    dir,
		AllowLocalFileProtocol: true,
		ExtraEnv: []string{
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		},
		StdoutLimit: 64 * 1024,
		StderrLimit: 64 * 1024,
	}, args...)
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\nstderr: %s", args, dir, err, res.Stderr)
	}
	return strings.TrimSpace(res.Stdout)
}

func commitFile(t *testing.T, dir, relPath, content, msg string) string {
	t.Helper()
	full := filepath.Join(dir, relPath)
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
	runTestGit(t, dir, "add", relPath)
	runTestGit(t, dir, "commit", "-m", msg)
	return runTestGit(t, dir, "rev-parse", "HEAD")
}

// setupRemoteBackedRepo creates a bare origin repository with default branch `defaultBranch`,
// clones it into a local baseline working tree, and returns (bareOrigin, localDir, originDefaultSHA).
func setupRemoteBackedRepo(t *testing.T, defaultBranch string) (string, string, string) {
	t.Helper()
	root := t.TempDir()
	bareDir := filepath.Join(root, "origin.git")
	seedDir := filepath.Join(root, "seed")
	localDir := filepath.Join(root, "local")

	if err := os.MkdirAll(seedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, root, "init", "--bare", bareDir)
	runTestGit(t, bareDir, "symbolic-ref", "HEAD", "refs/heads/"+defaultBranch)

	runTestGit(t, seedDir, "init", "-b", defaultBranch)
	runTestGit(t, seedDir, "config", "user.name", "test")
	runTestGit(t, seedDir, "config", "user.email", "test@example.com")
	sha := commitFile(t, seedDir, "README.md", "origin-"+defaultBranch+"\n", "init "+defaultBranch)
	runTestGit(t, seedDir, "remote", "add", "origin", bareDir)
	runTestGit(t, seedDir, "push", "-u", "origin", defaultBranch)

	runTestGit(t, root, "clone", bareDir, localDir)
	runTestGit(t, localDir, "config", "user.name", "test")
	runTestGit(t, localDir, "config", "user.email", "test@example.com")
	return bareDir, localDir, sha
}

func TestRFC0041ResolveWorktreeBaseRefPriorityAndGuards(t *testing.T) {
	ctx := context.Background()

	t.Run("prefers_origin_HEAD_over_local_temp_branch", func(t *testing.T) {
		_, localDir, originMainSHA := setupRemoteBackedRepo(t, "main")
		runTestGit(t, localDir, "checkout", "-b", "feat/temp-wip")
		tempSHA := commitFile(t, localDir, "wip.txt", "unmerged temp\n", "temp wip commit")

		res, err := resolveWorktreeBaseRef(ctx, localDir, BaseRefResolveOptions{})
		if err != nil {
			t.Fatalf("resolveWorktreeBaseRef: %v", err)
		}
		if res.SHA != originMainSHA {
			t.Fatalf("SHA = %q, want origin/main %q (not temp %q)", res.SHA, originMainSHA, tempSHA)
		}
		if res.Ref != "origin/main" || res.Source != workspace.BaseRefSourceRemoteHead {
			t.Fatalf("got ref=%q source=%q, want origin/main + remote_head", res.Ref, res.Source)
		}
		if !res.DiffersFromSourceHead || res.SourceHeadSHA != tempSHA {
			t.Fatalf("expected DiffersFromSourceHead=true against %q, got %+v", tempSHA, res)
		}
		if !strings.Contains(res.Note(), "origin/main") || !strings.Contains(res.Note(), `ref="HEAD"`) {
			t.Fatalf("unexpected note: %q", res.Note())
		}

		// Explicit ref="HEAD" must override and select the temporary checkout HEAD.
		explicitHead, err := resolveWorktreeBaseRef(ctx, localDir, BaseRefResolveOptions{ExplicitRef: "HEAD"})
		if err != nil {
			t.Fatalf("explicit ref=HEAD: %v", err)
		}
		if explicitHead.SHA != tempSHA || explicitHead.Source != workspace.BaseRefSourceExplicitRef {
			t.Fatalf("explicit HEAD mismatch: %+v", explicitHead)
		}
		if explicitHead.DiffersFromSourceHead || explicitHead.Note() != "" {
			t.Fatalf("explicit HEAD should not emit differs note: %+v", explicitHead)
		}

		// Conflicting explicit sha + ref must fail closed.
		if _, err := resolveWorktreeBaseRef(ctx, localDir, BaseRefResolveOptions{
			ExplicitSHA: originMainSHA,
			ExplicitRef: "HEAD",
		}); !errors.Is(err, ErrWorkdirInvalid) {
			t.Fatalf("expected ErrWorkdirInvalid for conflicting sha+ref, got %v", err)
		}
	})

	t.Run("falls_back_to_origin_main_when_origin_HEAD_unset", func(t *testing.T) {
		_, localDir, originMainSHA := setupRemoteBackedRepo(t, "main")
		runTestGit(t, localDir, "update-ref", "-d", "--no-deref", "refs/remotes/origin/HEAD")
		runTestGit(t, localDir, "checkout", "-b", "tmp/scratch")
		_ = commitFile(t, localDir, "scratch.txt", "scratch\n", "scratch")

		res, err := resolveWorktreeBaseRef(ctx, localDir, BaseRefResolveOptions{})
		if err != nil {
			t.Fatalf("resolveWorktreeBaseRef: %v", err)
		}
		if res.SHA != originMainSHA || res.Ref != "origin/main" || res.Source != workspace.BaseRefSourceRemoteDefault {
			t.Fatalf("unexpected remote_default resolution: %+v", res)
		}
	})

	t.Run("uses_non_temp_hint_branch_for_custom_trunk_and_rejects_temp_hint", func(t *testing.T) {
		bareDir, localDir, developSHA := setupRemoteBackedRepo(t, "develop")
		runTestGit(t, localDir, "update-ref", "-d", "--no-deref", "refs/remotes/origin/HEAD")
		runTestGit(t, localDir, "checkout", "-b", "feat/wip-pushed")
		wipSHA := commitFile(t, localDir, "wip.txt", "wip\n", "wip commit")
		runTestGit(t, localDir, "push", "-u", "origin", "feat/wip-pushed")
		_ = bareDir

		// Non-temporary trunk hint "develop" resolves to origin/develop.
		res, err := resolveWorktreeBaseRef(ctx, localDir, BaseRefResolveOptions{HintBranch: "develop"})
		if err != nil {
			t.Fatalf("resolveWorktreeBaseRef(develop): %v", err)
		}
		if res.SHA != developSHA || res.Ref != "origin/develop" || res.Source != workspace.BaseRefSourceRemoteHint {
			t.Fatalf("expected origin/develop (remote_hint), got %+v", res)
		}

		// Temporary hint "feat/wip-pushed" is ignored (must not be treated as trunk).
		resTempHint, err := resolveWorktreeBaseRef(ctx, localDir, BaseRefResolveOptions{HintBranch: "feat/wip-pushed"})
		if err != nil {
			t.Fatalf("resolveWorktreeBaseRef(temp hint): %v", err)
		}
		if resTempHint.Source == workspace.BaseRefSourceRemoteHint {
			t.Fatalf("temporary branch hint must not resolve as remote_hint: %+v", resTempHint)
		}
		if resTempHint.SHA != wipSHA || resTempHint.Source != workspace.BaseRefSourceLocalHead {
			t.Fatalf("expected fallback to local_head when no trunk exists, got %+v", resTempHint)
		}
	})

	t.Run("offline_repo_without_origin_prefers_local_main_over_temp_branch", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "offline")
		mainSHA := initFixtureGitRepo(t, dir, "offline-main\n")
		runTestGit(t, dir, "checkout", "-b", "tmp/local-work")
		_ = commitFile(t, dir, "local.txt", "local temp\n", "local temp")

		res, err := resolveWorktreeBaseRef(ctx, dir, BaseRefResolveOptions{})
		if err != nil {
			t.Fatalf("resolveWorktreeBaseRef offline: %v", err)
		}
		if res.SHA != mainSHA || res.Ref != "main" || res.Source != workspace.BaseRefSourceLocalDefault {
			t.Fatalf("expected local_default main %q, got %+v", mainSHA, res)
		}
	})
}

func TestRFC0041WorkdirAndForkWorkspaceAvoidTempBranchAndHandleUnreachableOriginCommit(t *testing.T) {
	ctx := context.Background()
	bareDir, localDir, originV1 := setupRemoteBackedRepo(t, "main")

	// Advance bare origin/main to originV2 via a second clone, then fetch only into
	// refs/remotes/origin/main on localDir while keeping local refs/heads/main at originV1
	// AND checking out a diverging temporary branch feat/tmp at tempSHA.
	// This creates the exact git clone --local hazard: originV2 is NOT reachable from any refs/heads/*.
	secondClone := filepath.Join(t.TempDir(), "second")
	runTestGit(t, filepath.Dir(secondClone), "clone", bareDir, secondClone)
	runTestGit(t, secondClone, "config", "user.name", "test")
	runTestGit(t, secondClone, "config", "user.email", "test@example.com")
	originV2 := commitFile(t, secondClone, "README.md", "origin-main-v2\n", "origin v2")
	runTestGit(t, secondClone, "push", "origin", "main")

	runTestGit(t, localDir, "fetch", "origin")
	runTestGit(t, localDir, "checkout", "-b", "feat/tmp")
	tempSHA := commitFile(t, localDir, "temp_only.txt", "must-not-leak\n", "temp commit")
	if originV1 == originV2 || originV2 == tempSHA {
		t.Fatalf("expected distinct SHAs: v1=%s v2=%s tmp=%s", originV1, originV2, tempSHA)
	}

	// Point origin URL to a deliberately unreachable local path to prove zero network access when fetch=false.
	runTestGit(t, localDir, "remote", "set-url", "origin", filepath.Join(t.TempDir(), "nonexistent-remote.git"))

	reg := workspace.NewRegistry()
	now := time.Now().UTC()
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_base",
		Repo:      "acme/alpha",
		Branch:    "main",
		BaseSHA:   originV1,
		Root:      localDir,
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindBaseline,
		Immutable: true,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 1. fork_workspace (write mode -> git clone --local) must resolve origin/main (originV2)
	//    even though originV2 is only under refs/remotes/origin/main and unreachable from refs/heads/*.
	forker := newLocalWorkspaceForker(t.TempDir(), reg)
	wsWrite, err := forker.ForkWorkspace(ctx, tools.ForkRequest{
		SourceWorkspaceID: "ws_base",
		Mode:              workspace.ModeWrite,
		Purpose:           "rfc0041-write-fork",
		CallerMaxMode:     workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("ForkWorkspace(write) failed: %v", err)
	}
	if wsWrite.BaseSHA != originV2 || wsWrite.BaseRef != "origin/main" || wsWrite.BaseRefSource != workspace.BaseRefSourceRemoteHead {
		t.Fatalf("write fork base mismatch: sha=%q ref=%q source=%q (want %q, origin/main, remote_head)", wsWrite.BaseSHA, wsWrite.BaseRef, wsWrite.BaseRefSource, originV2)
	}
	if _, err := os.Stat(filepath.Join(wsWrite.Root, "temp_only.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("write fork leaked temp_only.txt from temporary branch")
	}
	readme, err := os.ReadFile(filepath.Join(wsWrite.Root, "README.md"))
	if err != nil || string(readme) != "origin-main-v2\n" {
		t.Fatalf("write fork README = %q err=%v, want origin-main-v2", string(readme), err)
	}

	// 2. fork_workspace (read mode -> git worktree add --detach) also resolves origin/main (originV2).
	wsRead, err := forker.ForkWorkspace(ctx, tools.ForkRequest{
		SourceWorkspaceID: "ws_base",
		Mode:              workspace.ModeRead,
		Purpose:           "rfc0041-read-fork",
		CallerMaxMode:     workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("ForkWorkspace(read) failed: %v", err)
	}
	t.Cleanup(func() {
		_, _ = gitx.Run(context.Background(), gitx.Options{Dir: localDir, StdoutLimit: 4096, StderrLimit: 4096}, "worktree", "remove", "--force", wsRead.Root)
	})
	if wsRead.BaseSHA != originV2 || wsRead.BaseRef != "origin/main" {
		t.Fatalf("read fork base mismatch: %+v", wsRead)
	}

	// 3. create_workdir & add_worktree via workdirToolsAdapter (both repo lookup & source_workspace_id,
	//    default offline remote-aligned + explicit ref="HEAD" + fetch=true wiring).
	layout, err := EnsureSandboxLayout(t.TempDir())
	if err != nil {
		t.Fatalf("EnsureSandboxLayout: %v", err)
	}
	makeSnapshotsWritableOnCleanup(t, layout)
	snaps, err := NewHeadSnapshotStore(layout)
	if err != nil {
		t.Fatalf("NewHeadSnapshotStore: %v", err)
	}
	mgr, err := NewWorkdirManager(layout, snaps, StorageCapabilities{DefaultBackend: StorageBackendGitWorktree})
	if err != nil {
		t.Fatalf("NewWorkdirManager: %v", err)
	}
	fetchCalls := 0
	adapter := &workdirToolsAdapter{
		mgr: mgr,
		reg: reg,
		fetchFn: func(_ context.Context, wsID, _ string, _ string, _ time.Duration) (string, string, workspace.Workspace, error) {
			fetchCalls++
			ws, gErr := reg.Get(wsID)
			return originV1, originV2, ws, gErr
		},
	}

	// 3a. create_workdir by repo name (without source_workspace_id) and fetch=false.
	createRes, err := adapter.CreateWorkdir(ctx, tools.CreateWorkdirInput{
		Purpose: "rfc0041-workdir",
		Mode:    workspace.ModeExec,
		Worktrees: []tools.WorkdirWorktreeInput{
			{Repo: "acme/alpha", Backend: string(StorageBackendGitWorktree)},
		},
	})
	if err != nil {
		t.Fatalf("CreateWorkdir by repo failed: %v", err)
	}
	if fetchCalls != 0 {
		t.Fatalf("expected 0 fetch calls when fetch=false, got %d", fetchCalls)
	}
	cm := createRes.(map[string]any)
	wd := cm["workdir"].(ManagedWorkdir)
	wt := wd.Worktrees["alpha"]
	if wt.BaseSHA != originV2 || wt.BaseRef != "origin/main" || wt.BaseRefSource != workspace.BaseRefSourceRemoteHead {
		t.Fatalf("CreateWorkdir worktree base mismatch: %+v", wt)
	}
	if wt.BaseRefNote == "" {
		t.Fatalf("expected BaseRefNote when bypassing source HEAD %s", tempSHA)
	}
	if _, err := os.Stat(filepath.Join(wt.Root, "temp_only.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("worktree leaked temp_only.txt from temporary branch")
	}

	// 3b. add_worktree with explicit ref="HEAD" selects tempSHA.
	addExplicit, err := adapter.AddWorktree(ctx, tools.AddWorktreeInput{
		WorkdirID: wd.ID,
		Worktree: tools.WorkdirWorktreeInput{
			SourceWorkspaceID: "ws_base",
			Alias:             "alpha-head",
			Ref:               "HEAD",
			Backend:           string(StorageBackendGitWorktree),
		},
	})
	if err != nil {
		t.Fatalf("AddWorktree(ref=HEAD) failed: %v", err)
	}
	am := addExplicit.(map[string]any)
	if am["base_sha"] != tempSHA || am["base_ref"] != "HEAD" || am["base_ref_source"] != string(workspace.BaseRefSourceExplicitRef) {
		t.Fatalf("AddWorktree(ref=HEAD) mismatch: %+v", am)
	}
	if _, exists := am["base_ref_note"]; exists {
		t.Fatalf("explicit ref=HEAD should not emit base_ref_note: %+v", am)
	}

	// 3c. add_worktree with fetch=true invokes fetchFn and fails closed when fetchFn is nil.
	if _, err := adapter.AddWorktree(ctx, tools.AddWorktreeInput{
		WorkdirID: wd.ID,
		Worktree: tools.WorkdirWorktreeInput{
			Repo:    "acme/alpha",
			Alias:   "alpha-fetched",
			Fetch:   true,
			Backend: string(StorageBackendGitWorktree),
		},
	}); err != nil {
		t.Fatalf("AddWorktree(fetch=true) failed: %v", err)
	}
	if fetchCalls != 1 {
		t.Fatalf("expected 1 fetch call for fetch=true, got %d", fetchCalls)
	}

	noFetchAdapter := &workdirToolsAdapter{mgr: mgr, reg: reg}
	_, err = noFetchAdapter.AddWorktree(ctx, tools.AddWorktreeInput{
		WorkdirID: wd.ID,
		Worktree: tools.WorkdirWorktreeInput{
			Repo:  "acme/alpha",
			Alias: "alpha-nofetch",
			Fetch: true,
		},
	})
	var wte *tools.WorkdirToolError
	if !errors.As(err, &wte) || wte.Code != toolspec.ErrCodeGitHubUnavailable {
		t.Fatalf("expected E_GITHUB_UNAVAILABLE when fetch=true without fetchFn, got %v", err)
	}
}
