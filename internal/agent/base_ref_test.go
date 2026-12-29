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

	// 3c. add_worktree with fetch=true invokes fetchFn, preserves remote_head provenance (Q-41-03),
	//     and fails closed when fetchFn is nil.
	fetchedRes, err := adapter.AddWorktree(ctx, tools.AddWorktreeInput{
		WorkdirID: wd.ID,
		Worktree: tools.WorkdirWorktreeInput{
			Repo:    "acme/alpha",
			Alias:   "alpha-fetched",
			Fetch:   true,
			Backend: string(StorageBackendGitWorktree),
		},
	})
	if err != nil {
		t.Fatalf("AddWorktree(fetch=true) failed: %v", err)
	}
	if fetchCalls != 1 {
		t.Fatalf("expected 1 fetch call for fetch=true, got %d", fetchCalls)
	}
	fm := fetchedRes.(map[string]any)
	if fm["base_ref"] != "origin/main" || fm["base_ref_source"] != string(workspace.BaseRefSourceRemoteHead) {
		t.Fatalf("Q-41-03: AddWorktree(fetch=true) must preserve origin/main + remote_head, got %+v", fm)
	}

	// Q-41-06: CreateWorkdir response carries OutputSchema top-level fields alongside legacy workdir.
	if cm["mode"] != string(workspace.ModeExec) || cm["purpose"] != "rfc0041-workdir" || cm["status"] != "active" {
		t.Fatalf("Q-41-06: CreateWorkdir missing top-level OutputSchema fields: %+v", cm)
	}
	if _, ok := cm["worktrees"].([]ManagedWorktree); !ok {
		t.Fatalf("Q-41-06: CreateWorkdir missing top-level worktrees slice: %T", cm["worktrees"])
	}
	if _, ok := cm["ro_mounts"].([]ManagedRoMount); !ok {
		t.Fatalf("Q-41-06: CreateWorkdir missing top-level ro_mounts slice: %T", cm["ro_mounts"])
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

func TestRFC0041Wave5HardeningPreflightSnapshotNonPoisoningFetchRemoteRefAndSameSHADetach(t *testing.T) {
	ctx := context.Background()
	bareDir, localDir, originMainSHA := setupRemoteBackedRepo(t, "main")

	// Create a remote-only branch "release-v2" on bareDir (not present as refs/heads/release-v2 on localDir).
	second := filepath.Join(t.TempDir(), "second")
	runTestGit(t, filepath.Dir(second), "clone", bareDir, second)
	runTestGit(t, second, "config", "user.name", "test")
	runTestGit(t, second, "config", "user.email", "test@example.com")
	runTestGit(t, second, "checkout", "-b", "release-v2")
	releaseSHA := commitFile(t, second, "release.txt", "v2\n", "release v2")
	runTestGit(t, second, "push", "-u", "origin", "release-v2")

	// Checkout a local temporary branch at the EXACT SAME commit as origin/main (Q-41-04).
	runTestGit(t, localDir, "checkout", "-b", "feat/same-sha")

	reg := workspace.NewRegistry()
	now := time.Now().UTC()
	for _, ws := range []workspace.Workspace{
		{
			ID: "ws_base_exec", Repo: "acme/alpha", Branch: "main", BaseSHA: originMainSHA,
			Root: localDir, Mode: workspace.ModeExec, ForkCeiling: workspace.ModeExec,
			Kind: workspace.KindBaseline, Immutable: true, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		},
		{
			ID: "ws_base_ro", Repo: "acme/ro", Branch: "main", BaseSHA: originMainSHA,
			Root: localDir, Mode: workspace.ModeExec, ForkCeiling: workspace.ModeRead,
			Kind: workspace.KindBaseline, Immutable: true, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		},
	} {
		if err := reg.Register(ws); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Q-41-04: writable fork when baseline is on feat/same-sha at same SHA as origin/main
	//    must detach HEAD (not stay on branch feat/same-sha) and report Branch="main".
	forker := newLocalWorkspaceForker(t.TempDir(), reg)
	forkFetchCalls := 0
	forker.fetchFn = func(_ context.Context, wsID, ref, _ string, _ time.Duration) (string, string, workspace.Workspace, error) {
		forkFetchCalls++
		ws, err := reg.Get(wsID)
		return originMainSHA, originMainSHA, ws, err
	}
	resSame, err := forker.ForkWorkspaceWithMeta(ctx, tools.ForkRequest{
		SourceWorkspaceID: "ws_base_exec",
		Mode:              workspace.ModeWrite,
		Purpose:           "same-sha-test",
		CallerMaxMode:     workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("ForkWorkspaceWithMeta(same-sha): %v", err)
	}
	gotHeadBranch := runTestGit(t, resSame.Workspace.Root, "rev-parse", "--abbrev-ref", "HEAD")
	if gotHeadBranch != "HEAD" {
		t.Fatalf("Q-41-04: expected detached HEAD in cloned fork, got branch %q", gotHeadBranch)
	}
	if resSame.Workspace.Branch != "main" || resSame.Workspace.BaseRef != "origin/main" {
		t.Fatalf("Q-41-04: expected Branch=main BaseRef=origin/main, got %+v", resSame.Workspace)
	}

	// 2. Q-41-01 + Q-41-05: ForkWorkspace enforces ForkCeiling and ro_deps BEFORE calling fetchFn.
	if _, err := forker.ForkWorkspace(ctx, tools.ForkRequest{
		SourceWorkspaceID: "ws_base_ro",
		Mode:              workspace.ModeWrite,
		Purpose:           "exceed-ceiling",
		CallerMaxMode:     workspace.ModeExec,
		Fetch:             true,
	}); !errors.Is(err, tools.ErrForkModeDenied) {
		t.Fatalf("Q-41-05: expected ErrForkModeDenied from ForkCeiling=read, got %v", err)
	}
	if _, err := forker.ForkWorkspace(ctx, tools.ForkRequest{
		SourceWorkspaceID: "ws_base_exec",
		Mode:              workspace.ModeWrite,
		Purpose:           "bad-ro-dep",
		RoDeps:            []string{"ws_nonexistent"},
		CallerMaxMode:     workspace.ModeExec,
		Fetch:             true,
	}); !errors.Is(err, tools.ErrForkInvalid) {
		t.Fatalf("Q-41-01: expected ErrForkInvalid for bad ro_dep, got %v", err)
	}
	if forkFetchCalls != 0 {
		t.Fatalf("Q-41-01: ForkWorkspace invoked fetchFn (%d times) before local preflight failed", forkFetchCalls)
	}

	// 3. Q-41-02 + Q-41-06: Commit a diverging temp commit on localDir; verify ForkWorkspaceWithMeta
	//    emits BaseRefNote and HeadSnapshotStore.CurrentSnapshot is NOT poisoned by explicit ref="HEAD".
	tempSHA := commitFile(t, localDir, "temp.txt", "temp\n", "temp commit")
	resNote, err := forker.ForkWorkspaceWithMeta(ctx, tools.ForkRequest{
		SourceWorkspaceID: "ws_base_exec",
		Mode:              workspace.ModeWrite,
		Purpose:           "note-check",
		CallerMaxMode:     workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("ForkWorkspaceWithMeta(note-check): %v", err)
	}
	if !strings.Contains(resNote.BaseRefNote, "origin/main") {
		t.Fatalf("Q-41-06: expected BaseRefNote mentioning origin/main, got %q", resNote.BaseRefNote)
	}

	layout, err := EnsureSandboxLayout(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	makeSnapshotsWritableOnCleanup(t, layout)
	snaps, err := NewHeadSnapshotStore(layout)
	if err != nil {
		t.Fatal(err)
	}
	snapTrunk, _, err := snaps.EnsureSnapshotWithOptions(ctx, "alpha", "acme/alpha", localDir, EnsureSnapshotOptions{})
	if err != nil || snapTrunk.SHA != originMainSHA {
		t.Fatalf("EnsureSnapshot trunk = (%+v, %v), want %s", snapTrunk, err, originMainSHA)
	}
	snapTemp, _, err := snaps.EnsureSnapshotWithOptions(ctx, "alpha", "acme/alpha", localDir, EnsureSnapshotOptions{Ref: "HEAD"})
	if err != nil || snapTemp.SHA != tempSHA {
		t.Fatalf("EnsureSnapshot explicit HEAD = (%+v, %v), want %s", snapTemp, err, tempSHA)
	}
	cur, ok := snaps.CurrentSnapshot("alpha")
	if !ok || cur.SHA != originMainSHA {
		t.Fatalf("Q-41-02: explicit ref=HEAD poisoned CurrentSnapshot: got %q, want trunk %q", cur.SHA, originMainSHA)
	}

	// 4. Q-41-01 + Q-41-03 on workdirToolsAdapter:
	//    - unauthorized owner / missing workdir / duplicate alias with fetch=true must NOT call fetchFn;
	//    - authorized fetch=true + ref="release-v2" (remote-only branch) resolves origin/release-v2 cleanly.
	mgr, err := NewWorkdirManager(layout, snaps, StorageCapabilities{DefaultBackend: StorageBackendGitWorktree})
	if err != nil {
		t.Fatal(err)
	}
	wdFetchCalls := 0
	adapter := &workdirToolsAdapter{
		mgr: mgr,
		reg: reg,
		fetchFn: func(_ context.Context, wsID, ref, _ string, _ time.Duration) (string, string, workspace.Workspace, error) {
			wdFetchCalls++
			if ref == "release-v2" {
				runTestGit(t, localDir, "fetch", "origin", "+refs/heads/release-v2:refs/remotes/origin/release-v2")
				ws, gErr := reg.Get(wsID)
				ws.Branch = "release-v2"
				return originMainSHA, releaseSHA, ws, gErr
			}
			ws, gErr := reg.Get(wsID)
			return originMainSHA, originMainSHA, ws, gErr
		},
	}

	ownerA := tools.WithSessionOwner(ctx, tools.SessionOwner{SessionID: "sess_owner_a"})
	ownerB := tools.WithSessionOwner(ctx, tools.SessionOwner{SessionID: "sess_owner_b"})

	wdOut, err := adapter.CreateWorkdir(ownerA, tools.CreateWorkdirInput{
		Purpose: "q41-preflight",
		Mode:    workspace.ModeExec,
		Worktrees: []tools.WorkdirWorktreeInput{
			{SourceWorkspaceID: "ws_base_exec", Alias: "alpha", Backend: string(StorageBackendGitWorktree)},
		},
	})
	if err != nil {
		t.Fatalf("CreateWorkdir ownerA: %v", err)
	}
	wdID := wdOut.(map[string]any)["workdir_id"].(string)

	// Unauthorized ownerB calling AddWorktree(fetch=true) must fail BEFORE network fetch.
	if _, err := adapter.AddWorktree(ownerB, tools.AddWorktreeInput{
		WorkdirID: wdID,
		Worktree:  tools.WorkdirWorktreeInput{SourceWorkspaceID: "ws_base_exec", Alias: "hijack", Fetch: true},
	}); err == nil {
		t.Fatal("Q-41-01: expected session mismatch error for ownerB")
	}
	// Missing workdir with fetch=true must fail BEFORE network fetch.
	if _, err := adapter.AddWorktree(ownerA, tools.AddWorktreeInput{
		WorkdirID: "wd_000000000000",
		Worktree:  tools.WorkdirWorktreeInput{SourceWorkspaceID: "ws_base_exec", Alias: "missing", Fetch: true},
	}); err == nil {
		t.Fatal("Q-41-01: expected not found error for missing workdir")
	}
	// Duplicate alias with fetch=true must fail BEFORE network fetch.
	if _, err := adapter.AddWorktree(ownerA, tools.AddWorktreeInput{
		WorkdirID: wdID,
		Worktree:  tools.WorkdirWorktreeInput{SourceWorkspaceID: "ws_base_exec", Alias: "alpha", Fetch: true},
	}); err == nil {
		t.Fatal("Q-41-01: expected duplicate alias error")
	}
	// CreateWorkdir with mode exceeding ceiling + fetch=true must fail BEFORE network fetch.
	if _, err := adapter.CreateWorkdir(ownerA, tools.CreateWorkdirInput{
		Purpose: "ceiling-fail",
		Mode:    workspace.ModeWrite,
		Worktrees: []tools.WorkdirWorktreeInput{
			{SourceWorkspaceID: "ws_base_ro", Fetch: true},
		},
	}); err == nil {
		t.Fatal("Q-41-01: expected ceiling error on CreateWorkdir")
	}
	if wdFetchCalls != 0 {
		t.Fatalf("Q-41-01: workdirToolsAdapter invoked fetchFn (%d times) before local preflight passed", wdFetchCalls)
	}

	// Q-41-03: fetch=true + ref="release-v2" (remote-only branch) resolves origin/release-v2.
	relRes, err := adapter.AddWorktree(ownerA, tools.AddWorktreeInput{
		WorkdirID: wdID,
		Worktree: tools.WorkdirWorktreeInput{
			SourceWorkspaceID: "ws_base_exec",
			Alias:             "alpha-rel",
			Ref:               "release-v2",
			Fetch:             true,
			Backend:           string(StorageBackendGitWorktree),
		},
	})
	if err != nil {
		t.Fatalf("Q-41-03: AddWorktree(fetch=true, ref=release-v2) failed: %v", err)
	}
	rm := relRes.(map[string]any)
	if rm["base_sha"] != releaseSHA || rm["base_ref"] != "origin/release-v2" || rm["base_ref_source"] != string(workspace.BaseRefSourceExplicitRef) {
		t.Fatalf("Q-41-03: unexpected remote-only ref result: %+v", rm)
	}
	if wdFetchCalls != 1 {
		t.Fatalf("expected 1 fetch call, got %d", wdFetchCalls)
	}
}
