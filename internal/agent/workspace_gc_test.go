package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
)

func initSandboxTestGitRepo(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) string {
		res, err := gitx.Run(context.Background(), gitx.Options{
			Dir:         dir,
			StdoutLimit: 64 << 10,
			StderrLimit: 64 << 10,
		}, args...)
		if err != nil {
			t.Fatalf("git %v in %s failed: %v (%s)", args, dir, err, res.Stderr)
		}
		return res.Stdout
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test User")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "init")
	return dir
}

func TestDefaultWorkspaceLimitIs128AndConfigurable(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Resources.EffectiveMaxWorkspaces() != 128 {
		t.Fatalf("DefaultConfig MaxWorkspaces = %d, want 128", cfg.Resources.EffectiveMaxWorkspaces())
	}
	if cfg.Resources.EffectiveMaxWorkdirs() != 128 {
		t.Fatalf("DefaultConfig MaxWorkdirs = %d, want 128", cfg.Resources.EffectiveMaxWorkdirs())
	}
	if !cfg.Resources.EffectiveAutoCleanupMergedPR() {
		t.Fatal("DefaultConfig AutoCleanupMergedPR = false, want true")
	}
	if err := ValidateConfig(cfg); err != nil {
		t.Fatalf("ValidateConfig(DefaultConfig) failed: %v", err)
	}

	bad := cfg
	bad.Resources.MaxWorkspaces = 999
	if err := ValidateConfig(bad); err == nil {
		t.Fatal("expected ValidateConfig to reject max_workspaces=999")
	}

	dir := t.TempDir()
	reg := workspace.NewRegistry()
	forker := newLocalWorkspaceForker(dir, reg)
	if maxWS, _, _ := forker.limitsSnapshot(); maxWS != 128 {
		t.Fatalf("forker default maxWorkspaces = %d, want 128", maxWS)
	}
	gh := newLocalGitHubBridge(dir, reg, nil)
	if maxWS, _, _ := gh.limitsSnapshot(); maxWS != 128 {
		t.Fatalf("github bridge default maxWorkspaces = %d, want 128", maxWS)
	}
	gl := newLocalGitLabBridge(dir, reg, nil)
	if maxWS, _, _ := gl.limitsSnapshot(); maxWS != 128 {
		t.Fatalf("gitlab bridge default maxWorkspaces = %d, want 128", maxWS)
	}
}

func TestSandboxManagerAutoGCAndMergedCleanup(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	wsDir := filepath.Join(dataDir, "workspaces")
	if err := os.MkdirAll(wsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	layout, err := EnsureSandboxLayout(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	snaps, err := NewHeadSnapshotStore(layout)
	if err != nil {
		t.Fatal(err)
	}
	wdMgr, err := NewWorkdirManager(layout, snaps, ProbeStorageCapabilities(layout.Root))
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	reg, err := workspace.NewPersistentRegistry(filepath.Join(dataDir, "workspaces.json"))
	if err != nil {
		t.Fatal(err)
	}
	reg.SetClock(func() time.Time { return now })

	// 1. Baseline workspace (must never be deleted).
	baseRoot := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_base01"))
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_base01",
		Repo:      "org/demo",
		Branch:    "main",
		Root:      baseRoot,
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindBaseline,
		Immutable: true,
		CreatedAt: now.Add(-72 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Expired dirty session workspace -> should be archived to trash/ and removed.
	expRoot := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_exp001"))
	if err := os.WriteFile(filepath.Join(expRoot, "README.md"), []byte("dirty edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_exp001",
		Repo:       "org/demo",
		Branch:     "feat/expired",
		Root:       expRoot,
		Mode:       workspace.ModeExec,
		Kind:       workspace.KindSession,
		CreatedAt:  now.Add(-48 * time.Hour),
		LastUsedAt: now.Add(-30 * time.Hour),
		ExpiresAt:  now.Add(-2 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 3. Externally merged PR clean session workspace -> detected via PR checker and removed.
	mergedRoot := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_mrg001"))
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_mrg001",
		Repo:       "org/demo",
		Branch:     "feat/merged",
		PRNumber:   42,
		PRState:    "open",
		Root:       mergedRoot,
		Mode:       workspace.ModeExec,
		Kind:       workspace.KindSession,
		CreatedAt:  now.Add(-2 * time.Hour),
		LastUsedAt: now.Add(-1 * time.Hour),
		ExpiresAt:  now.Add(22 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 4. Idle clean session workspace (> 12h idle) -> removed by auto-GC.
	idleRoot := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_idl001"))
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_idl001",
		Repo:       "org/demo",
		Branch:     "feat/idle",
		Root:       idleRoot,
		Mode:       workspace.ModeExec,
		Kind:       workspace.KindSession,
		CreatedAt:  now.Add(-20 * time.Hour),
		LastUsedAt: now.Add(-15 * time.Hour),
		ExpiresAt:  now.Add(4 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 5. Pinned expired session workspace -> must be preserved.
	pinRoot := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_pin001"))
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_pin001",
		Repo:       "org/demo",
		Branch:     "feat/pinned",
		Root:       pinRoot,
		Mode:       workspace.ModeExec,
		Kind:       workspace.KindSession,
		Pinned:     true,
		CreatedAt:  now.Add(-48 * time.Hour),
		LastUsedAt: now.Add(-30 * time.Hour),
		ExpiresAt:  now.Add(-2 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 6. Active running-task session workspace -> must be preserved even if idle.
	busyRoot := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_bsy001"))
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_bsy001",
		Repo:       "org/demo",
		Branch:     "feat/busy",
		Root:       busyRoot,
		Mode:       workspace.ModeExec,
		Kind:       workspace.KindSession,
		CreatedAt:  now.Add(-20 * time.Hour),
		LastUsedAt: now.Add(-15 * time.Hour),
		ExpiresAt:  now.Add(4 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 7. Orphaned directory older than 5m -> swept.
	orphanDir := filepath.Join(wsDir, "ws_orph01")
	if err := os.MkdirAll(orphanDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldMod := now.Add(-30 * time.Minute)
	if err := os.Chtimes(orphanDir, oldMod, oldMod); err != nil {
		t.Fatal(err)
	}

	mgr := NewSandboxManager(dataDir, reg, wdMgr, layout, ProbeStorageCapabilities(layout.Root), DefaultConfig().Resources, nil)
	mgr.now = func() time.Time { return now }
	mgr.SetRunningTaskChecker(func(id string) bool { return id == "ws_bsy001" })
	mgr.SetPRMergedChecker(func(_ context.Context, ws workspace.Workspace) (bool, error) {
		return ws.PRNumber == 42, nil
	})

	// Dry-run first: must report removals without deleting anything.
	dryAny, err := mgr.Cleanup(ctx, tools.SandboxCleanupRequest{
		Scope:          "auto",
		DeleteBranches: true,
		CheckRemotePR:  true,
		DryRun:         true,
	})
	if err != nil {
		t.Fatalf("dry-run cleanup failed: %v", err)
	}
	dryRes := dryAny.(SandboxCleanupResult)
	if !dryRes.DryRun || len(dryRes.RemovedWorkspaces) != 3 || len(dryRes.RemovedOrphans) != 1 {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if _, err := os.Stat(expRoot); err != nil {
		t.Fatalf("dry-run must not delete ws_exp001: %v", err)
	}

	// Reset remote PR check cooldown so real run re-checks PR #42.
	mgr.lastPRCheck = make(map[string]time.Time)

	// Real cleanup.
	realAny, err := mgr.Cleanup(ctx, tools.SandboxCleanupRequest{
		Scope:          "auto",
		DeleteBranches: true,
		CheckRemotePR:  true,
	})
	if err != nil {
		t.Fatalf("cleanup failed: %v", err)
	}
	res := realAny.(SandboxCleanupResult)
	for _, want := range []string{"ws_exp001", "ws_mrg001", "ws_idl001"} {
		if !slices.Contains(res.RemovedWorkspaces, want) {
			t.Errorf("expected %q in RemovedWorkspaces, got %v", want, res.RemovedWorkspaces)
		}
	}
	if !slices.Contains(res.MergedDetected, "ws_mrg001") {
		t.Errorf("expected ws_mrg001 in MergedDetected, got %v", res.MergedDetected)
	}
	if !slices.Contains(res.RemovedOrphans, "ws_orph01") {
		t.Errorf("expected ws_orph01 in RemovedOrphans, got %v", res.RemovedOrphans)
	}
	if len(res.ArchivedPatches) != 1 {
		t.Errorf("expected 1 archived dirty patch for ws_exp001, got %v", res.ArchivedPatches)
	}

	// Preserved workspaces must still exist.
	for _, keep := range []string{"ws_base01", "ws_pin001", "ws_bsy001"} {
		if _, err := reg.GetAny(keep); err != nil {
			t.Errorf("expected %q preserved, got err=%v", keep, err)
		}
	}
	if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
		t.Errorf("expected orphan dir removed, stat err=%v", err)
	}

	// Trash list + purge.
	trashAny, err := mgr.ListTrash(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if trashMap := trashAny.(map[string]any); trashMap["count"].(int) != 1 {
		t.Fatalf("expected 1 trash file, got %+v", trashMap)
	}
	if _, err := mgr.PurgeTrash(ctx, false); err != nil {
		t.Fatal(err)
	}
	trashAfter, _ := mgr.ListTrash(ctx)
	if trashAfter.(map[string]any)["count"].(int) != 0 {
		t.Fatalf("expected 0 trash files after purge, got %+v", trashAfter)
	}
}

func TestSandboxManagerImmediatePostMergeCleanupAndSetLimits(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	wsDir := filepath.Join(dataDir, "workspaces")
	if err := os.MkdirAll(wsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	reg := workspace.NewRegistry()
	now := time.Now().UTC()

	cleanRoot := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_pr100"))
	if err := reg.Register(workspace.Workspace{
		ID:           "ws_pr100",
		Repo:         "org/demo",
		Branch:       "feat/pr100",
		PRHeadBranch: "feat/pr100",
		PRNumber:     100,
		PRState:      "merged",
		Root:         cleanRoot,
		Mode:         workspace.ModeExec,
		Kind:         workspace.KindSession,
		CreatedAt:    now,
		ExpiresAt:    now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// Dirty workspace on same PR should NOT be deleted even after merge.
	dirtyRoot := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_pr100_dirty"))
	if err := os.WriteFile(filepath.Join(dirtyRoot, "untracked.txt"), []byte("wip\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{
		ID:           "ws_pr100_dirty",
		Repo:         "org/demo",
		Branch:       "feat/pr100",
		PRHeadBranch: "feat/pr100",
		PRNumber:     100,
		PRState:      "merged",
		Root:         dirtyRoot,
		Mode:         workspace.ModeExec,
		Kind:         workspace.KindSession,
		CreatedAt:    now,
		ExpiresAt:    now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	mgr := NewSandboxManager(dataDir, reg, nil, nil, StorageCapabilities{}, DefaultConfig().Resources, nil)
	cleaned := mgr.CleanupMergedPR(ctx, "ws_pr100", "org/demo", "feat/pr100", 100)
	if !slices.Contains(cleaned, "ws_pr100") {
		t.Fatalf("expected ws_pr100 cleaned immediately after merge, got %v", cleaned)
	}
	if slices.Contains(cleaned, "ws_pr100_dirty") {
		t.Fatalf("expected dirty workspace ws_pr100_dirty preserved, got %v", cleaned)
	}
	if _, err := reg.GetAny("ws_pr100"); err == nil {
		t.Fatal("expected ws_pr100 removed from registry")
	}
	if _, err := reg.GetAny("ws_pr100_dirty"); err != nil {
		t.Fatalf("expected ws_pr100_dirty still registered: %v", err)
	}

	// Test SetLimits persistence callback & live update.
	var persisted ResourceConfig
	mgr.SetApplyLimitsHandler(func(next ResourceConfig) (ResourceConfig, error) {
		persisted = next
		return next, nil
	})
	newMax := 192
	autoOff := false
	setRes, err := mgr.SetLimits(ctx, tools.SandboxLimitsPatch{
		MaxWorkspaces:       &newMax,
		AutoCleanupMergedPR: &autoOff,
	})
	if err != nil {
		t.Fatalf("SetLimits failed: %v", err)
	}
	if persisted.MaxWorkspaces != 192 || persisted.EffectiveAutoCleanupMergedPR() {
		t.Fatalf("unexpected persisted limits: %+v", persisted)
	}
	if mgr.MaxWorkspaces() != 192 {
		t.Fatalf("live MaxWorkspaces = %d, want 192", mgr.MaxWorkspaces())
	}
	if setMap := setRes.(map[string]any); !setMap["updated"].(bool) {
		t.Fatalf("unexpected SetLimits result: %+v", setMap)
	}
}

func TestSandboxManagerGuardInProgressGitOpsAndDetachedHEAD(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	wsDir := filepath.Join(dataDir, "workspaces")
	if err := os.MkdirAll(wsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	runGit := func(dir string, args ...string) string {
		t.Helper()
		res, err := gitx.Run(ctx, gitx.Options{
			Dir:         dir,
			StdoutLimit: 64 << 10,
			StderrLimit: 64 << 10,
		}, args...)
		if err != nil {
			t.Fatalf("git %v in %s failed: %v (%s)", args, dir, err, res.Stderr)
		}
		return strings.TrimSpace(res.Stdout)
	}
	resolveGitPath := func(dir, rel string) string {
		t.Helper()
		p := runGit(dir, "rev-parse", "--git-path", rel)
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(dir, p)
	}

	now := time.Date(2026, 12, 31, 6, 0, 0, 0, time.UTC)
	reg := workspace.NewRegistry()

	// Parent baseline at C1.
	parentRoot := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_parent"))
	c1 := runGit(parentRoot, "rev-parse", "HEAD")

	// Prepare linked worktrees forked at C1 before advancing parent main to C2.
	rebaseConflictRoot := filepath.Join(wsDir, "ws_rebase_conflict")
	runGit(parentRoot, "worktree", "add", "-b", "feat/rebase-conflict", rebaseConflictRoot, c1)
	if err := os.WriteFile(filepath.Join(rebaseConflictRoot, "README.md"), []byte("feature-change\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(rebaseConflictRoot, "add", "README.md")
	runGit(rebaseConflictRoot, "commit", "-m", "feat: conflicting edit")

	rebaseCleanRoot := filepath.Join(wsDir, "ws_rebase_clean")
	runGit(parentRoot, "worktree", "add", "-b", "feat/rebase-clean", rebaseCleanRoot, c1)

	detachedRoot := filepath.Join(wsDir, "ws_detached")
	runGit(parentRoot, "worktree", "add", "-b", "feat/detached", detachedRoot, c1)

	// Linked worktree on a protected default branch ("master") fast-forwarded to parentHead.
	mainFFRoot := filepath.Join(wsDir, "ws_main_ff")
	runGit(parentRoot, "worktree", "add", "-b", "master", mainFFRoot, c1)

	// Feature worktree that will genuinely be merged into parent main.
	mergedRoot := filepath.Join(wsDir, "ws_true_merged")
	runGit(parentRoot, "worktree", "add", "-b", "feat/already-merged", mergedRoot, c1)
	if err := os.WriteFile(filepath.Join(mergedRoot, "merged.txt"), []byte("done\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(mergedRoot, "add", "merged.txt")
	runGit(mergedRoot, "commit", "-m", "feat: merged work")
	mergedHead := runGit(mergedRoot, "rev-parse", "HEAD")

	// Advance parent main to C2 (conflicting README.md) and merge feat/already-merged.
	if err := os.WriteFile(filepath.Join(parentRoot, "README.md"), []byte("main-change\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(parentRoot, "add", "README.md")
	runGit(parentRoot, "commit", "-m", "main: upstream change")
	c2 := runGit(parentRoot, "rev-parse", "HEAD")
	runGit(parentRoot, "merge", "--no-ff", "-m", "merge feat/already-merged", mergedHead)
	parentHead := runGit(parentRoot, "rev-parse", "HEAD")

	// Trigger a genuine rebase conflict in ws_rebase_conflict so HEAD detaches at c2 with rebase-merge present.
	if _, err := gitx.Run(ctx, gitx.Options{
		Dir:         rebaseConflictRoot,
		StdoutLimit: 64 << 10,
		StderrLimit: 64 << 10,
	}, "rebase", c2); err == nil {
		t.Fatal("expected git rebase conflict in ws_rebase_conflict")
	}

	// Simulate a paused rebase with a clean working tree (e.g. interactive edit stop) on detached HEAD at parentHead.
	runGit(rebaseCleanRoot, "checkout", "--detach", parentHead)
	if err := os.MkdirAll(resolveGitPath(rebaseCleanRoot, "rebase-merge"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Detached HEAD without an in-progress operation pointing at parentHead.
	runGit(detachedRoot, "checkout", "--detach", parentHead)

	// Fast-forward ws_main_ff (on protected branch "master") to parentHead.
	runGit(mainFFRoot, "reset", "--hard", parentHead)

	// Register parent and all session workspaces.
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_parent",
		Repo:      "org/demo",
		Branch:    "main",
		BaseSHA:   parentHead,
		Root:      parentRoot,
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindBaseline,
		Immutable: true,
		CreatedAt: now.Add(-24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	registerSession := func(id, branch, root string) workspace.Workspace {
		t.Helper()
		ws := workspace.Workspace{
			ID:         id,
			ParentID:   "ws_parent",
			Repo:       "org/demo",
			Branch:     branch,
			BaseSHA:    c1,
			Root:       root,
			Mode:       workspace.ModeExec,
			Kind:       workspace.KindSession,
			CreatedAt:  now.Add(-1 * time.Hour),
			LastUsedAt: now.Add(-5 * time.Minute),
			ExpiresAt:  now.Add(23 * time.Hour),
		}
		if err := reg.Register(ws); err != nil {
			t.Fatal(err)
		}
		return ws
	}

	wsRebaseConflict := registerSession("ws_rebase_conflict", "feat/rebase-conflict", rebaseConflictRoot)
	wsRebaseClean := registerSession("ws_rebase_clean", "feat/rebase-clean", rebaseCleanRoot)
	wsDetached := registerSession("ws_detached", "feat/detached", detachedRoot)
	wsMainFF := registerSession("ws_main_ff", "master", mainFFRoot)
	wsTrueMerged := registerSession("ws_true_merged", "feat/already-merged", mergedRoot)

	mgr := NewSandboxManager(dataDir, reg, nil, nil, StorageCapabilities{}, DefaultConfig().Resources, nil)
	mgr.now = func() time.Time { return now }

	// 1. Direct helper checks for rebase / detached HEAD / protected branch.
	if mgr.isBranchMergedIntoParent(ctx, wsRebaseConflict) {
		t.Fatal("ws_rebase_conflict in mid-rebase must NOT be classified as merged")
	}
	if mgr.isBranchMergedIntoParent(ctx, wsRebaseClean) {
		t.Fatal("ws_rebase_clean paused in rebase must NOT be classified as merged")
	}
	if mgr.isBranchMergedIntoParent(ctx, wsDetached) {
		t.Fatal("ws_detached on detached HEAD must NOT be classified as merged")
	}
	if mgr.isBranchMergedIntoParent(ctx, wsMainFF) {
		t.Fatal("ws_main_ff on default branch main must NOT be classified as merged")
	}
	if !mgr.isBranchMergedIntoParent(ctx, wsTrueMerged) {
		t.Fatal("ws_true_merged on merged feature branch MUST still be classified as merged")
	}

	// 2. Clean paused rebase must still be treated as dirty in both session and workdir git inspectors.
	if dirty, _, err := inspectWorkspaceGitState(ctx, wsRebaseClean); err != nil || !dirty {
		t.Fatalf("inspectWorkspaceGitState(ws_rebase_clean) = (dirty=%v, err=%v), want dirty=true", dirty, err)
	}
	if wtSt, err := inspectGitWorktreeStatus(ctx, rebaseCleanRoot); err != nil || !wtSt.Dirty {
		t.Fatalf("inspectGitWorktreeStatus(ws_rebase_clean) = (dirty=%v, err=%v), want dirty=true", wtSt.Dirty, err)
	}

	// 3. In-progress MERGE_HEAD / CHERRY_PICK_HEAD / REVERT_HEAD sentinels must also block merged detection and mark dirty.
	for _, sentinel := range []string{"MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD"} {
		sentinelPath := resolveGitPath(mergedRoot, sentinel)
		if err := os.WriteFile(sentinelPath, []byte(parentHead+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if mgr.isBranchMergedIntoParent(ctx, wsTrueMerged) {
			_ = os.Remove(sentinelPath)
			t.Fatalf("workspace with %s present must NOT be classified as merged", sentinel)
		}
		if dirty, _, err := inspectWorkspaceGitState(ctx, wsTrueMerged); err != nil || !dirty {
			_ = os.Remove(sentinelPath)
			t.Fatalf("inspectWorkspaceGitState with %s = (dirty=%v, err=%v), want dirty=true", sentinel, dirty, err)
		}
		if wtSt, err := inspectGitWorktreeStatus(ctx, mergedRoot); err != nil || !wtSt.Dirty {
			_ = os.Remove(sentinelPath)
			t.Fatalf("inspectGitWorktreeStatus with %s = (dirty=%v, err=%v), want dirty=true", sentinel, wtSt.Dirty, err)
		}
		if err := os.Remove(sentinelPath); err != nil {
			t.Fatal(err)
		}
	}

	// 4. End-to-end auto GC must remove ONLY ws_true_merged and preserve all guarded workspaces.
	resAny, err := mgr.Cleanup(ctx, tools.SandboxCleanupRequest{
		Scope:          "auto",
		DeleteBranches: true,
	})
	if err != nil {
		t.Fatalf("Cleanup(auto) failed: %v", err)
	}
	res := resAny.(SandboxCleanupResult)
	if !slices.Equal(res.MergedDetected, []string{"ws_true_merged"}) {
		t.Fatalf("MergedDetected = %v, want [ws_true_merged]", res.MergedDetected)
	}
	if !slices.Equal(res.RemovedWorkspaces, []string{"ws_true_merged"}) {
		t.Fatalf("RemovedWorkspaces = %v, want [ws_true_merged]", res.RemovedWorkspaces)
	}
	for _, keep := range []string{"ws_parent", "ws_rebase_conflict", "ws_rebase_clean", "ws_detached", "ws_main_ff"} {
		if _, err := reg.GetAny(keep); err != nil {
			t.Errorf("expected guarded workspace %q preserved, got err=%v", keep, err)
		}
	}
}
