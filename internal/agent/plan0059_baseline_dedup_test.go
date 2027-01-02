package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/workspace"
)

// TestPlan0059NEG05903FleetSyncSingleFetchCanonicalBaseline verifies that when
// a repository has both an unpinned read baseline and an exec baseline on the
// same branch, fleet_manage(action="sync") fetches ONLY the higher-privilege
// canonical exec baseline (1 git fetch total), rewrites the fleet manifest's
// WorkspaceID to the canonical ID, and does NOT extend the redundant read
// baseline's ExpiresAt TTL.
func TestPlan0059NEG05903FleetSyncSingleFetchCanonicalBaseline(t *testing.T) {
	tmp := t.TempDir()
	bareDir := filepath.Join(tmp, "alpha.git")
	workDir := filepath.Join(tmp, "work")
	readDir := filepath.Join(tmp, "ws_read")
	execDir := filepath.Join(tmp, "ws_exec")
	if err := os.MkdirAll(bareDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGitAt(t, bareDir, "init", "--bare", "-b", "main")
	initFixtureGitRepo(t, workDir, "v1\n")
	runGitAt(t, workDir, "remote", "add", "origin", bareDir)
	runGitAt(t, workDir, "push", "-u", "origin", "main")
	runGitAt(t, tmp, "clone", bareDir, readDir)
	runGitAt(t, tmp, "clone", bareDir, execDir)
	sha1 := runGitAt(t, readDir, "rev-parse", "HEAD")

	var infoRefsHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/info/refs") && r.URL.Query().Get("service") == "git-upload-pack":
			infoRefsHits.Add(1)
			w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
			header := "# service=git-upload-pack\n"
			if _, wErr := fmt.Fprintf(w, "%04x%s0000", len(header)+4, header); wErr != nil {
				return
			}
			cmd := exec.Command("git", "upload-pack", "--stateless-rpc", "--advertise-refs", bareDir)
			cmd.Stdout = w
			if err := cmd.Run(); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git-upload-pack"):
			w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
			cmd := exec.Command("git", "upload-pack", "--stateless-rpc", bareDir)
			cmd.Stdin = r.Body
			cmd.Stdout = w
			if err := cmd.Run(); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Advance upstream by 1 commit so fetch detects an update.
	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitAt(t, workDir, "add", "README.md")
	runGitAt(t, workDir, "commit", "-m", "v2")
	runGitAt(t, workDir, "push", "origin", "main")
	sha2 := runGitAt(t, workDir, "rev-parse", "HEAD")

	stateDir := t.TempDir()
	store, err := NewGitHostStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	acc, err := store.Add(AddGitAccountInput{
		Provider:      ProviderGitHub,
		Host:          srv.URL,
		Label:         "Mock",
		Token:         "ghp_" + "neg05903fleettoken123",
		RepoAllowlist: []string{"acme/*"},
		IsDefault:     true,
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	readOldExpiry := now.Add(2 * time.Hour)
	repoURL := srv.URL + "/acme/alpha"
	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:          "fl_alpha_read01",
		Repo:        "acme/alpha",
		RepoURL:     repoURL,
		BoundKeyID:  acc.ID,
		Branch:      "main",
		BaseSHA:     sha1,
		Root:        readDir,
		Mode:        workspace.ModeRead,
		ForkCeiling: workspace.ModeRead,
		Kind:        workspace.KindBaseline,
		Immutable:   true,
		CreatedAt:   now.Add(-4 * time.Hour),
		ExpiresAt:   readOldExpiry,
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{
		ID:          "ws_alpha_exec01",
		Repo:        "acme/alpha",
		RepoURL:     repoURL,
		BoundKeyID:  acc.ID,
		Branch:      "main",
		BaseSHA:     sha1,
		Root:        execDir,
		Mode:        workspace.ModeRead,
		ForkCeiling: workspace.ModeExec,
		Kind:        workspace.KindBaseline,
		Immutable:   true,
		CreatedAt:   now.Add(-5 * time.Hour),
		ExpiresAt:   now.Add(1 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	fleets, err := workspace.NewFleetStore(filepath.Join(stateDir, "fleets"))
	if err != nil {
		t.Fatal(err)
	}

	ghBridge := newLocalGitHubBridge(t.TempDir(), reg, store)
	ghBridge.now = func() time.Time { return now }
	fleetBridge := newLocalFleetSyncBridge(stateDir, fleets, reg, ghBridge, ghBridge)
	defer fleetBridge.Close()

	repoRes := fleetBridge.syncOneRepo(
		context.Background(),
		"demo-fleet",
		workspace.FleetRepo{
			Repo:        "acme/alpha",
			RepoURL:     repoURL,
			WorkspaceID: "fl_alpha_read01", // legacy pointer to lower-privilege read baseline
		},
		"main",
		tools.FleetSyncRequest{
			FleetID:   "demo-fleet",
			KeyID:     acc.ID,
			CallerMax: workspace.ModeExec,
		},
		48*time.Hour,
	)
	if repoRes.Status != "synced" {
		t.Fatalf("syncOneRepo failed: %+v", repoRes)
	}
	if repoRes.WorkspaceID != "ws_alpha_exec01" {
		t.Fatalf("NEG-059-03: fleet sync selected %q, want canonical exec baseline ws_alpha_exec01", repoRes.WorkspaceID)
	}
	if repoRes.BaseSHA != sha2 {
		t.Fatalf("expected synced BaseSHA=%s, got %s", sha2, repoRes.BaseSHA)
	}
	if hits := infoRefsHits.Load(); hits != 1 {
		t.Fatalf("NEG-059-03: expected exactly 1 upstream git fetch, got %d", hits)
	}
	// Verify redundant unpinned read baseline's TTL was NOT extended.
	readAfter, rErr := reg.GetAny("fl_alpha_read01")
	if rErr != nil {
		t.Fatalf("reg.GetAny(fl_alpha_read01): %v", rErr)
	}
	if !readAfter.ExpiresAt.Equal(readOldExpiry) {
		t.Fatalf("NEG-059-03: redundant read baseline ExpiresAt was extended to %v, want unchanged %v", readAfter.ExpiresAt, readOldExpiry)
	}
}

// TestPlan0059NEG05904DuplicateBaselineGCSafety verifies:
//  1. Redundant unpinned managed baselines under <DataDir>/workspaces/ are retired
//     and deleted on disk while the canonical baseline inherits merged bounds.
//  2. Actively referenced or Pinned duplicate baselines are protected and skipped.
//  3. Duplicate baselines pointing to external user directories outside
//     <DataDir>/workspaces/ are unregistered ONLY and NEVER deleted on disk.
func TestPlan0059NEG05904DuplicateBaselineGCSafety(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	dataDir := t.TempDir()
	wsBase := filepath.Join(dataDir, "workspaces")
	extBase := t.TempDir() // strictly outside <DataDir>/workspaces/

	mkDirWithFile := func(dir, name, body string) string {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	canonDir := mkDirWithFile(filepath.Join(wsBase, "ws_srv_exec"), "marker.txt", "canonical")
	dupManagedDir := mkDirWithFile(filepath.Join(wsBase, "fl_srv_read"), "marker.txt", strings.Repeat("x", 2048))
	dupExternalDir := mkDirWithFile(filepath.Join(extBase, "user_owned_repo"), "important.txt", "DO NOT DELETE")
	pinADir := mkDirWithFile(filepath.Join(wsBase, "ws_pin_a"), "a.txt", "a")
	pinBDir := mkDirWithFile(filepath.Join(wsBase, "ws_pin_b"), "b.txt", "b")
	refCanonDir := mkDirWithFile(filepath.Join(wsBase, "ws_ref_exec"), "c.txt", "c")
	refDupDir := mkDirWithFile(filepath.Join(wsBase, "fl_ref_read"), "d.txt", "d")
	childDir := mkDirWithFile(filepath.Join(wsBase, "ws_child_sess"), "e.txt", "e")

	reg := workspace.NewRegistry()
	registerAll := []workspace.Workspace{
		// Group 1: canonical exec + managed redundant read + external redundant read
		{
			ID: "ws_srv_exec", Kind: workspace.KindBaseline, Immutable: true,
			Repo: "dervgen/graft-server", RepoURL: "https://github.com/dervgen/graft-server",
			Branch: "main", Mode: workspace.ModeRead, ForkCeiling: workspace.ModeExec,
			Root: canonDir, CreatedAt: now.Add(-10 * time.Hour), ExpiresAt: now.Add(12 * time.Hour),
		},
		{
			ID: "fl_srv_read", Kind: workspace.KindBaseline, Immutable: true,
			Repo: "dervgen/graft-server", RepoURL: "https://github.com/dervgen/graft-server.git",
			Branch: "main", Mode: workspace.ModeRead, ForkCeiling: workspace.ModeRead,
			Root: dupManagedDir, CreatedAt: now.Add(-8 * time.Hour), ExpiresAt: now.Add(72 * time.Hour),
		},
		{
			ID: "ws_srv_external", Kind: workspace.KindBaseline, Immutable: true,
			Repo: "dervgen/graft-server", RepoURL: "https://github.com/dervgen/graft-server",
			Branch: "main", Mode: workspace.ModeRead, ForkCeiling: workspace.ModeRead,
			Root: dupExternalDir, CreatedAt: now.Add(-9 * time.Hour), ExpiresAt: now.Add(24 * time.Hour),
		},
		// Group 2: two Pinned baselines -> both protected
		{
			ID: "ws_pin_a", Kind: workspace.KindBaseline, Immutable: true, Pinned: true,
			Repo: "dervgen/graft-client", RepoURL: "https://github.com/dervgen/graft-client",
			Branch: "main", Mode: workspace.ModeRead, ForkCeiling: workspace.ModeExec,
			Root: pinADir, CreatedAt: now.Add(-5 * time.Hour),
		},
		{
			ID: "ws_pin_b", Kind: workspace.KindBaseline, Immutable: true, Pinned: true,
			Repo: "dervgen/graft-client", RepoURL: "https://github.com/dervgen/graft-client",
			Branch: "main", Mode: workspace.ModeRead, ForkCeiling: workspace.ModeRead,
			Root: pinBDir, CreatedAt: now.Add(-4 * time.Hour),
		},
		// Group 3: redundant baseline actively referenced by session child -> skipped
		{
			ID: "ws_ref_exec", Kind: workspace.KindBaseline, Immutable: true,
			Repo: "dervgen/graft-common", RepoURL: "https://github.com/dervgen/graft-common",
			Branch: "main", Mode: workspace.ModeRead, ForkCeiling: workspace.ModeExec,
			Root: refCanonDir, CreatedAt: now.Add(-6 * time.Hour),
		},
		{
			ID: "fl_ref_read", Kind: workspace.KindBaseline, Immutable: true,
			Repo: "dervgen/graft-common", RepoURL: "https://github.com/dervgen/graft-common",
			Branch: "main", Mode: workspace.ModeRead, ForkCeiling: workspace.ModeRead,
			Root: refDupDir, CreatedAt: now.Add(-5 * time.Hour),
		},
		{
			ID: "ws_child_sess", Kind: workspace.KindSession, ParentID: "fl_ref_read",
			Repo: "dervgen/graft-common", Branch: "feat/x", Mode: workspace.ModeExec,
			Root: childDir, CreatedAt: now.Add(-1 * time.Hour), ExpiresAt: now.Add(24 * time.Hour),
		},
	}
	for _, ws := range registerAll {
		if err := reg.Register(ws); err != nil {
			t.Fatalf("Register(%s): %v", ws.ID, err)
		}
	}

	mgr := NewSandboxManager(dataDir, reg, nil, nil, StorageCapabilities{}, ResourceConfig{}, nil)
	mgr.now = func() time.Time { return now }

	resAny, err := mgr.Cleanup(context.Background(), tools.SandboxCleanupRequest{
		Scope: "duplicates",
	})
	if err != nil {
		t.Fatalf("Cleanup(duplicates): %v", err)
	}
	res, ok := resAny.(SandboxCleanupResult)
	if !ok {
		t.Fatalf("expected SandboxCleanupResult, got %T", resAny)
	}

	// Both fl_srv_read and ws_srv_external should be retired from registry.
	if !slices.Contains(res.RemovedWorkspaces, "fl_srv_read") || !slices.Contains(res.RemovedWorkspaces, "ws_srv_external") {
		t.Fatalf("NEG-059-04: expected fl_srv_read & ws_srv_external removed, got %v", res.RemovedWorkspaces)
	}
	// Canonical ws_srv_exec must remain and inherit the 72h ExpiresAt from fl_srv_read.
	canonAfter, err := reg.GetAny("ws_srv_exec")
	if err != nil {
		t.Fatalf("canonical ws_srv_exec missing after dedup: %v", err)
	}
	if !canonAfter.ExpiresAt.Equal(now.Add(72 * time.Hour)) {
		t.Fatalf("canonical ExpiresAt = %v, want merged %v", canonAfter.ExpiresAt, now.Add(72*time.Hour))
	}
	// Managed duplicate directory MUST be deleted on disk.
	if _, statErr := os.Stat(dupManagedDir); !os.IsNotExist(statErr) {
		t.Fatalf("managed duplicate dir %s should be removed, stat err=%v", dupManagedDir, statErr)
	}
	// External user directory MUST remain 100% intact on disk!
	rawExt, rErr := os.ReadFile(filepath.Join(dupExternalDir, "important.txt"))
	if rErr != nil || string(rawExt) != "DO NOT DELETE" {
		t.Fatalf("NEG-059-04 VIOLATION: external user directory was modified/deleted: err=%v body=%q", rErr, string(rawExt))
	}
	// Pinned duplicate and actively referenced duplicate MUST remain registered and reported in Skipped.
	for _, keepID := range []string{"ws_pin_a", "ws_pin_b", "ws_ref_exec", "fl_ref_read"} {
		if _, gErr := reg.GetAny(keepID); gErr != nil {
			t.Fatalf("NEG-059-04: protected baseline %s was wrongly removed: %v", keepID, gErr)
		}
	}
	skippedIDs := make([]string, 0, len(res.Skipped))
	for _, sk := range res.Skipped {
		skippedIDs = append(skippedIDs, sk.ID)
	}
	if !slices.Contains(skippedIDs, "fl_ref_read") || !slices.Contains(skippedIDs, "ws_pin_b") {
		t.Fatalf("NEG-059-04: expected fl_ref_read and ws_pin_b in Skipped, got %+v", res.Skipped)
	}
}

func TestPlan0059HeartbeatWorkdirBriefProjectsWorktreeIDs(t *testing.T) {
	tmp := t.TempDir()
	reg := workspace.NewRegistry()
	layout, err := EnsureSandboxLayout(tmp)
	if err != nil {
		t.Fatal(err)
	}
	snaps, err := NewHeadSnapshotStore(layout)
	if err != nil {
		t.Fatal(err)
	}
	wdMgr, err := NewWorkdirManager(layout, snaps, StorageCapabilities{})
	if err != nil {
		t.Fatal(err)
	}
	wd := ManagedWorkdir{
		ID:        "wd_proj01",
		Mode:      workspace.ModeExec,
		Root:      filepath.Join(layout.WorkdirsDir, "wd_proj01"),
		CreatedAt: time.Now().UTC(),
		Worktrees: make(map[string]ManagedWorktree, protocol.MaxWorktreesPerWorkdirBrief+4),
	}
	for i := 0; i < protocol.MaxWorktreesPerWorkdirBrief+4; i++ {
		alias := fmt.Sprintf("repo-%02d", i)
		wd.Worktrees[alias] = ManagedWorktree{
			ID:   fmt.Sprintf("wt_child_%02d", i),
			Repo: alias,
		}
	}
	wdMgr.mu.Lock()
	wdMgr.workdirs[wd.ID] = wd
	wdMgr.mu.Unlock()

	adapter := &ToolsExecutorAdapter{
		Registry: reg,
		Workdirs: wdMgr,
	}
	briefs := adapter.Workspaces()
	var found *protocol.WorkspaceBrief
	for i := range briefs {
		if briefs[i].ID == "wd_proj01" {
			found = &briefs[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("expected wd_proj01 in heartbeat Workspaces(), got %+v", briefs)
	}
	if found.Kind != "workdir" {
		t.Fatalf("Kind = %q, want workdir", found.Kind)
	}
	if len(found.Worktrees) != protocol.MaxWorktreesPerWorkdirBrief {
		t.Fatalf("len(Worktrees) = %d, want capped at %d", len(found.Worktrees), protocol.MaxWorktreesPerWorkdirBrief)
	}
	if found.Worktrees[0] != "wt_child_00" {
		t.Fatalf("Worktrees[0] = %q, want wt_child_00", found.Worktrees[0])
	}
}

func TestReviewREVGC01SweepDuplicateBaselinesPreservesNeverExpiringTTL(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	tmp := t.TempDir()
	wsDir := filepath.Join(tmp, "workspaces")
	execDir := filepath.Join(wsDir, "ws_exec_finite")
	readDir := filepath.Join(wsDir, "ws_read_forever")
	for _, d := range []string{execDir, readDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:          "ws_exec_finite",
		Kind:        workspace.KindBaseline,
		Root:        execDir,
		RepoURL:     "https://github.com/dervgen/graft-server",
		Branch:      "main",
		Mode:        workspace.ModeExec,
		ForkCeiling: workspace.ModeExec,
		ExpiresAt:   now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{
		ID:          "ws_read_forever",
		Kind:        workspace.KindBaseline,
		Root:        readDir,
		RepoURL:     "https://github.com/dervgen/graft-server.git",
		Branch:      "main",
		Mode:        workspace.ModeRead,
		ForkCeiling: workspace.ModeRead,
		// Zero ExpiresAt => never expires.
	}); err != nil {
		t.Fatal(err)
	}

	mgr := NewSandboxManager(tmp, reg, nil, nil, StorageCapabilities{}, ResourceConfig{}, nil)
	mgr.now = func() time.Time { return now }
	resAny, err := mgr.Cleanup(ctx, tools.SandboxCleanupRequest{Scope: "duplicates"})
	if err != nil {
		t.Fatalf("Cleanup(duplicates): %v", err)
	}
	res, ok := resAny.(SandboxCleanupResult)
	if !ok {
		t.Fatalf("expected SandboxCleanupResult, got %T", resAny)
	}
	if !slices.Contains(res.RemovedWorkspaces, "ws_read_forever") {
		t.Fatalf("expected ws_read_forever removed, got %+v", res)
	}
	canon, err := reg.GetAny("ws_exec_finite")
	if err != nil {
		t.Fatalf("canonical baseline missing: %v", err)
	}
	if !canon.ExpiresAt.IsZero() {
		t.Fatalf("REV-GC-01: canonical ExpiresAt = %v, want zero (never expires) after merging never-expiring sibling", canon.ExpiresAt)
	}
}
