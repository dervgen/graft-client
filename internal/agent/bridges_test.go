package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/workspace"
)

func TestEffectiveAndUnwiredCapabilities(t *testing.T) {
	req := protocol.AgentCapabilities{
		AllowFork:        true,
		AllowGitHub:      true,
		AllowGitHubRead:  true,
		AllowGitHubWrite: true,
		AllowInitEnv:     true,
		AllowSSH:         true,
		AllowColab:       true,
		AllowFleet:       true,
	}
	wired := WiredBridges{
		HasInitEnv:    true,
		HasFleetStore: true,
		HasReviews:    true,
	}
	eff := EffectiveCapabilities(req, wired)
	if eff.AllowFork || eff.AllowGitHub || eff.AllowGitHubRead || eff.AllowGitHubWrite || eff.AllowSSH || eff.AllowColab {
		t.Fatalf("expected unwired capabilities to be masked off, got %+v", eff)
	}
	if !eff.AllowInitEnv || !eff.AllowFleet {
		t.Fatalf("expected wired capabilities to stay enabled, got %+v", eff)
	}
	missing := UnwiredCapabilities(req, wired)
	wantMissing := []string{"allow_fork", "allow_github", "allow_ssh", "allow_colab", "fleet_sync"}
	if !slices.Equal(missing, wantMissing) {
		t.Fatalf("UnwiredCapabilities() = %v, want %v", missing, wantMissing)
	}
}

func TestBuildRuntimeBridgesPersistenceAndInitEnv(t *testing.T) {
	dataDir := t.TempDir()
	stateDir := filepath.Join(dataDir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	baseRoot := t.TempDir()
	sessRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(sessRoot, "go.mod"), []byte("module example.com/demo\n\ngo 1.27\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reg := workspace.NewRegistry()
	now := time.Now().UTC()
	for _, ws := range []workspace.Workspace{
		{ID: "ws_base", Repo: "demo", Branch: "main", Root: baseRoot, Mode: workspace.ModeExec, Kind: workspace.KindBaseline, Immutable: true, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		{ID: "ws_sess", Repo: "demo", Branch: "feat", Root: sessRoot, Mode: workspace.ModeExec, Kind: workspace.KindSession, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
	} {
		if err := reg.Register(ws); err != nil {
			t.Fatal(err)
		}
	}

	cfg := DefaultConfig()
	cfg.DataDir = dataDir
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	b1, err := BuildRuntimeBridges(cfg, stateDir, reg, logger)
	if err != nil {
		t.Fatalf("BuildRuntimeBridges: %v", err)
	}
	defer b1.Close()
	if !b1.Wired.HasForker || !b1.Wired.HasGitHub || !b1.Wired.HasInitEnv || !b1.Wired.HasRemoteRunner || !b1.Wired.HasFleetStore || !b1.Wired.HasFleetSync || !b1.Wired.HasReviews {
		t.Fatalf("unexpected wired flags: %+v", b1.Wired)
	}
	if b1.Forker == nil || b1.MirrorLister == nil || b1.GitHub == nil || b1.Fleet == nil {
		t.Fatalf("expected non-nil Forker, MirrorLister, GitHub, and Fleet bridges")
	}
	if b1.RemoteRunner == nil {
		t.Fatal("expected non-nil RemoteRunner bridge")
	}
	if b1.GomodCacheDir == "" || b1.ManagedToolchainProvider == nil || b1.AcquireCacheReadLock == nil {
		t.Fatalf("expected devenv sandbox hooks to be wired, got gomod=%q tc=%v lock=%v",
			b1.GomodCacheDir, b1.ManagedToolchainProvider != nil, b1.AcquireCacheReadLock != nil)
	}
	foundBazelRepo := false
	foundBazelDist := false
	foundBazelDisk := false
	foundGoCache := false
	foundLintCache := false
	for _, cm := range b1.ReadOnlyCaches {
		switch cm.EnvVar {
		case "BAZEL_REPOSITORY_CACHE":
			foundBazelRepo = cm.MountPath == "/var/lib/graft/cache/bazel/repo_cache" && !cm.Writable
		case "BAZEL_DISTDIR":
			foundBazelDist = cm.MountPath == "/var/lib/graft/cache/bazel/distdir" && !cm.Writable
		case "BAZEL_DISK_CACHE":
			foundBazelDisk = cm.MountPath == "/var/lib/graft/cache/bazel/disk_cache" && cm.Writable
		case "GOCACHE":
			foundGoCache = cm.MountPath == "/var/lib/graft/cache/go/gocache" && cm.Writable
		case "GOLANGCI_LINT_CACHE":
			foundLintCache = cm.MountPath == "/var/lib/graft/cache/go/golangci-lint" && cm.Writable
		}
	}
	if !foundBazelRepo || !foundBazelDist || !foundBazelDisk || !foundGoCache || !foundLintCache {
		t.Fatalf("expected Bazel/Go sandbox caches to be wired with expected writability, got %+v", b1.ReadOnlyCaches)
	}
	// Verify BuildRuntimeBridges auto-initializes persistent writable cache dirs and sandbox.bazelrc.
	for _, rel := range []string{
		filepath.Join("cache", "gocache"),
		filepath.Join("cache", "golangci-lint"),
		filepath.Join("cache", "bazel", "disk_cache"),
	} {
		info, statErr := os.Lstat(filepath.Join(dataDir, rel))
		if statErr != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("expected real cache directory %s after BuildRuntimeBridges, got info=%v err=%v", rel, info, statErr)
		}
	}
	rcInfo, rcErr := os.Lstat(filepath.Join(dataDir, "cache", "bazel", "sandbox.bazelrc"))
	if rcErr != nil || !rcInfo.Mode().IsRegular() {
		t.Fatalf("expected regular sandbox.bazelrc after BuildRuntimeBridges, got info=%v err=%v", rcInfo, rcErr)
	}
	unlock := b1.AcquireCacheReadLock()
	if unlock == nil {
		t.Fatal("expected non-nil unlock closure from AcquireCacheReadLock")
	}
	unlock()
	if targets, _ := b1.RemoteRunner.ListSSHTargets(); len(targets) != 0 {
		t.Fatalf("expected empty initial SSH targets, got %+v", targets)
	}
	if colab := b1.RemoteRunner.ListColab(); len(colab.Accounts) != 0 {
		t.Fatalf("expected empty initial Colab accounts, got %+v", colab)
	}
	if len(b1.UnwiredCaps) != 0 {
		t.Fatalf("expected zero UnwiredCaps once D1-D3 are wired, got %v", b1.UnwiredCaps)
	}

	// Verify directory layout uses plain store directory names, not *.json directories.
	for _, name := range []string{"notes", "fleets", "reviews"} {
		info, statErr := os.Stat(filepath.Join(stateDir, name))
		if statErr != nil || !info.IsDir() {
			t.Fatalf("expected directory %s, got info=%v err=%v", name, info, statErr)
		}
	}

	// Notes / Fleet / Review persistence across re-open.
	goal := "ship bridges"
	if _, err := b1.Notes.Set("ws_sess", workspace.NotesUpdate{Goal: &goal}); err != nil {
		t.Fatalf("notes set: %v", err)
	}
	if _, err := b1.Fleets.Upsert(workspace.Fleet{
		ID:    "flt_core",
		Name:  "Core",
		Repos: []workspace.FleetRepo{{Repo: "dervgen/graft-client"}},
	}); err != nil {
		t.Fatalf("fleet upsert: %v", err)
	}
	if _, err := b1.Reviews.Create(workspace.ReviewCampaign{
		ID:    "rev_audit",
		Title: "Audit",
		Repos: []workspace.ReviewRepoEntry{{Repo: "dervgen/graft-client"}},
	}); err != nil {
		t.Fatalf("review create: %v", err)
	}

	b2, err := BuildRuntimeBridges(cfg, stateDir, reg, logger)
	if err != nil {
		t.Fatalf("reopen BuildRuntimeBridges: %v", err)
	}
	defer b2.Close()
	gotNote, ok, err := b2.Notes.Get("ws_sess")
	if err != nil || !ok || gotNote.Goal != goal {
		t.Fatalf("reopened note = (%+v, %v, %v)", gotNote, ok, err)
	}
	gotFleet, err := b2.Fleets.Get("flt_core")
	if err != nil || gotFleet.Name != "Core" {
		t.Fatalf("reopened fleet = (%+v, %v)", gotFleet, err)
	}
	gotRev, err := b2.Reviews.Get("rev_audit")
	if err != nil || gotRev.Title != "Audit" {
		t.Fatalf("reopened review = (%+v, %v)", gotRev, err)
	}

	// InitEnv adapter rejects immutable baseline and missing workspace.
	if _, err := b1.InitEnv.InitWorkspaceEnv(context.Background(), tools.InitEnvRequest{WorkspaceID: "ws_base"}); !errors.Is(err, tools.ErrInitEnvBaselineImmutable) {
		t.Fatalf("expected ErrInitEnvBaselineImmutable for ws_base, got %v", err)
	}
	if _, err := b1.InitEnv.InitWorkspaceEnv(context.Background(), tools.InitEnvRequest{WorkspaceID: "ws_missing"}); err == nil {
		t.Fatal("expected error for missing workspace")
	}

	// InitEnv adapter delegates to devenv.Manager for writable session workspace (no prewarm/install).
	cfgFalse := false
	res, err := b1.InitEnv.InitWorkspaceEnv(context.Background(), tools.InitEnvRequest{
		WorkspaceID:      "ws_sess",
		Profiles:         []string{"go"},
		ConfigureBazelRC: &cfgFalse,
	})
	if err != nil {
		t.Fatalf("InitWorkspaceEnv(ws_sess): %v", err)
	}
	if res.WorkspaceID != "ws_sess" || !slices.Contains(res.Profiles, "go") {
		t.Fatalf("unexpected initenv result: %+v", res)
	}

	// ToolsExecutorAdapter.RunningTaskIDs delegates safely (empty when no task running).
	execSvc, err := tools.NewExecutor(tools.ExecutorConfig{
		Registry:     reg,
		Notes:        b1.Notes,
		Fleets:       b1.Fleets,
		Fleet:        b1.Fleet,
		Reviews:      b1.Reviews,
		Forker:       b1.Forker,
		MirrorLister: b1.MirrorLister,
		GitHub:       b1.GitHub,
		InitEnv:      b1.InitEnv,
		RemoteRunner: b1.RemoteRunner,
		MaxMode:      workspace.ModeExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()
	adapter := &ToolsExecutorAdapter{Executor: execSvc, Registry: reg}
	if ids := adapter.RunningTaskIDs(); len(ids) != 0 {
		t.Fatalf("expected empty running task IDs, got %v", ids)
	}
}
