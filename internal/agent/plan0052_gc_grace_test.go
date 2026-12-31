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
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
)

func TestNEG052_01_AutoGCProtectsActiveSessionUnderLowDisk(t *testing.T) {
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

	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	reg := workspace.NewRegistry()
	reg.SetClock(func() time.Time { return now })

	activeRoot := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_active30s"))
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_active30s",
		Repo:       "org/demo",
		Branch:     "feat/active-30s",
		Root:       activeRoot,
		Mode:       workspace.ModeExec,
		Kind:       workspace.KindSession,
		CreatedAt:  now.Add(-30 * time.Second),
		LastUsedAt: now.Add(-30 * time.Second),
		ExpiresAt:  now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	ht := NewHealthTracker(func() time.Time { return now })
	mgr := NewSandboxManager(dataDir, reg, wdMgr, layout, ProbeStorageCapabilities(layout.Root), DefaultConfig().Resources, nil)
	mgr.now = func() time.Time { return now }
	mgr.SetHealthTracker(ht)
	// 8 GiB free (< 10 GiB soft disk watermark).
	freeBytes := uint64(8) << 30
	mgr.diskFreeFn = func(string) (uint64, error) { return freeBytes, nil }
	wdMgr.now = func() time.Time { return now }
	wdMgr.diskFreeFn = func(string) (uint64, error) { return freeBytes, nil }

	resAny, err := mgr.Cleanup(ctx, tools.SandboxCleanupRequest{
		Scope:          "auto",
		DeleteBranches: true,
	})
	if err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}
	res := resAny.(SandboxCleanupResult)

	if slices.Contains(res.LRUEvicted, "ws_active30s") || slices.Contains(res.RemovedWorkspaces, "ws_active30s") {
		t.Fatalf("NEG-052-01 FAILED: active 30s session ws_active30s was evicted under 8 GiB disk (lru=%v removed=%v)", res.LRUEvicted, res.RemovedWorkspaces)
	}
	if _, err := reg.GetAny("ws_active30s"); err != nil {
		t.Fatalf("NEG-052-01 FAILED: ws_active30s missing from registry: %v", err)
	}
	if _, err := os.Stat(activeRoot); err != nil {
		t.Fatalf("NEG-052-01 FAILED: ws_active30s directory deleted: %v", err)
	}
	foundSkip := false
	for _, sk := range res.Skipped {
		if sk.ID == "ws_active30s" && sk.Reason == "active_grace_protected" {
			foundSkip = true
			break
		}
	}
	if !foundSkip {
		t.Fatalf("NEG-052-01 FAILED: expected ws_active30s in Skipped with reason=active_grace_protected, got %+v", res.Skipped)
	}
	if !slices.Contains(ht.Codes(), healthCodeDiskSoftLow) {
		t.Fatalf("NEG-052-01 FAILED: expected health code %q when disk < 10 GiB with 0 evictable items, got %v", healthCodeDiskSoftLow, ht.Codes())
	}

	// Disk recovers above 10 GiB -> disk-soft-low health code must clear.
	freeBytes = uint64(15) << 30
	if _, err := mgr.Cleanup(ctx, tools.SandboxCleanupRequest{Scope: "auto"}); err != nil {
		t.Fatalf("recovery Cleanup failed: %v", err)
	}
	if slices.Contains(ht.Codes(), healthCodeDiskSoftLow) {
		t.Fatalf("expected %q cleared after disk recovery, got %v", healthCodeDiskSoftLow, ht.Codes())
	}
}

func TestNEG052_02_AutoGCEvictsStalePreservesRecent(t *testing.T) {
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

	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	reg := workspace.NewRegistry()
	reg.SetClock(func() time.Time { return now })

	staleRoot := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_stale2h"))
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_stale2h",
		Repo:       "org/demo",
		Branch:     "feat/stale-2h",
		Root:       staleRoot,
		Mode:       workspace.ModeExec,
		Kind:       workspace.KindSession,
		CreatedAt:  now.Add(-3 * time.Hour),
		LastUsedAt: now.Add(-2 * time.Hour),
		ExpiresAt:  now.Add(20 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	recentRoot := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_recent10m"))
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_recent10m",
		Repo:       "org/demo",
		Branch:     "feat/recent-10m",
		Root:       recentRoot,
		Mode:       workspace.ModeExec,
		Kind:       workspace.KindSession,
		CreatedAt:  now.Add(-15 * time.Minute),
		LastUsedAt: now.Add(-10 * time.Minute),
		ExpiresAt:  now.Add(23 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// Also create a 10m-old workdir and a 2h-old workdir in WorkdirManager.
	wdMgr.diskFreeFn = func(string) (uint64, error) { return uint64(50) << 30, nil }
	wdMgr.now = func() time.Time { return now.Add(-2 * time.Hour) }
	wdStale, err := wdMgr.CreateWorkdir(ctx, CreateWorkdirRequest{Purpose: "stale-2h"})
	if err != nil {
		t.Fatal(err)
	}
	wdMgr.now = func() time.Time { return now.Add(-10 * time.Minute) }
	wdRecent, err := wdMgr.CreateWorkdir(ctx, CreateWorkdirRequest{Purpose: "recent-10m"})
	if err != nil {
		t.Fatal(err)
	}

	ht := NewHealthTracker(func() time.Time { return now })
	mgr := NewSandboxManager(dataDir, reg, wdMgr, layout, ProbeStorageCapabilities(layout.Root), DefaultConfig().Resources, nil)
	mgr.now = func() time.Time { return now }
	mgr.SetHealthTracker(ht)
	wdMgr.now = func() time.Time { return now }
	// Disk stays at 8 GiB (< 10 GiB soft watermark) throughout GC.
	freeBytes := uint64(8) << 30
	mgr.diskFreeFn = func(string) (uint64, error) { return freeBytes, nil }
	wdMgr.diskFreeFn = func(string) (uint64, error) { return freeBytes, nil }

	resAny, err := mgr.Cleanup(ctx, tools.SandboxCleanupRequest{
		Scope:          "auto",
		DeleteBranches: true,
	})
	if err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}
	res := resAny.(SandboxCleanupResult)

	if !slices.Contains(res.LRUEvicted, "ws_stale2h") {
		t.Fatalf("NEG-052-02 FAILED: expected stale 2h session ws_stale2h evicted, got lru=%v", res.LRUEvicted)
	}
	if slices.Contains(res.LRUEvicted, "ws_recent10m") || slices.Contains(res.RemovedWorkspaces, "ws_recent10m") {
		t.Fatalf("NEG-052-02 FAILED: recent 10m session ws_recent10m was evicted (lru=%v removed=%v)", res.LRUEvicted, res.RemovedWorkspaces)
	}
	if !slices.Contains(res.LRUEvicted, wdStale.ID) {
		t.Fatalf("NEG-052-02 FAILED: expected stale 2h workdir %s evicted, got lru=%v", wdStale.ID, res.LRUEvicted)
	}
	if slices.Contains(res.LRUEvicted, wdRecent.ID) || slices.Contains(res.RemovedWorkdirs, wdRecent.ID) {
		t.Fatalf("NEG-052-02 FAILED: recent 10m workdir %s was evicted (lru=%v removed=%v)", wdRecent.ID, res.LRUEvicted, res.RemovedWorkdirs)
	}
	if _, err := reg.GetAny("ws_recent10m"); err != nil {
		t.Fatalf("NEG-052-02 FAILED: ws_recent10m missing from registry: %v", err)
	}
	if _, err := wdMgr.GetWorkdir(wdRecent.ID); err != nil {
		t.Fatalf("NEG-052-02 FAILED: wdRecent missing from WorkdirManager: %v", err)
	}
	if !slices.Contains(ht.Codes(), healthCodeDiskSoftLow) {
		t.Fatalf("NEG-052-02 FAILED: expected %q reported when post-GC disk remains < 10 GiB, got %v", healthCodeDiskSoftLow, ht.Codes())
	}
	// Verify hot-reload / config validation for lru_active_grace_minutes.
	cfg := DefaultConfig()
	if cfg.Resources.EffectiveLRUActiveGrace() != 30*time.Minute {
		t.Fatalf("default EffectiveLRUActiveGrace = %v, want 30m", cfg.Resources.EffectiveLRUActiveGrace())
	}
	cfg.Resources.LRUActiveGraceMinutes = 45
	if err := ValidateConfig(cfg); err != nil {
		t.Fatalf("ValidateConfig(45m) failed: %v", err)
	}
	mgr.UpdatePolicy(cfg.Resources)
	if lims, err := mgr.GetLimits(ctx); err != nil {
		t.Fatalf("GetLimits failed: %v", err)
	} else if lv := lims.(map[string]any)["limits"].(SandboxLimitsView); lv.LRUActiveGraceMinutes != 45 {
		t.Fatalf("hot-reloaded LRUActiveGraceMinutes = %d, want 45", lv.LRUActiveGraceMinutes)
	}
	cfg.Resources.LRUActiveGraceMinutes = 99999
	if err := ValidateConfig(cfg); err == nil {
		t.Fatal("expected ValidateConfig to reject out-of-range lru_active_grace_minutes")
	}
}

func TestBaselineDedupSameRepoBranchReusesAndUpgrades(t *testing.T) {
	ctx := context.Background()
	httpRoot := t.TempDir()
	bareDir := filepath.Join(httpRoot, "acme", "demo.git")
	if err := os.MkdirAll(filepath.Dir(bareDir), 0o755); err != nil {
		t.Fatal(err)
	}
	workSeed := initSandboxTestGitRepo(t, filepath.Join(t.TempDir(), "seed"))
	if res, err := gitx.Run(ctx, gitx.Options{
		Dir:                    httpRoot,
		AllowLocalFileProtocol: true,
		StdoutLimit:            64 << 10,
		StderrLimit:            64 << 10,
	}, "clone", "--bare", workSeed, bareDir); err != nil {
		t.Fatalf("git clone --bare: %v (%s)", err, res.Stderr)
	}
	if res, err := gitx.Run(ctx, gitx.Options{
		Dir:         bareDir,
		StdoutLimit: 64 << 10,
		StderrLimit: 64 << 10,
	}, "update-server-info"); err != nil {
		t.Fatalf("git update-server-info: %v (%s)", err, res.Stderr)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/info/refs") && r.URL.Query().Get("service") == "git-upload-pack":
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

	stateDir := t.TempDir()
	store, err := NewGitHostStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Add(AddGitAccountInput{
		Provider:  ProviderGitHub,
		Host:      srv.URL,
		Label:     "local-http",
		Token:     "ghp_" + "mockdeduptoken123456",
		IsDefault: true,
	}); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	br := newLocalGitHubBridge(t.TempDir(), reg, store)

	// 1. First baseline clone (mode=read).
	ws1, err := br.CloneRepo(ctx, tools.GitHubCloneRequest{
		RepoURL:       srv.URL + "/acme/demo",
		Ref:           "main",
		Kind:          string(workspace.KindBaseline),
		Mode:          string(workspace.ModeRead),
		CallerMaxMode: workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("first baseline CloneRepo failed: %v", err)
	}

	// 2. Second baseline clone for same (repo, branch) requesting mode=exec must reuse ws1 and upgrade mode.
	ws2, err := br.CloneRepo(ctx, tools.GitHubCloneRequest{
		RepoURL:       srv.URL + "/acme/demo",
		Ref:           "main",
		Kind:          string(workspace.KindBaseline),
		Mode:          string(workspace.ModeExec),
		CallerMaxMode: workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("second baseline CloneRepo failed: %v", err)
	}
	if ws2.ID != ws1.ID {
		t.Fatalf("duplicate baseline created: first=%s second=%s, want reuse of %s", ws1.ID, ws2.ID, ws1.ID)
	}
	if ws2.Mode != workspace.ModeExec {
		t.Fatalf("expected upgraded mode=exec, got %s", ws2.Mode)
	}
	baselines, _ := reg.ListBaselines()
	if len(baselines) != 1 {
		t.Fatalf("expected 1 deduplicated baseline, got %d (%+v)", len(baselines), baselines)
	}
}

func TestSyncDiskHealthSampleRefreshesAndClearsDiskSoftLow(t *testing.T) {
	now := time.Date(2026, 12, 31, 14, 56, 0, 0, time.UTC)
	ht := NewHealthTracker(func() time.Time { return now })
	deps := NewDependencyTracker(func() time.Time { return now })
	deps.SetHealthTracker(ht)

	var activations atomic.Int32
	ht.OnCodeActivated(healthCodeDiskSoftLow, func() {
		activations.Add(1)
	})

	r := &Runner{
		healthTracker: ht,
		deps:          deps,
	}
	resCfg := DefaultConfig().Resources

	findSoftWarn := func() *HealthWarning {
		for _, w := range ht.Snapshot() {
			if w.Code == healthCodeDiskSoftLow {
				cp := w
				return &cp
			}
		}
		return nil
	}

	// 1. First sample < 10 GiB (5 GiB) must activate disk-soft-low on the rising edge,
	//    firing OnCodeActivated once and formatting the softDiskBackoffGrace (15m0s).
	r.syncDiskHealthSample(5<<30, resCfg)
	origSince := now
	if !ht.Has(healthCodeDiskSoftLow) {
		t.Fatalf("expected %q activated at 5 GiB, got %v", healthCodeDiskSoftLow, ht.Codes())
	}
	if got := activations.Load(); got != 1 {
		t.Fatalf("expected OnCodeActivated count=1 on rising edge, got %d", got)
	}
	if w := findSoftWarn(); w == nil || !strings.Contains(w.Message, "5.00 GiB") || !strings.Contains(w.Message, "15m0s grace") {
		t.Fatalf("expected 5.00 GiB + 15m0s grace warning, got %+v", w)
	}

	// 2. Dip to critical 3 GiB (< 4 GiB): updates message to 3.00 GiB + 2m0s grace,
	//    preserves original Since, and does NOT re-fire OnCodeActivated.
	now = now.Add(20 * time.Second)
	r.syncDiskHealthSample(3<<30, resCfg)
	if got := activations.Load(); got != 1 {
		t.Fatalf("expected OnCodeActivated count to remain 1 while active, got %d", got)
	}
	if w := findSoftWarn(); w == nil || !strings.Contains(w.Message, "3.00 GiB") || !strings.Contains(w.Message, "2m0s grace") || !w.Since.Equal(origSince) {
		t.Fatalf("expected 3.00 GiB + 2m0s grace preserving Since=%v, got %+v", origSince, w)
	}

	// 3. Critical emergency dip to 50 MiB (< 100 MiB & < 2 GiB): activates disk-low,
	//    degrades local_env:disk, and updates disk-soft-low grace to 0s without re-firing.
	now = now.Add(30 * time.Second)
	r.syncDiskHealthSample(50<<20, resCfg)
	if !ht.Has(protocol.HealthDiskLow) {
		t.Fatalf("expected %q active at 50 MiB, got %v", protocol.HealthDiskLow, ht.Codes())
	}
	if dep := deps.Snapshot()[toolspec.DomainLocalEnv+":disk"]; dep.Status != "degraded" {
		t.Fatalf("expected local_env:disk degraded at 50 MiB, got %+v", dep)
	}
	if got := activations.Load(); got != 1 {
		t.Fatalf("expected OnCodeActivated count to remain 1 at 50 MiB, got %d", got)
	}
	if w := findSoftWarn(); w == nil || !strings.Contains(w.Message, "0.05 GiB") || !strings.Contains(w.Message, "0s grace") || !w.Since.Equal(origSince) {
		t.Fatalf("expected 0.05 GiB + 0s grace preserving Since=%v, got %+v", origSince, w)
	}

	// 4. Partial recovery to 9.76 GiB: disk-low clears, local_env:disk becomes ok,
	//    and disk-soft-low refreshes to 9.76 GiB + 15m0s grace while preserving Since.
	now = now.Add(2 * time.Minute)
	r.syncDiskHealthSample(uint64(976)*(1<<30)/100, resCfg)
	if ht.Has(protocol.HealthDiskLow) {
		t.Fatalf("expected %q cleared at 9.76 GiB, got %v", protocol.HealthDiskLow, ht.Codes())
	}
	if dep := deps.Snapshot()[toolspec.DomainLocalEnv+":disk"]; dep.Status != "ok" {
		t.Fatalf("expected local_env:disk ok at 9.76 GiB, got %+v", dep)
	}
	if w := findSoftWarn(); w == nil || !strings.Contains(w.Message, "9.76 GiB") || !strings.Contains(w.Message, "15m0s grace") || !w.Since.Equal(origSince) {
		t.Fatalf("expected refreshed 9.76 GiB + 15m0s grace preserving Since=%v, got %+v", origSince, w)
	}

	// 5. Full recovery above 10 GiB: disk-soft-low clears immediately without waiting for auto-GC.
	now = now.Add(1 * time.Minute)
	r.syncDiskHealthSample(12<<30, resCfg)
	if ht.Has(healthCodeDiskSoftLow) {
		t.Fatalf("expected %q cleared immediately at 12 GiB, got %v", healthCodeDiskSoftLow, ht.Codes())
	}

	// 6. Dropping below 10 GiB again fires a fresh rising edge (activations == 2).
	now = now.Add(1 * time.Minute)
	r.syncDiskHealthSample(8<<30, resCfg)
	if got := activations.Load(); got != 2 {
		t.Fatalf("expected second rising edge activation count=2 after recovery, got %d", got)
	}
}

func TestSyncDiskHealthSampleWakesSandboxAutoGCOnRisingEdge(t *testing.T) {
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
	now := time.Date(2026, 12, 31, 15, 30, 0, 0, time.UTC)
	reg := workspace.NewRegistry()
	reg.SetClock(func() time.Time { return now })

	staleRoot := filepath.Join(wsDir, "ws_stale_hb_wake")
	initSandboxTestGitRepo(t, staleRoot)
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_stale_hb_wake",
		Repo:       "acme/demo",
		Branch:     "main",
		Kind:       workspace.KindSession,
		Root:       staleRoot,
		Mode:       workspace.ModeExec,
		CreatedAt:  now.Add(-20 * time.Minute),
		LastUsedAt: now.Add(-20 * time.Minute),
		ExpiresAt:  now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	var diskLow atomic.Bool
	simDiskFree := func(string) (uint64, error) {
		if diskLow.Load() {
			if _, err := reg.GetAny("ws_stale_hb_wake"); err == nil {
				return uint64(6) << 30, nil // 6 GiB -> 15m backoff grace evicts 20m-old clean session
			}
		}
		return uint64(25) << 30, nil
	}

	ht := NewHealthTracker(func() time.Time { return now })
	pol := DefaultConfig().Resources
	pol.AutoGCIntervalMinutes = 10
	mgr := NewSandboxManager(dataDir, reg, wdMgr, layout, ProbeStorageCapabilities(layout.Root), pol, nil)
	mgr.now = func() time.Time { return now }
	mgr.diskFreeFn = simDiskFree
	mgr.SetHealthTracker(ht)
	wdMgr.now = func() time.Time { return now }
	wdMgr.diskFreeFn = simDiskFree

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mgr.StartAutoGC(ctx)
	time.Sleep(80 * time.Millisecond)

	// Heartbeat samples disk dropping to 6 GiB: rising edge on disk-soft-low wakes Auto-GC immediately.
	r := &Runner{healthTracker: ht}
	diskLow.Store(true)
	r.syncDiskHealthSample(uint64(6)<<30, pol)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := reg.GetAny("ws_stale_hb_wake"); err != nil && !ht.Has(healthCodeDiskSoftLow) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, err := reg.GetAny("ws_stale_hb_wake"); err == nil {
		t.Fatalf("expected heartbeat rising-edge syncDiskHealthSample to wake StartAutoGC and evict ws_stale_hb_wake (codes=%v)", ht.Codes())
	}
	if ht.Has(healthCodeDiskSoftLow) {
		t.Fatalf("expected %q cleared after Auto-GC reclaimed disk space, got %v", healthCodeDiskSoftLow, ht.Codes())
	}
}
