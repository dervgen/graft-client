package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/graft-common/workspace"
)

func TestNEG413_05_LowDiskStartAutoGCImmediateSweepAndGraceBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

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

	now := time.Date(2026, 12, 31, 15, 0, 0, 0, time.UTC)
	reg := workspace.NewRegistry()
	reg.SetClock(func() time.Time { return now })

	// 1. Immutable baseline (must be preserved).
	baseRoot := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_base_413"))
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_base_413",
		Repo:      "org/demo",
		Branch:    "main",
		Root:      baseRoot,
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindBaseline,
		Immutable: true,
		CreatedAt: now.Add(-24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Clean ro_dep referenced by ws_pinned_413 (must be preserved).
	roRefRoot := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_roref_413"))
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_roref_413",
		Repo:       "org/demo",
		Branch:     "feat/roref",
		Root:       roRefRoot,
		Mode:       workspace.ModeRead,
		Kind:       workspace.KindSession,
		CreatedAt:  now.Add(-25 * time.Minute),
		LastUsedAt: now.Add(-20 * time.Minute),
		ExpiresAt:  now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 3. Pinned clean session workspace (must be preserved; also holds ro_dep to ws_roref_413).
	pinnedRoot := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_pinned_413"))
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_pinned_413",
		Repo:       "org/demo",
		Branch:     "feat/pinned",
		Root:       pinnedRoot,
		Mode:       workspace.ModeExec,
		Kind:       workspace.KindSession,
		Pinned:     true,
		RoDeps:     []workspace.RoDepSpec{{WorkspaceID: "ws_roref_413", MountName: "roref"}},
		CreatedAt:  now.Add(-25 * time.Minute),
		LastUsedAt: now.Add(-20 * time.Minute),
		ExpiresAt:  now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 4. Running clean session workspace (must be preserved).
	runningRoot := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_running_413"))
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_running_413",
		Repo:       "org/demo",
		Branch:     "feat/running",
		Root:       runningRoot,
		Mode:       workspace.ModeExec,
		Kind:       workspace.KindSession,
		CreatedAt:  now.Add(-25 * time.Minute),
		LastUsedAt: now.Add(-20 * time.Minute),
		ExpiresAt:  now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 5. Dirty session workspace (must be preserved).
	dirtyRoot := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_dirty_413"))
	if err := os.WriteFile(filepath.Join(dirtyRoot, "README.md"), []byte("uncommitted\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_dirty_413",
		Repo:       "org/demo",
		Branch:     "feat/dirty",
		Root:       dirtyRoot,
		Mode:       workspace.ModeExec,
		Kind:       workspace.KindSession,
		CreatedAt:  now.Add(-25 * time.Minute),
		LastUsedAt: now.Add(-20 * time.Minute),
		ExpiresAt:  now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 6 & 7. Clean non-running session workspaces created 20m ago (within default 30m activeGrace).
	// Under soft low disk (6 GiB < 10 GiB), soft-watermark backoff must evict them to recover >= 10 GiB.
	clean1Root := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_clean1_413"))
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_clean1_413",
		Repo:       "org/demo",
		Branch:     "feat/clean1",
		Root:       clean1Root,
		Mode:       workspace.ModeExec,
		Kind:       workspace.KindSession,
		CreatedAt:  now.Add(-25 * time.Minute),
		LastUsedAt: now.Add(-20 * time.Minute),
		ExpiresAt:  now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	clean2Root := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_clean2_413"))
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_clean2_413",
		Repo:       "org/demo",
		Branch:     "feat/clean2",
		Root:       clean2Root,
		Mode:       workspace.ModeExec,
		Kind:       workspace.KindSession,
		CreatedAt:  now.Add(-24 * time.Minute),
		LastUsedAt: now.Add(-19 * time.Minute),
		ExpiresAt:  now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate 6 GiB free initially; each removed clean workspace recovers +3 GiB.
	// Once both ws_clean1_413 and ws_clean2_413 are evicted, diskFree = 12 GiB (>= 10 GiB).
	// Phase 2 creates clean3Root, sets phase2Active=true (dropping free disk to 7 GiB),
	// and once clean3Root is evicted, free disk recovers +4 GiB -> 11 GiB (>= 10 GiB).
	clean3Root := filepath.Join(wsDir, "ws_clean3_413")
	var phase2Active atomic.Bool
	simDiskFree := func(string) (uint64, error) {
		freeGiB := int64(6)
		for _, p := range []string{clean1Root, clean2Root} {
			if _, stErr := os.Stat(p); os.IsNotExist(stErr) {
				freeGiB += 3
			}
		}
		if phase2Active.Load() {
			freeGiB -= 5 // 12 - 5 = 7 GiB (< 10 GiB)
			if _, stErr := os.Stat(clean3Root); os.IsNotExist(stErr) {
				freeGiB += 4 // 7 + 4 = 11 GiB (>= 10 GiB)
			}
		}
		if freeGiB < 1 {
			freeGiB = 1
		}
		return uint64(freeGiB) << 30, nil
	}

	ht := NewHealthTracker(func() time.Time { return now })
	ht.SetWithSeverity(healthCodeDiskSoftLow, "warn", "pre-existing low disk warning")

	pol := DefaultConfig().Resources
	pol.AutoGCIntervalMinutes = 10 // Full 10m timer; startup must NOT wait 10m when disk < 10 GiB.
	mgr := NewSandboxManager(dataDir, reg, wdMgr, layout, ProbeStorageCapabilities(layout.Root), pol, nil)
	mgr.now = func() time.Time { return now }
	mgr.diskFreeFn = simDiskFree
	mgr.SetHealthTracker(ht)
	mgr.SetRunningTaskChecker(func(id string) bool { return id == "ws_running_413" })
	wdMgr.now = func() time.Time { return now }
	wdMgr.diskFreeFn = simDiskFree

	mgr.StartAutoGC(ctx)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, err1 := reg.GetAny("ws_clean1_413")
		_, err2 := reg.GetAny("ws_clean2_413")
		if err1 != nil && err2 != nil && !slices.Contains(ht.Codes(), healthCodeDiskSoftLow) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	if _, err := reg.GetAny("ws_clean1_413"); err == nil {
		t.Fatalf("NEG-413-05 RED: expected StartAutoGC immediate low-disk sweep to evict ws_clean1_413 (codes=%v)", ht.Codes())
	}
	if _, err := reg.GetAny("ws_clean2_413"); err == nil {
		t.Fatalf("NEG-413-05 RED: expected StartAutoGC immediate low-disk sweep to evict ws_clean2_413 (codes=%v)", ht.Codes())
	}
	if slices.Contains(ht.Codes(), healthCodeDiskSoftLow) {
		t.Fatalf("NEG-413-05 RED: expected %q cleared after disk recovered >= 10 GiB, got %v", healthCodeDiskSoftLow, ht.Codes())
	}
	// Protected workspaces must all survive untouched.
	for _, keep := range []string{"ws_base_413", "ws_roref_413", "ws_pinned_413", "ws_running_413", "ws_dirty_413"} {
		if _, err := reg.GetAny(keep); err != nil {
			t.Fatalf("expected protected workspace %q preserved, got err=%v", keep, err)
		}
	}

	// Second phase: simulate a clean workspace + disk dropping back below 10 GiB,
	// then activate disk-soft-low on HealthTracker and verify TriggerAutoGC wakes
	// StartAutoGC via real runtime wiring (no manual channel injection, no 10m wait).
	initSandboxTestGitRepo(t, clean3Root)
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_clean3_413",
		Repo:       "org/demo",
		Branch:     "feat/clean3",
		Root:       clean3Root,
		Mode:       workspace.ModeExec,
		Kind:       workspace.KindSession,
		CreatedAt:  now.Add(-22 * time.Minute),
		LastUsedAt: now.Add(-18 * time.Minute),
		ExpiresAt:  now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	phase2Active.Store(true)
	ht.SetWithSeverity(healthCodeDiskSoftLow, "warn", "phase2 low disk")

	deadline2 := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline2) {
		_, err3 := reg.GetAny("ws_clean3_413")
		if err3 != nil && !slices.Contains(ht.Codes(), healthCodeDiskSoftLow) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, err := reg.GetAny("ws_clean3_413"); err == nil {
		t.Fatalf("Q-01 RED: expected HealthTracker disk-soft-low activation to trigger AutoGC and evict ws_clean3_413 without waiting 10m (codes=%v)", ht.Codes())
	}
	if slices.Contains(ht.Codes(), healthCodeDiskSoftLow) {
		t.Fatalf("Q-01 RED: expected %q cleared after phase2 HealthTracker wake recovery, got %v", healthCodeDiskSoftLow, ht.Codes())
	}
}

func TestQ01_DiskSoftLowActivationNoSpinLoopWhenDiskStaysLow(t *testing.T) {
	dataDir := t.TempDir()
	now := time.Date(2026, 12, 31, 15, 0, 0, 0, time.UTC)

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
	reg := workspace.NewRegistry()
	reg.SetClock(func() time.Time { return now })

	var diskLow atomic.Bool
	var diskChecks atomic.Int32
	simDiskFree := func(string) (uint64, error) {
		diskChecks.Add(1)
		if diskLow.Load() {
			return uint64(5) << 30, nil // stays below 10 GiB even after sweep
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

	// Wait briefly for startup check (disk healthy -> no sweep), then drop disk and fire rising edge.
	time.Sleep(80 * time.Millisecond)
	diskLow.Store(true)
	ht.SetWithSeverity(healthCodeDiskSoftLow, "warn", "low disk persisted")

	lastGCAt := func() time.Time {
		mgr.mu.RLock()
		defer mgr.mu.RUnlock()
		return mgr.lastGCAt
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if lastGCAt().Equal(now) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !lastGCAt().Equal(now) {
		t.Fatalf("expected rising-edge disk-soft-low activation to run one immediate sweep")
	}
	checksAfterFirstSweep := diskChecks.Load()
	// Re-setting an already-active warning must NOT re-trigger a feedback spin loop.
	ht.SetWithSeverity(healthCodeDiskSoftLow, "warn", "refreshed low disk warning")
	time.Sleep(150 * time.Millisecond)
	if delta := diskChecks.Load() - checksAfterFirstSweep; delta > 4 {
		t.Fatalf("expected rising-edge guard to prevent auto-GC spin loop, saw %d extra disk probes", delta)
	}
}
