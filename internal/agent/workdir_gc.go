package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/gitx"
)

const (
	defaultAutoGCInterval     = 10 * time.Minute
	defaultTrashRetention     = 48 * time.Hour
	defaultLRUActiveGrace     = 30 * time.Minute
	defaultSoftDiskFreeBytes  = uint64(10) << 30 // 10 GiB soft watermark
	defaultHardDiskFreeBytes  = uint64(2) << 30  // 2 GiB hard watermark
	quotaWatermarkNumerator   = 4
	quotaWatermarkDenominator = 5
	skipReasonActiveGrace     = "active_grace_protected"
	healthCodeDiskSoftLow     = "disk-soft-low"
)

// ErrSandboxDiskLow aliases workspace.ErrSandboxDiskLow and is returned when sandbox disk
// free space remains below the hard threshold even after attempting tiered LRU GC.
var ErrSandboxDiskLow = workspace.ErrSandboxDiskLow

// TieredGCOptions configures RFC-0026 tiered auto-GC and disk/quota watermark eviction.
type TieredGCOptions struct {
	DiskFreeFn        func(string) (uint64, error)
	CallerOwner       tools.SessionOwner
	SoftDiskFreeBytes uint64
	HardDiskFreeBytes uint64
	TrashRetention    time.Duration
	SnapshotIdleTTL   time.Duration
	ActiveGrace       time.Duration
	DryRun            bool
	CleanOnly         bool
}

// TieredGCResult summarizes all resources reclaimed during one tiered GC pass.
type TieredGCResult struct {
	ArchivedPatches  []string             `json:"archived_patches,omitempty"`
	PurgedTrashFiles []string             `json:"purged_trash_files,omitempty"`
	LRUEvicted       []string             `json:"lru_evicted,omitempty"`
	Skipped          []SandboxSkippedItem `json:"skipped,omitempty"`
	PruneWorkdirsResult
	DiskFreeBytes uint64 `json:"disk_free_bytes"`
}

// RunTieredGC executes RFC-0026 four-tier garbage collection:
//  1. Expired workdirs (exporting dirty worktrees to compressed .patch.gz in sandbox/trash/ before removal)
//     and merged clean workdirs.
//  2. Expired .patch.gz files in sandbox/trash/ older than TrashRetention (default 48h).
//  3. Unreferenced (RefCount == 0) non-current HEAD snapshots idle longer than SnapshotIdleTTL (default 30m).
//  4. Quota (>= 80% maxActiveWorkdirs) or soft disk watermark (< 10 GiB) LRU eviction of clean, non-pinned workdirs.
func (m *WorkdirManager) RunTieredGC(
	ctx context.Context,
	now time.Time,
	opts TieredGCOptions,
	hasRunningTasks func(string) bool,
) (TieredGCResult, error) {
	res := TieredGCResult{
		PruneWorkdirsResult: PruneWorkdirsResult{DryRun: opts.DryRun},
	}
	if m == nil {
		return res, nil //nolint:nilerr // diskErr is handled as best-effort telemetry above
	}
	hasRunningTasks = m.runningTaskChecker(hasRunningTasks)
	if now.IsZero() {
		now = m.now().UTC()
	}
	softDisk := opts.SoftDiskFreeBytes
	if softDisk == 0 {
		softDisk = defaultSoftDiskFreeBytes
	}
	trashRet := opts.TrashRetention
	if trashRet <= 0 {
		trashRet = defaultTrashRetention
	}
	snapTTL := opts.SnapshotIdleTTL
	if snapTTL <= 0 {
		snapTTL = defaultSnapshotIdleTTL
	}
	activeGrace := opts.ActiveGrace
	if activeGrace <= 0 {
		activeGrace = m.effectiveActiveGrace()
	}
	diskFn := opts.DiskFreeFn
	if diskFn == nil {
		diskFn = m.diskFreeFn
	}
	if diskFn == nil {
		diskFn = sandboxDiskFreeBytes
	}

	m.mu.RLock()
	all := make([]ManagedWorkdir, 0, len(m.workdirs))
	for _, wd := range m.workdirs {
		all = append(all, cloneManagedWorkdir(wd))
	}
	m.mu.RUnlock()

	sort.Slice(all, func(i, j int) bool {
		return all[i].ID < all[j].ID
	})

	callerOwner := opts.CallerOwner.Normalize()
	if callerOwner.IsEmpty() {
		callerOwner = tools.SessionOwnerFromContext(ctx)
	}

	removed := make(map[string]bool)

	// Tier 1: Expired workdirs (exporting dirty diffs to trash/ before force removal unless CleanOnly)
	// and merged clean workdirs. When callerOwner is non-empty, strictly skip foreign workdirs.
	for _, wd := range all {
		if !isWorkdirVisibleToCaller(wd, callerOwner) {
			continue
		}
		if wd.Pinned {
			continue
		}
		if hasRunningTasks != nil && hasRunningTasks(wd.ID) {
			continue
		}
		expired := wd.IsExpired(now)
		allMerged := len(wd.Worktrees) > 0
		for _, wt := range wd.Worktrees {
			if !strings.EqualFold(wt.PRState, "merged") {
				allMerged = false
				break
			}
		}
		if !expired && !allMerged {
			continue
		}
		forceDelete := expired && !opts.CleanOnly
		bytesUsed := measureDirBytes(wd.Root)
		if opts.DryRun {
			if !forceDelete && !m.isWorkdirCleanForEviction(ctx, wd) {
				continue
			}
			res.RemovedWorkdirs = append(res.RemovedWorkdirs, wd.ID)
			res.ReclaimedBytes += bytesUsed
			removed[wd.ID] = true
			continue
		}
		if forceDelete {
			for _, wt := range wd.Worktrees {
				if patchPath, ok := m.archiveWorktreePatchIfDirty(ctx, wd.ID, wt, now); ok {
					res.ArchivedPatches = append(res.ArchivedPatches, patchPath)
				}
			}
			if _, err := m.DeleteWorkdir(ctx, wd.ID, true, true, hasRunningTasks); err != nil {
				continue
			}
		} else {
			if _, err := m.DeleteWorkdir(ctx, wd.ID, false, true, hasRunningTasks); err != nil {
				continue
			}
		}
		res.RemovedWorkdirs = append(res.RemovedWorkdirs, wd.ID)
		res.ReclaimedBytes += bytesUsed
		removed[wd.ID] = true
	}

	// Tier 2: Purge old trash/*.patch.gz files past TrashRetention (48h).
	// Skip global trash sweeping when invoked on behalf of a specific MCP session.
	if callerOwner.IsEmpty() {
		purgedTrash, trashBytes := m.purgeOldTrashPatches(now, trashRet, opts.DryRun)
		res.PurgedTrashFiles = purgedTrash
		res.ReclaimedBytes += trashBytes
	}

	// Tier 3: Prune unreferenced old SHA HEAD snapshots.
	prunedSnaps, snapBytes, err := m.snapshots.PruneSnapshots(now, snapTTL, opts.DryRun)
	res.PrunedSnapshots = prunedSnaps
	res.ReclaimedBytes += snapBytes
	if err != nil {
		return res, err
	}

	// Tier 4: Quota watermark (>= 80%) and soft disk watermark (< 10 GiB) LRU eviction of clean workdirs.
	var remaining []ManagedWorkdir
	for _, wd := range all {
		if !removed[wd.ID] {
			remaining = append(remaining, wd)
		}
	}
	diskFree, diskErr := diskFn(m.layout.Root)
	if diskErr == nil {
		res.DiskFreeBytes = diskFree
	}
	quotaLimit := (m.MaxWorkdirs() * quotaWatermarkNumerator) / quotaWatermarkDenominator
	needsLRU := len(remaining) >= quotaLimit || (diskErr == nil && diskFree < softDisk)
	if needsLRU {
		candidates := make([]ManagedWorkdir, 0, len(remaining))
		for _, wd := range remaining {
			if !isWorkdirVisibleToCaller(wd, callerOwner) {
				continue
			}
			if wd.Pinned {
				continue
			}
			if hasRunningTasks != nil && hasRunningTasks(wd.ID) {
				continue
			}
			if activeGrace > 0 && now.Sub(wd.activityTime()) < activeGrace {
				res.Skipped = append(res.Skipped, SandboxSkippedItem{
					ID:     wd.ID,
					Reason: skipReasonActiveGrace,
				})
				continue
			}
			candidates = append(candidates, wd)
		}
		sort.Slice(candidates, func(i, j int) bool {
			ai, aj := candidates[i].activityTime(), candidates[j].activityTime()
			if !ai.Equal(aj) {
				return ai.Before(aj)
			}
			return candidates[i].ID < candidates[j].ID
		})
		activeCount := len(remaining)
		for _, cand := range candidates {
			if activeCount < quotaLimit && (diskErr != nil || diskFree >= softDisk) {
				break
			}
			bytesUsed := measureDirBytes(cand.Root)
			if opts.DryRun {
				if !m.isWorkdirCleanForEviction(ctx, cand) {
					continue
				}
				res.LRUEvicted = append(res.LRUEvicted, cand.ID)
				res.RemovedWorkdirs = append(res.RemovedWorkdirs, cand.ID)
				res.ReclaimedBytes += bytesUsed
				activeCount--
				continue
			}
			if _, delErr := m.DeleteWorkdir(ctx, cand.ID, false, true, hasRunningTasks); delErr != nil {
				// Skip dirty or busy workdirs during LRU eviction.
				continue
			}
			res.LRUEvicted = append(res.LRUEvicted, cand.ID)
			res.RemovedWorkdirs = append(res.RemovedWorkdirs, cand.ID)
			res.ReclaimedBytes += bytesUsed
			activeCount--
			if df, dfErr := diskFn(m.layout.Root); dfErr == nil {
				diskFree = df
				res.DiskFreeBytes = df
			}
		}
	}

	if !opts.DryRun && callerOwner.IsEmpty() && diskErr == nil {
		m.mu.RLock()
		ht := m.healthTracker
		m.mu.RUnlock()
		if ht != nil {
			if diskFree > 0 && diskFree < softDisk {
				ht.SetWithSeverity(
					healthCodeDiskSoftLow,
					"warn",
					fmt.Sprintf("sandbox free disk %.2f GiB below %.0f GiB soft watermark; active workdirs protected by %s grace",
						float64(diskFree)/float64(1<<30),
						float64(softDisk)/float64(1<<30),
						activeGrace,
					),
				)
			} else if diskFree >= softDisk {
				ht.Clear(healthCodeDiskSoftLow)
			}
		}
	}

	return res, nil //nolint:nilerr // diskErr is handled as best-effort telemetry above
}

func (m *WorkdirManager) isWorkdirCleanForEviction(ctx context.Context, wd ManagedWorkdir) bool {
	for _, wt := range wd.Worktrees {
		b := m.backends[wt.Backend]
		if b == nil {
			b = gitWorktreeBackend{}
		}
		st, err := b.Status(ctx, wt)
		if err != nil || st.Dirty || st.UnpushedCommits > 0 {
			return false
		}
	}
	return true
}

// CheckDiskAndQuotaPreflight runs tiered GC when approaching quota or disk soft watermark,
// and fails closed with ErrSandboxDiskLow if disk free space stays below the 2 GiB hard threshold.
func (m *WorkdirManager) CheckDiskAndQuotaPreflight(ctx context.Context, hasRunningTasks func(string) bool) error {
	if m == nil || m.layout == nil {
		return nil
	}
	hasRunningTasks = m.runningTaskChecker(hasRunningTasks)
	diskFn := m.diskFreeFn
	if diskFn == nil {
		diskFn = sandboxDiskFreeBytes
	}
	softDisk := m.softDiskBytes
	if softDisk == 0 {
		softDisk = defaultSoftDiskFreeBytes
	}
	hardDisk := m.hardDiskBytes
	if hardDisk == 0 {
		hardDisk = defaultHardDiskFreeBytes
	}

	m.mu.RLock()
	activeCount := 0
	now := m.now().UTC()
	for _, wd := range m.workdirs {
		if !wd.IsExpired(now) {
			activeCount++
		}
	}
	m.mu.RUnlock()

	diskFree, diskErr := diskFn(m.layout.Root)
	quotaLimit := (m.MaxWorkdirs() * quotaWatermarkNumerator) / quotaWatermarkDenominator
	if activeCount >= quotaLimit || (diskErr == nil && diskFree < softDisk) {
		hostCtx := tools.WithSessionOwner(ctx, tools.SessionOwner{})
		_, _ = m.RunTieredGC(hostCtx, now, TieredGCOptions{
			SoftDiskFreeBytes: softDisk,
			HardDiskFreeBytes: hardDisk,
			DiskFreeFn:        diskFn,
		}, hasRunningTasks)
		if df, dfErr := diskFn(m.layout.Root); dfErr == nil {
			diskFree = df
			diskErr = nil
		}
	}
	if diskErr == nil && diskFree < hardDisk {
		return fmt.Errorf("%w: %d bytes free (< %d bytes minimum); run prune_workdirs to free space", ErrSandboxDiskLow, diskFree, hardDisk)
	}
	return nil
}

// CleanupMergedWorktree reclaims any clean worktree matching a merged PR (by PRNumber or repo+branch)
// and deletes its parent Workdir if no other worktrees remain.
func (m *WorkdirManager) CleanupMergedWorktree(
	ctx context.Context,
	repo, branch string,
	prNumber int,
	hasRunningTasks func(string) bool,
) (removedWorktrees int, removedWorkdirs int) {
	if m == nil {
		return 0, 0
	}
	hasRunningTasks = m.runningTaskChecker(hasRunningTasks)
	type target struct {
		workdirID string
		alias     string
	}
	var targets []target
	normRepo := normalizeSandboxRepoKey(repo)
	m.mu.RLock()
	for _, wd := range m.workdirs {
		for _, wt := range wd.Worktrees {
			if normRepo != "" &&
				!strings.EqualFold(wt.Repo, repo) &&
				normalizeSandboxRepoKey(wt.Repo) != normRepo {
				continue
			}
			matchPR := prNumber > 0 && wt.PRNumber == prNumber
			matchBranch := branch != "" && wt.Branch == branch
			if matchPR || matchBranch {
				targets = append(targets, target{workdirID: wd.ID, alias: wt.Alias})
			}
		}
	}
	m.mu.RUnlock()

	for _, t := range targets {
		_, updated, err := m.RemoveWorktree(ctx, t.workdirID, t.alias, false, true, hasRunningTasks)
		if err != nil {
			continue
		}
		removedWorktrees++
		if len(updated.Worktrees) == 0 && !updated.Pinned {
			if _, delErr := m.DeleteWorkdir(ctx, t.workdirID, false, true, hasRunningTasks); delErr == nil {
				removedWorkdirs++
			}
		}
	}
	return removedWorktrees, removedWorkdirs
}

// StartAutoGC runs RunTieredGC periodically in the background until ctx is canceled.
func (m *WorkdirManager) StartAutoGC(ctx context.Context, interval time.Duration, hasRunningTasks func(string) bool) {
	if m == nil {
		return
	}
	if interval <= 0 {
		interval = defaultAutoGCInterval
	}
	hasRunningTasks = m.runningTaskChecker(hasRunningTasks)
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = m.RunTieredGC(ctx, m.now().UTC(), TieredGCOptions{}, hasRunningTasks)
			}
		}
	}()
}

func (m *WorkdirManager) archiveWorktreePatchIfDirty(ctx context.Context, workdirID string, wt ManagedWorktree, now time.Time) (string, bool) {
	if m.layout == nil || m.layout.TrashDir == "" || wt.Backend == StorageBackendBwrapOverlay {
		return "", false
	}
	diffRes, err := gitx.Run(ctx, gitx.Options{
		Dir:         wt.Root,
		StdoutLimit: 8 << 20,
		StderrLimit: 64 << 10,
	}, "diff", "--no-ext-diff", "HEAD")
	if err != nil || strings.TrimSpace(diffRes.Stdout) == "" {
		return "", false
	}
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, wErr := gw.Write([]byte(diffRes.Stdout)); wErr != nil {
		_ = gw.Close()
		return "", false
	}
	if cErr := gw.Close(); cErr != nil {
		return "", false
	}
	name := fmt.Sprintf("%s_%s_%d.patch.gz", workdirID, wt.Alias, now.Unix())
	dst := filepath.Join(m.layout.TrashDir, name)
	if wErr := atomicfile.WriteFile0600(dst, gzBuf.Bytes()); wErr != nil {
		return "", false
	}
	return dst, true
}

func (m *WorkdirManager) purgeOldTrashPatches(now time.Time, retention time.Duration, dryRun bool) ([]string, int64) {
	if m.layout == nil || m.layout.TrashDir == "" {
		return nil, 0
	}
	entries, err := os.ReadDir(m.layout.TrashDir)
	if err != nil {
		return nil, 0
	}
	var purged []string
	var reclaimed int64
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".patch.gz") {
			continue
		}
		info, iErr := entry.Info()
		if iErr != nil {
			continue
		}
		if now.Sub(info.ModTime()) < retention {
			continue
		}
		fullPath := filepath.Join(m.layout.TrashDir, entry.Name())
		if !dryRun {
			if rmErr := os.Remove(fullPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				continue
			}
		}
		purged = append(purged, fullPath)
		reclaimed += info.Size()
	}
	sort.Strings(purged)
	return purged, reclaimed
}
