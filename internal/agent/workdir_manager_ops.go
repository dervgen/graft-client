package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
)

// GetWorkdir returns an active, non-expired ManagedWorkdir by ID.
func (m *WorkdirManager) GetWorkdir(id string) (ManagedWorkdir, error) {
	if m == nil {
		return ManagedWorkdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, id)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	wd, ok := m.workdirs[id]
	if !ok || wd.IsExpired(m.now().UTC()) {
		return ManagedWorkdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, id)
	}
	return cloneManagedWorkdir(wd), nil
}

// SetPinned updates auto-GC protection for workdirID and persists state atomically.
func (m *WorkdirManager) SetPinned(workdirID string, pinned bool) (ManagedWorkdir, error) {
	if m == nil {
		return ManagedWorkdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, workdirID)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	wd, ok := m.workdirs[workdirID]
	if !ok {
		return ManagedWorkdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, workdirID)
	}
	prev := cloneManagedWorkdir(wd)
	wd = cloneManagedWorkdir(wd)
	wd.Pinned = pinned
	wd.LastUsedAt = m.now().UTC()
	m.workdirs[workdirID] = wd
	if err := m.saveLocked(); err != nil {
		m.workdirs[workdirID] = prev
		return ManagedWorkdir{}, err
	}
	return cloneManagedWorkdir(wd), nil
}

// ExtendTTL updates ExpiresAt and LastUsedAt for workdirID and persists state atomically.
func (m *WorkdirManager) ExtendTTL(workdirID string, expiresAt time.Time) (ManagedWorkdir, error) {
	if m == nil {
		return ManagedWorkdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, workdirID)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	wd, ok := m.workdirs[workdirID]
	if !ok {
		return ManagedWorkdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, workdirID)
	}
	prev := cloneManagedWorkdir(wd)
	wd = cloneManagedWorkdir(wd)
	wd.ExpiresAt = expiresAt.UTC()
	wd.LastUsedAt = m.now().UTC()
	m.workdirs[workdirID] = wd
	if err := m.saveLocked(); err != nil {
		m.workdirs[workdirID] = prev
		return ManagedWorkdir{}, err
	}
	return cloneManagedWorkdir(wd), nil
}

// ListAllWorkdirs returns all workdirs (including expired entries) sorted by ID.
func (m *WorkdirManager) ListAllWorkdirs(ctx context.Context, includeStatus bool) []WorkdirSummary {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	list := make([]ManagedWorkdir, 0, len(m.workdirs))
	for _, wd := range m.workdirs {
		list = append(list, cloneManagedWorkdir(wd))
	}
	m.mu.RUnlock()
	return m.buildWorkdirSummaries(ctx, list, includeStatus)
}

// ListWorkdirs returns active workdirs sorted by ID, optionally attaching live git status.
func (m *WorkdirManager) ListWorkdirs(ctx context.Context, includeStatus bool) []WorkdirSummary {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	now := m.now().UTC()
	list := make([]ManagedWorkdir, 0, len(m.workdirs))
	for _, wd := range m.workdirs {
		if !wd.IsExpired(now) {
			list = append(list, cloneManagedWorkdir(wd))
		}
	}
	m.mu.RUnlock()
	return m.buildWorkdirSummaries(ctx, list, includeStatus)
}

func (m *WorkdirManager) buildWorkdirSummaries(ctx context.Context, list []ManagedWorkdir, includeStatus bool) []WorkdirSummary {
	sort.Slice(list, func(i, j int) bool {
		return list[i].ID < list[j].ID
	})

	out := make([]WorkdirSummary, 0, len(list))
	for _, wd := range list {
		sum := WorkdirSummary{
			ID:         wd.ID,
			Purpose:    wd.Purpose,
			Mode:       wd.Mode,
			Pinned:     wd.Pinned,
			CreatedAt:  wd.CreatedAt,
			LastUsedAt: wd.LastUsedAt,
			ExpiresAt:  wd.ExpiresAt,
			Worktrees:  make([]WorktreeSummary, 0, len(wd.Worktrees)),
			RoMounts:   make([]ManagedRoMount, 0, len(wd.RoMounts)),
		}
		for _, rm := range wd.RoMounts {
			sum.RoMounts = append(sum.RoMounts, rm)
		}
		sort.Slice(sum.RoMounts, func(i, j int) bool {
			return sum.RoMounts[i].Alias < sum.RoMounts[j].Alias
		})
		for _, wt := range wd.Worktrees {
			ws := WorktreeSummary{ManagedWorktree: wt}
			if includeStatus {
				if b, ok := m.backends[wt.Backend]; ok {
					if st, err := b.Status(ctx, wt); err == nil {
						ws.Status = &st
						sum.DiskBytes += st.DiskBytes
					}
				}
			}
			sum.Worktrees = append(sum.Worktrees, ws)
		}
		sort.Slice(sum.Worktrees, func(i, j int) bool {
			return sum.Worktrees[i].Alias < sum.Worktrees[j].Alias
		})
		out = append(out, sum)
	}
	return out
}

// RemoveWorktree enforces the RFC-0026 four-step guardrail:
// (1) workdir + repo lock -> (2) busy task check -> (3) dirty/unpushed check unless force=true
// -> (4) backend cleanup + HeadSnapshot RefCount release + atomic state persistence.
func (m *WorkdirManager) RemoveWorktree(
	ctx context.Context,
	workdirID, aliasOrID string,
	force, deleteBranch bool,
	hasRunningTasks func(string) bool,
) (ManagedWorktree, ManagedWorkdir, error) {
	if m == nil {
		return ManagedWorktree{}, ManagedWorkdir{}, fmt.Errorf("%w: workdir manager not initialized", ErrWorkdirInvalid)
	}
	unlockWD := m.lockWorkdir(workdirID)
	defer unlockWD()

	m.mu.RLock()
	wd, ok := m.workdirs[workdirID]
	m.mu.RUnlock()
	if !ok {
		return ManagedWorktree{}, ManagedWorkdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, workdirID)
	}
	if err := checkWorkdirOwner(wd, tools.SessionOwnerFromContext(ctx)); err != nil {
		return ManagedWorktree{}, ManagedWorkdir{}, err
	}

	hasRunningTasks = m.runningTaskChecker(hasRunningTasks)
	if hasRunningTasks != nil && hasRunningTasks(workdirID) {
		return ManagedWorktree{}, ManagedWorkdir{}, fmt.Errorf("%w: workdir %q has active running tasks", ErrWorkdirBusy, workdirID)
	}

	key := strings.TrimSpace(aliasOrID)
	targetAlias := ""
	var target ManagedWorktree
	if wt, exists := wd.Worktrees[key]; exists {
		targetAlias = key
		target = wt
	} else {
		for alias, wt := range wd.Worktrees {
			if wt.ID == key {
				targetAlias = alias
				target = wt
				break
			}
		}
	}
	if targetAlias == "" {
		return ManagedWorktree{}, ManagedWorkdir{}, fmt.Errorf("%w: %q in workdir %q", ErrWorktreeNotFound, key, workdirID)
	}

	backend, ok := m.backends[target.Backend]
	if !ok {
		backend = gitWorktreeBackend{}
	}
	if !force {
		st, err := backend.Status(ctx, target)
		if err != nil {
			return ManagedWorktree{}, ManagedWorkdir{}, err
		}
		if st.Dirty || st.UnpushedCommits > 0 {
			return ManagedWorktree{}, ManagedWorkdir{}, fmt.Errorf(
				"%w: worktree %q has %d dirty files and %d unpushed commits (pass force=true to override)",
				ErrWorktreeDirty, target.Alias, st.DirtyFiles, st.UnpushedCommits,
			)
		}
	}

	unlockRepo := m.snapshots.LockRepo(target.Alias)
	rmErr := backend.Remove(ctx, target, deleteBranch)
	unlockRepo()
	if rmErr != nil {
		return ManagedWorktree{}, ManagedWorkdir{}, rmErr
	}

	m.mu.Lock()
	cur := cloneManagedWorkdir(m.workdirs[workdirID])
	delete(cur.Worktrees, targetAlias)
	cur.LastUsedAt = m.now().UTC()
	m.workdirs[workdirID] = cur
	saveErr := m.saveLocked()
	m.mu.Unlock()
	if saveErr != nil {
		return ManagedWorktree{}, ManagedWorkdir{}, saveErr
	}
	if target.PinnedHeadSHA != "" {
		_, _ = m.snapshots.ReleaseRef(target.Alias, target.PinnedHeadSHA)
	}
	return target, cloneManagedWorkdir(cur), nil
}

// DeleteWorkdir removes an entire Workdir and all attached worktrees under the RFC-0026
// four-step guardrail, releasing all pinned HeadSnapshot references.
func (m *WorkdirManager) DeleteWorkdir(
	ctx context.Context,
	workdirID string,
	force, deleteBranches bool,
	hasRunningTasks func(string) bool,
) (ManagedWorkdir, error) {
	if m == nil {
		return ManagedWorkdir{}, fmt.Errorf("%w: workdir manager not initialized", ErrWorkdirInvalid)
	}
	unlockWD := m.lockWorkdir(workdirID)
	defer unlockWD()

	m.mu.RLock()
	wd, ok := m.workdirs[workdirID]
	m.mu.RUnlock()
	if !ok {
		return ManagedWorkdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, workdirID)
	}
	if err := checkWorkdirOwner(wd, tools.SessionOwnerFromContext(ctx)); err != nil {
		return ManagedWorkdir{}, err
	}

	hasRunningTasks = m.runningTaskChecker(hasRunningTasks)
	if hasRunningTasks != nil && hasRunningTasks(workdirID) {
		return ManagedWorkdir{}, fmt.Errorf("%w: workdir %q has active running tasks", ErrWorkdirBusy, workdirID)
	}
	wd = cloneManagedWorkdir(wd)

	// Step 1: Pre-check all worktrees for dirty/unpushed before mutating anything.
	if !force {
		if err := m.precheckWorkdirClean(ctx, wd); err != nil {
			return ManagedWorkdir{}, err
		}
	}

	// Step 2: Acquire repo locks in deterministic sorted order and remove all worktrees.
	aliases := make([]string, 0, len(wd.Worktrees))
	for alias := range wd.Worktrees {
		aliases = append(aliases, alias)
	}
	unlockRepos := m.snapshots.LockRepos(aliases...)
	for _, wt := range wd.Worktrees {
		b := m.backends[wt.Backend]
		if b == nil {
			b = gitWorktreeBackend{}
		}
		if err := b.Remove(ctx, wt, deleteBranches); err != nil {
			unlockRepos()
			return ManagedWorkdir{}, err
		}
	}
	unlockRepos()

	_ = makeTreeWritable(wd.Root)
	if err := os.RemoveAll(wd.Root); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ManagedWorkdir{}, fmt.Errorf("workdir: remove root %q: %w", wd.Root, err)
	}

	// Step 3: Remove from registry and persist atomically.
	m.mu.Lock()
	delete(m.workdirs, workdirID)
	saveErr := m.saveLocked()
	m.mu.Unlock()
	if saveErr != nil {
		return ManagedWorkdir{}, saveErr
	}

	// Step 4: Release all HeadSnapshot references held by worktrees and RO mounts.
	for _, wt := range wd.Worktrees {
		if wt.PinnedHeadSHA != "" {
			_, _ = m.snapshots.ReleaseRef(wt.Alias, wt.PinnedHeadSHA)
		}
	}
	for _, rm := range wd.RoMounts {
		if rm.PinnedHeadSHA != "" {
			_, _ = m.snapshots.ReleaseRef(rm.Alias, rm.PinnedHeadSHA)
		}
	}
	return wd, nil
}

// PruneWorkdirs reclaims expired or merged clean workdirs and unreferenced old HEAD snapshots.
func (m *WorkdirManager) PruneWorkdirs(
	ctx context.Context,
	now time.Time,
	opts PruneWorkdirsOptions,
	hasRunningTasks func(string) bool,
) (PruneWorkdirsResult, error) {
	res := PruneWorkdirsResult{DryRun: opts.DryRun}
	if m == nil {
		return res, nil
	}
	hasRunningTasks = m.runningTaskChecker(hasRunningTasks)
	m.mu.RLock()
	candidates := make([]ManagedWorkdir, 0, len(m.workdirs))
	for _, wd := range m.workdirs {
		if wd.Pinned {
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
		if (opts.ExpiredOnly && expired) || (opts.MergedOnly && allMerged) || (!opts.ExpiredOnly && !opts.MergedOnly && expired) {
			candidates = append(candidates, cloneManagedWorkdir(wd))
		}
	}
	m.mu.RUnlock()

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].ID < candidates[j].ID
	})

	callerOwner := tools.SessionOwnerFromContext(ctx)
	for _, cand := range candidates {
		if !isWorkdirVisibleToCaller(cand, callerOwner) {
			continue
		}
		if hasRunningTasks != nil && hasRunningTasks(cand.ID) {
			continue
		}
		bytes := measureDirBytes(cand.Root)
		if opts.DryRun {
			if err := m.precheckWorkdirClean(ctx, cand); err != nil {
				continue
			}
			res.RemovedWorkdirs = append(res.RemovedWorkdirs, cand.ID)
			res.ReclaimedBytes += bytes
			continue
		}
		if _, err := m.DeleteWorkdir(ctx, cand.ID, false, true, hasRunningTasks); err != nil {
			continue
		}
		res.RemovedWorkdirs = append(res.RemovedWorkdirs, cand.ID)
		res.ReclaimedBytes += bytes
	}

	snapTTL := opts.SnapshotIdleTTL
	if snapTTL <= 0 {
		snapTTL = defaultSnapshotIdleTTL
	}
	prunedSnaps, snapBytes, err := m.snapshots.PruneSnapshots(now, snapTTL, opts.DryRun)
	res.PrunedSnapshots = prunedSnaps
	res.ReclaimedBytes += snapBytes
	return res, err
}

func (m *WorkdirManager) precheckWorkdirClean(ctx context.Context, wd ManagedWorkdir) error {
	for _, wt := range wd.Worktrees {
		b := m.backends[wt.Backend]
		if b == nil {
			b = gitWorktreeBackend{}
		}
		st, err := b.Status(ctx, wt)
		if err != nil {
			return err
		}
		if st.Dirty || st.UnpushedCommits > 0 {
			return fmt.Errorf(
				"%w: worktree %q in %q has %d dirty files and %d unpushed commits (pass force=true to override)",
				ErrWorktreeDirty, wt.Alias, wd.ID, st.DirtyFiles, st.UnpushedCommits,
			)
		}
	}
	return nil
}

// ResolveWorkdirMounts returns the ordered list of writable worktree mounts and read-only
// sibling mounts for constructing the multi-repo bwrap sandbox view.
func (m *WorkdirManager) ResolveWorkdirMounts(workdirID string) ([]WorkdirMountEntry, string, error) {
	_, entries, tmpDir, err := m.ResolveWorkdirMountsWithRoot(workdirID)
	return entries, tmpDir, err
}

// ResolveWorkdirMountsWithRoot returns the host workdir root, ordered repository mounts
// (both writable worktrees and read-only sibling snapshots), and tmpDir for a workdir.
func (m *WorkdirManager) ResolveWorkdirMountsWithRoot(workdirID string) (string, []WorkdirMountEntry, string, error) {
	wd, err := m.GetWorkdir(workdirID)
	if err != nil {
		return "", nil, "", err
	}
	entries := make([]WorkdirMountEntry, 0, len(wd.Worktrees)+len(wd.RoMounts))
	for _, wt := range wd.Worktrees {
		entries = append(entries, WorkdirMountEntry{
			Alias:           wt.Alias,
			HostRoot:        wt.Root,
			ReadOnly:        false,
			Backend:         wt.Backend,
			OverlayUpperDir: wt.UpperDir,
			OverlayWorkDir:  wt.WorkDir,
		})
	}
	for _, rm := range wd.RoMounts {
		entries = append(entries, WorkdirMountEntry{
			Alias:    rm.Alias,
			HostRoot: rm.Root,
			ReadOnly: true,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Alias < entries[j].Alias
	})
	return wd.Root, entries, wd.TmpDir, nil
}

// ResolveWorktreeParentWorkdir resolves the owning parent workdir ID (wd_*) for a managed
// worktree ID (wt_*) after enforcing expiration and session ownership checks.
func (m *WorkdirManager) ResolveWorktreeParentWorkdir(ctx context.Context, worktreeID string) (string, bool, error) {
	if m == nil {
		return "", false, nil
	}
	cleanID := strings.TrimSpace(worktreeID)
	if !strings.HasPrefix(cleanID, "wt_") {
		return "", false, nil
	}
	caller := tools.SessionOwnerFromContext(ctx)

	m.mu.RLock()
	now := m.now().UTC()
	var matchedWD ManagedWorkdir
	found := false
	for _, wd := range m.workdirs {
		if wd.IsExpired(now) {
			continue
		}
		for _, wt := range wd.Worktrees {
			if wt.ID == cleanID {
				matchedWD = cloneManagedWorkdir(wd)
				found = true
				break
			}
		}
		if found {
			break
		}
	}
	m.mu.RUnlock()

	if !found {
		return "", false, nil
	}
	if err := checkWorkdirOwner(matchedWD, caller); err != nil {
		return "", true, err
	}
	return matchedWD.ID, true, nil
}

// ResolveWorktreeWorkspace resolves a managed worktree ID (wt_*) or workdir ID (wd_* + optional repo alias)
// into a workspace.Workspace view after enforcing session ownership and expiration checks.
func (m *WorkdirManager) ResolveWorktreeWorkspace(ctx context.Context, id, repoAlias string) (workspace.Workspace, bool, error) {
	if m == nil {
		return workspace.Workspace{}, false, nil
	}
	cleanID := strings.TrimSpace(id)
	if !strings.HasPrefix(cleanID, "wt_") && !strings.HasPrefix(cleanID, "wd_") {
		return workspace.Workspace{}, false, nil
	}
	cleanAlias := strings.TrimSpace(repoAlias)
	caller := tools.SessionOwnerFromContext(ctx)

	m.mu.RLock()
	now := m.now().UTC()
	var matchedWD ManagedWorkdir
	var matchedWT *ManagedWorktree
	var matchedRO *ManagedRoMount
	found := false

	if strings.HasPrefix(cleanID, "wt_") {
		for _, wd := range m.workdirs {
			if wd.IsExpired(now) {
				continue
			}
			for _, wt := range wd.Worktrees {
				if wt.ID == cleanID {
					matchedWD = cloneManagedWorkdir(wd)
					wtCopy := wt
					matchedWT = &wtCopy
					found = true
					break
				}
			}
			if found {
				break
			}
		}
	} else if wd, ok := m.workdirs[cleanID]; ok && !wd.IsExpired(now) {
		matchedWD = cloneManagedWorkdir(wd)
		if cleanAlias != "" {
			if wt, exists := matchedWD.Worktrees[cleanAlias]; exists {
				wtCopy := wt
				matchedWT = &wtCopy
				found = true
			} else if rm, exists := matchedWD.RoMounts[cleanAlias]; exists {
				rmCopy := rm
				matchedRO = &rmCopy
				found = true
			}
		} else if len(matchedWD.Worktrees) == 1 {
			for _, wt := range matchedWD.Worktrees {
				wtCopy := wt
				matchedWT = &wtCopy
				found = true
			}
		}
	}
	m.mu.RUnlock()

	if !found {
		return workspace.Workspace{}, false, nil
	}
	if err := checkWorkdirOwner(matchedWD, caller); err != nil {
		return workspace.Workspace{}, true, err
	}
	if matchedWT != nil {
		return workspace.Workspace{
			ID:            matchedWT.ID,
			Repo:          matchedWT.Repo,
			Branch:        matchedWT.Branch,
			BaseSHA:       matchedWT.BaseSHA,
			BaseRef:       matchedWT.BaseRef,
			BaseRefSource: matchedWT.BaseRefSource,
			Root:          matchedWT.Root,
			Mode:          matchedWD.Mode,
			Kind:          workspace.KindSession,
			Purpose:       matchedWD.Purpose,
			ParentID:      matchedWT.SourceWorkspaceID,
			CreatedAt:     matchedWT.CreatedAt,
			ExpiresAt:     matchedWD.ExpiresAt,
		}, true, nil
	}
	return workspace.Workspace{
		ID:            matchedWD.ID + ":" + matchedRO.Alias,
		Repo:          matchedRO.Repo,
		BaseSHA:       matchedRO.PinnedHeadSHA,
		BaseRef:       matchedRO.BaseRef,
		BaseRefSource: matchedRO.BaseRefSource,
		Root:          matchedRO.Root,
		Mode:          workspace.ModeRead,
		Kind:          workspace.KindBaseline,
		ReadOnly:      true,
		Immutable:     true,
		Purpose:       matchedWD.Purpose,
		ParentID:      matchedRO.SourceWorkspaceID,
	}, true, nil
}
