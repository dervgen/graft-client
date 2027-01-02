package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
)

func (s *SandboxManager) currentDiskFree() (uint64, error) {
	if s == nil || s.diskFreeFn == nil {
		return 0, os.ErrInvalid
	}
	root := s.dataDir
	if s.layout != nil && s.layout.Root != "" {
		root = s.layout.Root
	}
	if root == "" {
		return 0, os.ErrInvalid
	}
	return s.diskFreeFn(root)
}

func (s *SandboxManager) runGCInternal(ctx context.Context, req tools.SandboxCleanupRequest, recordHistory bool) (SandboxCleanupResult, error) {
	s.gcMu.Lock()
	defer s.gcMu.Unlock()

	now := s.now().UTC()
	pol := s.policySnapshot()
	res := SandboxCleanupResult{
		Scope:             req.Scope,
		RemovedWorkspaces: []string{},
		RemovedWorkdirs:   []string{},
		DryRun:            req.DryRun,
	}
	if res.Scope == "" {
		res.Scope = "auto"
	}

	if res.Scope == "explicit" || len(req.WorkspaceIDs) > 0 {
		s.runExplicitCleanup(ctx, req, &res)
		return res, nil
	}

	repoFilter := strings.ToLower(strings.TrimSpace(req.Repo))
	matchesRepo := func(ws workspace.Workspace) bool {
		if repoFilter == "" {
			return true
		}
		return strings.Contains(strings.ToLower(ws.Repo), repoFilter) || strings.Contains(strings.ToLower(ws.RepoURL), repoFilter)
	}

	removedSet := make(map[string]bool)
	var (
		lruDiskFree uint64
		lruDiskErr  = os.ErrInvalid
	)

	// Step A & B: Sweep workspace.Registry session workspaces, expired unpinned baselines, duplicate baselines, and run LRU eviction if needed.
	if s.registry != nil && res.Scope != "orphans" {
		allWS := s.registry.ListAll()
		if res.Scope != "duplicates" {
			s.sweepSessionWorkspaces(ctx, now, pol, req, allWS, matchesRepo, removedSet, &res)
		}
		if res.Scope == "auto" || res.Scope == "expired" || res.Scope == "all" {
			s.sweepExpiredBaselines(ctx, now, req, allWS, matchesRepo, removedSet, &res)
		}
		if res.Scope == "auto" || res.Scope == "duplicates" || res.Scope == "all" {
			s.sweepDuplicateBaselines(ctx, now, req, allWS, matchesRepo, removedSet, &res)
		}
		if res.Scope == "auto" || res.Scope == "all" {
			lruDiskFree, lruDiskErr = s.runWorkspaceLRUPass(ctx, now, pol, req, allWS, matchesRepo, removedSet, &res)
		}
	}

	// Step C: Sweep orphaned directories in <DataDir>/workspaces/ not tracked by workspace.Registry.
	if res.Scope == "auto" || res.Scope == "all" || res.Scope == "orphans" {
		s.sweepOrphanWorkspaces(now, req, &res)
	}

	// Step D: Sweep WorkdirManager (workdirs + trash + old HEAD snapshots).
	if s.workdirs != nil && res.Scope != "orphans" && res.Scope != "duplicates" {
		if lruDiskErr != nil && (res.Scope == "auto" || res.Scope == "all") {
			lruDiskFree, lruDiskErr = s.currentDiskFree()
		}
		s.sweepManagedWorkdirs(ctx, now, pol, req, lruDiskFree, lruDiskErr, &res)
	}

	if !req.DryRun && (res.Scope == "auto" || res.Scope == "all") {
		s.syncDiskSoftLowHealth(pol, &res)
	}

	if recordHistory && !req.DryRun {
		cp := res
		s.mu.Lock()
		s.lastGCAt = now
		s.lastGCResult = &cp
		s.mu.Unlock()
	}
	return res, nil
}

func (s *SandboxManager) runExplicitCleanup(ctx context.Context, req tools.SandboxCleanupRequest, res *SandboxCleanupResult) {
	seen := make(map[string]bool, len(req.WorkspaceIDs))
	for _, rawID := range req.WorkspaceIDs {
		id := strings.TrimSpace(rawID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		if strings.HasPrefix(id, "wd_") {
			if s.workdirs == nil {
				res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: id, Reason: "workdir manager unavailable"})
				continue
			}
			wd, err := s.workdirs.GetWorkdir(id)
			if err != nil {
				res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: id, Reason: err.Error()})
				continue
			}
			sz := measureDirBytes(wd.Root)
			if req.DryRun {
				if s.isRunning(id) {
					res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: id, Reason: "running task"})
					continue
				}
				if !req.Force {
					if err := s.workdirs.precheckWorkdirClean(ctx, wd); err != nil {
						res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: id, Reason: err.Error()})
						continue
					}
				}
				res.RemovedWorkdirs = append(res.RemovedWorkdirs, id)
				res.ReclaimedBytes += sz
				continue
			}
			if _, err := s.workdirs.DeleteWorkdir(ctx, id, req.Force, req.DeleteBranches, s.isRunning); err != nil {
				res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: id, Reason: err.Error()})
				continue
			}
			res.RemovedWorkdirs = append(res.RemovedWorkdirs, id)
			res.ReclaimedBytes += sz
			continue
		}
		if s.registry == nil {
			res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: id, Reason: "workspace registry unavailable"})
			continue
		}
		ws, err := s.registry.GetAny(id)
		if err != nil {
			res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: id, Reason: err.Error()})
			continue
		}
		if req.DryRun {
			sz, reason := s.dryRunCheckWorkspaceDelete(ctx, ws, req.Force, strings.EqualFold(ws.PRState, "merged"))
			if reason != "" {
				res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: id, Reason: reason})
				continue
			}
			res.RemovedWorkspaces = append(res.RemovedWorkspaces, id)
			res.ReclaimedBytes += sz
			continue
		}
		sz, patchName, delErr := s.deleteSessionWorkspace(ctx, ws, req.Force, req.DeleteBranches, strings.EqualFold(ws.PRState, "merged"), req.Force)
		if delErr != nil {
			res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: id, Reason: delErr.Error()})
			continue
		}
		if patchName != "" {
			res.ArchivedPatches = append(res.ArchivedPatches, patchName)
		}
		res.RemovedWorkspaces = append(res.RemovedWorkspaces, id)
		res.ReclaimedBytes += sz
	}
}

func (s *SandboxManager) sweepSessionWorkspaces(
	ctx context.Context,
	now time.Time,
	pol ResourceConfig,
	req tools.SandboxCleanupRequest,
	allWS []workspace.Workspace,
	matchesRepo func(workspace.Workspace) bool,
	removedSet map[string]bool,
	res *SandboxCleanupResult,
) {
	idleTTL := pol.EffectiveWorkspaceIdleTTL()
	remoteChecks := 0
	s.mu.RLock()
	prChecker := s.checkPRMerged
	s.mu.RUnlock()

	for _, ws := range allWS {
		if ws.Kind.Normalized() != workspace.KindSession || ws.Immutable || ws.Pinned {
			continue
		}
		if !matchesRepo(ws) {
			continue
		}
		if s.isRunning(ws.ID) {
			res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: ws.ID, Reason: "running task"})
			continue
		}

		expired := ws.IsExpired(now)
		merged := strings.EqualFold(ws.PRState, "merged")
		idle := !expired && now.Sub(ws.ActivityTime()) >= idleTTL

		wantMergedCheck := res.Scope == "auto" || res.Scope == "merged" || res.Scope == "all"
		if !merged && wantMergedCheck && pol.EffectiveAutoCleanupMergedPR() {
			if ws.PRNumber > 0 && req.CheckRemotePR && prChecker != nil && remoteChecks < maxRemotePRChecksPerRun {
				if s.shouldCheckRemotePR(ws.ID, now) {
					remoteChecks++
					if isMerged, pErr := prChecker(ctx, ws); pErr == nil && isMerged {
						merged = true
						res.MergedDetected = append(res.MergedDetected, ws.ID)
						if !req.DryRun {
							ws.PRState = "merged"
							_ = s.registry.Register(ws)
						}
					}
				}
			} else if ws.PRNumber == 0 && ws.ParentID != "" && ws.Branch != "" {
				if s.isBranchMergedIntoParent(ctx, ws) {
					merged = true
					res.MergedDetected = append(res.MergedDetected, ws.ID)
				}
			}
		}

		eligible := false
		allowMergedUnpushed := false
		forceExpired := false
		switch res.Scope {
		case "expired":
			eligible = expired
			forceExpired = expired && !req.DryRun
		case "merged":
			eligible = merged
			allowMergedUnpushed = merged
		case "idle":
			eligible = idle
		case "clean":
			eligible = true
			allowMergedUnpushed = merged
		case "auto", "all":
			eligible = expired || merged || idle
			allowMergedUnpushed = merged
			forceExpired = expired
		}
		if !eligible {
			continue
		}
		forceDel := req.Force || (forceExpired && res.Scope != "clean")
		if req.DryRun {
			sz, reason := s.dryRunCheckWorkspaceDelete(ctx, ws, forceDel, allowMergedUnpushed)
			if reason != "" {
				res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: ws.ID, Reason: reason})
				continue
			}
			res.RemovedWorkspaces = append(res.RemovedWorkspaces, ws.ID)
			res.ReclaimedBytes += sz
			removedSet[ws.ID] = true
			continue
		}
		sz, patchName, delErr := s.deleteSessionWorkspace(ctx, ws, forceDel, req.DeleteBranches, allowMergedUnpushed, forceExpired)
		if delErr != nil {
			res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: ws.ID, Reason: delErr.Error()})
			continue
		}
		if patchName != "" {
			res.ArchivedPatches = append(res.ArchivedPatches, patchName)
		}
		res.RemovedWorkspaces = append(res.RemovedWorkspaces, ws.ID)
		res.ReclaimedBytes += sz
		removedSet[ws.ID] = true
	}
}

// sweepExpiredBaselines reclaims expired unpinned KindBaseline / Immutable registry entries
// that are no longer referenced by any surviving child workspace or active workdir, eliminating
// invisible zombie baselines counted in sandbox_status.workspaces_expired (LIVE-BUG-03 / NEG-058-07).
// External user-owned baselines outside <DataDir>/workspaces/ are ONLY unregistered and NEVER
// deleted on disk.
func (s *SandboxManager) sweepExpiredBaselines(
	ctx context.Context,
	now time.Time,
	req tools.SandboxCleanupRequest,
	allWS []workspace.Workspace,
	matchesRepo func(workspace.Workspace) bool,
	removedSet map[string]bool,
	res *SandboxCleanupResult,
) {
	if s.registry == nil {
		return
	}
	collectWorkdirRefs := func() map[string]bool {
		refs := make(map[string]bool)
		if s.workdirs == nil {
			return refs
		}
		for _, wd := range s.workdirs.ListAllWorkdirs(ctx, false) {
			for _, wt := range wd.Worktrees {
				if wt.SourceWorkspaceID != "" {
					refs[wt.SourceWorkspaceID] = true
				}
			}
			for _, ro := range wd.RoMounts {
				if ro.SourceWorkspaceID != "" {
					refs[ro.SourceWorkspaceID] = true
				}
			}
		}
		return refs
	}
	collectParentRefs := func(list []workspace.Workspace, skipRemoved map[string]bool) map[string]bool {
		refs := make(map[string]bool)
		for _, other := range list {
			if skipRemoved != nil && skipRemoved[other.ID] {
				continue
			}
			if other.ParentID != "" {
				refs[other.ParentID] = true
			}
		}
		return refs
	}

	roRefd := s.registry.ReferencedByRoDeps(now)
	parentRefd := collectParentRefs(allWS, removedSet)
	workdirRefd := collectWorkdirRefs()
	wsBase := s.workspacesDir()

	for _, ws := range allWS {
		if removedSet[ws.ID] || ws.Pinned {
			continue
		}
		if ws.Kind.Normalized() == workspace.KindSession && !ws.Immutable {
			continue
		}
		if !ws.IsExpired(now) || !matchesRepo(ws) {
			continue
		}
		if s.isRunning(ws.ID) {
			res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: ws.ID, Reason: "running task"})
			continue
		}
		if parentRefd[ws.ID] || roRefd[ws.ID] || workdirRefd[ws.ID] {
			res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: ws.ID, Reason: "expired baseline referenced by active workspace"})
			continue
		}
		managed := wsBase != "" && ws.Root != "" && isStrictSubpath(wsBase, ws.Root)
		var sz int64
		if managed {
			sz = measureDirBytes(ws.Root)
		}
		if req.DryRun {
			res.RemovedWorkspaces = append(res.RemovedWorkspaces, ws.ID)
			res.ReclaimedBytes += sz
			removedSet[ws.ID] = true
			continue
		}
		unlockWS := s.registry.Lock(ws.ID)
		latest, getErr := s.registry.GetAny(ws.ID)
		if getErr != nil {
			unlockWS()
			continue
		}
		if latest.Pinned || !latest.IsExpired(now) {
			unlockWS()
			continue
		}
		// Re-check all references while holding the workspace lock to avoid TOCTOU races.
		liveParentRefd := collectParentRefs(s.registry.ListAll(), nil)
		liveWorkdirRefd := collectWorkdirRefs()
		if refd := s.registry.ReferencedByRoDeps(now); refd[ws.ID] || liveParentRefd[ws.ID] || liveWorkdirRefd[ws.ID] {
			unlockWS()
			res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: ws.ID, Reason: "expired baseline referenced by active workspace"})
			continue
		}
		referenced, delErr := s.registry.DeleteIfUnreferenced(ws.ID, now, false)
		if delErr != nil {
			unlockWS()
			res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: ws.ID, Reason: delErr.Error()})
			continue
		}
		if referenced {
			unlockWS()
			res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: ws.ID, Reason: "expired baseline referenced by active workspace"})
			continue
		}
		// Safety invariant: ONLY remove directories strictly contained under <DataDir>/workspaces/.
		// Never delete user-owned external repositories registered in workspaces.json.
		if wsBase != "" && latest.Root != "" && isStrictSubpath(wsBase, latest.Root) {
			_ = makeTreeWritable(latest.Root)
			_ = os.RemoveAll(latest.Root)
		} else {
			sz = 0
		}
		unlockWS()
		res.RemovedWorkspaces = append(res.RemovedWorkspaces, ws.ID)
		res.ReclaimedBytes += sz
		removedSet[ws.ID] = true
	}
}

// sweepDuplicateBaselines converges redundant same-repo/same-branch baselines into a single
// canonical baseline (ARCH-59-03 / NEG-059-04):
//   - Upgrades the canonical baseline monotonically to MergedMode / MergedForkCeiling / MergedExpiresAt
//     before unregistering any redundant sibling.
//   - Preserves Pinned baselines and baselines referenced by active sessions, ro_deps, workdirs, or running tasks.
//   - Only deletes managed directories strictly under <DataDir>/workspaces/; external user directories
//     are strictly unregistered without ever deleting host files.
func (s *SandboxManager) sweepDuplicateBaselines(
	ctx context.Context,
	now time.Time,
	req tools.SandboxCleanupRequest,
	allWS []workspace.Workspace,
	matchesRepo func(workspace.Workspace) bool,
	removedSet map[string]bool,
	res *SandboxCleanupResult,
) {
	if s.registry == nil {
		return
	}
	collectWorkdirRefs := func() map[string]bool {
		refs := make(map[string]bool)
		if s.workdirs == nil {
			return refs
		}
		for _, wd := range s.workdirs.ListAllWorkdirs(ctx, false) {
			for _, wt := range wd.Worktrees {
				if wt.SourceWorkspaceID != "" {
					refs[wt.SourceWorkspaceID] = true
				}
			}
			for _, ro := range wd.RoMounts {
				if ro.SourceWorkspaceID != "" {
					refs[ro.SourceWorkspaceID] = true
				}
			}
		}
		return refs
	}
	collectAllRefs := func(list []workspace.Workspace, skipRemoved map[string]bool) map[string]bool {
		refs := collectWorkdirRefs()
		for id := range s.registry.ReferencedByRoDeps(now) {
			refs[id] = true
		}
		for _, ws := range list {
			if skipRemoved != nil && skipRemoved[ws.ID] {
				continue
			}
			if ws.ParentID != "" {
				refs[ws.ParentID] = true
			}
			if s.isRunning(ws.ID) {
				refs[ws.ID] = true
			}
		}
		return refs
	}

	candidates := make([]workspace.Workspace, 0, len(allWS))
	byID := make(map[string]workspace.Workspace, len(allWS))
	for _, ws := range allWS {
		if removedSet[ws.ID] {
			continue
		}
		if ws.Kind.Normalized() == workspace.KindBaseline && !matchesRepo(ws) {
			continue
		}
		candidates = append(candidates, ws)
		byID[ws.ID] = ws
	}
	initialRefs := collectAllRefs(allWS, removedSet)
	plan := workspace.PlanBaselineDeduplication(candidates, initialRefs)
	if len(plan.Groups) == 0 {
		return
	}

	wsBase := s.workspacesDir()
	for _, grp := range plan.Groups {
		for _, skippedID := range grp.SkippedActiveRefs {
			res.Skipped = append(res.Skipped, SandboxSkippedItem{
				ID:     skippedID,
				Reason: "duplicate baseline referenced by active workspace",
			})
		}
		if res.Scope == "duplicates" {
			for _, pinnedID := range grp.ProtectedPinned {
				res.Skipped = append(res.Skipped, SandboxSkippedItem{
					ID:     pinnedID,
					Reason: "duplicate baseline is pinned",
				})
			}
		}
		if len(grp.RedundantIDs) == 0 {
			continue
		}
		if !req.DryRun {
			unlockCanon := s.registry.Lock(grp.CanonicalID)
			canon, cErr := s.registry.GetAny(grp.CanonicalID)
			if cErr != nil {
				unlockCanon()
				for _, dupID := range grp.RedundantIDs {
					res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: dupID, Reason: "canonical baseline missing"})
				}
				continue
			}
			changed := false
			if grp.MergedMode.Valid() && !canon.Mode.Allows(grp.MergedMode) {
				canon.Mode = grp.MergedMode
				changed = true
			}
			if grp.MergedForkCeiling.Valid() && !canon.EffectiveForkCeiling().Allows(grp.MergedForkCeiling) {
				canon.ForkCeiling = grp.MergedForkCeiling
				changed = true
			}
			if grp.MergedNeverExpires {
				if !canon.ExpiresAt.IsZero() {
					canon.ExpiresAt = time.Time{}
					changed = true
				}
			} else if !canon.ExpiresAt.IsZero() && !grp.MergedExpiresAt.IsZero() && grp.MergedExpiresAt.After(canon.ExpiresAt) {
				canon.ExpiresAt = grp.MergedExpiresAt
				changed = true
			}
			if changed {
				if regErr := s.registry.Register(canon); regErr != nil {
					unlockCanon()
					for _, dupID := range grp.RedundantIDs {
						res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: dupID, Reason: "failed to upgrade canonical baseline: " + regErr.Error()})
					}
					continue
				}
			}
			unlockCanon()
		}

		for _, dupID := range grp.RedundantIDs {
			dupWS := byID[dupID]
			managed := wsBase != "" && dupWS.Root != "" && isStrictSubpath(wsBase, dupWS.Root)
			var sz int64
			if managed {
				sz = measureDirBytes(dupWS.Root)
			}
			if req.DryRun {
				res.RemovedWorkspaces = append(res.RemovedWorkspaces, dupID)
				res.ReclaimedBytes += sz
				removedSet[dupID] = true
				continue
			}
			unlockDup := s.registry.Lock(dupID)
			latest, getErr := s.registry.GetAny(dupID)
			if getErr != nil {
				unlockDup()
				continue
			}
			if latest.Pinned {
				unlockDup()
				res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: dupID, Reason: "duplicate baseline is pinned"})
				continue
			}
			liveRefs := collectAllRefs(s.registry.ListAll(), nil)
			if liveRefs[dupID] {
				unlockDup()
				res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: dupID, Reason: "duplicate baseline referenced by active workspace"})
				continue
			}
			referenced, delErr := s.registry.DeleteIfUnreferenced(dupID, now, false)
			if delErr != nil {
				unlockDup()
				res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: dupID, Reason: delErr.Error()})
				continue
			}
			if referenced {
				unlockDup()
				res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: dupID, Reason: "duplicate baseline referenced by active workspace"})
				continue
			}
			// Safety invariant (NEG-059-04): ONLY delete directories strictly contained under
			// <DataDir>/workspaces/. External user repositories are unregistered only.
			if wsBase != "" && latest.Root != "" && isStrictSubpath(wsBase, latest.Root) {
				_ = makeTreeWritable(latest.Root)
				_ = os.RemoveAll(latest.Root)
			} else {
				sz = 0
			}
			unlockDup()
			res.RemovedWorkspaces = append(res.RemovedWorkspaces, dupID)
			res.ReclaimedBytes += sz
			removedSet[dupID] = true
		}
	}
}

func (s *SandboxManager) runWorkspaceLRUPass(
	ctx context.Context,
	now time.Time,
	pol ResourceConfig,
	req tools.SandboxCleanupRequest,
	allWS []workspace.Workspace,
	matchesRepo func(workspace.Workspace) bool,
	removedSet map[string]bool,
	res *SandboxCleanupResult,
) (uint64, error) {
	diskFree, diskErr := s.currentDiskFree()
	if diskErr == nil {
		res.DiskFreeBytes = diskFree
	}
	activeCount := 0
	for _, ws := range allWS {
		if !removedSet[ws.ID] && !ws.IsExpired(now) {
			activeCount++
		}
	}
	quotaLimit := max((pol.EffectiveMaxWorkspaces()*quotaWatermarkNumerator)/quotaWatermarkDenominator, 1)
	activeGrace := pol.EffectiveLRUActiveGrace()
	needsLRU := activeCount >= quotaLimit || (diskErr == nil && diskFree > 0 && diskFree < defaultSoftDiskFreeBytes)
	if !needsLRU {
		return diskFree, diskErr
	}

	// Pass 1: standard activeGrace eviction.
	activeCount, diskFree, diskErr = s.evictWorkspaceCandidates(
		ctx, now, activeGrace, quotaLimit, activeCount, diskFree, diskErr, false,
		req, matchesRepo, removedSet, res,
	)

	// Pass 2 (TD-LIVE-01): when disk free stays below 10 GiB after Pass 1, apply tiered
	// soft-watermark grace backoff to reclaim clean non-running sessions while strictly
	// preserving pinned, immutable, running, ro_dep-referenced, and dirty/unpushed workspaces.
	effectiveGrace := activeGrace
	if diskErr == nil && diskFree > 0 && diskFree < defaultSoftDiskFreeBytes {
		backoffGrace := softDiskBackoffGrace(activeGrace, diskFree)
		if backoffGrace < activeGrace {
			effectiveGrace = backoffGrace
			_, diskFree, diskErr = s.evictWorkspaceCandidates(
				ctx, now, backoffGrace, quotaLimit, activeCount, diskFree, diskErr, true,
				req, matchesRepo, removedSet, res,
			)
		}
	}

	if effectiveGrace > 0 {
		roRefd := s.registry.ReferencedByRoDeps(now)
		skippedSet := make(map[string]bool, len(res.Skipped))
		for _, sk := range res.Skipped {
			skippedSet[sk.ID] = true
		}
		for _, ws := range allWS {
			if removedSet[ws.ID] || skippedSet[ws.ID] || ws.IsExpired(now) {
				continue
			}
			if ws.Kind.Normalized() != workspace.KindSession || ws.Immutable || ws.Pinned || roRefd[ws.ID] {
				continue
			}
			if !matchesRepo(ws) || s.isRunning(ws.ID) {
				continue
			}
			if now.Sub(ws.ActivityTime()) < effectiveGrace {
				res.Skipped = append(res.Skipped, SandboxSkippedItem{
					ID:     ws.ID,
					Reason: skipReasonActiveGrace,
				})
				skippedSet[ws.ID] = true
			}
		}
	}
	return diskFree, diskErr
}

func (s *SandboxManager) evictWorkspaceCandidates(
	ctx context.Context,
	now time.Time,
	grace time.Duration,
	quotaLimit int,
	activeCount int,
	diskFree uint64,
	diskErr error,
	diskOnly bool,
	req tools.SandboxCleanupRequest,
	matchesRepo func(workspace.Workspace) bool,
	removedSet map[string]bool,
	res *SandboxCleanupResult,
) (int, uint64, error) {
	cands := s.registry.EvictionCandidatesWithGrace(now, grace)
	for _, cand := range cands {
		if diskOnly {
			if diskErr != nil || diskFree >= defaultSoftDiskFreeBytes {
				break
			}
		} else if activeCount < quotaLimit && (diskErr != nil || diskFree >= defaultSoftDiskFreeBytes) {
			break
		}
		if removedSet[cand.ID] || cand.Kind.Normalized() != workspace.KindSession || cand.Immutable || cand.Pinned {
			continue
		}
		if !matchesRepo(cand) || s.isRunning(cand.ID) {
			continue
		}
		if req.DryRun {
			sz, reason := s.dryRunCheckWorkspaceDelete(ctx, cand, false, strings.EqualFold(cand.PRState, "merged"))
			if reason != "" {
				continue
			}
			res.LRUEvicted = append(res.LRUEvicted, cand.ID)
			res.RemovedWorkspaces = append(res.RemovedWorkspaces, cand.ID)
			res.ReclaimedBytes += sz
			removedSet[cand.ID] = true
			activeCount--
			continue
		}
		sz, _, delErr := s.deleteSessionWorkspace(ctx, cand, false, req.DeleteBranches, strings.EqualFold(cand.PRState, "merged"), false)
		if delErr != nil {
			continue
		}
		res.LRUEvicted = append(res.LRUEvicted, cand.ID)
		res.RemovedWorkspaces = append(res.RemovedWorkspaces, cand.ID)
		res.ReclaimedBytes += sz
		removedSet[cand.ID] = true
		activeCount--
		if df, err := s.currentDiskFree(); err == nil {
			diskFree = df
			diskErr = nil
			res.DiskFreeBytes = df
		}
	}
	return activeCount, diskFree, diskErr
}

func (s *SandboxManager) sweepOrphanWorkspaces(now time.Time, req tools.SandboxCleanupRequest, res *SandboxCleanupResult) {
	grace := orphanDirGraceWindow
	if res.Scope == "orphans" && req.Force {
		grace = 0
	}
	orphans := s.listOrphanWorkspaceDirs(now, grace)
	wsBase := s.workspacesDir()
	for _, name := range orphans {
		full := filepath.Join(wsBase, name)
		sz := measureDirBytes(full)
		if !req.DryRun {
			_ = makeTreeWritable(full)
			if err := os.RemoveAll(full); err != nil && !errors.Is(err, os.ErrNotExist) {
				res.Skipped = append(res.Skipped, SandboxSkippedItem{ID: name, Reason: err.Error()})
				continue
			}
		}
		res.RemovedOrphans = append(res.RemovedOrphans, name)
		res.ReclaimedBytes += sz
	}
}

func (s *SandboxManager) sweepManagedWorkdirs(
	ctx context.Context,
	now time.Time,
	pol ResourceConfig,
	req tools.SandboxCleanupRequest,
	diskFree uint64,
	diskErr error,
	res *SandboxCleanupResult,
) {
	s.mu.RLock()
	runCheck := s.hasRunningTasks
	s.mu.RUnlock()
	switch res.Scope {
	case "expired", "merged":
		wdRes, wdErr := s.workdirs.PruneWorkdirs(ctx, now, PruneWorkdirsOptions{
			ExpiredOnly: res.Scope == "expired",
			MergedOnly:  res.Scope == "merged",
			DryRun:      req.DryRun,
		}, runCheck)
		if wdErr == nil {
			res.RemovedWorkdirs = append(res.RemovedWorkdirs, wdRes.RemovedWorkdirs...)
			res.PrunedSnapshots = append(res.PrunedSnapshots, wdRes.PrunedSnapshots...)
			res.ReclaimedBytes += wdRes.ReclaimedBytes
		}
	case "auto", "clean", "all", "idle":
		wdGrace := pol.EffectiveLRUActiveGrace()
		if (res.Scope == "auto" || res.Scope == "all") && diskErr == nil && diskFree > 0 && diskFree < defaultSoftDiskFreeBytes {
			if bg := softDiskBackoffGrace(wdGrace, diskFree); bg < wdGrace {
				wdGrace = max(bg, time.Second)
			}
		}
		gcRes, gcErr := s.workdirs.RunTieredGC(ctx, now, TieredGCOptions{
			DryRun:      req.DryRun,
			CleanOnly:   res.Scope == "clean",
			ActiveGrace: wdGrace,
		}, runCheck)
		if gcErr == nil {
			res.RemovedWorkdirs = append(res.RemovedWorkdirs, gcRes.RemovedWorkdirs...)
			res.LRUEvicted = append(res.LRUEvicted, gcRes.LRUEvicted...)
			res.Skipped = append(res.Skipped, gcRes.Skipped...)
			for _, p := range gcRes.ArchivedPatches {
				res.ArchivedPatches = append(res.ArchivedPatches, filepath.Base(p))
			}
			for _, p := range gcRes.PurgedTrashFiles {
				res.PurgedTrashFiles = append(res.PurgedTrashFiles, filepath.Base(p))
			}
			res.PrunedSnapshots = append(res.PrunedSnapshots, gcRes.PrunedSnapshots...)
			res.ReclaimedBytes += gcRes.ReclaimedBytes
			if gcRes.DiskFreeBytes > 0 {
				res.DiskFreeBytes = gcRes.DiskFreeBytes
			}
		}
	}
}
