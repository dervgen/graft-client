package agent

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
)

type workdirToolsAdapter struct {
	mgr     *WorkdirManager
	reg     *workspace.Registry
	fetchFn baselineFetcher
}

func wrapWorkdirToolError(err error) error {
	if err == nil {
		return nil
	}
	var code toolspec.ErrorCode
	switch {
	case errors.Is(err, tools.ErrSessionMismatch):
		code = toolspec.ErrCodeSessionMismatch
	case errors.Is(err, ErrWorkdirNotFound):
		code = toolspec.ErrCodeWorkdirNotFound
	case errors.Is(err, ErrWorktreeNotFound):
		code = tools.ErrCodeWorktreeNotFound
	case errors.Is(err, ErrWorkdirBusy):
		code = toolspec.ErrCodeWorkdirBusy
	case errors.Is(err, ErrWorktreeDirty):
		code = toolspec.ErrCodeWorktreeDirty
	case errors.Is(err, ErrWorkdirQuotaExceeded):
		code = tools.ErrCodeWorkdirQuotaExceeded
	case errors.Is(err, ErrSandboxDiskLow):
		code = toolspec.ErrCodeSandboxDiskLow
	case errors.Is(err, ErrStorageBackendUnavailable):
		code = toolspec.ErrCodeStorageBackendUnavail
	case errors.Is(err, tools.ErrGitHubUnavailable):
		code = toolspec.ErrCodeGitHubUnavailable
	case errors.Is(err, tools.ErrForkMirrorNotFound):
		code = toolspec.ErrCodeMirrorNotFound
	case errors.Is(err, tools.ErrForkModeDenied):
		code = toolspec.ErrCodeModeDenied
	case errors.Is(err, ErrWorkdirInvalid), errors.Is(err, ErrSandboxInvalid), errors.Is(err, tools.ErrForkInvalid):
		code = toolspec.ErrCodeInvalidParams
	default:
		return err
	}
	return &tools.WorkdirToolError{Code: code, Msg: err.Error()}
}

type resolvedWorkdirSource struct {
	GitDir            string
	Repo              string
	Alias             string
	SourceWorkspaceID string
	HintBranch        string
	FetchedSHA        string
	FetchedBranch     string
}

// resolveSourceWorkspaceLocal resolves baseline metadata and validates mode
// ceilings strictly offline (zero network) so callers complete all local
// preflight checks before optionally invoking fetchSourceWorkspace (Q-41-01).
func (a *workdirToolsAdapter) resolveSourceWorkspaceLocal(
	sourceWSID, repo, alias string,
	targetMode workspace.PermissionMode,
) (resolvedWorkdirSource, error) {
	cleanID := strings.TrimSpace(sourceWSID)
	resolvedRepo := strings.TrimSpace(repo)
	resolvedAlias := strings.TrimSpace(alias)
	out := resolvedWorkdirSource{
		Repo:              resolvedRepo,
		Alias:             resolvedAlias,
		SourceWorkspaceID: cleanID,
	}
	if a == nil || a.reg == nil {
		return out, nil
	}
	if cleanID == "" && resolvedRepo == "" {
		return out, nil
	}
	src, err := resolveRegisteredBaseline(a.reg, cleanID, resolvedRepo, targetMode)
	if err != nil {
		return resolvedWorkdirSource{}, err
	}
	if targetMode.Valid() && !src.EffectiveForkCeiling().Allows(targetMode) {
		return resolvedWorkdirSource{}, fmt.Errorf("%w: requested mode %q exceeds source workspace ceiling %q", tools.ErrForkModeDenied, targetMode, src.EffectiveForkCeiling())
	}
	if resolvedRepo == "" {
		resolvedRepo = src.Repo
	}
	if resolvedAlias == "" {
		resolvedAlias = workspace.PrimaryWorkspaceMountName(src.Repo)
	}
	return resolvedWorkdirSource{
		GitDir:            src.Root,
		Repo:              resolvedRepo,
		Alias:             resolvedAlias,
		SourceWorkspaceID: src.ID,
		HintBranch:        src.Branch,
	}, nil
}

func (a *workdirToolsAdapter) fetchSourceWorkspace(
	ctx context.Context,
	src resolvedWorkdirSource,
	ref string,
) (resolvedWorkdirSource, error) {
	if src.SourceWorkspaceID == "" {
		return resolvedWorkdirSource{}, fmt.Errorf("%w: fetch=true requires a registered source workspace or repo", ErrWorkdirInvalid)
	}
	if a == nil || a.fetchFn == nil {
		return resolvedWorkdirSource{}, fmt.Errorf("%w: fetch=true requires configured GitHub bridge", tools.ErrGitHubUnavailable)
	}
	_, newSHA, updated, fErr := a.fetchFn(ctx, src.SourceWorkspaceID, strings.TrimSpace(ref), "", defaultForkTTL)
	if fErr != nil {
		return resolvedWorkdirSource{}, fErr
	}
	src.GitDir = updated.Root
	src.HintBranch = updated.Branch
	src.FetchedSHA = strings.TrimSpace(newSHA)
	src.FetchedBranch = strings.TrimSpace(updated.Branch)
	return src, nil
}

func workdirSummaryActivityTime(wd WorkdirSummary) time.Time {
	if !wd.LastUsedAt.IsZero() {
		return wd.LastUsedAt
	}
	return wd.CreatedAt
}

func sortWorkdirSummaries(items []WorkdirSummary) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].IsCurrent != items[j].IsCurrent {
			return items[i].IsCurrent
		}
		ti, tj := workdirSummaryActivityTime(items[i]), workdirSummaryActivityTime(items[j])
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return items[i].ID < items[j].ID
	})
}

func markCurrentWorkdirSummary(items []WorkdirSummary, mgr *WorkdirManager, owner tools.SessionOwner) {
	if owner.IsEmpty() || len(items) == 0 {
		return
	}
	bestIdx := -1
	var bestTime time.Time
	for i := range items {
		if !mgr.IsOwnedWorkdir(items[i].ID) || mgr.CheckOwner(items[i].ID, owner) != nil {
			continue
		}
		t := workdirSummaryActivityTime(items[i])
		if bestIdx < 0 || t.After(bestTime) || (t.Equal(bestTime) && items[i].ID > items[bestIdx].ID) {
			bestIdx = i
			bestTime = t
		}
	}
	if bestIdx >= 0 {
		items[bestIdx].IsCurrent = true
	}
}

func (a *workdirToolsAdapter) ListOwnedWorkdirs(ctx context.Context, includeStatus bool) (any, error) {
	if a == nil || a.mgr == nil {
		return []WorkdirSummary{}, nil
	}
	owner := tools.SessionOwnerFromContext(ctx)
	all := a.mgr.ListWorkdirs(ctx, includeStatus)
	out := make([]WorkdirSummary, 0, len(all))
	for _, wd := range all {
		if owner.IsEmpty() {
			if a.mgr.IsOwnedWorkdir(wd.ID) {
				continue
			}
		} else if a.mgr.CheckOwner(wd.ID, owner) != nil {
			continue
		}
		out = append(out, wd)
	}
	markCurrentWorkdirSummary(out, a.mgr, owner)
	sortWorkdirSummaries(out)
	return out, nil
}

func workdirSummaryMatchesRepo(wd WorkdirSummary, repoFilter string) bool {
	if repoFilter == "" {
		return true
	}
	for _, wt := range wd.Worktrees {
		if strings.Contains(strings.ToLower(wt.Repo), repoFilter) || strings.Contains(strings.ToLower(wt.Alias), repoFilter) {
			return true
		}
	}
	for _, rm := range wd.RoMounts {
		if strings.Contains(strings.ToLower(rm.Repo), repoFilter) || strings.Contains(strings.ToLower(rm.Alias), repoFilter) {
			return true
		}
	}
	return false
}

func (a *workdirToolsAdapter) ListAllActiveWorkdirs(ctx context.Context, includeStatus bool, repoFilter string, limit int) (any, int, bool, error) {
	if a == nil || a.mgr == nil {
		return []WorkdirSummary{}, 0, false, nil
	}
	owner := tools.SessionOwnerFromContext(ctx)
	all := a.mgr.ListWorkdirs(ctx, includeStatus)
	cleanFilter := strings.ToLower(strings.TrimSpace(repoFilter))
	out := make([]WorkdirSummary, 0, len(all))
	for _, wd := range all {
		if !workdirSummaryMatchesRepo(wd, cleanFilter) {
			continue
		}
		out = append(out, wd)
	}
	markCurrentWorkdirSummary(out, a.mgr, owner)
	sortWorkdirSummaries(out)
	total := len(out)
	truncated := false
	if limit > 0 && total > limit {
		out = out[:limit]
		truncated = true
	}
	return out, total, truncated, nil
}

func (a *workdirToolsAdapter) CheckWorkdirAccess(ctx context.Context, workdirID string) error {
	if a == nil || a.mgr == nil {
		return wrapWorkdirToolError(ErrWorkdirNotFound)
	}
	return wrapWorkdirToolError(a.mgr.CheckOwner(workdirID, tools.SessionOwnerFromContext(ctx)))
}

func (a *workdirToolsAdapter) ResolveWorktreeWorkspace(ctx context.Context, id, repoAlias string) (workspace.Workspace, bool, error) {
	if a == nil || a.mgr == nil {
		return workspace.Workspace{}, false, nil
	}
	ws, ok, err := a.mgr.ResolveWorktreeWorkspace(ctx, id, repoAlias)
	if err != nil {
		return workspace.Workspace{}, ok, wrapWorkdirToolError(err)
	}
	return ws, ok, nil
}

func (a *workdirToolsAdapter) ResolveWorktreeParentWorkdir(ctx context.Context, worktreeID string) (string, bool, error) {
	if a == nil || a.mgr == nil {
		return "", false, nil
	}
	wdID, ok, err := a.mgr.ResolveWorktreeParentWorkdir(ctx, worktreeID)
	if err != nil {
		return "", ok, wrapWorkdirToolError(err)
	}
	return wdID, ok, nil
}

func (a *workdirToolsAdapter) ResolveWorkdirSandbox(workdirID, repo string) (tools.WorkdirSandboxSpec, error) {
	if a == nil || a.mgr == nil {
		return tools.WorkdirSandboxSpec{}, wrapWorkdirToolError(ErrWorkdirNotFound)
	}
	wdRoot, entries, tmpDir, err := a.mgr.ResolveWorkdirMountsWithRoot(workdirID)
	if err != nil {
		return tools.WorkdirSandboxSpec{}, wrapWorkdirToolError(err)
	}
	mounts := make([]tools.WorkdirRepoMount, 0, len(entries))
	for _, entry := range entries {
		mounts = append(mounts, tools.WorkdirRepoMount{
			Alias:           entry.Alias,
			HostRoot:        entry.HostRoot,
			ReadOnly:        entry.ReadOnly,
			OverlayUpperDir: entry.OverlayUpperDir,
			OverlayWorkDir:  entry.OverlayWorkDir,
		})
	}
	return tools.WorkdirSandboxSpec{
		WorkdirID:    workdirID,
		WorkdirRoot:  wdRoot,
		PrimaryAlias: repo,
		TmpDir:       tmpDir,
		Mounts:       mounts,
	}, nil
}

func (a *workdirToolsAdapter) CreateWorkdir(ctx context.Context, req tools.CreateWorkdirInput) (any, error) {
	if a == nil || a.mgr == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	mode := req.Mode
	if mode == "" {
		mode = workspace.ModeExec
	}
	if !mode.Valid() {
		return nil, wrapWorkdirToolError(fmt.Errorf("%w: invalid mode %q", ErrWorkdirInvalid, mode))
	}

	// Step 1 (pure side-effect-free validation, Q-41-01): validate all mounts,
	// baselines, mode ceilings, aliases, branches, backends, and fetch capability
	// BEFORE triggering disk GC preflight or any network fetch.
	resolvedRO := make([]resolvedWorkdirSource, 0, len(req.RoMounts))
	for _, rm := range req.RoMounts {
		src, err := a.resolveSourceWorkspaceLocal(rm.SourceWorkspaceID, rm.Repo, rm.Alias, workspace.ModeRead)
		if err != nil {
			return nil, wrapWorkdirToolError(err)
		}
		if err := workspace.ValidateMountAlias(src.Alias); err != nil {
			return nil, wrapWorkdirToolError(fmt.Errorf("%w: invalid ro_mount alias %q: %w", ErrWorkdirInvalid, src.Alias, err))
		}
		if rm.Fetch && (a.fetchFn == nil || src.SourceWorkspaceID == "") {
			if a.fetchFn == nil {
				return nil, wrapWorkdirToolError(fmt.Errorf("%w: fetch=true requires configured GitHub bridge", tools.ErrGitHubUnavailable))
			}
			return nil, wrapWorkdirToolError(fmt.Errorf("%w: fetch=true requires a registered source workspace or repo", ErrWorkdirInvalid))
		}
		resolvedRO = append(resolvedRO, src)
	}

	resolvedWT := make([]resolvedWorkdirSource, 0, len(req.Worktrees))
	seenWT := make(map[string]struct{}, len(req.Worktrees))
	for _, wt := range req.Worktrees {
		src, err := a.resolveSourceWorkspaceLocal(wt.SourceWorkspaceID, wt.Repo, wt.Alias, mode)
		if err != nil {
			return nil, wrapWorkdirToolError(err)
		}
		if err := workspace.ValidateRoDepMountName(src.Alias); err != nil {
			return nil, wrapWorkdirToolError(fmt.Errorf("%w: invalid worktree alias %q: %w", ErrWorkdirInvalid, src.Alias, err))
		}
		if _, dup := seenWT[src.Alias]; dup {
			return nil, wrapWorkdirToolError(fmt.Errorf("%w: duplicate worktree alias %q", ErrWorkdirInvalid, src.Alias))
		}
		seenWT[src.Alias] = struct{}{}
		if b := strings.TrimSpace(wt.Branch); b != "" && !gitx.IsSafeBranchName(b) {
			return nil, wrapWorkdirToolError(fmt.Errorf("%w: unsafe branch name %q", ErrWorkdirInvalid, b))
		}
		if _, err := a.mgr.resolveBackend(StorageBackendKind(strings.TrimSpace(wt.Backend))); err != nil {
			return nil, wrapWorkdirToolError(err)
		}
		if wt.Fetch && (a.fetchFn == nil || src.SourceWorkspaceID == "") {
			if a.fetchFn == nil {
				return nil, wrapWorkdirToolError(fmt.Errorf("%w: fetch=true requires configured GitHub bridge", tools.ErrGitHubUnavailable))
			}
			return nil, wrapWorkdirToolError(fmt.Errorf("%w: fetch=true requires a registered source workspace or repo", ErrWorkdirInvalid))
		}
		resolvedWT = append(resolvedWT, src)
	}

	// Step 2: Run disk/quota preflight only after request parameters are verified valid,
	// so invalid calls never trigger LRU eviction of active workdirs or upstream fetches.
	if err := a.mgr.CheckDiskAndQuotaPreflight(ctx, a.mgr.runningTaskChecker(nil)); err != nil {
		return nil, wrapWorkdirToolError(err)
	}
	limit := a.mgr.MaxWorkdirs()
	a.mgr.mu.RLock()
	activeCount := 0
	now := a.mgr.now().UTC()
	for _, existing := range a.mgr.workdirs {
		if !existing.IsExpired(now) {
			activeCount++
		}
	}
	a.mgr.mu.RUnlock()
	if activeCount >= limit {
		return nil, wrapWorkdirToolError(fmt.Errorf("%w: active workdir limit (%d) reached; run sandbox_manage(action='cleanup') or increase max_workdirs", ErrWorkdirQuotaExceeded, limit))
	}

	// Execute optional upstream fetches only after all local preflight checks pass.
	roMounts := make([]RoMountInput, 0, len(req.RoMounts))
	for i, rm := range req.RoMounts {
		src := resolvedRO[i]
		if rm.Fetch {
			var err error
			src, err = a.fetchSourceWorkspace(ctx, src, rm.Ref)
			if err != nil {
				return nil, wrapWorkdirToolError(err)
			}
		}
		roMounts = append(roMounts, RoMountInput{
			Alias:             src.Alias,
			Repo:              src.Repo,
			SourceWorkspaceID: src.SourceWorkspaceID,
			SourceGitDir:      src.GitDir,
			SHA:               rm.SHA,
			Ref:               rm.Ref,
			HintBranch:        src.HintBranch,
			FetchedSHA:        src.FetchedSHA,
			FetchedBranch:     src.FetchedBranch,
		})
	}
	worktrees := make([]WorktreeInput, 0, len(req.Worktrees))
	for i, wt := range req.Worktrees {
		src := resolvedWT[i]
		if wt.Fetch {
			var err error
			src, err = a.fetchSourceWorkspace(ctx, src, wt.Ref)
			if err != nil {
				return nil, wrapWorkdirToolError(err)
			}
		}
		worktrees = append(worktrees, WorktreeInput{
			Alias:             src.Alias,
			Repo:              src.Repo,
			SourceWorkspaceID: src.SourceWorkspaceID,
			SourceGitDir:      src.GitDir,
			SHA:               wt.SHA,
			Ref:               wt.Ref,
			HintBranch:        src.HintBranch,
			FetchedSHA:        src.FetchedSHA,
			FetchedBranch:     src.FetchedBranch,
			Branch:            wt.Branch,
			Backend:           StorageBackendKind(strings.TrimSpace(wt.Backend)),
		})
	}
	owner := req.Owner.Normalize()
	if owner.IsEmpty() {
		owner = tools.SessionOwnerFromContext(ctx)
	}
	sessionID := req.SessionID
	if !owner.IsEmpty() {
		sessionID = owner.DisplayID()
	}
	wd, err := a.mgr.CreateWorkdir(ctx, CreateWorkdirRequest{
		Purpose:   req.Purpose,
		Mode:      mode,
		TTL:       req.TTL,
		SessionID: sessionID,
		Owner:     owner,
		Pinned:    req.Pinned,
		RoMounts:  roMounts,
		Worktrees: worktrees,
	})
	if err != nil {
		return nil, wrapWorkdirToolError(err)
	}
	return buildCreateWorkdirPayload(wd), nil
}

// buildCreateWorkdirPayload emits both the canonical OutputSchema top-level fields
// (workdir_id, purpose, mode, status, ro_mounts, worktrees, expires_at) and the
// legacy `workdir` object for 100% backward compatibility (Q-41-06).
func buildCreateWorkdirPayload(wd ManagedWorkdir) map[string]any {
	roList := make([]ManagedRoMount, 0, len(wd.RoMounts))
	for _, rm := range wd.RoMounts {
		roList = append(roList, rm)
	}
	sort.Slice(roList, func(i, j int) bool { return roList[i].Alias < roList[j].Alias })

	wtList := make([]ManagedWorktree, 0, len(wd.Worktrees))
	for _, wt := range wd.Worktrees {
		wtList = append(wtList, wt)
	}
	sort.Slice(wtList, func(i, j int) bool { return wtList[i].Alias < wtList[j].Alias })

	resp := map[string]any{
		"workdir_id": wd.ID,
		"purpose":    wd.Purpose,
		"mode":       string(wd.Mode),
		"status":     "active",
		"ro_mounts":  roList,
		"worktrees":  wtList,
		"workdir":    wd,
	}
	if !wd.ExpiresAt.IsZero() {
		resp["expires_at"] = wd.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return resp
}

func (a *workdirToolsAdapter) AddWorktree(ctx context.Context, req tools.AddWorktreeInput) (any, error) {
	if a == nil || a.mgr == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	// Preflight-before-network (Q-41-01): validate workdir existence, session owner,
	// source baseline, mode ceiling, duplicate alias, branch, and backend locally first.
	existingWD, gErr := a.mgr.GetWorkdir(req.WorkdirID)
	if gErr != nil {
		return nil, wrapWorkdirToolError(gErr)
	}
	if err := a.mgr.CheckOwner(req.WorkdirID, tools.SessionOwnerFromContext(ctx)); err != nil {
		return nil, wrapWorkdirToolError(err)
	}
	targetMode := existingWD.Mode
	if !targetMode.Valid() {
		targetMode = workspace.ModeWrite
	}
	src, err := a.resolveSourceWorkspaceLocal(req.Worktree.SourceWorkspaceID, req.Worktree.Repo, req.Worktree.Alias, targetMode)
	if err != nil {
		return nil, wrapWorkdirToolError(err)
	}
	if err := workspace.ValidateRoDepMountName(src.Alias); err != nil {
		return nil, wrapWorkdirToolError(fmt.Errorf("%w: invalid worktree alias %q: %w", ErrWorkdirInvalid, src.Alias, err))
	}
	if _, exists := existingWD.Worktrees[src.Alias]; exists {
		return nil, wrapWorkdirToolError(fmt.Errorf("%w: worktree alias %q already exists in %q", ErrWorkdirInvalid, src.Alias, req.WorkdirID))
	}
	if b := strings.TrimSpace(req.Worktree.Branch); b != "" && !gitx.IsSafeBranchName(b) {
		return nil, wrapWorkdirToolError(fmt.Errorf("%w: unsafe branch name %q", ErrWorkdirInvalid, b))
	}
	if _, err := a.mgr.resolveBackend(StorageBackendKind(strings.TrimSpace(req.Worktree.Backend))); err != nil {
		return nil, wrapWorkdirToolError(err)
	}
	if req.Worktree.Fetch {
		src, err = a.fetchSourceWorkspace(ctx, src, req.Worktree.Ref)
		if err != nil {
			return nil, wrapWorkdirToolError(err)
		}
	}
	wd, wt, err := a.mgr.AddWorktree(ctx, req.WorkdirID, WorktreeInput{
		Alias:             src.Alias,
		Repo:              src.Repo,
		SourceWorkspaceID: src.SourceWorkspaceID,
		SourceGitDir:      src.GitDir,
		SHA:               req.Worktree.SHA,
		Ref:               req.Worktree.Ref,
		HintBranch:        src.HintBranch,
		FetchedSHA:        src.FetchedSHA,
		FetchedBranch:     src.FetchedBranch,
		Branch:            req.Worktree.Branch,
		Backend:           StorageBackendKind(strings.TrimSpace(req.Worktree.Backend)),
	})
	if err != nil {
		return nil, wrapWorkdirToolError(err)
	}
	resp := map[string]any{
		"workdir_id":      wd.ID,
		"worktree_id":     wt.ID,
		"workspace_id":    wt.ID,
		"alias":           wt.Alias,
		"repo":            wt.Repo,
		"branch":          wt.Branch,
		"base_sha":        wt.BaseSHA,
		"storage_backend": string(wt.Backend),
		"worktree":        wt,
		"workdir":         wd,
	}
	if wt.BaseRef != "" {
		resp["base_ref"] = wt.BaseRef
	}
	if wt.BaseRefSource != "" {
		resp["base_ref_source"] = string(wt.BaseRefSource)
	}
	if wt.BaseRefNote != "" {
		resp["base_ref_note"] = wt.BaseRefNote
	}
	return resp, nil
}

func (a *workdirToolsAdapter) RemoveWorktree(ctx context.Context, req tools.RemoveWorktreeInput) (any, error) {
	if a == nil || a.mgr == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	removed, updated, err := a.mgr.RemoveWorktree(ctx, req.WorkdirID, req.AliasOrID, req.Force, req.DeleteBranch, nil)
	if err != nil {
		return nil, wrapWorkdirToolError(err)
	}
	return map[string]any{
		"removed":  true,
		"worktree": removed,
		"workdir":  updated,
	}, nil
}

func (a *workdirToolsAdapter) DeleteWorkdir(ctx context.Context, req tools.DeleteWorkdirInput) (any, error) {
	if a == nil || a.mgr == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	deleted, err := a.mgr.DeleteWorkdir(ctx, req.WorkdirID, req.Force, req.DeleteBranches, nil)
	if err != nil {
		return nil, wrapWorkdirToolError(err)
	}
	return map[string]any{
		"deleted": true,
		"workdir": deleted,
	}, nil
}

func (a *workdirToolsAdapter) PruneWorkdirs(ctx context.Context, req tools.PruneWorkdirsInput) (any, error) {
	if a == nil || a.mgr == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	now := time.Now().UTC()
	callerOwner := tools.SessionOwnerFromContext(ctx)
	switch req.Scope {
	case "clean":
		res, err := a.mgr.RunTieredGC(ctx, now, TieredGCOptions{
			DryRun:      req.DryRun,
			CleanOnly:   true,
			CallerOwner: callerOwner,
		}, nil)
		if err != nil {
			return nil, wrapWorkdirToolError(err)
		}
		return res, nil
	case "all":
		res, err := a.mgr.RunTieredGC(ctx, now, TieredGCOptions{
			DryRun:      req.DryRun,
			CleanOnly:   false,
			CallerOwner: callerOwner,
		}, nil)
		if err != nil {
			return nil, wrapWorkdirToolError(err)
		}
		return res, nil
	default:
		res, err := a.mgr.PruneWorkdirs(ctx, now, PruneWorkdirsOptions{
			ExpiredOnly: req.Scope == "" || req.Scope == "expired",
			MergedOnly:  req.Scope == "merged",
			DryRun:      req.DryRun,
		}, nil)
		if err != nil {
			return nil, wrapWorkdirToolError(err)
		}
		return res, nil
	}
}
