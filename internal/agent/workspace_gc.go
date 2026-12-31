package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/gitx"
)

const (
	orphanDirGraceWindow    = 5 * time.Minute
	remotePRCheckCooldown   = 10 * time.Minute
	maxRemotePRChecksPerRun = 10
	sandboxGitLimitBytes    = 64 * 1024
)

var _ tools.SandboxBridge = (*SandboxManager)(nil)

// SandboxLimitsView exposes active sandbox capacity and auto-GC settings.
type SandboxLimitsView struct {
	MaxWorkspaces         int  `json:"max_workspaces"`
	MaxWorkdirs           int  `json:"max_workdirs"`
	WorkspaceTTLHours     int  `json:"workspace_ttl_hours"`
	WorkspaceIdleTTLHours int  `json:"workspace_idle_ttl_hours"`
	AutoGCIntervalMinutes int  `json:"auto_gc_interval_minutes"`
	LRUActiveGraceMinutes int  `json:"lru_active_grace_minutes"`
	AutoCleanupMergedPR   bool `json:"auto_cleanup_merged_pr"`
}

// SandboxWorkspaceItem describes one managed workspace returned by sandbox_manage(action='list').
// Host paths are intentionally omitted.
type SandboxWorkspaceItem struct {
	CreatedAt   time.Time                `json:"created_at"`
	LastUsedAt  time.Time                `json:"last_used_at,omitzero"`
	ExpiresAt   time.Time                `json:"expires_at,omitzero"`
	Dirty       *bool                    `json:"dirty,omitempty"`
	Unpushed    *int                     `json:"unpushed_commits,omitempty"`
	DiskBytes   *int64                   `json:"disk_bytes,omitempty"`
	ID          string                   `json:"id"`
	Kind        workspace.Kind           `json:"kind"`
	Repo        string                   `json:"repo"`
	Branch      string                   `json:"branch"`
	Purpose     string                   `json:"purpose,omitempty"`
	Mode        workspace.PermissionMode `json:"mode"`
	PRState     string                   `json:"pr_state,omitempty"`
	PRURL       string                   `json:"pr_url,omitempty"`
	IdleHours   float64                  `json:"idle_hours"`
	PRNumber    int                      `json:"pr_number,omitempty"`
	Pinned      bool                     `json:"pinned,omitempty"`
	Immutable   bool                     `json:"immutable,omitempty"`
	Expired     bool                     `json:"expired,omitempty"`
	RunningTask bool                     `json:"running_task,omitempty"`
	RoDepRefd   bool                     `json:"ro_dep_referenced,omitempty"`
}

// SandboxTrashItem describes one archived dirty patch file inside sandbox/trash/.
type SandboxTrashItem struct {
	ModifiedAt time.Time `json:"modified_at"`
	Name       string    `json:"name"`
	SizeBytes  int64     `json:"size_bytes"`
}

// SandboxSkippedItem records why a workspace or workdir was preserved during cleanup.
type SandboxSkippedItem struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// SandboxCleanupResult summarizes one sandbox maintenance or auto-GC sweep.
type SandboxCleanupResult struct {
	Scope             string               `json:"scope"`
	RemovedWorkspaces []string             `json:"removed_workspaces"`
	RemovedWorkdirs   []string             `json:"removed_workdirs"`
	RemovedOrphans    []string             `json:"removed_orphans,omitempty"`
	MergedDetected    []string             `json:"merged_detected,omitempty"`
	LRUEvicted        []string             `json:"lru_evicted,omitempty"`
	ArchivedPatches   []string             `json:"archived_patches,omitempty"`
	PurgedTrashFiles  []string             `json:"purged_trash_files,omitempty"`
	PrunedSnapshots   []HeadSnapshotRecord `json:"pruned_snapshots,omitempty"`
	Skipped           []SandboxSkippedItem `json:"skipped,omitempty"`
	ReclaimedBytes    int64                `json:"reclaimed_bytes"`
	DiskFreeBytes     uint64               `json:"disk_free_bytes,omitempty"`
	DryRun            bool                 `json:"dry_run"`
}

// SandboxStatusResult reports overall sandbox capacity, disk, and auto-GC health.
type SandboxStatusResult struct {
	LastGCAt             time.Time             `json:"last_gc_at,omitzero"`
	LastGCResult         *SandboxCleanupResult `json:"last_gc_result,omitempty"`
	StorageCapabilities  StorageCapabilities   `json:"storage_capabilities"`
	Limits               SandboxLimitsView     `json:"limits"`
	WorkspacesActive     int                   `json:"workspaces_active"`
	WorkspacesSessions   int                   `json:"workspaces_sessions"`
	WorkspacesBaselines  int                   `json:"workspaces_baselines"`
	WorkspacesExpired    int                   `json:"workspaces_expired"`
	WorkspacesMerged     int                   `json:"workspaces_merged"`
	WorkspacesPinned     int                   `json:"workspaces_pinned"`
	WorkdirsActive       int                   `json:"workdirs_active"`
	WorkdirsExpired      int                   `json:"workdirs_expired"`
	OrphanedDirCount     int                   `json:"orphaned_dir_count"`
	TrashFileCount       int                   `json:"trash_file_count"`
	WorkspaceUtilization float64               `json:"workspace_utilization_pct"`
	WorkdirUtilization   float64               `json:"workdir_utilization_pct"`
	WorkspacesBytes      int64                 `json:"workspaces_bytes"`
	SandboxBytes         int64                 `json:"sandbox_bytes"`
	TrashBytes           int64                 `json:"trash_bytes"`
	DiskFreeBytes        uint64                `json:"disk_free_bytes"`
	SoftDiskFreeBytes    uint64                `json:"soft_disk_free_bytes"`
	HardDiskFreeBytes    uint64                `json:"hard_disk_free_bytes"`
}

// SandboxManager coordinates scheduled auto-GC, post-merge cleanup, preflight reclamation,
// and MCP sandbox_manage operations across both workspace.Registry and WorkdirManager.
type SandboxManager struct {
	registry        *workspace.Registry
	workdirs        *WorkdirManager
	layout          *SandboxLayout
	hasRunningTasks func(string) bool
	checkPRMerged   func(ctx context.Context, ws workspace.Workspace) (bool, error)
	onApplyLimits   func(next ResourceConfig) (ResourceConfig, error)
	diskFreeFn      func(string) (uint64, error)
	now             func() time.Time
	healthTracker   *HealthTracker
	logger          *slog.Logger
	lastPRCheck     map[string]time.Time
	lastGCResult    *SandboxCleanupResult
	gcWakeCh        chan struct{}
	dataDir         string
	lastGCAt        time.Time
	storageCaps     StorageCapabilities
	policy          ResourceConfig
	mu              sync.RWMutex
	gcMu            sync.Mutex
}

// NewSandboxManager constructs a SandboxManager governing workspaces and workdirs under dataDir.
func NewSandboxManager(
	dataDir string,
	reg *workspace.Registry,
	workdirs *WorkdirManager,
	layout *SandboxLayout,
	storageCaps StorageCapabilities,
	policy ResourceConfig,
	logger *slog.Logger,
) *SandboxManager {
	return &SandboxManager{
		dataDir:     strings.TrimSpace(dataDir),
		registry:    reg,
		workdirs:    workdirs,
		layout:      layout,
		storageCaps: storageCaps,
		policy:      normalizeResourcePolicy(policy),
		logger:      logger,
		now:         func() time.Time { return time.Now().UTC() },
		diskFreeFn:  sandboxDiskFreeBytes,
		lastPRCheck: make(map[string]time.Time),
		gcWakeCh:    make(chan struct{}, 1),
	}
}

func normalizeResourcePolicy(p ResourceConfig) ResourceConfig {
	out := p
	if out.MaxWorkspaces <= 0 {
		out.MaxWorkspaces = DefaultMaxWorkspaces
	}
	if out.MaxWorkdirs <= 0 {
		out.MaxWorkdirs = DefaultMaxWorkdirs
	}
	if out.WorkspaceTTLHours <= 0 {
		out.WorkspaceTTLHours = DefaultWorkspaceTTLHours
	}
	if out.WorkspaceIdleTTLHours <= 0 {
		out.WorkspaceIdleTTLHours = DefaultWorkspaceIdleTTLHours
	}
	if out.AutoGCIntervalMinutes <= 0 {
		out.AutoGCIntervalMinutes = DefaultAutoGCIntervalMinutes
	}
	if out.LRUActiveGraceMinutes <= 0 {
		out.LRUActiveGraceMinutes = DefaultLRUActiveGraceMinutes
	}
	if out.AutoCleanupMergedPR == nil {
		v := true
		out.AutoCleanupMergedPR = &v
	}
	return out
}

func limitsViewFromPolicy(p ResourceConfig) SandboxLimitsView {
	n := normalizeResourcePolicy(p)
	return SandboxLimitsView{
		MaxWorkspaces:         n.EffectiveMaxWorkspaces(),
		MaxWorkdirs:           n.EffectiveMaxWorkdirs(),
		WorkspaceTTLHours:     n.WorkspaceTTLHours,
		WorkspaceIdleTTLHours: n.WorkspaceIdleTTLHours,
		AutoGCIntervalMinutes: n.AutoGCIntervalMinutes,
		LRUActiveGraceMinutes: n.LRUActiveGraceMinutes,
		AutoCleanupMergedPR:   n.EffectiveAutoCleanupMergedPR(),
	}
}

// SetHealthTracker binds a HealthTracker so auto-GC can report or clear disk-soft-low warnings.
func (s *SandboxManager) SetHealthTracker(ht *HealthTracker) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.healthTracker = ht
	s.mu.Unlock()
}

// SetRunningTaskChecker wires live background-task checks so active workspaces are never evicted.
func (s *SandboxManager) SetRunningTaskChecker(fn func(string) bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.hasRunningTasks = fn
	s.mu.Unlock()
}

// SetPRMergedChecker wires remote GitHub/GitLab merged-PR probing for externally merged PRs.
func (s *SandboxManager) SetPRMergedChecker(fn func(ctx context.Context, ws workspace.Workspace) (bool, error)) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.checkPRMerged = fn
	s.mu.Unlock()
}

// SetApplyLimitsHandler registers the callback that persists updated ResourceConfig to agent.json
// and propagates live limits across runtime bridges.
func (s *SandboxManager) SetApplyLimitsHandler(fn func(next ResourceConfig) (ResourceConfig, error)) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.onApplyLimits = fn
	s.mu.Unlock()
}

// UpdatePolicy refreshes live capacity and auto-GC settings and wakes the GC loop if interval changed.
func (s *SandboxManager) UpdatePolicy(next ResourceConfig) {
	if s == nil {
		return
	}
	norm := normalizeResourcePolicy(next)
	s.mu.Lock()
	prevInterval := s.policy.EffectiveAutoGCInterval()
	s.policy = norm
	s.mu.Unlock()
	if norm.EffectiveAutoGCInterval() != prevInterval {
		select {
		case s.gcWakeCh <- struct{}{}:
		default:
		}
	}
}

func (s *SandboxManager) policySnapshot() ResourceConfig {
	if s == nil {
		return normalizeResourcePolicy(ResourceConfig{})
	}
	s.mu.RLock()
	p := s.policy
	s.mu.RUnlock()
	return normalizeResourcePolicy(p)
}

func (s *SandboxManager) isRunning(id string) bool {
	if s == nil || strings.TrimSpace(id) == "" {
		return false
	}
	s.mu.RLock()
	fn := s.hasRunningTasks
	s.mu.RUnlock()
	return fn != nil && fn(id)
}

// MaxWorkspaces implements tools.SandboxBridge and returns the live workspace cap.
func (s *SandboxManager) MaxWorkspaces() int {
	return s.policySnapshot().EffectiveMaxWorkspaces()
}

// StartAutoGC runs unified periodic garbage collection across both workspaces and workdirs
// until ctx is canceled. Interval changes via UpdatePolicy take effect immediately.
func (s *SandboxManager) StartAutoGC(ctx context.Context) {
	if s == nil {
		return
	}
	go func() {
		for {
			interval := s.policySnapshot().EffectiveAutoGCInterval()
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-s.gcWakeCh:
				timer.Stop()
				continue
			case <-timer.C:
				res, err := s.runGCInternal(ctx, tools.SandboxCleanupRequest{
					Scope:          "auto",
					DeleteBranches: true,
					CheckRemotePR:  s.policySnapshot().EffectiveAutoCleanupMergedPR(),
				}, true)
				if err != nil && s.logger != nil {
					s.logger.Warn("sandbox auto-gc failed", "error", err)
				} else if err == nil && s.logger != nil && (len(res.RemovedWorkspaces) > 0 || len(res.RemovedWorkdirs) > 0 || len(res.RemovedOrphans) > 0 || len(res.PurgedTrashFiles) > 0) {
					s.logger.Info("sandbox auto-gc reclaimed resources",
						"removed_workspaces", len(res.RemovedWorkspaces),
						"removed_workdirs", len(res.RemovedWorkdirs),
						"removed_orphans", len(res.RemovedOrphans),
						"merged_detected", len(res.MergedDetected),
						"lru_evicted", len(res.LRUEvicted),
						"reclaimed_bytes", res.ReclaimedBytes,
					)
				}
			}
		}
	}()
}

// PreflightGC executes a fast, local-only (no remote API calls) GC sweep before fork/clone
// hits the active workspace quota.
func (s *SandboxManager) PreflightGC(ctx context.Context) {
	if s == nil {
		return
	}
	hostCtx := tools.WithSessionOwner(ctx, tools.SessionOwner{})
	_, _ = s.runGCInternal(hostCtx, tools.SandboxCleanupRequest{
		Scope:          "all",
		DeleteBranches: true,
		CheckRemotePR:  false,
	}, false)
}

// CleanupMergedPR immediately reclaims clean session workspaces and worktrees matching a merged PR
// when auto_cleanup_merged_pr is enabled. Returns all removed workspace/workdir IDs.
func (s *SandboxManager) CleanupMergedPR(ctx context.Context, workspaceID, repo, branch string, prNumber int) []string {
	if s == nil {
		return nil
	}
	pol := s.policySnapshot()
	if !pol.EffectiveAutoCleanupMergedPR() {
		return nil
	}

	var cleaned []string
	// 1. Clean matching RFC-0026 worktrees & empty parent workdirs.
	if s.workdirs != nil {
		s.mu.RLock()
		runCheck := s.hasRunningTasks
		s.mu.RUnlock()
		rmWT, rmWD := s.workdirs.CleanupMergedWorktree(ctx, repo, branch, prNumber, runCheck)
		if rmWT > 0 || rmWD > 0 {
			if s.logger != nil {
				s.logger.Info("auto-cleaned merged PR worktrees", "repo", repo, "branch", branch, "pr_number", prNumber, "worktrees", rmWT, "workdirs", rmWD)
			}
		}
	}

	// 2. Clean matching clean session workspaces in workspace.Registry.
	if s.registry == nil {
		return cleaned
	}
	normRepo := normalizeSandboxRepoKey(repo)
	cleanWSID := strings.TrimSpace(workspaceID)
	all := s.registry.ListAll()
	for _, ws := range all {
		if ws.Kind.Normalized() != workspace.KindSession || ws.Immutable || ws.Pinned {
			continue
		}
		matchID := cleanWSID != "" && ws.ID == cleanWSID
		matchPR := prNumber > 0 && ws.PRNumber == prNumber
		matchBranch := branch != "" &&
			(ws.Branch == branch || ws.PRHeadBranch == branch) &&
			(normRepo == "" || normalizeSandboxRepoKey(ws.Repo) == normRepo || normalizeSandboxRepoKey(ws.RepoURL) == normRepo)
		if !matchID && !matchPR && !matchBranch {
			continue
		}
		if _, _, err := s.deleteSessionWorkspace(ctx, ws, false, true, true, false); err == nil {
			cleaned = append(cleaned, ws.ID)
		} else if s.logger != nil {
			s.logger.Info("skipped post-merge workspace cleanup", "workspace_id", ws.ID, "reason", err.Error())
		}
	}
	sort.Strings(cleaned)
	if len(cleaned) > 0 && s.logger != nil {
		s.logger.Info("auto-cleaned merged PR workspaces", "repo", repo, "branch", branch, "pr_number", prNumber, "workspaces", cleaned)
	}
	return cleaned
}

func normalizeSandboxRepoKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".git")
	s = strings.TrimSuffix(s, "/")
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
		if slash := strings.IndexByte(s, '/'); slash >= 0 {
			s = s[slash+1:]
		}
	}
	return strings.Trim(s, "/")
}

// Status implements tools.SandboxBridge.
func (s *SandboxManager) Status(ctx context.Context) (any, error) {
	if s == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	now := s.now().UTC()
	pol := s.policySnapshot()
	res := SandboxStatusResult{
		StorageCapabilities: s.storageCaps,
		Limits:              limitsViewFromPolicy(pol),
		SoftDiskFreeBytes:   defaultSoftDiskFreeBytes,
		HardDiskFreeBytes:   defaultHardDiskFreeBytes,
	}
	if s.registry != nil {
		for _, ws := range s.registry.ListAll() {
			if ws.Pinned {
				res.WorkspacesPinned++
			}
			if strings.EqualFold(ws.PRState, "merged") {
				res.WorkspacesMerged++
			}
			if ws.IsExpired(now) {
				res.WorkspacesExpired++
				continue
			}
			res.WorkspacesActive++
			if ws.Kind.Normalized() == workspace.KindSession {
				res.WorkspacesSessions++
			} else {
				res.WorkspacesBaselines++
			}
		}
	}
	if s.workdirs != nil {
		for _, wd := range s.workdirs.ListAllWorkdirs(ctx, false) {
			if !wd.Pinned && !wd.ExpiresAt.IsZero() && !now.Before(wd.ExpiresAt) {
				res.WorkdirsExpired++
			} else {
				res.WorkdirsActive++
			}
		}
	}
	maxWS := pol.EffectiveMaxWorkspaces()
	if maxWS > 0 {
		res.WorkspaceUtilization = math.Round((float64(res.WorkspacesActive)/float64(maxWS))*1000) / 10
	}
	maxWD := pol.EffectiveMaxWorkdirs()
	if maxWD > 0 {
		res.WorkdirUtilization = math.Round((float64(res.WorkdirsActive)/float64(maxWD))*1000) / 10
	}
	if wsDir := s.workspacesDir(); wsDir != "" {
		res.WorkspacesBytes = measureDirBytes(wsDir)
		res.OrphanedDirCount = len(s.listOrphanWorkspaceDirs(now, 0))
	}
	if s.layout != nil {
		res.SandboxBytes = measureDirBytes(s.layout.Root)
		trashItems := s.readTrashItems()
		res.TrashFileCount = len(trashItems)
		for _, it := range trashItems {
			res.TrashBytes += it.SizeBytes
		}
		if s.diskFreeFn != nil {
			if df, err := s.diskFreeFn(s.layout.Root); err == nil {
				res.DiskFreeBytes = df
			}
		}
	} else if s.dataDir != "" && s.diskFreeFn != nil {
		if df, err := s.diskFreeFn(s.dataDir); err == nil {
			res.DiskFreeBytes = df
		}
	}
	s.mu.RLock()
	res.LastGCAt = s.lastGCAt
	if s.lastGCResult != nil {
		cp := *s.lastGCResult
		res.LastGCResult = &cp
	}
	s.mu.RUnlock()
	return res, nil
}

// List implements tools.SandboxBridge.
func (s *SandboxManager) List(ctx context.Context, req tools.SandboxListRequest) (any, error) {
	if s == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	now := s.now().UTC()
	pol := s.policySnapshot()
	idleTTL := pol.EffectiveWorkspaceIdleTTL()
	repoFilter := strings.ToLower(strings.TrimSpace(req.Repo))

	var allWS []workspace.Workspace
	var roRefd map[string]bool
	if s.registry != nil {
		allWS = s.registry.ListAll()
		roRefd = s.registry.ReferencedByRoDeps(now)
	}

	filtered := make([]SandboxWorkspaceItem, 0, len(allWS))
	activeSessions := 0
	activeBaselines := 0
	for _, ws := range allWS {
		expired := ws.IsExpired(now)
		kind := ws.Kind.Normalized()
		if !expired {
			if kind == workspace.KindSession {
				activeSessions++
			} else {
				activeBaselines++
			}
		}
		if req.Kind != "" && req.Kind != "all" && string(kind) != req.Kind {
			continue
		}
		if repoFilter != "" && !strings.Contains(strings.ToLower(ws.Repo), repoFilter) && !strings.Contains(strings.ToLower(ws.RepoURL), repoFilter) {
			continue
		}
		idleDur := now.Sub(ws.ActivityTime())
		if idleDur < 0 {
			idleDur = 0
		}
		isMerged := strings.EqualFold(ws.PRState, "merged")
		isIdle := !ws.Pinned && !ws.Immutable && !expired && idleDur >= idleTTL
		switch req.State {
		case "active":
			if expired {
				continue
			}
		case "expired":
			if !expired {
				continue
			}
		case "merged":
			if !isMerged {
				continue
			}
		case "idle":
			if !isIdle {
				continue
			}
		}
		item := SandboxWorkspaceItem{
			ID:          ws.ID,
			Kind:        kind,
			Repo:        ws.Repo,
			Branch:      ws.Branch,
			Purpose:     ws.Purpose,
			Mode:        ws.Mode,
			PRNumber:    ws.PRNumber,
			PRState:     ws.PRState,
			PRURL:       ws.PRURL,
			Pinned:      ws.Pinned,
			Immutable:   ws.Immutable,
			Expired:     expired,
			RunningTask: s.isRunning(ws.ID),
			RoDepRefd:   roRefd[ws.ID],
			CreatedAt:   ws.CreatedAt,
			LastUsedAt:  ws.LastUsedAt,
			ExpiresAt:   ws.ExpiresAt,
			IdleHours:   math.Round(idleDur.Hours()*10) / 10,
		}
		filtered = append(filtered, item)
	}

	totalMatched := len(filtered)
	offset := req.Offset
	if offset > totalMatched {
		offset = totalMatched
	}
	limit := req.Limit
	if limit <= 0 {
		limit = 50
	}
	end := offset + limit
	if end > totalMatched {
		end = totalMatched
	}
	page := filtered[offset:end]

	if req.IncludeDirty || req.IncludeDisk {
		for i := range page {
			ws, err := s.registry.GetAny(page[i].ID)
			if err != nil {
				continue
			}
			if req.IncludeDirty && ws.Kind.Normalized() == workspace.KindSession {
				dirty, unpushed, stErr := inspectWorkspaceGitState(ctx, ws)
				if stErr == nil {
					page[i].Dirty = &dirty
					page[i].Unpushed = &unpushed
				}
			}
			if req.IncludeDisk {
				sz := measureDirBytes(ws.Root)
				page[i].DiskBytes = &sz
			}
		}
	}

	orphans := s.listOrphanWorkspaceDirs(now, 0)
	resp := map[string]any{
		"workspaces":       page,
		"count":            len(page),
		"total_matched":    totalMatched,
		"offset":           offset,
		"has_more":         end < totalMatched,
		"active_sessions":  activeSessions,
		"active_baselines": activeBaselines,
		"max_workspaces":   pol.EffectiveMaxWorkspaces(),
		"max_workdirs":     pol.EffectiveMaxWorkdirs(),
		"orphaned_dirs":    orphans,
	}
	if end < totalMatched {
		resp["next_offset"] = end
	}
	if req.IncludeWorkdirs && s.workdirs != nil {
		wds := s.workdirs.ListAllWorkdirs(ctx, req.IncludeDirty)
		if wds == nil {
			wds = []WorkdirSummary{}
		}
		resp["workdirs"] = wds
		resp["workdirs_count"] = len(wds)
	}
	return resp, nil
}

// Cleanup implements tools.SandboxBridge.
func (s *SandboxManager) Cleanup(ctx context.Context, req tools.SandboxCleanupRequest) (any, error) {
	if s == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	return s.runGCInternal(ctx, req, false)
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

	repoFilter := strings.ToLower(strings.TrimSpace(req.Repo))
	matchesRepo := func(ws workspace.Workspace) bool {
		if repoFilter == "" {
			return true
		}
		return strings.Contains(strings.ToLower(ws.Repo), repoFilter) || strings.Contains(strings.ToLower(ws.RepoURL), repoFilter)
	}

	// Explicit deletion by workspace_ids / workdir_ids.
	if res.Scope == "explicit" || len(req.WorkspaceIDs) > 0 {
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
		return res, nil
	}

	removedSet := make(map[string]bool)

	// Step A: Sweep workspace.Registry session workspaces.
	if s.registry != nil && res.Scope != "orphans" {
		allWS := s.registry.ListAll()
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

			// Detect externally merged PRs or locally merged branches when requested.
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

		// Step B: Quota (>= 80% max_workspaces) or soft disk watermark (< 10 GiB) LRU eviction for clean sessions.
		if res.Scope == "auto" || res.Scope == "all" {
			var diskFree uint64
			var diskErr error
			if s.diskFreeFn != nil {
				root := s.dataDir
				if s.layout != nil && s.layout.Root != "" {
					root = s.layout.Root
				}
				if root != "" {
					diskFree, diskErr = s.diskFreeFn(root)
					if diskErr == nil {
						res.DiskFreeBytes = diskFree
					}
				}
			}
			activeCount := 0
			for _, ws := range allWS {
				if !removedSet[ws.ID] && !ws.IsExpired(now) {
					activeCount++
				}
			}
			quotaLimit := (pol.EffectiveMaxWorkspaces() * quotaWatermarkNumerator) / quotaWatermarkDenominator
			if quotaLimit < 1 {
				quotaLimit = 1
			}
			activeGrace := pol.EffectiveLRUActiveGrace()
			needsLRU := activeCount >= quotaLimit || (diskErr == nil && diskFree > 0 && diskFree < defaultSoftDiskFreeBytes)
			if needsLRU {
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
					if activeGrace > 0 && now.Sub(ws.ActivityTime()) < activeGrace {
						res.Skipped = append(res.Skipped, SandboxSkippedItem{
							ID:     ws.ID,
							Reason: skipReasonActiveGrace,
						})
						skippedSet[ws.ID] = true
					}
				}
				cands := s.registry.EvictionCandidatesWithGrace(now, activeGrace)
				for _, cand := range cands {
					if activeCount < quotaLimit && (diskErr != nil || diskFree >= defaultSoftDiskFreeBytes) {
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
					if s.diskFreeFn != nil {
						root := s.dataDir
						if s.layout != nil && s.layout.Root != "" {
							root = s.layout.Root
						}
						if root != "" {
							if df, err := s.diskFreeFn(root); err == nil {
								diskFree = df
								res.DiskFreeBytes = df
							}
						}
					}
				}
			}
		}
	}

	// Step C: Sweep orphaned directories in <DataDir>/workspaces/ not tracked by workspace.Registry.
	if res.Scope == "auto" || res.Scope == "all" || res.Scope == "orphans" {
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

	// Step D: Sweep WorkdirManager (workdirs + trash + old HEAD snapshots).
	if s.workdirs != nil && res.Scope != "orphans" {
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
			gcRes, gcErr := s.workdirs.RunTieredGC(ctx, now, TieredGCOptions{
				DryRun:      req.DryRun,
				CleanOnly:   res.Scope == "clean",
				ActiveGrace: pol.EffectiveLRUActiveGrace(),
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

func (s *SandboxManager) syncDiskSoftLowHealth(pol ResourceConfig, res *SandboxCleanupResult) {
	s.mu.RLock()
	ht := s.healthTracker
	s.mu.RUnlock()
	if ht == nil {
		return
	}
	diskFree := res.DiskFreeBytes
	var diskErr error
	if s.diskFreeFn != nil {
		root := s.dataDir
		if s.layout != nil && s.layout.Root != "" {
			root = s.layout.Root
		}
		if root != "" {
			if df, err := s.diskFreeFn(root); err == nil {
				diskFree = df
				res.DiskFreeBytes = df
			} else if diskFree == 0 {
				diskErr = err
			}
		}
	}
	if diskErr != nil || diskFree == 0 {
		return
	}
	if diskFree >= defaultSoftDiskFreeBytes {
		ht.Clear(healthCodeDiskSoftLow)
		return
	}
	activeGrace := pol.EffectiveLRUActiveGrace()
	ht.SetWithSeverity(
		healthCodeDiskSoftLow,
		"warn",
		fmt.Sprintf("sandbox free disk %.2f GiB below %.0f GiB soft watermark; active workspaces protected by %s grace (clean unused caches or baselines)",
			float64(diskFree)/float64(1<<30),
			float64(defaultSoftDiskFreeBytes)/float64(1<<30),
			activeGrace,
		),
	)
}

func (s *SandboxManager) shouldCheckRemotePR(wsID string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastPRCheck == nil {
		s.lastPRCheck = make(map[string]time.Time)
	}
	if last, ok := s.lastPRCheck[wsID]; ok && now.Sub(last) < remotePRCheckCooldown {
		return false
	}
	s.lastPRCheck[wsID] = now
	return true
}

func hasInProgressGitOperation(ctx context.Context, root string) bool {
	if strings.TrimSpace(root) == "" {
		return false
	}
	return workspace.GitSubpathExists(ctx, root, "rebase-merge") ||
		workspace.GitSubpathExists(ctx, root, "rebase-apply") ||
		workspace.GitSubpathExists(ctx, root, "MERGE_HEAD") ||
		workspace.GitSubpathExists(ctx, root, "CHERRY_PICK_HEAD") ||
		workspace.GitSubpathExists(ctx, root, "REVERT_HEAD")
}

func (s *SandboxManager) isBranchMergedIntoParent(ctx context.Context, ws workspace.Workspace) bool {
	if s.registry == nil || ws.ParentID == "" || ws.Root == "" {
		return false
	}
	parent, err := s.registry.Get(ws.ParentID)
	if err != nil || parent.Root == "" {
		return false
	}
	// Never classify a workspace with an in-progress rebase, merge, cherry-pick,
	// or revert as merged; e.g. a rebase pauses on a detached HEAD matching the
	// upstream parent commit before replaying local changes.
	if hasInProgressGitOperation(ctx, ws.Root) {
		return false
	}
	// Require HEAD to be attached to a non-protected feature branch. Detached
	// HEAD states or sessions sitting on the parent/default branch (e.g. after
	// fast-forwarding main) must never be treated as merged feature work.
	branchRes, bErr := gitx.Run(ctx, gitx.Options{
		Dir:         ws.Root,
		StdoutLimit: 4096,
		StderrLimit: 4096,
	}, "symbolic-ref", "--quiet", "--short", "HEAD")
	if bErr != nil {
		return false
	}
	if isProtectedBranchName(strings.TrimSpace(branchRes.Stdout), parent.Branch) {
		return false
	}
	headRes, err := gitx.Run(ctx, gitx.Options{
		Dir:         ws.Root,
		StdoutLimit: 4096,
		StderrLimit: 4096,
	}, "rev-parse", "HEAD")
	if err != nil {
		return false
	}
	wsHead := strings.TrimSpace(headRes.Stdout)
	if wsHead == "" || wsHead == ws.BaseSHA {
		// No commits created on the branch yet; do not treat as merged work.
		return false
	}
	_, ancErr := gitx.Run(ctx, gitx.Options{
		Dir:         parent.Root,
		StdoutLimit: 4096,
		StderrLimit: 4096,
	}, "merge-base", "--is-ancestor", wsHead, "HEAD")
	return ancErr == nil
}

func (s *SandboxManager) dryRunCheckWorkspaceDelete(ctx context.Context, ws workspace.Workspace, force, allowMergedUnpushed bool) (int64, string) {
	if ws.Kind.Normalized() != workspace.KindSession || ws.Immutable {
		return 0, "immutable baseline workspace cannot be deleted"
	}
	if s.isRunning(ws.ID) {
		return 0, "workspace has active running tasks"
	}
	if !force && s.registry != nil {
		if refd := s.registry.ReferencedByRoDeps(s.now().UTC()); refd[ws.ID] {
			return 0, "workspace is referenced as ro_dep by another active workspace"
		}
	}
	if !force {
		dirty, unpushed, err := inspectWorkspaceGitState(ctx, ws)
		if err == nil {
			if dirty {
				return 0, "workspace has uncommitted changes (pass force=true to override)"
			}
			if unpushed > 0 && !allowMergedUnpushed {
				return 0, fmt.Sprintf("workspace has %d unpushed commits (pass force=true to override)", unpushed)
			}
		}
	}
	return measureDirBytes(ws.Root), ""
}

func (s *SandboxManager) deleteSessionWorkspace(
	ctx context.Context,
	ws workspace.Workspace,
	force, deleteBranch, allowMergedUnpushed, archiveDirty bool,
) (int64, string, error) {
	if ws.Kind.Normalized() != workspace.KindSession || ws.Immutable {
		return 0, "", fmt.Errorf("%w: baseline workspace %q cannot be deleted", ErrWorkdirInvalid, ws.ID)
	}
	if s.isRunning(ws.ID) {
		return 0, "", fmt.Errorf("%w: workspace %q has active running tasks", ErrWorkdirBusy, ws.ID)
	}

	unlockWS := s.registry.Lock(ws.ID)
	defer unlockWS()

	// Re-check existence and ro_deps protection before mutating disk.
	latest, err := s.registry.GetAny(ws.ID)
	if err != nil {
		return 0, "", err
	}
	ws = latest
	if !force {
		if refd := s.registry.ReferencedByRoDeps(s.now().UTC()); refd[ws.ID] {
			return 0, "", fmt.Errorf("%w: workspace %q is referenced as ro_dep by another active workspace", ErrWorkdirBusy, ws.ID)
		}
	}

	dirty, unpushed, stErr := inspectWorkspaceGitState(ctx, ws)
	if !force && stErr == nil {
		if dirty {
			return 0, "", fmt.Errorf("%w: workspace %q has uncommitted changes (pass force=true to override)", ErrWorktreeDirty, ws.ID)
		}
		if unpushed > 0 && !allowMergedUnpushed {
			return 0, "", fmt.Errorf("%w: workspace %q has %d unpushed commits (pass force=true to override)", ErrWorktreeDirty, ws.ID, unpushed)
		}
	}

	// Verify path containment strictly within <DataDir>/workspaces/ before deleting files.
	wsBase := s.workspacesDir()
	if wsBase == "" || !isStrictSubpath(wsBase, ws.Root) {
		return 0, "", fmt.Errorf("%w: refusing to remove workspace outside managed workspaces directory", ErrWorkdirInvalid)
	}

	reclaimed := measureDirBytes(ws.Root)
	var archivedPatchName string
	if archiveDirty && dirty {
		if p, ok := s.archiveWorkspacePatch(ctx, ws, s.now().UTC()); ok {
			archivedPatchName = filepath.Base(p)
		}
	}

	// If this workspace was materialized as a git worktree linked to a parent baseline,
	// cleanly unregister it from the parent repo first.
	if isGitWorktreeCheckout(ws.Root) && ws.ParentID != "" {
		if parent, pErr := s.registry.GetAny(ws.ParentID); pErr == nil && parent.Root != "" {
			unlockParent := s.registry.Lock(parent.ID)
			_, _ = gitx.Run(ctx, gitx.Options{
				Dir:         parent.Root,
				StdoutLimit: sandboxGitLimitBytes,
				StderrLimit: sandboxGitLimitBytes,
			}, "worktree", "remove", "--force", ws.Root)
			_, _ = gitx.Run(ctx, gitx.Options{
				Dir:         parent.Root,
				StdoutLimit: sandboxGitLimitBytes,
				StderrLimit: sandboxGitLimitBytes,
			}, "worktree", "prune")
			if deleteBranch && ws.Branch != "" && gitx.IsSafeBranchName(ws.Branch) && !isProtectedBranchName(ws.Branch, "") {
				_, _ = gitx.Run(ctx, gitx.Options{
					Dir:         parent.Root,
					StdoutLimit: sandboxGitLimitBytes,
					StderrLimit: sandboxGitLimitBytes,
				}, "branch", "-D", ws.Branch)
			}
			unlockParent()
		}
	}

	_ = makeTreeWritable(ws.Root)
	if err := os.RemoveAll(ws.Root); err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, archivedPatchName, fmt.Errorf("sandbox: remove workspace dir %q: %w", ws.ID, err)
	}

	referenced, delErr := s.registry.DeleteIfUnreferenced(ws.ID, s.now().UTC(), force)
	if delErr != nil && !errors.Is(delErr, workspace.ErrNotFound) {
		return 0, archivedPatchName, delErr
	}
	if referenced && !force {
		return 0, archivedPatchName, fmt.Errorf("%w: workspace %q became referenced as ro_dep", ErrWorkdirBusy, ws.ID)
	}
	return reclaimed, archivedPatchName, nil
}

// SetPinned implements tools.SandboxBridge.
func (s *SandboxManager) SetPinned(_ context.Context, targetID string, pinned bool) (any, error) {
	if s == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	id := strings.TrimSpace(targetID)
	if strings.HasPrefix(id, "wd_") {
		if s.workdirs == nil {
			return nil, wrapWorkdirToolError(ErrWorkdirNotFound)
		}
		wd, err := s.workdirs.SetPinned(id, pinned)
		if err != nil {
			return nil, wrapWorkdirToolError(err)
		}
		return map[string]any{
			"workdir_id": wd.ID,
			"pinned":     wd.Pinned,
		}, nil
	}
	if s.registry == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirNotFound)
	}
	ws, err := s.registry.SetPinned(id, pinned)
	if err != nil {
		return nil, wrapWorkdirToolError(err)
	}
	return map[string]any{
		"workspace_id": ws.ID,
		"pinned":       ws.Pinned,
	}, nil
}

// ExtendTTL implements tools.SandboxBridge.
func (s *SandboxManager) ExtendTTL(_ context.Context, targetID string, ttl time.Duration) (any, error) {
	if s == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	id := strings.TrimSpace(targetID)
	expiresAt := s.now().UTC().Add(ttl)
	if strings.HasPrefix(id, "wd_") {
		if s.workdirs == nil {
			return nil, wrapWorkdirToolError(ErrWorkdirNotFound)
		}
		wd, err := s.workdirs.ExtendTTL(id, expiresAt)
		if err != nil {
			return nil, wrapWorkdirToolError(err)
		}
		return map[string]any{
			"workdir_id": wd.ID,
			"expires_at": wd.ExpiresAt,
		}, nil
	}
	if s.registry == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirNotFound)
	}
	ws, err := s.registry.ExtendTTL(id, expiresAt)
	if err != nil {
		return nil, wrapWorkdirToolError(err)
	}
	return map[string]any{
		"workspace_id": ws.ID,
		"expires_at":   ws.ExpiresAt,
	}, nil
}

// GetLimits implements tools.SandboxBridge.
func (s *SandboxManager) GetLimits(_ context.Context) (any, error) {
	if s == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	return map[string]any{
		"limits": limitsViewFromPolicy(s.policySnapshot()),
		"bounds": map[string]any{
			"max_workspaces":           map[string]int{"min": MinMaxWorkspaces, "max": MaxAllowedWorkspaces, "default": DefaultMaxWorkspaces},
			"max_workdirs":             map[string]int{"min": MinMaxWorkdirs, "max": MaxAllowedWorkdirs, "default": DefaultMaxWorkdirs},
			"workspace_ttl_hours":      map[string]int{"min": MinWorkspaceTTLHours, "max": MaxWorkspaceTTLHours, "default": DefaultWorkspaceTTLHours},
			"workspace_idle_ttl_hours": map[string]int{"min": MinWorkspaceIdleTTLHours, "max": MaxWorkspaceIdleTTLHours, "default": DefaultWorkspaceIdleTTLHours},
			"auto_gc_interval_minutes": map[string]int{"min": MinAutoGCIntervalMinutes, "max": MaxAutoGCIntervalMinutes, "default": DefaultAutoGCIntervalMinutes},
			"lru_active_grace_minutes": map[string]int{"min": MinLRUActiveGraceMinutes, "max": MaxLRUActiveGraceMinutes, "default": DefaultLRUActiveGraceMinutes},
		},
	}, nil
}

// SetLimits implements tools.SandboxBridge.
func (s *SandboxManager) SetLimits(_ context.Context, patch tools.SandboxLimitsPatch) (any, error) {
	if s == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	cur := s.policySnapshot()
	next := cur
	if patch.MaxWorkspaces != nil {
		next.MaxWorkspaces = *patch.MaxWorkspaces
	}
	if patch.MaxWorkdirs != nil {
		next.MaxWorkdirs = *patch.MaxWorkdirs
	}
	if patch.WorkspaceTTLHours != nil {
		next.WorkspaceTTLHours = *patch.WorkspaceTTLHours
	}
	if patch.WorkspaceIdleTTLHours != nil {
		next.WorkspaceIdleTTLHours = *patch.WorkspaceIdleTTLHours
	}
	if patch.AutoGCIntervalMinutes != nil {
		next.AutoGCIntervalMinutes = *patch.AutoGCIntervalMinutes
	}
	if patch.AutoCleanupMergedPR != nil {
		v := *patch.AutoCleanupMergedPR
		next.AutoCleanupMergedPR = &v
	}
	if patch.DryRun {
		return map[string]any{
			"dry_run": true,
			"before":  limitsViewFromPolicy(cur),
			"after":   limitsViewFromPolicy(next),
		}, nil
	}

	s.mu.RLock()
	applyFn := s.onApplyLimits
	s.mu.RUnlock()
	if applyFn != nil {
		applied, err := applyFn(next)
		if err != nil {
			return nil, wrapWorkdirToolError(err)
		}
		next = normalizeResourcePolicy(applied)
	}
	s.UpdatePolicy(next)
	return map[string]any{
		"updated":   true,
		"persisted": applyFn != nil,
		"before":    limitsViewFromPolicy(cur),
		"limits":    limitsViewFromPolicy(next),
	}, nil
}

// ListTrash implements tools.SandboxBridge.
func (s *SandboxManager) ListTrash(_ context.Context) (any, error) {
	if s == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	items := s.readTrashItems()
	var total int64
	for _, it := range items {
		total += it.SizeBytes
	}
	return map[string]any{
		"files":       items,
		"count":       len(items),
		"total_bytes": total,
	}, nil
}

// PurgeTrash implements tools.SandboxBridge.
func (s *SandboxManager) PurgeTrash(_ context.Context, dryRun bool) (any, error) {
	if s == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	if s.layout == nil || s.layout.TrashDir == "" {
		return map[string]any{
			"purged_files":    []string{},
			"reclaimed_bytes": int64(0),
			"dry_run":         dryRun,
		}, nil
	}
	items := s.readTrashItems()
	purged := make([]string, 0, len(items))
	var reclaimed int64
	for _, it := range items {
		full := filepath.Join(s.layout.TrashDir, it.Name)
		if !dryRun {
			if err := os.Remove(full); err != nil && !errors.Is(err, os.ErrNotExist) {
				continue
			}
		}
		purged = append(purged, it.Name)
		reclaimed += it.SizeBytes
	}
	return map[string]any{
		"purged_files":    purged,
		"reclaimed_bytes": reclaimed,
		"dry_run":         dryRun,
	}, nil
}

func (s *SandboxManager) workspacesDir() string {
	if s == nil || s.dataDir == "" {
		return ""
	}
	p := filepath.Join(s.dataDir, "workspaces")
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

func (s *SandboxManager) listOrphanWorkspaceDirs(now time.Time, minAge time.Duration) []string {
	wsBase := s.workspacesDir()
	if wsBase == "" {
		return []string{}
	}
	entries, err := os.ReadDir(wsBase)
	if err != nil {
		return []string{}
	}
	out := make([]string, 0)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, "ws_") && !strings.HasPrefix(name, "gl_") {
			continue
		}
		if s.registry != nil && s.registry.HasEntry(name) {
			continue
		}
		if minAge > 0 {
			info, iErr := entry.Info()
			if iErr != nil || now.Sub(info.ModTime()) < minAge {
				continue
			}
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func (s *SandboxManager) readTrashItems() []SandboxTrashItem {
	if s == nil || s.layout == nil || s.layout.TrashDir == "" {
		return []SandboxTrashItem{}
	}
	entries, err := os.ReadDir(s.layout.TrashDir)
	if err != nil {
		return []SandboxTrashItem{}
	}
	out := make([]SandboxTrashItem, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".patch.gz") {
			continue
		}
		info, iErr := e.Info()
		if iErr != nil {
			continue
		}
		out = append(out, SandboxTrashItem{
			Name:       e.Name(),
			SizeBytes:  info.Size(),
			ModifiedAt: info.ModTime().UTC(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

func (s *SandboxManager) archiveWorkspacePatch(ctx context.Context, ws workspace.Workspace, now time.Time) (string, bool) {
	if s.layout == nil || s.layout.TrashDir == "" || ws.Root == "" {
		return "", false
	}
	diffRes, err := gitx.Run(ctx, gitx.Options{
		Dir:         ws.Root,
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
	name := fmt.Sprintf("%s_%d.patch.gz", ws.ID, now.Unix())
	dst := filepath.Join(s.layout.TrashDir, name)
	if wErr := atomicfile.WriteFile0600(dst, gzBuf.Bytes()); wErr != nil {
		return "", false
	}
	return dst, true
}

func inspectWorkspaceGitState(ctx context.Context, ws workspace.Workspace) (dirty bool, unpushed int, err error) {
	if ws.Root == "" {
		return false, 0, os.ErrNotExist
	}
	if _, statErr := os.Stat(ws.Root); statErr != nil {
		return false, 0, statErr
	}
	stRes, stErr := gitx.Run(ctx, gitx.Options{
		Dir:         ws.Root,
		StdoutLimit: sandboxGitLimitBytes,
		StderrLimit: sandboxGitLimitBytes,
	}, "status", "--porcelain")
	if stErr != nil {
		return false, 0, stErr
	}
	if strings.TrimSpace(stRes.Stdout) != "" || hasInProgressGitOperation(ctx, ws.Root) {
		dirty = true
	}
	// Check commits unpushed to upstream if an upstream tracking branch exists.
	upRes, upErr := gitx.Run(ctx, gitx.Options{
		Dir:         ws.Root,
		StdoutLimit: 4096,
		StderrLimit: 4096,
	}, "rev-list", "--count", "@{u}..HEAD")
	if upErr == nil {
		var n int
		if _, scanErr := fmt.Sscanf(strings.TrimSpace(upRes.Stdout), "%d", &n); scanErr == nil && n > 0 {
			unpushed = n
		}
		return dirty, unpushed, nil
	}
	// Fallback when no upstream tracking branch is configured: check commits ahead of BaseSHA.
	if ws.BaseSHA != "" {
		baseRes, bErr := gitx.Run(ctx, gitx.Options{
			Dir:         ws.Root,
			StdoutLimit: 4096,
			StderrLimit: 4096,
		}, "rev-list", "--count", ws.BaseSHA+"..HEAD")
		if bErr == nil {
			var n int
			if _, scanErr := fmt.Sscanf(strings.TrimSpace(baseRes.Stdout), "%d", &n); scanErr == nil && n > 0 {
				unpushed = n
			}
		}
	}
	return dirty, unpushed, nil
}

func isGitWorktreeCheckout(root string) bool {
	info, err := os.Lstat(filepath.Join(root, ".git"))
	return err == nil && !info.IsDir()
}

func isStrictSubpath(baseDir, target string) bool {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return false
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil {
		return false
	}
	return rel != "" && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
