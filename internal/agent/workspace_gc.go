package agent

import (
	"context"
	"log/slog"
	"math"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
)

const (
	orphanDirGraceWindow      = 5 * time.Minute
	remotePRCheckCooldown     = 10 * time.Minute
	maxRemotePRChecksPerRun   = 10
	sandboxGitLimitBytes      = 64 * 1024
	softDiskCriticalFreeBytes = uint64(4) << 30 // 4 GiB critical low-disk threshold
	softDiskCriticalGrace     = 2 * time.Minute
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
	registry           *workspace.Registry
	workdirs           *WorkdirManager
	layout             *SandboxLayout
	hasRunningTasks    func(string) bool
	checkPRMerged      func(ctx context.Context, ws workspace.Workspace) (bool, error)
	onApplyLimits      func(next ResourceConfig) (ResourceConfig, error)
	diskFreeFn         func(string) (uint64, error)
	now                func() time.Time
	healthTracker      *HealthTracker
	logger             *slog.Logger
	lastPRCheck        map[string]time.Time
	lastGCResult       *SandboxCleanupResult
	gcWakeCh           chan struct{}
	dataDir            string
	lastGCAt           time.Time
	storageCaps        StorageCapabilities
	policy             ResourceConfig
	mu                 sync.RWMutex
	gcMu               sync.Mutex
	gcImmediatePending atomic.Bool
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

// TriggerAutoGC wakes the background auto-GC loop to run an immediate non-blocking sweep.
func (s *SandboxManager) TriggerAutoGC() {
	if s == nil {
		return
	}
	s.gcImmediatePending.Store(true)
	select {
	case s.gcWakeCh <- struct{}{}:
	default:
	}
}

// StartAutoGC runs unified periodic garbage collection across both workspaces and workdirs
// until ctx is canceled. When free disk space is already below the 10 GiB soft watermark on
// startup or when woken via TriggerAutoGC / gcWakeCh under low disk, it runs an immediate
// non-blocking sweep instead of waiting for the full periodic interval.
func (s *SandboxManager) StartAutoGC(ctx context.Context) {
	if s == nil {
		return
	}
	go func() {
		if ctx.Err() != nil {
			return
		}
		if s.gcImmediatePending.Swap(false) || s.isDiskBelowSoftWatermark() {
			s.runAutoGCSweep(ctx)
		}
		for {
			interval := s.policySnapshot().EffectiveAutoGCInterval()
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-s.gcWakeCh:
				timer.Stop()
				if s.gcImmediatePending.Swap(false) || s.isDiskBelowSoftWatermark() {
					s.runAutoGCSweep(ctx)
				}
			case <-timer.C:
				s.gcImmediatePending.Store(false)
				s.runAutoGCSweep(ctx)
			}
		}
	}()
}

func (s *SandboxManager) isDiskBelowSoftWatermark() bool {
	df, err := s.currentDiskFree()
	return err == nil && df > 0 && df < defaultSoftDiskFreeBytes
}

func (s *SandboxManager) runAutoGCSweep(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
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
	return s.CleanupMergedPRWithMode(ctx, workspaceID, repo, branch, prNumber, nil)
}

// CleanupMergedPRWithMode reclaims clean session workspaces and worktrees matching a merged PR.
// When cleanupWorktree is non-nil, it explicitly overrides auto_cleanup_merged_pr (false suppresses
// cleanup completely; true requests cleanup even when policy default is off). All matching branches
// enforce same-repo isolation when repo is non-empty so cross-repo merges never clean an unrelated
// carrier workspace or a same-numbered PR from another repository.
func (s *SandboxManager) CleanupMergedPRWithMode(ctx context.Context, workspaceID, repo, branch string, prNumber int, cleanupWorktree *bool) []string {
	if s == nil {
		return nil
	}
	if cleanupWorktree != nil {
		if !*cleanupWorktree {
			return nil
		}
	} else {
		pol := s.policySnapshot()
		if !pol.EffectiveAutoCleanupMergedPR() {
			return nil
		}
	}

	var cleaned []string
	// 1. Clean matching RFC-0026 worktrees & empty parent workdirs.
	if s.workdirs != nil {
		s.mu.RLock()
		runCheck := s.hasRunningTasks
		s.mu.RUnlock()
		rmWT, rmWD := s.workdirs.CleanupMergedWorktree(ctx, repo, branch, prNumber, runCheck)
		if (rmWT > 0 || rmWD > 0) && s.logger != nil {
			s.logger.Info("auto-cleaned merged PR worktrees", "repo", repo, "branch", branch, "pr_number", prNumber, "worktrees", rmWT, "workdirs", rmWD)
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
		if normRepo != "" &&
			normalizeSandboxRepoKey(ws.Repo) != normRepo &&
			normalizeSandboxRepoKey(ws.RepoURL) != normRepo {
			continue
		}
		matchID := cleanWSID != "" && ws.ID == cleanWSID
		matchPR := prNumber > 0 && ws.PRNumber == prNumber
		matchBranch := branch != "" && (ws.Branch == branch || ws.PRHeadBranch == branch)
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
	}
	if df, err := s.currentDiskFree(); err == nil {
		res.DiskFreeBytes = df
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
		filtered = append(filtered, SandboxWorkspaceItem{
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
		})
	}

	totalMatched := len(filtered)
	offset := min(req.Offset, totalMatched)
	limit := req.Limit
	if limit <= 0 {
		limit = 50
	}
	end := min(offset+limit, totalMatched)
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
