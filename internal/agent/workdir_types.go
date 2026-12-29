package agent

import (
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
)

// Sentinel errors returned by WorkdirManager operations.
// Shared sentinels alias graft-common/workspace so errors.Is matches both packages.
var (
	ErrWorkdirInvalid            = errors.New("workdir: invalid parameter")
	ErrWorkdirNotFound           = workspace.ErrWorkdirNotFound
	ErrWorktreeNotFound          = workspace.ErrWorktreeNotFound
	ErrWorktreeDirty             = workspace.ErrWorktreeDirty
	ErrWorkdirBusy               = workspace.ErrWorkdirBusy
	ErrWorkdirQuotaExceeded      = errors.New("workdir: active workdir quota exceeded")
	ErrStorageBackendUnavailable = workspace.ErrStorageBackendUnavailable
)

// ManagedRoMount describes one read-only repository snapshot mounted inside a Workdir.
type ManagedRoMount struct {
	Alias             string                  `json:"alias"`
	Repo              string                  `json:"repo"`
	SourceWorkspaceID string                  `json:"source_workspace_id,omitempty"`
	PinnedHeadSHA     string                  `json:"pinned_head_sha"`
	BaseRef           string                  `json:"base_ref,omitempty"`
	BaseRefSource     workspace.BaseRefSource `json:"base_ref_source,omitempty"`
	BaseRefNote       string                  `json:"base_ref_note,omitempty"`
	Root              string                  `json:"root"`
}

// ToWorkspaceRoMount converts a ManagedRoMount to the canonical graft-common/workspace RoMountSpec.
func (m ManagedRoMount) ToWorkspaceRoMount() workspace.RoMountSpec {
	return workspace.RoMountSpec{
		Alias:             m.Alias,
		Repo:              m.Repo,
		SourceWorkspaceID: m.SourceWorkspaceID,
		BaseSHA:           m.PinnedHeadSHA,
		BaseRef:           m.BaseRef,
		BaseRefSource:     m.BaseRefSource,
		Root:              m.Root,
	}
}

// ManagedWorktree describes one writable repository worktree attached to a Workdir.
type ManagedWorktree struct {
	CreatedAt         time.Time               `json:"created_at"`
	LastUsedAt        time.Time               `json:"last_used_at,omitzero"`
	PinnedHeadSHA     string                  `json:"pinned_head_sha,omitempty"`
	Backend           StorageBackendKind      `json:"backend"`
	SourceWorkspaceID string                  `json:"source_workspace_id,omitempty"`
	SourceGitDir      string                  `json:"source_git_dir,omitempty"`
	Branch            string                  `json:"branch"`
	BaseSHA           string                  `json:"base_sha"`
	BaseRef           string                  `json:"base_ref,omitempty"`
	BaseRefSource     workspace.BaseRefSource `json:"base_ref_source,omitempty"`
	BaseRefNote       string                  `json:"base_ref_note,omitempty"`
	ID                string                  `json:"id"`
	Repo              string                  `json:"repo"`
	Root              string                  `json:"root"`
	UpperDir          string                  `json:"upper_dir,omitempty"`
	WorkDir           string                  `json:"work_dir,omitempty"`
	WorkdirID         string                  `json:"workdir_id"`
	PRState           string                  `json:"pr_state,omitempty"`
	Alias             string                  `json:"alias"`
	PRNumber          int                     `json:"pr_number,omitempty"`
}

// ToWorkspaceWorktree converts a ManagedWorktree to the canonical graft-common/workspace Worktree.
func (wt ManagedWorktree) ToWorkspaceWorktree() workspace.Worktree {
	return workspace.Worktree{
		CreatedAt:         wt.CreatedAt,
		LastUsedAt:        wt.LastUsedAt,
		Root:              wt.Root,
		UpperDir:          wt.UpperDir,
		SourceWorkspaceID: wt.SourceWorkspaceID,
		Branch:            wt.Branch,
		BaseSHA:           wt.BaseSHA,
		BaseRef:           wt.BaseRef,
		BaseRefSource:     wt.BaseRefSource,
		Backend:           wt.Backend,
		ID:                wt.ID,
		Repo:              wt.Repo,
		WorkDir:           wt.WorkDir,
		WorkdirID:         wt.WorkdirID,
		PRState:           wt.PRState,
		Alias:             wt.Alias,
		PRNumber:          wt.PRNumber,
	}
}

// ManagedWorkdir is a multi-repository isolated sandbox session container (RFC-0026).
type ManagedWorkdir struct {
	CreatedAt  time.Time                  `json:"created_at"`
	ExpiresAt  time.Time                  `json:"expires_at,omitzero"`
	LastUsedAt time.Time                  `json:"last_used_at,omitzero"`
	RoMounts   map[string]ManagedRoMount  `json:"ro_mounts,omitempty"`
	Worktrees  map[string]ManagedWorktree `json:"worktrees,omitempty"`
	Owner      tools.SessionOwner         `json:"owner,omitempty"`
	TmpDir     string                     `json:"tmp_dir"`
	ID         string                     `json:"id"`
	Root       string                     `json:"root"`
	Mode       workspace.PermissionMode   `json:"mode"`
	Purpose    string                     `json:"purpose,omitempty"`
	SessionID  string                     `json:"session_id,omitempty"`
	Pinned     bool                       `json:"pinned,omitempty"`
}

// ToWorkspaceWorkdir converts a ManagedWorkdir to the canonical graft-common/workspace Workdir.
func (w ManagedWorkdir) ToWorkspaceWorkdir() workspace.Workdir {
	out := workspace.Workdir{
		CreatedAt:  w.CreatedAt,
		LastUsedAt: w.LastUsedAt,
		ExpiresAt:  w.ExpiresAt,
		ID:         w.ID,
		Purpose:    w.Purpose,
		Mode:       w.Mode,
		Root:       w.Root,
		SessionID:  w.SessionID,
		Pinned:     w.Pinned,
	}
	if len(w.Worktrees) > 0 {
		out.Worktrees = make(map[string]workspace.Worktree, len(w.Worktrees))
		for k, wt := range w.Worktrees {
			out.Worktrees[k] = wt.ToWorkspaceWorktree()
		}
	}
	if len(w.RoMounts) > 0 {
		out.RoMounts = make(map[string]workspace.RoMountSpec, len(w.RoMounts))
		for k, rm := range w.RoMounts {
			out.RoMounts[k] = rm.ToWorkspaceRoMount()
		}
	}
	return out
}

// IsExpired reports whether the workdir TTL has elapsed at now.
func (w ManagedWorkdir) IsExpired(now time.Time) bool {
	if w.Pinned {
		return false
	}
	return !w.ExpiresAt.IsZero() && !now.Before(w.ExpiresAt)
}

func (w ManagedWorkdir) activityTime() time.Time {
	if !w.LastUsedAt.IsZero() {
		return w.LastUsedAt
	}
	return w.CreatedAt
}

func cloneManagedWorkdir(wd ManagedWorkdir) ManagedWorkdir {
	if wd.Worktrees != nil {
		wd.Worktrees = maps.Clone(wd.Worktrees)
	}
	if wd.RoMounts != nil {
		wd.RoMounts = maps.Clone(wd.RoMounts)
	}
	return wd
}

// WorkdirMountEntry represents a single /workspace/<Alias> mount specification for bwrap.
type WorkdirMountEntry struct {
	Alias           string
	HostRoot        string
	Backend         StorageBackendKind
	OverlayUpperDir string
	OverlayWorkDir  string
	ReadOnly        bool
}

// RoMountInput requests a read-only sibling repository snapshot inside a Workdir.
type RoMountInput struct {
	Alias             string
	Repo              string
	SourceWorkspaceID string
	SourceGitDir      string
	SHA               string
	Ref               string
	HintBranch        string
	FetchedSHA        string
	FetchedBranch     string
}

// WorktreeInput requests a writable repository worktree inside a Workdir.
type WorktreeInput struct {
	Alias             string
	Repo              string
	SourceWorkspaceID string
	SourceGitDir      string
	SHA               string
	Ref               string
	HintBranch        string
	FetchedSHA        string
	FetchedBranch     string
	Branch            string
	Backend           StorageBackendKind
}

// CreateWorkdirRequest defines inputs for creating a new multi-repo Workdir.
type CreateWorkdirRequest struct {
	Owner     tools.SessionOwner
	Purpose   string
	Mode      workspace.PermissionMode
	SessionID string
	RoMounts  []RoMountInput
	Worktrees []WorktreeInput
	TTL       time.Duration
	Pinned    bool
}

// WorktreeSummary pairs a ManagedWorktree with optional live git status metrics.
type WorktreeSummary struct {
	Status *WorktreeGitStatus `json:"status,omitempty"`
	ManagedWorktree
}

// WorkdirSummary exposes workdir metadata and per-worktree status for listing/UI.
type WorkdirSummary struct {
	CreatedAt  time.Time                `json:"created_at"`
	LastUsedAt time.Time                `json:"last_used_at,omitzero"`
	ExpiresAt  time.Time                `json:"expires_at,omitzero"`
	ID         string                   `json:"id"`
	Purpose    string                   `json:"purpose,omitempty"`
	Mode       workspace.PermissionMode `json:"mode"`
	Worktrees  []WorktreeSummary        `json:"worktrees"`
	RoMounts   []ManagedRoMount         `json:"ro_mounts"`
	DiskBytes  int64                    `json:"disk_bytes"`
	Pinned     bool                     `json:"pinned,omitempty"`
	IsCurrent  bool                     `json:"is_current,omitempty"`
}

// PruneWorkdirsOptions controls workdir and old-snapshot garbage collection.
type PruneWorkdirsOptions struct {
	ExpiredOnly     bool
	MergedOnly      bool
	DryRun          bool
	SnapshotIdleTTL time.Duration
}

// PruneWorkdirsResult summarizes reclaimed workdirs and old SHA snapshots.
type PruneWorkdirsResult struct {
	RemovedWorkdirs []string             `json:"removed_workdirs"`
	PrunedSnapshots []HeadSnapshotRecord `json:"pruned_snapshots"`
	ReclaimedBytes  int64                `json:"reclaimed_bytes"`
	DryRun          bool                 `json:"dry_run"`
}

type persistedWorkdirManagerState struct {
	Workdirs []ManagedWorkdir `json:"workdirs"`
	Version  int              `json:"version"`
}

func checkWorkdirOwner(wd ManagedWorkdir, caller tools.SessionOwner) error {
	cleanCaller := caller.Normalize()
	if cleanCaller.IsEmpty() {
		return nil
	}
	if !wd.Owner.IsEmpty() {
		if wd.Owner.ConflictsWith(cleanCaller) {
			return fmt.Errorf("%w: workdir %q is owned by another session (%s)", tools.ErrSessionMismatch, wd.ID, wd.Owner.DisplayID())
		}
		return nil
	}
	// Legacy state.json fallback when only SessionID (DisplayID) was persisted.
	legacyID := strings.TrimSpace(wd.SessionID)
	if legacyID == "" {
		return nil
	}
	if cleanCaller.ClientSessionID == legacyID || cleanCaller.SessionID == legacyID {
		return nil
	}
	return fmt.Errorf("%w: workdir %q is owned by another session (%s)", tools.ErrSessionMismatch, wd.ID, legacyID)
}

// isWorkdirVisibleToCaller strictly enforces ownership during MCP GC/prune:
// when caller is non-empty, only workdirs explicitly owned by caller are eligible.
func isWorkdirVisibleToCaller(wd ManagedWorkdir, caller tools.SessionOwner) bool {
	cleanCaller := caller.Normalize()
	if cleanCaller.IsEmpty() {
		return true
	}
	if !wd.Owner.IsEmpty() {
		return !wd.Owner.ConflictsWith(cleanCaller)
	}
	legacyID := strings.TrimSpace(wd.SessionID)
	if legacyID == "" {
		return false
	}
	return cleanCaller.ClientSessionID == legacyID || cleanCaller.SessionID == legacyID
}
