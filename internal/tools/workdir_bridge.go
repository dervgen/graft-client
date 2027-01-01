package tools

import (
	"context"
	"strings"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

// GitProjectionMode controls how top-level .git metadata is exposed inside RFC-0026 multi-repo
// Workdir bwrap sandboxes.
type GitProjectionMode string

const (
	// GitProjectionOff masks top-level .git completely and injects GOFLAGS=-buildvcs=false (default).
	GitProjectionOff GitProjectionMode = "off"
	// GitProjectionReadOnly projects only .git/HEAD and .git/objects read-only for directory .git repos
	// while still masking worktree .git pointer files and secrets/hooks/config.
	GitProjectionReadOnly GitProjectionMode = "readonly"
)

// NormalizeGitProjectionMode normalizes raw config values into a valid GitProjectionMode.
func NormalizeGitProjectionMode(raw string) GitProjectionMode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(GitProjectionReadOnly):
		return GitProjectionReadOnly
	default:
		return GitProjectionOff
	}
}

// WorkdirRepoMount describes one repository mount inside an RFC-0026 multi-repo Workdir sandbox.
type WorkdirRepoMount struct {
	Alias           string
	HostRoot        string
	OverlayUpperDir string
	OverlayWorkDir  string
	ReadOnly        bool
}

// WorkdirSandboxSpec carries the complete multi-repo mount specification for executing a command
// inside a Workdir bwrap sandbox or injecting host-side multi-repo layout metadata into run_action.
type WorkdirSandboxSpec struct {
	WorkdirID     string
	WorkdirRoot   string
	PrimaryAlias  string
	TmpDir        string
	GitProjection GitProjectionMode
	Mounts        []WorkdirRepoMount
}

// WorkdirToolError carries an RFC-0026 ErrorCode across the agent->tools bridge boundary.
type WorkdirToolError struct {
	Code toolspec.ErrorCode
	Msg  string
}

func (e *WorkdirToolError) Error() string {
	if e == nil {
		return ""
	}
	return e.Msg
}

// WorkdirRoMountInput requests a read-only sibling snapshot mount inside a Workdir.
type WorkdirRoMountInput struct {
	Alias             string
	Repo              string
	SourceWorkspaceID string
	SHA               string
	Ref               string
	Fetch             bool
}

// WorkdirWorktreeInput requests a writable repository worktree inside a Workdir.
type WorkdirWorktreeInput struct {
	Alias             string
	Repo              string
	SourceWorkspaceID string
	SHA               string
	Ref               string
	Branch            string
	Backend           string
	Fetch             bool
}

// CreateWorkdirInput configures creating a new multi-repo Workdir via MCP.
type CreateWorkdirInput struct {
	Owner     SessionOwner
	Purpose   string
	Mode      workspace.PermissionMode
	SessionID string
	RoMounts  []WorkdirRoMountInput
	Worktrees []WorkdirWorktreeInput
	TTL       time.Duration
	Pinned    bool
}

// AddWorktreeInput configures attaching a writable worktree to an existing Workdir.
type AddWorktreeInput struct {
	WorkdirID string
	Worktree  WorkdirWorktreeInput
}

// RemoveWorktreeInput configures detaching and removing a single worktree from a Workdir.
type RemoveWorktreeInput struct {
	WorkdirID    string
	AliasOrID    string
	Force        bool
	DeleteBranch bool
}

// DeleteWorkdirInput configures deleting an entire Workdir container.
type DeleteWorkdirInput struct {
	WorkdirID      string
	Force          bool
	DeleteBranches bool
}

// PruneWorkdirsInput configures reclaiming expired, merged, clean, or all eligible workdirs.
type PruneWorkdirsInput struct {
	Scope  string
	DryRun bool
}

// WorkdirBridge bridges host-side RFC-0026 WorkdirManager state into internal/tools without
// creating a circular import between internal/tools and internal/agent.
type WorkdirBridge interface {
	CheckWorkdirAccess(ctx context.Context, workdirID string) error
	ResolveWorkdirSandbox(workdirID, repo string) (WorkdirSandboxSpec, error)
	CreateWorkdir(ctx context.Context, req CreateWorkdirInput) (any, error)
	AddWorktree(ctx context.Context, req AddWorktreeInput) (any, error)
	RemoveWorktree(ctx context.Context, req RemoveWorktreeInput) (any, error)
	DeleteWorkdir(ctx context.Context, req DeleteWorkdirInput) (any, error)
	PruneWorkdirs(ctx context.Context, req PruneWorkdirsInput) (any, error)
}

// WorkdirLister is an optional extension of WorkdirBridge for list_workspaces(include_workdirs=true).
type WorkdirLister interface {
	ListOwnedWorkdirs(ctx context.Context, includeStatus bool) (any, error)
}

// WorkdirAllLister is an optional extension of WorkdirBridge for list_workspaces(all=true) (RFC-0040 Phase 2).
type WorkdirAllLister interface {
	ListAllActiveWorkdirs(ctx context.Context, includeStatus bool, repoFilter string, limit int) (items any, total int, truncated bool, err error)
}

// WorkdirWorkspaceResolver resolves an RFC-0026 worktree ID (wt_*) or workdir ID (wd_* + optional repo alias)
// into a workspace.Workspace view so read-only, edit, and git tools can address managed worktrees directly.
type WorkdirWorkspaceResolver interface {
	ResolveWorktreeWorkspace(ctx context.Context, id, repoAlias string) (workspace.Workspace, bool, error)
}

// WorkdirParentResolver resolves the parent workdir ID (wd_*) owning a managed worktree (wt_*)
// after enforcing session ownership and expiration checks.
type WorkdirParentResolver interface {
	ResolveWorktreeParentWorkdir(ctx context.Context, worktreeID string) (string, bool, error)
}
