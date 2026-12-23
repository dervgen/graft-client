package tools

import "strings"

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
	ReadOnly        bool
	OverlayUpperDir string
	OverlayWorkDir  string
}

// WorkdirSandboxSpec carries the complete multi-repo mount specification for executing a command
// inside a Workdir bwrap sandbox.
type WorkdirSandboxSpec struct {
	WorkdirID     string
	PrimaryAlias  string
	TmpDir        string
	Mounts        []WorkdirRepoMount
	GitProjection GitProjectionMode
}

// WorkdirBridge bridges host-side RFC-0026 WorkdirManager state into internal/tools without
// creating a circular import between internal/tools and internal/agent.
type WorkdirBridge interface {
	ResolveWorkdirSandbox(workdirID, repo string) (WorkdirSandboxSpec, error)
}
