// Package agent implements the cross-platform outbound graft-agent runtime:
// device pairing, SSE + POST tunnel to graft-console, local config/token storage,
// cancellation handling, and an adapter over internal/tools.Executor.
package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/mcpscope"
	"github.com/dervgen/graft-common/nodelabels"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/solum/core/atomicfile"
)

// ProjectConfig registers a local repository exposed to graft-console strictly by alias.
type ProjectConfig struct {
	Alias            string `json:"alias"`
	Path             string `json:"path"`
	DefaultMode      string `json:"default_mode"`
	CheckoutStrategy string `json:"checkout_strategy,omitempty"` // "clone" (default) | "direct"
}

// ResourceConfig bounds memory, disk, workspace quota, and auto-GC limits for local sandboxes.
type ResourceConfig struct {
	AutoCleanupMergedPR   *bool `json:"auto_cleanup_merged_pr,omitempty"`
	MaxMemoryMB           int   `json:"max_memory_mb"`
	TmpfsMB               int   `json:"tmpfs_mb"`
	MaxDiskGB             int   `json:"max_disk_gb"`
	CommandTimeoutSeconds int   `json:"command_timeout_seconds"`
	MaxWorkspaces         int   `json:"max_workspaces,omitempty"`
	MaxWorkdirs           int   `json:"max_workdirs,omitempty"`
	WorkspaceTTLHours     int   `json:"workspace_ttl_hours,omitempty"`
	WorkspaceIdleTTLHours int   `json:"workspace_idle_ttl_hours,omitempty"`
	AutoGCIntervalMinutes int   `json:"auto_gc_interval_minutes,omitempty"`
	LRUActiveGraceMinutes int   `json:"lru_active_grace_minutes,omitempty"`
}

// Default and bounded workspace capacity and auto-GC settings.
const (
	DefaultMaxWorkspaces         = 128
	MinMaxWorkspaces             = 1
	MaxAllowedWorkspaces         = 512
	DefaultMaxWorkdirs           = 128
	MinMaxWorkdirs               = 1
	MaxAllowedWorkdirs           = 512
	DefaultWorkspaceTTLHours     = 24
	MinWorkspaceTTLHours         = 1
	MaxWorkspaceTTLHours         = 720
	DefaultWorkspaceIdleTTLHours = 12
	MinWorkspaceIdleTTLHours     = 1
	MaxWorkspaceIdleTTLHours     = 720
	DefaultAutoGCIntervalMinutes = 10
	MinAutoGCIntervalMinutes     = 1
	MaxAutoGCIntervalMinutes     = 1440
	DefaultLRUActiveGraceMinutes = 30
	MinLRUActiveGraceMinutes     = 1
	MaxLRUActiveGraceMinutes     = 1440
	DefaultTmpfsMB               = 10240
	MinLegacyTmpfsMB             = 2048
)

// EffectiveMaxWorkspaces returns the configured workspace cap, defaulting to 128.
func (r ResourceConfig) EffectiveMaxWorkspaces() int {
	if r.MaxWorkspaces > 0 {
		return r.MaxWorkspaces
	}
	return DefaultMaxWorkspaces
}

// EffectiveMaxWorkdirs returns the configured RFC-0026 workdir cap, defaulting to 128.
func (r ResourceConfig) EffectiveMaxWorkdirs() int {
	if r.MaxWorkdirs > 0 {
		return r.MaxWorkdirs
	}
	return DefaultMaxWorkdirs
}

// EffectiveWorkspaceTTL returns the default session workspace/workdir TTL (default 24h).
func (r ResourceConfig) EffectiveWorkspaceTTL() time.Duration {
	if r.WorkspaceTTLHours > 0 {
		return time.Duration(r.WorkspaceTTLHours) * time.Hour
	}
	return time.Duration(DefaultWorkspaceTTLHours) * time.Hour
}

// EffectiveWorkspaceIdleTTL returns the idle inactivity threshold before auto-GC reclaims
// clean session workspaces (default 12h).
func (r ResourceConfig) EffectiveWorkspaceIdleTTL() time.Duration {
	if r.WorkspaceIdleTTLHours > 0 {
		return time.Duration(r.WorkspaceIdleTTLHours) * time.Hour
	}
	return time.Duration(DefaultWorkspaceIdleTTLHours) * time.Hour
}

// EffectiveAutoGCInterval returns the background sandbox auto-GC cadence (default 10m).
func (r ResourceConfig) EffectiveAutoGCInterval() time.Duration {
	if r.AutoGCIntervalMinutes > 0 {
		return time.Duration(r.AutoGCIntervalMinutes) * time.Minute
	}
	return time.Duration(DefaultAutoGCIntervalMinutes) * time.Minute
}

// EffectiveLRUActiveGrace returns the active grace window protecting recently used
// session workspaces and workdirs from soft-watermark/quota LRU eviction (default 30m).
func (r ResourceConfig) EffectiveLRUActiveGrace() time.Duration {
	if r.LRUActiveGraceMinutes > 0 {
		return time.Duration(r.LRUActiveGraceMinutes) * time.Minute
	}
	return time.Duration(DefaultLRUActiveGraceMinutes) * time.Minute
}

// EffectiveAutoCleanupMergedPR reports whether merged PRs/branches trigger automatic cleanup
// of clean session workspaces and worktrees (default true).
func (r ResourceConfig) EffectiveAutoCleanupMergedPR() bool {
	return r.AutoCleanupMergedPR == nil || *r.AutoCleanupMergedPR
}

// Default and maximum local retention days for session/operation/log records.
const (
	DefaultLogRetentionDays = protocol.DefaultLogRetentionDays
	MaxLogRetentionDays     = protocol.MaxLogRetentionDays
)

// LoggingConfig controls local-only operation history and structured log persistence.
type LoggingConfig struct {
	PayloadMode   string `json:"payload_mode,omitempty"`
	Level         string `json:"level,omitempty"`
	RetentionDays int    `json:"retention_days,omitempty"`
	MaxFileMB     int    `json:"max_file_mb,omitempty"`
}

// AutoUpdateConfig is aliased to github.com/dervgen/solum/updater.AutoUpdateConfig in updater_solum.go.

// CapabilitiesConfig extends protocol.AgentCapabilities with per-agent local MCP scope
// restrictions. Leaving AllowedMCPScopes and DeniedMCPScopes empty allows all MCP scopes by default.
type CapabilitiesConfig struct {
	AllowedMCPScopes []string `json:"allowed_mcp_scopes,omitempty"`
	DeniedMCPScopes  []string `json:"denied_mcp_scopes,omitempty"`
	protocol.AgentCapabilities
}

// EffectiveMCPScopePolicy returns the normalized local MCP scope policy, or nil when unrestricted.
func (c CapabilitiesConfig) EffectiveMCPScopePolicy() *protocol.AgentMCPScopePolicy {
	if len(c.AllowedMCPScopes) == 0 && len(c.DeniedMCPScopes) == 0 {
		return nil
	}
	pol, err := mcpscope.NormalizeAgentScopePolicy(&mcpscope.AgentScopePolicy{
		AllowedScopes: c.AllowedMCPScopes,
		DeniedScopes:  c.DeniedMCPScopes,
	})
	if err != nil {
		// Fail closed on invalid policy rather than widening.
		return &protocol.AgentMCPScopePolicy{
			DeniedScopes: mcpscope.AllAtomicScopes(),
		}
	}
	return pol
}

// Config stores local graft-agent settings and sandbox ceilings.
// graft-console can never escalate beyond values configured here.
type Config struct {
	NodeLabels              map[string]string         `json:"node_labels,omitempty"`
	AutoUpdate              *AutoUpdateConfig         `json:"auto_update,omitempty"`
	RemoteConfigMaxAutoTier *int                      `json:"remote_config_max_auto_tier,omitempty"`
	AllowRemoteView         *bool                     `json:"allow_remote_view,omitempty"`
	Plugins                 map[string]PluginConfig   `json:"plugins,omitempty"`
	ConsoleURL              string                    `json:"console_url"`
	TokenFile               string                    `json:"token_file,omitempty"`
	AgentID                 string                    `json:"agent_id,omitempty"`
	GlobalRulesPath         string                    `json:"global_rules_path,omitempty"`
	DataDir                 string                    `json:"data_dir,omitempty"`
	AgentName               string                    `json:"agent_name"`
	MaxMode                 string                    `json:"max_mode"`
	AllowedCommands         []string                  `json:"allowed_commands,omitempty"`
	Permissions             []PermissionRule          `json:"permissions,omitempty"`
	AllowedRoots            []string                  `json:"allowed_roots,omitempty"`
	SharedMirrorRoots       []string                  `json:"shared_mirror_roots,omitempty"`
	Labels                  []string                  `json:"labels,omitempty"`
	Projects                []ProjectConfig           `json:"projects,omitempty"`
	CommandProfiles         []string                  `json:"command_profiles,omitempty"`
	CustomCommands          []tools.CustomCommandSpec `json:"custom_commands,omitempty"`
	Capabilities            CapabilitiesConfig        `json:"capabilities"`
	Logging                 LoggingConfig             `json:"logging"`
	Resources               ResourceConfig            `json:"resources"`
	MaxExecConcurrency      int                       `json:"max_exec_concurrency,omitempty"`
	MaxCallConcurrency      int                       `json:"max_call_concurrency,omitempty"`
	AutoStart               bool                      `json:"auto_start,omitempty"`
	AllowSystemPkgInstall   bool                      `json:"allow_system_pkg_install,omitempty"`
	AllowUnsandboxed        bool                      `json:"allow_unsandboxed_exec,omitempty"`
}

// DefaultConfigDir returns the OS-appropriate config directory for graft-agent.
func DefaultConfigDir() string {
	if runtime.GOOS == "windows" {
		if base := strings.TrimSpace(os.Getenv("APPDATA")); base != "" {
			return filepath.Join(base, "graft-agent")
		}
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "graft-agent")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".graft-agent"
	}
	return filepath.Join(home, ".graft-agent")
}

// DefaultConfigPath returns the default path to agent.json.
func DefaultConfigPath() string {
	return filepath.Join(DefaultConfigDir(), "agent.json")
}

// DefaultDataDir returns the default workspace/state directory for graft-agent.
func DefaultDataDir() string {
	if runtime.GOOS == "windows" {
		if base := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); base != "" {
			return filepath.Join(base, "graft-agent")
		}
	}
	return filepath.Join(DefaultConfigDir(), "data")
}

// DefaultLogsDir returns the local directory storing operation history and agent logs.
func DefaultLogsDir(cfg Config) string {
	dataDir := strings.TrimSpace(cfg.DataDir)
	if dataDir == "" {
		dataDir = DefaultDataDir()
	}
	return filepath.Join(dataDir, "logs")
}

// Concurrency defaults and bounds for inbound MCP calls vs local sandbox execution slots.
const (
	DefaultMaxExecConcurrency = 4
	MinMaxCallConcurrency     = 8
	MaxMaxCallConcurrency     = 128
	defaultMinCallConcurrency = 16
	defaultCallQueueDepth     = 16
	defaultCallQueueWait      = 2 * time.Second
)

// EffectiveMaxCallConcurrency returns the effective inbound MCP tool-call concurrency limit.
// When MaxCallConcurrency is 0 (auto), it derives max(16, MaxExecConcurrency*4) so lightweight
// read-only calls and task_status polls are not starved when execSem slots are saturated.
func (c Config) EffectiveMaxCallConcurrency() int {
	execSlots := c.MaxExecConcurrency
	if execSlots <= 0 {
		execSlots = DefaultMaxExecConcurrency
	}
	if c.MaxCallConcurrency > 0 {
		return max(c.MaxCallConcurrency, execSlots)
	}
	return max(defaultMinCallConcurrency, execSlots*4)
}

// DefaultConfig builds conservative defaults for a new local graft-agent.
func DefaultConfig() Config {
	host, _ := os.Hostname()
	host = strings.TrimSpace(host)
	if host == "" {
		host = runtime.GOOS + "-agent"
	}
	autoCleanupMerged := true
	return Config{
		AgentName:          host,
		DataDir:            DefaultDataDir(),
		MaxMode:            "exec",
		MaxExecConcurrency: DefaultMaxExecConcurrency,
		Resources: ResourceConfig{
			MaxMemoryMB:           2048,
			TmpfsMB:               DefaultTmpfsMB,
			MaxDiskGB:             20,
			CommandTimeoutSeconds: 120,
			MaxWorkspaces:         DefaultMaxWorkspaces,
			MaxWorkdirs:           DefaultMaxWorkdirs,
			WorkspaceTTLHours:     DefaultWorkspaceTTLHours,
			WorkspaceIdleTTLHours: DefaultWorkspaceIdleTTLHours,
			AutoGCIntervalMinutes: DefaultAutoGCIntervalMinutes,
			LRUActiveGraceMinutes: DefaultLRUActiveGraceMinutes,
			AutoCleanupMergedPR:   &autoCleanupMerged,
		},
		Logging: LoggingConfig{
			RetentionDays: DefaultLogRetentionDays,
			MaxFileMB:     10,
			PayloadMode:   "preview",
			Level:         "info",
		},
		Capabilities: CapabilitiesConfig{
			AgentCapabilities: protocol.AgentCapabilities{
				AllowFork:        true,
				AllowGitHub:      true,
				AllowGitHubRead:  true,
				AllowGitHubWrite: true,
				AllowInitEnv:     false,
				AllowSSH:         true,
				AllowColab:       true,
				AllowFleet:       true,
			},
		},
		TokenFile: filepath.Join(DefaultConfigDir(), "agent.token"),
	}
}

// EffectiveRemoteConfigMaxAutoTier returns the configured max auto-apply risk tier.
// Defaults to 1 (monotonic tightening only) when omitted; explicit 0 enforces manual-only mode.
func (c Config) EffectiveRemoteConfigMaxAutoTier() int {
	if c.RemoteConfigMaxAutoTier == nil {
		return 1
	}
	return *c.RemoteConfigMaxAutoTier
}

// RemoteViewEnabled reports whether direct P2P WebRTC viewing of redacted local audit records is enabled.
// Defaults to true when omitted so the paired device owner can inspect records without server storage.
func (c Config) RemoteViewEnabled() bool {
	return c.AllowRemoteView == nil || *c.AllowRemoteView
}

// EffectiveAutoUpdate returns normalized auto-update settings with default-on values applied
// (mode="apply", track="stable", check_interval_hours=6).
func (c Config) EffectiveAutoUpdate() AutoUpdateConfig {
	out := AutoUpdateConfig{
		Mode:               "apply",
		Track:              "stable",
		CheckIntervalHours: 6,
	}
	if c.AutoUpdate != nil {
		if m := strings.ToLower(strings.TrimSpace(c.AutoUpdate.Mode)); m != "" {
			out.Mode = m
		}
		if t := strings.ToLower(strings.TrimSpace(c.AutoUpdate.Track)); t != "" {
			out.Track = t
		}
		out.ManifestURL = strings.TrimSpace(c.AutoUpdate.ManifestURL)
		if c.AutoUpdate.CheckIntervalHours > 0 {
			out.CheckIntervalHours = c.AutoUpdate.CheckIntervalHours
		}
		out.MaintenanceWindow = strings.TrimSpace(c.AutoUpdate.MaintenanceWindow)
		out.AllowPrerelease = c.AutoUpdate.AllowPrerelease
	}
	if out.Track == "canary" {
		out.AllowPrerelease = true
	}
	return out
}

// ResolveAutoUpdateMode applies GRAFT_AUTO_UPDATE env override over config defaults.
func ResolveAutoUpdateMode(cfg Config, fallback string) string {
	if env := strings.ToLower(strings.TrimSpace(os.Getenv("GRAFT_AUTO_UPDATE"))); env != "" {
		switch env {
		case "apply", "notify", "off":
			return env
		}
	}
	if cfg.AutoUpdate != nil {
		if m := strings.ToLower(strings.TrimSpace(cfg.AutoUpdate.Mode)); m != "" {
			return m
		}
	}
	if fb := strings.ToLower(strings.TrimSpace(fallback)); fb != "" {
		return fb
	}
	return "apply"
}

// LoadConfig reads agent.json from path, returning DefaultConfig if absent.
func LoadConfig(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultConfigPath()
	}
	raw, err := atomicfile.ReadFileNoFollow(path, 2<<20)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultConfig(), nil
		}
		return Config{}, fmt.Errorf("agent: read config %q: %w", path, err)
	}
	// Strip UTF-8 BOM written by Windows PowerShell 5.1 / Notepad so agent.json parses cleanly.
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	cfg := DefaultConfig()
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("agent: parse config %q: %w", path, err)
	}
	if cfg.DataDir == "" {
		cfg.DataDir = DefaultDataDir()
	}
	if cfg.TokenFile == "" {
		cfg.TokenFile = filepath.Join(filepath.Dir(path), "agent.token")
	}
	if cfg.MaxMode == "" {
		cfg.MaxMode = "exec"
	}
	if cfg.MaxExecConcurrency == 0 {
		cfg.MaxExecConcurrency = DefaultMaxExecConcurrency
	}
	if cfg.Resources.MaxMemoryMB <= 0 {
		cfg.Resources.MaxMemoryMB = 2048
	}
	if cfg.Resources.TmpfsMB > 0 && cfg.Resources.TmpfsMB < MinLegacyTmpfsMB {
		// Lift legacy undersized tmpfs_mb values (e.g. 512/1024 from older configs) to 10 GiB
		// so Go/Node/Rust/Bazel builds do not hit ENOSPC under /tmp. Preserve 0 (auto) and >= 2048.
		cfg.Resources.TmpfsMB = DefaultTmpfsMB
	}
	if cfg.Resources.CommandTimeoutSeconds <= 0 {
		cfg.Resources.CommandTimeoutSeconds = 120
	}
	if cfg.Resources.MaxDiskGB <= 0 {
		cfg.Resources.MaxDiskGB = 20
	}
	if cfg.Resources.MaxWorkspaces == 0 {
		cfg.Resources.MaxWorkspaces = DefaultMaxWorkspaces
	}
	if cfg.Resources.MaxWorkdirs == 0 {
		cfg.Resources.MaxWorkdirs = DefaultMaxWorkdirs
	}
	if cfg.Resources.WorkspaceTTLHours == 0 {
		cfg.Resources.WorkspaceTTLHours = DefaultWorkspaceTTLHours
	}
	if cfg.Resources.WorkspaceIdleTTLHours == 0 {
		cfg.Resources.WorkspaceIdleTTLHours = DefaultWorkspaceIdleTTLHours
	}
	if cfg.Resources.AutoGCIntervalMinutes == 0 {
		cfg.Resources.AutoGCIntervalMinutes = DefaultAutoGCIntervalMinutes
	}
	if cfg.Resources.LRUActiveGraceMinutes == 0 {
		cfg.Resources.LRUActiveGraceMinutes = DefaultLRUActiveGraceMinutes
	}
	if cfg.Resources.AutoCleanupMergedPR == nil {
		defaultAuto := true
		cfg.Resources.AutoCleanupMergedPR = &defaultAuto
	}
	if cfg.Logging.RetentionDays <= 0 {
		cfg.Logging.RetentionDays = DefaultLogRetentionDays
	} else if cfg.Logging.RetentionDays > MaxLogRetentionDays {
		// Clamp legacy configs (>3d) on load so existing installations never fail startup.
		cfg.Logging.RetentionDays = MaxLogRetentionDays
	}
	if cfg.Logging.MaxFileMB <= 0 {
		cfg.Logging.MaxFileMB = 10
	}
	if strings.TrimSpace(cfg.Logging.PayloadMode) == "" {
		cfg.Logging.PayloadMode = "preview"
	}
	if strings.TrimSpace(cfg.Logging.Level) == "" {
		cfg.Logging.Level = "info"
	}
	return cfg, nil
}

// ValidateConfig checks resource bounds, permission mode, and AllowedRoots directory containment.
func ValidateConfig(cfg Config) error {
	switch strings.ToLower(strings.TrimSpace(cfg.MaxMode)) {
	case "read", "write", "exec":
	default:
		return fmt.Errorf("agent: invalid max_mode %q (expected read, write, or exec)", cfg.MaxMode)
	}
	if strings.TrimSpace(cfg.ConsoleURL) != "" {
		if _, err := protocol.ValidateConsoleURL(cfg.ConsoleURL); err != nil {
			return err
		}
	}
	if cfg.MaxExecConcurrency < 1 || cfg.MaxExecConcurrency > 32 {
		return fmt.Errorf("agent: max_exec_concurrency must be between 1 and 32 (got %d)", cfg.MaxExecConcurrency)
	}
	if cfg.MaxCallConcurrency != 0 {
		if cfg.MaxCallConcurrency < MinMaxCallConcurrency || cfg.MaxCallConcurrency > MaxMaxCallConcurrency {
			return fmt.Errorf("agent: max_call_concurrency must be 0 (auto) or between %d and %d (got %d)", MinMaxCallConcurrency, MaxMaxCallConcurrency, cfg.MaxCallConcurrency)
		}
		if cfg.MaxCallConcurrency < cfg.MaxExecConcurrency {
			return fmt.Errorf("agent: max_call_concurrency (%d) must be >= max_exec_concurrency (%d)", cfg.MaxCallConcurrency, cfg.MaxExecConcurrency)
		}
	}
	if cfg.RemoteConfigMaxAutoTier != nil && (*cfg.RemoteConfigMaxAutoTier < 0 || *cfg.RemoteConfigMaxAutoTier > 1) {
		return fmt.Errorf("agent: remote_config_max_auto_tier must be 0 or 1 (got %d)", *cfg.RemoteConfigMaxAutoTier)
	}
	if cfg.AutoUpdate != nil {
		switch strings.ToLower(strings.TrimSpace(cfg.AutoUpdate.Mode)) {
		case "", "apply", "notify", "off":
		default:
			return fmt.Errorf("agent: auto_update.mode must be apply, notify, or off (got %q)", cfg.AutoUpdate.Mode)
		}
		switch strings.ToLower(strings.TrimSpace(cfg.AutoUpdate.Track)) {
		case "", "stable", "canary":
		default:
			return fmt.Errorf("agent: auto_update.track must be stable or canary (got %q)", cfg.AutoUpdate.Track)
		}
		if rawURL := strings.TrimSpace(cfg.AutoUpdate.ManifestURL); rawURL != "" {
			if _, err := validateUpdateURL(rawURL, false); err != nil {
				return fmt.Errorf("agent: auto_update.manifest_url invalid: %w", err)
			}
		}
		if cfg.AutoUpdate.CheckIntervalHours != 0 && (cfg.AutoUpdate.CheckIntervalHours < 1 || cfg.AutoUpdate.CheckIntervalHours > 168) {
			return fmt.Errorf("agent: auto_update.check_interval_hours must be between 1 and 168 (got %d)", cfg.AutoUpdate.CheckIntervalHours)
		}
		if w := strings.TrimSpace(cfg.AutoUpdate.MaintenanceWindow); w != "" {
			if _, _, err := parseMaintenanceWindow(w); err != nil {
				return fmt.Errorf("agent: auto_update.maintenance_window invalid: %w", err)
			}
		}
	}
	if cfg.Resources.MaxMemoryMB < 128 || cfg.Resources.MaxMemoryMB > 1048576 {
		return fmt.Errorf("agent: resources.max_memory_mb must be between 128 and 1048576 (got %d)", cfg.Resources.MaxMemoryMB)
	}
	if cfg.Resources.TmpfsMB < 0 || cfg.Resources.TmpfsMB > 65536 {
		return fmt.Errorf("agent: resources.tmpfs_mb must be between 0 and 65536 (got %d)", cfg.Resources.TmpfsMB)
	}
	if cfg.Resources.MaxDiskGB < 1 || cfg.Resources.MaxDiskGB > 4096 {
		return fmt.Errorf("agent: resources.max_disk_gb must be between 1 and 4096 (got %d)", cfg.Resources.MaxDiskGB)
	}
	if cfg.Resources.CommandTimeoutSeconds < 5 || cfg.Resources.CommandTimeoutSeconds > 3600 {
		return fmt.Errorf("agent: resources.command_timeout_seconds must be between 5 and 3600 (got %d)", cfg.Resources.CommandTimeoutSeconds)
	}
	if cfg.Resources.MaxWorkspaces != 0 && (cfg.Resources.MaxWorkspaces < MinMaxWorkspaces || cfg.Resources.MaxWorkspaces > MaxAllowedWorkspaces) {
		return fmt.Errorf("agent: resources.max_workspaces must be between %d and %d (got %d)", MinMaxWorkspaces, MaxAllowedWorkspaces, cfg.Resources.MaxWorkspaces)
	}
	if cfg.Resources.MaxWorkdirs != 0 && (cfg.Resources.MaxWorkdirs < MinMaxWorkdirs || cfg.Resources.MaxWorkdirs > MaxAllowedWorkdirs) {
		return fmt.Errorf("agent: resources.max_workdirs must be between %d and %d (got %d)", MinMaxWorkdirs, MaxAllowedWorkdirs, cfg.Resources.MaxWorkdirs)
	}
	if cfg.Resources.WorkspaceTTLHours != 0 && (cfg.Resources.WorkspaceTTLHours < MinWorkspaceTTLHours || cfg.Resources.WorkspaceTTLHours > MaxWorkspaceTTLHours) {
		return fmt.Errorf("agent: resources.workspace_ttl_hours must be between %d and %d (got %d)", MinWorkspaceTTLHours, MaxWorkspaceTTLHours, cfg.Resources.WorkspaceTTLHours)
	}
	if cfg.Resources.WorkspaceIdleTTLHours != 0 && (cfg.Resources.WorkspaceIdleTTLHours < MinWorkspaceIdleTTLHours || cfg.Resources.WorkspaceIdleTTLHours > MaxWorkspaceIdleTTLHours) {
		return fmt.Errorf("agent: resources.workspace_idle_ttl_hours must be between %d and %d (got %d)", MinWorkspaceIdleTTLHours, MaxWorkspaceIdleTTLHours, cfg.Resources.WorkspaceIdleTTLHours)
	}
	if cfg.Resources.AutoGCIntervalMinutes != 0 && (cfg.Resources.AutoGCIntervalMinutes < MinAutoGCIntervalMinutes || cfg.Resources.AutoGCIntervalMinutes > MaxAutoGCIntervalMinutes) {
		return fmt.Errorf("agent: resources.auto_gc_interval_minutes must be between %d and %d (got %d)", MinAutoGCIntervalMinutes, MaxAutoGCIntervalMinutes, cfg.Resources.AutoGCIntervalMinutes)
	}
	if cfg.Resources.LRUActiveGraceMinutes != 0 && (cfg.Resources.LRUActiveGraceMinutes < MinLRUActiveGraceMinutes || cfg.Resources.LRUActiveGraceMinutes > MaxLRUActiveGraceMinutes) {
		return fmt.Errorf("agent: resources.lru_active_grace_minutes must be between %d and %d (got %d)", MinLRUActiveGraceMinutes, MaxLRUActiveGraceMinutes, cfg.Resources.LRUActiveGraceMinutes)
	}
	if cfg.Logging.RetentionDays != 0 && (cfg.Logging.RetentionDays < protocol.MinLogRetentionDays || cfg.Logging.RetentionDays > MaxLogRetentionDays) {
		return fmt.Errorf("agent: logging.retention_days must be between %d and %d (got %d)", protocol.MinLogRetentionDays, MaxLogRetentionDays, cfg.Logging.RetentionDays)
	}
	if cfg.Logging.MaxFileMB != 0 && (cfg.Logging.MaxFileMB < 1 || cfg.Logging.MaxFileMB > 100) {
		return fmt.Errorf("agent: logging.max_file_mb must be between 1 and 100 (got %d)", cfg.Logging.MaxFileMB)
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Logging.PayloadMode)) {
	case "", "metadata", "preview", "full":
	default:
		return fmt.Errorf("agent: logging.payload_mode must be metadata, preview, or full (got %q)", cfg.Logging.PayloadMode)
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Logging.Level)) {
	case "", "debug", "info", "warn", "warning", "error":
	default:
		return fmt.Errorf("agent: logging.level must be debug, info, warn, or error (got %q)", cfg.Logging.Level)
	}
	if strings.ContainsRune(cfg.TokenFile, '\x00') {
		return errors.New("agent: token_file contains NUL byte")
	}
	if strings.ContainsRune(cfg.DataDir, '\x00') {
		return errors.New("agent: data_dir contains NUL byte")
	}
	if strings.ContainsRune(cfg.GlobalRulesPath, '\x00') {
		return errors.New("agent: global_rules_path contains NUL byte")
	}
	for i, rawRoot := range cfg.AllowedRoots {
		if strings.ContainsRune(rawRoot, '\x00') {
			return fmt.Errorf("agent: allowed_roots[%d] contains NUL byte", i)
		}
		clean := filepath.Clean(strings.TrimSpace(rawRoot))
		if clean == "" || clean == "." || !filepath.IsAbs(clean) {
			return fmt.Errorf("agent: allowed_roots[%d] %q must be an absolute path", i, rawRoot)
		}
	}
	for i, rawRoot := range cfg.SharedMirrorRoots {
		if strings.ContainsRune(rawRoot, '\x00') {
			return fmt.Errorf("agent: shared_mirror_roots[%d] contains NUL byte", i)
		}
		clean := filepath.Clean(strings.TrimSpace(rawRoot))
		if clean == "" || clean == "." || !filepath.IsAbs(clean) {
			return fmt.Errorf("agent: shared_mirror_roots[%d] %q must be an absolute path", i, rawRoot)
		}
	}
	for i, rawCmd := range cfg.AllowedCommands {
		cmd := strings.TrimSpace(rawCmd)
		if cmd == "" || cmd != rawCmd {
			return fmt.Errorf("agent: allowed_commands[%d] must be non-empty without surrounding whitespace", i)
		}
		if strings.ContainsAny(cmd, `/\`) || strings.ContainsRune(cmd, '\x00') {
			return fmt.Errorf("agent: allowed_commands[%d] %q must be a bare binary name", i, rawCmd)
		}
		if IsUnsafeWindowsShim(cmd) {
			return fmt.Errorf("agent: allowed_commands[%d] %q uses unsafe Windows script shim", i, rawCmd)
		}
	}
	if err := tools.ValidateProfileIDs(cfg.CommandProfiles); err != nil {
		return fmt.Errorf("agent: %w", err)
	}
	if err := tools.ValidateCustomCommands(cfg.CustomCommands); err != nil {
		return fmt.Errorf("agent: %w", err)
	}
	if err := ValidatePermissionRules(cfg.Permissions); err != nil {
		return err
	}
	if len(cfg.Capabilities.AllowedMCPScopes) > 0 || len(cfg.Capabilities.DeniedMCPScopes) > 0 {
		if _, err := mcpscope.NormalizeAgentScopePolicy(&mcpscope.AgentScopePolicy{
			AllowedScopes: cfg.Capabilities.AllowedMCPScopes,
			DeniedScopes:  cfg.Capabilities.DeniedMCPScopes,
		}); err != nil {
			return fmt.Errorf("agent: capabilities mcp scopes invalid: %w", err)
		}
	}
	for id, pcfg := range cfg.Plugins {
		if err := ValidatePluginConfig(id, pcfg); err != nil {
			return err
		}
	}
	seenAliases := make(map[string]bool, len(cfg.Projects))
	for _, proj := range cfg.Projects {
		alias := strings.TrimSpace(proj.Alias)
		if alias == "" {
			return errors.New("agent: project alias is required")
		}
		if seenAliases[alias] {
			return fmt.Errorf("agent: duplicate project alias %q", alias)
		}
		seenAliases[alias] = true
		switch strings.ToLower(strings.TrimSpace(proj.DefaultMode)) {
		case "read", "write", "exec":
		default:
			return fmt.Errorf("agent: project %q invalid default_mode %q", alias, proj.DefaultMode)
		}
		switch strings.ToLower(strings.TrimSpace(proj.CheckoutStrategy)) {
		case "", "clone", "direct":
		default:
			return fmt.Errorf("agent: project %q invalid checkout_strategy %q", alias, proj.CheckoutStrategy)
		}
		if err := ValidatePathWithinAllowedRoots(proj.Path, cfg.AllowedRoots); err != nil {
			return fmt.Errorf("agent: project %q: %w", alias, err)
		}
	}
	if _, err := nodelabels.SanitizeUserLabels(cfg.NodeLabels); err != nil {
		return fmt.Errorf("agent: %w", err)
	}
	return nil
}

func evalSymlinksNearest(p string) (string, error) {
	cur := filepath.Clean(p)
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(p), nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

// ValidatePathWithinAllowedRoots enforces that path is absolute and lies within at least
// one entry in allowedRoots (when allowedRoots is non-empty), resolving symlinks so
// symlinks pointing outside allowedRoots cannot escape.
func ValidatePathWithinAllowedRoots(targetPath string, allowedRoots []string) error {
	if strings.ContainsRune(targetPath, '\x00') {
		return fmt.Errorf("path %q contains NUL byte", targetPath)
	}
	cleanTarget := filepath.Clean(strings.TrimSpace(targetPath))
	if cleanTarget == "" || cleanTarget == "." || !filepath.IsAbs(cleanTarget) {
		return fmt.Errorf("path %q must be an absolute directory path", targetPath)
	}
	if len(allowedRoots) == 0 {
		return nil
	}
	resolvedTarget, err := evalSymlinksNearest(cleanTarget)
	if err != nil {
		return fmt.Errorf("path %q cannot be resolved safely: %w", targetPath, err)
	}
	for _, rawRoot := range allowedRoots {
		if strings.ContainsRune(rawRoot, '\x00') {
			continue
		}
		root := filepath.Clean(strings.TrimSpace(rawRoot))
		if root == "" || !filepath.IsAbs(root) {
			continue
		}
		resolvedRoot, rErr := evalSymlinksNearest(root)
		if rErr != nil {
			continue
		}
		rel, err := filepath.Rel(resolvedRoot, resolvedTarget)
		if err != nil {
			continue
		}
		if rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..") {
			return nil
		}
	}
	return fmt.Errorf("path %q is outside configured allowed_roots", targetPath)
}

// SaveConfig atomically writes agent.json with 0600 permissions.
func SaveConfig(path string, cfg Config) error {
	if strings.TrimSpace(path) == "" {
		path = DefaultConfigPath()
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return atomicfile.WriteFile0600(path, raw)
}

// SaveToken persists the gagt1_* device credential with 0600 permissions.
func SaveToken(path, token string) error {
	tok := strings.TrimSpace(token)
	if !strings.HasPrefix(tok, protocol.AgentTokenPrefix) {
		return errors.New("agent: refusing to save malformed agent token")
	}
	return atomicfile.WriteFile0600(path, []byte(tok+"\n"))
}

// LoadToken reads the gagt1_* device credential from disk.
func LoadToken(path string) (string, error) {
	raw, err := atomicfile.ReadFileNoFollow(path, 4096)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(tok, protocol.AgentTokenPrefix) {
		return "", errors.New("agent: stored token is invalid")
	}
	return tok, nil
}

// DeleteToken removes the stored agent credential file.
func DeleteToken(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
