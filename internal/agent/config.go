// Package agent implements the cross-platform outbound graft-agent runtime:
// device pairing, SSE + POST tunnel to graft-console, local config/token storage,
// cancellation handling, and an adapter over internal/tools.Executor.
package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/atomicfile"
	"github.com/dervgen/graft-common/nodelabels"
)

// ProjectConfig registers a local repository exposed to graft-console strictly by alias.
type ProjectConfig struct {
	Alias            string `json:"alias"`
	Path             string `json:"path"`
	DefaultMode      string `json:"default_mode"`
	CheckoutStrategy string `json:"checkout_strategy,omitempty"` // "clone" (default) | "direct"
}

// ResourceConfig bounds memory, disk, and execution limits for local sandboxes.
type ResourceConfig struct {
	MaxMemoryMB           int `json:"max_memory_mb"`
	TmpfsMB               int `json:"tmpfs_mb"`
	MaxDiskGB             int `json:"max_disk_gb"`
	CommandTimeoutSeconds int `json:"command_timeout_seconds"`
}

// Default and maximum local retention days for session/operation/log records.
const (
	DefaultLogRetentionDays = protocol.DefaultLogRetentionDays
	MaxLogRetentionDays     = protocol.MaxLogRetentionDays
)

// LoggingConfig controls local-only operation history and structured log persistence.
type LoggingConfig struct {
	RetentionDays int    `json:"retention_days,omitempty"` // default 3 (1..3)
	MaxFileMB     int    `json:"max_file_mb,omitempty"`    // default 10 (1..100)
	PayloadMode   string `json:"payload_mode,omitempty"`   // "metadata" | "preview" (default) | "full"
	Level         string `json:"level,omitempty"`          // "debug" | "info" (default) | "warn" | "error"
}

// AutoUpdateConfig controls background signed self-updates for graft-agent.
// Auto-update is enabled by default ("apply") on daemon/service release builds and can be
// opted out locally via "notify", "off", or the GRAFT_AUTO_UPDATE environment variable.
type AutoUpdateConfig struct {
	Mode               string `json:"mode,omitempty"`                 // "apply" (default) | "notify" | "off"
	Track              string `json:"track,omitempty"`                // "stable" (default) | "canary"
	ManifestURL        string `json:"manifest_url,omitempty"`         // optional HTTPS override
	CheckIntervalHours int    `json:"check_interval_hours,omitempty"` // default 6 (1..168)
	MaintenanceWindow  string `json:"maintenance_window,omitempty"`   // optional local "HH:MM-HH:MM"
	AllowPrerelease    bool   `json:"allow_prerelease,omitempty"`     // stable defaults false; canary always allows
}

// Config stores local graft-agent settings and sandbox ceilings.
// graft-console can never escalate beyond values configured here.
type Config struct {
	ConsoleURL              string                     `json:"console_url"`
	AgentID                 string                     `json:"agent_id,omitempty"`
	AgentName               string                     `json:"agent_name"`
	DataDir                 string                     `json:"data_dir,omitempty"`
	MaxMode                 string                     `json:"max_mode"`
	AllowUnsandboxed        bool                       `json:"allow_unsandboxed_exec,omitempty"`
	AllowSystemPkgInstall   bool                       `json:"allow_system_pkg_install,omitempty"`
	AllowRemoteView         *bool                      `json:"allow_remote_view,omitempty"`
	MaxExecConcurrency      int                        `json:"max_exec_concurrency,omitempty"`
	RemoteConfigMaxAutoTier *int                       `json:"remote_config_max_auto_tier,omitempty"`
	AutoUpdate              *AutoUpdateConfig          `json:"auto_update,omitempty"`
	AutoStart               bool                       `json:"auto_start,omitempty"`
	Resources               ResourceConfig             `json:"resources"`
	Logging                 LoggingConfig              `json:"logging"`
	AllowedRoots            []string                   `json:"allowed_roots,omitempty"`
	Capabilities            protocol.AgentCapabilities `json:"capabilities"`
	AllowedCommands         []string                   `json:"allowed_commands,omitempty"`
	CommandProfiles         []string                   `json:"command_profiles,omitempty"`
	CustomCommands          []tools.CustomCommandSpec  `json:"custom_commands,omitempty"`
	Permissions             []PermissionRule           `json:"permissions,omitempty"`
	Plugins                 map[string]PluginConfig    `json:"plugins,omitempty"`
	GlobalRulesPath         string                     `json:"global_rules_path,omitempty"`
	Projects                []ProjectConfig            `json:"projects,omitempty"`
	Labels                  []string                   `json:"labels,omitempty"`
	NodeLabels              map[string]string          `json:"node_labels,omitempty"`
	TokenFile               string                     `json:"token_file,omitempty"`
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

// DefaultConfig builds conservative defaults for a new local graft-agent.
func DefaultConfig() Config {
	host, _ := os.Hostname()
	host = strings.TrimSpace(host)
	if host == "" {
		host = runtime.GOOS + "-agent"
	}
	return Config{
		AgentName:          host,
		DataDir:            DefaultDataDir(),
		MaxMode:            "exec",
		MaxExecConcurrency: 2,
		Resources: ResourceConfig{
			MaxMemoryMB:           2048,
			TmpfsMB:               512,
			MaxDiskGB:             20,
			CommandTimeoutSeconds: 120,
		},
		Logging: LoggingConfig{
			RetentionDays: DefaultLogRetentionDays,
			MaxFileMB:     10,
			PayloadMode:   "preview",
			Level:         "info",
		},
		Capabilities: protocol.AgentCapabilities{
			AllowFork:        true,
			AllowGitHub:      true,
			AllowGitHubRead:  true,
			AllowGitHubWrite: true,
			AllowInitEnv:     false,
			AllowSSH:         true,
			AllowColab:       true,
			AllowFleet:       true,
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
		cfg.MaxExecConcurrency = 2
	}
	if cfg.Resources.MaxMemoryMB <= 0 {
		cfg.Resources.MaxMemoryMB = 2048
	}
	if cfg.Resources.CommandTimeoutSeconds <= 0 {
		cfg.Resources.CommandTimeoutSeconds = 120
	}
	if cfg.Resources.MaxDiskGB <= 0 {
		cfg.Resources.MaxDiskGB = 20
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
