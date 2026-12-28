package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dervgen/graft-common/configspec"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/redact"
	solummcp "github.com/dervgen/solum/mcp"
)

const (
	defaultPluginTimeout   = 60 * time.Second
	defaultMaxToolsPerPlug = 32
	maxPluginLineBytes     = 4 * 1024 * 1024 // 4 MiB JSON-RPC line ceiling
	maxPluginRawImageBytes = 2 * 1024 * 1024 // 2 MiB raw image limit matching read_file(mode="image")
	maxPluginStderrBytes   = 8 * 1024
	maxPluginRPCFrames     = 128 // skip at most 128 interleaved notifications per RPC call

	// TransportStdio runs a managed local MCP stdio subprocess.
	TransportStdio = "stdio"
	// TransportAppBridge runs a local stdio bridge subprocess pointing at a local DCC/GUI loopback port.
	TransportAppBridge = "app_bridge"
	// TransportStreamableHTTP connects outbound to an HTTPS (or loopback HTTP) MCP Streamable HTTP endpoint.
	TransportStreamableHTTP = "streamable_http"
)

var (
	validPluginIDRe         = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,23}$`)
	validPluginRemoteToolRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)
	validEnvKeyRe           = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
)

// PluginBridgeConfig describes the local desktop application socket/API used by app_bridge plugins.
type PluginBridgeConfig struct {
	Protocol string `json:"protocol"`
	Host     string `json:"host,omitempty"`
	Path     string `json:"path,omitempty"`
	Port     int    `json:"port"`
}

// PluginConfig declares an optional MCP plugin managed by graft-agent.
// Plugins are opt-in (default disabled) and run with scrubbed environments or outbound HTTP guards.
type PluginConfig struct {
	ToolTierOverrides map[string]string   `json:"tool_tier_overrides,omitempty"`
	Config            map[string]any      `json:"config,omitempty"`
	Headers           map[string]string   `json:"headers,omitempty"`
	OAuth             *PluginOAuthConfig  `json:"oauth,omitempty"`
	SecretHeaderEnv   map[string]string   `json:"secret_header_env,omitempty"`
	Bridge            *PluginBridgeConfig `json:"bridge,omitempty"`
	SecretEnv         map[string]string   `json:"secret_env,omitempty"`
	Env               map[string]string   `json:"env,omitempty"`
	MaxTier           string              `json:"max_tier,omitempty"`
	Command           string              `json:"command,omitempty"`
	URL               string              `json:"url,omitempty"`
	AuthMode          string              `json:"auth_mode,omitempty"`
	Transport         string              `json:"transport,omitempty"`
	AllowedOrigins    []string            `json:"allowed_origins,omitempty"`
	AllowedCIDRs      []string            `json:"allowed_cidrs,omitempty"`
	ExcludeTools      []string            `json:"exclude_tools,omitempty"`
	IncludeTools      []string            `json:"include_tools,omitempty"`
	Args              []string            `json:"args,omitempty"`
	MaxTools          int                 `json:"max_tools,omitempty"`
	TimeoutSeconds    int                 `json:"timeout_seconds,omitempty"`
	Enabled           bool                `json:"enabled"`
	AllowCGNATMesh    bool                `json:"allow_cgnat_mesh,omitempty"`
}

// PluginToolDescriptor is the namespaced metadata surfaced to graft-connector.
type PluginToolDescriptor struct {
	InputSchema  map[string]any `json:"inputSchema,omitempty"`
	Name         string         `json:"name"`
	Plugin       string         `json:"plugin"`
	RemoteName   string         `json:"remote_name"`
	Description  string         `json:"description,omitempty"`
	RiskTier     string         `json:"risk_tier"`
	RequiredMode string         `json:"required_mode,omitempty"`
	ReadOnly     bool           `json:"read_only,omitempty"`
	Destructive  bool           `json:"destructive,omitempty"`
}

// NormalizePluginTransport normalizes empty or mixed-case transport values.
func NormalizePluginTransport(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", TransportStdio:
		return TransportStdio, nil
	case TransportAppBridge:
		return TransportAppBridge, nil
	case TransportStreamableHTTP, "http":
		return TransportStreamableHTTP, nil
	default:
		return "", fmt.Errorf("plugin_host: unsupported transport %q (expected stdio, app_bridge, or streamable_http)", raw)
	}
}

// ValidatePluginConfig validates one PluginConfig entry before persisting or launching.
func ValidatePluginConfig(id string, cfg PluginConfig) error {
	if err := ValidatePluginID(id); err != nil {
		return err
	}
	transport, err := NormalizePluginTransport(cfg.Transport)
	if err != nil {
		return fmt.Errorf("agent: plugins[%q]: %w", id, err)
	}
	if _, err := normalizeMaxTier(cfg.MaxTier); err != nil {
		return fmt.Errorf("agent: plugins[%q].max_tier %q must be A, B, or C", id, cfg.MaxTier)
	}
	if cfg.TimeoutSeconds != 0 && (cfg.TimeoutSeconds < 5 || cfg.TimeoutSeconds > 600) {
		return fmt.Errorf("agent: plugins[%q].timeout_seconds must be between 5 and 600 (got %d)", id, cfg.TimeoutSeconds)
	}
	if cfg.MaxTools != 0 && (cfg.MaxTools < 1 || cfg.MaxTools > protocol.MaxPluginToolsPerAgent) {
		return fmt.Errorf("agent: plugins[%q].max_tools must be between 1 and %d (got %d)", id, protocol.MaxPluginToolsPerAgent, cfg.MaxTools)
	}
	for pat, tier := range cfg.ToolTierOverrides {
		if strings.TrimSpace(pat) == "" {
			return fmt.Errorf("agent: plugins[%q].tool_tier_overrides contains empty pattern", id)
		}
		if _, err := normalizeMaxTier(tier); err != nil || strings.TrimSpace(tier) == "" {
			return fmt.Errorf("agent: plugins[%q].tool_tier_overrides[%q] %q must be A, B, or C", id, pat, tier)
		}
	}
	for k, v := range cfg.Env {
		if err := validatePluginEnvOverride(k, v); err != nil {
			return fmt.Errorf("agent: plugins[%q].env[%q]: %w", id, k, err)
		}
	}
	for childKey, hostKey := range cfg.SecretEnv {
		if err := validatePluginEnvOverride(childKey, ""); err != nil {
			return fmt.Errorf("agent: plugins[%q].secret_env[%q]: %w", id, childKey, err)
		}
		hk := strings.TrimSpace(hostKey)
		if !validEnvKeyRe.MatchString(hk) {
			return fmt.Errorf("agent: plugins[%q].secret_env[%q] invalid host env var name %q", id, childKey, hostKey)
		}
		if isProtectedPluginHostSecretEnvKey(hk) {
			return fmt.Errorf("agent: plugins[%q].secret_env[%q] host env var %q is protected", id, childKey, hostKey)
		}
	}
	for k, v := range cfg.Headers {
		if err := validateHeaderKV(k, v); err != nil {
			return fmt.Errorf("agent: plugins[%q].headers[%q]: %w", id, k, err)
		}
	}
	for hdr, hostKey := range cfg.SecretHeaderEnv {
		if err := validateHeaderKV(hdr, ""); err != nil {
			return fmt.Errorf("agent: plugins[%q].secret_header_env[%q]: %w", id, hdr, err)
		}
		hk := strings.TrimSpace(hostKey)
		if !validEnvKeyRe.MatchString(hk) {
			return fmt.Errorf("agent: plugins[%q].secret_header_env[%q] invalid host env var name %q", id, hdr, hostKey)
		}
		if isProtectedPluginHostSecretEnvKey(hk) {
			return fmt.Errorf("agent: plugins[%q].secret_header_env[%q] host env var %q is protected", id, hdr, hostKey)
		}
	}
	if cfg.Bridge != nil {
		if cfg.Bridge.Port < 1 || cfg.Bridge.Port > 65535 {
			return fmt.Errorf("agent: plugins[%q].bridge.port must be between 1 and 65535 (got %d)", id, cfg.Bridge.Port)
		}
		proto := strings.ToLower(strings.TrimSpace(cfg.Bridge.Protocol))
		if proto != "" && proto != "tcp" && proto != "http" {
			return fmt.Errorf("agent: plugins[%q].bridge.protocol %q must be tcp or http", id, cfg.Bridge.Protocol)
		}
		host := strings.TrimSpace(cfg.Bridge.Host)
		if host != "" && !isLoopbackHost(strings.Trim(strings.ToLower(host), "[]")) {
			return fmt.Errorf("agent: plugins[%q].bridge.host %q must be a loopback address", id, cfg.Bridge.Host)
		}
	}
	for i, arg := range cfg.Args {
		if strings.ContainsRune(arg, '\x00') {
			return fmt.Errorf("agent: plugins[%q].args[%d] contains NUL byte", id, i)
		}
	}
	if transport == TransportStreamableHTTP {
		if _, err := buildPluginNetguardPolicy(cfg.AllowCGNATMesh, cfg.AllowedCIDRs); err != nil {
			return fmt.Errorf("agent: plugins[%q]: %w", id, err)
		}
		if cfg.Enabled || strings.TrimSpace(cfg.URL) != "" {
			if _, err := ValidatePluginURL(cfg.URL, cfg.AllowedOrigins); err != nil {
				return fmt.Errorf("agent: plugins[%q]: %w", id, err)
			}
		}
	}
	authMode, err := NormalizePluginAuthMode(cfg.AuthMode)
	if err != nil {
		return fmt.Errorf("agent: plugins[%q]: %w", id, err)
	}
	if authMode == PluginAuthOAuth2 {
		if transport != TransportStreamableHTTP {
			return fmt.Errorf("agent: plugins[%q]: auth_mode=oauth2 requires transport=streamable_http", id)
		}
		if cfg.OAuth != nil {
			if strings.TrimSpace(cfg.OAuth.AuthServer) != "" {
				if _, err := ValidatePluginURL(cfg.OAuth.AuthServer, nil); err != nil {
					return fmt.Errorf("agent: plugins[%q].oauth.auth_server: %w", id, err)
				}
			}
			if strings.TrimSpace(cfg.OAuth.Resource) != "" {
				if _, err := ValidatePluginURL(cfg.OAuth.Resource, nil); err != nil {
					return fmt.Errorf("agent: plugins[%q].oauth.resource: %w", id, err)
				}
			}
		}
	}
	if transport == TransportStreamableHTTP {
		return nil
	}
	if cfg.Enabled && strings.TrimSpace(cfg.Command) == "" {
		return fmt.Errorf("agent: plugins[%q].command is required when enabled=true", id)
	}
	if strings.EqualFold(id, playwrightPluginID) && len(cfg.Config) > 0 {
		if err := ValidatePlaywrightPluginConfig(cfg.Config); err != nil {
			return fmt.Errorf("agent: plugins[%q]: %w", id, err)
		}
	}
	return nil
}

type boundedTailBuffer struct {
	buf bytes.Buffer
	max int
	mu  sync.Mutex
}

func (b *boundedTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max <= 0 {
		return len(p), nil
	}
	if len(p) >= b.max {
		b.buf.Reset()
		_, _ = b.buf.Write(p[len(p)-b.max:])
		return len(p), nil
	}
	if b.buf.Len()+len(p) > b.max {
		drop := b.buf.Len() + len(p) - b.max
		rem := append([]byte(nil), b.buf.Bytes()[drop:]...)
		b.buf.Reset()
		_, _ = b.buf.Write(rem)
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func (b *boundedTailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

type pluginProcess struct {
	stdin    io.WriteCloser
	redactor *redact.Redactor
	stdout   *bufio.Reader
	cmd      *exec.Cmd
	cancel   context.CancelFunc
	stderr   *boundedTailBuffer
	waitDone chan struct{}
	id       string
	cfg      PluginConfig
	timeout  time.Duration
	nextID   atomic.Int64
	rpcMu    sync.Mutex
	closed   atomic.Bool
}

type pluginSession struct {
	transport   pluginRPCTransport
	watchCancel context.CancelFunc
	id          string
	tools       []PluginToolDescriptor
	cfg         PluginConfig
	timeout     time.Duration
}

// PluginHost supervises local MCP stdio/app_bridge subprocesses and outbound Streamable HTTP
// endpoints under strict naming, environment scrubbing, risk-tier ceilings, output redaction,
// tool filtering, and image bounds.
type PluginHost struct {
	redactor   *redact.Redactor
	oauthStore *PluginOAuthStore
	deps       *DependencyTracker
	plugins    map[string]*pluginSession
	byTool     map[string]*pluginSession
	toolSpec   map[string]PluginToolDescriptor
	dataDir    string
	closeWG    sync.WaitGroup
	mu         sync.RWMutex
}

// NewPluginHost creates an empty PluginHost.
func NewPluginHost(redactor *redact.Redactor) *PluginHost {
	return &PluginHost{
		redactor: redactor,
		plugins:  make(map[string]*pluginSession),
		byTool:   make(map[string]*pluginSession),
		toolSpec: make(map[string]PluginToolDescriptor),
	}
}

// SetOAuthStore attaches a client-local encrypted OAuth token store for oauth2 plugins.
func (h *PluginHost) SetOAuthStore(store *PluginOAuthStore) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.oauthStore = store
	h.mu.Unlock()
}

// SetDependencyTracker attaches a DependencyTracker to report plugin:<id> auth_failed / ok transitions.
func (h *PluginHost) SetDependencyTracker(deps *DependencyTracker) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.deps = deps
	h.mu.Unlock()
}

// SetDataDir configures the agent DataDir used to materialize bundled plugin scripts (e.g. playwright).
func (h *PluginHost) SetDataDir(dataDir string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.dataDir = strings.TrimSpace(dataDir)
	h.mu.Unlock()
}

// ValidatePluginID validates safe plugin namespace identifiers.
func ValidatePluginID(id string) error {
	if !validPluginIDRe.MatchString(id) {
		return fmt.Errorf("plugin_host: invalid plugin id %q (expected ^[a-z0-9][a-z0-9_-]{1,23}$)", id)
	}
	return nil
}

func riskTierRank(tier string) int {
	switch strings.ToUpper(strings.TrimSpace(tier)) {
	case "A":
		return 1
	case "B":
		return 2
	case "C":
		return 3
	default:
		return 3 // fail-closed: unknown tier treated as highest risk
	}
}

func normalizeMaxTier(raw string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "":
		return "B", nil
	case "A":
		return "A", nil
	case "B":
		return "B", nil
	case "C":
		return "C", nil
	default:
		return "", fmt.Errorf("plugin_host: invalid max_tier %q (expected A, B, or C)", raw)
	}
}

var allowedPluginEnvKeys = []string{
	"PATH", "PATHEXT", "HOME", "USERPROFILE", "TMP", "TEMP", "TMPDIR",
	"SYSTEMROOT", "WINDIR", "COMSPEC", "LOCALAPPDATA", "APPDATA",
	"XDG_CACHE_HOME", "XDG_RUNTIME_DIR", "DISPLAY", "WAYLAND_DISPLAY",
}

// ScrubbedPluginEnv constructs a minimal child environment block that strips
// cloud credentials, Git tokens, LLM API keys, and graft-agent device tokens.
func ScrubbedPluginEnv(base []string, pluginID string, cfg map[string]any) []string {
	out := make([]string, 0, len(allowedPluginEnvKeys)+3)
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if slices.Contains(allowedPluginEnvKeys, strings.ToUpper(strings.TrimSpace(k))) {
			out = append(out, kv)
		}
	}
	out = append(out, "GRAFT_PLUGIN_ID="+pluginID)
	if len(cfg) > 0 {
		if raw, err := json.Marshal(cfg); err == nil {
			out = append(out, "GRAFT_PLUGIN_CONFIG="+string(raw))
		}
	}
	return out
}

// isProtectedPluginHostSecretEnvKey delegates to configspec.IsProtectedEnvKey while
// permitting the documented opt-in GRAFT_SECRET_* namespace (e.g. GRAFT_SECRET_PG_DSN).
func isProtectedPluginHostSecretEnvKey(hostKey string) bool {
	k := strings.ToUpper(strings.TrimSpace(hostKey))
	if strings.HasPrefix(k, "GRAFT_SECRET_") && len(k) > len("GRAFT_SECRET_") {
		return false
	}
	return configspec.IsProtectedEnvKey(k)
}

func validatePluginEnvOverride(key, val string) error {
	k := strings.TrimSpace(key)
	if !validEnvKeyRe.MatchString(k) {
		return fmt.Errorf("invalid env var name %q", key)
	}
	if configspec.IsProtectedEnvKey(k) {
		return fmt.Errorf("env var %q is protected and cannot be overridden", key)
	}
	if strings.ContainsRune(val, '\x00') {
		return fmt.Errorf("env var %q value contains NUL byte", key)
	}
	return nil
}

// BuildPluginEnv constructs the child environment block from ScrubbedPluginEnv plus validated
// non-secret cfg.Env overrides and opt-in host-referenced cfg.SecretEnv values.
// Secret values >= 8 bytes are automatically registered with redactor.
func BuildPluginEnv(base []string, pluginID string, cfg PluginConfig, redactor *redact.Redactor) ([]string, error) {
	out := ScrubbedPluginEnv(base, pluginID, cfg.Config)
	keys := make([]string, 0, len(cfg.Env))
	for k := range cfg.Env {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		v := cfg.Env[k]
		if err := validatePluginEnvOverride(k, v); err != nil {
			return nil, err
		}
		out = append(out, strings.TrimSpace(k)+"="+v)
	}
	secretKeys := make([]string, 0, len(cfg.SecretEnv))
	for k := range cfg.SecretEnv {
		secretKeys = append(secretKeys, k)
	}
	slices.Sort(secretKeys)
	for _, childKey := range secretKeys {
		hostKey := strings.TrimSpace(cfg.SecretEnv[childKey])
		if err := validatePluginEnvOverride(childKey, ""); err != nil {
			return nil, err
		}
		if !validEnvKeyRe.MatchString(hostKey) {
			return nil, fmt.Errorf("invalid secret_env host variable %q", hostKey)
		}
		if isProtectedPluginHostSecretEnvKey(hostKey) {
			return nil, fmt.Errorf("secret_env host variable %q is protected and cannot be exported to plugins", hostKey)
		}
		val, ok := os.LookupEnv(hostKey)
		if !ok || strings.TrimSpace(val) == "" {
			return nil, fmt.Errorf("required host env var %q for plugin %q secret_env[%q] is not set", hostKey, pluginID, childKey)
		}
		if strings.ContainsRune(val, '\x00') {
			return nil, fmt.Errorf("host env var %q contains NUL byte", hostKey)
		}
		if redactor != nil && len(val) >= 8 {
			redactor.RegisterSecret(val)
		}
		out = append(out, strings.TrimSpace(childKey)+"="+val)
	}
	return out, nil
}

// NormalizeRemoteToolName maps any MCP tool name into ^[a-z0-9][a-z0-9_-]{0,47}$ while preserving
// uniqueness across collisions (truncating + appending a 6-hex-char SHA-256 suffix when needed).
func NormalizeRemoteToolName(remote string, used map[string]bool) string {
	trimmed := strings.TrimSpace(remote)
	if validPluginRemoteToolRe.MatchString(trimmed) && !used[trimmed] {
		used[trimmed] = true
		return trimmed
	}
	var b strings.Builder
	prevUnderscore := false
	for _, r := range strings.ToLower(trimmed) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
			prevUnderscore = false
		} else if !prevUnderscore && b.Len() > 0 {
			b.WriteByte('_')
			prevUnderscore = true
		}
	}
	norm := strings.Trim(b.String(), "_-")
	if norm == "" {
		norm = "tool"
	}
	if len(norm) <= 48 && validPluginRemoteToolRe.MatchString(norm) && !used[norm] {
		used[norm] = true
		return norm
	}
	sum := sha256.Sum256([]byte(trimmed))
	suffix := "_" + hex.EncodeToString(sum[:3])
	base := norm
	if len(base) > 48-len(suffix) {
		base = strings.TrimRight(base[:48-len(suffix)], "_-")
	}
	if base == "" {
		base = "tool"
	}
	cand := base + suffix
	for i := 1; used[cand]; i++ {
		altSuffix := fmt.Sprintf("_%s%d", hex.EncodeToString(sum[:2]), i)
		prefix := norm
		if len(prefix) > 48-len(altSuffix) {
			prefix = strings.TrimRight(prefix[:48-len(altSuffix)], "_-")
		}
		if prefix == "" {
			prefix = "tool"
		}
		cand = prefix + altSuffix
	}
	used[cand] = true
	return cand
}

func matchesAnyWildcard(patterns []string, values ...string) bool {
	for _, p := range patterns {
		pat := strings.ToLower(strings.TrimSpace(p))
		if pat == "" {
			continue
		}
		for _, v := range values {
			if wildcardMatch(pat, strings.ToLower(strings.TrimSpace(v))) {
				return true
			}
		}
	}
	return false
}

func shouldExposePluginTool(remoteName, normName string, include, exclude []string) bool {
	if len(exclude) > 0 && matchesAnyWildcard(exclude, remoteName, normName) {
		return false
	}
	if len(include) > 0 && !matchesAnyWildcard(include, remoteName, normName) {
		return false
	}
	return true
}

func applyToolTierOverrides(remoteName, normName, baseTier string, overrides map[string]string) string {
	tier := protocol.NormalizePluginRiskTier(baseTier)
	if len(overrides) == 0 {
		return tier
	}
	patterns := make([]string, 0, len(overrides))
	for k := range overrides {
		patterns = append(patterns, k)
	}
	slices.Sort(patterns)
	for _, pat := range patterns {
		if matchesAnyWildcard([]string{pat}, remoteName, normName) {
			ov := protocol.NormalizePluginRiskTier(overrides[pat])
			// Monotonic clamping: overrides may raise risk tier, never lower it.
			if riskTierRank(ov) > riskTierRank(tier) {
				tier = ov
			}
		}
	}
	return tier
}

// resolvePluginExecutable resolves cmdName on PATH, preferring the currently running
// graft-agent executable when a bundled preset invokes "graft-agent" or "graft-agent.exe".
func resolvePluginExecutable(cmdName string) (string, error) {
	lower := strings.ToLower(strings.TrimSpace(cmdName))
	if lower == "graft-agent" || lower == "graft-agent.exe" {
		if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
			base := strings.ToLower(filepath.Base(exe))
			if strings.HasPrefix(base, "graft-agent") && !IsUnsafeWindowsShim(exe) {
				return exe, nil
			}
		}
	}
	return exec.LookPath(cmdName)
}

// Start launches an enabled MCP plugin (stdio, app_bridge, or streamable_http), runs
// initialize + tools/list, and registers its namespaced ext_<id>_<tool> descriptors.
func (h *PluginHost) Start(ctx context.Context, id string, cfg PluginConfig) ([]PluginToolDescriptor, error) {
	return h.startWithExtraEnv(ctx, id, cfg, nil)
}

func (h *PluginHost) startWithExtraEnv(ctx context.Context, id string, cfg PluginConfig, extraEnv []string) ([]PluginToolDescriptor, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if err := ValidatePluginConfig(id, cfg); err != nil {
		return nil, err
	}
	transportKind, err := NormalizePluginTransport(cfg.Transport)
	if err != nil {
		return nil, err
	}
	timeout := defaultPluginTimeout
	if cfg.TimeoutSeconds > 0 {
		timeout = time.Duration(cfg.TimeoutSeconds) * time.Second
	}
	normTier, err := normalizeMaxTier(cfg.MaxTier)
	if err != nil {
		return nil, err
	}
	cfg.MaxTier = normTier
	cfg.Transport = transportKind

	var tr pluginRPCTransport
	if transportKind == TransportStreamableHTTP {
		h.mu.RLock()
		oauthStore := h.oauthStore
		deps := h.deps
		h.mu.RUnlock()
		hc, hErr := newPluginHTTPClient(id, cfg, timeout, h.redactor, oauthStore, deps)
		if hErr != nil {
			return nil, hErr
		}
		tr = hc
	} else {
		h.mu.RLock()
		dataDir := h.dataDir
		h.mu.RUnlock()
		resolvedCfg, bErr := ResolveBundledPlaywrightConfig(id, cfg, dataDir)
		if bErr != nil {
			return nil, fmt.Errorf("plugin_host: %w", bErr)
		}
		cfg = resolvedCfg
		cmdName := strings.TrimSpace(cfg.Command)
		if IsUnsafeWindowsShim(cmdName) {
			return nil, fmt.Errorf("plugin_host: plugin %q command %q uses unsafe Windows script shim", id, cmdName)
		}
		resolvedCmd, lookErr := resolvePluginExecutable(cmdName)
		if lookErr != nil {
			return nil, fmt.Errorf("plugin_host: plugin %q command %q not found: %w", id, cmdName, lookErr)
		}
		if IsUnsafeWindowsShim(resolvedCmd) {
			return nil, fmt.Errorf("plugin_host: plugin %q command %q resolved to unsafe Windows script shim %q", id, cmdName, resolvedCmd)
		}
		env, envErr := BuildPluginEnv(os.Environ(), id, cfg, h.redactor)
		if envErr != nil {
			return nil, fmt.Errorf("plugin_host: %w", envErr)
		}
		procCtx, procCancel := context.WithCancel(context.Background())
		cmd := exec.CommandContext(procCtx, resolvedCmd, cfg.Args...)
		env = append(env, extraEnv...)
		cmd.Env = env
		workspace.ConfigureCommandCancellation(cmd, 3*time.Second)
		stdin, sErr := cmd.StdinPipe()
		if sErr != nil {
			procCancel()
			return nil, fmt.Errorf("plugin_host: %s stdin pipe: %w", id, sErr)
		}
		stdout, oErr := cmd.StdoutPipe()
		if oErr != nil {
			procCancel()
			_ = stdin.Close()
			return nil, fmt.Errorf("plugin_host: %s stdout pipe: %w", id, oErr)
		}
		stderrBuf := &boundedTailBuffer{max: maxPluginStderrBytes}
		cmd.Stderr = stderrBuf
		if err := cmd.Start(); err != nil {
			procCancel()
			_ = stdin.Close()
			_ = stdout.Close()
			return nil, fmt.Errorf("plugin_host: start %s: %w", id, err)
		}
		proc := &pluginProcess{
			id:       id,
			cfg:      cfg,
			timeout:  timeout,
			cmd:      cmd,
			cancel:   procCancel,
			stdin:    stdin,
			stdout:   bufio.NewReaderSize(stdout, 64*1024),
			stderr:   stderrBuf,
			redactor: h.redactor,
			waitDone: make(chan struct{}),
		}
		go func() {
			defer close(proc.waitDone)
			_ = cmd.Wait()
		}()
		tr = proc
	}

	initCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if _, err := tr.rpcCall(initCtx, "initialize", map[string]any{
		"protocolVersion": pluginProtocolVersion,
		"clientInfo":      map[string]any{"name": "graft-agent", "version": protocol.ProtocolVersion},
		"capabilities":    map[string]any{},
	}); err != nil {
		detail := tr.stderrTail()
		_ = tr.close()
		if detail != "" {
			return nil, fmt.Errorf("plugin_host: %s initialize failed: %w (stderr: %s)", id, err, detail)
		}
		return nil, fmt.Errorf("plugin_host: %s initialize failed: %w", id, err)
	}
	_ = tr.rpcNotify("notifications/initialized", map[string]any{})

	descs, err := h.fetchAndFilterTools(initCtx, id, cfg, tr)
	if err != nil {
		detail := tr.stderrTail()
		_ = tr.close()
		if detail != "" {
			return nil, fmt.Errorf("%w (stderr: %s)", err, detail)
		}
		return nil, err
	}
	sess := &pluginSession{
		id:        id,
		cfg:       cfg,
		timeout:   timeout,
		transport: tr,
		tools:     descs,
	}

	if hc, ok := tr.(*pluginHTTPClient); ok {
		watchCtx, watchCancel := context.WithCancel(context.Background())
		sess.watchCancel = watchCancel
		h.closeWG.Add(1)
		go func() {
			defer h.closeWG.Done()
			maxTools := cfg.MaxTools
			if maxTools <= 0 {
				maxTools = defaultMaxToolsPerPlug
			}
			_ = hc.WatchListChanged(watchCtx, maxTools, func(updated []solummcp.Tool) {
				h.applyUpdatedRemoteTools(sess, updated)
			})
		}()
	}

	h.mu.Lock()
	if old, exists := h.plugins[id]; exists {
		h.unregisterLocked(id)
		if old.watchCancel != nil {
			old.watchCancel()
		}
		h.closeWG.Add(1)
		go func(oldSess *pluginSession) {
			defer h.closeWG.Done()
			_ = oldSess.transport.close()
		}(old)
	}
	h.plugins[id] = sess
	for _, d := range descs {
		h.byTool[d.Name] = sess
		h.toolSpec[d.Name] = d
	}
	h.mu.Unlock()
	return slices.Clone(descs), nil
}

func (h *PluginHost) applyUpdatedRemoteTools(sess *pluginSession, updated []solummcp.Tool) {
	if sess == nil || len(updated) == 0 {
		return
	}
	payload, err := json.Marshal(map[string]any{"tools": updated})
	if err != nil {
		return
	}
	descs, err := h.filterToolsFromRaw(sess.id, sess.cfg, payload)
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if cur, ok := h.plugins[sess.id]; !ok || cur != sess {
		return
	}
	h.unregisterLocked(sess.id)
	sess.tools = descs
	h.plugins[sess.id] = sess
	for _, d := range descs {
		h.byTool[d.Name] = sess
		h.toolSpec[d.Name] = d
	}
}

func (h *PluginHost) fetchAndFilterTools(ctx context.Context, id string, cfg PluginConfig, tr pluginRPCTransport) ([]PluginToolDescriptor, error) {
	rawTools, err := tr.rpcCall(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, fmt.Errorf("plugin_host: %s tools/list failed: %w", id, err)
	}
	return h.filterToolsFromRaw(id, cfg, rawTools)
}

func (h *PluginHost) filterToolsFromRaw(id string, cfg PluginConfig, rawTools json.RawMessage) ([]PluginToolDescriptor, error) {
	var listResp struct {
		Tools []struct {
			Annotations struct {
				DestructiveHint *bool `json:"destructiveHint"`
				ReadOnlyHint    *bool `json:"readOnlyHint"`
			} `json:"annotations"`
			InputSchema map[string]any `json:"inputSchema"`
			Name        string         `json:"name"`
			Description string         `json:"description"`
			RiskTier    string         `json:"riskTier"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(rawTools, &listResp); err != nil {
		return nil, fmt.Errorf("plugin_host: %s decode tools/list: %w", id, err)
	}

	maxTools := cfg.MaxTools
	if maxTools <= 0 {
		maxTools = defaultMaxToolsPerPlug
	}
	if maxTools > protocol.MaxPluginToolsPerAgent {
		maxTools = protocol.MaxPluginToolsPerAgent
	}

	seenRemote := make(map[string]bool, len(listResp.Tools))
	usedNorm := make(map[string]bool, len(listResp.Tools))
	descs := make([]PluginToolDescriptor, 0, min(len(listResp.Tools), maxTools))
	for _, t := range listResp.Tools {
		if len(descs) >= maxTools {
			break
		}
		remoteName := strings.TrimSpace(t.Name)
		if remoteName == "" || seenRemote[remoteName] {
			continue
		}
		seenRemote[remoteName] = true
		normName := NormalizeRemoteToolName(remoteName, usedNorm)
		if !shouldExposePluginTool(remoteName, normName, cfg.IncludeTools, cfg.ExcludeTools) {
			continue
		}
		destructive := t.Annotations.DestructiveHint != nil && *t.Annotations.DestructiveHint
		readOnly := t.Annotations.ReadOnlyHint != nil && *t.Annotations.ReadOnlyHint
		tier := strings.ToUpper(strings.TrimSpace(t.RiskTier))
		if tier == "" {
			if destructive {
				tier = "C"
			} else if readOnly {
				tier = "A"
			} else {
				tier = "B"
			}
		} else {
			tier = protocol.NormalizePluginRiskTier(tier)
		}
		if destructive {
			tier = "C"
			readOnly = false
		}
		tier = applyToolTierOverrides(remoteName, normName, tier, cfg.ToolTierOverrides)
		if tier == "C" {
			readOnly = false
		}
		// Monotonic clamping: refuse to expose plugin tools above the user's local max_tier.
		if riskTierRank(tier) > riskTierRank(cfg.MaxTier) {
			continue
		}
		desc := t.Description
		if h.redactor != nil {
			desc = h.redactor.RedactString(desc)
		}
		desc = protocol.StripANSI(desc)
		reqMode := protocol.DefaultPluginRequiredMode(tier, readOnly)
		nsName := "ext_" + id + "_" + normName
		descs = append(descs, PluginToolDescriptor{
			Name:         nsName,
			Plugin:       id,
			RemoteName:   remoteName,
			Description:  desc,
			RiskTier:     tier,
			RequiredMode: reqMode,
			ReadOnly:     readOnly,
			Destructive:  destructive,
			InputSchema:  t.InputSchema,
		})
	}
	return descs, nil
}

func (h *PluginHost) unregisterLocked(id string) {
	delete(h.plugins, id)
	for toolName, p := range h.byTool {
		if p.id == id {
			delete(h.byTool, toolName)
			delete(h.toolSpec, toolName)
		}
	}
}

// EnabledNames returns the sorted IDs of currently running plugins.
func (h *PluginHost) EnabledNames() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]string, 0, len(h.plugins))
	for id := range h.plugins {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// Tools returns all registered namespaced plugin tool descriptors.
func (h *PluginHost) Tools() []PluginToolDescriptor {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]PluginToolDescriptor, 0, len(h.toolSpec))
	for _, d := range h.toolSpec {
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b PluginToolDescriptor) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

// ToolsSummary returns bounded, sanitized plugin tool summaries suitable for agent heartbeats.
func (h *PluginHost) ToolsSummary() []protocol.PluginToolSummary {
	descs := h.Tools()
	if len(descs) == 0 {
		return nil
	}
	raw := make([]protocol.PluginToolSummary, 0, len(descs))
	for _, d := range descs {
		raw = append(raw, protocol.PluginToolSummary{
			Name:         d.Name,
			Plugin:       d.Plugin,
			Description:  d.Description,
			RiskTier:     d.RiskTier,
			RequiredMode: d.RequiredMode,
			ReadOnly:     d.ReadOnly,
			Destructive:  d.Destructive,
			InputSchema:  d.InputSchema,
		})
	}
	return protocol.SanitizePluginToolSummaries(raw)
}

// Refresh re-fetches tools/list for an active plugin and updates registered descriptors atomically.
func (h *PluginHost) Refresh(ctx context.Context, id string) ([]PluginToolDescriptor, error) {
	h.mu.RLock()
	sess, ok := h.plugins[id]
	h.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("plugin_host: plugin %q is not running", id)
	}
	rCtx, cancel := context.WithTimeout(ctx, sess.timeout)
	defer cancel()
	descs, err := h.fetchAndFilterTools(rCtx, id, sess.cfg, sess.transport)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	if h.plugins[id] == sess {
		for toolName, p := range h.byTool {
			if p == sess {
				delete(h.byTool, toolName)
				delete(h.toolSpec, toolName)
			}
		}
		sess.tools = descs
		for _, d := range descs {
			h.byTool[d.Name] = sess
			h.toolSpec[d.Name] = d
		}
	}
	h.mu.Unlock()
	return slices.Clone(descs), nil
}

// HasTool reports whether toolName belongs to a loaded plugin.
func (h *PluginHost) HasTool(toolName string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.byTool[toolName]
	return ok
}

// Call invokes a namespaced plugin tool, applying timeout, output redaction, and image bounds.
func (h *PluginHost) Call(ctx context.Context, toolName string, args map[string]any) protocol.CallResult {
	h.mu.RLock()
	sess, ok := h.byTool[toolName]
	spec := h.toolSpec[toolName]
	h.mu.RUnlock()
	if !ok {
		return protocol.CallResult{
			Text:      fmt.Sprintf("unknown plugin tool %q", toolName),
			IsError:   true,
			ErrorCode: protocol.ErrCodeAgentDenied,
		}
	}
	if riskTierRank(spec.RiskTier) > riskTierRank(sess.cfg.MaxTier) {
		return protocol.CallResult{
			Text:      fmt.Sprintf("plugin tool %q blocked by local max_tier=%s", toolName, sess.cfg.MaxTier),
			IsError:   true,
			ErrorCode: protocol.ErrCodeSandboxTierBlocked,
		}
	}
	if args == nil {
		args = map[string]any{}
	}
	callCtx, cancel := context.WithTimeout(ctx, sess.timeout)
	defer cancel()
	raw, err := sess.transport.rpcCall(callCtx, "tools/call", map[string]any{
		"name":      spec.RemoteName,
		"arguments": args,
	})
	if err != nil {
		return protocol.CallResult{
			Text:    fmt.Sprintf("plugin %q call %q failed: %v", spec.Plugin, spec.RemoteName, err),
			IsError: true,
		}
	}
	var resp struct {
		Content []struct {
			Type     string `json:"type"`
			Text     string `json:"text,omitempty"`
			MIMEType string `json:"mimeType,omitempty"`
			Data     string `json:"data,omitempty"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return protocol.CallResult{
			Text:    fmt.Sprintf("plugin %q returned malformed response: %v", spec.Plugin, err),
			IsError: true,
		}
	}

	var textParts []string
	var images []protocol.CallImage
	for _, item := range resp.Content {
		switch item.Type {
		case "text":
			txt := protocol.StripANSI(item.Text)
			if h.redactor != nil {
				txt = h.redactor.RedactString(txt)
			}
			textParts = append(textParts, txt)
		case "image":
			if len(images) >= protocol.MaxImagesPerResult {
				continue
			}
			mime := strings.ToLower(strings.TrimSpace(item.MIMEType))
			if mime != "image/png" && mime != "image/jpeg" && mime != "image/webp" && mime != "image/gif" {
				return protocol.CallResult{
					Text:    fmt.Sprintf("plugin %q returned disallowed image MIME type %q", spec.Plugin, item.MIMEType),
					IsError: true,
				}
			}
			if len(item.Data) > protocol.MaxImageBytes {
				return protocol.CallResult{
					Text:    fmt.Sprintf("plugin %q encoded image (%d bytes) exceeds %d byte limit", spec.Plugin, len(item.Data), protocol.MaxImageBytes),
					IsError: true,
				}
			}
			decoded, decErr := base64.StdEncoding.DecodeString(item.Data)
			if decErr != nil {
				return protocol.CallResult{
					Text:    fmt.Sprintf("plugin %q returned invalid base64 image: %v", spec.Plugin, decErr),
					IsError: true,
				}
			}
			if len(decoded) > maxPluginRawImageBytes {
				return protocol.CallResult{
					Text:    fmt.Sprintf("plugin %q image (%d bytes) exceeds 2 MiB limit; resize or crop before returning", spec.Plugin, len(decoded)),
					IsError: true,
				}
			}
			images = append(images, protocol.CallImage{MIMEType: mime, Data: item.Data})
		}
	}
	combined := truncateHeadWithSuffixUTF8(strings.Join(textParts, "\n"), protocol.MaxResultTextBytes, "\n... [truncated]")
	return protocol.CallResult{
		Text:    combined,
		Images:  images,
		IsError: resp.IsError,
	}
}

// Stop terminates a single running plugin session and unregisters its ext_<id>_* tools.
func (h *PluginHost) Stop(id string) {
	if h == nil {
		return
	}
	cleanID := strings.ToLower(strings.TrimSpace(id))
	h.mu.Lock()
	sess, ok := h.plugins[cleanID]
	if ok {
		delete(h.plugins, cleanID)
		for toolName, owner := range h.byTool {
			if owner == sess {
				delete(h.byTool, toolName)
				delete(h.toolSpec, toolName)
			}
		}
	}
	h.mu.Unlock()
	if ok && sess != nil && sess.transport != nil {
		_ = sess.transport.close()
	}
}

// Close terminates all running plugin sessions without deadlocking behind active RPCs.
func (h *PluginHost) Close() {
	h.mu.Lock()
	sessions := make([]*pluginSession, 0, len(h.plugins))
	for _, s := range h.plugins {
		sessions = append(sessions, s)
	}
	h.plugins = make(map[string]*pluginSession)
	h.byTool = make(map[string]*pluginSession)
	h.toolSpec = make(map[string]PluginToolDescriptor)
	h.mu.Unlock()
	for _, s := range sessions {
		if s.watchCancel != nil {
			s.watchCancel()
		}
		_ = s.transport.close()
	}
	h.closeWG.Wait()
}

func (p *pluginProcess) stderrTail() string {
	if p.stderr == nil {
		return ""
	}
	txt := p.stderr.String()
	if p.redactor != nil {
		txt = p.redactor.RedactString(txt)
	}
	return txt
}

func (p *pluginProcess) rpcNotify(method string, params any) error {
	if p.closed.Load() {
		return errors.New("plugin_host: plugin closed")
	}
	p.rpcMu.Lock()
	defer p.rpcMu.Unlock()
	if p.closed.Load() {
		return errors.New("plugin_host: plugin closed")
	}
	msg, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return err
	}
	_, err = p.stdin.Write(append(msg, '\n'))
	return err
}

func (p *pluginProcess) rpcCall(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if p.closed.Load() {
		return nil, errors.New("plugin_host: plugin closed")
	}
	id := p.nextID.Add(1)
	reqBytes, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return nil, err
	}

	p.rpcMu.Lock()
	defer p.rpcMu.Unlock()
	if p.closed.Load() {
		return nil, errors.New("plugin_host: plugin closed")
	}
	if _, err := p.stdin.Write(append(reqBytes, '\n')); err != nil {
		return nil, err
	}

	type readResult struct {
		err    error
		result json.RawMessage
	}
	resCh := make(chan readResult, 1)
	go func() {
		for frames := 0; frames < maxPluginRPCFrames; frames++ {
			line, rErr := readLineBounded(p.stdout, maxPluginLineBytes)
			if rErr != nil {
				resCh <- readResult{err: rErr}
				return
			}
			var env struct {
				ID    *int64 `json:"id"`
				Error *struct {
					Message string `json:"message"`
					Code    int    `json:"code"`
				} `json:"error"`
				Method string          `json:"method"`
				Result json.RawMessage `json:"result"`
			}
			if err := json.Unmarshal(line, &env); err != nil {
				resCh <- readResult{err: err}
				return
			}
			// Skip interleaved server-to-client notifications (no id).
			if env.ID == nil {
				continue
			}
			if *env.ID != id {
				continue
			}
			if env.Error != nil {
				resCh <- readResult{err: fmt.Errorf("rpc error %d: %s", env.Error.Code, env.Error.Message)}
				return
			}
			resCh <- readResult{result: env.Result}
			return
		}
		resCh <- readResult{err: errors.New("plugin_host: exceeded max interleaved RPC notifications")}
	}()

	select {
	case <-ctx.Done():
		_ = p.close()
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-resCh:
			timer.Stop()
		case <-timer.C:
		}
		return nil, ctx.Err()
	case rr := <-resCh:
		return rr.result, rr.err
	}
}

func readLineBounded(r *bufio.Reader, limit int) ([]byte, error) {
	var out []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		if len(out)+len(frag) > limit {
			return nil, errors.New("plugin_host: response line exceeds 4 MiB limit")
		}
		out = append(out, frag...)
		if !isPrefix {
			return out, nil
		}
	}
}

// close terminates the subprocess without acquiring rpcMu so active RPC waiters unblock immediately.
func (p *pluginProcess) close() error {
	if !p.closed.CompareAndSwap(false, true) {
		<-p.waitDone
		return nil
	}
	_ = p.stdin.Close()
	if p.cancel != nil {
		p.cancel()
	}
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
	select {
	case <-p.waitDone:
	case <-time.After(3 * time.Second):
	}
	return nil
}
