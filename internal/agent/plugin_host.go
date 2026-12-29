package agent

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/redact"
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
