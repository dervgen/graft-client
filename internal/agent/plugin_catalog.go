package agent

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"os/exec"
	"runtime"
	"slices"
	"strings"
)

//go:embed plugin_catalog.json
var embeddedPluginCatalogJSON []byte

// PluginPreset declares an open-source, curated MCP plugin preset for `graft-agent plugin`.
type PluginPreset struct {
	ID                 string              `json:"id"`
	Name               string              `json:"name"`
	Category           string              `json:"category"`
	VerifiedLevel      string              `json:"verified_level"` // "bundled" | "preset"
	Transport          string              `json:"transport"`      // "stdio" | "app_bridge" | "streamable_http"
	Description        string              `json:"description"`
	UpstreamURL        string              `json:"upstream_url,omitempty"`
	License            string              `json:"license,omitempty"`
	DefaultMaxTier     string              `json:"default_max_tier,omitempty"`
	TimeoutSeconds     int                 `json:"timeout_seconds,omitempty"`
	MaxTools           int                 `json:"max_tools,omitempty"`
	CommandCandidates  []string            `json:"command_candidates,omitempty"`
	ArgsTemplate       []string            `json:"args_template,omitempty"`
	DefaultURL         string              `json:"default_url,omitempty"`
	AllowedOrigins     []string            `json:"allowed_origins,omitempty"`
	AuthMode           string              `json:"auth_mode,omitempty"`
	OAuth              *PluginOAuthConfig  `json:"oauth,omitempty"`
	Bridge             *PluginBridgeConfig `json:"bridge,omitempty"`
	AllowedEnvKeys     []string            `json:"allowed_env_keys,omitempty"`
	DefaultEnv         map[string]string   `json:"default_env,omitempty"`
	SecretEnv          map[string]string   `json:"secret_env,omitempty"`
	SecretHeaderEnv    map[string]string   `json:"secret_header_env,omitempty"`
	RecommendedInclude []string            `json:"recommended_include,omitempty"`
	RecommendedExclude []string            `json:"recommended_exclude,omitempty"`
	ToolTierOverrides  map[string]string   `json:"tool_tier_overrides,omitempty"`
	InstallHint        string              `json:"install_hint,omitempty"`
}

// PluginCatalogDocument is the root schema of plugins/catalog.json.
type PluginCatalogDocument struct {
	SchemaVersion int            `json:"schema_version"`
	Presets       []PluginPreset `json:"presets"`
}

// LoadPluginCatalog parses the embedded curated MCP plugin preset catalog.
func LoadPluginCatalog() (PluginCatalogDocument, error) {
	var doc PluginCatalogDocument
	if err := json.Unmarshal(embeddedPluginCatalogJSON, &doc); err != nil {
		return PluginCatalogDocument{}, fmt.Errorf("plugin_catalog: decode embedded catalog: %w", err)
	}
	return doc, nil
}

// FindPluginPreset returns the named preset from the embedded catalog.
func FindPluginPreset(id string) (PluginPreset, bool, error) {
	doc, err := LoadPluginCatalog()
	if err != nil {
		return PluginPreset{}, false, err
	}
	want := strings.ToLower(strings.TrimSpace(id))
	for _, p := range doc.Presets {
		if strings.ToLower(p.ID) == want {
			return p, true, nil
		}
	}
	return PluginPreset{}, false, nil
}

// ResolvePresetCommand picks the first executable candidate found on PATH that is not a Windows shim.
func ResolvePresetCommand(candidates []string) string {
	for _, cand := range candidates {
		c := strings.TrimSpace(cand)
		if c == "" {
			continue
		}
		if runtime.GOOS == "windows" && IsUnsafeWindowsShim(c) {
			continue
		}
		if p, err := exec.LookPath(c); err == nil && !IsUnsafeWindowsShim(p) {
			return c
		}
	}
	if len(candidates) > 0 {
		for _, cand := range candidates {
			if runtime.GOOS != "windows" && strings.HasSuffix(strings.ToLower(cand), ".exe") {
				continue
			}
			return cand
		}
		return candidates[0]
	}
	return ""
}

// BuildPluginConfigFromPreset materializes a conservative, disabled-by-default PluginConfig from a preset.
func BuildPluginConfigFromPreset(p PluginPreset) PluginConfig {
	cfg := PluginConfig{
		Enabled:           false,
		Transport:         p.Transport,
		Args:              slices.Clone(p.ArgsTemplate),
		URL:               p.DefaultURL,
		AllowedOrigins:    slices.Clone(p.AllowedOrigins),
		AuthMode:          p.AuthMode,
		MaxTier:           p.DefaultMaxTier,
		TimeoutSeconds:    p.TimeoutSeconds,
		MaxTools:          p.MaxTools,
		IncludeTools:      slices.Clone(p.RecommendedInclude),
		ExcludeTools:      slices.Clone(p.RecommendedExclude),
		ToolTierOverrides: maps.Clone(p.ToolTierOverrides),
		Env:               maps.Clone(p.DefaultEnv),
		SecretEnv:         maps.Clone(p.SecretEnv),
		SecretHeaderEnv:   maps.Clone(p.SecretHeaderEnv),
	}
	if p.OAuth != nil {
		oa := *p.OAuth
		oa.Scopes = slices.Clone(p.OAuth.Scopes)
		cfg.OAuth = &oa
	}
	if p.Bridge != nil {
		b := *p.Bridge
		cfg.Bridge = &b
	}
	if p.Transport != TransportStreamableHTTP {
		cfg.Command = ResolvePresetCommand(p.CommandCandidates)
	}
	if cfg.MaxTier == "" {
		cfg.MaxTier = "B"
	}
	if cfg.TimeoutSeconds <= 0 {
		cfg.TimeoutSeconds = 60
	}
	return cfg
}
