package protocol

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

const (
	// MaxPluginsPerAgent bounds enabled MCP plugins advertised by one graft-agent.
	MaxPluginsPerAgent = 32
	// MaxPluginToolsPerAgent bounds total ext_<plugin>_<tool> tools advertised per agent.
	MaxPluginToolsPerAgent = 64
	// MaxPluginToolDescriptionBytes bounds serialized description bytes per plugin tool.
	MaxPluginToolDescriptionBytes = 1024
	// MaxPluginToolSchemaBytes bounds serialized JSON input_schema bytes per plugin tool.
	MaxPluginToolSchemaBytes = 8192
	// MaxPluginToolSchemaTotalBytes bounds combined schema bytes merged into one tools/list response.
	MaxPluginToolSchemaTotalBytes = 128 * 1024
)

var (
	pluginNamespaceRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,23}$`)
	pluginToolFullNameRe = regexp.MustCompile(`^ext_[a-z0-9][a-z0-9_-]{1,23}_[a-z0-9][a-z0-9_-]{0,47}$`)
)

// PluginToolSummary carries bounded metadata for one namespaced ext_<plugin>_<tool> MCP plugin
// tool advertised by graft-agent to graft-console during heartbeat.
type PluginToolSummary struct {
	Name         string         `json:"name"`
	Plugin       string         `json:"plugin"`
	Description  string         `json:"description,omitempty"`
	RiskTier     string         `json:"risk_tier"`               // "A" | "B" | "C" (unknown fails closed to "C")
	RequiredMode string         `json:"required_mode,omitempty"` // "read" | "write" | "exec"
	ReadOnly     bool           `json:"read_only,omitempty"`
	Destructive  bool           `json:"destructive,omitempty"`
	InputSchema  map[string]any `json:"input_schema,omitempty"`
}

// IsPluginToolName reports whether name uses the ext_<plugin>_<tool> dynamic plugin prefix.
func IsPluginToolName(name string) bool {
	return strings.HasPrefix(name, "ext_")
}

// NormalizePluginRiskTier normalizes a plugin tool risk tier and fails closed to "C" on unknown values.
func NormalizePluginRiskTier(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "A":
		return "A"
	case "B":
		return "B"
	case "C":
		return "C"
	default:
		return "C"
	}
}

// DefaultPluginRequiredMode derives the conservative minimum workspace mode for a plugin risk tier.
func DefaultPluginRequiredMode(riskTier string, readOnly bool) string {
	switch NormalizePluginRiskTier(riskTier) {
	case "A":
		if readOnly {
			return "read"
		}
		return "write"
	case "B":
		return "write"
	default:
		return "exec"
	}
}

// NormalizePluginRequiredMode validates required_mode and monotonically enforces at least
// DefaultPluginRequiredMode(riskTier, readOnly) so a plugin cannot claim "read" for a Tier B/C tool.
func NormalizePluginRequiredMode(raw, riskTier string, readOnly bool) string {
	minMode := DefaultPluginRequiredMode(riskTier, readOnly)
	cand := strings.ToLower(strings.TrimSpace(raw))
	switch cand {
	case "read", "write", "exec":
		if pluginModeRank(cand) < pluginModeRank(minMode) {
			return minMode
		}
		return cand
	default:
		return minMode
	}
}

func pluginModeRank(m string) int {
	switch m {
	case "read":
		return 1
	case "write":
		return 2
	case "exec":
		return 3
	default:
		return 3
	}
}

// ValidatePluginToolSummary checks naming, namespace prefix, risk tier, and payload bounds.
func ValidatePluginToolSummary(t PluginToolSummary) error {
	if !pluginNamespaceRe.MatchString(t.Plugin) {
		return fmt.Errorf("protocol: invalid plugin tool namespace %q", t.Plugin)
	}
	if !pluginToolFullNameRe.MatchString(t.Name) {
		return fmt.Errorf("protocol: invalid plugin tool name %q", t.Name)
	}
	prefix := "ext_" + t.Plugin + "_"
	if !strings.HasPrefix(t.Name, prefix) {
		return fmt.Errorf("protocol: plugin tool %q does not match namespace prefix %q", t.Name, prefix)
	}
	if len(t.Description) > MaxPluginToolDescriptionBytes {
		return fmt.Errorf("protocol: plugin tool %q description exceeds %d bytes", t.Name, MaxPluginToolDescriptionBytes)
	}
	if len(t.InputSchema) > 0 {
		raw, err := json.Marshal(t.InputSchema)
		if err != nil {
			return fmt.Errorf("protocol: plugin tool %q invalid input_schema: %w", t.Name, err)
		}
		if len(raw) > MaxPluginToolSchemaBytes {
			return fmt.Errorf("protocol: plugin tool %q input_schema (%d bytes) exceeds %d byte limit", t.Name, len(raw), MaxPluginToolSchemaBytes)
		}
	}
	return nil
}

// SanitizePluginToolSummaries filters, normalizes, deduplicates, and bounds plugin tool summaries
// for safe wire transport and control-plane storage (fail-closed on tiers and modes).
func SanitizePluginToolSummaries(in []PluginToolSummary) []PluginToolSummary {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]PluginToolSummary, 0, min(len(in), MaxPluginToolsPerAgent))
	totalSchema := 0
	for _, raw := range in {
		if len(out) >= MaxPluginToolsPerAgent {
			break
		}
		t := PluginToolSummary{
			Name:        strings.TrimSpace(raw.Name),
			Plugin:      strings.TrimSpace(raw.Plugin),
			Description: truncateUTF8Bytes(StripANSI(raw.Description), MaxPluginToolDescriptionBytes),
			RiskTier:    NormalizePluginRiskTier(raw.RiskTier),
			ReadOnly:    raw.ReadOnly,
			Destructive: raw.Destructive,
		}
		if t.Destructive {
			t.RiskTier = "C"
			t.ReadOnly = false
		}
		t.RequiredMode = NormalizePluginRequiredMode(raw.RequiredMode, t.RiskTier, t.ReadOnly)
		if !pluginNamespaceRe.MatchString(t.Plugin) || !pluginToolFullNameRe.MatchString(t.Name) {
			continue
		}
		if !strings.HasPrefix(t.Name, "ext_"+t.Plugin+"_") || seen[t.Name] {
			continue
		}
		if len(raw.InputSchema) > 0 {
			schemaBytes, err := json.Marshal(raw.InputSchema)
			if err == nil && len(schemaBytes) <= MaxPluginToolSchemaBytes && totalSchema+len(schemaBytes) <= MaxPluginToolSchemaTotalBytes {
				var copied map[string]any
				if json.Unmarshal(schemaBytes, &copied) == nil {
					t.InputSchema = copied
					totalSchema += len(schemaBytes)
				}
			}
		}
		seen[t.Name] = true
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || s == "" {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut]
}

// PluginToolsFingerprint computes a deterministic, order-independent SHA-256 hex digest
// over sanitized plugin tool summaries for change detection (e.g. notifications/tools/list_changed).
// Returns an empty string when no valid plugin tools remain after sanitization.
func PluginToolsFingerprint(in []PluginToolSummary) string {
	sanitized := SanitizePluginToolSummaries(in)
	if len(sanitized) == 0 {
		return ""
	}
	slices.SortFunc(sanitized, func(a, b PluginToolSummary) int {
		return cmp.Compare(a.Name, b.Name)
	})
	raw, err := json.Marshal(sanitized)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
