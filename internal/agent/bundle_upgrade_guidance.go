package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/dervgen/graft-common/toolspec"
)

// ScopeDenialGuidance captures structured plan-lock attribution returned by graft-console
// when an MCP tool or plugin call is blocked by the user's active capability bundles (RFC-0043).
type ScopeDenialGuidance struct {
	ErrorCode           string   `json:"error_code"`
	LimitedBy           string   `json:"limited_by,omitempty"`
	MissingScope        string   `json:"missing_scope,omitempty"`
	BlockedPluginPreset string   `json:"blocked_plugin_preset,omitempty"`
	UpgradeURL          string   `json:"upgrade_url,omitempty"`
	ActiveBundles       []string `json:"active_bundles,omitempty"`
	RequiredBundles     []string `json:"required_bundles,omitempty"`
}

// BundleDisplayName returns a human-readable capability bundle label for CLI diagnostics.
func BundleDisplayName(bundleID string) string {
	switch strings.ToLower(strings.TrimSpace(bundleID)) {
	case "bundle_3d":
		return "3D Studio (bundle_3d)"
	case "bundle_coding":
		return "Vibe Coding (bundle_coding)"
	case "bundle_all":
		return "All-in-One Pro (bundle_all)"
	default:
		return strings.TrimSpace(bundleID)
	}
}

// ParseScopeDenialGuidance extracts RFC-0043 plan-locked upgrade guidance from an MCP tool
// result's structuredContent or _meta.graft.scope_denial object.
func ParseScopeDenialGuidance(structured, meta map[string]any) (ScopeDenialGuidance, bool) {
	src := structured
	if !isPlanLockedPayload(src) && meta != nil {
		if graftMeta, ok := meta["graft"].(map[string]any); ok {
			if denial, ok := graftMeta["scope_denial"].(map[string]any); ok && isPlanLockedPayload(denial) {
				src = denial
			}
		}
	}
	if !isPlanLockedPayload(src) {
		return ScopeDenialGuidance{}, false
	}
	g := ScopeDenialGuidance{
		ErrorCode:           stringField(src, "error_code"),
		LimitedBy:           stringField(src, "limited_by"),
		MissingScope:        stringField(src, "missing_scope"),
		BlockedPluginPreset: stringField(src, "blocked_plugin_preset"),
		ActiveBundles:       stringSliceField(src, "active_bundles"),
		RequiredBundles:     stringSliceField(src, "required_bundles"),
		UpgradeURL:          sanitizeUpgradeURL(stringField(src, "upgrade_url")),
	}
	return g, true
}

// FormatBundleUpgradeGuidance formats actionable CLI guidance naming the blocked capability,
// required capability bundle(s), and safe upgrade URL.
func FormatBundleUpgradeGuidance(g ScopeDenialGuidance) string {
	target := g.MissingScope
	if g.BlockedPluginPreset != "" {
		target = fmt.Sprintf("plugin preset %q", g.BlockedPluginPreset)
	}
	if target == "" {
		target = "this capability"
	}
	labels := make([]string, 0, len(g.RequiredBundles))
	for _, id := range g.RequiredBundles {
		if name := BundleDisplayName(id); name != "" {
			labels = append(labels, name)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Locked by current capability bundle (%s).", target)
	if len(labels) > 0 {
		fmt.Fprintf(&b, " Unlock with %s.", strings.Join(labels, " or "))
	}
	if g.UpgradeURL != "" {
		fmt.Fprintf(&b, " Upgrade at %s", g.UpgradeURL)
	}
	return b.String()
}

func isPlanLockedPayload(m map[string]any) bool {
	if len(m) == 0 {
		return false
	}
	if !strings.EqualFold(stringField(m, "error_code"), string(toolspec.ErrCodeScopeDenied)) {
		return false
	}
	return strings.EqualFold(stringField(m, "limited_by"), "plan_locked")
}

func stringField(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func stringSliceField(m map[string]any, key string) []string {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	switch xs := v.(type) {
	case []string:
		out := make([]string, 0, len(xs))
		for _, item := range xs {
			if t := strings.TrimSpace(item); t != "" {
				out = append(out, t)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(xs))
		for _, item := range xs {
			if s, ok := item.(string); ok {
				if t := strings.TrimSpace(s); t != "" {
					out = append(out, t)
				}
			}
		}
		return out
	default:
		return nil
	}
}

func sanitizeUpgradeURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, "\r\n\t\x00") {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil {
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u.String()
	case "http":
		if IsLoopbackURL(s) {
			return u.String()
		}
	}
	return ""
}

// ErrConfigInvalid marks unrecoverable CLI flag or configuration errors that should exit with code 2.
var ErrConfigInvalid = errors.New("invalid config or CLI flags")

// FormatErrorWithBundleGuidance returns err.Error() enriched with human-friendly RFC-0043
// modular bundle upgrade guidance whenever the error wraps or embeds a plan_locked JSON payload.
func FormatErrorWithBundleGuidance(err error) string {
	if err == nil {
		return ""
	}
	raw := err.Error()
	if idx := strings.IndexByte(raw, '{'); idx >= 0 {
		var payload map[string]any
		if json.Unmarshal([]byte(raw[idx:]), &payload) == nil {
			if g, ok := ParseScopeDenialGuidance(payload, nil); ok {
				if formatted := FormatBundleUpgradeGuidance(g); formatted != "" {
					return raw + "\n" + formatted
				}
			}
		}
	}
	return raw
}
