package agent

import (
	"strings"
	"testing"
)

func TestParseAndFormatBundleUpgradeGuidance_PR5705(t *testing.T) {
	structured := map[string]any{
		"error_code":            "E_SCOPE_DENIED",
		"limited_by":            "plan_locked",
		"missing_scope":         "mcp:plugins:use",
		"blocked_plugin_preset": "blender",
		"active_bundles":        []any{"bundle_coding"},
		"required_bundles":      []any{"bundle_3d", "bundle_all"},
		"upgrade_url":           "https://graft.somlab.top/console/app?tab=billing&bundle=bundle_3d",
	}
	g, ok := ParseScopeDenialGuidance(structured, nil)
	if !ok {
		t.Fatal("expected ParseScopeDenialGuidance to match structured plan_locked payload")
	}
	if g.BlockedPluginPreset != "blender" || len(g.RequiredBundles) != 2 || g.RequiredBundles[0] != "bundle_3d" {
		t.Fatalf("unexpected parsed guidance: %+v", g)
	}
	msg := FormatBundleUpgradeGuidance(g)
	for _, want := range []string{`plugin preset "blender"`, "3D Studio (bundle_3d)", "All-in-One Pro (bundle_all)", "https://graft.somlab.top/console/app?tab=billing&bundle=bundle_3d"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("formatted guidance %q missing %q", msg, want)
		}
	}

	// Fallback to _meta.graft.scope_denial and reject unsafe javascript: upgrade_url.
	meta := map[string]any{
		"graft": map[string]any{
			"scope_denial": map[string]any{
				"error_code":       "E_SCOPE_DENIED",
				"limited_by":       "plan_locked",
				"missing_scope":    "mcp:dev:exec",
				"required_bundles": []string{"bundle_coding", "bundle_all"},
				"upgrade_url":      "javascript:alert(1)",
			},
		},
	}
	g2, ok := ParseScopeDenialGuidance(nil, meta)
	if !ok {
		t.Fatal("expected ParseScopeDenialGuidance to fall back to _meta.graft.scope_denial")
	}
	if g2.UpgradeURL != "" {
		t.Fatalf("expected unsafe upgrade_url stripped, got %q", g2.UpgradeURL)
	}
	msg2 := FormatBundleUpgradeGuidance(g2)
	if !strings.Contains(msg2, "mcp:dev:exec") || !strings.Contains(msg2, "Vibe Coding (bundle_coding)") {
		t.Fatalf("unexpected formatted meta guidance: %q", msg2)
	}

	// Non-plan-locked scope denial (e.g. token_scope) must not match.
	if _, ok := ParseScopeDenialGuidance(map[string]any{
		"error_code": "E_SCOPE_DENIED",
		"limited_by": "token_scope",
	}, nil); ok {
		t.Fatal("non-plan_locked denial must not match bundle upgrade guidance")
	}
}
