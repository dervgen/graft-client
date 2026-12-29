package agent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/workspace"
)

func TestPluginLifecycleManagerFullFlowAndGuardrails(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "agent.json")
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.ConsoleURL = "http://127.0.0.1:18790"
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	host := NewPluginHost(redact.NewRedactor())
	defer host.Close()

	changes := 0
	var audits []string
	mgr := &PluginLifecycleManager{
		ConfigPath: cfgPath,
		PluginHost: host,
		OnPluginsChanged: func(_ Config) {
			changes++
		},
		RecordAudit: func(action, pluginID, status string) {
			audits = append(audits, action+":"+pluginID+":"+status)
		},
	}

	// 1. Catalog query (read mode) returns bundled gdrive, gcp, colab and respects filters.
	catRes := mgr.Execute(context.Background(), map[string]any{
		"action":           "catalog",
		"query":            "google",
		"_allowed_presets": []string{"gdrive", "gcp", "colab"},
	}, workspace.ModeRead)
	if catRes.IsError {
		t.Fatalf("catalog failed: %s", catRes.Text)
	}
	var catDoc struct {
		Count   int `json:"count"`
		Presets []struct {
			ID                string `json:"id"`
			VerifiedLevel     string `json:"verified_level"`
			AllowedOnEndpoint bool   `json:"allowed_on_endpoint"`
		} `json:"presets"`
	}
	if err := json.Unmarshal([]byte(catRes.Text), &catDoc); err != nil {
		t.Fatalf("unmarshal catalog: %v", err)
	}
	found := map[string]bool{}
	for _, p := range catDoc.Presets {
		found[p.ID] = p.VerifiedLevel == "bundled" && p.AllowedOnEndpoint
	}
	for _, id := range []string{"gdrive", "gcp", "colab"} {
		if !found[id] {
			t.Fatalf("expected bundled allowlisted preset %q in catalog response: %s", id, catRes.Text)
		}
	}

	// 2. Read mode cannot install/enable/disable/uninstall.
	for _, act := range []string{"install", "enable", "disable", "uninstall"} {
		r := mgr.Execute(context.Background(), map[string]any{"action": act, "plugin_id": "gdrive"}, workspace.ModeRead)
		if !r.IsError || r.ErrorCode != protocol.ErrCodeAgentDenied {
			t.Fatalf("expected read mode denied for %s, got %+v", act, r)
		}
	}

	// 3. Reject unknown (non-catalog) plugin IDs fail-closed.
	unkRes := mgr.Execute(context.Background(), map[string]any{"action": "install", "plugin_id": "evil_custom"}, workspace.ModeWrite)
	if !unkRes.IsError || unkRes.ErrorCode != protocol.ErrCodeAgentDenied {
		t.Fatalf("expected unknown plugin denied, got %+v", unkRes)
	}

	// 4. Reject Tier C escalation during install.
	escRes := mgr.Execute(context.Background(), map[string]any{"action": "install", "plugin_id": "gdrive", "max_tier": "C"}, workspace.ModeWrite)
	if !escRes.IsError || escRes.ErrorCode != protocol.ErrCodeAgentDenied {
		t.Fatalf("expected Tier C escalation denied, got %+v", escRes)
	}

	// 5. Reject unlisted env var injection.
	envRes := mgr.Execute(context.Background(), map[string]any{
		"action":    "install",
		"plugin_id": "gdrive",
		"env":       map[string]any{"LD_PRELOAD": "/tmp/evil.so"},
	}, workspace.ModeWrite)
	if !envRes.IsError || envRes.ErrorCode != protocol.ErrCodeAgentDenied {
		t.Fatalf("expected env injection denied, got %+v", envRes)
	}

	// 6. Install gdrive (disabled by default), verify persistence in agent.json.
	instRes := mgr.Execute(context.Background(), map[string]any{"action": "install", "plugin_id": "gdrive", "max_tier": "A"}, workspace.ModeWrite)
	if instRes.IsError {
		t.Fatalf("install gdrive failed: %s", instRes.Text)
	}
	loaded, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	gd, ok := loaded.Plugins["gdrive"]
	if !ok || gd.Enabled || gd.MaxTier != "A" {
		t.Fatalf("unexpected persisted gdrive config: ok=%v cfg=%+v", ok, gd)
	}

	// 7. List installed plugins reflects gdrive.
	listRes := mgr.Execute(context.Background(), map[string]any{"action": "list"}, workspace.ModeRead)
	if listRes.IsError || !strings.Contains(listRes.Text, `"gdrive"`) {
		t.Fatalf("list failed: %s", listRes.Text)
	}

	// 8. Disable & Uninstall gdrive cleanly.
	disRes := mgr.Execute(context.Background(), map[string]any{"action": "disable", "plugin_id": "gdrive"}, workspace.ModeWrite)
	if disRes.IsError {
		t.Fatalf("disable failed: %s", disRes.Text)
	}
	uninstRes := mgr.Execute(context.Background(), map[string]any{"action": "uninstall", "plugin_id": "gdrive"}, workspace.ModeWrite)
	if uninstRes.IsError {
		t.Fatalf("uninstall failed: %s", uninstRes.Text)
	}
	loadedAfter, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig after uninstall: %v", err)
	}
	if _, exists := loadedAfter.Plugins["gdrive"]; exists {
		t.Fatalf("expected gdrive removed from agent.json after uninstall")
	}
	if changes != 3 {
		t.Fatalf("expected 3 OnPluginsChanged notifications (install, disable, uninstall), got %d", changes)
	}
	if len(audits) != 3 {
		t.Fatalf("expected 3 audit records, got %v", audits)
	}

	// 9. Adapter routes plugin_manage cleanly.
	adapter := &ToolsExecutorAdapter{
		PluginLifecycle: mgr,
		Redactor:        redact.NewRedactor(),
	}
	adRes := adapter.Execute(context.Background(), protocol.CallRequest{
		Tool:          "plugin_manage",
		CallerMaxMode: string(workspace.ModeRead),
		Arguments:     map[string]any{"action": "list"},
	}, nil)
	if adRes.IsError || !strings.Contains(adRes.Text, `"count": 0`) {
		t.Fatalf("adapter plugin_manage list failed: %+v", adRes)
	}

	// 10. Pre-existing non-catalog custom plugin cannot be enabled via plugin_manage.
	customCfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	customCfg.Plugins = map[string]PluginConfig{
		"hand_edited": {Enabled: false, Transport: TransportStdio, Command: "echo", MaxTier: "B"},
	}
	if err := SaveConfig(cfgPath, customCfg); err != nil {
		t.Fatalf("SaveConfig(custom): %v", err)
	}
	enCustom := mgr.Execute(context.Background(), map[string]any{"action": "enable", "plugin_id": "hand_edited"}, workspace.ModeWrite)
	if !enCustom.IsError || enCustom.ErrorCode != protocol.ErrCodeAgentDenied {
		t.Fatalf("expected enabling non-catalog custom plugin denied, got %+v", enCustom)
	}
}

func TestPluginLifecycleManagerInstallGCPForwardsConfigPath(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "custom-agent.json")
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.ConsoleURL = "http://127.0.0.1:18790"
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	host := NewPluginHost(redact.NewRedactor())
	defer host.Close()

	mgr := &PluginLifecycleManager{
		ConfigPath: cfgPath,
		PluginHost: host,
	}

	res := mgr.Execute(context.Background(), map[string]any{
		"action":    "install",
		"plugin_id": "gcp",
		"enable":    false,
	}, workspace.ModeWrite)
	if res.IsError {
		t.Fatalf("install gcp failed: %s", res.Text)
	}

	loaded, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	gcpCfg, ok := loaded.Plugins["gcp"]
	if !ok {
		t.Fatalf("expected gcp plugin persisted in %s", cfgPath)
	}
	wantArgs := []string{"plugin-serve", "gcp", "--config", cfgPath}
	if !slices.Equal(gcpCfg.Args, wantArgs) {
		t.Fatalf("gcp plugin args = %v, want %v", gcpCfg.Args, wantArgs)
	}
}
