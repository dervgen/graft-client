package main

import (
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dervgen/graft-client/internal/agent"
)

func TestPluginCLIFlagOrderAndDoctorArgValidation(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "agent.json")
	if err := cmdPluginAdd([]string{"blender", "--config", cfgPath}); err != nil {
		t.Fatalf("cmdPluginAdd: %v", err)
	}

	// Flags both before and after positional <id> must work identically.
	if err := cmdPluginDoctor([]string{"blender", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("cmdPluginDoctor (id before flags): %v", err)
	}
	if err := cmdPluginDoctor([]string{"--config", cfgPath, "blender", "--json"}); err != nil {
		t.Fatalf("cmdPluginDoctor (mixed flags around id): %v", err)
	}

	// Unknown positional arg must report not found rather than falling back to default config.
	if err := cmdPluginDoctor([]string{"missing-plugin", "--config", cfgPath}); err == nil || !strings.Contains(err.Error(), "missing-plugin") {
		t.Fatalf("expected missing-plugin error, got %v", err)
	}

	// Extra positional args must fail loudly with usage error.
	if err := cmdPluginDoctor([]string{"blender", "extra", "--config", cfgPath}); err == nil || !strings.Contains(err.Error(), "usage:") {
		t.Fatalf("expected usage error for >1 positional args, got %v", err)
	}

	// enable / disable / remove must accept --config after <id>.
	if err := cmdPluginToggle([]string{"blender", "--config", cfgPath}, true); err != nil {
		t.Fatalf("cmdPluginToggle enable: %v", err)
	}
	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil || !cfg.Plugins["blender"].Enabled {
		t.Fatalf("expected blender enabled=true, got err=%v enabled=%v", err, cfg.Plugins["blender"].Enabled)
	}
	if err := cmdPluginToggle([]string{"--config", cfgPath, "blender"}, false); err != nil {
		t.Fatalf("cmdPluginToggle disable: %v", err)
	}
	if err := cmdPluginRemove([]string{"blender", "--config", cfgPath}); err != nil {
		t.Fatalf("cmdPluginRemove: %v", err)
	}
	cfg, err = agent.LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig after remove: %v", err)
	}
	if _, exists := cfg.Plugins["blender"]; exists {
		t.Fatal("expected blender removed from config")
	}
}

func TestPluginPresetsProductivityAndKnowledgeDoctor(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "agent.json")

	// Add all 4 Wave 1 presets.
	for _, id := range []string{"notion", "linear", "jira", "obsidian"} {
		if err := cmdPluginAdd([]string{id, "--config", cfgPath}); err != nil {
			t.Fatalf("cmdPluginAdd(%s): %v", id, err)
		}
	}

	// Category filters for new categories must succeed.
	if err := cmdPluginCatalog([]string{"--category", "productivity", "--json"}); err != nil {
		t.Fatalf("cmdPluginCatalog(productivity): %v", err)
	}
	if err := cmdPluginCatalog([]string{"--category", "knowledge", "--json"}); err != nil {
		t.Fatalf("cmdPluginCatalog(knowledge): %v", err)
	}

	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	// Linear: missing host secret header env reports key name only, never secret value.
	t.Setenv("LINEAR_AUTH_HEADER", "")
	linMiss := diagnosePlugin("linear", cfg.Plugins["linear"])
	if linMiss.OK || !strings.Contains(strings.Join(linMiss.Issues, "\n"), "LINEAR_AUTH_HEADER") {
		t.Fatalf("expected linear doctor to flag missing LINEAR_AUTH_HEADER, got %+v", linMiss)
	}
	t.Setenv("LINEAR_AUTH_HEADER", "Bearer linear_dummy_value_not_real")
	linOK := diagnosePlugin("linear", cfg.Plugins["linear"])
	if !linOK.OK || len(linOK.Issues) != 0 {
		t.Fatalf("expected linear doctor OK once LINEAR_AUTH_HEADER is set, got %+v", linOK)
	}

	// Notion: missing NOTION_TOKEN and placeholder arg both flagged.
	t.Setenv("NOTION_TOKEN", "")
	notMiss := diagnosePlugin("notion", cfg.Plugins["notion"])
	joinedNot := strings.Join(notMiss.Issues, "\n")
	if notMiss.OK || !strings.Contains(joinedNot, "NOTION_TOKEN") || !strings.Contains(joinedNot, "<path-to-") {
		t.Fatalf("expected notion doctor to flag missing NOTION_TOKEN and placeholder arg, got %+v", notMiss)
	}

	// Jira: missing JIRA_API_TOKEN flagged.
	t.Setenv("JIRA_API_TOKEN", "")
	jiraMiss := diagnosePlugin("jira", cfg.Plugins["jira"])
	if jiraMiss.OK || !strings.Contains(strings.Join(jiraMiss.Issues, "\n"), "JIRA_API_TOKEN") {
		t.Fatalf("expected jira doctor to flag missing JIRA_API_TOKEN, got %+v", jiraMiss)
	}

	// Obsidian: app_bridge loopback TCP probe succeeds against live listener and fails when closed.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	obsCfg := cfg.Plugins["obsidian"]
	obsCfg.Bridge = &agent.PluginBridgeConfig{Protocol: "tcp", Host: "127.0.0.1", Port: port}
	t.Setenv("OBSIDIAN_API_KEY", "")
	obsLive := diagnosePlugin("obsidian", obsCfg)
	joinedObsLive := strings.Join(obsLive.Issues, "\n")
	if obsLive.OK || !strings.Contains(joinedObsLive, "OBSIDIAN_API_KEY") || strings.Contains(joinedObsLive, "unreachable") {
		t.Fatalf("expected obsidian doctor to pass bridge probe and flag only missing OBSIDIAN_API_KEY (plus PATH if uvx absent), got %+v", obsLive)
	}
	_ = ln.Close()
	obsClosed := diagnosePlugin("obsidian", obsCfg)
	if obsClosed.OK || !strings.Contains(strings.Join(obsClosed.Issues, "\n"), "unreachable") {
		t.Fatalf("expected obsidian doctor to flag unreachable bridge after listener close, got %+v", obsClosed)
	}
}
