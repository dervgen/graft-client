package main

import (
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
