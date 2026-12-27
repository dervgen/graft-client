package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
	"github.com/dervgen/graft-common/workspace"
)

func TestCmdSandboxEndToEndOffline(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	stateDir := filepath.Join(dataDir, "state")
	wsDir := filepath.Join(dataDir, "workspaces")
	for _, p := range []string{stateDir, wsDir} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfg := agent.DefaultConfig()
	cfg.DataDir = dataDir
	cfgPath := filepath.Join(dir, "agent.json")
	if err := agent.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	reg, err := workspace.NewPersistentRegistry(filepath.Join(stateDir, "workspaces.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	sessRoot := filepath.Join(wsDir, "ws_cli001")
	if err := os.MkdirAll(sessRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_cli001",
		Repo:       "org/demo",
		Branch:     "feat/cli",
		Root:       sessRoot,
		Mode:       workspace.ModeExec,
		Kind:       workspace.KindSession,
		CreatedAt:  now.Add(-2 * time.Hour),
		LastUsedAt: now.Add(-1 * time.Hour),
		ExpiresAt:  now.Add(22 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	if err := cmdSandbox([]string{"status", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("sandbox status failed: %v", err)
	}
	if err := cmdSandbox([]string{"list", "--config", cfgPath, "--kind=session", "--json"}); err != nil {
		t.Fatalf("sandbox list failed: %v", err)
	}
	if err := cmdSandbox([]string{"limits", "--config", cfgPath, "--max-workspaces=256", "--auto-cleanup-merged-pr=false"}); err != nil {
		t.Fatalf("sandbox limits update failed: %v", err)
	}
	updatedCfg, err := agent.LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if updatedCfg.Resources.EffectiveMaxWorkspaces() != 256 || updatedCfg.Resources.EffectiveAutoCleanupMergedPR() {
		t.Fatalf("unexpected updated config: %+v", updatedCfg.Resources)
	}
	if err := cmdSandbox([]string{"pin", "--config", cfgPath, "ws_cli001"}); err != nil {
		t.Fatalf("sandbox pin failed: %v", err)
	}
	if err := cmdSandbox([]string{"extend-ttl", "--config", cfgPath, "--ttl=48h", "ws_cli001"}); err != nil {
		t.Fatalf("sandbox extend-ttl failed: %v", err)
	}
	if err := cmdSandbox([]string{"unpin", "--config", cfgPath, "ws_cli001"}); err != nil {
		t.Fatalf("sandbox unpin failed: %v", err)
	}
	if err := cmdSandbox([]string{"delete", "--config", cfgPath, "--force", "ws_cli001"}); err != nil {
		t.Fatalf("sandbox delete failed: %v", err)
	}
	if err := cmdSandbox([]string{"trash", "list", "--config", cfgPath}); err != nil {
		t.Fatalf("sandbox trash list failed: %v", err)
	}
}
