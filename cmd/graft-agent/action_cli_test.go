package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/dervgen/graft-client/internal/agent"
	"github.com/dervgen/graft-common/workspace"
)

func TestActionCLIEndToEnd(t *testing.T) {
	dataDir := t.TempDir()
	wsDir := t.TempDir()

	cfgPath := filepath.Join(dataDir, "agent.json")
	cfg := agent.DefaultConfig()
	cfg.DataDir = dataDir
	cfg.ConsoleURL = "https://console.example.test"
	if err := agent.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	// Register a workspace with a v2 playbook script.
	stateDir := filepath.Join(dataDir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir state: %v", err)
	}
	reg, err := workspace.NewPersistentRegistry(filepath.Join(stateDir, "workspaces.json"))
	if err != nil {
		t.Fatalf("NewPersistentRegistry: %v", err)
	}
	if err := reg.Register(workspace.Workspace{
		ID:   "ws-cli",
		Root: wsDir,
		Repo: "github.com/example/cli-demo",
		Mode: workspace.ModeExec,
		Kind: workspace.KindSession,
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	if err := os.MkdirAll(filepath.Join(wsDir, ".agents"), 0o755); err != nil {
		t.Fatalf("mkdir .agents: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(wsDir, "scripts"), 0o755); err != nil {
		t.Fatalf("mkdir scripts: %v", err)
	}
	graftJSON := `{"schema_version":2,"playbooks":[{"id":"deploy-cli","category":"deploy","summary":"CLI test deploy","execution":{"kind":"repo_script","script":"scripts/deploy.sh","interpreter":"sh","supports_dry_run":true}}]}`
	if err := os.WriteFile(filepath.Join(wsDir, ".agents", "graft.json"), []byte(graftJSON), 0o600); err != nil {
		t.Fatalf("write graft.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "scripts", "deploy.sh"), []byte("#!/bin/sh\necho ok\n"), 0o700); err != nil {
		t.Fatalf("write deploy.sh: %v", err)
	}

	if err := cmdAction([]string{"list", "--config", cfgPath, "--workspace", "ws-cli", "--json"}); err != nil {
		t.Fatalf("action list: %v", err)
	}
	if err := cmdAction([]string{"inspect", "--config", cfgPath, "--workspace", "ws-cli", "deploy-cli"}); err != nil {
		t.Fatalf("action inspect: %v", err)
	}
	if err := cmdAction([]string{"trust", "--config", cfgPath, "--tier", "B", "--network", "host", "--secret-env", "API_KEY=GRAFT_SECRET_API_KEY", "ws-cli", "deploy-cli"}); err != nil {
		t.Fatalf("action trust: %v", err)
	}
	ts, err := agent.NewActionTrustStore(dataDir)
	if err != nil {
		t.Fatalf("NewActionTrustStore: %v", err)
	}
	pin, ok := ts.GetPin(wsDir, "github.com/example/cli-demo", "deploy-cli")
	if !ok || pin.Category != "deploy" {
		t.Fatalf("expected persisted trust pin with category=deploy, got ok=%v pin=%+v", ok, pin)
	}
	if err := cmdAction([]string{"validate", "--config", cfgPath}); err != nil {
		t.Fatalf("action validate: %v", err)
	}
	if err := cmdAction([]string{"revoke", "--config", cfgPath, "ws-cli", "deploy-cli"}); err != nil {
		t.Fatalf("action revoke: %v", err)
	}
}
