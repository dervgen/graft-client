package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
)

func TestActionExtensionsLoadValidAndRejectInsecure(t *testing.T) {
	dataDir := t.TempDir()
	extDir := ExtensionsDir(dataDir)
	if err := os.MkdirAll(extDir, 0o700); err != nil {
		t.Fatalf("mkdir extensions: %v", err)
	}

	// TC-EXT-01: Valid JSON and YAML host extensions.
	validJSON := `{
  "schema_version": 1,
  "id": "corp-deploy",
  "display_name": "Corporate Zero-SSH Deployer",
  "category": "deploy",
  "description": "Zero-SSH HTTP deployer",
  "risk_tier": "B",
  "default_dry_run": true,
  "network": "host",
  "timeout_seconds": 300,
  "entrypoint": {
    "command": "/usr/local/bin/corp-deploy-cli",
    "fixed_args": ["--non-interactive"]
  },
  "params": [
    {
      "name": "env",
      "type": "enum",
      "values": ["staging", "prod"],
      "required": true,
      "flag": "--env",
      "tier_overrides": { "prod": "C" }
    }
  ],
  "secret_env": {
    "CORP_DEPLOY_TOKEN": "GRAFT_SECRET_CORP_DEPLOY_TOKEN"
  },
  "allowed_env_keys": ["CORP_DEPLOY_ENDPOINT"]
}`
	if err := os.WriteFile(filepath.Join(extDir, "corp-deploy.json"), []byte(validJSON), 0o600); err != nil {
		t.Fatalf("write valid json: %v", err)
	}

	validYAML := `schema_version: 1
id: yaml-check
display_name: YAML Checker
category: diag
description: Diagnostic tool from YAML
risk_tier: A
network: offline
entrypoint:
  command: /usr/local/bin/my-diag
  fixed_args: ["--json"]
`
	if err := os.WriteFile(filepath.Join(extDir, "yaml-check.yaml"), []byte(validYAML), 0o600); err != nil {
		t.Fatalf("write valid yaml: %v", err)
	}

	// TC-EXT-02: Tier downgrade (B -> A) rejected.
	downgradeJSON := `{
  "schema_version": 1,
  "id": "bad-downgrade",
  "category": "deploy",
  "risk_tier": "B",
  "entrypoint": { "command": "/usr/local/bin/deployer" },
  "params": [
    {
      "name": "env",
      "type": "enum",
      "values": ["dev", "staging"],
      "flag": "--env",
      "tier_overrides": { "dev": "A" }
    }
  ]
}`
	if err := os.WriteFile(filepath.Join(extDir, "bad-downgrade.json"), []byte(downgradeJSON), 0o600); err != nil {
		t.Fatalf("write downgrade json: %v", err)
	}

	// TC-EXT-02: Plaintext secret rejected via configspec.ValidateNoSecrets.
	secretJSON := `{
  "schema_version": 1,
  "id": "bad-secret",
  "category": "deploy",
  "risk_tier": "B",
  "description": "leak sk-proj-1234567890abcdefghij",
  "entrypoint": { "command": "/usr/local/bin/deployer" }
}`
	if err := os.WriteFile(filepath.Join(extDir, "bad-secret.json"), []byte(secretJSON), 0o600); err != nil {
		t.Fatalf("write secret json: %v", err)
	}

	// TC-EXT-03: Bare shell entrypoint rejected.
	bareShellJSON := `{
  "schema_version": 1,
  "id": "bad-shell",
  "category": "ops",
  "risk_tier": "B",
  "entrypoint": { "command": "/bin/bash" }
}`
	if err := os.WriteFile(filepath.Join(extDir, "bad-shell.json"), []byte(bareShellJSON), 0o600); err != nil {
		t.Fatalf("write shell json: %v", err)
	}

	// Windows shim rejected.
	shimJSON := `{
  "schema_version": 1,
  "id": "bad-shim",
  "category": "ops",
  "risk_tier": "B",
  "entrypoint": { "command": "C:\\tools\\deploy.cmd" }
}`
	if err := os.WriteFile(filepath.Join(extDir, "bad-shim.json"), []byte(shimJSON), 0o600); err != nil {
		t.Fatalf("write shim json: %v", err)
	}

	// Overly permissive file mode rejected on Unix.
	if runtime.GOOS != "windows" {
		permJSON := `{"schema_version":1,"id":"bad-perm","category":"diag","risk_tier":"A","entrypoint":{"command":"/usr/local/bin/ok"}}`
		p := filepath.Join(extDir, "bad-perm.json")
		if err := os.WriteFile(p, []byte(permJSON), 0o644); err != nil {
			t.Fatalf("write bad-perm: %v", err)
		}
		_ = os.Chmod(p, 0o644)
	}

	exts, errs := LoadHostExtensions(dataDir)
	if len(exts) != 2 {
		t.Fatalf("loaded %d valid extensions, want 2 (exts=%+v errs=%+v)", len(exts), exts, errs)
	}
	wantErrCount := 4
	if runtime.GOOS != "windows" {
		wantErrCount = 5
	}
	if len(errs) != wantErrCount {
		t.Fatalf("got %d rejected extensions, want %d (errs=%+v)", len(errs), wantErrCount, errs)
	}

	// Verify list_actions exposes trusted host extensions.
	reg := workspace.NewRegistry()
	bridge := &ActionBridge{DataDir: dataDir}
	execSvc, err := tools.NewExecutor(tools.ExecutorConfig{
		Registry: reg,
		DataDir:  dataDir,
		Actions:  bridge,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	res := execSvc.Execute(context.Background(), "list_actions", map[string]any{"category": "deploy"}, workspace.ModeRead)
	if res.IsError {
		t.Fatalf("list_actions failed: %s", res.Text)
	}
	var payload struct {
		Actions []map[string]any `json:"actions"`
	}
	if err := json.Unmarshal([]byte(res.Text), &payload); err != nil {
		t.Fatalf("decode list_actions: %v", err)
	}
	if len(payload.Actions) != 1 || payload.Actions[0]["source"] != "host_extension" || payload.Actions[0]["trusted"] != true {
		t.Fatalf("unexpected list_actions output: %+v", payload.Actions)
	}

	descs := bridge.SanitizedDescriptors()
	if len(descs) != 2 {
		t.Fatalf("expected 2 sanitized descriptors, got %+v", descs)
	}
}

func TestActionTrustStorePinRevokeAndConcurrentRace(t *testing.T) {
	dataDir := t.TempDir()
	wsDir := t.TempDir()
	scriptPath := filepath.Join(wsDir, "scripts", "deploy.sh")
	if err := os.MkdirAll(filepath.Dir(scriptPath), 0o755); err != nil {
		t.Fatalf("mkdir scripts: %v", err)
	}
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\necho ok\n"), 0o700); err != nil {
		t.Fatalf("write script: %v", err)
	}

	store, err := NewActionTrustStore(dataDir)
	if err != nil {
		t.Fatalf("NewActionTrustStore: %v", err)
	}

	pin, err := store.TrustAction(TrustActionInput{
		RepoKey:       "github.com/example/demo",
		WorkspaceRoot: wsDir,
		ActionID:      "deploy-staging",
		ScriptRelPath: "scripts/deploy.sh",
		Interpreter:   "sh",
		RiskTier:      "B",
		DefaultDryRun: true,
		Network:       "host",
	})
	if err != nil {
		t.Fatalf("TrustAction: %v", err)
	}
	if len(pin.SHA256) != 64 {
		t.Fatalf("expected 64-hex sha256, got %q", pin.SHA256)
	}

	// Cross-workspace isolation: a different workspace root must not match the pin.
	otherWS := t.TempDir()
	if _, ok := store.GetPin(otherWS, "github.com/example/demo", "deploy-staging"); ok {
		t.Fatal("pin leaked across workspace_root boundary")
	}
	if got, ok := store.GetPin(wsDir, "github.com/example/demo", "deploy-staging"); !ok || got.SHA256 != pin.SHA256 {
		t.Fatalf("GetPin mismatch: ok=%v pin=%+v", ok, got)
	}

	// Reload from disk and verify 0600 permissions on Unix.
	if runtime.GOOS != "windows" {
		info, stErr := os.Stat(filepath.Join(dataDir, trustedActionsFileName))
		if stErr != nil {
			t.Fatalf("stat trusted-actions.json: %v", stErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("trusted-actions.json mode = %04o, want 0600", info.Mode().Perm())
		}
	}
	reloaded, err := NewActionTrustStore(dataDir)
	if err != nil {
		t.Fatalf("reload NewActionTrustStore: %v", err)
	}
	if _, ok := reloaded.GetPin(wsDir, "github.com/example/demo", "deploy-staging"); !ok {
		t.Fatal("reloaded trust store missing persisted pin")
	}

	// TC-EXT-08: Revoke removes the pin cleanly.
	removed, err := reloaded.RevokeAction(wsDir, "github.com/example/demo", "deploy-staging")
	if err != nil || !removed {
		t.Fatalf("RevokeAction: removed=%v err=%v", removed, err)
	}
	if _, ok := reloaded.GetPin(wsDir, "github.com/example/demo", "deploy-staging"); ok {
		t.Fatal("pin still present after RevokeAction")
	}

	// TC-EXT-18: Concurrent TrustAction / RevokeAction / GetPin / ListPins under -race.
	var wg sync.WaitGroup
	for g := range 6 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := fmt.Sprintf("deploy-%d", idx)
			for range 10 {
				_, _ = store.TrustAction(TrustActionInput{
					RepoKey:       "github.com/example/demo",
					WorkspaceRoot: wsDir,
					ActionID:      id,
					ScriptRelPath: "scripts/deploy.sh",
					Interpreter:   "sh",
					RiskTier:      "B",
					DefaultDryRun: true,
				})
				_, _ = store.GetPin(wsDir, "github.com/example/demo", id)
				_ = store.ListPins()
				_, _ = store.RevokeAction(wsDir, "github.com/example/demo", id)
			}
		}(g)
	}
	wg.Wait()

	// File must still be valid JSON after heavy concurrent writes.
	if _, err := NewActionTrustStore(dataDir); err != nil {
		t.Fatalf("trusted-actions.json corrupted after concurrent writes: %v", err)
	}

	// Validate action bridge records redacted SQLite audit events.
	actStore, err := NewActivityStore(filepath.Join(dataDir, "logs"), LoggingConfig{Level: "info", PayloadMode: "preview"}, nil)
	if err != nil {
		t.Fatalf("NewActivityStore: %v", err)
	}
	defer func() { _ = actStore.Close() }()
	bridge := &ActionBridge{DataDir: dataDir, TrustStore: store, Activity: actStore}
	bridge.RecordActionAudit(tools.ActionAuditEvent{
		ActionID:      "repo:deploy-staging",
		WorkspaceID:   "ws-1",
		EffectiveTier: "B",
		DryRun:        true,
		SHA256:        strings.Repeat("a", 64),
		ExitCode:      0,
		DurationMS:    42,
		Status:        "ok",
		OutputPreview: "preview ok",
	})
	ops, _, err := actStore.QueryOperations(OperationFilter{Tool: "run_action", Limit: 5})
	if err != nil || len(ops) != 1 || ops[0].Action != "repo:deploy-staging" {
		t.Fatalf("expected recorded action audit op, got ops=%+v err=%v", ops, err)
	}
}

func TestActionTrustStoreOnChangeCallbackLiveReloadAndRace(t *testing.T) {
	dataDir := t.TempDir()
	wsDir := t.TempDir()
	scriptPath := filepath.Join(wsDir, "scripts", "deploy.sh")
	if err := os.MkdirAll(filepath.Dir(scriptPath), 0o755); err != nil {
		t.Fatalf("mkdir scripts: %v", err)
	}
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\necho ok\n"), 0o700); err != nil {
		t.Fatalf("write script: %v", err)
	}

	daemonStore, err := NewActionTrustStore(dataDir)
	if err != nil {
		t.Fatalf("NewActionTrustStore daemon: %v", err)
	}

	var changes atomic.Int32
	daemonStore.SetOnChange(func() {
		changes.Add(1)
		// Re-entering the store from inside the callback must not deadlock
		// (proves onChange is invoked outside s.mu) and must not re-trigger.
		_ = daemonStore.ListPins()
	})

	// No file on disk yet -> no callback.
	if _, ok := daemonStore.GetPin(wsDir, "github.com/example/demo", "deploy"); ok {
		t.Fatal("expected no pin before CLI trust")
	}
	if got := changes.Load(); got != 0 {
		t.Fatalf("expected 0 callbacks before change, got %d", got)
	}

	// External CLI process creates trusted-actions.json -> GetPin triggers onChange exactly once.
	cliStore, err := NewActionTrustStore(dataDir)
	if err != nil {
		t.Fatalf("NewActionTrustStore cli: %v", err)
	}
	if _, err := cliStore.TrustAction(TrustActionInput{
		WorkspaceRoot: wsDir,
		RepoKey:       "github.com/example/demo",
		ActionID:      "deploy",
		ScriptRelPath: "scripts/deploy.sh",
		Interpreter:   "sh",
		RiskTier:      "B",
	}); err != nil {
		t.Fatalf("cli TrustAction: %v", err)
	}

	if pin, ok := daemonStore.GetPin(wsDir, "github.com/example/demo", "deploy"); !ok || pin.ActionID != "deploy" {
		t.Fatalf("expected live-reloaded pin, got ok=%v pin=%+v", ok, pin)
	}
	if got := changes.Load(); got != 1 {
		t.Fatalf("expected 1 callback after GetPin reload, got %d", got)
	}

	// Repeated reads without disk changes must NOT re-trigger onChange.
	_, _ = daemonStore.GetPin(wsDir, "github.com/example/demo", "deploy")
	_ = daemonStore.ListPins()
	if got := changes.Load(); got != 1 {
		t.Fatalf("expected still 1 callback on unchanged disk, got %d", got)
	}

	// External CLI revokes pin -> ListPins triggers onChange once.
	if removed, err := cliStore.RevokeAction(wsDir, "github.com/example/demo", "deploy"); err != nil || !removed {
		t.Fatalf("cli RevokeAction: removed=%v err=%v", removed, err)
	}
	if pins := daemonStore.ListPins(); len(pins) != 0 {
		t.Fatalf("expected 0 pins after revoke, got %d", len(pins))
	}
	if got := changes.Load(); got != 2 {
		t.Fatalf("expected 2 callbacks after ListPins revoke reload, got %d", got)
	}

	// Removing trusted-actions.json on disk -> ListPins triggers onChange once.
	if err := os.Remove(filepath.Join(dataDir, trustedActionsFileName)); err != nil {
		t.Fatalf("remove trusted-actions.json: %v", err)
	}
	if pins := daemonStore.ListPins(); len(pins) != 0 {
		t.Fatalf("expected 0 pins after file removal, got %d", len(pins))
	}
	if got := changes.Load(); got != 3 {
		t.Fatalf("expected 3 callbacks after file removal reload, got %d", got)
	}
	_ = daemonStore.ListPins()
	if got := changes.Load(); got != 3 {
		t.Fatalf("expected still 3 callbacks after second read post-removal, got %d", got)
	}

	// Concurrent reads, callback swaps, and external disk updates under -race.
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := fmt.Sprintf("race-act-%d", idx)
			for range 10 {
				_, _ = cliStore.TrustAction(TrustActionInput{
					WorkspaceRoot: wsDir,
					RepoKey:       "github.com/example/demo",
					ActionID:      id,
					ScriptRelPath: "scripts/deploy.sh",
					Interpreter:   "sh",
					RiskTier:      "B",
				})
				_, _ = daemonStore.GetPin(wsDir, "github.com/example/demo", id)
				_ = daemonStore.ListPins()
				_, _ = cliStore.RevokeAction(wsDir, "github.com/example/demo", id)
			}
		}(g)
	}
	wg.Wait()
}
