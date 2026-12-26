package agent

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/workspace"
)

func TestActionTrustCategoryPinningAndMonotonicMerge(t *testing.T) {
	dataDir := t.TempDir()
	wsDir := t.TempDir()
	scriptPath := filepath.Join(wsDir, "scripts", "release.sh")
	if err := os.MkdirAll(filepath.Dir(scriptPath), 0o755); err != nil {
		t.Fatalf("mkdir scripts: %v", err)
	}
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\necho release\n"), 0o700); err != nil {
		t.Fatalf("write script: %v", err)
	}

	store, err := NewActionTrustStore(dataDir)
	if err != nil {
		t.Fatalf("NewActionTrustStore: %v", err)
	}

	// Invalid category rejected.
	if _, err := store.TrustAction(TrustActionInput{
		WorkspaceRoot: wsDir,
		RepoKey:       "github.com/example/demo",
		ActionID:      "release-app",
		Category:      "not-a-category",
		ScriptRelPath: "scripts/release.sh",
		Interpreter:   "sh",
		RiskTier:      "B",
	}); err == nil {
		t.Fatal("expected invalid category to be rejected")
	}

	// Valid category persisted, reloaded, and advertised in SanitizedDescriptors.
	pin, err := store.TrustAction(TrustActionInput{
		WorkspaceRoot: wsDir,
		RepoKey:       "github.com/example/demo",
		ActionID:      "release-app",
		Category:      "Release",
		ScriptRelPath: "scripts/release.sh",
		Interpreter:   "sh",
		RiskTier:      "B",
		DefaultDryRun: true,
	})
	if err != nil {
		t.Fatalf("TrustAction: %v", err)
	}
	if pin.Category != "release" {
		t.Fatalf("pin.Category = %q, want release", pin.Category)
	}

	bridge := &ActionBridge{DataDir: dataDir, TrustStore: store}
	descs := bridge.SanitizedDescriptors()
	if len(descs) != 1 || descs[0].ActionID != "repo:release-app" || descs[0].Category != "release" {
		t.Fatalf("expected repo:release-app with category=release, got %+v", descs)
	}

	// mergeActionDescriptorMonotonic fills empty Category and prefers higher-tier Category on escalation.
	mergedFill := mergeActionDescriptorMonotonic(
		protocol.ActionDescriptor{ActionID: "repo:x", BaseTier: "B"},
		protocol.ActionDescriptor{ActionID: "repo:x", BaseTier: "B", Category: "deploy"},
	)
	if mergedFill.Category != "deploy" {
		t.Fatalf("expected filled category=deploy, got %+v", mergedFill)
	}
	mergedEsc := mergeActionDescriptorMonotonic(
		protocol.ActionDescriptor{ActionID: "repo:x", BaseTier: "A", Category: "diag", Source: "repo_playbook"},
		protocol.ActionDescriptor{ActionID: "repo:x", BaseTier: "C", Category: "release", Source: "repo_script", Destructive: true},
	)
	if mergedEsc.BaseTier != "C" || !mergedEsc.Destructive || mergedEsc.Category != "release" || mergedEsc.Source != "repo_script" {
		t.Fatalf("unexpected monotonic escalation merge: %+v", mergedEsc)
	}
}

func TestActionBridgeAdvertisesOrchestratedAndHostExtensionAliasesOnly(t *testing.T) {
	dataDir := t.TempDir()
	extDir := ExtensionsDir(dataDir)
	if err := os.MkdirAll(extDir, 0o700); err != nil {
		t.Fatalf("mkdir extensions: %v", err)
	}
	extJSON := `{
  "schema_version": 1,
  "id": "corp-deploy",
  "category": "deploy",
  "risk_tier": "B",
  "default_dry_run": true,
  "entrypoint": { "command": "/usr/local/bin/corp-deploy" },
  "params": [
    {
      "name": "env",
      "type": "enum",
      "values": ["staging", "prod"],
      "flag": "--env",
      "tier_overrides": { "prod": "C" }
    }
  ]
}`
	if err := os.WriteFile(filepath.Join(extDir, "corp-deploy.json"), []byte(extJSON), 0o600); err != nil {
		t.Fatalf("write ext: %v", err)
	}

	wsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsDir, ".agents"), 0o755); err != nil {
		t.Fatalf("mkdir .agents: %v", err)
	}
	graftJSON := `{
  "schema_version": 2,
  "playbooks": [
    {
      "id": "ci-check",
      "category": "test",
      "summary": "Orchestrated CI check",
      "execution": { "kind": "orchestrated", "uses": ["run_tests", "run_check"] }
    },
    {
      "id": "deploy-alias",
      "category": "ops",
      "summary": "Alias to corp-deploy host extension",
      "execution": { "kind": "host_extension", "extension_id": "corp-deploy" }
    },
    {
      "id": "missing-ext-alias",
      "category": "ops",
      "summary": "Alias to missing extension",
      "execution": { "kind": "host_extension", "extension_id": "nonexistent-ext" }
    },
    {
      "id": "untrusted-script",
      "category": "deploy",
      "summary": "Untrusted repo script must remain hidden",
      "execution": { "kind": "repo_script", "script": "scripts/bad.sh", "interpreter": "sh" }
    }
  ]
}`
	if err := os.WriteFile(filepath.Join(wsDir, ".agents", "graft.json"), []byte(graftJSON), 0o600); err != nil {
		t.Fatalf("write graft.json: %v", err)
	}

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:   "ws-orch",
		Root: wsDir,
		Repo: "github.com/example/orch",
		Mode: workspace.ModeExec,
		Kind: workspace.KindSession,
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	store, err := NewActionTrustStore(dataDir)
	if err != nil {
		t.Fatalf("NewActionTrustStore: %v", err)
	}
	bridge := &ActionBridge{
		DataDir:    dataDir,
		TrustStore: store,
		Registry:   reg,
	}

	descs := bridge.SanitizedDescriptors()
	byID := make(map[string]protocol.ActionDescriptor, len(descs))
	for _, d := range descs {
		byID[d.ActionID] = d
	}

	if _, ok := byID["host:corp-deploy"]; !ok {
		t.Fatalf("missing host:corp-deploy descriptor: %+v", descs)
	}
	orch, ok := byID["repo:ci-check"]
	if !ok {
		t.Fatalf("missing orchestrated repo:ci-check descriptor: %+v", descs)
	}
	if orch.BaseTier != "A" || orch.Category != "test" || orch.Destructive || orch.DefaultDryRun {
		t.Fatalf("unexpected orchestrated descriptor: %+v", orch)
	}

	alias, ok := byID["repo:deploy-alias"]
	if !ok {
		t.Fatalf("missing resolved host_extension alias repo:deploy-alias: %+v", descs)
	}
	if alias.BaseTier != "B" || alias.Category != "deploy" || !alias.DefaultDryRun || alias.EffectiveTier(map[string]any{"env": "prod"}) != "C" {
		t.Fatalf("resolved host_extension alias did not inherit host extension tier/overrides: %+v", alias)
	}

	if _, leaked := byID["repo:missing-ext-alias"]; leaked {
		t.Fatalf("unresolved host_extension alias must not be advertised: %+v", descs)
	}
	if _, leaked := byID["repo:untrusted-script"]; leaked {
		t.Fatalf("untrusted repo_script must remain unadvertised (fail closed): %+v", descs)
	}
}

func TestActionTrustStoreEdgeCasesSameFileCorruptNilAndQuietList(t *testing.T) {
	// 1. Nil receiver guards must never panic.
	var nilStore *ActionTrustStore
	nilStore.SetOnChange(func() {})
	if _, err := nilStore.TrustAction(TrustActionInput{ActionID: "a"}); err == nil {
		t.Fatal("nil TrustAction should return error")
	}
	if _, err := nilStore.RevokeAction("/tmp", "", "a"); err == nil {
		t.Fatal("nil RevokeAction should return error")
	}
	if _, ok := nilStore.GetPin("/tmp", "", "a"); ok {
		t.Fatal("nil GetPin should return false")
	}
	if pins := nilStore.ListPins(); pins != nil {
		t.Fatalf("nil ListPins = %+v, want nil", pins)
	}
	if pins := nilStore.listPinsQuiet(); pins != nil {
		t.Fatalf("nil listPinsQuiet = %+v, want nil", pins)
	}

	dataDir := t.TempDir()
	wsDir := t.TempDir()
	scriptPath := filepath.Join(wsDir, "scripts", "run.sh")
	if err := os.MkdirAll(filepath.Dir(scriptPath), 0o755); err != nil {
		t.Fatalf("mkdir scripts: %v", err)
	}
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\necho hi\n"), 0o700); err != nil {
		t.Fatalf("write script: %v", err)
	}

	store, err := NewActionTrustStore(dataDir)
	if err != nil {
		t.Fatalf("NewActionTrustStore: %v", err)
	}
	if _, err := store.TrustAction(TrustActionInput{
		WorkspaceRoot: wsDir,
		RepoKey:       "github.com/example/demo",
		ActionID:      "act-aa",
		Category:      "ops",
		ScriptRelPath: "scripts/run.sh",
		Interpreter:   "sh",
		RiskTier:      "B",
	}); err != nil {
		t.Fatalf("TrustAction: %v", err)
	}

	var onChangeCount atomic.Int32
	store.SetOnChange(func() {
		onChangeCount.Add(1)
	})

	// 2. Atomic replace with SAME file size AND SAME mtime must still reload via !os.SameFile.
	trustPath := filepath.Join(dataDir, trustedActionsFileName)
	origInfo, err := os.Lstat(trustPath)
	if err != nil {
		t.Fatalf("lstat orig: %v", err)
	}
	origBytes, err := os.ReadFile(trustPath)
	if err != nil {
		t.Fatalf("read orig: %v", err)
	}
	var doc TrustedActionsFile
	if err := json.Unmarshal(origBytes, &doc); err != nil {
		t.Fatalf("unmarshal orig: %v", err)
	}
	// Replace "act-aa" with "act-bb" (exact same byte length!).
	doc.Pins[0].ActionID = "act-bb"
	nextBytes, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatalf("marshal next: %v", err)
	}
	nextBytes = append(nextBytes, '\n')
	if len(nextBytes) != len(origBytes) {
		t.Fatalf("expected equal byte lengths (%d vs %d)", len(nextBytes), len(origBytes))
	}
	tmpPath := filepath.Join(dataDir, "trusted-actions.same-size.tmp")
	if err := os.WriteFile(tmpPath, nextBytes, 0o600); err != nil {
		t.Fatalf("write tmp: %v", err)
	}
	// Restore exact original mtime before atomic rename to force mtime+size equality.
	if err := os.Chtimes(tmpPath, origInfo.ModTime(), origInfo.ModTime()); err != nil {
		t.Fatalf("chtimes tmp: %v", err)
	}
	if err := os.Rename(tmpPath, trustPath); err != nil {
		t.Fatalf("rename tmp: %v", err)
	}

	// SanitizedDescriptors uses listPinsQuiet(): must reload act-bb WITHOUT invoking onChange!
	bridge := &ActionBridge{DataDir: dataDir, TrustStore: store}
	descs := bridge.SanitizedDescriptors()
	if len(descs) != 1 || descs[0].ActionID != "repo:act-bb" {
		t.Fatalf("expected SanitizedDescriptors to reload repo:act-bb via os.SameFile, got %+v", descs)
	}
	if got := onChangeCount.Load(); got != 0 {
		t.Fatalf("SanitizedDescriptors (listPinsQuiet) must not trigger onChange, got %d", got)
	}

	// 3. Corrupting trusted-actions.json on disk must clear in-memory pins (fail closed) and notify once.
	corruptTmp := filepath.Join(dataDir, "trusted-actions.corrupt.tmp")
	if err := os.WriteFile(corruptTmp, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatalf("write corrupt tmp: %v", err)
	}
	if err := os.Rename(corruptTmp, trustPath); err != nil {
		t.Fatalf("rename corrupt: %v", err)
	}
	if _, ok := store.GetPin(wsDir, "github.com/example/demo", "act-bb"); ok {
		t.Fatal("expected corrupt trusted-actions.json to fail closed and clear pins")
	}
	if pins := store.ListPins(); len(pins) != 0 {
		t.Fatalf("expected 0 pins after corruption, got %+v", pins)
	}
	if got := onChangeCount.Load(); got != 1 {
		t.Fatalf("expected onChange to fire once when corruption cleared pins, got %d", got)
	}
	// Subsequent reads against the unchanged corrupt file must not re-fire onChange.
	_ = store.ListPins()
	if got := onChangeCount.Load(); got != 1 {
		t.Fatalf("expected still 1 onChange callback on unchanged corrupt file, got %d", got)
	}
}

// TestExecWorkerStubbornHelperProcess sends hello then ignores shutdown frames to verify
// ExecWorkerManager.Stop timeout kill path via killWorkerProcessGroup.
func TestExecWorkerStubbornHelperProcess(t *testing.T) {
	if os.Getenv("GRAFT_TEST_EXEC_WORKER_STUBBORN") != "1" {
		return
	}
	exe, _ := os.Executable()
	ipc := NewIPCConn(os.Stdin, os.Stdout)
	_ = ipc.Send(WorkerFrame{
		Type:            "hello",
		Role:            "exec",
		ProtocolVersion: IPCProtocolVersion,
		BinarySHA256:    BinarySHA256(exe),
		WorkerVersion:   "1.13.0-stubborn",
		PID:             os.Getpid(),
	})
	time.Sleep(30 * time.Second)
	os.Exit(0)
}

func TestExecWorkerStopReReadsActiveCmdAndKillWorkerProcessGroup(t *testing.T) {
	// Safe no-ops on nil cmd / nil Process.
	killWorkerProcessGroup(nil)
	killWorkerProcessGroup(&exec.Cmd{})

	t.Setenv("GRAFT_TEST_EXEC_WORKER_STUBBORN", "1")
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	mgr := NewExecWorkerManager(ExecWorkerConfig{
		Executable:       exe,
		Subcommand:       []string{"-test.run=^TestExecWorkerStubbornHelperProcess$"},
		StateDir:         t.TempDir(),
		Version:          "1.13.0-stubborn",
		HandshakeTimeout: 5 * time.Second,
		ShutdownTimeout:  150 * time.Millisecond,
		HangPingInterval: 10 * time.Second,
		HangTimeout:      30 * time.Second,
	})
	if err := mgr.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if pid := mgr.PID(); pid <= 0 {
		t.Fatalf("expected running worker PID > 0, got %d", pid)
	}

	stopStart := time.Now()
	if err := mgr.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if dur := time.Since(stopStart); dur > 5*time.Second {
		t.Fatalf("Stop took too long (%s); timeout killWorkerProcessGroup failed", dur)
	}
	if st := mgr.Status(); st.State != "stopped" {
		t.Fatalf("expected stopped state after Stop, got %+v", st)
	}
}
