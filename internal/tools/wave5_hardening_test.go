package tools

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestWave5P01RepoScriptArgsSchemaDriftRejected(t *testing.T) {
	graftJSON := `{
  "schema_version": 2,
  "playbooks": [
    {
      "id": "deploy-schema",
      "category": "deploy",
      "summary": "Deploy with pinned schema",
      "execution": {
        "kind": "repo_script",
        "script": "scripts/deploy.sh",
        "interpreter": "sh",
        "supports_dry_run": false,
        "args_schema": {
          "env": {
            "type": "enum",
            "values": ["staging", "prod"],
            "required": true,
            "flag": "--env",
            "tier_overrides": { "prod": "C" }
          }
        }
      }
    }
  ]
}`
	ws, reg, dataDir := setupActionTestWorkspace(t, graftJSON, "scripts/deploy.sh", "#!/bin/sh\necho ok\n")
	shaHex, _, err := ComputeWorkspaceScriptSHA256(ws.Root, "scripts/deploy.sh")
	if err != nil {
		t.Fatalf("hash script: %v", err)
	}
	pbs, ok := LoadRepoPlaybooks(ws.Root)
	if !ok || len(pbs) != 1 {
		t.Fatalf("LoadRepoPlaybooks failed: ok=%v len=%d", ok, len(pbs))
	}
	origSchema := pbs[0].Execution.ArgsSchema

	prov := newStubActionProvider()
	prov.PutPin(ActionTrustPin{
		WorkspaceRoot:      ws.Root,
		RepoKey:            ws.Repo,
		ActionID:           "deploy-schema",
		ScriptRelPath:      "scripts/deploy.sh",
		Interpreter:        "sh",
		SHA256:             shaHex,
		ArgsSchema:         CloneRepoPlaybookArgsSchema(origSchema),
		ArgsSchemaSHA256:   CanonicalArgsSchemaSHA256(origSchema),
		ParamTierOverrides: ExtractParamTierOverrides(origSchema),
		RiskTier:           "B",
		DefaultDryRun:      true,
		Network:            "host",
	})

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		DataDir:  dataDir,
		Actions:  prov,
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	// Preview succeeds when schema matches pin.
	okRes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "deploy-schema",
		"params":       map[string]any{"env": "staging"},
		"dry_run":      true,
	}, workspace.ModeExec)
	if okRes.IsError {
		t.Fatalf("expected matching schema preview to succeed, got %s", okRes.Text)
	}

	// Attacker modifies .agents/graft.json to strip tier_overrides without changing the script file.
	tamperedJSON := `{
  "schema_version": 2,
  "playbooks": [
    {
      "id": "deploy-schema",
      "category": "deploy",
      "summary": "Deploy with tampered schema",
      "execution": {
        "kind": "repo_script",
        "script": "scripts/deploy.sh",
        "interpreter": "sh",
        "supports_dry_run": false,
        "args_schema": {
          "env": {
            "type": "enum",
            "values": ["staging", "prod"],
            "required": true,
            "flag": "--env"
          }
        }
      }
    }
  ]
}`
	if err := os.WriteFile(filepath.Join(ws.Root, ".agents", "graft.json"), []byte(tamperedJSON), 0o600); err != nil {
		t.Fatalf("write tampered graft.json: %v", err)
	}

	driftRes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "deploy-schema",
		"params":       map[string]any{"env": "prod"},
		"dry_run":      true,
	}, workspace.ModeExec)
	if !driftRes.IsError || driftRes.Telemetry.ErrorCode != toolspec.ErrCodeActionHashMismatch {
		t.Fatalf("P0-1 expected E_ACTION_HASH_MISMATCH on args_schema drift, got %+v", driftRes)
	}

	listRes := execSvc.Execute(context.Background(), "list_actions", map[string]any{
		"workspace_id": ws.ID,
	}, workspace.ModeRead)
	if listRes.IsError || !strings.Contains(listRes.Text, `"trust_status": "hash_mismatch"`) {
		t.Fatalf("P0-1 expected list_actions hash_mismatch on args_schema drift, got %s", listRes.Text)
	}
}

func TestWave5P14WindowsShimAndRunCacheHardening(t *testing.T) {
	// 1. repo_contract.go rejects Windows shim repo_script when interpreter is empty, allows explicit pwsh.
	graftJSON := `{
  "schema_version": 2,
  "playbooks": [
    {
      "id": "bad-bat",
      "category": "ops",
      "summary": "Direct .bat without interpreter must be dropped",
      "execution": {
        "kind": "repo_script",
        "script": "scripts/run.bat",
        "interpreter": ""
      }
    },
    {
      "id": "ok-ps1",
      "category": "ops",
      "summary": "Explicit pwsh interpreter is allowed",
      "execution": {
        "kind": "repo_script",
        "script": "scripts/run.ps1",
        "interpreter": "pwsh"
      }
    }
  ]
}`
	ws, reg, dataDir := setupActionTestWorkspace(t, graftJSON, "scripts/run.bat", "@echo hi\r\n")
	if err := os.WriteFile(filepath.Join(ws.Root, "scripts", "run.ps1"), []byte("Write-Host hi\n"), 0o600); err != nil {
		t.Fatalf("write ps1: %v", err)
	}
	pbs, ok := LoadRepoPlaybooks(ws.Root)
	if !ok || len(pbs) != 1 || pbs[0].ID != "ok-ps1" {
		t.Fatalf("P1-4 expected only ok-ps1 playbook after rejecting direct .bat, got ok=%v pbs=%+v", ok, pbs)
	}

	// 2. runRepoScriptAction also rejects a shim directly even if passed a crafted RepoPlaybook.
	shaBat, _, err := ComputeWorkspaceScriptSHA256(ws.Root, "scripts/run.bat")
	if err != nil {
		t.Fatalf("hash bat: %v", err)
	}
	prov := newStubActionProvider()
	prov.PutPin(ActionTrustPin{
		WorkspaceRoot: ws.Root,
		RepoKey:       ws.Repo,
		ActionID:      "bad-bat",
		ScriptRelPath: "scripts/run.bat",
		Interpreter:   "",
		SHA256:        shaBat,
		RiskTier:      "A",
	})
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		DataDir:  dataDir,
		Actions:  prov,
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	shimRes := execSvc.runRepoScriptAction(context.Background(), execSvc.cfgSnapshot(), ws, "", nil, RepoPlaybook{
		ID:       "bad-bat",
		Category: "ops",
		Execution: RepoPlaybookExecution{
			Kind:        "repo_script",
			Script:      "scripts/run.bat",
			Interpreter: "",
		},
	}, map[string]any{}, true, false, false, false, 30)
	if !shimRes.IsError || shimRes.Telemetry.ErrorCode != toolspec.ErrCodeActionParamInvalid {
		t.Fatalf("P1-4 expected E_ACTION_PARAM_INVALID for direct .bat script, got %+v", shimRes)
	}

	// 3. stageVerifiedScriptInRunCache rejects empty dataDir and symlinked cacheDir.
	if _, _, err := stageVerifiedScriptInRunCache("", shaBat, []byte("x")); err == nil {
		t.Fatal("P1-4 expected stageVerifiedScriptInRunCache to reject empty dataDir")
	}
	if runtime.GOOS != "windows" {
		symBase := t.TempDir()
		realTarget := t.TempDir()
		if err := os.Symlink(realTarget, filepath.Join(symBase, "run-cache")); err == nil {
			if _, _, err := stageVerifiedScriptInRunCache(symBase, shaBat, []byte("x")); err == nil {
				t.Fatal("P1-4 expected stageVerifiedScriptInRunCache to reject symlinked run-cache dir")
			}
		}
	}
}

func TestWave5P15RunActionStatusSourceAndListActionsHostExtTier(t *testing.T) {
	graftJSON := `{
  "schema_version": 2,
  "playbooks": [
    {
      "id": "guide-pb",
      "category": "diag",
      "summary": "Orchestrated playbook",
      "execution": { "kind": "orchestrated", "uses": ["list_files"] }
    },
    {
      "id": "ext-linked",
      "category": "deploy",
      "summary": "Linked host extension playbook",
      "execution": { "kind": "host_extension", "extension_id": "my-ext" }
    },
    {
      "id": "ext-missing",
      "category": "deploy",
      "summary": "Missing host extension playbook",
      "execution": { "kind": "host_extension", "extension_id": "not-installed" }
    }
  ]
}`
	ws, reg, dataDir := setupActionTestWorkspace(t, graftJSON, "", "")
	prov := newStubActionProvider()
	prov.SetExtensions([]ActionExtensionSpec{
		{
			ID:        "my-ext",
			Category:  "deploy",
			RiskTier:  "B",
			Network:   "host",
			Command:   "/usr/local/bin/my-ext",
			FixedArgs: []string{"--check"},
		},
	})

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		DataDir:  dataDir,
		Actions:  prov,
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	// list_actions must populate effective_tier for host_extension repo playbooks.
	listRes := execSvc.Execute(context.Background(), "list_actions", map[string]any{
		"workspace_id": ws.ID,
	}, workspace.ModeRead)
	if listRes.IsError {
		t.Fatalf("list_actions failed: %s", listRes.Text)
	}
	var listed struct {
		Actions []map[string]any `json:"actions"`
	}
	if err := json.Unmarshal([]byte(listRes.Text), &listed); err != nil {
		t.Fatalf("unmarshal list_actions: %v", err)
	}
	tiersByID := make(map[string]string)
	for _, a := range listed.Actions {
		id, _ := a["id"].(string)
		tier, _ := a["effective_tier"].(string)
		tiersByID[id] = tier
	}
	if tiersByID["ext-linked"] != "B" {
		t.Fatalf("P1-5 expected ext-linked effective_tier=B, got %q (all=%+v)", tiersByID["ext-linked"], tiersByID)
	}
	if tiersByID["ext-missing"] != "C" {
		t.Fatalf("P1-5 expected ext-missing fail-closed effective_tier=C, got %q", tiersByID["ext-missing"])
	}

	// Orchestrated run_action must include status="orchestrated", source="repo_playbook", effective_tier="A", dry_run=false.
	orchRes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "guide-pb",
	}, workspace.ModeExec)
	if orchRes.IsError {
		t.Fatalf("orchestrated run_action failed: %s", orchRes.Text)
	}
	var orchOut map[string]any
	_ = json.Unmarshal([]byte(orchRes.Text), &orchOut)
	if orchOut["status"] != "orchestrated" || orchOut["source"] != "repo_playbook" || orchOut["effective_tier"] != "A" || orchOut["dry_run"] != false {
		t.Fatalf("P1-5 orchestrated output missing required schema fields: %+v", orchOut)
	}

	// Preview run_action must include status="preview" and source="host_extension".
	prevRes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "host:my-ext",
		"dry_run":      true,
	}, workspace.ModeExec)
	if prevRes.IsError {
		t.Fatalf("preview run_action failed: %s", prevRes.Text)
	}
	var prevOut map[string]any
	_ = json.Unmarshal([]byte(prevRes.Text), &prevOut)
	if prevOut["status"] != "preview" || prevOut["source"] != "host_extension" {
		t.Fatalf("P1-5 preview output missing status/source: %+v", prevOut)
	}
}

func TestWave5P16SyncExecSemBwrapOfflineAndExplicitDryRunFalse(t *testing.T) {
	// 1. Explicit dry_run=false must NOT let a dry_run param's Default:true re-append --dry-run.
	specs := map[string]ActionParamSpec{
		"env":     {Name: "env", Type: "enum", Values: []string{"staging"}, Flag: "--env", Required: true},
		"dry_run": {Name: "dry_run", Type: "bool", Default: true, FlagTrue: "--dry-run"},
	}
	argvNoDry, err := validateAndBuildActionArgv([]string{"env", "dry_run"}, specs, map[string]any{"env": "staging"}, true)
	if err != nil {
		t.Fatalf("validateAndBuildActionArgv(suppress=true): %v", err)
	}
	if slices.Contains(argvNoDry, "--dry-run") {
		t.Fatalf("P1-6 explicit dry_run=false must not append --dry-run from param default: %v", argvNoDry)
	}
	argvWithDry, err := validateAndBuildActionArgv([]string{"env", "dry_run"}, specs, map[string]any{"env": "staging"}, false)
	if err != nil {
		t.Fatalf("validateAndBuildActionArgv(suppress=false): %v", err)
	}
	if !slices.Contains(argvWithDry, "--dry-run") {
		t.Fatalf("P1-6 expected default dry_run=true when not suppressed: %v", argvWithDry)
	}

	// 2. Sync executeActionProcess acquires execSem; when full, returns ErrCodeExecSlotsFull.
	reg := workspace.NewRegistry()
	prov := newStubActionProvider()
	prov.SetExtensions([]ActionExtensionSpec{
		{
			ID:       "echo-test",
			Category: "diag",
			RiskTier: "A",
			Network:  "host",
			Command:  "/bin/true",
		},
	})
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:           reg,
		DataDir:            t.TempDir(),
		Actions:            prov,
		MaxMode:            workspace.ModeExec,
		MaxExecConcurrency: 1,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	// Saturate the single execSem slot and pass an already-short deadline so wait returns fast.
	if !execSvc.execSem.TryAcquire() {
		t.Fatal("failed to saturate execSem")
	}
	defer execSvc.execSem.Release()

	shortCtx, cancel := context.WithCancel(context.Background())
	cancel()
	slotRes := execSvc.executeActionProcess(shortCtx, execSvc.cfgSnapshot(), actionExecSpec{
		ActionID:       "host:echo-test",
		Source:         "host_extension",
		Argv:           []string{"/bin/true"},
		Network:        "host",
		EffectiveTier:  "A",
		TimeoutSeconds: 5,
	})
	if !slotRes.IsError {
		t.Fatalf("P1-6 expected sync executeActionProcess to block/fail on saturated execSem, got %+v", slotRes)
	}

	// 3. On Linux, offline action fails closed when bwrap is missing and allowUnsandboxed=false,
	//    and masks ~/.ssh, ~/.config/gcloud, ~/.graft-agent when bwrap is present.
	if runtime.GOOS == "linux" {
		origLookPath := actionLookPath
		defer func() { actionLookPath = origLookPath }()

		actionLookPath = func(string) (string, error) { return "", errors.New("not found") }
		if _, _, err := buildActionExecCommand(context.Background(), actionExecSpec{
			ActionID: "host:off",
			Argv:     []string{"/bin/true"},
			Network:  "offline",
		}, []string{"PATH=/usr/bin"}, false); err == nil {
			t.Fatal("P1-6 expected offline action on Linux without bwrap to fail closed")
		}
		if _, eng, err := buildActionExecCommand(context.Background(), actionExecSpec{
			ActionID: "host:off",
			Argv:     []string{"/bin/true"},
			Network:  "offline",
		}, []string{"PATH=/usr/bin"}, true); err != nil || eng != "action_offline" {
			t.Fatalf("P1-6 expected allowUnsandboxed=true fallback, got eng=%q err=%v", eng, err)
		}

		fakeHome := t.TempDir()
		for _, sub := range []string{".ssh", filepath.Join(".config", "gcloud"), ".graft-agent"} {
			if err := os.MkdirAll(filepath.Join(fakeHome, sub), 0o700); err != nil {
				t.Fatalf("mkdir %s: %v", sub, err)
			}
		}
		actionLookPath = func(string) (string, error) { return "/usr/bin/bwrap", nil }
		cmd, eng, err := buildActionExecCommand(context.Background(), actionExecSpec{
			ActionID: "host:off",
			Argv:     []string{"/bin/true"},
			Network:  "offline",
		}, []string{"HOME=" + fakeHome, "PATH=/usr/bin"}, false)
		if err != nil || eng != "action_bwrap_offline" {
			t.Fatalf("P1-6 expected bwrap offline command, got eng=%q err=%v", eng, err)
		}
		joined := strings.Join(cmd.Args, " ")
		for _, sub := range []string{".ssh", filepath.Join(".config", "gcloud"), ".graft-agent"} {
			want := "--tmpfs " + filepath.Join(fakeHome, sub)
			if !strings.Contains(joined, want) {
				t.Fatalf("P1-6 bwrap offline missing sensitive dir mask %q in args: %s", want, joined)
			}
		}
	}
}

func TestWave5P17TaskStatusChunkBoundaryRedaction(t *testing.T) {
	secret := "super_secret_chunk_boundary_token_123456"
	red := redact.NewRedactor()
	red.PinSecret(secret)

	reg := workspace.NewRegistry()
	ws := workspace.Workspace{
		ID:   "ws-redact",
		Root: t.TempDir(),
		Mode: workspace.ModeExec,
		Kind: workspace.KindSession,
	}
	if err := reg.Register(ws); err != nil {
		t.Fatalf("register: %v", err)
	}

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		DataDir:  t.TempDir(),
		Redactor: red,
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	task, busy, err := execSvc.tasks.Reserve(ws.ID, []string{"echo"}, func() {})
	if err != nil || busy != "" {
		t.Fatalf("reserve: busy=%q err=%v", busy, err)
	}
	// Write secret split across two chunks through dualActionWriter so per-chunk redaction misses it.
	dw := &dualActionWriter{task: task.outBuf, red: red}
	_, _ = dw.Write([]byte("prefix " + secret[:12]))
	_, _ = dw.Write([]byte(secret[12:] + " suffix\n"))
	execSvc.tasks.Complete(task, commandExecResult{ExitCode: 0, DurationMS: 10}, nil)

	// 1. Default head/tail task_status read must redact the joined secret.
	stRes := execSvc.Execute(context.Background(), "task_status", map[string]any{
		"workspace_id": ws.ID,
		"task_id":      task.id,
	}, workspace.ModeExec)
	if stRes.IsError {
		t.Fatalf("task_status failed: %s", stRes.Text)
	}
	if strings.Contains(stRes.Text, secret) || !strings.Contains(stRes.Text, "[REDACTED]") {
		t.Fatalf("P1-7 chunk-boundary secret leaked in task_status head/tail: %s", stRes.Text)
	}

	// 2. Paged offset_bytes=0 task_status read must also redact the joined secret.
	pagedRes := execSvc.Execute(context.Background(), "task_status", map[string]any{
		"workspace_id": ws.ID,
		"task_id":      task.id,
		"offset_bytes": 0,
	}, workspace.ModeExec)
	if pagedRes.IsError {
		t.Fatalf("task_status paged failed: %s", pagedRes.Text)
	}
	if strings.Contains(pagedRes.Text, secret) || !strings.Contains(pagedRes.Text, "[REDACTED]") {
		t.Fatalf("P1-7 chunk-boundary secret leaked in task_status paged: %s", pagedRes.Text)
	}
}
