package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

type stubActionProvider struct {
	mu      sync.RWMutex
	exts    []ActionExtensionSpec
	pins    map[string]ActionTrustPin
	audits  []ActionAuditEvent
	cloudFn func(context.Context) map[string]any
}

func newStubActionProvider() *stubActionProvider {
	return &stubActionProvider{pins: make(map[string]ActionTrustPin)}
}

func (p *stubActionProvider) pinKey(wsRoot, actionID string) string {
	return filepath.Clean(wsRoot) + "::" + strings.ToLower(strings.TrimSpace(actionID))
}

func (p *stubActionProvider) SetExtensions(exts []ActionExtensionSpec) {
	p.mu.Lock()
	p.exts = append([]ActionExtensionSpec(nil), exts...)
	p.mu.Unlock()
}

func (p *stubActionProvider) PutPin(pin ActionTrustPin) {
	p.mu.Lock()
	p.pins[p.pinKey(pin.WorkspaceRoot, pin.ActionID)] = pin
	p.mu.Unlock()
}

func (p *stubActionProvider) DeletePin(wsRoot, actionID string) {
	p.mu.Lock()
	delete(p.pins, p.pinKey(wsRoot, actionID))
	p.mu.Unlock()
}

func (p *stubActionProvider) ListHostExtensions() []ActionExtensionSpec {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return append([]ActionExtensionSpec(nil), p.exts...)
}

func (p *stubActionProvider) LookupTrustPin(wsRoot, _, actionID string) (ActionTrustPin, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	pin, ok := p.pins[p.pinKey(wsRoot, actionID)]
	return pin, ok
}

func (p *stubActionProvider) CloudReadiness(ctx context.Context) map[string]any {
	if p.cloudFn != nil {
		return p.cloudFn(ctx)
	}
	return nil
}

func (p *stubActionProvider) RecordActionAudit(ev ActionAuditEvent) {
	p.mu.Lock()
	p.audits = append(p.audits, ev)
	p.mu.Unlock()
}

func (p *stubActionProvider) Audits() []ActionAuditEvent {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return append([]ActionAuditEvent(nil), p.audits...)
}

func setupActionTestWorkspace(t *testing.T, graftJSON string, scriptRel, scriptBody string) (ws workspace.Workspace, reg *workspace.Registry, dataDir string) {
	t.Helper()
	wsDir := t.TempDir()
	dataDir = t.TempDir()
	if graftJSON != "" {
		p := filepath.Join(wsDir, ".agents", "graft.json")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir .agents: %v", err)
		}
		if err := os.WriteFile(p, []byte(graftJSON), 0o600); err != nil {
			t.Fatalf("write graft.json: %v", err)
		}
	}
	if scriptRel != "" {
		sp := filepath.Join(wsDir, filepath.FromSlash(scriptRel))
		if err := os.MkdirAll(filepath.Dir(sp), 0o755); err != nil {
			t.Fatalf("mkdir script dir: %v", err)
		}
		if err := os.WriteFile(sp, []byte(scriptBody), 0o700); err != nil {
			t.Fatalf("write script: %v", err)
		}
	}
	reg = workspace.NewRegistry()
	ws = workspace.Workspace{
		ID:   "ws-act",
		Root: wsDir,
		Repo: "github.com/example/repo",
		Mode: workspace.ModeExec,
		Kind: workspace.KindSession,
	}
	if err := reg.Register(ws); err != nil {
		t.Fatalf("reg.Register: %v", err)
	}
	return ws, reg, dataDir
}

func TestActionRunnerRepoScriptTrustPipeline(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh repo_script execution test runs on Unix")
	}

	graftJSON := `{
  "schema_version": 2,
  "playbooks": [
    {
      "id": "deploy-staging",
      "category": "deploy",
      "summary": "Deploy staging without SSH",
      "execution": {
        "kind": "repo_script",
        "script": "scripts/deploy.sh",
        "interpreter": "sh",
        "supports_dry_run": true,
        "args_schema": {
          "env": { "type": "enum", "values": ["staging", "canary", "prod"], "required": true, "flag": "--env", "tier_overrides": { "prod": "C" } },
          "version": { "type": "string", "pattern": "^v[0-9]+\\.[0-9]+\\.[0-9]+$", "required": true, "flag": "--version" },
          "count": { "type": "int", "min": 1, "max": 10, "flag": "--count" },
          "config": { "type": "relpath", "flag": "--config" }
        }
      }
    }
  ]
}`
	scriptBody := "#!/bin/sh\necho \"ARGS:$*\"\necho \"DRY:$GRAFT_ACTION_DRY_RUN\"\n"
	ws, reg, dataDir := setupActionTestWorkspace(t, graftJSON, "scripts/deploy.sh", scriptBody)
	prov := newStubActionProvider()
	red := redact.NewRedactor()

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		DataDir:  dataDir,
		Actions:  prov,
		Redactor: red,
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	// TC-EXT-04: Untrusted repo_script returns E_ACTION_UNTRUSTED + trust_hint without launching subprocess.
	untrustedRes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "deploy-staging",
		"params":       map[string]any{"env": "staging", "version": "v1.0.0"},
	}, workspace.ModeExec)
	if !untrustedRes.IsError || untrustedRes.Telemetry.ErrorCode != toolspec.ErrCodeActionUntrusted {
		t.Fatalf("TC-EXT-04 expected E_ACTION_UNTRUSTED, got %+v", untrustedRes)
	}
	if !strings.Contains(untrustedRes.Text, "graft-agent action trust") {
		t.Fatalf("TC-EXT-04 missing trust hint: %s", untrustedRes.Text)
	}

	// Pin the script SHA-256.
	shaHex, _, err := ComputeWorkspaceScriptSHA256(ws.Root, "scripts/deploy.sh")
	if err != nil {
		t.Fatalf("ComputeWorkspaceScriptSHA256: %v", err)
	}
	prov.PutPin(ActionTrustPin{
		WorkspaceRoot: ws.Root,
		RepoKey:       ws.Repo,
		ActionID:      "deploy-staging",
		ScriptRelPath: "scripts/deploy.sh",
		Interpreter:   "sh",
		SHA256:        shaHex,
		RiskTier:      "B",
		DefaultDryRun: true,
		Network:       "host",
	})

	// TC-EXT-05: Trusted script with dry_run=true runs with --dry-run and returns dry_run=true.
	dryRes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "deploy-staging",
		"params":       map[string]any{"env": "staging", "version": "v1.2.3"},
		"dry_run":      true,
	}, workspace.ModeExec)
	if dryRes.IsError {
		t.Fatalf("TC-EXT-05 unexpected error: %s", dryRes.Text)
	}
	var dryOut map[string]any
	if err := json.Unmarshal([]byte(dryRes.Text), &dryOut); err != nil {
		t.Fatalf("decode dry output: %v", err)
	}
	if dryOut["dry_run"] != true || !strings.Contains(fmt.Sprint(dryOut["output"]), "--dry-run") {
		t.Fatalf("TC-EXT-05 expected --dry-run execution, got %+v", dryOut)
	}

	// TC-EXT-06: Omitting dry_run on Tier B defaults to dry_run=true.
	defRes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "deploy-staging",
		"params":       map[string]any{"env": "staging", "version": "v1.2.3"},
	}, workspace.ModeExec)
	if defRes.IsError {
		t.Fatalf("TC-EXT-06 unexpected error: %s", defRes.Text)
	}
	var defOut map[string]any
	_ = json.Unmarshal([]byte(defRes.Text), &defOut)
	if defOut["dry_run"] != true || !strings.Contains(fmt.Sprint(defOut["output"]), "DRY:1") {
		t.Fatalf("TC-EXT-06 expected default dry_run=true, got %+v", defOut)
	}

	// TC-EXT-10: Parameter-level tier override env=prod escalates to Tier C -> requires confirm=true.
	prodNoConfirm := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "deploy-staging",
		"params":       map[string]any{"env": "prod", "version": "v1.2.3"},
		"dry_run":      false,
	}, workspace.ModeExec)
	if !prodNoConfirm.IsError || prodNoConfirm.Telemetry.ErrorCode != toolspec.ErrCodeConfirmRequired {
		t.Fatalf("TC-EXT-10 expected E_CONFIRM_REQUIRED for env=prod without confirm, got %+v", prodNoConfirm)
	}
	prodConfirmed := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "deploy-staging",
		"params":       map[string]any{"env": "prod", "version": "v1.2.3"},
		"dry_run":      false,
		"confirm":      true,
	}, workspace.ModeExec)
	if prodConfirmed.IsError {
		t.Fatalf("TC-EXT-10 expected confirmed prod call to succeed, got %s", prodConfirmed.Text)
	}

	// TC-EXT-09: Parameter validation matrix.
	badParamCases := []map[string]any{
		{"env": "invalid-enum", "version": "v1.0.0"},
		{"env": "staging", "version": "v1.0.0; id"},
		{"env": "staging", "version": "--evil"},
		{"env": "staging", "version": "v1.0.0\nwhoami"},
		{"env": "staging", "version": "v1.0.0\x00"},
		{"env": "staging", "version": "v1.0.0", "count": 99},
		{"env": "staging", "version": "v1.0.0", "config": "../../etc/passwd"},
		{"env": "staging", "version": "v1.0.0", "config": ".env"},
	}
	for i, bp := range badParamCases {
		r := execSvc.Execute(context.Background(), "run_action", map[string]any{
			"workspace_id": ws.ID,
			"action_id":    "deploy-staging",
			"params":       bp,
		}, workspace.ModeExec)
		if !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeActionParamInvalid {
			t.Fatalf("TC-EXT-09 case %d (%v): expected E_ACTION_PARAM_INVALID, got %+v", i, bp, r)
		}
	}

	// TC-EXT-07: Appending 1 space to the script triggers E_ACTION_HASH_MISMATCH.
	sp := filepath.Join(ws.Root, "scripts", "deploy.sh")
	if err := os.WriteFile(sp, []byte(scriptBody+" "), 0o700); err != nil {
		t.Fatalf("tamper script: %v", err)
	}
	tamperRes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "deploy-staging",
		"params":       map[string]any{"env": "staging", "version": "v1.2.3"},
	}, workspace.ModeExec)
	if !tamperRes.IsError || tamperRes.Telemetry.ErrorCode != toolspec.ErrCodeActionHashMismatch {
		t.Fatalf("TC-EXT-07 expected E_ACTION_HASH_MISMATCH, got %+v", tamperRes)
	}

	// Anti-TOCTOU symlink replacement must also fail closed.
	_ = os.Remove(sp)
	if err := os.Symlink("/etc/hosts", sp); err == nil {
		symRes := execSvc.Execute(context.Background(), "run_action", map[string]any{
			"workspace_id": ws.ID,
			"action_id":    "deploy-staging",
			"params":       map[string]any{"env": "staging", "version": "v1.2.3"},
		}, workspace.ModeExec)
		if !symRes.IsError || symRes.Telemetry.ErrorCode != toolspec.ErrCodeActionHashMismatch {
			t.Fatalf("symlink swap expected E_ACTION_HASH_MISMATCH, got %+v", symRes)
		}
		// Restore regular script file before testing pin revocation (TC-EXT-08).
		_ = os.Remove(sp)
		if wErr := os.WriteFile(sp, []byte(scriptBody), 0o700); wErr != nil {
			t.Fatalf("restore script: %v", wErr)
		}
	}

	// TC-EXT-08: Revoking pin blocks execution with E_ACTION_UNTRUSTED.
	prov.DeletePin(ws.Root, "deploy-staging")
	revokedRes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "deploy-staging",
		"params":       map[string]any{"env": "staging", "version": "v1.2.3"},
	}, workspace.ModeExec)
	if !revokedRes.IsError || revokedRes.Telemetry.ErrorCode != toolspec.ErrCodeActionUntrusted {
		t.Fatalf("TC-EXT-08 expected E_ACTION_UNTRUSTED after revoke, got %+v", revokedRes)
	}
}

func TestActionRunnerSecretRedactionEnvScrubAndNetwork(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX script test runs on Unix")
	}

	const testSecret = "super_secret_deploy_token_987654321"
	t.Setenv("GRAFT_SECRET_DEPLOY_KEY", testSecret)
	t.Setenv("MY_ALLOWED_ENDPOINT", "https://deploy.example.test")
	fakeAgentTok := "gagt1_" + "should_never_leak_to_child"
	t.Setenv("GRAFT_AGENT_TOKEN", fakeAgentTok)
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws_should_never_leak_to_child")
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")

	graftJSON := `{
  "schema_version": 2,
  "playbooks": [
    {
      "id": "env-audit",
      "category": "diag",
      "summary": "Echo env and secret to verify scrubbing",
      "execution": {
        "kind": "repo_script",
        "script": "scripts/env-audit.sh",
        "interpreter": "sh",
        "supports_dry_run": true
      }
    }
  ]
}`
	// TC-EXT-11 & TC-EXT-12: Script tries to print secret to stdout & stderr and checks scrubbed vars.
	scriptBody := `#!/bin/sh
echo "STDOUT_SECRET=$DEPLOY_TOKEN"
echo "STDERR_SECRET=$DEPLOY_TOKEN" >&2
echo "ALLOWED=$MY_ALLOWED_ENDPOINT"
echo "LEAK_AGENT=$GRAFT_AGENT_TOKEN"
echo "LEAK_AWS=$AWS_SECRET_ACCESS_KEY"
echo "LEAK_LD=$LD_PRELOAD"
`
	ws, reg, dataDir := setupActionTestWorkspace(t, graftJSON, "scripts/env-audit.sh", scriptBody)
	shaHex, _, err := ComputeWorkspaceScriptSHA256(ws.Root, "scripts/env-audit.sh")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	prov := newStubActionProvider()
	prov.PutPin(ActionTrustPin{
		WorkspaceRoot:  ws.Root,
		RepoKey:        ws.Repo,
		ActionID:       "env-audit",
		ScriptRelPath:  "scripts/env-audit.sh",
		Interpreter:    "sh",
		SHA256:         shaHex,
		RiskTier:       "A",
		Network:        "host",
		AllowedEnvKeys: []string{"MY_ALLOWED_ENDPOINT"},
		SecretEnv:      map[string]string{"DEPLOY_TOKEN": "GRAFT_SECRET_DEPLOY_KEY"},
	})
	red := redact.NewRedactor()
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		DataDir:  dataDir,
		Actions:  prov,
		Redactor: red,
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	res := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "env-audit",
		"dry_run":      false,
	}, workspace.ModeExec)
	if res.IsError {
		t.Fatalf("env-audit failed: %s", res.Text)
	}
	// TC-EXT-11: Secret must be redacted from response AND audit record.
	if strings.Contains(res.Text, testSecret) {
		t.Fatalf("TC-EXT-11 secret leaked into MCP response: %s", res.Text)
	}
	if !strings.Contains(res.Text, "[REDACTED]") {
		t.Fatalf("TC-EXT-11 expected [REDACTED] marker in output: %s", res.Text)
	}
	audits := prov.Audits()
	if len(audits) == 0 || strings.Contains(audits[0].OutputPreview, testSecret) {
		t.Fatalf("TC-EXT-11 secret leaked into audit record: %+v", audits)
	}
	// TC-EXT-12: Unapproved host env vars stripped, allowed_env_keys preserved.
	if !strings.Contains(res.Text, "ALLOWED=https://deploy.example.test") {
		t.Fatalf("TC-EXT-12 allowed_env_keys missing: %s", res.Text)
	}
	for _, forbidden := range []string{fakeAgentTok, "aws_should_never_leak", "/tmp/evil.so"} {
		if strings.Contains(res.Text, forbidden) {
			t.Fatalf("TC-EXT-12 forbidden env %q leaked to child: %s", forbidden, res.Text)
		}
	}

	// TC-EXT-13: Network mode host allows loopback mock deploy server; offline wraps in bwrap --unshare-net on Linux.
	mockDeploy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("deploy-http-ok"))
	}))
	defer mockDeploy.Close()

	// Verify buildActionExecCommand uses bwrap --unshare-net when network=offline on Linux (if bwrap present).
	cmdOffline, engOffline, errOffline := buildActionExecCommand(context.Background(), actionExecSpec{
		ActionID: "host:test",
		WorkDir:  ws.Root,
		Argv:     []string{"/bin/true"},
		Network:  "offline",
	}, []string{"PATH=/usr/bin:/bin"}, true)
	if errOffline != nil {
		t.Fatalf("TC-EXT-13 offline command error: %v", errOffline)
	}
	if runtime.GOOS == "linux" && strings.Contains(engOffline, "bwrap") {
		if !strings.Contains(strings.Join(cmdOffline.Args, " "), "--unshare-net") {
			t.Fatalf("TC-EXT-13 offline bwrap missing --unshare-net: %v", cmdOffline.Args)
		}
	}
	cmdHost, engHost, errHost := buildActionExecCommand(context.Background(), actionExecSpec{
		ActionID: "host:test",
		WorkDir:  ws.Root,
		Argv:     []string{"/bin/true"},
		Network:  "host",
	}, []string{"PATH=/usr/bin:/bin"}, false)
	if errHost != nil {
		t.Fatalf("TC-EXT-13 host command error: %v", errHost)
	}
	if engHost != "action_host" || strings.Contains(strings.Join(cmdHost.Args, " "), "--unshare-net") {
		t.Fatalf("TC-EXT-13 host mode unexpected engine=%s args=%v", engHost, cmdHost.Args)
	}
}

func TestActionRunnerAsyncCancelLargeOutputNamespaceAndRace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX script test runs on Unix")
	}

	graftJSON := `{
  "schema_version": 2,
  "playbooks": [
    {
      "id": "deploy",
      "category": "deploy",
      "summary": "Repo deploy colliding with host extension",
      "execution": {
        "kind": "repo_script",
        "script": "scripts/sleep.sh",
        "interpreter": "sh",
        "supports_dry_run": true
      }
    },
    {
      "id": "big-output",
      "category": "diag",
      "summary": "Emit 6 MiB output to verify 4 MiB tail bound",
      "execution": {
        "kind": "repo_script",
        "script": "scripts/big.sh",
        "interpreter": "sh",
        "supports_dry_run": true
      }
    }
  ]
}`
	ws, reg, dataDir := setupActionTestWorkspace(t, graftJSON, "scripts/sleep.sh", "#!/bin/sh\necho started\nsleep 30 &\nwait\n")
	bigScript := filepath.Join(ws.Root, "scripts", "big.sh")
	// Generate ~6 MiB of output + distinct trailing sentinel.
	bigBody := "#!/bin/sh\nhead -c 6291456 /dev/zero | tr '\\0' 'A'\necho ''\necho 'TAIL_SENTINEL_OK'\n"
	if err := os.WriteFile(bigScript, []byte(bigBody), 0o700); err != nil {
		t.Fatalf("write big.sh: %v", err)
	}

	sleepSHA, _, _ := ComputeWorkspaceScriptSHA256(ws.Root, "scripts/sleep.sh")
	bigSHA, _, _ := ComputeWorkspaceScriptSHA256(ws.Root, "scripts/big.sh")

	prov := newStubActionProvider()
	prov.SetExtensions([]ActionExtensionSpec{
		{
			ID:        "deploy",
			Category:  "deploy",
			RiskTier:  "A",
			Network:   "host",
			Command:   "/bin/echo",
			FixedArgs: []string{"host-deploy-ok"},
		},
	})
	prov.PutPin(ActionTrustPin{
		WorkspaceRoot: ws.Root,
		RepoKey:       ws.Repo,
		ActionID:      "deploy",
		ScriptRelPath: "scripts/sleep.sh",
		Interpreter:   "sh",
		SHA256:        sleepSHA,
		RiskTier:      "A",
		Network:       "host",
	})
	prov.PutPin(ActionTrustPin{
		WorkspaceRoot: ws.Root,
		RepoKey:       ws.Repo,
		ActionID:      "big-output",
		ScriptRelPath: "scripts/big.sh",
		Interpreter:   "sh",
		SHA256:        bigSHA,
		RiskTier:      "A",
		Network:       "host",
	})

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:           reg,
		DataDir:            dataDir,
		Actions:            prov,
		MaxMode:            workspace.ModeExec,
		MaxExecConcurrency: 4,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	// TC-EXT-17: Namespace disambiguation when both host and repo declare "deploy".
	listRes := execSvc.Execute(context.Background(), "list_actions", map[string]any{"workspace_id": ws.ID}, workspace.ModeRead)
	if listRes.IsError || !strings.Contains(listRes.Text, `"host:deploy"`) || !strings.Contains(listRes.Text, `"repo:deploy"`) {
		t.Fatalf("TC-EXT-17 list_actions must qualify colliding IDs: %s", listRes.Text)
	}
	ambigRes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "deploy",
	}, workspace.ModeExec)
	if !ambigRes.IsError || ambigRes.Telemetry.ErrorCode != toolspec.ErrCodeActionParamInvalid || !strings.Contains(ambigRes.Text, "host:deploy") {
		t.Fatalf("TC-EXT-17 bare colliding action_id must fail with disambiguation hint: %+v", ambigRes)
	}
	hostRes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "host:deploy",
		"dry_run":      false,
	}, workspace.ModeExec)
	if hostRes.IsError || !strings.Contains(hostRes.Text, "host-deploy-ok") {
		t.Fatalf("TC-EXT-17 explicit host:deploy failed: %s", hostRes.Text)
	}

	// TC-EXT-15: 6+ MiB output bounded to 4 MiB tail with truncated=true.
	bigRes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "big-output",
		"dry_run":      false,
	}, workspace.ModeExec)
	if bigRes.IsError {
		t.Fatalf("TC-EXT-15 big-output failed: %s", bigRes.Text)
	}
	var bigPayload map[string]any
	if err := json.Unmarshal([]byte(bigRes.Text), &bigPayload); err != nil {
		t.Fatalf("decode big output: %v", err)
	}
	outStr, _ := bigPayload["output"].(string)
	if bigPayload["truncated"] != true || len(outStr) > maxActionOutputBytes || !strings.Contains(outStr, "TAIL_SENTINEL_OK") {
		t.Fatalf("TC-EXT-15 tail bounding failed: truncated=%v len=%d hasTail=%v",
			bigPayload["truncated"], len(outStr), strings.Contains(outStr, "TAIL_SENTINEL_OK"))
	}

	// TC-EXT-14: async=true + task_status + task_cancel terminates process group cleanly.
	asyncRes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "repo:deploy",
		"dry_run":      false,
		"async":        true,
	}, workspace.ModeExec)
	if asyncRes.IsError {
		t.Fatalf("TC-EXT-14 async run_action failed: %s", asyncRes.Text)
	}
	var asyncOut map[string]any
	_ = json.Unmarshal([]byte(asyncRes.Text), &asyncOut)
	taskID, _ := asyncOut["task_id"].(string)
	if taskID == "" {
		t.Fatalf("TC-EXT-14 missing task_id: %+v", asyncOut)
	}

	statusRes := execSvc.Execute(context.Background(), "task_status", map[string]any{
		"workspace_id": ws.ID,
		"task_id":      taskID,
	}, workspace.ModeExec)
	if statusRes.IsError {
		t.Fatalf("TC-EXT-14 task_status failed: %s", statusRes.Text)
	}

	cancelRes := execSvc.Execute(context.Background(), "task_cancel", map[string]any{
		"workspace_id": ws.ID,
		"task_id":      taskID,
	}, workspace.ModeExec)
	if cancelRes.IsError {
		t.Fatalf("TC-EXT-14 task_cancel failed: %s", cancelRes.Text)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if execSvc.RunningTask(ws.ID) == "" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if running := execSvc.RunningTask(ws.ID); running != "" {
		t.Fatalf("TC-EXT-14 task %q still running after cancel", running)
	}

	// TC-EXT-18: Concurrent run_action + list_actions under -race.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				_ = execSvc.Execute(context.Background(), "list_actions", map[string]any{"workspace_id": ws.ID}, workspace.ModeRead)
				_ = execSvc.Execute(context.Background(), "run_action", map[string]any{
					"workspace_id": ws.ID,
					"action_id":    "host:deploy",
					"dry_run":      false,
				}, workspace.ModeExec)
			}
		}()
	}
	wg.Wait()
}
