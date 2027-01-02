package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

type actionWorkdirTestBridge struct {
	stubWorkdirBridge
	parentByWT map[string]string
	parentErr  error
	specByWD   map[string]WorkdirSandboxSpec
}

func (b *actionWorkdirTestBridge) ResolveWorktreeParentWorkdir(_ context.Context, worktreeID string) (string, bool, error) {
	if b.parentErr != nil {
		return "", false, b.parentErr
	}
	wdID, ok := b.parentByWT[worktreeID]
	return wdID, ok, nil
}

func (b *actionWorkdirTestBridge) ResolveWorkdirSandbox(workdirID, _ string) (WorkdirSandboxSpec, error) {
	if b.resolveErr != nil {
		return WorkdirSandboxSpec{}, b.resolveErr
	}
	spec, ok := b.specByWD[workdirID]
	if !ok {
		return WorkdirSandboxSpec{}, &WorkdirToolError{Code: toolspec.ErrCodeWorkdirNotFound, Msg: "workdir not found"}
	}
	return spec, nil
}

func TestRunActionInjectsWorkdirRootAndReposJSON(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test runs on Unix")
	}

	fakeAgentTok := "gagt1_" + "must_not_leak_workdir_action"
	t.Setenv("GRAFT_AGENT_TOKEN", fakeAgentTok)
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws_must_not_leak_workdir_action")

	wdRoot := t.TempDir()
	appDir := filepath.Join(wdRoot, "repos", "app")
	runnerDir := filepath.Join(t.TempDir(), "heads", "runner", "abc123")
	sharedDir := filepath.Join(t.TempDir(), "heads", "shared-lib", "def456")
	for _, d := range []string{appDir, runnerDir, sharedDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	extScript := filepath.Join(t.TempDir(), "inspect-workdir-env.sh")
	scriptBody := `#!/bin/sh
printf 'WD_ROOT=%s\n' "$GRAFT_WORKDIR_ROOT"
printf 'WD_REPOS=%s\n' "$GRAFT_WORKDIR_REPOS_JSON"
printf 'LEAK_AGENT=%s\n' "$GRAFT_AGENT_TOKEN"
printf 'LEAK_AWS=%s\n' "$AWS_SECRET_ACCESS_KEY"
`
	if err := os.WriteFile(extScript, []byte(scriptBody), 0o700); err != nil {
		t.Fatalf("write extScript: %v", err)
	}

	wtWS := workspace.Workspace{
		ID:   "wt_app_01",
		Repo: "github.com/example/app",
		Root: appDir,
		Mode: workspace.ModeExec,
		Kind: workspace.KindSession,
	}
	bridge := &actionWorkdirTestBridge{
		stubWorkdirBridge: stubWorkdirBridge{
			worktreeWS: map[string]workspace.Workspace{
				"wt_app_01": wtWS,
			},
		},
		parentByWT: map[string]string{
			"wt_app_01": "wd_multi_01",
		},
		specByWD: map[string]WorkdirSandboxSpec{
			"wd_multi_01": {
				WorkdirID:   "wd_multi_01",
				WorkdirRoot: wdRoot,
				Mounts: []WorkdirRepoMount{
					{Alias: "app", HostRoot: appDir, ReadOnly: false},
					{Alias: "runner", HostRoot: runnerDir, ReadOnly: true},
					{Alias: "shared-lib", HostRoot: sharedDir, ReadOnly: true},
				},
			},
		},
	}

	prov := newStubActionProvider()
	prov.SetExtensions([]ActionExtensionSpec{
		{
			ID:       "inspect-wd",
			Category: "diag",
			RiskTier: "A",
			Network:  "host",
			Command:  extScript,
		},
	})

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: workspace.NewRegistry(),
		DataDir:  t.TempDir(),
		Actions:  prov,
		Workdirs: bridge,
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	// Verify both explicit workdir_id and worktree-only workspace_id ("wt_*") inject full ro_mounts map.
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{
			name: "explicit_workdir_id",
			args: map[string]any{
				"workdir_id":   "wd_multi_01",
				"workspace_id": "wt_app_01",
				"action_id":    "inspect-wd",
				"dry_run":      false,
			},
		},
		{
			name: "inferred_from_wt_parent",
			args: map[string]any{
				"workspace_id": "wt_app_01",
				"action_id":    "inspect-wd",
				"dry_run":      false,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := execSvc.Execute(context.Background(), "run_action", tc.args, workspace.ModeExec)
			if res.IsError {
				t.Fatalf("run_action failed: %s", res.Text)
			}
			var payload struct {
				Output string `json:"output"`
			}
			if err := json.Unmarshal([]byte(res.Text), &payload); err != nil {
				t.Fatalf("decode response: %v (raw=%s)", err, res.Text)
			}
			if !strings.Contains(payload.Output, "WD_ROOT="+filepath.Clean(wdRoot)) {
				t.Fatalf("missing GRAFT_WORKDIR_ROOT in output:\n%s", payload.Output)
			}
			if strings.Contains(payload.Output, fakeAgentTok) || strings.Contains(payload.Output, "aws_must_not_leak") {
				t.Fatalf("protected secrets leaked into host extension output:\n%s", payload.Output)
			}
			var gotRepos map[string]string
			for _, line := range strings.Split(payload.Output, "\n") {
				if rawJSON, ok := strings.CutPrefix(line, "WD_REPOS="); ok {
					if err := json.Unmarshal([]byte(rawJSON), &gotRepos); err != nil {
						t.Fatalf("unmarshal GRAFT_WORKDIR_REPOS_JSON %q: %v", rawJSON, err)
					}
				}
			}
			if gotRepos["app"] != filepath.Clean(appDir) ||
				gotRepos["runner"] != filepath.Clean(runnerDir) ||
				gotRepos["shared-lib"] != filepath.Clean(sharedDir) {
				t.Fatalf("unexpected GRAFT_WORKDIR_REPOS_JSON: got=%+v", gotRepos)
			}
		})
	}
}

func TestBuildScrubbedActionEnvWorkdirNegativeGuards(t *testing.T) {
	red := redact.NewRedactor()
	validRoot := t.TempDir()
	validRepo := filepath.Join(validRoot, "repo-a")

	// 1. Positive: valid workdirRoot + repos inject clean deterministic env vars.
	env, err := buildScrubbedActionEnv(
		[]string{"PATH=/usr/bin:/bin"},
		nil,
		nil,
		false,
		red,
		validRoot,
		map[string]string{"repo-a": validRepo},
	)
	if err != nil {
		t.Fatalf("buildScrubbedActionEnv valid: %v", err)
	}
	envMap := make(map[string]string, len(env))
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	if envMap["GRAFT_WORKDIR_ROOT"] != filepath.Clean(validRoot) {
		t.Fatalf("GRAFT_WORKDIR_ROOT = %q, want %q", envMap["GRAFT_WORKDIR_ROOT"], filepath.Clean(validRoot))
	}
	var repos map[string]string
	if err := json.Unmarshal([]byte(envMap["GRAFT_WORKDIR_REPOS_JSON"]), &repos); err != nil {
		t.Fatalf("unmarshal GRAFT_WORKDIR_REPOS_JSON: %v", err)
	}
	if repos["repo-a"] != filepath.Clean(validRepo) {
		t.Fatalf("repos[repo-a] = %q, want %q", repos["repo-a"], filepath.Clean(validRepo))
	}

	// 2. Negative: allowed_env_keys or secret_env cannot spoof reserved workdir or protected keys.
	for _, badKey := range []string{"GRAFT_WORKDIR_ROOT", "GRAFT_WORKDIR_REPOS_JSON", "GRAFT_ACTION_DRY_RUN", "GRAFT_AGENT_TOKEN"} {
		if _, err := buildScrubbedActionEnv(nil, []string{badKey}, nil, false, red, "", nil); err == nil {
			t.Errorf("expected allowed_env_keys to reject reserved/protected key %q", badKey)
		}
		if _, err := buildScrubbedActionEnv(nil, nil, map[string]string{badKey: "GRAFT_SECRET_DEMO"}, false, red, "", nil); err == nil {
			t.Errorf("expected secret_env child key %q to be rejected", badKey)
		}
	}

	// 2b. Positive: real .graft-agent/data/sandbox/{workdirs,heads} paths are permitted symmetrically with Python consumers.
	gaSandboxWD := filepath.Join(validRoot, ".graft-agent", "data", "sandbox", "workdirs", "wd_real_01")
	gaSandboxRO := filepath.Join(validRoot, ".graft-agent", "data", "sandbox", "heads", "devops", "abc1234")
	if _, err := buildScrubbedActionEnv(nil, nil, nil, false, red, gaSandboxWD, map[string]string{"devops": gaSandboxRO}); err != nil {
		t.Fatalf("expected real .graft-agent/data/sandbox/{workdirs,heads} paths to be accepted, got: %v", err)
	}

	// 3. Negative: traversal, relative paths, NUL bytes, sensitive segments, and invalid aliases fail closed.
	badPaths := []string{
		"relative/path",
		validRoot + "/../escape",
		filepath.Join(validRoot, ".ssh"),
		filepath.Join(validRoot, ".git"),
		filepath.Join(validRoot, ".graft-agent"),
		filepath.Join(validRoot, ".graft-agent", "agent.token"),
		filepath.Join(validRoot, ".graft-agent", "agent.json"),
		filepath.Join(validRoot, ".graft-agent", "data", "extensions"),
		filepath.Join(validRoot, ".graft-agent", "data", "sandbox", "workdirs"),
		validRoot + "\x00bad",
	}
	for _, bp := range badPaths {
		if _, err := buildScrubbedActionEnv(nil, nil, nil, false, red, bp, nil); err == nil {
			t.Errorf("expected invalid GRAFT_WORKDIR_ROOT %q to be rejected", bp)
		}
		if _, err := buildScrubbedActionEnv(nil, nil, nil, false, red, "", map[string]string{"ok-alias": bp}); err == nil {
			t.Errorf("expected invalid workdir repo path %q to be rejected", bp)
		}
	}
	if _, err := buildScrubbedActionEnv(nil, nil, nil, false, red, "", map[string]string{"../bad": validRepo}); err == nil {
		t.Errorf("expected invalid repo alias to be rejected")
	}
}

func TestRunActionSameNameDisambiguationHostAliasAndSameSHA(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test runs on Unix")
	}

	sameScriptBody := "#!/bin/sh\necho SHARED_SCRIPT_OK\n"
	hostSameScript := filepath.Join(t.TempDir(), "shared_action.sh")
	if err := os.WriteFile(hostSameScript, []byte(sameScriptBody), 0o700); err != nil {
		t.Fatalf("write hostSameScript: %v", err)
	}
	hostDiffScript := filepath.Join(t.TempDir(), "different_action.sh")
	if err := os.WriteFile(hostDiffScript, []byte("#!/bin/sh\necho HOST_DIFFERENT_OK\n"), 0o700); err != nil {
		t.Fatalf("write hostDiffScript: %v", err)
	}

	graftJSON := `{
  "schema_version": 2,
  "playbooks": [
    {
      "id": "same-ext",
      "category": "test",
      "summary": "Repo playbook pointing to same-ID host extension",
      "execution": { "kind": "host_extension", "extension_id": "same-ext" }
    },
    {
      "id": "alias-ext",
      "category": "test",
      "summary": "Repo playbook aliasing host extension under a distinct ID",
      "execution": { "kind": "host_extension", "extension_id": "same-ext" }
    },
    {
      "id": "same-sha",
      "category": "diag",
      "summary": "Repo script with identical SHA-256 to host extension script",
      "execution": { "kind": "repo_script", "script": "scripts/same.sh", "interpreter": "sh", "supports_dry_run": true }
    },
    {
      "id": "diff-sha",
      "category": "diag",
      "summary": "Repo script with different SHA-256 from host extension",
      "execution": { "kind": "repo_script", "script": "scripts/diff.sh", "interpreter": "sh", "supports_dry_run": true }
    }
  ]
}`
	ws, reg, dataDir := setupActionTestWorkspace(t, graftJSON, "scripts/same.sh", sameScriptBody)
	diffPath := filepath.Join(ws.Root, "scripts", "diff.sh")
	if err := os.WriteFile(diffPath, []byte("#!/bin/sh\necho REPO_DIFF_OK\n"), 0o700); err != nil {
		t.Fatalf("write diff.sh: %v", err)
	}
	sameSHA, _, err := ComputeWorkspaceScriptSHA256(ws.Root, "scripts/same.sh")
	if err != nil {
		t.Fatalf("hash same.sh: %v", err)
	}
	diffSHA, _, err := ComputeWorkspaceScriptSHA256(ws.Root, "scripts/diff.sh")
	if err != nil {
		t.Fatalf("hash diff.sh: %v", err)
	}

	prov := newStubActionProvider()
	prov.SetExtensions([]ActionExtensionSpec{
		{
			ID:        "same-ext",
			Category:  "test",
			RiskTier:  "A",
			Network:   "host",
			Command:   "/bin/echo",
			FixedArgs: []string{"SAME_EXT_HOST_OK"},
		},
		{
			ID:       "same-sha",
			Category: "diag",
			RiskTier: "A",
			Network:  "host",
			Command:  hostSameScript,
		},
		{
			ID:       "diff-sha",
			Category: "diag",
			RiskTier: "A",
			Network:  "host",
			Command:  hostDiffScript,
		},
	})
	prov.PutPin(ActionTrustPin{
		WorkspaceRoot: ws.Root,
		RepoKey:       ws.Repo,
		ActionID:      "same-sha",
		ScriptRelPath: "scripts/same.sh",
		Interpreter:   "sh",
		SHA256:        sameSHA,
		RiskTier:      "A",
		Network:       "host",
	})
	prov.PutPin(ActionTrustPin{
		WorkspaceRoot: ws.Root,
		RepoKey:       ws.Repo,
		ActionID:      "diff-sha",
		ScriptRelPath: "scripts/diff.sh",
		Interpreter:   "sh",
		SHA256:        diffSHA,
		RiskTier:      "A",
		Network:       "host",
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

	// 1. list_actions omits redundant repo:same-ext while preserving distinct repo:alias-ext.
	listRes := execSvc.Execute(context.Background(), "list_actions", map[string]any{"workspace_id": ws.ID}, workspace.ModeRead)
	if listRes.IsError {
		t.Fatalf("list_actions failed: %s", listRes.Text)
	}
	if strings.Contains(listRes.Text, `"repo:same-ext"`) {
		t.Fatalf("redundant repo:same-ext should be deduplicated in list_actions: %s", listRes.Text)
	}
	if !strings.Contains(listRes.Text, `"alias-ext"`) {
		t.Fatalf("distinct host_extension alias should remain listed: %s", listRes.Text)
	}

	// 2. Bare action_id for same-ID host_extension playbook resolves unambiguously to host:same-ext.
	sameExtRes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "same-ext",
		"dry_run":      false,
	}, workspace.ModeExec)
	if sameExtRes.IsError || !strings.Contains(sameExtRes.Text, "SAME_EXT_HOST_OK") || !strings.Contains(sameExtRes.Text, `"host:same-ext"`) {
		t.Fatalf("bare same-ext should auto-disambiguate to host:same-ext: %+v", sameExtRes)
	}

	// 3. Bare action_id for pinned repo_script with identical SHA-256 auto-disambiguates to host:same-sha.
	sameSHARes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "same-sha",
		"dry_run":      false,
	}, workspace.ModeExec)
	if sameSHARes.IsError || !strings.Contains(sameSHARes.Text, "SHARED_SCRIPT_OK") || !strings.Contains(sameSHARes.Text, `"host:same-sha"`) {
		t.Fatalf("bare same-sha with identical SHA-256 should auto-disambiguate to host:same-sha: %+v", sameSHARes)
	}

	// 4. Negative: colliding bare action_id with DIFFERENT SHA-256 MUST fail closed as ambiguous.
	diffSHARes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "diff-sha",
		"dry_run":      false,
	}, workspace.ModeExec)
	if !diffSHARes.IsError || diffSHARes.Telemetry.ErrorCode != toolspec.ErrCodeActionParamInvalid || !strings.Contains(diffSHARes.Text, "host:diff-sha") {
		t.Fatalf("colliding bare diff-sha with different SHA-256 must fail closed as ambiguous: %+v", diffSHARes)
	}

	// 5. Distinct alias repo:alias-ext still routes to host:same-ext.
	aliasRes := execSvc.Execute(context.Background(), "run_action", map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "alias-ext",
		"dry_run":      false,
	}, workspace.ModeExec)
	if aliasRes.IsError || !strings.Contains(aliasRes.Text, "SAME_EXT_HOST_OK") {
		t.Fatalf("distinct alias-ext failed: %+v", aliasRes)
	}

	// 6. Interpreter-backed host extension (e.g. python3 -u /abs/script) hashes the script argument.
	interpSHA, ok := computeHostExtensionScriptSHA256(ActionExtensionSpec{
		Command:   "python3",
		FixedArgs: []string{"-u", hostSameScript},
	})
	if !ok || interpSHA != sameSHA {
		t.Fatalf("computeHostExtensionScriptSHA256(python3) = (%q, %v), want (%q, true)", interpSHA, ok, sameSHA)
	}
}
