package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLoadRepoContractValidAndIntegration(t *testing.T) {
	dir := t.TempDir()
	initPreflightGitRepo(t, dir)
	if err := os.MkdirAll(filepath.Join(dir, ".agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "rfcs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rfcs", "GOVERNANCE.md"), []byte("# Gov\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rfcs", "0001.md"), []byte("# RFC\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	contractJSON := `{
  "schema_version": 1,
  "guidance": [
    { "glob": "rfcs/**", "read": ["rfcs/GOVERNANCE.md", "../escape.md", ".env"] }
  ],
  "verify": [
    { "glob": "rfcs/**", "commands": ["python scripts/audit.py --strict", "echo hi"] }
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, ".agents", "graft.json"), []byte(contractJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	c, ok := LoadRepoContract(dir)
	if !ok {
		t.Fatal("expected valid repo contract to load")
	}
	if !slices.Equal(c.Guidance[0].Read, []string{"rfcs/GOVERNANCE.md"}) {
		t.Fatalf("expected escape/secret paths filtered, got %v", c.Guidance[0].Read)
	}
	if !slices.Equal(c.Verify[0].Commands, []string{"python3 scripts/audit.py --strict"}) {
		t.Fatalf("expected normalized non-trivial command only, got %v", c.Verify[0].Commands)
	}

	hints, paths := CollectDirGuidanceHints(dir, []string{"rfcs/0001.md"}, nil)
	if len(hints) == 0 || !slices.Contains(paths, "rfcs/GOVERNANCE.md") {
		t.Fatalf("expected rfcs/GOVERNANCE.md guidance hint, got %v", paths)
	}

	// Missing required check reported when unverified.
	rep := EvaluatePreflight(context.Background(), dir, PreflightInput{})
	if rep.Passed || !slices.Equal(rep.MissingRequiredChecks, []string{"python3 scripts/audit.py --strict"}) {
		t.Fatalf("expected missing required check, got %+v", rep)
	}
	if !slices.Contains(rep.UnreadDirGuidance, "rfcs/GOVERNANCE.md") {
		t.Fatalf("expected unread contract guidance rfcs/GOVERNANCE.md, got %v", rep.UnreadDirGuidance)
	}

	// Passing normalized command on exact tree hash clears missing_required_checks.
	repOK := EvaluatePreflight(context.Background(), dir, PreflightInput{
		VerifiedTreeHash: rep.TreeHash,
		VerifiedCommands: []string{"python3 scripts/audit.py --strict"},
		ReadPaths:        map[string]bool{"rfcs/GOVERNANCE.md": true},
	})
	if !repOK.Passed || len(repOK.MissingRequiredChecks) != 0 {
		t.Fatalf("expected preflight to pass once required check and doc read satisfied, got %+v", repOK)
	}
}

func TestLoadRepoContractRejectsInvalidAndOversized(t *testing.T) {
	dir := t.TempDir()
	agentsDir := filepath.Join(dir, ".agents")
	if err := os.MkdirAll(agentsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(agentsDir, "graft.json")

	// Wrong schema_version (0 or 3).
	_ = os.WriteFile(p, []byte(`{"schema_version": 3, "verify": [{"glob": "**", "commands": ["go test ./..."]}]}`), 0o644)
	if _, ok := LoadRepoContract(dir); ok {
		t.Fatal("expected schema_version 3 to be ignored")
	}
	_ = os.WriteFile(p, []byte(`{"schema_version": 0, "verify": [{"glob": "**", "commands": ["go test ./..."]}]}`), 0o644)
	if _, ok := LoadRepoContract(dir); ok {
		t.Fatal("expected schema_version 0 to be ignored")
	}

	// Malformed JSON.
	_ = os.WriteFile(p, []byte(`{not json`), 0o644)
	if _, ok := LoadRepoContract(dir); ok {
		t.Fatal("expected malformed JSON to be ignored")
	}

	// Oversized file (> 32 KiB).
	_ = os.WriteFile(p, []byte(strings.Repeat(" ", maxRepoContractBytes+10)), 0o644)
	if _, ok := LoadRepoContract(dir); ok {
		t.Fatal("expected oversized contract to be ignored")
	}

	// Symlink must be rejected.
	target := filepath.Join(dir, "real.json")
	_ = os.WriteFile(target, []byte(`{"schema_version":1,"verify":[{"glob":"**","commands":["go test ./..."]}]}`), 0o644)
	_ = os.Remove(p)
	if err := os.Symlink(target, p); err == nil {
		if _, ok := LoadRepoContract(dir); ok {
			t.Fatal("expected symlinked contract to be ignored")
		}
		_ = os.Remove(p)
	}

	// Glob with control characters must be dropped.
	_ = os.WriteFile(p, []byte("{\"schema_version\":1,\"verify\":[{\"glob\":\"rfcs/**\\n\",\"commands\":[\"go test ./...\"]}]}"), 0o644)
	if _, ok := LoadRepoContract(dir); ok {
		t.Fatal("expected glob containing newline to be dropped")
	}

	// Summary must cap oversized valid contracts cleanly.
	var bigContract RepoContract
	bigContract.SchemaVersion = 1
	for i := 0; i < maxRepoContractRules; i++ {
		bigContract.Verify = append(bigContract.Verify, RepoVerifyRule{
			Glob:     "pkg" + string(rune('a'+i%26)) + "/**",
			Commands: []string{"python3 scripts/very_long_verification_script_name_for_summary_cap_" + strings.Repeat("x", 120) + ".py"},
		})
	}
	sum := bigContract.Summary()
	if !sum.Truncated || len(sum.Verify) >= len(bigContract.Verify) {
		t.Fatalf("expected oversized contract summary to truncate cleanly, got truncated=%v kept=%d/%d", sum.Truncated, len(sum.Verify), len(bigContract.Verify))
	}
}

// TC-RC-01: Schema v1 backward compatibility.
func TestRepoContract_TCRC01_SchemaV1Compat(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	v1 := `{
  "schema_version": 1,
  "guidance": [{"glob": "docs/**", "read": ["docs/GUIDE.md"]}],
  "verify": [{"glob": "**/*.go", "commands": ["go test ./..."]}],
  "playbooks": [
    {"id": "ignored-in-v1", "category": "deploy", "summary": "Should not parse in v1", "execution": {"kind": "orchestrated"}}
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, ".agents", "graft.json"), []byte(v1), 0o644); err != nil {
		t.Fatal(err)
	}
	c, ok := LoadRepoContract(dir)
	if !ok {
		t.Fatal("expected schema_version=1 contract to load")
	}
	if c.SchemaVersion != 1 || len(c.Guidance) != 1 || len(c.Verify) != 1 {
		t.Fatalf("unexpected v1 contract: %+v", c)
	}
	if len(c.Playbooks) != 0 {
		t.Fatalf("expected v1 contract to ignore playbooks[], got %+v", c.Playbooks)
	}
	sum := c.Summary()
	if sum.SchemaVersion != 1 || sum.Note != repoContractV1Note || len(sum.Playbooks) != 0 {
		t.Fatalf("unexpected v1 summary: %+v", sum)
	}
}

// TC-RC-02: Valid Schema v2 with orchestrated, repo_script, and host_extension playbooks.
func TestRepoContract_TCRC02_SchemaV2Playbooks(t *testing.T) {
	dir := t.TempDir()
	for _, rel := range []string{
		".agents/playbooks/deploy.md",
		".agents/playbooks/release.md",
		"scripts/deploy-staging.sh",
	} {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("# placeholder\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	v2 := `{
  "schema_version": 2,
  "guidance": [{"glob": "deploy/**", "read": [".agents/playbooks/deploy.md"]}],
  "verify": [{"glob": "**/*.go", "commands": ["just check"]}],
  "playbooks": [
    {
      "id": "deploy-staging",
      "category": "deploy",
      "summary": "Deploy current branch to staging via wrapper script without SSH",
      "doc": ".agents/playbooks/deploy.md",
      "required_plugins": [],
      "execution": {
        "kind": "repo_script",
        "script": "scripts/deploy-staging.sh",
        "interpreter": "bash",
        "supports_dry_run": true,
        "args_schema": {
          "env": {"type": "enum", "values": ["staging", "canary"], "required": true, "flag": "--env"},
          "version": {"type": "string", "pattern": "^v[0-9]+\\.[0-9]+\\.[0-9]+$", "required": true, "flag": "--version"},
          "config": {"type": "relpath", "required": false, "flag": "--config"}
        }
      }
    },
    {
      "id": "release-v1",
      "category": "release",
      "summary": "Orchestrated release flow using standard tools",
      "doc": ".agents/playbooks/release.md",
      "required_plugins": ["gdrive"],
      "execution": {
        "kind": "orchestrated",
        "uses": ["run_check", "run_recipe", "package_publish"]
      }
    },
    {
      "id": "corp-deploy",
      "category": "ops",
      "summary": "Invoke host-registered corporate deployer extension",
      "execution": {
        "kind": "host_extension",
        "extension_id": "corp-deploy-cli",
        "supports_dry_run": true
      }
    }
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, ".agents", "graft.json"), []byte(v2), 0o644); err != nil {
		t.Fatal(err)
	}

	c, ok := LoadRepoContract(dir)
	if !ok {
		t.Fatal("expected valid v2 contract to load")
	}
	if c.SchemaVersion != 2 || len(c.Playbooks) != 3 {
		t.Fatalf("expected 3 playbooks in v2 contract, got version=%d len=%d", c.SchemaVersion, len(c.Playbooks))
	}
	if c.Playbooks[0].ID != "deploy-staging" || c.Playbooks[0].Doc != ".agents/playbooks/deploy.md" ||
		c.Playbooks[0].Execution.Script != "scripts/deploy-staging.sh" || c.Playbooks[0].Execution.Interpreter != "bash" ||
		len(c.Playbooks[0].Execution.ArgsSchema) != 3 {
		t.Fatalf("unexpected repo_script playbook: %+v", c.Playbooks[0])
	}
	if c.Playbooks[1].Execution.Kind != "orchestrated" || !slices.Equal(c.Playbooks[1].RequiredPlugins, []string{"gdrive"}) {
		t.Fatalf("unexpected orchestrated playbook: %+v", c.Playbooks[1])
	}
	if c.Playbooks[2].Execution.Kind != "host_extension" || c.Playbooks[2].Execution.ExtensionID != "corp-deploy-cli" {
		t.Fatalf("unexpected host_extension playbook: %+v", c.Playbooks[2])
	}

	sum := c.Summary()
	if sum == nil || len(sum.Playbooks) != 3 || sum.PlaybookCount != 3 || sum.PlaybooksTruncated {
		t.Fatalf("unexpected v2 summary: %+v", sum)
	}
	if sum.Playbooks[0].Trusted {
		t.Fatalf("expected unpinned repo_script summary trusted=false, got %+v", sum.Playbooks[0])
	}
	raw, err := json.Marshal(sum)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"trusted":false`) {
		t.Fatalf("expected explicit trusted:false in serialized summary, got %s", string(raw))
	}
}

// TC-RC-03: Unsupported schema_version (3 or 0) and oversized file (> 32 KiB) fail-safe ignored.
func TestRepoContract_TCRC03_InvalidVersionAndOversized(t *testing.T) {
	dir := t.TempDir()
	agentsDir := filepath.Join(dir, ".agents")
	if err := os.MkdirAll(agentsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(agentsDir, "graft.json")

	for _, ver := range []int{0, 3, -1, 99} {
		payload := fmt.Sprintf(`{"schema_version": %d, "playbooks": [{"id": "deploy-a", "category": "deploy", "summary": "x", "execution": {"kind": "orchestrated"}}]}`, ver)
		if err := os.WriteFile(p, []byte(payload), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, ok := LoadRepoContract(dir); ok {
			t.Fatalf("expected schema_version=%d to fail safe and be ignored", ver)
		}
	}

	// File > 32 KiB must be ignored.
	oversized := `{"schema_version":2,"playbooks":[{"id":"deploy-a","category":"deploy","summary":"` + strings.Repeat("a", maxRepoContractBytes+64) + `","execution":{"kind":"orchestrated"}}]}`
	if err := os.WriteFile(p, []byte(oversized), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := LoadRepoContract(dir); ok {
		t.Fatal("expected >32 KiB graft.json to be ignored")
	}
}

// TC-RC-04: Exceeding 16 playbooks or 12 args_schema params truncates cleanly with Truncated=true.
func TestRepoContract_TCRC04_PlaybooksAndArgsTruncation(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".agents"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 20 playbooks, with the first playbook declaring 15 args_schema entries and a >240-rune summary.
	var pbs []RepoPlaybook
	args := make(map[string]RepoPlaybookArgSchema)
	for i := 0; i < 15; i++ {
		args[fmt.Sprintf("arg_%02d", i)] = RepoPlaybookArgSchema{
			Type: "string",
			Flag: fmt.Sprintf("--arg-%02d", i),
		}
	}
	pbs = append(pbs, RepoPlaybook{
		ID:       "pb-00",
		Category: "deploy",
		Summary:  strings.Repeat("x", 300),
		Execution: RepoPlaybookExecution{
			Kind:       "orchestrated",
			ArgsSchema: args,
		},
	})
	for i := 1; i < 20; i++ {
		pbs = append(pbs, RepoPlaybook{
			ID:       fmt.Sprintf("pb-%02d", i),
			Category: "test",
			Summary:  fmt.Sprintf("Playbook %d", i),
			Execution: RepoPlaybookExecution{
				Kind: "orchestrated",
			},
		})
	}
	raw, err := json.Marshal(RepoContract{SchemaVersion: 2, Playbooks: pbs})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".agents", "graft.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	c, ok := LoadRepoContract(dir)
	if !ok {
		t.Fatal("expected contract with >16 playbooks to load with truncation")
	}
	if len(c.Playbooks) != maxRepoContractPlaybooks {
		t.Fatalf("expected playbooks capped at %d, got %d", maxRepoContractPlaybooks, len(c.Playbooks))
	}
	if !c.Truncated || !c.PlaybooksTruncated {
		t.Fatalf("expected Truncated=true and PlaybooksTruncated=true, got %+v", c)
	}
	if len(c.Playbooks[0].Execution.ArgsSchema) != maxRepoPlaybookArgs || !c.Playbooks[0].ArgsTruncated {
		t.Fatalf("expected args_schema capped at %d with ArgsTruncated=true, got len=%d trunc=%v",
			maxRepoPlaybookArgs, len(c.Playbooks[0].Execution.ArgsSchema), c.Playbooks[0].ArgsTruncated)
	}
	if len([]rune(c.Playbooks[0].Summary)) > maxRepoPlaybookSummaryRunes {
		t.Fatalf("expected summary capped at %d runes, got %d", maxRepoPlaybookSummaryRunes, len([]rune(c.Playbooks[0].Summary)))
	}
	sum := c.Summary()
	if !sum.Truncated || !sum.PlaybooksTruncated {
		t.Fatalf("expected summary Truncated and PlaybooksTruncated=true, got %+v", sum)
	}
}

// TC-RC-05: doc/script path traversal, .git, .env, and symlinks are dropped; symlinked graft.json is rejected.
func TestRepoContract_TCRC05_PathTraversalSensitiveAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	for _, rel := range []string{
		".agents/playbooks/good.md",
		"scripts/good.sh",
		"outside_target.md",
	} {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("ok\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	symDoc := filepath.Join(dir, ".agents", "playbooks", "sym.md")
	symDocCreated := os.Symlink(filepath.Join(dir, "outside_target.md"), symDoc) == nil
	symScript := filepath.Join(dir, "scripts", "sym.sh")
	symScriptCreated := os.Symlink(filepath.Join(dir, "scripts", "good.sh"), symScript) == nil

	v2 := `{
  "schema_version": 2,
  "playbooks": [
    {"id": "bad-doc-escape", "category": "deploy", "summary": "x", "doc": "../secret.sh", "execution": {"kind": "orchestrated"}},
    {"id": "bad-doc-git", "category": "deploy", "summary": "x", "doc": ".git/hooks/post-checkout", "execution": {"kind": "orchestrated"}},
    {"id": "bad-doc-env", "category": "deploy", "summary": "x", "doc": ".env", "execution": {"kind": "orchestrated"}},
    {"id": "bad-doc-symlink", "category": "deploy", "summary": "x", "doc": ".agents/playbooks/sym.md", "execution": {"kind": "orchestrated"}},
    {"id": "bad-script-escape", "category": "deploy", "summary": "x", "execution": {"kind": "repo_script", "script": "../secret.sh", "interpreter": "bash"}},
    {"id": "bad-script-git", "category": "deploy", "summary": "x", "execution": {"kind": "repo_script", "script": ".git/hooks/post-checkout", "interpreter": "bash"}},
    {"id": "bad-script-env", "category": "deploy", "summary": "x", "execution": {"kind": "repo_script", "script": ".env", "interpreter": "bash"}},
    {"id": "bad-script-symlink", "category": "deploy", "summary": "x", "execution": {"kind": "repo_script", "script": "scripts/sym.sh", "interpreter": "bash"}},
    {"id": "good-script", "category": "deploy", "summary": "Valid script", "doc": ".agents/playbooks/good.md", "execution": {"kind": "repo_script", "script": "scripts/good.sh", "interpreter": "bash"}}
  ]
}`
	contractPath := filepath.Join(dir, ".agents", "graft.json")
	if err := os.WriteFile(contractPath, []byte(v2), 0o644); err != nil {
		t.Fatal(err)
	}

	c, ok := LoadRepoContract(dir)
	if !ok {
		t.Fatal("expected valid playbook to survive while bad playbooks are dropped")
	}
	gotIDs := make([]string, 0, len(c.Playbooks))
	for _, pb := range c.Playbooks {
		gotIDs = append(gotIDs, pb.ID)
	}
	for _, forbidden := range []string{
		"bad-doc-escape", "bad-doc-git", "bad-doc-env",
		"bad-script-escape", "bad-script-git", "bad-script-env",
	} {
		if slices.Contains(gotIDs, forbidden) {
			t.Fatalf("expected offending playbook %q to be dropped, got %v", forbidden, gotIDs)
		}
	}
	if symDocCreated && slices.Contains(gotIDs, "bad-doc-symlink") {
		t.Fatalf("expected symlinked doc playbook to be dropped, got %v", gotIDs)
	}
	if symScriptCreated && slices.Contains(gotIDs, "bad-script-symlink") {
		t.Fatalf("expected symlinked script playbook to be dropped, got %v", gotIDs)
	}
	if !slices.Contains(gotIDs, "good-script") {
		t.Fatalf("expected good-script to be retained, got %v", gotIDs)
	}

	// Symlinked .agents/graft.json itself must be completely rejected.
	realContract := filepath.Join(dir, "real_v2.json")
	if err := os.WriteFile(realContract, []byte(v2), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(contractPath)
	if err := os.Symlink(realContract, contractPath); err == nil {
		if _, ok := LoadRepoContract(dir); ok {
			t.Fatal("expected symlinked .agents/graft.json to be rejected")
		}
	}
}

// TC-RC-06: Invalid args_schema flags (not --xxx, spaces/newlines) and non-whitelisted interpreters are rejected.
func TestRepoContract_TCRC06_InvalidFlagAndInterpreter(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scripts", "run.sh"), []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	v2 := `{
  "schema_version": 2,
  "playbooks": [
    {
      "id": "bad-flag-single-dash",
      "category": "deploy",
      "summary": "single dash flag",
      "execution": {
        "kind": "repo_script",
        "script": "scripts/run.sh",
        "interpreter": "bash",
        "args_schema": {"env": {"type": "string", "flag": "-e"}}
      }
    },
    {
      "id": "bad-flag-space",
      "category": "deploy",
      "summary": "flag with space",
      "execution": {
        "kind": "repo_script",
        "script": "scripts/run.sh",
        "interpreter": "bash",
        "args_schema": {"env": {"type": "string", "flag": "--env --evil"}}
      }
    },
    {
      "id": "bad-flag-newline",
      "category": "deploy",
      "summary": "flag with newline",
      "execution": {
        "kind": "repo_script",
        "script": "scripts/run.sh",
        "interpreter": "bash",
        "args_schema": {"env": {"type": "string", "flag": "--env\n--evil"}}
      }
    },
    {
      "id": "bad-interp-curl",
      "category": "deploy",
      "summary": "curl interpreter",
      "execution": {"kind": "repo_script", "script": "scripts/run.sh", "interpreter": "curl"}
    },
    {
      "id": "bad-interp-ssh",
      "category": "deploy",
      "summary": "ssh interpreter",
      "execution": {"kind": "repo_script", "script": "scripts/run.sh", "interpreter": "ssh"}
    },
    {
      "id": "good-pwsh",
      "category": "ops",
      "summary": "Valid pwsh script with valid flag",
      "execution": {
        "kind": "repo_script",
        "script": "scripts/run.sh",
        "interpreter": "pwsh",
        "args_schema": {"target": {"type": "enum", "values": ["dev", "stage"], "flag": "--target-env"}}
      }
    }
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, ".agents", "graft.json"), []byte(v2), 0o644); err != nil {
		t.Fatal(err)
	}

	c, ok := LoadRepoContract(dir)
	if !ok {
		t.Fatal("expected valid good-pwsh playbook to load")
	}
	if len(c.Playbooks) != 1 || c.Playbooks[0].ID != "good-pwsh" {
		t.Fatalf("expected only good-pwsh to pass validation, got %+v", c.Playbooks)
	}
}
