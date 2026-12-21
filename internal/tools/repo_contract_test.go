package tools

import (
	"context"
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

	// Wrong schema_version.
	_ = os.WriteFile(p, []byte(`{"schema_version": 2, "verify": [{"glob": "**", "commands": ["go test ./..."]}]}`), 0o644)
	if _, ok := LoadRepoContract(dir); ok {
		t.Fatal("expected schema_version != 1 to be ignored")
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
