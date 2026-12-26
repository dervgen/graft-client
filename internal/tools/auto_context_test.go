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
	"time"

	"github.com/dervgen/graft-common/workspace"
)

func TestAutoContext_FirstTouchAndProgressiveDedup(t *testing.T) {
	wsDir := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(wsDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("AGENTS.md", "# Root Agent Rules\nAlways follow root architecture.\n")
	mustWrite("CLAUDE.md", "# Claude Mirror\nCheck lint before PR.\n")
	mustWrite(".agents/rules/00-always.md", "---\ntrigger: always_on\n---\nNever skip unit tests.\n")
	mustWrite(".agents/rules/10-go.md", "---\ntrigger: glob\nglobs:\n  - \"**/*.go\"\n---\nUse gofmt and wrap errors with %w.\n")
	mustWrite(".agents/skills/deploy/SKILL.md", "---\nname: deploy-guide\ndescription: Standard deployment workflow.\n---\n# Deploy\n")
	mustWrite("pkg/api/AGENTS.md", "# API Subdir Rules\nValidate all inputs.\n")
	mustWrite("pkg/api/GOVERNANCE.md", "# API Governance\n")
	mustWrite("pkg/api/handler.go", "package api\nfunc Handle() {}\n")
	mustWrite("pkg/api/other.go", "package api\nfunc Other() {}\n")
	mustWrite("README.md", "# Demo Repo\n")

	globalContent := "# User Global Rules\nPrefer concise responses.\n"
	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{ID: "ws_auto", Repo: "demo", Root: wsDir, Mode: workspace.ModeWrite, Kind: workspace.KindSession}); err != nil {
		t.Fatal(err)
	}
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		MaxMode:  workspace.ModeWrite,
		GlobalRulesProvider: func() *GlobalRulesSummary {
			return &GlobalRulesSummary{
				Path:    "/home/dev/.graft-agent/AGENTS.md",
				Bytes:   len(globalContent),
				Content: globalContent,
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate Gemini Web skipping workspace_context and calling read_file directly on README.md.
	ctx := WithSessionOwner(context.Background(), SessionOwner{SessionID: "sess_1", ClientSessionID: "conv_abc"})
	res1 := execSvc.Execute(ctx, "read_file", map[string]any{
		"workspace_id": "ws_auto",
		"path":         "README.md",
	}, workspace.ModeWrite)
	if res1.IsError {
		t.Fatalf("read_file README.md failed: %s", res1.Text)
	}
	if !res1.Telemetry.UntrustedWorkspace {
		t.Fatalf("expected UntrustedWorkspace=true when repo rules are auto-injected")
	}

	var p1 struct {
		GlobalRules *GlobalRulesSummary `json:"global_rules"`
		RuleHints   []RuleHint          `json:"rule_hints"`
		SkillsIndex []skillIndexEntry   `json:"skills_index"`
		DirGuidance []DirGuidanceHint   `json:"dir_guidance"`
	}
	if err := json.Unmarshal([]byte(res1.Text), &p1); err != nil {
		t.Fatalf("unmarshal res1: %v", err)
	}
	if p1.GlobalRules == nil || !strings.Contains(p1.GlobalRules.Content, "Prefer concise responses") {
		t.Fatalf("expected global_rules auto-injected, got %+v", p1.GlobalRules)
	}
	gotRulePaths := make([]string, 0, len(p1.RuleHints))
	for _, h := range p1.RuleHints {
		gotRulePaths = append(gotRulePaths, h.Path)
	}
	for _, want := range []string{"AGENTS.md", "CLAUDE.md", ".agents/rules/00-always.md"} {
		if !slices.Contains(gotRulePaths, want) {
			t.Fatalf("expected %q in auto-bootstrap rule_hints, got %v", want, gotRulePaths)
		}
	}
	// Glob rule 10-go.md must NOT be eagerly injected on README.md.
	if slices.Contains(gotRulePaths, ".agents/rules/10-go.md") {
		t.Fatalf("did not expect glob rule 10-go.md on README.md, got %v", gotRulePaths)
	}
	if len(p1.SkillsIndex) != 1 || p1.SkillsIndex[0].Name != "deploy-guide" {
		t.Fatalf("expected skills_index with deploy-guide, got %+v", p1.SkillsIndex)
	}

	// Second call rotates Mcp-Session-Id (Gemini Web pool) while preserving ClientSessionID,
	// and enters pkg/api/handler.go -> should deliver ONLY new subdir AGENTS.md, glob 10-go.md, and GOVERNANCE.md,
	// without repeating root AGENTS.md, global_rules, or skills_index.
	ctxRotated := WithSessionOwner(context.Background(), SessionOwner{SessionID: "sess_2", ClientSessionID: "conv_abc"})
	res2 := execSvc.Execute(ctxRotated, "read_file", map[string]any{
		"workspace_id": "ws_auto",
		"path":         "pkg/api/handler.go",
	}, workspace.ModeWrite)
	if res2.IsError {
		t.Fatalf("read_file handler.go failed: %s", res2.Text)
	}
	var p2 struct {
		GlobalRules *GlobalRulesSummary `json:"global_rules"`
		RuleHints   []RuleHint          `json:"rule_hints"`
		SkillsIndex []skillIndexEntry   `json:"skills_index"`
		DirGuidance []DirGuidanceHint   `json:"dir_guidance"`
	}
	if err := json.Unmarshal([]byte(res2.Text), &p2); err != nil {
		t.Fatalf("unmarshal res2: %v", err)
	}
	if p2.GlobalRules != nil {
		t.Fatalf("expected unchanged global_rules deduplicated across session rotation, got %+v", p2.GlobalRules)
	}
	if len(p2.SkillsIndex) != 0 {
		t.Fatalf("expected skills_index deduplicated, got %+v", p2.SkillsIndex)
	}
	gotRulePaths2 := make([]string, 0, len(p2.RuleHints))
	for _, h := range p2.RuleHints {
		gotRulePaths2 = append(gotRulePaths2, h.Path)
	}
	if !slices.Contains(gotRulePaths2, "pkg/api/AGENTS.md") || !slices.Contains(gotRulePaths2, ".agents/rules/10-go.md") {
		t.Fatalf("expected subdir AGENTS.md and glob 10-go.md on handler.go, got %v", gotRulePaths2)
	}
	if slices.Contains(gotRulePaths2, "AGENTS.md") || slices.Contains(gotRulePaths2, ".agents/rules/00-always.md") {
		t.Fatalf("expected root rules deduplicated, got %v", gotRulePaths2)
	}
	if len(p2.DirGuidance) != 1 || p2.DirGuidance[0].Path != "pkg/api/GOVERNANCE.md" {
		t.Fatalf("expected dir_guidance for pkg/api/GOVERNANCE.md, got %+v", p2.DirGuidance)
	}

	// Third call edits pkg/api/other.go -> all rules & guidance already delivered, so zero duplicate hints,
	// UNLESS user global AGENTS.md content changed (live reload!).
	globalContent = "# User Global Rules v2\nUse strict verification.\n"
	res3 := execSvc.Execute(ctxRotated, "edit_file", map[string]any{
		"workspace_id": "ws_auto",
		"path":         "pkg/api/other.go",
		"edits": []any{
			map[string]any{"old_text": "func Other() {}", "new_text": "func Other() { _ = 1 }"},
		},
	}, workspace.ModeWrite)
	if res3.IsError {
		t.Fatalf("edit_file other.go failed: %s", res3.Text)
	}
	var p3 struct {
		GlobalRules *GlobalRulesSummary `json:"global_rules"`
		RuleHints   []RuleHint          `json:"rule_hints"`
		DirGuidance []DirGuidanceHint   `json:"dir_guidance"`
	}
	if err := json.Unmarshal([]byte(res3.Text), &p3); err != nil {
		t.Fatalf("unmarshal res3: %v", err)
	}
	if len(p3.RuleHints) != 0 || len(p3.DirGuidance) != 0 {
		t.Fatalf("expected zero duplicate repo hints on third call, got hints=%+v guidance=%+v", p3.RuleHints, p3.DirGuidance)
	}
	if p3.GlobalRules == nil || !strings.Contains(p3.GlobalRules.Content, "v2") {
		t.Fatalf("expected live-updated global_rules re-delivered, got %+v", p3.GlobalRules)
	}
}

func TestAutoContext_WorkspaceContextSuppressesDuplicateOnRead(t *testing.T) {
	wsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wsDir, "AGENTS.md"), []byte("# Root Rules\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{ID: "ws_wc", Repo: "demo", Root: wsDir, Mode: workspace.ModeRead}); err != nil {
		t.Fatal(err)
	}
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		MaxMode:  workspace.ModeRead,
		GlobalRulesProvider: func() *GlobalRulesSummary {
			return &GlobalRulesSummary{Path: "~/.graft-agent/AGENTS.md", Bytes: 10, Content: "# Global\n"}
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := WithSessionOwner(context.Background(), SessionOwner{SessionID: "sess_wc"})
	wcRes := execSvc.Execute(ctx, "workspace_context", map[string]any{"workspace_id": "ws_wc"}, workspace.ModeRead)
	if wcRes.IsError {
		t.Fatalf("workspace_context failed: %s", wcRes.Text)
	}
	var wcPayload struct {
		GlobalRules *GlobalRulesSummary `json:"global_rules"`
	}
	if err := json.Unmarshal([]byte(wcRes.Text), &wcPayload); err != nil {
		t.Fatal(err)
	}
	if wcPayload.GlobalRules == nil || wcPayload.GlobalRules.Content != "# Global\n" {
		t.Fatalf("expected global_rules inside workspace_context, got %+v", wcPayload.GlobalRules)
	}

	// Follow-up read_file must NOT re-inject already-delivered root AGENTS.md or global_rules.
	rfRes := execSvc.Execute(ctx, "read_file", map[string]any{"workspace_id": "ws_wc", "path": "main.go"}, workspace.ModeRead)
	if rfRes.IsError {
		t.Fatalf("read_file failed: %s", rfRes.Text)
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(rfRes.Text), &raw); err != nil {
		t.Fatal(err)
	}
	if _, hasGR := raw["global_rules"]; hasGR {
		t.Fatalf("did not expect duplicate global_rules after workspace_context")
	}
	if _, hasRH := raw["rule_hints"]; hasRH {
		t.Fatalf("did not expect duplicate rule_hints after workspace_context")
	}
}

func TestAutoContext_EmptyRepoHasZeroOverheadAndStatelessTTL(t *testing.T) {
	wsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wsDir, "hello.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{ID: "ws_empty", Repo: "demo", Root: wsDir, Mode: workspace.ModeRead}); err != nil {
		t.Fatal(err)
	}
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}

	res := execSvc.Execute(context.Background(), "read_file", map[string]any{"workspace_id": "ws_empty", "path": "hello.txt"}, workspace.ModeRead)
	if res.IsError {
		t.Fatalf("read_file failed: %s", res.Text)
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(res.Text), &raw); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"global_rules", "rule_hints", "dir_guidance", "skills_index"} {
		if _, ok := raw[field]; ok {
			t.Fatalf("unexpected field %q in empty repo response", field)
		}
	}

	// Verify stateless TTL re-delivers after expiry.
	if err := os.WriteFile(filepath.Join(wsDir, "AGENTS.md"), []byte("# Later Rule\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	execSvc.ruleTracker.nowFunc = func() time.Time { return now }
	now = now.Add(statelessRuleDeliveryTTL + time.Minute)
	res2 := execSvc.Execute(context.Background(), "read_file", map[string]any{"workspace_id": "ws_empty", "path": "hello.txt"}, workspace.ModeRead)
	if res2.IsError {
		t.Fatalf("read_file after TTL failed: %s", res2.Text)
	}
	var p2 struct {
		RuleHints []RuleHint `json:"rule_hints"`
	}
	if err := json.Unmarshal([]byte(res2.Text), &p2); err != nil {
		t.Fatal(err)
	}
	if len(p2.RuleHints) != 1 || p2.RuleHints[0].Path != "AGENTS.md" {
		t.Fatalf("expected AGENTS.md delivered after stateless TTL expiry, got %+v", p2.RuleHints)
	}
}

// TC-RC-07: Within a session, list_files then read_file injects compact playbooks (<= 2 KiB,
// truncated cleanly with playbooks_truncated=true if exceeded) only on first visit, then deduplicates.
func TestAutoContext_TCRC07_PlaybooksCompactDedupAndBudget(t *testing.T) {
	wsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsDir, ".agents", "playbooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, ".agents", "playbooks", "deploy.md"), []byte("# Deploy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "README.md"), []byte("# Readme\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Create 14 playbooks with long summaries so JSON playbooks[] exceeds 2 KiB and must truncate cleanly.
	var pbs []RepoPlaybook
	for i := 0; i < 14; i++ {
		pbs = append(pbs, RepoPlaybook{
			ID:       fmt.Sprintf("deploy-env-%02d", i),
			Category: "deploy",
			Summary:  fmt.Sprintf("Deploy service %02d via wrapper script: %s", i, strings.Repeat("details ", 20)),
			Doc:      ".agents/playbooks/deploy.md",
			Execution: RepoPlaybookExecution{
				Kind:        "repo_script",
				Script:      "scripts/deploy.sh",
				Interpreter: "bash",
			},
		})
	}
	rawContract, err := json.Marshal(RepoContract{SchemaVersion: 2, Playbooks: pbs})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, ".agents", "graft.json"), rawContract, 0o644); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{ID: "ws_pb", Repo: "demo", Root: wsDir, Mode: workspace.ModeRead}); err != nil {
		t.Fatal(err)
	}
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}

	ctx := WithSessionOwner(context.Background(), SessionOwner{SessionID: "sess_pb_1", ClientSessionID: "conv_pb"})
	res1 := execSvc.Execute(ctx, "list_files", map[string]any{"workspace_id": "ws_pb"}, workspace.ModeRead)
	if res1.IsError {
		t.Fatalf("list_files failed: %s", res1.Text)
	}
	if !res1.Telemetry.UntrustedWorkspace {
		t.Fatal("expected UntrustedWorkspace=true when repo_contract_summary with playbooks is injected")
	}

	var p1 struct {
		RepoContract *RepoContractSummary `json:"repo_contract_summary"`
	}
	if err := json.Unmarshal([]byte(res1.Text), &p1); err != nil {
		t.Fatalf("unmarshal res1: %v", err)
	}
	if p1.RepoContract == nil || len(p1.RepoContract.Playbooks) == 0 {
		t.Fatalf("expected repo_contract_summary with playbooks on first list_files, got %+v", p1.RepoContract)
	}
	if !p1.RepoContract.PlaybooksTruncated {
		t.Fatalf("expected playbooks_truncated=true when compact summary exceeds 2 KiB, got %+v", p1.RepoContract)
	}
	if !strings.Contains(strings.ToLower(p1.RepoContract.Note), "untrusted") {
		t.Fatalf("expected untrusted metadata notice preserved, got %q", p1.RepoContract.Note)
	}
	pbJSON, err := json.Marshal(p1.RepoContract.Playbooks)
	if err != nil {
		t.Fatal(err)
	}
	if len(pbJSON) > maxRepoPlaybookAutoContextBytes {
		t.Fatalf("compact playbooks[] exceeded 2 KiB budget: got %d bytes", len(pbJSON))
	}
	if p1.RepoContract.Playbooks[0].Trusted {
		t.Fatalf("expected repo_script compact entry trusted=false, got %+v", p1.RepoContract.Playbooks[0])
	}

	// Second call (read_file) in the same session must NOT re-inject repo_contract_summary.
	res2 := execSvc.Execute(ctx, "read_file", map[string]any{"workspace_id": "ws_pb", "path": "README.md"}, workspace.ModeRead)
	if res2.IsError {
		t.Fatalf("read_file failed: %s", res2.Text)
	}
	var raw2 map[string]any
	if err := json.Unmarshal([]byte(res2.Text), &raw2); err != nil {
		t.Fatal(err)
	}
	if _, exists := raw2["repo_contract_summary"]; exists {
		t.Fatalf("expected repo_contract_summary deduplicated on second call in same session")
	}
}

// TC-RC-08: Separate sessions and separate workspaces track playbook injection independently without crosstalk.
func TestAutoContext_TCRC08_PlaybooksSessionAndWorkspaceIsolation(t *testing.T) {
	makeWS := func(playbookID string) string {
		t.Helper()
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, ".agents"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# "+playbookID+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(RepoContract{
			SchemaVersion: 2,
			Playbooks: []RepoPlaybook{{
				ID:        playbookID,
				Category:  "deploy",
				Summary:   "Playbook for " + playbookID,
				Execution: RepoPlaybookExecution{Kind: "orchestrated", Uses: []string{"run_check"}},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".agents", "graft.json"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	wsDirA := makeWS("pb-alpha")
	wsDirB := makeWS("pb-beta")

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{ID: "ws_a", Repo: "alpha", Root: wsDirA, Mode: workspace.ModeRead}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{ID: "ws_b", Repo: "beta", Root: wsDirB, Mode: workspace.ModeRead}); err != nil {
		t.Fatal(err)
	}
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}

	extractPlaybookID := func(t *testing.T, res CallResult) string {
		t.Helper()
		if res.IsError {
			t.Fatalf("tool call failed: %s", res.Text)
		}
		var payload struct {
			RepoContract *RepoContractSummary `json:"repo_contract_summary"`
		}
		if err := json.Unmarshal([]byte(res.Text), &payload); err != nil {
			t.Fatal(err)
		}
		if payload.RepoContract == nil || len(payload.RepoContract.Playbooks) == 0 {
			return ""
		}
		return payload.RepoContract.Playbooks[0].ID
	}

	ctxS1 := WithSessionOwner(context.Background(), SessionOwner{SessionID: "sess_A", ClientSessionID: "conv_A"})
	ctxS2 := WithSessionOwner(context.Background(), SessionOwner{SessionID: "sess_B", ClientSessionID: "conv_B"})

	// Session 1 visits ws_a -> gets pb-alpha.
	if got := extractPlaybookID(t, execSvc.Execute(ctxS1, "read_file", map[string]any{"workspace_id": "ws_a", "path": "README.md"}, workspace.ModeRead)); got != "pb-alpha" {
		t.Fatalf("sess1 ws_a: expected pb-alpha, got %q", got)
	}
	// Session 1 visits ws_b -> gets pb-beta (no cross-workspace suppression).
	if got := extractPlaybookID(t, execSvc.Execute(ctxS1, "read_file", map[string]any{"workspace_id": "ws_b", "path": "README.md"}, workspace.ModeRead)); got != "pb-beta" {
		t.Fatalf("sess1 ws_b: expected pb-beta, got %q", got)
	}
	// Session 2 visits ws_a -> gets pb-alpha (no cross-session suppression).
	if got := extractPlaybookID(t, execSvc.Execute(ctxS2, "read_file", map[string]any{"workspace_id": "ws_a", "path": "README.md"}, workspace.ModeRead)); got != "pb-alpha" {
		t.Fatalf("sess2 ws_a: expected pb-alpha, got %q", got)
	}
	// Session 2 re-visits ws_a -> deduplicated.
	if got := extractPlaybookID(t, execSvc.Execute(ctxS2, "read_file", map[string]any{"workspace_id": "ws_a", "path": "README.md"}, workspace.ModeRead)); got != "" {
		t.Fatalf("sess2 ws_a second call: expected deduplicated empty, got %q", got)
	}
}
