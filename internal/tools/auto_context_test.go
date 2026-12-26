package tools

import (
	"context"
	"encoding/json"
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
