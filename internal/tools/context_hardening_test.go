package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dervgen/graft-client/internal/workspace"
)

func TestCollectDirGuidanceHintsAndRepoMapDocs(t *testing.T) {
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

	mustWrite("README.md", "# Root\n")
	mustWrite("rfcs/GOVERNANCE.md", "# Governance\n")
	mustWrite("rfcs/README.md", "# RFC Index\n")
	mustWrite("rfcs/0001-demo.md", "# RFC 0001\n")
	mustWrite("docs/index.md", "# Docs Index\n")
	mustWrite("repos/routing.json", "[]\n")

	hints, paths := CollectDirGuidanceHints(wsDir, []string{"rfcs/0001-demo.md"}, nil)
	if len(hints) != 2 || !slices.Equal(paths, []string{"rfcs/GOVERNANCE.md", "rfcs/README.md"}) {
		t.Fatalf("unexpected dir guidance hints=%+v paths=%v", hints, paths)
	}
	// Reading rfcs/GOVERNANCE.md directly should omit it from its own guidance pointers.
	hints2, paths2 := CollectDirGuidanceHints(wsDir, []string{"rfcs/GOVERNANCE.md"}, map[string]bool{"rfcs/README.md": true})
	if len(hints2) != 0 || len(paths2) != 0 {
		t.Fatalf("expected empty guidance when already accessed/seen, got %+v %v", hints2, paths2)
	}

	// Verify repo_map surfaces shallow doc/governance/routing entrypoints.
	root, err := os.OpenRoot(wsDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	rm, _ := buildRepoMap(context.Background(), wsDir, root)
	for _, want := range []string{"README.md", "rfcs/GOVERNANCE.md", "rfcs/README.md", "docs/index.md", "repos/routing.json"} {
		if !slices.Contains(rm.Entrypoints, want) {
			t.Fatalf("repo_map entrypoints missing %q: %v", want, rm.Entrypoints)
		}
	}
}

func TestWorkspaceContextDirGuidanceAndTruncatedSections(t *testing.T) {
	wsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsDir, "rfcs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "AGENTS.md"), []byte("# Rules\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "rfcs", "GOVERNANCE.md"), []byte("# Gov\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "rfcs", "README.md"), []byte("# Index\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Trigger repo_map scan cap (> maxRepoMapFiles = 1500).
	bulkDir := filepath.Join(wsDir, "bulk")
	if err := os.MkdirAll(bulkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxRepoMapFiles+10; i++ {
		name := fmt.Sprintf("f_%04d.txt", i)
		if err := os.WriteFile(filepath.Join(bulkDir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{ID: "ws_ctx", Repo: "demo", Root: wsDir, Mode: workspace.ModeRead}); err != nil {
		t.Fatal(err)
	}
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}
	res := execSvc.Execute(context.Background(), "workspace_context", map[string]any{
		"workspace_id": "ws_ctx",
		"path":         "rfcs",
		"include":      []any{"rules", "repo_map"},
	}, workspace.ModeRead)
	if res.IsError {
		t.Fatalf("workspace_context failed: %s", res.Text)
	}
	var payload struct {
		TruncatedSections []string          `json:"truncated_sections"`
		TruncationHint    string            `json:"truncation_hint"`
		DirGuidance       []DirGuidanceHint `json:"dir_guidance"`
	}
	if err := json.Unmarshal([]byte(res.Text), &payload); err != nil {
		t.Fatalf("unmarshal workspace_context: %v", err)
	}
	if !slices.Equal(payload.TruncatedSections, []string{"repo_map"}) {
		t.Fatalf("expected truncated_sections=[repo_map], got %v", payload.TruncatedSections)
	}
	if !strings.Contains(payload.TruncationHint, "Only repo_map hit the scan cap") {
		t.Fatalf("unexpected truncation_hint: %q", payload.TruncationHint)
	}
	if len(payload.DirGuidance) != 2 || !slices.Equal(res.Telemetry.DirGuidancePaths, []string{"rfcs/GOVERNANCE.md", "rfcs/README.md"}) {
		t.Fatalf("unexpected dir_guidance=%+v paths=%v", payload.DirGuidance, res.Telemetry.DirGuidancePaths)
	}
}

func TestListFilesTruncationHintAndTotalMatched(t *testing.T) {
	wsDir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", wsDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	for i := 0; i < 12; i++ {
		if err := os.WriteFile(filepath.Join(wsDir, fmt.Sprintf("file_%02d.txt", i)), []byte("ok\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit("add", ".")

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{ID: "ws_lf", Repo: "demo", Root: wsDir, Mode: workspace.ModeRead}); err != nil {
		t.Fatal(err)
	}
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}
	res := execSvc.Execute(context.Background(), "list_files", map[string]any{
		"workspace_id": "ws_lf",
		"max_entries":  5,
	}, workspace.ModeRead)
	if res.IsError {
		t.Fatalf("list_files failed: %s", res.Text)
	}
	var payload struct {
		Count        int    `json:"count"`
		TotalMatched int    `json:"total_matched"`
		Truncated    bool   `json:"truncated"`
		Hint         string `json:"hint"`
	}
	if err := json.Unmarshal([]byte(res.Text), &payload); err != nil {
		t.Fatalf("unmarshal list_files: %v", err)
	}
	if payload.Count != 5 || payload.TotalMatched != 12 || !payload.Truncated {
		t.Fatalf("unexpected list_files payload: %+v", payload)
	}
	if !strings.Contains(payload.Hint, "max_entries=500") {
		t.Fatalf("expected truncation hint mentioning max_entries=500, got %q", payload.Hint)
	}
}

func TestReadFileTelemetryPartialAndCompletedPaths(t *testing.T) {
	wsDir := t.TempDir()
	var lines strings.Builder
	for i := 1; i <= 20; i++ {
		fmt.Fprintf(&lines, "line %d\n", i)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "doc.md"), []byte(lines.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{ID: "ws_rf", Repo: "demo", Root: wsDir, Mode: workspace.ModeRead}); err != nil {
		t.Fatal(err)
	}
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}

	part := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "ws_rf",
		"path":         "doc.md",
		"start_line":   1,
		"end_line":     5,
	}, workspace.ModeRead)
	if !part.Telemetry.HasMore || !slices.Equal(part.Telemetry.PartialPaths, []string{"doc.md"}) {
		t.Fatalf("expected partial telemetry, got %+v", part.Telemetry)
	}
	done := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "ws_rf",
		"path":         "doc.md",
		"start_line":   6,
		"end_line":     30,
	}, workspace.ModeRead)
	if done.Telemetry.HasMore || !slices.Equal(done.Telemetry.CompletedPaths, []string{"doc.md"}) {
		t.Fatalf("expected completed telemetry, got %+v", done.Telemetry)
	}

	batch := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "ws_rf",
		"files": []any{
			map[string]any{"path": "doc.md", "start_line": 1, "end_line": 4},
		},
	}, workspace.ModeRead)
	if !batch.Telemetry.HasMore || !slices.Equal(batch.Telemetry.PartialPaths, []string{"doc.md"}) {
		t.Fatalf("expected batch partial telemetry, got %+v", batch.Telemetry)
	}
}
