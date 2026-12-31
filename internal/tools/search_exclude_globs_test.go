package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestSearchTextAndFleetInspectExcludeGlobs(t *testing.T) {
	wsDir := t.TempDir()
	files := map[string]string{
		"src/active.go":           "const version = \"9.3.1\"\n",
		"docs/archive/history.md": "Bazel 9.3.1 archive note\n",
		"docs/reviews/audit.md":   "Bazel 9.3.1 review note\n",
		"web/pnpm-lock.yaml":      "pretty-ms: 9.3.1\n",
	}
	for rel, content := range files {
		full := filepath.Join(wsDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_search",
		Repo:      "acme/demo",
		Branch:    "main",
		Root:      wsDir,
		Mode:      workspace.ModeRead,
		Kind:      workspace.KindBaseline,
		Immutable: true,
	}); err != nil {
		t.Fatal(err)
	}
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		MaxMode:  workspace.ModeRead,
		Capabilities: toolspec.CapabilityPolicy{
			AllowMCPFleet: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()
	ctx := context.Background()

	excludes := []any{"docs/archive/**", "docs/reviews/**", "**/pnpm-lock.yaml"}

	// 1. search_text matches/files_only/count with exclude_globs.
	res := execSvc.Execute(ctx, "search_text", map[string]any{
		"workspace_id":  "ws_search",
		"query":         "9.3.1",
		"exclude_globs": excludes,
	}, workspace.ModeRead)
	if res.IsError {
		t.Fatalf("search_text failed: %s", res.Text)
	}
	var sr struct {
		Matches []searchMatch `json:"matches"`
		Count   int           `json:"count"`
	}
	if err := json.Unmarshal([]byte(res.Text), &sr); err != nil {
		t.Fatalf("decode search_text: %v", err)
	}
	if sr.Count != 1 || sr.Matches[0].Path != "src/active.go" {
		t.Fatalf("expected only src/active.go, got %+v", sr.Matches)
	}

	// 2. Direct Go fallback path also honors exclude_globs.
	goMatches, _, err := searchWithGoRootScoped(ctx, wsDir, ".", "9.3.1", "", []string{"docs/archive/**", "docs/reviews/**", "**/pnpm-lock.yaml"}, nil, false, 20)
	if err != nil {
		t.Fatalf("searchWithGoRootScoped failed: %v", err)
	}
	if len(goMatches) != 1 || goMatches[0].Path != "src/active.go" {
		t.Fatalf("Go fallback expected only src/active.go, got %+v", goMatches)
	}

	// 3. fleet_inspect(action="search") with exclude_globs.
	fRes := execSvc.Execute(ctx, "fleet_inspect", map[string]any{
		"action":        "search",
		"workspace_ids": []any{"ws_search"},
		"query":         "9.3.1",
		"mode":          "count",
		"exclude_globs": excludes,
	}, workspace.ModeRead)
	if fRes.IsError {
		t.Fatalf("fleet_inspect search failed: %s", fRes.Text)
	}
	var fr struct {
		Files []fleetSearchFile `json:"files"`
		Count int               `json:"count"`
	}
	if err := json.Unmarshal([]byte(fRes.Text), &fr); err != nil {
		t.Fatalf("decode fleet_inspect: %v", err)
	}
	if fr.Count != 1 || fr.Files[0].Path != "src/active.go" {
		t.Fatalf("fleet_inspect expected only src/active.go, got %+v", fr.Files)
	}

	// 4. Invalid exclude_globs entry fails closed with E_INVALID_PARAMS.
	badRes := execSvc.Execute(ctx, "search_text", map[string]any{
		"workspace_id":  "ws_search",
		"query":         "9.3.1",
		"exclude_globs": []any{"../escape/**"},
	}, workspace.ModeRead)
	if !badRes.IsError {
		t.Fatalf("expected invalid exclude_globs error, got %s", badRes.Text)
	}
}
