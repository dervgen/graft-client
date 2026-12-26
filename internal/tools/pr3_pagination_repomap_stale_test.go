package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestListFilesPaginationGitAndWalk(t *testing.T) {
	dir := t.TempDir()
	initPreflightGitRepo(t, dir)
	for i := 0; i < 7; i++ {
		name := fmt.Sprintf("f%02d.txt", i)
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:   "ws_page",
		Repo: "demo",
		Root: dir,
		Mode: workspace.ModeRead,
		Kind: workspace.KindBaseline,
	}); err != nil {
		t.Fatal(err)
	}
	ex, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}

	// Page through git ls-files engine.
	var gotGit []string
	offset := 0
	for {
		res := ex.Execute(context.Background(), "list_files", map[string]any{
			"workspace_id": "ws_page",
			"max_entries":  float64(3),
			"offset":       float64(offset),
		}, workspace.ModeRead)
		if res.IsError {
			t.Fatalf("list_files git page offset=%d failed: %s", offset, res.Text)
		}
		var doc struct {
			Entries    []string `json:"entries"`
			HasMore    bool     `json:"has_more"`
			NextOffset int      `json:"next_offset"`
		}
		if err := json.Unmarshal([]byte(res.Text), &doc); err != nil {
			t.Fatal(err)
		}
		gotGit = append(gotGit, doc.Entries...)
		if !doc.HasMore {
			break
		}
		if doc.NextOffset <= offset {
			t.Fatalf("next_offset did not advance: offset=%d next=%d", offset, doc.NextOffset)
		}
		offset = doc.NextOffset
	}
	if len(gotGit) != 10 {
		t.Fatalf("expected 10 unique files across git pages, got %d (%v)", len(gotGit), gotGit)
	}
	sorted := slices.Clone(gotGit)
	slices.Sort(sorted)
	compact := slices.Compact(slices.Clone(sorted))
	if len(compact) != 10 || !slices.Equal(gotGit, sorted) {
		t.Fatalf("expected sorted deduplicated git pagination, got %v", gotGit)
	}

	// Page through walk engine (entry_type=all) and confirm negative offset fails.
	var gotWalk []string
	offset = 0
	for {
		res := ex.Execute(context.Background(), "list_files", map[string]any{
			"workspace_id": "ws_page",
			"entry_type":   "all",
			"max_entries":  float64(4),
			"offset":       float64(offset),
		}, workspace.ModeRead)
		if res.IsError {
			t.Fatalf("list_files walk page offset=%d failed: %s", offset, res.Text)
		}
		var doc struct {
			Entries    []string `json:"entries"`
			HasMore    bool     `json:"has_more"`
			NextOffset int      `json:"next_offset"`
		}
		if err := json.Unmarshal([]byte(res.Text), &doc); err != nil {
			t.Fatal(err)
		}
		gotWalk = append(gotWalk, doc.Entries...)
		if !doc.HasMore {
			break
		}
		offset = doc.NextOffset
	}
	if len(gotWalk) != 11 { // 10 files + docs/
		t.Fatalf("expected 11 entries across walk pages, got %d (%v)", len(gotWalk), gotWalk)
	}
	bad := ex.Execute(context.Background(), "list_files", map[string]any{
		"workspace_id": "ws_page",
		"offset":       float64(-1),
	}, workspace.ModeRead)
	if !bad.IsError || bad.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams {
		t.Fatalf("expected negative offset E_INVALID_PARAMS, got %+v", bad)
	}

	// F3: regression for walk pagination order when directory "a/" sorts after sibling "a-b.txt" (ASCII '-' < '/').
	walkDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(walkDir, "a"), 0o755)
	_ = os.WriteFile(filepath.Join(walkDir, "a", "1.txt"), []byte("1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(walkDir, "a-b.txt"), []byte("ab\n"), 0o644)
	_ = reg.Register(workspace.Workspace{ID: "ws_order", Repo: "demo", Root: walkDir, Mode: workspace.ModeRead, Kind: workspace.KindBaseline})
	var ordered []string
	offset = 0
	for {
		res := ex.Execute(context.Background(), "list_files", map[string]any{
			"workspace_id": "ws_order",
			"entry_type":   "all",
			"max_entries":  float64(1),
			"offset":       float64(offset),
		}, workspace.ModeRead)
		if res.IsError {
			t.Fatalf("list_files ws_order offset=%d failed: %s", offset, res.Text)
		}
		var doc struct {
			Entries    []string `json:"entries"`
			HasMore    bool     `json:"has_more"`
			NextOffset int      `json:"next_offset"`
		}
		if err := json.Unmarshal([]byte(res.Text), &doc); err != nil {
			t.Fatal(err)
		}
		ordered = append(ordered, doc.Entries...)
		if !doc.HasMore {
			break
		}
		offset = doc.NextOffset
	}
	wantOrdered := []string{"a-b.txt", "a/", "a/1.txt"}
	if !slices.Equal(ordered, wantOrdered) {
		t.Fatalf("expected walk pagination %v without drops/dups, got %v", wantOrdered, ordered)
	}
}

func TestRepoMapDocHeavyIncludesMarkdownHeadings(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "rfcs"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Portal\n## Overview\n### Deep\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "rfcs", "GOVERNANCE.md"), []byte("# RFC Governance\n## Numbering\n"), 0o644)

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	summary, _ := buildRepoMap(context.Background(), dir, root)
	if len(summary.DocSections) < 2 {
		t.Fatalf("expected doc_sections for doc-heavy repo, got %+v", summary)
	}
	if !slices.Contains(summary.DocSections[0].Symbols, "# Portal") || !slices.Contains(summary.DocSections[0].Symbols, "## Overview") {
		t.Fatalf("expected H1/H2 headings in README.md doc_sections, got %+v", summary.DocSections[0])
	}
	if slices.Contains(summary.DocSections[0].Symbols, "### Deep") {
		t.Fatalf("expected H3 headings excluded, got %+v", summary.DocSections[0])
	}
}

func TestBaselineStaleMarkersInListAndFleetOverview(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Demo\n"), 0o644)
	oldTime := time.Now().UTC().Add(-48 * time.Hour)
	freshTime := time.Now().UTC().Add(-2 * time.Hour)

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{
		ID:        "base_old",
		Repo:      "org/old",
		Root:      dir,
		Mode:      workspace.ModeRead,
		Kind:      workspace.KindBaseline,
		Immutable: true,
		SyncedAt:  oldTime,
		CreatedAt: oldTime,
	})
	_ = reg.Register(workspace.Workspace{
		ID:        "base_new",
		Repo:      "org/new",
		Root:      dir,
		Mode:      workspace.ModeRead,
		Kind:      workspace.KindBaseline,
		Immutable: true,
		SyncedAt:  freshTime,
		CreatedAt: freshTime,
	})
	ex, err := NewExecutor(ExecutorConfig{
		Registry:           reg,
		MaxMode:            workspace.ModeRead,
		Capabilities:       toolspec.CapabilityPolicy{AllowMCPFleet: true},
		BaselineStaleAfter: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	lw := ex.Execute(context.Background(), "list_workspaces", map[string]any{}, workspace.ModeRead)
	var lwDoc struct {
		StaleCount int    `json:"stale_count"`
		StaleHint  string `json:"stale_hint"`
		Workspaces []struct {
			ID       string  `json:"id"`
			AgeHours float64 `json:"age_hours"`
			Stale    bool    `json:"stale"`
		} `json:"workspaces"`
	}
	if err := json.Unmarshal([]byte(lw.Text), &lwDoc); err != nil {
		t.Fatal(err)
	}
	if lwDoc.StaleCount != 1 || lwDoc.StaleHint == "" {
		t.Fatalf("expected stale_count=1 and stale_hint, got %+v", lwDoc)
	}
	for _, ws := range lwDoc.Workspaces {
		if ws.ID == "base_old" && (!ws.Stale || ws.AgeHours < 47) {
			t.Fatalf("expected base_old stale with age>=47h, got %+v", ws)
		}
		if ws.ID == "base_new" && ws.Stale {
			t.Fatalf("expected base_new fresh, got %+v", ws)
		}
	}

	ov := ex.Execute(context.Background(), "fleet_inspect", map[string]any{
		"action":        "overview",
		"workspace_ids": []any{"base_old", "base_new"},
	}, workspace.ModeRead)
	if ov.IsError {
		t.Fatalf("fleet_inspect overview failed: %s", ov.Text)
	}
	var ovDoc struct {
		StaleCount int    `json:"stale_count"`
		StaleHint  string `json:"stale_hint"`
		Repos      []struct {
			WorkspaceID string  `json:"workspace_id"`
			AgeHours    float64 `json:"age_hours"`
			Stale       bool    `json:"stale"`
		} `json:"repos"`
	}
	if err := json.Unmarshal([]byte(ov.Text), &ovDoc); err != nil {
		t.Fatal(err)
	}
	if ovDoc.StaleCount != 1 || ovDoc.StaleHint == "" {
		t.Fatalf("expected fleet overview stale_count=1, got %+v", ovDoc)
	}
}
