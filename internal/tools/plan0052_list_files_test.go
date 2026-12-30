package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
)

func runTestGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	res, err := gitx.Run(context.Background(), gitx.Options{
		Dir:         dir,
		StdoutLimit: 64 << 10,
		StderrLimit: 64 << 10,
	}, args...)
	if err != nil {
		t.Fatalf("git %v in %s failed: %v (%s)", args, dir, err, res.Stderr)
	}
}

func TestNEG052_05_ListFilesSubdirectoryMatchesWalkAndNeverReturnsEmpty(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	runTestGit(t, baseDir, "init", "-b", "main")
	runTestGit(t, baseDir, "config", "user.email", "test@example.com")
	runTestGit(t, baseDir, "config", "user.name", "Test User")

	files := map[string]string{
		".gitignore":                   "*.tmp\nignored_dir/\n",
		"README.md":                    "root\n",
		"docs/plans/PLAN-0052.md":      "plan 52\n",
		"docs/plans/PLAN-0051.md":      "plan 51\n",
		"docs/plans/archive/old.md":    "archived\n",
		"docs/plans/ignored.tmp":       "ignored\n",
		"docs/plans/.env":              "SECRET=1\n",
		"docs/reviews/audit-2026.md":   "review\n",
		"docs/reviews/nested/deep.md":  "deep review\n",
		"docs/reviews/secrets/key.yml": "secret: true\n",
		"internal/mcp/router.go":       "package mcp\n",
	}
	for rel, content := range files {
		full := filepath.Join(baseDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runTestGit(t, baseDir, "add", ".gitignore", "README.md", "docs/plans/PLAN-0052.md", "docs/plans/PLAN-0051.md", "docs/plans/archive/old.md", "docs/reviews/audit-2026.md", "docs/reviews/nested/deep.md", "internal/mcp/router.go")
	runTestGit(t, baseDir, "commit", "-m", "init")

	// Also create a nested git repo under docs/subrepo where git ls-files returns only "docs/subrepo/" (dir)
	// and thus listFilesViaGit filters it out and returns 0 entries unless it falls back to walk.
	subRepoDir := filepath.Join(baseDir, "docs", "subrepo")
	if err := os.MkdirAll(subRepoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, subRepoDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(subRepoDir, "note.md"), []byte("subrepo note\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Create a linked session worktree as well.
	wtDir := filepath.Join(t.TempDir(), "wt_sess")
	runTestGit(t, baseDir, "worktree", "add", "-b", "feat/list-files", wtDir)

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_base_lf",
		Repo:      "org/demo",
		Branch:    "main",
		Root:      baseDir,
		Mode:      workspace.ModeRead,
		Kind:      workspace.KindBaseline,
		Immutable: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{
		ID:     "ws_sess_lf",
		Repo:   "org/demo",
		Branch: "feat/list-files",
		Root:   wtDir,
		Mode:   workspace.ModeExec,
		Kind:   workspace.KindSession,
	}); err != nil {
		t.Fatal(err)
	}

	ex, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeExec})
	if err != nil {
		t.Fatal(err)
	}

	parseEntries := func(t *testing.T, res CallResult) []string {
		t.Helper()
		if res.IsError {
			t.Fatalf("list_files error: %s", res.Text)
		}
		var body struct {
			Entries []string `json:"entries"`
		}
		if err := json.Unmarshal([]byte(res.Text), &body); err != nil {
			t.Fatalf("unmarshal list_files: %v (%s)", err, res.Text)
		}
		return body.Entries
	}

	filesOnly := func(entries []string) []string {
		out := make([]string, 0, len(entries))
		for _, e := range entries {
			if !strings.HasSuffix(e, "/") {
				out = append(out, e)
			}
		}
		slices.Sort(out)
		return out
	}

	cases := []struct {
		name     string
		wsID     string
		path     string
		maxDepth int
		want     []string
	}{
		{
			name:     "baseline docs/plans max_depth=1",
			wsID:     "ws_base_lf",
			path:     "docs/plans",
			maxDepth: 1,
			want:     []string{"docs/plans/PLAN-0051.md", "docs/plans/PLAN-0052.md"},
		},
		{
			name:     "baseline docs/reviews recursive",
			wsID:     "ws_base_lf",
			path:     "docs/reviews",
			maxDepth: 0,
			want:     []string{"docs/reviews/audit-2026.md", "docs/reviews/nested/deep.md"},
		},
		{
			name:     "baseline internal/mcp",
			wsID:     "ws_base_lf",
			path:     "internal/mcp",
			maxDepth: 0,
			want:     []string{"internal/mcp/router.go"},
		},
		{
			name:     "worktree docs/plans max_depth=1",
			wsID:     "ws_sess_lf",
			path:     "docs/plans",
			maxDepth: 1,
			want:     []string{"docs/plans/PLAN-0051.md", "docs/plans/PLAN-0052.md"},
		},
		{
			name:     "worktree docs/reviews",
			wsID:     "ws_sess_lf",
			path:     "docs/reviews",
			maxDepth: 0,
			want:     []string{"docs/reviews/audit-2026.md", "docs/reviews/nested/deep.md"},
		},
		{
			name:     "baseline nested git subrepo fallback",
			wsID:     "ws_base_lf",
			path:     "docs/subrepo",
			maxDepth: 1,
			want:     []string{"docs/subrepo/note.md"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			argsFiles := map[string]any{
				"workspace_id": tc.wsID,
				"path":         tc.path,
				"entry_type":   "files",
			}
			argsAll := map[string]any{
				"workspace_id": tc.wsID,
				"path":         tc.path,
				"entry_type":   "all",
			}
			if tc.maxDepth > 0 {
				argsFiles["max_depth"] = tc.maxDepth
				argsAll["max_depth"] = tc.maxDepth
			}

			gotFiles := parseEntries(t, ex.Execute(ctx, "list_files", argsFiles, workspace.ModeRead))
			gotAllFiles := filesOnly(parseEntries(t, ex.Execute(ctx, "list_files", argsAll, workspace.ModeRead)))
			slices.Sort(gotFiles)

			if !slices.Equal(gotFiles, tc.want) {
				t.Fatalf("entry_type=files got %v, want %v (entry_type=all files=%v)", gotFiles, tc.want, gotAllFiles)
			}
			if !slices.Equal(gotFiles, gotAllFiles) {
				t.Fatalf("NEG-052-05 FAILED: entry_type=files (%v) != entry_type=all files (%v)", gotFiles, gotAllFiles)
			}
			for _, e := range gotFiles {
				if strings.Contains(e, ".git") || strings.Contains(e, ".env") || strings.Contains(e, "secrets/") || strings.HasSuffix(e, ".tmp") {
					t.Fatalf("leaked ignored/sensitive path: %q", e)
				}
			}
		})
	}

	// Verify gitListFilesPathspecs scopes subdirectories literally without :(exclude pathspecs.
	if got := gitListFilesPathspecs("."); len(got) != 0 {
		t.Fatalf("gitListFilesPathspecs(\".\") = %v, want empty", got)
	}
	if got := gitListFilesPathspecs("docs/plans"); !slices.Equal(got, []string{"--", ":(literal)docs/plans"}) {
		t.Fatalf("gitListFilesPathspecs(\"docs/plans\") = %v, want [-- :(literal)docs/plans]", got)
	}
	if got := gitScopedPathspecs("routes/[id]"); len(got) < 2 || got[1] != ":(literal)routes/[id]" {
		t.Fatalf("gitScopedPathspecs(\"routes/[id]\") did not escape glob metacharacters: %v", got[:minInt(3, len(got))])
	}
}
