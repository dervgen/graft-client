package tools

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/workspace"
)

func TestGitInspect_PropagatesSafeGitTruncation(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}

	runGit("init", "-b", "main")
	content := strings.Repeat("line of code for git inspect truncation verification\n", 40)
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "app.go")
	runGit("commit", "-m", "initial commit with a long descriptive message")
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte(content+"// added trailing line 1\n// added trailing line 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "extra_untracked_file_name_for_status.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_git_trunc",
		Repo:      "demo",
		Branch:    "main",
		Root:      repo,
		Mode:      workspace.ModeRead,
		Kind:      workspace.KindSession,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	ex, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		MaxMode:  workspace.ModeRead,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()
	// Force a small capture cap to exercise the overflow/truncation propagation path deterministically.
	ex.safeGitOutputLimit = 32

	cases := []struct {
		name            string
		args            map[string]any
		wantSourceTrunc bool
	}{
		{name: "status", args: map[string]any{"workspace_id": "ws_git_trunc", "action": "status"}},
		{name: "diff_stat", args: map[string]any{"workspace_id": "ws_git_trunc", "action": "diff_stat"}},
		{name: "diff", args: map[string]any{"workspace_id": "ws_git_trunc", "action": "diff"}, wantSourceTrunc: true},
		{name: "log", args: map[string]any{"workspace_id": "ws_git_trunc", "action": "log"}},
		{name: "show", args: map[string]any{"workspace_id": "ws_git_trunc", "action": "show"}, wantSourceTrunc: true},
		{name: "blame", args: map[string]any{"workspace_id": "ws_git_trunc", "action": "blame", "path": "app.go", "start_line": 1, "end_line": 10}},
	}

	for _, tc := range cases {
		res := ex.Execute(context.Background(), "git_inspect", tc.args, workspace.ModeRead)
		if res.IsError {
			t.Fatalf("%s returned error: %+v", tc.name, res)
		}
		if !res.Telemetry.Truncated {
			t.Fatalf("%s: expected Telemetry.Truncated=true, got %+v", tc.name, res.Telemetry)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(res.Text), &payload); err != nil {
			t.Fatalf("%s invalid json: %v (%s)", tc.name, err, res.Text)
		}
		if trunc, _ := payload["truncated"].(bool); !trunc {
			t.Fatalf("%s: expected JSON truncated=true, got %s", tc.name, res.Text)
		}
		if tc.wantSourceTrunc {
			if st, _ := payload["source_truncated"].(bool); !st {
				t.Fatalf("%s: expected JSON source_truncated=true, got %s", tc.name, res.Text)
			}
		}
	}
}
