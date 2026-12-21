package tools

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dervgen/graft-client/internal/workspace"
)

func runToolTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return string(out)
}

func TestGitInspectConflictsAndSecretExclusion(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary unavailable")
	}

	wsDir := t.TempDir()
	runToolTestGit(t, wsDir, "init", "-b", "main")
	runToolTestGit(t, wsDir, "config", "user.name", "Test")
	runToolTestGit(t, wsDir, "config", "user.email", "test@example.com")

	if err := os.WriteFile(filepath.Join(wsDir, "app.go"), []byte("package main\n\nfunc ver() int {\n\treturn 1\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, ".env"), []byte("TOKEN=base\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runToolTestGit(t, wsDir, "add", "-A")
	runToolTestGit(t, wsDir, "commit", "-m", "base")

	runToolTestGit(t, wsDir, "checkout", "-b", "feat/conflict")
	if err := os.WriteFile(filepath.Join(wsDir, "app.go"), []byte("package main\n\nfunc ver() int {\n\treturn 2\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, ".env"), []byte("TOKEN=feat\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runToolTestGit(t, wsDir, "add", "-A")
	runToolTestGit(t, wsDir, "commit", "-m", "feat edit")

	runToolTestGit(t, wsDir, "checkout", "main")
	if err := os.WriteFile(filepath.Join(wsDir, "app.go"), []byte("package main\n\nfunc ver() int {\n\treturn 3\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, ".env"), []byte("TOKEN=main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runToolTestGit(t, wsDir, "add", "-A")
	runToolTestGit(t, wsDir, "commit", "-m", "main edit")

	runToolTestGit(t, wsDir, "checkout", "feat/conflict")
	cmd := exec.Command("git", "-c", "rerere.enabled=false", "rebase", "main")
	cmd.Dir = wsDir
	if _, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("expected git rebase to stop on conflict")
	}

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:     "ws_conflict",
		Repo:   "graft",
		Branch: "feat/conflict",
		Root:   wsDir,
		Mode:   workspace.ModeRead,
	}); err != nil {
		t.Fatal(err)
	}

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:         reg,
		MaxMode:          workspace.ModeRead,
		UnsafeNoSandbox:  true,
		IsLoopbackListen: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	res := execSvc.Execute(context.Background(), "git_inspect", map[string]any{
		"workspace_id": "ws_conflict",
		"action":       "conflicts",
	}, workspace.ModeRead)
	if res.IsError {
		t.Fatalf("git_inspect conflicts failed: %+v", res)
	}

	var parsed struct {
		InRebase      bool `json:"in_rebase"`
		InMerge       bool `json:"in_merge"`
		ConflictCount int  `json:"conflict_count"`
		TotalMarkers  int  `json:"total_markers"`
		Conflicts     []struct {
			Path        string                   `json:"path"`
			Status      string                   `json:"status"`
			FileExists  bool                     `json:"file_exists"`
			MarkerCount int                      `json:"marker_count"`
			Hunks       []workspace.ConflictHunk `json:"hunks"`
		} `json:"conflicts"`
	}
	if err := json.Unmarshal([]byte(res.Text), &parsed); err != nil {
		t.Fatalf("decode conflicts result: %v\n%s", err, res.Text)
	}
	if !parsed.InRebase || parsed.InMerge {
		t.Fatalf("unexpected rebase/merge flags: in_rebase=%v in_merge=%v", parsed.InRebase, parsed.InMerge)
	}
	if parsed.ConflictCount != 1 || len(parsed.Conflicts) != 1 {
		t.Fatalf("expected only non-sensitive app.go in conflicts, got %+v", parsed)
	}
	c := parsed.Conflicts[0]
	if c.Path != "app.go" || c.Status != "UU" || !c.FileExists || c.MarkerCount != 1 || len(c.Hunks) != 1 {
		t.Fatalf("unexpected conflict entry: %+v", c)
	}
	h := c.Hunks[0]
	if h.StartLine <= 0 || h.SeparatorLine <= h.StartLine || h.EndLine <= h.SeparatorLine {
		t.Fatalf("invalid conflict hunk line range: %+v", h)
	}

	// Also verify git_inspect surfaces binary & >1MiB truncated conflicted entries without dropping conflict_count.
	wsDir2 := t.TempDir()
	runToolTestGit(t, wsDir2, "init", "-b", "main")
	runToolTestGit(t, wsDir2, "config", "user.name", "Test")
	runToolTestGit(t, wsDir2, "config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(wsDir2, "seed.txt"), []byte("init\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runToolTestGit(t, wsDir2, "add", ".")
	runToolTestGit(t, wsDir2, "commit", "-m", "init")

	var bigBase strings.Builder
	for bigBase.Len() < workspace.MaxConflictScanBytes+1024 {
		bigBase.WriteString("// shared 1MiB+ conflict scan padding line\n")
	}
	bigBase.WriteString("tail = 0\n")

	runToolTestGit(t, wsDir2, "checkout", "-b", "feat/edge-conflicts")
	if err := os.WriteFile(filepath.Join(wsDir2, "blob.bin"), []byte{0x00, 0x01, 0x02}, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir2, "large.txt"), []byte(bigBase.String()+"feature\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runToolTestGit(t, wsDir2, "add", ".")
	runToolTestGit(t, wsDir2, "commit", "-m", "feat blob and large file")

	runToolTestGit(t, wsDir2, "checkout", "main")
	if err := os.WriteFile(filepath.Join(wsDir2, "blob.bin"), []byte{0x00, 0x09, 0x08}, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir2, "large.txt"), []byte(bigBase.String()+"main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runToolTestGit(t, wsDir2, "add", ".")
	runToolTestGit(t, wsDir2, "commit", "-m", "main blob and large file")

	runToolTestGit(t, wsDir2, "checkout", "feat/edge-conflicts")
	cmd2 := exec.Command("git", "-c", "rerere.enabled=false", "rebase", "main")
	cmd2.Dir = wsDir2
	if _, err := cmd2.CombinedOutput(); err == nil {
		t.Fatalf("expected binary + large file conflict rebase to pause")
	}
	if err := reg.Register(workspace.Workspace{
		ID:     "ws_conflict_edge",
		Repo:   "graft",
		Branch: "feat/edge-conflicts",
		Root:   wsDir2,
		Mode:   workspace.ModeRead,
	}); err != nil {
		t.Fatal(err)
	}

	res2 := execSvc.Execute(context.Background(), "git_inspect", map[string]any{
		"workspace_id": "ws_conflict_edge",
		"action":       "conflicts",
	}, workspace.ModeRead)
	if res2.IsError {
		t.Fatalf("git_inspect conflicts edge cases failed: %+v", res2)
	}
	if !strings.Contains(res2.Text, `"blob.bin"`) || !strings.Contains(res2.Text, `"binary": true`) ||
		!strings.Contains(res2.Text, `"large.txt"`) || !strings.Contains(res2.Text, `"scan_truncated": true`) ||
		!strings.Contains(res2.Text, `"truncated": true`) {
		t.Fatalf("expected binary and scan_truncated flags in output: %s", res2.Text)
	}
}
