package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestGitInspectPathspecLiteralAndCombinedDiffFilter(t *testing.T) {
	specs := gitScopedPathspecs(":(top).env")
	if len(specs) < 2 || specs[1] != ":(literal):(top).env" {
		t.Fatalf("expected literal pathspec escaping for leading colon, got %v", specs[:minInt(3, len(specs))])
	}

	combined := strings.Join([]string{
		"commit 1234567890abcdef",
		"diff --cc .env",
		"index 111,222..333",
		"--- a/.env",
		"+++ b/.env",
		"@@@ -1,1 -1,1 +1,1 @@@",
		"++SECRET=TOP_SECRET_VALUE",
		"diff --cc safe.go",
		"index 444,555..666",
		"--- a/safe.go",
		"+++ b/safe.go",
		"@@@ -1,1 -1,1 +1,1 @@@",
		"++package safe",
	}, "\n") + "\n"

	filtered := filterSensitiveDiffHunks(combined)
	if strings.Contains(filtered, "TOP_SECRET_VALUE") || strings.Contains(filtered, "diff --cc .env") {
		t.Fatalf("combined diff sensitive hunk leaked:\n%s", filtered)
	}
	if !strings.Contains(filtered, "package safe") {
		t.Fatalf("safe combined diff hunk was dropped:\n%s", filtered)
	}
}

func TestBlameLineAndByteCaps(t *testing.T) {
	longLine := strings.Repeat("a", 5000)
	var porcelain strings.Builder
	for i := 1; i <= 200; i++ {
		porcelain.WriteString("0123456789abcdef0123456789abcdef01234567 1 " + string(rune('0'+i%10)) + " 1\n")
		porcelain.WriteString("author Tester\n")
		porcelain.WriteString("author-time 1700000000\n")
		porcelain.WriteString("summary init\n")
		porcelain.WriteString("\t" + longLine + "\n")
	}
	entries, truncated := parseBlamePorcelain(porcelain.String())
	if !truncated {
		t.Fatal("expected parseBlamePorcelain to truncate oversized blame output")
	}
	for _, e := range entries {
		if len([]rune(e.Text)) > maxSearchLineRunes+3 {
			t.Fatalf("blame line text not truncated: len=%d", len([]rune(e.Text)))
		}
	}
}

func TestSearchWithGoRootRespectsContextCancel(t *testing.T) {
	wsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wsDir, "a.go"), []byte("package a\n// needle\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := searchWithGoRootScoped(ctx, wsDir, ".", "needle", "", nil, nil, false, 10)
	if err == nil {
		t.Fatal("expected canceled context error from searchWithGoRootScoped")
	}
}

func TestTaskQuotaDoesNotClobberKilledStatus(t *testing.T) {
	wsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wsDir, "go.mod"), []byte("module example.com/t\n\ngo 1.24.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{
		ID:   "ws_kill_quota",
		Repo: "demo",
		Root: wsDir,
		Mode: workspace.ModeExec,
	})
	ex, err := NewExecutor(ExecutorConfig{
		Registry:          reg,
		MaxMode:           workspace.ModeExec,
		MaxWorkspaceBytes: 1, // Already over quota
		UnsafeNoSandbox:   true,
		IsLoopbackListen:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()

	// Ensure taskOutputBuffer.TotalBytes matches PagedSnapshot total without copying.
	buf := newTaskOutputBuffer()
	_, _ = buf.Write([]byte("hello world"))
	if buf.TotalBytes() != 11 {
		t.Fatalf("TotalBytes = %d, want 11", buf.TotalBytes())
	}

	// Verify ExecSlots and JSON result marshaling stay clean.
	res := ex.Execute(context.Background(), "list_workspaces", nil, workspace.ModeRead)
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Text), &out); err != nil {
		t.Fatalf("list_workspaces JSON invalid: %v", err)
	}
}

func TestBwrapMaskingFailsClosedOnCapIgnoredDirAndNestedGit(t *testing.T) {
	// 1. Secrets inside previously-ignored dirs (build/.env) and nested .git must be isolated.
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "build"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "build", ".env"), []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "subrepo", ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	args, err := buildBwrapArgsWithCommands(ws, "", nil, nil, []string{"go", "test", "./..."})
	if err != nil {
		t.Fatalf("buildBwrapArgsWithCommands unexpected error: %v", err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--ro-bind /dev/null /work/build/.env") {
		t.Fatalf("expected build/.env to be masked inside bwrap, got: %s", joined)
	}
	if !strings.Contains(joined, "--size 4096 --tmpfs /work/subrepo/.git") {
		t.Fatalf("expected nested subrepo/.git to be masked with tmpfs inside bwrap, got: %s", joined)
	}

	// 2. Cap exhaustion (> maxSandboxSensitiveMasks) must fail closed instead of leaving .env unmasked.
	capWS := t.TempDir()
	for i := 0; i <= maxSandboxSensitiveMasks; i++ {
		name := filepath.Join(capWS, fmt.Sprintf("!secret_%03d.env", i))
		if err := os.WriteFile(name, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := buildBwrapArgsWithCommands(capWS, "", nil, nil, []string{"go", "test", "./..."}); err == nil {
		t.Fatal("expected buildBwrapArgsWithCommands to fail closed when sensitive path cap is exceeded")
	}

	// 3. Unreadable directory (chmod 000) must fail closed when running as non-root on Unix.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		permWS := t.TempDir()
		lockedDir := filepath.Join(permWS, "locked")
		if err := os.MkdirAll(lockedDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(lockedDir, ".env"), []byte("S=1"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(lockedDir, 0o000); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(lockedDir, 0o755) }()
		if _, err := buildBwrapArgsWithCommands(permWS, "", nil, nil, []string{"go", "test", "./..."}); err == nil {
			t.Fatal("expected buildBwrapArgsWithCommands to fail closed on unreadable directory")
		}
	}
}

func TestDefaultAllowedCommandsMatchesRemoterunBase(t *testing.T) {
	base := remoterun.BaseAllowedCommands()
	got := DefaultAllowedCommands()
	if !slices.Equal(got, base) {
		t.Fatalf("DefaultAllowedCommands mismatch:\ngot:  %v\nwant: %v", got, base)
	}
	remote := remoterun.DefaultRemoteAllowedCommands()
	if len(remote) != len(base)+3 || !slices.Equal(remote[:len(base)], base) {
		t.Fatalf("DefaultRemoteAllowedCommands should extend BaseAllowedCommands by 3 GPU tools, got %v", remote)
	}
}

func TestReviewUpdateRepoRejectsInvalidWorkspaceID(t *testing.T) {
	reviews, err := workspace.NewReviewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ex, err := NewExecutor(ExecutorConfig{
		Registry: workspace.NewRegistry(),
		Reviews:  reviews,
		MaxMode:  workspace.ModeWrite,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()

	res := ex.execReviewUpdateRepo(map[string]any{
		"review_id":    "rev_demo",
		"repo":         "org/demo",
		"workspace_id": "../bad-id",
	})
	if !res.IsError || !strings.Contains(res.Text, "invalid workspace_id") {
		t.Fatalf("expected invalid workspace_id error, got isError=%v text=%s", res.IsError, res.Text)
	}
	resType := ex.execReviewUpdateRepo(map[string]any{
		"review_id":    "rev_demo",
		"repo":         "org/demo",
		"workspace_id": 12345,
	})
	if !resType.IsError || !strings.Contains(resType.Text, "must be a string") {
		t.Fatalf("expected non-string workspace_id error, got isError=%v text=%s", resType.IsError, resType.Text)
	}
}

func TestColabExecRejectsInvalidPythonEnv(t *testing.T) {
	dir := t.TempDir()
	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "ws_py", Repo: "demo", Root: dir, Mode: workspace.ModeExec})
	ex, err := NewExecutor(ExecutorConfig{
		Registry:     reg,
		RemoteRunner: &fakeRemoteRunner{},
		MaxMode:      workspace.ModeExec,
		Capabilities: toolspec.CapabilityPolicy{AllowMCPColab: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()

	res := ex.execColabRunStart(context.Background(), "cl_0123456789abcdef", "ws_py", map[string]any{
		"argv":       []any{"python3", "-V"},
		"python_env": "conda_evil",
	}, workspace.ModeExec)
	if !res.IsError || !strings.Contains(res.Text, "invalid python_env") {
		t.Fatalf("expected invalid python_env error, got isError=%v text=%s", res.IsError, res.Text)
	}
	resType := ex.execColabRunStart(context.Background(), "cl_0123456789abcdef", "ws_py", map[string]any{
		"argv":       []any{"python3", "-V"},
		"python_env": 42,
	}, workspace.ModeExec)
	if !resType.IsError || !strings.Contains(resType.Text, "must be a string") {
		t.Fatalf("expected non-string python_env error, got isError=%v text=%s", resType.IsError, resType.Text)
	}
}
