package tools

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestProfilesRemoveEnvAndRejectJSShim(t *testing.T) {
	cmds := ResolveProfileCommands([]string{"core-safe"}, nil)
	if slices.Contains(cmds, "env") {
		t.Fatalf("core-safe profile must not include env: %v", cmds)
	}
	defaultCmds := ResolveProfileCommands(nil, nil)
	if slices.Contains(defaultCmds, "env") {
		t.Fatalf("default profiles must not include env: %v", defaultCmds)
	}
	if err := ValidateCustomCommands([]CustomCommandSpec{{Name: "hook.js"}}); err == nil {
		t.Fatal("expected ValidateCustomCommands to reject .js shim")
	}
}

func TestCheckpointSkipsSensitiveFilesAndEvictsSafely(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	ws := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = ws
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	if err := os.WriteFile(filepath.Join(ws, "app.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("init", "-b", "main")
	runGit("add", "app.txt")
	runGit("commit", "-m", "init")

	if err := os.WriteFile(filepath.Join(ws, ".env"), []byte("TOKEN=topsecret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "safe.txt"), []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	store := NewCheckpointStore()
	chk, err := store.Create(context.Background(), "ws_sec", ws, "chk")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	treeFiles := runGit("ls-tree", "-r", "--name-only", chk.TreeSHA)
	if strings.Contains(treeFiles, ".env") {
		t.Fatalf("checkpoint must skip sensitive .env file, tree contained:\n%s", treeFiles)
	}
	if !strings.Contains(treeFiles, "safe.txt") || !strings.Contains(treeFiles, "app.txt") {
		t.Fatalf("checkpoint missing non-sensitive files, tree contained:\n%s", treeFiles)
	}

	// Trigger eviction (> maxCheckpointsPerWorkspace) without deadlocking.
	for i := 0; i < maxCheckpointsPerWorkspace+2; i++ {
		if _, err := store.Create(context.Background(), "ws_sec", ws, "evict"); err != nil {
			t.Fatalf("Create eviction iter %d: %v", i, err)
		}
	}
	if got := store.List("ws_sec"); len(got) != maxCheckpointsPerWorkspace {
		t.Fatalf("expected %d retained checkpoints, got %d", maxCheckpointsPerWorkspace, len(got))
	}
}
