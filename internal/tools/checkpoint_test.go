package tools

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckpointCreateListRestore(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	ws := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = ws
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, string(out))
		}
	}
	target := filepath.Join(ws, "app.txt")
	if err := os.WriteFile(target, []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("init", "-b", "main")
	run("add", "app.txt")
	run("commit", "-m", "init")

	store := NewCheckpointStore()
	ctx := context.Background()
	chk, err := store.Create(ctx, "ws_1", ws, "before-edit")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := os.WriteFile(target, []byte("v2-broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := store.List("ws_1"); len(got) != 1 || got[0].ID != chk.ID {
		t.Fatalf("unexpected List: %+v", got)
	}
	if _, err := store.Restore(ctx, "ws_1", ws, chk.ID); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(data)) != "v1" {
		t.Fatalf("expected restored v1, got %q", string(data))
	}
}
