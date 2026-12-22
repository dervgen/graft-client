//go:build unix

package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
)

func TestLocalWorkspaceForkerShallowWriteSurvivesDeletedCWD(t *testing.T) {
	dataDir := t.TempDir()
	originRoot := filepath.Join(t.TempDir(), "origin")
	srcRoot := filepath.Join(t.TempDir(), "shallow-src")
	headSHA := initFixtureGitRepo(t, originRoot, "baseline\n")

	// Create a shallow source repo so `git clone --local` falls back to file:// upload-pack,
	// which spawns a helper shell that fails with getcwd() errors when Dir is unset.
	cloneCmd := exec.Command("git", "clone", "--depth", "1", "file://"+originRoot, srcRoot)
	if out, err := cloneCmd.CombinedOutput(); err != nil {
		t.Fatalf("seed shallow clone failed: %v\n%s", err, string(out))
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	deadWD := t.TempDir()
	if err := os.Chdir(deadWD); err != nil {
		t.Fatalf("chdir deadWD: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origWD)
	})
	if err := os.RemoveAll(deadWD); err != nil {
		t.Fatalf("remove deadWD: %v", err)
	}

	reg := workspace.NewRegistry()
	now := time.Now().UTC()
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_shallow",
		Repo:      "acme/shallow",
		Branch:    "main",
		Root:      srcRoot,
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindBaseline,
		Immutable: true,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	forker := newLocalWorkspaceForker(dataDir, reg)
	ws, err := forker.ForkWorkspace(context.Background(), tools.ForkRequest{
		SourceWorkspaceID: "ws_shallow",
		Mode:              workspace.ModeExec,
		Purpose:           "deleted cwd regression",
		CallerMaxMode:     workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("shallow write fork failed under deleted cwd: %v", err)
	}
	if ws.BaseSHA != headSHA {
		t.Fatalf("BaseSHA = %q, want %q", ws.BaseSHA, headSHA)
	}
	b, err := os.ReadFile(filepath.Join(ws.Root, "README.md"))
	if err != nil || string(b) != "baseline\n" {
		t.Fatalf("forked README = %q err=%v", string(b), err)
	}
}
