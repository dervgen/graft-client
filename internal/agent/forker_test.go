package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
)

func initFixtureGitRepo(t *testing.T, dir, content string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-b", "main")
	run("config", "user.name", "test")
	run("config", "user.email", "test@example.com")
	run("add", "README.md")
	run("commit", "-m", "init")
	return run("rev-parse", "HEAD")
}

func TestLocalWorkspaceForkerReadWriteDepsAndGuards(t *testing.T) {
	dataDir := t.TempDir()
	srcRoot := filepath.Join(t.TempDir(), "alpha")
	depRoot := filepath.Join(t.TempDir(), "shared")
	headSHA := initFixtureGitRepo(t, srcRoot, "baseline\n")
	initFixtureGitRepo(t, depRoot, "dep\n")

	reg := workspace.NewRegistry()
	now := time.Now().UTC()
	for _, ws := range []workspace.Workspace{
		{ID: "ws_base", Repo: "acme/alpha", RepoURL: "https://github.com/acme/alpha", BoundKeyID: "git_1", Branch: "main", Root: srcRoot, Mode: workspace.ModeExec, Kind: workspace.KindBaseline, Immutable: true, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		{ID: "ws_ro", Repo: "acme/ro", Branch: "main", Root: srcRoot, Mode: workspace.ModeRead, Kind: workspace.KindBaseline, Immutable: true, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		{ID: "ws_dep", Repo: "acme/shared", Branch: "main", Root: depRoot, Mode: workspace.ModeRead, Kind: workspace.KindBaseline, Immutable: true, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
	} {
		if err := reg.Register(ws); err != nil {
			t.Fatal(err)
		}
	}

	forker := newLocalWorkspaceForker(dataDir, reg)
	mirrors := forker.listMirrors(context.Background())
	if !slices.Contains(mirrors, "acme/alpha") || !slices.Contains(mirrors, "acme/shared") {
		t.Fatalf("unexpected mirrors: %v", mirrors)
	}

	// 1. Read fork by repo name creates a detached git worktree.
	wsRead, err := forker.ForkWorkspace(context.Background(), tools.ForkRequest{
		Repo:          "acme/alpha",
		Purpose:       "inspect alpha",
		Mode:          workspace.ModeRead,
		CallerMaxMode: workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("read fork failed: %v", err)
	}
	t.Cleanup(func() {
		cmd := exec.Command("git", "worktree", "remove", "--force", wsRead.Root)
		cmd.Dir = srcRoot
		_ = cmd.Run()
	})
	if wsRead.ParentID != "ws_base" || wsRead.Mode != workspace.ModeRead || wsRead.Kind != workspace.KindSession {
		t.Fatalf("unexpected read fork metadata: %+v", wsRead)
	}
	if wsRead.BaseSHA != headSHA || wsRead.RepoURL != "https://github.com/acme/alpha" || wsRead.BoundKeyID != "git_1" {
		t.Fatalf("expected BaseSHA/RepoURL/BoundKeyID inherited on read fork, got %+v", wsRead)
	}
	b, err := os.ReadFile(filepath.Join(wsRead.Root, "README.md"))
	if err != nil || string(b) != "baseline\n" {
		t.Fatalf("read fork README = %q err=%v", string(b), err)
	}

	// 2. Write fork with ro_dep creates isolated clone that does not mutate source.
	wsWrite, err := forker.ForkWorkspace(context.Background(), tools.ForkRequest{
		SourceWorkspaceID: "ws_base",
		Ref:               headSHA,
		Mode:              workspace.ModeWrite,
		Purpose:           "edit alpha",
		RoDeps:            []string{"ws_dep:shared"},
		CallerMaxMode:     workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("write fork failed: %v", err)
	}
	if len(wsWrite.RoDeps) != 1 || wsWrite.RoDeps[0].MountName != "shared" || wsWrite.RoDeps[0].WorkspaceID != "ws_dep" {
		t.Fatalf("unexpected ro_deps: %+v", wsWrite.RoDeps)
	}
	if err := os.WriteFile(filepath.Join(wsWrite.Root, "README.md"), []byte("modified\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srcAfter, _ := os.ReadFile(filepath.Join(srcRoot, "README.md"))
	if string(srcAfter) != "baseline\n" {
		t.Fatalf("write fork mutated source workspace: %q", string(srcAfter))
	}

	// 3. Guards: mode escalation, missing repo, unsafe ref, self ro_dep.
	if _, err := forker.ForkWorkspace(context.Background(), tools.ForkRequest{
		SourceWorkspaceID: "ws_ro",
		Mode:              workspace.ModeWrite,
		Purpose:           "escalate",
		CallerMaxMode:     workspace.ModeExec,
	}); !errors.Is(err, tools.ErrForkModeDenied) {
		t.Fatalf("expected ErrForkModeDenied from read baseline, got %v", err)
	}
	if _, err := forker.ForkWorkspace(context.Background(), tools.ForkRequest{
		SourceWorkspaceID: "ws_base",
		Mode:              workspace.ModeExec,
		Purpose:           "caller ceiling",
		CallerMaxMode:     workspace.ModeWrite,
	}); !errors.Is(err, tools.ErrForkModeDenied) {
		t.Fatalf("expected ErrForkModeDenied from caller ceiling, got %v", err)
	}
	if _, err := forker.ForkWorkspace(context.Background(), tools.ForkRequest{
		Repo:    "acme/missing",
		Purpose: "missing",
	}); !errors.Is(err, tools.ErrForkMirrorNotFound) {
		t.Fatalf("expected ErrForkMirrorNotFound, got %v", err)
	}
	if _, err := forker.ForkWorkspace(context.Background(), tools.ForkRequest{
		SourceWorkspaceID: "ws_base",
		Ref:               "--upload-pack=evil",
		Purpose:           "ref injection",
	}); !errors.Is(err, tools.ErrForkInvalid) {
		t.Fatalf("expected ErrForkInvalid for unsafe ref, got %v", err)
	}
	if _, err := forker.ForkWorkspace(context.Background(), tools.ForkRequest{
		SourceWorkspaceID: "ws_base",
		RoDeps:            []string{"ws_base"},
		Purpose:           "self dep",
	}); !errors.Is(err, tools.ErrForkInvalid) {
		t.Fatalf("expected ErrForkInvalid for self ro_dep, got %v", err)
	}
	if _, err := forker.ForkWorkspace(context.Background(), tools.ForkRequest{
		SourceWorkspaceID: "ws_base",
		RoDeps:            []string{"ws_dep:Shared", "ws_dep:shared"},
		Purpose:           "case-insensitive dup",
	}); !errors.Is(err, tools.ErrForkInvalid) {
		t.Fatalf("expected ErrForkInvalid for case-insensitive dup ro_dep, got %v", err)
	}
	if _, err := forker.ForkWorkspace(context.Background(), tools.ForkRequest{
		SourceWorkspaceID: "ws_base",
		RoDeps:            []string{"ws_dep:" + workspace.PrimaryWorkspaceMountName("acme/alpha")},
		Purpose:           "primary mount collision",
	}); !errors.Is(err, tools.ErrForkInvalid) {
		t.Fatalf("expected ErrForkInvalid for primary mount collision, got %v", err)
	}
	if _, err := forker.ForkWorkspace(context.Background(), tools.ForkRequest{
		SourceWorkspaceID: "ws_base",
		Fetch:             true,
		Purpose:           "fetch without bridge",
	}); !errors.Is(err, tools.ErrGitHubUnavailable) {
		t.Fatalf("expected ErrGitHubUnavailable when fetch=true without fetcher, got %v", err)
	}
}

func TestRFC0038ForkWorkspacePrefersEligibleBaselineCeiling(t *testing.T) {
	tmpDir := t.TempDir()
	srcRepo := filepath.Join(tmpDir, "repo")
	initFixtureGitRepo(t, srcRepo, "hi\n")

	reg := workspace.NewRegistry()
	now := time.Now().UTC()
	_ = reg.Register(workspace.Workspace{
		ID: "ws_aaa_read", Repo: "example/dual", Branch: "main", Root: srcRepo,
		Mode: workspace.ModeRead, Kind: workspace.KindBaseline, ReadOnly: true, Immutable: true, SyncedAt: now,
	})
	_ = reg.Register(workspace.Workspace{
		ID: "ws_zzz_exec", Repo: "example/dual", Branch: "main", Root: srcRepo,
		Mode: workspace.ModeExec, Kind: workspace.KindBaseline, ReadOnly: true, Immutable: true, SyncedAt: now.Add(-time.Minute),
	})

	forker := newLocalWorkspaceForker(filepath.Join(tmpDir, "data"), reg)
	forked, err := forker.ForkWorkspace(context.Background(), tools.ForkRequest{
		Repo:          "example/dual",
		Mode:          workspace.ModeExec,
		CallerMaxMode: workspace.ModeExec,
		Purpose:       "prefer-exec-baseline",
	})
	if err != nil {
		t.Fatalf("ForkWorkspace by repo should pick exec baseline instead of read baseline: %v", err)
	}
	if forked.ParentID != "ws_zzz_exec" || forked.Mode != workspace.ModeExec {
		t.Fatalf("expected parent ws_zzz_exec with mode=exec, got parent=%s mode=%s", forked.ParentID, forked.Mode)
	}
}
