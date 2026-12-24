package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildBwrapArgsWithOptions_WorkdirMultiRepoAndGitIsolation(t *testing.T) {
	tmp := t.TempDir()
	wtApp := filepath.Join(tmp, "app")
	roLib := filepath.Join(tmp, "lib")
	wdTmp := filepath.Join(tmp, "wd_tmp")
	for _, dir := range []string{wtApp, roLib, wdTmp, filepath.Join(roLib, ".git", "objects")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	if err := os.WriteFile(filepath.Join(wtApp, ".git"), []byte("gitdir: /host/bare/worktrees/app\n"), 0o600); err != nil {
		t.Fatalf("write .git file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(roLib, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
		t.Fatalf("write HEAD: %v", err)
	}
	if err := os.WriteFile(filepath.Join(roLib, ".git", "config"), []byte("[core]\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	args, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot:        wtApp,
		WorkdirTmpDir: wdTmp,
		WorkdirMounts: []WorkdirRepoMount{
			{Alias: "app", HostRoot: wtApp, ReadOnly: false},
			{Alias: "lib", HostRoot: roLib, ReadOnly: true},
		},
		PrimaryWorkdirAlias: "app",
		GitProjection:       GitProjectionOff,
		Argv:                []string{"go", "test", "./..."},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--size " + bwrapTmpfsMaxBytes + " --tmpfs /tmp",
		"--bind " + wdTmp + " /workspace/.tmp",
		"--setenv GRAFT_WORKDIR_TMP /workspace/.tmp",
		"--bind " + wtApp + " /workspace/app",
		"--ro-bind /dev/null /workspace/app/.git",
		"--ro-bind " + roLib + " /workspace/lib",
		"--size 4096 --tmpfs /workspace/lib/.git",
		"--chdir /workspace/app",
		"--setenv GOFLAGS -buildvcs=false",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected bwrap args to contain %q, got:\n%s", want, joined)
		}
	}

	// Verify GitProjectionReadOnly projects HEAD and objects read-only on dir .git
	// while still masking worktree pointer file .git and never projecting config.
	roArgs, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot: wtApp,
		WorkdirMounts: []WorkdirRepoMount{
			{Alias: "app", HostRoot: wtApp, ReadOnly: false},
			{Alias: "lib", HostRoot: roLib, ReadOnly: true},
		},
		PrimaryWorkdirAlias: "app",
		GitProjection:       GitProjectionReadOnly,
		Argv:                []string{"go", "test", "./..."},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions readonly projection: %v", err)
	}
	roJoined := strings.Join(roArgs, " ")
	for _, want := range []string{
		"--ro-bind /dev/null /workspace/app/.git",
		"--size 4096 --tmpfs /workspace/lib/.git",
		"--ro-bind-try " + filepath.Join(roLib, ".git", "HEAD") + " /workspace/lib/.git/HEAD",
		"--ro-bind-try " + filepath.Join(roLib, ".git", "objects") + " /workspace/lib/.git/objects",
	} {
		if !strings.Contains(roJoined, want) {
			t.Fatalf("expected readonly git projection args to contain %q, got:\n%s", want, roJoined)
		}
	}
	if strings.Contains(roJoined, "/workspace/lib/.git/config") {
		t.Fatalf("expected .git/config to never be projected, got:\n%s", roJoined)
	}
	if strings.Contains(roJoined, "-buildvcs=false") {
		t.Fatalf("expected GOFLAGS=-buildvcs=false to be omitted when readonly git projection is enabled")
	}
}

func TestBuildBwrapArgsWithOptions_WorkdirOverlayFS(t *testing.T) {
	tmp := t.TempDir()
	lower := filepath.Join(tmp, "lower")
	upper := filepath.Join(tmp, "upper")
	work := filepath.Join(tmp, "work")
	for _, dir := range []string{lower, upper, work} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	// Verify secrets written in OverlayUpperDir are also masked (PLAN-0035 P1-2).
	if err := os.WriteFile(filepath.Join(upper, ".env"), []byte("UPPER_SECRET=1\n"), 0o600); err != nil {
		t.Fatalf("write upper .env: %v", err)
	}

	args, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot: lower,
		WorkdirMounts: []WorkdirRepoMount{
			{
				Alias:           "svc",
				HostRoot:        lower,
				ReadOnly:        false,
				OverlayUpperDir: upper,
				OverlayWorkDir:  work,
			},
		},
		Argv: []string{"go", "build", "./..."},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions overlay: %v", err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--ro-bind /dev/null /workspace/svc/.env") {
		t.Fatalf("expected OverlayUpperDir .env to be masked, got:\n%s", joined)
	}
	want := "--overlay-src " + lower + " --overlay " + upper + " " + work + " /workspace/svc"
	if !strings.Contains(joined, want) {
		t.Fatalf("expected overlay mount %q in args:\n%s", want, joined)
	}

	// Reject combining ReadOnly with overlay layers.
	if _, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot: lower,
		WorkdirMounts: []WorkdirRepoMount{
			{
				Alias:           "svc",
				HostRoot:        lower,
				ReadOnly:        true,
				OverlayUpperDir: upper,
				OverlayWorkDir:  work,
			},
		},
		Argv: []string{"go", "build"},
	}); err == nil {
		t.Fatal("expected error when combining ReadOnly with overlayfs layers")
	}
}
