package devenv

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrewarmBwrapArgs_IsolatesStateAndMasksSecrets(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	wsDir := filepath.Join(dataDir, "workspaces", "ws_1")
	stateDir := filepath.Join(dataDir, "state")
	for _, d := range []string{
		filepath.Join(wsDir, ".git"),
		stateDir,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(wsDir, ".env"), []byte("TOP_SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "remote-runners.enc"), []byte("encrypted"), 0o600); err != nil {
		t.Fatal(err)
	}

	mgr, err := NewManager(Config{DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.EnsureLayout(); err != nil {
		t.Fatal(err)
	}

	args, err := mgr.buildPrewarmBwrapArgs(wsDir, wsDir, "/usr/bin/env", []string{"true"})
	if err != nil {
		t.Fatalf("buildPrewarmBwrapArgs: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--die-with-parent",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--tmpfs /tmp",
		"--ro-bind-try " + mgr.ToolchainsDir() + " " + mgr.ToolchainsDir(),
		"--bind " + mgr.CacheDir() + " " + mgr.CacheDir(),
		"--bind " + wsDir + " " + wsDir,
		"--size 4096 --tmpfs " + filepath.Join(wsDir, ".git"),
		"--ro-bind /dev/null " + wsDir + "/.env",
		"--chdir " + wsDir,
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected bwrap prewarm arg %q in: %s", want, joined)
		}
	}
	if strings.Contains(joined, "--unshare-net") {
		t.Fatalf("prewarm bwrap must retain network access for dependency fetches: %s", joined)
	}
	if strings.Contains(joined, stateDir) {
		t.Fatalf("prewarm bwrap must never mount DataDir/state: %s", joined)
	}
}

func TestPrewarm_MissingBwrapFailsClosed(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	wsDir := filepath.Join(dataDir, "workspaces", "ws_no_bwrap")
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}

	marker := filepath.Join(wsDir, "ran.txt")
	fakeBin := filepath.Join(t.TempDir(), "fake-bazel")
	script := "#!/bin/sh\necho ran > '" + marker + "'\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	mgr, err := NewManager(Config{
		DataDir:     dataDir,
		LookupBwrap: func() string { return "" },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.EnsureLayout(); err != nil {
		t.Fatal(err)
	}

	step := mgr.runPrewarmCommand(context.Background(), "bazel", wsDir, wsDir, mgr.basePrewarmEnv(mgr.CachePaths()), fakeBin, "fetch", "//...")
	if step.Status != "failed" || !strings.Contains(step.Message, "bwrap binary not found") {
		t.Fatalf("expected fail-closed prewarm error when bwrap missing, got %+v", step)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("fake binary should never have executed without bwrap, stat err=%v", err)
	}
}

func TestPrewarm_RealBwrapBlocksStateAndSecrets(t *testing.T) {
	t.Parallel()

	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		t.Skip("bwrap unavailable on host")
	}
	if out, err := exec.Command(bwrapPath, "--unshare-pid", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--", "/bin/true").CombinedOutput(); err != nil {
		t.Skipf("bwrap userns/pidns unavailable in this container: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	dataDir := t.TempDir()
	wsDir := filepath.Join(dataDir, "workspaces", "ws_real_bwrap")
	stateDir := filepath.Join(dataDir, "state")
	if err := os.MkdirAll(filepath.Join(wsDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stateSecret := filepath.Join(stateDir, "vault.secret")
	if err := os.WriteFile(stateSecret, []byte("SUPER_SECRET_VAULT"), 0o600); err != nil {
		t.Fatal(err)
	}
	wsEnv := filepath.Join(wsDir, ".env")
	if err := os.WriteFile(wsEnv, []byte("WS_SECRET=42"), 0o600); err != nil {
		t.Fatal(err)
	}

	mgr, err := NewManager(Config{
		DataDir:     dataDir,
		LookupBwrap: func() string { return bwrapPath },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.EnsureLayout(); err != nil {
		t.Fatal(err)
	}

	probeBin := filepath.Join(t.TempDir(), "probe.sh")
	cacheOut := filepath.Join(mgr.CacheDir(), "prewarm-ok.txt")
	gitHook := filepath.Join(wsDir, ".git", "evil-hook")
	script := "#!/bin/sh\nset -eu\n" +
		"if [ -e '" + stateSecret + "' ]; then echo LEAK_STATE >&2; exit 11; fi\n" +
		"if [ -s '" + wsEnv + "' ]; then echo LEAK_ENV >&2; exit 12; fi\n" +
		"touch '" + gitHook + "' 2>/dev/null || true\n" +
		"if [ \"${USER:-}\" != \"sandbox\" ]; then echo MISSING_USER >&2; exit 14; fi\n" +
		"echo ok > '" + cacheOut + "'\n"
	if err := os.WriteFile(probeBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	step := mgr.runPrewarmCommand(context.Background(), "bazel", wsDir, wsDir, mgr.basePrewarmEnv(mgr.CachePaths()), probeBin)
	if step.Status != "ok" {
		t.Fatalf("expected sandboxed bwrap prewarm probe to pass, got %+v", step)
	}
	if _, err := os.Stat(gitHook); !os.IsNotExist(err) {
		t.Fatalf("host .git must remain untouched when .git is masked by tmpfs, stat err=%v", err)
	}
	got, err := os.ReadFile(cacheOut)
	if err != nil || strings.TrimSpace(string(got)) != "ok" {
		t.Fatalf("expected writable cache output inside bwrap, got %q err=%v", string(got), err)
	}
}

func TestPrewarmBwrapArgs_SkipsSymlinkAndMissingToolchainDirs(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	wsDir := filepath.Join(dataDir, "workspaces", "ws_sym")
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager(Config{DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.EnsureLayout(); err != nil {
		t.Fatal(err)
	}
	// Replace toolchains dir with a symlink pointing outside; prewarm must skip binding it.
	outside := t.TempDir()
	_ = os.RemoveAll(mgr.ToolchainsDir())
	if err := os.Symlink(outside, mgr.ToolchainsDir()); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	missingBin := filepath.Join(t.TempDir(), "missing-dir", "bazel")
	args, err := mgr.buildPrewarmBwrapArgs(wsDir, wsDir, missingBin, nil)
	if err != nil {
		t.Fatalf("buildPrewarmBwrapArgs: %v", err)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, mgr.ToolchainsDir()) {
		t.Fatalf("symlinked ToolchainsDir must not be bind-mounted into prewarm bwrap: %s", joined)
	}
	missingDir := filepath.Dir(missingBin)
	if strings.Contains(joined, "--ro-bind-try "+missingDir) || strings.Contains(joined, "--ro-bind "+missingDir) {
		t.Fatalf("missing binDir must not be bind-mounted into prewarm bwrap: %s", joined)
	}
}
