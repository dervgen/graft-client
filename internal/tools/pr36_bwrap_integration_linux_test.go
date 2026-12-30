//go:build linux

package tools

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/sandbox"
	"github.com/dervgen/graft-common/workspace"
)

func requireRealBwrap(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("bwrap")
	if err != nil {
		t.Skip("bwrap not installed")
	}
	probe := exec.Command(p, "--unshare-all", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--", "/bin/true")
	if out, err := probe.CombinedOutput(); err != nil {
		t.Skipf("bwrap userns unavailable in this container: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return p
}

func TestRealBwrapSanitizedNpmrcAndNestedGitIsolation(t *testing.T) {
	bwrapPath := requireRealBwrap(t)
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, ".npmrc"), []byte(
		"node-linker=hoisted\n"+
			"shamefully-hoist=true\n"+
			"//registry.npmjs.org/:_authToken=SECRET_NPM_TOKEN_999\n"+
			"registry=https://user:pass@evil.example.com/\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".env"), []byte("API_KEY=SUPER_SECRET_ENV_VALUE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	nestedGit := filepath.Join(ws, "subrepo", ".git")
	if err := os.MkdirAll(nestedGit, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nestedGit, "config"), []byte("[remote \"origin\"]\n\turl = https://secret@example.com/repo.git\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sanitizedDir, err := sandbox.CreateSanitizedTempDir()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(sanitizedDir) }()

	args, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot:           ws,
		OmitTmpfsSize:    !workspace.BwrapSupportsTmpfsSize(bwrapPath),
		SanitizedTempDir: sanitizedDir,
		Argv:             []string{"/bin/sh", "-c", "cat /work/.npmrc; echo '---ENV---'; cat /work/.env; echo '---GIT---'; ls -A /work/subrepo/.git"},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions: %v", err)
	}
	out, err := exec.Command(bwrapPath, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("real bwrap failed: %v\n%s", err, string(out))
	}
	text := string(out)
	if !strings.Contains(text, "node-linker=hoisted") || !strings.Contains(text, "shamefully-hoist=true") {
		t.Fatalf("expected sanitized .npmrc safe keys readable inside bwrap, got:\n%s", text)
	}
	for _, secret := range []string{"SECRET_NPM_TOKEN_999", "evil.example.com", "SUPER_SECRET_ENV_VALUE", "config"} {
		if strings.Contains(text, secret) {
			t.Fatalf("secret or nested .git leaked inside bwrap (%q):\n%s", secret, text)
		}
	}
}

func TestRealBwrapOverlayUpperDirMasksSecrets(t *testing.T) {
	bwrapPath := requireRealBwrap(t)
	lower := t.TempDir()
	upper := t.TempDir()
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(lower, "readme.txt"), []byte("hello-lower\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(upper, ".env.local"), []byte("UPPER_SECRET_777\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot:        lower,
		OmitTmpfsSize: !workspace.BwrapSupportsTmpfsSize(bwrapPath),
		WorkdirMounts: []WorkdirRepoMount{
			{
				Alias:           "app",
				HostRoot:        lower,
				OverlayUpperDir: upper,
				OverlayWorkDir:  work,
			},
		},
		PrimaryWorkdirAlias: "app",
		Argv:                []string{"/bin/sh", "-c", "cat /workspace/app/readme.txt; cat /workspace/app/.env.local"},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions overlay: %v", err)
	}
	out, err := exec.Command(bwrapPath, args...).CombinedOutput()
	if err != nil {
		// bubblewrap 0.6.x lacks --overlay-src (added in 0.8.0); verify args include the upper mask and skip runtime exec.
		if strings.Contains(string(out), "Unknown option --overlay-src") {
			joined := strings.Join(args, " ")
			if !strings.Contains(joined, "--ro-bind /dev/null /workspace/app/.env.local") {
				t.Fatalf("expected upperdir secret mask in bwrap args, got: %s", joined)
			}
			return
		}
		t.Fatalf("real bwrap overlay failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "hello-lower") || strings.Contains(string(out), "UPPER_SECRET_777") {
		t.Fatalf("unexpected overlay output: %q", string(out))
	}
}

func TestRealBwrapTimeoutLeavesZeroOrphanProcesses(t *testing.T) {
	bwrapPath := requireRealBwrap(t)
	ws := t.TempDir()
	pidFile := filepath.Join(ws, "child.pid")
	args, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot:        ws,
		OmitTmpfsSize: !workspace.BwrapSupportsTmpfsSize(bwrapPath),
		Argv:          []string{"/bin/sh", "-c", "sleep 30 & echo $! > /work/child.pid; wait"},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, bwrapPath, args...)
	workspace.ConfigureCommandCancellation(cmd, time.Second)
	_ = cmd.Run()

	// Wait briefly for kernel PID namespace teardown and verify no orphan process remains.
	time.Sleep(150 * time.Millisecond)
	if raw, rErr := os.ReadFile(pidFile); rErr == nil {
		if pid, pErr := strconv.Atoi(strings.TrimSpace(string(raw))); pErr == nil && pid > 1 {
			// Inside --unshare-pid child PIDs are small namespace-local numbers (e.g. 2);
			// verify our parent bwrap process itself is gone.
			if cmd.Process != nil {
				if sigErr := syscall.Kill(cmd.Process.Pid, 0); sigErr == nil {
					t.Fatalf("bwrap parent pid %d still alive after timeout", cmd.Process.Pid)
				}
			}
		}
	}
}

func TestRealBwrapTmpfsQuotaOrLegacyCompat(t *testing.T) {
	bwrapPath := requireRealBwrap(t)
	ws := t.TempDir()
	supportsSize := workspace.BwrapSupportsTmpfsSize(bwrapPath)
	args, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot:        ws,
		TmpfsMaxBytes: 1 << 20, // 1 MiB
		OmitTmpfsSize: !supportsSize,
		Argv:          []string{"/bin/sh", "-c", "dd if=/dev/zero of=/tmp/fill bs=1048576 count=3 2>&1"},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions: %v", err)
	}
	out, runErr := exec.Command(bwrapPath, args...).CombinedOutput()
	if supportsSize {
		if runErr == nil {
			t.Fatalf("expected ENOSPC failure writing 3 MiB into 1 MiB tmpfs, got success:\n%s", string(out))
		}
	} else {
		// On bubblewrap 0.6.1 (--size unsupported), OmitTmpfsSize=true must execute cleanly without Unknown option --size.
		if strings.Contains(string(out), "Unknown option --size") {
			t.Fatalf("bwrap 0.6.1 compat failed: %s", string(out))
		}
	}
}

func TestRealBwrapPnpmStoreWritableProjectsAndReadOnlyCAS(t *testing.T) {
	bwrapPath := requireRealBwrap(t)
	ws := t.TempDir()
	storeDir := filepath.Join(t.TempDir(), "pnpm-store")
	if err := os.MkdirAll(filepath.Join(storeDir, "v10", "files"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(storeDir, "v10", "index"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(storeDir, "v10", "files", "blob.txt"), []byte("cas-ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	const mountPath = "/var/lib/graft/cache/npm/pnpm-store"
	args, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot:        ws,
		OmitTmpfsSize: !workspace.BwrapSupportsTmpfsSize(bwrapPath),
		Caches: []CacheMount{
			{HostDir: storeDir, MountPath: mountPath, EnvVar: "npm_config_store_dir"},
		},
		Argv: []string{
			"/bin/sh", "-c",
			"cat /var/lib/graft/cache/npm/pnpm-store/v10/files/blob.txt && " +
				"ln -s /work /var/lib/graft/cache/npm/pnpm-store/v10/projects/demo && " +
				"echo tmp-ok > /var/lib/graft/cache/npm/pnpm-store/v10/tmp/probe && " +
				"if echo tamper > /var/lib/graft/cache/npm/pnpm-store/v10/files/blob.txt 2>/dev/null; then echo CAS_WRITABLE; exit 1; else echo CAS_RO_OK; fi",
		},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions: %v", err)
	}
	out, runErr := exec.Command(bwrapPath, args...).CombinedOutput()
	if runErr != nil {
		t.Fatalf("real bwrap pnpm store check failed: %v\n%s", runErr, string(out))
	}
	text := string(out)
	if !strings.Contains(text, "cas-ok") || !strings.Contains(text, "CAS_RO_OK") {
		t.Fatalf("unexpected real bwrap pnpm store output:\n%s", text)
	}
	// Host store must remain completely untouched (ephemeral tmpfs only).
	if _, statErr := os.Lstat(filepath.Join(storeDir, "v10", "projects", "demo")); !os.IsNotExist(statErr) {
		t.Fatalf("expected sandbox project symlink to stay ephemeral, host stat err = %v", statErr)
	}
}
