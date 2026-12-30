package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestControlledPnpmRegistryValidationAndEnv(t *testing.T) {
	if got, err := validateControlledNPMRegistry(""); err != nil || got != defaultControlledNPMRegistry {
		t.Fatalf("empty registry = (%q, %v)", got, err)
	}
	if got, err := validateControlledNPMRegistry("https://packages.example.com/npm/"); err != nil || got != "https://packages.example.com/npm/" {
		t.Fatalf("valid registry = (%q, %v)", got, err)
	}
	for _, bad := range []string{
		"http://registry.npmjs.org",
		"file:///tmp/registry",
		"https://127.0.0.1:4873",
		"https://169.254.169.254",
		"https://10.0.0.5:4873",
		"https://user:pass@registry.npmjs.org",
		"https://registry.npmjs.org#frag",
		"https://registry.npmjs.org/foo bar",
	} {
		if _, err := validateControlledNPMRegistry(bad); err == nil {
			t.Errorf("expected validateControlledNPMRegistry(%q) to fail", bad)
		}
	}

	scoped, err := parseControlledScopedNPMRegistries("@beta=https://packages.example.com/b,@alpha=https://packages.example.com/a")
	if err != nil {
		t.Fatalf("parseControlledScopedNPMRegistries: %v", err)
	}
	if len(scoped) != 2 || scoped[0].Scope != "@alpha" || scoped[1].Scope != "@beta" {
		t.Fatalf("unexpected sorted scoped registries: %+v", scoped)
	}
	for _, badScoped := range []string{
		"alpha=https://packages.example.com",
		"@alpha=http://packages.example.com",
		"@alpha=https://127.0.0.1:4873",
		"@alpha",
		"@bad/scope=https://packages.example.com",
	} {
		if _, err := parseControlledScopedNPMRegistries(badScoped); err == nil {
			t.Errorf("expected parseControlledScopedNPMRegistries(%q) to fail", badScoped)
		}
	}

	t.Setenv("GITHUB_TOKEN", "must-strip-gh")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "must-strip-aws")
	t.Setenv("NPM_TOKEN", "must-strip-npm")
	t.Setenv("NODE_AUTH_TOKEN", "must-strip-node")

	env := strings.Join(buildControlledPnpmEnv(
		"/var/lib/graft/cache/npm/pnpm-store",
		"/var/lib/graft/cache/npm/corepack",
		"https://registry.npmjs.org",
		scoped,
	), "\n")
	for _, forbid := range []string{
		"GITHUB_TOKEN",
		"AWS_SECRET_ACCESS_KEY",
		"NPM_TOKEN",
		"NODE_AUTH_TOKEN",
		"must-strip-",
	} {
		if strings.Contains(env, forbid) {
			t.Fatalf("controlled pnpm env leaked %q:\n%s", forbid, env)
		}
	}
	for _, want := range []string{
		"npm_config_store_dir=/var/lib/graft/cache/npm/pnpm-store",
		"COREPACK_HOME=/var/lib/graft/cache/npm/corepack",
		"COREPACK_ENABLE_NETWORK=1",
		"COREPACK_ENABLE_DOWNLOAD_PROMPT=0",
		"COREPACK_NPM_REGISTRY=https://registry.npmjs.org",
		"npm_config_registry=https://registry.npmjs.org",
		"npm_config_ignore_scripts=true",
		"npm_config_userconfig=/dev/null",
		"npm_config_globalconfig=/dev/null",
		"npm_config_manage_package_manager_versions=false",
		"npm_config_@alpha:registry=https://packages.example.com/a",
		"npm_config_@beta:registry=https://packages.example.com/b",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	} {
		if !strings.Contains(env, want) {
			t.Fatalf("controlled pnpm env missing %q:\n%s", want, env)
		}
	}
}

func TestValidateWorkspaceNPMRC(t *testing.T) {
	t.Parallel()

	// Missing .npmrc is allowed.
	emptyDir := t.TempDir()
	if err := validateWorkspaceNPMRC(emptyDir); err != nil {
		t.Fatalf("missing .npmrc should succeed, got %v", err)
	}

	// Safe HTTPS scoped registry and benign pnpm settings are allowed.
	safeDir := t.TempDir()
	safeContent := "# comment\n@demo:registry=https://packages.example.com/\nauto-install-peers=true\nignore-scripts=true\n"
	if err := os.WriteFile(filepath.Join(safeDir, ".npmrc"), []byte(safeContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validateWorkspaceNPMRC(safeDir); err != nil {
		t.Fatalf("safe .npmrc should succeed, got %v", err)
	}

	// Dangerous directives and unsafe registries must fail closed.
	badCases := map[string]string{
		"script-shell":         "script-shell=/bin/sh\n",
		"onload-script":        "onload-script=./evil.js\n",
		"ignore-scripts-false": "ignore-scripts=false\n",
		"store-dir":            "store-dir=/tmp/hijack\n",
		"proxy":                "https-proxy=http://127.0.0.1:8080\n",
		"auth-token":           "//packages.example.com/:_authToken=secret\n",
		"http-registry":        "registry=http://registry.npmjs.org\n",
		"loopback-scoped":      "@demo:registry=https://127.0.0.1:4873/\n",
	}
	for name, content := range badCases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, ".npmrc"), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := validateWorkspaceNPMRC(dir); err == nil {
				t.Fatalf("expected validateWorkspaceNPMRC to reject %s (%q)", name, content)
			}
		})
	}

	// Symlinked .npmrc must fail closed.
	symDir := t.TempDir()
	target := filepath.Join(t.TempDir(), "real.npmrc")
	if err := os.WriteFile(target, []byte("auto-install-peers=true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(symDir, ".npmrc")); err == nil {
		if err := validateWorkspaceNPMRC(symDir); err == nil {
			t.Fatal("expected symlinked .npmrc to be rejected")
		}
	}
}

func TestResolvePnpmSyncDirsAndCacheDirs(t *testing.T) {
	t.Parallel()

	// Root lockfile takes precedence.
	rootWS := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootWS, "pnpm-lock.yaml"), []byte("lockfileVersion: '9.0'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if dirs, err := resolvePnpmSyncDirs(rootWS); err != nil || len(dirs) != 1 || dirs[0] != "." {
		t.Fatalf("root resolvePnpmSyncDirs = (%v, %v)", dirs, err)
	}

	// Embedded frontend subdirectories are discovered deterministically.
	subWS := t.TempDir()
	for _, sub := range []string{"packages/ui", "frontend"} {
		p := filepath.Join(subWS, sub)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "pnpm-lock.yaml"), []byte("lockfileVersion: '9.0'\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dirs, err := resolvePnpmSyncDirs(subWS)
	if err != nil || strings.Join(dirs, ",") != "frontend,packages/ui" {
		t.Fatalf("subdir resolvePnpmSyncDirs = (%v, %v)", dirs, err)
	}

	// Missing lockfiles fail preflight.
	if _, err := resolvePnpmSyncDirs(t.TempDir()); err == nil {
		t.Fatal("expected resolvePnpmSyncDirs to fail when no pnpm-lock.yaml exists")
	}

	// Cache dirs prefer explicit ReadOnlyCaches mounts over DataDir fallback.
	storeDir, corepackDir := resolvePnpmCacheDirs(ExecutorConfig{
		DataDir: "/data/fallback",
		ReadOnlyCaches: []CacheMount{
			{HostDir: "/host/store", MountPath: "/var/lib/graft/cache/npm/pnpm-store", EnvVar: "npm_config_store_dir"},
			{HostDir: "/host/corepack", MountPath: "/var/lib/graft/cache/npm/corepack", EnvVar: "COREPACK_HOME"},
		},
	})
	if storeDir != filepath.Clean("/host/store") || corepackDir != filepath.Clean("/host/corepack") {
		t.Fatalf("resolvePnpmCacheDirs explicit = (%q, %q)", storeDir, corepackDir)
	}
	fbStore, fbCorepack := resolvePnpmCacheDirs(ExecutorConfig{DataDir: "/data/fallback"})
	if fbStore != filepath.Join("/data/fallback", "cache", "npm", "pnpm-store") || fbCorepack != filepath.Join("/data/fallback", "cache", "npm", "corepack") {
		t.Fatalf("resolvePnpmCacheDirs fallback = (%q, %q)", fbStore, fbCorepack)
	}
}

func TestManageDeps_PnpmOnlinePolicyGatesAndEndToEnd(t *testing.T) {
	dir := initTempGitRepo(t)
	webDir := filepath.Join(dir, "web")
	if err := os.MkdirAll(webDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "pnpm-lock.yaml"), []byte("lockfileVersion: '9.0'\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cacheRoot := t.TempDir()
	storeDir := filepath.Join(cacheRoot, "npm", "pnpm-store")
	corepackDir := filepath.Join(cacheRoot, "npm", "corepack")
	caches := []CacheMount{
		{HostDir: storeDir, MountPath: "/var/lib/graft/cache/npm/pnpm-store", EnvVar: "npm_config_store_dir"},
		{HostDir: corepackDir, MountPath: "/var/lib/graft/cache/npm/corepack", EnvVar: "COREPACK_HOME"},
	}

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "ws_pnpm", Repo: "demo", Root: dir, Mode: workspace.ModeExec, Kind: workspace.KindSession})
	ex, err := NewExecutor(ExecutorConfig{
		Registry:       reg,
		MaxMode:        workspace.ModeExec,
		ReadOnlyCaches: caches,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()

	// 1. Requires exec mode.
	if r := ex.Execute(context.Background(), "manage_deps", map[string]any{
		"workspace_id": "ws_pnpm",
		"ecosystem":    "pnpm",
		"action":       "sync_locked",
		"offline":      false,
	}, workspace.ModeWrite); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied {
		t.Fatalf("expected E_MODE_DENIED on write ceiling, got %+v", r)
	}

	// 2. Rejects unsafe GRAFT_NPM_REGISTRY.
	t.Setenv("GRAFT_NPM_REGISTRY", "https://127.0.0.1:4873")
	if r := ex.Execute(context.Background(), "manage_deps", map[string]any{
		"workspace_id": "ws_pnpm",
		"ecosystem":    "pnpm",
		"action":       "sync_locked",
		"offline":      false,
	}, workspace.ModeExec); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams {
		t.Fatalf("expected E_INVALID_PARAMS for loopback GRAFT_NPM_REGISTRY, got %+v", r)
	}
	t.Setenv("GRAFT_NPM_REGISTRY", "")

	// 3. Rejects malicious workspace .npmrc before invoking host pnpm.
	npmrcPath := filepath.Join(webDir, ".npmrc")
	if err := os.WriteFile(npmrcPath, []byte("script-shell=/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := ex.Execute(context.Background(), "manage_deps", map[string]any{
		"workspace_id": "ws_pnpm",
		"ecosystem":    "pnpm",
		"action":       "sync_locked",
		"offline":      false,
	}, workspace.ModeExec); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodePreflightFailed {
		t.Fatalf("expected E_PREFLIGHT_FAILED for malicious .npmrc, got %+v", r)
	}
	if err := os.Remove(npmrcPath); err != nil {
		t.Fatal(err)
	}

	// 4. Verify bwrap offline args mount the same store/corepack read-only and disable pnpm auto-download.
	bwrapArgs, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot: dir,
		Caches: caches,
		Argv:   []string{"pnpm", "install", "--frozen-lockfile", "--offline", "--ignore-scripts"},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions: %v", err)
	}
	joined := strings.Join(bwrapArgs, " ")
	for _, want := range []string{
		"--ro-bind-try " + storeDir + " /var/lib/graft/cache/npm/pnpm-store",
		"--ro-bind-try " + corepackDir + " /var/lib/graft/cache/npm/corepack",
		"--setenv npm_config_store_dir /var/lib/graft/cache/npm/pnpm-store",
		"--setenv COREPACK_HOME /var/lib/graft/cache/npm/corepack",
		"--setenv npm_config_cache_dir /tmp/pnpm-cache",
		"--setenv npm_config_state_dir /tmp/pnpm-state",
		"--setenv npm_config_manage_package_manager_versions false",
		"--setenv npm_config_package_import_method copy",
		"--setenv npm_config_side_effects_cache false",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("bwrap args missing %q in:\n%s", want, joined)
		}
	}

	// 5. End-to-end host sync with a fake pnpm script verifying args, subdir cwd, secret stripping, and store warming.
	if runtime.GOOS == "windows" {
		return
	}
	binDir := t.TempDir()
	fakePnpm := filepath.Join(binDir, "pnpm")
	script := `#!/bin/sh
set -eu
if [ -n "${GITHUB_TOKEN:-}" ] || [ -n "${NPM_TOKEN:-}" ]; then
  echo "LEAKED_SECRET" >&2
  exit 9
fi
mkdir -p "${npm_config_store_dir}"
printf "%s|%s\n" "$(pwd)" "$*" > "${npm_config_store_dir}/warmed.txt"
echo "fetched ok"
`
	if err := os.WriteFile(fakePnpm, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GITHUB_TOKEN", "secret-must-not-leak")
	t.Setenv("NPM_TOKEN", "secret-must-not-leak")

	res := ex.Execute(context.Background(), "manage_deps", map[string]any{
		"workspace_id": "ws_pnpm",
		"ecosystem":    "pnpm",
		"action":       "sync_locked",
		"offline":      false,
	}, workspace.ModeExec)
	if res.IsError {
		t.Fatalf("expected controlled pnpm sync to succeed, got error: %s", res.Text)
	}
	var payload struct {
		OK            bool     `json:"ok"`
		ExecutionMode string   `json:"execution_mode"`
		StoreDir      string   `json:"store_dir"`
		CorepackHome  string   `json:"corepack_home"`
		SyncedDirs    []string `json:"synced_dirs"`
	}
	if err := json.Unmarshal([]byte(res.Text), &payload); err != nil {
		t.Fatalf("unmarshal result: %v\n%s", err, res.Text)
	}
	if !payload.OK || payload.ExecutionMode != "controlled_host_pnpm_store" {
		t.Fatalf("unexpected payload: %+v", payload)
	}
	if payload.StoreDir != storeDir || payload.CorepackHome != corepackDir {
		t.Fatalf("unexpected cache dirs: %+v", payload)
	}
	if len(payload.SyncedDirs) != 1 || payload.SyncedDirs[0] != "web" {
		t.Fatalf("unexpected synced_dirs: %+v", payload.SyncedDirs)
	}
	warmedBytes, err := os.ReadFile(filepath.Join(storeDir, "warmed.txt"))
	if err != nil {
		t.Fatalf("expected store marker file to be written: %v", err)
	}
	warmed := strings.TrimSpace(string(warmedBytes))
	if !strings.Contains(warmed, "fetch --frozen-lockfile --ignore-scripts --store-dir "+storeDir) {
		t.Fatalf("unexpected fake pnpm args: %q", warmed)
	}
}

func TestBuildBwrapArgs_PnpmStoreWritableMetadataOverlay(t *testing.T) {
	t.Parallel()

	wsDir := t.TempDir()
	cacheRoot := t.TempDir()
	storeDir := filepath.Join(cacheRoot, "npm", "pnpm-store")
	for _, rel := range []string{
		filepath.Join("v10", "files", "00"),
		filepath.Join("v10", "index", "00"),
		filepath.Join("v10", "projects"),
		filepath.Join("v10", "tmp"),
	} {
		if err := os.MkdirAll(filepath.Join(storeDir, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Symlinks inside the host store must never be traversed or bound into bwrap.
	secretTarget := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secretTarget, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(secretTarget, filepath.Join(storeDir, "v10", "evil-link"))
	_ = os.Symlink(secretTarget, filepath.Join(storeDir, "top-evil-link"))

	const mountPath = "/var/lib/graft/cache/npm/pnpm-store"
	caches := []CacheMount{
		{HostDir: storeDir, MountPath: mountPath, EnvVar: "npm_config_store_dir"},
	}

	bwrapArgs, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot: wsDir,
		Caches: caches,
		Argv:   []string{"pnpm", "install", "--frozen-lockfile", "--offline", "--ignore-scripts"},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions: %v", err)
	}
	joined := strings.Join(bwrapArgs, " ")

	for _, want := range []string{
		"--size " + pnpmStoreTmpfsMaxBytes + " --tmpfs " + mountPath,
		"--dir " + mountPath + "/v10",
		"--ro-bind-try " + filepath.Join(storeDir, "v10", "files") + " " + mountPath + "/v10/files",
		"--ro-bind-try " + filepath.Join(storeDir, "v10", "index") + " " + mountPath + "/v10/index",
		"--dir " + mountPath + "/v10/projects",
		"--dir " + mountPath + "/v10/tmp",
		"--setenv npm_config_store_dir " + mountPath,
		"--setenv npm_config_package_import_method copy",
		"--setenv npm_config_side_effects_cache false",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("bwrap args missing %q in:\n%s", want, joined)
		}
	}
	for _, forbid := range []string{
		"--ro-bind-try " + storeDir + " " + mountPath,
		filepath.Join(storeDir, "v10", "projects"),
		filepath.Join(storeDir, "v10", "tmp"),
		"evil-link",
		"top-evil-link",
	} {
		if strings.Contains(joined, forbid) {
			t.Fatalf("bwrap args unexpectedly contained %q in:\n%s", forbid, joined)
		}
	}

	// Legacy bubblewrap compatibility: OmitTmpfsSize=true omits --size on the store tmpfs too.
	legacyArgs, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot:        wsDir,
		Caches:        caches,
		OmitTmpfsSize: true,
		Argv:          []string{"pnpm", "install", "--frozen-lockfile", "--offline", "--ignore-scripts"},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions legacy: %v", err)
	}
	legacyJoined := strings.Join(legacyArgs, " ")
	if strings.Contains(legacyJoined, "--size") {
		t.Fatalf("legacy bwrap args must omit --size, got:\n%s", legacyJoined)
	}
	if !strings.Contains(legacyJoined, "--tmpfs "+mountPath) {
		t.Fatalf("legacy bwrap args missing --tmpfs %s:\n%s", mountPath, legacyJoined)
	}
}

func TestNormalizePnpmStoreExecModes(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX executable mode bits are not applicable on Windows")
	}

	storeDir := filepath.Join(t.TempDir(), "pnpm-store")
	shardDir := filepath.Join(storeDir, "v10", "files", "0a")
	if err := os.MkdirAll(shardDir, 0o755); err != nil {
		t.Fatal(err)
	}

	execFile600 := filepath.Join(shardDir, "abc123-exec")
	execFile644 := filepath.Join(shardDir, "def456-exec")
	normalFile := filepath.Join(shardDir, "ghi789")
	alreadyExec := filepath.Join(shardDir, "jkl012-exec")

	for _, f := range []struct {
		path string
		mode os.FileMode
	}{
		{execFile600, 0o600},
		{execFile644, 0o644},
		{normalFile, 0o600},
		{alreadyExec, 0o700},
	} {
		if err := os.WriteFile(f.path, []byte("payload"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(f.path, f.mode); err != nil {
			t.Fatal(err)
		}
	}

	// Symlinked *-exec files must be skipped without modifying their target.
	outsideTarget := filepath.Join(t.TempDir(), "outside-exec")
	if err := os.WriteFile(outsideTarget, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(outsideTarget, filepath.Join(shardDir, "link-exec"))

	fixed, err := normalizePnpmStoreExecModes(storeDir)
	if err != nil {
		t.Fatalf("normalizePnpmStoreExecModes: %v", err)
	}
	if fixed != 2 {
		t.Fatalf("fixed = %d, want 2", fixed)
	}

	checkPerm := func(p string, want os.FileMode) {
		t.Helper()
		info, err := os.Lstat(p)
		if err != nil {
			t.Fatalf("lstat %s: %v", p, err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Fatalf("%s mode = %04o, want %04o", p, got, want)
		}
	}
	checkPerm(execFile600, 0o700)
	checkPerm(execFile644, 0o755)
	checkPerm(normalFile, 0o600)
	checkPerm(alreadyExec, 0o700)
	checkPerm(outsideTarget, 0o600)

	// Second run is idempotent with 0 changes.
	fixedAgain, err := normalizePnpmStoreExecModes(storeDir)
	if err != nil || fixedAgain != 0 {
		t.Fatalf("second normalizePnpmStoreExecModes = (%d, %v), want (0, nil)", fixedAgain, err)
	}
}
