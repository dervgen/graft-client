package tools

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func writeExecFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestResolveToolchainPlanHandlesSymlinksSDKsVenvsAndBlocksSecrets(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("POSIX/Linux symlink toolchain mount test runs on Linux hosts only")
	}

	root := t.TempDir()
	homeDir := filepath.Join(root, "home", "alice")
	dataDir := filepath.Join(root, "var", "lib", "graft")
	wsRoot := filepath.Join(dataDir, "workspaces", "ws_demo")
	if err := os.MkdirAll(wsRoot, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Go SDK under custom directory (like /root/work/tools/go/1.27.4) with dir symlink `current -> 1.27.4`.
	goSDK := filepath.Join(root, "tools", "go", "1.27.4")
	goBin := filepath.Join(goSDK, "bin", "go")
	writeExecFile(t, goBin, "#!/bin/sh\necho go\n")
	if err := os.MkdirAll(filepath.Join(goSDK, "pkg", "tool", "linux_amd64"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(goSDK, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	currentLink := filepath.Join(root, "tools", "go", "current")
	if err := os.Symlink("1.27.4", currentLink); err != nil {
		t.Fatal(err)
	}
	shimBinDir := filepath.Join(root, "shims")
	if err := os.MkdirAll(shimBinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	goShim := filepath.Join(shimBinDir, "go")
	if err := os.Symlink(filepath.Join(currentLink, "bin", "go"), goShim); err != nil {
		t.Fatal(err)
	}

	// 2. Python virtualenv tool with multi-hop symlink + shebang wrapper.
	venvRoot := filepath.Join(homeDir, ".local", "share", "uv", "tools", "ruff")
	ruffReal := filepath.Join(venvRoot, "bin", "ruff")
	writeExecFile(t, ruffReal, "#!/bin/sh\necho ruff\n")
	if err := os.WriteFile(filepath.Join(venvRoot, "pyvenv.cfg"), []byte("home = /usr/bin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hop1 := filepath.Join(homeDir, ".local", "bin", "ruff")
	if err := os.MkdirAll(filepath.Dir(hop1), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(ruffReal, hop1); err != nil {
		t.Fatal(err)
	}
	ruffShim := filepath.Join(shimBinDir, "ruff")
	if err := os.Symlink(hop1, ruffShim); err != nil {
		t.Fatal(err)
	}

	shebangTool := filepath.Join(shimBinDir, "pytest")
	venvPy := filepath.Join(venvRoot, "bin", "python3")
	writeExecFile(t, venvPy, "#!/bin/sh\necho py\n")
	writeExecFile(t, shebangTool, "#!"+venvPy+"\nprint('ok')\n")

	// 3. Standalone binary in shared directory containing gopath/ -> only the binary itself must bind, not parent dir.
	sharedBinDir := filepath.Join(root, "tools", "go", "bin")
	lintReal := filepath.Join(sharedBinDir, "golangci-lint")
	writeExecFile(t, lintReal, "#!/bin/sh\necho lint\n")
	lintShim := filepath.Join(shimBinDir, "golangci-lint")
	if err := os.Symlink(lintReal, lintShim); err != nil {
		t.Fatal(err)
	}

	// 4. Dangerous paths that must NEVER be bound or traversed.
	if err := os.MkdirAll(filepath.Join(homeDir, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	sshKey := filepath.Join(homeDir, ".ssh", "id_rsa")
	writeExecFile(t, sshKey, "SECRET")
	evilSSHShim := filepath.Join(shimBinDir, "node")
	if err := os.Symlink(sshKey, evilSSHShim); err != nil {
		t.Fatal(err)
	}

	evilWSBin := filepath.Join(wsRoot, "evil-bin")
	writeExecFile(t, evilWSBin, "#!/bin/sh\necho pwn\n")

	evilHomeTool := filepath.Join(homeDir, "bin", "just")
	writeExecFile(t, evilHomeTool, "#!/bin/sh\necho just\n")

	// Put a .env inside a fake SDK to verify dirContainsSensitiveEntries blocks binding its parent dir.
	taintedSDK := filepath.Join(root, "tainted-sdk")
	taintedBin := filepath.Join(taintedSDK, "bin", "make")
	writeExecFile(t, taintedBin, "#!/bin/sh\necho make\n")
	if err := os.MkdirAll(filepath.Join(taintedSDK, "pkg", "tool"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(taintedSDK, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taintedSDK, ".env"), []byte("TOKEN=secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	lookups := map[string]string{
		"go":            goShim,
		"ruff":          ruffShim,
		"pytest":        shebangTool,
		"golangci-lint": lintShim,
		"node":          evilSSHShim,
		"npm":           evilWSBin,
		"just":          evilHomeTool,
		"make":          taintedBin,
	}

	env := toolchainProbeEnv{
		WSRoot: wsRoot,
		AllowedCommands: []string{
			"go", "ruff", "pytest", "golangci-lint", "node", "npm", "just", "make",
		},
		Argv: []string{"go", "test", "./..."},
		LookPath: func(name string) (string, error) {
			if p, ok := lookups[name]; ok {
				return p, nil
			}
			return "", os.ErrNotExist
		},
		HomeDir: homeDir,
	}
	// Do not pass root itself as blocked (since TempDir sits under /tmp) so we test prefix logic directly.
	blocked := buildBlockedToolchainRoots(toolchainProbeEnv{
		WSRoot: wsRoot,
	})
	var filteredBlocked []string
	for _, b := range blocked {
		if b == "/tmp" || b == filepath.Clean(os.TempDir()) {
			continue
		}
		filteredBlocked = append(filteredBlocked, b)
	}

	plan := resolveToolchainPlan(env, filteredBlocked)

	dirJoined := strings.Join(plan.DirBinds, "\n")
	for _, wantDir := range []string{goSDK, venvRoot} {
		if !strings.Contains(dirJoined, wantDir) {
			t.Fatalf("expected DirBinds to contain %q, got %v", wantDir, plan.DirBinds)
		}
	}
	for _, forbiddenDir := range []string{homeDir, filepath.Join(root, "tools", "go"), taintedSDK, dataDir, wsRoot} {
		for _, d := range plan.DirBinds {
			if d == forbiddenDir {
				t.Fatalf("DirBinds unexpectedly included %q in %v", forbiddenDir, plan.DirBinds)
			}
		}
	}

	fileJoined := strings.Join(plan.FileBinds, "\n")
	for _, wantFile := range []string{lintReal, shebangTool, evilHomeTool, taintedBin} {
		if !strings.Contains(fileJoined, wantFile) {
			t.Fatalf("expected FileBinds to contain %q, got %v", wantFile, plan.FileBinds)
		}
	}
	if strings.Contains(fileJoined, sshKey) || strings.Contains(fileJoined, evilWSBin) {
		t.Fatalf("FileBinds leaked blocked secret/workspace file: %v", plan.FileBinds)
	}

	hasHop1 := false
	hasCurrent := false
	for _, sl := range plan.Symlinks {
		if sl.LinkPath == hop1 && sl.Target == ruffReal {
			hasHop1 = true
		}
		if sl.LinkPath == currentLink && sl.Target == "1.27.4" {
			hasCurrent = true
		}
	}
	if !hasHop1 || !hasCurrent {
		t.Fatalf("expected Symlinks for multi-hop ruff & go/current, got %+v", plan.Symlinks)
	}

	pathJoined := strings.Join(plan.ExtraPathDirs, ":")
	if !strings.Contains(pathJoined, shimBinDir) {
		t.Fatalf("expected ExtraPathDirs to contain %q, got %v", shimBinDir, plan.ExtraPathDirs)
	}
	if strings.Contains(pathJoined, dataDir) || strings.Contains(pathJoined, wsRoot) {
		t.Fatalf("ExtraPathDirs leaked forbidden dir: %v", plan.ExtraPathDirs)
	}
}

func skipIfBwrapNamespacesUnavailable(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("linux-only bwrap integration test")
	}
	p, err := exec.LookPath("bwrap")
	if err != nil {
		t.Skipf("bwrap not installed: %v", err)
	}
	probe := exec.Command(p, "--unshare-all", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--", "/bin/true")
	if out, err := probe.CombinedOutput(); err != nil {
		t.Skipf("bwrap userns unavailable in this container: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return p
}

func TestBwrapSandboxExecutesGoAndRuffWhenInstalled(t *testing.T) {
	skipIfBwrapNamespacesUnavailable(t)

	wsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wsDir, "go.mod"), []byte("module example.com/bwraptoolchain\n\ngo 1.24.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "ok_test.go"), []byte("package bwraptoolchain\n\nimport \"testing\"\n\nfunc TestPass(t *testing.T) {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{
		ID:     "wt_bw_tools",
		Repo:   "demo",
		Branch: "main",
		Root:   wsDir,
		Mode:   workspace.ModeExec,
		Kind:   workspace.KindSession,
	})
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:        reg,
		MaxMode:         workspace.ModeExec,
		UnsafeNoSandbox: false,
		Capabilities:    toolspec.CapabilityPolicy{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	resGo := execSvc.Execute(context.Background(), "run_tests", map[string]any{
		"workspace_id": "wt_bw_tools",
		"runner":       "go",
		"verbose":      true,
	}, workspace.ModeExec)
	if resGo.IsError {
		t.Fatalf("go test inside bwrap failed: %s", resGo.Text)
	}

	for _, optTool := range []struct {
		name string
		arg  string
	}{
		{"golangci-lint", "./..."},
		{"ruff", "."},
	} {
		if _, lpErr := exec.LookPath(optTool.name); lpErr != nil {
			continue
		}
		resTool := execSvc.Execute(context.Background(), "run_check", map[string]any{
			"workspace_id": "wt_bw_tools",
			"tool":         optTool.name,
			"targets":      []any{optTool.arg},
		}, workspace.ModeExec)
		if resTool.IsError {
			t.Fatalf("%s %s inside bwrap failed: %s", optTool.name, optTool.arg, resTool.Text)
		}
	}

	// Ensure /root itself or arbitrary dotfiles in /root remain hidden even when toolchains under /root/work/tools are mounted.
	dotProbe := filepath.Join("/root", ".bashrc")
	if _, statErr := os.Stat(dotProbe); statErr == nil {
		probeTest := fmt.Sprintf(`package bwraptoolchain

import (
	"os"
	"testing"
)

func TestHostHomeHidden(t *testing.T) {
	if _, err := os.ReadFile(%q); err == nil {
		t.Fatalf("bwrap leaked host file %%s", %q)
	}
}
`, dotProbe, dotProbe)
		if err := os.WriteFile(filepath.Join(wsDir, "home_hidden_test.go"), []byte(probeTest), 0o644); err != nil {
			t.Fatal(err)
		}
		resHidden := execSvc.Execute(context.Background(), "run_tests", map[string]any{
			"workspace_id": "wt_bw_tools",
			"runner":       "go",
			"filter":       "TestHostHomeHidden",
		}, workspace.ModeExec)
		if resHidden.IsError {
			t.Fatalf("host home hiding verification failed: %s", resHidden.Text)
		}
	}

	ok, skip, msg := ProbeSandboxGoToolchain(context.Background())
	if skip || !ok || !strings.Contains(msg, "go version") {
		t.Fatalf("expected ProbeSandboxGoToolchain to succeed with bwrap and Go installed, got ok=%v skip=%v msg=%q", ok, skip, msg)
	}
}

func TestFindInaccessibleHostBinaryDetectsBrokenSymlink(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("POSIX/Linux symlink test runs on Linux hosts only")
	}
	shimDir := t.TempDir()
	brokenTarget := filepath.Join(t.TempDir(), "root-only", "go", "bin", "go")
	brokenLink := filepath.Join(shimDir, "go")
	if err := os.Symlink(brokenTarget, brokenLink); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", shimDir)
	if got := findHostGoBinary(); got != "" && !strings.HasPrefix(got, "/usr/local/go") {
		t.Fatalf("expected findHostGoBinary to ignore broken shim %s, got %q", brokenLink, got)
	}
	cand, target, reason := findInaccessibleHostBinary("go")
	if cand != brokenLink || target != brokenTarget || reason == "" {
		t.Fatalf("expected inaccessible symlink details (%s -> %s), got cand=%q target=%q reason=%q", brokenLink, brokenTarget, cand, target, reason)
	}
}

func TestDetectBwrapRuntimeFailureClassification(t *testing.T) {
	appArmorErr := detectBwrapRuntimeFailure("bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted\n")
	if appArmorErr == "" || !isSandboxUnavailableErr(appArmorErr) || !strings.Contains(appArmorErr, "apparmor-bwrap") {
		t.Fatalf("expected AppArmor loopback error classified as sandbox unavailable, got %q", appArmorErr)
	}

	execvpErr := detectBwrapRuntimeFailure("bwrap: execvp go: No such file or directory\n")
	if execvpErr == "" || !isSandboxUnavailableErr(execvpErr) {
		t.Fatalf("expected bwrap execvp error classified as sandbox unavailable, got %q", execvpErr)
	}

	if got := detectBwrapRuntimeFailure("=== RUN TestExample\n--- FAIL: TestExample (0.01s)\nbwrap note in test output\n"); got != "" {
		t.Fatalf("normal failing test output must not be misclassified as bwrap runtime failure, got %q", got)
	}
}

func TestDeployAppArmorBwrapProfileExistsAndValid(t *testing.T) {
	profilePath := filepath.Join("..", "..", "deploy", "apparmor-bwrap")
	raw, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatalf("expected %s to exist and be readable: %v", profilePath, err)
	}
	text := string(raw)
	if strings.Contains(text, "\r\n") {
		t.Fatalf("%s must use LF line endings", profilePath)
	}
	for _, want := range []string{
		"abi <abi/4.0>,",
		"include <tunables/global>",
		"profile bwrap /usr/bin/bwrap flags=(unconfined)",
		"userns,",
		"include if exists <local/bwrap>",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("%s missing expected AppArmor directive %q", profilePath, want)
		}
	}
}

func TestCollectToolchainCandidatesPrioritizesCoreHelpersAndGOROOT(t *testing.T) {
	goroot := t.TempDir()
	goBin := filepath.Join(goroot, "bin", "go")
	writeExecFile(t, goBin, "#!/bin/sh\nexit 0\n")

	allowed := make([]string, 0, 80)
	for i := 0; i < 80; i++ {
		allowed = append(allowed, fmt.Sprintf("tool%02d", i))
	}

	cands := collectToolchainCandidates(toolchainProbeEnv{
		Argv:            []string{"primary-cmd"},
		AllowedCommands: allowed,
		GorootEnv:       goroot,
	}, func(string) (string, error) {
		return "", os.ErrNotExist
	})

	if len(cands) > maxToolCandidates {
		t.Fatalf("collectToolchainCandidates len=%d exceeded cap %d", len(cands), maxToolCandidates)
	}
	got := make(map[string]bool, len(cands))
	for _, c := range cands {
		got[c.value] = true
	}
	for _, required := range []string{"primary-cmd", "git", "rg", "cc", "gcc", "clang", goBin} {
		if !got[required] {
			t.Fatalf("expected essential candidate %q to survive maxToolCandidates cap (%d items)", required, len(cands))
		}
	}
}

func TestBuildBwrapArgsRoDepsLayoutAndIsolation(t *testing.T) {
	wsRoot := filepath.Join(t.TempDir(), "fulgur")
	depDirRoot := filepath.Join(t.TempDir(), "aether")
	depFileGitRoot := filepath.Join(t.TempDir(), "fluxus")
	for _, dir := range []string{
		filepath.Join(wsRoot, ".git"),
		filepath.Join(depDirRoot, ".git"),
		depFileGitRoot,
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(wsRoot, ".env"), []byte("MAIN_SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(depDirRoot, ".env"), []byte("DEP_SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(depFileGitRoot, ".git"), []byte("gitdir: /host/bare/worktrees/x\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	args, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot:           wsRoot,
		PrimaryMountName: "fulgur",
		ReadOnlyDeps: []ReadOnlyDepMount{
			{WorkspaceID: "ws_aether", MountName: "aether", HostRoot: depDirRoot},
			{WorkspaceID: "ws_fluxus", MountName: "fluxus", HostRoot: depFileGitRoot},
		},
		Argv: []string{"go", "test", "./..."},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions failed: %v", err)
	}

	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--bind " + wsRoot + " /workspace/fulgur",
		"--size 4096 --tmpfs /workspace/fulgur/.git",
		"--ro-bind /dev/null /workspace/fulgur/.env",
		"--ro-bind " + depDirRoot + " /workspace/aether",
		"--tmpfs /workspace/aether/.git",
		"--ro-bind /dev/null /workspace/aether/.env",
		"--ro-bind " + depFileGitRoot + " /workspace/fluxus",
		"--ro-bind /dev/null /workspace/fluxus/.git",
		"--chdir /workspace/fulgur",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected bwrap args to contain %q\ngot: %s", want, joined)
		}
	}

	if _, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot:           wsRoot,
		PrimaryMountName: "fulgur",
		ReadOnlyDeps: []ReadOnlyDepMount{
			{WorkspaceID: "ws_dup", MountName: "fulgur", HostRoot: depDirRoot},
		},
		Argv: []string{"go", "test"},
	}); err == nil {
		t.Fatalf("expected collision between primary mount name and ro-dep mount name to fail")
	}
}

func TestEffectiveSandboxTmpfsBytesAutoScalesForBazel(t *testing.T) {
	wsPlain := t.TempDir()
	if got := EffectiveSandboxTmpfsBytes(wsPlain, []string{"go", "test", "./..."}, 0); got != 0 {
		t.Fatalf("plain workspace go test tmpfs override = %d, want 0 (default 10 GiB)", got)
	}
	if got := EffectiveSandboxTmpfsBytes(wsPlain, []string{"bazel", "version"}, 0); got != bazelDefaultTmpfsMaxBytes {
		t.Fatalf("bazel argv tmpfs = %d, want %d", got, bazelDefaultTmpfsMaxBytes)
	}
	wsBazel := t.TempDir()
	if err := os.WriteFile(filepath.Join(wsBazel, "MODULE.bazel"), []byte("module(name=\"demo\")\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := EffectiveSandboxTmpfsBytes(wsBazel, []string{"go", "test", "./..."}, 0); got != bazelDefaultTmpfsMaxBytes {
		t.Fatalf("bazel marker workspace tmpfs = %d, want %d", got, bazelDefaultTmpfsMaxBytes)
	}
	if got := EffectiveSandboxTmpfsBytes(wsBazel, []string{"bazel", "build"}, 123456789); got != 123456789 {
		t.Fatalf("explicit tmpfs override = %d, want 123456789", got)
	}

	cacheParent := t.TempDir()
	diskCache := filepath.Join(cacheParent, "disk_cache")
	if err := os.MkdirAll(diskCache, 0o755); err != nil {
		t.Fatal(err)
	}
	sbRC := filepath.Join(cacheParent, "sandbox.bazelrc")
	if err := os.WriteFile(sbRC, []byte("common --repo_contents_cache=/tmp/bazel-repo-contents\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	args, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot: wsBazel,
		Caches: []CacheMount{
			{
				HostDir:   diskCache,
				MountPath: "/var/lib/graft/cache/bazel/disk_cache",
				EnvVar:    "BAZEL_DISK_CACHE",
			},
			{
				HostDir:   diskCache,
				MountPath: "/var/lib/graft/cache/bazel/disk_cache_dup",
				EnvVar:    "BAZEL_DISK_CACHE",
			},
		},
		Argv: []string{"bazel", "version"},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--setenv USER sandbox",
		"--setenv LOGNAME sandbox",
		"--ro-bind-try /etc/os-release /etc/os-release",
		"--ro-bind-try " + sbRC + " /etc/bazel.bazelrc",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected bwrap args to contain %q\ngot: %s", want, joined)
		}
	}
	if gotCount := strings.Count(joined, "/etc/bazel.bazelrc"); gotCount != 1 {
		t.Fatalf("expected /etc/bazel.bazelrc to be bound exactly once, got %d in %s", gotCount, joined)
	}
}

func TestBuildBwrapArgsRejectsSymlinkedSandboxBazelRC(t *testing.T) {
	wsBazel := t.TempDir()
	cacheParent := t.TempDir()
	diskCache := filepath.Join(cacheParent, "disk_cache")
	if err := os.MkdirAll(diskCache, 0o755); err != nil {
		t.Fatal(err)
	}
	secretTarget := filepath.Join(t.TempDir(), "secret.conf")
	if err := os.WriteFile(secretTarget, []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symRC := filepath.Join(cacheParent, "sandbox.bazelrc")
	if err := os.Symlink(secretTarget, symRC); err != nil {
		t.Skipf("symlink creation unavailable on this OS/user: %v", err)
	}
	args, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot: wsBazel,
		Caches: []CacheMount{
			{
				HostDir:   diskCache,
				MountPath: "/var/lib/graft/cache/bazel/disk_cache",
				EnvVar:    "BAZEL_DISK_CACHE",
			},
		},
		Argv: []string{"bazel", "version"},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions: %v", err)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "/etc/bazel.bazelrc") || strings.Contains(joined, secretTarget) {
		t.Fatalf("symlinked sandbox.bazelrc must not be mounted into bwrap: %s", joined)
	}
}

func TestUsrLocalGoRoBindArgsSkipsSymlinkAndMissingOnLinux(t *testing.T) {
	realDir := filepath.Join(t.TempDir(), "go-real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := usrLocalGoRoBindArgs(realDir, "linux"); strings.Join(got, " ") != "--ro-bind-try "+realDir+" "+realDir {
		t.Fatalf("real dir bind args = %v", got)
	}
	missing := filepath.Join(t.TempDir(), "missing-go")
	if got := usrLocalGoRoBindArgs(missing, "linux"); len(got) != 0 {
		t.Fatalf("missing path on linux should skip bind, got %v", got)
	}
	if got := usrLocalGoRoBindArgs(missing, "windows"); len(got) != 3 {
		t.Fatalf("non-linux missing path should preserve cross-platform arg shape, got %v", got)
	}
	symGo := filepath.Join(t.TempDir(), "go-link")
	if err := os.Symlink(realDir, symGo); err != nil {
		t.Skipf("symlink creation unavailable on this OS/user: %v", err)
	}
	if got := usrLocalGoRoBindArgs(symGo, "linux"); len(got) != 0 {
		t.Fatalf("symlinked /usr/local/go must be skipped so bwrap does not fail on /newroot dereference, got %v", got)
	}
}

func TestBwrapSandboxInjectsUserAndOSRelease(t *testing.T) {
	bwrapBin := skipIfBwrapNamespacesUnavailable(t)
	omitSize := !workspace.BwrapSupportsTmpfsSize(bwrapBin)
	wsDir := t.TempDir()
	args, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot:        wsDir,
		OmitTmpfsSize: omitSize,
		Argv:          []string{"env"},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions: %v", err)
	}
	out, err := exec.Command(bwrapBin, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("bwrap env failed: %v\n%s", err, string(out))
	}
	envText := string(out)
	for _, want := range []string{"USER=sandbox", "LOGNAME=sandbox", "HOME=/tmp"} {
		if !strings.Contains(envText, want) {
			t.Fatalf("bwrap env missing %q:\n%s", want, envText)
		}
	}
	if _, statErr := os.Stat("/etc/os-release"); statErr == nil {
		osArgs, argErr := BuildBwrapArgsWithOptions(SandboxOptions{
			WSRoot:        wsDir,
			OmitTmpfsSize: omitSize,
			Argv:          []string{"ls", "/etc/os-release"},
		})
		if argErr != nil {
			t.Fatal(argErr)
		}
		if osOut, osErr := exec.Command(bwrapBin, osArgs...).CombinedOutput(); osErr != nil {
			t.Fatalf("expected /etc/os-release to be readable inside bwrap: %v\n%s", osErr, string(osOut))
		}
	}
}

func TestBuildBwrapArgsWritableCacheMountsAndSymlinkRejection(t *testing.T) {
	wsDir := t.TempDir()
	cacheRoot := t.TempDir()
	goCacheDir := filepath.Join(cacheRoot, "gocache")
	lintCacheDir := filepath.Join(cacheRoot, "golangci-lint")
	bazelDiskDir := filepath.Join(cacheRoot, "bazel", "disk_cache")
	bazelRepoDir := filepath.Join(cacheRoot, "bazel", "repo_cache")
	for _, d := range []string{goCacheDir, lintCacheDir, bazelDiskDir, bazelRepoDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	args, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot: wsDir,
		Caches: []CacheMount{
			{
				HostDir:   goCacheDir,
				MountPath: "/var/lib/graft/cache/go/gocache",
				EnvVar:    "GOCACHE",
				Writable:  true,
			},
			{
				HostDir:   lintCacheDir,
				MountPath: "/var/lib/graft/cache/go/golangci-lint",
				EnvVar:    "GOLANGCI_LINT_CACHE",
				Writable:  true,
			},
			{
				HostDir:   bazelDiskDir,
				MountPath: "/var/lib/graft/cache/bazel/disk_cache",
				EnvVar:    "BAZEL_DISK_CACHE",
				Writable:  true,
			},
			{
				HostDir:   bazelRepoDir,
				MountPath: "/var/lib/graft/cache/bazel/repo_cache",
				EnvVar:    "BAZEL_REPOSITORY_CACHE",
				Writable:  false,
			},
		},
		Argv: []string{"go", "test", "./..."},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--bind " + goCacheDir + " /var/lib/graft/cache/go/gocache",
		"--bind " + lintCacheDir + " /var/lib/graft/cache/go/golangci-lint",
		"--bind " + bazelDiskDir + " /var/lib/graft/cache/bazel/disk_cache",
		"--ro-bind-try " + bazelRepoDir + " /var/lib/graft/cache/bazel/repo_cache",
		"--setenv GOCACHE /var/lib/graft/cache/go/gocache",
		"--setenv GOLANGCI_LINT_CACHE /var/lib/graft/cache/go/golangci-lint",
		"--setenv BAZEL_DISK_CACHE /var/lib/graft/cache/bazel/disk_cache",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected bwrap args to contain %q\ngot: %s", want, joined)
		}
	}

	// Negative test: symlinked or missing writable cache directories must be skipped
	// and never bound into bwrap, falling back to ephemeral /tmp/* defaults.
	secretDir := t.TempDir()
	symGoCache := filepath.Join(t.TempDir(), "sym-gocache")
	if err := os.Symlink(secretDir, symGoCache); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	missingLint := filepath.Join(t.TempDir(), "missing-golangci-lint")
	negArgs, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot: wsDir,
		Caches: []CacheMount{
			{
				HostDir:   symGoCache,
				MountPath: "/var/lib/graft/cache/go/gocache",
				EnvVar:    "GOCACHE",
				Writable:  true,
			},
			{
				HostDir:   missingLint,
				MountPath: "/var/lib/graft/cache/go/golangci-lint",
				EnvVar:    "GOLANGCI_LINT_CACHE",
				Writable:  true,
			},
		},
		Argv: []string{"go", "test", "./..."},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions(negative): %v", err)
	}
	negJoined := strings.Join(negArgs, " ")
	for _, forbidden := range []string{
		symGoCache,
		secretDir,
		missingLint,
		"/var/lib/graft/cache/go/gocache",
		"/var/lib/graft/cache/go/golangci-lint",
	} {
		if strings.Contains(negJoined, forbidden) {
			t.Fatalf("expected symlink/missing writable cache %q to be excluded from bwrap args:\n%s", forbidden, negJoined)
		}
	}
	if !strings.Contains(negJoined, "--setenv GOCACHE /tmp/gocache") {
		t.Fatalf("expected fallback GOCACHE=/tmp/gocache when writable cache is skipped:\n%s", negJoined)
	}
}
