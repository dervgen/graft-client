//go:build linux

package tools

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-client/internal/sandbox"
	"github.com/dervgen/graft-common/configspec"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func runSandboxedCommand(ctx context.Context, cfg ExecutorConfig, wsRoot, primaryMount string, roDeps []ReadOnlyDepMount, argv []string, outBuf *taskOutputBuffer) (commandExecResult, error) {
	return runSandboxedCommandWithWorkdir(ctx, cfg, wsRoot, primaryMount, roDeps, nil, argv, outBuf)
}

var (
	bwrapUsableOnce sync.Once
	bwrapUsablePath string
	bwrapUsableOK   bool
)

func bwrapNamespacesUsable(bwrapPath string) bool {
	bwrapUsableOnce.Do(func() {
		bwrapUsablePath = bwrapPath
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		probe := exec.CommandContext(ctx, bwrapPath, "--unshare-all", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--", "/bin/true")
		bwrapUsableOK = probe.Run() == nil
	})
	if bwrapPath != bwrapUsablePath {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		probe := exec.CommandContext(ctx, bwrapPath, "--unshare-all", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--", "/bin/true")
		return probe.Run() == nil
	}
	return bwrapUsableOK
}

func runSandboxedCommandWithWorkdir(ctx context.Context, cfg ExecutorConfig, wsRoot, primaryMount string, roDeps []ReadOnlyDepMount, workdirSpec *WorkdirSandboxSpec, argv []string, outBuf *taskOutputBuffer) (commandExecResult, error) {
	bwrapPath, lookErr := exec.LookPath("bwrap")
	if lookErr == nil && (!cfg.UnsafeNoSandbox || !cfg.IsLoopbackListen || bwrapNamespacesUsable(bwrapPath)) {
		if cfg.AcquireCacheReadLock != nil {
			releaseCache := cfg.AcquireCacheReadLock()
			defer releaseCache()
		}
		var managedDirs, managedPaths []string
		if cfg.ManagedToolchainProvider != nil {
			managedDirs, managedPaths = cfg.ManagedToolchainProvider()
		}
		omitTmpfsSize := !workspace.BwrapSupportsTmpfsSize(bwrapPath)
		sanitizedDir, sErr := sandbox.CreateSanitizedTempDir()
		if sErr == nil {
			defer func() { _ = os.RemoveAll(sanitizedDir) }()
		}
		sbOpts := SandboxOptions{
			WSRoot:               wsRoot,
			DataDir:              cfg.DataDir,
			PrimaryMountName:     primaryMount,
			ReadOnlyDeps:         roDeps,
			GitProjection:        cfg.SandboxGitProjection,
			GomodCacheDir:        cfg.GomodCacheDir,
			Caches:               cfg.ReadOnlyCaches,
			ManagedToolchainDirs: managedDirs,
			ManagedPathDirs:      managedPaths,
			AllowedCommands:      cfg.AllowedCommands,
			TmpfsMaxBytes:        cfg.SandboxTmpfsBytes,
			OmitTmpfsSize:        omitTmpfsSize,
			SanitizedTempDir:     sanitizedDir,
			Argv:                 argv,
		}
		if workdirSpec != nil && len(workdirSpec.Mounts) > 0 {
			sbOpts.WorkdirMounts = workdirSpec.Mounts
			sbOpts.WorkdirTmpDir = workdirSpec.TmpDir
			sbOpts.PrimaryWorkdirAlias = workdirSpec.PrimaryAlias
			if workdirSpec.GitProjection != "" {
				sbOpts.GitProjection = workdirSpec.GitProjection
			}
		}
		bwrapArgs, argErr := BuildBwrapArgsWithOptions(sbOpts)
		if argErr != nil {
			if cfg.Metrics != nil {
				cfg.Metrics.BwrapFailuresTotal.Inc("prep")
			}
			return commandExecResult{}, fmt.Errorf("bwrap sandbox preparation failed: %w", argErr)
		}
		cmd, degraded := buildResourceLimitedBwrapCmd(ctx, cfg.MaxMemoryBytes, bwrapPath, bwrapArgs, exec.LookPath, hasSystemdUserBus)
		if degraded != nil {
			RecordPolicyWarning(ctx, *degraded)
			if cfg.Logger != nil {
				cfg.Logger.Warn("sandbox resource limit degraded", "code", degraded.Code, "detail", degraded.Message)
			}
		}
		res, err := runCapturedCommand(ctx, cmd, argv[0], outBuf)
		if err == nil && res.ExitCode != 0 && !res.TimedOut && !res.Killed {
			if bwrapMsg := detectBwrapRuntimeFailure(res.Output); bwrapMsg != "" {
				if cfg.Metrics != nil {
					cfg.Metrics.BwrapFailuresTotal.Inc("runtime")
				}
				return commandExecResult{}, fmt.Errorf("%s", bwrapMsg)
			}
		}
		return res, err
	}

	if !cfg.UnsafeNoSandbox || !cfg.IsLoopbackListen {
		if cfg.Metrics != nil {
			cfg.Metrics.BwrapFailuresTotal.Inc("missing")
		}
		return commandExecResult{}, fmt.Errorf("linux bwrap sandbox is required (not found in PATH); --unsafe-no-sandbox is permitted only on loopback")
	}
	if len(roDeps) > 0 || (workdirSpec != nil && len(workdirSpec.Mounts) > 0) {
		return commandExecResult{}, fmt.Errorf("multi-repo mounts require Linux bwrap sandbox")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = wsRoot
	cmd.Env = unsafeLocalEnv(cfg.GomodCacheDir)
	return runCapturedCommand(ctx, cmd, argv[0], outBuf)
}

func hasSystemdUserBus() bool {
	if runtimeDir := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); runtimeDir != "" {
		if info, err := os.Stat(filepath.Join(runtimeDir, "bus")); err == nil && info.Mode()&os.ModeSocket != 0 { //nolint:gosec // probing systemd user D-Bus socket under XDG_RUNTIME_DIR
			return true
		}
	}
	return false
}

// buildResourceLimitedBwrapCmd wraps bwrap in a systemd-run user scope enforcing MemoryMax and
// TasksMax when available. When systemd-run or the user D-Bus is unavailable while MaxMemoryBytes
// is configured, it emits W_RESOURCE_LIMIT_DEGRADED and falls back to prlimit (when present)
// for a best-effort --nofile=1024 bound without using RLIMIT_AS (which breaks Go/Bazel mmaps).
func buildResourceLimitedBwrapCmd(
	ctx context.Context,
	maxMemoryBytes int64,
	bwrapPath string,
	bwrapArgs []string,
	lookPath func(string) (string, error),
	hasUserBus func() bool,
) (*exec.Cmd, *configspec.PolicyWarning) {
	if maxMemoryBytes <= 0 {
		return exec.CommandContext(ctx, bwrapPath, bwrapArgs...), nil
	}
	if sdPath, sdErr := lookPath("systemd-run"); sdErr == nil && hasUserBus() {
		sdArgs := []string{
			"--user", "--scope", "-q",
			fmt.Sprintf("-pMemoryMax=%d", maxMemoryBytes),
			"-pTasksMax=512",
			"--", bwrapPath,
		}
		sdArgs = append(sdArgs, bwrapArgs...)
		return exec.CommandContext(ctx, sdPath, sdArgs...), nil
	}
	if prPath, prErr := lookPath("prlimit"); prErr == nil {
		prArgs := []string{"--nofile=4096", "--", bwrapPath}
		prArgs = append(prArgs, bwrapArgs...)
		return exec.CommandContext(ctx, prPath, prArgs...), &configspec.PolicyWarning{
			Code:        toolspec.WarnResourceLimitDegraded,
			Severity:    "medium",
			Category:    "sandbox_limits",
			Message:     fmt.Sprintf("systemd-run --user scope unavailable; MaxMemoryBytes=%d could not be enforced via cgroup, fell back to prlimit --nofile=4096", maxMemoryBytes),
			Remediation: "Enable systemd user D-Bus (XDG_RUNTIME_DIR/bus) so MemoryMax and TasksMax cgroup limits can be enforced.",
		}
	}
	return exec.CommandContext(ctx, bwrapPath, bwrapArgs...), &configspec.PolicyWarning{
		Code:        toolspec.WarnResourceLimitDegraded,
		Severity:    "high",
		Category:    "sandbox_limits",
		Message:     fmt.Sprintf("neither systemd-run --user scope nor prlimit is available; MaxMemoryBytes=%d and TasksMax=512 are unenforced", maxMemoryBytes),
		Remediation: "Enable systemd user D-Bus or install util-linux prlimit on the host.",
	}
}

func unsafeLocalEnv(gomodCacheDir string) []string {
	env := make([]string, 0, 16)
	hasPath := false
	hasHome := false
	hasGoCache := false
	hasXDG := false
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "XDG_CACHE_HOME", "GOCACHE", "GOMODCACHE"} {
		val, ok := os.LookupEnv(key)
		if !ok || val == "" {
			continue
		}
		if key == "GOMODCACHE" && strings.TrimSpace(gomodCacheDir) != "" {
			continue
		}
		switch key {
		case "PATH":
			hasPath = true
		case "HOME":
			hasHome = true
		case "GOCACHE":
			hasGoCache = true
		case "XDG_CACHE_HOME":
			hasXDG = true
		}
		env = append(env, key+"="+val)
	}
	if !hasPath {
		env = append(env, "PATH=/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin")
	}
	if !hasHome {
		env = append(env, "HOME="+os.TempDir())
	}
	if !hasGoCache && !hasXDG && !hasHome {
		env = append(env, "GOCACHE="+filepath.Join(os.TempDir(), "graft-gocache"))
	}
	env = append(env,
		"NO_COLOR=1",
		"TERM=dumb",
		"CI=true",
		"PYTHONDONTWRITEBYTECODE=1",
		"GOPROXY=off",
		"CGO_ENABLED=0",
	)
	if trimmed := strings.TrimSpace(gomodCacheDir); trimmed != "" {
		env = append(env, "GOMODCACHE="+trimmed)
	}
	return env
}

// ProbeSandboxGoToolchain verifies that `go version` can be executed inside the
// isolated Linux bwrap sandbox when both bwrap and a host Go toolchain are present.
func ProbeSandboxGoToolchain(ctx context.Context) (ok bool, skip bool, msg string) {
	bwrapPath, lookErr := exec.LookPath("bwrap")
	if lookErr != nil {
		return false, true, ""
	}
	if findHostGoBinary() == "" {
		if cand, target, reason := findInaccessibleHostBinary("go"); cand != "" {
			if target != "" {
				return false, false, fmt.Sprintf("host go binary %s (-> %s) is inaccessible (%s); install toolchain outside mode 0700 directories (e.g. /usr/local/go)", cand, target, reason)
			}
			return false, false, fmt.Sprintf("host go binary %s is inaccessible (%s); install toolchain outside mode 0700 directories (e.g. /usr/local/go)", cand, reason)
		}
		return true, true, ""
	}

	tmpDir, err := os.MkdirTemp("", "graft-bwrap-go-probe-*")
	if err != nil {
		return false, false, fmt.Sprintf("create temp dir for bwrap Go probe: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	bwrapArgs, argErr := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot:          tmpDir,
		AllowedCommands: []string{"go"},
		Argv:            []string{"go", "version"},
		OmitTmpfsSize:   !workspace.BwrapSupportsTmpfsSize(bwrapPath),
	})
	if argErr != nil {
		return false, false, fmt.Sprintf("bwrap go probe preparation failed: %v", argErr)
	}
	cmd := exec.CommandContext(probeCtx, bwrapPath, bwrapArgs...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if runErr := cmd.Run(); runErr != nil {
		detail := strings.TrimSpace(out.String())
		if detail == "" {
			detail = runErr.Error()
		}
		if bwrapMsg := detectBwrapRuntimeFailure(detail); bwrapMsg != "" {
			return false, false, bwrapMsg
		}
		return false, false, fmt.Sprintf("bwrap go probe failed (%s); ensure Go toolchain paths are world-readable (outside 0700 /root)", detail)
	}
	return true, false, strings.TrimSpace(out.String())
}
