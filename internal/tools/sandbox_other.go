//go:build !linux

package tools

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func runSandboxedCommand(ctx context.Context, cfg ExecutorConfig, wsRoot, primaryMount string, roDeps []ReadOnlyDepMount, argv []string, outBuf *taskOutputBuffer) (commandExecResult, error) {
	return runSandboxedCommandWithWorkdir(ctx, cfg, wsRoot, primaryMount, roDeps, nil, argv, outBuf)
}

func runSandboxedCommandWithWorkdir(ctx context.Context, cfg ExecutorConfig, wsRoot, _ string, roDeps []ReadOnlyDepMount, workdirSpec *WorkdirSandboxSpec, argv []string, outBuf *taskOutputBuffer) (commandExecResult, error) {
	if !cfg.UnsafeNoSandbox || !cfg.IsLoopbackListen {
		return commandExecResult{}, fmt.Errorf("linux bwrap sandbox is required for run_command; local execution requires --unsafe-no-sandbox on a loopback listener")
	}
	if len(roDeps) > 0 || (workdirSpec != nil && len(workdirSpec.Mounts) > 0) {
		return commandExecResult{}, fmt.Errorf("multi-repo mounts require Linux bwrap sandbox")
	}

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = wsRoot
	cmd.Env = unsafeLocalEnv(cfg.GomodCacheDir)
	return runCapturedCommand(ctx, cmd, argv[0], outBuf)
}

func unsafeLocalEnv(gomodCacheDir string) []string {
	env := make([]string, 0, 16)
	for _, key := range []string{"PATH", "SystemRoot", "COMSPEC", "USERPROFILE", "HOME", "TMP", "TEMP", "TMPDIR", "GOCACHE", "GOMODCACHE"} {
		if val, ok := os.LookupEnv(key); ok && val != "" {
			env = append(env, key+"="+val)
		}
	}
	env = append(env,
		"NO_COLOR=1",
		"TERM=dumb",
		"CI=true",
		"PYTHONDONTWRITEBYTECODE=1",
		"GOPROXY=off",
		"CGO_ENABLED=0",
	)
	if strings.TrimSpace(gomodCacheDir) != "" {
		env = append(env, "GOMODCACHE="+gomodCacheDir)
	}
	return env
}

// ProbeSandboxGoToolchain is a no-op outside Linux hosts.
func ProbeSandboxGoToolchain(_ context.Context) (bool, bool, string) {
	return true, true, ""
}
