//go:build !linux

package tools

import (
	"context"
	"fmt"
	"os/exec"
)

func runSandboxedCommand(ctx context.Context, cfg ExecutorConfig, wsRoot, primaryMount string, roDeps []ReadOnlyDepMount, argv []string, outBuf *taskOutputBuffer) (commandExecResult, error) {
	return runSandboxedCommandWithWorkdir(ctx, cfg, wsRoot, primaryMount, roDeps, nil, argv, outBuf)
}

func runSandboxedCommandWithWorkdir(ctx context.Context, cfg ExecutorConfig, wsRoot, _ string, roDeps []ReadOnlyDepMount, workdirSpec *WorkdirSandboxSpec, argv []string, outBuf *taskOutputBuffer) (commandExecResult, error) {
	// On macOS/Windows (until RFC-0032 native sandboxes land), explicit host-owner opt-in
	// via allow_unsandboxed_exec=true (UnsafeNoSandbox) permits local command execution even
	// when connected to a remote HTTPS graft-console (IsLoopbackListen=false).
	if !cfg.UnsafeNoSandbox {
		return commandExecResult{}, fmt.Errorf("non-Linux host execution requires explicit allow_unsandboxed_exec=true (--unsafe-no-sandbox) in graft-agent config")
	}
	if len(roDeps) > 0 || (workdirSpec != nil && len(workdirSpec.Mounts) > 0) {
		return commandExecResult{}, fmt.Errorf("multi-repo mounts require Linux bwrap sandbox")
	}

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = wsRoot
	cmd.Env = unsafeLocalEnv(cfg.GomodCacheDir)
	return runCapturedCommand(ctx, cmd, argv[0], outBuf)
}

// ProbeSandboxGoToolchain is a no-op outside Linux hosts.
func ProbeSandboxGoToolchain(_ context.Context) (bool, bool, string) {
	return true, true, ""
}
