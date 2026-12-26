//go:build windows

package agent

import "os/exec"

// killWorkerProcessGroup terminates the worker process on Windows (where attached
// JobObject teardown handles descendant processes).
func killWorkerProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}
