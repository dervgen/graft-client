//go:build unix

package agent

import (
	"os/exec"
	"syscall"
)

// killWorkerProcessGroup terminates the worker process group (PGID == PID created by
// proc.ConfigureWorkerCmd with Setpgid: true) via SIGKILL, falling back to cmd.Process.Kill().
func killWorkerProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if pid := cmd.Process.Pid; pid > 0 {
		if err := syscall.Kill(-pid, syscall.SIGKILL); err == nil {
			return
		}
	}
	_ = cmd.Process.Kill()
}
