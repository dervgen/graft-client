//go:build darwin || freebsd || openbsd || netbsd

package agent

import (
	"os/exec"
	"syscall"
)

func configureWorkerCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

func attachWorkerJob(_ *exec.Cmd) func() {
	return func() {}
}
