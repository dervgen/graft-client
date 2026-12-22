//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !windows

package agent

import "os/exec"

func configureWorkerCmd(_ *exec.Cmd) {}

func attachWorkerJob(_ *exec.Cmd) func() {
	return func() {}
}
