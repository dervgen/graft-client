//go:build unix

package gitx

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// ConfigureCommandCancellation configures process-group isolation and termination delays
// so cancelling ctx terminates the subprocess tree rather than leaving grandchildren holding pipes open.
func ConfigureCommandCancellation(cmd *exec.Cmd, waitDelay time.Duration) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = waitDelay
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
}
