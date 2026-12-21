//go:build !unix

package gitx

import (
	"os/exec"
	"strconv"
	"time"
)

// ConfigureCommandCancellation configures subprocess wait delay and best-effort tree termination.
func ConfigureCommandCancellation(cmd *exec.Cmd, waitDelay time.Duration) {
	if cmd == nil {
		return
	}
	cmd.WaitDelay = waitDelay
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
		return cmd.Process.Kill()
	}
}
