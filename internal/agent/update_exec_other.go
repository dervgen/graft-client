//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !windows

package agent

import (
	"errors"
	"time"
)

// RestartSelf is unsupported on this platform; callers should log and wait for external restart.
func RestartSelf(_ string, _ []string) error {
	return errors.New("agent: in-place self-restart is not supported on this platform")
}

// WaitForParentPID is a no-op on non-Windows platforms.
func WaitForParentPID(_ int, _ time.Duration) {}
