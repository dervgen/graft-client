//go:build windows

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"
)

const (
	windowsCreateNoWindow = 0x08000000
	windowsSynchronize    = 0x00100000
	windowsWaitObject0    = 0
)

func stripWaitPIDArgs(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--wait-pid" || a == "-wait-pid" {
			i++
			continue
		}
		if len(a) > len("--wait-pid=") && a[:len("--wait-pid=")] == "--wait-pid=" {
			continue
		}
		if len(a) > len("-wait-pid=") && a[:len("-wait-pid=")] == "-wait-pid=" {
			continue
		}
		out = append(out, a)
	}
	return out
}

// RestartSelf spawns the replaced Windows executable detached with --wait-pid <oldPID>
// so the successor waits until this process releases agent.lock and Named Pipes before starting.
// Returns nil once the successor has started; caller should exit 0 promptly.
func RestartSelf(targetPath string, args []string) error {
	cleanArgs := stripWaitPIDArgs(args)
	if len(cleanArgs) > 0 {
		cleanArgs = cleanArgs[1:]
	}
	nextArgs := append([]string{"--wait-pid", strconv.Itoa(os.Getpid())}, cleanArgs...)
	cmd := exec.Command(targetPath, nextArgs...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | windowsCreateNoWindow,
	}
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("agent: spawn updated binary %q: %w", targetPath, err)
	}
	_ = cmd.Process.Release()
	return nil
}

// WaitForParentPID waits up to timeout for pid to exit on Windows during self-update handoff.
func WaitForParentPID(pid int, timeout time.Duration) {
	if pid <= 0 {
		return
	}
	h, err := syscall.OpenProcess(windowsSynchronize, false, uint32(pid))
	if err != nil {
		// Parent already exited or handle unavailable.
		return
	}
	defer func() { _ = syscall.CloseHandle(h) }()
	ms := uint32(15000)
	if timeout > 0 {
		ms = uint32(timeout.Milliseconds())
	}
	ev, _ := syscall.WaitForSingleObject(h, ms)
	if ev != windowsWaitObject0 {
		return
	}
}
