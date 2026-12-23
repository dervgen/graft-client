//go:build darwin

package agent

import (
	"fmt"
	"os"
	"os/exec"
)

// cloneFileReflink performs a zero-copy APFS clone on macOS via `cp -c` without CGO.
func cloneFileReflink(srcPath, dstPath string, mode os.FileMode) error {
	cmd := exec.Command("cp", "-c", srcPath, dstPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = os.Remove(dstPath)
		return fmt.Errorf("apfs clonefile: %w (%s)", err, string(out))
	}
	if err := os.Chmod(dstPath, mode); err != nil {
		_ = os.Remove(dstPath)
		return err
	}
	return nil
}
