//go:build linux

package agent

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const bwrapOverlayProbeTimeout = 5 * time.Second

// probeBwrapOverlay verifies that Linux kernel native unprivileged OverlayFS is available
// through bubblewrap (--overlay-src / --overlay, kernel >= 5.11, bwrap >= 0.8.0).
// Per RFC-0026, fuse-overlayfs is explicitly forbidden as a fallback.
func probeBwrapOverlay(sandboxRoot string) (bool, string) {
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		return false, "bwrap not found in PATH"
	}

	ctx, cancel := context.WithTimeout(context.Background(), bwrapOverlayProbeTimeout)
	defer cancel()

	helpCmd := exec.CommandContext(ctx, bwrapPath, "--help")
	helpOut, helpErr := helpCmd.CombinedOutput()
	if helpErr != nil && len(helpOut) == 0 {
		return false, fmt.Sprintf("bwrap --help failed: %v", helpErr)
	}
	helpText := string(helpOut)
	if !strings.Contains(helpText, "--overlay-src") || !strings.Contains(helpText, "--overlay") {
		return false, "bwrap binary does not support --overlay-src/--overlay (requires bwrap >= 0.8.0)"
	}

	probeBase := filepath.Join(sandboxRoot, ".probe", "overlay")
	lowerDir := filepath.Join(probeBase, "lower")
	upperDir := filepath.Join(probeBase, "upper")
	workDir := filepath.Join(probeBase, "work")
	for _, dir := range []string{lowerDir, upperDir, workDir} {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return false, fmt.Sprintf("create overlay probe dir: %v", mkErr)
		}
	}
	defer func() { _ = os.RemoveAll(probeBase) }()

	if wErr := os.WriteFile(filepath.Join(lowerDir, "probe.txt"), []byte("ok\n"), 0o600); wErr != nil {
		return false, fmt.Sprintf("write overlay probe file: %v", wErr)
	}

	trueBin := "/usr/bin/true"
	if _, statErr := os.Stat(trueBin); statErr != nil {
		trueBin = "/bin/true"
	}

	probeArgs := []string{
		"--die-with-parent",
		"--unshare-all",
		"--ro-bind", "/usr", "/usr",
		"--ro-bind-try", "/bin", "/bin",
		"--ro-bind-try", "/lib", "/lib",
		"--ro-bind-try", "/lib64", "/lib64",
		"--overlay-src", lowerDir,
		"--overlay", upperDir, workDir, "/mnt",
		"--", trueBin,
	}
	var stderr bytes.Buffer
	probeCmd := exec.CommandContext(ctx, bwrapPath, probeArgs...)
	probeCmd.Stderr = &stderr
	if runErr := probeCmd.Run(); runErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = runErr.Error()
		}
		return false, fmt.Sprintf("native kernel overlayfs probe failed (fuse-overlayfs disabled): %s", msg)
	}
	return true, ""
}
