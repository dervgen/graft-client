package workspace

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// MaxSandboxSensitiveMasks bounds the number of bwrap overlay mount masks per workspace.
const MaxSandboxSensitiveMasks = 256

// CollectSensitiveBwrapMaskArgs scans wsRoot via os.OpenRoot and returns bwrap
// mount overlays under mountTarget that mask sensitive files (with /dev/null), sensitive
// directories (with an isolated empty tmpfs), and nested .git metadata (read-only in primary
// workspaces, masked in read-only deps). It fails closed on unreadable paths or when the
// mask cap is exceeded.
func CollectSensitiveBwrapMaskArgs(wsRoot, mountTarget string, readOnly bool) ([]string, error) {
	root, err := os.OpenRoot(wsRoot)
	if err != nil {
		return nil, fmt.Errorf("open workspace root for sandbox secret masking: %w", err)
	}
	defer func() { _ = root.Close() }()

	var maskArgs []string
	count := 0
	walkErr := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			if errors.Is(wErr, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("scan workspace path %q for sandbox secret masking: %w", p, wErr)
		}
		if p == "." {
			return nil
		}
		// Top-level .git (case-insensitive) is isolated by the caller.
		if strings.EqualFold(p, ".git") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		// Never bind-mount symlinks (including symlinked nested .git or sensitive filenames)
		// because bwrap follows symlinks on bind destinations/sources in the mount namespace.
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		// Nested .git directories/files (e.g. subrepo/.git): mask in readOnly deps, read-only in primary.
		if IsGitInternal(p) {
			if count >= MaxSandboxSensitiveMasks {
				return fmt.Errorf("workspace exceeds %d sandbox isolation mount masks", MaxSandboxSensitiveMasks)
			}
			target := mountTarget + "/" + p
			if readOnly {
				if d.IsDir() {
					maskArgs = append(maskArgs, "--size", "4096", "--tmpfs", target)
				} else {
					maskArgs = append(maskArgs, "--ro-bind", "/dev/null", target)
				}
			} else {
				hostPath := filepath.Join(wsRoot, filepath.FromSlash(p))
				maskArgs = append(maskArgs, "--ro-bind", hostPath, target)
			}
			count++
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if IsSensitivePath(p) {
			if count >= MaxSandboxSensitiveMasks {
				return fmt.Errorf("workspace exceeds %d sensitive path masks required for bwrap sandbox", MaxSandboxSensitiveMasks)
			}
			target := mountTarget + "/" + p
			if d.IsDir() {
				maskArgs = append(maskArgs, "--size", "4096", "--tmpfs", target)
				count++
				return fs.SkipDir
			}
			if d.Type().IsRegular() {
				maskArgs = append(maskArgs, "--ro-bind", "/dev/null", target)
				count++
			}
			return nil
		}
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	return maskArgs, nil
}
