// Package sandbox provides the single unified Linux bubblewrap argument builder,
// .git/sensitive-path isolation helpers, and SSRF-filtered prewarm network proxy
// shared by internal/tools and internal/devenv.
package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/dervgen/graft-common/workspace"
)

// BaseOptions configures common Linux bubblewrap namespace and mount isolation flags.
type BaseOptions struct {
	UnshareAll     bool
	UnshareNet     bool
	ClearEnv       bool
	Hostname       string
	TmpfsSizeBytes string
	OmitTmpfsSize  bool
}

// AppendTmpfsArgs appends [--size <sizeBytes>] --tmpfs <target> unless omitSize or sizeBytes == "".
func AppendTmpfsArgs(args []string, sizeBytes, target string, omitSize bool) []string {
	if omitSize || sizeBytes == "" {
		return append(args, "--tmpfs", target)
	}
	return append(args, "--size", sizeBytes, "--tmpfs", target)
}

// BaseIsolationArgs emits the baseline bubblewrap namespace, capability, /proc, /dev, and /tmp flags.
func BaseIsolationArgs(opts BaseOptions) []string {
	args := []string{"--die-with-parent"}
	if opts.ClearEnv {
		args = append(args, "--clearenv")
	}
	if opts.UnshareAll {
		args = append(args, "--unshare-all")
		if strings.TrimSpace(opts.Hostname) != "" {
			args = append(args, "--hostname", strings.TrimSpace(opts.Hostname))
		}
		args = append(args, "--cap-drop", "ALL", "--new-session")
	} else {
		args = append(args, "--cap-drop", "ALL", "--unshare-pid", "--unshare-ipc", "--unshare-uts")
		if opts.UnshareNet {
			args = append(args, "--unshare-net")
		}
		args = append(args, "--new-session")
	}
	args = append(args, "--proc", "/proc", "--dev", "/dev")
	args = AppendTmpfsArgs(args, opts.TmpfsSizeBytes, "/tmp", opts.OmitTmpfsSize)
	return args
}

func joinSandboxTarget(mountTarget, name string) string {
	if strings.Contains(mountTarget, `\`) {
		return filepath.Join(mountTarget, name)
	}
	return mountTarget + "/" + name
}

// AppendTopLevelGitMask masks top-level .git entries (case-insensitively) under mountTarget.
// Pointer files and symlinks are always masked with /dev/null; directories are masked with
// an isolated empty tmpfs (optionally projecting read-only HEAD and objects/ when enabled).
func AppendTopLevelGitMask(args []string, hostRoot, mountTarget string, readOnly, projectReadOnlyHeadObjects, omitTmpfsSize bool) ([]string, error) {
	if _, statErr := os.Stat(hostRoot); statErr != nil {
		if !readOnly {
			args = append(args, "--ro-bind", "/dev/null", joinSandboxTarget(mountTarget, ".git"))
		}
		return args, nil
	}
	entries, readErr := os.ReadDir(hostRoot)
	if readErr != nil {
		return nil, fmt.Errorf("read root %q for sandbox .git isolation: %w", hostRoot, readErr)
	}
	foundTopGit := false
	for _, entry := range entries {
		if !strings.EqualFold(entry.Name(), ".git") {
			continue
		}
		foundTopGit = true
		entryHostPath := filepath.Join(hostRoot, entry.Name())
		entryTarget := joinSandboxTarget(mountTarget, entry.Name())
		if entry.Type()&os.ModeSymlink != 0 || !entry.IsDir() {
			args = append(args, "--ro-bind", "/dev/null", entryTarget)
			continue
		}
		args = AppendTmpfsArgs(args, "4096", entryTarget, omitTmpfsSize)
		if projectReadOnlyHeadObjects {
			for _, sub := range []string{"HEAD", "objects"} {
				subHost := filepath.Join(entryHostPath, sub)
				info, lErr := os.Lstat(subHost)
				if lErr != nil || info.Mode()&os.ModeSymlink != 0 {
					continue
				}
				args = append(args, "--ro-bind-try", subHost, joinSandboxTarget(entryTarget, sub))
			}
		}
	}
	if !foundTopGit && !readOnly {
		args = AppendTmpfsArgs(args, "4096", joinSandboxTarget(mountTarget, ".git"), omitTmpfsSize)
	}
	return args, nil
}

// CollectSensitiveMasks delegates to workspace.CollectSensitiveBwrapMaskArgsWithOptions
// so both tool execution and devenv prewarm share identical secret/nested-.git/.npmrc masking.
func CollectSensitiveMasks(hostRoot, mountTarget string, readOnly bool, sanitizedTempDir string, omitTmpfsSize bool) ([]string, error) {
	return workspace.CollectSensitiveBwrapMaskArgsWithOptions(hostRoot, mountTarget, readOnly, workspace.BwrapMaskOptions{
		SanitizedTempDir: strings.TrimSpace(sanitizedTempDir),
		OmitTmpfsSize:    omitTmpfsSize,
	})
}

// CreateSanitizedTempDir creates a mode-0700 host temporary directory for safe read-only
// projections (such as token-stripped .npmrc files). Caller must os.RemoveAll on exit.
func CreateSanitizedTempDir() (string, error) {
	dir, err := os.MkdirTemp("", "graft-sandbox-sanitized-*")
	if err != nil {
		return "", err
	}
	_ = os.Chmod(dir, 0o700)
	return dir, nil
}
