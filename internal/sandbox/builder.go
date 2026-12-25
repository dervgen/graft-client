// Package sandbox delegates generic Linux bubblewrap isolation and SSRF prewarm
// proxying to github.com/dervgen/solum/sandbox while retaining Graft-specific
// workspace sensitive-path masking and environment variable constants.
package sandbox

import (
	"strings"

	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/sandbox/bwrap"
)

// BaseOptions aliases solum/sandbox/bwrap.BaseOptions.
type BaseOptions = bwrap.BaseOptions

// AppendTmpfsArgs delegates to solum/sandbox/bwrap.AppendTmpfsArgs.
func AppendTmpfsArgs(args []string, sizeBytes, target string, omitSize bool) []string {
	return bwrap.AppendTmpfsArgs(args, sizeBytes, target, omitSize)
}

// BaseIsolationArgs delegates to solum/sandbox/bwrap.BaseIsolationArgs.
func BaseIsolationArgs(opts BaseOptions) []string {
	return bwrap.BaseIsolationArgs(opts)
}

// AppendTopLevelGitMask delegates to solum/sandbox/bwrap.AppendTopLevelGitMask.
func AppendTopLevelGitMask(args []string, hostRoot, mountTarget string, readOnly, projectReadOnlyHeadObjects, omitTmpfsSize bool) ([]string, error) {
	return bwrap.AppendTopLevelGitMask(args, hostRoot, mountTarget, readOnly, projectReadOnlyHeadObjects, omitTmpfsSize)
}

// CollectSensitiveMasks delegates to workspace.CollectSensitiveBwrapMaskArgsWithOptions.
func CollectSensitiveMasks(hostRoot, mountTarget string, readOnly bool, sanitizedTempDir string, omitTmpfsSize bool) ([]string, error) {
	return workspace.CollectSensitiveBwrapMaskArgsWithOptions(hostRoot, mountTarget, readOnly, workspace.BwrapMaskOptions{
		SanitizedTempDir: strings.TrimSpace(sanitizedTempDir),
		OmitTmpfsSize:    omitTmpfsSize,
	})
}

// CreateSanitizedTempDir creates a mode-0700 host temporary directory for safe read-only projections.
func CreateSanitizedTempDir() (string, error) {
	return bwrap.CreateSanitizedTempDir("graft-sandbox-sanitized-")
}
