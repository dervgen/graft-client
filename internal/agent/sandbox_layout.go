package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dervgen/graft-common/workspace"
)

var (
	gitSHAPattern    = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
	trashNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	// ErrSandboxInvalid indicates a malformed sandbox path or identifier.
	ErrSandboxInvalid = errors.New("sandbox: invalid path or identifier")
)

// SandboxLayout encapsulates the unified RFC-0026 sandbox storage root under <DataDir>/sandbox:
//
//	<DataDir>/sandbox/
//	├── mirrors/    # authoritative bare git mirrors (<slug>.git)
//	├── heads/      # immutable SHA-keyed read-only HEAD snapshots (<alias>/<sha>/)
//	├── workdirs/   # multi-repo isolated session workdirs (wd_<12hex>/)
//	└── trash/      # expired dirty-worktree patch backups (48h retention)
type SandboxLayout struct {
	Root        string
	MirrorsDir  string
	HeadsDir    string
	WorkdirsDir string
	TrashDir    string
}

// EnsureSandboxLayout initializes and validates the unified <dataDir>/sandbox directory tree.
// Every directory is created with 0700 permissions and verified not to be a symlink.
func EnsureSandboxLayout(dataDir string) (*SandboxLayout, error) {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty data directory", ErrSandboxInvalid)
	}
	absDataDir, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("sandbox: resolve data dir: %w", err)
	}
	root := filepath.Join(absDataDir, "sandbox")
	layout := &SandboxLayout{
		Root:        root,
		MirrorsDir:  filepath.Join(root, "mirrors"),
		HeadsDir:    filepath.Join(root, "heads"),
		WorkdirsDir: filepath.Join(root, "workdirs"),
		TrashDir:    filepath.Join(root, "trash"),
	}
	for _, dir := range []string{layout.Root, layout.MirrorsDir, layout.HeadsDir, layout.WorkdirsDir, layout.TrashDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("sandbox: create dir %q: %w", dir, err)
		}
		info, err := os.Lstat(dir)
		if err != nil {
			return nil, fmt.Errorf("sandbox: stat dir %q: %w", dir, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, fmt.Errorf("%w: %q must be a real directory, not a symlink", ErrSandboxInvalid, dir)
		}
	}
	return layout, nil
}

// OpenRoot opens the sandbox root via os.OpenRoot so subpath operations are kernel-jailed.
func (l *SandboxLayout) OpenRoot() (*os.Root, error) {
	if l == nil || l.Root == "" {
		return nil, fmt.Errorf("%w: sandbox layout is nil", ErrSandboxInvalid)
	}
	return os.OpenRoot(l.Root)
}

// ValidateGitSHA ensures sha is a normalized lowercase hexadecimal Git object ID (7..64 hex chars).
func ValidateGitSHA(sha string) error {
	if !gitSHAPattern.MatchString(sha) {
		return fmt.Errorf("%w: invalid git sha %q", ErrSandboxInvalid, sha)
	}
	return nil
}

// MirrorPath returns the validated host path for a bare mirror under sandbox/mirrors/<slug>.git.
func (l *SandboxLayout) MirrorPath(slug string) (string, error) {
	if l == nil || l.MirrorsDir == "" {
		return "", fmt.Errorf("%w: sandbox layout is nil", ErrSandboxInvalid)
	}
	clean := strings.TrimSpace(slug)
	if err := workspace.ValidateRoDepMountName(clean); err != nil {
		return "", fmt.Errorf("%w: invalid mirror slug %q: %w", ErrSandboxInvalid, slug, err)
	}
	return filepath.Join(l.MirrorsDir, clean+".git"), nil
}

// HeadAliasDir returns the validated host directory for a repository's immutable snapshots.
func (l *SandboxLayout) HeadAliasDir(alias string) (string, error) {
	if l == nil || l.HeadsDir == "" {
		return "", fmt.Errorf("%w: sandbox layout is nil", ErrSandboxInvalid)
	}
	clean := strings.TrimSpace(alias)
	if err := workspace.ValidateRoDepMountName(clean); err != nil {
		return "", fmt.Errorf("%w: invalid head alias %q: %w", ErrSandboxInvalid, alias, err)
	}
	return filepath.Join(l.HeadsDir, clean), nil
}

// HeadSnapshotDir returns the validated host path for an immutable SHA-keyed HEAD snapshot.
func (l *SandboxLayout) HeadSnapshotDir(alias, sha string) (string, error) {
	aliasDir, err := l.HeadAliasDir(alias)
	if err != nil {
		return "", err
	}
	normSHA := strings.ToLower(strings.TrimSpace(sha))
	if err := ValidateGitSHA(normSHA); err != nil {
		return "", err
	}
	return filepath.Join(aliasDir, normSHA), nil
}

// WorkdirPath returns the validated host path for a workdir container under sandbox/workdirs/<id>.
func (l *SandboxLayout) WorkdirPath(workdirID string) (string, error) {
	if l == nil || l.WorkdirsDir == "" {
		return "", fmt.Errorf("%w: sandbox layout is nil", ErrSandboxInvalid)
	}
	clean := strings.TrimSpace(workdirID)
	if err := workspace.ValidateID(clean); err != nil {
		return "", fmt.Errorf("%w: invalid workdir id %q: %w", ErrSandboxInvalid, workdirID, err)
	}
	return filepath.Join(l.WorkdirsDir, clean), nil
}

// TrashPath returns a validated host path inside sandbox/trash/<name>.
func (l *SandboxLayout) TrashPath(name string) (string, error) {
	if l == nil || l.TrashDir == "" {
		return "", fmt.Errorf("%w: sandbox layout is nil", ErrSandboxInvalid)
	}
	clean := strings.TrimSpace(name)
	if !trashNamePattern.MatchString(clean) || strings.Contains(clean, "..") {
		return "", fmt.Errorf("%w: invalid trash entry name %q", ErrSandboxInvalid, name)
	}
	return filepath.Join(l.TrashDir, clean), nil
}
