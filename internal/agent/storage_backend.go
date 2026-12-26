package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dervgen/solum/core/gitx"
)

// StorageBackendKind identifies the host-side isolation/materialization strategy
// backing a writable worktree inside a Workdir (RFC-0026).
type StorageBackendKind string

// Storage backend kinds supported by the local workspace provisioner.
const (
	StorageBackendAuto          StorageBackendKind = "auto"
	StorageBackendGitWorktree   StorageBackendKind = "git_worktree"
	StorageBackendReflinkShared StorageBackendKind = "reflink_shared"
	StorageBackendBwrapOverlay  StorageBackendKind = "bwrap_overlay"
	StorageBackendSharedClone   StorageBackendKind = "shared_clone"
)

// ValidConcrete reports whether k is a concrete (non-auto) storage backend kind.
func (k StorageBackendKind) ValidConcrete() bool {
	switch k {
	case StorageBackendGitWorktree, StorageBackendReflinkShared, StorageBackendBwrapOverlay, StorageBackendSharedClone:
		return true
	default:
		return false
	}
}

// ParseStorageBackendKind parses a backend name (defaulting empty to StorageBackendAuto).
func ParseStorageBackendKind(raw string) (StorageBackendKind, error) {
	norm := StorageBackendKind(strings.ToLower(strings.TrimSpace(raw)))
	if norm == "" || norm == StorageBackendAuto {
		return StorageBackendAuto, nil
	}
	if !norm.ValidConcrete() {
		return "", fmt.Errorf("%w: unsupported storage backend %q", ErrWorkdirInvalid, raw)
	}
	return norm, nil
}

// StorageCapabilities summarizes host filesystem and sandbox storage capabilities
// discovered at startup (RFC-0026).
type StorageCapabilities struct {
	ReflinkError          string             `json:"reflink_error,omitempty"`
	BwrapOverlayError     string             `json:"bwrap_overlay_error,omitempty"`
	DefaultBackend        StorageBackendKind `json:"default_backend"`
	ProbeDurationMS       int64              `json:"probe_duration_ms"`
	ReflinkSupported      bool               `json:"reflink_supported"`
	BwrapOverlaySupported bool               `json:"bwrap_overlay_supported"`
}

// ProbeStorageCapabilities probes the sandbox filesystem for zero-copy reflink support
// (Linux FICLONE on XFS/Btrfs or macOS APFS clonefile) and chooses the optimal default backend.
func ProbeStorageCapabilities(sandboxRoot string) StorageCapabilities {
	start := time.Now()
	caps := StorageCapabilities{
		DefaultBackend: StorageBackendGitWorktree,
	}
	if strings.TrimSpace(sandboxRoot) == "" {
		caps.ReflinkError = "empty sandbox root"
		caps.ProbeDurationMS = time.Since(start).Milliseconds()
		return caps
	}
	probeDir := filepath.Join(sandboxRoot, ".probe")
	if err := os.MkdirAll(probeDir, 0o700); err != nil {
		caps.ReflinkError = err.Error()
		caps.ProbeDurationMS = time.Since(start).Milliseconds()
		return caps
	}
	defer func() { _ = os.RemoveAll(probeDir) }()

	src := filepath.Join(probeDir, "src.bin")
	dst := filepath.Join(probeDir, "dst.bin")
	if err := os.WriteFile(src, make([]byte, 4096), 0o600); err != nil {
		caps.ReflinkError = err.Error()
		caps.ProbeDurationMS = time.Since(start).Milliseconds()
		return caps
	}
	if err := cloneFileReflink(src, dst, 0o600); err != nil {
		caps.ReflinkSupported = false
		caps.ReflinkError = err.Error()
	} else {
		caps.ReflinkSupported = true
		caps.DefaultBackend = StorageBackendReflinkShared
	}
	caps.BwrapOverlaySupported, caps.BwrapOverlayError = probeBwrapOverlay(sandboxRoot)
	caps.ProbeDurationMS = time.Since(start).Milliseconds()
	return caps
}

// WorktreeCreateSpec holds validated parameters for materializing one writable worktree.
type WorktreeCreateSpec struct {
	WorkdirID        string
	WorktreeID       string
	Alias            string
	Repo             string
	SourceGitDir     string
	HeadSnapshotRoot string
	BaseSHA          string
	Branch           string
	DstRoot          string
	OverlayBaseDir   string
}

// WorktreeMaterialized captures the filesystem locations produced by a WorktreeBackend.
type WorktreeMaterialized struct {
	Backend  StorageBackendKind
	Root     string
	UpperDir string
	WorkDir  string
}

// WorktreeGitStatus summarizes dirty files, unpushed commits, and disk usage for a worktree.
type WorktreeGitStatus struct {
	Dirty           bool  `json:"dirty"`
	DirtyFiles      int   `json:"dirty_files"`
	UnpushedCommits int   `json:"unpushed_commits"`
	DiskBytes       int64 `json:"disk_bytes"`
}

// WorktreeBackend abstracts how a writable worktree is materialized, inspected, and removed.
type WorktreeBackend interface {
	Kind() StorageBackendKind
	Create(ctx context.Context, spec WorktreeCreateSpec) (WorktreeMaterialized, error)
	Remove(ctx context.Context, wt ManagedWorktree, deleteBranch bool) error
	Status(ctx context.Context, wt ManagedWorktree) (WorktreeGitStatus, error)
}

func inspectGitWorktreeStatus(ctx context.Context, root string) (WorktreeGitStatus, error) {
	st := WorktreeGitStatus{
		DiskBytes: measureDirBytes(root),
	}
	res, err := gitx.Run(ctx, gitx.Options{
		Dir:         root,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, "status", "--porcelain=v1")
	if err != nil {
		return st, fmt.Errorf("sandbox: git status in %q: %w", root, err)
	}
	for _, line := range strings.Split(strings.TrimRight(res.Stdout, "\n"), "\n") {
		if strings.TrimSpace(line) != "" {
			st.DirtyFiles++
		}
	}
	st.Dirty = st.DirtyFiles > 0

	// Count commits ahead of upstream when an upstream tracking branch exists.
	ahead, aErr := gitx.Run(ctx, gitx.Options{
		Dir:         root,
		StdoutLimit: 4096,
		StderrLimit: 4096,
	}, "rev-list", "--count", "@{u}..HEAD")
	if aErr == nil {
		var n int
		if _, sErr := fmt.Sscanf(strings.TrimSpace(ahead.Stdout), "%d", &n); sErr == nil && n > 0 {
			st.UnpushedCommits = n
		}
	}
	return st, nil
}

// --- Backend 1: git_worktree ---

type gitWorktreeBackend struct{}

func (gitWorktreeBackend) Kind() StorageBackendKind { return StorageBackendGitWorktree }

func (gitWorktreeBackend) Create(ctx context.Context, spec WorktreeCreateSpec) (WorktreeMaterialized, error) {
	if err := os.MkdirAll(filepath.Dir(spec.DstRoot), 0o700); err != nil {
		return WorktreeMaterialized{}, err
	}
	if _, err := gitx.Run(ctx, gitx.Options{
		Dir:         spec.SourceGitDir,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, "worktree", "add", "-b", spec.Branch, spec.DstRoot, spec.BaseSHA); err != nil {
		_ = os.RemoveAll(spec.DstRoot)
		return WorktreeMaterialized{}, fmt.Errorf("sandbox: git worktree add %s: %w", spec.Alias, err)
	}
	return WorktreeMaterialized{
		Backend: StorageBackendGitWorktree,
		Root:    spec.DstRoot,
	}, nil
}

func (gitWorktreeBackend) Remove(ctx context.Context, wt ManagedWorktree, deleteBranch bool) error {
	if wt.SourceGitDir != "" {
		_, _ = gitx.Run(ctx, gitx.Options{
			Dir:         wt.SourceGitDir,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "worktree", "remove", "--force", wt.Root)
		_, _ = gitx.Run(ctx, gitx.Options{
			Dir:         wt.SourceGitDir,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "worktree", "prune")
		if deleteBranch && gitx.IsSafeBranchName(wt.Branch) {
			_, _ = gitx.Run(ctx, gitx.Options{
				Dir:         wt.SourceGitDir,
				StdoutLimit: gitOutputLimitBytes,
				StderrLimit: gitOutputLimitBytes,
			}, "branch", "-D", wt.Branch)
		}
	}
	_ = makeTreeWritable(wt.Root)
	if err := os.RemoveAll(wt.Root); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("sandbox: remove worktree dir %q: %w", wt.Root, err)
	}
	return nil
}

func (gitWorktreeBackend) Status(ctx context.Context, wt ManagedWorktree) (WorktreeGitStatus, error) {
	return inspectGitWorktreeStatus(ctx, wt.Root)
}

// --- Backend 2: reflink_shared ---

type reflinkSharedBackend struct{}

func (reflinkSharedBackend) Kind() StorageBackendKind { return StorageBackendReflinkShared }

func (reflinkSharedBackend) Create(ctx context.Context, spec WorktreeCreateSpec) (WorktreeMaterialized, error) {
	if spec.HeadSnapshotRoot == "" {
		return WorktreeMaterialized{}, fmt.Errorf("%w: reflink_shared requires an immutable head snapshot", ErrStorageBackendUnavailable)
	}
	if err := os.MkdirAll(spec.DstRoot, 0o700); err != nil {
		return WorktreeMaterialized{}, err
	}
	cleanup := func() {
		_ = makeTreeWritable(spec.DstRoot)
		_ = os.RemoveAll(spec.DstRoot)
	}

	// RFC-0026 three-step reflink materialization:
	// 1. Initialize an independent .git dir pointing objects/info/alternates to the bare mirror
	//    (or snapshot .git/objects fallback) with core.hooksPath=/dev/null.
	if _, err := gitx.Run(ctx, gitx.Options{
		Dir:         spec.DstRoot,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, "init", "--quiet"); err != nil {
		cleanup()
		return WorktreeMaterialized{}, fmt.Errorf("sandbox: reflink git init %s: %w", spec.Alias, err)
	}
	altObjects := ""
	if strings.TrimSpace(spec.SourceGitDir) != "" {
		if absSrc, err := filepath.Abs(spec.SourceGitDir); err == nil {
			cand := filepath.Join(absSrc, "objects")
			if st, statErr := os.Stat(cand); statErr == nil && st.IsDir() {
				altObjects = cand
			}
		}
	}
	if altObjects == "" {
		cand := filepath.Join(spec.HeadSnapshotRoot, ".git", "objects")
		if st, statErr := os.Stat(cand); statErr == nil && st.IsDir() {
			if absCand, err := filepath.Abs(cand); err == nil {
				altObjects = absCand
			}
		}
	}
	if altObjects != "" {
		altFile := filepath.Join(spec.DstRoot, ".git", "objects", "info", "alternates")
		if err := os.MkdirAll(filepath.Dir(altFile), 0o700); err != nil {
			cleanup()
			return WorktreeMaterialized{}, fmt.Errorf("sandbox: reflink alternates dir %s: %w", spec.Alias, err)
		}
		if err := os.WriteFile(altFile, []byte(altObjects+"\n"), 0o600); err != nil {
			cleanup()
			return WorktreeMaterialized{}, fmt.Errorf("sandbox: reflink write alternates %s: %w", spec.Alias, err)
		}
	}
	_, _ = gitx.Run(ctx, gitx.Options{
		Dir:         spec.DstRoot,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, "config", "core.hooksPath", "/dev/null")

	// 2. Reflink-copy the immutable HEAD snapshot working tree while excluding .git.
	if err := copyTreeReflinkSkipGit(spec.HeadSnapshotRoot, spec.DstRoot); err != nil {
		cleanup()
		return WorktreeMaterialized{}, fmt.Errorf("%w: reflink clone %s: %w", ErrStorageBackendUnavailable, spec.Alias, err)
	}
	if err := makeTreeWritable(spec.DstRoot); err != nil {
		cleanup()
		return WorktreeMaterialized{}, err
	}

	// 3. Point HEAD at spec.Branch/spec.BaseSHA and align index via git read-tree + update-index.
	if strings.TrimSpace(spec.BaseSHA) != "" {
		if spec.Branch != "" && gitx.IsSafeBranchName(spec.Branch) {
			if _, err := gitx.Run(ctx, gitx.Options{
				Dir:         spec.DstRoot,
				StdoutLimit: gitOutputLimitBytes,
				StderrLimit: gitOutputLimitBytes,
			}, "branch", "-f", spec.Branch, spec.BaseSHA); err != nil {
				cleanup()
				return WorktreeMaterialized{}, fmt.Errorf("sandbox: reflink create branch %s: %w", spec.Branch, err)
			}
			if _, err := gitx.Run(ctx, gitx.Options{
				Dir:         spec.DstRoot,
				StdoutLimit: gitOutputLimitBytes,
				StderrLimit: gitOutputLimitBytes,
			}, "symbolic-ref", "HEAD", "refs/heads/"+spec.Branch); err != nil {
				cleanup()
				return WorktreeMaterialized{}, fmt.Errorf("sandbox: reflink point HEAD %s: %w", spec.Branch, err)
			}
		}
		if _, err := gitx.Run(ctx, gitx.Options{
			Dir:         spec.DstRoot,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "read-tree", spec.BaseSHA); err != nil {
			cleanup()
			return WorktreeMaterialized{}, fmt.Errorf("sandbox: reflink read-tree %s: %w", spec.Alias, err)
		}
		_, _ = gitx.Run(ctx, gitx.Options{
			Dir:         spec.DstRoot,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "update-index", "--refresh")
	}
	return WorktreeMaterialized{
		Backend: StorageBackendReflinkShared,
		Root:    spec.DstRoot,
	}, nil
}

func (reflinkSharedBackend) Remove(_ context.Context, wt ManagedWorktree, _ bool) error {
	_ = makeTreeWritable(wt.Root)
	if err := os.RemoveAll(wt.Root); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("sandbox: remove reflink worktree %q: %w", wt.Root, err)
	}
	return nil
}

func (reflinkSharedBackend) Status(ctx context.Context, wt ManagedWorktree) (WorktreeGitStatus, error) {
	return inspectGitWorktreeStatus(ctx, wt.Root)
}

func copyTreeReflinkSkipGit(srcRoot, dstRoot string) error {
	return filepath.WalkDir(srcRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcRoot, path)
		if err != nil {
			return err
		}
		if rel == ".git" || strings.HasPrefix(rel, ".git"+string(filepath.Separator)) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		target := dstRoot
		if rel != "." {
			target = filepath.Join(dstRoot, rel)
		}
		if d.Type()&os.ModeSymlink != 0 {
			linkTarget, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(linkTarget, target) //nolint:gosec // preserves symlink inside agent-owned workspace copy
		}
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode().Perm() | 0o200
		return cloneFileReflink(path, target, mode)
	})
}

// --- Backend 3: shared_clone ---

type sharedCloneBackend struct{}

func (sharedCloneBackend) Kind() StorageBackendKind { return StorageBackendSharedClone }

func (sharedCloneBackend) Create(ctx context.Context, spec WorktreeCreateSpec) (WorktreeMaterialized, error) {
	if err := os.MkdirAll(filepath.Dir(spec.DstRoot), 0o700); err != nil {
		return WorktreeMaterialized{}, err
	}
	absSrc, err := filepath.Abs(spec.SourceGitDir)
	if err != nil {
		return WorktreeMaterialized{}, fmt.Errorf("sandbox: resolve source git dir %s: %w", spec.Alias, err)
	}
	if st, statErr := os.Stat(absSrc); statErr != nil || !st.IsDir() {
		return WorktreeMaterialized{}, fmt.Errorf("sandbox: source git dir not found %s: %q", spec.Alias, spec.SourceGitDir)
	}
	if _, err := gitx.Run(ctx, gitx.Options{
		AllowLocalFileProtocol: true,
		StdoutLimit:            gitOutputLimitBytes,
		StderrLimit:            gitOutputLimitBytes,
	}, "clone", "--shared", "--no-checkout", "--quiet", "--", absSrc, spec.DstRoot); err != nil {
		_ = os.RemoveAll(spec.DstRoot)
		return WorktreeMaterialized{}, fmt.Errorf("sandbox: shared clone %s: %w", spec.Alias, err)
	}
	if _, err := gitx.Run(ctx, gitx.Options{
		Dir:         spec.DstRoot,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, "checkout", "-b", spec.Branch, spec.BaseSHA); err != nil {
		_ = os.RemoveAll(spec.DstRoot)
		return WorktreeMaterialized{}, fmt.Errorf("sandbox: shared clone checkout %s: %w", spec.Alias, err)
	}
	return WorktreeMaterialized{
		Backend: StorageBackendSharedClone,
		Root:    spec.DstRoot,
	}, nil
}

func (sharedCloneBackend) Remove(_ context.Context, wt ManagedWorktree, _ bool) error {
	_ = makeTreeWritable(wt.Root)
	if err := os.RemoveAll(wt.Root); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("sandbox: remove shared_clone worktree %q: %w", wt.Root, err)
	}
	return nil
}

func (sharedCloneBackend) Status(ctx context.Context, wt ManagedWorktree) (WorktreeGitStatus, error) {
	return inspectGitWorktreeStatus(ctx, wt.Root)
}

// --- Backend 4: bwrap_overlay (Linux kernel >= 5.11 native unprivileged OverlayFS) ---

type bwrapOverlayBackend struct{}

func (bwrapOverlayBackend) Kind() StorageBackendKind { return StorageBackendBwrapOverlay }

func (bwrapOverlayBackend) Create(_ context.Context, spec WorktreeCreateSpec) (WorktreeMaterialized, error) {
	if strings.TrimSpace(spec.HeadSnapshotRoot) == "" {
		return WorktreeMaterialized{}, fmt.Errorf("%w: bwrap_overlay requires an immutable head snapshot lowerdir", ErrStorageBackendUnavailable)
	}
	baseDir := strings.TrimSpace(spec.OverlayBaseDir)
	if baseDir == "" {
		baseDir = filepath.Join(filepath.Dir(spec.DstRoot), "overlay", spec.Alias)
	}
	upperDir := filepath.Join(baseDir, "upper")
	workDir := filepath.Join(baseDir, "work")
	for _, dir := range []string{upperDir, workDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			_ = os.RemoveAll(baseDir)
			return WorktreeMaterialized{}, fmt.Errorf("sandbox: prepare bwrap_overlay dir %q: %w", dir, err)
		}
	}
	return WorktreeMaterialized{
		Backend:  StorageBackendBwrapOverlay,
		Root:     spec.HeadSnapshotRoot,
		UpperDir: upperDir,
		WorkDir:  workDir,
	}, nil
}

func (bwrapOverlayBackend) Remove(_ context.Context, wt ManagedWorktree, _ bool) error {
	// Never touch wt.Root (shared immutable HEAD snapshot lowerdir); only remove upper/work dirs.
	for _, dir := range []string{wt.UpperDir, wt.WorkDir} {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		_ = makeTreeWritable(dir)
		if err := os.RemoveAll(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("sandbox: remove bwrap_overlay layer %q: %w", dir, err)
		}
	}
	if strings.TrimSpace(wt.UpperDir) != "" {
		parent := filepath.Dir(wt.UpperDir)
		_ = os.Remove(parent)
	}
	return nil
}

func (bwrapOverlayBackend) Status(_ context.Context, wt ManagedWorktree) (WorktreeGitStatus, error) {
	st := WorktreeGitStatus{}
	if strings.TrimSpace(wt.UpperDir) == "" {
		return st, nil
	}
	st.DiskBytes = measureDirBytes(wt.UpperDir)
	_ = filepath.WalkDir(wt.UpperDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || path == wt.UpperDir || d.IsDir() {
			return nil //nolint:nilerr // best-effort dirty file count skips unreadable entries
		}
		st.DirtyFiles++
		return nil
	})
	st.Dirty = st.DirtyFiles > 0
	return st, nil
}
