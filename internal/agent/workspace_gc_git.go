package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/gitx"
)

func hasInProgressGitOperation(ctx context.Context, root string) bool {
	if strings.TrimSpace(root) == "" {
		return false
	}
	return workspace.GitSubpathExists(ctx, root, "rebase-merge") ||
		workspace.GitSubpathExists(ctx, root, "rebase-apply") ||
		workspace.GitSubpathExists(ctx, root, "MERGE_HEAD") ||
		workspace.GitSubpathExists(ctx, root, "CHERRY_PICK_HEAD") ||
		workspace.GitSubpathExists(ctx, root, "REVERT_HEAD")
}

func (s *SandboxManager) isBranchMergedIntoParent(ctx context.Context, ws workspace.Workspace) bool {
	if s.registry == nil || ws.ParentID == "" || ws.Root == "" {
		return false
	}
	parent, err := s.registry.Get(ws.ParentID)
	if err != nil || parent.Root == "" {
		return false
	}
	// Never classify a workspace with an in-progress rebase, merge, cherry-pick,
	// or revert as merged; e.g. a rebase pauses on a detached HEAD matching the
	// upstream parent commit before replaying local changes.
	if hasInProgressGitOperation(ctx, ws.Root) {
		return false
	}
	// Require HEAD to be attached to a non-protected feature branch. Detached
	// HEAD states or sessions sitting on the parent/default branch (e.g. after
	// fast-forwarding main) must never be treated as merged feature work.
	branchRes, bErr := gitx.Run(ctx, gitx.Options{
		Dir:         ws.Root,
		StdoutLimit: 4096,
		StderrLimit: 4096,
	}, "symbolic-ref", "--quiet", "--short", "HEAD")
	if bErr != nil {
		return false
	}
	if isProtectedBranchName(strings.TrimSpace(branchRes.Stdout), parent.Branch) {
		return false
	}
	headRes, err := gitx.Run(ctx, gitx.Options{
		Dir:         ws.Root,
		StdoutLimit: 4096,
		StderrLimit: 4096,
	}, "rev-parse", "HEAD")
	if err != nil {
		return false
	}
	wsHead := strings.TrimSpace(headRes.Stdout)
	if wsHead == "" || wsHead == ws.BaseSHA {
		// No commits created on the branch yet; do not treat as merged work.
		return false
	}
	_, ancErr := gitx.Run(ctx, gitx.Options{
		Dir:         parent.Root,
		StdoutLimit: 4096,
		StderrLimit: 4096,
	}, "merge-base", "--is-ancestor", wsHead, "HEAD")
	return ancErr == nil
}

func (s *SandboxManager) dryRunCheckWorkspaceDelete(ctx context.Context, ws workspace.Workspace, force, allowMergedUnpushed bool) (int64, string) {
	if ws.Kind.Normalized() != workspace.KindSession || ws.Immutable {
		return 0, "immutable baseline workspace cannot be deleted"
	}
	if s.isRunning(ws.ID) {
		return 0, "workspace has active running tasks"
	}
	if !force && s.registry != nil {
		if refd := s.registry.ReferencedByRoDeps(s.now().UTC()); refd[ws.ID] {
			return 0, "workspace is referenced as ro_dep by another active workspace"
		}
	}
	if !force {
		dirty, unpushed, err := inspectWorkspaceGitState(ctx, ws)
		if err == nil {
			if dirty {
				return 0, "workspace has uncommitted changes (pass force=true to override)"
			}
			if unpushed > 0 && !allowMergedUnpushed {
				return 0, fmt.Sprintf("workspace has %d unpushed commits (pass force=true to override)", unpushed)
			}
		}
	}
	return measureDirBytes(ws.Root), ""
}

func (s *SandboxManager) deleteSessionWorkspace(
	ctx context.Context,
	ws workspace.Workspace,
	force, deleteBranch, allowMergedUnpushed, archiveDirty bool,
) (int64, string, error) {
	if ws.Kind.Normalized() != workspace.KindSession || ws.Immutable {
		return 0, "", fmt.Errorf("%w: baseline workspace %q cannot be deleted", ErrWorkdirInvalid, ws.ID)
	}
	if s.isRunning(ws.ID) {
		return 0, "", fmt.Errorf("%w: workspace %q has active running tasks", ErrWorkdirBusy, ws.ID)
	}

	unlockWS := s.registry.Lock(ws.ID)
	defer unlockWS()

	// Re-check existence and ro_deps protection before mutating disk.
	latest, err := s.registry.GetAny(ws.ID)
	if err != nil {
		return 0, "", err
	}
	ws = latest
	if !force {
		if refd := s.registry.ReferencedByRoDeps(s.now().UTC()); refd[ws.ID] {
			return 0, "", fmt.Errorf("%w: workspace %q is referenced as ro_dep by another active workspace", ErrWorkdirBusy, ws.ID)
		}
	}

	dirty, unpushed, stErr := inspectWorkspaceGitState(ctx, ws)
	if !force && stErr == nil {
		if dirty {
			return 0, "", fmt.Errorf("%w: workspace %q has uncommitted changes (pass force=true to override)", ErrWorktreeDirty, ws.ID)
		}
		if unpushed > 0 && !allowMergedUnpushed {
			return 0, "", fmt.Errorf("%w: workspace %q has %d unpushed commits (pass force=true to override)", ErrWorktreeDirty, ws.ID, unpushed)
		}
	}

	// Verify path containment strictly within <DataDir>/workspaces/ before deleting files.
	wsBase := s.workspacesDir()
	if wsBase == "" || !isStrictSubpath(wsBase, ws.Root) {
		return 0, "", fmt.Errorf("%w: refusing to remove workspace outside managed workspaces directory", ErrWorkdirInvalid)
	}

	reclaimed := measureDirBytes(ws.Root)
	var archivedPatchName string
	if archiveDirty && dirty {
		if p, ok := s.archiveWorkspacePatch(ctx, ws, s.now().UTC()); ok {
			archivedPatchName = filepath.Base(p)
		}
	}

	// If this workspace was materialized as a git worktree linked to a parent baseline,
	// cleanly unregister it from the parent repo first.
	if isGitWorktreeCheckout(ws.Root) && ws.ParentID != "" {
		if parent, pErr := s.registry.GetAny(ws.ParentID); pErr == nil && parent.Root != "" {
			unlockParent := s.registry.Lock(parent.ID)
			_, _ = gitx.Run(ctx, gitx.Options{
				Dir:         parent.Root,
				StdoutLimit: sandboxGitLimitBytes,
				StderrLimit: sandboxGitLimitBytes,
			}, "worktree", "remove", "--force", ws.Root)
			_, _ = gitx.Run(ctx, gitx.Options{
				Dir:         parent.Root,
				StdoutLimit: sandboxGitLimitBytes,
				StderrLimit: sandboxGitLimitBytes,
			}, "worktree", "prune")
			if deleteBranch && ws.Branch != "" && gitx.IsSafeBranchName(ws.Branch) && !isProtectedBranchName(ws.Branch, "") {
				_, _ = gitx.Run(ctx, gitx.Options{
					Dir:         parent.Root,
					StdoutLimit: sandboxGitLimitBytes,
					StderrLimit: sandboxGitLimitBytes,
				}, "branch", "-D", ws.Branch)
			}
			unlockParent()
		}
	}

	_ = makeTreeWritable(ws.Root)
	if err := os.RemoveAll(ws.Root); err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, archivedPatchName, fmt.Errorf("sandbox: remove workspace dir %q: %w", ws.ID, err)
	}

	referenced, delErr := s.registry.DeleteIfUnreferenced(ws.ID, s.now().UTC(), force)
	if delErr != nil && !errors.Is(delErr, workspace.ErrNotFound) {
		return 0, archivedPatchName, delErr
	}
	if referenced && !force {
		return 0, archivedPatchName, fmt.Errorf("%w: workspace %q became referenced as ro_dep", ErrWorkdirBusy, ws.ID)
	}
	return reclaimed, archivedPatchName, nil
}

func (s *SandboxManager) workspacesDir() string {
	if s == nil || s.dataDir == "" {
		return ""
	}
	p := filepath.Join(s.dataDir, "workspaces")
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

func (s *SandboxManager) listOrphanWorkspaceDirs(now time.Time, minAge time.Duration) []string {
	wsBase := s.workspacesDir()
	if wsBase == "" {
		return []string{}
	}
	entries, err := os.ReadDir(wsBase)
	if err != nil {
		return []string{}
	}
	out := make([]string, 0)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, "ws_") && !strings.HasPrefix(name, "gl_") {
			continue
		}
		if s.registry != nil && s.registry.HasEntry(name) {
			continue
		}
		if minAge > 0 {
			info, iErr := entry.Info()
			if iErr != nil || now.Sub(info.ModTime()) < minAge {
				continue
			}
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func (s *SandboxManager) readTrashItems() []SandboxTrashItem {
	if s == nil || s.layout == nil || s.layout.TrashDir == "" {
		return []SandboxTrashItem{}
	}
	entries, err := os.ReadDir(s.layout.TrashDir)
	if err != nil {
		return []SandboxTrashItem{}
	}
	out := make([]SandboxTrashItem, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".patch.gz") {
			continue
		}
		info, iErr := e.Info()
		if iErr != nil {
			continue
		}
		out = append(out, SandboxTrashItem{
			Name:       e.Name(),
			SizeBytes:  info.Size(),
			ModifiedAt: info.ModTime().UTC(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

func (s *SandboxManager) archiveWorkspacePatch(ctx context.Context, ws workspace.Workspace, now time.Time) (string, bool) {
	if s.layout == nil || s.layout.TrashDir == "" || ws.Root == "" {
		return "", false
	}
	diffRes, err := gitx.Run(ctx, gitx.Options{
		Dir:         ws.Root,
		StdoutLimit: 8 << 20,
		StderrLimit: 64 << 10,
	}, "diff", "--no-ext-diff", "HEAD")
	if err != nil || strings.TrimSpace(diffRes.Stdout) == "" {
		return "", false
	}
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, wErr := gw.Write([]byte(diffRes.Stdout)); wErr != nil {
		_ = gw.Close()
		return "", false
	}
	if cErr := gw.Close(); cErr != nil {
		return "", false
	}
	name := fmt.Sprintf("%s_%d.patch.gz", ws.ID, now.Unix())
	dst := filepath.Join(s.layout.TrashDir, name)
	if wErr := atomicfile.WriteFile0600(dst, gzBuf.Bytes()); wErr != nil {
		return "", false
	}
	return dst, true
}

func inspectWorkspaceGitState(ctx context.Context, ws workspace.Workspace) (dirty bool, unpushed int, err error) {
	if ws.Root == "" {
		return false, 0, os.ErrNotExist
	}
	if _, statErr := os.Stat(ws.Root); statErr != nil {
		return false, 0, statErr
	}
	stRes, stErr := gitx.Run(ctx, gitx.Options{
		Dir:         ws.Root,
		StdoutLimit: sandboxGitLimitBytes,
		StderrLimit: sandboxGitLimitBytes,
	}, "status", "--porcelain")
	if stErr != nil {
		return false, 0, stErr
	}
	if strings.TrimSpace(stRes.Stdout) != "" || hasInProgressGitOperation(ctx, ws.Root) {
		dirty = true
	}
	// Check commits unpushed to upstream if an upstream tracking branch exists.
	upRes, upErr := gitx.Run(ctx, gitx.Options{
		Dir:         ws.Root,
		StdoutLimit: 4096,
		StderrLimit: 4096,
	}, "rev-list", "--count", "@{u}..HEAD")
	if upErr == nil {
		var n int
		if _, scanErr := fmt.Sscanf(strings.TrimSpace(upRes.Stdout), "%d", &n); scanErr == nil && n > 0 {
			unpushed = n
		}
		return dirty, unpushed, nil
	}
	// Fallback when no upstream tracking branch is configured: check commits ahead of BaseSHA.
	if ws.BaseSHA != "" {
		baseRes, bErr := gitx.Run(ctx, gitx.Options{
			Dir:         ws.Root,
			StdoutLimit: 4096,
			StderrLimit: 4096,
		}, "rev-list", "--count", ws.BaseSHA+"..HEAD")
		if bErr == nil {
			var n int
			if _, scanErr := fmt.Sscanf(strings.TrimSpace(baseRes.Stdout), "%d", &n); scanErr == nil && n > 0 {
				unpushed = n
			}
		}
	}
	return dirty, unpushed, nil
}

func normalizeSandboxRepoKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".git")
	s = strings.TrimSuffix(s, "/")
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
		if slash := strings.IndexByte(s, '/'); slash >= 0 {
			s = s[slash+1:]
		}
	}
	return strings.Trim(s, "/")
}

func isGitWorktreeCheckout(root string) bool {
	info, err := os.Lstat(filepath.Join(root, ".git"))
	return err == nil && !info.IsDir()
}

func isStrictSubpath(baseDir, target string) bool {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return false
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil {
		return false
	}
	return rel != "" && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
