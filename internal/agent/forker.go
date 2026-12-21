package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/gitx"
	"github.com/dervgen/graft-common/workspace"
)

const (
	defaultForkTTL      = 24 * time.Hour
	maxForkRoDeps       = 4
	maxForkWorkspaces   = 64
	gitOutputLimitBytes = 64 * 1024
)

var _ tools.WorkspaceForker = (*localWorkspaceForker)(nil)

type localWorkspaceForker struct {
	dataDir  string
	registry *workspace.Registry
	now      func() time.Time
}

func newLocalWorkspaceForker(dataDir string, reg *workspace.Registry) *localWorkspaceForker {
	return &localWorkspaceForker{
		dataDir:  strings.TrimSpace(dataDir),
		registry: reg,
		now:      func() time.Time { return time.Now().UTC() },
	}
}

func (f *localWorkspaceForker) listMirrors(_ context.Context) []string {
	if f == nil || f.registry == nil {
		return nil
	}
	baselines, _ := f.registry.ListBaselines()
	seen := make(map[string]struct{}, len(baselines))
	out := make([]string, 0, len(baselines))
	for _, ws := range baselines {
		if repo := strings.TrimSpace(ws.Repo); repo != "" {
			if _, ok := seen[repo]; !ok {
				seen[repo] = struct{}{}
				out = append(out, repo)
			}
		}
	}
	sort.Strings(out)
	return out
}

func (f *localWorkspaceForker) ForkWorkspace(ctx context.Context, req tools.ForkRequest) (workspace.Workspace, error) {
	if f == nil || f.registry == nil || f.dataDir == "" {
		return workspace.Workspace{}, fmt.Errorf("%w: forker not configured", tools.ErrForkInvalid)
	}
	srcID := strings.TrimSpace(req.SourceWorkspaceID)
	repo := strings.TrimSpace(req.Repo)
	if srcID == "" && repo == "" {
		return workspace.Workspace{}, fmt.Errorf("%w: source_workspace_id or repo is required", tools.ErrForkInvalid)
	}
	ref := strings.TrimSpace(req.Ref)
	if ref != "" && !gitx.IsSafeRef(ref) {
		return workspace.Workspace{}, fmt.Errorf("%w: unsafe git ref %q", tools.ErrForkInvalid, ref)
	}
	if len(req.RoDeps) > maxForkRoDeps {
		return workspace.Workspace{}, fmt.Errorf("%w: at most %d ro_deps allowed", tools.ErrForkInvalid, maxForkRoDeps)
	}

	var src workspace.Workspace
	var err error
	if srcID != "" {
		src, err = f.registry.Get(srcID)
		if err != nil {
			if errors.Is(err, workspace.ErrNotFound) {
				return workspace.Workspace{}, fmt.Errorf("%w: source workspace %q not found", tools.ErrForkMirrorNotFound, srcID)
			}
			return workspace.Workspace{}, fmt.Errorf("%w: %w", tools.ErrForkInvalid, err)
		}
	} else {
		baselines, _ := f.registry.ListBaselines()
		found := false
		for _, ws := range baselines {
			if strings.EqualFold(ws.Repo, repo) {
				src = ws
				found = true
				break
			}
		}
		if !found {
			return workspace.Workspace{}, fmt.Errorf("%w: no baseline registered for repo %q", tools.ErrForkMirrorNotFound, repo)
		}
	}

	targetMode := req.Mode
	if targetMode == "" {
		targetMode = workspace.ModeRead
	}
	if !targetMode.Valid() {
		return workspace.Workspace{}, fmt.Errorf("%w: invalid mode %q", tools.ErrForkInvalid, targetMode)
	}
	if req.CallerMaxMode != "" && !req.CallerMaxMode.Allows(targetMode) {
		return workspace.Workspace{}, fmt.Errorf("%w: requested mode %q exceeds caller ceiling %q", tools.ErrForkModeDenied, targetMode, req.CallerMaxMode)
	}
	if !src.Mode.Allows(targetMode) {
		return workspace.Workspace{}, fmt.Errorf("%w: requested mode %q exceeds source workspace mode %q", tools.ErrForkModeDenied, targetMode, src.Mode)
	}

	_, activeSessions := f.registry.ListBaselines()
	if activeSessions >= maxForkWorkspaces {
		return workspace.Workspace{}, fmt.Errorf("%w: active session workspace limit (%d) reached", tools.ErrForkQuotaExceeded, maxForkWorkspaces)
	}

	// Validate ro_deps before creating any filesystem state.
	roDeps := make([]workspace.RoDepSpec, 0, len(req.RoDeps))
	seenDeps := make(map[string]struct{}, len(req.RoDeps))
	for _, rawDep := range req.RoDeps {
		depSpec := strings.TrimSpace(rawDep)
		if depSpec == "" {
			continue
		}
		depID, alias, hasAlias := strings.Cut(depSpec, ":")
		if !hasAlias {
			depID, alias, hasAlias = strings.Cut(depSpec, "=")
		}
		depID = strings.TrimSpace(depID)
		if depID == src.ID {
			return workspace.Workspace{}, fmt.Errorf("%w: source workspace %q cannot be mounted as ro_dep", tools.ErrForkInvalid, depID)
		}
		depWS, dErr := f.registry.Get(depID)
		if dErr != nil {
			return workspace.Workspace{}, fmt.Errorf("%w: ro_dep %q not found", tools.ErrForkInvalid, depID)
		}
		mountName := strings.TrimSpace(alias)
		if !hasAlias || mountName == "" {
			mountName = filepath.Base(depWS.Root)
		}
		if err := workspace.ValidateRoDepMountName(mountName); err != nil {
			return workspace.Workspace{}, fmt.Errorf("%w: invalid ro_dep mount name %q: %w", tools.ErrForkInvalid, mountName, err)
		}
		if _, dup := seenDeps[mountName]; dup {
			return workspace.Workspace{}, fmt.Errorf("%w: duplicate ro_dep mount name %q", tools.ErrForkInvalid, mountName)
		}
		seenDeps[mountName] = struct{}{}
		roDeps = append(roDeps, workspace.RoDepSpec{
			WorkspaceID: depWS.ID,
			MountName:   mountName,
		})
	}

	// Confirm source root is a git repository.
	if _, err := gitx.Run(ctx, gitx.Options{
		Dir:         src.Root,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, "rev-parse", "--is-inside-work-tree"); err != nil {
		return workspace.Workspace{}, fmt.Errorf("%w: source workspace %q is not a git repository: %w", tools.ErrForkInvalid, src.ID, err)
	}

	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return workspace.Workspace{}, err
	}
	wsID := "ws_" + hex.EncodeToString(b)
	wsBase := filepath.Join(f.dataDir, "workspaces")
	if err := os.MkdirAll(wsBase, 0o700); err != nil {
		return workspace.Workspace{}, err
	}
	dstRoot := filepath.Join(wsBase, wsID)
	cleanupDir := true
	defer func() {
		if cleanupDir {
			_ = os.RemoveAll(dstRoot)
		}
	}()

	checkoutRef := ref
	if checkoutRef == "" {
		res, bErr := gitx.Run(ctx, gitx.Options{
			Dir:         src.Root,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "rev-parse", "HEAD")
		if bErr != nil {
			return workspace.Workspace{}, fmt.Errorf("%w: resolve source HEAD: %w", tools.ErrForkInvalid, bErr)
		}
		checkoutRef = strings.TrimSpace(res.Stdout)
	}

	unlockSrc := f.registry.Lock(src.ID)
	defer unlockSrc()

	if targetMode == workspace.ModeRead {
		if _, err := gitx.Run(ctx, gitx.Options{
			Dir:         src.Root,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "worktree", "add", "--detach", dstRoot, checkoutRef); err != nil {
			return workspace.Workspace{}, fmt.Errorf("%w: git worktree add failed: %w", tools.ErrForkInvalid, err)
		}
	} else {
		// Isolate writable forks via --local --no-hardlinks so edits never leak into source.
		cloneCfg := append(gitx.SafeBaseArgs(), "-c", "protocol.file.allow=always")
		if _, err := gitx.Run(ctx, gitx.Options{
			ConfigArgs:  cloneCfg,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "clone", "--local", "--no-hardlinks", src.Root, dstRoot); err != nil {
			return workspace.Workspace{}, fmt.Errorf("%w: git clone --local failed: %w", tools.ErrForkInvalid, err)
		}
		if ref != "" {
			if _, err := gitx.Run(ctx, gitx.Options{
				Dir:         dstRoot,
				StdoutLimit: gitOutputLimitBytes,
				StderrLimit: gitOutputLimitBytes,
			}, "checkout", "--detach", ref); err != nil {
				return workspace.Workspace{}, fmt.Errorf("%w: git checkout %q failed: %w", tools.ErrForkInvalid, ref, err)
			}
		}
	}

	branch := ""
	if bRes, bErr := gitx.Run(ctx, gitx.Options{
		Dir:         dstRoot,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, "rev-parse", "--abbrev-ref", "HEAD"); bErr == nil {
		bName := strings.TrimSpace(bRes.Stdout)
		if bName != "" && bName != "HEAD" {
			branch = bName
		}
	}
	if branch == "" {
		branch = src.Branch
	}

	now := f.now()
	ws := workspace.Workspace{
		ID:         wsID,
		ParentID:   src.ID,
		Repo:       src.Repo,
		Branch:     branch,
		Root:       dstRoot,
		Mode:       targetMode,
		Kind:       workspace.KindSession,
		Purpose:    workspace.SanitizePurpose(req.Purpose),
		RoDeps:     roDeps,
		CreatedAt:  now,
		LastUsedAt: now,
		ExpiresAt:  now.Add(defaultForkTTL),
	}
	if err := f.registry.RegisterCheckedRoDeps(ws); err != nil {
		if targetMode == workspace.ModeRead {
			_, _ = gitx.Run(ctx, gitx.Options{Dir: src.Root}, "worktree", "remove", "--force", dstRoot)
		}
		return workspace.Workspace{}, err
	}
	cleanupDir = false
	return ws, nil
}
