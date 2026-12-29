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
	"sync"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
)

const (
	defaultForkTTL      = 24 * time.Hour
	maxForkRoDeps       = 4
	maxForkWorkspaces   = DefaultMaxWorkspaces
	gitOutputLimitBytes = 64 * 1024
)

var _ tools.WorkspaceForker = (*localWorkspaceForker)(nil)

type baselineFetcher func(ctx context.Context, wsID, ref, keyID string, ttl time.Duration) (string, string, workspace.Workspace, error)

type localWorkspaceForker struct {
	registry      *workspace.Registry
	fetchFn       baselineFetcher
	preflightGC   func(ctx context.Context)
	now           func() time.Time
	dataDir       string
	maxWorkspaces int
	defaultTTL    time.Duration
	limitMu       sync.RWMutex
	forkMu        sync.Mutex
}

func newLocalWorkspaceForker(dataDir string, reg *workspace.Registry) *localWorkspaceForker {
	return &localWorkspaceForker{
		dataDir:       strings.TrimSpace(dataDir),
		registry:      reg,
		maxWorkspaces: maxForkWorkspaces,
		defaultTTL:    defaultForkTTL,
		now:           func() time.Time { return time.Now().UTC() },
	}
}

func (f *localWorkspaceForker) SetLimits(maxWorkspaces int, defaultTTL time.Duration) {
	if f == nil {
		return
	}
	f.limitMu.Lock()
	if maxWorkspaces > 0 {
		f.maxWorkspaces = maxWorkspaces
	}
	if defaultTTL > 0 {
		f.defaultTTL = defaultTTL
	}
	f.limitMu.Unlock()
}

func (f *localWorkspaceForker) SetPreflightGC(fn func(ctx context.Context)) {
	if f == nil {
		return
	}
	f.limitMu.Lock()
	f.preflightGC = fn
	f.limitMu.Unlock()
}

func (f *localWorkspaceForker) limitsSnapshot() (int, time.Duration, func(ctx context.Context)) {
	f.limitMu.RLock()
	maxWS := f.maxWorkspaces
	ttl := f.defaultTTL
	gcFn := f.preflightGC
	f.limitMu.RUnlock()
	if maxWS <= 0 {
		maxWS = maxForkWorkspaces
	}
	if ttl <= 0 {
		ttl = defaultForkTTL
	}
	return maxWS, ttl, gcFn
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
		var fallback workspace.Workspace
		hasFallback := false
		foundEligible := false
		for _, ws := range baselines {
			if !strings.EqualFold(ws.Repo, repo) {
				continue
			}
			if !hasFallback {
				fallback = ws
				hasFallback = true
			}
			if ws.Mode.Allows(targetMode) {
				if !foundEligible || ws.SyncedAt.After(src.SyncedAt) {
					src = ws
					foundEligible = true
				}
			}
		}
		if !foundEligible {
			if !hasFallback {
				return workspace.Workspace{}, fmt.Errorf("%w: no baseline registered for repo %q", tools.ErrForkMirrorNotFound, repo)
			}
			src = fallback
		}
	}

	fetchedSHA := ""
	if req.Fetch {
		if f.fetchFn == nil {
			return workspace.Workspace{}, fmt.Errorf("%w: fetch=true requires configured GitHub bridge", tools.ErrGitHubUnavailable)
		}
		_, newSHA, updated, fErr := f.fetchFn(ctx, src.ID, ref, "", defaultForkTTL)
		if fErr != nil {
			return workspace.Workspace{}, fErr
		}
		src = updated
		fetchedSHA = strings.TrimSpace(newSHA)
	}

	if !src.Mode.Allows(targetMode) {
		return workspace.Workspace{}, fmt.Errorf("%w: requested mode %q exceeds source workspace mode %q", tools.ErrForkModeDenied, targetMode, src.Mode)
	}

	// Validate ro_deps before creating any filesystem state.
	roDeps := make([]workspace.RoDepSpec, 0, len(req.RoDeps))
	seenDeps := make(map[string]struct{}, len(req.RoDeps)+1)
	if primaryMount := workspace.PrimaryWorkspaceMountName(src.Repo); primaryMount != "" {
		seenDeps[strings.ToLower(primaryMount)] = struct{}{}
	}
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
			if err := workspace.ValidateRoDepMountName(mountName); err != nil {
				return workspace.Workspace{}, fmt.Errorf("%w: ro_dep %q requires an explicit valid alias", tools.ErrForkInvalid, depID)
			}
		} else if err := workspace.ValidateRoDepMountName(mountName); err != nil {
			return workspace.Workspace{}, fmt.Errorf("%w: invalid ro_dep mount name %q: %w", tools.ErrForkInvalid, mountName, err)
		}
		key := strings.ToLower(mountName)
		if _, dup := seenDeps[key]; dup {
			return workspace.Workspace{}, fmt.Errorf("%w: ro_dep mount name %q collides with existing mount", tools.ErrForkInvalid, mountName)
		}
		seenDeps[key] = struct{}{}
		roDeps = append(roDeps, workspace.RoDepSpec{
			WorkspaceID: depWS.ID,
			MountName:   mountName,
		})
	}

	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return workspace.Workspace{}, err
	}
	wsID := "ws_" + hex.EncodeToString(b)
	wsBase := filepath.Join(f.dataDir, "workspaces")
	if abs, aErr := filepath.Abs(wsBase); aErr == nil {
		wsBase = abs
	}
	if err := os.MkdirAll(wsBase, 0o700); err != nil {
		return workspace.Workspace{}, err
	}
	dstRoot := filepath.Join(wsBase, wsID)
	srcRoot := src.Root
	if abs, aErr := filepath.Abs(srcRoot); aErr == nil {
		srcRoot = abs
	}
	cleanupDir := true
	defer func() {
		if cleanupDir {
			_ = os.RemoveAll(dstRoot)
		}
	}()

	maxWS, forkTTL, preflightGC := f.limitsSnapshot()
	if preflightGC != nil {
		_, activeSessions := f.registry.ListBaselines()
		if activeSessions >= (maxWS*4)/5 {
			preflightGC(ctx)
		}
	}

	f.forkMu.Lock()
	defer f.forkMu.Unlock()

	_, activeSessions := f.registry.ListBaselines()
	if activeSessions >= maxWS {
		return workspace.Workspace{}, fmt.Errorf("%w: active session workspace limit (%d) reached; run sandbox_manage(action='cleanup') or increase max_workspaces", tools.ErrForkQuotaExceeded, maxWS)
	}

	unlockSrc := f.registry.Lock(src.ID)
	defer unlockSrc()

	// Confirm source root is a git repository and resolve base commit under source lock (RFC-0041).
	if _, err := gitx.Run(ctx, gitx.Options{
		Dir:         src.Root,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, "rev-parse", "--is-inside-work-tree"); err != nil {
		return workspace.Workspace{}, fmt.Errorf("%w: source workspace %q is not a git repository: %w", tools.ErrForkInvalid, src.ID, err)
	}

	resolveOpts := BaseRefResolveOptions{
		ExplicitRef: ref,
		HintBranch:  src.Branch,
	}
	if req.Fetch && ref == "" && fetchedSHA != "" {
		resolveOpts.ExplicitSHA = fetchedSHA
	}
	resolved, rErr := resolveWorktreeBaseRef(ctx, src.Root, resolveOpts)
	if rErr != nil {
		return workspace.Workspace{}, fmt.Errorf("%w: resolve source base ref: %w", tools.ErrForkInvalid, rErr)
	}
	if req.Fetch && ref == "" && fetchedSHA != "" && src.Branch != "" && src.Branch != "HEAD" {
		resolved.Ref = "origin/" + src.Branch
		resolved.FullRef = "refs/remotes/origin/" + src.Branch
		resolved.Source = workspace.BaseRefSourceRemoteHead
	}
	checkoutRef := resolved.SHA

	rollbackWorktree := func() {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_, _ = gitx.Run(cleanCtx, gitx.Options{
			Dir:         src.Root,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "worktree", "remove", "--force", dstRoot)
		_, _ = gitx.Run(cleanCtx, gitx.Options{
			Dir:         src.Root,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "worktree", "prune")
	}

	if targetMode == workspace.ModeRead {
		if _, err := gitx.Run(ctx, gitx.Options{
			Dir:         src.Root,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "worktree", "add", "--detach", dstRoot, checkoutRef); err != nil {
			rollbackWorktree()
			return workspace.Workspace{}, fmt.Errorf("%w: git worktree add failed: %w", tools.ErrForkInvalid, err)
		}
	} else {
		// Isolate writable forks via --local --no-hardlinks so edits never leak into source.
		// Run with Dir=wsBase so a deleted inherited process cwd never breaks git clone helpers.
		cloneOpts := gitx.Options{
			AllowLocalFileProtocol: true,
			StdoutLimit:            gitOutputLimitBytes,
			StderrLimit:            gitOutputLimitBytes,
		}
		if filepath.IsAbs(wsBase) && filepath.IsAbs(srcRoot) {
			cloneOpts.Dir = wsBase
		}
		if _, err := gitx.Run(ctx, cloneOpts, "clone", "--local", "--no-hardlinks", srcRoot, dstRoot); err != nil {
			return workspace.Workspace{}, fmt.Errorf("%w: git clone --local failed: %w", tools.ErrForkInvalid, err)
		}
		if err := ensureLocalCommitReachable(ctx, srcRoot, dstRoot, resolved); err != nil {
			return workspace.Workspace{}, fmt.Errorf("%w: %w", tools.ErrForkInvalid, err)
		}
		cloneHEAD := ""
		if hRes, hErr := gitx.Run(ctx, gitx.Options{
			Dir:         dstRoot,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "rev-parse", "HEAD"); hErr == nil {
			cloneHEAD = strings.TrimSpace(hRes.Stdout)
		}
		if checkoutRef != "" && (ref != "" || checkoutRef != cloneHEAD) {
			if _, err := gitx.Run(ctx, gitx.Options{
				Dir:         dstRoot,
				StdoutLimit: gitOutputLimitBytes,
				StderrLimit: gitOutputLimitBytes,
			}, "checkout", "--detach", checkoutRef); err != nil {
				return workspace.Workspace{}, fmt.Errorf("%w: git checkout %q failed: %w", tools.ErrForkInvalid, checkoutRef, err)
			}
		}
	}

	baseSHA := ""
	if sRes, sErr := gitx.Run(ctx, gitx.Options{
		Dir:         dstRoot,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, "rev-parse", "HEAD"); sErr == nil {
		baseSHA = strings.TrimSpace(sRes.Stdout)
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
	if branch == "" && ref == "" {
		if hint := resolved.BranchHint(); hint != "" {
			branch = hint
		} else {
			branch = src.Branch
		}
	}

	now := f.now()
	ws := workspace.Workspace{
		ID:            wsID,
		ParentID:      src.ID,
		Repo:          src.Repo,
		RepoURL:       src.RepoURL,
		BoundKeyID:    src.BoundKeyID,
		Branch:        branch,
		BaseSHA:       baseSHA,
		BaseRef:       resolved.Ref,
		BaseRefSource: resolved.Source,
		Root:          dstRoot,
		Mode:          targetMode,
		Kind:          workspace.KindSession,
		Purpose:       workspace.SanitizePurpose(req.Purpose),
		RoDeps:        roDeps,
		CreatedAt:     now,
		LastUsedAt:    now,
		ExpiresAt:     now.Add(forkTTL),
	}
	if err := f.registry.RegisterCheckedRoDeps(ws); err != nil {
		if targetMode == workspace.ModeRead {
			rollbackWorktree()
		}
		return workspace.Workspace{}, err
	}
	cleanupDir = false
	return ws, nil
}
