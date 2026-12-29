package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/devenv"
	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

// WiredBridges summarizes which optional host-side bridges are actually wired in the runtime.
type WiredBridges struct {
	HasForker       bool
	HasGitHub       bool
	HasGitLab       bool
	HasInitEnv      bool
	HasRemoteRunner bool
	HasFleetStore   bool
	HasFleetSync    bool
	HasReviews      bool
}

var _ tools.RemoteRunnerBridge = (*remoterun.Store)(nil)

// DefaultWiredBridges returns the bridge capabilities wired by graft-agent run
// so cmdDoctor and runtime construction share a single source of truth.
func DefaultWiredBridges() WiredBridges {
	return WiredBridges{
		HasForker:       true,
		HasGitHub:       true,
		HasGitLab:       true,
		HasInitEnv:      true,
		HasRemoteRunner: true,
		HasFleetStore:   true,
		HasFleetSync:    true,
		HasReviews:      true,
	}
}

// EffectiveCapabilities intersects requested AgentCapabilities with actually wired bridges
// so graft-agent never falsely advertises unavailable tools to graft-console.
func EffectiveCapabilities(requested protocol.AgentCapabilities, wired WiredBridges) protocol.AgentCapabilities {
	eff := requested
	if !wired.HasForker {
		eff.AllowFork = false
	}
	if !wired.HasGitHub {
		eff.AllowGitHub = false
		eff.AllowGitHubRead = false
		eff.AllowGitHubWrite = false
	}
	if !wired.HasGitLab {
		eff.AllowGitLab = false
		eff.AllowGitLabRead = false
		eff.AllowGitLabWrite = false
	}
	if !wired.HasInitEnv {
		eff.AllowInitEnv = false
	}
	if !wired.HasRemoteRunner {
		eff.AllowSSH = false
		eff.AllowColab = false
	}
	if !wired.HasFleetStore && !wired.HasReviews {
		eff.AllowFleet = false
	}
	return eff
}

// UnwiredCapabilities lists capability keys enabled in config that lack runtime bridges.
func UnwiredCapabilities(requested protocol.AgentCapabilities, wired WiredBridges) []string {
	var missing []string
	if requested.AllowFork && !wired.HasForker {
		missing = append(missing, "allow_fork")
	}
	if (requested.AllowGitHub || requested.AllowGitHubRead || requested.AllowGitHubWrite) && !wired.HasGitHub {
		missing = append(missing, "allow_github")
	}
	if (requested.AllowGitLab || requested.AllowGitLabRead || requested.AllowGitLabWrite) && !wired.HasGitLab {
		missing = append(missing, "allow_gitlab")
	}
	if requested.AllowInitEnv && !wired.HasInitEnv {
		missing = append(missing, "allow_initenv")
	}
	if requested.AllowSSH && !wired.HasRemoteRunner {
		missing = append(missing, "allow_ssh")
	}
	if requested.AllowColab && !wired.HasRemoteRunner {
		missing = append(missing, "allow_colab")
	}
	if requested.AllowFleet && !wired.HasFleetStore && !wired.HasReviews {
		missing = append(missing, "allow_fleet")
	}
	if requested.AllowFleet && requested.AllowGitHub && !wired.HasFleetSync {
		missing = append(missing, "fleet_sync")
	}
	return missing
}

type devenvInitEnvAdapter struct {
	mgr      *devenv.Manager
	registry *workspace.Registry
}

func (a *devenvInitEnvAdapter) InitWorkspaceEnv(ctx context.Context, req tools.InitEnvRequest) (devenv.InitWorkspaceResult, error) {
	if a == nil || a.mgr == nil || a.registry == nil {
		return devenv.InitWorkspaceResult{}, tools.ErrInitEnvUnavailable
	}
	ws, err := a.registry.Get(req.WorkspaceID)
	if err != nil {
		return devenv.InitWorkspaceResult{}, err
	}
	if ws.Immutable || ws.Kind.Normalized() == workspace.KindBaseline {
		return devenv.InitWorkspaceResult{}, tools.ErrInitEnvBaselineImmutable
	}
	return a.mgr.InitWorkspaceEnv(ctx, devenv.InitWorkspaceRequest{
		WorkspaceID:              ws.ID,
		WorkspaceRoot:            ws.Root,
		Profiles:                 req.Profiles,
		BazelVersion:             req.BazelVersion,
		ConfigureBazelRC:         req.ConfigureBazelRC,
		Prewarm:                  req.Prewarm,
		InstallMissingToolchains: req.InstallMissingToolchains,
	})
}

// RuntimeBridges holds persistent local stores and adapters wired into tools.Executor.
type RuntimeBridges struct {
	Forker                   tools.WorkspaceForker
	RemoteRunner             tools.RemoteRunnerBridge
	DevEnv                   tools.DevEnvBridge
	InitEnv                  tools.InitEnvBridge
	WorkdirsBridge           tools.WorkdirBridge
	SandboxBridge            tools.SandboxBridge
	GitLab                   tools.GitHubBridge
	GitHub                   tools.GitHubBridge
	Fleet                    tools.FleetBridge
	Notes                    *workspace.NotesStore
	Reviews                  *workspace.ReviewStore
	MirrorLister             func(ctx context.Context) []string
	Sandbox                  *SandboxLayout
	SandboxManager           *SandboxManager
	Fleets                   *workspace.FleetStore
	GitHosts                 *GitHostStore
	Workdirs                 *WorkdirManager
	forkerLocal              *localWorkspaceForker
	glLocal                  *localGitLabBridge
	closeFn                  func()
	ManagedToolchainProvider func() (bindDirs []string, pathDirs []string)
	ghLocal                  *localGitHubBridge
	AcquireCacheReadLock     func() func()
	HeadSnapshots            *HeadSnapshotStore
	GomodCacheDir            string
	ReadOnlyCaches           []tools.CacheMount
	UnwiredCaps              []string
	StorageCaps              StorageCapabilities
	EffectiveCaps            protocol.AgentCapabilities
	Wired                    WiredBridges
}

// SetDependencyTracker attaches a shared DependencyTracker to local GitHub and GitLab bridges.
func (rb *RuntimeBridges) SetDependencyTracker(dt *DependencyTracker) {
	if rb == nil || dt == nil {
		return
	}
	if rb.ghLocal != nil {
		rb.ghLocal.deps = dt
	}
	if rb.glLocal != nil {
		rb.glLocal.deps = dt
	}
}

// ApplyResourceLimits live-updates workspace/workdir quotas, default TTLs, and auto-GC settings
// across all wired runtime bridges without requiring a process restart.
func (rb *RuntimeBridges) ApplyResourceLimits(res ResourceConfig) {
	if rb == nil {
		return
	}
	norm := normalizeResourcePolicy(res)
	maxWS := norm.EffectiveMaxWorkspaces()
	maxWD := norm.EffectiveMaxWorkdirs()
	wsTTL := norm.EffectiveWorkspaceTTL()
	if rb.forkerLocal != nil {
		rb.forkerLocal.SetLimits(maxWS, wsTTL)
	}
	if rb.ghLocal != nil {
		rb.ghLocal.SetLimits(maxWS, wsTTL)
	}
	if rb.glLocal != nil {
		rb.glLocal.SetLimits(maxWS, wsTTL)
	}
	if rb.Workdirs != nil {
		rb.Workdirs.SetLimits(maxWD, wsTTL)
	}
	if rb.SandboxManager != nil {
		rb.SandboxManager.UpdatePolicy(norm)
	}
}

// Close stops background workers owned by runtime bridges.
func (rb *RuntimeBridges) Close() {
	if rb != nil && rb.closeFn != nil {
		rb.closeFn()
	}
}

type workdirToolsAdapter struct {
	mgr *WorkdirManager
	reg *workspace.Registry
}

func wrapWorkdirToolError(err error) error {
	if err == nil {
		return nil
	}
	var code toolspec.ErrorCode
	switch {
	case errors.Is(err, tools.ErrSessionMismatch):
		code = toolspec.ErrCodeSessionMismatch
	case errors.Is(err, ErrWorkdirNotFound):
		code = toolspec.ErrCodeWorkdirNotFound
	case errors.Is(err, ErrWorktreeNotFound):
		code = tools.ErrCodeWorktreeNotFound
	case errors.Is(err, ErrWorkdirBusy):
		code = toolspec.ErrCodeWorkdirBusy
	case errors.Is(err, ErrWorktreeDirty):
		code = toolspec.ErrCodeWorktreeDirty
	case errors.Is(err, ErrWorkdirQuotaExceeded):
		code = tools.ErrCodeWorkdirQuotaExceeded
	case errors.Is(err, ErrSandboxDiskLow):
		code = toolspec.ErrCodeSandboxDiskLow
	case errors.Is(err, ErrStorageBackendUnavailable):
		code = toolspec.ErrCodeStorageBackendUnavail
	case errors.Is(err, ErrWorkdirInvalid), errors.Is(err, ErrSandboxInvalid):
		code = toolspec.ErrCodeInvalidParams
	default:
		return err
	}
	return &tools.WorkdirToolError{Code: code, Msg: err.Error()}
}

func (a *workdirToolsAdapter) resolveSourceGitDir(sourceWSID, repo, alias string) (string, string, string) {
	resolvedAlias := strings.TrimSpace(alias)
	resolvedRepo := strings.TrimSpace(repo)
	if a == nil || a.reg == nil || strings.TrimSpace(sourceWSID) == "" {
		return "", resolvedRepo, resolvedAlias
	}
	ws, err := a.reg.Get(strings.TrimSpace(sourceWSID))
	if err != nil {
		return "", resolvedRepo, resolvedAlias
	}
	if resolvedRepo == "" {
		resolvedRepo = ws.Repo
	}
	if resolvedAlias == "" {
		resolvedAlias = workspace.PrimaryWorkspaceMountName(ws.Repo)
	}
	return ws.Root, resolvedRepo, resolvedAlias
}

func (a *workdirToolsAdapter) ListOwnedWorkdirs(ctx context.Context, includeStatus bool) (any, error) {
	if a == nil || a.mgr == nil {
		return []WorkdirSummary{}, nil
	}
	owner := tools.SessionOwnerFromContext(ctx)
	all := a.mgr.ListWorkdirs(ctx, includeStatus)
	out := make([]WorkdirSummary, 0, len(all))
	for _, wd := range all {
		if owner.IsEmpty() {
			if a.mgr.IsOwnedWorkdir(wd.ID) {
				continue
			}
		} else if a.mgr.CheckOwner(wd.ID, owner) != nil {
			continue
		}
		out = append(out, wd)
	}
	return out, nil
}

func (a *workdirToolsAdapter) CheckWorkdirAccess(ctx context.Context, workdirID string) error {
	if a == nil || a.mgr == nil {
		return wrapWorkdirToolError(ErrWorkdirNotFound)
	}
	return wrapWorkdirToolError(a.mgr.CheckOwner(workdirID, tools.SessionOwnerFromContext(ctx)))
}

func (a *workdirToolsAdapter) ResolveWorktreeWorkspace(ctx context.Context, id, repoAlias string) (workspace.Workspace, bool, error) {
	if a == nil || a.mgr == nil {
		return workspace.Workspace{}, false, nil
	}
	ws, ok, err := a.mgr.ResolveWorktreeWorkspace(ctx, id, repoAlias)
	if err != nil {
		return workspace.Workspace{}, ok, wrapWorkdirToolError(err)
	}
	return ws, ok, nil
}

func (a *workdirToolsAdapter) ResolveWorkdirSandbox(workdirID, repo string) (tools.WorkdirSandboxSpec, error) {
	if a == nil || a.mgr == nil {
		return tools.WorkdirSandboxSpec{}, wrapWorkdirToolError(ErrWorkdirNotFound)
	}
	entries, tmpDir, err := a.mgr.ResolveWorkdirMounts(workdirID)
	if err != nil {
		return tools.WorkdirSandboxSpec{}, wrapWorkdirToolError(err)
	}
	mounts := make([]tools.WorkdirRepoMount, 0, len(entries))
	for _, entry := range entries {
		mounts = append(mounts, tools.WorkdirRepoMount{
			Alias:           entry.Alias,
			HostRoot:        entry.HostRoot,
			ReadOnly:        entry.ReadOnly,
			OverlayUpperDir: entry.OverlayUpperDir,
			OverlayWorkDir:  entry.OverlayWorkDir,
		})
	}
	return tools.WorkdirSandboxSpec{
		WorkdirID:    workdirID,
		PrimaryAlias: repo,
		TmpDir:       tmpDir,
		Mounts:       mounts,
	}, nil
}

func (a *workdirToolsAdapter) CreateWorkdir(ctx context.Context, req tools.CreateWorkdirInput) (any, error) {
	if a == nil || a.mgr == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	roMounts := make([]RoMountInput, 0, len(req.RoMounts))
	for _, rm := range req.RoMounts {
		srcDir, repo, alias := a.resolveSourceGitDir(rm.SourceWorkspaceID, rm.Repo, rm.Alias)
		roMounts = append(roMounts, RoMountInput{
			Alias:             alias,
			Repo:              repo,
			SourceWorkspaceID: rm.SourceWorkspaceID,
			SourceGitDir:      srcDir,
			SHA:               rm.SHA,
		})
	}
	worktrees := make([]WorktreeInput, 0, len(req.Worktrees))
	for _, wt := range req.Worktrees {
		srcDir, repo, alias := a.resolveSourceGitDir(wt.SourceWorkspaceID, wt.Repo, wt.Alias)
		worktrees = append(worktrees, WorktreeInput{
			Alias:             alias,
			Repo:              repo,
			SourceWorkspaceID: wt.SourceWorkspaceID,
			SourceGitDir:      srcDir,
			SHA:               wt.SHA,
			Branch:            wt.Branch,
			Backend:           StorageBackendKind(strings.TrimSpace(wt.Backend)),
		})
	}
	owner := req.Owner.Normalize()
	if owner.IsEmpty() {
		owner = tools.SessionOwnerFromContext(ctx)
	}
	sessionID := req.SessionID
	if !owner.IsEmpty() {
		sessionID = owner.DisplayID()
	}
	wd, err := a.mgr.CreateWorkdir(ctx, CreateWorkdirRequest{
		Purpose:   req.Purpose,
		Mode:      req.Mode,
		TTL:       req.TTL,
		SessionID: sessionID,
		Owner:     owner,
		Pinned:    req.Pinned,
		RoMounts:  roMounts,
		Worktrees: worktrees,
	})
	if err != nil {
		return nil, wrapWorkdirToolError(err)
	}
	return map[string]any{
		"workdir_id": wd.ID,
		"workdir":    wd,
	}, nil
}

func (a *workdirToolsAdapter) AddWorktree(ctx context.Context, req tools.AddWorktreeInput) (any, error) {
	if a == nil || a.mgr == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	srcDir, repo, alias := a.resolveSourceGitDir(req.Worktree.SourceWorkspaceID, req.Worktree.Repo, req.Worktree.Alias)
	wd, wt, err := a.mgr.AddWorktree(ctx, req.WorkdirID, WorktreeInput{
		Alias:             alias,
		Repo:              repo,
		SourceWorkspaceID: req.Worktree.SourceWorkspaceID,
		SourceGitDir:      srcDir,
		SHA:               req.Worktree.SHA,
		Branch:            req.Worktree.Branch,
		Backend:           StorageBackendKind(strings.TrimSpace(req.Worktree.Backend)),
	})
	if err != nil {
		return nil, wrapWorkdirToolError(err)
	}
	return map[string]any{
		"workdir_id": wd.ID,
		"worktree":   wt,
		"workdir":    wd,
	}, nil
}

func (a *workdirToolsAdapter) RemoveWorktree(ctx context.Context, req tools.RemoveWorktreeInput) (any, error) {
	if a == nil || a.mgr == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	removed, updated, err := a.mgr.RemoveWorktree(ctx, req.WorkdirID, req.AliasOrID, req.Force, req.DeleteBranch, nil)
	if err != nil {
		return nil, wrapWorkdirToolError(err)
	}
	return map[string]any{
		"removed":  true,
		"worktree": removed,
		"workdir":  updated,
	}, nil
}

func (a *workdirToolsAdapter) DeleteWorkdir(ctx context.Context, req tools.DeleteWorkdirInput) (any, error) {
	if a == nil || a.mgr == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	deleted, err := a.mgr.DeleteWorkdir(ctx, req.WorkdirID, req.Force, req.DeleteBranches, nil)
	if err != nil {
		return nil, wrapWorkdirToolError(err)
	}
	return map[string]any{
		"deleted": true,
		"workdir": deleted,
	}, nil
}

func (a *workdirToolsAdapter) PruneWorkdirs(ctx context.Context, req tools.PruneWorkdirsInput) (any, error) {
	if a == nil || a.mgr == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	now := time.Now().UTC()
	callerOwner := tools.SessionOwnerFromContext(ctx)
	switch req.Scope {
	case "clean":
		res, err := a.mgr.RunTieredGC(ctx, now, TieredGCOptions{
			DryRun:      req.DryRun,
			CleanOnly:   true,
			CallerOwner: callerOwner,
		}, nil)
		if err != nil {
			return nil, wrapWorkdirToolError(err)
		}
		return res, nil
	case "all":
		res, err := a.mgr.RunTieredGC(ctx, now, TieredGCOptions{
			DryRun:      req.DryRun,
			CleanOnly:   false,
			CallerOwner: callerOwner,
		}, nil)
		if err != nil {
			return nil, wrapWorkdirToolError(err)
		}
		return res, nil
	default:
		res, err := a.mgr.PruneWorkdirs(ctx, now, PruneWorkdirsOptions{
			ExpiredOnly: req.Scope == "" || req.Scope == "expired",
			MergedOnly:  req.Scope == "merged",
			DryRun:      req.DryRun,
		}, nil)
		if err != nil {
			return nil, wrapWorkdirToolError(err)
		}
		return res, nil
	}
}

// BuildRuntimeBridges constructs all persistent local stores and ready-to-use adapters
// for graft-agent without fabricating stubs for unimplemented external bridges.
func BuildRuntimeBridges(cfg Config, stateDir string, reg *workspace.Registry, logger *slog.Logger) (RuntimeBridges, error) {
	notes, err := workspace.NewNotesStore(filepath.Join(stateDir, "notes"))
	if err != nil {
		return RuntimeBridges{}, fmt.Errorf("agent: open notes store: %w", err)
	}
	fleets, err := workspace.NewFleetStore(filepath.Join(stateDir, "fleets"))
	if err != nil {
		return RuntimeBridges{}, fmt.Errorf("agent: open fleet store: %w", err)
	}
	reviews, err := workspace.NewReviewStore(filepath.Join(stateDir, "reviews"))
	if err != nil {
		return RuntimeBridges{}, fmt.Errorf("agent: open review store: %w", err)
	}
	selfExe, _ := os.Executable()
	devMgr, err := devenv.NewManager(devenv.Config{
		DataDir:             cfg.DataDir,
		UseHostCachePaths:   cfg.AllowUnsandboxed,
		NetBridgeBinary:     selfExe,
		NetBridgePrefixArgs: []string{"_prewarm-netbridge"},
		Logger:              logger,
	})
	if err != nil {
		return RuntimeBridges{}, fmt.Errorf("agent: init devenv manager: %w", err)
	}
	var initEnv tools.InitEnvBridge
	if reg != nil {
		initEnv = &devenvInitEnvAdapter{mgr: devMgr, registry: reg}
	}
	devEnvBridge := newDevEnvBridgeAdapter(devMgr, stateDir, cfg.AllowSystemPkgInstall)
	var sandboxLayout *SandboxLayout
	var headSnapshots *HeadSnapshotStore
	var storageCaps StorageCapabilities
	var workdirs *WorkdirManager
	if cfg.DataDir != "" {
		sandboxLayout, err = EnsureSandboxLayout(cfg.DataDir)
		if err != nil {
			return RuntimeBridges{}, fmt.Errorf("agent: init sandbox layout: %w", err)
		}
		headSnapshots, err = NewHeadSnapshotStore(sandboxLayout)
		if err != nil {
			return RuntimeBridges{}, fmt.Errorf("agent: init head snapshot store: %w", err)
		}
		storageCaps = ProbeStorageCapabilities(sandboxLayout.Root)
		workdirs, err = NewWorkdirManager(sandboxLayout, headSnapshots, storageCaps)
		if err != nil {
			return RuntimeBridges{}, fmt.Errorf("agent: init workdir manager: %w", err)
		}
	}
	var forker *localWorkspaceForker
	var mirrorLister func(ctx context.Context) []string
	if reg != nil && cfg.DataDir != "" {
		forker = newLocalWorkspaceForker(cfg.DataDir, reg)
		mirrorLister = forker.listMirrors
	}
	var gitHosts *GitHostStore
	var ghLocal *localGitHubBridge
	var glLocal *localGitLabBridge
	var ghBridge tools.GitHubBridge
	var glBridge tools.GitHubBridge
	if stateDir != "" {
		gitHosts, err = NewGitHostStore(stateDir)
		if err != nil {
			return RuntimeBridges{}, fmt.Errorf("agent: open git host store: %w", err)
		}
		if reg != nil && cfg.DataDir != "" {
			ghLocal = newLocalGitHubBridge(cfg.DataDir, reg, gitHosts)
			ghLocal.SetSharedMirrorRoots(cfg.SharedMirrorRoots)
			glLocal = newLocalGitLabBridge(cfg.DataDir, reg, gitHosts)
			glLocal.SetSharedMirrorRoots(cfg.SharedMirrorRoots)
			glBridge = glLocal
			ghBridge = newGitMuxBridge(ghLocal, glBridge, gitHosts, reg)
		}
	}
	var fleetBridge *localFleetSyncBridge
	if fleets != nil && reg != nil {
		fleetBridge = newLocalFleetSyncBridge(cfg.DataDir, fleets, reg, ghBridge, ghLocal)
	}
	if forker != nil && ghLocal != nil {
		forker.fetchFn = ghLocal.fetchBaseline
	}
	var sandboxMgr *SandboxManager
	var sandboxBridge tools.SandboxBridge
	if reg != nil || workdirs != nil {
		sandboxMgr = NewSandboxManager(cfg.DataDir, reg, workdirs, sandboxLayout, storageCaps, cfg.Resources, logger)
		sandboxBridge = sandboxMgr
		if ghLocal != nil || glLocal != nil {
			sandboxMgr.SetPRMergedChecker(func(ctx context.Context, ws workspace.Workspace) (bool, error) {
				if strings.HasPrefix(ws.ID, "gl_") && glLocal != nil {
					return glLocal.CheckPRMerged(ctx, ws)
				}
				if ghLocal != nil {
					return ghLocal.CheckPRMerged(ctx, ws)
				}
				if glLocal != nil {
					return glLocal.CheckPRMerged(ctx, ws)
				}
				return false, nil
			})
		}
		if forker != nil {
			forker.SetPreflightGC(sandboxMgr.PreflightGC)
		}
		if ghLocal != nil {
			ghLocal.SetPreflightGC(sandboxMgr.PreflightGC)
			ghLocal.onPRMerged = func(ctx context.Context, workspaceID, repo, branch string, prNumber int) []string {
				return sandboxMgr.CleanupMergedPR(ctx, workspaceID, repo, branch, prNumber)
			}
		}
		if glLocal != nil {
			glLocal.SetPreflightGC(sandboxMgr.PreflightGC)
			glLocal.onPRMerged = func(ctx context.Context, workspaceID, repo, branch string, prNumber int) []string {
				return sandboxMgr.CleanupMergedPR(ctx, workspaceID, repo, branch, prNumber)
			}
		}
	}
	initRes := normalizeResourcePolicy(cfg.Resources)
	if forker != nil {
		forker.SetLimits(initRes.EffectiveMaxWorkspaces(), initRes.EffectiveWorkspaceTTL())
	}
	if ghLocal != nil {
		ghLocal.SetLimits(initRes.EffectiveMaxWorkspaces(), initRes.EffectiveWorkspaceTTL())
	}
	if glLocal != nil {
		glLocal.SetLimits(initRes.EffectiveMaxWorkspaces(), initRes.EffectiveWorkspaceTTL())
	}
	if workdirs != nil {
		workdirs.SetLimits(initRes.EffectiveMaxWorkdirs(), initRes.EffectiveWorkspaceTTL())
	}
	var rrStore *remoterun.Store
	if cfg.DataDir != "" {
		rrStore, err = remoterun.NewStore(remoterun.StoreConfig{
			DataDir:          cfg.DataDir,
			AllowAutoKeyFile: true,
			Logger:           logger,
		})
		if err != nil {
			return RuntimeBridges{}, fmt.Errorf("agent: init remote runner store: %w", err)
		}
	}
	wired := DefaultWiredBridges()
	wired.HasForker = forker != nil
	wired.HasGitHub = ghBridge != nil
	wired.HasGitLab = glBridge != nil
	wired.HasInitEnv = initEnv != nil
	wired.HasRemoteRunner = rrStore != nil
	wired.HasFleetStore = fleets != nil
	wired.HasFleetSync = fleetBridge != nil && ghBridge != nil
	wired.HasReviews = reviews != nil
	var forkerIface tools.WorkspaceForker
	if forker != nil {
		forkerIface = forker
	}
	var fleetIface tools.FleetBridge
	if fleetBridge != nil {
		fleetIface = fleetBridge
	}
	var closeFn func()
	if fleetBridge != nil || rrStore != nil {
		closeFn = func() {
			if fleetBridge != nil {
				fleetBridge.Close()
			}
			if rrStore != nil {
				rrStore.Close()
			}
		}
	}
	var workdirsBridge tools.WorkdirBridge
	if workdirs != nil {
		workdirsBridge = &workdirToolsAdapter{mgr: workdirs, reg: reg}
	}
	gomodCacheDir := devMgr.GomodCacheDir()
	rawCaches := devMgr.SandboxCacheMounts()
	roCaches := make([]tools.CacheMount, 0, len(rawCaches))
	for _, sc := range rawCaches {
		roCaches = append(roCaches, tools.CacheMount{
			HostDir:   sc.HostDir,
			MountPath: sc.MountPath,
			EnvVar:    sc.EnvVar,
		})
	}
	return RuntimeBridges{
		Sandbox:                  sandboxLayout,
		SandboxManager:           sandboxMgr,
		SandboxBridge:            sandboxBridge,
		HeadSnapshots:            headSnapshots,
		StorageCaps:              storageCaps,
		Workdirs:                 workdirs,
		WorkdirsBridge:           workdirsBridge,
		Notes:                    notes,
		Fleets:                   fleets,
		Fleet:                    fleetIface,
		Reviews:                  reviews,
		Forker:                   forkerIface,
		forkerLocal:              forker,
		MirrorLister:             mirrorLister,
		GitHub:                   ghBridge,
		GitLab:                   glBridge,
		GitHosts:                 gitHosts,
		InitEnv:                  initEnv,
		DevEnv:                   devEnvBridge,
		GomodCacheDir:            gomodCacheDir,
		ReadOnlyCaches:           roCaches,
		ManagedToolchainProvider: devMgr.SandboxToolchainDirs,
		AcquireCacheReadLock:     devMgr.AcquireCacheReadLock,
		RemoteRunner:             rrStore,
		Wired:                    wired,
		EffectiveCaps:            EffectiveCapabilities(cfg.Capabilities.AgentCapabilities, wired),
		UnwiredCaps:              UnwiredCapabilities(cfg.Capabilities.AgentCapabilities, wired),
		ghLocal:                  ghLocal,
		glLocal:                  glLocal,
		closeFn:                  closeFn,
	}, nil
}
