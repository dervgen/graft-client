package tools

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-common/configspec"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/redact"
)

const (
	defaultListFilesMax       = 200
	hardListFilesMax          = 500
	defaultReadLines          = 250
	hardReadMaxLines          = 500
	hardReadMaxBytes          = 48 * 1024
	maxInspectFileBytes       = 16 * 1024 * 1024
	maxEditableBytes          = 2 * 1024 * 1024
	maxBatchEditFiles         = 8
	defaultSearchMax          = 50
	hardSearchMax             = 100
	maxSearchLineRunes        = 300
	defaultGitLogLimit        = 20
	hardGitLogLimit           = 100
	hardGitDiffBytes          = 48 * 1024
	defaultCmdTimeout         = 60 * time.Second
	hardCmdMaxSeconds         = 300
	defaultExecSlots          = 2
	defaultBaselineStaleAfter = 24 * time.Hour
)

var defaultIgnoredDirs = []string{
	"node_modules",
	"dist",
	"build",
	"target",
	".venv",
	"venv",
	"__pycache__",
	".pytest_cache",
	".ruff_cache",
	".mypy_cache",
	".next",
	".nuxt",
	"coverage",
}

var defaultIgnoredDirNames = func() map[string]bool {
	m := make(map[string]bool, len(defaultIgnoredDirs))
	for _, d := range defaultIgnoredDirs {
		m[d] = true
	}
	return m
}()

// ForkRequest configures creating a conversation-scoped session workspace.
type ForkRequest struct {
	SourceWorkspaceID string
	Repo              string
	Ref               string
	Mode              workspace.PermissionMode
	Purpose           string
	CallerMaxMode     workspace.PermissionMode
	RoDeps            []string
	Fetch             bool
}

// WorkspaceForker creates isolated session workspaces from baselines or bare mirrors.
type WorkspaceForker interface {
	ForkWorkspace(ctx context.Context, req ForkRequest) (workspace.Workspace, error)
}

var (
	// ErrForkInvalid marks malformed or unsatisfiable fork_workspace requests.
	ErrForkInvalid = errors.New("tools: invalid fork request")
	// ErrForkMirrorNotFound marks a fork_workspace call referencing a mirror that does not exist on the host.
	ErrForkMirrorNotFound = errors.New("tools: repository mirror not found")
	// ErrForkModeDenied marks privilege escalation attempts during fork_workspace.
	ErrForkModeDenied = errors.New("tools: fork mode denied")
	// ErrForkQuotaExceeded marks host workspace quota or rate limit exhaustion.
	ErrForkQuotaExceeded = errors.New("tools: fork quota exceeded")
	// ErrForkBusy marks an active async command blocking a source workspace fork.
	ErrForkBusy = errors.New("tools: fork source workspace busy")
)

// ExecutorConfig configures the real tool executor backing MCP tools/call.
type ExecutorConfig struct {
	InitEnv                   InitEnvBridge
	GitHub                    GitHubBridge
	RemoteRunner              RemoteRunnerBridge
	DevEnv                    DevEnvBridge
	Fleet                     FleetBridge
	Forker                    WorkspaceForker
	Workdirs                  WorkdirBridge
	Sandbox                   SandboxBridge
	Actions                   ActionProvider
	Redactor                  *redact.Redactor
	Notes                     *workspace.NotesStore
	OnTaskStateChange         func(taskID, callID, tool, status, detail string)
	LeaseStore                *LeaseStore
	MirrorLister              func(ctx context.Context) []string
	Reviews                   *workspace.ReviewStore
	ManagedToolchainProvider  func() (bindDirs []string, pathDirs []string)
	Fleets                    *workspace.FleetStore
	Logger                    *slog.Logger
	Metrics                   *ExecutorMetrics
	GlobalRulesProvider       func() *GlobalRulesSummary
	Registry                  *workspace.Registry
	AcquireCacheReadLock      func() func()
	Capabilities              toolspec.CapabilityPolicy
	DataDir                   string
	ConsoleBaseURL            string
	GomodCacheDir             string
	SandboxGitProjection      GitProjectionMode
	MaxMode                   workspace.PermissionMode
	ReadOnlyCaches            []CacheMount
	CustomCommands            []CustomCommandSpec
	CommandProfiles           []string
	AllowedCommands           []string
	MaxExecConcurrency        int
	MaxWorkspaceBytes         int64
	BaselineStaleAfter        time.Duration
	TaskRetention             time.Duration
	DefaultCommandWaitSeconds int
	MaxMemoryBytes            int64
	SandboxTmpfsBytes         int64
	UnsafeNoSandbox           bool
	IsLoopbackListen          bool
}

// ImageContent carries a base64-encoded image returned by multimodal MCP tools (e.g. read_file mode='image').
type ImageContent struct {
	MIMEType string
	Data     string
}

// CallResult represents an MCP tool execution output.
// Business and validation errors populate IsError = true so Gemini Web can inspect and recover.
type CallResult struct {
	Text      string
	Images    []ImageContent
	Telemetry toolspec.CallTelemetry
	IsError   bool
}

// Executor runs the 29 graft tools (11 core, 8 GitHub, init_workspace_env, 2 SSH, 4 Colab, and 3 Fleet/Review) against isolated workspaces.
type Executor struct {
	bgCtx              context.Context
	execSem            chan struct{}
	remoteExecSem      chan struct{}
	bgCancel           context.CancelFunc
	tasks              *taskManager
	leases             *LeaseStore
	ruleTracker        *ruleDeliveryTracker
	catalog            []toolspec.ToolSpec
	cfg                ExecutorConfig
	safeGitOutputLimit int
	cfgMu              sync.RWMutex
	closeOnce          sync.Once
}

// NewExecutor constructs an Executor with validated bounds, concurrency semaphore,
// and background task lifecycle management.
func NewExecutor(cfg ExecutorConfig) (*Executor, error) {
	if cfg.Registry == nil {
		return nil, errors.New("tools: registry is required")
	}
	if cfg.Notes == nil {
		var nErr error
		cfg.Notes, nErr = workspace.NewNotesStore("")
		if nErr != nil {
			return nil, nErr
		}
	}
	if cfg.MaxMode == "" {
		cfg.MaxMode = workspace.ModeExec
	}
	if !cfg.MaxMode.Valid() {
		return nil, fmt.Errorf("tools: invalid max mode %q", cfg.MaxMode)
	}
	slots := cfg.MaxExecConcurrency
	if slots <= 0 {
		slots = defaultExecSlots
	}
	if cfg.AllowedCommands == nil {
		cfg.AllowedCommands = DefaultAllowedCommands()
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())
	tm := newTaskManager(cfg.TaskRetention, maxStoredTasks)
	if cfg.OnTaskStateChange != nil {
		tm.SetTaskLifecycleHook(cfg.OnTaskStateChange)
	}
	leases := cfg.LeaseStore
	if leases == nil {
		leases, _ = NewLeaseStore("")
	}
	ruleTracker := newRuleDeliveryTracker()
	cfg.Registry.RegisterEvictHook(func(wsID string) {
		tm.CancelWorkspace(wsID)
		_ = leases.Delete(wsID)
		ruleTracker.evictWorkspace(wsID)
	})
	if cfg.Metrics != nil {
		cfg.Metrics.ExecSlotsLimit.Set(int64(slots))
		cfg.Metrics.ExecSlotsInUse.Set(0)
	}

	remoteSlots := max(4, slots*2)
	return &Executor{
		cfg:           cfg,
		catalog:       toolspec.CatalogWithCapabilityOptions(cfg.Capabilities),
		execSem:       make(chan struct{}, slots),
		remoteExecSem: make(chan struct{}, remoteSlots),
		bgCtx:         bgCtx,
		bgCancel:      bgCancel,
		tasks:         tm,
		leases:        leases,
		ruleTracker:   ruleTracker,
	}, nil
}

// GitHubCapabilities reports resolved read and write GitHub MCP permissions.
func (c ExecutorConfig) GitHubCapabilities() (readAllowed, writeAllowed bool) {
	return c.Capabilities.ResolveGitHub()
}

// Close cancels all running background commands and waits for their cleanup.
func (e *Executor) Close() {
	if e == nil {
		return
	}
	e.closeOnce.Do(func() {
		e.bgCancel()
		if e.tasks != nil {
			e.tasks.CancelAll()
		}
	})
}

// ExecSlots returns the current in-use and maximum concurrent sandbox execution slots.
func (e *Executor) ExecSlots() (inUse, limit int) {
	if e == nil {
		return 0, 0
	}
	return len(e.execSem), cap(e.execSem)
}

// RunningTask returns the active background run_command task ID for wsID, if any.
func (e *Executor) RunningTask(wsID string) string {
	if e == nil || e.tasks == nil {
		return ""
	}
	return e.tasks.RunningForWorkspace(wsID)
}

// RunningTaskIDs returns the sorted IDs of all active background run_command tasks.
func (e *Executor) RunningTaskIDs() []string {
	if e == nil || e.tasks == nil {
		return nil
	}
	return e.tasks.RunningIDs()
}

func (e *Executor) cfgSnapshot() ExecutorConfig {
	e.cfgMu.RLock()
	cp := e.cfg
	cp.AllowedCommands = append([]string(nil), e.cfg.AllowedCommands...)
	cp.CommandProfiles = append([]string(nil), e.cfg.CommandProfiles...)
	cp.CustomCommands = append([]CustomCommandSpec(nil), e.cfg.CustomCommands...)
	e.cfgMu.RUnlock()
	return cp
}

// ApplyRuntimeLimits atomically updates mutable runtime limits, capabilities, timeout,
// and command allowlists during safe daemon hot-reload without restarting the process.
// Pass nil slices to leave allowlists unchanged; explicit empty non-nil slices clear them.
// Pass sandboxTmpfsBytes >= 0 to update SandboxTmpfsBytes (0 = auto); pass < 0 to leave unchanged.
// Changes to MaxExecConcurrency still require a daemon restart.
func (e *Executor) ApplyRuntimeLimits(
	maxMode workspace.PermissionMode,
	maxMemBytes, maxWSBytes, sandboxTmpfsBytes int64,
	defaultTimeoutSec int,
	caps *toolspec.CapabilityPolicy,
	allowedCmds, profiles []string,
	customCmds []CustomCommandSpec,
) {
	if e == nil {
		return
	}
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	if maxMode.Valid() {
		e.cfg.MaxMode = maxMode
	}
	if maxMemBytes > 0 {
		e.cfg.MaxMemoryBytes = maxMemBytes
	}
	if maxWSBytes > 0 {
		e.cfg.MaxWorkspaceBytes = maxWSBytes
	}
	if sandboxTmpfsBytes >= 0 {
		e.cfg.SandboxTmpfsBytes = sandboxTmpfsBytes
	}
	if defaultTimeoutSec > 0 {
		e.cfg.DefaultCommandWaitSeconds = defaultTimeoutSec
	}
	if caps != nil {
		e.cfg.Capabilities = *caps
		e.catalog = toolspec.CatalogWithCapabilityOptions(*caps)
	}
	if allowedCmds != nil {
		e.cfg.AllowedCommands = append([]string(nil), allowedCmds...)
	}
	if profiles != nil {
		e.cfg.CommandProfiles = append([]string(nil), profiles...)
	}
	if customCmds != nil {
		e.cfg.CustomCommands = append([]CustomCommandSpec(nil), customCmds...)
	}
}

// SetTaskLifecycleHook attaches a callback invoked on background task start and exit transitions.
func (e *Executor) SetTaskLifecycleHook(fn func(taskID, callID, tool, status, detail string)) {
	if e == nil || e.tasks == nil {
		return
	}
	e.tasks.SetTaskLifecycleHook(fn)
}

// KillTask sends cancellation to the background task identified by taskID if present.
func (e *Executor) KillTask(taskID string) bool {
	if e == nil || e.tasks == nil {
		return false
	}
	return e.tasks.KillByID(taskID)
}

// Execute dispatches a tool call after checking global, token-scope, and workspace permission ceilings.
func (e *Executor) Execute(ctx context.Context, name string, args map[string]any, callerCeiling workspace.PermissionMode) CallResult {
	finalize := func(res CallResult, snap toolspec.WorkspaceSnapshot) CallResult {
		if res.Telemetry.Workspace.ID == "" && snap.ID != "" {
			res.Telemetry.Workspace = snap
		}
		if res.Telemetry.ErrorCode == "" {
			if res.IsError {
				res.Telemetry.ErrorCode = toolspec.ErrCodeInternal
			} else {
				res.Telemetry.ErrorCode = toolspec.ErrCodeOK
			}
		}
		if res.Telemetry.Outcome == "" {
			res.Telemetry.Outcome = toolspec.OutcomeForErrorCode(res.Telemetry.ErrorCode)
		}
		if e.cfg.Metrics != nil {
			if reason := toolspec.SecurityDenialReason(res.Telemetry.ErrorCode); reason != "" {
				e.cfg.Metrics.SecurityDenialsTotal.Inc(reason)
			}
		}
		return res
	}

	e.cfgMu.RLock()
	catalog := e.catalog
	maxMode := e.cfg.MaxMode
	logger := e.cfg.Logger
	execMetrics := e.cfg.Metrics
	e.cfgMu.RUnlock()
	if repl, legacy := legacyExecReplacement(name); legacy {
		if execMetrics != nil && execMetrics.DeprecatedCompatHitsTotal != nil {
			execMetrics.DeprecatedCompatHitsTotal.Inc("legacy_" + name)
		}
		if logger != nil {
			logger.WarnContext(ctx, "deprecated legacy command alias invoked; migrate to structured execution tools before removal",
				"tool", name,
				"replacement", repl,
				"deprecated_since", "v1.15",
				"removal_version", "v2.0",
			)
		}
		RecordPolicyWarning(ctx, configspec.PolicyWarning{
			Code:        "W_DEPRECATED_LEGACY_EXEC",
			Severity:    "low",
			Category:    "deprecation",
			Message:     fmt.Sprintf("Tool %q is deprecated since v1.15 and scheduled for removal in v2.0.", name),
			Remediation: fmt.Sprintf("Migrate to %s.", repl),
		})
	}
	spec, ok := toolspec.FindSpec(catalog, name)
	if !ok {
		return finalize(errorResultWithCode(toolspec.ErrCodeUnknownTool, "unknown tool %q", name), toolspec.WorkspaceSnapshot{})
	}
	if !callerCeiling.Valid() {
		return finalize(errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: invalid caller permission mode %q", callerCeiling), toolspec.WorkspaceSnapshot{})
	}
	ceiling := workspace.CapMode(maxMode, callerCeiling)
	if !ceiling.Allows(spec.RequiredMode) {
		return finalize(errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: tool %q requires %q mode (server/token ceiling is %q)", name, spec.RequiredMode, ceiling), toolspec.WorkspaceSnapshot{})
	}

	if name == "list_workspaces" {
		return finalize(e.execListWorkspaces(ctx, args), toolspec.WorkspaceSnapshot{})
	}
	if name == "fork_workspace" {
		return finalize(e.augmentEntryAutoContext(ctx, e.execForkWorkspace(ctx, args, ceiling)), toolspec.WorkspaceSnapshot{})
	}
	if name == "github_list_repos" {
		return finalize(e.execGitHubListRepos(ctx, args), toolspec.WorkspaceSnapshot{})
	}
	if name == "github_clone" {
		return finalize(e.augmentEntryAutoContext(ctx, e.execGitHubClone(ctx, args, ceiling)), toolspec.WorkspaceSnapshot{})
	}
	if name == "github_issue" {
		return finalize(e.execGitHubIssue(ctx, args), toolspec.WorkspaceSnapshot{})
	}
	if name == "github_actions" {
		return finalize(e.execGitHubActions(ctx, args, ceiling), toolspec.WorkspaceSnapshot{})
	}
	if name == "github_search" {
		return finalize(e.execGitHubSearch(ctx, args), toolspec.WorkspaceSnapshot{})
	}
	if name == "github_issue_manage" {
		if !ceiling.Allows(workspace.ModeWrite) {
			return finalize(errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: github_issue_manage requires write mode (ceiling is %q)", ceiling), toolspec.WorkspaceSnapshot{})
		}
		return finalize(e.execGitHubIssueManage(ctx, args), toolspec.WorkspaceSnapshot{})
	}
	if name == "github_release" {
		return finalize(e.execGitHubRelease(ctx, args, ceiling), toolspec.WorkspaceSnapshot{})
	}
	if name == "dev_env" {
		return finalize(e.execDevEnv(ctx, args, ceiling), toolspec.WorkspaceSnapshot{})
	}
	if name == "task_status" {
		return finalize(e.execTaskStatus(ctx, args, ceiling), toolspec.WorkspaceSnapshot{})
	}
	if name == "task_cancel" {
		return finalize(e.execTaskCancel(ctx, args, ceiling), toolspec.WorkspaceSnapshot{})
	}
	if name == "ssh_list_targets" {
		return finalize(e.execSSHListTargets(ctx), toolspec.WorkspaceSnapshot{})
	}
	if name == "ssh_run_task" {
		return finalize(e.execSSHRunTask(ctx, args, ceiling), toolspec.WorkspaceSnapshot{})
	}
	if name == "ssh_exec" {
		return finalize(e.execSSHTool(ctx, args, ceiling), toolspec.WorkspaceSnapshot{})
	}
	if name == "colab_list" {
		return finalize(e.execColabList(ctx), toolspec.WorkspaceSnapshot{})
	}
	if name == "colab_apply" {
		return finalize(e.execColabApply(ctx, args, ceiling), toolspec.WorkspaceSnapshot{})
	}
	if name == "colab_run_task" {
		return finalize(e.execColabRunTask(ctx, args, ceiling), toolspec.WorkspaceSnapshot{})
	}
	if name == "colab_exec" {
		return finalize(e.execColabExecTool(ctx, args, ceiling), toolspec.WorkspaceSnapshot{})
	}
	if name == "colab_release" {
		return finalize(e.execColabRelease(ctx, args), toolspec.WorkspaceSnapshot{})
	}
	if name == "fleet_manage" {
		return finalize(e.execFleetManage(ctx, args, ceiling), toolspec.WorkspaceSnapshot{})
	}
	if name == "fleet_inspect" {
		return finalize(e.execFleetInspect(ctx, args), toolspec.WorkspaceSnapshot{})
	}
	if name == "review_ledger" {
		return finalize(e.execReviewLedger(args, ceiling), toolspec.WorkspaceSnapshot{})
	}
	if name == "create_workdir" {
		return finalize(e.execCreateWorkdir(ctx, args, ceiling), toolspec.WorkspaceSnapshot{})
	}
	if name == "add_worktree" {
		return finalize(e.augmentEntryAutoContext(ctx, e.execAddWorktree(ctx, args)), toolspec.WorkspaceSnapshot{})
	}
	if name == "remove_worktree" {
		return finalize(e.execRemoveWorktree(ctx, args), toolspec.WorkspaceSnapshot{})
	}
	if name == "delete_workdir" {
		return finalize(e.execDeleteWorkdir(ctx, args), toolspec.WorkspaceSnapshot{})
	}
	if name == "prune_workdirs" {
		return finalize(e.execPruneWorkdirs(ctx, args), toolspec.WorkspaceSnapshot{})
	}
	if name == "sandbox_manage" {
		return finalize(e.execSandboxManage(ctx, args, ceiling), toolspec.WorkspaceSnapshot{})
	}
	if name == "list_actions" {
		return finalize(e.execListActions(ctx, args), toolspec.WorkspaceSnapshot{})
	}
	if name == "run_action" {
		return finalize(e.execRunAction(ctx, args, ceiling), toolspec.WorkspaceSnapshot{})
	}

	wsID, err := requiredString(args, "workspace_id")
	if err != nil {
		return finalize(errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error()), toolspec.WorkspaceSnapshot{})
	}
	wsFromWorkdir := false
	ws, err := e.cfg.Registry.Get(wsID)
	if err != nil && errors.Is(err, workspace.ErrNotFound) && e.cfg.Workdirs != nil {
		if resolver, ok := e.cfg.Workdirs.(WorkdirWorkspaceResolver); ok {
			repoAlias := strings.TrimSpace(optionalString(args, "repo_alias", ""))
			if repoAlias == "" {
				repoAlias = strings.TrimSpace(optionalString(args, "repo", ""))
			}
			lookupID := wsID
			if wdID := strings.TrimSpace(optionalString(args, "workdir_id", "")); wdID != "" && strings.HasPrefix(wsID, "wd_") {
				lookupID = wdID
			}
			resolvedWS, found, wdErr := resolver.ResolveWorktreeWorkspace(ctx, lookupID, repoAlias)
			if wdErr != nil {
				return finalize(errorResultWithCode(classifyWorkdirToolError(wdErr), "%s", wdErr.Error()), toolspec.WorkspaceSnapshot{ID: wsID})
			}
			if found {
				ws = resolvedWS
				err = nil
				wsFromWorkdir = true
			}
		}
	}
	if err != nil {
		return finalize(errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error()), toolspec.WorkspaceSnapshot{ID: wsID})
	}
	effectiveMode := workspace.CapMode(ceiling, ws.Mode)
	snap := toolspec.WorkspaceSnapshot{
		ID:            ws.ID,
		Repo:          ws.Repo,
		Branch:        ws.Branch,
		BaseSHA:       ws.BaseSHA,
		Mode:          string(ws.Mode),
		EffectiveMode: string(effectiveMode),
	}
	if !effectiveMode.Allows(spec.RequiredMode) {
		return finalize(errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: workspace %q mode %q does not allow %q (%s)", ws.ID, ws.Mode, name, spec.RequiredMode), snap)
	}
	runCmdAction := strings.TrimSpace(optionalString(args, "action", "run"))
	if runCmdAction == "" {
		runCmdAction = "run"
	}
	notesAction := strings.ToLower(strings.TrimSpace(optionalString(args, "action", "get")))
	if notesAction == "" {
		notesAction = "get"
	}
	gitManageAction := strings.ToLower(strings.TrimSpace(optionalString(args, "action", "")))
	immutableMutating := name == "edit_file" ||
		name == "init_workspace_env" ||
		name == "github_submit_pr" ||
		name == "github_merge_pr" ||
		name == "github_rebase" ||
		name == "github_pr_comment" ||
		name == "github_pr_manage" ||
		name == "github_pr_review" ||
		name == "package_publish" ||
		(name == "git_manage" && gitManageAction != "branch_list" && gitManageAction != "stash_list") ||
		name == "run_tests" ||
		name == "run_check" ||
		name == "format_code" ||
		name == "build_project" ||
		name == "run_recipe" ||
		name == "manage_deps" ||
		name == "run_custom" ||
		(name == "run_command" && runCmdAction == "run") ||
		(name == "workspace_notes" && (notesAction == "set" || notesAction == "clear"))
	if isReadOnlyBaseline(ws) && immutableMutating {
		return finalize(errorResultWithCode(toolspec.ErrCodeBaselineImmutable, "workspace %q is an immutable baseline; call fork_workspace(source_workspace_id=%q, purpose=...) to create a conversation-scoped writable worktree first", ws.ID, ws.ID), snap)
	}
	if !wsFromWorkdir && !isReadOnlyBaseline(ws) && immutableMutating && e.leases != nil {
		leaseHandle := optionalString(args, "lease_handle", "")
		if _, leaseErr := e.leases.CheckAccessWithHandle(ws.ID, SessionOwnerFromContext(ctx), leaseHandle); leaseErr != nil {
			return finalize(errorResultWithCode(toolspec.ErrCodeSessionMismatch, "%s", leaseErr.Error()), snap)
		}
	}

	var res CallResult
	switch name {
	case "workspace_context":
		res = e.execWorkspaceContext(ctx, ws, args)
	case "workspace_notes":
		res = e.execWorkspaceNotes(ws, args, ceiling)
	case "list_files":
		res = e.execListFiles(ctx, ws, args)
	case "read_file":
		res = e.execReadFile(ws, args)
	case "search_text":
		res = e.execSearchText(ctx, ws, args)
	case "inspect_file":
		res = e.execInspectFile(ws, args)
	case "git_inspect":
		res = e.execGitInspect(ctx, ws, args)
	case "git_manage":
		res = e.execGitManage(ctx, ws, args)
	case "package_publish":
		res = e.execPackagePublish(ctx, ws, args, ceiling)
	case "edit_file":
		res = e.execEditFileLocked(ctx, ws, args, ceiling)
	case "run_tests":
		res = e.execRunTests(ctx, ws, args, ceiling)
	case "run_check":
		res = e.execRunCheck(ctx, ws, args, ceiling)
	case "format_code":
		res = e.execFormatCode(ctx, ws, args, ceiling)
	case "build_project":
		res = e.execBuildProject(ctx, ws, args, ceiling)
	case "run_recipe":
		res = e.execRunRecipe(ctx, ws, args, ceiling)
	case "manage_deps":
		res = e.execManageDeps(ctx, ws, args, ceiling)
	case "run_custom":
		res = e.execRunCustom(ctx, ws, args, ceiling)
	case "run_command":
		res = e.execRunCommand(ctx, ws, args, ceiling)
	case "github_pr_status":
		res = e.execGitHubPRStatus(ctx, ws, args)
	case "github_submit_pr":
		res = e.execGitHubSubmitPR(ctx, ws, args)
	case "github_merge_pr":
		res = e.execGitHubMergePR(ctx, ws, args)
	case "github_rebase":
		res = e.execGitHubRebase(ctx, ws, args)
	case "github_pr_comment":
		res = e.execGitHubPRComment(ctx, ws, args)
	case "github_pr_manage":
		res = e.execGitHubPRManage(ctx, ws, args)
	case "github_pr_review":
		res = e.execGitHubPRReview(ctx, ws, args)
	case "init_workspace_env":
		res = e.execInitWorkspaceEnv(ctx, ws, args, effectiveMode)
	default:
		res = errorResultWithCode(toolspec.ErrCodeUnknownTool, "unknown tool %q", name)
	}
	if !res.IsError {
		e.cfg.Registry.Touch(ws.ID)
		if shouldAutoAugmentWorkspaceTool(name) {
			res = e.augmentWorkspaceResult(ctx, ws, args, res)
		}
	}
	return finalize(res, snap)
}

func (e *Executor) checkWorkspaceQuota(wsID, wsRoot string, addedBytes int64) (CallResult, bool) {
	if e == nil {
		return CallResult{}, false
	}
	maxBytes := e.cfgSnapshot().MaxWorkspaceBytes
	if maxBytes <= 0 {
		return CallResult{}, false
	}
	cur, err := workspace.DirSizeBytesChecked(wsRoot)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeQuotaExceeded,
			"workspace %q quota audit failed (unreadable path): %v", wsID, err), true
	}
	if cur+addedBytes > maxBytes {
		return errorResultWithCode(toolspec.ErrCodeQuotaExceeded,
			"workspace %q disk usage (%d bytes + %d bytes) exceeds per-workspace quota (%d bytes)",
			wsID, cur, addedBytes, maxBytes), true
	}
	return CallResult{}, false
}

type baselineWorkspaceView struct {
	workspace.Workspace
	AgeHours float64 `json:"age_hours"`
	Stale    bool    `json:"stale,omitempty"`
}

func (e *Executor) baselineStaleAfter() time.Duration {
	if e == nil || e.cfg.BaselineStaleAfter == 0 {
		return defaultBaselineStaleAfter
	}
	if e.cfg.BaselineStaleAfter < 0 {
		return 0
	}
	return e.cfg.BaselineStaleAfter
}

func computeBaselineAge(ws workspace.Workspace, now time.Time, threshold time.Duration) (float64, bool) {
	ref := ws.SyncedAt
	if ref.IsZero() {
		ref = ws.CreatedAt
	}
	if ref.IsZero() {
		return 0, false
	}
	age := now.Sub(ref)
	if age < 0 {
		age = 0
	}
	ageHours := math.Round(age.Hours()*10) / 10
	stale := threshold > 0 && age >= threshold
	return ageHours, stale
}

func (e *Executor) execListWorkspaces(ctx context.Context, args map[string]any) CallResult {
	baselines, sessionCount := e.cfg.Registry.ListBaselines()
	now := time.Now().UTC()
	threshold := e.baselineStaleAfter()
	views := make([]baselineWorkspaceView, 0, len(baselines))
	staleCount := 0
	for _, ws := range baselines {
		ageHours, stale := computeBaselineAge(ws, now, threshold)
		if stale {
			staleCount++
		}
		views = append(views, baselineWorkspaceView{
			Workspace: ws,
			AgeHours:  ageHours,
			Stale:     stale,
		})
	}
	var mirrors []string
	if e.cfg.MirrorLister != nil {
		mirrors = e.cfg.MirrorLister(ctx)
	}
	if mirrors == nil {
		mirrors = []string{}
	}
	ghRead, _ := e.cfg.GitHubCapabilities()
	payload := map[string]any{
		"workspaces":           views,
		"count":                len(views),
		"active_session_count": sessionCount,
		"mirrors":              mirrors,
		"capabilities":         e.cfg.Capabilities.ToMap(),
	}
	wantSandboxStatus := optionalBool(args, "include_sandbox_status", false)
	wantSandboxLimits := optionalBool(args, "include_limits", false)
	if e.cfg.Sandbox != nil {
		if lim := e.cfg.Sandbox.MaxWorkspaces(); lim > 0 {
			payload["workspace_limit"] = lim
		}
		if wantSandboxStatus {
			if st, sErr := e.cfg.Sandbox.Status(ctx); sErr == nil {
				payload["sandbox_status"] = st
			} else {
				payload["sandbox_status_error"] = sErr.Error()
			}
		}
		if wantSandboxLimits {
			if lims, lErr := e.cfg.Sandbox.GetLimits(ctx); lErr == nil {
				payload["sandbox_limits"] = lims
			} else {
				payload["sandbox_limits_error"] = lErr.Error()
			}
		}
	} else {
		if wantSandboxStatus {
			payload["sandbox_status_error"] = "sandbox manager is not configured"
		}
		if wantSandboxLimits {
			payload["sandbox_limits_error"] = "sandbox manager is not configured"
		}
	}
	if optionalBool(args, "include_workdirs", false) && e.cfg.Workdirs != nil {
		if lister, ok := e.cfg.Workdirs.(WorkdirLister); ok {
			if wds, wErr := lister.ListOwnedWorkdirs(ctx, false); wErr == nil {
				payload["workdirs"] = wds
			}
		}
	}
	if staleCount > 0 {
		payload["stale_count"] = staleCount
		payload["stale_hint"] = fmt.Sprintf("%d baseline(s) are older than %s; refresh with fork_workspace(fetch=true) or fleet_manage(action='sync') before cross-repo claims.", staleCount, threshold)
	}
	if len(baselines) == 0 && len(mirrors) == 0 {
		if ghRead {
			payload["hint"] = "No local baselines or mirrors yet. Call github_list_repos to discover accessible owner/repo names, then call github_clone directly (do not guess repo names or ask the user to run graft push)."
		} else {
			payload["hint"] = "No baselines or mirrors exist on the host and github_clone is disabled; ask the operator to clone a baseline in the Web Console or enable GRAFT_ALLOW_MCP_GITHUB=true / GRAFT_ALLOW_MCP_GITHUB_READ=true."
		}
	} else if e.cfg.Capabilities.AllowMCPFork {
		if ghRead {
			payload["hint"] = "Check base_sha and synced_at on baselines above; call fork_workspace(source_workspace_id or repo, purpose=..., fetch=true) to refresh from GitHub and fork in one step instead of calling github_clone on an already-mirrored repo."
		} else {
			payload["hint"] = "Check base_sha and synced_at on baselines above; pass source_workspace_id or repo to fork_workspace to start an isolated session workspace."
		}
	}
	return jsonResult(payload)
}

// HasRunningTask reports whether any active background task is currently executing
// against the given workspace or workdir ID.
func (e *Executor) HasRunningTask(id string) bool {
	if e == nil || e.tasks == nil || strings.TrimSpace(id) == "" {
		return false
	}
	return e.tasks.RunningForWorkspace(id) != ""
}

func (e *Executor) execForkWorkspace(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	if !e.cfg.Capabilities.AllowMCPFork {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "fork_workspace is disabled by server policy")
	}
	if e.cfg.Forker == nil {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "fork_workspace is unavailable: workspace forker is not configured")
	}

	purpose, err := requiredString(args, "purpose")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	purpose = workspace.SanitizePurpose(purpose)
	if purpose == "" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"purpose\" must not be empty")
	}

	srcID := strings.TrimSpace(optionalString(args, "source_workspace_id", ""))
	repo := strings.TrimSpace(optionalString(args, "repo", ""))
	ref := strings.TrimSpace(optionalString(args, "ref", ""))
	if srcID == "" && repo == "" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "either source_workspace_id or repo is required")
	}

	var mode workspace.PermissionMode
	if rawMode := strings.TrimSpace(optionalString(args, "mode", "")); rawMode != "" {
		parsedMode, parseErr := workspace.ParseMode(rawMode)
		if parseErr != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", parseErr.Error())
		}
		mode = parsedMode
	}

	roDeps, roDepsErr := parseOptionalStringSlice(args, "ro_deps")
	if roDepsErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", roDepsErr.Error())
	}
	fetch, fetchErr := parseOptionalBool(args, "fetch", false)
	if fetchErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", fetchErr.Error())
	}
	forceNew, forceNewErr := parseOptionalBool(args, "force_new", false)
	if forceNewErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", forceNewErr.Error())
	}
	strictLease, strictErr := parseOptionalBool(args, "strict_lease", false)
	if strictErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", strictErr.Error())
	}
	caller := SessionOwnerFromContext(ctx)
	if e.leases != nil && !caller.IsEmpty() {
		unlockOwner := e.leases.LockOwner(caller)
		defer unlockOwner()
	}
	if !forceNew && e.leases != nil && !caller.IsEmpty() {
		reusedWS, reused, rErr := e.leases.FindReusableFork(caller, srcID, repo, ref, mode, e.cfg.Registry)
		if rErr != nil {
			return errorResultWithCode(toolspec.ErrCodeSessionMismatch, "%s", rErr.Error())
		}
		if reused {
			e.cfg.Registry.Touch(reusedWS.ID)
			effectiveMode := workspace.CapMode(ceiling, reusedWS.Mode)
			hint := fmt.Sprintf("Reusing existing session workspace_id=%q; continue binding all tool calls in this conversation to it (pass force_new=true to create a new fork).", reusedWS.ID)
			respPayload := map[string]any{
				"workspace":    reusedWS,
				"workspace_id": reusedWS.ID,
				"parent_id":    reusedWS.ParentID,
				"purpose":      reusedWS.Purpose,
				"reused":       true,
			}
			if existingLease, hasLease := e.leases.Get(reusedWS.ID); hasLease && existingLease.LeaseHandleHash != "" {
				respPayload["strict_lease"] = true
				hint += " Strict lease is active: continue passing your original lease_handle on mutating, exec, and task_cancel calls."
			} else if strictLease {
				return errorResultWithCode(toolspec.ErrCodeSessionMismatch, "%s: session is already bound to non-strict workspace %q; pass force_new=true with strict_lease=true to create a strict-leased fork", ErrSessionMismatch, reusedWS.ID)
			}
			respPayload["pinned_hint"] = hint
			if u := e.WorkspaceConsoleURL(reusedWS.ID, "diff"); u != "" {
				respPayload["console_url"] = u
			}
			if mounts := sandboxMountsPayload(reusedWS); mounts != nil {
				respPayload["sandbox_mounts"] = mounts
			}
			return jsonResultWithTelemetry(respPayload, toolspec.CallTelemetry{
				Workspace: toolspec.WorkspaceSnapshot{
					ID:            reusedWS.ID,
					Repo:          reusedWS.Repo,
					Branch:        reusedWS.Branch,
					BaseSHA:       reusedWS.BaseSHA,
					Mode:          string(reusedWS.Mode),
					EffectiveMode: string(effectiveMode),
				},
				Action: "fork",
				Engine: "git",
			})
		}
	}

	ws, err := e.cfg.Forker.ForkWorkspace(ctx, ForkRequest{
		SourceWorkspaceID: srcID,
		Repo:              repo,
		Ref:               ref,
		Mode:              mode,
		Purpose:           purpose,
		RoDeps:            roDeps,
		CallerMaxMode:     ceiling,
		Fetch:             fetch,
	})
	if err != nil {
		code := classifyForkError(err)
		if code == toolspec.ErrCodeMirrorNotFound {
			var mirrors []string
			if e.cfg.MirrorLister != nil {
				mirrors = e.cfg.MirrorLister(ctx)
			}
			var availMsg string
			if len(mirrors) > 0 {
				availMsg = fmt.Sprintf(" Available mirrors: %s.", strings.Join(mirrors, ", "))
			} else {
				availMsg = " No bare mirrors exist on the host."
			}
			if ghRead, _ := e.cfg.GitHubCapabilities(); ghRead {
				return errorResultWithCode(code, "%s.%s Do not retry fork_workspace with guessed repo names; call github_list_repos to find the exact owner/repo and then call github_clone directly.", err.Error(), availMsg)
			}
			return errorResultWithCode(code, "%s.%s Do not retry fork_workspace with guessed repo names; ask the operator to clone the repository in the Web Console or enable GRAFT_ALLOW_MCP_GITHUB=true.", err.Error(), availMsg)
		}
		return errorResultWithCode(code, "%s", err.Error())
	}
	var plainLeaseHandle, leaseHandleHash string
	if strictLease && ws.Kind == workspace.KindSession && !ws.Immutable {
		var hErr error
		plainLeaseHandle, leaseHandleHash, hErr = generateLeaseHandle()
		if hErr != nil {
			return errorResultWithCode(toolspec.ErrCodeInternal, "generate strict lease handle failed: %v", hErr)
		}
	}
	if e.leases != nil && ws.Kind == workspace.KindSession && !ws.Immutable && (!caller.IsEmpty() || leaseHandleHash != "") {
		if bErr := e.leases.Bind(WorkspaceLease{
			WorkspaceID:       ws.ID,
			Owner:             caller,
			LeaseHandleHash:   leaseHandleHash,
			SourceWorkspaceID: srcID,
			Repo:              ws.Repo,
			Ref:               ref,
			Purpose:           purpose,
			Mode:              string(ws.Mode),
		}); bErr != nil {
			if leaseHandleHash != "" {
				// Fail closed: never leave an unprotected writable workspace registered if strict lease persistence fails.
				_ = e.cfg.Registry.Delete(ws.ID)
				return errorResultWithCode(toolspec.ErrCodeInternal, "persist strict workspace lease failed: %v", bErr)
			}
			if e.cfg.Logger != nil {
				e.cfg.Logger.Warn("failed to persist workspace session lease", "workspace_id", ws.ID, "error", bErr)
			}
		}
	}

	effectiveMode := workspace.CapMode(ceiling, ws.Mode)
	hint := fmt.Sprintf("Bind all subsequent tool calls in this conversation strictly to workspace_id=%q; call workspace_context(workspace_id=%q) next.", ws.ID, ws.ID)
	respPayload := map[string]any{
		"workspace":    ws,
		"workspace_id": ws.ID,
		"parent_id":    ws.ParentID,
		"purpose":      ws.Purpose,
	}
	if ws.BaseRef != "" {
		respPayload["base_ref"] = ws.BaseRef
	}
	if ws.BaseRefSource != "" {
		respPayload["base_ref_source"] = string(ws.BaseRefSource)
	}
	if plainLeaseHandle != "" {
		respPayload["strict_lease"] = true
		respPayload["lease_handle"] = plainLeaseHandle
		hint += " Strict lease is active: pass this lease_handle on mutating, exec, and task_cancel calls for this workspace (only its SHA-256 hash is stored on the agent)."
	}
	respPayload["pinned_hint"] = hint
	if u := e.WorkspaceConsoleURL(ws.ID, "diff"); u != "" {
		respPayload["console_url"] = u
	}
	if mounts := sandboxMountsPayload(ws); mounts != nil {
		respPayload["sandbox_mounts"] = mounts
	}
	return jsonResultWithTelemetry(respPayload, toolspec.CallTelemetry{
		Workspace: toolspec.WorkspaceSnapshot{
			ID:            ws.ID,
			Repo:          ws.Repo,
			Branch:        ws.Branch,
			BaseSHA:       ws.BaseSHA,
			Mode:          string(ws.Mode),
			EffectiveMode: string(effectiveMode),
		},
		Action: "fork",
		Engine: "git",
	})
}

func classifyForkError(err error) toolspec.ErrorCode {
	switch {
	case errors.Is(err, workspace.ErrNotFound):
		return toolspec.ErrCodeWSNotFound
	case errors.Is(err, ErrForkMirrorNotFound):
		return toolspec.ErrCodeMirrorNotFound
	case errors.Is(err, workspace.ErrInvalidID), errors.Is(err, ErrForkInvalid):
		return toolspec.ErrCodeInvalidParams
	case errors.Is(err, workspace.ErrPermissionDenied), errors.Is(err, ErrForkModeDenied):
		return toolspec.ErrCodeModeDenied
	case errors.Is(err, ErrForkQuotaExceeded):
		return toolspec.ErrCodeQuotaExceeded
	case errors.Is(err, ErrForkBusy):
		return toolspec.ErrCodeBusyTask
	default:
		return toolspec.ErrCodeInternal
	}
}

func errorResultWithCode(code toolspec.ErrorCode, format string, args ...any) CallResult {
	return CallResult{
		Text:    fmt.Sprintf(format, args...),
		IsError: true,
		Telemetry: toolspec.CallTelemetry{
			ErrorCode: code,
			Outcome:   toolspec.OutcomeForErrorCode(code),
		},
	}
}

func legacyExecReplacement(name string) (string, bool) {
	switch name {
	case "run_command":
		return "run_tests, run_check, build_project, format_code, run_recipe, manage_deps, or run_custom", true
	case "ssh_exec":
		return "ssh_run_task", true
	case "colab_exec":
		return "colab_run_task", true
	default:
		return "", false
	}
}

func jsonResultWithTelemetry(v any, meta toolspec.CallTelemetry) CallResult {
	res := jsonResult(v)
	if meta.ErrorCode == "" {
		meta.ErrorCode = toolspec.ErrCodeOK
	}
	if meta.Outcome == "" {
		meta.Outcome = "ok"
	}
	res.Telemetry = meta
	return res
}
