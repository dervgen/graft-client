package tools

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

const (
	hardRemoteCmdMaxSeconds  = 1800
	maxRemoteSyncWaitSeconds = 300 // keep below http.Server.WriteTimeout (6m)
)

// RemoteRunnerBridge connects MCP tool calls to the host-side encrypted SSH target & Colab runner store.
type RemoteRunnerBridge interface {
	SSHBinary() string
	ColabBinary() string
	ListSSHTargets() ([]remoterun.SSHTargetSummary, string)
	ValidateSSHExec(targetID string, argv []string) (remoterun.SSHTargetSummary, error)
	SyncWorkspaceToSSH(ctx context.Context, targetID, wsID string, sources []remoterun.SyncSource, multiRepoLayout bool) (string, remoterun.SyncManifest, error)
	PrepareSSHExecCmd(ctx context.Context, targetID, wsID, subdir, multiRepoPrimary string, argv []string) (*exec.Cmd, func(), error)

	ListColab() remoterun.ListColabResult
	ApplyColabLease(ctx context.Context, in remoterun.ApplyColabInput) (remoterun.ColabLease, error)
	ReleaseColabLease(ctx context.Context, leaseID string) (remoterun.ReleaseColabResult, error)
	SyncAndPrepareColabExec(ctx context.Context, leaseID string, sources []remoterun.SyncSource, multiRepoLayout bool, subdir, pythonEnv string, argv []string, timeout time.Duration) (*exec.Cmd, func(), error)
}

type sshWorkspaceLocker interface {
	TryLockSSHTargetWS(targetID, wsID string) (unlock func(), ok bool)
}

type colabArtifactCleaner interface {
	CleanupColabRunArtifacts(ctx context.Context, leaseID, runID string)
}

func classifyRemoteRunnerErr(err error) toolspec.ErrorCode {
	switch {
	case errors.Is(err, remoterun.ErrUnavailable):
		return toolspec.ErrCodeRemoteUnavailable
	case errors.Is(err, remoterun.ErrConfirmRequired):
		return toolspec.ErrCodeConfirmRequired
	case errors.Is(err, remoterun.ErrQuotaExceeded):
		return toolspec.ErrCodeQuotaExceeded
	case errors.Is(err, remoterun.ErrForbidden):
		return toolspec.ErrCodeCmdAllowlist
	case errors.Is(err, remoterun.ErrNotFound):
		return toolspec.ErrCodeNotFound
	case errors.Is(err, remoterun.ErrBusy):
		return toolspec.ErrCodeBusyTask
	case errors.Is(err, remoterun.ErrInvalidInput), errors.Is(err, remoterun.ErrMasterKeyRequired):
		return toolspec.ErrCodeInvalidParams
	default:
		return toolspec.ErrCodeInternal
	}
}

func (e *Executor) execSSHListTargets(_ context.Context) CallResult {
	if e.cfg.RemoteRunner == nil {
		return errorResultWithCode(toolspec.ErrCodeRemoteUnavailable, "SSH runner support is unavailable on this server")
	}
	targets, keySource := e.cfg.RemoteRunner.ListSSHTargets()
	payload := map[string]any{
		"ssh_available":    e.cfg.RemoteRunner.SSHBinary() != "",
		"ssh_binary":       e.cfg.RemoteRunner.SSHBinary(),
		"key_source":       keySource,
		"targets":          targets,
		"allowed_commands": remoterun.DefaultRemoteAllowedCommands(),
	}
	if len(targets) == 0 {
		payload["hint"] = "No SSH targets registered yet; ask an operator to add targets (with Headscale/host IP and encrypted Ed25519 key) in Console -> SSH & Colab."
	}
	return jsonResultWithTelemetry(payload, toolspec.CallTelemetry{
		Action: "ssh_list_targets",
		Engine: "ssh",
	})
}

func (e *Executor) execSSHRunTask(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	if e.cfg.RemoteRunner == nil {
		return errorResultWithCode(toolspec.ErrCodeRemoteUnavailable, "SSH runner support is unavailable on this server")
	}
	category := strings.ToLower(strings.TrimSpace(optionalString(args, "category", "")))
	var cmdCat CommandCategory
	switch category {
	case "test":
		cmdCat = CategoryTest
	case "build":
		cmdCat = CategoryBuild
	case "check":
		cmdCat = CategoryCheck
	case "diag":
		cmdCat = CategoryDiag
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"category\" must be test, build, check, or diag")
	}
	argv, err := parseArgv(args["argv"])
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	wsID := strings.TrimSpace(optionalString(args, "workspace_id", ""))
	targetID := strings.TrimSpace(optionalString(args, "target_id", ""))
	wsRoot := ""
	if wsID != "" {
		if ws, gErr := e.cfg.Registry.Get(wsID); gErr == nil {
			wsRoot = ws.Root
		}
	}
	cfgSnap := e.cfgSnapshot()
	profiles := cfgSnap.CommandProfiles
	if profiles == nil {
		profiles = DefaultEnabledProfileIDs()
	}
	if cmdCat == CategoryDiag && !slices.Contains(profiles, "gpu-diag") {
		profiles = append(slices.Clone(profiles), "gpu-diag")
	}
	if vErr := ValidateCommandForCategory(wsRoot, argv, cmdCat, profiles, cfgSnap.CustomCommands); vErr != nil {
		return errorResultWithCode(classifyCategoryValidationErr(vErr), "%s", vErr.Error())
	}
	res := e.execSSHRunStart(ctx, targetID, wsID, args, ceiling)
	res.Telemetry.Action = "ssh_run_task:" + category
	if res.Telemetry.Engine == "" {
		res.Telemetry.Engine = "ssh"
	}
	return res
}

func (e *Executor) execSSHTool(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	if e.cfg.RemoteRunner == nil {
		return errorResultWithCode(toolspec.ErrCodeRemoteUnavailable, "SSH runner support is unavailable on this server")
	}
	action := strings.TrimSpace(optionalString(args, "action", "run"))
	if action == "" {
		action = "run"
	}
	wsID := strings.TrimSpace(optionalString(args, "workspace_id", ""))
	targetID := strings.TrimSpace(optionalString(args, "target_id", ""))

	var res CallResult
	switch action {
	case "run":
		res = e.execSSHRunStart(ctx, targetID, wsID, args, ceiling)
	case "status":
		res = e.execTaskStatusByLookup(ctx, args, wsID, "ssh_exec", func(taskID string) (*commandTask, bool) {
			prefix := "ssh:"
			if targetID != "" {
				prefix = "ssh:" + targetID + ":"
			}
			t, ok := e.tasks.GetByPrefix(prefix, taskID)
			if !ok || t.sourceWSID != wsID {
				return nil, false
			}
			return t, true
		})
	case "kill":
		res = e.execTaskKillByLookup(ctx, args, wsID, func(taskID string) (*commandTask, bool) {
			prefix := "ssh:"
			if targetID != "" {
				prefix = "ssh:" + targetID + ":"
			}
			t, ok := e.tasks.GetByPrefix(prefix, taskID)
			if !ok || t.sourceWSID != wsID {
				return nil, false
			}
			return t, true
		})
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported ssh_exec action %q: expected run, status, or kill", action)
	}
	res.Telemetry.Action = "ssh_" + action
	if res.Telemetry.Engine == "" {
		res.Telemetry.Engine = "ssh"
	}
	return res
}

func (e *Executor) execSSHRunStart(ctx context.Context, targetID, wsID string, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	argv, err := parseArgv(args["argv"])
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	tgt, err := e.cfg.RemoteRunner.ValidateSSHExec(targetID, argv)
	if err != nil {
		return errorResultWithCode(classifyRemoteRunnerErr(err), "%s", err.Error())
	}

	sources, multiRepo, primaryMount, effectiveWSID, snap, errRes, ok := e.prepareRemoteSources(wsID, args, ceiling)
	if !ok {
		return errRes
	}
	if effectiveWSID == "" {
		effectiveWSID = "standalone"
	}

	syncEnabled := true
	if rawSync, exists := args["sync"]; exists && rawSync != nil {
		b, ok := rawSync.(bool)
		if !ok {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"sync\" must be a boolean")
		}
		syncEnabled = b
	}
	subdir := strings.TrimSpace(optionalString(args, "subdir", "."))
	waitSec, timeoutSec := e.resolveWaitAndTimeout(args, 120, hardRemoteCmdMaxSeconds)
	if waitSec > maxRemoteSyncWaitSeconds {
		waitSec = maxRemoteSyncWaitSeconds
	}

	taskKey := fmt.Sprintf("ssh:%s:%s", tgt.ID, effectiveWSID)
	taskCtx, taskCancel := context.WithTimeout(e.bgCtx, time.Duration(timeoutSec)*time.Second)
	var (
		task     *commandTask
		busyID   string
		busyTask *commandTask
		resErr   error
	)
	if snap.ID != "" {
		if e.leases != nil {
			if _, leaseErr := e.leases.CheckAccessWithHandle(snap.ID, SessionOwnerFromContext(ctx), optionalString(args, "lease_handle", "")); leaseErr != nil {
				taskCancel()
				return errorResultWithCode(toolspec.ErrCodeSessionMismatch, "%s", leaseErr.Error())
			}
		}
		depIDs := syncSourceDepIDs(sources)
		unlockWS := lockWorkspacesSorted(e.cfg.Registry, append([]string{snap.ID}, depIDs...))
		if _, gErr := e.cfg.Registry.Get(snap.ID); gErr != nil {
			unlockWS()
			taskCancel()
			return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(gErr), "%s", gErr.Error())
		}
		for _, dID := range depIDs {
			if _, dErr := e.cfg.Registry.Get(dID); dErr != nil {
				unlockWS()
				taskCancel()
				return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(dErr), "read-only dependency workspace %q unavailable: %s", dID, dErr.Error())
			}
		}
		task, busyID, busyTask, resErr = e.tasks.reserveWithConflictAndDeps(taskKey, snap.ID, depIDs, argv, taskCancel, true)
		if resErr == nil && busyID == "" && task != nil {
			task.setOwner(SessionOwnerFromContext(ctx))
			if metaWS, mErr := e.cfg.Registry.Get(snap.ID); mErr == nil {
				task.setWorkspaceMeta(metaWS.Branch, metaWS.Purpose)
			}
		}
		unlockWS()
		if resErr == nil && busyID == "" {
			e.cfg.Registry.Touch(snap.ID)
		}
	} else {
		task, busyID, busyTask, resErr = e.tasks.reserveWithConflict(taskKey, "", argv, taskCancel, true)
		if resErr == nil && busyID == "" && task != nil {
			task.setOwner(SessionOwnerFromContext(ctx))
		}
	}
	if resErr != nil {
		taskCancel()
		return errorResultWithCode(toolspec.ErrCodeInternal, "reserve ssh task failed: %v", resErr)
	}
	if busyID != "" {
		taskCancel()
		if snap.ID != "" {
			return errorResultWithCode(toolspec.ErrCodeBusyTask, "%s", busyTaskMessage(snap.ID, busyID, busyTask))
		}
		return errorResultWithCode(toolspec.ErrCodeBusyTask, "SSH target %q (%s) already has running task %q; poll with task_status(task_id=%q, runner='ssh') or cancel with task_cancel(task_id=%q, runner='ssh') first", tgt.ID, effectiveWSID, busyID, busyID, busyID)
	}

	releaseSlot, queueWaitMS, slotErrRes, ok := e.acquireRemoteExecSlot(ctx, waitSec, "ssh_exec")
	if !ok {
		taskCancel()
		e.tasks.Abort(task)
		return slotErrRes
	}
	slotOwned := true
	defer func() {
		if slotOwned {
			releaseSlot()
		}
	}()

	if waitSec == 0 {
		task.markDetachedIfRunning()
	}
	callID, ctxTool := CallMetaFromContext(ctx)
	if ctxTool == "" {
		ctxTool = "ssh_exec"
	}
	e.tasks.trackRunning(task, callID, ctxTool)
	slotOwned = false
	go func() {
		defer e.tasks.finishWG(task)
		if e.cfg.Metrics != nil && e.cfg.Metrics.SSHExecInFlight != nil {
			e.cfg.Metrics.SSHExecInFlight.Add(1)
			defer e.cfg.Metrics.SSHExecInFlight.Add(-1)
		}
		completed := false
		defer func() {
			if r := recover(); r != nil && !completed {
				if e.cfg.Metrics != nil {
					e.cfg.Metrics.PanicsTotal.Inc("ssh_exec")
				}
				if e.cfg.Logger != nil {
					e.cfg.Logger.Error("panic in ssh_exec runner", "target_id", tgt.ID, "workspace_id", effectiveWSID, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
				}
				e.tasks.Complete(task, commandExecResult{}, fmt.Errorf("internal panic in ssh_exec runner: %v", r), releaseSlot)
			}
			taskCancel()
			releaseSlot()
		}()
		var res commandExecResult
		var runErr error
		var unlockRemoteWS func()
		if locker, ok := e.cfg.RemoteRunner.(sshWorkspaceLocker); ok {
			var locked bool
			unlockRemoteWS, locked = locker.TryLockSSHTargetWS(tgt.ID, effectiveWSID)
			if !locked {
				runErr = fmt.Errorf("%w: SSH target %q (%s) is busy with another remote job", remoterun.ErrBusy, tgt.ID, effectiveWSID)
			}
		}
		if unlockRemoteWS != nil {
			defer unlockRemoteWS()
		}
		if runErr == nil && syncEnabled && len(sources) > 0 {
			if _, _, sErr := e.cfg.RemoteRunner.SyncWorkspaceToSSH(taskCtx, tgt.ID, effectiveWSID, sources, multiRepo); sErr != nil {
				runErr = sErr
			}
		}
		if runErr == nil {
			cmd, cleanup, prepErr := e.cfg.RemoteRunner.PrepareSSHExecCmd(taskCtx, tgt.ID, effectiveWSID, subdir, primaryMount, argv)
			if prepErr != nil {
				runErr = prepErr
			} else {
				defer cleanup()
				res, runErr = runCapturedCommand(taskCtx, cmd, argv[0], task.outBuf)
			}
		}
		e.tasks.Complete(task, res, runErr, releaseSlot)
		completed = true
		if e.cfg.Metrics != nil {
			finalSnap := task.snapshot()
			e.cfg.Metrics.ExecTasksTotal.Inc(finalSnap.Status, strconv.FormatBool(task.wasDetached()))
		}
	}()

	res := e.awaitOrDetachTask(ctx, effectiveWSID, task, taskCancel, "ssh_exec", waitSec, timeoutSec, "ssh", queueWaitMS)
	if snap.ID != "" {
		res.Telemetry.Workspace = snap
	}
	return res
}

func (e *Executor) execColabList(_ context.Context) CallResult {
	if e.cfg.RemoteRunner == nil {
		return errorResultWithCode(toolspec.ErrCodeRemoteUnavailable, "Colab runner support is unavailable on this server")
	}
	res := e.cfg.RemoteRunner.ListColab()
	payload := map[string]any{
		"colab_available": res.ColabAvailable,
		"colab_binary":    res.ColabBinary,
		"accounts":        res.Accounts,
		"leases":          res.Leases,
	}
	if len(res.Accounts) == 0 {
		payload["hint"] = "No Colab accounts enrolled yet; ask an operator to add ADC credentials in Console -> SSH & Colab."
	}
	return jsonResultWithTelemetry(payload, toolspec.CallTelemetry{
		Action: "colab_list",
		Engine: "colab",
	})
}

func (e *Executor) execColabApply(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	if e.cfg.RemoteRunner == nil {
		return errorResultWithCode(toolspec.ErrCodeRemoteUnavailable, "Colab runner support is unavailable on this server")
	}
	fallbacks, err := parseOptionalStringSlice(args, "fallback_gpus")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	wsID := strings.TrimSpace(optionalString(args, "workspace_id", ""))
	var snap toolspec.WorkspaceSnapshot
	if wsID != "" {
		if e.cfg.Registry == nil {
			return errorResultWithCode(toolspec.ErrCodeWSNotFound, "workspace registry unavailable for %q", wsID)
		}
		ws, gErr := e.cfg.Registry.Get(wsID)
		if gErr != nil {
			return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(gErr), "%s", gErr.Error())
		}
		effectiveMode := workspace.CapMode(ceiling, ws.Mode)
		snap = toolspec.WorkspaceSnapshot{
			ID:            ws.ID,
			Repo:          ws.Repo,
			Branch:        ws.Branch,
			BaseSHA:       ws.BaseSHA,
			Mode:          string(ws.Mode),
			EffectiveMode: string(effectiveMode),
		}
		if !effectiveMode.Allows(workspace.ModeExec) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: workspace %q mode %q does not allow colab_apply", ws.ID, ws.Mode)
		}
		e.cfg.Registry.Touch(ws.ID)
	}
	confirm := optionalBool(args, "confirm", false)
	accelRaw := strings.TrimSpace(optionalString(args, "accelerator", ""))
	if !confirm {
		var expensiveTier string
		if norm, nErr := remoterun.NormalizeColabAccelerator(accelRaw); nErr == nil && remoterun.IsExpensiveColabGPU(norm) {
			expensiveTier = norm
		} else {
			for _, fb := range fallbacks {
				if norm, nErr := remoterun.NormalizeColabAccelerator(fb); nErr == nil && remoterun.IsExpensiveColabGPU(norm) {
					expensiveTier = norm
					break
				}
			}
		}
		if expensiveTier != "" && !RequireConfirmOrWarn(ctx, fmt.Sprintf("colab_apply allocating high-cost GPU tier %s", expensiveTier)) {
			confirm = true
		}
	}
	lease, err := e.cfg.RemoteRunner.ApplyColabLease(ctx, remoterun.ApplyColabInput{
		AccountID:    strings.TrimSpace(optionalString(args, "account_id", "")),
		Accelerator:  accelRaw,
		FallbackGPUs: fallbacks,
		Purpose:      strings.TrimSpace(optionalString(args, "purpose", "")),
		WorkspaceID:  wsID,
		TTL:          strings.TrimSpace(optionalString(args, "ttl", "")),
		IdleTTL:      strings.TrimSpace(optionalString(args, "idle_ttl", "")),
		Confirm:      confirm,
	})
	if err != nil {
		return errorResultWithCode(classifyRemoteRunnerErr(err), "%s", err.Error())
	}
	return jsonResultWithTelemetry(map[string]any{
		"lease":    lease,
		"lease_id": lease.ID,
		"note":     fmt.Sprintf("Colab VM %s (%s) leased until %s; call colab_run_task(lease_id=%q, category=..., argv=...) and ALWAYS call colab_release(lease_id=%q) when finished.", lease.SessionName, lease.Accelerator, lease.ExpiresAt.Format(time.RFC3339), lease.ID, lease.ID),
	}, toolspec.CallTelemetry{
		Workspace: snap,
		Action:    "colab_apply",
		Engine:    "colab",
	})
}

func (e *Executor) execColabRelease(ctx context.Context, args map[string]any) CallResult {
	if e.cfg.RemoteRunner == nil {
		return errorResultWithCode(toolspec.ErrCodeRemoteUnavailable, "Colab runner support is unavailable on this server")
	}
	leaseID, err := requiredString(args, "lease_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	res, err := e.cfg.RemoteRunner.ReleaseColabLease(ctx, leaseID)
	if err != nil {
		return errorResultWithCode(classifyRemoteRunnerErr(err), "%s", err.Error())
	}
	return jsonResultWithTelemetry(res, toolspec.CallTelemetry{
		Action: "colab_release",
		Engine: "colab",
	})
}

func (e *Executor) execColabRunTask(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	if e.cfg.RemoteRunner == nil {
		return errorResultWithCode(toolspec.ErrCodeRemoteUnavailable, "Colab runner support is unavailable on this server")
	}
	category := strings.ToLower(strings.TrimSpace(optionalString(args, "category", "")))
	var cmdCat CommandCategory
	switch category {
	case "test":
		cmdCat = CategoryTest
	case "build":
		cmdCat = CategoryBuild
	case "check":
		cmdCat = CategoryCheck
	case "gpu_diag":
		cmdCat = CategoryDiag
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"category\" must be test, build, check, or gpu_diag")
	}
	argv, err := parseArgv(args["argv"])
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	leaseID := strings.TrimSpace(optionalString(args, "lease_id", ""))
	wsID := strings.TrimSpace(optionalString(args, "workspace_id", ""))
	wsRoot := ""
	if wsID != "" {
		if ws, gErr := e.cfg.Registry.Get(wsID); gErr == nil {
			wsRoot = ws.Root
		}
	}
	cfgSnap := e.cfgSnapshot()
	profiles := cfgSnap.CommandProfiles
	if profiles == nil {
		profiles = DefaultEnabledProfileIDs()
	}
	if cmdCat == CategoryDiag && !slices.Contains(profiles, "gpu-diag") {
		profiles = append(slices.Clone(profiles), "gpu-diag")
	}
	if vErr := ValidateCommandForCategory(wsRoot, argv, cmdCat, profiles, cfgSnap.CustomCommands); vErr != nil {
		return errorResultWithCode(classifyCategoryValidationErr(vErr), "%s", vErr.Error())
	}
	res := e.execColabRunStart(ctx, leaseID, wsID, args, ceiling)
	res.Telemetry.Action = "colab_run_task:" + category
	if res.Telemetry.Engine == "" {
		res.Telemetry.Engine = "colab"
	}
	return res
}

func (e *Executor) execColabExecTool(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	if e.cfg.RemoteRunner == nil {
		return errorResultWithCode(toolspec.ErrCodeRemoteUnavailable, "Colab runner support is unavailable on this server")
	}
	action := strings.TrimSpace(optionalString(args, "action", "run"))
	if action == "" {
		action = "run"
	}
	leaseID := strings.TrimSpace(optionalString(args, "lease_id", ""))
	wsID := strings.TrimSpace(optionalString(args, "workspace_id", ""))

	var res CallResult
	switch action {
	case "run":
		res = e.execColabRunStart(ctx, leaseID, wsID, args, ceiling)
	case "status":
		res = e.execTaskStatusByLookup(ctx, args, wsID, "colab_exec", func(taskID string) (*commandTask, bool) {
			prefix := "colab:"
			if leaseID != "" {
				prefix = "colab:" + leaseID + ":"
			}
			t, ok := e.tasks.GetByPrefix(prefix, taskID)
			if !ok || t.sourceWSID != wsID {
				return nil, false
			}
			return t, true
		})
	case "kill":
		res = e.execTaskKillByLookup(ctx, args, wsID, func(taskID string) (*commandTask, bool) {
			prefix := "colab:"
			if leaseID != "" {
				prefix = "colab:" + leaseID + ":"
			}
			t, ok := e.tasks.GetByPrefix(prefix, taskID)
			if !ok || t.sourceWSID != wsID {
				return nil, false
			}
			return t, true
		})
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported colab_exec action %q: expected run, status, or kill", action)
	}
	res.Telemetry.Action = "colab_" + action
	if res.Telemetry.Engine == "" {
		res.Telemetry.Engine = "colab"
	}
	return res
}

func (e *Executor) execColabRunStart(ctx context.Context, leaseID, wsID string, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	if leaseID == "" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"lease_id\" is required for action='run'")
	}
	argv, err := parseArgv(args["argv"])
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	if err := remoterun.ValidateRemoteCommandArgv(argv, nil); err != nil {
		return errorResultWithCode(classifyRemoteRunnerErr(err), "%s", err.Error())
	}

	sources, multiRepo, _, effectiveWSID, snap, errRes, ok := e.prepareRemoteSources(wsID, args, ceiling)
	if !ok {
		return errRes
	}
	if effectiveWSID == "" {
		effectiveWSID = leaseID
	}

	subdir := strings.TrimSpace(optionalString(args, "subdir", "."))
	pythonEnv := "auto"
	if rawPy, exists := args["python_env"]; exists && rawPy != nil {
		s, ok := rawPy.(string)
		if !ok {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"python_env\" must be a string")
		}
		pythonEnv = strings.ToLower(strings.TrimSpace(s))
	}
	switch pythonEnv {
	case "", "auto", "venv312", "system":
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid python_env %q (expected auto, venv312, or system)", pythonEnv)
	}
	waitSec, timeoutSec := e.resolveWaitAndTimeout(args, 300, hardRemoteCmdMaxSeconds)
	if waitSec > maxRemoteSyncWaitSeconds {
		waitSec = maxRemoteSyncWaitSeconds
	}

	taskKey := fmt.Sprintf("colab:%s:%s", leaseID, effectiveWSID)
	taskCtx, taskCancel := context.WithTimeout(e.bgCtx, time.Duration(timeoutSec)*time.Second)
	var (
		task     *commandTask
		busyID   string
		busyTask *commandTask
		resErr   error
	)
	if snap.ID != "" {
		if e.leases != nil {
			if _, leaseErr := e.leases.CheckAccessWithHandle(snap.ID, SessionOwnerFromContext(ctx), optionalString(args, "lease_handle", "")); leaseErr != nil {
				taskCancel()
				return errorResultWithCode(toolspec.ErrCodeSessionMismatch, "%s", leaseErr.Error())
			}
		}
		depIDs := syncSourceDepIDs(sources)
		unlockWS := lockWorkspacesSorted(e.cfg.Registry, append([]string{snap.ID}, depIDs...))
		if _, gErr := e.cfg.Registry.Get(snap.ID); gErr != nil {
			unlockWS()
			taskCancel()
			return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(gErr), "%s", gErr.Error())
		}
		for _, dID := range depIDs {
			if _, dErr := e.cfg.Registry.Get(dID); dErr != nil {
				unlockWS()
				taskCancel()
				return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(dErr), "read-only dependency workspace %q unavailable: %s", dID, dErr.Error())
			}
		}
		task, busyID, busyTask, resErr = e.tasks.reserveWithConflictAndDeps(taskKey, snap.ID, depIDs, argv, taskCancel, true)
		if resErr == nil && busyID == "" && task != nil {
			task.setOwner(SessionOwnerFromContext(ctx))
			if metaWS, mErr := e.cfg.Registry.Get(snap.ID); mErr == nil {
				task.setWorkspaceMeta(metaWS.Branch, metaWS.Purpose)
			}
		}
		unlockWS()
		if resErr == nil && busyID == "" {
			e.cfg.Registry.Touch(snap.ID)
		}
	} else {
		task, busyID, busyTask, resErr = e.tasks.reserveWithConflict(taskKey, "", argv, taskCancel, true)
		if resErr == nil && busyID == "" && task != nil {
			task.setOwner(SessionOwnerFromContext(ctx))
		}
	}
	if resErr != nil {
		taskCancel()
		return errorResultWithCode(toolspec.ErrCodeInternal, "reserve colab task failed: %v", resErr)
	}
	if busyID != "" {
		taskCancel()
		if snap.ID != "" {
			return errorResultWithCode(toolspec.ErrCodeBusyTask, "%s", busyTaskMessage(snap.ID, busyID, busyTask))
		}
		return errorResultWithCode(toolspec.ErrCodeBusyTask, "Colab lease %q already has running task %q; poll with task_status(task_id=%q, runner='colab') or cancel with task_cancel(task_id=%q, runner='colab') first", leaseID, busyID, busyID, busyID)
	}

	releaseSlot, queueWaitMS, slotErrRes, ok := e.acquireRemoteExecSlot(ctx, waitSec, "colab_exec")
	if !ok {
		taskCancel()
		e.tasks.Abort(task)
		return slotErrRes
	}
	slotOwned := true
	defer func() {
		if slotOwned {
			releaseSlot()
		}
	}()

	if waitSec == 0 {
		task.markDetachedIfRunning()
	}
	callID, ctxTool := CallMetaFromContext(ctx)
	if ctxTool == "" {
		ctxTool = "colab_exec"
	}
	e.tasks.trackRunning(task, callID, ctxTool)
	slotOwned = false
	go func() {
		defer e.tasks.finishWG(task)
		completed := false
		defer func() {
			if r := recover(); r != nil && !completed {
				if e.cfg.Metrics != nil {
					e.cfg.Metrics.PanicsTotal.Inc("colab_exec")
				}
				if e.cfg.Logger != nil {
					e.cfg.Logger.Error("panic in colab_exec runner", "lease_id", leaseID, "workspace_id", effectiveWSID, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
				}
				e.tasks.Complete(task, commandExecResult{}, fmt.Errorf("internal panic in colab_exec runner: %v", r), releaseSlot)
			}
			taskCancel()
			releaseSlot()
		}()
		var res commandExecResult
		var runErr error
		cmd, cleanup, prepErr := e.cfg.RemoteRunner.SyncAndPrepareColabExec(
			taskCtx, leaseID, sources, multiRepo, subdir, pythonEnv, argv, time.Duration(timeoutSec)*time.Second,
		)
		if prepErr != nil {
			runErr = prepErr
		} else {
			defer cleanup()
			res, runErr = runCapturedCommand(taskCtx, cmd, argv[0], task.outBuf)
			runID := remoterun.ExtractColabRunIDFromCmd(cmd)
			if runErr != nil || res.Killed || res.TimedOut {
				if cleaner, ok := e.cfg.RemoteRunner.(colabArtifactCleaner); ok && runID != "" {
					cleaner.CleanupColabRunArtifacts(e.bgCtx, leaseID, runID)
				}
			} else {
				if runID == "" {
					runErr = errors.New("colab_exec finished without verifiable per-run sentinel ID (fail-closed)")
				} else {
					// Always check tail-preserving res.Output FIRST so outputs > 2 MiB never drop the trailing sentinel.
					sentinelCode, found := remoterun.ParseColabExitSentinelForRun(res.Output, runID)
					if !found {
						fullBytes, _, _ := task.outBuf.PagedSnapshot()
						sentinelCode, found = remoterun.ParseColabExitSentinelForRun(string(fullBytes), runID)
					}
					if !found {
						if cleaner, ok := e.cfg.RemoteRunner.(colabArtifactCleaner); ok {
							cleaner.CleanupColabRunArtifacts(e.bgCtx, leaseID, runID)
						}
						runErr = fmt.Errorf("colab_exec finished without required %s<rc> sentinel (exit masked)", remoterun.ColabExitSentinelPrefixForRun(runID))
					} else {
						res.ExitCode = sentinelCode
					}
				}
			}
		}
		e.tasks.Complete(task, res, runErr, releaseSlot)
		completed = true
		if e.cfg.Metrics != nil {
			finalSnap := task.snapshot()
			e.cfg.Metrics.ExecTasksTotal.Inc(finalSnap.Status, strconv.FormatBool(task.wasDetached()))
		}
	}()

	res := e.awaitOrDetachTask(ctx, effectiveWSID, task, taskCancel, "colab_exec", waitSec, timeoutSec, "colab", queueWaitMS)
	if snap.ID != "" {
		res.Telemetry.Workspace = snap
	}
	return res
}

func (e *Executor) prepareRemoteSources(wsID string, args map[string]any, ceiling workspace.PermissionMode) (sources []remoterun.SyncSource, multiRepo bool, primaryMount string, resolvedWSID string, snap toolspec.WorkspaceSnapshot, errRes CallResult, ok bool) {
	trimmedID := strings.TrimSpace(wsID)
	if trimmedID == "" {
		if rawDeps, exists := args["ro_deps"]; exists && rawDeps != nil {
			return nil, false, "", "", toolspec.WorkspaceSnapshot{}, errorResultWithCode(toolspec.ErrCodeInvalidParams, "ro_deps requires workspace_id"), false
		}
		return nil, false, "", "", toolspec.WorkspaceSnapshot{}, CallResult{}, true
	}

	ws, err := e.cfg.Registry.Get(trimmedID)
	if err != nil {
		return nil, false, "", "", toolspec.WorkspaceSnapshot{}, errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error()), false
	}
	effectiveMode := workspace.CapMode(ceiling, ws.Mode)
	snap = toolspec.WorkspaceSnapshot{
		ID:            ws.ID,
		Repo:          ws.Repo,
		Branch:        ws.Branch,
		BaseSHA:       ws.BaseSHA,
		Mode:          string(ws.Mode),
		EffectiveMode: string(effectiveMode),
	}
	if !effectiveMode.Allows(workspace.ModeExec) {
		return nil, false, "", "", snap, errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: workspace %q mode %q does not allow remote exec", ws.ID, ws.Mode), false
	}

	roDeps, pMount, depCode, depErr := e.resolveReadOnlyDeps(ws, args)
	if depErr != nil {
		return nil, false, "", "", snap, errorResultWithCode(depCode, "%s", depErr.Error()), false
	}

	if len(roDeps) == 0 {
		return []remoterun.SyncSource{{
			WorkspaceID: ws.ID,
			MountName:   sandboxMountName(ws.Repo, ws.ID),
			Root:        ws.Root,
		}}, false, "", ws.ID, snap, CallResult{}, true
	}

	sources = make([]remoterun.SyncSource, 0, 1+len(roDeps))
	sources = append(sources, remoterun.SyncSource{
		WorkspaceID: ws.ID,
		MountName:   pMount,
		Root:        ws.Root,
	})
	for _, dep := range roDeps {
		sources = append(sources, remoterun.SyncSource{
			WorkspaceID: dep.WorkspaceID,
			MountName:   dep.MountName,
			Root:        dep.HostRoot,
		})
	}
	return sources, true, pMount, ws.ID, snap, CallResult{}, true
}

func syncSourceDepIDs(sources []remoterun.SyncSource) []string {
	if len(sources) <= 1 {
		return nil
	}
	out := make([]string, 0, len(sources)-1)
	for _, src := range sources[1:] {
		if src.WorkspaceID != "" {
			out = append(out, src.WorkspaceID)
		}
	}
	return out
}
