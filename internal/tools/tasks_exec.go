package tools

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func (e *Executor) execRunCommand(ctx context.Context, ws workspace.Workspace, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	action := strings.TrimSpace(optionalString(args, "action", "run"))
	if action == "" {
		action = "run"
	}
	var res CallResult
	switch action {
	case "run":
		res = e.execRunCommandStart(ctx, ws, args, ceiling)
	case "status":
		res = e.execRunCommandStatus(ctx, ws, args)
	case "kill":
		res = e.execRunCommandKill(ctx, ws, args)
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported run_command action %q: expected run, status, or kill", action)
	}
	res.Telemetry.Action = action
	if res.Telemetry.Engine == "" {
		res.Telemetry.Engine = e.commandEngine()
	}
	return res
}

func (e *Executor) commandEngine() string {
	if runtime.GOOS == "linux" {
		if _, err := exec.LookPath("bwrap"); err == nil {
			return "bwrap"
		}
	}
	return "unsandboxed"
}

func (e *Executor) execRunCommandStart(ctx context.Context, ws workspace.Workspace, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	argv, err := parseArgv(args["argv"])
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	cfgSnap := e.cfgSnapshot()
	if err := ValidateCommandArgv(argv, cfgSnap.AllowedCommands); err != nil {
		return errorResultWithCode(toolspec.ErrCodeCmdAllowlist, "%s", err.Error())
	}

	waitSec, timeoutSec := e.resolveWaitAndTimeout(args, int(defaultCmdTimeout.Seconds()), hardCmdMaxSeconds)

	queueStart := time.Now()
	queueDeadline := queueStart.Add(time.Duration(waitSec) * time.Second)
	var busyWaitDeadline time.Time
	if waitSec > 0 {
		busyWaitDeadline = queueStart.Add(minDuration(time.Duration(waitSec)*time.Second, maxBusyTaskWait))
	}

	res, errRes, ok := e.reserveRunCommandTask(ctx, ws.ID, args, argv, ceiling, waitSec, timeoutSec, queueDeadline, busyWaitDeadline)
	if !ok {
		return errRes
	}

	queueWaitMS := time.Since(queueStart).Milliseconds()
	engine := e.commandEngine()
	remWait := time.Duration(0)
	if waitSec > 0 {
		remWait = time.Until(queueDeadline)
		if remWait < 0 {
			remWait = 0
		}
	}
	if waitSec == 0 {
		res.task.markDetachedIfRunning()
	}
	callID, ctxTool := CallMetaFromContext(ctx)
	if ctxTool == "" {
		ctxTool = "run_command"
	}
	e.tasks.trackRunning(res.task, callID, ctxTool)
	go func() {
		defer e.tasks.finishWG(res.task)
		completed := false
		defer func() {
			if r := recover(); r != nil && !completed {
				if e.cfg.Metrics != nil {
					e.cfg.Metrics.PanicsTotal.Inc("run_command")
				}
				if e.cfg.Logger != nil {
					e.cfg.Logger.Error("panic in sandbox command runner", "workspace_id", ws.ID, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
				}
				e.tasks.Complete(res.task, commandExecResult{}, fmt.Errorf("internal panic in sandbox command runner: %v", r), res.releaseSlot)
			}
			res.taskCancel()
			res.releaseSlot()
		}()
		cmdRes, runErr := runSandboxedCommandWithWorkdir(res.taskCtx, cfgSnap, res.wsRoot, res.primaryMount, res.roDeps, res.workdirSpec, argv, res.task.outBuf)
		if runErr == nil && cfgSnap.MaxWorkspaceBytes > 0 {
			used, sizeErr := workspace.DirSizeBytesChecked(res.wsRoot)
			if sizeErr != nil {
				runErr = fmt.Errorf("workspace %q quota audit failed (unreadable path): %w", ws.ID, sizeErr)
			} else if used > cfgSnap.MaxWorkspaceBytes {
				runErr = fmt.Errorf("workspace %q reached %d bytes, exceeding per-workspace quota (%d bytes)", ws.ID, used, cfgSnap.MaxWorkspaceBytes)
			}
		}
		e.tasks.Complete(res.task, cmdRes, runErr, res.releaseSlot)
		completed = true
		if e.cfg.Metrics != nil {
			finalSnap := res.task.snapshot()
			e.cfg.Metrics.ExecTasksTotal.Inc(finalSnap.Status, strconv.FormatBool(res.task.wasDetached()))
		}
	}()

	return e.awaitOrDetachTaskDuration(ctx, ws.ID, res.task, res.taskCancel, "run_command", remWait, timeoutSec, engine, queueWaitMS, waitSec >= timeoutSec && remWait > 0)
}

type reservedRunCommand struct {
	taskCtx      context.Context
	task         *commandTask
	taskCancel   context.CancelFunc
	workdirSpec  *WorkdirSandboxSpec
	releaseSlot  func()
	wsRoot       string
	primaryMount string
	roDeps       []ReadOnlyDepMount
}

// isReadOnlyBaseline reports whether ws is an immutable read-only HEAD baseline
// that must never be mutated directly (RFC-0026).
func isReadOnlyBaseline(ws workspace.Workspace) bool {
	return ws.Immutable || ws.Kind.Normalized() == workspace.KindBaseline
}

func (e *Executor) checkExecWorkspaceState(ws workspace.Workspace, getErr error, ceiling workspace.PermissionMode, args map[string]any) ([]ReadOnlyDepMount, string, CallResult, bool) {
	if getErr != nil {
		return nil, "", errorResultWithCode(classifyWorkspaceLookupError(getErr), "%s", getErr.Error()), false
	}
	if isReadOnlyBaseline(ws) {
		return nil, "", errorResultWithCode(toolspec.ErrCodeBaselineImmutable, "workspace %q is an immutable baseline; call fork_workspace(source_workspace_id=%q, purpose=...) to create a conversation-scoped writable worktree first", ws.ID, ws.ID), false
	}
	if !workspace.CapMode(ceiling, ws.Mode).Allows(workspace.ModeExec) {
		return nil, "", errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: workspace %q mode %q does not allow \"run_command\" (exec)", ws.ID, ws.Mode), false
	}
	roDeps, primaryMnt, depErrCode, depErr := e.resolveReadOnlyDeps(ws, args)
	if depErr != nil {
		return nil, "", errorResultWithCode(depErrCode, "%s", depErr.Error()), false
	}
	return roDeps, primaryMnt, CallResult{}, true
}

func (e *Executor) reserveRunCommandTask(
	ctx context.Context,
	wsID string,
	args map[string]any,
	argv []string,
	ceiling workspace.PermissionMode,
	waitSec, timeoutSec int,
	queueDeadline, busyWaitDeadline time.Time,
) (reservedRunCommand, CallResult, bool) {
	waitForBusyTask := func(busyID string, busyTask *commandTask) (CallResult, bool) {
		remWait := time.Until(busyWaitDeadline)
		if waitSec <= 0 || remWait <= 0 || busyTask == nil {
			return errorResultWithCode(toolspec.ErrCodeBusyTask, "%s", busyTaskMessage(wsID, busyID, busyTask)), false
		}
		timer := time.NewTimer(remWait)
		defer timer.Stop()
		select {
		case <-busyTask.done:
			return CallResult{}, true
		case <-ctx.Done():
			return errorResultWithCode(toolspec.ErrCodeInternal, "run_command canceled while waiting for running task %q: %v", busyID, ctx.Err()), false
		case <-timer.C:
			return errorResultWithCode(toolspec.ErrCodeBusyTask, "%s", busyTaskMessage(wsID, busyID, busyTask)), false
		}
	}

	for {
		// Fail fast on missing workspace, insufficient permissions, or an already-running task
		// before blocking on the global execution semaphore.
		preUnlock := e.cfg.Registry.Lock(wsID)
		preWS, _, preErr := e.resolveWorkspaceByID(ctx, wsID, args)
		busyID := ""
		var busyTask *commandTask
		if preErr == nil && !preWS.Immutable && workspace.CapMode(ceiling, preWS.Mode).Allows(workspace.ModeExec) {
			busyID, busyTask = e.tasks.LookupRunningForWorkspace(wsID)
		}
		preUnlock()
		if busyID != "" {
			if busyRes, retry := waitForBusyTask(busyID, busyTask); !retry {
				return reservedRunCommand{}, busyRes, false
			}
			continue
		}
		if _, _, errRes, ok := e.checkExecWorkspaceState(preWS, preErr, ceiling, args); !ok {
			return reservedRunCommand{}, errRes, false
		}

		slotWaitBudget := time.Duration(0)
		if waitSec > 0 {
			slotWaitBudget = time.Until(queueDeadline)
			if slotWaitBudget <= 0 {
				return reservedRunCommand{}, errorResultWithCode(toolspec.ErrCodeExecSlotsFull, "run_command timed out waiting for execution slot"), false
			}
		}
		release, _, slotErrRes, ok := e.acquireExecSlotBounded(ctx, slotWaitBudget, "run_command")
		if !ok {
			return reservedRunCommand{}, slotErrRes, false
		}

		// Re-check workspace existence, permission, ro_deps, and active task under sorted locks
		// so concurrent mutations/deletes cannot race between ro_dep resolution and reservation.
		unlock := e.cfg.Registry.Lock(wsID)
		freshWS, _, err := e.resolveWorkspaceByID(ctx, wsID, args)
		roDeps, primaryMnt, stateErrRes, stateOK := e.checkExecWorkspaceState(freshWS, err, ceiling, args)
		if !stateOK {
			unlock()
			release()
			return reservedRunCommand{}, stateErrRes, false
		}
		depIDs := make([]string, 0, len(roDeps))
		for _, dep := range roDeps {
			if dep.WorkspaceID != "" {
				depIDs = append(depIDs, dep.WorkspaceID)
			}
		}
		if len(depIDs) > 0 {
			unlock()
			allIDs := append([]string{wsID}, depIDs...)
			unlockAll := lockWorkspacesSorted(e.cfg.Registry, allIDs)
			freshWS, _, err = e.resolveWorkspaceByID(ctx, wsID, args)
			roDeps, primaryMnt, stateErrRes, stateOK = e.checkExecWorkspaceState(freshWS, err, ceiling, args)
			if !stateOK {
				unlockAll()
				release()
				return reservedRunCommand{}, stateErrRes, false
			}
			newDepIDs := make([]string, 0, len(roDeps))
			for _, dep := range roDeps {
				if dep.WorkspaceID != "" {
					newDepIDs = append(newDepIDs, dep.WorkspaceID)
				}
			}
			if !sameStringSet(depIDs, newDepIDs) {
				unlockAll()
				release()
				continue
			}
			unlock = unlockAll
		}
		reqCtx, cancelFn := context.WithTimeout(e.bgCtx, time.Duration(timeoutSec)*time.Second)
		reservedTask, resBusyID, resBusyTask, resErr := e.tasks.reserveWithConflictAndDeps(wsID, wsID, depIDs, argv, cancelFn, true)
		wsRoot := freshWS.Root
		if resErr == nil && resBusyID == "" && reservedTask != nil {
			reservedTask.setOwner(SessionOwnerFromContext(ctx))
			reservedTask.setWorkspaceMeta(freshWS.Branch, freshWS.Purpose)
			if h, ok, _ := ComputeWorktreeFingerprint(ctx, wsRoot); ok {
				reservedTask.mu.Lock()
				reservedTask.startTreeHash = h
				reservedTask.mu.Unlock()
			}
		}
		unlock()

		if resErr != nil {
			cancelFn()
			release()
			return reservedRunCommand{}, errorResultWithCode(toolspec.ErrCodeInternal, "reserve task failed: %v", resErr), false
		}
		if resBusyID != "" {
			cancelFn()
			// Release execSem before waiting on the competing workspace task to avoid slot starvation/deadlock.
			release()
			if busyRes, retry := waitForBusyTask(resBusyID, resBusyTask); !retry {
				return reservedRunCommand{}, busyRes, false
			}
			continue
		}
		if qRes, exceeded := e.checkWorkspaceQuota(freshWS.ID, wsRoot, 0); exceeded {
			e.tasks.Abort(reservedTask)
			release()
			return reservedRunCommand{}, qRes, false
		}

		var workdirSpec *WorkdirSandboxSpec
		if workdirID := strings.TrimSpace(optionalString(args, "workdir_id", "")); workdirID != "" {
			cfgSnap := e.cfgSnapshot()
			if cfgSnap.Workdirs == nil {
				e.tasks.Abort(reservedTask)
				release()
				return reservedRunCommand{}, errorResultWithCode(toolspec.ErrCodeInvalidParams, "workdir_id %q specified, but workdir bridge is not enabled on this agent", workdirID), false
			}
			if accErr := cfgSnap.Workdirs.CheckWorkdirAccess(ctx, workdirID); accErr != nil {
				e.tasks.Abort(reservedTask)
				release()
				return reservedRunCommand{}, errorResultWithCode(classifyWorkdirToolError(accErr), "%s", accErr.Error()), false
			}
			spec, wdErr := cfgSnap.Workdirs.ResolveWorkdirSandbox(workdirID, strings.TrimSpace(optionalString(args, "repo", "")))
			if wdErr != nil {
				e.tasks.Abort(reservedTask)
				release()
				return reservedRunCommand{}, errorResultWithCode(classifyWorkdirToolError(wdErr), "resolve workdir %q sandbox mounts: %v", workdirID, wdErr), false
			}
			workdirSpec = &spec
		}

		return reservedRunCommand{
			task:         reservedTask,
			taskCtx:      reqCtx,
			taskCancel:   cancelFn,
			wsRoot:       wsRoot,
			roDeps:       roDeps,
			primaryMount: primaryMnt,
			workdirSpec:  workdirSpec,
			releaseSlot:  release,
		}, CallResult{}, true
	}
}

func (e *Executor) resolveWaitAndTimeout(args map[string]any, defaultTimeoutSec, maxTimeoutSec int) (waitSec, timeoutSec int) {
	timeoutSec = clampInt(optionalInt(args, "timeout_seconds", defaultTimeoutSec), 1, maxTimeoutSec)
	waitSec = e.cfg.DefaultCommandWaitSeconds
	if rawWait, exists := args["wait_seconds"]; exists && rawWait != nil {
		waitSec = clampInt(optionalInt(args, "wait_seconds", waitSec), 0, maxTimeoutSec)
	} else if waitSec <= 0 {
		waitSec = timeoutSec
	} else {
		waitSec = clampInt(waitSec, 0, maxTimeoutSec)
	}
	if waitSec > timeoutSec {
		waitSec = timeoutSec
	}
	return waitSec, timeoutSec
}

func (e *Executor) acquireExecSlotBounded(ctx context.Context, maxWait time.Duration, toolLabel string) (func(), int64, CallResult, bool) {
	return e.acquireSemSlotBounded(ctx, e.execSem, maxWait, toolLabel, true)
}

func (e *Executor) acquireRemoteExecSlot(ctx context.Context, waitSec int, toolLabel string) (func(), int64, CallResult, bool) {
	sem := e.remoteExecSem
	if sem == nil {
		sem = e.execSem
	}
	return e.acquireSemSlotBounded(ctx, sem, time.Duration(waitSec)*time.Second, toolLabel, false)
}

func (e *Executor) acquireSemSlotBounded(ctx context.Context, sem chan struct{}, maxWait time.Duration, toolLabel string, trackLocalMetric bool) (func(), int64, CallResult, bool) {
	waitStart := time.Now()
	if maxWait <= 0 {
		select {
		case sem <- struct{}{}:
		default:
			return nil, 0, errorResultWithCode(toolspec.ErrCodeExecSlotsFull, "%s concurrency limit reached (%d active slots); retry shortly", toolLabel, cap(sem)), false
		}
	} else {
		slotWait := minDuration(maxWait, 10*time.Second)
		slotCtx, slotCancel := context.WithTimeout(ctx, slotWait)
		select {
		case sem <- struct{}{}:
			slotCancel()
		case <-slotCtx.Done():
			slotCancel()
			if ctx.Err() != nil {
				return nil, 0, errorResultWithCode(toolspec.ErrCodeInternal, "%s canceled while waiting for execution slot: %v", toolLabel, ctx.Err()), false
			}
			return nil, 0, errorResultWithCode(toolspec.ErrCodeExecSlotsFull, "%s timed out waiting for execution slot", toolLabel), false
		}
	}
	queueWaitMS := time.Since(waitStart).Milliseconds()
	if trackLocalMetric && e.cfg.Metrics != nil {
		e.cfg.Metrics.ExecSlotsInUse.Add(1)
	}

	var releaseOnce sync.Once
	releaseSlot := func() {
		releaseOnce.Do(func() {
			<-sem
			if trackLocalMetric && e.cfg.Metrics != nil {
				e.cfg.Metrics.ExecSlotsInUse.Add(-1)
			}
		})
	}
	return releaseSlot, queueWaitMS, CallResult{}, true
}

func (e *Executor) awaitOrDetachTask(ctx context.Context, displayWSID string, task *commandTask, taskCancel context.CancelFunc, pollTool string, waitSec, timeoutSec int, engine string, queueWaitMS int64) CallResult {
	return e.awaitOrDetachTaskDuration(ctx, displayWSID, task, taskCancel, pollTool, time.Duration(waitSec)*time.Second, timeoutSec, engine, queueWaitMS, waitSec >= timeoutSec)
}

func (e *Executor) awaitOrDetachTaskDuration(ctx context.Context, displayWSID string, task *commandTask, taskCancel context.CancelFunc, pollTool string, waitDur time.Duration, timeoutSec int, engine string, queueWaitMS int64, waitUntilDone bool) CallResult {
	consoleURL := e.WorkspaceConsoleURL(task.sourceWSID, "diff")
	red := e.cfgSnapshot().Redactor
	if waitDur <= 0 {
		detached := queueWaitMS > 0
		if detached {
			task.markDetachedIfRunning()
		}
		snap := task.snapshot()
		res := taskStatusResultRedacted(displayWSID, task, snap, detached, -1, MaxCommandOutputBytes, pollTool, consoleURL, red)
		res.Telemetry.QueueWaitMS = queueWaitMS
		res.Telemetry.Engine = engine
		return res
	}

	if waitUntilDone || waitDur >= time.Duration(timeoutSec)*time.Second {
		select {
		case <-task.done:
			snap := task.snapshot()
			return taskCompletionResultRedacted(displayWSID, task, snap, engine, queueWaitMS, -1, MaxCommandOutputBytes, pollTool, consoleURL, red)
		case <-ctx.Done():
			taskCancel()
			waitTaskDoneBounded(task.done, cancelWaitTimeout)
			r := errorResultWithCode(toolspec.ErrCodeInternal, "%s canceled: %v", pollTool, ctx.Err())
			r.Telemetry.QueueWaitMS = queueWaitMS
			r.Telemetry.Engine = engine
			return r
		}
	}

	waitTimer := time.NewTimer(waitDur)
	defer waitTimer.Stop()

	select {
	case <-task.done:
		snap := task.snapshot()
		return taskCompletionResultRedacted(displayWSID, task, snap, engine, queueWaitMS, -1, MaxCommandOutputBytes, pollTool, consoleURL, red)
	case <-waitTimer.C:
		task.markDetachedIfRunning()
		snap := task.snapshot()
		res := taskStatusResultRedacted(displayWSID, task, snap, true, -1, MaxCommandOutputBytes, pollTool, consoleURL, red)
		res.Telemetry.QueueWaitMS = queueWaitMS
		res.Telemetry.Engine = engine
		return res
	case <-ctx.Done():
		taskCancel()
		waitTaskDoneBounded(task.done, cancelWaitTimeout)
		r := errorResultWithCode(toolspec.ErrCodeInternal, "%s canceled: %v", pollTool, ctx.Err())
		r.Telemetry.QueueWaitMS = queueWaitMS
		r.Telemetry.Engine = engine
		return r
	}
}

func sandboxMountName(repo, fallbackID string) string {
	clean := strings.TrimSpace(repo)
	clean = strings.TrimSuffix(clean, ".git")
	clean = strings.ReplaceAll(clean, `\`, "/")
	base := path.Base(strings.Trim(clean, "/"))
	if base != "" && base != "." && base != "/" && workspace.ValidateRoDepMountName(base) == nil {
		return base
	}
	fallback := strings.TrimSpace(fallbackID)
	if fallback != "" && workspace.ValidateRoDepMountName(fallback) == nil {
		return fallback
	}
	return "main"
}

func (e *Executor) resolveReadOnlyDeps(primaryWS workspace.Workspace, args map[string]any) ([]ReadOnlyDepMount, string, toolspec.ErrorCode, error) {
	var specs []workspace.RoDepSpec
	rawDeps, hasExplicit := args["ro_deps"]
	if hasExplicit && rawDeps != nil {
		depStrs, err := parseOptionalStringSlice(args, "ro_deps")
		if err != nil {
			return nil, "", toolspec.ErrCodeInvalidParams, err
		}
		if len(depStrs) > 4 {
			return nil, "", toolspec.ErrCodeInvalidParams, fmt.Errorf("ro_deps supports at most 4 sibling dependencies (got %d)", len(depStrs))
		}
		specs = make([]workspace.RoDepSpec, 0, len(depStrs))
		for _, raw := range depStrs {
			spec, parseErr := workspace.ParseRoDepSpec(raw)
			if parseErr != nil {
				return nil, "", toolspec.ErrCodeInvalidParams, parseErr
			}
			specs = append(specs, spec)
		}
	} else if len(primaryWS.RoDeps) > 0 {
		specs = primaryWS.RoDeps
	}
	if len(specs) == 0 {
		return nil, "", toolspec.ErrCodeOK, nil
	}
	if len(specs) > 4 {
		return nil, "", toolspec.ErrCodeInvalidParams, fmt.Errorf("ro_deps supports at most 4 sibling dependencies (got %d)", len(specs))
	}

	primaryMount := sandboxMountName(primaryWS.Repo, primaryWS.ID)
	seenIDs := map[string]bool{primaryWS.ID: true}
	seenMounts := map[string]bool{strings.ToLower(primaryMount): true}
	deps := make([]ReadOnlyDepMount, 0, len(specs))

	for _, spec := range specs {
		depID := strings.TrimSpace(spec.WorkspaceID)
		if seenIDs[depID] {
			return nil, "", toolspec.ErrCodeInvalidParams, fmt.Errorf("duplicate or self-referencing ro_dep %q", depID)
		}
		depWS, getErr := e.cfg.Registry.Get(depID)
		if getErr != nil {
			return nil, "", toolspec.ClassifyWorkspaceOrPathError(getErr), fmt.Errorf("read-only dependency workspace %q for %q unavailable: %w", depID, primaryWS.ID, getErr)
		}
		info, statErr := os.Stat(depWS.Root)
		if statErr != nil || !info.IsDir() {
			return nil, "", toolspec.ErrCodeWSNotFound, fmt.Errorf("read-only dependency workspace %q directory unavailable", depID)
		}
		seenIDs[depID] = true
		depMount := strings.TrimSpace(spec.MountName)
		if depMount == "" {
			depMount = sandboxMountName(depWS.Repo, depWS.ID)
		}
		if err := workspace.ValidateRoDepMountName(depMount); err != nil {
			return nil, "", toolspec.ErrCodeInvalidParams, err
		}
		key := strings.ToLower(depMount)
		if seenMounts[key] {
			return nil, "", toolspec.ErrCodeInvalidParams, fmt.Errorf("duplicate multi-repo mount name %q for ro_dep %q", depMount, depID)
		}
		seenMounts[key] = true
		deps = append(deps, ReadOnlyDepMount{
			WorkspaceID: depWS.ID,
			MountName:   depMount,
			HostRoot:    depWS.Root,
		})
	}
	return deps, primaryMount, toolspec.ErrCodeOK, nil
}

func lockWorkspacesSorted(reg *workspace.Registry, ids []string) func() {
	seen := make(map[string]bool, len(ids))
	uniq := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		uniq = append(uniq, id)
	}
	sort.Strings(uniq)
	unlocks := make([]func(), 0, len(uniq))
	for _, id := range uniq {
		unlocks = append(unlocks, reg.Lock(id))
	}
	return func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
	}
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := make(map[string]int, len(a))
	for _, s := range a {
		m[s]++
	}
	for _, s := range b {
		m[s]--
		if m[s] < 0 {
			return false
		}
	}
	return true
}

func taskCompletionResultRedacted(wsID string, task *commandTask, snap taskSnapshot, engine string, queueWaitMS int64, offsetBytes, maxBytes int, pollTool, consoleURL string, red *redact.Redactor) CallResult {
	if snap.ExecErr != "" {
		code := toolspec.ErrCodeInternal
		switch {
		case isSandboxUnavailableErr(snap.ExecErr):
			code = toolspec.ErrCodeSandboxUnavailable
		case strings.Contains(snap.ExecErr, "per-workspace quota"):
			code = toolspec.ErrCodeQuotaExceeded
		}
		errMsg := snap.ExecErr
		if red != nil {
			errMsg = red.RedactString(errMsg)
		}
		r := errorResultWithCode(code, "%s", errMsg)
		r.Telemetry.QueueWaitMS = queueWaitMS
		r.Telemetry.Engine = engine
		r.Telemetry.TaskID = snap.ID
		r.Telemetry.TaskStatus = snap.Status
		return r
	}
	res := taskStatusResultRedacted(wsID, task, snap, false, offsetBytes, maxBytes, pollTool, consoleURL, red)
	res.Telemetry.QueueWaitMS = queueWaitMS
	res.Telemetry.Engine = engine
	return res
}
