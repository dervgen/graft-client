package tools

import (
	"context"
	"encoding/json"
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

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/redact"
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
		return nil, "", errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(getErr), "%s", getErr.Error()), false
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
		preWS, preErr := e.cfg.Registry.Get(wsID)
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
		freshWS, err := e.cfg.Registry.Get(wsID)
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
			freshWS, err = e.cfg.Registry.Get(wsID)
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

func (e *Executor) execRunCommandStatus(ctx context.Context, ws workspace.Workspace, args map[string]any) CallResult {
	return e.execTaskStatusByLookup(ctx, args, ws.ID, "run_command", func(taskID string) (*commandTask, bool) {
		return e.tasks.Get(ws.ID, taskID)
	})
}

func (e *Executor) execTaskStatus(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	wsID := strings.TrimSpace(optionalString(args, "workspace_id", ""))
	runner := strings.ToLower(strings.TrimSpace(optionalString(args, "runner", "auto")))
	if runner == "" {
		runner = "auto"
	}
	if runner != "auto" && runner != "local" && runner != "ssh" && runner != "colab" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported runner %q: expected auto, local, ssh, or colab", runner)
	}
	if runner == "local" && wsID == "" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"workspace_id\" is required when runner='local'")
	}

	var snap toolspec.WorkspaceSnapshot
	if wsID != "" {
		ws, err := e.cfg.Registry.Get(wsID)
		if err != nil {
			res := errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error())
			res.Telemetry.Workspace = toolspec.WorkspaceSnapshot{ID: wsID}
			res.Telemetry.Action = "task_status"
			return res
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
			res := errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: workspace %q mode %q does not allow task_status (exec)", ws.ID, ws.Mode)
			res.Telemetry.Workspace = snap
			res.Telemetry.Action = "task_status"
			return res
		}
	}

	var matchedEngine string
	res := e.execTaskStatusByLookup(ctx, args, wsID, "task_status", func(taskID string) (*commandTask, bool) {
		switch runner {
		case "local":
			t, ok := e.tasks.Get(wsID, taskID)
			if ok {
				matchedEngine = "sandbox"
			}
			return t, ok
		case "ssh":
			t, ok := e.tasks.GetByPrefix("ssh:", taskID)
			if !ok || t.sourceWSID != wsID {
				return nil, false
			}
			matchedEngine = "ssh"
			return t, true
		case "colab":
			t, ok := e.tasks.GetByPrefix("colab:", taskID)
			if !ok || t.sourceWSID != wsID {
				return nil, false
			}
			matchedEngine = "colab"
			return t, true
		default:
			if wsID != "" {
				if t, ok := e.tasks.Get(wsID, taskID); ok {
					matchedEngine = "sandbox"
					return t, true
				}
			}
			if t, ok := e.tasks.GetByPrefix("action:", taskID); ok && t.sourceWSID == wsID {
				matchedEngine = "action_async"
				return t, true
			}
			if t, ok := e.tasks.GetByPrefix("ssh:", taskID); ok && t.sourceWSID == wsID {
				matchedEngine = "ssh"
				return t, true
			}
			if t, ok := e.tasks.GetByPrefix("colab:", taskID); ok && t.sourceWSID == wsID {
				matchedEngine = "colab"
				return t, true
			}
			return nil, false
		}
	})
	if wsID != "" {
		res.Telemetry.Workspace = snap
		if !res.IsError {
			e.cfg.Registry.Touch(wsID)
		}
	}
	res.Telemetry.Action = "task_status"
	if matchedEngine != "" {
		res.Telemetry.Engine = matchedEngine
	}
	return res
}

func (e *Executor) checkTaskOwner(ctx context.Context, task *commandTask, providedHandle string) (CallResult, bool) {
	if task == nil {
		return CallResult{}, true
	}
	caller := SessionOwnerFromContext(ctx)
	if task.sourceWSID != "" && e.leases != nil {
		if _, err := e.leases.CheckAccessWithHandle(task.sourceWSID, caller, providedHandle); err != nil {
			return errorResultWithCode(toolspec.ErrCodeSessionMismatch, "%s", err.Error()), false
		}
		if lease, hasLease := e.leases.Get(task.sourceWSID); hasLease && lease.LeaseHandleHash != "" {
			return CallResult{}, true
		}
	}
	if owner := task.getOwner(); owner.ConflictsWith(caller) {
		return errorResultWithCode(toolspec.ErrCodeSessionMismatch, "%s: task %q belongs to another session (%s) on workspace %q", ErrSessionMismatch, task.id, owner.DisplayID(), task.sourceWSID), false
	}
	return CallResult{}, true
}

func (e *Executor) execTaskStatusByLookup(ctx context.Context, args map[string]any, displayWSID, pollTool string, lookup func(taskID string) (*commandTask, bool)) CallResult {
	taskID, err := requiredString(args, "task_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	task, ok := lookup(taskID)
	if !ok {
		return errorResultWithCode(toolspec.ErrCodeNotFound, "task %q not found", taskID)
	}
	if errRes, allowed := e.checkTaskOwner(ctx, task, optionalString(args, "lease_handle", "")); !allowed {
		return errRes
	}

	offsetBytes := -1
	if rawOff, exists := args["offset_bytes"]; exists && rawOff != nil {
		offsetBytes = optionalInt(args, "offset_bytes", 0)
		if offsetBytes < 0 {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "offset_bytes must be >= 0")
		}
	}
	maxBytes := clampInt(optionalInt(args, "max_bytes", maxTaskOutputPageLen), minDiffPageBytes, maxTaskOutputPageLen)

	snap := task.snapshot()
	if displayWSID == "" {
		displayWSID = snap.Workspace
	}
	return taskCompletionResultRedacted(displayWSID, task, snap, "", 0, offsetBytes, maxBytes, pollTool, e.WorkspaceConsoleURL(task.sourceWSID, "diff"), e.cfgSnapshot().Redactor)
}

func (e *Executor) execRunCommandKill(ctx context.Context, ws workspace.Workspace, args map[string]any) CallResult {
	return e.execTaskKillByLookup(ctx, args, ws.ID, func(taskID string) (*commandTask, bool) {
		return e.tasks.Get(ws.ID, taskID)
	})
}

func (e *Executor) execTaskKillByLookup(ctx context.Context, args map[string]any, displayWSID string, lookup func(taskID string) (*commandTask, bool)) CallResult {
	taskID, err := requiredString(args, "task_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	task, ok := lookup(taskID)
	if !ok {
		return errorResultWithCode(toolspec.ErrCodeNotFound, "task %q not found", taskID)
	}
	if errRes, allowed := e.checkTaskOwner(ctx, task, optionalString(args, "lease_handle", "")); !allowed {
		return errRes
	}

	task.cancel()
	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	select {
	case <-task.done:
	case <-waitCtx.Done():
	}

	snap := task.snapshot()
	if snap.ExecErr != "" {
		code := toolspec.ErrCodeInternal
		if isSandboxUnavailableErr(snap.ExecErr) {
			code = toolspec.ErrCodeSandboxUnavailable
		}
		r := errorResultWithCode(code, "%s", snap.ExecErr)
		r.Telemetry.TaskID = snap.ID
		r.Telemetry.TaskStatus = snap.Status
		return r
	}
	output, truncated := task.outBuf.RenderHeadTail()
	if red := e.cfgSnapshot().Redactor; red != nil {
		output = red.RedactString(output)
	}
	if snap.Truncated {
		truncated = true
	}

	if displayWSID == "" {
		displayWSID = snap.Workspace
	}
	payloadMap := map[string]any{
		"workspace_id": displayWSID,
		"task_id":      snap.ID,
		"argv":         snap.Argv,
		"status":       snap.Status,
		"exit_code":    snap.ExitCode,
		"duration_ms":  snap.DurationMS,
		"timed_out":    snap.TimedOut,
		"truncated":    truncated,
		"output":       output,
	}
	if branch, purpose := task.workspaceMeta(); branch != "" || purpose != "" {
		if branch != "" {
			payloadMap["branch"] = branch
		}
		if purpose != "" {
			payloadMap["purpose"] = purpose
		}
	}
	if snap.Status == taskStatusRunning {
		payloadMap["cancellation_pending"] = true
		payloadMap["message"] = "termination signal sent; process group did not exit within 5s and shutdown remains in progress"
	}
	payload, _ := json.MarshalIndent(payloadMap, "", "  ")
	return CallResult{
		Text:    string(payload),
		IsError: false,
		Telemetry: toolspec.CallTelemetry{
			Action:     "kill",
			ErrorCode:  toolspec.ErrCodeOK,
			Outcome:    "ok",
			TaskID:     snap.ID,
			TaskStatus: snap.Status,
			ExitCode:   snap.ExitCode,
			Truncated:  truncated,
		},
	}
}

func taskStatusResultRedacted(wsID string, task *commandTask, snap taskSnapshot, detached bool, offsetBytes, maxBytes int, pollTool, consoleURL string, red *redact.Redactor) CallResult {
	var output string
	var truncated bool
	var nextOffset int
	var totalBytes int64
	var capturedLen int
	var pagedCap bool

	if offsetBytes >= 0 {
		rawBytes, total, pagedOv := task.outBuf.PagedSnapshot()
		totalBytes = total
		s := string(rawBytes)
		// P1-7: Apply full-buffer redaction before slicing so secrets spanning write chunk boundaries never leak.
		if red != nil {
			s = red.RedactString(s)
		}
		capturedLen = len(s)
		pagedCap = pagedOv
		if offsetBytes >= capturedLen {
			output = ""
			nextOffset = capturedLen
			truncated = pagedOv
		} else {
			start := adjustUTF8OffsetStart(s, offsetBytes)
			end := minInt(start+maxBytes, capturedLen)
			end = adjustUTF8OffsetEnd(s, start, end)
			output = s[start:end]
			nextOffset = end
			truncated = end < capturedLen || pagedOv
		}
	} else {
		totalBytes = task.outBuf.TotalBytes()
		output, truncated = task.outBuf.RenderHeadTail()
		if red != nil {
			output = red.RedactString(output)
		}
		if snap.Truncated {
			truncated = true
		}
	}

	body := map[string]any{
		"workspace_id": wsID,
		"task_id":      snap.ID,
		"argv":         snap.Argv,
		"status":       snap.Status,
		"duration_ms":  snap.DurationMS,
		"timed_out":    snap.TimedOut,
		"truncated":    truncated,
		"total_bytes":  totalBytes,
	}
	if branch, purpose := task.workspaceMeta(); branch != "" || purpose != "" {
		if branch != "" {
			body["branch"] = branch
		}
		if purpose != "" {
			body["purpose"] = purpose
		}
	}
	if snap.Status == taskStatusRunning {
		body["elapsed_ms"] = snap.DurationMS
		body["output_preview"] = output
		if detached {
			if pollTool == "" {
				pollTool = "run_command"
			}
			var pollHint, cancelHint string
			switch pollTool {
			case "ssh_exec", "ssh_run_task":
				if task != nil && task.sourceWSID != "" {
					pollHint = fmt.Sprintf("task_status(workspace_id=%q, task_id=%q, runner='ssh')", task.sourceWSID, snap.ID)
					cancelHint = fmt.Sprintf("task_cancel(workspace_id=%q, task_id=%q, runner='ssh')", task.sourceWSID, snap.ID)
				} else {
					pollHint = fmt.Sprintf("task_status(task_id=%q, runner='ssh')", snap.ID)
					cancelHint = fmt.Sprintf("task_cancel(task_id=%q, runner='ssh')", snap.ID)
				}
			case "colab_exec", "colab_run_task":
				if task != nil && task.sourceWSID != "" {
					pollHint = fmt.Sprintf("task_status(workspace_id=%q, task_id=%q, runner='colab')", task.sourceWSID, snap.ID)
					cancelHint = fmt.Sprintf("task_cancel(workspace_id=%q, task_id=%q, runner='colab')", task.sourceWSID, snap.ID)
				} else {
					pollHint = fmt.Sprintf("task_status(task_id=%q, runner='colab')", snap.ID)
					cancelHint = fmt.Sprintf("task_cancel(task_id=%q, runner='colab')", snap.ID)
				}
			default:
				if wsID != "" {
					pollHint = fmt.Sprintf("task_status(workspace_id=%q, task_id=%q)", wsID, snap.ID)
					cancelHint = fmt.Sprintf("task_cancel(workspace_id=%q, task_id=%q)", wsID, snap.ID)
				} else {
					pollHint = fmt.Sprintf("task_status(task_id=%q)", snap.ID)
					cancelHint = fmt.Sprintf("task_cancel(task_id=%q)", snap.ID)
				}
			}
			body["message"] = fmt.Sprintf("command exceeded wait window and continues running in background; poll read-only %s or cancel with %s", pollHint, cancelHint)
		}
	} else {
		body["exit_code"] = snap.ExitCode
		body["output"] = output
		if offsetBytes < 0 && (snap.Status == taskStatusFailed || snap.Status == taskStatusTimedOut) {
			rawFull, totalSnap, pagedOv := task.outBuf.PagedSnapshot()
			rawFullStr := string(rawFull)
			if red != nil {
				rawFullStr = red.RedactString(rawFullStr)
			}
			var summary *FailureSummary
			if pagedOv || totalSnap > int64(len(rawFull)) {
				// Prefer the tail-preserving truncated output when the 2 MiB paged prefix dropped the final failure.
				summary = ExtractFailureSummary(output, snap.Argv)
				if summary == nil {
					summary = ExtractFailureSummary(rawFullStr, snap.Argv)
				}
			} else {
				summary = ExtractFailureSummary(rawFullStr, snap.Argv)
			}
			if summary != nil {
				body["error_summary"] = summary
			}
		}
	}
	if offsetBytes >= 0 {
		body["offset_bytes"] = minInt(offsetBytes, capturedLen)
		body["next_offset"] = nextOffset
		body["output"] = output
		if pagedCap {
			body["paging_capped"] = true
		}
	}
	if consoleURL != "" {
		body["console_url"] = consoleURL
	}

	payload, _ := json.MarshalIndent(body, "", "  ")
	isErr := snap.Status == taskStatusFailed || snap.Status == taskStatusTimedOut
	errCode := toolspec.ErrCodeOK
	switch snap.Status {
	case taskStatusTimedOut:
		errCode = toolspec.ErrCodeCmdTimeout
	case taskStatusFailed:
		errCode = toolspec.ErrCodeCmdNonZeroExit
	}
	return CallResult{
		Text:    string(payload),
		IsError: isErr,
		Telemetry: toolspec.CallTelemetry{
			ErrorCode:        errCode,
			Outcome:          toolspec.OutcomeForErrorCode(errCode),
			TaskID:           snap.ID,
			TaskStatus:       snap.Status,
			ExitCode:         snap.ExitCode,
			TotalBytes:       totalBytes,
			Truncated:        truncated,
			Paginated:        offsetBytes > 0,
			Detached:         detached,
			ExecutedArgv:     append([]string(nil), snap.Argv...),
			VerifiedTreeHash: snap.StartTreeHash,
		},
	}
}
