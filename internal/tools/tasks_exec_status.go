package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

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
		ws, _, err := e.resolveWorkspaceByID(ctx, wsID, args)
		if err != nil {
			res := errorResultWithCode(classifyWorkspaceLookupError(err), "%s", err.Error())
			res.Telemetry.Workspace = toolspec.WorkspaceSnapshot{ID: wsID}
			res.Telemetry.Action = "task_status"
			return res
		}
		wsID = ws.ID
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
