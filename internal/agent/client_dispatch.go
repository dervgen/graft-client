package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/solum/core/trace"
)

func (r *Runner) handleToolCall(parentCtx context.Context, call protocol.CallRequest) {
	started := time.Now()
	if call.SessionID != "" {
		parentCtx = trace.ContextWithSession(parentCtx, call.SessionID)
	}
	parentCtx = trace.ContextWithAttribution(parentCtx, trace.Attribution{
		ClientSessionID: call.ClientSessionID,
		ParentSessionID: call.ParentSessionID,
		SubAgentID:      call.SubAgentID,
		SubAgentRole:    call.SubAgentRole,
		Source:          trace.AttributionSource(call.AttributionSource),
	})
	var callCtx context.Context
	var cancel context.CancelFunc
	if call.DeadlineUnixMS > 0 {
		callCtx, cancel = context.WithDeadline(parentCtx, time.UnixMilli(call.DeadlineUnixMS))
	} else {
		callCtx, cancel = context.WithCancel(parentCtx)
	}
	r.mu.Lock()
	if _, exists := r.inFlight[call.CallID]; exists {
		r.mu.Unlock()
		cancel()
		if r.logger != nil {
			r.logger.WarnContext(parentCtx, "ignoring duplicate in-flight call_id", "call_id", call.CallID)
		}
		return
	}
	r.inFlight[call.CallID] = cancel
	r.mu.Unlock()
	defer func() {
		cancel()
		r.mu.Lock()
		delete(r.inFlight, call.CallID)
		r.mu.Unlock()
	}()

	escapedCallID := url.PathEscape(call.CallID)
	callCfg := r.cfgSnapshot()

	// Fast ack before invoking tool logic.
	if err := doJSON(callCtx, r.httpCli, http.MethodPost, callCfg.ConsoleURL+"/api/v1/agent/calls/"+escapedCallID+"/ack", r.getToken(), protocol.CallAckRequest{
		AcceptedAt: time.Now().UnixMilli(),
	}, nil); err != nil && r.logger != nil && callCtx.Err() == nil {
		r.logger.WarnContext(callCtx, "failed to submit call ack", "call_id", call.CallID, "error", err)
	}

	var seq int64
	var chunkMu sync.Mutex
	emitChunk := func(stream, data string) {
		if data == "" {
			return
		}
		data = truncateTailUTF8(data, protocol.MaxChunkBytes)
		chunkMu.Lock()
		s := seq
		seq++
		chunkMu.Unlock()
		if err := doJSON(callCtx, r.httpCli, http.MethodPost, callCfg.ConsoleURL+"/api/v1/agent/calls/"+escapedCallID+"/chunk", r.getToken(), protocol.CallChunkRequest{
			Seq:    s,
			Stream: stream,
			Data:   data,
		}, nil); err != nil && r.logger != nil && callCtx.Err() == nil {
			r.logger.WarnContext(callCtx, "failed to submit call chunk", "call_id", call.CallID, "seq", s, "stream", stream, "error", err)
		}
	}

	var res protocol.CallResult
	if panicked, fp := safeCall("exec:"+call.Tool, r.logger, r.panicCallback(), func() {
		res = r.exec.Execute(callCtx, call, emitChunk)
	}); panicked {
		res = panicCallResult("exec:"+call.Tool, fp)
	}
	if strings.TrimSpace(res.Telemetry.TaskID) != "" {
		st := strings.TrimSpace(res.Telemetry.TaskStatus)
		switch st {
		case "running", "completed", "failed", "killed":
			r.trackFallbackBackgroundTask(res.Telemetry.TaskID, call.CallID, call.Tool, st, res.Text)
		case "timed_out":
			r.trackFallbackBackgroundTask(res.Telemetry.TaskID, call.CallID, call.Tool, "failed", "timed_out")
		}
	}
	durationMS := time.Since(started).Milliseconds()
	errCode := string(res.ErrorCode)
	if errCode == "" {
		errCode = res.Telemetry.ErrorCode
	}
	if act := r.getActivity(); act != nil {
		status := "completed"
		if res.ErrorCode == protocol.ErrCodeKilled {
			status = "killed"
		} else if res.IsError {
			status = "error"
		}
		wsID := res.Telemetry.WorkspaceID
		if wsID == "" {
			if raw, ok := call.Arguments["workspace_id"].(string); ok {
				wsID = raw
			}
		}
		var rawArgsJSON string
		safeArgs := tools.MaskLeaseHandleArgs(call.Arguments)
		safeResult := tools.MaskLeaseHandles(res.Text)
		if len(safeArgs) > 0 {
			if b, mErr := json.Marshal(safeArgs); mErr == nil {
				rawArgsJSON = string(b)
			}
		}
		if recErr := act.RecordOperation(OperationRecord{
			Event:             "tool_call",
			CallID:            call.CallID,
			SessionID:         call.SessionID,
			ClientSessionID:   call.ClientSessionID,
			ParentSessionID:   call.ParentSessionID,
			SubAgentID:        call.SubAgentID,
			SubAgentRole:      call.SubAgentRole,
			AttributionSource: call.AttributionSource,
			AgentID:           callCfg.AgentID,
			WorkspaceID:       wsID,
			Repo:              res.Telemetry.Repo,
			Tool:              call.Tool,
			Action:            res.Telemetry.Action,
			RiskTier:          call.RiskTier,
			SandboxTier:       string(r.exec.SandboxTier()),
			Status:            status,
			IsError:           res.IsError,
			ErrorCode:         errCode,
			ExitCode:          res.Telemetry.ExitCode,
			DurationMS:        durationMS,
			ArgvPreview:       ExtractArgvPreview(safeArgs, act.redactor),
			ArgsPreview:       FormatArgsPreview(safeArgs, act.redactor, act.payloadLimit()),
			ResultPreview:     safeResult,
			AccessedPaths:     res.Telemetry.AccessedPaths,
			RawArgsJSON:       rawArgsJSON,
			RawResultJSON:     safeResult,
		}); recErr != nil && r.logger != nil {
			r.logger.WarnContext(parentCtx, "failed to record local audit operation", "call_id", call.CallID, "tool", call.Tool, "error", recErr)
		}
	}
	if r.logger != nil {
		level := slog.LevelInfo
		status := "completed"
		if res.ErrorCode == protocol.ErrCodeKilled {
			status = "killed"
			level = slog.LevelWarn
		} else if res.IsError {
			status = "error"
			level = slog.LevelWarn
		}
		r.logger.Log(parentCtx, level, "tool call finished",
			"call_id", call.CallID,
			"tool", call.Tool,
			"status", status,
			"duration_ms", durationMS,
			"error_code", errCode,
		)
	}
	res.Text = truncateHeadWithSuffixUTF8(res.Text, protocol.MaxResultTextBytes, "\n...[truncated by agent]")
	if vErr := protocol.ValidateResult(res); vErr != nil {
		res = protocol.CallResult{
			Text:      truncateHeadWithSuffixUTF8("agent sanitized invalid tool result: "+vErr.Error(), protocol.MaxResultTextBytes, "..."),
			IsError:   true,
			ErrorCode: protocol.ErrCodeAgentDenied,
		}
	}
	if err := doJSON(parentCtx, r.httpCli, http.MethodPost, callCfg.ConsoleURL+"/api/v1/agent/calls/"+escapedCallID+"/result", r.getToken(), res, nil); err != nil && r.logger != nil {
		r.logger.WarnContext(parentCtx, "failed to submit call result", "call_id", call.CallID, "error", err)
	}
}

func (r *Runner) rejectCallAsync(ctx context.Context, label, callID, baseURL string, res protocol.CallResult) {
	select {
	case r.rejectSem <- struct{}{}:
		r.callWG.Add(1)
		safeGo(label, r.logger, r.panicCallback(), func() {
			defer r.callWG.Done()
			defer func() { <-r.rejectSem }()
			escaped := url.PathEscape(callID)
			if err := doJSON(ctx, r.httpCli, http.MethodPost, baseURL+"/api/v1/agent/calls/"+escaped+"/result", r.getToken(), res, nil); err != nil && r.logger != nil && ctx.Err() == nil {
				r.logger.WarnContext(ctx, "failed to submit rejected call result", "call_id", callID, "reason", label, "error", err)
			}
		})
	default:
		if r.logger != nil {
			r.logger.WarnContext(ctx, "dropping rejection result POST: reject semaphore full", "call_id", callID, "reason", label)
		}
	}
}

func (r *Runner) trackFallbackBackgroundTask(taskID, callID, tool, status, detail string) {
	if _, bound := r.exec.(incidentStoreBinder); bound {
		return
	}
	r.mu.Lock()
	inc := r.incStore
	r.mu.Unlock()
	if inc != nil {
		inc.TrackBackgroundTask(taskID, callID, tool, status, detail)
	}
}

func (r *Runner) cancelCall(callID string) bool {
	r.mu.Lock()
	cancel := r.inFlight[callID]
	r.mu.Unlock()
	if cancel != nil {
		cancel()
		if act := r.getActivity(); act != nil {
			if recErr := act.RecordOperation(OperationRecord{
				Event:   "call_cancel",
				CallID:  callID,
				AgentID: r.cfgSnapshot().AgentID,
				Status:  "killed",
			}); recErr != nil && r.logger != nil {
				r.logger.Warn("failed to record call_cancel audit event", "call_id", callID, "error", recErr)
			}
		}
		if r.logger != nil {
			r.logger.Info("canceled in-flight tool call", "call_id", callID)
		}
		return true
	}
	return false
}

func (r *Runner) cancelAllInFlight() {
	r.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(r.inFlight))
	for _, fn := range r.inFlight {
		cancels = append(cancels, fn)
	}
	r.mu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}
