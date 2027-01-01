package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/deviceauth"
	"github.com/dervgen/solum/core/diskfree"
)

func (r *Runner) runStreamOnce(ctx context.Context) (time.Time, error) {
	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()

	consoleURL := r.cfgSnapshot().ConsoleURL
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, consoleURL+"/api/v1/agent/stream", nil)
	if err != nil {
		return time.Time{}, err
	}
	req.Header.Set("Authorization", "Bearer "+r.getToken())
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("X-Graft-Protocol", protocol.ProtocolVersion)
	req.Header.Set(protocol.HeaderCapVer, strconv.Itoa(protocol.CapVerCurrent))
	req.Header.Set("X-Graft-Client-Version", r.version)
	r.mu.Lock()
	if r.lastID != "" {
		req.Header.Set("Last-Event-ID", r.lastID)
	}
	r.mu.Unlock()

	resp, err := r.sseCli.Do(req)
	if err != nil {
		r.setDisconnectCause("transport_error")
		r.setHealthWarning("console-unreachable")
		return time.Time{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		apiErr := deviceauth.ParseAPIError(resp.StatusCode, body)
		switch {
		case resp.StatusCode == http.StatusPaymentRequired && deviceauth.IsFatalAuthError(apiErr):
			r.setDisconnectCause("quota_exceeded")
			r.setStreamState("quota_exceeded")
		case deviceauth.IsFatalAuthError(apiErr) || resp.StatusCode == http.StatusForbidden:
			r.setDisconnectCause("auth_fatal")
			r.setStreamState("auth_required")
		default:
			r.setDisconnectCause(fmt.Sprintf("http_%d", resp.StatusCode))
			r.setStreamState("connecting")
		}
		return time.Time{}, apiErr
	}
	if looksLikeCaptivePortal(resp.Header.Get("Content-Type"), nil) {
		r.setDisconnectCause("captive_portal")
		r.setHealthWarning("captive-portal")
		r.setStreamState("connecting")
		return time.Time{}, errors.New("stream returned HTML content-type (possible captive portal)")
	}
	r.clearHealthWarning("console-unreachable")
	r.clearHealthWarning("captive-portal")
	r.setStreamState("online")
	defer r.setStreamState("connecting")
	if r.logger != nil {
		r.logger.InfoContext(ctx, "connected to graft-console", "console_url", consoleURL, "sandbox_tier", string(r.exec.SandboxTier()))
	}

	clk := r.getClock()
	connectedAt := clk.Now()
	r.lastFrameAt.Store(connectedAt.UnixNano())
	wdResetCh := make(chan struct{}, 1)
	wdDone := make(chan struct{})
	var wdTimeout atomic.Int64
	wdTimeout.Store(int64(r.getWatchdogTimeout()))
	safeGo("sse_watchdog", r.logger, r.panicCallback(), func() {
		defer close(wdDone)
		timer := clk.NewTimer(time.Duration(wdTimeout.Load()))
		defer timer.Stop()
		for {
			select {
			case <-streamCtx.Done():
				return
			case <-wdResetCh:
				curWD := time.Duration(wdTimeout.Load())
				last := time.Unix(0, r.lastFrameAt.Load())
				elapsed := clk.Since(last)
				if elapsed >= curWD {
					r.setDisconnectCause("watchdog_timeout")
					r.setHealthWarning("sse-read-timeout")
					if r.logger != nil {
						r.logger.WarnContext(ctx, "SSE read watchdog expired; reconnecting", "timeout", curWD.String())
					}
					streamCancel()
					return
				}
				timer.Reset(curWD - elapsed)
			case <-r.reconnectKick:
				last := time.Unix(0, r.lastFrameAt.Load())
				if clk.Since(last) >= 5*time.Second {
					r.setDisconnectCause("netmon_wake")
					if r.logger != nil {
						r.logger.InfoContext(ctx, "reconnecting idle SSE stream after network/wake event")
					}
					streamCancel()
					return
				}
			case <-timer.C():
				curWD := time.Duration(wdTimeout.Load())
				last := time.Unix(0, r.lastFrameAt.Load())
				elapsed := clk.Since(last)
				if elapsed >= curWD {
					r.setDisconnectCause("watchdog_timeout")
					r.setHealthWarning("sse-read-timeout")
					if r.logger != nil {
						r.logger.WarnContext(ctx, "SSE read watchdog expired; reconnecting", "timeout", curWD.String())
					}
					streamCancel()
					return
				}
				timer.Reset(curWD - elapsed)
			}
		}
	})
	defer func() {
		streamCancel()
		<-wdDone
	}()

	cfgSyncCh := make(chan protocol.ConfigSyncEvent, 16)
	r.callWG.Add(1)
	safeGo("config_sync_worker", r.logger, r.panicCallback(), func() {
		defer r.callWG.Done()
		for cfgEv := range cfgSyncCh {
			r.mu.Lock()
			cfgFn := r.onConfigSync
			consoleURL := r.cfg.ConsoleURL
			r.mu.Unlock()
			if cfgFn != nil {
				r.cfgSyncMu.Lock()
				r.applyConfigSyncEvent(ctx, cfgEv, cfgFn, consoleURL, false)
				r.cfgSyncMu.Unlock()
			}
		}
	})
	defer close(cfgSyncCh)

	reader := protocol.NewSSEReader(resp.Body)
	for {
		ev, err := reader.Next()
		if err != nil {
			if streamCtx.Err() != nil && ctx.Err() == nil {
				return connectedAt, streamCtx.Err()
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				r.setDisconnectCause("upstream_eof")
			} else if ctx.Err() == nil {
				r.setDisconnectCause("transport_error")
			}
			return connectedAt, err
		}
		r.lastFrameAt.Store(clk.Now().UnixNano())
		r.clearHealthWarning("sse-read-timeout")
		select {
		case wdResetCh <- struct{}{}:
		default:
		}
		if ev.ID != "" {
			r.mu.Lock()
			r.lastID = ev.ID
			r.mu.Unlock()
		}
		switch ev.Event {
		case protocol.EventHello:
			var hello protocol.HelloEvent
			if err := json.Unmarshal([]byte(ev.Data), &hello); err != nil {
				if r.logger != nil {
					r.logger.WarnContext(ctx, "malformed hello payload", "error", err)
				}
				continue
			}
			if hello.BootEpoch != "" {
				r.mu.Lock()
				r.bootEpoch = hello.BootEpoch
				r.mu.Unlock()
			}
			if hello.PingIntervalMS > 0 {
				nextWD := time.Duration(hello.PingIntervalMS) * time.Millisecond * 3
				if nextWD < 5*time.Second {
					nextWD = 5 * time.Second
				}
				if nextWD > 5*time.Minute {
					nextWD = 5 * time.Minute
				}
				wdTimeout.Store(int64(nextWD))
				select {
				case wdResetCh <- struct{}{}:
				default:
				}
			}
			if !hello.ServerTime.IsZero() {
				r.updateClockSkew(hello.ServerTime.Sub(time.Now().UTC()))
			}
			r.updateTokenExpiry(hello.TokenExpiresAt, false)
			r.checkServerVersionHints(hello.MinAgentVersion, hello.RecommendedAgentVersion)
			if hello.PolicyRevision > 0 && hello.PolicyRevision > r.PolicyRevision() {
				localRev := r.PolicyRevision()
				r.callWG.Add(1)
				safeGo("policy_pull", r.logger, r.panicCallback(), func() {
					defer r.callWG.Done()
					r.pullPolicy(streamCtx, localRev)
				})
			}
		case protocol.EventPing:
		case protocol.EventToolCall:
			var call protocol.CallRequest
			if err := json.Unmarshal([]byte(ev.Data), &call); err != nil {
				if r.logger != nil {
					r.logger.WarnContext(ctx, "malformed tool_call payload", "error", err)
				}
				continue
			}
			if err := protocol.ValidateCallID(call.CallID); err != nil {
				if r.logger != nil {
					r.logger.WarnContext(ctx, "rejecting tool_call with invalid call_id", "error", err)
				}
				continue
			}
			snapCfg := r.cfgSnapshot()
			if call.AgentID != "" && snapCfg.AgentID != "" && call.AgentID != snapCfg.AgentID {
				if r.logger != nil {
					r.logger.WarnContext(ctx, "rejecting tool_call addressed to another agent", "call_id", call.CallID, "target_agent_id", call.AgentID)
				}
				continue
			}
			if r.draining.Load() {
				r.rejectCallAsync(ctx, "reject_draining", call.CallID, snapCfg.ConsoleURL, protocol.CallResult{
					Text:      "agent draining for self-update; please retry shortly",
					IsError:   true,
					ErrorCode: protocol.ErrCodeAgentDisconnected,
				})
				continue
			}
			if r.IsPaused() {
				r.rejectCallAsync(ctx, "reject_paused", call.CallID, snapCfg.ConsoleURL, protocol.CallResult{
					Text:      "agent paused locally via LocalAPI /down",
					IsError:   true,
					ErrorCode: protocol.ErrCodeAgentDenied,
				})
				continue
			}
			r.dispatchToolCall(ctx, call, snapCfg.ConsoleURL)
		case protocol.EventCallCancel:
			var cancelEv protocol.CallCancelEvent
			if err := json.Unmarshal([]byte(ev.Data), &cancelEv); err != nil {
				continue
			}
			canceled := r.cancelCall(cancelEv.CallID)
			if !canceled && strings.TrimSpace(cancelEv.TaskID) != "" {
				taskID := strings.TrimSpace(cancelEv.TaskID)
				killed := false
				if tk, ok := r.exec.(taskKiller); ok {
					killed = tk.KillTask(taskID)
				}
				if killed {
					r.trackFallbackBackgroundTask(taskID, cancelEv.CallID, "", "killed", "call_cancel_task_fallback")
				}
				if act := r.getActivity(); act != nil {
					status := "not_found"
					if killed {
						status = "killed"
					}
					if recErr := act.RecordOperation(OperationRecord{
						Event:   "call_cancel",
						CallID:  cancelEv.CallID,
						AgentID: r.cfgSnapshot().AgentID,
						Action:  taskID,
						Status:  status,
					}); recErr != nil && r.logger != nil {
						r.logger.WarnContext(ctx, "failed to record call_cancel task fallback audit event", "call_id", cancelEv.CallID, "task_id", taskID, "error", recErr)
					}
				}
				if r.logger != nil {
					r.logger.InfoContext(ctx, "handled call_cancel task_id fallback", "call_id", cancelEv.CallID, "task_id", taskID, "killed", killed, "reason", cancelEv.Reason)
				}
			}
		case protocol.EventTaskKill:
			var killEv protocol.TaskKillEvent
			if err := json.Unmarshal([]byte(ev.Data), &killEv); err != nil || strings.TrimSpace(killEv.TaskID) == "" {
				continue
			}
			killed := false
			if tk, ok := r.exec.(taskKiller); ok {
				killed = tk.KillTask(strings.TrimSpace(killEv.TaskID))
			}
			if killed {
				r.trackFallbackBackgroundTask(strings.TrimSpace(killEv.TaskID), "", "", "killed", "task_kill")
			}
			if act := r.getActivity(); act != nil {
				status := "not_found"
				if killed {
					status = "killed"
				}
				if recErr := act.RecordOperation(OperationRecord{
					Event:   "task_kill",
					AgentID: r.cfgSnapshot().AgentID,
					Action:  killEv.TaskID,
					Status:  status,
				}); recErr != nil && r.logger != nil {
					r.logger.WarnContext(ctx, "failed to record task_kill audit event", "task_id", killEv.TaskID, "error", recErr)
				}
			}
			if r.logger != nil {
				r.logger.InfoContext(ctx, "handled task_kill event", "task_id", killEv.TaskID, "killed", killed, "reason", killEv.Reason)
			}
		case protocol.EventPolicySync:
			var doc protocol.PolicyDocument
			if err := json.Unmarshal([]byte(ev.Data), &doc); err != nil {
				if r.logger != nil {
					r.logger.WarnContext(ctx, "malformed policy_sync payload", "error", err)
				}
				continue
			}
			if err := protocol.ValidatePolicyDocument(doc); err != nil {
				if r.logger != nil {
					r.logger.WarnContext(ctx, "invalid policy_sync payload rejected", "error", err)
				}
				continue
			}
			r.applyPolicySync(ctx, doc)
		case protocol.EventConfigSync:
			var cfgEv protocol.ConfigSyncEvent
			if err := json.Unmarshal([]byte(ev.Data), &cfgEv); err != nil {
				if r.logger != nil {
					r.logger.WarnContext(ctx, "malformed config_sync payload", "error", err)
				}
				continue
			}
			select {
			case cfgSyncCh <- cfgEv:
			default:
				if r.logger != nil {
					r.logger.WarnContext(ctx, "config_sync queue full; deferring to heartbeat pull", "revision", cfgEv.Revision)
				}
			}
		case protocol.EventSecretSealedPush:
			var secEv protocol.SecretSealedPushEvent
			if err := json.Unmarshal([]byte(ev.Data), &secEv); err != nil {
				if r.logger != nil {
					r.logger.WarnContext(ctx, "malformed secret_sealed_push payload", "error", err)
				}
				continue
			}
			r.mu.Lock()
			secFn := r.onSecretPush
			r.mu.Unlock()
			if secFn != nil {
				r.callWG.Add(1)
				e := secEv
				safeGo("secret_sealed_push", r.logger, r.panicCallback(), func() {
					defer r.callWG.Done()
					secFn(ctx, e)
					r.PersistRemoteConfigState()
				})
			}
		case protocol.EventControlAction:
			var actEv protocol.ControlActionEvent
			if err := json.Unmarshal([]byte(ev.Data), &actEv); err != nil {
				if r.logger != nil {
					r.logger.WarnContext(ctx, "malformed control_action payload", "error", err)
				}
				continue
			}
			r.mu.Lock()
			actFn := r.onControlAction
			r.mu.Unlock()
			if actFn != nil {
				r.callWG.Add(1)
				e := actEv
				safeGo("control_action", r.logger, r.panicCallback(), func() {
					defer r.callWG.Done()
					actFn(ctx, e)
				})
			}
		case protocol.EventDiagProbe:
			var probeEv protocol.DiagProbeEvent
			if err := json.Unmarshal([]byte(ev.Data), &probeEv); err != nil || !protocol.ValidateProbeID(probeEv.ProbeID) {
				if r.logger != nil {
					r.logger.WarnContext(ctx, "malformed diag_probe payload", "error", err)
				}
				continue
			}
			baseURL := r.cfgSnapshot().ConsoleURL
			r.callWG.Add(1)
			safeGo("diag_probe", r.logger, r.panicCallback(), func() {
				defer r.callWG.Done()
				var ws *protocol.WorkerStatus
				r.mu.Lock()
				wsFn := r.workerStatusFn
				pendFn := r.incidentPendingFn
				dataDir := r.cfg.DataDir
				resCfg := r.cfg.Resources
				r.mu.Unlock()
				if wsFn != nil {
					ws = wsFn()
				}
				var freeDisk uint64
				if strings.TrimSpace(dataDir) != "" {
					if avail, dErr := diskfree.AvailableBytes(dataDir); dErr == nil {
						freeDisk = avail
					}
				}
				r.syncDiskHealthSample(freeDisk, resCfg)
				var depSnap map[string]protocol.DependencyHealth
				var ghOK, glOK *bool
				if r.deps != nil {
					depSnap = r.deps.Snapshot()
					if d, ok := depSnap[toolspec.DomainGitHub]; ok && d.Status != "" && d.Status != "unknown" {
						v := d.Status == "ok"
						ghOK = &v
					}
					if d, ok := depSnap[toolspec.DomainGitLab]; ok && d.Status != "" && d.Status != "unknown" {
						v := d.Status == "ok"
						glOK = &v
					}
				}
				pendingInc := 0
				if pendFn != nil {
					pendingInc = pendFn()
				}
				res := protocol.DiagProbeResult{
					ProbeID:          probeEv.ProbeID,
					NetworkClass:     string(r.CurrentRunState()),
					ConsoleOK:        true,
					GitHubOK:         ghOK,
					GitLabOK:         glOK,
					FreeDiskBytes:    freeDisk,
					PendingIncidents: pendingInc,
					HealthSnapshot:   r.healthSnapshotItems(),
					Dependencies:     depSnap,
					WorkerStatus:     ws,
					Timestamp:        time.Now().UTC(),
				}
				escaped := url.PathEscape(probeEv.ProbeID)
				pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
				defer cancel()
				if err := doJSON(pCtx, r.httpCli, http.MethodPost, baseURL+"/api/v1/agent/diag/"+escaped, r.getToken(), res, nil); err != nil && r.logger != nil && ctx.Err() == nil {
					r.logger.WarnContext(ctx, "diag_probe result POST failed", "probe_id", probeEv.ProbeID, "error", err)
				}
			})
		case protocol.EventRTCSignal:
			if r.rtc == nil {
				continue
			}
			var sig protocol.RTCSignalMessage
			if err := json.Unmarshal([]byte(ev.Data), &sig); err != nil {
				if r.logger != nil {
					r.logger.WarnContext(ctx, "malformed rtc_signal payload", "error", err)
				}
				continue
			}
			r.rtc.EnqueueSignal(sig)
		}
	}
}

func (r *Runner) applyPolicySync(ctx context.Context, doc protocol.PolicyDocument) {
	if doc.Revision <= 0 {
		if r.logger != nil {
			r.logger.WarnContext(ctx, "ignoring policy_sync with non-positive revision", "revision", doc.Revision)
		}
		return
	}
	r.mu.Lock()
	if r.lastPolicy != nil && doc.Revision <= r.policyRevision {
		r.mu.Unlock()
		return
	}
	stored := clonePolicyDocument(doc)
	callbackCopy := clonePolicyDocument(doc)
	r.lastPolicy = &stored
	r.policyRevision = doc.Revision
	fn := r.onPolicySync
	policyPath := r.policyPath
	r.mu.Unlock()

	if policyPath != "" {
		if raw, mErr := json.MarshalIndent(callbackCopy, "", "  "); mErr == nil {
			raw = append(raw, '\n')
			if wErr := atomicfile.WriteFile0600(policyPath, raw); wErr != nil && r.logger != nil {
				r.logger.WarnContext(ctx, "failed to persist synced policy", "path", policyPath, "error", wErr)
			}
		}
	}
	if act := r.getActivity(); act != nil {
		if recErr := act.RecordOperation(OperationRecord{
			Event:   "policy_sync",
			AgentID: r.cfgSnapshot().AgentID,
			Action:  fmt.Sprintf("revision=%d mode=%s", doc.Revision, doc.DefaultMode),
			Status:  "ok",
		}); recErr != nil && r.logger != nil {
			r.logger.WarnContext(ctx, "failed to record policy_sync audit event", "revision", doc.Revision, "error", recErr)
		}
	}
	if r.logger != nil {
		r.logger.InfoContext(ctx, "synced policy document from console", "revision", doc.Revision, "default_mode", doc.DefaultMode)
	}
	if fn != nil {
		fn(callbackCopy)
	}
}

func (r *Runner) dispatchToolCall(ctx context.Context, call protocol.CallRequest, consoleURL string) {
	// Fast path: acquire a call slot immediately without queuing.
	if r.callSem.TryAcquire() {
		r.callWG.Add(1)
		c := call
		safeGo("tool_call:"+c.Tool, r.logger, r.panicCallback(), func() {
			defer r.callWG.Done()
			defer r.callSem.Release()
			r.handleToolCall(ctx, c)
		})
		return
	}

	// Bounded async queue: absorb short bursts without blocking the SSE reader loop
	// (preserving ping watchdog and immediate EventCallCancel responsiveness).
	if r.callWaitSem == nil {
		r.rejectBusyCall(ctx, call, consoleURL)
		return
	}
	select {
	case r.callWaitSem <- struct{}{}:
	default:
		r.rejectBusyCall(ctx, call, consoleURL)
		return
	}

	waitCtx, waitCancel := context.WithCancel(ctx)
	r.mu.Lock()
	if _, exists := r.inFlight[call.CallID]; exists {
		r.mu.Unlock()
		waitCancel()
		<-r.callWaitSem
		if r.logger != nil {
			r.logger.WarnContext(ctx, "ignoring duplicate queued call_id", "call_id", call.CallID)
		}
		return
	}
	r.inFlight[call.CallID] = waitCancel
	r.mu.Unlock()

	r.callWG.Add(1)
	c := call
	safeGo("tool_call_queue:"+c.Tool, r.logger, r.panicCallback(), func() {
		defer r.callWG.Done()
		queueWait := r.callQueueWait
		if queueWait <= 0 {
			queueWait = defaultCallQueueWait
		}
		acqCtx, acqCancel := context.WithTimeout(waitCtx, queueWait)
		acqErr := r.callSem.Acquire(acqCtx)
		acqCancel()
		<-r.callWaitSem

		r.mu.Lock()
		delete(r.inFlight, c.CallID)
		r.mu.Unlock()
		canceledWhileWaiting := waitCtx.Err() != nil
		waitCancel()

		if acqErr != nil {
			if canceledWhileWaiting || ctx.Err() != nil {
				return
			}
			r.rejectBusyCall(ctx, c, consoleURL)
			return
		}
		defer r.callSem.Release()
		if canceledWhileWaiting || ctx.Err() != nil {
			return
		}
		r.handleToolCall(ctx, c)
	})
}

func (r *Runner) rejectBusyCall(ctx context.Context, call protocol.CallRequest, consoleURL string) {
	inUse, limit := r.callSem.Usage()
	if r.logger != nil {
		r.logger.WarnContext(ctx, "rejecting tool_call: concurrency limit reached",
			"call_id", call.CallID, "in_use", inUse, "limit", limit)
	}
	r.rejectCallAsync(ctx, "reject_busy", call.CallID, consoleURL, protocol.CallResult{
		Text:      fmt.Sprintf("agent busy: maximum concurrent tool calls reached (%d/%d active)", inUse, limit),
		IsError:   true,
		ErrorCode: protocol.ErrCodeAgentDenied,
	})
}
