package agent

import (
	"context"
	"maps"
	"strings"
	"time"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/solum/core/clock"
)

func (r *Runner) setHealthWarning(code string) {
	if code == "" {
		return
	}
	r.mu.Lock()
	ht := r.healthTracker
	if ht == nil {
		ht = NewHealthTracker(nil)
		r.healthTracker = ht
	}
	r.mu.Unlock()
	ht.Set(code, "")
}

func (r *Runner) clearHealthWarning(code string) {
	r.mu.Lock()
	ht := r.healthTracker
	r.mu.Unlock()
	if ht != nil {
		ht.Clear(code)
	}
}

// HealthWarnings returns sorted active client-side health warning codes.
func (r *Runner) HealthWarnings() []string {
	r.mu.Lock()
	ht := r.healthTracker
	r.mu.Unlock()
	if ht == nil {
		return nil
	}
	return ht.Codes()
}

// HealthTracker returns the Runner's HealthTracker, initializing it lazily if needed.
func (r *Runner) HealthTracker() *HealthTracker {
	r.mu.Lock()
	ht := r.healthTracker
	if ht == nil {
		ht = NewHealthTracker(nil)
		r.healthTracker = ht
	}
	r.mu.Unlock()
	return ht
}

// Dependencies returns the Runner's DependencyTracker (lazily initialized on NewRunner).
func (r *Runner) Dependencies() *DependencyTracker {
	r.mu.Lock()
	dt := r.deps
	r.mu.Unlock()
	return dt
}

// SetCrashHandler registers a callback notified on any recovered panic inside Runner goroutines.
func (r *Runner) SetCrashHandler(fn CrashHandler) {
	r.mu.Lock()
	r.onPanic = fn
	r.mu.Unlock()
}

// SetIncidentSyncHooks attaches bounded heartbeat incident draining and ACK callbacks (Wave 1D).
func (r *Runner) SetIncidentSyncHooks(drain func(limit int) []protocol.AgentIncident, ack func(ids []string)) {
	r.mu.Lock()
	r.incidentDrainFn = drain
	r.incidentAckFn = ack
	r.mu.Unlock()
}

// SetIncidentPendingProvider supplies the current unsynced incident count for diag_probe.
func (r *Runner) SetIncidentPendingProvider(fn func() int) {
	r.mu.Lock()
	r.incidentPendingFn = fn
	r.mu.Unlock()
}

// SetIncidentStore attaches an IncidentStore for heartbeat sync, pending counts,
// and background/detached task lifecycle tracking.
func (r *Runner) SetIncidentStore(inc *IncidentStore) {
	r.mu.Lock()
	r.incStore = inc
	if inc != nil {
		r.incidentDrainFn = inc.DrainPending
		r.incidentAckFn = inc.MarkAcked
		r.incidentPendingFn = inc.PendingCount
	} else {
		r.incidentDrainFn = nil
		r.incidentAckFn = nil
		r.incidentPendingFn = nil
	}
	r.mu.Unlock()
	if binder, ok := r.exec.(incidentStoreBinder); ok {
		binder.SetIncidentStore(inc)
	}
}

// SetWorkerStatusProvider attaches a provider supplying supervisor WorkerStatus in heartbeats/probes.
func (r *Runner) SetWorkerStatusProvider(fn func() *protocol.WorkerStatus) {
	r.mu.Lock()
	r.workerStatusFn = fn
	r.mu.Unlock()
}

func (r *Runner) panicCallback() CrashHandler {
	r.mu.Lock()
	fn := r.onPanic
	r.mu.Unlock()
	return fn
}

// CurrentRunState derives the Runner's orthogonal AgentRunState.
func (r *Runner) CurrentRunState() protocol.AgentRunState {
	if r.paused.Load() {
		return protocol.RunStatePaused
	}
	switch r.StreamState() {
	case "auth_required":
		return protocol.RunStateAuthRequired
	case "quota_exceeded":
		return protocol.RunStateQuotaExceeded
	case "online":
		for _, code := range r.HealthWarnings() {
			if protocol.HealthCodeSeverity(code) != "info" {
				return protocol.RunStateOnlineDegraded
			}
		}
		if dt := r.Dependencies(); dt != nil {
			for _, d := range dt.Snapshot() {
				if isDegradedStatus(d.Status) {
					return protocol.RunStateOnlineDegraded
				}
			}
		}
		return protocol.RunStateOnline
	default:
		return protocol.RunStateReconnecting
	}
}

func (r *Runner) healthSnapshotItems() []protocol.HealthSnapshotItem {
	snaps := r.HealthSnapshot()
	if len(snaps) == 0 {
		return nil
	}
	out := make([]protocol.HealthSnapshotItem, 0, len(snaps))
	for _, w := range snaps {
		out = append(out, protocol.HealthSnapshotItem{
			Code:     w.Code,
			Severity: w.Severity,
			Message:  w.Message,
			Since:    w.Since,
		})
	}
	return protocol.SanitizeHealthSnapshot(out)
}

// HealthSnapshot returns detailed structured health warnings.
func (r *Runner) HealthSnapshot() []HealthWarning {
	r.mu.Lock()
	ht := r.healthTracker
	r.mu.Unlock()
	if ht == nil {
		return nil
	}
	return ht.Snapshot()
}

func (r *Runner) getToken() string {
	r.mu.Lock()
	tok := r.token
	r.mu.Unlock()
	return tok
}

func (r *Runner) setToken(tok string) {
	r.mu.Lock()
	r.token = strings.TrimSpace(tok)
	r.mu.Unlock()
}

func (r *Runner) maybeAutoRotateToken(ctx context.Context) {
	cfgSnap := r.cfgSnapshot()
	tokFile := strings.TrimSpace(cfgSnap.TokenFile)
	if tokFile == "" {
		return
	}
	nowUnix := time.Now().UnixNano()
	last := r.lastRotateAttempt.Load()
	if last > 0 && time.Duration(nowUnix-last) < autoRotateMinRetryInterval {
		return
	}
	if !r.rotateInFlight.CompareAndSwap(false, true) {
		return
	}
	r.lastRotateAttempt.Store(nowUnix)
	r.callWG.Add(1)
	consoleURL := cfgSnap.ConsoleURL
	safeGo("token_rotate", r.logger, r.panicCallback(), func() {
		defer r.callWG.Done()
		defer r.rotateInFlight.Store(false)
		rotCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		rot, err := RotateTokenWithVerify(rotCtx, consoleURL, tokFile, r.getToken(), r.httpCli)
		if err != nil {
			if r.logger != nil && ctx.Err() == nil {
				r.logger.WarnContext(ctx, "automatic token rotation failed; keeping existing token", "error", err)
			}
			return
		}
		r.setToken(rot.Token)
		r.updateTokenExpiry(rot.ExpiresAt, false)
		if r.logger != nil {
			r.logger.InfoContext(ctx, "rotated agent token seamlessly", "expires_at", rot.ExpiresAt)
		}
	})
}

// SetPaused toggles local execution pause (/local/v1/down & /local/v1/up).
func (r *Runner) SetPaused(p bool) {
	r.paused.Store(p)
	r.notifyStateChange()
}

// SetRemoteViewEnabled dynamically toggles WebRTC read-only task viewing on reload.
func (r *Runner) SetRemoteViewEnabled(enabled bool) {
	v := enabled
	r.mu.Lock()
	prev := r.cfg.RemoteViewEnabled()
	r.cfg.AllowRemoteView = &v
	rtcMgr := r.rtc
	r.mu.Unlock()
	if !enabled && rtcMgr != nil {
		rtcMgr.CloseActiveSessions(protocol.RTCCodeRemoteViewDisabled)
	}
	if prev != enabled {
		r.TriggerHeartbeat()
		r.notifyStateChange()
	}
}

// RemoteViewEnabled reports whether direct P2P WebRTC viewing is currently permitted on this runner.
func (r *Runner) RemoteViewEnabled() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cfg.RemoteViewEnabled()
}

// ActiveRTCViewers returns the number of active WebRTC task viewer sessions on this runner.
func (r *Runner) ActiveRTCViewers() int {
	r.mu.Lock()
	rtcMgr := r.rtc
	r.mu.Unlock()
	if rtcMgr == nil {
		return 0
	}
	return rtcMgr.ActiveSessions()
}

// ListRTCViewers returns metadata for active WebRTC task viewer sessions on this runner.
func (r *Runner) ListRTCViewers() []RTCViewerSessionInfo {
	r.mu.Lock()
	rtcMgr := r.rtc
	r.mu.Unlock()
	if rtcMgr == nil {
		return nil
	}
	return rtcMgr.ListSessions()
}

// RejectRTCViewers disconnects a specific sessionID (or all active sessions if empty) with reason.
func (r *Runner) RejectRTCViewers(sessionID, reason string) []string {
	r.mu.Lock()
	rtcMgr := r.rtc
	r.mu.Unlock()
	if rtcMgr == nil {
		return nil
	}
	closed := rtcMgr.RejectSessions(sessionID, reason)
	if len(closed) > 0 {
		r.notifyStateChange()
	}
	return closed
}

// IsPaused reports whether remote tool execution is currently paused locally.
func (r *Runner) IsPaused() bool {
	return r.paused.Load()
}

// SetOnStateChange registers a lightweight callback notified when connection or pause state changes.
func (r *Runner) SetOnStateChange(fn func()) {
	r.mu.Lock()
	r.onStateChange = fn
	r.mu.Unlock()
}

func (r *Runner) notifyStateChange() {
	r.mu.Lock()
	fn := r.onStateChange
	r.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (r *Runner) setStreamState(st string) {
	prev, _ := r.streamState.Load().(string)
	if prev != st {
		r.streamState.Store(st)
		r.notifyStateChange()
	}
}

// StreamState returns the current tunnel state ("connecting", "online", or "auth_required").
func (r *Runner) StreamState() string {
	if v, ok := r.streamState.Load().(string); ok && v != "" {
		return v
	}
	return "connecting"
}

// RTTMillis returns the latest smoothed heartbeat round-trip latency in milliseconds.
func (r *Runner) RTTMillis() int64 {
	return r.rttMS.Load()
}

// ActiveCalls returns the count of currently executing remote tool calls.
func (r *Runner) ActiveCalls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.inFlight)
}

// TokenExpiresAt returns the latest token expiry announced by graft-console, if any.
func (r *Runner) TokenExpiresAt() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tokenExpiresAt
}

// updateTokenExpiry records server-reported expiry and raises token-expiring-soon when <= 14d remain.
func (r *Runner) updateTokenExpiry(exp time.Time, recommended bool) {
	if !exp.IsZero() {
		r.mu.Lock()
		r.tokenExpiresAt = exp.UTC()
		r.mu.Unlock()
	}
	r.rotateRecommended.Store(recommended)
	if recommended || (!exp.IsZero() && time.Until(exp) <= protocol.DefaultRotateBeforeWindow) {
		r.setHealthWarning(protocol.HealthTokenExpiringSoon)
	} else if !exp.IsZero() {
		r.clearHealthWarning(protocol.HealthTokenExpiringSoon)
	}
}

// SetUpdateHintHandler registers a callback notified when HelloEvent advertises a newer agent version.
func (r *Runner) SetUpdateHintHandler(fn func(minVer, recVer string)) {
	r.mu.Lock()
	r.onUpdateHint = fn
	r.mu.Unlock()
}

// WaitIdleAndDrain rejects new incoming tool calls and waits until active calls and running tasks
// reach zero (or ctx/deadline expires, or AbortDrain cancels the drain). On timeout/cancel,
// draining is cleared only if no newer drain generation started.
func (r *Runner) WaitIdleAndDrain(ctx context.Context, deadline time.Time) (activeCalls, runningTasks int, ok bool) {
	gen := r.drainGen.Add(1)
	r.draining.Store(true)
	clearIfCurrent := func() {
		if r.drainGen.Load() == gen {
			r.draining.Store(false)
		}
	}
	for {
		if !r.draining.Load() || r.drainGen.Load() != gen {
			active := r.ActiveCalls()
			var tasks int
			if r.exec != nil {
				tasks = len(r.exec.RunningTaskIDs())
			}
			return active, tasks, false
		}
		active := r.ActiveCalls()
		var tasks int
		if r.exec != nil {
			tasks = len(r.exec.RunningTaskIDs())
		}
		if active == 0 && tasks == 0 {
			return 0, 0, true
		}
		if (!deadline.IsZero() && !time.Now().Before(deadline)) || ctx.Err() != nil {
			clearIfCurrent()
			return active, tasks, false
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			clearIfCurrent()
			return active, tasks, false
		case <-timer.C:
		}
	}
}

// AbortDrain resumes accepting incoming tool calls after a canceled or deferred update drain.
func (r *Runner) AbortDrain() {
	r.drainGen.Add(1)
	r.draining.Store(false)
}

func (r *Runner) checkServerVersionHints(minVer, recVer string) {
	if (minVer != "" && CompareSemVer(r.version, minVer) < 0) ||
		(recVer != "" && CompareSemVer(r.version, recVer) < 0) {
		r.setHealthWarning(protocol.HealthClientOutdated)
		r.mu.Lock()
		fn := r.onUpdateHint
		r.mu.Unlock()
		if fn != nil {
			fn(minVer, recVer)
		}
		return
	}
	if minVer != "" || recVer != "" {
		r.clearHealthWarning(protocol.HealthClientOutdated)
	}
}

func (r *Runner) getClock() clock.Clock {
	r.mu.Lock()
	c := r.clk
	r.mu.Unlock()
	if c == nil {
		return clock.Real()
	}
	return c
}

func (r *Runner) getWatchdogTimeout() time.Duration {
	r.mu.Lock()
	d := r.watchdogTimeout
	r.mu.Unlock()
	if d <= 0 {
		return defaultWatchdogTimeout
	}
	return d
}

func (r *Runner) getHealthyResetWindow() time.Duration {
	r.mu.Lock()
	d := r.healthyResetWindow
	r.mu.Unlock()
	if d <= 0 {
		return defaultHealthyResetWindow
	}
	return d
}

func (r *Runner) getNetmonInterval() time.Duration {
	r.mu.Lock()
	d := r.netmonInterval
	r.mu.Unlock()
	return d
}

// PolicyRevision returns the highest policy revision received from graft-console.
func (r *Runner) PolicyRevision() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.policyRevision
}

func clonePolicyDocument(doc protocol.PolicyDocument) protocol.PolicyDocument {
	cp := doc
	if doc.TierOverrides != nil {
		cp.TierOverrides = maps.Clone(doc.TierOverrides)
	}
	if doc.ToolOverrides != nil {
		cp.ToolOverrides = maps.Clone(doc.ToolOverrides)
	}
	if doc.CommandRules != nil {
		cp.CommandRules = make([]protocol.CommandRule, len(doc.CommandRules))
		for i, r := range doc.CommandRules {
			rc := r
			if r.Prefix != nil {
				rc.Prefix = append([]string(nil), r.Prefix...)
			}
			cp.CommandRules[i] = rc
		}
	}
	return cp
}

// LastPolicy returns a deep copy of the latest synced PolicyDocument, if any.
func (r *Runner) LastPolicy() (protocol.PolicyDocument, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lastPolicy == nil {
		return protocol.PolicyDocument{}, false
	}
	return clonePolicyDocument(*r.lastPolicy), true
}

func (r *Runner) getActivity() *ActivityStore {
	r.mu.Lock()
	st := r.activity
	r.mu.Unlock()
	return st
}
