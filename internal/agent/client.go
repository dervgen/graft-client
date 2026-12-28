package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/backoff"
	"github.com/dervgen/solum/core/clock"
	"github.com/dervgen/solum/core/deviceauth"
	"github.com/dervgen/solum/core/diskfree"
	"github.com/dervgen/solum/core/trace"
)

// LocalExecutor runs an inbound MCP tool call locally on the agent machine.
// emitChunk is safe to call repeatedly with redacted stdout/stderr preview chunks.
type LocalExecutor interface {
	Execute(ctx context.Context, req protocol.CallRequest, emitChunk func(stream, data string)) protocol.CallResult
	SandboxTier() protocol.SandboxTier
	Workspaces() []protocol.WorkspaceBrief
	RunningTaskIDs() []string
}

type taskKiller interface {
	KillTask(taskID string) bool
}

type incidentStoreBinder interface {
	SetIncidentStore(inc *IncidentStore)
}

const (
	defaultWatchdogTimeout    = 45 * time.Second
	defaultHealthyResetWindow = 30 * time.Second
	defaultNetmonInterval     = 10 * time.Second
	clockSkewWarnThreshold    = 30 * time.Second
)

// Runner maintains an outbound SSE tunnel and heartbeat loop against graft-console.
type Runner struct {
	startedAt            time.Time
	tokenExpiresAt       time.Time
	runCtx               context.Context
	exec                 LocalExecutor
	streamState          atomic.Value
	clk                  clock.Clock
	rejectSem            chan struct{}
	onUpdateHint         func(minVer, recVer string)
	plugins              *PluginHost
	rtc                  *RTCViewerManager
	logger               *slog.Logger
	sseCli               *http.Client
	bo                   *backoff.Backoff
	hwCache              *HardwareCache
	workerStatusFn       func() *protocol.WorkerStatus
	incStore             *IncidentStore
	reconnectKick        chan struct{}
	heartbeatKick        chan struct{}
	incidentPendingFn    func() int
	incidentAckFn        func(ids []string)
	incidentDrainFn      func(limit int) []protocol.AgentIncident
	onPanic              CrashHandler
	deps                 *DependencyTracker
	healthTracker        *HealthTracker
	onSecretPush         func(context.Context, protocol.SecretSealedPushEvent)
	onConfigSync         func(context.Context, protocol.ConfigSyncEvent) protocol.ConfigAckRequest
	ticketReplay         *TicketReplayGuard
	httpCli              *http.Client
	onPolicySync         func(protocol.PolicyDocument)
	onStateChange        func()
	inFlight             map[string]context.CancelFunc
	callSem              chan struct{}
	lastPolicy           *protocol.PolicyDocument
	onControlAction      func(context.Context, protocol.ControlActionEvent)
	onServerCaps         func(map[string]any)
	actionDescFn         func() []protocol.ActionDescriptor
	activity             *ActivityStore
	gitStore             *GitHostStore
	sealingPubkey        string
	lastID               string
	version              string
	policyPath           string
	bootEpoch            string
	remoteStateDir       string
	token                string
	pendingRestartFields []string
	cfg                  Config
	callWG               sync.WaitGroup
	clockSkewMS          atomic.Int64
	lastRotateAttempt    atomic.Int64
	healthyResetWindow   time.Duration
	rttMS                atomic.Int64
	appliedConfigRev     int64
	watchdogTimeout      time.Duration
	drainGen             atomic.Uint64
	policyRevision       int64
	netmonInterval       time.Duration
	lastFrameAt          atomic.Int64
	mu                   sync.Mutex
	cfgSyncMu            sync.Mutex
	cfgPullInFlight      atomic.Bool
	draining             atomic.Bool
	pullInFlight         atomic.Bool
	rotateRecommended    atomic.Bool
	rotateInFlight       atomic.Bool
	paused               atomic.Bool
	hasBwrap             bool
	hadServerCaps        bool
}

func newAgentHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: newAgentTransport(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func truncateTailUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || s == "" {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}

func truncateHeadWithSuffixUTF8(s string, maxBytes int, suffix string) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(suffix) {
		return truncateTailUTF8(suffix, maxBytes)
	}
	cut := maxBytes - len(suffix)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}

// SetActivityStore attaches a local ActivityStore so every tool call and cancel
// is recorded (redacted) to disk for CLI and Electron inspection.
func (r *Runner) SetActivityStore(store *ActivityStore) {
	r.mu.Lock()
	r.activity = store
	r.mu.Unlock()
}

// SetPluginHost attaches a PluginHost so heartbeats advertise active plugin IDs.
func (r *Runner) SetPluginHost(host *PluginHost) {
	r.mu.Lock()
	r.plugins = host
	deps := r.deps
	r.mu.Unlock()
	if host != nil && deps != nil {
		host.SetDependencyTracker(deps)
	}
}

// SetPolicySyncHandler registers a callback invoked whenever a newer policy_sync event arrives.
func (r *Runner) SetPolicySyncHandler(fn func(protocol.PolicyDocument)) {
	r.mu.Lock()
	r.onPolicySync = fn
	r.mu.Unlock()
}

// SetServerCapsHandler registers an optional callback invoked whenever a heartbeat response
// carries dynamic server_caps (e.g. canary circuit-breaker update_paused hints).
func (r *Runner) SetServerCapsHandler(fn func(map[string]any)) {
	r.mu.Lock()
	r.onServerCaps = fn
	r.mu.Unlock()
}

// SetActionDescriptorsProvider registers a callback that returns sanitized local action
// descriptors for inclusion in agent heartbeats (RFC-0030 §5.3).
func (r *Runner) SetActionDescriptorsProvider(fn func() []protocol.ActionDescriptor) {
	r.mu.Lock()
	r.actionDescFn = fn
	r.mu.Unlock()
}

// SetRemoteConfigStateDir loads persisted remote config revision state (clearing stale
// pending_restart_fields on fresh process boot) and initializes the secret ticket replay guard.
func (r *Runner) SetRemoteConfigStateDir(stateDir string) {
	if strings.TrimSpace(stateDir) == "" {
		return
	}
	st, err := LoadRemoteConfigState(stateDir)
	if err != nil && r.logger != nil {
		r.logger.Warn("failed to load remote config state; starting fresh", "error", err)
	}
	r.mu.Lock()
	r.remoteStateDir = stateDir
	if st.AppliedConfigRev > r.appliedConfigRev {
		r.appliedConfigRev = st.AppliedConfigRev
	}
	// Process just booted, so previous restart-required fields are now active.
	r.pendingRestartFields = nil
	r.ticketReplay = NewTicketReplayGuard(stateDir, st.ConsumedSecretTickets)
	r.mu.Unlock()
}

// AppliedConfigRevision returns the highest applied remote configuration revision.
func (r *Runner) AppliedConfigRevision() int64 {
	r.mu.Lock()
	rev := r.appliedConfigRev
	r.mu.Unlock()
	return rev
}

// TicketReplayGuard returns the Runner's replay guard for secret_sealed_push events.
func (r *Runner) TicketReplayGuard() *TicketReplayGuard {
	r.mu.Lock()
	g := r.ticketReplay
	r.mu.Unlock()
	return g
}

// PersistRemoteConfigState writes applied revision, pending restart fields, and consumed tickets.
func (r *Runner) PersistRemoteConfigState() {
	r.mu.Lock()
	dir := r.remoteStateDir
	st := RemoteConfigState{
		AppliedConfigRev:     r.appliedConfigRev,
		PendingRestartFields: append([]string(nil), r.pendingRestartFields...),
	}
	g := r.ticketReplay
	r.mu.Unlock()
	if dir == "" {
		return
	}
	if g != nil {
		st.ConsumedSecretTickets = g.Snapshot()
	}
	if err := SaveRemoteConfigState(dir, st); err != nil && r.logger != nil {
		r.logger.Warn("failed to persist remote config state", "error", err)
	}
}

func (r *Runner) cfgSnapshot() Config {
	r.mu.Lock()
	cp := r.cfg
	r.mu.Unlock()
	return cp
}

// SetRemoteConfigSupport attaches metadata and handlers for remote agent config sync,
// E2E-sealed secret intake, and bounded daemon control actions.
func (r *Runner) SetRemoteConfigSupport(
	sealingPubkey string,
	hasBwrap bool,
	gitStore *GitHostStore,
	onConfigSync func(context.Context, protocol.ConfigSyncEvent) protocol.ConfigAckRequest,
	onSecretPush func(context.Context, protocol.SecretSealedPushEvent),
	onControlAction func(context.Context, protocol.ControlActionEvent),
) {
	r.mu.Lock()
	r.sealingPubkey = strings.TrimSpace(sealingPubkey)
	r.hasBwrap = hasBwrap
	r.gitStore = gitStore
	r.onConfigSync = onConfigSync
	r.onSecretPush = onSecretPush
	r.onControlAction = onControlAction
	r.mu.Unlock()
}

// UpdateConfigSnapshot replaces the cached agent Config used for heartbeat snapshots.
func (r *Runner) UpdateConfigSnapshot(cfg Config) {
	r.mu.Lock()
	r.cfg = cfg
	r.mu.Unlock()
}

// TriggerHeartbeat schedules an immediate out-of-band heartbeat (e.g. after live plugin install/enable/disable).
func (r *Runner) TriggerHeartbeat() {
	if r == nil || r.heartbeatKick == nil {
		return
	}
	select {
	case r.heartbeatKick <- struct{}{}:
	default:
	}
}

// SetClock overrides the clock used by reconnect backoff, watchdogs, and netmon (for tests).
func (r *Runner) SetClock(c clock.Clock) {
	if c == nil {
		return
	}
	r.mu.Lock()
	r.clk = c
	r.mu.Unlock()
}

// SetWatchdogTimeout overrides the SSE idle read watchdog duration.
func (r *Runner) SetWatchdogTimeout(d time.Duration) {
	if d <= 0 {
		return
	}
	r.mu.Lock()
	r.watchdogTimeout = d
	r.mu.Unlock()
}

// SetHealthyResetWindow overrides the stream uptime required before resetting reconnect backoff.
func (r *Runner) SetHealthyResetWindow(d time.Duration) {
	if d < 0 {
		return
	}
	r.mu.Lock()
	r.healthyResetWindow = d
	r.mu.Unlock()
}

// SetNetmonInterval overrides the network/sleep probe interval (0 disables netmonLoop).
func (r *Runner) SetNetmonInterval(d time.Duration) {
	r.mu.Lock()
	r.netmonInterval = d
	r.mu.Unlock()
}

// SetPolicyPath configures persistent 0600 storage for synced PolicyDocument revisions.
// Any valid existing document at path is loaded monotonically into memory.
func (r *Runner) SetPolicyPath(path string) {
	clean := strings.TrimSpace(path)
	r.mu.Lock()
	r.policyPath = clean
	r.mu.Unlock()
	if clean == "" {
		return
	}
	raw, err := atomicfile.ReadFileNoFollow(clean, 512*1024)
	if err != nil {
		return
	}
	var doc protocol.PolicyDocument
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Revision <= 0 {
		return
	}
	if err := protocol.ValidatePolicyDocument(doc); err != nil {
		return
	}
	r.mu.Lock()
	if r.lastPolicy == nil || doc.Revision > r.policyRevision {
		stored := clonePolicyDocument(doc)
		r.lastPolicy = &stored
		r.policyRevision = doc.Revision
	}
	r.mu.Unlock()
}

// ClockSkewMS returns the latest estimated (server_time - local_midpoint) offset in milliseconds.
func (r *Runner) ClockSkewMS() int64 {
	return r.clockSkewMS.Load()
}

// BootEpoch returns the last replica boot epoch announced by graft-console.
func (r *Runner) BootEpoch() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bootEpoch
}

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

// NewRunner creates an outbound agent Runner.
func NewRunner(cfg Config, token, version string, exec LocalExecutor, logger *slog.Logger) (*Runner, error) {
	consoleURL, err := protocol.ValidateConsoleURL(cfg.ConsoleURL)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(strings.TrimSpace(token), protocol.AgentTokenPrefix) {
		return nil, errors.New("agent: valid gagt1_* token is required")
	}
	if exec == nil {
		return nil, errors.New("agent: LocalExecutor is required")
	}
	if version == "" {
		version = "dev"
	}
	cfg.ConsoleURL = consoleURL
	slots := cfg.MaxExecConcurrency
	if slots <= 0 {
		slots = 2
	}
	r := &Runner{
		cfg:                cfg,
		token:              strings.TrimSpace(token),
		version:            version,
		exec:               exec,
		httpCli:            newAgentHTTPClient(30 * time.Second),
		sseCli:             newAgentHTTPClient(0), // streaming SSE connection (guarded by watchdog)
		logger:             logger,
		clk:                clock.Real(),
		bo:                 backoff.New(backoff.Config{Initial: time.Second, Max: 30 * time.Second, Factor: 2.0, Jitter: 0.25}),
		watchdogTimeout:    defaultWatchdogTimeout,
		healthyResetWindow: defaultHealthyResetWindow,
		netmonInterval:     defaultNetmonInterval,
		reconnectKick:      make(chan struct{}, 1),
		heartbeatKick:      make(chan struct{}, 1),
		inFlight:           make(map[string]context.CancelFunc),
		callSem:            make(chan struct{}, max(4, slots*2)),
		rejectSem:          make(chan struct{}, 2),
		healthTracker:      NewHealthTracker(nil),
		deps:               NewDependencyTracker(nil),
		startedAt:          time.Now().UTC(),
	}
	r.deps.SetHealthTracker(r.healthTracker)
	r.deps.SetDeltaHandler(func() {
		safeCall("dep_delta_hb", r.logger, r.panicCallback(), func() {
			r.mu.Lock()
			base := r.runCtx
			r.mu.Unlock()
			if base == nil {
				base = context.Background()
			}
			if base.Err() != nil {
				return
			}
			hbCtx, cancel := context.WithTimeout(base, 10*time.Second)
			defer cancel()
			r.sendHeartbeat(hbCtx)
		})
	})
	r.rtc = NewRTCViewerManager(RTCViewerOptions{
		Enabled: func() bool {
			r.mu.Lock()
			enabled := r.cfg.RemoteViewEnabled()
			r.mu.Unlock()
			return enabled
		},
		Activity: r.getActivity,
		Meta: func() RTCAgentMeta {
			r.mu.Lock()
			id := r.cfg.AgentID
			name := r.cfg.AgentName
			dataDir := r.cfg.DataDir
			maxMem := r.cfg.Resources.MaxMemoryMB
			maxDisk := r.cfg.Resources.MaxDiskGB
			maxConc := r.cfg.MaxExecConcurrency
			maxMode := r.cfg.MaxMode
			activeCalls := len(r.inFlight)
			r.mu.Unlock()

			hostname, _ := os.Hostname()
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			var freeDisk uint64
			if strings.TrimSpace(dataDir) != "" {
				if avail, dErr := diskfree.AvailableBytes(dataDir); dErr == nil {
					freeDisk = avail
				}
			}
			uptime := int64(time.Since(r.startedAt).Seconds())
			if uptime < 0 {
				uptime = 0
			}
			return RTCAgentMeta{
				AgentID:   id,
				AgentName: name,
				Hostname:  strings.TrimSpace(hostname),
				OS:        runtime.GOOS,
				Arch:      runtime.GOARCH,
				Version:   r.version,
				Resources: RTCAgentResources{
					CPUCount:       runtime.NumCPU(),
					Goroutines:     runtime.NumGoroutine(),
					HeapAllocBytes: ms.HeapAlloc,
					HeapSysBytes:   ms.HeapSys,
					FreeDiskBytes:  freeDisk,
					UptimeSeconds:  uptime,
					ActiveCalls:    activeCalls,
					RunningTasks:   len(r.exec.RunningTaskIDs()),
					MaxMemoryMB:    maxMem,
					MaxDiskGB:      maxDisk,
					MaxConcurrency: maxConc,
					SandboxTier:    string(r.exec.SandboxTier()),
					MaxMode:        maxMode,
				},
			}
		},
		Signal: func(ctx context.Context, sessionID string, msg protocol.RTCSignalMessage) error {
			escaped := url.PathEscape(sessionID)
			r.mu.Lock()
			consoleURL := r.cfg.ConsoleURL
			r.mu.Unlock()
			return doJSON(ctx, r.httpCli, http.MethodPost, consoleURL+"/api/v1/agent/rtc/sessions/"+escaped+"/signal", r.getToken(), msg, nil)
		},
		Logger:          logger,
		IncludeLoopback: true,
	})
	if exec.SandboxTier() == protocol.SandboxUnsandboxedTrusted {
		r.healthTracker.SetWithSeverity(protocol.HealthSandboxDegraded, "info", "running without kernel sandbox")
	}
	return r, nil
}

func newDeviceAuthClient(cli *http.Client) *deviceauth.Client {
	return &deviceauth.Client{
		HTTPClient:      cli,
		ProtocolHeader:  "X-Graft-Protocol",
		ProtocolVersion: protocol.ProtocolVersion,
	}
}

func tokenRespFromDeviceAuth(in deviceauth.TokenResponse) protocol.DeviceTokenResponse {
	return protocol.DeviceTokenResponse{
		Token:     in.Token,
		TokenType: in.TokenType,
		DeviceID:  in.DeviceID,
		UserID:    in.UserID,
		MaxMode:   in.MaxMode,
		Scopes:    in.Scopes,
		ExpiresAt: in.ExpiresAt,
	}
}

// StartDevicePairing initiates RFC 8628-style pairing with graft-console.
func StartDevicePairing(ctx context.Context, consoleURL string, req protocol.DeviceCodeRequest) (protocol.DeviceCodeResponse, error) {
	base, err := deviceauth.ValidateServerURL(consoleURL)
	if err != nil {
		return protocol.DeviceCodeResponse{}, err
	}
	if req.OS == "" {
		req.OS = runtime.GOOS
	}
	if req.Arch == "" {
		req.Arch = runtime.GOARCH
	}
	cr, err := newDeviceAuthClient(newAgentHTTPClient(deviceauth.DefaultHTTPTimeout)).Start(ctx, base+"/api/v1/agent/device/code", req)
	if err != nil {
		return protocol.DeviceCodeResponse{}, err
	}
	return protocol.DeviceCodeResponse{
		DeviceCode:      cr.DeviceCode,
		UserCode:        cr.UserCode,
		VerificationURI: cr.VerificationURI,
		ExpiresIn:       cr.ExpiresIn,
		Interval:        cr.Interval,
	}, nil
}

// PollDevicePairingWithOptions polls until approved, denied, expired, or ctx expires.
func PollDevicePairingWithOptions(ctx context.Context, consoleURL, deviceCode string, opts deviceauth.PollOptions) (protocol.DeviceTokenResponse, error) {
	base, err := deviceauth.ValidateServerURL(consoleURL)
	if err != nil {
		return protocol.DeviceTokenResponse{}, err
	}
	tok, err := newDeviceAuthClient(newAgentHTTPClient(deviceauth.DefaultHTTPTimeout)).Poll(ctx, base+"/api/v1/agent/device/token", deviceCode, opts)
	if err != nil {
		return protocol.DeviceTokenResponse{}, err
	}
	return tokenRespFromDeviceAuth(tok), nil
}

// PollDevicePairing polls until the operator approves or denies the pairing code or ctx expires.
func PollDevicePairing(ctx context.Context, consoleURL, deviceCode string, interval time.Duration) (protocol.DeviceTokenResponse, error) {
	return PollDevicePairingWithOptions(ctx, consoleURL, deviceCode, deviceauth.PollOptions{Interval: interval})
}

// RevokeSelf asks graft-console to revoke the currently authenticated agent token.
func RevokeSelf(ctx context.Context, consoleURL, token string) error {
	base, err := deviceauth.ValidateServerURL(consoleURL)
	if err != nil {
		return err
	}
	return newDeviceAuthClient(newAgentHTTPClient(deviceauth.DefaultHTTPTimeout)).Revoke(ctx, base+"/api/v1/agent/logout", token)
}

func doJSON(ctx context.Context, cli *http.Client, method, url, bearer string, body any, dst any) error {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr) //nolint:gosec // target URL is the configured authenticated control-plane endpoint
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Graft-Protocol", protocol.ProtocolVersion)
	req.Header.Set(protocol.HeaderCapVer, strconv.Itoa(protocol.CapVerCurrent))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := cli.Do(req) //nolint:gosec // target URL is the configured authenticated control-plane endpoint
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("agent read %s %s: %w", method, url, err)
	}
	if resp.StatusCode == http.StatusOK && looksLikeCaptivePortal(resp.Header.Get("Content-Type"), data) {
		return fmt.Errorf("agent http %s %s: unexpected HTML response (possible captive portal)", method, url)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return deviceauth.ParseAPIError(resp.StatusCode, data)
	}
	if dst != nil && len(data) > 0 {
		if err := json.Unmarshal(data, dst); err != nil {
			return fmt.Errorf("agent decode %s: %w", url, err)
		}
	}
	return nil
}

// Run blocks until ctx is canceled, maintaining heartbeat, netmon, and reconnecting SSE
// with jittered exponential backoff and read-idle watchdog protection.
func (r *Runner) Run(ctx context.Context) error {
	runCtx, runCancel := context.WithCancel(ctx)
	r.mu.Lock()
	r.runCtx = runCtx
	r.mu.Unlock()
	hbDone := make(chan struct{})
	safeGo("heartbeat_loop", r.logger, r.panicCallback(), func() {
		defer close(hbDone)
		r.heartbeatLoop(runCtx)
	})
	nmDone := make(chan struct{})
	safeGo("netmon_loop", r.logger, r.panicCallback(), func() {
		defer close(nmDone)
		r.netmonLoop(runCtx)
	})
	defer func() {
		runCancel()
		if r.deps != nil {
			r.deps.Stop()
		}
		if r.rtc != nil {
			r.rtc.Close()
		}
		r.cancelAllInFlight()
		<-hbDone
		<-nmDone
		r.callWG.Wait()
	}()

	for {
		if runCtx.Err() != nil {
			return ctx.Err()
		}
		clk := r.getClock()
		connectedAt, err := r.runStreamOnce(runCtx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if deviceauth.IsFatalAuthError(err) {
			if r.logger != nil {
				r.logger.ErrorContext(runCtx, "agent SSE stream rejected with fatal auth or quota error; stopping reconnect loop", "error", err)
			}
			return err
		}
		if !connectedAt.IsZero() && clk.Since(connectedAt) >= r.getHealthyResetWindow() {
			r.bo.Reset()
		}
		delay := r.bo.Next()
		if r.logger != nil {
			r.logger.WarnContext(runCtx, "agent SSE stream disconnected; reconnecting", "error", err, "backoff", delay.String())
		}
		timer := clk.NewTimer(delay)
		select {
		case <-runCtx.Done():
			timer.Stop()
			return ctx.Err()
		case <-r.reconnectKick:
			timer.Stop()
		case <-timer.C():
		}
	}
}

func (r *Runner) netmonLoop(ctx context.Context) {
	interval := r.getNetmonInterval()
	if interval <= 0 {
		return
	}
	prevFP := networkFingerprint()
	prevWall := r.getClock().Now()
	ticker := r.getClock().NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C():
			curWall := r.getClock().Now()
			curFP := networkFingerprint()
			wake := detectWallClockJump(prevWall, curWall, 15*time.Second)
			ipChanged := prevFP != "" && curFP != "" && curFP != prevFP
			prevWall = curWall
			prevFP = curFP
			if wake || ipChanged {
				if r.logger != nil {
					r.logger.InfoContext(ctx, "network or wake change detected; probing SSE stream", "wake", wake, "ip_changed", ipChanged)
				}
				select {
				case r.reconnectKick <- struct{}{}:
				default:
				}
			}
		}
	}
}

func (r *Runner) heartbeatLoop(ctx context.Context) {
	r.sendHeartbeat(ctx)
	ticker := r.getClock().NewTicker(protocol.DefaultHeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.heartbeatKick:
			r.sendHeartbeat(ctx)
		case <-ticker.C():
			r.sendHeartbeat(ctx)
		}
	}
}

func (r *Runner) sendHeartbeat(ctx context.Context) {
	r.mu.Lock()
	inFlight := make([]string, 0, len(r.inFlight))
	for cid := range r.inFlight {
		inFlight = append(inFlight, cid)
	}
	r.mu.Unlock()

	r.mu.Lock()
	localRev := r.policyRevision
	appliedCfgRev := r.appliedConfigRev
	pendingRestart := append([]string(nil), r.pendingRestartFields...)
	sealingPub := r.sealingPubkey
	hasBwrap := r.hasBwrap
	gitStore := r.gitStore
	cfgSnap := r.cfg
	hasCfgHandlers := r.onConfigSync != nil
	hasSecHandler := r.onSecretPush != nil
	remoteViewEnabled := cfgSnap.RemoteViewEnabled()
	r.mu.Unlock()

	projects := make([]protocol.ProjectSummary, 0, len(cfgSnap.Projects))
	for _, p := range cfgSnap.Projects {
		projects = append(projects, protocol.ProjectSummary{
			Alias:       p.Alias,
			DefaultMode: p.DefaultMode,
			DirectMount: p.CheckoutStrategy == "direct",
		})
	}
	var activePlugins []string
	var pluginTools []protocol.PluginToolSummary
	r.mu.Lock()
	ph := r.plugins
	r.mu.Unlock()
	if ph != nil {
		activePlugins = ph.EnabledNames()
		pluginTools = ph.ToolsSummary()
	}
	effectiveProfiles := cfgSnap.CommandProfiles
	if cfgSnap.CommandProfiles == nil {
		effectiveProfiles = tools.DefaultEnabledProfileIDs()
	}
	allowRemoteCfg := cfgSnap.Capabilities.AllowRemoteConfig && hasCfgHandlers
	var snapJSON string
	if allowRemoteCfg {
		snap := BuildConfigSnapshot(cfgSnap, gitStore, hasBwrap, sealingPub, appliedCfgRev, pendingRestart)
		if rawSnap, mErr := json.Marshal(snap); mErr == nil && len(rawSnap) <= 64*1024 {
			snapJSON = string(rawSnap)
		}
	}
	var freeDisk uint64
	if strings.TrimSpace(cfgSnap.DataDir) != "" {
		if avail, dErr := diskfree.AvailableBytes(cfgSnap.DataDir); dErr == nil {
			freeDisk = avail
		}
	}
	capsExt := []string{
		protocol.CapSSEHelloV1,
		protocol.CapPolicyPullV1,
		protocol.CapTaskKillV1,
		protocol.CapTokenRotateV1,
		protocol.CapHealthReportV1,
		protocol.CapAuthKeyV1,
		protocol.CapDepHealthV1,
		protocol.CapDiagProbeV1,
	}
	r.mu.Lock()
	drainFn := r.incidentDrainFn
	ackFn := r.incidentAckFn
	wsFn := r.workerStatusFn
	r.mu.Unlock()
	if drainFn != nil {
		capsExt = append(capsExt, protocol.CapIncidentSyncV1)
	}
	if wsFn != nil {
		capsExt = append(capsExt, protocol.CapSupervisedWorkerV1)
	}
	var recentInc []protocol.AgentIncident
	if drainFn != nil {
		recentInc = drainFn(protocol.MaxIncidentsPerHeartbeat)
	}
	var workerStat *protocol.WorkerStatus
	if wsFn != nil {
		workerStat = wsFn()
	}
	var depSnap map[string]protocol.DependencyHealth
	if r.deps != nil {
		if freeDisk > 0 && freeDisk < 100*1024*1024 {
			r.deps.Set(toolspec.DomainLocalEnv+":disk", protocol.DependencyHealth{
				Status:        "degraded",
				ErrorClass:    toolspec.ErrClassUnknown,
				FreeDiskBytes: freeDisk,
			})
		} else if freeDisk >= 100*1024*1024 {
			r.deps.RecordSuccess(toolspec.DomainLocalEnv + ":disk")
		}
		depSnap = r.deps.Snapshot()
	}
	if cfgSnap.Capabilities.AllowGitLab {
		capsExt = append(capsExt, protocol.CapGitLabBridgeV1)
	}
	if allowRemoteCfg {
		capsExt = append(capsExt,
			protocol.CapRemoteConfigReadV1,
			protocol.CapRemoteConfigApplyV1,
			protocol.CapConfigProposalV1,
		)
	}
	if remoteViewEnabled {
		capsExt = append(capsExt, protocol.CapWebRTCViewV1)
	} else {
		capsExt = append(capsExt, protocol.CapWebRTCViewDisabled)
	}
	advPub := ""
	if cfgSnap.Capabilities.AllowRemoteConfig && hasSecHandler && sealingPub != "" {
		capsExt = append(capsExt, protocol.CapSecretIntakeE2EV1)
		advPub = sealingPub
	}
	r.mu.Lock()
	if r.hwCache == nil {
		r.hwCache = NewHardwareCache()
	}
	hwCache := r.hwCache
	updateStateDir := r.remoteStateDir
	onServerCaps := r.onServerCaps
	actionDescFn := r.actionDescFn
	r.mu.Unlock()
	updateStatus := loadUpdateStatusSummary(updateStateDir, cfgSnap.DataDir, r.version)
	var actionDescs []protocol.ActionDescriptor
	if actionDescFn != nil {
		actionDescs = protocol.SanitizeActionDescriptors(actionDescFn())
	}
	hb := protocol.AgentHeartbeatRequest{
		Name:                cfgSnap.AgentName,
		Version:             r.version,
		SandboxTier:         r.exec.SandboxTier(),
		MaxMode:             cfgSnap.MaxMode,
		Capabilities:        cfgSnap.Capabilities.AgentCapabilities,
		MCPScopes:           cfgSnap.Capabilities.EffectiveMCPScopePolicy(),
		AllowedCommands:     cfgSnap.AllowedCommands,
		CommandProfiles:     effectiveProfiles,
		Plugins:             activePlugins,
		PluginTools:         pluginTools,
		ActionDescriptors:   actionDescs,
		Projects:            projects,
		Workspaces:          r.exec.Workspaces(),
		Labels:              cfgSnap.Labels,
		NodeLabels:          cloneStringMap(cfgSnap.NodeLabels),
		HardwareSummary:     hwCache.Get(ctx),
		InFlightCallIDs:     inFlight,
		RunningTaskIDs:      r.exec.RunningTaskIDs(),
		FreeDiskBytes:       freeDisk,
		RTTMillis:           r.rttMS.Load(),
		ClockSkewMS:         r.clockSkewMS.Load(),
		CapVer:              protocol.CapVerCurrent,
		CapabilitiesExt:     capsExt,
		HealthCodes:         r.HealthWarnings(),
		RunState:            r.CurrentRunState(),
		HealthSnapshot:      r.healthSnapshotItems(),
		Dependencies:        depSnap,
		WorkerStatus:        workerStat,
		UpdateStatus:        updateStatus,
		RecentIncidents:     recentInc,
		LocalPolicyRevision: localRev,
		SealingPubkey:       advPub,
		AppliedConfigRev:    appliedCfgRev,
		ConfigSnapshotJSON:  snapJSON,
	}
	tSend := time.Now().UTC()
	var resp protocol.AgentHeartbeatResponse
	if err := doJSON(ctx, r.httpCli, http.MethodPost, cfgSnap.ConsoleURL+"/api/v1/agent/heartbeat", r.getToken(), hb, &resp); err != nil {
		if strings.Contains(err.Error(), "captive portal") {
			r.setHealthWarning("captive-portal")
		} else {
			r.setHealthWarning("console-unreachable")
		}
		if r.deps != nil {
			r.deps.RecordFailure(toolspec.DomainConsoleHTTP, toolspec.ClassifyTransportError(toolspec.DomainConsoleHTTP, err))
		}
		if r.logger != nil && ctx.Err() == nil {
			r.logger.WarnContext(ctx, "heartbeat failed", "error", err)
		}
		return
	}
	if r.deps != nil {
		r.deps.RecordSuccess(toolspec.DomainConsoleHTTP)
	}
	if len(resp.AckedIncidentIDs) > 0 && ackFn != nil {
		ackFn(resp.AckedIncidentIDs)
	}
	rtt := time.Since(tSend)
	prevRTT := r.rttMS.Load()
	curRTT := rtt.Milliseconds()
	if prevRTT > 0 {
		curRTT = (prevRTT*3 + curRTT) / 4
	}
	r.rttMS.Store(curRTT)
	r.clearHealthWarning("console-unreachable")
	r.clearHealthWarning("captive-portal")
	if !resp.ServerTime.IsZero() {
		midpoint := tSend.Add(rtt / 2)
		r.updateClockSkew(resp.ServerTime.Sub(midpoint))
	}
	r.updateTokenExpiry(resp.TokenExpiresAt, resp.RotateTokenRecommended)
	if resp.RotateTokenRecommended {
		r.maybeAutoRotateToken(ctx)
	}
	if resp.PolicyRevision > 0 {
		r.mu.Lock()
		localRev = r.policyRevision
		r.mu.Unlock()
		if resp.PolicyRevision > localRev {
			if r.logger != nil {
				r.logger.InfoContext(ctx, "console reports newer policy revision", "local_revision", localRev, "server_revision", resp.PolicyRevision)
			}
			r.pullPolicy(ctx, localRev)
		}
	}
	if hasCfgHandlers && resp.DesiredConfigRev > 0 && resp.DesiredConfigRev > r.AppliedConfigRevision() {
		r.pullDesiredConfig(ctx, r.AppliedConfigRevision())
	}
	if len(resp.ServerCaps) > 0 {
		if paused, _ := resp.ServerCaps["update_paused"].(bool); paused && r.logger != nil {
			pausedVer, _ := resp.ServerCaps["update_paused_version"].(string)
			r.logger.WarnContext(ctx, "console paused automatic update rollout via canary circuit breaker",
				"paused_version", pausedVer,
			)
		}
		r.mu.Lock()
		r.hadServerCaps = true
		r.mu.Unlock()
		if onServerCaps != nil {
			onServerCaps(maps.Clone(resp.ServerCaps))
		}
	} else if onServerCaps != nil {
		r.mu.Lock()
		prevHad := r.hadServerCaps
		r.hadServerCaps = false
		r.mu.Unlock()
		if prevHad {
			onServerCaps(map[string]any{})
		}
	}
}

func appendUniqueRestartFields(existing, incoming []string) []string {
	if len(incoming) == 0 {
		return existing
	}
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	out := make([]string, 0, len(existing)+len(incoming))
	for _, f := range existing {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if _, ok := seen[f]; !ok {
			seen[f] = struct{}{}
			out = append(out, f)
		}
	}
	for _, f := range incoming {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if _, ok := seen[f]; !ok {
			seen[f] = struct{}{}
			out = append(out, f)
		}
	}
	return out
}

func (r *Runner) applyConfigSyncEvent(ctx context.Context, cfgEv protocol.ConfigSyncEvent, cfgFn func(context.Context, protocol.ConfigSyncEvent) protocol.ConfigAckRequest, consoleURL string, asyncAck bool) {
	var ack protocol.ConfigAckRequest
	panicked, fp := safeCall("config_sync", r.logger, r.panicCallback(), func() {
		ack = cfgFn(ctx, cfgEv)
	})
	if panicked {
		ack = protocol.ConfigAckRequest{
			Revision:  cfgEv.Revision,
			Status:    "rejected",
			ErrorCode: string(toolspec.ErrCodeInternalPanic),
			Error:     "internal panic recovered: " + fp,
		}
	}
	if ack.Status == "applied" || ack.Status == "pending_restart" {
		r.mu.Lock()
		if cfgEv.Revision > r.appliedConfigRev {
			r.appliedConfigRev = cfgEv.Revision
		}
		if len(ack.RestartRequiredFields) > 0 {
			r.pendingRestartFields = appendUniqueRestartFields(r.pendingRestartFields, ack.RestartRequiredFields)
		}
		r.mu.Unlock()
		r.PersistRemoteConfigState()
	}
	postAck := func() {
		if err := doJSON(ctx, r.httpCli, http.MethodPost, consoleURL+"/api/v1/agent/config/ack", r.getToken(), ack, nil); err != nil && r.logger != nil && ctx.Err() == nil {
			r.logger.WarnContext(ctx, "config ack POST failed", "revision", ack.Revision, "status", ack.Status, "error", err)
		}
	}
	if asyncAck {
		r.callWG.Add(1)
		safeGo("config_ack", r.logger, r.panicCallback(), func() {
			defer r.callWG.Done()
			postAck()
		})
		return
	}
	postAck()
}

func (r *Runner) pullDesiredConfig(ctx context.Context, sinceRev int64) {
	if !r.cfgPullInFlight.CompareAndSwap(false, true) {
		return
	}
	defer r.cfgPullInFlight.Store(false)
	r.mu.Lock()
	cfgFn := r.onConfigSync
	consoleURL := r.cfg.ConsoleURL
	r.mu.Unlock()
	if cfgFn == nil || consoleURL == "" {
		return
	}
	endpoint := consoleURL + "/api/v1/agent/config/desired"
	if sinceRev > 0 {
		endpoint += "?since_revision=" + strconv.FormatInt(sinceRev, 10)
	}
	var res struct {
		Events []protocol.ConfigSyncEvent `json:"events"`
	}
	if err := doJSON(ctx, r.httpCli, http.MethodGet, endpoint, r.getToken(), nil, &res); err != nil {
		if r.logger != nil && ctx.Err() == nil {
			r.logger.WarnContext(ctx, "desired config pull failed", "since_revision", sinceRev, "error", err)
		}
		return
	}
	for _, ev := range res.Events {
		if ev.Revision <= r.AppliedConfigRevision() {
			continue
		}
		r.cfgSyncMu.Lock()
		r.applyConfigSyncEvent(ctx, ev, cfgFn, consoleURL, false)
		r.cfgSyncMu.Unlock()
	}
}

func (r *Runner) updateClockSkew(skew time.Duration) {
	r.clockSkewMS.Store(skew.Milliseconds())
	absSkew := skew
	if absSkew < 0 {
		absSkew = -absSkew
	}
	if absSkew > clockSkewWarnThreshold {
		r.setHealthWarning("clock-skew")
	} else {
		r.clearHealthWarning("clock-skew")
	}
}

func (r *Runner) pullPolicy(ctx context.Context, sinceRev int64) {
	if !r.pullInFlight.CompareAndSwap(false, true) {
		return
	}
	defer r.pullInFlight.Store(false)
	endpoint := r.cfgSnapshot().ConsoleURL + "/api/v1/agent/policy"
	if sinceRev > 0 {
		endpoint += "?since_revision=" + strconv.FormatInt(sinceRev, 10)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+r.getToken())
	req.Header.Set("X-Graft-Protocol", protocol.ProtocolVersion)
	req.Header.Set(protocol.HeaderCapVer, strconv.Itoa(protocol.CapVerCurrent))
	resp, err := r.httpCli.Do(req)
	if err != nil {
		r.setHealthWarning("policy-stale")
		if r.logger != nil && ctx.Err() == nil {
			r.logger.WarnContext(ctx, "policy pull failed", "error", err)
		}
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified {
		r.clearHealthWarning("policy-stale")
		return
	}
	data, rErr := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if rErr != nil {
		r.setHealthWarning("policy-stale")
		return
	}
	if resp.StatusCode == http.StatusOK && looksLikeCaptivePortal(resp.Header.Get("Content-Type"), data) {
		r.setHealthWarning("captive-portal")
		return
	}
	if resp.StatusCode != http.StatusOK {
		r.setHealthWarning("policy-stale")
		return
	}
	var doc protocol.PolicyDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		r.setHealthWarning("policy-stale")
		return
	}
	if err := protocol.ValidatePolicyDocument(doc); err != nil {
		r.setHealthWarning("policy-stale")
		return
	}
	r.clearHealthWarning("policy-stale")
	r.applyPolicySync(ctx, doc)
}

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
		r.setHealthWarning("console-unreachable")
		return time.Time{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		apiErr := deviceauth.ParseAPIError(resp.StatusCode, body)
		switch {
		case resp.StatusCode == http.StatusPaymentRequired && deviceauth.IsFatalAuthError(apiErr):
			r.setStreamState("quota_exceeded")
		case deviceauth.IsFatalAuthError(apiErr) || resp.StatusCode == http.StatusForbidden:
			r.setStreamState("auth_required")
		default:
			r.setStreamState("connecting")
		}
		return time.Time{}, apiErr
	}
	if looksLikeCaptivePortal(resp.Header.Get("Content-Type"), nil) {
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
			select {
			case r.callSem <- struct{}{}:
				r.callWG.Add(1)
				c := call
				safeGo("tool_call:"+c.Tool, r.logger, r.panicCallback(), func() {
					defer r.callWG.Done()
					defer func() { <-r.callSem }()
					r.handleToolCall(ctx, c)
				})
			default:
				if r.logger != nil {
					r.logger.WarnContext(ctx, "rejecting tool_call: concurrency limit reached", "call_id", call.CallID)
				}
				r.rejectCallAsync(ctx, "reject_busy", call.CallID, snapCfg.ConsoleURL, protocol.CallResult{
					Text:      "agent busy: maximum concurrent tool calls reached",
					IsError:   true,
					ErrorCode: protocol.ErrCodeAgentDenied,
				})
			}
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
				r.mu.Unlock()
				if wsFn != nil {
					ws = wsFn()
				}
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
				var freeDisk uint64
				if strings.TrimSpace(dataDir) != "" {
					if avail, dErr := diskfree.AvailableBytes(dataDir); dErr == nil {
						freeDisk = avail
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
