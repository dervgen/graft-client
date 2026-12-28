package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/solum/core/atomicfile"
)

const (
	defaultLocalApprovalTimeout = 60 * time.Second
	maxWatchSubscribers         = 16
	watchEventBuffer            = 32
)

// DaemonEvent is a live event streamed over GET /local/v1/watch (SSE).
type DaemonEvent struct {
	Event string `json:"event"`
	Data  any    `json:"data"`
	Time  string `json:"time"`
}

// PendingLocalApproval describes an in-flight local EffectAsk rule waiting on CLI/UI confirmation.
type PendingLocalApproval struct {
	ExpiresAt  time.Time `json:"expires_at"`
	ApprovalID string    `json:"approval_id"`
	CallID     string    `json:"call_id"`
	Tool       string    `json:"tool"`
	RuleAction string    `json:"rule_action,omitempty"`
	RuleTarget string    `json:"rule_target,omitempty"`
	Summary    string    `json:"summary"`
}

type localApprovalWaiter struct {
	resCh chan bool
	info  PendingLocalApproval
	once  sync.Once
}

// DaemonStateSnapshot captures real-time daemon runtime state for /local/v1/status.
type DaemonStateSnapshot struct {
	TokenExpiresAt   time.Time                            `json:"token_expires_at,omitzero"`
	AutoUpdate       *UpdateStatusSnapshot                `json:"auto_update,omitempty"`
	Dependencies     map[string]protocol.DependencyHealth `json:"dependencies,omitempty"`
	LastError        string                               `json:"last_error,omitempty"`
	BootEpoch        string                               `json:"boot_epoch,omitempty"`
	State            string                               `json:"state"`
	HealthSnapshot   []HealthWarning                      `json:"health_snapshot,omitempty"`
	HealthWarnings   []string                             `json:"health_warnings,omitempty"`
	PendingApprovals []PendingLocalApproval               `json:"pending_approvals,omitempty"`
	PolicyRevision   int64                                `json:"policy_revision,omitempty"`
	ClockSkewMS      int64                                `json:"clock_skew_ms,omitempty"`
	RTTMillis        int64                                `json:"rtt_ms,omitempty"`
	ActiveCalls      int                                  `json:"active_calls"`
	ActiveRTCViewers int                                  `json:"active_rtc_viewers"`
	AllowRemoteView  bool                                 `json:"allow_remote_view"`
	Paused           bool                                 `json:"paused"`
}

// DaemonRuntimeInfo is persisted atomically at <stateDir>/daemon.json (0600) while daemon runs.
type DaemonRuntimeInfo struct {
	Socket string `json:"socket,omitempty"`
	Addr   string `json:"addr,omitempty"`
	Token  string `json:"token,omitempty"`
	PID    int    `json:"pid"`
}

// WriteDaemonRuntimeInfo writes daemon discovery metadata with 0600 permissions.
func WriteDaemonRuntimeInfo(stateDir string, info DaemonRuntimeInfo) error {
	raw, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return atomicfile.WriteFile0600(filepath.Join(stateDir, "daemon.json"), raw)
}

// ReadDaemonRuntimeInfo loads daemon discovery metadata from <stateDir>/daemon.json.
func ReadDaemonRuntimeInfo(stateDir string) (DaemonRuntimeInfo, error) {
	raw, err := atomicfile.ReadFileNoFollow(filepath.Join(stateDir, "daemon.json"), 16*1024)
	if err != nil {
		return DaemonRuntimeInfo{}, err
	}
	var info DaemonRuntimeInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		return DaemonRuntimeInfo{}, err
	}
	return info, nil
}

// RemoveDaemonRuntimeInfo removes <stateDir>/daemon.json best-effort on clean shutdown.
func RemoveDaemonRuntimeInfo(stateDir string) {
	_ = os.Remove(filepath.Join(stateDir, "daemon.json"))
}

// DaemonController coordinates live daemon state, pause/resume, safe config reload,
// local EffectAsk approval prompts, and /local/v1/watch SSE fan-out.
type DaemonController struct {
	updateApplyFn           func() error
	stopFn                  func()
	approvals               map[string]*localApprovalWaiter
	onReload                func(Config)
	onServerCaps            func(map[string]any)
	logger                  *slog.Logger
	noSubsCh                chan struct{}
	subscribers             map[chan DaemonEvent]struct{}
	updateStatus            *UpdateStatusSnapshot
	updateCheckFn           func() error
	restartFn               func() error
	runner                  *Runner
	lastError               string
	configPath              string
	initialCfg              Config
	approvalTimeout         time.Duration
	mu                      sync.Mutex
	tunnelLifeMu            sync.Mutex
	paused                  atomic.Bool
	currentAllowUnsandboxed bool
}

// NewDaemonController constructs a controller attached to a running Runner.
func NewDaemonController(configPath string, initialCfg Config, runner *Runner, logger *slog.Logger) *DaemonController {
	return &DaemonController{
		configPath:              configPath,
		initialCfg:              initialCfg,
		currentAllowUnsandboxed: initialCfg.AllowUnsandboxed,
		runner:                  runner,
		logger:                  logger,
		approvalTimeout:         defaultLocalApprovalTimeout,
		subscribers:             make(map[chan DaemonEvent]struct{}),
		approvals:               make(map[string]*localApprovalWaiter),
	}
}

// SetReloadHandler registers a callback receiving validated hot-reloaded configs.
func (d *DaemonController) SetReloadHandler(fn func(Config)) {
	d.mu.Lock()
	d.onReload = fn
	d.mu.Unlock()
}

// SetApprovalTimeout overrides the pending local approval wait timeout (for tests).
func (d *DaemonController) SetApprovalTimeout(to time.Duration) {
	if to <= 0 {
		return
	}
	d.mu.Lock()
	d.approvalTimeout = to
	d.mu.Unlock()
}

// IsPaused reports whether remote tool dispatch is locally paused via /local/v1/down.
func (d *DaemonController) IsPaused() bool {
	return d.paused.Load()
}

// Runner returns the currently attached Runner in a thread-safe manner.
func (d *DaemonController) Runner() *Runner {
	d.mu.Lock()
	r := d.runner
	d.mu.Unlock()
	return r
}

// SetRunner replaces the active Runner (for example after re-pairing inside daemon mode).
func (d *DaemonController) SetRunner(r *Runner) {
	d.mu.Lock()
	d.runner = r
	d.mu.Unlock()
}

// CurrentConfig returns the latest validated config snapshot held by DaemonController.
func (d *DaemonController) CurrentConfig() Config {
	d.mu.Lock()
	cp := d.initialCfg
	d.mu.Unlock()
	return cp
}

// UpdateConfig refreshes the baseline config tracked by Reload after a committed re-pair or remote sync.
func (d *DaemonController) UpdateConfig(cfg Config) {
	d.mu.Lock()
	d.initialCfg = cfg
	d.currentAllowUnsandboxed = cfg.AllowUnsandboxed
	d.mu.Unlock()
}

// SetLastError stores or clears the latest fatal tunnel error surfaced in /local/v1/status.
func (d *DaemonController) SetLastError(msg string) {
	d.mu.Lock()
	d.lastError = strings.TrimSpace(msg)
	d.mu.Unlock()
}

// SetTunnelControl registers optional hooks allowing LocalAPI logout/re-pair to stop and restart the daemon tunnel.
func (d *DaemonController) SetTunnelControl(stopFn func(), restartFn func() error) {
	d.mu.Lock()
	d.stopFn = stopFn
	d.restartFn = restartFn
	d.mu.Unlock()
}

// SetUpdateControl registers optional hooks for LocalAPI /local/v1/update/{check,apply}.
func (d *DaemonController) SetUpdateControl(checkFn, applyFn func() error) {
	d.mu.Lock()
	d.updateCheckFn = checkFn
	d.updateApplyFn = applyFn
	d.mu.Unlock()
}

// SetServerCapsForwarder registers a callback invoked when the runner receives heartbeat
// server_caps (used to forward canary circuit-breaker update_paused signals to Supervisor).
func (d *DaemonController) SetServerCapsForwarder(fn func(map[string]any)) {
	d.mu.Lock()
	d.onServerCaps = fn
	d.mu.Unlock()
}

// HandleServerCaps processes heartbeat server_caps from Runner and forwards them to the
// supervising UpdateScheduler when wired.
func (d *DaemonController) HandleServerCaps(caps map[string]any) {
	d.mu.Lock()
	fn := d.onServerCaps
	d.mu.Unlock()
	if fn != nil {
		fn(caps)
	}
}

// IsServerUpdatePausedForTrack reports whether console server_caps pauses automatic updates
// globally (`update_paused: true`) or for the specified local release track (`update_paused_tracks`).
func IsServerUpdatePausedForTrack(caps map[string]any, track string) (paused bool, pausedVersion string) {
	if len(caps) == 0 {
		return false, ""
	}
	pausedVersion, _ = caps["update_paused_version"].(string)
	if globalPaused, _ := caps["update_paused"].(bool); globalPaused {
		return true, strings.TrimSpace(pausedVersion)
	}
	normTrack := strings.ToLower(strings.TrimSpace(track))
	if normTrack == "" {
		normTrack = "stable"
	}
	matchesTrack := func(raw string) bool {
		t := strings.ToLower(strings.TrimSpace(raw))
		return t == normTrack || t == "*" || t == "all"
	}
	switch rawTracks := caps["update_paused_tracks"].(type) {
	case []string:
		for _, t := range rawTracks {
			if matchesTrack(t) {
				return true, strings.TrimSpace(pausedVersion)
			}
		}
	case []any:
		for _, item := range rawTracks {
			if s, ok := item.(string); ok && matchesTrack(s) {
				return true, strings.TrimSpace(pausedVersion)
			}
		}
	}
	return false, strings.TrimSpace(pausedVersion)
}

// SetUpdateStatus updates the cached auto-update snapshot and fans it out over /local/v1/watch.
func (d *DaemonController) SetUpdateStatus(snap UpdateStatusSnapshot) {
	cp := snap
	d.mu.Lock()
	d.updateStatus = &cp
	r := d.runner
	d.mu.Unlock()
	if r != nil {
		switch cp.State {
		case "rolled_back", "error":
			r.setHealthWarning(protocol.HealthAutoUpdateFailed)
		case "verified", "up_to_date", "idle", "disabled":
			r.clearHealthWarning(protocol.HealthAutoUpdateFailed)
		}
	}
	d.Publish("update_status", cp)
}

// RequestUpdateCheck forwards an immediate update check request to the supervising process.
func (d *DaemonController) RequestUpdateCheck() error {
	d.mu.Lock()
	fn := d.updateCheckFn
	d.mu.Unlock()
	if fn == nil {
		return errors.New("agent: update check requires supervised daemon mode")
	}
	return fn()
}

// RequestUpdateApply forwards an immediate update apply request to the supervising process.
func (d *DaemonController) RequestUpdateApply() error {
	d.mu.Lock()
	fn := d.updateApplyFn
	d.mu.Unlock()
	if fn == nil {
		return errors.New("agent: update apply requires supervised daemon mode")
	}
	return fn()
}

// StopTunnel stops the supervised daemon tunnel if wired, otherwise clears the active runner token.
func (d *DaemonController) StopTunnel() {
	d.tunnelLifeMu.Lock()
	defer d.tunnelLifeMu.Unlock()
	d.mu.Lock()
	stopFn := d.stopFn
	r := d.runner
	d.mu.Unlock()
	if stopFn != nil {
		stopFn()
	}
	d.paused.Store(false)
	d.mu.Lock()
	d.lastError = ""
	d.mu.Unlock()
	if r != nil {
		r.SetPaused(false)
		r.setToken("")
		r.setStreamState("auth_required")
		r.cancelAllInFlight()
	}
	d.Publish("status", d.Snapshot())
}

// RestartTunnel restarts the supervised daemon tunnel using the latest committed credentials on disk.
func (d *DaemonController) RestartTunnel() error {
	d.tunnelLifeMu.Lock()
	defer d.tunnelLifeMu.Unlock()
	d.mu.Lock()
	restartFn := d.restartFn
	d.mu.Unlock()
	if restartFn == nil {
		return nil
	}
	d.SetLastError("")
	if err := restartFn(); err != nil {
		d.SetLastError(err.Error())
		d.Publish("status", d.Snapshot())
		return err
	}
	d.Resume()
	return nil
}

// Pause halts remote tool execution locally without unpairing.
func (d *DaemonController) Pause() {
	d.paused.Store(true)
	if r := d.Runner(); r != nil {
		r.SetPaused(true)
	}
	d.Publish("status", d.Snapshot())
}

// Resume re-enables remote tool execution after Pause.
func (d *DaemonController) Resume() {
	d.paused.Store(false)
	if r := d.Runner(); r != nil {
		r.SetPaused(false)
	}
	d.Publish("status", d.Snapshot())
}

// Reload validates and applies safe config changes from configPath while blocking forbidden field mutations.
func (d *DaemonController) Reload() (Config, error) {
	next, err := LoadConfig(d.configPath)
	if err != nil {
		return Config{}, err
	}
	if err := ValidateConfig(next); err != nil {
		return Config{}, err
	}
	d.mu.Lock()
	initCfg := d.initialCfg
	if next.AgentID != initCfg.AgentID {
		d.mu.Unlock()
		return Config{}, fmt.Errorf("%w: agent_id cannot be changed via reload", errForbiddenConfigField)
	}
	if next.TokenFile != initCfg.TokenFile {
		d.mu.Unlock()
		return Config{}, fmt.Errorf("%w: token_file cannot be changed via reload", errForbiddenConfigField)
	}
	if strings.TrimRight(next.ConsoleURL, "/") != strings.TrimRight(initCfg.ConsoleURL, "/") {
		d.mu.Unlock()
		return Config{}, fmt.Errorf("%w: console_url cannot be changed via reload", errForbiddenConfigField)
	}
	if next.AllowUnsandboxed && !d.currentAllowUnsandboxed {
		d.mu.Unlock()
		return Config{}, fmt.Errorf("%w: allow_unsandboxed_exec cannot be enabled via reload", errForbiddenConfigField)
	}
	prevManifest := ""
	if initCfg.AutoUpdate != nil {
		prevManifest = strings.TrimSpace(initCfg.AutoUpdate.ManifestURL)
	}
	nextManifest := ""
	if next.AutoUpdate != nil {
		nextManifest = strings.TrimSpace(next.AutoUpdate.ManifestURL)
	}
	if nextManifest != prevManifest {
		d.mu.Unlock()
		return Config{}, fmt.Errorf("%w: auto_update.manifest_url cannot be changed via reload", errForbiddenConfigField)
	}
	d.currentAllowUnsandboxed = next.AllowUnsandboxed
	fn := d.onReload
	d.mu.Unlock()
	if fn != nil {
		fn(next)
	}
	d.Publish("config_reloaded", map[string]any{
		"max_mode":          next.MaxMode,
		"permissions_count": len(next.Permissions),
	})
	return next, nil
}

// Snapshot returns the real-time runtime state snapshot for /local/v1/status.
func (d *DaemonController) Snapshot() DaemonStateSnapshot {
	d.mu.Lock()
	r := d.runner
	lastErr := d.lastError
	var pending []PendingLocalApproval
	if len(d.approvals) > 0 {
		pending = make([]PendingLocalApproval, 0, len(d.approvals))
		for _, w := range d.approvals {
			pending = append(pending, w.info)
		}
		slices.SortFunc(pending, func(a, b PendingLocalApproval) int {
			return strings.Compare(a.ApprovalID, b.ApprovalID)
		})
	}
	var updCopy *UpdateStatusSnapshot
	if d.updateStatus != nil {
		cp := *d.updateStatus
		updCopy = &cp
	}
	d.mu.Unlock()

	snap := DaemonStateSnapshot{
		State:            "starting",
		Paused:           d.paused.Load(),
		LastError:        lastErr,
		PendingApprovals: pending,
		AutoUpdate:       updCopy,
		AllowRemoteView:  d.CurrentConfig().RemoteViewEnabled(),
	}
	if r != nil {
		snap.State = r.StreamState()
		snap.BootEpoch = r.BootEpoch()
		snap.RTTMillis = r.RTTMillis()
		snap.ClockSkewMS = r.ClockSkewMS()
		snap.PolicyRevision = r.PolicyRevision()
		snap.TokenExpiresAt = r.TokenExpiresAt()
		snap.HealthWarnings = r.HealthWarnings()
		snap.HealthSnapshot = r.HealthSnapshot()
		snap.ActiveCalls = r.ActiveCalls()
		snap.ActiveRTCViewers = r.ActiveRTCViewers()
		snap.AllowRemoteView = r.RemoteViewEnabled()
		if dt := r.Dependencies(); dt != nil {
			snap.Dependencies = dt.Snapshot()
		}
	}
	if snap.Paused {
		snap.State = "paused"
	}
	return snap
}

// PendingApprovals returns active local EffectAsk confirmation requests.
func (d *DaemonController) PendingApprovals() []PendingLocalApproval {
	return d.Snapshot().PendingApprovals
}

// Subscribe registers a non-blocking event channel for GET /local/v1/watch.
func (d *DaemonController) Subscribe() (<-chan DaemonEvent, func(), error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.subscribers) >= maxWatchSubscribers {
		return nil, nil, errors.New("agent: too many /local/v1/watch subscribers")
	}
	ch := make(chan DaemonEvent, watchEventBuffer)
	if len(d.subscribers) == 0 {
		d.noSubsCh = make(chan struct{})
	}
	d.subscribers[ch] = struct{}{}
	return ch, func() {
		d.mu.Lock()
		delete(d.subscribers, ch)
		if len(d.subscribers) == 0 && d.noSubsCh != nil {
			close(d.noSubsCh)
			d.noSubsCh = nil
		}
		d.mu.Unlock()
	}, nil
}

// Publish fans out an event to connected /local/v1/watch subscribers without blocking execution.
func (d *DaemonController) Publish(event string, data any) {
	ev := DaemonEvent{
		Event: event,
		Data:  data,
		Time:  time.Now().UTC().Format(time.RFC3339),
	}
	d.mu.Lock()
	subs := make([]chan DaemonEvent, 0, len(d.subscribers))
	for ch := range d.subscribers {
		subs = append(subs, ch)
	}
	d.mu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

// RequestApproval prompts connected /local/v1/watch subscribers for an EffectAsk decision.
// Fails closed immediately when no subscriber is listening, on timeout, or on deny.
func (d *DaemonController) RequestApproval(ctx context.Context, req protocol.CallRequest, rule *PermissionRule) bool {
	d.mu.Lock()
	hasSubs := len(d.subscribers) > 0
	noSubsCh := d.noSubsCh
	timeout := d.approvalTimeout
	d.mu.Unlock()
	if !hasSubs {
		if d.logger != nil {
			d.logger.WarnContext(ctx, "local approval required but no /local/v1/watch subscriber connected; failing closed", "tool", req.Tool)
		}
		return false
	}
	var rawID [6]byte
	if _, err := rand.Read(rawID[:]); err != nil {
		return false
	}
	id := "lapr_" + hex.EncodeToString(rawID[:])
	act, target := "", ""
	if rule != nil {
		act, target = rule.Action, rule.Resource
	}
	info := PendingLocalApproval{
		ApprovalID: id,
		CallID:     req.CallID,
		Tool:       req.Tool,
		RuleAction: act,
		RuleTarget: target,
		Summary:    fmt.Sprintf("allow %s (%s %s)?", req.Tool, act, target),
		ExpiresAt:  time.Now().UTC().Add(timeout),
	}
	waiter := &localApprovalWaiter{info: info, resCh: make(chan bool, 1)}
	d.mu.Lock()
	d.approvals[id] = waiter
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		delete(d.approvals, id)
		d.mu.Unlock()
	}()
	d.Publish("approval_request", info)
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case allow := <-waiter.resCh:
		d.Publish("approval_decided", map[string]any{"approval_id": id, "allow": allow})
		return allow
	case <-timer.C:
		d.Publish("approval_decided", map[string]any{"approval_id": id, "allow": false, "reason": "timeout"})
		return false
	case <-noSubsCh:
		return false
	case <-ctx.Done():
		return false
	}
}

// DecideApproval resolves a pending local EffectAsk request.
func (d *DaemonController) DecideApproval(approvalID, decision string) error {
	dec := strings.ToLower(strings.TrimSpace(decision))
	if dec != "allow" && dec != "deny" {
		return errors.New("agent: decision must be allow or deny")
	}
	d.mu.Lock()
	waiter, ok := d.approvals[strings.TrimSpace(approvalID)]
	d.mu.Unlock()
	if !ok {
		return errors.New("agent: pending approval not found")
	}
	allow := dec == "allow"
	waiter.once.Do(func() { waiter.resCh <- allow })
	return nil
}

// HandleWatchSSE streams live DaemonEvent frames over SSE.
func (d *DaemonController) HandleWatchSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	ch, unsub, err := d.Subscribe()
	if err != nil {
		http.Error(w, err.Error(), http.StatusTooManyRequests)
		return
	}
	defer unsub()
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	_ = protocol.WriteSSEJSON(w, "", "status", d.Snapshot())
	flusher.Flush()

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev := <-ch:
			if err := protocol.WriteSSEJSON(w, "", ev.Event, ev.Data); err != nil {
				return
			}
			flusher.Flush()
		case t := <-ticker.C:
			if err := protocol.WriteSSEJSON(w, "", "ping", map[string]any{"ts": t.UnixMilli()}); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
