package agent

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/backoff"
	"github.com/dervgen/solum/core/clock"
	"github.com/dervgen/solum/core/diskfree"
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
	callSem              *tools.ResizableSemaphore
	callWaitSem          chan struct{}
	lastPolicy           *protocol.PolicyDocument
	onControlAction      func(context.Context, protocol.ControlActionEvent)
	onServerCaps         func(map[string]any)
	actionDescFn         func() []protocol.ActionDescriptor
	graftStorageUsageFn  func() (usedBytes, lastReclaimedBytes int64)
	activity             *ActivityStore
	gitStore             *GitHostStore
	sealingPubkey        string
	lastID               string
	lastDisconnectCause  string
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
	callQueueWait        time.Duration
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

// SetCallConcurrency dynamically updates the inbound MCP tool-call concurrency limit
// without restarting the daemon. In-flight calls finish naturally when lowering the limit.
func (r *Runner) SetCallConcurrency(limit int) {
	if r == nil || r.callSem == nil || limit < 1 {
		return
	}
	r.callSem.SetLimit(limit)
}

// CallSlots returns the current in-use and configured inbound MCP tool-call slot limit.
func (r *Runner) CallSlots() (inUse, limit int) {
	if r == nil || r.callSem == nil {
		return 0, 0
	}
	return r.callSem.Usage()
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
	callSlots := cfg.EffectiveMaxCallConcurrency()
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
		callQueueWait:      defaultCallQueueWait,
		reconnectKick:      make(chan struct{}, 1),
		heartbeatKick:      make(chan struct{}, 1),
		inFlight:           make(map[string]context.CancelFunc),
		callSem:            tools.NewResizableSemaphore(callSlots),
		callWaitSem:        make(chan struct{}, defaultCallQueueDepth),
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
