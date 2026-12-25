package agent

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/toolspec"
)

const (
	pluginCrashWindow      = 5 * time.Minute
	pluginCrashLoopMax     = 5
	pluginToolListDebounce = 30 * time.Second
)

var pluginBackoffSteps = []time.Duration{
	1 * time.Second,
	5 * time.Second,
	30 * time.Second,
	2 * time.Minute,
}

// PluginRuntimeStatus describes supervisor-tracked health of a single local MCP plugin.
type PluginRuntimeStatus struct {
	ID            string    `json:"id"`
	State         string    `json:"state"` // "running" | "degraded" | "restarting" | "auth_failed" | "crash_loop" | "stopped"
	Restarts1H    int       `json:"restarts_1h"`
	FailureCount  int       `json:"failure_count"`
	LastError     string    `json:"last_error,omitempty"`
	StderrTail    string    `json:"stderr_tail,omitempty"`
	LastStartedAt time.Time `json:"last_started_at,omitzero"`
	LastCrashAt   time.Time `json:"last_crash_at,omitzero"`
	LastToolsHash string    `json:"last_tools_hash,omitempty"`
}

type pluginSuperEntry struct {
	cfg           PluginConfig
	status        PluginRuntimeStatus
	crashTimes    []time.Time
	restartTimes  []time.Time
	lastRefreshAt time.Time
	pendingTimer  *time.Timer
	cancel        context.CancelFunc
}

// PluginSupervisor adds exponential backoff restart (1s->5s->30s->2m), 5/5m crash-loop breaker,
// auth_failed detection (401/403), <30s tool-list debounce, and DependencyTracker reporting on top of PluginHost.
type PluginSupervisor struct {
	host       *PluginHost
	deps       *DependencyTracker
	logger     *slog.Logger
	now        func() time.Time
	onIncident func(kind, summary, detail string)
	baseCtx    context.Context
	baseCancel context.CancelFunc
	mu         sync.Mutex
	entries    map[string]*pluginSuperEntry
}

// NewPluginSupervisor wraps host with supervised restart and dependency health tracking.
func NewPluginSupervisor(host *PluginHost, deps *DependencyTracker, logger *slog.Logger) *PluginSupervisor {
	baseCtx, baseCancel := context.WithCancel(context.Background())
	return &PluginSupervisor{
		host:       host,
		deps:       deps,
		logger:     logger,
		now:        func() time.Time { return time.Now().UTC() },
		baseCtx:    baseCtx,
		baseCancel: baseCancel,
		entries:    make(map[string]*pluginSuperEntry),
	}
}

// Close cancels the supervisor lifecycle context and stops all tracked plugin timers.
func (s *PluginSupervisor) Close() {
	if s.baseCancel != nil {
		s.baseCancel()
	}
	s.mu.Lock()
	ids := make([]string, 0, len(s.entries))
	for id := range s.entries {
		ids = append(ids, id)
	}
	s.mu.Unlock()
	for _, id := range ids {
		s.Stop(id)
	}
}

// SetIncidentHook registers a redacted incident callback for crash/crash_loop/auth_failed transitions.
func (s *PluginSupervisor) SetIncidentHook(fn func(kind, summary, detail string)) {
	s.mu.Lock()
	s.onIncident = fn
	s.mu.Unlock()
}

// Register stores cfg and starts the plugin under supervision.
func (s *PluginSupervisor) Register(ctx context.Context, id string, cfg PluginConfig) ([]PluginToolDescriptor, error) {
	if !cfg.Enabled {
		s.Stop(id)
		return nil, nil
	}
	s.mu.Lock()
	e, ok := s.entries[id]
	if !ok {
		e = &pluginSuperEntry{
			cfg:    cfg,
			status: PluginRuntimeStatus{ID: id, State: "stopped"},
		}
		s.entries[id] = e
	} else {
		e.cfg = cfg
	}
	s.mu.Unlock()
	return s.startOnce(ctx, id, cfg)
}

func (s *PluginSupervisor) startOnce(ctx context.Context, id string, cfg PluginConfig) ([]PluginToolDescriptor, error) {
	descs, err := s.host.Start(ctx, id, cfg)
	now := s.now().UTC()
	if err != nil {
		errMsg := err.Error()
		if s.host.redactor != nil {
			errMsg = s.host.redactor.RedactString(errMsg)
		}
		state := "degraded"
		errClass := toolspec.ErrClassWorkerCrashed
		if isPluginAuthError(errMsg) {
			state = "auth_failed"
			errClass = toolspec.ErrClassAuthInvalid
		}
		s.mu.Lock()
		e := s.entries[id]
		if e != nil {
			e.status.State = state
			e.status.FailureCount++
			e.status.LastError = truncateSnippet([]byte(errMsg), 300)
			e.status.LastCrashAt = now
		}
		incFn := s.onIncident
		s.mu.Unlock()
		if s.deps != nil {
			s.deps.Set(toolspec.DomainPlugin+":"+id, protocol.DependencyHealth{
				Status:              state,
				ErrorClass:          errClass,
				ConsecutiveFailures: 1,
				Since:               now,
			})
		}
		if incFn != nil {
			incFn(state, "plugin:"+id, truncateSnippet([]byte(errMsg), 200))
		}
		return nil, err
	}

	s.mu.Lock()
	e := s.entries[id]
	if e != nil {
		e.status.State = "running"
		e.status.FailureCount = 0
		e.status.LastError = ""
		e.status.LastStartedAt = now
		e.lastRefreshAt = now
	}
	s.mu.Unlock()
	if s.deps != nil {
		s.deps.Set(toolspec.DomainPlugin+":"+id, protocol.DependencyHealth{
			Status:   "ok",
			LastOKAt: now,
		})
	}
	return descs, nil
}

// ReportFailure records a runtime RPC or subprocess failure and schedules backoff restart
// unless the failure is auth_failed (401/403) or trips the 5/5m crash_loop circuit breaker.
func (s *PluginSupervisor) ReportFailure(ctx context.Context, id string, err error) {
	if err == nil {
		return
	}
	now := s.now().UTC()
	msg := err.Error()
	if s.host.redactor != nil {
		msg = s.host.redactor.RedactString(msg)
	}
	if isPluginAuthError(msg) {
		s.mu.Lock()
		if e, ok := s.entries[id]; ok {
			e.status.State = "auth_failed"
			e.status.LastError = truncateSnippet([]byte(msg), 300)
		}
		incFn := s.onIncident
		s.mu.Unlock()
		if s.deps != nil {
			s.deps.Set(toolspec.DomainPlugin+":"+id, protocol.DependencyHealth{
				Status:     "auth_failed",
				ErrorClass: toolspec.ErrClassAuthInvalid,
				Since:      now,
			})
		}
		if incFn != nil {
			incFn("auth_failed", "plugin:"+id, truncateSnippet([]byte(msg), 200))
		}
		return
	}

	s.mu.Lock()
	e, ok := s.entries[id]
	if !ok {
		s.mu.Unlock()
		return
	}
	e.crashTimes = pruneTimes(append(e.crashTimes, now), now.Add(-pluginCrashWindow))
	e.restartTimes = pruneTimes(append(e.restartTimes, now), now.Add(-time.Hour))
	e.status.Restarts1H = len(e.restartTimes)
	e.status.FailureCount++
	e.status.LastCrashAt = now
	e.status.LastError = truncateSnippet([]byte(msg), 300)
	incFn := s.onIncident

	if len(e.crashTimes) >= pluginCrashLoopMax {
		e.status.State = "crash_loop"
		if e.pendingTimer != nil {
			e.pendingTimer.Stop()
			e.pendingTimer = nil
		}
		s.mu.Unlock()
		if s.deps != nil {
			s.deps.Set(toolspec.DomainPlugin+":"+id, protocol.DependencyHealth{
				Status:              "crash_loop",
				ErrorClass:          toolspec.ErrClassWorkerCrashLoop,
				Restarts1H:          e.status.Restarts1H,
				ConsecutiveFailures: e.status.FailureCount,
				Since:               now,
			})
		}
		if incFn != nil {
			incFn("crash_loop", "plugin:"+id, fmt.Sprintf("exceeded %d crashes in 5m", pluginCrashLoopMax))
		}
		return
	}

	stepIdx := min(len(e.crashTimes)-1, len(pluginBackoffSteps)-1)
	delay := pluginBackoffSteps[stepIdx]
	e.status.State = "restarting"
	if e.pendingTimer != nil {
		e.pendingTimer.Stop()
	}
	cfg := e.cfg
	baseCtx := s.baseCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	e.pendingTimer = time.AfterFunc(delay, func() {
		if baseCtx.Err() != nil {
			return
		}
		safeCall("plugin_restart:"+id, s.logger, nil, func() {
			rCtx, cancel := context.WithTimeout(baseCtx, 30*time.Second)
			defer cancel()
			_, _ = s.startOnce(rCtx, id, cfg)
		})
	})
	s.mu.Unlock()
	if s.deps != nil {
		s.deps.Set(toolspec.DomainPlugin+":"+id, protocol.DependencyHealth{
			Status:     "degraded",
			ErrorClass: toolspec.ErrClassWorkerCrashed,
			Restarts1H: e.status.Restarts1H,
			Since:      now,
		})
	}
}

// Restart resets crash-loop state for id and restarts the plugin immediately.
func (s *PluginSupervisor) Restart(ctx context.Context, id string) ([]PluginToolDescriptor, error) {
	s.mu.Lock()
	e, ok := s.entries[id]
	if !ok {
		s.mu.Unlock()
		return nil, fmt.Errorf("plugin_supervisor: unknown plugin %q", id)
	}
	if e.pendingTimer != nil {
		e.pendingTimer.Stop()
		e.pendingTimer = nil
	}
	e.crashTimes = nil
	cfg := e.cfg
	s.mu.Unlock()
	return s.startOnce(ctx, id, cfg)
}

// RefreshDebounced refreshes tools/list at most once per 30s to prevent flapping loops.
func (s *PluginSupervisor) RefreshDebounced(ctx context.Context, id string) ([]PluginToolDescriptor, bool, error) {
	now := s.now().UTC()
	s.mu.Lock()
	e, ok := s.entries[id]
	if ok && !e.lastRefreshAt.IsZero() && now.Sub(e.lastRefreshAt) < pluginToolListDebounce {
		s.mu.Unlock()
		return nil, true, nil
	}
	if ok {
		e.lastRefreshAt = now
	}
	s.mu.Unlock()
	descs, err := s.host.Refresh(ctx, id)
	return descs, false, err
}

// Stop stops tracking timers and marks id stopped.
func (s *PluginSupervisor) Stop(id string) {
	s.mu.Lock()
	e, ok := s.entries[id]
	if ok {
		if e.pendingTimer != nil {
			e.pendingTimer.Stop()
			e.pendingTimer = nil
		}
		if e.cancel != nil {
			e.cancel()
		}
		e.status.State = "stopped"
	}
	s.mu.Unlock()
	if s.deps != nil {
		s.deps.Set(toolspec.DomainPlugin+":"+id, protocol.DependencyHealth{Status: "stopped"})
	}
}

// Statuses returns sorted runtime statuses for all registered plugins.
func (s *PluginSupervisor) Statuses() []PluginRuntimeStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]PluginRuntimeStatus, 0, len(s.entries))
	for _, e := range s.entries {
		st := e.status
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b PluginRuntimeStatus) int {
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

func isPluginAuthError(msg string) bool {
	l := strings.ToLower(msg)
	return strings.Contains(l, "401") || strings.Contains(l, "403") || strings.Contains(l, "unauthorized") || strings.Contains(l, "forbidden")
}

func pruneTimes(in []time.Time, cutoff time.Time) []time.Time {
	out := in[:0]
	for _, ts := range in {
		if ts.After(cutoff) {
			out = append(out, ts)
		}
	}
	return out
}
