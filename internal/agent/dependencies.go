package agent

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
)

const depDeltaDebounce = 3 * time.Second

// ClassifiedHostError wraps a sentinel tools.ErrGitHub* error while preserving structured FailureInfo.
type ClassifiedHostError struct {
	Err     error
	Failure toolspec.FailureInfo
}

func (e *ClassifiedHostError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	base := e.Err.Error()
	if e.Failure.Hint != "" && !strings.Contains(strings.ToLower(base), strings.ToLower(e.Failure.Hint)) {
		return base + " (" + e.Failure.Hint + ")"
	}
	return base
}

func (e *ClassifiedHostError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func depStatusFromFailure(f toolspec.FailureInfo) string {
	switch f.ErrorClass {
	case toolspec.ErrClassAuthInvalid:
		return "auth_failed"
	case toolspec.ErrClassRateLimited:
		return "rate_limited"
	case toolspec.ErrClassPermissionDenied, toolspec.ErrClassHostPolicyBlocked:
		return "permission_denied"
	case toolspec.ErrClassWorkerCrashLoop:
		return "crash_loop"
	case toolspec.ErrClassNetworkUnreachable, toolspec.ErrClassTLSError, toolspec.ErrClassTimeout, toolspec.ErrClassProxyError, toolspec.ErrClassCaptivePortal:
		return "unreachable"
	default:
		return "degraded"
	}
}

// DependencyTracker tracks redacted external-dependency health states with debounced delta notification.
type DependencyTracker struct {
	items         map[string]protocol.DependencyHealth
	now           func() time.Time
	onDelta       func()
	debounceTimer *time.Timer
	healthTracker *HealthTracker
	deltaWG       sync.WaitGroup
	mu            sync.RWMutex
	debounceMu    sync.Mutex
	stopped       bool
}

// NewDependencyTracker creates a DependencyTracker using now (defaults to UTC wall clock).
func NewDependencyTracker(now func() time.Time) *DependencyTracker {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &DependencyTracker{
		items: make(map[string]protocol.DependencyHealth),
		now:   now,
	}
}

// SetHealthTracker binds a HealthTracker so degraded dependency changes auto-sync health codes.
func (t *DependencyTracker) SetHealthTracker(ht *HealthTracker) {
	t.mu.Lock()
	t.healthTracker = ht
	t.mu.Unlock()
}

// SetDeltaHandler registers a debounced (3s) callback invoked when dependency health changes materially.
func (t *DependencyTracker) SetDeltaHandler(fn func()) {
	t.mu.Lock()
	t.onDelta = fn
	t.mu.Unlock()
}

// Stop cancels any pending debounce timer, prevents new delta timers from arming,
// and waits for any in-flight delta callback to finish.
func (t *DependencyTracker) Stop() {
	t.debounceMu.Lock()
	t.stopped = true
	if t.debounceTimer != nil {
		t.debounceTimer.Stop()
		t.debounceTimer = nil
	}
	t.debounceMu.Unlock()
	t.deltaWG.Wait()
}

func (t *DependencyTracker) triggerDelta(prev, next protocol.DependencyHealth, existed bool) {
	t.mu.RLock()
	ht := t.healthTracker
	fn := t.onDelta
	t.mu.RUnlock()
	if ht != nil {
		t.SyncHealthCodes(ht)
	}
	if fn == nil {
		return
	}
	changed := !existed || prev.Status != next.Status || prev.ErrorClass != next.ErrorClass
	if !changed {
		return
	}
	t.debounceMu.Lock()
	defer t.debounceMu.Unlock()
	if t.stopped {
		return
	}
	if t.debounceTimer != nil {
		t.debounceTimer.Stop()
	}
	t.debounceTimer = time.AfterFunc(depDeltaDebounce, func() {
		t.debounceMu.Lock()
		if t.stopped {
			t.debounceMu.Unlock()
			return
		}
		t.deltaWG.Add(1)
		t.debounceMu.Unlock()
		defer t.deltaWG.Done()
		fn()
	})
}

// RecordSuccess transitions key to status=ok and clears failure counters.
func (t *DependencyTracker) RecordSuccess(key string) {
	t.RecordSuccessWithRateLimit(key, nil)
}

// RecordSuccessWithRateLimit transitions key to status=ok, clears failure counters,
// and optionally preserves the observed remaining API rate-limit quota without degrading health.
func (t *DependencyTracker) RecordSuccessWithRateLimit(key string, remain *int) {
	if t == nil {
		return
	}
	key = strings.ToLower(strings.TrimSpace(key))
	if key == "" {
		return
	}
	var remCopy *int
	if remain != nil {
		v := max(0, *remain)
		remCopy = &v
	}
	now := t.now().UTC()
	t.mu.Lock()
	prev, existed := t.items[key]
	next := protocol.DependencyHealth{
		Status:              "ok",
		HostKind:            prev.HostKind,
		RateLimitRemain:     remCopy,
		ConsecutiveFailures: 0,
		LastOKAt:            now,
	}
	t.items[key] = next
	t.mu.Unlock()
	t.triggerDelta(prev, next, existed)
}

// RecordFailure records a classified FailureInfo against key while preserving original Since timestamp.
func (t *DependencyTracker) RecordFailure(key string, f toolspec.FailureInfo) {
	if t == nil {
		return
	}
	key = strings.ToLower(strings.TrimSpace(key))
	if key == "" {
		return
	}
	now := t.now().UTC()
	st := depStatusFromFailure(f)
	t.mu.Lock()
	prev, existed := t.items[key]
	since := now
	if existed && prev.Status == st && !prev.Since.IsZero() {
		since = prev.Since
	}
	next := protocol.DependencyHealth{
		Status:              st,
		ErrorClass:          f.ErrorClass,
		HostKind:            prev.HostKind,
		RetryAfterMS:        f.RetryAfterMS,
		RateLimitRemain:     f.RateLimitRemain,
		ConsecutiveFailures: prev.ConsecutiveFailures + 1,
		Since:               since,
		LastOKAt:            prev.LastOKAt,
	}
	t.items[key] = next
	t.mu.Unlock()
	t.triggerDelta(prev, next, existed)
}

// Set replaces key with an explicit DependencyHealth entry.
func (t *DependencyTracker) Set(key string, h protocol.DependencyHealth) {
	if t == nil {
		return
	}
	key = strings.ToLower(strings.TrimSpace(key))
	if key == "" {
		return
	}
	now := t.now().UTC()
	if h.Since.IsZero() && h.Status != "ok" && h.Status != "stopped" && h.Status != "not_configured" {
		h.Since = now
	}
	t.mu.Lock()
	prev, existed := t.items[key]
	t.items[key] = h
	t.mu.Unlock()
	t.triggerDelta(prev, h, existed)
}

// Remove deletes a tracked dependency entry.
func (t *DependencyTracker) Remove(key string) {
	if t == nil {
		return
	}
	key = strings.ToLower(strings.TrimSpace(key))
	t.mu.Lock()
	_, existed := t.items[key]
	delete(t.items, key)
	ht := t.healthTracker
	t.mu.Unlock()
	if existed && ht != nil {
		t.SyncHealthCodes(ht)
	}
}

// IsRateLimited reports whether key is currently within an active Retry-After cooldown window.
func (t *DependencyTracker) IsRateLimited(key string) (bool, time.Duration) {
	if t == nil {
		return false, 0
	}
	key = strings.ToLower(strings.TrimSpace(key))
	now := t.now().UTC()
	t.mu.RLock()
	h, ok := t.items[key]
	t.mu.RUnlock()
	if !ok || h.Status != "rate_limited" || h.RetryAfterMS <= 0 || h.Since.IsZero() {
		return false, 0
	}
	until := h.Since.Add(time.Duration(h.RetryAfterMS) * time.Millisecond)
	rem := until.Sub(now)
	if rem <= 0 {
		return false, 0
	}
	return true, rem
}

// Snapshot returns a sanitized copy suitable for heartbeats, diag_probe, and LocalAPI.
func (t *DependencyTracker) Snapshot() map[string]protocol.DependencyHealth {
	if t == nil {
		return nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if len(t.items) == 0 {
		return nil
	}
	raw := make(map[string]protocol.DependencyHealth, len(t.items))
	for k, v := range t.items {
		raw[k] = v
	}
	return protocol.SanitizeDependencies(raw)
}

func isDegradedStatus(st string) bool {
	switch st {
	case "", "ok", "not_configured", "unknown", "stopped":
		return false
	default:
		return true
	}
}

// SyncHealthCodes mirrors degraded dependency domains into the agent HealthTracker.
func (t *DependencyTracker) SyncHealthCodes(ht *HealthTracker) {
	if t == nil || ht == nil {
		return
	}
	t.mu.RLock()
	ghDeg, glDeg, plgDeg, postDeg, dbDeg, diskLow := false, false, false, false, false, false
	for k, v := range t.items {
		if !isDegradedStatus(v.Status) {
			continue
		}
		base := toolspec.BaseDomain(k)
		switch base {
		case toolspec.DomainGitHub:
			ghDeg = true
		case toolspec.DomainGitLab:
			glDeg = true
		case toolspec.DomainPlugin:
			plgDeg = true
		case toolspec.DomainConsoleHTTP:
			postDeg = true
		case toolspec.DomainLocalEnv:
			if strings.Contains(k, "audit_db") {
				dbDeg = true
			} else if strings.Contains(k, "disk") {
				diskLow = true
			}
		}
	}
	t.mu.RUnlock()

	toggle := func(active bool, code, sev, msg string) {
		if active {
			ht.SetWithSeverity(code, sev, msg)
		} else {
			ht.Clear(code)
		}
	}
	toggle(ghDeg, protocol.HealthGitHubDegraded, "warn", "GitHub dependency is degraded")
	toggle(glDeg, protocol.HealthGitLabDegraded, "warn", "GitLab dependency is degraded")
	toggle(plgDeg, protocol.HealthPluginDegraded, "warn", "one or more MCP plugins are degraded")
	toggle(postDeg, protocol.HealthConsolePostFailing, "error", "console POST calls are failing")
	toggle(dbDeg, protocol.HealthAuditDBDegraded, "error", "local SQLite audit store degraded")
	toggle(diskLow, protocol.HealthDiskLow, "warn", "free disk space below 100 MiB")
}

// ProbeConsoleAndConfiguredHosts computes a 3-state reachability verdict without hardcoding
// any third-party internet endpoints (strictly probes consoleURL + optional user-configured hosts).
func ProbeConsoleAndConfiguredHosts(cli *http.Client, consoleURL string, hostURLs []string) string {
	if cli == nil {
		cli = newAgentHTTPClient(5 * time.Second)
	}
	probe := func(target string) bool {
		req, err := http.NewRequest(http.MethodGet, strings.TrimRight(target, "/")+"/healthz", nil)
		if err != nil {
			return false
		}
		resp, err := cli.Do(req)
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode < 500
	}
	if probe(consoleURL) {
		return "online"
	}
	for _, u := range hostURLs {
		req, err := http.NewRequest(http.MethodHead, strings.TrimRight(u, "/"), nil)
		if err != nil {
			continue
		}
		resp, err := cli.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			return "console_down"
		}
	}
	return "offline"
}

// FormatClassifiedHint returns a concise human-readable hint for logs and tool errors.
func FormatClassifiedHint(domain string, f toolspec.FailureInfo) string {
	base := fmt.Sprintf("[%s/%s]", domain, f.ErrorClass)
	if f.Hint != "" {
		return base + " " + f.Hint
	}
	return base
}
