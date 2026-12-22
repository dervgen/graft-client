package agent

import (
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// HealthWarning describes an active structured diagnostic warning on graft-agent.
type HealthWarning struct {
	Code     string    `json:"code"`
	Severity string    `json:"severity"` // "info" | "warn" | "error"
	Message  string    `json:"message,omitempty"`
	Since    time.Time `json:"since"`
}

// HealthTracker maintains the active set of structured health warnings (thread-safe).
type HealthTracker struct {
	mu       sync.RWMutex
	warnings map[string]HealthWarning
	now      func() time.Time
}

// NewHealthTracker constructs a HealthTracker using now (defaults to UTC wall clock).
func NewHealthTracker(now func() time.Time) *HealthTracker {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &HealthTracker{
		warnings: make(map[string]HealthWarning),
		now:      now,
	}
}

// Set activates or updates a warning code with severity "warn".
func (h *HealthTracker) Set(code, message string) {
	h.SetWithSeverity(code, "warn", message)
}

// SetWithSeverity activates or updates a warning code, preserving its original Since timestamp.
func (h *HealthTracker) SetWithSeverity(code, severity, message string) {
	code = strings.TrimSpace(strings.ToLower(code))
	if code == "" {
		return
	}
	if severity == "" {
		severity = "warn"
	}
	h.mu.Lock()
	if prev, exists := h.warnings[code]; exists {
		prev.Severity = severity
		if message != "" {
			prev.Message = message
		}
		h.warnings[code] = prev
	} else {
		h.warnings[code] = HealthWarning{
			Code:     code,
			Severity: severity,
			Message:  message,
			Since:    h.now().UTC(),
		}
	}
	h.mu.Unlock()
}

// Clear removes a warning code if active.
func (h *HealthTracker) Clear(code string) {
	code = strings.TrimSpace(strings.ToLower(code))
	if code == "" {
		return
	}
	h.mu.Lock()
	delete(h.warnings, code)
	h.mu.Unlock()
}

// Codes returns sorted active warning codes.
func (h *HealthTracker) Codes() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if len(h.warnings) == 0 {
		return nil
	}
	out := make([]string, 0, len(h.warnings))
	for code := range h.warnings {
		out = append(out, code)
	}
	sort.Strings(out)
	return out
}

// Snapshot returns sorted active warning records.
func (h *HealthTracker) Snapshot() []HealthWarning {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if len(h.warnings) == 0 {
		return nil
	}
	out := make([]HealthWarning, 0, len(h.warnings))
	for _, w := range h.warnings {
		out = append(out, w)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}

// CompareSemVer compares core major.minor.patch versions (ignoring leading "v" and "-prerelease").
// Returns -1 if a < b, 0 if equal/unparseable, +1 if a > b.
func CompareSemVer(a, b string) int {
	pa, okA := parseCoreSemVer(a)
	pb, okB := parseCoreSemVer(b)
	if !okA || !okB {
		return 0
	}
	for i := range 3 {
		if pa[i] < pb[i] {
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
	}
	return 0
}

func parseCoreSemVer(raw string) ([3]int, bool) {
	var out [3]int
	s := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "v"))
	if s == "" || s == "dev" {
		return out, false
	}
	if cut, _, ok := strings.Cut(s, "-"); ok {
		s = cut
	}
	if cut, _, ok := strings.Cut(s, "+"); ok {
		s = cut
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return out, false
	}
	for i := range parts {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}
