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
	Since    time.Time `json:"since"`
	Code     string    `json:"code"`
	Severity string    `json:"severity"`
	Message  string    `json:"message,omitempty"`
}

// HealthTracker maintains the active set of structured health warnings (thread-safe).
type HealthTracker struct {
	warnings   map[string]HealthWarning
	onActivate map[string][]func()
	now        func() time.Time
	mu         sync.RWMutex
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

// OnCodeActivated registers fn to run on the rising edge when code transitions from
// inactive to active. Callbacks execute outside h.mu to avoid lock inversion.
func (h *HealthTracker) OnCodeActivated(code string, fn func()) {
	if h == nil || fn == nil {
		return
	}
	code = strings.TrimSpace(strings.ToLower(code))
	if code == "" {
		return
	}
	h.mu.Lock()
	if h.onActivate == nil {
		h.onActivate = make(map[string][]func())
	}
	h.onActivate[code] = append(h.onActivate[code], fn)
	h.mu.Unlock()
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
	var callbacks []func()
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
		if len(h.onActivate[code]) > 0 {
			callbacks = append([]func(){}, h.onActivate[code]...)
		}
	}
	h.mu.Unlock()
	for _, cb := range callbacks {
		cb()
	}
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

// Has reports whether a warning code is currently active.
func (h *HealthTracker) Has(code string) bool {
	if h == nil {
		return false
	}
	code = strings.TrimSpace(strings.ToLower(code))
	if code == "" {
		return false
	}
	h.mu.RLock()
	_, exists := h.warnings[code]
	h.mu.RUnlock()
	return exists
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

// IsDevVersion reports whether ver represents a local development or unversioned build.
func IsDevVersion(ver string) bool {
	s := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ver), "v")))
	if s == "" || s == "dev" {
		return true
	}
	if _, pre, ok := strings.Cut(s, "-"); ok {
		pre = strings.SplitN(pre, "+", 2)[0]
		if pre == "dev" || strings.HasPrefix(pre, "dev.") || strings.HasPrefix(pre, "dev-") {
			return true
		}
	}
	return false
}

// CompareSemVer compares SemVer 2.0.0 versions (ignoring leading "v" and "+build" metadata),
// including prerelease precedence (e.g., 1.5.0-dev < 1.5.0-rc.1 < 1.5.0 < 1.5.1-canary.1 < 1.5.1-canary.2).
// Returns -1 if a < b, 0 if equal/unparseable, +1 if a > b.
func CompareSemVer(a, b string) int {
	pa, preA, okA := parseSemVer(a)
	pb, preB, okB := parseSemVer(b)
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
	return comparePrerelease(preA, preB)
}

// HasPrerelease reports whether raw is a valid SemVer string containing a prerelease identifier.
func HasPrerelease(raw string) bool {
	_, pre, ok := parseSemVer(raw)
	return ok && pre != ""
}

func parseSemVer(raw string) (core [3]int, prerelease string, ok bool) {
	s := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "v"))
	if s == "" || strings.EqualFold(s, "dev") {
		return core, "", false
	}
	if cut, _, hasBuild := strings.Cut(s, "+"); hasBuild {
		s = cut
	}
	if cut, pre, hasPre := strings.Cut(s, "-"); hasPre {
		s = cut
		prerelease = strings.TrimSpace(pre)
		if prerelease == "" {
			return core, "", false
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return core, "", false
	}
	for i := range parts {
		if parts[i] == "" {
			return core, "", false
		}
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return core, "", false
		}
		core[i] = n
	}
	return core, prerelease, true
}

func comparePrerelease(a, b string) int {
	switch {
	case a == "" && b == "":
		return 0
	case a == "":
		return 1
	case b == "":
		return -1
	}
	ap := strings.Split(a, ".")
	bp := strings.Split(b, ".")
	for i := 0; i < len(ap) && i < len(bp); i++ {
		ai, bi := ap[i], bp[i]
		if ai == bi {
			continue
		}
		an, aNum := strconv.Atoi(ai)
		bn, bNum := strconv.Atoi(bi)
		switch {
		case aNum == nil && bNum == nil:
			if an < bn {
				return -1
			}
			return 1
		case aNum == nil && bNum != nil:
			return -1
		case aNum != nil && bNum == nil:
			return 1
		default:
			if ai < bi {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(ap) < len(bp):
		return -1
	case len(ap) > len(bp):
		return 1
	default:
		return 0
	}
}
