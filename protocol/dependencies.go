package protocol

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

// AgentRunState represents the fine-grained lifecycle state of a graft-agent,
// orthogonal to AgentStatus (online | offline | revoked).
type AgentRunState string

const (
	RunStateOnline         AgentRunState = "online"
	RunStateOnlineDegraded AgentRunState = "online_degraded"
	RunStatePaused         AgentRunState = "paused"
	RunStateReconnecting   AgentRunState = "reconnecting"
	RunStateCrashLoop      AgentRunState = "crash_loop"
	RunStateAuthRequired   AgentRunState = "auth_required"
	RunStateQuotaExceeded  AgentRunState = "quota_exceeded"
	RunStateOffline        AgentRunState = "offline"
)

// Valid reports whether s is a recognized AgentRunState.
func (s AgentRunState) Valid() bool {
	switch s {
	case RunStateOnline,
		RunStateOnlineDegraded,
		RunStatePaused,
		RunStateReconnecting,
		RunStateCrashLoop,
		RunStateAuthRequired,
		RunStateQuotaExceeded,
		RunStateOffline:
		return true
	default:
		return false
	}
}

// Bounds for RFC-0019 observability payloads.
const (
	MaxHealthSnapshotItems   = 32
	MaxDependencies          = 32
	MaxDependenciesJSONBytes = 16 * 1024
	MaxIncidentsPerHeartbeat = 10
	MaxIncidentsJSONBytes    = 8 * 1024
	MaxIncidentDetailBytes   = 2 * 1024
	MaxIncidentDetailKeys    = 16
	MaxDiagProbeResultBytes  = 16 * 1024
	TransientReconnectGrace  = 60 * time.Second
	DefaultDiagProbeTimeout  = 5 * time.Second
	DefaultDiagProbeCooldown = 30 * time.Second
	MaxWorkerCrashFrames     = 8
	MaxDegradedCapEntries    = 16
	MaxMissingToolsEntries   = 16
)

var (
	depKeyPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9_.:-]{0,63}$`)
	identTokenPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.:-]{0,63}$`)
	safeIDPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$`)
)

var forbiddenDetailKeyParts = []string{
	"token", "secret", "password", "passphrase", "apikey", "api_key",
	"authorization", "bearer", "cookie", "jwt", "private_key", "dsn", "raw_key",
}

// FailureInfo carries orthogonal, redacted external-dependency and runtime failure diagnostics.
// Wire-compatible with graft-common/toolspec.FailureInfo while keeping protocol/ zero-dependency.
type FailureInfo struct {
	Domain          string `json:"domain"`
	ErrorClass      string `json:"error_class"`
	HTTPStatus      int    `json:"http_status,omitempty"`
	Retryable       bool   `json:"retryable"`
	RetryAfterMS    int64  `json:"retry_after_ms,omitempty"`
	RateLimitRemain *int   `json:"rate_limit_remain,omitempty"`
	AgentState      string `json:"agent_state,omitempty"`
	Hint            string `json:"hint,omitempty"`
}

// HealthSnapshotItem describes one active health warning with severity, domain, and timestamp.
type HealthSnapshotItem struct {
	Code     string    `json:"code"`
	Severity string    `json:"severity"` // "info" | "warn" | "error"
	Domain   string    `json:"domain,omitempty"`
	Message  string    `json:"message,omitempty"`
	Since    time.Time `json:"since,omitzero"`
}

// DependencyHealth captures redacted health state for one dependency domain or scoped account/plugin.
type DependencyHealth struct {
	Status              string    `json:"status"`
	ErrorClass          string    `json:"error_class,omitempty"`
	HostKind            string    `json:"host_kind,omitempty"`
	RetryAfterMS        int64     `json:"retry_after_ms,omitempty"`
	RateLimitRemain     *int      `json:"rate_limit_remain,omitempty"`
	ConsecutiveFailures int       `json:"consecutive_failures,omitempty"`
	FailedCount         int       `json:"failed_count,omitempty"`
	Restarts1H          int       `json:"restarts_1h,omitempty"`
	FreeDiskBytes       uint64    `json:"free_disk_bytes,omitempty"`
	ClockSkewMS         int64     `json:"clock_skew_ms,omitempty"`
	AuditDBOK           *bool     `json:"audit_db_ok,omitempty"`
	MissingTools        []string  `json:"missing_tools,omitempty"`
	Since               time.Time `json:"since,omitzero"`
	LastOKAt            time.Time `json:"last_ok_at,omitzero"`
}

// WorkerStatus summarizes supervisor-observed state of a managed worker process.
type WorkerStatus struct {
	Role              string    `json:"role,omitempty"`
	State             string    `json:"state,omitempty"`
	SupervisorVersion string    `json:"supervisor_version,omitempty"`
	WorkerVersion     string    `json:"worker_version,omitempty"`
	Restarts1H        int       `json:"restarts_1h,omitempty"`
	CrashLoop         bool      `json:"crash_loop,omitempty"`
	LastExitCode      int       `json:"last_exit_code,omitempty"`
	LastSignal        string    `json:"last_signal,omitempty"`
	LastCrashCode     string    `json:"last_crash_code,omitempty"`
	LastCrashAt       time.Time `json:"last_crash_at,omitzero"`
	BackoffUntilMS    int64     `json:"backoff_until_ms,omitempty"`
	HangCount         int       `json:"hang_count,omitempty"`
}

// AgentIncident records a single redacted lifecycle, crash, or dependency transition event.
type AgentIncident struct {
	ID             string         `json:"id"`
	OccurredAt     time.Time      `json:"occurred_at"`
	LastOccurredAt time.Time      `json:"last_occurred_at,omitzero"`
	RepeatCount    int            `json:"repeat_count,omitempty"`
	Source         string         `json:"source"` // "client" | "supervisor" | "server"
	Kind           string         `json:"kind"`   // crash | disconnect | reconnect | dep_state | auth | quota | wake | network_change | task_lost | audit_db_corrupt
	Severity       string         `json:"severity"`
	Domain         string         `json:"domain,omitempty"`
	ErrorClass     string         `json:"error_class,omitempty"`
	SummaryCode    string         `json:"summary_code,omitempty"`
	Detail         map[string]any `json:"detail,omitempty"`
	DedupKey       string         `json:"dedup_key"`
}

// DiagProbeEvent triggers a bounded, read-only diagnostic snapshot from an online graft-agent.
type DiagProbeEvent struct {
	ProbeID       string `json:"probe_id"`
	RequestedAtMS int64  `json:"requested_at_ms"`
}

// DiagProbeResult carries the redacted response to an EventDiagProbe request.
type DiagProbeResult struct {
	ProbeID          string                      `json:"probe_id"`
	Timestamp        time.Time                   `json:"timestamp"`
	NetworkClass     string                      `json:"network_class,omitempty"`
	ConsoleOK        bool                        `json:"console_ok"`
	GitHubOK         *bool                       `json:"github_ok,omitempty"`
	GitLabOK         *bool                       `json:"gitlab_ok,omitempty"`
	FreeDiskBytes    uint64                      `json:"free_disk_bytes,omitempty"`
	PendingIncidents int                         `json:"pending_incidents,omitempty"`
	HealthSnapshot   []HealthSnapshotItem        `json:"health_snapshot,omitempty"`
	Dependencies     map[string]DependencyHealth `json:"dependencies,omitempty"`
	WorkerStatus     *WorkerStatus               `json:"worker_status,omitempty"`
}

// AgentUnavailableGuidance provides structured, LLM-friendly recovery context when an agent
// cannot satisfy a request (missing, offline, reconnecting, crash_loop, paused, auth, quota, etc.).
type AgentUnavailableGuidance struct {
	ReasonCode         string             `json:"reason_code"`
	Summary            string             `json:"summary"`
	Retryable          bool               `json:"retryable"`
	ConsoleURL         string             `json:"console_url,omitempty"`
	BillingURL         string             `json:"billing_url,omitempty"`
	SetupCommands      []string           `json:"setup_commands,omitempty"`
	NextSteps          []string           `json:"next_steps,omitempty"`
	OnlineAlternatives []AgentBriefOption `json:"online_alternatives,omitempty"`
	RegisteredAgents   []AgentBriefOption `json:"registered_agents,omitempty"`
	LastDisconnect     string             `json:"last_disconnect_reason,omitempty"`
	OfflineSeconds     int64              `json:"offline_seconds,omitempty"`
	LastCrashSummary   string             `json:"last_crash_summary,omitempty"`
	HealthCodes        []string           `json:"health_codes,omitempty"`
}

// AgentBriefOption summarizes a selectable or offline agent in guidance payloads without leaking paths.
type AgentBriefOption struct {
	ID                   string             `json:"id"`
	Name                 string             `json:"name"`
	OS                   string             `json:"os,omitempty"`
	Arch                 string             `json:"arch,omitempty"`
	SandboxTier          string             `json:"sandbox_tier,omitempty"`
	MaxMode              string             `json:"max_mode,omitempty"`
	Labels               map[string]string  `json:"labels,omitempty"`
	Tags                 []string           `json:"tags,omitempty"`
	Capabilities         *AgentCapabilities `json:"capabilities,omitempty"`
	HardwareSummary      *HardwareSummary   `json:"hardware_summary,omitempty"`
	Plugins              []string           `json:"plugins,omitempty"`
	RunState             string             `json:"run_state,omitempty"`
	LastDisconnectReason string             `json:"last_disconnect_reason,omitempty"`
	OfflineSeconds       int64              `json:"offline_seconds,omitempty"`
	HealthCodes          []string           `json:"health_codes,omitempty"`
	Projects             []string           `json:"projects,omitempty"`
}

// TransientDisconnectReason reports whether reason represents a transient disconnect
// eligible for read-time "reconnecting" state display within TransientReconnectGrace.
func TransientDisconnectReason(reason string) bool {
	switch strings.ToLower(strings.TrimSpace(reason)) {
	case "client_close", "write_error", "heartbeat_timeout", "worker_crash", "worker_hang", "shutdown":
		return true
	default:
		return false
	}
}

// ValidateIncidentID verifies that id matches safe bounded identifier rules.
func ValidateIncidentID(id string) bool {
	return safeIDPattern.MatchString(strings.TrimSpace(id))
}

// ValidateProbeID verifies that id matches safe bounded identifier rules.
func ValidateProbeID(id string) bool {
	return safeIDPattern.MatchString(strings.TrimSpace(id))
}

func normalizeSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "error", "critical":
		return "error"
	case "info":
		return "info"
	default:
		return "warn"
	}
}

func sanitizeToken(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || !identTokenPattern.MatchString(s) {
		return ""
	}
	return s
}

func sanitizeShortText(raw string, maxBytes int) string {
	s := StripANSI(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), maxBytes))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			if r == '\n' || r == '\t' || r == '\r' {
				b.WriteByte(' ')
			}
			continue
		}
		if b.Len()+len(string(r)) > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// SanitizeHealthSnapshot bounds, validates, and deduplicates structured health snapshot entries.
func SanitizeHealthSnapshot(in []HealthSnapshotItem) []HealthSnapshotItem {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, min(len(in), MaxHealthSnapshotItems))
	out := make([]HealthSnapshotItem, 0, min(len(in), MaxHealthSnapshotItems))
	for _, item := range in {
		if len(out) >= MaxHealthSnapshotItems {
			break
		}
		code := sanitizeToken(item.Code)
		if code == "" || len(code) > MaxHealthCodeLen || !healthCodePattern.MatchString(code) {
			continue
		}
		if _, dup := seen[code]; dup {
			continue
		}
		seen[code] = struct{}{}
		sev := normalizeSeverity(item.Severity)
		out = append(out, HealthSnapshotItem{
			Code:     code,
			Severity: sev,
			Domain:   sanitizeToken(item.Domain),
			Message:  sanitizeShortText(item.Message, 200),
			Since:    item.Since.UTC(),
		})
	}
	return out
}

// SanitizeDependencies validates, bounds count (<= 32) and total serialized bytes (<= 16 KiB).
func SanitizeDependencies(in map[string]DependencyHealth) map[string]DependencyHealth {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]DependencyHealth, min(len(in), MaxDependencies))
	for rawKey, d := range in {
		if len(out) >= MaxDependencies {
			break
		}
		key := strings.ToLower(strings.TrimSpace(rawKey))
		if !depKeyPattern.MatchString(key) {
			continue
		}
		st := sanitizeToken(d.Status)
		if st == "" {
			st = "unknown"
		}
		var missing []string
		for _, m := range d.MissingTools {
			if len(missing) >= MaxMissingToolsEntries {
				break
			}
			if tok := sanitizeToken(m); tok != "" {
				missing = append(missing, tok)
			}
		}
		var rem *int
		if d.RateLimitRemain != nil {
			v := max(0, *d.RateLimitRemain)
			rem = &v
		}
		out[key] = DependencyHealth{
			Status:              st,
			ErrorClass:          sanitizeToken(d.ErrorClass),
			HostKind:            sanitizeToken(d.HostKind),
			RetryAfterMS:        max(0, min(d.RetryAfterMS, int64(24*time.Hour/time.Millisecond))),
			RateLimitRemain:     rem,
			ConsecutiveFailures: max(0, d.ConsecutiveFailures),
			FailedCount:         max(0, d.FailedCount),
			Restarts1H:          max(0, d.Restarts1H),
			FreeDiskBytes:       d.FreeDiskBytes,
			ClockSkewMS:         d.ClockSkewMS,
			AuditDBOK:           d.AuditDBOK,
			MissingTools:        missing,
			Since:               d.Since.UTC(),
			LastOKAt:            d.LastOKAt.UTC(),
		}
	}
	if len(out) == 0 {
		return nil
	}
	if raw, err := json.Marshal(out); err == nil && len(raw) > MaxDependenciesJSONBytes {
		// Drop entries deterministically until serialized size fits MaxDependenciesJSONBytes.
		for k := range out {
			delete(out, k)
			if raw, err := json.Marshal(out); err == nil && len(raw) <= MaxDependenciesJSONBytes {
				break
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// SanitizeWorkerStatus scrubs and bounds worker supervision metadata.
func SanitizeWorkerStatus(in *WorkerStatus) *WorkerStatus {
	if in == nil {
		return nil
	}
	return &WorkerStatus{
		Role:              sanitizeToken(in.Role),
		State:             sanitizeToken(in.State),
		SupervisorVersion: sanitizeShortText(in.SupervisorVersion, 48),
		WorkerVersion:     sanitizeShortText(in.WorkerVersion, 48),
		Restarts1H:        max(0, in.Restarts1H),
		CrashLoop:         in.CrashLoop,
		LastExitCode:      in.LastExitCode,
		LastSignal:        sanitizeToken(in.LastSignal),
		LastCrashCode:     sanitizeToken(in.LastCrashCode),
		LastCrashAt:       in.LastCrashAt.UTC(),
		BackoffUntilMS:    max(0, in.BackoffUntilMS),
		HangCount:         max(0, in.HangCount),
	}
}

func isForbiddenDetailKey(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	for _, part := range forbiddenDetailKeyParts {
		if strings.Contains(lk, part) {
			return true
		}
	}
	return false
}

// SanitizeIncidentDetail keeps only bounded, non-secret scalar/short-list entries inside incident detail JSON.
func SanitizeIncidentDetail(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, min(len(in), MaxIncidentDetailKeys))
	for k, v := range in {
		if len(out) >= MaxIncidentDetailKeys {
			break
		}
		key := sanitizeToken(k)
		if key == "" || isForbiddenDetailKey(key) {
			continue
		}
		switch val := v.(type) {
		case string:
			out[key] = sanitizeShortText(val, 256)
		case bool, int, int64, float64, uint64:
			out[key] = val
		case []string:
			var list []string
			for i, item := range val {
				if i >= MaxWorkerCrashFrames {
					break
				}
				if s := sanitizeShortText(item, 128); s != "" {
					list = append(list, s)
				}
			}
			if len(list) > 0 {
				out[key] = list
			}
		case []any:
			var list []string
			for i, item := range val {
				if i >= MaxWorkerCrashFrames {
					break
				}
				if str, ok := item.(string); ok {
					if s := sanitizeShortText(str, 128); s != "" {
						list = append(list, s)
					}
				}
			}
			if len(list) > 0 {
				out[key] = list
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	if raw, err := json.Marshal(out); err == nil && len(raw) > MaxIncidentDetailBytes {
		return nil
	}
	return out
}

// SanitizeAgentIncidents validates, bounds count (<= MaxIncidentsPerHeartbeat) and serialized size.
func SanitizeAgentIncidents(in []AgentIncident, fallbackSource string, now time.Time) []AgentIncident {
	if len(in) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	out := make([]AgentIncident, 0, min(len(in), MaxIncidentsPerHeartbeat))
	totalBytes := 0
	for _, inc := range in {
		if len(out) >= MaxIncidentsPerHeartbeat {
			break
		}
		id := strings.TrimSpace(inc.ID)
		if !ValidateIncidentID(id) {
			continue
		}
		kind := sanitizeToken(inc.Kind)
		if kind == "" {
			continue
		}
		src := sanitizeToken(inc.Source)
		if src != "client" && src != "supervisor" && src != "server" {
			src = fallbackSource
		}
		if src == "" {
			src = "client"
		}
		occ := inc.OccurredAt.UTC()
		if occ.IsZero() {
			occ = now.UTC()
		}
		lastOcc := inc.LastOccurredAt.UTC()
		if lastOcc.IsZero() {
			lastOcc = occ
		}
		dedup := sanitizeShortText(inc.DedupKey, 96)
		if dedup == "" {
			dedup = id
		}
		cleaned := AgentIncident{
			ID:             id,
			OccurredAt:     occ,
			LastOccurredAt: lastOcc,
			RepeatCount:    max(1, inc.RepeatCount),
			Source:         src,
			Kind:           kind,
			Severity:       normalizeSeverity(inc.Severity),
			Domain:         sanitizeToken(inc.Domain),
			ErrorClass:     sanitizeToken(inc.ErrorClass),
			SummaryCode:    sanitizeToken(inc.SummaryCode),
			Detail:         SanitizeIncidentDetail(inc.Detail),
			DedupKey:       dedup,
		}
		raw, err := json.Marshal(cleaned)
		if err != nil {
			continue
		}
		if totalBytes+len(raw) > MaxIncidentsJSONBytes {
			break
		}
		totalBytes += len(raw)
		out = append(out, cleaned)
	}
	return out
}

// ComputeDegradedCapabilities summarizes degraded external dependencies and critical health codes
// for compact LLM visibility in list_agents.
func ComputeDegradedCapabilities(deps map[string]DependencyHealth, healthCodes []string) []string {
	var out []string
	for k, d := range deps {
		if len(out) >= MaxDegradedCapEntries {
			break
		}
		if d.Status == "" || d.Status == "ok" || d.Status == "not_configured" || d.Status == "unknown" || d.Status == "stopped" {
			continue
		}
		entry := k + ": " + d.Status
		if d.ErrorClass != "" && d.ErrorClass != d.Status {
			entry += " (" + d.ErrorClass + ")"
		}
		out = append(out, entry)
	}
	for _, code := range healthCodes {
		if len(out) >= MaxDegradedCapEntries {
			break
		}
		if code == HealthDiskLow || code == HealthAuditDBDegraded || code == HealthConsolePostFailing || code == HealthWorkerCrashLoop {
			out = append(out, code)
		}
	}
	return out
}
