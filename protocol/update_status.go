package protocol

import (
	"regexp"
	"strings"
)

// UpdatePhase values mirror graft-client's update_state.json lifecycle phases.
const (
	UpdatePhaseIdle          = "idle"
	UpdatePhasePendingVerify = "pending_verify"
	UpdatePhaseVerified      = "verified"
	UpdatePhaseRolledBack    = "rolled_back"
	UpdatePhaseDeferred      = "deferred"
	UpdatePhaseFailed        = "failed"

	// DefaultUpdateTrack is assumed when a client omits UpdateStatusSummary.Track.
	DefaultUpdateTrack = "stable"

	// MaxUpdateVersionLen bounds target_version strings reported in heartbeats.
	MaxUpdateVersionLen = 48
	// MaxUpdateErrorCodeLen bounds last_error_code strings reported in heartbeats.
	MaxUpdateErrorCodeLen = 64
	// MaxUpdateFailedCount clamps client-reported failure counters.
	MaxUpdateFailedCount = 10000
)

var (
	updateTrackPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,31}$`)
	updatePhasePattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	updateErrorCodePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.:-]{0,63}$`)
	updateVersionPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,47}$`)
)

// UpdateStatusSummary carries sanitized, metadata-only auto-updater telemetry
// reported in AgentHeartbeatRequest and persisted in hub_agents.meta_json.
// It never contains file paths, logs, stdout/stderr, or secrets.
type UpdateStatusSummary struct {
	Track         string `json:"track,omitempty"`
	Phase         string `json:"phase,omitempty"`
	TargetVersion string `json:"target_version,omitempty"`
	LastErrorCode string `json:"last_error_code,omitempty"`
	FailedCount   int    `json:"failed_count,omitempty"`
}

// SanitizeUpdateTrack validates and normalizes an update track name (e.g. "stable", "canary").
func SanitizeUpdateTrack(raw string) string {
	t := strings.ToLower(strings.TrimSpace(raw))
	if t == "" || !updateTrackPattern.MatchString(t) {
		return ""
	}
	return t
}

// SanitizeUpdateStatus validates, normalizes, and bounds client-reported update telemetry.
// Returns nil when the input is nil or carries no valid metadata fields.
func SanitizeUpdateStatus(in *UpdateStatusSummary) *UpdateStatusSummary {
	if in == nil {
		return nil
	}
	out := &UpdateStatusSummary{}

	if track := SanitizeUpdateTrack(in.Track); track != "" {
		out.Track = track
	}
	if phase := strings.ToLower(strings.TrimSpace(in.Phase)); phase != "" && updatePhasePattern.MatchString(phase) {
		out.Phase = phase
	}
	if ver := strings.TrimSpace(in.TargetVersion); ver != "" && len(ver) <= MaxUpdateVersionLen && updateVersionPattern.MatchString(ver) {
		out.TargetVersion = ver
	}
	if code := strings.ToLower(strings.TrimSpace(in.LastErrorCode)); code != "" && len(code) <= MaxUpdateErrorCodeLen && updateErrorCodePattern.MatchString(code) {
		out.LastErrorCode = code
	}
	if in.FailedCount > 0 {
		out.FailedCount = min(in.FailedCount, MaxUpdateFailedCount)
	}

	if out.Track == "" && out.Phase == "" && out.TargetVersion == "" && out.LastErrorCode == "" && out.FailedCount == 0 {
		return nil
	}
	return out
}

// CloneUpdateStatus returns a shallow copy of in, or nil when in is nil.
func CloneUpdateStatus(in *UpdateStatusSummary) *UpdateStatusSummary {
	if in == nil {
		return nil
	}
	cp := *in
	return &cp
}
