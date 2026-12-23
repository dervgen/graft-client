package agent

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/atomicfile"
)

const (
	updateStateFileName     = "update_state.json"
	updateLockFileName      = "update.lock"
	maxFailedVersions       = 20
	updateVerifyWindow      = 5 * time.Minute
	updateStabilityDuration = 60 * time.Second
	maxVerifyCrashCount     = 3
)

// UpdateState tracks persistent self-update anti-rollback watermarks, ETag caching,
// two-stage post-swap health verification, and crash-loop version blacklisting.
type UpdateState struct {
	InstallID       string            `json:"install_id,omitempty"`
	Phase           string            `json:"phase,omitempty"` // "" | "idle" | "pending_verify" | "verified" | "rolled_back"
	FromVersion     string            `json:"from_version,omitempty"`
	ToVersion       string            `json:"to_version,omitempty"`
	Track           string            `json:"track,omitempty"`
	BackupPath      string            `json:"backup_path,omitempty"`
	StartedAt       time.Time         `json:"started_at,omitzero"`
	VerifyDeadline  time.Time         `json:"verify_deadline,omitzero"`
	CrashCount      int               `json:"crash_count,omitempty"`
	LastCheckAt     time.Time         `json:"last_check_at,omitzero"`
	LastAppliedAt   time.Time         `json:"last_applied_at,omitzero"`
	LastGoodVersion string            `json:"last_good_version,omitempty"`
	LatestVersion   string            `json:"latest_version,omitempty"`
	LastStatus      string            `json:"last_status,omitempty"`
	LastError       string            `json:"last_error,omitempty"`
	LastSeqByTrack  map[string]uint64 `json:"last_seq_by_track,omitempty"`
	ETagByTrack     map[string]string `json:"etag_by_track,omitempty"`
	FailedVersions  []string          `json:"failed_versions,omitempty"`
}

// UpdateStatusSnapshot exposes redacted auto-update state in LocalAPI /status, CLI status, and SSE.
type UpdateStatusSnapshot struct {
	Mode               string    `json:"mode"`
	Track              string    `json:"track"`
	State              string    `json:"state"` // idle|checking|downloading|draining|pending_verify|verified|rolled_back|disabled|skipped_dev_build|notify_readonly|notify_managed_externally|deferred_rollout|deferred_window|deferred_busy|deferred_disk_low|error
	CurrentVersion     string    `json:"current_version"`
	LatestVersion      string    `json:"latest_version,omitempty"`
	PendingVersion     string    `json:"pending_version,omitempty"`
	LastGoodVersion    string    `json:"last_good_version,omitempty"`
	LastCheckAt        time.Time `json:"last_check_at,omitzero"`
	LastAppliedAt      time.Time `json:"last_applied_at,omitzero"`
	LastError          string    `json:"last_error,omitempty"`
	FailedVersions     []string  `json:"failed_versions,omitempty"`
	UpdateAvailable    bool      `json:"update_available,omitempty"`
	ManagedExternally  bool      `json:"managed_externally,omitempty"`
	ReadOnlyBinary     bool      `json:"read_only_binary,omitempty"`
	CheckIntervalHours int       `json:"check_interval_hours,omitempty"`
}

// LoadUpdateState reads <stateDir>/update_state.json (returning zero state when absent).
func LoadUpdateState(stateDir string) (UpdateState, error) {
	if strings.TrimSpace(stateDir) == "" {
		return UpdateState{}, nil
	}
	raw, err := atomicfile.ReadFileNoFollow(filepath.Join(stateDir, updateStateFileName), 256*1024)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return UpdateState{}, nil
		}
		return UpdateState{}, err
	}
	var st UpdateState
	if err := json.Unmarshal(raw, &st); err != nil {
		return UpdateState{}, fmt.Errorf("agent: parse %s: %w", updateStateFileName, err)
	}
	return st, nil
}

// SaveUpdateState atomically persists <stateDir>/update_state.json with 0600 permissions.
func SaveUpdateState(stateDir string, st UpdateState) error {
	if strings.TrimSpace(stateDir) == "" {
		return nil
	}
	if len(st.FailedVersions) > maxFailedVersions {
		st.FailedVersions = st.FailedVersions[len(st.FailedVersions)-maxFailedVersions:]
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return atomicfile.WriteFile0600(filepath.Join(stateDir, updateStateFileName), raw)
}

// EnsureInstallID returns agentID if non-empty, otherwise returns or generates a random local install_id.
func EnsureInstallID(st *UpdateState, agentID string) (string, bool) {
	if id := strings.TrimSpace(agentID); id != "" {
		return id, false
	}
	if st != nil && strings.TrimSpace(st.InstallID) != "" {
		return strings.TrimSpace(st.InstallID), false
	}
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "local-fallback", false
	}
	id := "inst_" + hex.EncodeToString(buf[:])
	if st != nil {
		st.InstallID = id
	}
	return id, true
}

// ShouldPreserveOldBinary reports whether "<exePath>.old" must be retained for pending verification rollback.
// Fails safe (returns true) when update_state.json exists but cannot be read or parsed so a corrupt/locked
// state file never causes deletion of the only rollback backup.
func ShouldPreserveOldBinary(stateDir string) bool {
	if strings.TrimSpace(stateDir) == "" {
		return false
	}
	st, err := LoadUpdateState(stateDir)
	if err != nil {
		return true
	}
	return st.Phase == "pending_verify"
}

// IsFailedVersion reports whether version is blacklisted due to a previous rollback.
func (st UpdateState) IsFailedVersion(version string) bool {
	v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(version), "v"))
	if v == "" {
		return false
	}
	for _, f := range st.FailedVersions {
		if strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(f), "v")) == v {
			return true
		}
	}
	return false
}

// RecordFailedVersion appends version to st.FailedVersions without duplicates (bounded to maxFailedVersions).
func (st *UpdateState) RecordFailedVersion(version string) {
	v := strings.TrimSpace(version)
	if v == "" || st.IsFailedVersion(v) {
		return
	}
	st.FailedVersions = append(st.FailedVersions, v)
	if len(st.FailedVersions) > maxFailedVersions {
		st.FailedVersions = st.FailedVersions[len(st.FailedVersions)-maxFailedVersions:]
	}
}

// RolloutBucket returns a deterministic cohort bucket in [0, 99] for staged rollouts.
func RolloutBucket(installID, version string) int {
	sum := sha256.Sum256([]byte(strings.TrimSpace(installID) + ":" + strings.TrimSpace(version)))
	return int(binary.BigEndian.Uint32(sum[:4]) % 100)
}

func parseMaintenanceWindow(raw string) (startMin, endMin int, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, 0, nil
	}
	left, right, ok := strings.Cut(trimmed, "-")
	if !ok {
		return 0, 0, fmt.Errorf("expected HH:MM-HH:MM (got %q)", raw)
	}
	s, err := parseClockMinutes(left)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid window start %q: %w", left, err)
	}
	e, err := parseClockMinutes(right)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid window end %q: %w", right, err)
	}
	if s == e {
		return 0, 0, errors.New("window start and end must differ")
	}
	return s, e, nil
}

func parseClockMinutes(raw string) (int, error) {
	hStr, mStr, ok := strings.Cut(strings.TrimSpace(raw), ":")
	if !ok || len(hStr) != 2 || len(mStr) != 2 {
		return 0, errors.New("expected HH:MM")
	}
	h, err := strconv.Atoi(hStr)
	if err != nil || h < 0 || h > 23 {
		return 0, errors.New("hour out of range 00..23")
	}
	m, err := strconv.Atoi(mStr)
	if err != nil || m < 0 || m > 59 {
		return 0, errors.New("minute out of range 00..59")
	}
	return h*60 + m, nil
}

// InMaintenanceWindow reports whether now (in local time) falls within window ("HH:MM-HH:MM").
// An empty window always returns true. Supports overnight spans such as "22:00-05:00".
func InMaintenanceWindow(window string, now time.Time) bool {
	if strings.TrimSpace(window) == "" {
		return true
	}
	startMin, endMin, err := parseMaintenanceWindow(window)
	if err != nil {
		return false
	}
	local := now.Local()
	cur := local.Hour()*60 + local.Minute()
	if startMin < endMin {
		return cur >= startMin && cur < endMin
	}
	return cur >= startMin || cur < endMin
}

// Snapshot converts UpdateState and normalized config into a redacted UpdateStatusSnapshot.
func (st UpdateState) Snapshot(cfg AutoUpdateConfig, currentVersion string) UpdateStatusSnapshot {
	state := st.LastStatus
	if st.Phase == "pending_verify" && state != "error" {
		state = "pending_verify"
	} else if state == "" {
		state = "idle"
	}
	snap := UpdateStatusSnapshot{
		Mode:               cfg.Mode,
		Track:              cfg.Track,
		State:              state,
		CurrentVersion:     currentVersion,
		LatestVersion:      st.LatestVersion,
		LastGoodVersion:    st.LastGoodVersion,
		LastCheckAt:        st.LastCheckAt,
		LastAppliedAt:      st.LastAppliedAt,
		LastError:          st.LastError,
		FailedVersions:     slices.Clone(st.FailedVersions),
		CheckIntervalHours: cfg.CheckIntervalHours,
	}
	if st.Phase == "pending_verify" {
		snap.PendingVersion = st.ToVersion
	}
	if st.LatestVersion != "" && CompareSemVer(st.LatestVersion, currentVersion) > 0 {
		snap.UpdateAvailable = true
	}
	return snap
}

func normalizeUpdatePhase(phase, lastStatus string) string {
	p := strings.ToLower(strings.TrimSpace(phase))
	switch p {
	case protocol.UpdatePhasePendingVerify, protocol.UpdatePhaseVerified, protocol.UpdatePhaseRolledBack:
		return p
	}
	ls := strings.ToLower(strings.TrimSpace(lastStatus))
	switch {
	case strings.HasPrefix(ls, "deferred_"):
		return protocol.UpdatePhaseDeferred
	case ls == "error":
		return protocol.UpdatePhaseFailed
	case p == protocol.UpdatePhaseIdle:
		return protocol.UpdatePhaseIdle
	default:
		return ""
	}
}

// classifyUpdateErrorCode maps local update error strings or statuses into bounded,
// path-free error codes so raw file paths and logs never leave the developer machine.
func classifyUpdateErrorCode(lastError, lastStatus string) string {
	ls := strings.ToLower(strings.TrimSpace(lastStatus))
	if strings.HasPrefix(ls, "deferred_") || ls == "notify_readonly" || ls == "notify_managed_externally" {
		return ls
	}
	raw := strings.ToLower(strings.TrimSpace(lastError))
	if raw == "" {
		return ""
	}
	switch {
	case strings.Contains(raw, "signature") || strings.Contains(raw, "ed25519") || strings.Contains(raw, "pubkey"):
		return "e_signature_invalid"
	case strings.Contains(raw, "sha256") || strings.Contains(raw, "checksum") || strings.Contains(raw, "digest"):
		return "e_checksum_mismatch"
	case strings.Contains(raw, "timeout") || strings.Contains(raw, "deadline"):
		return "e_update_timeout"
	case strings.Contains(raw, "disk") || strings.Contains(raw, "space"):
		return "e_disk_low"
	case strings.Contains(raw, "rollback") || strings.Contains(raw, "crash"):
		return "e_verify_rollback"
	case strings.Contains(raw, "permission") || strings.Contains(raw, "read-only") || strings.Contains(raw, "readonly"):
		return "e_permission_denied"
	case strings.Contains(raw, "config"):
		return "e_config_invalid"
	case strings.Contains(raw, "download") || strings.Contains(raw, "http") || strings.Contains(raw, "dial") || strings.Contains(raw, "tls"):
		return "e_download_failed"
	default:
		return "e_update_failed"
	}
}

// SummarizeUpdateState builds a sanitized, metadata-only protocol.UpdateStatusSummary
// from persistent update_state.json for heartbeat reporting (PLAN-0027 W3-P1).
// Never includes file paths, raw error logs, or secrets.
func SummarizeUpdateState(st UpdateState, defaultTrack string) *protocol.UpdateStatusSummary {
	track := protocol.SanitizeUpdateTrack(st.Track)
	if track == "" {
		track = protocol.SanitizeUpdateTrack(defaultTrack)
	}
	phase := normalizeUpdatePhase(st.Phase, st.LastStatus)
	targetVer := strings.TrimSpace(st.ToVersion)
	if targetVer == "" {
		targetVer = strings.TrimSpace(st.LatestVersion)
	}
	errCode := classifyUpdateErrorCode(st.LastError, st.LastStatus)
	failedCount := max(len(st.FailedVersions), st.CrashCount)

	if phase == "" && targetVer == "" && errCode == "" && failedCount == 0 {
		return nil
	}
	if phase == "" {
		phase = protocol.UpdatePhaseIdle
	}
	return protocol.SanitizeUpdateStatus(&protocol.UpdateStatusSummary{
		Track:         track,
		Phase:         phase,
		TargetVersion: targetVer,
		LastErrorCode: errCode,
		FailedCount:   failedCount,
	})
}

func loadUpdateStatusSummary(stateDir, dataDir, defaultTrack string) *protocol.UpdateStatusSummary {
	dir := strings.TrimSpace(stateDir)
	if dir == "" && strings.TrimSpace(dataDir) != "" {
		dir = filepath.Join(strings.TrimSpace(dataDir), "state")
	}
	if dir == "" {
		return nil
	}
	st, err := LoadUpdateState(dir)
	if err != nil {
		return nil
	}
	return SummarizeUpdateState(st, defaultTrack)
}
