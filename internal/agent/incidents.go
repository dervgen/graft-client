package agent

import (
	"bufio"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/diskfree"
	"github.com/dervgen/graft-common/toolspec"
)

const (
	incidentFallbackFileName = "incidents.jsonl"
	incidentRingMaxBytes     = 256 * 1024
	incidentCoalesceWindow   = 5 * time.Minute
	incidentMaxRows          = 2000
	incidentRetentionDays    = 30
	bgTaskMaxTerminalRows    = 1000
	bgTaskRetentionDays      = 30
	incidentDiskLowBytes     = 100 * 1024 * 1024
)

// IncidentStore persists redacted AgentIncident records into SQLite (primary) and a bounded
// JSONL ring buffer (`state/incidents.jsonl`, 256 KiB + `.1` rotation) for fallback / supervisor writes.
type IncidentStore struct {
	mu           sync.Mutex
	db           *sql.DB
	dbPath       string
	stateDir     string
	fallbackPath string
	now          func() time.Time
	degraded     bool
	memAcked     map[string]bool
	diskCheckFn  func(dir string) (uint64, error)
}

// OpenIncidentStore opens the SQLite-backed incident store under logsDir/agent.db (quarantining
// corrupt files) with JSONL fallback under stateDir/incidents.jsonl.
func OpenIncidentStore(stateDir, logsDir string, now func() time.Time) (*IncidentStore, bool, error) {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, false, err
	}
	st := &IncidentStore{
		stateDir:     stateDir,
		fallbackPath: filepath.Join(stateDir, incidentFallbackFileName),
		now:          now,
		memAcked:     make(map[string]bool),
		diskCheckFn:  diskfree.AvailableBytes,
	}
	if strings.TrimSpace(logsDir) == "" {
		return st, false, nil
	}
	dbPath := filepath.Join(logsDir, auditDBFileName)
	st.dbPath = dbPath
	db, err := openAuditSQLite(dbPath)
	if err != nil {
		st.degraded = true
		if errors.Is(err, ErrAuditDBCorrupted) {
			_ = st.Record(protocol.AgentIncident{
				Source:      "client",
				Kind:        "audit_db_corrupt",
				Severity:    "error",
				Domain:      toolspec.DomainLocalEnv,
				ErrorClass:  toolspec.ErrClassUnknown,
				SummaryCode: "sqlite_quick_check_failed",
			})
			return st, true, nil
		}
		return st, true, nil
	}
	st.db = db
	return st, false, nil
}

// NewIncidentStoreWithDB wraps an already-opened *sql.DB (used by tests and shared ActivityStore).
func NewIncidentStoreWithDB(db *sql.DB, stateDir string, now func() time.Time) *IncidentStore {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &IncidentStore{
		db:           db,
		stateDir:     stateDir,
		fallbackPath: filepath.Join(stateDir, incidentFallbackFileName),
		now:          now,
		memAcked:     make(map[string]bool),
		diskCheckFn:  diskfree.AvailableBytes,
	}
}

// IsDegraded reports whether SQLite is unavailable and fallback JSONL ring mode is active.
func (s *IncidentStore) IsDegraded() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.degraded
}

// Close closes the owned SQLite handle, if any.
func (s *IncidentStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != nil {
		err := s.db.Close()
		s.db = nil
		return err
	}
	return nil
}

func newIncidentID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "inc_" + hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("inc_%d", time.Now().UnixNano())
}

// Record sanitizes, coalesces (5m window by dedup_key), enforces disk-low and 2000/30d caps,
// and writes inc to SQLite (falling back to incidents.jsonl on any DB failure).
func (s *IncidentStore) Record(inc protocol.AgentIncident) error {
	now := s.now().UTC()
	if inc.ID == "" {
		inc.ID = newIncidentID()
	}
	if inc.OccurredAt.IsZero() {
		inc.OccurredAt = now
	}
	if inc.LastOccurredAt.IsZero() {
		inc.LastOccurredAt = inc.OccurredAt
	}
	if inc.RepeatCount <= 0 {
		inc.RepeatCount = 1
	}
	if inc.Source == "" {
		inc.Source = "client"
	}
	if inc.DedupKey == "" {
		bucket := inc.OccurredAt.Unix() / int64(incidentCoalesceWindow/time.Second)
		inc.DedupKey = fmt.Sprintf("%s:%s:%s:%s:%d", inc.Source, inc.Kind, inc.Domain, inc.SummaryCode, bucket)
	}
	san := protocol.SanitizeAgentIncidents([]protocol.AgentIncident{inc}, inc.Source, now)
	if len(san) == 0 {
		return nil
	}
	inc = san[0]

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.diskCheckFn != nil && s.stateDir != "" {
		if avail, err := s.diskCheckFn(s.stateDir); err == nil && avail > 0 && avail < incidentDiskLowBytes {
			// Skip non-error spam when disk space is critically low.
			if inc.Severity != "error" {
				return nil
			}
		}
	}

	if s.db != nil && !s.degraded {
		if err := s.recordSQLiteLocked(inc, now); err == nil {
			s.pruneSQLiteLocked(now)
			return nil
		}
		s.degraded = true
	}
	return s.appendFallbackLocked(inc)
}

func (s *IncidentStore) recordSQLiteLocked(inc protocol.AgentIncident, _ time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	detailRaw, err := json.Marshal(inc.Detail)
	if err != nil || string(detailRaw) == "null" {
		detailRaw = []byte("{}")
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO agent_incidents (
    id, occurred_at, last_occurred_at, repeat_count, source, kind, severity,
    domain, error_class, summary_code, detail_json, dedup_key, synced, synced_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL)
ON CONFLICT(dedup_key) DO UPDATE SET
    repeat_count = agent_incidents.repeat_count + 1,
    last_occurred_at = excluded.last_occurred_at,
    synced = 0`,
		inc.ID,
		formatSQLiteTime(inc.OccurredAt),
		formatSQLiteTime(inc.LastOccurredAt),
		inc.RepeatCount,
		inc.Source,
		inc.Kind,
		inc.Severity,
		inc.Domain,
		inc.ErrorClass,
		inc.SummaryCode,
		string(detailRaw),
		inc.DedupKey,
	)
	return err
}

func (s *IncidentStore) pruneSQLiteLocked(now time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	cutoff := formatSQLiteTime(now.AddDate(0, 0, -incidentRetentionDays))
	_, _ = s.db.ExecContext(ctx, "DELETE FROM agent_incidents WHERE occurred_at < ?", cutoff)
	_, _ = s.db.ExecContext(ctx, `
DELETE FROM agent_incidents WHERE id IN (
    SELECT id FROM agent_incidents ORDER BY occurred_at DESC, id DESC LIMIT -1 OFFSET ?
)`, incidentMaxRows)
	// Prune terminal background_tasks while keeping all 'running' rows intact for crash reconciliation.
	bgCutoff := formatSQLiteTime(now.AddDate(0, 0, -bgTaskRetentionDays))
	_, _ = s.db.ExecContext(ctx, "DELETE FROM background_tasks WHERE status <> 'running' AND updated_at < ?", bgCutoff)
	_, _ = s.db.ExecContext(ctx, `
DELETE FROM background_tasks WHERE task_id IN (
    SELECT task_id FROM background_tasks
    WHERE status <> 'running'
    ORDER BY updated_at DESC, task_id DESC
    LIMIT -1 OFFSET ?
)`, bgTaskMaxTerminalRows)
}

func (s *IncidentStore) appendFallbackLocked(inc protocol.AgentIncident) error {
	return AppendIncidentRing(s.fallbackPath, inc)
}

// AppendIncidentRing appends a single redacted incident line to path with 256 KiB + `.1` rotation.
func AppendIncidentRing(path string, inc protocol.AgentIncident) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	line, err := json.Marshal(inc)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if fi, err := os.Stat(path); err == nil && fi.Size()+int64(len(line)) > incidentRingMaxBytes {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, wErr := f.Write(line)
	cErr := f.Close()
	if wErr != nil {
		return wErr
	}
	return cErr
}

// ReadIncidentRing reads redacted incidents from `.1` and active ring JSONL files (newest first).
func ReadIncidentRing(path string, limit int) []protocol.AgentIncident {
	if limit <= 0 {
		limit = 50
	}
	var all []protocol.AgentIncident
	for _, p := range []string{path + ".1", path} {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 16*1024), 64*1024)
		for sc.Scan() {
			var inc protocol.AgentIncident
			if err := json.Unmarshal(sc.Bytes(), &inc); err == nil && inc.ID != "" {
				all = append(all, inc)
			}
		}
		_ = f.Close()
	}
	slices.Reverse(all)
	if len(all) > limit {
		all = all[:limit]
	}
	return all
}

// DrainPending returns up to limit unsynced incidents oldest-first for heartbeat batch upload.
func (s *IncidentStore) DrainPending(limit int) []protocol.AgentIncident {
	if limit <= 0 || limit > protocol.MaxIncidentsPerHeartbeat {
		limit = protocol.MaxIncidentsPerHeartbeat
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != nil && !s.degraded {
		ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
		defer cancel()
		rows, err := s.db.QueryContext(ctx, `
SELECT id, occurred_at, last_occurred_at, repeat_count, source, kind, severity,
       domain, error_class, summary_code, detail_json, dedup_key
FROM agent_incidents
WHERE synced = 0
ORDER BY occurred_at ASC, id ASC
LIMIT ?`, limit)
		if err == nil {
			defer func() { _ = rows.Close() }()
			var out []protocol.AgentIncident
			for rows.Next() {
				var inc protocol.AgentIncident
				var occ, lastOcc, detailStr string
				if sErr := rows.Scan(&inc.ID, &occ, &lastOcc, &inc.RepeatCount, &inc.Source, &inc.Kind, &inc.Severity,
					&inc.Domain, &inc.ErrorClass, &inc.SummaryCode, &detailStr, &inc.DedupKey); sErr != nil {
					continue
				}
				inc.OccurredAt = parseSQLiteTime(occ)
				inc.LastOccurredAt = parseSQLiteTime(lastOcc)
				if detailStr != "" && detailStr != "{}" {
					if uErr := json.Unmarshal([]byte(detailStr), &inc.Detail); uErr != nil {
						slog.Warn("agent: decode incident detail_json failed", "id", inc.ID, "error", uErr)
					}
				}
				out = append(out, inc)
			}
			if rErr := rows.Err(); rErr == nil {
				return out
			} else {
				slog.Warn("agent: iterate pending incidents failed", "error", rErr)
			}
		}
		s.degraded = true
	}
	ring := ReadIncidentRing(s.fallbackPath, limit*4)
	var out []protocol.AgentIncident
	for i := len(ring) - 1; i >= 0 && len(out) < limit; i-- {
		if !s.memAcked[ring[i].ID] {
			out = append(out, ring[i])
		}
	}
	return out
}

// MarkAcked marks heartbeat-acknowledged incident IDs as synced.
func (s *IncidentStore) MarkAcked(ids []string) {
	if len(ids) == 0 {
		return
	}
	nowStr := formatSQLiteTime(s.now().UTC())
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != nil && !s.degraded {
		ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
		defer cancel()
		for _, id := range ids {
			_, _ = s.db.ExecContext(ctx, "UPDATE agent_incidents SET synced = 1, synced_at = ? WHERE id = ?", nowStr, id)
		}
		return
	}
	for _, id := range ids {
		s.memAcked[id] = true
	}
}

// PendingCount returns the number of unsynced incidents awaiting console ACK.
func (s *IncidentStore) PendingCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != nil && !s.degraded {
		ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
		defer cancel()
		var n int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM agent_incidents WHERE synced = 0").Scan(&n); err == nil {
			return n
		}
	}
	ring := ReadIncidentRing(s.fallbackPath, 500)
	n := 0
	for _, inc := range ring {
		if !s.memAcked[inc.ID] {
			n++
		}
	}
	return n
}

// List returns recent incidents newest-first from SQLite (or fallback ring).
func (s *IncidentStore) List(limit int) []protocol.AgentIncident {
	if limit <= 0 {
		limit = 50
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != nil && !s.degraded {
		ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
		defer cancel()
		rows, err := s.db.QueryContext(ctx, `
SELECT id, occurred_at, last_occurred_at, repeat_count, source, kind, severity,
       domain, error_class, summary_code, detail_json, dedup_key
FROM agent_incidents
ORDER BY occurred_at DESC, id DESC
LIMIT ?`, limit)
		if err == nil {
			defer func() { _ = rows.Close() }()
			var out []protocol.AgentIncident
			for rows.Next() {
				var inc protocol.AgentIncident
				var occ, lastOcc, detailStr string
				if sErr := rows.Scan(&inc.ID, &occ, &lastOcc, &inc.RepeatCount, &inc.Source, &inc.Kind, &inc.Severity,
					&inc.Domain, &inc.ErrorClass, &inc.SummaryCode, &detailStr, &inc.DedupKey); sErr != nil {
					continue
				}
				inc.OccurredAt = parseSQLiteTime(occ)
				inc.LastOccurredAt = parseSQLiteTime(lastOcc)
				if detailStr != "" && detailStr != "{}" {
					if uErr := json.Unmarshal([]byte(detailStr), &inc.Detail); uErr != nil {
						slog.Warn("agent: decode incident detail_json failed", "id", inc.ID, "error", uErr)
					}
				}
				out = append(out, inc)
			}
			if rErr := rows.Err(); rErr == nil {
				return out
			} else {
				slog.Warn("agent: iterate recent incidents failed", "error", rErr)
			}
		}
	}
	return ReadIncidentRing(s.fallbackPath, limit)
}

// TrackBackgroundTask upserts a running/completed background task row for crash reconciliation.
func (s *IncidentStore) TrackBackgroundTask(taskID, callID, tool, status, detail string) {
	if strings.TrimSpace(taskID) == "" {
		return
	}
	nowStr := formatSQLiteTime(s.now().UTC())
	s.mu.Lock()
	db := s.db
	deg := s.degraded
	s.mu.Unlock()
	if db == nil || deg {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	_, _ = db.ExecContext(ctx, `
INSERT INTO background_tasks (task_id, call_id, tool, status, started_at, updated_at, detail)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(task_id) DO UPDATE SET
    status = excluded.status,
    updated_at = excluded.updated_at,
    detail = excluded.detail`,
		taskID, callID, tool, status, nowStr, nowStr, detail)
}

// ReconcileLostTasks marks any previously-running background tasks absent from runningNow
// as lost_on_crash and emits a task_lost incident for each.
func (s *IncidentStore) ReconcileLostTasks(runningNow []string) int {
	active := make(map[string]bool, len(runningNow))
	for _, id := range runningNow {
		active[id] = true
	}
	s.mu.Lock()
	db := s.db
	deg := s.degraded
	s.mu.Unlock()
	if db == nil || deg {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	rows, err := db.QueryContext(ctx, "SELECT task_id, call_id, tool FROM background_tasks WHERE status = 'running'")
	if err != nil {
		return 0
	}
	type staleTask struct {
		taskID, callID, tool string
	}
	var lost []staleTask
	var rowsErr error
	func() {
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var t staleTask
			if sErr := rows.Scan(&t.taskID, &t.callID, &t.tool); sErr == nil && !active[t.taskID] {
				lost = append(lost, t)
			}
		}
		rowsErr = rows.Err()
	}()
	if rowsErr != nil {
		slog.Warn("agent: iterate running background_tasks failed", "error", rowsErr)
		return 0
	}

	nowStr := formatSQLiteTime(s.now().UTC())
	for _, t := range lost {
		_, _ = db.ExecContext(ctx, "UPDATE background_tasks SET status = 'lost_on_crash', updated_at = ? WHERE task_id = ?", nowStr, t.taskID)
		_ = s.Record(protocol.AgentIncident{
			Source:      "client",
			Kind:        "task_lost",
			Severity:    "warn",
			Domain:      toolspec.DomainWorker,
			ErrorClass:  toolspec.ErrClassWorkerCrashed,
			SummaryCode: "lost_on_crash",
			DedupKey:    "task_lost:" + t.taskID,
			Detail:      map[string]any{"task_id": t.taskID, "call_id": t.callID, "tool": t.tool},
		})
	}
	return len(lost)
}
