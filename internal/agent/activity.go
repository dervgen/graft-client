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
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/trace"
)

const (
	operationsFileName                = "operations.jsonl"
	agentLogFileName                  = "agent.log"
	maxRotatedBackups                 = 4
	maxScanLineBytes                  = 4 << 20
	maxPreviewBytes                   = 2048
	maxFullPayloadBytes               = 16 * 1024
	defaultOpsQueryLimit              = 50
	defaultLogQueryLimit              = 200
	maxQueryLimit                     = 1000
	maxAccessedPaths                  = 64
	defaultActivityPruneEvery         = time.Hour
	defaultAuditMaxOperations         = 50000
	defaultAuditMaxCommandRuns        = 20000
	defaultAuditMaxFileAccess         = 100000
	defaultAuditMaxPullRequests       = 5000
	defaultAuditPRRetentionDays       = 30
	defaultAuditMaxDBBytes            = 64 << 20
	defaultAuditMaxPhysicalBytes      = 128 << 20
	defaultAuditIncrementalVacuumMin  = 8 << 20
	defaultAuditIncrementalVacuumStep = 256
	defaultAuditPhysicalVacuumStep    = 1024
	defaultAuditVacuumCooldown        = 10 * time.Minute
	defaultAuditPruneBatchSize        = 500
	defaultAuditPruneMaxBatch         = 20
)

// OperationRecord captures one locally audited graft-agent action (tool execution,
// cancellation, pairing, logout, config update, or local git credential mutation).
// Records are redacted strictly on the user's machine before hitting disk.
type OperationRecord struct {
	Timestamp         time.Time `json:"timestamp"`
	Action            string    `json:"action,omitempty"`
	RiskTier          string    `json:"risk_tier,omitempty"`
	CallID            string    `json:"call_id,omitempty"`
	SessionID         string    `json:"session_id,omitempty"`
	ClientSessionID   string    `json:"client_session_id,omitempty"`
	ParentSessionID   string    `json:"parent_session_id,omitempty"`
	SubAgentID        string    `json:"sub_agent_id,omitempty"`
	SubAgentRole      string    `json:"sub_agent_role,omitempty"`
	AttributionSource string    `json:"attribution_source,omitempty"`
	AgentID           string    `json:"agent_id,omitempty"`
	WorkspaceID       string    `json:"workspace_id,omitempty"`
	ResultPreview     string    `json:"result_preview,omitempty"`
	Event             string    `json:"event"`
	Tool              string    `json:"tool,omitempty"`
	Repo              string    `json:"repo,omitempty"`
	SandboxTier       string    `json:"sandbox_tier,omitempty"`
	Status            string    `json:"status"`
	RawResultJSON     string    `json:"-"`
	ErrorCode         string    `json:"error_code,omitempty"`
	RawArgsJSON       string    `json:"-"`
	ID                string    `json:"id"`
	ArgvPreview       string    `json:"argv_preview,omitempty"`
	ArgsPreview       string    `json:"args_preview,omitempty"`
	AccessedPaths     []string  `json:"accessed_paths,omitempty"`
	DurationMS        int64     `json:"duration_ms,omitempty"`
	ExitCode          int       `json:"exit_code,omitempty"`
	IsError           bool      `json:"is_error,omitempty"`
}

// LogEntry represents one redacted structured log record persisted in agent.log.
type LogEntry struct {
	Time  time.Time      `json:"time"`
	Attrs map[string]any `json:"attrs,omitempty"`
	Level string         `json:"level"`
	Msg   string         `json:"msg"`
}

// OperationFilter filters persisted OperationRecord queries.
type OperationFilter struct {
	Tool              string
	Status            string
	SessionID         string
	ClientSessionID   string
	ParentSessionID   string
	SubAgentID        string
	SubAgentRole      string
	AttributionSource string
	Query             string
	Limit             int
}

// LogFilter filters persisted LogEntry queries.
type LogFilter struct {
	Level string
	Query string
	Limit int
}

// ActivityEventListener receives redacted real-time activity events and wipe notifications.
type ActivityEventListener func(event string, payload any)

type activityListenerEntry struct {
	fn ActivityEventListener
	id int64
}

// ActivityStore persists redacted local operation records and structured agent logs
// under <DataDir>/logs/ with size-based rotation and age-based retention cleanup.
// Both `graft-agent run` and `graft-agent ui-api` / CLI readers share the same directory.
type ActivityStore struct {
	lastPrunedAt        time.Time
	lastVacuumAt        time.Time
	pruneCtx            context.Context
	pruneCancel         context.CancelFunc
	now                 func() time.Time
	db                  *sql.DB
	redactor            *redact.Redactor
	logPath             string
	opsPath             string
	dbPath              string
	dir                 string
	listeners           []activityListenerEntry
	cfg                 LoggingConfig
	pruneWG             sync.WaitGroup
	listenerSeq         int64
	maxDBBytes          int64
	maxPhysicalDBBytes  int64
	incrementalMinBytes int64
	vacuumCooldown      time.Duration
	maxOperations       int
	maxCommandRuns      int
	maxFileAccesses     int
	maxPullRequests     int
	prRetentionDays     int
	pruneBatchSize      int
	mu                  sync.RWMutex
	pruneInFlight       atomic.Bool
	prunePending        atomic.Bool
	closed              bool
	dbQuarantined       bool
	hasSQLite           bool
	manageCleanShutdown bool
}

// ActivityStoreOptions configures lifecycle ownership when opening an ActivityStore.
type ActivityStoreOptions struct {
	// ManageCleanShutdown marks this store as the exclusive daemon/worker writer
	// responsible for audit_meta.clean_shutdown dirty-shutdown detection and clean
	// close markers. Short-lived CLI readers/commands must leave this false.
	ManageCleanShutdown bool
	// SkipStartupPrune skips startup expiration pruning when opening the store.
	SkipStartupPrune bool
}

func normalizeLoggingConfig(cfg LoggingConfig) LoggingConfig {
	if cfg.RetentionDays <= 0 {
		cfg.RetentionDays = DefaultLogRetentionDays
	} else if cfg.RetentionDays > MaxLogRetentionDays {
		cfg.RetentionDays = MaxLogRetentionDays
	}
	if cfg.MaxFileMB <= 0 {
		cfg.MaxFileMB = 10
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.PayloadMode))
	if mode == "" {
		mode = "preview"
	}
	cfg.PayloadMode = mode
	lvl := strings.ToLower(strings.TrimSpace(cfg.Level))
	if lvl == "" {
		lvl = "info"
	}
	cfg.Level = lvl
	return cfg
}

// NewActivityStore initializes an exclusive daemon/worker ActivityStore under dir (e.g. <DataDir>/logs).
func NewActivityStore(dir string, cfg LoggingConfig, redactor *redact.Redactor) (*ActivityStore, error) {
	return NewActivityStoreWithOptions(dir, cfg, redactor, ActivityStoreOptions{
		ManageCleanShutdown: true,
	})
}

// NewCLIActivityStore initializes a non-exclusive ActivityStore for short-lived CLI commands
// and UI readers. It never triggers dirty-shutdown quick_check(1) scans and never overwrites
// the daemon's audit_meta.clean_shutdown marker on open or Close().
func NewCLIActivityStore(dir string, cfg LoggingConfig, redactor *redact.Redactor) (*ActivityStore, error) {
	return NewActivityStoreWithOptions(dir, cfg, redactor, ActivityStoreOptions{
		ManageCleanShutdown: false,
		SkipStartupPrune:    true,
	})
}

// NewActivityStoreWithOptions initializes an ActivityStore under dir with explicit lifecycle options.
func NewActivityStoreWithOptions(dir string, cfg LoggingConfig, redactor *redact.Redactor, opts ActivityStoreOptions) (*ActivityStore, error) {
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		return nil, errors.New("agent: logs directory is required")
	}
	cfg = normalizeLoggingConfig(cfg)
	if redactor == nil {
		redactor = redact.NewRedactor()
	}
	if err := os.MkdirAll(cleanDir, 0o700); err != nil {
		return nil, fmt.Errorf("agent: create logs dir %q: %w", cleanDir, err)
	}
	dbPath := filepath.Join(cleanDir, auditDBFileName)
	dbQuarantined := false
	db, err := openAuditSQLiteForActivityWithOwnership(dbPath, opts.ManageCleanShutdown)
	if err != nil {
		if errors.Is(err, ErrAuditDBCorrupted) && !errors.Is(err, ErrAuditDBQuarantineFailed) && !hasResidualSQLiteFiles(dbPath) {
			// openAuditSQLite quarantined the corrupted file to .corrupt.<ts>; reopen a clean DB
			// so daemon/CLI startup degrades visibly instead of crashing.
			dbQuarantined = true
			db, err = openAuditSQLiteForActivityWithOwnership(dbPath, opts.ManageCleanShutdown)
		}
		if err != nil {
			return nil, err
		}
	}
	pruneCtx, pruneCancel := context.WithCancel(context.Background())
	st := &ActivityStore{
		dir:                 cleanDir,
		dbPath:              dbPath,
		db:                  db,
		hasSQLite:           true,
		dbQuarantined:       dbQuarantined,
		manageCleanShutdown: opts.ManageCleanShutdown,
		opsPath:             filepath.Join(cleanDir, operationsFileName),
		logPath:             filepath.Join(cleanDir, agentLogFileName),
		cfg:                 cfg,
		redactor:            redactor,
		pruneCtx:            pruneCtx,
		pruneCancel:         pruneCancel,
		now:                 func() time.Time { return time.Now().UTC() },
		maxDBBytes:          defaultAuditMaxDBBytes,
		maxPhysicalDBBytes:  defaultAuditMaxPhysicalBytes,
		incrementalMinBytes: defaultAuditIncrementalVacuumMin,
		vacuumCooldown:      defaultAuditVacuumCooldown,
		maxOperations:       defaultAuditMaxOperations,
		maxCommandRuns:      defaultAuditMaxCommandRuns,
		maxFileAccesses:     defaultAuditMaxFileAccess,
		maxPullRequests:     defaultAuditMaxPullRequests,
		prRetentionDays:     defaultAuditPRRetentionDays,
		pruneBatchSize:      defaultAuditPruneBatchSize,
	}
	if opts.ManageCleanShutdown {
		st.backfillLegacyOperations()
	}
	if !opts.SkipStartupPrune {
		// Run at most one bounded startup prune batch (<= 500 rows) without blocking on
		// VACUUM so cold startup stays O(1), and hand off any remaining backlog or physical
		// compaction asynchronously under pruneWG (drained in Close()).
		st.mu.Lock()
		warnings, hasMore := st.pruneExpiredLockedWithOptions(1, false)
		if !hasMore && st.manageCleanShutdown && st.maxPhysicalDBBytes > 0 && st.sqlitePhysicalBytes() > st.maxPhysicalDBBytes {
			hasMore = true
		}
		if hasMore {
			st.lastPrunedAt = time.Time{}
			st.scheduleAsyncPruneLocked()
		}
		st.mu.Unlock()
		emitPruneWarnings(warnings)
	}
	return st, nil
}

// Dir returns the local logs directory path.
func (s *ActivityStore) Dir() string { return s.dir }

// WasDBQuarantined reports whether an unreadable SQLite DB was quarantined during startup.
func (s *ActivityStore) WasDBQuarantined() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dbQuarantined
}

// OperationsPath returns the active operations JSONL file path.
func (s *ActivityStore) OperationsPath() string { return s.opsPath }

// LogPath returns the active structured log JSONL file path.
func (s *ActivityStore) LogPath() string { return s.logPath }

// LoggingConfig returns the active retention and payload configuration snapshot.
func (s *ActivityStore) LoggingConfig() LoggingConfig {
	if s == nil {
		return LoggingConfig{}
	}
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	return cfg
}

// UpdateLoggingConfig updates active retention/payload settings (clamping retention_days to 1..3)
// and immediately runs expiration pruning.
func (s *ActivityStore) UpdateLoggingConfig(cfg LoggingConfig) {
	if s == nil {
		return
	}
	next := normalizeLoggingConfig(cfg)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.cfg = next
	warnings := s.pruneExpiredAllLocked()
	s.mu.Unlock()
	emitPruneWarnings(warnings)
}

// PruneExpired immediately removes expired SQLite audit records, rotated backups, and aged active JSONL lines.
func (s *ActivityStore) PruneExpired() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	warnings := s.pruneExpiredAllLocked()
	s.mu.Unlock()
	emitPruneWarnings(warnings)
}

// RunPeriodicPrune prunes expired records at interval until ctx is canceled.
func (s *ActivityStore) RunPeriodicPrune(ctx context.Context, interval time.Duration) {
	if s == nil {
		return
	}
	if interval <= 0 {
		interval = defaultActivityPruneEvery
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.PruneExpired()
		}
	}
}

func emitPruneWarnings(warnings []string) {
	for _, msg := range warnings {
		slog.Warn("agent: activity prune warning", "detail", msg)
	}
}

func (s *ActivityStore) pruneExpiredAllLocked() []string {
	warnings, hasMore := s.pruneExpiredLockedWithBudget(defaultAuditPruneMaxBatch)
	if hasMore && !s.closed {
		s.lastPrunedAt = time.Time{}
		s.scheduleAsyncPruneLocked()
	}
	return warnings
}

func (s *ActivityStore) pruneExpiredOnce() bool {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false
	}
	warnings, hasMore := s.pruneExpiredLockedWithBudget(defaultAuditPruneMaxBatch)
	s.mu.Unlock()
	emitPruneWarnings(warnings)
	return hasMore
}

func (s *ActivityStore) pruneExpiredLockedWithBudget(maxBatches int) ([]string, bool) {
	return s.pruneExpiredLockedWithOptions(maxBatches, true)
}

func (s *ActivityStore) pruneExpiredLockedWithOptions(maxBatches int, allowCompact bool) ([]string, bool) {
	var warnings []string
	var hasMore bool
	if allowCompact {
		hasMore = s.pruneExpiredSQLiteWithBudget(maxBatches)
	} else {
		hasMore = s.pruneExpiredSQLiteWithOptions(maxBatches, false)
	}
	s.pruneExpiredLocked(s.opsPath)
	s.pruneExpiredLocked(s.logPath)
	if s.cfg.RetentionDays > 0 {
		cutoff := s.now().Add(-time.Duration(s.cfg.RetentionDays) * 24 * time.Hour)
		if w := s.pruneExpiredJSONLLocked(s.logPath, "time", cutoff); w != "" {
			warnings = append(warnings, w)
		}
		if w := s.pruneExpiredJSONLLocked(s.opsPath, "timestamp", cutoff); w != "" {
			warnings = append(warnings, w)
		}
	}
	s.lastPrunedAt = s.now()
	return warnings, hasMore
}

func (s *ActivityStore) scheduleAsyncPruneLocked() {
	if s.closed {
		return
	}
	if !s.lastPrunedAt.IsZero() && s.now().Sub(s.lastPrunedAt) < defaultActivityPruneEvery {
		return
	}
	if !s.pruneInFlight.CompareAndSwap(false, true) {
		s.prunePending.Store(true)
		return
	}
	s.prunePending.Store(false)
	s.pruneWG.Add(1)
	go func() {
		defer s.pruneWG.Done()
		ownsFlight := true
		defer func() {
			if ownsFlight {
				s.pruneInFlight.Store(false)
			}
		}()
		const maxAsyncPruneRounds = 64
		for totalRounds := 0; totalRounds < maxAsyncPruneRounds; {
			for totalRounds < maxAsyncPruneRounds {
				totalRounds++
				if !s.pruneExpiredOnce() {
					break
				}
				if s.pruneCtx == nil {
					continue
				}
				select {
				case <-s.pruneCtx.Done():
					s.prunePending.Store(false)
					return
				case <-time.After(10 * time.Millisecond):
				}
			}
			ownsFlight = false
			s.pruneInFlight.Store(false)
			if totalRounds >= maxAsyncPruneRounds || !s.prunePending.Swap(false) {
				return
			}
			s.mu.RLock()
			closed := s.closed
			s.mu.RUnlock()
			if closed || (s.pruneCtx != nil && s.pruneCtx.Err() != nil) {
				return
			}
			if !s.pruneInFlight.CompareAndSwap(false, true) {
				return
			}
			ownsFlight = true
		}
	}()
}

// AddEventListener subscribes to redacted operation, log, and records_cleared notifications.
func (s *ActivityStore) AddEventListener(fn ActivityEventListener) func() {
	if s == nil || fn == nil {
		return func() {}
	}
	s.mu.Lock()
	s.listenerSeq++
	id := s.listenerSeq
	s.listeners = append(s.listeners, activityListenerEntry{id: id, fn: fn})
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		for i, entry := range s.listeners {
			if entry.id == id {
				s.listeners = append(s.listeners[:i], s.listeners[i+1:]...)
				break
			}
		}
		s.mu.Unlock()
	}
}

func (s *ActivityStore) emitEvent(event string, payload any) {
	if s == nil {
		return
	}
	s.mu.RLock()
	if len(s.listeners) == 0 {
		s.mu.RUnlock()
		return
	}
	snapshot := slices.Clone(s.listeners)
	s.mu.RUnlock()
	for _, entry := range snapshot {
		entry.fn(event, payload)
	}
}

func (s *ActivityStore) maxFileBytes() int64 {
	return int64(s.cfg.MaxFileMB) << 20
}

func (s *ActivityStore) payloadLimit() int {
	switch s.LoggingConfig().PayloadMode {
	case "metadata":
		return 0
	case "full":
		return maxFullPayloadBytes
	default:
		return maxPreviewBytes
	}
}

func generateOpID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "op_" + hex.EncodeToString(b[:])
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + "...[truncated]"
}

func (s *ActivityStore) sanitizeString(raw string, maxBytes int) string {
	if raw == "" {
		return ""
	}
	clean := protocol.StripANSI(raw)
	if s.redactor != nil {
		clean = s.redactor.RedactString(clean)
	}
	return truncateUTF8(clean, maxBytes)
}

// ExtractArgvPreview extracts a redacted argv string from tool call arguments.
func ExtractArgvPreview(args map[string]any, redactor *redact.Redactor) string {
	if args == nil {
		return ""
	}
	raw, ok := args["argv"]
	if !ok || raw == nil {
		return ""
	}
	var parts []string
	switch v := raw.(type) {
	case []string:
		parts = v
	case []any:
		for _, item := range v {
			if str, ok := item.(string); ok {
				parts = append(parts, str)
			}
		}
	default:
		return ""
	}
	if len(parts) == 0 {
		return ""
	}
	joined := protocol.StripANSI(strings.Join(parts, " "))
	if redactor != nil {
		joined = redactor.RedactString(joined)
	}
	return truncateUTF8(joined, maxPreviewBytes)
}

// FormatArgsPreview serializes redacted tool arguments up to maxBytes.
func FormatArgsPreview(args map[string]any, redactor *redact.Redactor, maxBytes int) string {
	if len(args) == 0 || maxBytes <= 0 {
		return ""
	}
	var sanitized any = args
	if redactor != nil {
		sanitized = redactor.RedactAny(args)
	}
	raw, err := json.Marshal(sanitized)
	if err != nil {
		return ""
	}
	return truncateUTF8(string(raw), maxBytes)
}

func (s *ActivityStore) sanitizeOperationRecord(rec OperationRecord) OperationRecord {
	limit := s.payloadLimit()
	rec.ArgvPreview = s.sanitizeString(rec.ArgvPreview, maxPreviewBytes)
	if limit == 0 {
		rec.ArgsPreview = ""
		rec.ResultPreview = ""
	} else {
		rec.ArgsPreview = s.sanitizeString(rec.ArgsPreview, limit)
		rec.ResultPreview = s.sanitizeString(rec.ResultPreview, limit)
	}
	if len(rec.AccessedPaths) > maxAccessedPaths {
		rec.AccessedPaths = slices.Clone(rec.AccessedPaths[:maxAccessedPaths])
	} else if len(rec.AccessedPaths) > 0 {
		rec.AccessedPaths = slices.Clone(rec.AccessedPaths)
	}
	for i := range rec.AccessedPaths {
		rec.AccessedPaths[i] = s.sanitizeString(rec.AccessedPaths[i], 512)
	}
	rec.SessionID = s.sanitizeString(rec.SessionID, 128)
	cleanAttr, _ := trace.SanitizeAttribution(trace.Attribution{
		ClientSessionID: rec.ClientSessionID,
		ParentSessionID: rec.ParentSessionID,
		SubAgentID:      rec.SubAgentID,
		SubAgentRole:    rec.SubAgentRole,
		Source:          trace.AttributionSource(rec.AttributionSource),
	}, trace.AttributionSource(rec.AttributionSource))
	rec.ClientSessionID = cleanAttr.ClientSessionID
	rec.ParentSessionID = cleanAttr.ParentSessionID
	rec.SubAgentID = cleanAttr.SubAgentID
	rec.SubAgentRole = cleanAttr.SubAgentRole
	rec.AttributionSource = string(cleanAttr.Source)
	rec.CallID = s.sanitizeString(rec.CallID, 128)
	rec.AgentID = s.sanitizeString(rec.AgentID, 128)
	rec.WorkspaceID = s.sanitizeString(rec.WorkspaceID, 128)
	rec.Repo = s.sanitizeString(rec.Repo, 256)
	rec.Event = s.sanitizeString(rec.Event, 64)
	rec.Tool = s.sanitizeString(rec.Tool, 128)
	rec.Action = s.sanitizeString(rec.Action, 128)
	rec.RiskTier = s.sanitizeString(rec.RiskTier, 32)
	rec.SandboxTier = s.sanitizeString(rec.SandboxTier, 64)
	rec.Status = s.sanitizeString(rec.Status, 64)
	rec.ErrorCode = s.sanitizeString(rec.ErrorCode, 128)
	rec.RawArgsJSON = ""
	rec.RawResultJSON = ""
	return rec
}

// RecordOperation redacts and persists one OperationRecord (SQLite WAL when active, JSONL otherwise).
func (s *ActivityStore) RecordOperation(rec OperationRecord) error {
	if s == nil {
		return nil
	}
	if rec.ID == "" {
		rec.ID = generateOpID()
	}
	if rec.Timestamp.IsZero() {
		rec.Timestamp = s.now()
	}
	if rec.Status == "" {
		if rec.IsError {
			rec.Status = "error"
		} else {
			rec.Status = "ok"
		}
	}
	// Extract structured command/PR metadata from untruncated payloads before metadata-mode stripping.
	rawArgs := firstNonEmpty(rec.RawArgsJSON, rec.ArgsPreview)
	rawResult := firstNonEmpty(rec.RawResultJSON, rec.ResultPreview)
	rawArgvJSON, rawCwd := extractCommandArgsWithResult(rec.Tool, rec.Action, rawArgs, rawResult, s.sanitizeString)
	if rec.ArgvPreview == "" && rawArgvJSON != "[]" {
		rec.ArgvPreview = argvPreviewFromJSON(rawArgvJSON)
	}
	prMeta := extractPullRequestMeta(rec.Tool, rec.Repo, rawArgs, rawResult, rec.IsError)
	rec = s.sanitizeOperationRecord(rec)

	if s.hasSQLite {
		s.mu.Lock()
		err := s.recordOperationSQLite(rec, rawArgvJSON, rawCwd, prMeta)
		if err == nil {
			s.scheduleAsyncPruneLocked()
		}
		s.mu.Unlock()
		if err == nil {
			s.emitEvent("operation_recorded", rec)
		}
		return err
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if err := s.appendLine(s.opsPath, line); err != nil {
		return err
	}
	s.emitEvent("operation_recorded", rec)
	return nil
}

func (s *ActivityStore) appendLogEntry(entry LogEntry) error {
	if s == nil {
		return nil
	}
	if entry.Time.IsZero() {
		entry.Time = s.now()
	}
	entry.Msg = s.sanitizeString(entry.Msg, maxFullPayloadBytes)
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if err := s.appendLine(s.logPath, line); err != nil {
		return err
	}
	s.emitEvent("log_entry", entry)
	return nil
}

func (s *ActivityStore) appendLine(targetPath string, line []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	s.rotateIfNeededLocked(targetPath, int64(len(line)))
	f, err := os.OpenFile(targetPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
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

func (s *ActivityStore) rotateIfNeededLocked(targetPath string, incomingBytes int64) {
	info, err := os.Stat(targetPath)
	if err != nil {
		return
	}
	if info.Size()+incomingBytes <= s.maxFileBytes() {
		return
	}
	for i := maxRotatedBackups; i >= 1; i-- {
		dst := fmt.Sprintf("%s.%d", targetPath, i)
		if i == maxRotatedBackups {
			_ = os.Remove(dst)
			continue
		}
		next := fmt.Sprintf("%s.%d", targetPath, i+1)
		_ = os.Rename(dst, next)
	}
	_ = os.Rename(targetPath, targetPath+".1")
	s.pruneExpiredLocked(targetPath)
}

func (s *ActivityStore) pruneExpiredLocked(basePath string) {
	if s.cfg.RetentionDays <= 0 {
		return
	}
	cutoff := s.now().Add(-time.Duration(s.cfg.RetentionDays) * 24 * time.Hour)
	for i := 1; i <= maxRotatedBackups; i++ {
		p := fmt.Sprintf("%s.%d", basePath, i)
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(p)
		}
	}
}

func parseJSONLLineTime(line []byte, tsField string) (time.Time, bool) {
	var probe struct {
		Time      string `json:"time"`
		Timestamp string `json:"timestamp"`
	}
	if err := json.Unmarshal(line, &probe); err != nil {
		return time.Time{}, false
	}
	raw := probe.Time
	if tsField == "timestamp" {
		raw = probe.Timestamp
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, true
	}
	return time.Time{}, false
}

// pruneExpiredJSONLLocked streams through an active JSONL file and atomically drops entries
// older than cutoff, keeping 0600 permissions. It fast-paths out when the first valid entry is fresh.
func (s *ActivityStore) pruneExpiredJSONLLocked(path, tsField string, cutoff time.Time) string {
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Sprintf("open %s: %v", path, err)
	}
	br := bufio.NewReaderSize(f, 64*1024)
	var prefix [][]byte
	needsRewrite := false
	for {
		rawLine, complete, rErr := readCompleteLineBounded(br, maxScanLineBytes)
		if len(rawLine) > 0 {
			trimmed := strings.TrimSpace(string(rawLine))
			if trimmed != "" {
				if ts, ok := parseJSONLLineTime([]byte(trimmed), tsField); ok {
					if !ts.Before(cutoff) {
						_ = f.Close()
						return ""
					}
					needsRewrite = true
					prefix = append(prefix, rawLine)
					break
				}
			}
			prefix = append(prefix, rawLine)
		}
		if !complete || rErr != nil {
			break
		}
	}
	if !needsRewrite {
		_ = f.Close()
		return ""
	}

	tmp, err := os.CreateTemp(s.dir, ".graft-prune-*.tmp")
	if err != nil {
		_ = f.Close()
		return fmt.Sprintf("create temp for %s: %v", path, err)
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()
	bw := bufio.NewWriterSize(tmp, 64*1024)
	kept := 0
	dropped := 0
	processLine := func(rawLine []byte) error {
		trimmed := strings.TrimSpace(string(rawLine))
		if trimmed == "" {
			return nil
		}
		if ts, ok := parseJSONLLineTime([]byte(trimmed), tsField); ok {
			if ts.Before(cutoff) {
				dropped++
				return nil
			}
		} else if info.ModTime().Before(cutoff) {
			dropped++
			return nil
		}
		if _, err := bw.Write(rawLine); err != nil {
			return err
		}
		if rawLine[len(rawLine)-1] != '\n' {
			if err := bw.WriteByte('\n'); err != nil {
				return err
			}
		}
		kept++
		return nil
	}
	for _, rawLine := range prefix {
		if err := processLine(rawLine); err != nil {
			_ = f.Close()
			_ = tmp.Close()
			return fmt.Sprintf("write temp for %s: %v", path, err)
		}
	}
	for {
		rawLine, complete, rErr := readCompleteLineBounded(br, maxScanLineBytes)
		if len(rawLine) > 0 {
			if err := processLine(rawLine); err != nil {
				_ = f.Close()
				_ = tmp.Close()
				return fmt.Sprintf("write temp for %s: %v", path, err)
			}
		}
		if !complete || rErr != nil {
			break
		}
	}
	_ = f.Close()
	if dropped == 0 {
		_ = tmp.Close()
		return ""
	}
	if kept == 0 {
		_ = tmp.Close()
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Sprintf("remove expired %s: %v", path, err)
		}
		_ = atomicfile.SyncDir(s.dir)
		return ""
	}
	if err := bw.Flush(); err != nil {
		_ = tmp.Close()
		return fmt.Sprintf("flush temp for %s: %v", path, err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Sprintf("chmod temp for %s: %v", path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Sprintf("sync temp for %s: %v", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Sprintf("close temp for %s: %v", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Sprintf("rename temp -> %s: %v", path, err)
	}
	cleanupTmp = false
	_ = atomicfile.SyncDir(s.dir)
	return ""
}

// candidateFilesOrdered returns existing active and rotated files newest-first.
func candidateFilesOrdered(basePath string) []string {
	out := make([]string, 0, maxRotatedBackups+1)
	if _, err := os.Stat(basePath); err == nil {
		out = append(out, basePath)
	}
	for i := 1; i <= maxRotatedBackups; i++ {
		p := fmt.Sprintf("%s.%d", basePath, i)
		if _, err := os.Stat(p); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func readLinesReversed(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), maxScanLineBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			lines = append(lines, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	slices.Reverse(lines)
	return lines, nil
}

// QueryOperations returns matching operation records ordered newest-first plus total matched count.
func (s *ActivityStore) QueryOperations(f OperationFilter) ([]OperationRecord, int, error) {
	if s == nil {
		return []OperationRecord{}, 0, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db != nil {
		return s.queryOperationsSQLite(f)
	}
	if s.hasSQLite {
		return []OperationRecord{}, 0, errAuditStoreClosed
	}
	limit := f.Limit
	if limit <= 0 {
		limit = defaultOpsQueryLimit
	}
	if limit > maxQueryLimit {
		limit = maxQueryLimit
	}
	toolFilter := strings.ToLower(strings.TrimSpace(f.Tool))
	statusFilter := strings.ToLower(strings.TrimSpace(f.Status))
	sessionFilter := strings.TrimSpace(f.SessionID)
	clientSessionFilter := strings.TrimSpace(f.ClientSessionID)
	parentSessionFilter := strings.TrimSpace(f.ParentSessionID)
	subAgentIDFilter := strings.TrimSpace(f.SubAgentID)
	subAgentRoleFilter := strings.ToLower(strings.TrimSpace(f.SubAgentRole))
	attrSourceFilter := strings.ToLower(strings.TrimSpace(f.AttributionSource))
	q := strings.ToLower(strings.TrimSpace(f.Query))

	var matched []OperationRecord
	total := 0
	for _, p := range candidateFilesOrdered(s.opsPath) {
		lines, err := readLinesReversed(p)
		if err != nil {
			return nil, 0, err
		}
		for _, line := range lines {
			var rec OperationRecord
			if json.Unmarshal([]byte(line), &rec) != nil {
				continue
			}
			if toolFilter != "" && strings.ToLower(rec.Tool) != toolFilter && strings.ToLower(rec.Event) != toolFilter {
				continue
			}
			if statusFilter != "" && strings.ToLower(rec.Status) != statusFilter {
				continue
			}
			if sessionFilter != "" && rec.SessionID != sessionFilter {
				continue
			}
			if clientSessionFilter != "" && rec.ClientSessionID != clientSessionFilter {
				continue
			}
			if parentSessionFilter != "" && rec.ParentSessionID != parentSessionFilter {
				continue
			}
			if subAgentIDFilter != "" && rec.SubAgentID != subAgentIDFilter {
				continue
			}
			if subAgentRoleFilter != "" && strings.ToLower(rec.SubAgentRole) != subAgentRoleFilter {
				continue
			}
			if attrSourceFilter != "" && strings.ToLower(rec.AttributionSource) != attrSourceFilter {
				continue
			}
			if q != "" {
				haystack := strings.ToLower(strings.Join([]string{
					rec.ID, rec.Event, rec.CallID, rec.SessionID,
					rec.ClientSessionID, rec.ParentSessionID, rec.SubAgentID, rec.SubAgentRole, rec.AttributionSource,
					rec.WorkspaceID, rec.Repo, rec.Tool, rec.Action, rec.ErrorCode, rec.ArgvPreview,
					rec.ArgsPreview, rec.ResultPreview,
				}, " "))
				if !strings.Contains(haystack, q) {
					continue
				}
			}
			total++
			if len(matched) < limit {
				matched = append(matched, rec)
			}
		}
	}
	if matched == nil {
		matched = []OperationRecord{}
	}
	return matched, total, nil
}

// ClearOperations deletes all SQLite audit tables and any legacy/rotated operation history files.
func (s *ActivityStore) ClearOperations() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	rmErr := removeWithBackups(s.opsPath)
	var dbErr error
	if s.hasSQLite {
		dbErr = s.clearSQLiteOperations()
	}
	clearedAt := s.now()
	s.mu.Unlock()
	if dbErr != nil {
		return dbErr
	}
	if rmErr != nil {
		return rmErr
	}
	s.emitEvent("records_cleared", map[string]any{
		"scope":      "operations",
		"cleared_at": clearedAt,
	})
	return nil
}

func levelRank(lvl string) int {
	switch strings.ToLower(strings.TrimSpace(lvl)) {
	case "debug":
		return 0
	case "info", "":
		return 1
	case "warn", "warning":
		return 2
	case "error":
		return 3
	default:
		return 1
	}
}

// QueryLogs returns matching structured log entries ordered newest-first plus total matched count.
func (s *ActivityStore) QueryLogs(f LogFilter) ([]LogEntry, int, error) {
	if s == nil {
		return []LogEntry{}, 0, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = defaultLogQueryLimit
	}
	if limit > maxQueryLimit {
		limit = maxQueryLimit
	}
	minRank := -1
	if strings.TrimSpace(f.Level) != "" {
		minRank = levelRank(f.Level)
	}
	q := strings.ToLower(strings.TrimSpace(f.Query))

	var matched []LogEntry
	total := 0
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range candidateFilesOrdered(s.logPath) {
		lines, err := readLinesReversed(p)
		if err != nil {
			return nil, 0, err
		}
		for _, line := range lines {
			var entry LogEntry
			if json.Unmarshal([]byte(line), &entry) != nil {
				continue
			}
			if minRank >= 0 && levelRank(entry.Level) < minRank {
				continue
			}
			if q != "" {
				attrsJSON, _ := json.Marshal(entry.Attrs)
				haystack := strings.ToLower(entry.Level + " " + entry.Msg + " " + string(attrsJSON))
				if !strings.Contains(haystack, q) {
					continue
				}
			}
			total++
			if len(matched) < limit {
				matched = append(matched, entry)
			}
		}
	}
	if matched == nil {
		matched = []LogEntry{}
	}
	return matched, total, nil
}

// ClearLogs deletes the active and rotated structured log files.
func (s *ActivityStore) ClearLogs() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	err := removeWithBackups(s.logPath)
	clearedAt := s.now()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	s.emitEvent("records_cleared", map[string]any{
		"scope":      "logs",
		"cleared_at": clearedAt,
	})
	return nil
}

func removeWithBackups(basePath string) error {
	var firstErr error
	if err := os.Remove(basePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		firstErr = err
	}
	for i := 1; i <= maxRotatedBackups; i++ {
		if err := os.Remove(fmt.Sprintf("%s.%d", basePath, i)); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Stats returns counts of stored operation records and log entries without loading payloads into memory.
func (s *ActivityStore) Stats() (opsCount int, logsCount int) {
	if s == nil {
		return 0, 0
	}
	s.mu.RLock()
	if s.db != nil {
		ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM operations").Scan(&opsCount); err != nil {
			slog.Warn("agent: failed to query operations count", "error", err)
		}
		cancel()
	} else if !s.hasSQLite {
		opsCount = countJSONLLines(s.opsPath)
	}
	logsCount = countJSONLLines(s.logPath)
	s.mu.RUnlock()
	return opsCount, logsCount
}

// AuditCounts returns row counts for indexed SQLite audit tables without loading payloads.
func (s *ActivityStore) AuditCounts() (sessionsCount, commandsCount, filesCount, prsCount int) {
	if s == nil {
		return 0, 0, 0, 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return 0, 0, 0, 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM sessions").Scan(&sessionsCount)
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM command_runs").Scan(&commandsCount)
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM file_accesses").Scan(&filesCount)
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM pull_requests").Scan(&prsCount)
	return sessionsCount, commandsCount, filesCount, prsCount
}

// ModifiedFilesCount returns the count of write/edit/delete/move file access records in SQLite.
func (s *ActivityStore) ModifiedFilesCount() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return 0
	}
	var n int
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM file_accesses WHERE LOWER(access_kind) IN ('write','edit','delete','move')").Scan(&n)
	return n
}

func countJSONLLines(basePath string) int {
	total := 0
	for _, p := range candidateFilesOrdered(basePath) {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), maxScanLineBytes)
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) != "" {
				total++
			}
		}
		if err := sc.Err(); err != nil {
			slog.Warn("activity: scan error while counting JSONL lines", "path", p, "error", err)
		}
		_ = f.Close()
	}
	return total
}

func readCompleteLineBounded(r *bufio.Reader, limit int) (line []byte, complete bool, err error) {
	var buf []byte
	for {
		frag, rErr := r.ReadSlice('\n')
		if len(buf)+len(frag) > limit {
			// Drain remainder of oversized line so caller can skip cleanly.
			if errors.Is(rErr, bufio.ErrBufferFull) {
				for errors.Is(rErr, bufio.ErrBufferFull) {
					_, rErr = r.ReadSlice('\n')
				}
			}
			return nil, rErr == nil, rErr
		}
		buf = append(buf, frag...)
		if rErr == nil {
			return buf, true, nil
		}
		if errors.Is(rErr, bufio.ErrBufferFull) {
			continue
		}
		return buf, false, rErr
	}
}

// FollowLogs polls agent.log for newly appended entries until ctx is canceled.
func (s *ActivityStore) FollowLogs(ctx context.Context, minLevel, query string, emit func(LogEntry)) error {
	if s == nil || emit == nil {
		return nil
	}
	var offset int64
	var lastInfo os.FileInfo
	if info, err := os.Stat(s.logPath); err == nil {
		offset = info.Size()
		lastInfo = info
	}
	minRank := -1
	if strings.TrimSpace(minLevel) != "" {
		minRank = levelRank(minLevel)
	}
	q := strings.ToLower(strings.TrimSpace(query))

	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			info, err := os.Stat(s.logPath)
			if err != nil {
				offset = 0
				lastInfo = nil
				continue
			}
			if (lastInfo != nil && !os.SameFile(lastInfo, info)) || info.Size() < offset {
				// Replaced (new inode) or truncated/rotated; start from beginning of new file.
				offset = 0
			}
			lastInfo = info
			if info.Size() == offset {
				continue
			}
			f, err := os.Open(s.logPath)
			if err != nil {
				continue
			}
			if _, err := f.Seek(offset, io.SeekStart); err == nil {
				br := bufio.NewReaderSize(f, 64*1024)
				for {
					rawLine, complete, rErr := readCompleteLineBounded(br, maxScanLineBytes)
					if !complete {
						// Incomplete trailing line without '\n'; leave offset unchanged so the
						// next poll re-reads it once flushed.
						break
					}
					offset += int64(len(rawLine))
					if len(rawLine) == 0 {
						continue
					}
					line := strings.TrimSpace(string(rawLine))
					if line == "" {
						continue
					}
					var entry LogEntry
					if json.Unmarshal([]byte(line), &entry) != nil {
						continue
					}
					if minRank >= 0 && levelRank(entry.Level) < minRank {
						continue
					}
					if q != "" {
						attrsJSON, _ := json.Marshal(entry.Attrs)
						haystack := strings.ToLower(entry.Level + " " + entry.Msg + " " + string(attrsJSON))
						if !strings.Contains(haystack, q) {
							continue
						}
					}
					emit(entry)
					if rErr != nil {
						break
					}
				}
			}
			_ = f.Close()
		}
	}
}

// NewLogHandler returns a slog.Handler that writes redacted logs to agent.log
// and optionally mirrors human-readable text logs to mirror (e.g. os.Stdout).
func (s *ActivityStore) NewLogHandler(mirror io.Writer) slog.Handler {
	lvl := trace.ParseLogLevel(s.LoggingConfig().Level)
	var mirrorHandler slog.Handler
	if mirror != nil {
		mirrorHandler = slog.NewTextHandler(mirror, &slog.HandlerOptions{Level: lvl})
	}
	return &activityLogHandler{
		store:    s,
		minLevel: lvl,
		mirror:   mirrorHandler,
	}
}

type activityLogHandler struct {
	mirror   slog.Handler
	store    *ActivityStore
	attrs    []slog.Attr
	groups   []string
	minLevel slog.Level
}

func (h *activityLogHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.minLevel
}

func (h *activityLogHandler) sanitizeValue(key string, v slog.Value) any {
	v = v.Resolve()
	if redact.IsSensitiveKey(key) {
		return "[REDACTED]"
	}
	switch v.Kind() {
	case slog.KindString:
		return h.store.sanitizeString(v.String(), maxPreviewBytes)
	case slog.KindInt64:
		return v.Int64()
	case slog.KindUint64:
		return v.Uint64()
	case slog.KindFloat64:
		return v.Float64()
	case slog.KindBool:
		return v.Bool()
	case slog.KindDuration:
		return v.Duration().String()
	case slog.KindTime:
		return v.Time().UTC().Format(time.RFC3339Nano)
	case slog.KindGroup:
		m := make(map[string]any)
		for _, a := range v.Group() {
			m[a.Key] = h.sanitizeValue(a.Key, a.Value)
		}
		return m
	case slog.KindAny:
		if errVal, ok := v.Any().(error); ok && errVal != nil {
			return h.store.sanitizeString(errVal.Error(), maxPreviewBytes)
		}
		if h.store.redactor != nil {
			return h.store.redactor.RedactAny(v.Any())
		}
		return v.Any()
	default:
		return h.store.sanitizeString(v.String(), maxPreviewBytes)
	}
}

func (h *activityLogHandler) sanitizeMirrorAttr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	if redact.IsSensitiveKey(a.Key) {
		return slog.String(a.Key, "[REDACTED]")
	}
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, h.store.sanitizeString(v.String(), maxPreviewBytes))
	case slog.KindGroup:
		groupAttrs := v.Group()
		safeGroup := make([]slog.Attr, len(groupAttrs))
		for i, ga := range groupAttrs {
			safeGroup[i] = h.sanitizeMirrorAttr(ga)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(safeGroup...)}
	case slog.KindAny:
		if errVal, ok := v.Any().(error); ok && errVal != nil {
			return slog.String(a.Key, h.store.sanitizeString(errVal.Error(), maxPreviewBytes))
		}
		if h.store.redactor != nil {
			return slog.Any(a.Key, h.store.redactor.RedactAny(v.Any()))
		}
		return slog.Attr{Key: a.Key, Value: v}
	default:
		return slog.Attr{Key: a.Key, Value: v}
	}
}

func (h *activityLogHandler) Handle(ctx context.Context, rec slog.Record) error {
	attrs := make(map[string]any)
	ctxAttrs := make([]slog.Attr, 0, 6)
	if sid := trace.SessionFromContext(ctx); sid != "" {
		ctxAttrs = append(ctxAttrs, slog.String("session_id", sid))
	}
	if attr, ok := trace.AttributionFromContext(ctx); ok {
		if attr.ClientSessionID != "" {
			ctxAttrs = append(ctxAttrs, slog.String("client_session_id", attr.ClientSessionID))
		}
		if attr.ParentSessionID != "" {
			ctxAttrs = append(ctxAttrs, slog.String("parent_session_id", attr.ParentSessionID))
		}
		if attr.SubAgentID != "" {
			ctxAttrs = append(ctxAttrs, slog.String("sub_agent_id", attr.SubAgentID))
		}
		if attr.SubAgentRole != "" {
			ctxAttrs = append(ctxAttrs, slog.String("sub_agent_role", attr.SubAgentRole))
		}
		if attr.Source != "" {
			ctxAttrs = append(ctxAttrs, slog.String("attribution_source", string(attr.Source)))
		}
	}
	for _, a := range ctxAttrs {
		attrs[a.Key] = h.sanitizeValue(a.Key, a.Value)
	}
	apply := func(a slog.Attr) {
		target := attrs
		for _, g := range h.groups {
			sub, ok := target[g].(map[string]any)
			if !ok {
				sub = make(map[string]any)
				target[g] = sub
			}
			target = sub
		}
		target[a.Key] = h.sanitizeValue(a.Key, a.Value)
	}
	for _, a := range h.attrs {
		apply(a)
	}
	rec.Attrs(func(a slog.Attr) bool {
		apply(a)
		return true
	})
	if len(attrs) == 0 {
		attrs = nil
	}
	_ = h.store.appendLogEntry(LogEntry{
		Time:  rec.Time.UTC(),
		Level: rec.Level.String(),
		Msg:   rec.Message,
		Attrs: attrs,
	})
	if h.mirror != nil && h.mirror.Enabled(ctx, rec.Level) {
		// Redact mirrored record text/attrs too so stdout never leaks registered secrets.
		safe := slog.NewRecord(rec.Time, rec.Level, h.store.sanitizeString(rec.Message, maxFullPayloadBytes), rec.PC)
		seen := make(map[string]struct{}, len(ctxAttrs))
		rec.Attrs(func(a slog.Attr) bool {
			seen[a.Key] = struct{}{}
			return true
		})
		for _, a := range ctxAttrs {
			if _, override := seen[a.Key]; !override {
				safe.AddAttrs(h.sanitizeMirrorAttr(a))
			}
		}
		rec.Attrs(func(a slog.Attr) bool {
			safe.AddAttrs(h.sanitizeMirrorAttr(a))
			return true
		})
		_ = h.mirror.Handle(ctx, safe)
	}
	return nil
}

func (h *activityLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	merged := make([]slog.Attr, 0, len(h.attrs)+len(attrs))
	merged = append(merged, h.attrs...)
	merged = append(merged, attrs...)
	var m slog.Handler
	if h.mirror != nil {
		safeAttrs := make([]slog.Attr, len(attrs))
		for i, a := range attrs {
			safeAttrs[i] = h.sanitizeMirrorAttr(a)
		}
		m = h.mirror.WithAttrs(safeAttrs)
	}
	return &activityLogHandler{
		store:    h.store,
		minLevel: h.minLevel,
		mirror:   m,
		attrs:    merged,
		groups:   slices.Clone(h.groups),
	}
}

func (h *activityLogHandler) WithGroup(name string) slog.Handler {
	if strings.TrimSpace(name) == "" {
		return h
	}
	groups := make([]string, 0, len(h.groups)+1)
	groups = append(groups, h.groups...)
	groups = append(groups, name)
	var m slog.Handler
	if h.mirror != nil {
		m = h.mirror.WithGroup(name)
	}
	return &activityLogHandler{
		store:    h.store,
		minLevel: h.minLevel,
		mirror:   m,
		attrs:    slices.Clone(h.attrs),
		groups:   groups,
	}
}
