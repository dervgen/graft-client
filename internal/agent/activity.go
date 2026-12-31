package agent

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
