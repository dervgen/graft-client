package agent

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite" // Pure-Go CGO_ENABLED=0 SQLite driver.
)

//go:embed migrations/*.sql
var auditMigrationsFS embed.FS

const (
	auditDBFileName    = "agent.db"
	sqliteTimeFmt      = "2006-01-02T15:04:05.000000000Z"
	sqliteOpTimeout    = 8 * time.Second
	metaLegacyBackfill = "legacy_backfill_done"
	metaCleanShutdown  = "clean_shutdown"
	sqliteHeaderMagic  = "SQLite format 3\x00"
	sqliteHeaderBytes  = 100
)

var (
	errAuditStoreClosed = errors.New("agent: audit database closed")
	// ErrAuditDBCorrupted is returned when SQLite fails header validation or PRAGMA quick_check(1) and is quarantined.
	ErrAuditDBCorrupted = errors.New("agent: sqlite audit database corrupted and quarantined")
	// ErrAuditDBQuarantineFailed is returned when a corrupt SQLite database or its -wal/-shm sidecars
	// cannot be cleanly quarantined, so reopening dbPath would risk attaching orphaned WAL/SHM files.
	ErrAuditDBQuarantineFailed = errors.New("agent: failed to quarantine corrupt sqlite audit database")
	quarantineCorruptSQLiteFn  = quarantineCorruptSQLite
	auditQuickCheckCalls       atomic.Int64
	auditQuarantineSeq         atomic.Uint64
)

func looksLikeCorruptSQLiteErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not a database") ||
		strings.Contains(msg, "malformed") ||
		strings.Contains(msg, "corrupt") ||
		strings.Contains(msg, "file is encrypted")
}

func quarantineCorruptSQLite(dbPath string, now time.Time) error {
	seq := auditQuarantineSeq.Add(1)
	ts := fmt.Sprintf("%s.pid%d.%d", now.UTC().Format("20060102T150405.000000000Z"), os.Getpid(), seq)
	return quarantineCorruptSQLiteTo(dbPath, dbPath+".corrupt."+ts)
}

func quarantineCorruptSQLiteTo(dbPath, dst string) error {
	var errs []error
	if err := os.Rename(dbPath, dst); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("quarantine %s: %w", dbPath, err))
	}
	for _, suf := range []string{"-wal", "-shm"} {
		if err := os.Rename(dbPath+suf, dst+suf); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("quarantine %s%s: %w", dbPath, suf, err))
		}
	}
	return errors.Join(errs...)
}

// SessionRecord summarizes one local MCP/agent session tracked in SQLite.
type SessionRecord struct {
	StartedAt         time.Time `json:"started_at"`
	EndedAt           time.Time `json:"ended_at,omitzero"`
	LastActiveAt      time.Time `json:"last_active_at"`
	Mode              string    `json:"mode,omitempty"`
	SubAgentID        string    `json:"sub_agent_id,omitempty"`
	AttributionSource string    `json:"attribution_source,omitempty"`
	AgentID           string    `json:"agent_id,omitempty"`
	WorkspaceID       string    `json:"workspace_id,omitempty"`
	Repo              string    `json:"repo,omitempty"`
	Branch            string    `json:"branch,omitempty"`
	SessionID         string    `json:"session_id"`
	Status            string    `json:"status"`
	SubAgentRole      string    `json:"sub_agent_role,omitempty"`
	ParentSessionID   string    `json:"parent_session_id,omitempty"`
	ClientSessionID   string    `json:"client_session_id,omitempty"`
	LastError         string    `json:"last_error,omitempty"`
	CmdCount          int       `json:"cmd_count"`
	FileCount         int       `json:"file_count"`
	PRCount           int       `json:"pr_count"`
	OpCount           int       `json:"op_count"`
}

// CommandRunRecord captures one executed command (local bwrap / SSH / Colab) indexed in SQLite.
type CommandRunRecord struct {
	StartedAt     time.Time `json:"started_at"`
	FinishedAt    time.Time `json:"finished_at"`
	Cwd           string    `json:"cwd,omitempty"`
	SandboxTier   string    `json:"sandbox_tier,omitempty"`
	Repo          string    `json:"repo,omitempty"`
	Runner        string    `json:"runner,omitempty"`
	ArgvJSON      string    `json:"argv_json,omitempty"`
	ArgvPreview   string    `json:"argv_preview,omitempty"`
	ID            string    `json:"id"`
	OperationID   string    `json:"operation_id"`
	SessionID     string    `json:"session_id,omitempty"`
	StdoutPreview string    `json:"stdout_preview,omitempty"`
	WorkspaceID   string    `json:"workspace_id,omitempty"`
	Status        string    `json:"status"`
	DurationMS    int64     `json:"duration_ms,omitempty"`
	ExitCode      int       `json:"exit_code"`
}

// FileAccessRecord captures one normalized file read/write/edit/search/git access event.
type FileAccessRecord struct {
	CreatedAt   time.Time `json:"created_at"`
	OperationID string    `json:"operation_id"`
	SessionID   string    `json:"session_id,omitempty"`
	WorkspaceID string    `json:"workspace_id,omitempty"`
	Repo        string    `json:"repo,omitempty"`
	Path        string    `json:"path"`
	AccessKind  string    `json:"access_kind"`
	ID          int64     `json:"id"`
}

// PullRequestRecord captures one PR submission, update, or merge performed via the local agent.
type PullRequestRecord struct {
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	Branch      string    `json:"branch,omitempty"`
	WorkspaceID string    `json:"workspace_id,omitempty"`
	Repo        string    `json:"repo,omitempty"`
	Provider    string    `json:"provider"`
	ID          string    `json:"id"`
	BaseBranch  string    `json:"base_branch,omitempty"`
	PRURL       string    `json:"pr_url,omitempty"`
	Title       string    `json:"title,omitempty"`
	HeadSHA     string    `json:"head_sha,omitempty"`
	Status      string    `json:"status"`
	SessionID   string    `json:"session_id,omitempty"`
	OperationID string    `json:"operation_id,omitempty"`
	PRNumber    int       `json:"pr_number,omitempty"`
}

// SessionFilter filters persisted SessionRecord queries.
type SessionFilter struct {
	WorkspaceID       string
	Repo              string
	Status            string
	ClientSessionID   string
	ParentSessionID   string
	SubAgentID        string
	SubAgentRole      string
	AttributionSource string
	Limit             int
}

// CommandFilter filters persisted CommandRunRecord queries.
type CommandFilter struct {
	SessionID   string
	WorkspaceID string
	Status      string
	Query       string
	Limit       int
}

// FileAccessFilter filters persisted FileAccessRecord queries.
type FileAccessFilter struct {
	SessionID   string
	WorkspaceID string
	Path        string
	AccessKind  string
	Limit       int
}

// PRFilter filters persisted PullRequestRecord queries.
type PRFilter struct {
	SessionID   string
	WorkspaceID string
	Repo        string
	Status      string
	Limit       int
}

// PullRequestMeta carries structured PR details parsed from tool output before preview truncation.
type PullRequestMeta struct {
	Provider   string
	Repo       string
	Branch     string
	BaseBranch string
	PRURL      string
	Title      string
	HeadSHA    string
	Status     string
	PRNumber   int
}

func formatSQLiteTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(sqliteTimeFmt)
}

func parseSQLiteTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(sqliteTimeFmt, s); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func buildSQLiteDSN(dbPath string) string {
	uriPath := filepath.ToSlash(dbPath)
	// Windows drive-letter paths need forward slashes and a leading slash for RFC 3986 file:///C:/... URIs.
	if len(uriPath) >= 2 && ((uriPath[0] >= 'A' && uriPath[0] <= 'Z') || (uriPath[0] >= 'a' && uriPath[0] <= 'z')) && uriPath[1] == ':' && !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + strings.ReplaceAll(uriPath, `\`, "/")
	}
	u := url.URL{
		Scheme: "file",
		Path:   uriPath,
		RawQuery: strings.Join([]string{
			"_pragma=auto_vacuum(INCREMENTAL)",
			"_pragma=journal_mode(WAL)",
			"_pragma=busy_timeout(5000)",
			"_pragma=foreign_keys(ON)",
			"_pragma=synchronous(NORMAL)",
			"_pragma=temp_store(MEMORY)",
			"_pragma=secure_delete(ON)",
			"_pragma=journal_size_limit(16777216)",
			"_pragma=wal_autocheckpoint(1000)",
		}, "&"),
	}
	return u.String()
}

func tightenSQLitePermissions(dbPath string) {
	if runtime.GOOS == "windows" {
		return
	}
	dir := filepath.Dir(dbPath)
	if err := os.Chmod(dir, 0o700); err != nil && !errors.Is(err, os.ErrNotExist) { //nolint:gosec // directory requires rwx (0700)
		slog.Warn("agent: failed to chmod sqlite dir", "dir", dir, "error", err)
	}
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if err := os.Chmod(p, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Warn("agent: failed to chmod sqlite file", "path", p, "error", err)
		}
	}
}

const (
	sqlitePingTimeout          = 10 * time.Second
	sqliteQuickCheckTimeout    = 45 * time.Second
	sqliteMigrateTimeout       = 15 * time.Second
	sqliteWALCheckpointTimeout = 5 * time.Second
	sqliteCloseTimeout         = 2 * time.Second
	sqliteVacuumTimeout        = 60 * time.Second
)

type auditSQLiteOpenOptions struct {
	checkDirtyShutdown bool
	forceQuickCheck    bool
}

// validateAuditSQLiteHeader performs a bounded O(1) validation of the SQLite 3 file header
// (magic bytes, valid power-of-two page size, page-aligned file size, and non-truncated page count).
// A non-existent or empty file is considered valid (fresh database creation).
func validateAuditSQLiteHeader(dbPath string) (corrupt bool, err error) {
	fi, statErr := os.Stat(dbPath)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return false, nil
		}
		return false, statErr
	}
	fileSize := fi.Size()
	if fileSize == 0 {
		return false, nil
	}
	if fileSize < sqliteHeaderBytes {
		return true, fmt.Errorf("truncated sqlite header (%d bytes < %d)", fileSize, sqliteHeaderBytes)
	}
	f, openErr := os.Open(dbPath) //nolint:gosec // dbPath is the agent's local audit SQLite path under DataDir/logs
	if openErr != nil {
		return false, openErr
	}
	var hdr [sqliteHeaderBytes]byte
	_, readErr := io.ReadFull(f, hdr[:])
	_ = f.Close()
	if readErr != nil {
		return true, fmt.Errorf("read sqlite header: %w", readErr)
	}
	if string(hdr[:len(sqliteHeaderMagic)]) != sqliteHeaderMagic {
		return true, errors.New("invalid sqlite header magic")
	}
	rawPageSize := int(binary.BigEndian.Uint16(hdr[16:18]))
	pageSize := rawPageSize
	if rawPageSize == 1 {
		pageSize = 65536
	}
	if pageSize < 512 || pageSize > 65536 || (pageSize&(pageSize-1)) != 0 {
		return true, fmt.Errorf("invalid sqlite page size %d", rawPageSize)
	}
	if fileSize%int64(pageSize) != 0 {
		return true, fmt.Errorf("sqlite file size %d not aligned to page size %d", fileSize, pageSize)
	}
	dbPages := binary.BigEndian.Uint32(hdr[28:32])
	if dbPages > 0 && int64(dbPages)*int64(pageSize) > fileSize {
		return true, fmt.Errorf("truncated sqlite database: header pages=%d page_size=%d file_size=%d", dbPages, pageSize, fileSize)
	}
	return false, nil
}

func runAuditSQLiteQuickCheck(ctx context.Context, db *sql.DB, dbPath string) error {
	auditQuickCheckCalls.Add(1)
	var qc string
	err := db.QueryRowContext(ctx, "PRAGMA quick_check(1)").Scan(&qc)
	if err != nil {
		if looksLikeCorruptSQLiteErr(err) {
			return fmt.Errorf("%w: quick_check=%q: %w", ErrAuditDBCorrupted, qc, err)
		}
		return fmt.Errorf("agent: quick_check sqlite %q: %w", dbPath, err)
	}
	if !strings.EqualFold(strings.TrimSpace(qc), "ok") {
		return fmt.Errorf("%w: quick_check=%q", ErrAuditDBCorrupted, qc)
	}
	return nil
}

func hasResidualSQLiteFiles(dbPath string) bool {
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if _, err := os.Stat(p); err == nil || !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

func quarantineAndWrapCorrupt(dbPath string, err error) error {
	if qErr := quarantineCorruptSQLiteFn(dbPath, time.Now().UTC()); qErr != nil {
		slog.Warn("agent: failed to quarantine corrupt sqlite db", "path", dbPath, "error", qErr)
		return fmt.Errorf("%w: %w (cause: %w)", ErrAuditDBQuarantineFailed, qErr, err)
	}
	if hasResidualSQLiteFiles(dbPath) {
		slog.Warn("agent: corrupt sqlite db files still present after quarantine", "path", dbPath)
		return fmt.Errorf("%w: residual sqlite files remain at %q (cause: %w)", ErrAuditDBQuarantineFailed, dbPath, err)
	}
	if errors.Is(err, ErrAuditDBCorrupted) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrAuditDBCorrupted, err)
}

func openAuditSQLite(dbPath string) (*sql.DB, error) {
	return openAuditSQLiteWithOptions(dbPath, auditSQLiteOpenOptions{})
}

func openAuditSQLiteForActivity(dbPath string) (*sql.DB, error) {
	return openAuditSQLiteWithOptions(dbPath, auditSQLiteOpenOptions{checkDirtyShutdown: true})
}

func openAuditSQLiteForActivityWithOwnership(dbPath string, manageCleanShutdown bool) (*sql.DB, error) {
	return openAuditSQLiteWithOptions(dbPath, auditSQLiteOpenOptions{checkDirtyShutdown: manageCleanShutdown})
}

func openAuditSQLiteWithOptions(dbPath string, opts auditSQLiteOpenOptions) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("agent: mkdir sqlite dir: %w", err)
	}
	if corrupt, hErr := validateAuditSQLiteHeader(dbPath); hErr != nil {
		if corrupt {
			return nil, quarantineAndWrapCorrupt(dbPath, hErr)
		}
		return nil, fmt.Errorf("agent: stat/read sqlite header %q: %w", dbPath, hErr)
	}

	dsn := buildSQLiteDSN(dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("agent: open sqlite %q: %w", dbPath, err)
	}
	// Single connection serializes in-process writes cleanly without SQLITE_BUSY storms.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pingCtx, pingCancel := context.WithTimeout(context.Background(), sqlitePingTimeout)
	err = db.PingContext(pingCtx)
	pingCancel()
	if err != nil {
		_ = db.Close()
		if looksLikeCorruptSQLiteErr(err) {
			return nil, quarantineAndWrapCorrupt(dbPath, err)
		}
		return nil, fmt.Errorf("agent: ping sqlite %q: %w", dbPath, err)
	}

	// O(1) schema_version probe validates page 1 metadata without full B-tree scanning.
	svCtx, svCancel := context.WithTimeout(context.Background(), sqlitePingTimeout)
	var schemaVer int
	err = db.QueryRowContext(svCtx, "PRAGMA schema_version").Scan(&schemaVer)
	svCancel()
	if err != nil {
		_ = db.Close()
		if looksLikeCorruptSQLiteErr(err) {
			return nil, quarantineAndWrapCorrupt(dbPath, err)
		}
		return nil, fmt.Errorf("agent: probe sqlite schema_version %q: %w", dbPath, err)
	}

	migCtx, migCancel := context.WithTimeout(context.Background(), sqliteMigrateTimeout)
	err = migrateAuditSQLite(migCtx, db)
	migCancel()
	if err != nil {
		_ = db.Close()
		if looksLikeCorruptSQLiteErr(err) {
			return nil, quarantineAndWrapCorrupt(dbPath, err)
		}
		return nil, err
	}

	// Bounded non-blocking WAL passive checkpoint keeps startup O(1) and WAL bounded.
	walCtx, walCancel := context.WithTimeout(context.Background(), sqliteWALCheckpointTimeout)
	var busy, logPages, checkpointed int
	walErr := db.QueryRowContext(walCtx, "PRAGMA wal_checkpoint(PASSIVE)").Scan(&busy, &logPages, &checkpointed)
	walCancel()
	if walErr != nil {
		if looksLikeCorruptSQLiteErr(walErr) {
			_ = db.Close()
			return nil, quarantineAndWrapCorrupt(dbPath, walErr)
		}
		slog.Warn("agent: startup wal_checkpoint(PASSIVE) skipped", "path", dbPath, "error", walErr)
	}

	needQuickCheck := opts.forceQuickCheck
	if !needQuickCheck && opts.checkDirtyShutdown {
		metaCtx, metaCancel := context.WithTimeout(context.Background(), sqlitePingTimeout)
		var cleanVal string
		mErr := db.QueryRowContext(metaCtx, "SELECT value FROM audit_meta WHERE key = ?", metaCleanShutdown).Scan(&cleanVal)
		metaCancel()
		if mErr != nil && !errors.Is(mErr, sql.ErrNoRows) {
			if looksLikeCorruptSQLiteErr(mErr) {
				_ = db.Close()
				return nil, quarantineAndWrapCorrupt(dbPath, mErr)
			}
			slog.Warn("agent: failed to read clean_shutdown marker", "path", dbPath, "error", mErr)
		} else if mErr == nil && cleanVal == "0" {
			needQuickCheck = true
		}
	}

	if needQuickCheck {
		qcCtx, qcCancel := context.WithTimeout(context.Background(), sqliteQuickCheckTimeout)
		qcErr := runAuditSQLiteQuickCheck(qcCtx, db, dbPath)
		qcCancel()
		if qcErr != nil {
			if errors.Is(qcErr, ErrAuditDBCorrupted) {
				_ = db.Close()
				return nil, quarantineAndWrapCorrupt(dbPath, qcErr)
			}
			if opts.forceQuickCheck {
				_ = db.Close()
				return nil, qcErr
			}
			// On dirty-shutdown recovery, never trap the supervisor in a startup timeout crash loop;
			// surface a warning and allow background async pruning to shrink the audit DB.
			slog.Warn("agent: dirty-shutdown quick_check incomplete; continuing startup", "path", dbPath, "error", qcErr)
		}
	}

	if opts.checkDirtyShutdown {
		dirtyCtx, dirtyCancel := context.WithTimeout(context.Background(), sqlitePingTimeout)
		_, dErr := db.ExecContext(dirtyCtx, "INSERT OR REPLACE INTO audit_meta (key, value) VALUES (?, '0')", metaCleanShutdown)
		dirtyCancel()
		if dErr != nil {
			if looksLikeCorruptSQLiteErr(dErr) {
				_ = db.Close()
				return nil, quarantineAndWrapCorrupt(dbPath, dErr)
			}
			slog.Warn("agent: failed to set dirty shutdown marker", "path", dbPath, "error", dErr)
		}
	}

	tightenSQLitePermissions(dbPath)
	return db, nil
}

// MeasureAuditDBBytes returns the combined on-disk byte size of dbPath and its
// SQLite WAL/SHM sidecar files (returns 0 when the file does not exist).
func MeasureAuditDBBytes(dbPath string) int64 {
	p := strings.TrimSpace(dbPath)
	if p == "" {
		return 0
	}
	var total int64
	for _, path := range []string{p, p + "-wal", p + "-shm"} {
		if info, err := os.Stat(path); err == nil && !info.IsDir() && info.Size() > 0 {
			total += info.Size()
		}
	}
	return total
}

// VerifyAuditSQLiteIntegrity performs an explicit bounded full integrity check (header validation
// + PRAGMA quick_check(1)) on dbPath, intended for `graft-agent doctor` and diagnostics.
// If corruption is detected, dbPath is quarantined and ErrAuditDBCorrupted is returned.
func VerifyAuditSQLiteIntegrity(ctx context.Context, dbPath string) error {
	if _, err := os.Stat(dbPath); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if corrupt, hErr := validateAuditSQLiteHeader(dbPath); hErr != nil {
		if corrupt {
			return quarantineAndWrapCorrupt(dbPath, hErr)
		}
		return fmt.Errorf("agent: stat/read sqlite header %q: %w", dbPath, hErr)
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), sqliteQuickCheckTimeout)
		defer cancel()
	}
	db, err := sql.Open("sqlite", buildSQLiteDSN(dbPath))
	if err != nil {
		return fmt.Errorf("agent: open sqlite %q: %w", dbPath, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	defer func() { _ = db.Close() }()

	if err := db.PingContext(ctx); err != nil {
		if looksLikeCorruptSQLiteErr(err) {
			_ = db.Close()
			return quarantineAndWrapCorrupt(dbPath, err)
		}
		return fmt.Errorf("agent: ping sqlite %q: %w", dbPath, err)
	}
	if err := runAuditSQLiteQuickCheck(ctx, db, dbPath); err != nil {
		if errors.Is(err, ErrAuditDBCorrupted) {
			_ = db.Close()
			return quarantineAndWrapCorrupt(dbPath, err)
		}
		return err
	}
	return nil
}

type sqliteMigration struct {
	name     string
	sql      string
	checksum string
	version  int
}

func sqlMigrationChecksum(raw string) string {
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

func loadAuditMigrations() ([]sqliteMigration, error) {
	return parseAuditMigrationsFS(auditMigrationsFS)
}

func parseAuditMigrationsFS(fsys fs.FS) ([]sqliteMigration, error) {
	entries, err := fs.ReadDir(fsys, "migrations")
	if err != nil {
		return nil, fmt.Errorf("agent: read sqlite migrations: %w", err)
	}
	out := make([]sqliteMigration, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		prefix, _, ok := strings.Cut(entry.Name(), "_")
		if !ok {
			return nil, fmt.Errorf("agent: invalid sqlite migration name %q", entry.Name())
		}
		ver, err := strconv.Atoi(prefix)
		if err != nil || ver <= 0 {
			return nil, fmt.Errorf("agent: invalid sqlite migration version %q", entry.Name())
		}
		raw, err := fs.ReadFile(fsys, "migrations/"+entry.Name())
		if err != nil {
			return nil, fmt.Errorf("agent: read sqlite migration %q: %w", entry.Name(), err)
		}
		sqlText := string(raw)
		out = append(out, sqliteMigration{
			version:  ver,
			name:     entry.Name(),
			sql:      sqlText,
			checksum: sqlMigrationChecksum(sqlText),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	for i := 1; i < len(out); i++ {
		if out[i].version == out[i-1].version {
			return nil, fmt.Errorf("agent: duplicate sqlite migration version %d (%s, %s)", out[i].version, out[i-1].name, out[i].name)
		}
	}
	return out, nil
}

func ensureSQLiteMigrationChecksumColumn(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, "PRAGMA table_info(schema_migrations)")
	if err != nil {
		return fmt.Errorf("agent: inspect schema_migrations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	hasChecksum := false
	for rows.Next() {
		var (
			cid        int
			name, ctyp string
			notNull    int
			dfltValue  sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &ctyp, &notNull, &dfltValue, &pk); err != nil {
			return fmt.Errorf("agent: scan schema_migrations info: %w", err)
		}
		if name == "checksum" {
			hasChecksum = true
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("agent: iterate schema_migrations info: %w", err)
	}
	if !hasChecksum {
		if _, err := db.ExecContext(ctx, "ALTER TABLE schema_migrations ADD COLUMN checksum TEXT NOT NULL DEFAULT ''"); err != nil {
			return fmt.Errorf("agent: add schema_migrations checksum column: %w", err)
		}
	}
	return nil
}

func migrateAuditSQLite(ctx context.Context, db *sql.DB) error {
	migs, err := loadAuditMigrations()
	if err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    applied_at TEXT NOT NULL,
    checksum   TEXT NOT NULL DEFAULT ''
)`); err != nil {
		return fmt.Errorf("agent: create schema_migrations: %w", err)
	}
	if err := ensureSQLiteMigrationChecksumColumn(ctx, db); err != nil {
		return err
	}
	applied := make(map[int]string)
	if err := func() error {
		rows, err := db.QueryContext(ctx, "SELECT version, checksum FROM schema_migrations")
		if err != nil {
			return fmt.Errorf("agent: query schema_migrations: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var v int
			var cs string
			if err := rows.Scan(&v, &cs); err != nil {
				return err
			}
			applied[v] = cs
		}
		return rows.Err()
	}(); err != nil {
		return err
	}

	nowStr := formatSQLiteTime(time.Now().UTC())
	for _, m := range migs {
		if storedCS, exists := applied[m.version]; exists {
			if storedCS == "" {
				if _, err := db.ExecContext(ctx,
					"UPDATE schema_migrations SET checksum = ? WHERE version = ? AND checksum = ''",
					m.checksum, m.version,
				); err != nil {
					return fmt.Errorf("agent: backfill sqlite migration checksum %s: %w", m.name, err)
				}
			} else if storedCS != m.checksum {
				return fmt.Errorf("agent: sqlite migration %s checksum mismatch (stored=%s, embedded=%s)", m.name, storedCS, m.checksum)
			}
			continue
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("agent: begin sqlite migration %s: %w", m.name, err)
		}
		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("agent: apply sqlite migration %s: %w", m.name, err)
		}
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO schema_migrations (version, name, applied_at, checksum) VALUES (?, ?, ?, ?)",
			m.version, m.name, nowStr, m.checksum,
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("agent: record sqlite migration %s: %w", m.name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("agent: commit sqlite migration %s: %w", m.name, err)
		}
	}
	return nil
}

// DBPath returns the SQLite audit database path.
func (s *ActivityStore) DBPath() string {
	if s == nil {
		return ""
	}
	return s.dbPath
}

// DB returns the shared SQLite *sql.DB pool owned by this ActivityStore (or nil if closed/unavailable).
// Callers sharing this handle (for example SQLiteCloudLeaseStore or IncidentStore) must not close it.
func (s *ActivityStore) DB() *sql.DB {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil
	}
	return s.db
}

// Close closes the underlying SQLite audit database connection after draining async pruning
// and persisting the clean_shutdown marker so subsequent cold starts stay O(1).
func (s *ActivityStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.closed = true
	cancelPrune := s.pruneCancel
	s.mu.Unlock()
	if cancelPrune != nil {
		cancelPrune()
	}
	s.pruneWG.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	if s.manageCleanShutdown {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), sqliteCloseTimeout)
		_, _ = s.db.ExecContext(closeCtx, "INSERT OR REPLACE INTO audit_meta (key, value) VALUES (?, '1')", metaCleanShutdown)
		var busy, logPages, checkpointed int
		_ = s.db.QueryRowContext(closeCtx, "PRAGMA wal_checkpoint(PASSIVE)").Scan(&busy, &logPages, &checkpointed)
		closeCancel()
	}
	err := s.db.Close()
	s.db = nil
	return err
}
