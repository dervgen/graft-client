package agent

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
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
)

var errAuditStoreClosed = errors.New("agent: audit database closed")

// ErrAuditDBCorrupted is returned when SQLite fails PRAGMA quick_check(1) and is quarantined.
var ErrAuditDBCorrupted = errors.New("agent: sqlite audit database corrupted and quarantined")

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
	ts := now.UTC().Format("20060102T150405Z")
	dst := dbPath + ".corrupt." + ts
	if err := os.Rename(dbPath, dst); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, suf := range []string{"-wal", "-shm"} {
		_ = os.Rename(dbPath+suf, dst+suf)
	}
	return nil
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
			"_pragma=journal_mode(WAL)",
			"_pragma=busy_timeout(5000)",
			"_pragma=foreign_keys(ON)",
			"_pragma=synchronous(NORMAL)",
			"_pragma=temp_store(MEMORY)",
			"_pragma=secure_delete(ON)",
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
	sqlitePingTimeout       = 10 * time.Second
	sqliteQuickCheckTimeout = 45 * time.Second
	sqliteMigrateTimeout    = 15 * time.Second
)

func openAuditSQLite(dbPath string) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("agent: mkdir sqlite dir: %w", err)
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
			if qErr := quarantineCorruptSQLite(dbPath, time.Now().UTC()); qErr != nil {
				slog.Warn("agent: failed to quarantine corrupt sqlite db", "path", dbPath, "error", qErr)
			}
			return nil, fmt.Errorf("%w: %w", ErrAuditDBCorrupted, err)
		}
		return nil, fmt.Errorf("agent: ping sqlite %q: %w", dbPath, err)
	}
	// Give PRAGMA quick_check(1) its own generous timeout independent of PingContext so
	// post-restart WAL recovery or busy_timeout waits on larger agent.db files do not
	// prematurely crash worker startup.
	qcCtx, qcCancel := context.WithTimeout(context.Background(), sqliteQuickCheckTimeout)
	var qc string
	err = db.QueryRowContext(qcCtx, "PRAGMA quick_check(1)").Scan(&qc)
	qcCancel()
	if err != nil {
		_ = db.Close()
		if looksLikeCorruptSQLiteErr(err) {
			if qErr := quarantineCorruptSQLite(dbPath, time.Now().UTC()); qErr != nil {
				slog.Warn("agent: failed to quarantine corrupt sqlite db", "path", dbPath, "error", qErr)
			}
			return nil, fmt.Errorf("%w: quick_check=%q: %w", ErrAuditDBCorrupted, qc, err)
		}
		return nil, fmt.Errorf("agent: quick_check sqlite %q: %w", dbPath, err)
	} else if !strings.EqualFold(strings.TrimSpace(qc), "ok") {
		_ = db.Close()
		if qErr := quarantineCorruptSQLite(dbPath, time.Now().UTC()); qErr != nil {
			slog.Warn("agent: failed to quarantine corrupt sqlite db", "path", dbPath, "error", qErr)
		}
		return nil, fmt.Errorf("%w: quick_check=%q", ErrAuditDBCorrupted, qc)
	}
	migCtx, migCancel := context.WithTimeout(context.Background(), sqliteMigrateTimeout)
	defer migCancel()
	if err := migrateAuditSQLite(migCtx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	tightenSQLitePermissions(dbPath)
	return db, nil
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

// Close closes the underlying SQLite audit database connection after draining async pruning.
func (s *ActivityStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.pruneWG.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}
