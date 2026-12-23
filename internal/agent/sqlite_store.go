package agent

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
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
	"unicode/utf8"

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

func quarantineCorruptSQLite(dbPath string, now time.Time) (string, error) {
	ts := now.UTC().Format("20060102T150405Z")
	dst := dbPath + ".corrupt." + ts
	if err := os.Rename(dbPath, dst); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	for _, suf := range []string{"-wal", "-shm"} {
		_ = os.Rename(dbPath+suf, dst+suf)
	}
	return dst, nil
}

// SessionRecord summarizes one local MCP/agent session tracked in SQLite.
type SessionRecord struct {
	SessionID         string    `json:"session_id"`
	ClientSessionID   string    `json:"client_session_id,omitempty"`
	ParentSessionID   string    `json:"parent_session_id,omitempty"`
	SubAgentID        string    `json:"sub_agent_id,omitempty"`
	SubAgentRole      string    `json:"sub_agent_role,omitempty"`
	AttributionSource string    `json:"attribution_source,omitempty"`
	AgentID           string    `json:"agent_id,omitempty"`
	WorkspaceID       string    `json:"workspace_id,omitempty"`
	Repo              string    `json:"repo,omitempty"`
	Branch            string    `json:"branch,omitempty"`
	Mode              string    `json:"mode,omitempty"`
	Status            string    `json:"status"`
	StartedAt         time.Time `json:"started_at"`
	LastActiveAt      time.Time `json:"last_active_at"`
	EndedAt           time.Time `json:"ended_at,omitzero"`
	OpCount           int       `json:"op_count"`
	CmdCount          int       `json:"cmd_count"`
	FileCount         int       `json:"file_count"`
	PRCount           int       `json:"pr_count"`
	LastError         string    `json:"last_error,omitempty"`
}

// CommandRunRecord captures one executed command (local bwrap / SSH / Colab) indexed in SQLite.
type CommandRunRecord struct {
	ID            string    `json:"id"`
	OperationID   string    `json:"operation_id"`
	SessionID     string    `json:"session_id,omitempty"`
	WorkspaceID   string    `json:"workspace_id,omitempty"`
	Repo          string    `json:"repo,omitempty"`
	Runner        string    `json:"runner,omitempty"`
	ArgvJSON      string    `json:"argv_json,omitempty"`
	ArgvPreview   string    `json:"argv_preview,omitempty"`
	Cwd           string    `json:"cwd,omitempty"`
	ExitCode      int       `json:"exit_code"`
	DurationMS    int64     `json:"duration_ms,omitempty"`
	StdoutPreview string    `json:"stdout_preview,omitempty"`
	SandboxTier   string    `json:"sandbox_tier,omitempty"`
	Status        string    `json:"status"`
	StartedAt     time.Time `json:"started_at"`
	FinishedAt    time.Time `json:"finished_at"`
}

// FileAccessRecord captures one normalized file read/write/edit/search/git access event.
type FileAccessRecord struct {
	ID          int64     `json:"id"`
	OperationID string    `json:"operation_id"`
	SessionID   string    `json:"session_id,omitempty"`
	WorkspaceID string    `json:"workspace_id,omitempty"`
	Repo        string    `json:"repo,omitempty"`
	Path        string    `json:"path"`
	AccessKind  string    `json:"access_kind"`
	CreatedAt   time.Time `json:"created_at"`
}

// PullRequestRecord captures one PR submission, update, or merge performed via the local agent.
type PullRequestRecord struct {
	ID          string    `json:"id"`
	OperationID string    `json:"operation_id,omitempty"`
	SessionID   string    `json:"session_id,omitempty"`
	WorkspaceID string    `json:"workspace_id,omitempty"`
	Repo        string    `json:"repo,omitempty"`
	Provider    string    `json:"provider"`
	Branch      string    `json:"branch,omitempty"`
	BaseBranch  string    `json:"base_branch,omitempty"`
	PRNumber    int       `json:"pr_number,omitempty"`
	PRURL       string    `json:"pr_url,omitempty"`
	Title       string    `json:"title,omitempty"`
	HeadSHA     string    `json:"head_sha,omitempty"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// SessionFilter filters persisted SessionRecord queries.
type SessionFilter struct {
	Limit             int
	WorkspaceID       string
	Repo              string
	Status            string
	ClientSessionID   string
	ParentSessionID   string
	SubAgentID        string
	SubAgentRole      string
	AttributionSource string
}

// CommandFilter filters persisted CommandRunRecord queries.
type CommandFilter struct {
	Limit       int
	SessionID   string
	WorkspaceID string
	Status      string
	Query       string
}

// FileAccessFilter filters persisted FileAccessRecord queries.
type FileAccessFilter struct {
	Limit       int
	SessionID   string
	WorkspaceID string
	Path        string
	AccessKind  string
}

// PRFilter filters persisted PullRequestRecord queries.
type PRFilter struct {
	Limit       int
	SessionID   string
	WorkspaceID string
	Repo        string
	Status      string
}

// PullRequestMeta carries structured PR details parsed from tool output before preview truncation.
type PullRequestMeta struct {
	Provider   string
	Repo       string
	Branch     string
	BaseBranch string
	PRNumber   int
	PRURL      string
	Title      string
	HeadSHA    string
	Status     string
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
	if err := os.Chmod(dir, 0o700); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("agent: failed to chmod sqlite dir", "dir", dir, "error", err)
	}
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if err := os.Chmod(p, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Warn("agent: failed to chmod sqlite file", "path", p, "error", err)
		}
	}
}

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

	pingCtx, pingCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer pingCancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		if looksLikeCorruptSQLiteErr(err) {
			if _, qErr := quarantineCorruptSQLite(dbPath, time.Now().UTC()); qErr != nil {
				slog.Warn("agent: failed to quarantine corrupt sqlite db", "path", dbPath, "error", qErr)
			}
			return nil, fmt.Errorf("%w: %w", ErrAuditDBCorrupted, err)
		}
		return nil, fmt.Errorf("agent: ping sqlite %q: %w", dbPath, err)
	}
	var qc string
	if err := db.QueryRowContext(pingCtx, "PRAGMA quick_check(1)").Scan(&qc); err != nil {
		_ = db.Close()
		if looksLikeCorruptSQLiteErr(err) {
			if _, qErr := quarantineCorruptSQLite(dbPath, time.Now().UTC()); qErr != nil {
				slog.Warn("agent: failed to quarantine corrupt sqlite db", "path", dbPath, "error", qErr)
			}
			return nil, fmt.Errorf("%w: quick_check=%q: %w", ErrAuditDBCorrupted, qc, err)
		}
		return nil, fmt.Errorf("agent: quick_check sqlite %q: %w", dbPath, err)
	} else if !strings.EqualFold(strings.TrimSpace(qc), "ok") {
		_ = db.Close()
		if _, qErr := quarantineCorruptSQLite(dbPath, time.Now().UTC()); qErr != nil {
			slog.Warn("agent: failed to quarantine corrupt sqlite db", "path", dbPath, "error", qErr)
		}
		return nil, fmt.Errorf("%w: quick_check=%q", ErrAuditDBCorrupted, qc)
	}
	migCtx, migCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer migCancel()
	if err := migrateAuditSQLite(migCtx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	tightenSQLitePermissions(dbPath)
	return db, nil
}

type sqliteMigration struct {
	version  int
	name     string
	sql      string
	checksum string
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
	rows, err := db.QueryContext(ctx, "SELECT version, checksum FROM schema_migrations")
	if err != nil {
		return fmt.Errorf("agent: query schema_migrations: %w", err)
	}
	applied := make(map[int]string)
	for rows.Next() {
		var v int
		var cs string
		if err := rows.Scan(&v, &cs); err != nil {
			_ = rows.Close()
			return err
		}
		applied[v] = cs
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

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

func classifyFileAccessKind(tool, action string) string {
	t := strings.ToLower(strings.TrimSpace(tool))
	a := strings.ToLower(strings.TrimSpace(action))
	switch t {
	case "read_file":
		return "read"
	case "search_text":
		return "search"
	case "git_inspect":
		return "git"
	case "edit_file":
		switch a {
		case "delete", "remove":
			return "delete"
		case "move", "rename":
			return "move"
		case "create", "write":
			return "write"
		default:
			return "edit"
		}
	default:
		if strings.Contains(a, "write") || strings.Contains(a, "edit") {
			return "edit"
		}
		if strings.Contains(a, "delete") {
			return "delete"
		}
		return "read"
	}
}

func isCommandTool(tool string) bool {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "run_tests", "run_check", "format_code", "build_project",
		"run_recipe", "manage_deps", "run_custom",
		"ssh_run_task", "colab_run_task",
		"run_command", "ssh_exec", "colab_exec":
		return true
	default:
		return false
	}
}

func commandRunnerFor(tool, sandboxTier string) string {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "ssh_exec", "ssh_run_task":
		return "ssh"
	case "colab_exec", "colab_run_task":
		return "colab"
	default:
		if sandboxTier != "" {
			return sandboxTier
		}
		return "local"
	}
}

func isCommandAction(tool, action string) bool {
	if !isCommandTool(tool) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "status", "kill":
		return false
	default:
		return true
	}
}

func truncateArgvElement(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + "...[truncated]"
}

func extractCommandArgs(rawArgs string, sanitize func(string, int) string) (argvJSON, cwd string) {
	if strings.TrimSpace(rawArgs) == "" {
		return "[]", ""
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(rawArgs), &obj); err != nil {
		return "[]", ""
	}
	argvJSON = "[]"
	if rawArgv, ok := obj["argv"].([]any); ok {
		parts := make([]string, 0, min(len(rawArgv), 64))
		totalBytes := 0
		for _, item := range rawArgv {
			if len(parts) >= 64 || totalBytes >= maxPreviewBytes {
				break
			}
			str, ok := item.(string)
			if !ok {
				continue
			}
			if sanitize != nil {
				str = sanitize(str, 512)
			} else {
				str = truncateArgvElement(str, 512)
			}
			parts = append(parts, str)
			totalBytes += len(str)
		}
		if b, err := json.Marshal(parts); err == nil {
			argvJSON = string(b)
		}
	}
	if rawCwd, ok := obj["cwd"].(string); ok {
		if sanitize != nil {
			cwd = sanitize(rawCwd, 512)
		} else {
			cwd = truncateArgvElement(rawCwd, 512)
		}
	}
	return argvJSON, cwd
}

func extractPullRequestMeta(tool, fallbackRepo, rawArgs, rawResult string, isError bool) *PullRequestMeta {
	t := strings.ToLower(strings.TrimSpace(tool))
	if t != "github_submit_pr" && t != "github_merge_pr" && t != "github_pr_status" {
		return nil
	}
	var argMeta struct {
		PullNumber int    `json:"pull_number"`
		Number     int    `json:"number"`
		PRNumber   int    `json:"pr_number"`
		Repo       string `json:"repo"`
		Branch     string `json:"branch"`
	}
	if strings.TrimSpace(rawArgs) != "" {
		_ = json.Unmarshal([]byte(rawArgs), &argMeta)
	}
	if strings.TrimSpace(rawResult) == "" {
		if t == "github_submit_pr" && isError {
			return &PullRequestMeta{Provider: "github", Repo: firstNonEmpty(fallbackRepo, argMeta.Repo), Branch: argMeta.Branch, Status: "failed"}
		}
		return nil
	}
	var payload struct {
		Branch  string `json:"branch"`
		HeadSHA string `json:"head_sha"`
		Merged  bool   `json:"merged"`
		SHA     string `json:"sha"`
		PR      struct {
			Number     int    `json:"number"`
			URL        string `json:"url"`
			HTMLURL    string `json:"html_url"`
			Title      string `json:"title"`
			State      string `json:"state"`
			Merged     bool   `json:"merged"`
			BaseBranch string `json:"base_branch"`
			Base       string `json:"base"`
			HeadBranch string `json:"head_branch"`
			Head       string `json:"head"`
			HeadSHA    string `json:"head_sha"`
		} `json:"pr"`
		PRExisted bool `json:"pr_existed"`
		Workspace struct {
			Repo       string `json:"repo"`
			Branch     string `json:"branch"`
			BaseBranch string `json:"base_branch"`
		} `json:"workspace"`
		Number  int    `json:"number"`
		URL     string `json:"url"`
		HTMLURL string `json:"html_url"`
		Title   string `json:"title"`
		State   string `json:"state"`
	}
	if err := json.Unmarshal([]byte(rawResult), &payload); err != nil {
		if t == "github_submit_pr" && isError {
			return &PullRequestMeta{Provider: "github", Repo: firstNonEmpty(fallbackRepo, argMeta.Repo), Branch: argMeta.Branch, Status: "failed"}
		}
		return nil
	}
	prNum := payload.PR.Number
	if prNum == 0 {
		prNum = payload.Number
	}
	if prNum == 0 {
		if argMeta.PullNumber > 0 {
			prNum = argMeta.PullNumber
		} else if argMeta.PRNumber > 0 {
			prNum = argMeta.PRNumber
		} else if argMeta.Number > 0 {
			prNum = argMeta.Number
		}
	}
	meta := &PullRequestMeta{
		Provider:   "github",
		Repo:       firstNonEmpty(fallbackRepo, payload.Workspace.Repo, argMeta.Repo),
		Branch:     firstNonEmpty(payload.Branch, payload.PR.HeadBranch, payload.PR.Head, payload.Workspace.Branch, argMeta.Branch),
		BaseBranch: firstNonEmpty(payload.PR.BaseBranch, payload.PR.Base, payload.Workspace.BaseBranch),
		PRNumber:   prNum,
		PRURL:      firstNonEmpty(payload.PR.URL, payload.PR.HTMLURL, payload.URL, payload.HTMLURL),
		Title:      firstNonEmpty(payload.PR.Title, payload.Title),
		HeadSHA:    firstNonEmpty(payload.HeadSHA, payload.PR.HeadSHA, payload.SHA),
	}
	switch t {
	case "github_submit_pr":
		switch {
		case isError:
			meta.Status = "failed"
		case payload.PRExisted:
			meta.Status = "updated"
		default:
			meta.Status = "submitted"
		}
	case "github_merge_pr":
		if isError || !payload.Merged {
			return nil
		}
		meta.Status = "merged"
	case "github_pr_status":
		if meta.PRNumber == 0 && meta.PRURL == "" {
			return nil
		}
		if payload.PR.Merged || payload.Merged {
			meta.Status = "merged"
		} else {
			meta.Status = firstNonEmpty(strings.ToLower(payload.PR.State), strings.ToLower(payload.State), "open")
		}
	}
	if meta.PRNumber == 0 && meta.PRURL == "" && meta.Branch == "" && meta.Status != "failed" {
		return nil
	}
	return meta
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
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

func (s *ActivityStore) recordOperationSQLite(rec OperationRecord, rawArgvJSON, rawCwd string, pr *PullRequestMeta) error {
	if s == nil {
		return nil
	}
	if s.closed || s.db == nil {
		return errAuditStoreClosed
	}
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.recordOperationTx(ctx, tx, rec, rawArgvJSON, rawCwd, pr); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *ActivityStore) recordOperationTx(ctx context.Context, tx *sql.Tx, rec OperationRecord, rawArgvJSON, rawCwd string, pr *PullRequestMeta) error {
	tsStr := formatSQLiteTime(rec.Timestamp)
	paths := rec.AccessedPaths
	if paths == nil {
		paths = []string{}
	}
	pathsJSONBytes, err := json.Marshal(paths)
	if err != nil {
		pathsJSONBytes = []byte("[]")
	}
	isErrInt := 0
	if rec.IsError {
		isErrInt = 1
	}

	tag, err := tx.ExecContext(ctx, `
INSERT OR IGNORE INTO operations (
    id, session_id, client_session_id, parent_session_id, sub_agent_id, sub_agent_role, attribution_source,
    call_id, agent_id, workspace_id, repo, event, tool, action,
    risk_tier, sandbox_tier, status, is_error, error_code, exit_code, duration_ms,
    argv_preview, args_preview, result_preview, accessed_paths_json, created_at
) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		rec.ID, rec.SessionID, rec.ClientSessionID, rec.ParentSessionID, rec.SubAgentID, rec.SubAgentRole, rec.AttributionSource,
		rec.CallID, rec.AgentID, rec.WorkspaceID, rec.Repo,
		rec.Event, rec.Tool, rec.Action, rec.RiskTier, rec.SandboxTier, rec.Status,
		isErrInt, rec.ErrorCode, rec.ExitCode, rec.DurationMS,
		rec.ArgvPreview, rec.ArgsPreview, rec.ResultPreview, string(pathsJSONBytes), tsStr)
	if err != nil {
		return err
	}
	affected, err := tag.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		// Duplicate ID during idempotent JSONL backfill.
		return nil
	}

	hasCmd := isCommandAction(rec.Tool, rec.Action) || (strings.TrimSpace(rec.ArgvPreview) != "" && strings.ToLower(strings.TrimSpace(rec.Action)) != "status" && strings.ToLower(strings.TrimSpace(rec.Action)) != "kill")
	cmdInc := 0
	if hasCmd {
		cmdInc = 1
		if rawArgvJSON == "" {
			rawArgvJSON = "[]"
		}
		startedAt := rec.Timestamp.UTC()
		if rec.DurationMS > 0 {
			startedAt = startedAt.Add(-time.Duration(rec.DurationMS) * time.Millisecond)
		}
		cmdID := "cmd_" + rec.ID
		cmdTag, err := tx.ExecContext(ctx, `
INSERT OR IGNORE INTO command_runs (
    id, operation_id, session_id, workspace_id, repo, runner, argv_json, argv_preview,
    cwd, exit_code, duration_ms, stdout_preview, sandbox_tier, status, started_at, finished_at
) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			cmdID, rec.ID, rec.SessionID, rec.WorkspaceID, rec.Repo,
			commandRunnerFor(rec.Tool, rec.SandboxTier),
			rawArgvJSON, rec.ArgvPreview, rawCwd, rec.ExitCode, rec.DurationMS,
			rec.ResultPreview, rec.SandboxTier, rec.Status,
			formatSQLiteTime(startedAt), tsStr)
		if err != nil {
			return err
		}
		if ca, caErr := cmdTag.RowsAffected(); caErr == nil {
			cmdInc = int(ca)
		}
	}

	fileInc := 0
	if len(paths) > 0 {
		kind := classifyFileAccessKind(rec.Tool, rec.Action)
		for _, p := range paths {
			if strings.TrimSpace(p) == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx, `
INSERT INTO file_accesses (operation_id, session_id, workspace_id, repo, path, access_kind, created_at)
VALUES (?,?,?,?,?,?,?)`,
				rec.ID, rec.SessionID, rec.WorkspaceID, rec.Repo, p, kind, tsStr); err != nil {
				return err
			}
			fileInc++
		}
	}

	prInc := 0
	sanitizedBranch := ""
	if pr != nil {
		sanitizedBranch = s.sanitizeString(pr.Branch, 256)
		prAff, err := upsertPullRequestTx(ctx, tx, rec, pr, tsStr, s.sanitizeString)
		if err != nil {
			return err
		}
		prInc = prAff
	}

	if strings.TrimSpace(rec.SessionID) != "" {
		lastErr := ""
		if rec.IsError {
			lastErr = firstNonEmpty(rec.ErrorCode, rec.Status)
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO sessions (
    session_id, client_session_id, parent_session_id, sub_agent_id, sub_agent_role, attribution_source,
    agent_id, workspace_id, repo, branch, mode, status,
    started_at, last_active_at, ended_at, op_count, cmd_count, file_count, pr_count, last_error
) VALUES (?,?,?,?,?,?,?,?,?,?,?,'active',?,?,NULL,1,?,?,?,?)
ON CONFLICT (session_id) DO UPDATE SET
    client_session_id = CASE WHEN sessions.client_session_id = '' AND EXCLUDED.client_session_id != '' THEN EXCLUDED.client_session_id ELSE sessions.client_session_id END,
    parent_session_id = CASE WHEN sessions.parent_session_id = '' AND EXCLUDED.parent_session_id != '' THEN EXCLUDED.parent_session_id ELSE sessions.parent_session_id END,
    sub_agent_id = CASE WHEN sessions.sub_agent_id = '' AND EXCLUDED.sub_agent_id != '' THEN EXCLUDED.sub_agent_id ELSE sessions.sub_agent_id END,
    sub_agent_role = CASE WHEN sessions.sub_agent_role = '' AND EXCLUDED.sub_agent_role != '' THEN EXCLUDED.sub_agent_role ELSE sessions.sub_agent_role END,
    attribution_source = CASE WHEN sessions.attribution_source = '' AND EXCLUDED.attribution_source != '' THEN EXCLUDED.attribution_source ELSE sessions.attribution_source END,
    agent_id = CASE WHEN EXCLUDED.agent_id != '' THEN EXCLUDED.agent_id ELSE sessions.agent_id END,
    workspace_id = CASE WHEN EXCLUDED.workspace_id != '' THEN EXCLUDED.workspace_id ELSE sessions.workspace_id END,
    repo = CASE WHEN EXCLUDED.repo != '' THEN EXCLUDED.repo ELSE sessions.repo END,
    branch = CASE WHEN EXCLUDED.branch != '' THEN EXCLUDED.branch ELSE sessions.branch END,
    started_at = CASE WHEN EXCLUDED.started_at < sessions.started_at THEN EXCLUDED.started_at ELSE sessions.started_at END,
    last_active_at = CASE WHEN EXCLUDED.last_active_at > sessions.last_active_at THEN EXCLUDED.last_active_at ELSE sessions.last_active_at END,
    op_count = sessions.op_count + 1,
    cmd_count = sessions.cmd_count + EXCLUDED.cmd_count,
    file_count = sessions.file_count + EXCLUDED.file_count,
    pr_count = sessions.pr_count + EXCLUDED.pr_count,
    last_error = CASE WHEN EXCLUDED.last_error != '' THEN EXCLUDED.last_error ELSE sessions.last_error END`,
			rec.SessionID, rec.ClientSessionID, rec.ParentSessionID, rec.SubAgentID, rec.SubAgentRole, rec.AttributionSource,
			rec.AgentID, rec.WorkspaceID, rec.Repo, sanitizedBranch, "",
			tsStr, tsStr, cmdInc, fileInc, prInc, lastErr); err != nil {
			return err
		}
	}

	return nil
}

func upsertPullRequestTx(ctx context.Context, tx *sql.Tx, rec OperationRecord, pr *PullRequestMeta, tsStr string, sanitize func(string, int) string) (int, error) {
	provider := firstNonEmpty(strings.ToLower(pr.Provider), "github")
	repo := firstNonEmpty(sanitize(pr.Repo, 256), rec.Repo)
	branch := sanitize(pr.Branch, 256)
	baseBranch := sanitize(pr.BaseBranch, 256)
	prURL := sanitize(pr.PRURL, 1024)
	title := sanitize(pr.Title, 512)
	headSHA := sanitize(pr.HeadSHA, 128)
	status := firstNonEmpty(strings.ToLower(pr.Status), "submitted")
	prID := "pr_" + rec.ID

	if pr.PRNumber > 0 && repo != "" {
		tag, err := tx.ExecContext(ctx, `
INSERT INTO pull_requests (
    id, operation_id, session_id, workspace_id, repo, provider, branch, base_branch,
    pr_number, pr_url, title, head_sha, status, created_at, updated_at
) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT (repo, provider, pr_number) WHERE pr_number > 0 DO UPDATE SET
    operation_id = CASE WHEN EXCLUDED.updated_at >= pull_requests.updated_at THEN EXCLUDED.operation_id ELSE pull_requests.operation_id END,
    session_id = CASE WHEN EXCLUDED.session_id != '' THEN EXCLUDED.session_id ELSE pull_requests.session_id END,
    workspace_id = CASE WHEN EXCLUDED.workspace_id != '' THEN EXCLUDED.workspace_id ELSE pull_requests.workspace_id END,
    branch = CASE WHEN EXCLUDED.branch != '' THEN EXCLUDED.branch ELSE pull_requests.branch END,
    base_branch = CASE WHEN EXCLUDED.base_branch != '' THEN EXCLUDED.base_branch ELSE pull_requests.base_branch END,
    pr_url = CASE WHEN EXCLUDED.pr_url != '' THEN EXCLUDED.pr_url ELSE pull_requests.pr_url END,
    title = CASE WHEN EXCLUDED.title != '' THEN EXCLUDED.title ELSE pull_requests.title END,
    head_sha = CASE WHEN EXCLUDED.updated_at >= pull_requests.updated_at AND EXCLUDED.head_sha != '' THEN EXCLUDED.head_sha ELSE pull_requests.head_sha END,
    status = CASE
        WHEN EXCLUDED.updated_at < pull_requests.updated_at THEN pull_requests.status
        WHEN EXCLUDED.status = 'failed' AND pull_requests.status != 'failed' THEN pull_requests.status
        ELSE EXCLUDED.status
    END,
    updated_at = CASE WHEN EXCLUDED.updated_at >= pull_requests.updated_at THEN EXCLUDED.updated_at ELSE pull_requests.updated_at END`,
			prID, rec.ID, rec.SessionID, rec.WorkspaceID, repo, provider, branch, baseBranch,
			pr.PRNumber, prURL, title, headSHA, status, tsStr, tsStr)
		if err != nil {
			return 0, err
		}
		aff, err := tag.RowsAffected()
		if err != nil {
			return 0, err
		}
		return int(aff), nil
	}
	tag, err := tx.ExecContext(ctx, `
INSERT OR IGNORE INTO pull_requests (
    id, operation_id, session_id, workspace_id, repo, provider, branch, base_branch,
    pr_number, pr_url, title, head_sha, status, created_at, updated_at
) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		prID, rec.ID, rec.SessionID, rec.WorkspaceID, repo, provider, branch, baseBranch,
		pr.PRNumber, prURL, title, headSHA, status, tsStr, tsStr)
	if err != nil {
		return 0, err
	}
	aff, err := tag.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(aff), nil
}

func (s *ActivityStore) pruneExpiredSQLite() {
	if s == nil || s.db == nil || s.cfg.RetentionDays <= 0 {
		return
	}
	cutoff := formatSQLiteTime(s.now().AddDate(0, 0, -s.cfg.RetentionDays))
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		slog.Warn("agent: failed to begin sqlite prune tx", "error", err)
		return
	}
	defer func() { _ = tx.Rollback() }()
	tag, err := tx.ExecContext(ctx, "DELETE FROM operations WHERE created_at < ?", cutoff)
	if err != nil {
		slog.Warn("agent: failed to prune expired operations", "error", err)
		return
	}
	deleted, _ := tag.RowsAffected()
	if deleted > 0 {
		if _, err := tx.ExecContext(ctx, `
UPDATE sessions SET
    op_count = (SELECT COUNT(*) FROM operations o WHERE o.session_id = sessions.session_id),
    cmd_count = (SELECT COUNT(*) FROM command_runs c WHERE c.session_id = sessions.session_id),
    file_count = (SELECT COUNT(*) FROM file_accesses f WHERE f.session_id = sessions.session_id),
    pr_count = (SELECT COUNT(*) FROM pull_requests p WHERE p.session_id = sessions.session_id)`); err != nil {
			slog.Warn("agent: failed to recompute session counters after prune", "error", err)
			return
		}
	}
	if _, err := tx.ExecContext(ctx, `
DELETE FROM sessions
WHERE last_active_at < ?
  AND NOT EXISTS (SELECT 1 FROM operations o WHERE o.session_id = sessions.session_id)`, cutoff); err != nil {
		slog.Warn("agent: failed to prune expired sessions", "error", err)
		return
	}
	if err := tx.Commit(); err != nil {
		slog.Warn("agent: failed to commit sqlite prune tx", "error", err)
	}
}

// backfillLegacyOperations imports existing operations.jsonl (+ rotated backups) once in a single tx.
func (s *ActivityStore) backfillLegacyOperations() {
	if s == nil || s.db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var doneVal string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM audit_meta WHERE key = ?", metaLegacyBackfill).Scan(&doneVal)
	if err == nil && doneVal == "1" {
		return
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		slog.Warn("agent: failed to read audit_meta backfill marker", "error", err)
		return
	}
	var existing int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM operations").Scan(&existing); err != nil {
		slog.Warn("agent: failed to count operations before backfill", "error", err)
		return
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		slog.Warn("agent: failed to begin legacy backfill tx", "error", err)
		return
	}
	defer func() { _ = tx.Rollback() }()

	if existing == 0 {
		files := candidateFilesOrdered(s.opsPath)
		skipped := 0
		// Import oldest-first so session start timestamps and PR updates converge naturally.
		for i := len(files) - 1; i >= 0; i-- {
			lines, err := readLinesReversed(files[i])
			if err != nil {
				slog.Warn("agent: failed to read legacy operations file for backfill", "path", files[i], "error", err)
				return
			}
			for j := len(lines) - 1; j >= 0; j-- {
				var rec OperationRecord
				if json.Unmarshal([]byte(lines[j]), &rec) != nil || strings.TrimSpace(rec.ID) == "" {
					skipped++
					continue
				}
				if rec.Timestamp.IsZero() {
					rec.Timestamp = s.now()
				}
				rawArgs := rec.ArgsPreview
				rawResult := rec.ResultPreview
				argvJSON, cwd := extractCommandArgs(rawArgs, s.sanitizeString)
				pr := extractPullRequestMeta(rec.Tool, rec.Repo, rawArgs, rawResult, rec.IsError)
				rec = s.sanitizeOperationRecord(rec)
				if err := s.recordOperationTx(ctx, tx, rec, argvJSON, cwd, pr); err != nil {
					slog.Warn("agent: failed to backfill legacy operation", "op_id", rec.ID, "error", err)
					return
				}
			}
		}
		if skipped > 0 {
			slog.Warn("agent: skipped invalid legacy operations lines during backfill", "skipped", skipped)
		}
	}

	if _, err := tx.ExecContext(ctx,
		"INSERT OR REPLACE INTO audit_meta (key, value) VALUES (?, '1')", metaLegacyBackfill,
	); err != nil {
		slog.Warn("agent: failed to persist legacy backfill marker", "error", err)
		return
	}
	if err := tx.Commit(); err != nil {
		slog.Warn("agent: failed to commit legacy backfill tx", "error", err)
	}
}

func likePattern(q string) string {
	esc := strings.ReplaceAll(q, `\`, `\\`)
	esc = strings.ReplaceAll(esc, `%`, `\%`)
	esc = strings.ReplaceAll(esc, `_`, `\_`)
	return "%" + esc + "%"
}

func (s *ActivityStore) queryOperationsSQLite(f OperationFilter) ([]OperationRecord, int, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = defaultOpsQueryLimit
	}
	if limit > maxQueryLimit {
		limit = maxQueryLimit
	}
	var conds []string
	var args []any
	if t := strings.ToLower(strings.TrimSpace(f.Tool)); t != "" {
		conds = append(conds, "(LOWER(tool) = ? OR LOWER(event) = ?)")
		args = append(args, t, t)
	}
	if st := strings.ToLower(strings.TrimSpace(f.Status)); st != "" {
		conds = append(conds, "LOWER(status) = ?")
		args = append(args, st)
	}
	if sess := strings.TrimSpace(f.SessionID); sess != "" {
		conds = append(conds, "session_id = ?")
		args = append(args, sess)
	}
	if cs := strings.TrimSpace(f.ClientSessionID); cs != "" {
		conds = append(conds, "client_session_id = ?")
		args = append(args, cs)
	}
	if ps := strings.TrimSpace(f.ParentSessionID); ps != "" {
		conds = append(conds, "parent_session_id = ?")
		args = append(args, ps)
	}
	if sa := strings.TrimSpace(f.SubAgentID); sa != "" {
		conds = append(conds, "sub_agent_id = ?")
		args = append(args, sa)
	}
	if role := strings.ToLower(strings.TrimSpace(f.SubAgentRole)); role != "" {
		conds = append(conds, "LOWER(sub_agent_role) = ?")
		args = append(args, role)
	}
	if src := strings.ToLower(strings.TrimSpace(f.AttributionSource)); src != "" {
		conds = append(conds, "LOWER(attribution_source) = ?")
		args = append(args, src)
	}
	if q := strings.ToLower(strings.TrimSpace(f.Query)); q != "" {
		like := likePattern(q)
		conds = append(conds, "(LOWER(id) LIKE ? ESCAPE '\\' OR LOWER(event) LIKE ? ESCAPE '\\' OR LOWER(call_id) LIKE ? ESCAPE '\\' OR LOWER(session_id) LIKE ? ESCAPE '\\' OR LOWER(client_session_id) LIKE ? ESCAPE '\\' OR LOWER(parent_session_id) LIKE ? ESCAPE '\\' OR LOWER(sub_agent_id) LIKE ? ESCAPE '\\' OR LOWER(sub_agent_role) LIKE ? ESCAPE '\\' OR LOWER(workspace_id) LIKE ? ESCAPE '\\' OR LOWER(repo) LIKE ? ESCAPE '\\' OR LOWER(tool) LIKE ? ESCAPE '\\' OR LOWER(action) LIKE ? ESCAPE '\\' OR LOWER(error_code) LIKE ? ESCAPE '\\' OR LOWER(argv_preview) LIKE ? ESCAPE '\\' OR LOWER(args_preview) LIKE ? ESCAPE '\\' OR LOWER(result_preview) LIKE ? ESCAPE '\\')")
		for i := 0; i < 16; i++ {
			args = append(args, like)
		}
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	var total int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM operations"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	qArgs := append(append([]any(nil), args...), limit)
	rows, err := tx.QueryContext(ctx, `
SELECT id, session_id, client_session_id, parent_session_id, sub_agent_id, sub_agent_role, attribution_source,
       call_id, agent_id, workspace_id, repo, event, tool, action,
       risk_tier, sandbox_tier, status, is_error, error_code, exit_code, duration_ms,
       argv_preview, args_preview, result_preview, accessed_paths_json, created_at
FROM operations`+where+" ORDER BY created_at DESC, id DESC LIMIT ?", qArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()

	matched := make([]OperationRecord, 0, min(limit, max(total, 1)))
	for rows.Next() {
		var rec OperationRecord
		var isErr int
		var pathsJSON, createdStr string
		if err := rows.Scan(
			&rec.ID, &rec.SessionID, &rec.ClientSessionID, &rec.ParentSessionID, &rec.SubAgentID, &rec.SubAgentRole, &rec.AttributionSource,
			&rec.CallID, &rec.AgentID, &rec.WorkspaceID, &rec.Repo,
			&rec.Event, &rec.Tool, &rec.Action, &rec.RiskTier, &rec.SandboxTier, &rec.Status,
			&isErr, &rec.ErrorCode, &rec.ExitCode, &rec.DurationMS,
			&rec.ArgvPreview, &rec.ArgsPreview, &rec.ResultPreview, &pathsJSON, &createdStr,
		); err != nil {
			return nil, 0, err
		}
		rec.IsError = isErr != 0
		rec.Timestamp = parseSQLiteTime(createdStr)
		if pathsJSON != "" && pathsJSON != "[]" {
			if uErr := json.Unmarshal([]byte(pathsJSON), &rec.AccessedPaths); uErr != nil {
				slog.Warn("agent: corrupt accessed_paths_json in sqlite", "op_id", rec.ID, "error", uErr)
			}
		}
		matched = append(matched, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return matched, total, nil
}

// QuerySessions returns tracked local sessions ordered by most recent activity.
func (s *ActivityStore) QuerySessions(f SessionFilter) ([]SessionRecord, int, error) {
	if s == nil {
		return []SessionRecord{}, 0, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return []SessionRecord{}, 0, nil
	}
	limit := clampQueryLimit(f.Limit, defaultOpsQueryLimit)
	var conds []string
	var args []any
	if ws := strings.TrimSpace(f.WorkspaceID); ws != "" {
		conds = append(conds, "workspace_id = ?")
		args = append(args, ws)
	}
	if repo := strings.TrimSpace(f.Repo); repo != "" {
		conds = append(conds, "LOWER(repo) = LOWER(?)")
		args = append(args, repo)
	}
	if st := strings.ToLower(strings.TrimSpace(f.Status)); st != "" {
		conds = append(conds, "LOWER(status) = ?")
		args = append(args, st)
	}
	if cs := strings.TrimSpace(f.ClientSessionID); cs != "" {
		conds = append(conds, "client_session_id = ?")
		args = append(args, cs)
	}
	if ps := strings.TrimSpace(f.ParentSessionID); ps != "" {
		conds = append(conds, "parent_session_id = ?")
		args = append(args, ps)
	}
	if sa := strings.TrimSpace(f.SubAgentID); sa != "" {
		conds = append(conds, "sub_agent_id = ?")
		args = append(args, sa)
	}
	if role := strings.ToLower(strings.TrimSpace(f.SubAgentRole)); role != "" {
		conds = append(conds, "LOWER(sub_agent_role) = ?")
		args = append(args, role)
	}
	if src := strings.ToLower(strings.TrimSpace(f.AttributionSource)); src != "" {
		conds = append(conds, "LOWER(attribution_source) = ?")
		args = append(args, src)
	}
	where := whereClause(conds)
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var total int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM sessions"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := tx.QueryContext(ctx, `
SELECT session_id, client_session_id, parent_session_id, sub_agent_id, sub_agent_role, attribution_source,
       agent_id, workspace_id, repo, branch, mode, status,
       started_at, last_active_at, COALESCE(ended_at, ''), op_count, cmd_count, file_count, pr_count, last_error
FROM sessions`+where+" ORDER BY last_active_at DESC, session_id DESC LIMIT ?", append(args, limit)...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]SessionRecord, 0)
	for rows.Next() {
		var r SessionRecord
		var startedStr, lastStr, endedStr string
		if err := rows.Scan(
			&r.SessionID, &r.ClientSessionID, &r.ParentSessionID, &r.SubAgentID, &r.SubAgentRole, &r.AttributionSource,
			&r.AgentID, &r.WorkspaceID, &r.Repo, &r.Branch, &r.Mode, &r.Status,
			&startedStr, &lastStr, &endedStr, &r.OpCount, &r.CmdCount, &r.FileCount, &r.PRCount, &r.LastError,
		); err != nil {
			return nil, 0, err
		}
		r.StartedAt = parseSQLiteTime(startedStr)
		r.LastActiveAt = parseSQLiteTime(lastStr)
		r.EndedAt = parseSQLiteTime(endedStr)
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// QueryCommands returns executed command runs ordered newest-first.
func (s *ActivityStore) QueryCommands(f CommandFilter) ([]CommandRunRecord, int, error) {
	if s == nil {
		return []CommandRunRecord{}, 0, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return []CommandRunRecord{}, 0, nil
	}
	limit := clampQueryLimit(f.Limit, defaultOpsQueryLimit)
	var conds []string
	var args []any
	if sess := strings.TrimSpace(f.SessionID); sess != "" {
		conds = append(conds, "session_id = ?")
		args = append(args, sess)
	}
	if ws := strings.TrimSpace(f.WorkspaceID); ws != "" {
		conds = append(conds, "workspace_id = ?")
		args = append(args, ws)
	}
	if st := strings.ToLower(strings.TrimSpace(f.Status)); st != "" {
		conds = append(conds, "LOWER(status) = ?")
		args = append(args, st)
	}
	if q := strings.ToLower(strings.TrimSpace(f.Query)); q != "" {
		like := likePattern(q)
		conds = append(conds, "(LOWER(argv_preview) LIKE ? ESCAPE '\\' OR LOWER(stdout_preview) LIKE ? ESCAPE '\\' OR LOWER(cwd) LIKE ? ESCAPE '\\')")
		args = append(args, like, like, like)
	}
	where := whereClause(conds)
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var total int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM command_runs"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := tx.QueryContext(ctx, `
SELECT id, operation_id, session_id, workspace_id, repo, runner, argv_json, argv_preview,
       cwd, exit_code, duration_ms, stdout_preview, sandbox_tier, status, started_at, finished_at
FROM command_runs`+where+" ORDER BY finished_at DESC, id DESC LIMIT ?", append(args, limit)...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]CommandRunRecord, 0)
	for rows.Next() {
		var r CommandRunRecord
		var startStr, finStr string
		if err := rows.Scan(
			&r.ID, &r.OperationID, &r.SessionID, &r.WorkspaceID, &r.Repo, &r.Runner,
			&r.ArgvJSON, &r.ArgvPreview, &r.Cwd, &r.ExitCode, &r.DurationMS,
			&r.StdoutPreview, &r.SandboxTier, &r.Status, &startStr, &finStr,
		); err != nil {
			return nil, 0, err
		}
		r.StartedAt = parseSQLiteTime(startStr)
		r.FinishedAt = parseSQLiteTime(finStr)
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// QueryFileAccesses returns normalized file access records ordered newest-first.
func (s *ActivityStore) QueryFileAccesses(f FileAccessFilter) ([]FileAccessRecord, int, error) {
	if s == nil {
		return []FileAccessRecord{}, 0, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return []FileAccessRecord{}, 0, nil
	}
	limit := clampQueryLimit(f.Limit, defaultOpsQueryLimit)
	var conds []string
	var args []any
	if sess := strings.TrimSpace(f.SessionID); sess != "" {
		conds = append(conds, "session_id = ?")
		args = append(args, sess)
	}
	if ws := strings.TrimSpace(f.WorkspaceID); ws != "" {
		conds = append(conds, "workspace_id = ?")
		args = append(args, ws)
	}
	if p := strings.ToLower(strings.TrimSpace(f.Path)); p != "" {
		conds = append(conds, "LOWER(path) LIKE ? ESCAPE '\\'")
		args = append(args, likePattern(p))
	}
	if k := strings.ToLower(strings.TrimSpace(f.AccessKind)); k != "" {
		if k == "modified" {
			conds = append(conds, "LOWER(access_kind) IN ('write','edit','delete','move')")
		} else {
			conds = append(conds, "LOWER(access_kind) = ?")
			args = append(args, k)
		}
	}
	where := whereClause(conds)
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var total int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM file_accesses"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := tx.QueryContext(ctx, `
SELECT id, operation_id, session_id, workspace_id, repo, path, access_kind, created_at
FROM file_accesses`+where+" ORDER BY created_at DESC, id DESC LIMIT ?", append(args, limit)...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]FileAccessRecord, 0)
	for rows.Next() {
		var r FileAccessRecord
		var createdStr string
		if err := rows.Scan(&r.ID, &r.OperationID, &r.SessionID, &r.WorkspaceID, &r.Repo, &r.Path, &r.AccessKind, &createdStr); err != nil {
			return nil, 0, err
		}
		r.CreatedAt = parseSQLiteTime(createdStr)
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// QueryPullRequests returns tracked PR submissions, updates, and merges ordered newest-first.
func (s *ActivityStore) QueryPullRequests(f PRFilter) ([]PullRequestRecord, int, error) {
	if s == nil {
		return []PullRequestRecord{}, 0, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return []PullRequestRecord{}, 0, nil
	}
	limit := clampQueryLimit(f.Limit, defaultOpsQueryLimit)
	var conds []string
	var args []any
	if sess := strings.TrimSpace(f.SessionID); sess != "" {
		conds = append(conds, "session_id = ?")
		args = append(args, sess)
	}
	if ws := strings.TrimSpace(f.WorkspaceID); ws != "" {
		conds = append(conds, "workspace_id = ?")
		args = append(args, ws)
	}
	if repo := strings.TrimSpace(f.Repo); repo != "" {
		conds = append(conds, "LOWER(repo) = LOWER(?)")
		args = append(args, repo)
	}
	if st := strings.ToLower(strings.TrimSpace(f.Status)); st != "" {
		conds = append(conds, "LOWER(status) = ?")
		args = append(args, st)
	}
	where := whereClause(conds)
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var total int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM pull_requests"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := tx.QueryContext(ctx, `
SELECT id, COALESCE(operation_id, ''), session_id, workspace_id, repo, provider, branch, base_branch,
       pr_number, pr_url, title, head_sha, status, created_at, updated_at
FROM pull_requests`+where+" ORDER BY updated_at DESC, id DESC LIMIT ?", append(args, limit)...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]PullRequestRecord, 0)
	for rows.Next() {
		var r PullRequestRecord
		var createdStr, updatedStr string
		if err := rows.Scan(
			&r.ID, &r.OperationID, &r.SessionID, &r.WorkspaceID, &r.Repo, &r.Provider,
			&r.Branch, &r.BaseBranch, &r.PRNumber, &r.PRURL, &r.Title, &r.HeadSHA,
			&r.Status, &createdStr, &updatedStr,
		); err != nil {
			return nil, 0, err
		}
		r.CreatedAt = parseSQLiteTime(createdStr)
		r.UpdatedAt = parseSQLiteTime(updatedStr)
		out = append(out, r)
	}
	return out, total, rows.Err()
}

func (s *ActivityStore) clearSQLiteOperations() error {
	if s == nil {
		return nil
	}
	if s.closed || s.db == nil {
		return errAuditStoreClosed
	}
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "DELETE FROM operations"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM pull_requests"); err != nil {
		return err
	}
	// Mark legacy backfill complete so clearing history never resurrects old operations.jsonl rows.
	if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO audit_meta (key, value) VALUES (?, '1')", metaLegacyBackfill); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		slog.Warn("agent: wal_checkpoint after clear failed", "error", err)
	}
	if _, err := s.db.ExecContext(ctx, "VACUUM"); err != nil {
		slog.Warn("agent: vacuum after clear failed", "error", err)
	}
	tightenSQLitePermissions(s.dbPath)
	return nil
}

func clampQueryLimit(limit, fallback int) int {
	if limit <= 0 {
		return fallback
	}
	if limit > maxQueryLimit {
		return maxQueryLimit
	}
	return limit
}

func whereClause(conds []string) string {
	if len(conds) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(conds, " AND ")
}
