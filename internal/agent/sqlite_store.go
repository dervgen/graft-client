package agent

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // Pure-Go CGO_ENABLED=0 SQLite driver.
)

//go:embed migrations/*.sql
var auditMigrationsFS embed.FS

const (
	auditDBFileName = "agent.db"
	sqliteTimeFmt   = "2006-01-02T15:04:05.000000000Z"
)

// SessionRecord summarizes one local MCP/agent session tracked in SQLite.
type SessionRecord struct {
	SessionID    string    `json:"session_id"`
	AgentID      string    `json:"agent_id,omitempty"`
	WorkspaceID  string    `json:"workspace_id,omitempty"`
	Repo         string    `json:"repo,omitempty"`
	Branch       string    `json:"branch,omitempty"`
	Mode         string    `json:"mode,omitempty"`
	Status       string    `json:"status"`
	StartedAt    time.Time `json:"started_at"`
	LastActiveAt time.Time `json:"last_active_at"`
	EndedAt      time.Time `json:"ended_at,omitzero"`
	OpCount      int       `json:"op_count"`
	CmdCount     int       `json:"cmd_count"`
	FileCount    int       `json:"file_count"`
	PRCount      int       `json:"pr_count"`
	LastError    string    `json:"last_error,omitempty"`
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
	ExitCode      int       `json:"exit_code,omitempty"`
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
	Limit       int
	WorkspaceID string
	Repo        string
	Status      string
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

func openAuditSQLite(dbPath string) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("agent: mkdir sqlite dir: %w", err)
	}
	dsn := "file:" + filepath.ToSlash(dbPath) + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)&_pragma=temp_store(MEMORY)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("agent: open sqlite %q: %w", dbPath, err)
	}
	// Single connection serializes in-process writes cleanly without SQLITE_BUSY storms.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("agent: ping sqlite %q: %w", dbPath, err)
	}
	if err := migrateAuditSQLite(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	// Best-effort restrictive mode on POSIX hosts.
	_ = os.Chmod(dbPath, 0o600)
	return db, nil
}

type sqliteMigration struct {
	version int
	name    string
	sql     string
}

func loadAuditMigrations() ([]sqliteMigration, error) {
	entries, err := fs.ReadDir(auditMigrationsFS, "migrations")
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
		raw, err := fs.ReadFile(auditMigrationsFS, "migrations/"+entry.Name())
		if err != nil {
			return nil, fmt.Errorf("agent: read sqlite migration %q: %w", entry.Name(), err)
		}
		out = append(out, sqliteMigration{version: ver, name: entry.Name(), sql: string(raw)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out, nil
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
    applied_at TEXT NOT NULL
)`); err != nil {
		return fmt.Errorf("agent: create schema_migrations: %w", err)
	}
	rows, err := db.QueryContext(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		return fmt.Errorf("agent: query schema_migrations: %w", err)
	}
	applied := make(map[int]bool)
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			_ = rows.Close()
			return err
		}
		applied[v] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	nowStr := formatSQLiteTime(time.Now().UTC())
	for _, m := range migs {
		if applied[m.version] {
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
			"INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
			m.version, m.name, nowStr,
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
	case "run_command", "ssh_exec", "colab_exec":
		return true
	default:
		return false
	}
}

func commandRunnerFor(tool, sandboxTier string) string {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "ssh_exec":
		return "ssh"
	case "colab_exec":
		return "colab"
	default:
		if sandboxTier != "" {
			return sandboxTier
		}
		return "local"
	}
}

func extractCommandArgs(argsPreview string) (argvJSON, cwd string) {
	if strings.TrimSpace(argsPreview) == "" {
		return "[]", ""
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(argsPreview), &obj); err != nil {
		return "[]", ""
	}
	if rawArgv, ok := obj["argv"]; ok && rawArgv != nil {
		if b, err := json.Marshal(rawArgv); err == nil {
			argvJSON = string(b)
		}
	}
	if argvJSON == "" {
		argvJSON = "[]"
	}
	if rawCwd, ok := obj["cwd"].(string); ok {
		cwd = rawCwd
	}
	return argvJSON, cwd
}

func extractPullRequestMeta(tool, fallbackRepo, rawResult string, isError bool) *PullRequestMeta {
	t := strings.ToLower(strings.TrimSpace(tool))
	if t != "github_submit_pr" && t != "github_merge_pr" && t != "github_pr_status" {
		return nil
	}
	if strings.TrimSpace(rawResult) == "" {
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
			BaseBranch string `json:"base_branch"`
			Base       string `json:"base"`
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
			return &PullRequestMeta{Provider: "github", Repo: fallbackRepo, Status: "failed"}
		}
		return nil
	}
	meta := &PullRequestMeta{
		Provider:   "github",
		Repo:       fallbackRepo,
		Branch:     firstNonEmpty(payload.Branch, payload.PR.Head, payload.Workspace.Branch),
		BaseBranch: firstNonEmpty(payload.PR.BaseBranch, payload.PR.Base, payload.Workspace.BaseBranch),
		PRNumber:   payload.PR.Number,
		PRURL:      firstNonEmpty(payload.PR.URL, payload.PR.HTMLURL, payload.URL, payload.HTMLURL),
		Title:      firstNonEmpty(payload.PR.Title, payload.Title),
		HeadSHA:    firstNonEmpty(payload.HeadSHA, payload.PR.HeadSHA, payload.SHA),
	}
	if meta.Repo == "" {
		meta.Repo = payload.Workspace.Repo
	}
	if meta.PRNumber == 0 {
		meta.PRNumber = payload.Number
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
		meta.Status = firstNonEmpty(strings.ToLower(payload.PR.State), strings.ToLower(payload.State), "open")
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

// Close closes the underlying SQLite audit database connection.
func (s *ActivityStore) Close() error {
	if s == nil {
		return nil
	}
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
	if s == nil || s.db == nil {
		return nil
	}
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	tag, err := tx.ExecContext(ctx, `
INSERT OR IGNORE INTO operations (
    id, session_id, call_id, agent_id, workspace_id, repo, event, tool, action,
    risk_tier, sandbox_tier, status, is_error, error_code, exit_code, duration_ms,
    argv_preview, args_preview, result_preview, accessed_paths_json, created_at
) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		rec.ID, rec.SessionID, rec.CallID, rec.AgentID, rec.WorkspaceID, rec.Repo,
		rec.Event, rec.Tool, rec.Action, rec.RiskTier, rec.SandboxTier, rec.Status,
		isErrInt, rec.ErrorCode, rec.ExitCode, rec.DurationMS,
		rec.ArgvPreview, rec.ArgsPreview, rec.ResultPreview, string(pathsJSONBytes), tsStr)
	if err != nil {
		return err
	}
	if affected, _ := tag.RowsAffected(); affected == 0 {
		// Duplicate ID during idempotent JSONL backfill.
		return tx.Commit()
	}

	hasCmd := isCommandTool(rec.Tool) || strings.TrimSpace(rec.ArgvPreview) != ""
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
		cmdID := "cmd_" + strings.TrimPrefix(rec.ID, "op_")
		if _, err := tx.ExecContext(ctx, `
INSERT OR IGNORE INTO command_runs (
    id, operation_id, session_id, workspace_id, repo, runner, argv_json, argv_preview,
    cwd, exit_code, duration_ms, stdout_preview, sandbox_tier, status, started_at, finished_at
) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			cmdID, rec.ID, rec.SessionID, rec.WorkspaceID, rec.Repo,
			commandRunnerFor(rec.Tool, rec.SandboxTier),
			rawArgvJSON, rec.ArgvPreview, rawCwd, rec.ExitCode, rec.DurationMS,
			rec.ResultPreview, rec.SandboxTier, rec.Status,
			formatSQLiteTime(startedAt), tsStr); err != nil {
			return err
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
	if pr != nil {
		if err := upsertPullRequestTx(ctx, tx, rec, pr, tsStr, s.sanitizeString); err != nil {
			return err
		}
		prInc = 1
	}

	if strings.TrimSpace(rec.SessionID) != "" {
		lastErr := ""
		if rec.IsError {
			lastErr = firstNonEmpty(rec.ErrorCode, rec.Status)
		}
		branch := ""
		if pr != nil {
			branch = pr.Branch
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO sessions (
    session_id, agent_id, workspace_id, repo, branch, mode, status,
    started_at, last_active_at, ended_at, op_count, cmd_count, file_count, pr_count, last_error
) VALUES (?,?,?,?,?,?,'active',?,?,'',1,?,?,?,?)
ON CONFLICT (session_id) DO UPDATE SET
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
			rec.SessionID, rec.AgentID, rec.WorkspaceID, rec.Repo, branch, "",
			tsStr, tsStr, cmdInc, fileInc, prInc, lastErr); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func upsertPullRequestTx(ctx context.Context, tx *sql.Tx, rec OperationRecord, pr *PullRequestMeta, tsStr string, sanitize func(string, int) string) error {
	provider := firstNonEmpty(strings.ToLower(pr.Provider), "github")
	repo := firstNonEmpty(sanitize(pr.Repo, 256), rec.Repo)
	branch := sanitize(pr.Branch, 256)
	baseBranch := sanitize(pr.BaseBranch, 256)
	prURL := sanitize(pr.PRURL, 1024)
	title := sanitize(pr.Title, 512)
	headSHA := sanitize(pr.HeadSHA, 128)
	status := firstNonEmpty(strings.ToLower(pr.Status), "submitted")
	prID := "pr_" + strings.TrimPrefix(rec.ID, "op_")

	if pr.PRNumber > 0 && repo != "" {
		_, err := tx.ExecContext(ctx, `
INSERT INTO pull_requests (
    id, operation_id, session_id, workspace_id, repo, provider, branch, base_branch,
    pr_number, pr_url, title, head_sha, status, created_at, updated_at
) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT (repo, provider, pr_number) WHERE pr_number > 0 DO UPDATE SET
    operation_id = EXCLUDED.operation_id,
    session_id = CASE WHEN EXCLUDED.session_id != '' THEN EXCLUDED.session_id ELSE pull_requests.session_id END,
    workspace_id = CASE WHEN EXCLUDED.workspace_id != '' THEN EXCLUDED.workspace_id ELSE pull_requests.workspace_id END,
    branch = CASE WHEN EXCLUDED.branch != '' THEN EXCLUDED.branch ELSE pull_requests.branch END,
    base_branch = CASE WHEN EXCLUDED.base_branch != '' THEN EXCLUDED.base_branch ELSE pull_requests.base_branch END,
    pr_url = CASE WHEN EXCLUDED.pr_url != '' THEN EXCLUDED.pr_url ELSE pull_requests.pr_url END,
    title = CASE WHEN EXCLUDED.title != '' THEN EXCLUDED.title ELSE pull_requests.title END,
    head_sha = CASE WHEN EXCLUDED.head_sha != '' THEN EXCLUDED.head_sha ELSE pull_requests.head_sha END,
    status = EXCLUDED.status,
    updated_at = EXCLUDED.updated_at`,
			prID, rec.ID, rec.SessionID, rec.WorkspaceID, repo, provider, branch, baseBranch,
			pr.PRNumber, prURL, title, headSHA, status, tsStr, tsStr)
		return err
	}
	_, err := tx.ExecContext(ctx, `
INSERT OR IGNORE INTO pull_requests (
    id, operation_id, session_id, workspace_id, repo, provider, branch, base_branch,
    pr_number, pr_url, title, head_sha, status, created_at, updated_at
) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		prID, rec.ID, rec.SessionID, rec.WorkspaceID, repo, provider, branch, baseBranch,
		pr.PRNumber, prURL, title, headSHA, status, tsStr, tsStr)
	return err
}

func (s *ActivityStore) pruneExpiredSQLite() {
	if s == nil || s.db == nil || s.cfg.RetentionDays <= 0 {
		return
	}
	cutoff := formatSQLiteTime(s.now().AddDate(0, 0, -s.cfg.RetentionDays))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = s.db.ExecContext(ctx, "DELETE FROM operations WHERE created_at < ?", cutoff)
	_, _ = s.db.ExecContext(ctx, "DELETE FROM sessions WHERE last_active_at < ? AND op_count = 0", cutoff)
}

// backfillLegacyOperations imports existing operations.jsonl (+ rotated backups) once when SQLite is empty.
func (s *ActivityStore) backfillLegacyOperations() {
	if s == nil || s.db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	var existing int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM operations").Scan(&existing)
	cancel()
	if err != nil || existing > 0 {
		return
	}
	files := candidateFilesOrdered(s.opsPath)
	// Import oldest-first so session start timestamps and PR updates converge naturally.
	for i := len(files) - 1; i >= 0; i-- {
		lines, err := readLinesReversed(files[i])
		if err != nil {
			continue
		}
		for j := len(lines) - 1; j >= 0; j-- {
			var rec OperationRecord
			if json.Unmarshal([]byte(lines[j]), &rec) != nil || rec.ID == "" {
				continue
			}
			if rec.Timestamp.IsZero() {
				rec.Timestamp = s.now()
			}
			argvJSON, cwd := extractCommandArgs(rec.ArgsPreview)
			pr := extractPullRequestMeta(rec.Tool, rec.Repo, rec.ResultPreview, rec.IsError)
			_ = s.recordOperationSQLite(rec, argvJSON, cwd, pr)
		}
	}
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
	if q := strings.ToLower(strings.TrimSpace(f.Query)); q != "" {
		like := "%" + q + "%"
		conds = append(conds, "(LOWER(id) LIKE ? OR LOWER(event) LIKE ? OR LOWER(call_id) LIKE ? OR LOWER(session_id) LIKE ? OR LOWER(workspace_id) LIKE ? OR LOWER(repo) LIKE ? OR LOWER(tool) LIKE ? OR LOWER(action) LIKE ? OR LOWER(error_code) LIKE ? OR LOWER(argv_preview) LIKE ? OR LOWER(args_preview) LIKE ? OR LOWER(result_preview) LIKE ?)")
		for i := 0; i < 12; i++ {
			args = append(args, like)
		}
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM operations"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	qArgs := append(append([]any(nil), args...), limit)
	rows, err := s.db.QueryContext(ctx, `
SELECT id, session_id, call_id, agent_id, workspace_id, repo, event, tool, action,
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
			&rec.ID, &rec.SessionID, &rec.CallID, &rec.AgentID, &rec.WorkspaceID, &rec.Repo,
			&rec.Event, &rec.Tool, &rec.Action, &rec.RiskTier, &rec.SandboxTier, &rec.Status,
			&isErr, &rec.ErrorCode, &rec.ExitCode, &rec.DurationMS,
			&rec.ArgvPreview, &rec.ArgsPreview, &rec.ResultPreview, &pathsJSON, &createdStr,
		); err != nil {
			return nil, 0, err
		}
		rec.IsError = isErr != 0
		rec.Timestamp = parseSQLiteTime(createdStr)
		if pathsJSON != "" && pathsJSON != "[]" {
			_ = json.Unmarshal([]byte(pathsJSON), &rec.AccessedPaths)
		}
		matched = append(matched, rec)
	}
	return matched, total, rows.Err()
}

// QuerySessions returns tracked local sessions ordered by most recent activity.
func (s *ActivityStore) QuerySessions(f SessionFilter) ([]SessionRecord, int, error) {
	if s == nil || s.db == nil {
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
	where := whereClause(conds)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM sessions"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT session_id, agent_id, workspace_id, repo, branch, mode, status,
       started_at, last_active_at, ended_at, op_count, cmd_count, file_count, pr_count, last_error
FROM sessions`+where+" ORDER BY last_active_at DESC LIMIT ?", append(args, limit)...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]SessionRecord, 0)
	for rows.Next() {
		var r SessionRecord
		var startedStr, lastStr, endedStr string
		if err := rows.Scan(
			&r.SessionID, &r.AgentID, &r.WorkspaceID, &r.Repo, &r.Branch, &r.Mode, &r.Status,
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
	if s == nil || s.db == nil {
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
		like := "%" + q + "%"
		conds = append(conds, "(LOWER(argv_preview) LIKE ? OR LOWER(stdout_preview) LIKE ? OR LOWER(cwd) LIKE ?)")
		args = append(args, like, like, like)
	}
	where := whereClause(conds)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM command_runs"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `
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
	if s == nil || s.db == nil {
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
		conds = append(conds, "LOWER(path) LIKE ?")
		args = append(args, "%"+p+"%")
	}
	if k := strings.ToLower(strings.TrimSpace(f.AccessKind)); k != "" {
		conds = append(conds, "LOWER(access_kind) = ?")
		args = append(args, k)
	}
	where := whereClause(conds)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM file_accesses"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `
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
	if s == nil || s.db == nil {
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
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM pull_requests"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `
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
	if s == nil || s.db == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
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
	return tx.Commit()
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
