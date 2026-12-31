package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"strings"
)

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
		conds = append(conds, "client_session_id = ? AND client_session_id <> ''")
		args = append(args, cs)
	}
	if ps := strings.TrimSpace(f.ParentSessionID); ps != "" {
		conds = append(conds, "parent_session_id = ? AND parent_session_id <> ''")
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
	limit := clampQueryLimit(f.Limit)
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
		conds = append(conds, "client_session_id = ? AND client_session_id <> ''")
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
	//nolint:gosec // where is built solely from static column predicates with ? placeholders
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
	limit := clampQueryLimit(f.Limit)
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
	//nolint:gosec // where is built solely from static column predicates with ? placeholders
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
	limit := clampQueryLimit(f.Limit)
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
	//nolint:gosec // where is built solely from static column predicates with ? placeholders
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
	limit := clampQueryLimit(f.Limit)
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
	//nolint:gosec // where is built solely from static column predicates with ? placeholders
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

func clampQueryLimit(limit int) int {
	if limit <= 0 {
		return defaultOpsQueryLimit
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
