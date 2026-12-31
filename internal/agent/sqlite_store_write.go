package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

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

func extractCommandArgsWithResult(tool, action, rawArgs, rawResult string, sanitize func(string, int) string) (argvJSON, cwd string) {
	argvJSON, cwd = extractCommandArgs(rawArgs, sanitize)
	if argvJSON == "[]" && isCommandAction(tool, action) && strings.TrimSpace(rawResult) != "" {
		// Semantic command tools (run_check, run_tests, build_project, etc.) omit "argv"
		// from their input args and emit the executed argv array in the JSON tool result.
		resArgvJSON, _ := extractCommandArgs(rawResult, sanitize)
		if resArgvJSON != "[]" {
			argvJSON = resArgvJSON
		}
	}
	return argvJSON, cwd
}

func argvPreviewFromJSON(argvJSON string) string {
	var parts []string
	if argvJSON == "" || argvJSON == "[]" || json.Unmarshal([]byte(argvJSON), &parts) != nil || len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " ")
}

func extractPullRequestMeta(tool, fallbackRepo, rawArgs, rawResult string, isError bool) *PullRequestMeta {
	t := strings.ToLower(strings.TrimSpace(tool))
	if t != "github_submit_pr" && t != "github_merge_pr" && t != "github_pr_status" {
		return nil
	}
	var argMeta struct {
		Repo       string `json:"repo"`
		Branch     string `json:"branch"`
		PullNumber int    `json:"pull_number"`
		Number     int    `json:"number"`
		PRNumber   int    `json:"pr_number"`
	}
	if strings.TrimSpace(rawArgs) != "" {
		if err := json.Unmarshal([]byte(rawArgs), &argMeta); err != nil {
			slog.Warn("agent: failed to decode pull request tool arguments JSON", "tool", t, "error", err)
		}
	}
	if strings.TrimSpace(rawResult) == "" {
		if t == "github_submit_pr" && isError {
			return &PullRequestMeta{Provider: "github", Repo: firstNonEmpty(fallbackRepo, argMeta.Repo), Branch: argMeta.Branch, Status: "failed"}
		}
		return nil
	}
	var payload struct {
		Workspace struct {
			Repo       string `json:"repo"`
			Branch     string `json:"branch"`
			BaseBranch string `json:"base_branch"`
		} `json:"workspace"`
		Branch  string `json:"branch"`
		HeadSHA string `json:"head_sha"`
		SHA     string `json:"sha"`
		URL     string `json:"url"`
		HTMLURL string `json:"html_url"`
		Title   string `json:"title"`
		State   string `json:"state"`
		PR      struct {
			URL        string `json:"url"`
			HTMLURL    string `json:"html_url"`
			Title      string `json:"title"`
			State      string `json:"state"`
			BaseBranch string `json:"base_branch"`
			Base       string `json:"base"`
			HeadBranch string `json:"head_branch"`
			Head       string `json:"head"`
			HeadSHA    string `json:"head_sha"`
			Number     int    `json:"number"`
			Merged     bool   `json:"merged"`
		} `json:"pr"`
		Number    int  `json:"number"`
		Merged    bool `json:"merged"`
		PRExisted bool `json:"pr_existed"`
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
		switch {
		case argMeta.PullNumber > 0:
			prNum = argMeta.PullNumber
		case argMeta.PRNumber > 0:
			prNum = argMeta.PRNumber
		case argMeta.Number > 0:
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

func (s *ActivityStore) pruneBatchLimit() int {
	if s.pruneBatchSize > 0 {
		return s.pruneBatchSize
	}
	return defaultAuditPruneBatchSize
}

func execDeleteReturningSessions(ctx context.Context, tx *sql.Tx, query string, args ...any) (int64, []string, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = rows.Close() }()
	var deleted int64
	var sessions []string
	for rows.Next() {
		var sid sql.NullString
		if err := rows.Scan(&sid); err != nil {
			return 0, nil, err
		}
		deleted++
		if sid.Valid && sid.String != "" {
			sessions = append(sessions, sid.String)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	return deleted, sessions, nil
}

func recountAffectedSessionsTx(ctx context.Context, tx *sql.Tx, affectedSessions map[string]struct{}) error {
	stmt, err := tx.PrepareContext(ctx, `
UPDATE sessions SET
    op_count = (SELECT COUNT(*) FROM operations o WHERE o.session_id = sessions.session_id),
    cmd_count = (SELECT COUNT(*) FROM command_runs c WHERE c.session_id = sessions.session_id),
    file_count = (SELECT COUNT(*) FROM file_accesses f WHERE f.session_id = sessions.session_id),
    pr_count = (SELECT COUNT(*) FROM pull_requests p WHERE p.session_id = sessions.session_id)
WHERE session_id = ?`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	sids := make([]string, 0, len(affectedSessions))
	for sid := range affectedSessions {
		sids = append(sids, sid)
	}
	sort.Strings(sids)
	for _, sid := range sids {
		if _, err := stmt.ExecContext(ctx, sid); err != nil {
			return fmt.Errorf("session %s: %w", sid, err)
		}
	}
	return nil
}

func (s *ActivityStore) deleteSQLiteBatches(ctx context.Context, maxBatches, batchSize int, affectedSessions map[string]struct{}, query string, args ...any) (int64, bool) {
	if maxBatches <= 0 {
		maxBatches = defaultAuditPruneMaxBatch
	}
	var totalDeleted int64
	hasMore := false
	for batch := 0; batch < maxBatches; batch++ {
		if s.closed || ctx.Err() != nil {
			break
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			slog.Warn("agent: failed to begin sqlite prune batch tx", "error", err)
			break
		}
		n, sessions, err := execDeleteReturningSessions(ctx, tx, query, args...)
		if err != nil {
			_ = tx.Rollback()
			slog.Warn("agent: failed sqlite prune batch", "error", err)
			break
		}
		if err := tx.Commit(); err != nil {
			slog.Warn("agent: failed to commit sqlite prune batch", "error", err)
			break
		}
		if affectedSessions != nil {
			for _, sid := range sessions {
				affectedSessions[sid] = struct{}{}
			}
		}
		totalDeleted += n
		if n < int64(batchSize) {
			break
		}
		if batch == maxBatches-1 {
			hasMore = true
		}
	}
	return totalDeleted, hasMore
}

func (s *ActivityStore) pruneTableToCap(ctx context.Context, table, countQuery, deleteBatchQuery string, maxRows, batchSize, maxBatches int, affectedSessions map[string]struct{}) (int64, bool) {
	if maxRows <= 0 {
		return 0, false
	}
	if maxBatches <= 0 {
		maxBatches = defaultAuditPruneMaxBatch
	}
	var count int
	if err := s.db.QueryRowContext(ctx, countQuery).Scan(&count); err != nil {
		slog.Warn("agent: failed to count sqlite table for capacity prune", "table", table, "error", err)
		return 0, false
	}
	excess := count - maxRows
	if excess <= 0 {
		return 0, false
	}
	var totalDeleted int64
	for batch := 0; batch < maxBatches && excess > 0; batch++ {
		if s.closed || ctx.Err() != nil {
			break
		}
		limit := batchSize
		if excess < limit {
			limit = excess
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			slog.Warn("agent: failed to begin capacity prune tx", "table", table, "error", err)
			break
		}
		n, sessions, err := execDeleteReturningSessions(ctx, tx, deleteBatchQuery, limit)
		if err != nil {
			_ = tx.Rollback()
			slog.Warn("agent: failed capacity prune batch", "table", table, "error", err)
			break
		}
		if err := tx.Commit(); err != nil {
			slog.Warn("agent: failed to commit capacity prune tx", "table", table, "error", err)
			break
		}
		if affectedSessions != nil {
			for _, sid := range sessions {
				affectedSessions[sid] = struct{}{}
			}
		}
		totalDeleted += n
		if n == 0 {
			break
		}
		excess -= int(n)
	}
	return totalDeleted, excess > 0
}

func (s *ActivityStore) sqlitePageStats(ctx context.Context) (pageCount, freelistCount, pageSize int64, err error) {
	if err = s.db.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pageCount); err != nil {
		return 0, 0, 0, err
	}
	if err = s.db.QueryRowContext(ctx, "PRAGMA freelist_count").Scan(&freelistCount); err != nil {
		return 0, 0, 0, err
	}
	if err = s.db.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize); err != nil {
		return 0, 0, 0, err
	}
	return pageCount, freelistCount, pageSize, nil
}

func (s *ActivityStore) sqliteLiveBytes(ctx context.Context) (int64, error) {
	pageCount, freelistCount, pageSize, err := s.sqlitePageStats(ctx)
	if err != nil {
		return 0, err
	}
	livePages := pageCount - freelistCount
	if livePages < 0 {
		livePages = 0
	}
	return livePages * pageSize, nil
}

// sqlitePhysicalBytes returns the combined on-disk size of agent.db, agent.db-wal, and agent.db-shm.
func (s *ActivityStore) sqlitePhysicalBytes() int64 {
	if s == nil || s.dbPath == "" {
		return 0
	}
	var total int64
	for _, p := range []string{s.dbPath, s.dbPath + "-wal", s.dbPath + "-shm"} {
		if fi, err := os.Stat(p); err == nil {
			total += fi.Size()
		}
	}
	return total
}

func (s *ActivityStore) pruneExpiredSQLite() {
	_ = s.pruneExpiredSQLiteWithOptions(defaultAuditPruneMaxBatch, true)
}

func (s *ActivityStore) pruneExpiredSQLiteWithBudget(maxBatches int) bool {
	return s.pruneExpiredSQLiteWithOptions(maxBatches, true)
}

func (s *ActivityStore) pruneExpiredSQLiteWithOptions(maxBatches int, allowCompact bool) bool {
	if s == nil || s.db == nil {
		return false
	}
	if maxBatches <= 0 {
		maxBatches = defaultAuditPruneMaxBatch
	}
	batchSize := s.pruneBatchLimit()
	baseCtx := s.pruneCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, sqliteOpTimeout*2)
	defer cancel()

	var totalDeleted int64
	hasMore := false
	affectedSessions := make(map[string]struct{})
	if s.cfg.RetentionDays > 0 {
		cutoff := formatSQLiteTime(s.now().AddDate(0, 0, -s.cfg.RetentionDays))
		// Incremental age-based pruning in bounded batches (cascades to command_runs & file_accesses).
		n, more := s.deleteSQLiteBatches(ctx, maxBatches, batchSize, affectedSessions, `
DELETE FROM operations WHERE id IN (
    SELECT id FROM operations WHERE created_at < ? ORDER BY created_at ASC, id ASC LIMIT ?
) RETURNING session_id`, cutoff, batchSize)
		totalDeleted += n
		hasMore = hasMore || more
		n, more = s.deleteSQLiteBatches(ctx, maxBatches, batchSize, affectedSessions, `
DELETE FROM command_runs WHERE id IN (
    SELECT id FROM command_runs WHERE finished_at < ? ORDER BY finished_at ASC, id ASC LIMIT ?
) RETURNING session_id`, cutoff, batchSize)
		totalDeleted += n
		hasMore = hasMore || more
		n, more = s.deleteSQLiteBatches(ctx, maxBatches, batchSize, affectedSessions, `
DELETE FROM file_accesses WHERE id IN (
    SELECT id FROM file_accesses WHERE created_at < ? ORDER BY created_at ASC, id ASC LIMIT ?
) RETURNING session_id`, cutoff, batchSize)
		totalDeleted += n
		hasMore = hasMore || more
	}

	// Pull requests outlive short-lived operation logs (via ON DELETE SET NULL) so recent PR
	// history stays visible, while still obeying a bounded retention window (default 30d).
	prRetentionDays := s.prRetentionDays
	if prRetentionDays <= 0 {
		prRetentionDays = defaultAuditPRRetentionDays
	}
	if s.cfg.RetentionDays > prRetentionDays {
		prRetentionDays = s.cfg.RetentionDays
	}
	prCutoff := formatSQLiteTime(s.now().AddDate(0, 0, -prRetentionDays))
	n, more := s.deleteSQLiteBatches(ctx, maxBatches, batchSize, affectedSessions, `
DELETE FROM pull_requests WHERE id IN (
    SELECT id FROM pull_requests WHERE updated_at < ? ORDER BY updated_at ASC, id ASC LIMIT ?
) RETURNING session_id`, prCutoff, batchSize)
	totalDeleted += n
	hasMore = hasMore || more

	// Capacity-based incremental pruning for command_runs, file_accesses, pull_requests, and operations.
	n, more = s.pruneTableToCap(ctx, "command_runs",
		"SELECT COUNT(*) FROM command_runs",
		"DELETE FROM command_runs WHERE id IN (SELECT id FROM command_runs ORDER BY finished_at ASC, id ASC LIMIT ?) RETURNING session_id",
		s.maxCommandRuns, batchSize, maxBatches, affectedSessions)
	totalDeleted += n
	hasMore = hasMore || more
	n, more = s.pruneTableToCap(ctx, "file_accesses",
		"SELECT COUNT(*) FROM file_accesses",
		"DELETE FROM file_accesses WHERE id IN (SELECT id FROM file_accesses ORDER BY created_at ASC, id ASC LIMIT ?) RETURNING session_id",
		s.maxFileAccesses, batchSize, maxBatches, affectedSessions)
	totalDeleted += n
	hasMore = hasMore || more
	n, more = s.pruneTableToCap(ctx, "pull_requests",
		"SELECT COUNT(*) FROM pull_requests",
		"DELETE FROM pull_requests WHERE id IN (SELECT id FROM pull_requests ORDER BY updated_at ASC, id ASC LIMIT ?) RETURNING session_id",
		s.maxPullRequests, batchSize, maxBatches, affectedSessions)
	totalDeleted += n
	hasMore = hasMore || more
	n, more = s.pruneTableToCap(ctx, "operations",
		"SELECT COUNT(*) FROM operations",
		"DELETE FROM operations WHERE id IN (SELECT id FROM operations ORDER BY created_at ASC, id ASC LIMIT ?) RETURNING session_id",
		s.maxOperations, batchSize, maxBatches, affectedSessions)
	totalDeleted += n
	hasMore = hasMore || more

	// Soft live-data size ceiling: trim oldest operations incrementally only when live allocated
	// SQLite pages ((page_count - freelist_count) * page_size) exceed effectiveLiveCap, so freelist
	// pages left behind by prior deletes never wipe unexpired operations down to 0 (AUD-400-P0-02).
	effectiveLiveCap := s.maxDBBytes
	if s.maxPhysicalDBBytes > 0 {
		halfPhys := s.maxPhysicalDBBytes / 2
		if effectiveLiveCap <= 0 || (halfPhys > 0 && halfPhys < effectiveLiveCap) {
			effectiveLiveCap = halfPhys
		}
	}
	if effectiveLiveCap > 0 {
		if liveBytes, err := s.sqliteLiveBytes(ctx); err == nil && liveBytes > effectiveLiveCap {
			n, more = s.deleteSQLiteBatches(ctx, maxBatches, batchSize, affectedSessions, `
DELETE FROM operations WHERE id IN (
    SELECT id FROM operations ORDER BY created_at ASC, id ASC LIMIT ?
) RETURNING session_id`, batchSize)
			totalDeleted += n
			hasMore = hasMore || more
		}
	}

	if totalDeleted > 0 {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			slog.Warn("agent: failed to begin sqlite post-prune tx", "error", err)
			return hasMore
		}
		defer func() { _ = tx.Rollback() }()
		if len(affectedSessions) > 0 {
			if err := recountAffectedSessionsTx(ctx, tx, affectedSessions); err != nil {
				slog.Warn("agent: failed to recompute session counters after prune", "error", err)
				return hasMore
			}
		}
		if s.cfg.RetentionDays > 0 {
			cutoff := formatSQLiteTime(s.now().AddDate(0, 0, -s.cfg.RetentionDays))
			if _, err := tx.ExecContext(ctx, `
DELETE FROM sessions
WHERE last_active_at < ?
  AND NOT EXISTS (SELECT 1 FROM operations o WHERE o.session_id = sessions.session_id)`, cutoff); err != nil {
				slog.Warn("agent: failed to prune expired sessions", "error", err)
				return hasMore
			}
		}
		if err := tx.Commit(); err != nil {
			slog.Warn("agent: failed to commit sqlite post-prune tx", "error", err)
			return hasMore
		}
		var busy, logPages, checkpointed int
		_ = s.db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)").Scan(&busy, &logPages, &checkpointed)
	} else if s.cfg.RetentionDays > 0 {
		cutoff := formatSQLiteTime(s.now().AddDate(0, 0, -s.cfg.RetentionDays))
		_, _ = s.db.ExecContext(ctx, `
DELETE FROM sessions
WHERE last_active_at < ?
  AND NOT EXISTS (SELECT 1 FROM operations o WHERE o.session_id = sessions.session_id)`, cutoff)
	}

	if allowCompact && s.manageCleanShutdown {
		if compactMore := s.compactSQLiteLocked(ctx, baseCtx, totalDeleted, hasMore); compactMore {
			hasMore = true
		}
	}
	return hasMore
}

// compactSQLiteLocked reclaims SQLite freelist pages incrementally and enforces the physical
// on-disk ceiling (maxPhysicalDBBytes, default 128 MiB) without blocking cold startup.
func (s *ActivityStore) compactSQLiteLocked(ctx, baseCtx context.Context, totalDeleted int64, pruneHasMore bool) bool {
	if s == nil || s.db == nil || s.closed || ctx.Err() != nil {
		return false
	}

	var autoVacuum int
	_ = s.db.QueryRowContext(ctx, "PRAGMA auto_vacuum").Scan(&autoVacuum)

	// 1. Routine incremental reclamation after deletes when freelist exceeds incrementalMinBytes.
	if totalDeleted > 0 && autoVacuum == 2 && s.incrementalMinBytes > 0 {
		if _, freelistCount, pageSize, err := s.sqlitePageStats(ctx); err == nil && freelistCount*pageSize >= s.incrementalMinBytes {
			if _, err := s.db.ExecContext(ctx, fmt.Sprintf("PRAGMA incremental_vacuum(%d)", defaultAuditIncrementalVacuumStep)); err != nil {
				slog.Warn("agent: routine incremental_vacuum failed", "path", s.dbPath, "error", err)
			} else {
				var busy, logPages, checkpointed int
				_ = s.db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logPages, &checkpointed)
				tightenSQLitePermissions(s.dbPath)
			}
		}
	}

	// 2. Hard physical size ceiling enforcement (agent.db + -wal + -shm <= maxPhysicalDBBytes).
	if s.maxPhysicalDBBytes <= 0 {
		return false
	}
	physBefore := s.sqlitePhysicalBytes()
	if physBefore <= s.maxPhysicalDBBytes {
		return false
	}

	// First try truncating WAL to reclaim WAL bloat cheaply.
	var busy, logPages, checkpointed int
	_ = s.db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logPages, &checkpointed)
	physNow := s.sqlitePhysicalBytes()
	if physNow <= s.maxPhysicalDBBytes {
		tightenSQLitePermissions(s.dbPath)
		return false
	}

	// If logical pruning still has remaining batches to delete, finish draining rows before
	// running a full VACUUM so we only rebuild the file once.
	if pruneHasMore {
		return true
	}

	// If the DB uses INCREMENTAL auto_vacuum and has freelist pages, reclaim them in bounded steps.
	if autoVacuum == 2 {
		_, freelistBefore, _, statsErr := s.sqlitePageStats(ctx)
		if statsErr == nil && freelistBefore > 0 {
			if _, err := s.db.ExecContext(ctx, fmt.Sprintf("PRAGMA incremental_vacuum(%d)", defaultAuditPhysicalVacuumStep)); err != nil {
				slog.Warn("agent: physical-cap incremental_vacuum failed", "path", s.dbPath, "error", err)
			} else {
				_ = s.db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logPages, &checkpointed)
				tightenSQLitePermissions(s.dbPath)
				physAfterInc := s.sqlitePhysicalBytes()
				if physAfterInc <= s.maxPhysicalDBBytes {
					slog.Info("agent: compacted sqlite audit db via incremental_vacuum",
						"path", s.dbPath, "before_bytes", physBefore, "after_bytes", physAfterInc)
					return false
				}
				if _, freelistAfter, _, afterErr := s.sqlitePageStats(ctx); afterErr == nil && freelistAfter > 0 && freelistAfter < freelistBefore {
					return true
				}
			}
		}
	}

	// Fallback: legacy auto_vacuum=0 DBs or fragmented files exceeding maxPhysicalDBBytes.
	// Respect cooldown to prevent tight VACUUM loops if live data or an external reader pins size.
	cooldown := s.vacuumCooldown
	if cooldown <= 0 {
		cooldown = defaultAuditVacuumCooldown
	}
	now := s.now()
	if !s.lastVacuumAt.IsZero() && now.Sub(s.lastVacuumAt) < cooldown {
		return false
	}
	s.lastVacuumAt = now

	vacCtx, vacCancel := context.WithTimeout(baseCtx, sqliteVacuumTimeout)
	defer vacCancel()
	if autoVacuum != 2 {
		if _, err := s.db.ExecContext(vacCtx, "PRAGMA auto_vacuum = INCREMENTAL"); err != nil {
			slog.Warn("agent: failed to set auto_vacuum=INCREMENTAL before auto vacuum", "path", s.dbPath, "error", err)
		}
	}
	if _, err := s.db.ExecContext(vacCtx, "VACUUM"); err != nil {
		slog.Warn("agent: auto vacuum failed", "path", s.dbPath, "before_bytes", physBefore, "error", err)
		return false
	}
	_ = s.db.QueryRowContext(vacCtx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logPages, &checkpointed)
	tightenSQLitePermissions(s.dbPath)
	physAfter := s.sqlitePhysicalBytes()
	slog.Info("agent: compacted sqlite audit db via VACUUM",
		"path", s.dbPath, "before_bytes", physBefore, "after_bytes", physAfter)
	return false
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
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		slog.Warn("agent: failed to begin legacy backfill tx", "error", err)
		return
	}
	defer func() { _ = tx.Rollback() }()

	// Always perform idempotent INSERT OR IGNORE backfill when legacy_backfill_done != '1'
	// even if a short-lived CLI command wrote rows prior to the daemon's first start (P1-GC-03).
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
			argvJSON, cwd := extractCommandArgsWithResult(rec.Tool, rec.Action, rawArgs, rawResult, s.sanitizeString)
			if rec.ArgvPreview == "" && argvJSON != "[]" {
				rec.ArgvPreview = argvPreviewFromJSON(argvJSON)
			}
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
	// Reclaim freed pages under a dedicated maintenance timeout decoupled from sqliteOpTimeout (8s).
	// Prefer PRAGMA incremental_vacuum when auto_vacuum=INCREMENTAL (2) to avoid rebuilding the entire DB file;
	// fall back to full VACUUM only for legacy auto_vacuum=0 DBs or when incremental reclamation fails.
	vacCtx, vacCancel := context.WithTimeout(context.Background(), sqliteVacuumTimeout)
	defer vacCancel()
	var autoVacuum int
	_ = s.db.QueryRowContext(vacCtx, "PRAGMA auto_vacuum").Scan(&autoVacuum)
	reclaimedIncrementally := false
	if autoVacuum == 2 {
		if _, err := s.db.ExecContext(vacCtx, "PRAGMA incremental_vacuum"); err != nil {
			slog.Warn("agent: incremental_vacuum after clear failed; falling back to VACUUM", "error", err)
		} else {
			reclaimedIncrementally = true
		}
	}
	if !reclaimedIncrementally {
		if _, err := s.db.ExecContext(vacCtx, "VACUUM"); err != nil {
			slog.Warn("agent: vacuum after clear failed", "error", err)
		}
	}
	var busy, logPages, checkpointed int
	if err := s.db.QueryRowContext(vacCtx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logPages, &checkpointed); err != nil {
		slog.Warn("agent: wal_checkpoint after clear failed", "error", err)
	}
	tightenSQLitePermissions(s.dbPath)
	return nil
}
