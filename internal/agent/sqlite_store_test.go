package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/dervgen/graft-common/redact"
)

func TestActivitySQLiteSessionsCommandsFilesPRs(t *testing.T) {
	dir := t.TempDir()
	red := redact.NewRedactor()
	red.RegisterSecret("super_secret_sqlite_token")

	st, err := NewActivityStore(dir, LoggingConfig{
		Level:         "info",
		PayloadMode:   "preview",
		RetentionDays: 30,
		MaxFileMB:     10,
	}, red)
	if err != nil {
		t.Fatalf("NewActivityStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	if st.DBPath() == "" {
		t.Fatal("expected non-empty SQLite DBPath")
	}
	if _, err := os.Stat(st.DBPath()); err != nil {
		t.Fatalf("expected agent.db to exist: %v", err)
	}

	// Verify WAL journal mode is active.
	var mode string
	if err := st.db.QueryRow("PRAGMA journal_mode;").Scan(&mode); err != nil {
		t.Fatalf("PRAGMA journal_mode: %v", err)
	}
	if !strings.EqualFold(mode, "wal") {
		t.Fatalf("expected WAL journal mode, got %q", mode)
	}

	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	if err := st.RecordOperation(OperationRecord{
		Timestamp:     t0,
		Event:         "tool_call",
		CallID:        "call_1",
		SessionID:     "sess_alpha",
		WorkspaceID:   "ws_demo",
		Repo:          "acme/app",
		Tool:          "edit_file",
		Action:        "replace",
		Status:        "ok",
		DurationMS:    42,
		AccessedPaths: []string{"internal/auth/oauth.go", "internal/auth/oauth_test.go"},
		ArgsPreview:   `{"path":"internal/auth/oauth.go"}`,
		ResultPreview: "updated with super_secret_sqlite_token",
	}); err != nil {
		t.Fatalf("RecordOperation edit_file: %v", err)
	}
	if err := st.RecordOperation(OperationRecord{
		Timestamp:     t0.Add(time.Second),
		Event:         "tool_call",
		CallID:        "call_2",
		SessionID:     "sess_alpha",
		WorkspaceID:   "ws_demo",
		Repo:          "acme/app",
		Tool:          "run_command",
		Action:        "run",
		Status:        "ok",
		ExitCode:      0,
		DurationMS:    1200,
		ArgvPreview:   "go test ./internal/auth/... super_secret_sqlite_token",
		ArgsPreview:   `{"argv":["go","test","./internal/auth/..."],"cwd":"."}`,
		ResultPreview: "PASS ok",
	}); err != nil {
		t.Fatalf("RecordOperation run_command: %v", err)
	}
	prSubmitJSON := `{"pushed":true,"branch":"feat/pg","head_sha":"abc123","pr_existed":false,"pr":{"number":42,"url":"https://github.com/acme/app/pull/42","title":"feat: postgres storage","base_branch":"main","head":"feat/pg"}}`
	if err := st.RecordOperation(OperationRecord{
		Timestamp:     t0.Add(2 * time.Second),
		Event:         "tool_call",
		CallID:        "call_3",
		SessionID:     "sess_alpha",
		WorkspaceID:   "ws_demo",
		Repo:          "acme/app",
		Tool:          "github_submit_pr",
		Action:        "submit_pr",
		Status:        "ok",
		DurationMS:    800,
		ResultPreview: prSubmitJSON,
	}); err != nil {
		t.Fatalf("RecordOperation github_submit_pr: %v", err)
	}
	// Duplicate push updates existing PR #42 rather than inserting a duplicate row.
	prUpdateJSON := `{"pushed":true,"branch":"feat/pg","head_sha":"def456","pr_existed":true,"pr":{"number":42,"url":"https://github.com/acme/app/pull/42","title":"feat: postgres storage","base_branch":"main","head":"feat/pg"}}`
	if err := st.RecordOperation(OperationRecord{
		Timestamp:     t0.Add(3 * time.Second),
		Event:         "tool_call",
		CallID:        "call_4",
		SessionID:     "sess_alpha",
		WorkspaceID:   "ws_demo",
		Repo:          "acme/app",
		Tool:          "github_submit_pr",
		Action:        "submit_pr",
		Status:        "ok",
		DurationMS:    600,
		ResultPreview: prUpdateJSON,
	}); err != nil {
		t.Fatalf("RecordOperation github_submit_pr update: %v", err)
	}
	if !isCommandTool("run_tests") || !isCommandTool("run_check") || !isCommandTool("format_code") ||
		!isCommandTool("build_project") || !isCommandTool("run_recipe") || !isCommandTool("manage_deps") ||
		!isCommandTool("run_custom") || !isCommandTool("ssh_run_task") || !isCommandTool("colab_run_task") {
		t.Fatal("expected all semantic exec tools to be classified as command tools")
	}
	if isCommandTool("read_file") || isCommandTool("inspect_file") || isCommandTool("task_status") {
		t.Fatal("read-only tools must not be classified as command tools")
	}
	if got := commandRunnerFor("ssh_run_task", "linux_bwrap"); got != "ssh" {
		t.Fatalf("commandRunnerFor(ssh_run_task) = %q, want ssh", got)
	}
	if got := commandRunnerFor("colab_run_task", "linux_bwrap"); got != "colab" {
		t.Fatalf("commandRunnerFor(colab_run_task) = %q, want colab", got)
	}
	if got := commandRunnerFor("run_tests", "linux_bwrap"); got != "linux_bwrap" {
		t.Fatalf("commandRunnerFor(run_tests) = %q, want linux_bwrap", got)
	}
	if argvJSON, _ := extractCommandArgsWithResult("run_check", "run_check", `{"tool":"go","targets":["version"]}`, `{"argv":["go","version"],"exit_code":0}`, nil); argvJSON != `["go","version"]` {
		t.Fatalf("extractCommandArgsWithResult(run_check) = %q, want [\"go\",\"version\"]", argvJSON)
	}
	if argvJSON, _ := extractCommandArgsWithResult("read_file", "read", `{"path":"a.go"}`, `{"argv":["should","ignore"]}`, nil); argvJSON != "[]" {
		t.Fatalf("extractCommandArgsWithResult(read_file) = %q, want []", argvJSON)
	}
	if prev := argvPreviewFromJSON(`["go","version"]`); prev != "go version" {
		t.Fatalf("argvPreviewFromJSON = %q, want \"go version\"", prev)
	}

	// Verify session summary counters.
	sessions, sessTotal, err := st.QuerySessions(SessionFilter{Limit: 10})
	if err != nil || sessTotal != 1 || len(sessions) != 1 {
		t.Fatalf("QuerySessions: total=%d len=%d err=%v", sessTotal, len(sessions), err)
	}
	if sessions[0].OpCount != 4 || sessions[0].CmdCount != 1 || sessions[0].FileCount != 2 || sessions[0].PRCount != 2 || sessions[0].Branch != "feat/pg" {
		t.Fatalf("unexpected session summary: %+v", sessions[0])
	}

	// Verify command runs and secret redaction.
	cmds, cmdTotal, err := st.QueryCommands(CommandFilter{SessionID: "sess_alpha"})
	if err != nil || cmdTotal != 1 || len(cmds) != 1 {
		t.Fatalf("QueryCommands: total=%d len=%d err=%v", cmdTotal, len(cmds), err)
	}
	if strings.Contains(cmds[0].ArgvPreview, "super_secret_sqlite_token") {
		t.Fatalf("secret leaked into command_runs: %q", cmds[0].ArgvPreview)
	}

	// Verify file accesses and access_kind classification.
	files, fTotal, err := st.QueryFileAccesses(FileAccessFilter{Path: "oauth.go", AccessKind: "edit"})
	if err != nil || fTotal != 1 || len(files) != 1 {
		t.Fatalf("QueryFileAccesses: total=%d len=%d err=%v", fTotal, len(files), err)
	}

	// Verify PR dedup & updated head_sha/status.
	prs, prTotal, err := st.QueryPullRequests(PRFilter{Repo: "acme/app"})
	if err != nil || prTotal != 1 || len(prs) != 1 {
		t.Fatalf("QueryPullRequests: total=%d len=%d err=%v", prTotal, len(prs), err)
	}
	if prs[0].PRNumber != 42 || prs[0].HeadSHA != "def456" || prs[0].Status != "updated" {
		t.Fatalf("unexpected PR record: %+v", prs[0])
	}

	// Verify concurrent writes + reads under WAL.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = st.RecordOperation(OperationRecord{
				Event:     "tool_call",
				SessionID: "sess_conc",
				Tool:      "read_file",
				Status:    "ok",
				AccessedPaths: []string{
					"README.md",
				},
			})
			_, _, _ = st.QueryOperations(OperationFilter{Limit: 10})
		}()
	}
	wg.Wait()

	// Verify metadata PayloadMode still extracts PR details before truncating ResultPreview.
	metaDir := t.TempDir()
	metaSt, err := NewActivityStore(metaDir, LoggingConfig{PayloadMode: "metadata"}, red)
	if err != nil {
		t.Fatalf("NewActivityStore metadata: %v", err)
	}
	defer func() { _ = metaSt.Close() }()
	_ = metaSt.RecordOperation(OperationRecord{
		Event:         "tool_call",
		SessionID:     "sess_meta",
		Repo:          "acme/meta",
		Tool:          "github_submit_pr",
		Status:        "ok",
		ResultPreview: prSubmitJSON,
	})
	metaOps, _, _ := metaSt.QueryOperations(OperationFilter{Limit: 5})
	if len(metaOps) == 1 && metaOps[0].ResultPreview != "" {
		t.Fatalf("expected empty ResultPreview in metadata mode, got %q", metaOps[0].ResultPreview)
	}
	metaPRs, metaPRTotal, err := metaSt.QueryPullRequests(PRFilter{SessionID: "sess_meta"})
	if err != nil || metaPRTotal != 1 || metaPRs[0].PRNumber != 42 {
		t.Fatalf("expected PR metadata captured even in metadata mode: total=%d prs=%+v err=%v", metaPRTotal, metaPRs, err)
	}
}

func TestActivitySQLiteBackfillLegacyJSONL(t *testing.T) {
	dir := t.TempDir()
	legacy := OperationRecord{
		ID:            "op_legacy1",
		Timestamp:     time.Now().UTC().Add(-24 * time.Hour),
		Event:         "tool_call",
		SessionID:     "sess_legacy",
		WorkspaceID:   "ws_old",
		Repo:          "acme/legacy",
		Tool:          "read_file",
		Status:        "ok",
		AccessedPaths: []string{"go.mod"},
	}
	raw, _ := json.Marshal(legacy)
	if err := os.WriteFile(filepath.Join(dir, operationsFileName), append(raw, '\n'), 0o600); err != nil {
		t.Fatalf("write legacy operations.jsonl: %v", err)
	}
	st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 30}, redact.NewRedactor())
	if err != nil {
		t.Fatalf("NewActivityStore backfill: %v", err)
	}
	defer func() { _ = st.Close() }()

	ops, total, err := st.QueryOperations(OperationFilter{SessionID: "sess_legacy"})
	if err != nil || total != 1 || ops[0].ID != "op_legacy1" {
		t.Fatalf("expected backfilled op_legacy1, total=%d ops=%+v err=%v", total, ops, err)
	}
	files, fTotal, err := st.QueryFileAccesses(FileAccessFilter{Path: "go.mod"})
	if err != nil || fTotal != 1 || files[0].AccessKind != "read" {
		t.Fatalf("expected backfilled file access, total=%d files=%+v err=%v", fTotal, files, err)
	}
}

func TestSQLiteMigrationsFKIndexesAndChecksum(t *testing.T) {
	dir := t.TempDir()
	st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 30}, redact.NewRedactor())
	if err != nil {
		t.Fatalf("NewActivityStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	for _, idx := range []string{
		"idx_command_runs_operation_id",
		"idx_file_accesses_operation_id",
		"idx_file_accesses_created_id",
		"idx_pull_requests_operation_id",
		"idx_agent_incidents_occurred_id",
		"idx_sessions_client_session",
		"idx_operations_client_session",
		"idx_operations_parent_session",
		"idx_cloud_leases_due",
		"idx_cloud_leases_reuse",
	} {
		var name string
		if err := st.db.QueryRow("SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?", idx).Scan(&name); err != nil {
			t.Fatalf("expected index %s to exist: %v", idx, err)
		}
	}

	var migCount, withChecksum int
	if err := st.db.QueryRow("SELECT COUNT(*), COUNT(NULLIF(checksum, '')) FROM schema_migrations").Scan(&migCount, &withChecksum); err != nil {
		t.Fatalf("query schema_migrations: %v", err)
	}
	if migCount != 4 || migCount != withChecksum {
		t.Fatalf("expected 4 migrations with checksums, got count=%d withChecksum=%d", migCount, withChecksum)
	}

	// Simulate legacy schema_migrations row without checksum -> backfilled on re-migrate.
	if _, err := st.db.Exec("UPDATE schema_migrations SET checksum = '' WHERE version = 1"); err != nil {
		t.Fatalf("clear checksum: %v", err)
	}
	if err := migrateAuditSQLite(t.Context(), st.db); err != nil {
		t.Fatalf("re-migrate backfill checksum: %v", err)
	}
	var cs string
	if err := st.db.QueryRow("SELECT checksum FROM schema_migrations WHERE version = 1").Scan(&cs); err != nil || cs == "" {
		t.Fatalf("expected checksum backfill for v1, got %q err=%v", cs, err)
	}

	// Tampered checksum must fail closed.
	if _, err := st.db.Exec("UPDATE schema_migrations SET checksum = 'deadbeef' WHERE version = 1"); err != nil {
		t.Fatalf("tamper checksum: %v", err)
	}
	if err := migrateAuditSQLite(t.Context(), st.db); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch error, got %v", err)
	}

	// Duplicate migration versions must be rejected.
	dupFS := fstest.MapFS{
		"migrations/0001_a.sql": {Data: []byte("SELECT 1;")},
		"migrations/0001_b.sql": {Data: []byte("SELECT 2;")},
	}
	if _, err := parseAuditMigrationsFS(dupFS); err == nil || !strings.Contains(err.Error(), "duplicate sqlite migration version") {
		t.Fatalf("expected duplicate version error, got %v", err)
	}

	// Verify FK lookups on child tables use the new operation_id indexes (not full table scans).
	for _, tc := range []struct {
		query string
		want  string
	}{
		{"EXPLAIN QUERY PLAN DELETE FROM command_runs WHERE operation_id = 'op_x'", "idx_command_runs_operation_id"},
		{"EXPLAIN QUERY PLAN DELETE FROM file_accesses WHERE operation_id = 'op_x'", "idx_file_accesses_operation_id"},
		{"EXPLAIN QUERY PLAN SELECT id FROM pull_requests WHERE operation_id = 'op_x'", "idx_pull_requests_operation_id"},
	} {
		var plan strings.Builder
		func() {
			rows, err := st.db.Query(tc.query)
			if err != nil {
				t.Fatalf("%s: %v", tc.query, err)
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var id, parent, notUsed int
				var detail string
				if sErr := rows.Scan(&id, &parent, &notUsed, &detail); sErr != nil {
					t.Fatalf("scan plan: %v", sErr)
				}
				plan.WriteString(detail)
				plan.WriteByte('\n')
			}
			if rErr := rows.Err(); rErr != nil {
				t.Fatalf("%s rows err: %v", tc.query, rErr)
			}
		}()
		if !strings.Contains(plan.String(), tc.want) {
			t.Fatalf("expected query plan for %q to use %s, got:\n%s", tc.query, tc.want, plan.String())
		}
	}

	// Simulate upgrading a legacy schema_migrations table that lacks the checksum column.
	legacyPath := filepath.Join(t.TempDir(), "legacy.db")
	legacyDB, err := sql.Open("sqlite", buildSQLiteDSN(legacyPath))
	if err != nil {
		t.Fatalf("open legacy sqlite: %v", err)
	}
	defer func() { _ = legacyDB.Close() }()
	if _, err := legacyDB.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatalf("create legacy schema_migrations: %v", err)
	}
	migs, err := loadAuditMigrations()
	if err != nil {
		t.Fatalf("loadAuditMigrations: %v", err)
	}
	for _, m := range migs {
		if _, err := legacyDB.Exec(m.sql); err != nil {
			t.Fatalf("apply legacy migration %s: %v", m.name, err)
		}
		if _, err := legacyDB.Exec("INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, '2026-12-20T00:00:00Z')", m.version, m.name); err != nil {
			t.Fatalf("record legacy migration %s: %v", m.name, err)
		}
	}
	if err := migrateAuditSQLite(t.Context(), legacyDB); err != nil {
		t.Fatalf("upgrade legacy sqlite: %v", err)
	}
	var upTotal, upWithCS int
	if err := legacyDB.QueryRow("SELECT COUNT(*), COUNT(NULLIF(checksum, '')) FROM schema_migrations").Scan(&upTotal, &upWithCS); err != nil {
		t.Fatalf("query upgraded schema_migrations: %v", err)
	}
	if upTotal != len(migs) || upWithCS != len(migs) {
		t.Fatalf("expected %d upgraded migrations with checksums, got total=%d withCS=%d", len(migs), upTotal, upWithCS)
	}

	// Verify FK enforcement (ON DELETE CASCADE / SET NULL) and baseline CHECK constraints.
	if _, err := st.db.Exec(`INSERT INTO operations (id, event, status, is_error, duration_ms, created_at) VALUES ('op_fk', 'tool_call', 'ok', 0, 5, '2026-12-23T00:00:00Z')`); err != nil {
		t.Fatalf("insert op_fk: %v", err)
	}
	if _, err := st.db.Exec(`INSERT INTO command_runs (id, operation_id, started_at, finished_at) VALUES ('cmd_fk', 'op_fk', '2026-12-23T00:00:00Z', '2026-12-23T00:00:01Z')`); err != nil {
		t.Fatalf("insert cmd_fk: %v", err)
	}
	if _, err := st.db.Exec(`INSERT INTO file_accesses (operation_id, path, access_kind, created_at) VALUES ('op_fk', 'a.go', 'read', '2026-12-23T00:00:00Z')`); err != nil {
		t.Fatalf("insert fa_fk: %v", err)
	}
	if _, err := st.db.Exec(`INSERT INTO pull_requests (id, operation_id, created_at, updated_at) VALUES ('pr_fk', 'op_fk', '2026-12-23T00:00:00Z', '2026-12-23T00:00:00Z')`); err != nil {
		t.Fatalf("insert pr_fk: %v", err)
	}
	if _, err := st.db.Exec(`DELETE FROM operations WHERE id = 'op_fk'`); err != nil {
		t.Fatalf("delete op_fk: %v", err)
	}
	var cmdLeft, faLeft int
	var prOpID sql.NullString
	if err := st.db.QueryRow("SELECT COUNT(*) FROM command_runs WHERE id = 'cmd_fk'").Scan(&cmdLeft); err != nil || cmdLeft != 0 {
		t.Fatalf("expected command_runs cascade delete, left=%d err=%v", cmdLeft, err)
	}
	if err := st.db.QueryRow("SELECT COUNT(*) FROM file_accesses WHERE operation_id = 'op_fk'").Scan(&faLeft); err != nil || faLeft != 0 {
		t.Fatalf("expected file_accesses cascade delete, left=%d err=%v", faLeft, err)
	}
	if err := st.db.QueryRow("SELECT operation_id FROM pull_requests WHERE id = 'pr_fk'").Scan(&prOpID); err != nil || prOpID.Valid {
		t.Fatalf("expected pull_requests.operation_id SET NULL, got %+v err=%v", prOpID, err)
	}
	for _, badSQL := range []string{
		`INSERT INTO sessions (session_id, status, started_at, last_active_at) VALUES ('s_bad', 'bogus', '2026-12-23T00:00:00Z', '2026-12-23T00:00:00Z')`,
		`INSERT INTO operations (id, event, status, is_error, created_at) VALUES ('op_bad', 'tool_call', 'ok', 2, '2026-12-23T00:00:00Z')`,
		`INSERT INTO agent_incidents (id, occurred_at, last_occurred_at, repeat_count, source, kind, severity, dedup_key) VALUES ('i_bad', '2026-12-23T00:00:00Z', '2026-12-23T00:00:00Z', 1, 'client', 'k', 'fatal', 'd_bad')`,
		`INSERT INTO agent_incidents (id, occurred_at, last_occurred_at, repeat_count, source, kind, severity, dedup_key) VALUES ('i_bad2', '2026-12-23T00:00:00Z', '2026-12-23T00:00:00Z', 0, 'client', 'k', 'warn', 'd_bad2')`,
		`INSERT INTO command_runs (id, operation_id, started_at, finished_at) VALUES ('cmd_orphan', 'op_missing', '2026-12-23T00:00:00Z', '2026-12-23T00:00:01Z')`,
	} {
		if _, err := st.db.Exec(badSQL); err == nil {
			t.Fatalf("expected constraint violation for SQL: %s", badSQL)
		}
	}
}

func TestSQLiteBackgroundTasksRetentionAndFKIndexContract(t *testing.T) {
	dir := t.TempDir()
	st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 30}, redact.NewRedactor())
	if err != nil {
		t.Fatalf("NewActivityStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Verify 0005 retention index exists.
	var idxName string
	if err := st.db.QueryRow("SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_background_tasks_status_updated'").Scan(&idxName); err != nil {
		t.Fatalf("expected idx_background_tasks_status_updated: %v", err)
	}

	// Verify every FOREIGN KEY (col) declared across all embedded migrations is covered by an index.
	migs, err := loadAuditMigrations()
	if err != nil {
		t.Fatalf("loadAuditMigrations: %v", err)
	}
	var allSQL strings.Builder
	for _, m := range migs {
		allSQL.WriteString(m.sql)
		allSQL.WriteByte('\n')
	}
	sqlText := allSQL.String()
	reTable := regexp.MustCompile(`(?is)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_]+)\s*\((.*?)\);`)
	reFK := regexp.MustCompile(`(?i)FOREIGN\s+KEY\s*\(\s*([a-zA-Z0-9_]+)\s*\)`)
	reIdx := regexp.MustCompile(`(?i)CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?[a-zA-Z0-9_]+\s+ON\s+([a-zA-Z0-9_]+)\s*\(([^)]+)\)`)
	indexed := make(map[string]map[string]bool)
	for _, m := range reIdx.FindAllStringSubmatch(sqlText, -1) {
		tbl := strings.ToLower(m[1])
		cols := strings.Split(m[2], ",")
		if len(cols) == 0 {
			continue
		}
		lead := strings.ToLower(strings.TrimSpace(strings.Fields(cols[0])[0]))
		if indexed[tbl] == nil {
			indexed[tbl] = make(map[string]bool)
		}
		indexed[tbl][lead] = true
	}
	for _, tm := range reTable.FindAllStringSubmatch(sqlText, -1) {
		tbl := strings.ToLower(tm[1])
		body := tm[2]
		for _, fk := range reFK.FindAllStringSubmatch(body, -1) {
			col := strings.ToLower(fk[1])
			if !indexed[tbl][col] {
				t.Fatalf("schema contract violation: %s FOREIGN KEY (%s) has no leading-column index", tbl, col)
			}
		}
	}

	// Verify background_tasks pruning removes old terminal rows and caps terminal count,
	// while retaining all 'running' rows and recent terminal rows.
	now := time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)
	inc := NewIncidentStoreWithDB(st.db, t.TempDir(), func() time.Time { return now })

	oldTS := formatSQLiteTime(now.AddDate(0, 0, -40))
	recentTS := formatSQLiteTime(now.AddDate(0, 0, -1))
	insertTask := func(id, status, ts string) {
		t.Helper()
		if _, err := st.db.Exec(
			"INSERT INTO background_tasks (task_id, call_id, tool, status, started_at, updated_at, detail) VALUES (?, 'c', 'run_tests', ?, ?, ?, '')",
			id, status, ts, ts,
		); err != nil {
			t.Fatalf("insert background_task %s: %v", id, err)
		}
	}
	insertTask("bg_run_old", "running", oldTS)
	insertTask("bg_done_old", "completed", oldTS)
	insertTask("bg_lost_old", "lost_on_crash", oldTS)
	for i := 0; i < bgTaskMaxTerminalRows+15; i++ {
		ts := formatSQLiteTime(now.Add(-time.Duration(i) * time.Second))
		insertTask(fmt.Sprintf("bg_recent_%04d", i), "completed", ts)
	}
	insertTask("bg_done_fresh", "completed", recentTS)

	inc.mu.Lock()
	inc.pruneSQLiteLocked(now)
	inc.mu.Unlock()

	var runningCount, oldTermCount, totalTermCount int
	if err := st.db.QueryRow("SELECT COUNT(*) FROM background_tasks WHERE status = 'running'").Scan(&runningCount); err != nil {
		t.Fatal(err)
	}
	if err := st.db.QueryRow("SELECT COUNT(*) FROM background_tasks WHERE task_id IN ('bg_done_old', 'bg_lost_old')").Scan(&oldTermCount); err != nil {
		t.Fatal(err)
	}
	if err := st.db.QueryRow("SELECT COUNT(*) FROM background_tasks WHERE status <> 'running'").Scan(&totalTermCount); err != nil {
		t.Fatal(err)
	}
	if runningCount != 1 {
		t.Fatalf("expected old running task preserved, runningCount=%d", runningCount)
	}
	if oldTermCount != 0 {
		t.Fatalf("expected old terminal tasks pruned, oldTermCount=%d", oldTermCount)
	}
	if totalTermCount != bgTaskMaxTerminalRows {
		t.Fatalf("expected terminal tasks capped at %d, got %d", bgTaskMaxTerminalRows, totalTermCount)
	}
}

// TestNEG395_02_SQLiteO1StartupAndCorruptQuarantine verifies PLAN-0395 NEG-395-02:
//  1. A multi-page SQLite audit database opens in O(1) milliseconds on clean cold start with
//     ZERO full-table PRAGMA quick_check(1) scans.
//  2. Dirty shutdown (clean_shutdown='0') triggers bounded PRAGMA quick_check(1) recovery.
//  3. Explicit VerifyAuditSQLiteIntegrity (`graft-agent doctor`) triggers bounded PRAGMA quick_check(1).
//  4. Truncated or corrupted SQLite headers are immediately caught in O(1), quarantined to
//     .corrupt.<ts>, and return ErrAuditDBCorrupted.
//  5. Incremental capacity/age pruning caps operations, command_runs, and file_accesses and
//     drains cleanly under pruneWG in ActivityStore.Close().
func TestNEG395_02_SQLiteO1StartupAndCorruptQuarantine(t *testing.T) {
	t.Run("large_multipage_db_clean_startup_zero_quick_check", func(t *testing.T) {
		dir := t.TempDir()
		st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewActivityStore initial: %v", err)
		}

		// Populate a multi-page (> 4 MiB) SQLite database inside a single transaction.
		payload := strings.Repeat("A", 1800)
		nowStr := formatSQLiteTime(time.Now().UTC())
		tx, err := st.db.Begin()
		if err != nil {
			t.Fatalf("begin seed tx: %v", err)
		}
		for i := 0; i < 2500; i++ {
			opID := fmt.Sprintf("op_seed_%05d", i)
			if _, err := tx.Exec(
				`INSERT INTO operations (id, session_id, event, tool, status, is_error, duration_ms, args_preview, result_preview, created_at)
				 VALUES (?, 'sess_seed', 'tool_call', 'run_tests', 'ok', 0, 5, ?, ?, ?)`,
				opID, payload, payload, nowStr,
			); err != nil {
				_ = tx.Rollback()
				t.Fatalf("seed op %d: %v", i, err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit seed tx: %v", err)
		}
		// Force checkpoint into main DB file so agent.db spans > 1,000 pages (~4+ MiB).
		var busy, logPages, ckpt int
		if err := st.db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logPages, &ckpt); err != nil {
			t.Fatalf("wal_checkpoint(TRUNCATE): %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close initial store: %v", err)
		}

		fi, err := os.Stat(filepath.Join(dir, auditDBFileName))
		if err != nil {
			t.Fatalf("stat seeded agent.db: %v", err)
		}
		if fi.Size() < 4<<20 {
			t.Fatalf("expected seeded multi-page agent.db >= 4 MiB, got %d bytes", fi.Size())
		}

		beforeQC := auditQuickCheckCalls.Load()
		start := time.Now()
		reopened, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("NewActivityStore clean cold reopen: %v", err)
		}
		defer func() { _ = reopened.Close() }()

		qcDelta := auditQuickCheckCalls.Load() - beforeQC
		if qcDelta != 0 {
			t.Fatalf("NEG-395-02: clean cold start executed %d PRAGMA quick_check(1) scan(s), want 0", qcDelta)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("NEG-395-02: clean cold start took %s (> 2s budget) on %d-byte DB", elapsed, fi.Size())
		}
		t.Logf("NEG-395-02 clean O(1) cold start: db_bytes=%d elapsed=%s quick_check_calls=%d", fi.Size(), elapsed, qcDelta)
	})

	t.Run("dirty_shutdown_and_doctor_trigger_quick_check", func(t *testing.T) {
		dir := t.TempDir()
		st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewActivityStore: %v", err)
		}
		// Simulate abrupt crash by closing underlying DB directly without setting clean_shutdown='1'.
		st.mu.Lock()
		st.closed = true
		st.mu.Unlock()
		st.pruneWG.Wait()
		if err := st.db.Close(); err != nil {
			t.Fatalf("raw db.Close: %v", err)
		}
		st.db = nil

		beforeDirty := auditQuickCheckCalls.Load()
		recovered, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewActivityStore dirty recovery: %v", err)
		}
		if got := auditQuickCheckCalls.Load() - beforeDirty; got != 1 {
			_ = recovered.Close()
			t.Fatalf("NEG-395-02: dirty shutdown recovery executed %d quick_check(s), want 1", got)
		}
		if err := recovered.Close(); err != nil {
			t.Fatalf("Close recovered: %v", err)
		}

		// Explicit doctor integrity check must run quick_check(1) and succeed on healthy DB.
		beforeDoc := auditQuickCheckCalls.Load()
		if err := VerifyAuditSQLiteIntegrity(context.Background(), filepath.Join(dir, auditDBFileName)); err != nil {
			t.Fatalf("VerifyAuditSQLiteIntegrity healthy DB: %v", err)
		}
		if got := auditQuickCheckCalls.Load() - beforeDoc; got != 1 {
			t.Fatalf("NEG-395-02: VerifyAuditSQLiteIntegrity executed %d quick_check(s), want 1", got)
		}
	})

	t.Run("truncated_and_corrupt_header_quarantined_immediately", func(t *testing.T) {
		cases := []struct {
			name string
			data []byte
		}{
			{
				name: "short_truncated_header",
				data: []byte("SQLite format 3\x00short"),
			},
			{
				name: "bad_magic_4k",
				data: append([]byte("NOT_SQLITE_MAGIC"), make([]byte, 4096-16)...),
			},
			{
				name: "valid_magic_truncated_page_alignment",
				data: func() []byte {
					buf := make([]byte, 200)
					copy(buf[:16], sqliteHeaderMagic)
					buf[16] = 0x10 // page size = 4096, but file size = 200 (not aligned)
					buf[17] = 0x00
					return buf
				}(),
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				dbPath := filepath.Join(dir, auditDBFileName)
				if err := os.WriteFile(dbPath, tc.data, 0o600); err != nil {
					t.Fatal(err)
				}
				db, err := openAuditSQLiteForActivity(dbPath)
				if db != nil {
					_ = db.Close()
				}
				if !errors.Is(err, ErrAuditDBCorrupted) {
					t.Fatalf("NEG-395-02 (%s): expected ErrAuditDBCorrupted, got %v", tc.name, err)
				}
				matches, gErr := filepath.Glob(dbPath + ".corrupt.*")
				if gErr != nil || len(matches) != 1 {
					t.Fatalf("NEG-395-02 (%s): expected 1 quarantined .corrupt.* file, got matches=%v err=%v", tc.name, matches, gErr)
				}
			})
		}
	})

	t.Run("async_capacity_pruning_caps_tables_and_drains_cleanly", func(t *testing.T) {
		dir := t.TempDir()
		st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewActivityStore: %v", err)
		}
		// Wait for startup async prune to settle before customizing test thresholds.
		st.pruneWG.Wait()

		st.mu.Lock()
		st.maxOperations = 12
		st.maxCommandRuns = 6
		st.maxFileAccesses = 8
		st.pruneBatchSize = 4
		st.lastPrunedAt = time.Time{}
		st.mu.Unlock()

		base := time.Now().UTC().Add(-2 * time.Hour)
		for i := 0; i < 20; i++ {
			if err := st.RecordOperation(OperationRecord{
				ID:            fmt.Sprintf("op_cap_%03d", i),
				Timestamp:     base.Add(time.Duration(i) * time.Minute),
				Event:         "tool_call",
				SessionID:     "sess_cap",
				Tool:          "run_tests",
				Action:        "run",
				Status:        "ok",
				AccessedPaths: []string{fmt.Sprintf("pkg/file_%02d.go", i)},
				ArgsPreview:   `{"argv":["go","test","./..."]}`,
			}); err != nil {
				t.Fatalf("RecordOperation %d: %v", i, err)
			}
		}
		// Trigger async prune and wait for completion + verify Close drains pruneWG cleanly.
		st.mu.Lock()
		st.lastPrunedAt = time.Time{}
		st.scheduleAsyncPruneLocked()
		st.mu.Unlock()
		st.pruneWG.Wait()

		var opCount, cmdCount, fileCount int
		if err := st.db.QueryRow("SELECT COUNT(*) FROM operations").Scan(&opCount); err != nil {
			t.Fatal(err)
		}
		if err := st.db.QueryRow("SELECT COUNT(*) FROM command_runs").Scan(&cmdCount); err != nil {
			t.Fatal(err)
		}
		if err := st.db.QueryRow("SELECT COUNT(*) FROM file_accesses").Scan(&fileCount); err != nil {
			t.Fatal(err)
		}
		if opCount > 12 || cmdCount > 6 || fileCount > 8 {
			t.Fatalf("NEG-395-02 capacity prune caps exceeded: ops=%d (<=12) cmds=%d (<=6) files=%d (<=8)", opCount, cmdCount, fileCount)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close after async capacity prune: %v", err)
		}
	})

	t.Run("freelist_does_not_wipe_unexpired_operations_and_close_cancels_prune_ctx", func(t *testing.T) {
		dir := t.TempDir()
		st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewActivityStore: %v", err)
		}
		st.pruneWG.Wait()

		// Populate enough operations to grow agent.db well above several SQLite pages.
		base := time.Now().UTC().Add(-1 * time.Hour)
		payload := strings.Repeat("x", 1800)
		for i := 0; i < 80; i++ {
			if err := st.RecordOperation(OperationRecord{
				ID:          fmt.Sprintf("op_fl_%03d", i),
				Timestamp:   base.Add(time.Duration(i) * time.Second),
				Event:       "tool_call",
				SessionID:   "sess_fl",
				Tool:        "read_file",
				Action:      "read",
				Status:      "ok",
				ArgsPreview: payload,
			}); err != nil {
				t.Fatalf("RecordOperation %d: %v", i, err)
			}
		}

		// Delete 70 older rows directly and checkpoint WAL so reclaimed pages remain on the freelist
		// while the physical DB file stays large.
		if _, err := st.db.Exec(`DELETE FROM operations WHERE id IN (SELECT id FROM operations ORDER BY created_at ASC, id ASC LIMIT 70)`); err != nil {
			t.Fatalf("delete 70 rows: %v", err)
		}
		var busy, logPages, checkpointed int
		_ = st.db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logPages, &checkpointed)

		fi, err := os.Stat(st.dbPath)
		if err != nil {
			t.Fatalf("stat dbPath: %v", err)
		}
		liveBytes, err := st.sqliteLiveBytes(context.Background())
		if err != nil {
			t.Fatalf("sqliteLiveBytes: %v", err)
		}
		if fi.Size() <= liveBytes {
			t.Fatalf("expected physical size (%d) > liveBytes (%d) with freelist pages", fi.Size(), liveBytes)
		}

		// Set maxDBBytes strictly between liveBytes and physical file size.
		st.mu.Lock()
		st.maxDBBytes = liveBytes + (fi.Size()-liveBytes)/2
		st.pruneBatchSize = 5
		for tick := 0; tick < 3; tick++ {
			_ = st.pruneExpiredSQLiteWithBudget(2)
		}
		st.mu.Unlock()

		var remaining int
		if err := st.db.QueryRow("SELECT COUNT(*) FROM operations").Scan(&remaining); err != nil {
			t.Fatalf("count remaining operations: %v", err)
		}
		if remaining != 10 {
			t.Fatalf("AUD-400-P0-02 regression: freelist-heavy DB wiped unexpired operations (got %d, want 10; file=%d live=%d cap=%d)", remaining, fi.Size(), liveBytes, st.maxDBBytes)
		}

		// Lowering maxDBBytes below liveBytes must still trim oldest operations incrementally.
		st.mu.Lock()
		st.maxDBBytes = liveBytes / 2
		_ = st.pruneExpiredSQLiteWithBudget(1)
		st.mu.Unlock()
		if err := st.db.QueryRow("SELECT COUNT(*) FROM operations").Scan(&remaining); err != nil {
			t.Fatalf("count trimmed operations: %v", err)
		}
		if remaining != 5 {
			t.Fatalf("expected liveBytes > maxDBBytes to trim 1 batch of 5 rows (got %d remaining, want 5)", remaining)
		}

		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if !errors.Is(st.pruneCtx.Err(), context.Canceled) {
			t.Fatalf("expected Close() to cancel pruneCtx, got err=%v", st.pruneCtx.Err())
		}
	})
}

func TestNEG400_05_SQLiteQuarantineNoCollisionAndHasMorePrune(t *testing.T) {
	t.Run("quarantine_same_second_unique_and_reports_wal_error", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, auditDBFileName)
		fixedNow := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

		if err := os.WriteFile(dbPath, []byte("corrupt-1"), 0o600); err != nil {
			t.Fatalf("write corrupt-1: %v", err)
		}
		if err := quarantineCorruptSQLite(dbPath, fixedNow); err != nil {
			t.Fatalf("first quarantineCorruptSQLite: %v", err)
		}
		if err := os.WriteFile(dbPath, []byte("corrupt-2"), 0o600); err != nil {
			t.Fatalf("write corrupt-2: %v", err)
		}
		if err := quarantineCorruptSQLite(dbPath, fixedNow); err != nil {
			t.Fatalf("second quarantineCorruptSQLite: %v", err)
		}
		matches, err := filepath.Glob(dbPath + ".corrupt.*")
		if err != nil {
			t.Fatalf("glob quarantined files: %v", err)
		}
		if len(matches) != 2 {
			t.Fatalf("AUD-400-P2-01 collision: expected 2 unique quarantined files in same second, got %d (%v)", len(matches), matches)
		}

		// Force a -wal rename error even under root/CAP_DAC_OVERRIDE by placing a directory
		// at the destination -wal path (renaming a regular file over an existing directory yields EISDIR).
		walDir := filepath.Join(dir, "walerr")
		if err := os.MkdirAll(walDir, 0o700); err != nil {
			t.Fatalf("mkdir walerr: %v", err)
		}
		walDB := filepath.Join(walDir, auditDBFileName)
		if err := os.WriteFile(walDB+"-wal", []byte("wal-bytes"), 0o600); err != nil {
			t.Fatalf("write wal: %v", err)
		}
		dst := walDB + ".corrupt.forced"
		if err := os.MkdirAll(dst+"-wal", 0o700); err != nil {
			t.Fatalf("mkdir dst-wal: %v", err)
		}
		if err := quarantineCorruptSQLiteTo(walDB, dst); err == nil {
			t.Fatalf("AUD-400-P2-01: expected quarantineCorruptSQLiteTo to return error when -wal rename fails")
		}
	})

	t.Run("prune_expired_drains_has_more_asynchronously", func(t *testing.T) {
		dir := t.TempDir()
		st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 1, PayloadMode: "preview"}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewActivityStore: %v", err)
		}
		defer func() { _ = st.Close() }()
		st.pruneWG.Wait()

		// Seed 65 expired rows (> defaultAuditPruneMaxBatch * pruneBatchSize = 20 * 2 = 40 rows/pass)
		expiredTS := formatSQLiteTime(time.Now().UTC().Add(-72 * time.Hour))
		tx, err := st.db.Begin()
		if err != nil {
			t.Fatalf("begin tx: %v", err)
		}
		for i := 0; i < 65; i++ {
			if _, err := tx.Exec(
				`INSERT INTO operations (id, session_id, event, tool, status, is_error, duration_ms, created_at)
				 VALUES (?, 'sess_exp', 'tool_call', 'echo', 'ok', 0, 1, ?)`,
				fmt.Sprintf("op_exp_%03d", i), expiredTS,
			); err != nil {
				_ = tx.Rollback()
				t.Fatalf("seed expired op %d: %v", i, err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit tx: %v", err)
		}

		st.mu.Lock()
		st.pruneBatchSize = 2
		st.mu.Unlock()

		st.PruneExpired()
		st.pruneWG.Wait()

		var remaining int
		if err := st.db.QueryRow("SELECT COUNT(*) FROM operations").Scan(&remaining); err != nil {
			t.Fatalf("count remaining: %v", err)
		}
		if remaining != 0 {
			t.Fatalf("AUD-400-P0-02: expected PruneExpired() hasMore continuation to drain all 65 expired rows, got %d remaining", remaining)
		}
	})

	t.Run("daemon_cli_clean_shutdown_ownership_isolation", func(t *testing.T) {
		dir := t.TempDir()
		daemonAct, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("daemon NewActivityStore: %v", err)
		}
		if err := daemonAct.RecordOperation(OperationRecord{
			Event:  "tool_call",
			Tool:   "status_check",
			Status: "ok",
		}); err != nil {
			t.Fatalf("daemon RecordOperation: %v", err)
		}

		// While daemon holds DB (clean_shutdown='0'), CLI opens NewCLIActivityStore:
		// must NOT run quick_check(1) and Close() must NOT overwrite clean_shutdown='1'.
		beforeCLI := auditQuickCheckCalls.Load()
		cliAct, err := NewCLIActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewCLIActivityStore: %v", err)
		}
		if _, _, qErr := cliAct.QueryOperations(OperationFilter{Limit: 10}); qErr != nil {
			t.Fatalf("CLI QueryOperations: %v", qErr)
		}
		if err := cliAct.Close(); err != nil {
			t.Fatalf("CLI Close: %v", err)
		}
		if gotQC := auditQuickCheckCalls.Load() - beforeCLI; gotQC != 0 {
			t.Fatalf("NEG-400-05 violation: CLI open ran %d quick_check(s), want 0", gotQC)
		}

		var cleanVal string
		if err := daemonAct.db.QueryRow("SELECT value FROM audit_meta WHERE key = ?", metaCleanShutdown).Scan(&cleanVal); err != nil {
			t.Fatalf("query clean_shutdown: %v", err)
		}
		if cleanVal != "0" {
			t.Fatalf("NEG-400-05 violation: CLI Close() overwrote clean_shutdown to %q, want '0'", cleanVal)
		}

		// Simulate abrupt daemon crash without calling Close().
		daemonAct.mu.Lock()
		daemonAct.closed = true
		if daemonAct.pruneCancel != nil {
			daemonAct.pruneCancel()
		}
		daemonAct.mu.Unlock()
		daemonAct.pruneWG.Wait()
		if err := daemonAct.db.Close(); err != nil {
			t.Fatalf("raw daemon db.Close: %v", err)
		}
		daemonAct.db = nil

		// Next daemon cold start MUST still detect dirty shutdown and run quick_check(1) == 1.
		beforeRecover := auditQuickCheckCalls.Load()
		recovered, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("recovered NewActivityStore: %v", err)
		}
		defer func() { _ = recovered.Close() }()
		if gotQC := auditQuickCheckCalls.Load() - beforeRecover; gotQC != 1 {
			t.Fatalf("NEG-400-05 violation: daemon crash recovery ran %d quick_check(s), want 1", gotQC)
		}
	})
}

func TestNEG400R1_SQLiteRaceQuarantineFailClosedBackfillAndPrunePending(t *testing.T) {
	t.Run("concurrent_record_operation_and_update_logging_config_no_race", func(t *testing.T) {
		dir := t.TempDir()
		st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewActivityStore: %v", err)
		}
		defer func() { _ = st.Close() }()

		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			for i := 0; i < 60; i++ {
				_ = st.RecordOperation(OperationRecord{
					Event:       "tool_call",
					Tool:        "read_file",
					Status:      "ok",
					ArgsPreview: strings.Repeat("a", 512),
				})
			}
		}()
		go func() {
			defer wg.Done()
			modes := []string{"metadata", "preview", "full"}
			levels := []string{"debug", "info", "warn"}
			for i := 0; i < 30; i++ {
				st.UpdateLoggingConfig(LoggingConfig{
					RetentionDays: 2,
					PayloadMode:   modes[i%len(modes)],
					Level:         levels[i%len(levels)],
				})
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				_ = st.NewLogHandler(nil)
			}
		}()
		wg.Wait()
	})

	t.Run("partial_quarantine_orphan_wal_fails_closed", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, auditDBFileName)
		if err := os.WriteFile(dbPath, []byte(strings.Repeat("BAD!", 1024)), 0o600); err != nil {
			t.Fatalf("write corrupt db: %v", err)
		}
		if err := os.WriteFile(dbPath+"-wal", []byte("orphan-wal-bytes"), 0o600); err != nil {
			t.Fatalf("write orphan wal: %v", err)
		}

		// Force deterministic partial quarantine failure (dbPath renamed, -wal hits EISDIR even under root).
		forcedDst := dbPath + ".corrupt.forced"
		if err := os.MkdirAll(forcedDst+"-wal", 0o700); err != nil {
			t.Fatalf("mkdir forcedDst-wal: %v", err)
		}
		prevFn := quarantineCorruptSQLiteFn
		quarantineCorruptSQLiteFn = func(p string, _ time.Time) error {
			return quarantineCorruptSQLiteTo(p, forcedDst)
		}
		t.Cleanup(func() { quarantineCorruptSQLiteFn = prevFn })

		st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3}, redact.NewRedactor())
		if st != nil {
			_ = st.Close()
		}
		if !errors.Is(err, ErrAuditDBQuarantineFailed) {
			t.Fatalf("P1-GC-02 violation: expected ErrAuditDBQuarantineFailed on partial -wal quarantine, got st=%v err=%v", st, err)
		}
		if _, statErr := os.Stat(dbPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("P1-GC-02 violation: fresh agent.db must not be recreated while orphan -wal remains (statErr=%v)", statErr)
		}
		if _, statErr := os.Stat(dbPath + "-wal"); statErr != nil {
			t.Fatalf("expected orphan -wal to still exist on disk: %v", statErr)
		}
	})

	t.Run("cli_write_before_daemon_preserves_legacy_jsonl_backfill", func(t *testing.T) {
		dir := t.TempDir()
		legacyRec := OperationRecord{
			ID:        "op_legacy_before_cli_001",
			Timestamp: time.Now().UTC().Add(-2 * time.Hour),
			Event:     "tool_call",
			Tool:      "read_file",
			Status:    "ok",
		}
		raw, mErr := json.Marshal(legacyRec)
		if mErr != nil {
			t.Fatalf("marshal legacy record: %v", mErr)
		}
		if err := os.WriteFile(filepath.Join(dir, operationsFileName), append(raw, '\n'), 0o600); err != nil {
			t.Fatalf("write legacy operations.jsonl: %v", err)
		}

		// Step 1: Short-lived CLI writes 1 record via NewCLIActivityStore before daemon's first start.
		cliSt, err := NewCLIActivityStore(dir, LoggingConfig{RetentionDays: 3}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewCLIActivityStore: %v", err)
		}
		if err := cliSt.RecordOperation(OperationRecord{
			ID:     "op_cli_login_001",
			Event:  "pair_login",
			Status: "ok",
		}); err != nil {
			t.Fatalf("CLI RecordOperation: %v", err)
		}
		if err := cliSt.Close(); err != nil {
			t.Fatalf("CLI Close: %v", err)
		}

		// Step 2: Daemon opens NewActivityStore and must still backfill legacy operations.jsonl idempotently.
		daemonSt, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("daemon NewActivityStore: %v", err)
		}
		defer func() { _ = daemonSt.Close() }()

		recs, total, err := daemonSt.QueryOperations(OperationFilter{Limit: 10})
		if err != nil {
			t.Fatalf("QueryOperations: %v", err)
		}
		if total != 2 || len(recs) != 2 {
			t.Fatalf("P1-GC-03 violation: CLI write before daemon dropped legacy operations.jsonl (got total=%d len=%d, want 2)", total, len(recs))
		}
		var doneVal string
		if err := daemonSt.db.QueryRow("SELECT value FROM audit_meta WHERE key = ?", metaLegacyBackfill).Scan(&doneVal); err != nil || doneVal != "1" {
			t.Fatalf("expected legacy_backfill_done='1', got %q err=%v", doneVal, err)
		}
	})

	t.Run("prune_pending_drains_trailing_retrigger", func(t *testing.T) {
		dir := t.TempDir()
		st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewActivityStore: %v", err)
		}
		defer func() { _ = st.Close() }()
		st.pruneWG.Wait()

		// Seed 5 rows aged 48h (unexpired under RetentionDays=3, expired once RetentionDays tightens to 1).
		agedTS := formatSQLiteTime(time.Now().UTC().Add(-48 * time.Hour))
		for i := 0; i < 5; i++ {
			if _, err := st.db.Exec(
				`INSERT INTO operations (id, session_id, event, tool, status, is_error, duration_ms, created_at)
				 VALUES (?, 'sess_pend', 'tool_call', 'echo', 'ok', 0, 1, ?)`,
				fmt.Sprintf("op_pend_%02d", i), agedTS,
			); err != nil {
				t.Fatalf("seed op %d: %v", i, err)
			}
		}

		// Simulate an in-flight async prune worker when a trailing scheduleAsyncPruneLocked() arrives.
		st.mu.Lock()
		st.lastPrunedAt = time.Time{}
		st.cfg.RetentionDays = 1
		st.pruneInFlight.Store(true)
		st.scheduleAsyncPruneLocked()
		pendingMarked := st.prunePending.Load()
		st.pruneInFlight.Store(false)
		st.prunePending.Store(false)
		st.mu.Unlock()
		if !pendingMarked {
			t.Fatalf("P2-GC-04 violation: expected scheduleAsyncPruneLocked() to set prunePending when pruneInFlight=true")
		}

		// Trigger real async prune and verify trailing prunePending drains all 5 expired rows cleanly.
		st.mu.Lock()
		st.lastPrunedAt = time.Time{}
		st.scheduleAsyncPruneLocked()
		st.prunePending.Store(true)
		st.mu.Unlock()
		st.pruneWG.Wait()

		var remaining int
		if err := st.db.QueryRow("SELECT COUNT(*) FROM operations").Scan(&remaining); err != nil {
			t.Fatalf("count remaining: %v", err)
		}
		if remaining != 0 {
			t.Fatalf("P2-GC-04 violation: expected async prune + prunePending to drain all 5 rows, got %d remaining", remaining)
		}
	})
}
