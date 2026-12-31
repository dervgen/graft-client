package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dervgen/graft-common/redact"
)

type captureWarnHandler struct {
	mu       sync.Mutex
	messages []string
}

func (h *captureWarnHandler) Enabled(_ context.Context, lvl slog.Level) bool {
	return lvl >= slog.LevelWarn
}

func (h *captureWarnHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.messages = append(h.messages, r.Message)
	h.mu.Unlock()
	return nil
}

func (h *captureWarnHandler) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *captureWarnHandler) WithGroup(_ string) slog.Handler      { return h }

func (h *captureWarnHandler) contains(substr string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, m := range h.messages {
		if strings.Contains(m, substr) {
			return true
		}
	}
	return false
}

func explainPlan(t *testing.T, st *ActivityStore, query string, args ...any) string {
	t.Helper()
	rows, err := st.db.Query("EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN %q: %v", query, err)
	}
	defer func() { _ = rows.Close() }()
	var sb strings.Builder
	for rows.Next() {
		var id, parent, notUsed int
		var detail string
		if err := rows.Scan(&id, &parent, &notUsed, &detail); err != nil {
			t.Fatalf("scan EXPLAIN row: %v", err)
		}
		sb.WriteString(detail)
		sb.WriteByte('\n')
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("EXPLAIN rows err: %v", err)
	}
	return sb.String()
}

// TestNEG055_03_SQLitePruneAndPartialAttributionQueryPlans verifies PLAN-0055 NEG-055-03:
// all SQLite prune queries on file_accesses, agent_incidents, and pull_requests use indexes
// with ZERO USE TEMP B-TREE FOR ORDER BY, and attribution indexes are partial indexes.
func TestNEG055_03_SQLitePruneAndPartialAttributionQueryPlans(t *testing.T) {
	dir := t.TempDir()
	st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
	if err != nil {
		t.Fatalf("NewActivityStore: %v", err)
	}
	defer func() { _ = st.Close() }()
	st.pruneWG.Wait()

	cases := []struct {
		name      string
		query     string
		args      []any
		wantIndex string
	}{
		{
			name:      "file_accesses_retention_prune",
			query:     `DELETE FROM file_accesses WHERE id IN (SELECT id FROM file_accesses WHERE created_at < ? ORDER BY created_at ASC, id ASC LIMIT ?) RETURNING session_id`,
			args:      []any{"2026-01-01T00:00:00.000000000Z", 500},
			wantIndex: "idx_file_accesses_created_id",
		},
		{
			name:      "file_accesses_capacity_prune",
			query:     `DELETE FROM file_accesses WHERE id IN (SELECT id FROM file_accesses ORDER BY created_at ASC, id ASC LIMIT ?) RETURNING session_id`,
			args:      []any{500},
			wantIndex: "idx_file_accesses_created_id",
		},
		{
			name:      "agent_incidents_retention_prune",
			query:     `DELETE FROM agent_incidents WHERE occurred_at < ?`,
			args:      []any{"2026-01-01T00:00:00.000000000Z"},
			wantIndex: "idx_agent_incidents_occurred_id",
		},
		{
			name:      "agent_incidents_capacity_prune",
			query:     `DELETE FROM agent_incidents WHERE id IN (SELECT id FROM agent_incidents ORDER BY occurred_at DESC, id DESC LIMIT -1 OFFSET ?)`,
			args:      []any{2000},
			wantIndex: "idx_agent_incidents_occurred_id",
		},
		{
			name:      "pull_requests_retention_prune",
			query:     `DELETE FROM pull_requests WHERE id IN (SELECT id FROM pull_requests WHERE updated_at < ? ORDER BY updated_at ASC, id ASC LIMIT ?) RETURNING session_id`,
			args:      []any{"2026-01-01T00:00:00.000000000Z", 500},
			wantIndex: "idx_pull_requests_updated",
		},
		{
			name:      "pull_requests_capacity_prune",
			query:     `DELETE FROM pull_requests WHERE id IN (SELECT id FROM pull_requests ORDER BY updated_at ASC, id ASC LIMIT ?) RETURNING session_id`,
			args:      []any{500},
			wantIndex: "idx_pull_requests_updated",
		},
		{
			name:      "operations_partial_client_session_lookup",
			query:     `SELECT id FROM operations WHERE client_session_id = ? AND client_session_id <> '' ORDER BY created_at DESC, id DESC LIMIT 50`,
			args:      []any{"cs_1"},
			wantIndex: "idx_operations_client_session",
		},
		{
			name:      "operations_partial_parent_session_lookup",
			query:     `SELECT id FROM operations WHERE parent_session_id = ? AND parent_session_id <> '' ORDER BY created_at DESC, id DESC LIMIT 50`,
			args:      []any{"ps_1"},
			wantIndex: "idx_operations_parent_session",
		},
		{
			name:      "sessions_partial_client_session_lookup",
			query:     `SELECT session_id FROM sessions WHERE client_session_id = ? AND client_session_id <> '' ORDER BY last_active_at DESC, session_id DESC LIMIT 50`,
			args:      []any{"cs_1"},
			wantIndex: "idx_sessions_client_session",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := explainPlan(t, st, tc.query, tc.args...)
			if strings.Contains(strings.ToUpper(plan), "USE TEMP B-TREE") {
				t.Fatalf("NEG-055-03 violation (%s): query plan uses TEMP B-TREE:\n%s", tc.name, plan)
			}
			if !strings.Contains(plan, tc.wantIndex) {
				t.Fatalf("NEG-055-03 violation (%s): expected index %s in plan, got:\n%s", tc.name, tc.wantIndex, plan)
			}
		})
	}

	// Verify attribution indexes were rebuilt as partial indexes excluding empty-string sentinels.
	for _, tc := range []struct {
		idx  string
		want string
	}{
		{"idx_sessions_client_session", "WHERE client_session_id <> ''"},
		{"idx_operations_client_session", "WHERE client_session_id <> ''"},
		{"idx_operations_parent_session", "WHERE parent_session_id <> ''"},
	} {
		var ddl string
		if err := st.db.QueryRow("SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'index' AND name = ?", tc.idx).Scan(&ddl); err != nil {
			t.Fatalf("lookup index %s: %v", tc.idx, err)
		}
		if !strings.Contains(ddl, tc.want) {
			t.Fatalf("NEG-055-03 violation: index %s is not a partial index (want %q), DDL=%q", tc.idx, tc.want, ddl)
		}
	}

	// Verify legacy upgrade from 0001..0003 -> 0004 is clean and idempotent.
	t.Run("migration_0004_upgrade_from_0003_and_idempotent_reopen", func(t *testing.T) {
		migDir := t.TempDir()
		dbPath := filepath.Join(migDir, auditDBFileName)
		migs, err := loadAuditMigrations()
		if err != nil {
			t.Fatalf("loadAuditMigrations: %v", err)
		}
		if len(migs) < 4 {
			t.Fatalf("expected >= 4 embedded migrations, got %d", len(migs))
		}
		rawDB, err := sql.Open("sqlite", buildSQLiteDSN(dbPath))
		if err != nil {
			t.Fatalf("open legacy sqlite: %v", err)
		}
		if _, err := rawDB.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL, checksum TEXT NOT NULL DEFAULT '')`); err != nil {
			_ = rawDB.Close()
			t.Fatalf("create schema_migrations: %v", err)
		}
		for _, m := range migs {
			if m.version >= 4 {
				continue
			}
			if _, err := rawDB.Exec(m.sql); err != nil {
				_ = rawDB.Close()
				t.Fatalf("apply legacy migration %s: %v", m.name, err)
			}
			if _, err := rawDB.Exec("INSERT INTO schema_migrations (version, name, applied_at, checksum) VALUES (?, ?, ?, ?)",
				m.version, m.name, formatSQLiteTime(time.Now().UTC()), m.checksum); err != nil {
				_ = rawDB.Close()
				t.Fatalf("record legacy migration %s: %v", m.name, err)
			}
		}
		_ = rawDB.Close()

		up1, err := NewActivityStore(migDir, LoggingConfig{RetentionDays: 3}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("upgrade to 0004 failed: %v", err)
		}
		var v4Count int
		if err := up1.db.QueryRow("SELECT COUNT(*) FROM schema_migrations WHERE version = 4").Scan(&v4Count); err != nil || v4Count != 1 {
			_ = up1.Close()
			t.Fatalf("expected migration version 4 applied, count=%d err=%v", v4Count, err)
		}
		var partialDDL string
		if err := up1.db.QueryRow("SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'index' AND name = 'idx_operations_client_session'").Scan(&partialDDL); err != nil || !strings.Contains(partialDDL, "WHERE client_session_id <> ''") {
			_ = up1.Close()
			t.Fatalf("expected upgraded partial index idx_operations_client_session, ddl=%q err=%v", partialDDL, err)
		}
		if err := up1.Close(); err != nil {
			t.Fatalf("close up1: %v", err)
		}

		up2, err := NewActivityStore(migDir, LoggingConfig{RetentionDays: 3}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("idempotent reopen after 0004 failed: %v", err)
		}
		_ = up2.Close()
	})
}

// TestNEG055_04_SQLitePullRequestsPruneTargetedRecountAndSinglePool verifies PLAN-0055 NEG-055-04:
//  1. pull_requests rows are pruned by both retention age and max-row cap (including prunePending drain).
//  2. Post-prune session recount updates ONLY sessions affected by deleted rows.
//  3. BuildRuntime shares ActivityStore's single *sql.DB pool for cloudLeaseStore (ownsDB=false),
//     and NewIncidentStoreWithDB shares the same pool with ownsDB=false.
//  4. clearSQLiteOperations decouples page reclamation from sqliteOpTimeout via incremental_vacuum.
//  5. Non-test JSON unmarshal errors are surfaced or logged instead of silently discarded.
func TestNEG055_04_SQLitePullRequestsPruneTargetedRecountAndSinglePool(t *testing.T) {
	t.Run("pull_requests_retention_and_cap_pruning_with_prune_pending", func(t *testing.T) {
		dir := t.TempDir()
		fixedNow := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
		st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewActivityStore: %v", err)
		}
		defer func() { _ = st.Close() }()
		st.pruneWG.Wait()

		st.mu.Lock()
		st.now = func() time.Time { return fixedNow }
		st.maxPullRequests = 4
		st.pruneBatchSize = 2
		st.mu.Unlock()

		// Seed session rows so we can verify pr_count recount accuracy.
		for _, sid := range []string{"sess_pr_old", "sess_pr_new", "sess_pr_untouched"} {
			if _, err := st.db.Exec(`
INSERT INTO sessions (session_id, status, started_at, last_active_at, pr_count)
VALUES (?, 'active', ?, ?, 99)`,
				sid, formatSQLiteTime(fixedNow.Add(-1*time.Hour)), formatSQLiteTime(fixedNow.Add(-1*time.Hour))); err != nil {
				t.Fatalf("seed session %s: %v", sid, err)
			}
		}

		// 6 expired PRs (>30d) + 7 recent PRs -> retention removes 6 expired, cap=4 trims 3 oldest recent -> 4 left!
		oldTS := formatSQLiteTime(fixedNow.AddDate(0, 0, -40))
		for i := 0; i < 6; i++ {
			if _, err := st.db.Exec(`
INSERT INTO pull_requests (id, session_id, repo, provider, pr_number, status, created_at, updated_at)
VALUES (?, 'sess_pr_old', 'acme/app', 'github', ?, 'merged', ?, ?)`,
				fmt.Sprintf("pr_old_%02d", i), i+1, oldTS, oldTS); err != nil {
				t.Fatalf("seed old pr %d: %v", i, err)
			}
		}
		for i := 0; i < 7; i++ {
			ts := formatSQLiteTime(fixedNow.Add(-time.Duration(7-i) * time.Minute))
			if _, err := st.db.Exec(`
INSERT INTO pull_requests (id, session_id, repo, provider, pr_number, status, created_at, updated_at)
VALUES (?, 'sess_pr_new', 'acme/app', 'github', ?, 'open', ?, ?)`,
				fmt.Sprintf("pr_new_%02d", i), 100+i, ts, ts); err != nil {
				t.Fatalf("seed fresh pr %d: %v", i, err)
			}
		}

		st.PruneExpired()
		st.pruneWG.Wait()

		var remaining int
		if err := st.db.QueryRow("SELECT COUNT(*) FROM pull_requests").Scan(&remaining); err != nil {
			t.Fatal(err)
		}
		if remaining != 4 {
			t.Fatalf("NEG-055-04 violation: expected pull_requests pruned to cap 4, got %d", remaining)
		}

		var oldSessPRs, newSessPRs, untouchedSessPRs int
		if err := st.db.QueryRow("SELECT pr_count FROM sessions WHERE session_id = 'sess_pr_old'").Scan(&oldSessPRs); err != nil {
			t.Fatal(err)
		}
		if err := st.db.QueryRow("SELECT pr_count FROM sessions WHERE session_id = 'sess_pr_new'").Scan(&newSessPRs); err != nil {
			t.Fatal(err)
		}
		if err := st.db.QueryRow("SELECT pr_count FROM sessions WHERE session_id = 'sess_pr_untouched'").Scan(&untouchedSessPRs); err != nil {
			t.Fatal(err)
		}
		if oldSessPRs != 0 || newSessPRs != 4 {
			t.Fatalf("expected affected session pr_count recomputed (old=0, new=4), got old=%d new=%d", oldSessPRs, newSessPRs)
		}
		if untouchedSessPRs != 99 {
			t.Fatalf("expected unaffected session pr_count untouched (99), got %d", untouchedSessPRs)
		}

		// Verify prunePending re-trigger also drains newly inserted excess pull_requests cleanly.
		for i := 0; i < 4; i++ {
			ts := formatSQLiteTime(fixedNow.Add(time.Duration(i+1) * time.Second))
			if _, err := st.db.Exec(`
INSERT INTO pull_requests (id, session_id, repo, provider, pr_number, status, created_at, updated_at)
VALUES (?, 'sess_pr_new', 'acme/app', 'github', ?, 'open', ?, ?)`,
				fmt.Sprintf("pr_extra_%02d", i), 200+i, ts, ts); err != nil {
				t.Fatalf("seed extra pr %d: %v", i, err)
			}
		}
		st.mu.Lock()
		st.lastPrunedAt = time.Time{}
		st.scheduleAsyncPruneLocked()
		st.prunePending.Store(true)
		st.mu.Unlock()
		st.pruneWG.Wait()

		if err := st.db.QueryRow("SELECT COUNT(*) FROM pull_requests").Scan(&remaining); err != nil {
			t.Fatal(err)
		}
		if remaining != 4 {
			t.Fatalf("expected prunePending re-trigger to drain pull_requests back to cap 4, got %d", remaining)
		}
	})

	t.Run("targeted_session_recount_only_touches_affected_sessions", func(t *testing.T) {
		dir := t.TempDir()
		fixedNow := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
		st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewActivityStore: %v", err)
		}
		defer func() { _ = st.Close() }()
		st.pruneWG.Wait()

		st.mu.Lock()
		st.now = func() time.Time { return fixedNow }
		st.mu.Unlock()

		// Record 1 expired op + 1 fresh op in sess_affected, and 1 fresh op in sess_untouched.
		if err := st.RecordOperation(OperationRecord{
			ID:            "op_aff_old",
			Timestamp:     fixedNow.AddDate(0, 0, -5),
			Event:         "tool_call",
			SessionID:     "sess_affected",
			Tool:          "read_file",
			Status:        "ok",
			AccessedPaths: []string{"old.go"},
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.RecordOperation(OperationRecord{
			ID:            "op_aff_new",
			Timestamp:     fixedNow.Add(-1 * time.Hour),
			Event:         "tool_call",
			SessionID:     "sess_affected",
			Tool:          "read_file",
			Status:        "ok",
			AccessedPaths: []string{"new.go"},
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.RecordOperation(OperationRecord{
			ID:        "op_untouched_new",
			Timestamp: fixedNow.Add(-1 * time.Hour),
			Event:     "tool_call",
			SessionID: "sess_untouched",
			Tool:      "read_file",
			Status:    "ok",
		}); err != nil {
			t.Fatal(err)
		}

		// Plant a sentinel op_count=999 on sess_untouched: full-table UPDATE sessions would clobber it.
		if _, err := st.db.Exec("UPDATE sessions SET op_count = 999 WHERE session_id = 'sess_untouched'"); err != nil {
			t.Fatal(err)
		}

		st.PruneExpired()
		st.pruneWG.Wait()

		var affectedOps, affectedFiles, untouchedOps int
		if err := st.db.QueryRow("SELECT op_count, file_count FROM sessions WHERE session_id = 'sess_affected'").Scan(&affectedOps, &affectedFiles); err != nil {
			t.Fatal(err)
		}
		if err := st.db.QueryRow("SELECT op_count FROM sessions WHERE session_id = 'sess_untouched'").Scan(&untouchedOps); err != nil {
			t.Fatal(err)
		}
		if affectedOps != 1 || affectedFiles != 1 {
			t.Fatalf("expected sess_affected recomputed to op_count=1 file_count=1, got ops=%d files=%d", affectedOps, affectedFiles)
		}
		if untouchedOps != 999 {
			t.Fatalf("NEG-055-04 violation: prune ran full-table session recount and clobbered sess_untouched.op_count=%d (want 999)", untouchedOps)
		}
	})

	t.Run("runtime_cloud_lease_and_incident_stores_share_single_activity_db_pool", func(t *testing.T) {
		dataDir := t.TempDir()
		cfg := DefaultConfig()
		cfg.DataDir = dataDir
		cfg.ConsoleURL = "https://console.example.test"

		act, err := NewActivityStore(DefaultLogsDir(cfg), cfg.Logging, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewActivityStore: %v", err)
		}
		defer func() { _ = act.Close() }()
		act.pruneWG.Wait()

		if act.DB() == nil {
			t.Fatal("expected non-nil ActivityStore.DB()")
		}

		rt, err := BuildRuntime(context.Background(), RuntimeOptions{
			Config:   cfg,
			Token:    "gagt1_" + "singlepooltest123456",
			Version:  "1.20.5",
			Activity: act,
		})
		if err != nil {
			t.Fatalf("BuildRuntime: %v", err)
		}
		if rt.cloudLeaseStore == nil {
			rt.Close()
			t.Fatal("expected non-nil cloudLeaseStore")
		}
		if rt.cloudLeaseStore.DB() != act.DB() {
			rt.Close()
			t.Fatalf("NEG-055-04 violation: cloudLeaseStore.DB() (%p) != act.DB() (%p)", rt.cloudLeaseStore.DB(), act.DB())
		}
		if rt.cloudLeaseStore.OwnsDB() {
			rt.Close()
			t.Fatal("NEG-055-04 violation: shared cloudLeaseStore must have ownsDB=false")
		}

		// Hold the sole connection from act.DB() (MaxOpenConns=1). Because cloudLeaseStore shares act.DB(),
		// a query with a 150ms deadline must block on act.DB()'s pool and return context.DeadlineExceeded.
		conn, err := act.DB().Conn(context.Background())
		if err != nil {
			rt.Close()
			t.Fatalf("checkout act.DB() conn: %v", err)
		}
		waitBefore := act.DB().Stats().WaitCount
		shortCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		_, queryErr := rt.cloudLeaseStore.ListActiveCloudLeases(shortCtx, time.Now().UTC())
		cancel()
		_ = conn.Close()

		if !errors.Is(queryErr, context.DeadlineExceeded) {
			rt.Close()
			t.Fatalf("NEG-055-04 violation: cloudLeaseStore bypassed ActivityStore's *sql.DB pool (expected DeadlineExceeded while single pool conn held, got err=%v, waitDelta=%d)",
				queryErr, act.DB().Stats().WaitCount-waitBefore)
		}

		// Shared IncidentStore must also reuse act.DB() with ownsDB=false so Close() keeps act.DB() open.
		inc := NewIncidentStoreWithDB(act.DB(), filepath.Join(dataDir, "state"), nil)
		if inc.DB() != act.DB() || inc.OwnsDB() {
			rt.Close()
			t.Fatalf("expected NewIncidentStoreWithDB to share act.DB() with ownsDB=false (db=%p owns=%v)", inc.DB(), inc.OwnsDB())
		}
		if err := inc.Close(); err != nil {
			rt.Close()
			t.Fatalf("shared IncidentStore.Close(): %v", err)
		}

		// Closing Runtime must NOT close the shared ActivityStore DB (ownsDB=false).
		rt.Close()
		if err := act.DB().Ping(); err != nil {
			t.Fatalf("NEG-055-04 violation: rt.Close() closed shared ActivityStore DB: %v", err)
		}
	})

	t.Run("clear_operations_reclaims_incrementally_with_decoupled_timeout", func(t *testing.T) {
		if sqliteVacuumTimeout <= sqliteOpTimeout {
			t.Fatalf("expected sqliteVacuumTimeout (%s) > sqliteOpTimeout (%s)", sqliteVacuumTimeout, sqliteOpTimeout)
		}
		dir := t.TempDir()
		st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewActivityStore: %v", err)
		}
		defer func() { _ = st.Close() }()
		st.pruneWG.Wait()

		payload := strings.Repeat("c", 1800)
		for i := 0; i < 60; i++ {
			if err := st.RecordOperation(OperationRecord{
				ID:          fmt.Sprintf("op_clr_%03d", i),
				Event:       "tool_call",
				SessionID:   "sess_clr",
				Tool:        "read_file",
				Status:      "ok",
				ArgsPreview: payload,
			}); err != nil {
				t.Fatalf("RecordOperation %d: %v", i, err)
			}
		}
		if err := st.ClearOperations(); err != nil {
			t.Fatalf("ClearOperations: %v", err)
		}
		_, freelistCount, _, err := st.sqlitePageStats(context.Background())
		if err != nil {
			t.Fatalf("sqlitePageStats: %v", err)
		}
		if freelistCount != 0 {
			t.Fatalf("expected incremental_vacuum after ClearOperations to drain freelist to 0, got %d", freelistCount)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(st.DBPath())
			if err != nil {
				t.Fatal(err)
			}
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Fatalf("agent.db perm after ClearOperations = %o, want 0600", perm)
			}
		}
	})

	t.Run("no_silent_json_unmarshal_failures", func(t *testing.T) {
		capH := &captureWarnHandler{}
		prevLogger := slog.Default()
		slog.SetDefault(slog.New(capH))
		defer slog.SetDefault(prevLogger)

		// 1a. plugin_oauth_flow.go: 200 OK with corrupt JSON must surface a JSON decode error.
		ts200 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("not-valid-json"))
		}))
		defer ts200.Close()
		_, err := postOAuthTokenForm(context.Background(), ts200.Client(), ts200.URL, url.Values{"grant_type": {"authorization_code"}}, redact.NewRedactor())
		var synErr *json.SyntaxError
		if err == nil || !errors.As(err, &synErr) {
			t.Fatalf("GL-DB-02 violation: postOAuthTokenForm swallowed JSON syntax error on 200 OK, got err=%v", err)
		}

		// 1b. plugin_oauth_flow.go: 401 HTML body preserves terminal oauthTokenHTTPError AND logs structured warning.
		ts401 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("<html>unauthorized</html>"))
		}))
		defer ts401.Close()
		_, err401 := postOAuthTokenForm(context.Background(), ts401.Client(), ts401.URL, url.Values{"grant_type": {"refresh_token"}}, redact.NewRedactor())
		if !isTerminalOAuthError(err401) {
			t.Fatalf("expected terminal oauthTokenHTTPError on 401 HTML body, got err=%v", err401)
		}
		if !capH.contains("non-JSON error response") {
			t.Fatalf("GL-DB-02 violation: expected slog.Warn on non-JSON 401 response, got logs=%v", capH.messages)
		}

		// 2. devenv_bridge.go: corrupt JSON must emit structured slog.Warn and return empty profile.
		stateDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(stateDir, devEnvProfileFile), []byte("{corrupt-json"), 0o600); err != nil {
			t.Fatal(err)
		}
		adapter := newDevEnvBridgeAdapter(nil, stateDir, false)
		prof := adapter.loadProfile()
		if prof.Preset != "" || len(prof.Mirrors) != 0 {
			t.Fatalf("expected empty fallback profile on corrupt JSON, got %+v", prof)
		}
		if !capH.contains("devenv") {
			t.Fatalf("GL-DB-02 violation: devenvBridgeAdapter.loadProfile silently ignored corrupt JSON (logs=%v)", capH.messages)
		}

		// 3. sqlite_store_write.go: corrupt rawArgs JSON must emit structured slog.Warn while still parsing valid rawResult.
		meta := extractPullRequestMeta("github_submit_pr", "acme/app", "{corrupt-args", `{"pr":{"number":7,"url":"https://github.com/acme/app/pull/7"}}`, false)
		if meta == nil || meta.PRNumber != 7 {
			t.Fatalf("expected valid rawResult still extracted when rawArgs is corrupt, got %+v", meta)
		}
		if !capH.contains("pull request") {
			t.Fatalf("GL-DB-02 violation: extractPullRequestMeta silently ignored corrupt rawArgs JSON (logs=%v)", capH.messages)
		}
	})
}
