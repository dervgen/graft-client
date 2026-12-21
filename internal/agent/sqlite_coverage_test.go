package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/telemetry"
)

func TestLocalAPISQLiteAuditEndpointsAndClear(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "agent.json")
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.TokenFile = filepath.Join(tmp, "agent.token")
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	gitStore, err := NewGitHostStore(filepath.Join(tmp, "git-hosts.enc"))
	if err != nil {
		t.Fatal(err)
	}
	const token = "local-api-test-token-123456"
	srv, err := NewLocalAPIServer(cfgPath, token, "1.0.0-test", false, gitStore)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. All audit endpoints reject missing bearer token.
	for _, ep := range []string{
		"/local/v1/sessions",
		"/local/v1/commands",
		"/local/v1/files",
		"/local/v1/prs",
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ep, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s without token = %d, want 401", ep, rec.Code)
		}
	}

	// 2. Nil ActivityStore returns clean empty JSON payloads.
	for _, tc := range []struct {
		path string
		key  string
	}{
		{"/local/v1/sessions", "sessions"},
		{"/local/v1/commands", "commands"},
		{"/local/v1/files", "files"},
		{"/local/v1/prs", "pull_requests"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s (nil store) = %d %s", tc.path, rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode %s: %v", tc.path, err)
		}
		if body["total"] != float64(0) || body["db_path"] != "" {
			t.Fatalf("unexpected empty response for %s: %+v", tc.path, body)
		}
		if items, ok := body[tc.key].([]any); !ok || len(items) != 0 {
			t.Fatalf("expected empty array under %q for %s, got %+v", tc.key, tc.path, body[tc.key])
		}
	}

	// 3. Attach ActivityStore and verify filters + db_path.
	st, err := NewActivityStore(DefaultLogsDir(cfg), LoggingConfig{RetentionDays: 30, PayloadMode: "preview"}, telemetry.NewRedactor())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	srv.SetActivityStore(st)

	t0 := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	records := []OperationRecord{
		{
			Timestamp:     t0,
			Event:         "tool_call",
			SessionID:     "sess_1",
			WorkspaceID:   "ws_a",
			Repo:          "acme/alpha",
			Tool:          "run_command",
			Status:        "completed",
			ArgvPreview:   "go test ./...",
			ArgsPreview:   `{"argv":["go","test","./..."],"cwd":"/repo"}`,
			ResultPreview: "ok acme/alpha",
		},
		{
			Timestamp:     t0.Add(time.Second),
			Event:         "tool_call",
			SessionID:     "sess_1",
			WorkspaceID:   "ws_a",
			Repo:          "acme/alpha",
			Tool:          "edit_file",
			Action:        "create",
			Status:        "ok",
			AccessedPaths: []string{"internal/new.go"},
		},
		{
			Timestamp:     t0.Add(2 * time.Second),
			Event:         "tool_call",
			SessionID:     "sess_1",
			WorkspaceID:   "ws_a",
			Repo:          "acme/alpha",
			Tool:          "github_submit_pr",
			Status:        "ok",
			ResultPreview: `{"branch":"feat/a","head_sha":"111aaa","pr":{"number":7,"url":"https://github.com/acme/alpha/pull/7","title":"feat a","base_branch":"main","head":"feat/a"}}`,
		},
		{
			Timestamp:     t0.Add(3 * time.Second),
			Event:         "tool_call",
			SessionID:     "sess_2",
			WorkspaceID:   "ws_b",
			Repo:          "acme/beta",
			Tool:          "ssh_exec",
			Status:        "error",
			IsError:       true,
			ExitCode:      2,
			ArgvPreview:   "pytest -q",
			ArgsPreview:   `{"argv":["pytest","-q"],"cwd":"/srv"}`,
			ResultPreview: "failed test",
		},
		{
			Timestamp:     t0.Add(4 * time.Second),
			Event:         "tool_call",
			SessionID:     "sess_2",
			WorkspaceID:   "ws_b",
			Repo:          "acme/beta",
			Tool:          "read_file",
			Status:        "ok",
			AccessedPaths: []string{"docs/guide.md"},
		},
		{
			Timestamp:     t0.Add(5 * time.Second),
			Event:         "tool_call",
			SessionID:     "sess_2",
			WorkspaceID:   "ws_b",
			Repo:          "acme/beta",
			Tool:          "github_merge_pr",
			Status:        "ok",
			ResultPreview: `{"merged":true,"sha":"999bbb","number":12,"url":"https://github.com/acme/beta/pull/12","branch":"feat/b"}`,
		},
	}
	for _, r := range records {
		if err := st.RecordOperation(r); err != nil {
			t.Fatalf("RecordOperation %s: %v", r.Tool, err)
		}
	}

	getAuth := func(path string) map[string]any {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		if out["db_path"] != st.DBPath() {
			t.Fatalf("GET %s db_path=%v, want %q", path, out["db_path"], st.DBPath())
		}
		return out
	}

	sessResp := getAuth("/local/v1/sessions?workspace_id=ws_a&repo=acme/alpha&status=active&limit=5")
	if sessResp["total"] != float64(1) {
		t.Fatalf("filtered sessions total = %v, want 1", sessResp["total"])
	}
	cmdResp := getAuth("/local/v1/commands?session_id=sess_2&workspace_id=ws_b&status=error&q=pytest&limit=5")
	if cmdResp["total"] != float64(1) {
		t.Fatalf("filtered commands total = %v, want 1", cmdResp["total"])
	}
	fileResp := getAuth("/local/v1/files?session_id=sess_1&workspace_id=ws_a&path=new.go&kind=write&limit=5")
	if fileResp["total"] != float64(1) {
		t.Fatalf("filtered files total = %v, want 1", fileResp["total"])
	}
	prResp := getAuth("/local/v1/prs?session_id=sess_2&workspace_id=ws_b&repo=acme/beta&status=merged&limit=5")
	if prResp["total"] != float64(1) {
		t.Fatalf("filtered prs total = %v, want 1", prResp["total"])
	}

	// 4. DELETE /local/v1/operations clears operations, sessions, commands, files, and pull_requests.
	delReq := httptest.NewRequest(http.MethodDelete, "/local/v1/operations", nil)
	delReq.Header.Set("Authorization", "Bearer "+token)
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /local/v1/operations = %d %s", delRec.Code, delRec.Body.String())
	}
	for _, tc := range []struct {
		path string
	}{
		{"/local/v1/operations"},
		{"/local/v1/sessions"},
		{"/local/v1/commands"},
		{"/local/v1/files"},
		{"/local/v1/prs"},
	} {
		out := getAuth(tc.path)
		if out["total"] != float64(0) {
			t.Fatalf("after DELETE, GET %s total=%v, want 0", tc.path, out["total"])
		}
	}
}

func TestSQLitePruneCascadeAndSetNull(t *testing.T) {
	dir := t.TempDir()
	baseNow := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 7, PayloadMode: "preview"}, telemetry.NewRedactor())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	st.now = func() time.Time { return baseNow }

	oldTS := baseNow.AddDate(0, 0, -10)
	if err := st.RecordOperation(OperationRecord{
		ID:            "op_old",
		Timestamp:     oldTS,
		Event:         "tool_call",
		SessionID:     "sess_old",
		Repo:          "acme/r",
		Tool:          "run_command",
		Status:        "ok",
		ArgvPreview:   "old cmd",
		AccessedPaths: []string{"old.go"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordOperation(OperationRecord{
		ID:            "op_old_pr",
		Timestamp:     oldTS.Add(time.Second),
		Event:         "tool_call",
		SessionID:     "sess_old",
		Repo:          "acme/r",
		Tool:          "github_submit_pr",
		Status:        "ok",
		ResultPreview: `{"branch":"feat/old","pr":{"number":101,"url":"https://github.com/acme/r/pull/101","title":"old pr"}}`,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordOperation(OperationRecord{
		ID:            "op_fresh",
		Timestamp:     baseNow.Add(-time.Hour),
		Event:         "tool_call",
		SessionID:     "sess_fresh",
		Repo:          "acme/r",
		Tool:          "run_command",
		Status:        "ok",
		ArgvPreview:   "fresh cmd",
		AccessedPaths: []string{"fresh.go"},
	}); err != nil {
		t.Fatal(err)
	}

	st.pruneExpiredSQLite()

	ops, opsTotal, err := st.QueryOperations(OperationFilter{Limit: 10})
	if err != nil || opsTotal != 1 || ops[0].ID != "op_fresh" {
		t.Fatalf("expected only op_fresh after prune, total=%d ops=%+v err=%v", opsTotal, ops, err)
	}
	cmds, cmdTotal, err := st.QueryCommands(CommandFilter{Limit: 10})
	if err != nil || cmdTotal != 1 || cmds[0].OperationID != "op_fresh" {
		t.Fatalf("expected ON DELETE CASCADE on command_runs, total=%d cmds=%+v err=%v", cmdTotal, cmds, err)
	}
	files, fileTotal, err := st.QueryFileAccesses(FileAccessFilter{Limit: 10})
	if err != nil || fileTotal != 1 || files[0].OperationID != "op_fresh" {
		t.Fatalf("expected ON DELETE CASCADE on file_accesses, total=%d files=%+v err=%v", fileTotal, files, err)
	}
	prs, prTotal, err := st.QueryPullRequests(PRFilter{Limit: 10})
	if err != nil || prTotal != 1 || prs[0].PRNumber != 101 || prs[0].OperationID != "" {
		t.Fatalf("expected ON DELETE SET NULL preserving PR #101 with empty operation_id, total=%d prs=%+v err=%v", prTotal, prs, err)
	}
}

func TestSQLiteParsersRunnersAndAccessKinds(t *testing.T) {
	// Verify all classifyFileAccessKind branches.
	kindCases := []struct {
		tool, action, want string
	}{
		{"read_file", "", "read"},
		{"search_text", "", "search"},
		{"git_inspect", "diff", "git"},
		{"edit_file", "create", "write"},
		{"edit_file", "write", "write"},
		{"edit_file", "move", "move"},
		{"edit_file", "rename", "move"},
		{"edit_file", "delete", "delete"},
		{"edit_file", "remove", "delete"},
		{"edit_file", "replace", "edit"},
		{"custom_tool", "write_config", "edit"},
		{"custom_tool", "delete_temp", "delete"},
		{"custom_tool", "inspect", "read"},
	}
	for _, tc := range kindCases {
		if got := classifyFileAccessKind(tc.tool, tc.action); got != tc.want {
			t.Fatalf("classifyFileAccessKind(%q, %q) = %q, want %q", tc.tool, tc.action, got, tc.want)
		}
	}

	dir := t.TempDir()
	st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 30}, telemetry.NewRedactor())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	t0 := time.Date(2026, 12, 21, 11, 0, 0, 0, time.UTC)
	if err := st.RecordOperation(OperationRecord{
		Timestamp:   t0,
		Event:       "tool_call",
		SessionID:   "sess_runners",
		Tool:        "ssh_exec",
		Status:      "ok",
		ArgvPreview: "uname -a",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordOperation(OperationRecord{
		Timestamp:   t0.Add(time.Second),
		Event:       "tool_call",
		SessionID:   "sess_runners",
		Tool:        "colab_exec",
		Status:      "ok",
		ArgvPreview: "nvidia-smi",
	}); err != nil {
		t.Fatal(err)
	}
	// Non-JSON failed github_submit_pr records status=failed.
	if err := st.RecordOperation(OperationRecord{
		Timestamp:     t0.Add(2 * time.Second),
		Event:         "tool_call",
		SessionID:     "sess_runners",
		Repo:          "acme/p",
		Tool:          "github_submit_pr",
		Status:        "error",
		IsError:       true,
		ResultPreview: "git push rejected: non-fast-forward",
	}); err != nil {
		t.Fatal(err)
	}
	// github_pr_status updates open/closed state.
	if err := st.RecordOperation(OperationRecord{
		Timestamp:     t0.Add(3 * time.Second),
		Event:         "tool_call",
		SessionID:     "sess_runners",
		Repo:          "acme/p",
		Tool:          "github_pr_status",
		Status:        "ok",
		ResultPreview: `{"pr":{"number":55,"url":"https://github.com/acme/p/pull/55","state":"OPEN","head":"feat/s"}}`,
	}); err != nil {
		t.Fatal(err)
	}
	// github_merge_pr marks merged.
	if err := st.RecordOperation(OperationRecord{
		Timestamp:     t0.Add(4 * time.Second),
		Event:         "tool_call",
		SessionID:     "sess_runners",
		Repo:          "acme/p",
		Tool:          "github_merge_pr",
		Status:        "ok",
		ResultPreview: `{"merged":true,"sha":"deadbeef","number":55,"url":"https://github.com/acme/p/pull/55","branch":"feat/s"}`,
	}); err != nil {
		t.Fatal(err)
	}
	// Unmerged github_merge_pr must be ignored.
	if err := st.RecordOperation(OperationRecord{
		Timestamp:     t0.Add(5 * time.Second),
		Event:         "tool_call",
		SessionID:     "sess_runners",
		Repo:          "acme/p",
		Tool:          "github_merge_pr",
		Status:        "ok",
		ResultPreview: `{"merged":false,"number":56}`,
	}); err != nil {
		t.Fatal(err)
	}

	cmds, cmdTotal, err := st.QueryCommands(CommandFilter{SessionID: "sess_runners"})
	if err != nil || cmdTotal != 2 {
		t.Fatalf("expected 2 runner commands, total=%d err=%v", cmdTotal, err)
	}
	runners := map[string]bool{}
	for _, c := range cmds {
		runners[c.Runner] = true
	}
	if !runners["ssh"] || !runners["colab"] {
		t.Fatalf("expected ssh and colab runners, got %+v", runners)
	}

	prs, prTotal, err := st.QueryPullRequests(PRFilter{SessionID: "sess_runners"})
	if err != nil || prTotal != 2 {
		t.Fatalf("expected 2 PR rows (1 failed submit + 1 merged #55), total=%d prs=%+v err=%v", prTotal, prs, err)
	}
	statuses := map[string]bool{}
	for _, pr := range prs {
		statuses[pr.Status] = true
	}
	if !statuses["failed"] || !statuses["merged"] {
		t.Fatalf("expected failed and merged PR statuses, got %+v", statuses)
	}
}

func TestSQLiteBackfillRotatedCorruptAndIdempotentReopen(t *testing.T) {
	dir := t.TempDir()
	opOld, _ := json.Marshal(OperationRecord{
		ID:            "op_rot1",
		Timestamp:     time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC),
		Event:         "tool_call",
		SessionID:     "sess_bf",
		Repo:          "acme/bf",
		Tool:          "read_file",
		Status:        "ok",
		AccessedPaths: []string{"a.go"},
	})
	opNew, _ := json.Marshal(OperationRecord{
		ID:            "op_act1",
		Timestamp:     time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC),
		Event:         "tool_call",
		SessionID:     "sess_bf",
		Repo:          "acme/bf",
		Tool:          "github_submit_pr",
		Status:        "ok",
		ResultPreview: `{"branch":"feat/bf","pr":{"number":9,"url":"https://github.com/acme/bf/pull/9"}}`,
	})
	rotated := append(opOld, '\n')
	rotated = append(rotated, []byte("{not-valid-json\n")...)
	if err := os.WriteFile(filepath.Join(dir, operationsFileName+".1"), rotated, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, operationsFileName), append(opNew, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	st1, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 30}, telemetry.NewRedactor())
	if err != nil {
		t.Fatal(err)
	}
	sessions1, total1, err := st1.QuerySessions(SessionFilter{Limit: 10})
	if err != nil || total1 != 1 {
		_ = st1.Close()
		t.Fatalf("first open sessions: total=%d err=%v", total1, err)
	}
	if sessions1[0].OpCount != 2 || sessions1[0].FileCount != 1 || sessions1[0].PRCount != 1 {
		_ = st1.Close()
		t.Fatalf("unexpected backfilled counters: %+v", sessions1[0])
	}
	if err := st1.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopening must not re-import JSONL or double-count session totals.
	st2, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 30}, telemetry.NewRedactor())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2.Close() }()
	sessions2, total2, err := st2.QuerySessions(SessionFilter{Limit: 10})
	if err != nil || total2 != 1 {
		t.Fatalf("reopen sessions: total=%d err=%v", total2, err)
	}
	if sessions2[0].OpCount != 2 || sessions2[0].FileCount != 1 || sessions2[0].PRCount != 1 {
		t.Fatalf("double-counted after reopen: %+v", sessions2[0])
	}
}

func TestSQLiteDualHandleWALAndFilePermissions(t *testing.T) {
	dir := t.TempDir()
	cfg := LoggingConfig{RetentionDays: 30, PayloadMode: "preview"}
	st1, err := NewActivityStore(dir, cfg, telemetry.NewRedactor())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st1.Close() }()
	st2, err := NewActivityStore(dir, cfg, telemetry.NewRedactor())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2.Close() }()

	if runtime.GOOS != "windows" {
		info, err := os.Stat(st1.DBPath())
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			t.Fatalf("expected restrictive 0600 permissions on agent.db, got %o", perm)
		}
	}

	errCh := make(chan error, 40)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 20; i++ {
			if err := st1.RecordOperation(OperationRecord{
				Event:         "tool_call",
				SessionID:     "sess_dual_1",
				Tool:          "read_file",
				Status:        "ok",
				AccessedPaths: []string{"one.go"},
			}); err != nil {
				errCh <- err
			}
			if _, _, err := st2.QuerySessions(SessionFilter{Limit: 10}); err != nil {
				errCh <- err
			}
		}
	}()
	for i := 0; i < 20; i++ {
		if err := st2.RecordOperation(OperationRecord{
			Event:         "tool_call",
			SessionID:     "sess_dual_2",
			Tool:          "run_command",
			Status:        "ok",
			ArgvPreview:   "echo ok",
			AccessedPaths: []string{"two.go"},
		}); err != nil {
			errCh <- err
		}
		if _, _, err := st1.QueryCommands(CommandFilter{Limit: 10}); err != nil {
			errCh <- err
		}
	}
	<-done
	close(errCh)
	for err := range errCh {
		t.Fatalf("dual-handle WAL error: %v", err)
	}
	_, sessTotal, err := st1.QuerySessions(SessionFilter{Limit: 10})
	if err != nil || sessTotal != 2 {
		t.Fatalf("expected 2 sessions across dual handles, total=%d err=%v", sessTotal, err)
	}
}

func TestSQLiteAuditQualityRegressions(t *testing.T) {
	// 1. Special URI characters (#, ?, %, spaces) in DSN/dir must not break PRAGMAs.
	uriCases := []struct {
		in, wantSub string
	}{
		{"/tmp/dir#1?a=%20x/agent.db", "dir%231%3Fa=%2520x/agent.db"},
		{"C:/dir#1?a=%20x/agent.db", "file:///C:/dir%231%3Fa=%2520x/agent.db"},
	}
	if runtime.GOOS == "windows" {
		uriCases = append(uriCases, struct{ in, wantSub string }{`C:\dir#1?a=%20x\agent.db`, "file:///C:/dir%231%3Fa=%2520x/agent.db"})
	} else {
		uriCases = append(uriCases, struct{ in, wantSub string }{`/tmp/back\slash#1/agent.db`, "back%5Cslash%231/agent.db"})
	}
	for _, tc := range uriCases {
		dsn := buildSQLiteDSN(tc.in)
		if !strings.Contains(dsn, tc.wantSub) || !strings.Contains(dsn, "_pragma=foreign_keys(ON)") || !strings.Contains(dsn, "_pragma=secure_delete(ON)") {
			t.Fatalf("buildSQLiteDSN(%q) = %q, missing %q or pragmas", tc.in, dsn, tc.wantSub)
		}
	}
	specialName := "dir#1?a=%20x"
	if runtime.GOOS == "windows" {
		specialName = "dir#1 %20x"
	}
	specialDir := filepath.Join(t.TempDir(), specialName)
	red := telemetry.NewRedactor()
	red.RegisterSecret("legacy_leak_secret_value")
	stSpec, err := NewActivityStore(specialDir, LoggingConfig{RetentionDays: 30, PayloadMode: "metadata"}, red)
	if err != nil {
		t.Fatalf("NewActivityStore(special URI chars): %v", err)
	}
	var fkOn int
	if err := stSpec.db.QueryRow("PRAGMA foreign_keys;").Scan(&fkOn); err != nil || fkOn != 1 {
		_ = stSpec.Close()
		t.Fatalf("expected foreign_keys=1 with special URI dir, got %d err=%v", fkOn, err)
	}
	// Verify RawArgsJSON & RawResultJSON extract structured metadata even in metadata PayloadMode.
	t0 := time.Date(2026, 12, 21, 14, 0, 0, 0, time.UTC)
	if err := stSpec.RecordOperation(OperationRecord{
		ID:          "op_x",
		Timestamp:   t0,
		Event:       "tool_call",
		SessionID:   "sess_real",
		Repo:        "acme/real",
		Tool:        "run_command",
		Action:      "run",
		Status:      "ok",
		ArgvPreview: "echo hi",
		RawArgsJSON: `{"argv":["echo","` + strings.Repeat("a", 600) + `"],"cwd":"/work/repo"}`,
	}); err != nil {
		_ = stSpec.Close()
		t.Fatal(err)
	}
	// ID "x" must not collide with "op_x" in command_runs.
	if err := stSpec.RecordOperation(OperationRecord{
		ID:          "x",
		Timestamp:   t0.Add(time.Second),
		Event:       "tool_call",
		SessionID:   "sess_real",
		Repo:        "acme/real",
		Tool:        "run_command",
		Action:      "run",
		Status:      "ok",
		ArgvPreview: "echo two",
		RawArgsJSON: `{"argv":["echo","two"],"cwd":"/work/repo"}`,
	}); err != nil {
		_ = stSpec.Close()
		t.Fatal(err)
	}
	// Polling status action must NOT create a command_runs row.
	if err := stSpec.RecordOperation(OperationRecord{
		ID:        "op_poll",
		Timestamp: t0.Add(2 * time.Second),
		Event:     "tool_call",
		SessionID: "sess_real",
		Repo:      "acme/real",
		Tool:      "ssh_exec",
		Action:    "status",
		Status:    "ok",
	}); err != nil {
		_ = stSpec.Close()
		t.Fatal(err)
	}
	cmds, cmdTotal, err := stSpec.QueryCommands(CommandFilter{SessionID: "sess_real"})
	if err != nil || cmdTotal != 2 {
		_ = stSpec.Close()
		t.Fatalf("expected 2 command runs (no op_x/x collision, no status poll), total=%d err=%v", cmdTotal, err)
	}
	for _, c := range cmds {
		var parsed []string
		if err := json.Unmarshal([]byte(c.ArgvJSON), &parsed); err != nil {
			_ = stSpec.Close()
			t.Fatalf("expected valid JSON in argv_json even after truncation, got %q err=%v", c.ArgvJSON, err)
		}
		if c.Cwd != "/work/repo" {
			_ = stSpec.Close()
			t.Fatalf("expected cwd extracted from RawArgsJSON in metadata mode, got %q", c.Cwd)
		}
	}

	// Real tools.GitHub* payload shapes: head_branch, merged status, merge_pr recovering pull_number from RawArgsJSON, out-of-order regression guard.
	if err := stSpec.RecordOperation(OperationRecord{
		ID:            "op_pr_sub",
		Timestamp:     t0.Add(3 * time.Second),
		Event:         "tool_call",
		SessionID:     "sess_real",
		Repo:          "acme/real",
		Tool:          "github_submit_pr",
		Status:        "ok",
		RawResultJSON: `{"pushed":true,"branch":"feat/real","head_sha":"aaa111","pr":{"number":77,"title":"real","state":"open","merged":false,"html_url":"https://github.com/acme/real/pull/77","head_branch":"feat/real","base_branch":"main"}}`,
	}); err != nil {
		_ = stSpec.Close()
		t.Fatal(err)
	}
	// Real GitHubMergePRResult has NO number/url/branch — pull_number must come from RawArgsJSON.
	if err := stSpec.RecordOperation(OperationRecord{
		ID:            "op_pr_mrg",
		Timestamp:     t0.Add(5 * time.Second),
		Event:         "tool_call",
		SessionID:     "sess_real",
		Repo:          "acme/real",
		Tool:          "github_merge_pr",
		Status:        "ok",
		RawArgsJSON:   `{"pull_number":77,"workspace_id":"ws_1"}`,
		RawResultJSON: `{"merged":true,"sha":"bbb222","message":"merged","branch_deleted":true}`,
	}); err != nil {
		_ = stSpec.Close()
		t.Fatal(err)
	}
	// Delayed older open status must NOT revert merged back to open.
	if err := stSpec.RecordOperation(OperationRecord{
		ID:            "op_pr_stale",
		Timestamp:     t0.Add(4 * time.Second),
		Event:         "tool_call",
		SessionID:     "sess_real",
		Repo:          "acme/real",
		Tool:          "github_pr_status",
		Status:        "ok",
		RawResultJSON: `{"pr":{"number":77,"state":"open","merged":false,"head_branch":"feat/real"}}`,
	}); err != nil {
		_ = stSpec.Close()
		t.Fatal(err)
	}
	// Failed push carrying PR #77 must NOT overwrite merged status with failed.
	if err := stSpec.RecordOperation(OperationRecord{
		ID:            "op_pr_fail",
		Timestamp:     t0.Add(6 * time.Second),
		Event:         "tool_call",
		SessionID:     "sess_real",
		Repo:          "acme/real",
		Tool:          "github_submit_pr",
		Status:        "error",
		IsError:       true,
		RawResultJSON: `{"branch":"feat/real","pr":{"number":77,"head_branch":"feat/real"}}`,
	}); err != nil {
		_ = stSpec.Close()
		t.Fatal(err)
	}
	// github_pr_status with state=closed and merged=true records merged.
	if err := stSpec.RecordOperation(OperationRecord{
		ID:            "op_pr_st2",
		Timestamp:     t0.Add(7 * time.Second),
		Event:         "tool_call",
		SessionID:     "sess_real",
		Repo:          "acme/real",
		Tool:          "github_pr_status",
		Status:        "ok",
		RawResultJSON: `{"pr":{"number":78,"state":"closed","merged":true,"head_branch":"feat/m2","html_url":"https://github.com/acme/real/pull/78"}}`,
	}); err != nil {
		_ = stSpec.Close()
		t.Fatal(err)
	}
	prs, prTotal, err := stSpec.QueryPullRequests(PRFilter{Repo: "acme/real"})
	if err != nil || prTotal != 2 {
		_ = stSpec.Close()
		t.Fatalf("expected 2 deduplicated PRs (#77 and #78), total=%d prs=%+v err=%v", prTotal, prs, err)
	}
	for _, pr := range prs {
		if pr.PRNumber == 77 && (pr.Status != "merged" || pr.HeadSHA != "bbb222" || pr.Branch != "feat/real") {
			_ = stSpec.Close()
			t.Fatalf("PR #77 regressed or missed merge/branch: %+v", pr)
		}
		if pr.PRNumber == 78 && (pr.Status != "merged" || pr.Branch != "feat/m2") {
			_ = stSpec.Close()
			t.Fatalf("PR #78 missed merged/head_branch: %+v", pr)
		}
	}

	// Literal LIKE escaping: '_' must not match arbitrary characters.
	_ = stSpec.RecordOperation(OperationRecord{
		ID: "op_like1", Timestamp: t0.Add(8 * time.Second), Event: "tool_call",
		SessionID: "sess_real", Tool: "read_file", Status: "ok", AccessedPaths: []string{"a_b.go", "axb.go"},
	})
	likeFiles, likeTotal, err := stSpec.QueryFileAccesses(FileAccessFilter{Path: "a_b.go"})
	if err != nil || likeTotal != 1 || likeFiles[0].Path != "a_b.go" {
		_ = stSpec.Close()
		t.Fatalf("expected literal LIKE match only a_b.go, total=%d files=%+v err=%v", likeTotal, likeFiles, err)
	}
	_ = stSpec.Close()

	// Operations after Close must return errAuditStoreClosed instead of silently dropping writes or panicking.
	if err := stSpec.RecordOperation(OperationRecord{Event: "tool_call", Tool: "read_file"}); err == nil {
		t.Fatal("expected error recording operation after Close")
	}
	if _, _, err := stSpec.QueryOperations(OperationFilter{Limit: 5}); err == nil {
		t.Fatal("expected error querying operations after Close")
	}

	// 2. Expired legacy JSONL backfills only once (no infinite loop on reopen) & re-sanitizes secrets; prune deletes empty expired sessions.
	expDir := t.TempDir()
	oldLine, _ := json.Marshal(OperationRecord{
		ID:            "op_expired_legacy",
		Timestamp:     time.Now().UTC().AddDate(0, 0, -45),
		Event:         "tool_call",
		SessionID:     "sess_expired_legacy",
		Repo:          "acme/old",
		Tool:          "run_command",
		Status:        "ok",
		ArgvPreview:   "curl legacy_leak_secret_value",
		AccessedPaths: []string{"secret.txt"},
	})
	if err := os.WriteFile(filepath.Join(expDir, operationsFileName), append(oldLine, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	stExp1, err := NewActivityStore(expDir, LoggingConfig{RetentionDays: 7, PayloadMode: "preview"}, red)
	if err != nil {
		t.Fatal(err)
	}
	sessAfterPrune, sessCnt, err := stExp1.QuerySessions(SessionFilter{Limit: 10})
	if err != nil || sessCnt != 0 || len(sessAfterPrune) != 0 {
		_ = stExp1.Close()
		t.Fatalf("expected expired empty session deleted by prune, cnt=%d sess=%+v err=%v", sessCnt, sessAfterPrune, err)
	}
	_ = stExp1.Close()

	// Second open must not re-import expired legacy JSONL into sessions.
	stExp2, err := NewActivityStore(expDir, LoggingConfig{RetentionDays: 7, PayloadMode: "preview"}, red)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stExp2.Close() }()
	if _, cnt, err := stExp2.QuerySessions(SessionFilter{Limit: 10}); err != nil || cnt != 0 {
		t.Fatalf("expected expired legacy JSONL not re-imported on reopen, cnt=%d err=%v", cnt, err)
	}

	// Non-expired legacy JSONL re-sanitizes secrets on backfill.
	freshDir := t.TempDir()
	freshLine, _ := json.Marshal(OperationRecord{
		ID:          "op_fresh_legacy",
		Timestamp:   time.Now().UTC().Add(-time.Hour),
		Event:       "tool_call",
		SessionID:   "sess_san",
		Repo:        "acme/san",
		Tool:        "run_command",
		Status:      "ok",
		ArgvPreview: "echo legacy_leak_secret_value",
	})
	if err := os.WriteFile(filepath.Join(freshDir, operationsFileName), append(freshLine, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	stSan, err := NewActivityStore(freshDir, LoggingConfig{RetentionDays: 30, PayloadMode: "preview"}, red)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stSan.Close() }()
	sanCmds, sanCnt, err := stSan.QueryCommands(CommandFilter{SessionID: "sess_san"})
	if err != nil || sanCnt != 1 || strings.Contains(sanCmds[0].ArgvPreview, "legacy_leak_secret_value") {
		t.Fatalf("expected secret redacted during legacy backfill, cnt=%d cmds=%+v err=%v", sanCnt, sanCmds, err)
	}
}
