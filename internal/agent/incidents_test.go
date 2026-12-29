package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestIncidentStoreCoalesceACKAndTaskReconciliation(t *testing.T) {
	now := time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC)
	stateDir := t.TempDir()
	logsDir := t.TempDir()
	st, degraded, err := OpenIncidentStore(stateDir, logsDir, func() time.Time { return now })
	if err != nil || degraded {
		t.Fatalf("OpenIncidentStore: degraded=%v err=%v", degraded, err)
	}
	defer func() { _ = st.Close() }()

	// Record same dedup_key twice -> coalesced into repeat_count=2.
	for range 2 {
		if err := st.Record(protocol.AgentIncident{
			Source:      "client",
			Kind:        "dep_state",
			Severity:    "warn",
			Domain:      toolspec.DomainGitHub,
			ErrorClass:  toolspec.ErrClassRateLimited,
			SummaryCode: "rate_limited",
			DedupKey:    "gh_rl_1",
		}); err != nil {
			t.Fatalf("Record: %v", err)
		}
	}
	pending := st.DrainPending(10)
	if len(pending) != 1 || pending[0].RepeatCount != 2 {
		t.Fatalf("expected 1 coalesced incident with repeat_count=2, got %+v", pending)
	}
	st.MarkAcked([]string{pending[0].ID})
	if got := st.PendingCount(); got != 0 {
		t.Fatalf("expected 0 pending after ACK, got %d", got)
	}

	// Background task reconciliation marks missing running tasks lost_on_crash.
	st.TrackBackgroundTask("tsk_alive", "call_1", "run_command", "running", "")
	st.TrackBackgroundTask("tsk_dead", "call_2", "run_command", "running", "")
	lost := st.ReconcileLostTasks([]string{"tsk_alive"})
	if lost != 1 {
		t.Fatalf("expected 1 lost task, got %d", lost)
	}
	all := st.List(10)
	foundLost := false
	for _, inc := range all {
		if inc.Kind == "task_lost" && inc.SummaryCode == "lost_on_crash" {
			foundLost = true
		}
	}
	if !foundLost {
		t.Fatalf("expected task_lost incident, got %+v", all)
	}
}

func TestCorruptSQLiteQuarantineAndJSONLFallbackRing(t *testing.T) {
	stateDir := t.TempDir()
	logsDir := t.TempDir()
	dbPath := filepath.Join(logsDir, auditDBFileName)
	if err := os.WriteFile(dbPath, []byte("not-a-valid-sqlite-database-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, degraded, err := OpenIncidentStore(stateDir, logsDir, nil)
	if err != nil {
		t.Fatalf("OpenIncidentStore should degrade cleanly, got err=%v", err)
	}
	if !degraded || !st.IsDegraded() {
		t.Fatal("expected degraded=true after corrupt sqlite")
	}
	entries, _ := os.ReadDir(logsDir)
	quarantined := false
	for _, e := range entries {
		if strings.Contains(e.Name(), ".corrupt.") {
			quarantined = true
		}
	}
	if !quarantined {
		t.Fatalf("expected quarantined .corrupt.* file in %s, got %v", logsDir, entries)
	}
	if got := st.List(10); len(got) == 0 || got[0].Kind != "audit_db_corrupt" {
		t.Fatalf("expected audit_db_corrupt fallback incident, got %+v", got)
	}

	// Verify 256 KiB ring rotation.
	ringPath := filepath.Join(stateDir, "rot.jsonl")
	big := strings.Repeat("x", 1024)
	for i := 0; i < 300; i++ {
		_ = AppendIncidentRing(ringPath, protocol.AgentIncident{
			ID:          "inc_rot",
			OccurredAt:  time.Now().UTC(),
			Source:      "supervisor",
			Kind:        "crash",
			Severity:    "error",
			SummaryCode: "pad",
			Detail:      map[string]any{"msg": big},
		})
	}
	if _, err := os.Stat(ringPath + ".1"); err != nil {
		t.Fatalf("expected rotated .1 ring file: %v", err)
	}
}

func TestTrackBackgroundTaskRedactionRestartReconcileAndProductionHook(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	stateDir := t.TempDir()
	logsDir := t.TempDir()
	st, degraded, err := OpenIncidentStore(stateDir, logsDir, func() time.Time { return now })
	if err != nil || degraded {
		t.Fatalf("OpenIncidentStore: degraded=%v err=%v", degraded, err)
	}
	defer func() { _ = st.Close() }()
	red := redact.NewRedactor()
	customSecret := "super_opaque_custom_secret_xyz987"
	red.RegisterSecret(customSecret)
	st.SetRedactor(red)

	// 1. TrackBackgroundTask redacts secrets and truncates oversized details before SQLite write.
	fakeAgentTok := "gagt1_" + "leakedtoken123456"
	longSecretDetail := "cmd --token=" + fakeAgentTok + " --custom=" + customSecret + " " + strings.Repeat("a", 900)
	st.TrackBackgroundTask("tsk_crashed_1", "call_crash_1", "run_tests", "running", longSecretDetail)

	var storedDetail string
	if err := st.db.QueryRow("SELECT detail FROM background_tasks WHERE task_id = ?", "tsk_crashed_1").Scan(&storedDetail); err != nil {
		t.Fatalf("query background_tasks: %v", err)
	}
	if strings.Contains(storedDetail, fakeAgentTok) || strings.Contains(storedDetail, customSecret) {
		t.Fatalf("TrackBackgroundTask leaked raw secret into SQLite detail: %q", storedDetail)
	}
	if len(storedDetail) > bgTaskDetailMaxBytes {
		t.Fatalf("expected truncated detail <= %d bytes, got %d", bgTaskDetailMaxBytes, len(storedDetail))
	}

	// 2. Production ToolsExecutorAdapter + tools.Executor lifecycle hook tracks running -> completed cleanly.
	reg := workspace.NewRegistry()
	wsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wsDir, "go.mod"), []byte("module example.com/demo\n\ngo 1.27\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "demo.go"), []byte("package demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{
		ID: "ws_bg", Repo: "demo", Branch: "main", Root: wsDir,
		Mode: workspace.ModeExec, Kind: workspace.KindSession,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	execSvc, err := tools.NewExecutor(tools.ExecutorConfig{
		Registry:         reg,
		MaxMode:          workspace.ModeExec,
		UnsafeNoSandbox:  true,
		IsLoopbackListen: true,
		Capabilities:     toolspec.CapabilityPolicy{},
		AllowedCommands:  []string{"go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	adapter := &ToolsExecutorAdapter{
		Executor: execSvc,
		Registry: reg,
		Redactor: red,
	}
	adapter.SetIncidentStore(st)

	callRes := adapter.Execute(context.Background(), protocol.CallRequest{
		CallID:        "call_ok_1",
		Tool:          "run_check",
		CallerMaxMode: "exec",
		Arguments: map[string]any{
			"workspace_id": "ws_bg",
			"tool":         "go",
			"targets":      []any{"version"},
			"wait_seconds": 10,
		},
	}, nil)
	if callRes.IsError || callRes.Telemetry.TaskID == "" {
		t.Fatalf("expected tracked run_check to succeed with task_id, got %+v", callRes)
	}
	var finishedStatus string
	if err := st.db.QueryRow("SELECT status FROM background_tasks WHERE task_id = ?", callRes.Telemetry.TaskID).Scan(&finishedStatus); err != nil {
		t.Fatalf("query finished task row: %v", err)
	}
	if finishedStatus != "completed" {
		t.Fatalf("expected completed status in background_tasks, got %q", finishedStatus)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// 3. Simulate restart: reopen IncidentStore and reconcile lost running tasks.
	reopened, degraded2, err := OpenIncidentStore(stateDir, logsDir, func() time.Time { return now.Add(time.Minute) })
	if err != nil || degraded2 {
		t.Fatalf("reopen OpenIncidentStore: degraded=%v err=%v", degraded2, err)
	}
	defer func() { _ = reopened.Close() }()

	lost := reopened.ReconcileLostTasks(nil)
	if lost != 1 {
		t.Fatalf("expected exactly 1 lost task on restart (tsk_crashed_1), got %d", lost)
	}
	pending := reopened.DrainPending(10)
	foundLost := false
	for _, inc := range pending {
		if inc.Kind == "task_lost" && inc.Detail["task_id"] == "tsk_crashed_1" {
			foundLost = true
		}
	}
	if !foundLost {
		t.Fatalf("expected task_lost incident for tsk_crashed_1, got %+v", pending)
	}
}

func TestIngestFallbackRingAndLocalAPIIncidentsMerge(t *testing.T) {
	now := time.Date(2026, 12, 25, 4, 30, 0, 0, time.UTC)
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	logsDir := filepath.Join(dir, "logs")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Supervisor writes an incident directly to state/incidents.jsonl before worker opens SQLite.
	supInc := protocol.AgentIncident{
		ID:             "inc_sup_rb_1",
		OccurredAt:     now.Add(-2 * time.Minute),
		LastOccurredAt: now.Add(-2 * time.Minute),
		RepeatCount:    1,
		Source:         "supervisor",
		Kind:           "self_update_rollback",
		Severity:       "warn",
		Domain:         toolspec.DomainWorker,
		ErrorClass:     toolspec.ErrClassUnknown,
		SummaryCode:    "self_update_rollback",
		DedupKey:       "sup:self_update_rollback:1",
	}
	if err := AppendIncidentRing(filepath.Join(stateDir, incidentFallbackFileName), supInc); err != nil {
		t.Fatal(err)
	}

	st, degraded, err := OpenIncidentStore(stateDir, logsDir, func() time.Time { return now })
	if err != nil || degraded {
		t.Fatalf("OpenIncidentStore: degraded=%v err=%v", degraded, err)
	}
	defer func() { _ = st.Close() }()

	// Worker records a SQLite-only incident as well.
	if err := st.Record(protocol.AgentIncident{
		ID:          "inc_cli_1",
		Source:      "client",
		Kind:        "dep_state",
		Severity:    "warn",
		Domain:      toolspec.DomainGitHub,
		ErrorClass:  toolspec.ErrClassRateLimited,
		SummaryCode: "rate_limited",
		DedupKey:    "cli:gh:rl:1",
	}); err != nil {
		t.Fatal(err)
	}

	// Supervisor writes a second incident while worker is already running.
	supInc2 := protocol.AgentIncident{
		ID:             "inc_sup_crash_2",
		OccurredAt:     now.Add(-1 * time.Minute),
		LastOccurredAt: now.Add(-1 * time.Minute),
		RepeatCount:    1,
		Source:         "supervisor",
		Kind:           "crash",
		Severity:       "error",
		Domain:         toolspec.DomainWorker,
		ErrorClass:     toolspec.ErrClassWorkerCrashed,
		SummaryCode:    "worker_crashed",
		DedupKey:       "sup:worker_crashed:2",
	}
	if err := AppendIncidentRing(filepath.Join(stateDir, incidentFallbackFileName), supInc2); err != nil {
		t.Fatal(err)
	}

	// DrainPending absorbs live JSONL writes and returns all 3 incidents.
	pending := st.DrainPending(10)
	if len(pending) != 3 {
		t.Fatalf("expected 3 pending incidents (2 supervisor + 1 client), got %d: %+v", len(pending), pending)
	}
	// ACK them and verify idempotency: repeated IngestFallbackRing + DrainPending returns 0.
	st.MarkAcked([]string{"inc_sup_rb_1", "inc_cli_1", "inc_sup_crash_2"})
	if n := st.IngestFallbackRing(); n != 0 {
		t.Fatalf("expected idempotent 0 newly ingested on repeat, got %d", n)
	}
	if after := st.DrainPending(10); len(after) != 0 {
		t.Fatalf("expected 0 pending after ACK + re-ingest, got %+v", after)
	}

	// Verify LocalAPIServer /local/v1/incidents returns both SQLite and supervisor incidents.
	cfgPath := filepath.Join(dir, "agent.json")
	cfg := DefaultConfig()
	cfg.DataDir = dir
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	gitStore, err := NewGitHostStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	api, err := NewLocalAPIServer(cfgPath, "local-incidents-token-123456", "1.11.0", false, gitStore)
	if err != nil {
		t.Fatal(err)
	}
	api.SetIncidentStore(st)
	ts := httptest.NewServer(api.Handler())
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/local/v1/incidents?limit=10", nil)
	req.Header.Set("Authorization", "Bearer local-incidents-token-123456")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct {
		Incidents []protocol.AgentIncident `json:"incidents"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if len(body.Incidents) != 3 {
		t.Fatalf("expected LocalAPI /incidents to return all 3 merged incidents, got %d: %+v", len(body.Incidents), body.Incidents)
	}
}
