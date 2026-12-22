package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/toolspec"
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
