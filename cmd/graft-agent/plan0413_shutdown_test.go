package main

import (
	"database/sql"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	_ "modernc.org/sqlite"
)

func TestNEG413_05_DaemonWorkerShutdownDeferOrder(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "cmd_daemon_worker.go", nil, 0)
	if err != nil {
		t.Fatalf("parse cmd_daemon_worker.go: %v", err)
	}

	var target *ast.FuncDecl
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "runAgentLoopWithContext" {
			target = fn
			break
		}
	}
	if target == nil {
		t.Fatal("runAgentLoopWithContext not found in cmd_daemon_worker.go")
	}

	src, err := os.ReadFile("cmd_daemon_worker.go")
	if err != nil {
		t.Fatalf("read cmd_daemon_worker.go: %v", err)
	}

	var (
		hasDeterministicHelper bool
		actDeferLine           int
		rtDeferLine            int
		incDeferLine           int
	)
	ast.Inspect(target.Body, func(n ast.Node) bool {
		ds, ok := n.(*ast.DeferStmt)
		if !ok {
			return true
		}
		start := fset.Position(ds.Pos())
		end := fset.Position(ds.End())
		snippet := string(src[start.Offset:end.Offset])
		if strings.Contains(snippet, "closeDaemonResources") {
			hasDeterministicHelper = true
		}
		if strings.Contains(snippet, "act.Close()") && actDeferLine == 0 {
			actDeferLine = start.Line
		}
		if strings.Contains(snippet, "rt.Close()") && rtDeferLine == 0 {
			rtDeferLine = start.Line
		}
		if strings.Contains(snippet, "incStore.Close()") && incDeferLine == 0 {
			incDeferLine = start.Line
		}
		return true
	})

	if !hasDeterministicHelper {
		// Without a single deterministic helper, LIFO defer order requires:
		// act.Close() registered first < incStore.Close() < rt.Close() registered last.
		if rtDeferLine == 0 || incDeferLine == 0 || actDeferLine == 0 {
			t.Fatalf("NEG-413-05 RED: missing expected defers (act=%d inc=%d rt=%d)", actDeferLine, incDeferLine, rtDeferLine)
		}
		if incDeferLine > rtDeferLine {
			t.Fatalf("NEG-413-05 RED: LIFO defer inversion detected: incStore.Close() deferred at line %d AFTER rt.Close() at line %d, so incStore closes BEFORE rt.Close() drains tasks", incDeferLine, rtDeferLine)
		}
		if actDeferLine > incDeferLine {
			t.Fatalf("NEG-413-05 RED: LIFO defer inversion detected: act.Close() deferred at line %d AFTER incStore.Close() at line %d", actDeferLine, incDeferLine)
		}
	}
}

func TestNEG413_05_OldDeferOrderDropsRuntimeCloseIncidentFromSQLite(t *testing.T) {
	tmp := t.TempDir()
	cfg := agent.DefaultConfig()
	cfg.DataDir = filepath.Join(tmp, "data")
	stateDir := filepath.Join(cfg.DataDir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}

	act, _, err := openDaemonActivity(cfg, "gagt1_"+"testtoken1234567890")
	if err != nil {
		t.Fatalf("openDaemonActivity: %v", err)
	}
	incStore := agent.NewIncidentStoreWithDB(act.DB(), stateDir, func() time.Time {
		return time.Date(2026, 12, 31, 15, 0, 0, 0, time.UTC)
	})

	var dbNilDuringRtClose bool
	simulateOldLIFODefers := func() {
		defer func() { _ = act.Close() }()
		defer func() {
			// Simulated rt.Close() draining in-flight tasks and recording an incident.
			dbNilDuringRtClose = incStore.DB() == nil
			_ = incStore.Record(protocol.AgentIncident{
				Source:      "client",
				Kind:        "task_lost",
				Severity:    "error",
				Domain:      toolspec.DomainWorker,
				ErrorClass:  toolspec.ErrClassWorkerCrashed,
				SummaryCode: "shutdown_drain_old_order",
			})
		}()
		defer func() { _ = incStore.Close() }()
	}
	simulateOldLIFODefers()

	if !dbNilDuringRtClose {
		t.Fatal("expected old LIFO defer order to close incStore before rt.Close() ran")
	}

	dbPath := filepath.Join(agent.DefaultLogsDir(cfg), "agent.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open agent.db: %v", err)
	}
	defer func() { _ = db.Close() }()
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM agent_incidents WHERE summary_code = 'shutdown_drain_old_order'").Scan(&count); err != nil {
		t.Fatalf("query agent_incidents: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected old defer order to drop SQLite incident (count=0), got %d", count)
	}
}

func TestNEG413_05_CloseDaemonResourcesPersistsRuntimeCloseIncidentToSQLite(t *testing.T) {
	tmp := t.TempDir()
	cfg := agent.DefaultConfig()
	cfg.DataDir = filepath.Join(tmp, "data")
	stateDir := filepath.Join(cfg.DataDir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}

	act, _, err := openDaemonActivity(cfg, "gagt1_"+"testtoken1234567890")
	if err != nil {
		t.Fatalf("openDaemonActivity: %v", err)
	}
	incStore := agent.NewIncidentStoreWithDB(act.DB(), stateDir, func() time.Time {
		return time.Date(2026, 12, 31, 15, 0, 0, 0, time.UTC)
	})

	var order []string
	var recordErr error
	var dbOpenDuringRtClose bool
	var degradedAfterRecord bool

	err = closeDaemonResources(daemonShutdownResources{
		closeRuntime: func() {
			order = append(order, "runtime")
			dbOpenDuringRtClose = incStore.DB() != nil
			recordErr = incStore.Record(protocol.AgentIncident{
				Source:      "client",
				Kind:        "task_lost",
				Severity:    "error",
				Domain:      toolspec.DomainWorker,
				ErrorClass:  toolspec.ErrClassWorkerCrashed,
				SummaryCode: "shutdown_drain_fixed_order",
				Detail:      map[string]any{"task_id": "tsk_drain_413"},
			})
			degradedAfterRecord = incStore.IsDegraded()
		},
		closeIncidents: func() error {
			order = append(order, "incidents")
			return incStore.Close()
		},
		closeActivity: func() error {
			order = append(order, "activity")
			return act.Close()
		},
	})
	if err != nil {
		t.Fatalf("closeDaemonResources returned error: %v", err)
	}
	if strings.Join(order, "->") != "runtime->incidents->activity" {
		t.Fatalf("unexpected shutdown order: %v, want [runtime incidents activity]", order)
	}
	if !dbOpenDuringRtClose {
		t.Fatal("expected incStore.DB() to remain open during rt.Close()")
	}
	if recordErr != nil {
		t.Fatalf("incStore.Record during rt.Close() failed: %v", recordErr)
	}
	if degradedAfterRecord {
		t.Fatal("expected incStore to stay non-degraded (SQLite primary) during rt.Close()")
	}
	if incStore.DB() != nil {
		t.Fatal("expected incStore.DB() to be closed after closeDaemonResources")
	}
	if _, statErr := os.Stat(filepath.Join(stateDir, "incidents.jsonl")); !os.IsNotExist(statErr) {
		t.Fatalf("expected zero fallback incidents.jsonl when SQLite write succeeds, statErr=%v", statErr)
	}

	dbPath := filepath.Join(agent.DefaultLogsDir(cfg), "agent.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("reopen agent.db: %v", err)
	}
	defer func() { _ = db.Close() }()
	var count int
	var kind string
	if err := db.QueryRow("SELECT COUNT(*), COALESCE(MAX(kind), '') FROM agent_incidents WHERE summary_code = 'shutdown_drain_fixed_order'").Scan(&count, &kind); err != nil {
		t.Fatalf("query agent_incidents: %v", err)
	}
	if count != 1 || kind != "task_lost" {
		t.Fatalf("expected 1 persisted task_lost row in agent_incidents, got count=%d kind=%q", count, kind)
	}
}
