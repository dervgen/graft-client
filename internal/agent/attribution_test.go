package agent

import (
	"testing"
	"time"

	"github.com/dervgen/graft-common/telemetry"
)

func TestActivityStoreAttributionSQLiteAndSanitization(t *testing.T) {
	dir := t.TempDir()
	store, err := NewActivityStore(dir, LoggingConfig{PayloadMode: "metadata"}, telemetry.NewRedactor())
	if err != nil {
		t.Fatalf("NewActivityStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	if !store.hasSQLite {
		t.Fatal("expected SQLite audit store to be initialized")
	}

	base := time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)
	if err := store.RecordOperation(OperationRecord{
		ID:                "op_parent",
		Timestamp:         base,
		Event:             "tool_call",
		CallID:            "call_1",
		SessionID:         "mcp_1",
		ClientSessionID:   "conv_alpha",
		SubAgentRole:      "Orchestrator",
		AttributionSource: "meta",
		AgentID:           "ag_1",
		WorkspaceID:       "ws_1",
		Repo:              "demo",
		Tool:              "list_files",
		Status:            "completed",
	}); err != nil {
		t.Fatalf("RecordOperation parent: %v", err)
	}
	if err := store.RecordOperation(OperationRecord{
		ID:                "op_child",
		Timestamp:         base.Add(time.Minute),
		Event:             "tool_call",
		CallID:            "call_2",
		SessionID:         "mcp_1",
		ClientSessionID:   "conv_alpha",
		ParentSessionID:   "conv_alpha",
		SubAgentID:        "sa_rev_1",
		SubAgentRole:      "reviewer",
		AttributionSource: "meta",
		AgentID:           "ag_1",
		WorkspaceID:       "ws_1",
		Repo:              "demo",
		Tool:              "read_file",
		Status:            "completed",
	}); err != nil {
		t.Fatalf("RecordOperation child: %v", err)
	}
	// Stateless call with empty transport SessionID still persists attribution in operations.
	if err := store.RecordOperation(OperationRecord{
		ID:                "op_stateless",
		Timestamp:         base.Add(2 * time.Minute),
		Event:             "tool_call",
		CallID:            "call_3",
		ClientSessionID:   "ghp_must_drop",
		SubAgentID:        "sa_safe",
		SubAgentRole:      "tester",
		AttributionSource: "arg",
		AgentID:           "ag_1",
		WorkspaceID:       "ws_2",
		Repo:              "demo",
		Tool:              "run_tests",
		Status:            "completed",
	}); err != nil {
		t.Fatalf("RecordOperation stateless: %v", err)
	}

	ops, total, err := store.QueryOperations(OperationFilter{
		ClientSessionID: "conv_alpha",
		ParentSessionID: "conv_alpha",
		SubAgentID:      "sa_rev_1",
		SubAgentRole:    "REVIEWER",
	})
	if err != nil {
		t.Fatalf("QueryOperations: %v", err)
	}
	if total != 1 || len(ops) != 1 || ops[0].ID != "op_child" {
		t.Fatalf("expected only op_child, got total=%d ops=%+v", total, ops)
	}

	statelessOps, sTotal, err := store.QueryOperations(OperationFilter{SubAgentID: "sa_safe"})
	if err != nil {
		t.Fatalf("QueryOperations stateless: %v", err)
	}
	if sTotal != 1 || statelessOps[0].ClientSessionID != "" || statelessOps[0].SubAgentRole != "tester" || statelessOps[0].AttributionSource != "arg" {
		t.Fatalf("unexpected sanitized stateless op: total=%d ops=%+v", sTotal, statelessOps)
	}

	sessions, sessTotal, err := store.QuerySessions(SessionFilter{ClientSessionID: "conv_alpha"})
	if err != nil {
		t.Fatalf("QuerySessions: %v", err)
	}
	if sessTotal != 1 || len(sessions) != 1 || sessions[0].SessionID != "mcp_1" || sessions[0].SubAgentRole != "orchestrator" {
		t.Fatalf("unexpected sessions: total=%d sessions=%+v", sessTotal, sessions)
	}
}
