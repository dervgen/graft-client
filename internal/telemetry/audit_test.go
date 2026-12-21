package telemetry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestLoadAuditFromDirDetectsPooledSessionPatterns(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	turns := []LLMToolTurn{
		{
			TS:               now.Add(-5 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "ix_1",
			SessionID:        "mcp_a",
			SessionSeq:       1,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_rfc", Repo: "org/meta"},
			Tool:             ToolCallMeta{Name: "read_file", Args: map[string]any{"path": "rfcs/0125.md"}},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK"},
			Signals:          TurnSignals{HasMore: true},
		},
		{
			TS:               now.Add(-4 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "ix_2",
			SessionID:        "mcp_b",
			SessionSeq:       1,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_rfc", Repo: "org/meta"},
			Tool:             ToolCallMeta{Name: "list_files", Args: map[string]any{"path": "."}},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK"},
			Signals:          TurnSignals{Truncated: true},
		},
		{
			TS:               now.Add(-3 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "ix_3",
			SessionID:        "mcp_b",
			SessionSeq:       2,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_rfc", Repo: "org/meta"},
			Tool:             ToolCallMeta{Name: "list_files", Args: map[string]any{"path": "."}},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK"},
			Signals:          TurnSignals{Truncated: true, ArgsPreviewTruncated: true},
		},
		{
			TS:               now.Add(-2 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "ix_4",
			SessionID:        "mcp_c",
			SessionSeq:       1,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_rfc", Repo: "org/meta"},
			Tool:             ToolCallMeta{Name: "run_command", Args: map[string]any{"argv": []any{"python3", "scripts/check.py"}}},
			Execution:        ExecutionMeta{Outcome: "tool_is_error", ErrorCode: "E_CMD_NONZERO_EXIT", ExitCode: 1, IsError: true},
		},
		{
			TS:               now.Add(-1 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "ix_5",
			SessionID:        "mcp_c",
			SessionSeq:       2,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_rfc", Repo: "org/meta"},
			Tool:             ToolCallMeta{Name: "edit_file", Args: map[string]any{"path": "rfcs/0158.md"}},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK"},
		},
		{
			TS:               now.Add(-30 * time.Second),
			EventType:        EventLLMToolTurn,
			InteractionID:    "ix_6",
			SessionID:        "mcp_a",
			SessionSeq:       2,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_rfc", Repo: "org/meta"},
			Tool:             ToolCallMeta{Name: "github_submit_pr", Action: "submit_pr"},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK"},
		},
	}

	f, err := os.Create(filepath.Join(dir, "interactions-"+now.Format("2006-01-02")+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, turn := range turns {
		b, err := json.Marshal(turn)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	rep, err := LoadAuditFromDir(dir, AuditFilter{Since: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if rep.TotalSessions != 3 || rep.TotalToolCalls != 6 {
		t.Fatalf("unexpected totals: %+v", rep)
	}
	if len(rep.PooledSessionGroups) != 1 || rep.PooledSessionGroups[0].SessionGroupSize != 3 {
		t.Fatalf("expected 1 pooled group of size 3, got %+v", rep.PooledSessionGroups)
	}
	if rep.PartialReadTotal != 1 || rep.PartialReadUnfollowed != 1 || rep.PartialReadUnfollowedRate != 1 {
		t.Fatalf("unexpected partial read metrics: total=%d unfollowed=%d rate=%v", rep.PartialReadTotal, rep.PartialReadUnfollowed, rep.PartialReadUnfollowedRate)
	}
	if rep.ZeroSearchBeforeSubmitCount != 1 || rep.StaleVerifyBeforeSubmitCount != 1 {
		t.Fatalf("expected zero_search=1 and stale_verify=1, got zero=%d stale=%d", rep.ZeroSearchBeforeSubmitCount, rep.StaleVerifyBeforeSubmitCount)
	}
	if rep.ResponseTruncatedCount != 2 || rep.ArgsPreviewTruncatedCount != 1 || rep.TruncationLoopCount != 1 {
		t.Fatalf("unexpected truncation metrics: resp=%d args=%d loop=%d", rep.ResponseTruncatedCount, rep.ArgsPreviewTruncatedCount, rep.TruncationLoopCount)
	}
	if rep.ErrorsByCode["E_CMD_NONZERO_EXIT"] != 1 {
		t.Fatalf("unexpected errors_by_code: %+v", rep.ErrorsByCode)
	}
	if len(rep.FlaggedSessions) != 1 || !slices.Contains(rep.FlaggedSessions[0].Flags, "stale_verify_before_submit") {
		t.Fatalf("unexpected flagged sessions: %+v", rep.FlaggedSessions)
	}
}

func TestAuditIdleWindowSplittingAndProbeExclusionAndFullRead(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	turns := []LLMToolTurn{
		// Conversation 1 (2h ago): partial read followed by full lines reread.
		{
			TS:               now.Add(-120 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "a_1",
			SessionID:        "s1",
			SessionSeq:       1,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_reuse", Repo: "org/r"},
			Tool:             ToolCallMeta{Name: "read_file", Action: "lines", Args: map[string]any{"path": "README.md"}},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK"},
			Signals:          TurnSignals{HasMore: true},
		},
		{
			TS:               now.Add(-119 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "a_2",
			SessionID:        "s1",
			SessionSeq:       2,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_reuse", Repo: "org/r"},
			Tool:             ToolCallMeta{Name: "read_file", Action: "lines", Args: map[string]any{"path": "README.md", "start_line": float64(1)}},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK"},
			Signals:          TurnSignals{HasMore: false},
		},
		// Conversation 2 (5m ago, >30m idle gap): edit + python3 -c print probe + submit.
		{
			TS:               now.Add(-5 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "b_1",
			SessionID:        "s2",
			SessionSeq:       1,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_reuse", Repo: "org/r"},
			Tool:             ToolCallMeta{Name: "edit_file", Args: map[string]any{"path": "README.md"}},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK"},
		},
		{
			TS:               now.Add(-4 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "b_2",
			SessionID:        "s2",
			SessionSeq:       2,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_reuse", Repo: "org/r"},
			Tool:             ToolCallMeta{Name: "run_command", Args: map[string]any{"argv": []any{"python3", "-c", "print('ok')"}}},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK", ExitCode: 0, TaskStatus: "completed"},
		},
		{
			TS:               now.Add(-3 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "b_3",
			SessionID:        "s2",
			SessionSeq:       3,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_reuse", Repo: "org/r"},
			Tool:             ToolCallMeta{Name: "github_submit_pr", Action: "submit_pr"},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK"},
		},
	}

	f, err := os.Create(filepath.Join(dir, "interactions-"+now.Format("2006-01-02")+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, turn := range turns {
		b, _ := json.Marshal(turn)
		_, _ = f.Write(append(b, '\n'))
	}
	_ = f.Close()

	rep, err := LoadAuditFromDir(dir, AuditFilter{Since: 6 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.PooledSessionGroups) != 0 {
		t.Fatalf("expected >30m idle gap to split unrelated sessions, got %+v", rep.PooledSessionGroups)
	}
	if rep.PartialReadUnfollowed != 0 {
		t.Fatalf("expected full reread (action=lines, has_more=false) to clear partial read, got %d", rep.PartialReadUnfollowed)
	}
	if rep.StaleVerifyBeforeSubmitCount != 1 {
		t.Fatalf("expected python3 -c print probe NOT to clear stale verify, got %d", rep.StaleVerifyBeforeSubmitCount)
	}
}
