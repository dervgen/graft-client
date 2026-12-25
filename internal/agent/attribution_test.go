package agent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/telemetry"
	"github.com/pion/webrtc/v4"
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

func TestActivityStoreV1ToV2MigrationAndConflictPreservation(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, auditDBFileName)

	rawV1, err := auditMigrationsFS.ReadFile("migrations/0001_init.sql")
	if err != nil {
		t.Fatalf("ReadFile 0001_init.sql: %v", err)
	}
	v1DB, err := sql.Open("sqlite", buildSQLiteDSN(dbPath))
	if err != nil {
		t.Fatalf("sql.Open v1: %v", err)
	}
	if _, err := v1DB.Exec(`
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    applied_at TEXT NOT NULL,
    checksum   TEXT NOT NULL DEFAULT ''
)`); err != nil {
		_ = v1DB.Close()
		t.Fatalf("create schema_migrations: %v", err)
	}
	if _, err := v1DB.Exec(string(rawV1)); err != nil {
		_ = v1DB.Close()
		t.Fatalf("apply 0001_init.sql: %v", err)
	}
	if _, err := v1DB.Exec(`INSERT INTO schema_migrations (version, name, applied_at, checksum) VALUES (1, '0001_init.sql', '2026-12-20T00:00:00Z', ?)`, sqlMigrationChecksum(string(rawV1))); err != nil {
		_ = v1DB.Close()
		t.Fatalf("insert v1 migration row: %v", err)
	}
	legacyTS := time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339)
	if _, err := v1DB.Exec(`
INSERT INTO sessions (session_id, agent_id, workspace_id, repo, status, started_at, last_active_at, op_count)
VALUES ('mcp_legacy', 'ag_1', 'ws_1', 'demo', 'active', ?, ?, 1)`, legacyTS, legacyTS); err != nil {
		_ = v1DB.Close()
		t.Fatalf("insert legacy session: %v", err)
	}
	if _, err := v1DB.Exec(`
INSERT INTO operations (id, session_id, call_id, agent_id, workspace_id, repo, event, tool, status, created_at)
VALUES ('op_legacy', 'mcp_legacy', 'call_legacy', 'ag_1', 'ws_1', 'demo', 'tool_call', 'list_files', 'completed', ?)`, legacyTS); err != nil {
		_ = v1DB.Close()
		t.Fatalf("insert legacy operation: %v", err)
	}
	if err := v1DB.Close(); err != nil {
		t.Fatalf("close v1 db: %v", err)
	}

	store, err := NewActivityStore(dir, LoggingConfig{PayloadMode: "metadata"}, telemetry.NewRedactor())
	if err != nil {
		t.Fatalf("NewActivityStore upgrade: %v", err)
	}
	defer func() { _ = store.Close() }()

	// Legacy rows retain empty attribution strings after v1 -> v2 upgrade.
	ops, total, err := store.QueryOperations(OperationFilter{SessionID: "mcp_legacy"})
	if err != nil || total != 1 || ops[0].ID != "op_legacy" {
		t.Fatalf("unexpected legacy ops: total=%d ops=%+v err=%v", total, ops, err)
	}
	if ops[0].ClientSessionID != "" || ops[0].ParentSessionID != "" || ops[0].SubAgentID != "" || ops[0].SubAgentRole != "" || ops[0].AttributionSource != "" {
		t.Fatalf("expected empty attribution on legacy op, got %+v", ops[0])
	}

	base := time.Now().UTC().Add(-2 * time.Minute)
	// First attributed op backfills empty attribution on the legacy session.
	if err := store.RecordOperation(OperationRecord{
		ID:                "op_backfill",
		Timestamp:         base,
		Event:             "tool_call",
		CallID:            "call_bf",
		SessionID:         "mcp_legacy",
		ClientSessionID:   "conv_first",
		ParentSessionID:   "conv_parent",
		SubAgentID:        "sa_first",
		SubAgentRole:      "coder",
		AttributionSource: "header",
		AgentID:           "ag_1",
		WorkspaceID:       "ws_1",
		Repo:              "demo",
		Tool:              "read_file",
		Status:            "completed",
	}); err != nil {
		t.Fatalf("RecordOperation backfill: %v", err)
	}
	// Empty attribution op MUST NOT overwrite existing session attribution.
	if err := store.RecordOperation(OperationRecord{
		ID:          "op_empty_after",
		Timestamp:   base.Add(10 * time.Second),
		Event:       "tool_call",
		CallID:      "call_empty",
		SessionID:   "mcp_legacy",
		AgentID:     "ag_1",
		WorkspaceID: "ws_1",
		Repo:        "demo",
		Tool:        "list_files",
		Status:      "completed",
	}); err != nil {
		t.Fatalf("RecordOperation empty: %v", err)
	}
	// Different attribution op MUST preserve first non-empty session attribution while storing per-op attribution.
	if err := store.RecordOperation(OperationRecord{
		ID:                "op_diff_after",
		Timestamp:         base.Add(20 * time.Second),
		Event:             "tool_call",
		CallID:            "call_diff",
		SessionID:         "mcp_legacy",
		ClientSessionID:   "conv_second",
		SubAgentID:        "sa_second",
		SubAgentRole:      "reviewer",
		AttributionSource: "meta",
		AgentID:           "ag_1",
		WorkspaceID:       "ws_1",
		Repo:              "demo",
		Tool:              "edit_file",
		Status:            "completed",
	}); err != nil {
		t.Fatalf("RecordOperation diff: %v", err)
	}

	sessions, sTotal, err := store.QuerySessions(SessionFilter{ClientSessionID: "conv_first"})
	if err != nil || sTotal != 1 || len(sessions) != 1 {
		t.Fatalf("expected mcp_legacy backfilled with conv_first, got total=%d sessions=%+v err=%v", sTotal, sessions, err)
	}
	if sessions[0].ParentSessionID != "conv_parent" || sessions[0].SubAgentID != "sa_first" || sessions[0].SubAgentRole != "coder" || sessions[0].AttributionSource != "header" {
		t.Fatalf("expected ON CONFLICT to preserve first non-empty attribution, got %+v", sessions[0])
	}
	diffOps, dTotal, err := store.QueryOperations(OperationFilter{ClientSessionID: "conv_second"})
	if err != nil || dTotal != 1 || diffOps[0].ID != "op_diff_after" {
		t.Fatalf("expected op_diff_after to retain per-op attribution, got total=%d ops=%+v err=%v", dTotal, diffOps, err)
	}
}

func TestActivityStoreJSONLFallbackAttributionFilter(t *testing.T) {
	opsPath := filepath.Join(t.TempDir(), operationsFileName)
	lines := []OperationRecord{
		{
			ID:                "op_j1",
			Timestamp:         time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC),
			Event:             "tool_call",
			SessionID:         "mcp_j1",
			ClientSessionID:   "conv_j_alpha",
			ParentSessionID:   "conv_j_root",
			SubAgentID:        "sa_j_rev",
			SubAgentRole:      "reviewer",
			AttributionSource: "meta",
			Tool:              "read_file",
			Status:            "completed",
		},
		{
			ID:                "op_j2",
			Timestamp:         time.Date(2026, 12, 23, 2, 1, 0, 0, time.UTC),
			Event:             "tool_call",
			SessionID:         "mcp_j2",
			ClientSessionID:   "conv_j_beta",
			SubAgentID:        "sa_j_test",
			SubAgentRole:      "tester",
			AttributionSource: "arg",
			Tool:              "run_tests",
			Status:            "completed",
		},
	}
	f, err := os.Create(opsPath)
	if err != nil {
		t.Fatalf("Create ops.jsonl: %v", err)
	}
	enc := json.NewEncoder(f)
	for _, rec := range lines {
		if err := enc.Encode(rec); err != nil {
			_ = f.Close()
			t.Fatalf("Encode: %v", err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close ops.jsonl: %v", err)
	}

	store := &ActivityStore{
		opsPath: opsPath,
		cfg:     normalizeLoggingConfig(LoggingConfig{PayloadMode: "metadata"}),
	}
	got, total, err := store.QueryOperations(OperationFilter{
		ClientSessionID:   "conv_j_alpha",
		ParentSessionID:   "conv_j_root",
		SubAgentID:        "sa_j_rev",
		SubAgentRole:      "REVIEWER",
		AttributionSource: "META",
	})
	if err != nil || total != 1 || len(got) != 1 || got[0].ID != "op_j1" {
		t.Fatalf("JSONL attribution filter mismatch: total=%d got=%+v err=%v", total, got, err)
	}
	gotQ, qTotal, err := store.QueryOperations(OperationFilter{Query: "sa_j_test"})
	if err != nil || qTotal != 1 || len(gotQ) != 1 || gotQ[0].ID != "op_j2" {
		t.Fatalf("JSONL free-text query mismatch: total=%d got=%+v err=%v", qTotal, gotQ, err)
	}
}

func TestLocalAPIAttributionFilters(t *testing.T) {
	store, err := NewActivityStore(t.TempDir(), LoggingConfig{PayloadMode: "metadata"}, telemetry.NewRedactor())
	if err != nil {
		t.Fatalf("NewActivityStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	base := time.Now().UTC().Add(-time.Minute)
	for _, rec := range []OperationRecord{
		{
			ID:                "op_api_1",
			Timestamp:         base,
			Event:             "tool_call",
			CallID:            "c1",
			SessionID:         "mcp_api_1",
			ClientSessionID:   "conv_api_a",
			ParentSessionID:   "conv_api_root",
			SubAgentID:        "sa_api_1",
			SubAgentRole:      "reviewer",
			AttributionSource: "meta",
			AgentID:           "ag_1",
			WorkspaceID:       "ws_1",
			Repo:              "demo",
			Tool:              "read_file",
			Status:            "completed",
		},
		{
			ID:                "op_api_2",
			Timestamp:         base.Add(time.Second),
			Event:             "tool_call",
			CallID:            "c2",
			SessionID:         "mcp_api_2",
			ClientSessionID:   "conv_api_b",
			SubAgentID:        "sa_api_2",
			SubAgentRole:      "tester",
			AttributionSource: "header",
			AgentID:           "ag_1",
			WorkspaceID:       "ws_1",
			Repo:              "demo",
			Tool:              "run_tests",
			Status:            "completed",
		},
	} {
		if err := store.RecordOperation(rec); err != nil {
			t.Fatalf("RecordOperation %s: %v", rec.ID, err)
		}
	}

	const tok = "0123456789abcdef0123456789abcdef"
	srv := &LocalAPIServer{token: tok, activity: store}
	handler := srv.Handler()

	reqOps := httptest.NewRequest(http.MethodGet, "/local/v1/operations?client_session_id=conv_api_a&parent_session_id=conv_api_root&sub_agent_id=sa_api_1&sub_agent_role=reviewer&attribution_source=meta", nil)
	reqOps.Header.Set("Authorization", "Bearer "+tok)
	wOps := httptest.NewRecorder()
	handler.ServeHTTP(wOps, reqOps)
	if wOps.Code != http.StatusOK {
		t.Fatalf("GET /local/v1/operations status=%d body=%s", wOps.Code, wOps.Body.String())
	}
	var opsResp struct {
		Operations []OperationRecord `json:"operations"`
		Total      int               `json:"total"`
	}
	if err := json.Unmarshal(wOps.Body.Bytes(), &opsResp); err != nil {
		t.Fatalf("decode ops response: %v", err)
	}
	if opsResp.Total != 1 || len(opsResp.Operations) != 1 || opsResp.Operations[0].ID != "op_api_1" {
		t.Fatalf("unexpected /local/v1/operations payload: %+v", opsResp)
	}

	reqSess := httptest.NewRequest(http.MethodGet, "/local/v1/sessions?client_session_id=conv_api_b&sub_agent_id=sa_api_2&sub_agent_role=tester&attribution_source=header", nil)
	reqSess.Header.Set("Authorization", "Bearer "+tok)
	wSess := httptest.NewRecorder()
	handler.ServeHTTP(wSess, reqSess)
	if wSess.Code != http.StatusOK {
		t.Fatalf("GET /local/v1/sessions status=%d body=%s", wSess.Code, wSess.Body.String())
	}
	var sessResp struct {
		Sessions []SessionRecord `json:"sessions"`
		Total    int             `json:"total"`
	}
	if err := json.Unmarshal(wSess.Body.Bytes(), &sessResp); err != nil {
		t.Fatalf("decode sessions response: %v", err)
	}
	if sessResp.Total != 1 || len(sessResp.Sessions) != 1 || sessResp.Sessions[0].SessionID != "mcp_api_2" {
		t.Fatalf("unexpected /local/v1/sessions payload: %+v", sessResp)
	}
}

func TestRTCViewerAttributionFilters(t *testing.T) {
	act, err := NewActivityStore(filepath.Join(t.TempDir(), "logs"), LoggingConfig{
		RetentionDays: 3,
		PayloadMode:   "metadata",
		Level:         "info",
	}, telemetry.NewRedactor())
	if err != nil {
		t.Fatalf("NewActivityStore: %v", err)
	}
	defer func() { _ = act.Close() }()

	base := time.Now().UTC().Add(-time.Minute)
	for _, rec := range []OperationRecord{
		{
			ID:                "op_rtc_1",
			Timestamp:         base,
			Event:             "tool_call",
			CallID:            "c1",
			SessionID:         "mcp_rtc_1",
			ClientSessionID:   "conv_rtc_a",
			ParentSessionID:   "conv_rtc_root",
			SubAgentID:        "sa_rtc_1",
			SubAgentRole:      "reviewer",
			AttributionSource: "meta",
			AgentID:           "ag_1",
			WorkspaceID:       "ws_1",
			Repo:              "demo",
			Tool:              "read_file",
			Status:            "completed",
		},
		{
			ID:                "op_rtc_2",
			Timestamp:         base.Add(time.Second),
			Event:             "tool_call",
			CallID:            "c2",
			SessionID:         "mcp_rtc_2",
			ClientSessionID:   "conv_rtc_b",
			SubAgentID:        "sa_rtc_2",
			SubAgentRole:      "coder",
			AttributionSource: "arg",
			AgentID:           "ag_1",
			WorkspaceID:       "ws_1",
			Repo:              "demo",
			Tool:              "edit_file",
			Status:            "completed",
		},
	} {
		if err := act.RecordOperation(rec); err != nil {
			t.Fatalf("RecordOperation %s: %v", rec.ID, err)
		}
	}

	const sessionID = "rtc_a1b2c3d4e5f60708"
	se := webrtc.SettingEngine{}
	se.SetIncludeLoopbackCandidate(true)
	browserAPI := webrtc.NewAPI(webrtc.WithSettingEngine(se))
	browserPC, err := browserAPI.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatalf("NewPeerConnection: %v", err)
	}
	defer func() { _ = browserPC.Close() }()

	ordered := true
	dc, err := browserPC.CreateDataChannel(protocol.RTCDataChannelLabel, &webrtc.DataChannelInit{Ordered: &ordered})
	if err != nil {
		t.Fatalf("CreateDataChannel: %v", err)
	}
	msgCh := make(chan string, 32)
	openCh := make(chan struct{})
	dc.OnOpen(func() { close(openCh) })
	dc.OnMessage(func(m webrtc.DataChannelMessage) { msgCh <- string(m.Data) })

	var mu sync.Mutex
	var remoteDescSet bool
	var pendingCands []webrtc.ICECandidateInit
	agentMgr := NewRTCViewerManager(RTCViewerOptions{
		Enabled:         func() bool { return true },
		Activity:        func() *ActivityStore { return act },
		Meta:            func() RTCAgentMeta { return RTCAgentMeta{AgentID: "agt_0123456789ab", AgentName: "test"} },
		IncludeLoopback: true,
		Signal: func(_ context.Context, _ string, msg protocol.RTCSignalMessage) error {
			switch msg.Kind {
			case "answer":
				if err := browserPC.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: msg.SDP}); err != nil {
					return err
				}
				mu.Lock()
				remoteDescSet = true
				q := pendingCands
				pendingCands = nil
				mu.Unlock()
				for _, c := range q {
					_ = browserPC.AddICECandidate(c)
				}
			case "candidate":
				if msg.Candidate == "" {
					return nil
				}
				c := webrtc.ICECandidateInit{Candidate: msg.Candidate, SDPMLineIndex: msg.SDPMLineIndex}
				if msg.SDPMid != "" {
					mid := msg.SDPMid
					c.SDPMid = &mid
				}
				mu.Lock()
				ready := remoteDescSet
				if !ready {
					pendingCands = append(pendingCands, c)
				}
				mu.Unlock()
				if ready {
					_ = browserPC.AddICECandidate(c)
				}
			}
			return nil
		},
	})
	defer agentMgr.Close()

	browserPC.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c == nil {
			return
		}
		init := c.ToJSON()
		var mid string
		if init.SDPMid != nil {
			mid = *init.SDPMid
		}
		agentMgr.EnqueueSignal(protocol.RTCSignalMessage{
			SessionID:     sessionID,
			Kind:          "candidate",
			Candidate:     init.Candidate,
			SDPMid:        mid,
			SDPMLineIndex: init.SDPMLineIndex,
		})
	})

	offer, err := browserPC.CreateOffer(nil)
	if err != nil {
		t.Fatalf("CreateOffer: %v", err)
	}
	if err := browserPC.SetLocalDescription(offer); err != nil {
		t.Fatalf("SetLocalDescription: %v", err)
	}
	agentMgr.EnqueueSignal(protocol.RTCSignalMessage{
		SessionID: sessionID,
		AgentID:   "agt_0123456789ab",
		Kind:      "offer",
		SDP:       offer.SDP,
	})
	select {
	case <-openCh:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for DataChannel open")
	}

	call := func(id, method string, params map[string]any) json.RawMessage {
		t.Helper()
		rawParams, _ := json.Marshal(params)
		b, _ := json.Marshal(rtcDataRequest{Type: "req", ID: id, Method: method, Params: rawParams})
		if err := dc.SendText(string(b)); err != nil {
			t.Fatalf("SendText(%s): %v", method, err)
		}
		timeout := time.After(5 * time.Second)
		for {
			select {
			case <-timeout:
				t.Fatalf("timed out waiting for response %s", id)
			case raw := <-msgCh:
				var res struct {
					Type string          `json:"type"`
					ID   string          `json:"id"`
					OK   bool            `json:"ok"`
					Data json.RawMessage `json:"data"`
				}
				if err := json.Unmarshal([]byte(raw), &res); err != nil {
					t.Fatalf("decode response: %v", err)
				}
				if res.Type == "res" && res.ID == id {
					if !res.OK {
						t.Fatalf("RPC %s returned ok=false: %s", method, raw)
					}
					return res.Data
				}
			}
		}
	}

	sessRaw := call("s1", "list_sessions", map[string]any{
		"client_session_id":  "conv_rtc_a",
		"parent_session_id":  "conv_rtc_root",
		"sub_agent_id":       "sa_rtc_1",
		"sub_agent_role":     "reviewer",
		"attribution_source": "meta",
	})
	var sessData struct {
		Sessions []SessionRecord `json:"sessions"`
		Total    int             `json:"total"`
	}
	if err := json.Unmarshal(sessRaw, &sessData); err != nil {
		t.Fatalf("decode list_sessions: %v", err)
	}
	if sessData.Total != 1 || len(sessData.Sessions) != 1 || sessData.Sessions[0].SessionID != "mcp_rtc_1" {
		t.Fatalf("unexpected RTC list_sessions: %+v", sessData)
	}

	opsRaw := call("o1", "list_operations", map[string]any{
		"client_session_id":  "conv_rtc_b",
		"sub_agent_id":       "sa_rtc_2",
		"sub_agent_role":     "coder",
		"attribution_source": "arg",
	})
	var opsData struct {
		Operations []OperationRecord `json:"operations"`
		Total      int               `json:"total"`
	}
	if err := json.Unmarshal(opsRaw, &opsData); err != nil {
		t.Fatalf("decode list_operations: %v", err)
	}
	if opsData.Total != 1 || len(opsData.Operations) != 1 || opsData.Operations[0].ID != "op_rtc_2" {
		t.Fatalf("unexpected RTC list_operations: %+v", opsData)
	}
}

func TestActivityLogHandlerContextAttribution(t *testing.T) {
	store, err := NewActivityStore(t.TempDir(), LoggingConfig{Level: "info", PayloadMode: "metadata"}, telemetry.NewRedactor())
	if err != nil {
		t.Fatalf("NewActivityStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	var mirror bytes.Buffer
	logger := slog.New(store.NewLogHandler(&mirror))

	ctx := telemetry.ContextWithSession(context.Background(), "mcp_log_1")
	ctx = telemetry.ContextWithAttribution(ctx, telemetry.Attribution{
		ClientSessionID: "conv_log_1",
		ParentSessionID: "conv_log_root",
		SubAgentID:      "sa_log_1",
		SubAgentRole:    "Reviewer",
		Source:          telemetry.AttributionMeta,
	})
	logger.InfoContext(ctx, "tool call finished", "tool", "read_file", "sub_agent_role", "explicit_role")

	// Token-like attribution and invalid source are dropped/coerced before logging.
	badCtx := telemetry.ContextWithAttribution(context.Background(), telemetry.Attribution{
		ClientSessionID: "ghp_should_not_log",
		SubAgentID:      "sa_safe_log",
		Source:          telemetry.AttributionSource("ghp_bad_src"),
	})
	logger.InfoContext(badCtx, "sanitized call")

	logs, total, err := store.QueryLogs(LogFilter{Limit: 10})
	if err != nil || total != 2 {
		t.Fatalf("QueryLogs total=%d err=%v logs=%+v", total, err, logs)
	}
	var first, second *LogEntry
	for i := range logs {
		switch logs[i].Msg {
		case "tool call finished":
			first = &logs[i]
		case "sanitized call":
			second = &logs[i]
		}
	}
	if first == nil || second == nil {
		t.Fatalf("missing expected log entries: %+v", logs)
	}
	if first.Attrs["session_id"] != "mcp_log_1" ||
		first.Attrs["client_session_id"] != "conv_log_1" ||
		first.Attrs["parent_session_id"] != "conv_log_root" ||
		first.Attrs["sub_agent_id"] != "sa_log_1" ||
		first.Attrs["sub_agent_role"] != "explicit_role" ||
		first.Attrs["attribution_source"] != "meta" {
		t.Fatalf("unexpected persisted log attrs: %+v", first.Attrs)
	}
	if _, leaked := second.Attrs["client_session_id"]; leaked ||
		second.Attrs["sub_agent_id"] != "sa_safe_log" ||
		second.Attrs["attribution_source"] != "none" {
		t.Fatalf("unexpected sanitized log attrs: %+v", second.Attrs)
	}

	mText := mirror.String()
	for _, want := range []string{
		"session_id=mcp_log_1",
		"client_session_id=conv_log_1",
		"parent_session_id=conv_log_root",
		"sub_agent_id=sa_log_1",
		"sub_agent_role=explicit_role",
		"attribution_source=meta",
		"sub_agent_id=sa_safe_log",
		"attribution_source=none",
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("expected %q in mirror output:\n%s", want, mText)
		}
	}
	if strings.Contains(mText, "ghp_should_not_log") || strings.Contains(mText, "ghp_bad_src") {
		t.Fatalf("secret leaked into mirror output:\n%s", mText)
	}
}
