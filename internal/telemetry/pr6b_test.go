package telemetry

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPR6bTimelineChronologicalAndFilters(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "telemetry")
	base := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	now := base.Add(24 * time.Hour)

	rec, err := NewRecorder(RecorderConfig{
		Enabled: true,
		Dir:     dir,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close(t.Context())

	// Write an older day-1 turn and newer day-2 turn directly via shard writer.
	oldRec, err := NewRecorder(RecorderConfig{
		Enabled: true,
		Dir:     dir,
		Now:     func() time.Time { return base },
	})
	if err != nil {
		t.Fatal(err)
	}
	oldTurn := oldRec.RecordToolTurn(ContextWithSession(t.Context(), "sess_chrono"), ToolTurnInput{
		SessionID: "sess_chrono",
		ToolName:  "read_file",
		Workspace: WorkspaceSnapshot{ID: "ws_1", Repo: "org/a"},
	})
	oldRec.Close(t.Context())

	newRec, err := NewRecorder(RecorderConfig{
		Enabled: true,
		Dir:     dir,
		Now:     func() time.Time { return base.Add(24 * time.Hour) },
	})
	if err != nil {
		t.Fatal(err)
	}
	newTurn := newRec.RecordToolTurn(ContextWithSession(t.Context(), "sess_chrono"), ToolTurnInput{
		SessionID: "sess_chrono",
		ToolName:  "edit_file",
		Workspace: WorkspaceSnapshot{ID: "ws_2", Repo: "org/b"},
	})
	newRec.Close(t.Context())

	reader, err := NewRecorder(RecorderConfig{
		Enabled: true,
		Dir:     dir,
		Now:     func() time.Time { return base.Add(25 * time.Hour) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close(t.Context())

	tl, ok, err := reader.GetSessionTimeline("sess_chrono")
	if err != nil || !ok || len(tl.Events) < 2 {
		t.Fatalf("expected >=2 timeline events, ok=%v len=%d err=%v", ok, len(tl.Events), err)
	}
	var first, last struct {
		TS time.Time `json:"ts"`
	}
	if err := json.Unmarshal(tl.Events[0], &first); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(tl.Events[len(tl.Events)-1], &last); err != nil {
		t.Fatal(err)
	}
	if first.TS.After(last.TS) {
		t.Fatalf("expected chronological timeline order, got first=%s > last=%s", first.TS, last.TS)
	}

	// SummaryFiltered with ws_1 must include only 1 tool call (oldTurn).
	sum, err := reader.SummaryFiltered(72*time.Hour, "", "ws_1")
	if err != nil {
		t.Fatal(err)
	}
	if sum.ToolCallsTotal != 1 {
		t.Fatalf("expected SummaryFiltered ws_1 ToolCallsTotal=1, got %d", sum.ToolCallsTotal)
	}

	// ExportEvalFiltered with repo org/b must emit only newTurn.
	var buf bytes.Buffer
	n, err := reader.ExportEvalFiltered(72*time.Hour, "", "", "org/b", "jsonl", &buf)
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 || strings.Contains(buf.String(), oldTurn.InteractionID) || !strings.Contains(buf.String(), newTurn.InteractionID) {
		t.Fatalf("expected repo org/b export to contain only %s (n=%d), got: %s", newTurn.InteractionID, n, buf.String())
	}
}

func TestPR6bPanicEnvelopeIncludesCodeAndMessage(t *testing.T) {
	h := HTTPMiddleware(HTTPOptions{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/boom", nil))
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rr.Code)
	}
	var doc map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["code"] != "internal_error" || doc["error"] != "internal_error" || doc["message"] != "internal server error" {
		t.Fatalf("unexpected panic envelope: %#v", doc)
	}
}
