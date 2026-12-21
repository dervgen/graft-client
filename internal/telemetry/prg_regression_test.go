package telemetry

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPRG_RedactMultiCookieAndExtraHeaders(t *testing.T) {
	red := NewRedactor()
	in := "Cookie: theme=dark; session=SUPER_SECRET_COOKIE\nX-Forwarded-Authorization: Bearer FWD_TOK\nX-Csrf-Token: CSRF_TOK\n"
	out := red.RedactString(in)
	for _, secret := range []string{"SUPER_SECRET_COOKIE", "FWD_TOK", "CSRF_TOK"} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked in redacted output:\n%s", secret, out)
		}
	}
}

func TestPRG_RecordFeedbackReturnsErrQueueFullAndSummaryFiltersTurns(t *testing.T) {
	rec := &Recorder{
		cfg: RecorderConfig{
			Enabled: true,
			Dir:     t.TempDir(),
			Now:     func() time.Time { return time.Unix(1700000000, 0).UTC() },
		},
		ch:           make(chan writeEnvelope, 1),
		redactor:     NewRedactor(),
		sessions:     make(map[string]*sessionRuntime),
		ringSessions: make(map[string]*sessionTimelineCache),
		turnsByID:    make(map[string]LLMToolTurn),
		wsSessions:   make(map[string][]string),
	}
	rec.ch <- writeEnvelope{stream: streamFeedback, data: []byte("{}")}
	if _, err := rec.RecordFeedback(context.Background(), FeedbackEvent{
		TargetType: "session",
		TargetID:   "s1",
		Rating:     "bad",
	}); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("expected ErrQueueFull when channel full, got %v", err)
	}

	// Oversized event (> 2 MiB) must be dropped with ErrEventTooLarge (non-retryable).
	big := FeedbackEvent{Comment: strings.Repeat("x", maxJSONLLineBytes+10)}
	if err := rec.enqueueEventChecked(streamFeedback, "", "", "", "", time.Now(), big); !errors.Is(err, ErrEventTooLarge) {
		t.Fatalf("expected ErrEventTooLarge for oversized event, got %v", err)
	}

	// computeSummaryFiltered must evaluate compliance/convergence strictly on filtered turns.
	ds := &parsedDataset{
		sessions: map[string]*sessionCollector{
			"s1": {
				sessionID:  "s1",
				workspaces: map[string]struct{}{"ws_a": {}, "ws_b": {}},
				repos:      map[string]struct{}{"repo-a": {}, "repo-b": {}},
				turns: []LLMToolTurn{
					{
						InteractionID: "t1",
						SessionID:     "s1",
						SessionSeq:    1,
						Workspace:     WorkspaceSnapshot{ID: "ws_a", Repo: "repo-a"},
						Tool:          ToolCallMeta{Name: "workspace_context"},
					},
					{
						InteractionID: "t2",
						SessionID:     "s1",
						SessionSeq:    2,
						Workspace:     WorkspaceSnapshot{ID: "ws_b", Repo: "repo-b"},
						Tool:          ToolCallMeta{Name: "edit_file"},
					},
				},
			},
		},
	}
	repB := computeSummaryFiltered(ds, time.Time{}, time.Now().UTC(), "repo-b", "")
	if repB.RulesFirstCompliantSessions != 0 {
		t.Fatalf("expected repo-b filtered summary not to inherit repo-a workspace_context compliance, got %d", repB.RulesFirstCompliantSessions)
	}
}
