package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dervgen/graft-client/protocol"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestRunnerPolicySyncMonotonicAuditAndHeartbeatDrift(t *testing.T) {
	var (
		mu       sync.Mutex
		seenRevs []int64
		gotRev7  = make(chan struct{}, 1)
		logBuf   syncBuffer
	)
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent/heartbeat", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.AgentHeartbeatResponse{
			OK:             true,
			ServerTime:     time.Now().UTC(),
			PolicyRevision: 9,
		})
	})
	mux.HandleFunc("GET /api/v1/agent/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		events := []struct {
			id  string
			doc protocol.PolicyDocument
		}{
			{id: "9", doc: protocol.PolicyDocument{Revision: 0, DefaultMode: "turbo"}}, // non-positive, must be ignored
			{id: "10", doc: protocol.PolicyDocument{Revision: 5, DefaultMode: "ask", TierOverrides: map[string]bool{"A": true}, CommandRules: []protocol.CommandRule{{Effect: "allow", Program: "git", Prefix: []string{"status"}}}}},
			{id: "10b", doc: protocol.PolicyDocument{Revision: 5, DefaultMode: "turbo"}},                                                                                 // duplicate revision, must be ignored
			{id: "11", doc: protocol.PolicyDocument{Revision: 3, DefaultMode: "turbo"}},                                                                                  // stale, must be ignored
			{id: "11b", doc: protocol.PolicyDocument{Revision: 6, DefaultMode: "turbo", CommandRules: []protocol.CommandRule{{Program: "rm", Prefix: []string{"-rf"}}}}}, // missing effect, must be rejected by ValidatePolicyDocument
			{id: "12", doc: protocol.PolicyDocument{Revision: 7, DefaultMode: "review", TierOverrides: map[string]bool{"A": true}, CommandRules: []protocol.CommandRule{{Effect: "allow", Program: "go", Prefix: []string{"test"}}}}},
		}
		for _, ev := range events {
			_ = protocol.WriteSSEJSON(w, ev.id, protocol.EventPolicySync, ev.doc)
			if flusher != nil {
				flusher.Flush()
			}
		}
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.ConsoleURL = srv.URL
	cfg.AgentID = "agt_0123456789ab"
	runner, err := NewRunner(cfg, "gagt1_"+"testtoken1234567890", "1.0.0-test", stubExec{}, logger)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	act, err := NewActivityStore(t.TempDir(), LoggingConfig{RetentionDays: 7, MaxFileMB: 2, PayloadMode: "preview", Level: "info"}, nil)
	if err != nil {
		t.Fatalf("NewActivityStore: %v", err)
	}
	defer func() { _ = act.Close() }()
	runner.SetActivityStore(act)

	// Calling runner.PolicyRevision() inside callback verifies runner mutex is released before invoking handler.
	runner.SetPolicySyncHandler(func(doc protocol.PolicyDocument) {
		cur := runner.PolicyRevision()
		// Mutate callback copy to verify Runner's stored copy is isolated (deep-cloned).
		if doc.TierOverrides != nil {
			doc.TierOverrides["C"] = true
		}
		if len(doc.CommandRules) > 0 && len(doc.CommandRules[0].Prefix) > 0 {
			doc.CommandRules[0].Prefix[0] = "MUTATED"
		}
		mu.Lock()
		seenRevs = append(seenRevs, cur)
		mu.Unlock()
		if doc.Revision == 7 {
			select {
			case gotRev7 <- struct{}{}:
			default:
			}
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()

	select {
	case <-gotRev7:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for policy_sync revision 7")
	}
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(logBuf.String(), "console reports newer policy revision") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("runner exit: %v", err)
	}

	if rev := runner.PolicyRevision(); rev != 7 {
		t.Fatalf("PolicyRevision() = %d, want 7", rev)
	}
	doc, ok := runner.LastPolicy()
	if !ok || doc.Revision != 7 || doc.DefaultMode != "review" {
		t.Fatalf("LastPolicy() = (%+v, %v), want rev=7 mode=review", doc, ok)
	}
	if doc.TierOverrides["C"] || len(doc.CommandRules) != 1 || doc.CommandRules[0].Prefix[0] != "test" {
		t.Fatalf("callback mutation leaked into stored policy: %+v", doc)
	}
	doc.TierOverrides["B"] = true
	doc2, _ := runner.LastPolicy()
	if doc2.TierOverrides["B"] {
		t.Fatalf("LastPolicy() mutation leaked into stored policy: %+v", doc2)
	}
	mu.Lock()
	gotSeen := append([]int64(nil), seenRevs...)
	mu.Unlock()
	if len(gotSeen) != 2 || gotSeen[0] != 5 || gotSeen[1] != 7 {
		t.Fatalf("expected callbacks for revisions [5 7], got %v", gotSeen)
	}

	ops, _, err := act.QueryOperations(OperationFilter{Limit: 10})
	if err != nil {
		t.Fatalf("QueryOperations: %v", err)
	}
	var syncEvents []string
	for _, op := range ops {
		if op.Event == "policy_sync" {
			syncEvents = append(syncEvents, op.Action)
		}
	}
	if len(syncEvents) != 2 {
		t.Fatalf("expected 2 policy_sync audit records (rev 5 & 7), got %v", syncEvents)
	}
	joined := strings.Join(syncEvents, " | ")
	if !strings.Contains(joined, "revision=5") || !strings.Contains(joined, "revision=7") || strings.Contains(joined, "revision=3") || strings.Contains(joined, "revision=6") {
		t.Fatalf("unexpected policy_sync audit actions: %v", syncEvents)
	}
	if !strings.Contains(logBuf.String(), "console reports newer policy revision") {
		t.Fatalf("expected heartbeat policy revision drift log, got logs:\n%s", logBuf.String())
	}
}
