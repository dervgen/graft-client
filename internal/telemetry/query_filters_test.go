package telemetry

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestReadOnlyDirHelpersDoNotCreateDir(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if _, err := ListSessionsFromDir(missing, SessionFilter{Limit: 10}); err != nil {
		t.Fatalf("ListSessionsFromDir on missing dir: %v", err)
	}
	if _, ok, err := GetSessionTimelineFromDir(missing, "s1"); err != nil || ok {
		t.Fatalf("GetSessionTimelineFromDir on missing dir: ok=%v err=%v", ok, err)
	}
	var buf bytes.Buffer
	if n, err := ExportEvalFromDir(missing, time.Hour, "", "", "eval", &buf); err != nil || n != 0 {
		t.Fatalf("ExportEvalFromDir on missing dir: n=%d err=%v", n, err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("read-only telemetry dir helpers must not create directories")
	}
}

func TestComputeSummaryFilteredHonorsWorkspaceForFeedback(t *testing.T) {
	now := time.Now().UTC()
	turnA := LLMToolTurn{InteractionID: "ix_a", SessionID: "s1", Workspace: WorkspaceSnapshot{ID: "ws_a", Repo: "repo"}}
	turnB := LLMToolTurn{InteractionID: "ix_b", SessionID: "s2", Workspace: WorkspaceSnapshot{ID: "ws_b", Repo: "repo"}}
	ds := &parsedDataset{
		sessions: map[string]*sessionCollector{
			"s1": {
				sessionID:  "s1",
				lastActive: now,
				workspaces: map[string]struct{}{"ws_a": {}},
				repos:      map[string]struct{}{"repo": {}},
				turns:      []LLMToolTurn{turnA},
			},
			"s2": {
				sessionID:  "s2",
				lastActive: now,
				workspaces: map[string]struct{}{"ws_b": {}},
				repos:      map[string]struct{}{"repo": {}},
				turns:      []LLMToolTurn{turnB},
			},
		},
		turns: map[string]LLMToolTurn{
			"ix_a": turnA,
			"ix_b": turnB,
		},
		feedback: []FeedbackEvent{
			{TargetType: "session", TargetID: "s1", Rating: "good"},
			{TargetType: "session", TargetID: "s2", Rating: "bad"},
			{TargetType: "workspace", TargetID: "ws_a", Rating: "good"},
			{TargetType: "workspace", TargetID: "ws_b", Rating: "bad"},
			{TargetType: "interaction", TargetID: "ix_a", Rating: "mixed"},
			{TargetType: "interaction", TargetID: "ix_b", Rating: "bad"},
		},
	}
	rep := computeSummaryFiltered(ds, now.Add(-time.Hour), now, "", "ws_a")
	if rep.FeedbackCounts["good"] != 2 || rep.FeedbackCounts["mixed"] != 1 || rep.FeedbackCounts["bad"] != 0 {
		t.Fatalf("FeedbackCounts ignored wsFilter across target types: %+v", rep.FeedbackCounts)
	}
}

func TestRedactStringSuffixedKeysHeadersAndEscapedLiterals(t *testing.T) {
	r := NewRedactor("line1\nline2/part=secret")
	raw := `{"admin_token":"tok_abc123","bot_token":"tok_xyz987","authorization":"Bearer zzz","cookie":"sid=abc","code_verifier":"cv_999"} X-Api-Key: secret-api-key-val`
	got := r.RedactString(raw)
	for _, leak := range []string{"tok_abc123", "tok_xyz987", "zzz", "sid=abc", "cv_999", "secret-api-key-val"} {
		if strings.Contains(got, leak) {
			t.Fatalf("RedactString leaked %q in %q", leak, got)
		}
	}
	escaped := `line1\nline2\/part\u003dsecret`
	if strings.Contains(r.RedactString(escaped), "part") {
		t.Fatalf("expected JSON-escaped secret literal to be redacted, got %q", r.RedactString(escaped))
	}

	// Negative checks: non-secret keys like "compat" and "glob_pat" must stay intact in JSON and query strings.
	neg := `{"compat":"v2","glob_pat":"*.go"} ?compat=v2&glob_pat=*.go&github_pat=gp_secret_val`
	redNeg := r.RedactString(neg)
	if !strings.Contains(redNeg, `"compat":"v2"`) || !strings.Contains(redNeg, `"glob_pat":"*.go"`) {
		t.Fatalf("non-secret JSON keys were over-redacted: %q", redNeg)
	}
	if !strings.Contains(redNeg, "compat=v2") || !strings.Contains(redNeg, "glob_pat=*.go") {
		t.Fatalf("non-secret query keys were over-redacted: %q", redNeg)
	}
	if strings.Contains(redNeg, "gp_secret_val") {
		t.Fatalf("github_pat query secret leaked: %q", redNeg)
	}
	if IsSensitiveKey("glob_pat") || !IsSensitiveKey("github_pat") {
		t.Fatalf("IsSensitiveKey mismatch: glob_pat=%v github_pat=%v", IsSensitiveKey("glob_pat"), IsSensitiveKey("github_pat"))
	}

	// Header edge cases: quoted, JSON-escaped, embedded escaped quotes, comma values, and Digest auth.
	for _, hdrCase := range []struct {
		in   string
		leak string
	}{
		{`X-Api-Key: "secret-hdr-quoted" Proxy-Authorization: 'Basic c2VjcmV0'`, "secret-hdr-quoted"},
		{`X-Api-Key: "secret-hdr-quoted" Proxy-Authorization: 'Basic c2VjcmV0'`, "c2VjcmV0"},
		{`{"msg":"X-Api-Key: \"json-esc-secret\""}`, "json-esc-secret"},
		{`X-Api-Key: "foo\"bar-secret"`, "bar-secret"},
		{`X-Api-Key: part1,part2-secret`, "part2-secret"},
		{`Proxy-Authorization: Digest username="alice", response="deadbeefsecret"`, "deadbeefsecret"},
	} {
		redHdr := r.RedactString(hdrCase.in)
		if strings.Contains(redHdr, hdrCase.leak) {
			t.Fatalf("header value %q leaked in %q (input %q)", hdrCase.leak, redHdr, hdrCase.in)
		}
	}
}

func TestRedactorFIFOEvictionDropsOldestNotLongest(t *testing.T) {
	pinned := "startup-pinned-secret-00"
	r := NewRedactor(pinned)
	oldest := "oldest-short/a=1"
	_, oldestVariants := buildSecretCandidates(oldest)
	longest := "very-long-second-secret-" + strings.Repeat("Z", 180)
	refreshed := "refreshed-third-01"
	r.RegisterSecret(oldest)
	r.RegisterSecret(longest)
	r.RegisterSecret(refreshed)

	// Re-registering refreshed moves it to the back so oldest stays first to be evicted.
	r.RegisterSecret(refreshed)

	var newest string
	for i := 0; i < maxRedactorLiterals; i++ {
		cand := "filler-secret-" + strconv.Itoa(i)
		r.RegisterSecret(cand)
		newest = cand
		r.mu.RLock()
		stillHasOldest := r.groups[0].key == oldest
		r.mu.RUnlock()
		if !stillHasOldest {
			break
		}
	}

	if strings.Contains(r.RedactString(pinned), pinned) {
		t.Fatalf("pinned startup secret was evicted")
	}
	if strings.Contains(r.RedactString(newest), newest) {
		t.Fatalf("newest secret %q should be redacted", newest)
	}
	if strings.Contains(r.RedactString(longest), "very-long-second-secret") {
		t.Fatalf("longest secret was evicted instead of oldest")
	}
	if strings.Contains(r.RedactString(refreshed), refreshed) {
		t.Fatalf("refreshed secret should have survived via recency bump")
	}
	// All encoded variants of oldest must have been evicted atomically together.
	for _, v := range oldestVariants {
		if !strings.Contains(r.RedactString(v), v) {
			t.Fatalf("expected evicted oldest variant %q to be removed atomically", v)
		}
	}
	r.mu.RLock()
	dynCount := 0
	for _, g := range r.groups {
		dynCount += len(g.variants)
	}
	r.mu.RUnlock()
	if dynCount > maxRedactorLiterals {
		t.Fatalf("dynamic variant count %d exceeds cap %d", dynCount, maxRedactorLiterals)
	}
}

func TestReadOnlyDirHelpersReadPopulatedShard(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	rec, err := NewRecorder(RecorderConfig{
		Enabled: true,
		Dir:     dir,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	rec.RecordSessionStart(t.Context(), SessionEvent{
		SessionID:  "sess_pop_1",
		ClientName: "gemini-web",
	})
	rec.RecordToolTurn(t.Context(), ToolTurnInput{
		SessionID: "sess_pop_1",
		Workspace: WorkspaceSnapshot{ID: "ws_pop_1", Repo: "graft", Branch: "main", Mode: "exec"},
		ToolName:  "read_file",
		Action:    "read",
		Outcome:   "ok",
	})
	rec.RecordOutcome(t.Context(), WorkspaceOutcomeEvent{
		WorkspaceID:   "ws_pop_1",
		Repo:          "graft",
		OutcomeAction: "pr_created",
	})
	if _, fbErr := rec.RecordFeedback(t.Context(), FeedbackEvent{
		TargetType: "session",
		TargetID:   "sess_pop_1",
		Rating:     "good",
		Comment:    "verified shard read",
	}); fbErr != nil {
		t.Fatalf("RecordFeedback: %v", fbErr)
	}
	rec.Close(t.Context())

	list, err := ListSessionsFromDir(dir, SessionFilter{Limit: 10})
	if err != nil {
		t.Fatalf("ListSessionsFromDir: %v", err)
	}
	if list.Total != 1 || list.Sessions[0].SessionID != "sess_pop_1" {
		t.Fatalf("unexpected ListSessionsFromDir result: %+v", list)
	}

	tl, ok, err := GetSessionTimelineFromDir(dir, "sess_pop_1")
	if err != nil || !ok {
		t.Fatalf("GetSessionTimelineFromDir: ok=%v err=%v", ok, err)
	}
	if tl.Summary.SessionID != "sess_pop_1" || len(tl.Events) < 2 || len(tl.Feedback) != 1 || len(tl.Outcomes) != 1 {
		t.Fatalf("unexpected timeline: summary=%+v events=%d feedback=%d outcomes=%d", tl.Summary, len(tl.Events), len(tl.Feedback), len(tl.Outcomes))
	}

	var buf bytes.Buffer
	n, err := ExportEvalFromDir(dir, 24*time.Hour, "sess_pop_1", "ws_pop_1", "eval", &buf)
	if err != nil || n != 1 {
		t.Fatalf("ExportEvalFromDir: n=%d err=%v out=%q", n, err, buf.String())
	}
	var traj EvalTrajectory
	if err := json.Unmarshal(buf.Bytes(), &traj); err != nil {
		t.Fatalf("decode ExportEvalFromDir JSONL: %v", err)
	}
	if traj.SessionID != "sess_pop_1" || traj.WorkspaceID != "ws_pop_1" || len(traj.Turns) != 1 {
		t.Fatalf("unexpected trajectory: %+v", traj)
	}
}
