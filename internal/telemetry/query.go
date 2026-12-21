package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ToolStats aggregates invocation count, error count, truncations, and latency per tool.
type ToolStats struct {
	Tool              string  `json:"tool"`
	Calls             int     `json:"calls"`
	Errors            int     `json:"errors"`
	Truncations       int     `json:"truncations"`
	AvgDurationMS     float64 `json:"avg_duration_ms"`
	P95DurationMS     int64   `json:"p95_duration_ms"`
	TotalResponseByte int64   `json:"total_response_bytes"`
}

// SummaryReport summarizes LLM interaction metrics for continuous improvement.
type SummaryReport struct {
	WindowStart                 time.Time      `json:"window_start"`
	WindowEnd                   time.Time      `json:"window_end"`
	ByTool                      []ToolStats    `json:"by_tool"`
	ByErrorCode                 map[string]int `json:"by_error_code"`
	ByOutcome                   map[string]int `json:"by_outcome"`
	FeedbackCounts              map[string]int `json:"feedback_counts"`
	SessionsTotal               int            `json:"sessions_total"`
	ToolCallsTotal              int            `json:"tool_calls_total"`
	ToolErrorsTotal             int            `json:"tool_errors_total"`
	TruncationsTotal            int            `json:"truncations_total"`
	PostTruncationPaginations   int            `json:"post_truncation_paginations"`
	EditCallsTotal              int            `json:"edit_calls_total"`
	EditFrictionCount           int            `json:"edit_friction_count"`
	EditRetrySuccessCount       int            `json:"edit_retry_success_count"`
	RepeatedPrevCallCount       int            `json:"repeated_prev_call_count"`
	DetachedCommandCount        int            `json:"detached_command_count"`
	TestConvergenceCount        int            `json:"test_convergence_count"`
	RulesFirstCompliantSessions int            `json:"rules_first_compliant_sessions"`
	ErrorRate                   float64        `json:"error_rate"`
	TruncationRate              float64        `json:"truncation_rate"`
	TruncationRecoveryRate      float64        `json:"truncation_recovery_rate"`
	EditFrictionRate            float64        `json:"edit_friction_rate"`
	RulesFirstComplianceRate    float64        `json:"rules_first_compliance_rate"`
	AvgDurationMS               float64        `json:"avg_duration_ms"`
	P50DurationMS               int64          `json:"p50_duration_ms"`
	P95DurationMS               int64          `json:"p95_duration_ms"`
	P99DurationMS               int64          `json:"p99_duration_ms"`
}

// SessionFilter filters session queries.
type SessionFilter struct {
	WorkspaceID string
	Repo        string
	Since       time.Duration
	HasErrors   bool
	Limit       int
	Offset      int
}

// SessionSummary describes one MCP session and its correlated outcomes/feedback.
type SessionSummary struct {
	StartedAt           time.Time `json:"started_at"`
	LastActive          time.Time `json:"last_active"`
	SessionID           string    `json:"session_id"`
	ClientName          string    `json:"client_name,omitempty"`
	ClientVersion       string    `json:"client_version,omitempty"`
	PrincipalSubject    string    `json:"principal_subject,omitempty"`
	LatestRating        string    `json:"latest_rating,omitempty"`
	Workspaces          []string  `json:"workspaces,omitempty"`
	Outcomes            []string  `json:"outcomes,omitempty"`
	FeedbackTags        []string  `json:"feedback_tags,omitempty"`
	TotalTurns          int       `json:"total_turns"`
	ToolErrors          int       `json:"tool_errors"`
	Truncations         int       `json:"truncations"`
	RulesFirstCompliant bool      `json:"rules_first_compliant"`
	TestConverged       bool      `json:"test_converged"`
}

// SessionListResult holds paginated session summaries.
type SessionListResult struct {
	Sessions []SessionSummary `json:"sessions"`
	Total    int              `json:"total"`
	Offset   int              `json:"offset"`
	Limit    int              `json:"limit"`
}

// SessionTimeline returns the ordered event stream for a single MCP session.
type SessionTimeline struct {
	Summary  SessionSummary          `json:"summary"`
	Events   []json.RawMessage       `json:"events"`
	Outcomes []WorkspaceOutcomeEvent `json:"outcomes,omitempty"`
	Feedback []FeedbackEvent         `json:"feedback,omitempty"`
}

// EvalTrajectory represents one grouped session+workspace trajectory for offline eval & prompt tuning.
type EvalTrajectory struct {
	StartedAt           time.Time               `json:"started_at"`
	LastActive          time.Time               `json:"last_active"`
	SessionID           string                  `json:"session_id"`
	WorkspaceID         string                  `json:"workspace_id,omitempty"`
	Repo                string                  `json:"repo,omitempty"`
	Branch              string                  `json:"branch,omitempty"`
	ClientName          string                  `json:"client_name,omitempty"`
	Turns               []LLMToolTurn           `json:"turns"`
	Outcomes            []WorkspaceOutcomeEvent `json:"outcomes,omitempty"`
	Feedback            []FeedbackEvent         `json:"feedback,omitempty"`
	DerivedLabels       []string                `json:"derived_labels,omitempty"`
	TotalTurns          int                     `json:"total_turns"`
	ToolErrors          int                     `json:"tool_errors"`
	RulesFirstCompliant bool                    `json:"rules_first_compliant"`
	TestConverged       bool                    `json:"test_converged"`
}

type parsedDataset struct {
	sessions map[string]*sessionCollector
	turns    map[string]LLMToolTurn
	outcomes []WorkspaceOutcomeEvent
	feedback []FeedbackEvent
}

type sessionCollector struct {
	startedAt  time.Time
	lastActive time.Time
	sessionID  string
	clientName string
	clientVer  string
	subject    string
	workspaces map[string]struct{}
	repos      map[string]struct{}
	events     []json.RawMessage
	turns      []LLMToolTurn
}

// Summary computes aggregated LLM interaction metrics from persisted + buffered telemetry.
func (r *Recorder) Summary(since time.Duration, repoFilter string) (SummaryReport, error) {
	return r.SummaryFiltered(since, repoFilter, "")
}

// SummaryFiltered aggregates telemetry metrics constrained by optional repo and workspace_id filters.
func (r *Recorder) SummaryFiltered(since time.Duration, repoFilter, wsFilter string) (SummaryReport, error) {
	now := r.nowUTC()
	var cutoff time.Time
	if since > 0 {
		cutoff = now.Add(-since)
	}
	ds, err := r.loadDataset(cutoff)
	if err != nil {
		return SummaryReport{}, err
	}
	return computeSummaryFiltered(ds, cutoff, now, strings.TrimSpace(repoFilter), strings.TrimSpace(wsFilter)), nil
}

// ListSessions lists MCP sessions ordered most-recently-active first.
func (r *Recorder) ListSessions(filter SessionFilter) (SessionListResult, error) {
	now := r.nowUTC()
	var cutoff time.Time
	if filter.Since > 0 {
		cutoff = now.Add(-filter.Since)
	}
	ds, err := r.loadDataset(cutoff)
	if err != nil {
		return SessionListResult{}, err
	}
	all := buildSessionSummaries(ds)
	filtered := make([]SessionSummary, 0, len(all))
	for _, s := range all {
		if filter.WorkspaceID != "" && !containsString(s.Workspaces, filter.WorkspaceID) {
			continue
		}
		if filter.Repo != "" {
			col := ds.sessions[s.SessionID]
			if col == nil {
				continue
			}
			if _, ok := col.repos[filter.Repo]; !ok {
				continue
			}
		}
		if filter.HasErrors && s.ToolErrors == 0 {
			continue
		}
		filtered = append(filtered, s)
	}
	sort.Slice(filtered, func(i, j int) bool {
		if !filtered[i].LastActive.Equal(filtered[j].LastActive) {
			return filtered[i].LastActive.After(filtered[j].LastActive)
		}
		return filtered[i].SessionID < filtered[j].SessionID
	})

	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	total := len(filtered)
	if offset >= total {
		return SessionListResult{Sessions: []SessionSummary{}, Total: total, Offset: offset, Limit: limit}, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return SessionListResult{
		Sessions: filtered[offset:end],
		Total:    total,
		Offset:   offset,
		Limit:    limit,
	}, nil
}

const (
	maxTimelineEvents    = 50000
	maxTimelineAuxEvents = 4096
	maxTimelineSeenRaw   = 8192
)

// GetSessionTimeline returns the ordered event stream, correlated outcomes, and feedback for sessionID
// using a bounded streaming scan without materializing unrelated sessions in memory.
func (r *Recorder) GetSessionTimeline(sessionID string) (SessionTimeline, bool, error) {
	if strings.TrimSpace(sessionID) == "" {
		return SessionTimeline{}, false, nil
	}
	ds := &parsedDataset{
		sessions: make(map[string]*sessionCollector),
		turns:    make(map[string]LLMToolTurn),
	}
	seenRaw := make(map[string]struct{})
	seenOutcomeIDs := make(map[string]struct{})
	seenFeedbackIDs := make(map[string]struct{})
	eventCount := 0
	var allOutcomes []WorkspaceOutcomeEvent
	var allFeedback []FeedbackEvent

	ingestForSession := func(raw []byte) {
		var env struct {
			TS        time.Time `json:"ts"`
			EventType string    `json:"event_type"`
			SessionID string    `json:"session_id"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			return
		}
		switch env.EventType {
		case EventWorkspaceOutcome:
			if len(allOutcomes) >= maxTimelineAuxEvents {
				return
			}
			var oe WorkspaceOutcomeEvent
			if json.Unmarshal(raw, &oe) != nil {
				return
			}
			digest := sha256Hex(raw)
			if _, dup := seenOutcomeIDs[digest]; dup {
				return
			}
			seenOutcomeIDs[digest] = struct{}{}
			allOutcomes = append(allOutcomes, oe)
			return
		case EventFeedback:
			if len(allFeedback) >= maxTimelineAuxEvents {
				return
			}
			var fb FeedbackEvent
			if json.Unmarshal(raw, &fb) != nil {
				return
			}
			dedupKey := fb.FeedbackID
			if dedupKey == "" {
				dedupKey = sha256Hex(raw)
			}
			if _, dup := seenFeedbackIDs[dedupKey]; dup {
				return
			}
			seenFeedbackIDs[dedupKey] = struct{}{}
			allFeedback = append(allFeedback, fb)
			return
		}
		if env.SessionID != sessionID {
			return
		}
		if eventCount >= maxTimelineEvents {
			return
		}
		if env.EventType != EventLLMToolTurn {
			digest := sha256Hex(raw)
			if _, dup := seenRaw[digest]; dup {
				return
			}
			if len(seenRaw) < maxTimelineSeenRaw {
				seenRaw[digest] = struct{}{}
			}
		}
		switch env.EventType {
		case EventSessionStart, EventSessionEnd, EventSessionEvicted:
			var se SessionEvent
			if json.Unmarshal(raw, &se) != nil {
				return
			}
			col := ensureSessionCollector(ds, se.SessionID, se.TS)
			if se.ClientName != "" && col.clientName == "" {
				col.clientName = se.ClientName
			}
			if se.ClientVersion != "" && col.clientVer == "" {
				col.clientVer = se.ClientVersion
			}
			if se.PrincipalSubject != "" && col.subject == "" {
				col.subject = se.PrincipalSubject
			}
			for _, wsID := range se.WorkspacesTouched {
				col.workspaces[wsID] = struct{}{}
			}
			col.events = append(col.events, append(json.RawMessage(nil), raw...))
			eventCount++
		case EventMCPRPC:
			var me MCPRPCEvent
			if json.Unmarshal(raw, &me) != nil {
				return
			}
			col := ensureSessionCollector(ds, me.SessionID, me.TS)
			col.events = append(col.events, append(json.RawMessage(nil), raw...))
			eventCount++
		case EventLLMToolTurn:
			var turn LLMToolTurn
			if json.Unmarshal(raw, &turn) != nil {
				return
			}
			if _, seen := ds.turns[turn.InteractionID]; seen {
				return
			}
			ds.turns[turn.InteractionID] = turn
			col := ensureSessionCollector(ds, turn.SessionID, turn.TS)
			if turn.ClientName != "" && col.clientName == "" {
				col.clientName = turn.ClientName
			}
			if turn.PrincipalSubject != "" && col.subject == "" {
				col.subject = turn.PrincipalSubject
			}
			if turn.Workspace.ID != "" {
				col.workspaces[turn.Workspace.ID] = struct{}{}
			}
			if turn.Workspace.Repo != "" {
				col.repos[turn.Workspace.Repo] = struct{}{}
			}
			col.turns = append(col.turns, turn)
			col.events = append(col.events, append(json.RawMessage(nil), raw...))
			eventCount++
		}
	}

	if err := r.scanShards(time.Time{}, true, ingestForSession, nil); err != nil {
		return SessionTimeline{}, false, err
	}
	if r != nil {
		r.mu.Lock()
		if c := r.ringSessions[sessionID]; c != nil {
			for _, raw := range c.events {
				ingestForSession(raw)
			}
		}
		r.mu.Unlock()
	}

	col, ok := ds.sessions[sessionID]
	if !ok {
		return SessionTimeline{}, false, nil
	}
	sort.SliceStable(col.turns, func(i, j int) bool {
		if !col.turns[i].TS.Equal(col.turns[j].TS) {
			if col.turns[i].TS.IsZero() {
				return false
			}
			if col.turns[j].TS.IsZero() {
				return true
			}
			return col.turns[i].TS.Before(col.turns[j].TS)
		}
		return col.turns[i].SessionSeq < col.turns[j].SessionSeq
	})
	ds.outcomes = allOutcomes
	ds.feedback = allFeedback
	summaries := buildSessionSummaries(ds)
	var sum SessionSummary
	if len(summaries) > 0 {
		sum = summaries[0]
	}

	relOutcomes := make([]WorkspaceOutcomeEvent, 0)
	for _, o := range allOutcomes {
		if containsString(o.SessionIDs, sessionID) || containsString(sum.Workspaces, o.WorkspaceID) {
			relOutcomes = append(relOutcomes, o)
		}
	}
	relFeedback := make([]FeedbackEvent, 0)
	for _, fb := range allFeedback {
		if (fb.TargetType == "session" && fb.TargetID == sessionID) ||
			(fb.TargetType == "workspace" && containsString(sum.Workspaces, fb.TargetID)) ||
			(fb.TargetType == "interaction" && sessionOwnsInteraction(ds, sessionID, fb.TargetID)) {
			relFeedback = append(relFeedback, fb)
		}
	}
	events := col.events
	if events == nil {
		events = make([]json.RawMessage, 0)
	} else {
		// Newest-first shard scans deliver days in reverse order; restore chronological order.
		type stampedEvent struct {
			ts  time.Time
			raw json.RawMessage
		}
		stamped := make([]stampedEvent, len(events))
		for i, raw := range events {
			var probe struct {
				TS time.Time `json:"ts"`
			}
			_ = json.Unmarshal(raw, &probe)
			stamped[i] = stampedEvent{ts: probe.TS, raw: raw}
		}
		sort.SliceStable(stamped, func(i, j int) bool {
			return stamped[i].ts.Before(stamped[j].ts)
		})
		for i := range stamped {
			events[i] = stamped[i].raw
		}
	}
	return SessionTimeline{
		Summary:  sum,
		Events:   events,
		Outcomes: relOutcomes,
		Feedback: relFeedback,
	}, true, nil
}

// GetInteraction retrieves a single LLMToolTurn by interaction_id using an early-stopping newest-first scan.
func (r *Recorder) GetInteraction(interactionID string) (LLMToolTurn, bool, error) {
	if strings.TrimSpace(interactionID) == "" {
		return LLMToolTurn{}, false, nil
	}
	if r != nil {
		r.mu.Lock()
		if turn, ok := r.turnsByID[interactionID]; ok {
			r.mu.Unlock()
			return turn, true, nil
		}
		r.mu.Unlock()
	}

	var (
		found    bool
		gotTurn  LLMToolTurn
		stopScan bool
	)
	err := r.scanShards(time.Time{}, true, func(raw []byte) {
		if found {
			return
		}
		var env struct {
			EventType     string `json:"event_type"`
			InteractionID string `json:"interaction_id"`
		}
		if json.Unmarshal(raw, &env) != nil || env.EventType != EventLLMToolTurn || env.InteractionID != interactionID {
			return
		}
		var turn LLMToolTurn
		if json.Unmarshal(raw, &turn) == nil {
			gotTurn = turn
			found = true
			stopScan = true
		}
	}, func() bool { return stopScan })
	if err != nil {
		return LLMToolTurn{}, false, err
	}
	return gotTurn, found, nil
}

// ExportEval writes scrubbed trajectories in JSONL format ("eval" or "jsonl") to w.
func (r *Recorder) ExportEval(since time.Duration, sessionFilter, wsFilter, format string, w io.Writer) (int, error) {
	return r.ExportEvalFiltered(since, sessionFilter, wsFilter, "", format, w)
}

// ExportEvalFiltered writes scrubbed trajectories in JSONL format filtered by session, workspace, and repo.
func (r *Recorder) ExportEvalFiltered(since time.Duration, sessionFilter, wsFilter, repoFilter, format string, w io.Writer) (int, error) {
	repoFilter = strings.TrimSpace(repoFilter)
	now := r.nowUTC()
	var cutoff time.Time
	if since > 0 {
		cutoff = now.Add(-since)
	}
	ds, err := r.loadDataset(cutoff)
	if err != nil {
		return 0, err
	}

	enc := json.NewEncoder(w)
	if format == "jsonl" {
		count := 0
		var sessionIDs []string
		for id := range ds.sessions {
			if sessionFilter != "" && id != sessionFilter {
				continue
			}
			sessionIDs = append(sessionIDs, id)
		}
		sort.Strings(sessionIDs)
		for _, id := range sessionIDs {
			col := ds.sessions[id]
			if wsFilter != "" {
				if _, ok := col.workspaces[wsFilter]; !ok {
					continue
				}
			}
			if repoFilter != "" {
				if _, ok := col.repos[repoFilter]; !ok {
					continue
				}
			}
			for _, raw := range col.events {
				if wsFilter != "" || repoFilter != "" {
					var probe struct {
						Workspace WorkspaceSnapshot `json:"workspace"`
					}
					if json.Unmarshal(raw, &probe) == nil {
						if wsFilter != "" && probe.Workspace.ID != "" && probe.Workspace.ID != wsFilter {
							continue
						}
						if repoFilter != "" && probe.Workspace.Repo != "" && probe.Workspace.Repo != repoFilter {
							continue
						}
					}
				}
				if err := enc.Encode(raw); err != nil {
					return count, err
				}
				count++
			}
		}
		return count, nil
	}

	summaries := make(map[string]SessionSummary)
	for _, s := range buildSessionSummaries(ds) {
		summaries[s.SessionID] = s
	}
	var sessionIDs []string
	for id := range ds.sessions {
		if sessionFilter != "" && id != sessionFilter {
			continue
		}
		sessionIDs = append(sessionIDs, id)
	}
	sort.Strings(sessionIDs)

	written := 0
	for _, sid := range sessionIDs {
		col := ds.sessions[sid]
		if wsFilter != "" {
			if _, ok := col.workspaces[wsFilter]; !ok {
				continue
			}
		}
		if repoFilter != "" {
			if _, ok := col.repos[repoFilter]; !ok {
				continue
			}
		}
		if len(col.turns) == 0 {
			continue
		}
		sum := summaries[sid]
		var primaryWS, repo, branch string
		if len(sum.Workspaces) > 0 {
			primaryWS = sum.Workspaces[0]
		}
		for _, t := range col.turns {
			if t.Workspace.ID != "" {
				primaryWS = t.Workspace.ID
				repo = t.Workspace.Repo
				branch = t.Workspace.Branch
				break
			}
		}

		var relOutcomes []WorkspaceOutcomeEvent
		for _, o := range ds.outcomes {
			if containsString(o.SessionIDs, sid) || containsString(sum.Workspaces, o.WorkspaceID) {
				relOutcomes = append(relOutcomes, o)
			}
		}
		var relFeedback []FeedbackEvent
		for _, fb := range ds.feedback {
			if (fb.TargetType == "session" && fb.TargetID == sid) ||
				(fb.TargetType == "workspace" && containsString(sum.Workspaces, fb.TargetID)) ||
				(fb.TargetType == "interaction" && sessionOwnsInteraction(ds, sid, fb.TargetID)) {
				relFeedback = append(relFeedback, fb)
			}
		}

		var labels []string
		if sum.RulesFirstCompliant {
			labels = append(labels, "rules_first_compliant")
		}
		if sum.TestConverged {
			labels = append(labels, "test_converged")
		}
		if sum.Truncations > 0 {
			labels = append(labels, "had_truncation")
		}
		for _, o := range relOutcomes {
			labels = append(labels, "outcome:"+o.OutcomeAction)
		}

		traj := EvalTrajectory{
			StartedAt:           col.startedAt,
			LastActive:          col.lastActive,
			SessionID:           sid,
			WorkspaceID:         primaryWS,
			Repo:                repo,
			Branch:              branch,
			ClientName:          col.clientName,
			Turns:               col.turns,
			Outcomes:            relOutcomes,
			Feedback:            relFeedback,
			DerivedLabels:       labels,
			TotalTurns:          sum.TotalTurns,
			ToolErrors:          sum.ToolErrors,
			RulesFirstCompliant: sum.RulesFirstCompliant,
			TestConverged:       sum.TestConverged,
		}
		if err := enc.Encode(traj); err != nil {
			return written, err
		}
		written++
	}
	return written, nil
}

// LoadSummaryFromDir reads persisted telemetry directly from dir in read-only mode
// without creating directories or spawning background flush goroutines.
func LoadSummaryFromDir(dir string, since time.Duration, repoFilter string) (SummaryReport, error) {
	r := &Recorder{cfg: RecorderConfig{Dir: dir}}
	return r.Summary(since, repoFilter)
}

// ListSessionsFromDir lists persisted sessions directly from dir without creating directories or goroutines.
func ListSessionsFromDir(dir string, filter SessionFilter) (SessionListResult, error) {
	r := &Recorder{cfg: RecorderConfig{Dir: dir}}
	return r.ListSessions(filter)
}

// GetSessionTimelineFromDir loads a persisted session timeline directly from dir without creating directories or goroutines.
func GetSessionTimelineFromDir(dir, sessionID string) (SessionTimeline, bool, error) {
	r := &Recorder{cfg: RecorderConfig{Dir: dir}}
	return r.GetSessionTimeline(sessionID)
}

// ExportEvalFromDir exports persisted eval/jsonl records directly from dir without creating directories or goroutines.
func ExportEvalFromDir(dir string, since time.Duration, sessionID, workspaceID, format string, w io.Writer) (int, error) {
	r := &Recorder{cfg: RecorderConfig{Dir: dir}}
	return r.ExportEval(since, sessionID, workspaceID, format, w)
}

func (r *Recorder) nowUTC() time.Time {
	if r != nil && r.cfg.Now != nil {
		return r.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *Recorder) loadDataset(cutoff time.Time) (*parsedDataset, error) {
	ds := &parsedDataset{
		sessions: make(map[string]*sessionCollector),
		turns:    make(map[string]LLMToolTurn),
	}
	seenRaw := make(map[string]struct{})

	ingestRaw := func(raw []byte) {
		var env struct {
			TS        time.Time `json:"ts"`
			EventType string    `json:"event_type"`
			SessionID string    `json:"session_id"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			return
		}
		if !cutoff.IsZero() && !env.TS.IsZero() && env.TS.Before(cutoff) {
			return
		}
		rawDigest := sha256Hex(raw)
		if _, dup := seenRaw[rawDigest]; dup {
			return
		}
		seenRaw[rawDigest] = struct{}{}
		switch env.EventType {
		case EventSessionStart, EventSessionEnd, EventSessionEvicted:
			var se SessionEvent
			if json.Unmarshal(raw, &se) != nil {
				return
			}
			col := ensureSessionCollector(ds, se.SessionID, se.TS)
			if se.ClientName != "" && col.clientName == "" {
				col.clientName = se.ClientName
			}
			if se.ClientVersion != "" && col.clientVer == "" {
				col.clientVer = se.ClientVersion
			}
			if se.PrincipalSubject != "" && col.subject == "" {
				col.subject = se.PrincipalSubject
			}
			for _, wsID := range se.WorkspacesTouched {
				col.workspaces[wsID] = struct{}{}
			}
			col.events = append(col.events, append(json.RawMessage(nil), raw...))
		case EventMCPRPC:
			var me MCPRPCEvent
			if json.Unmarshal(raw, &me) != nil {
				return
			}
			if me.SessionID != "" {
				col := ensureSessionCollector(ds, me.SessionID, me.TS)
				col.events = append(col.events, append(json.RawMessage(nil), raw...))
			}
		case EventLLMToolTurn:
			var turn LLMToolTurn
			if json.Unmarshal(raw, &turn) != nil {
				return
			}
			if _, seen := ds.turns[turn.InteractionID]; seen {
				return
			}
			ds.turns[turn.InteractionID] = turn
			if turn.SessionID != "" {
				col := ensureSessionCollector(ds, turn.SessionID, turn.TS)
				if turn.ClientName != "" && col.clientName == "" {
					col.clientName = turn.ClientName
				}
				if turn.PrincipalSubject != "" && col.subject == "" {
					col.subject = turn.PrincipalSubject
				}
				if turn.Workspace.ID != "" {
					col.workspaces[turn.Workspace.ID] = struct{}{}
				}
				if turn.Workspace.Repo != "" {
					col.repos[turn.Workspace.Repo] = struct{}{}
				}
				col.turns = append(col.turns, turn)
				col.events = append(col.events, append(json.RawMessage(nil), raw...))
			}
		case EventWorkspaceOutcome:
			var oe WorkspaceOutcomeEvent
			if json.Unmarshal(raw, &oe) != nil {
				return
			}
			ds.outcomes = append(ds.outcomes, oe)
		case EventFeedback:
			var fb FeedbackEvent
			if json.Unmarshal(raw, &fb) != nil {
				return
			}
			ds.feedback = append(ds.feedback, fb)
		}
	}

	if err := r.scanShards(cutoff, true, ingestRaw, nil); err != nil {
		return nil, err
	}

	// Merge recent in-memory ring events not yet flushed or when running without disk Dir.
	if r != nil {
		r.mu.Lock()
		for _, sid := range r.ringOrder {
			if c := r.ringSessions[sid]; c != nil {
				for _, raw := range c.events {
					ingestRaw(raw)
				}
			}
		}
		r.mu.Unlock()
	}

	for _, col := range ds.sessions {
		sort.SliceStable(col.turns, func(i, j int) bool {
			if !col.turns[i].TS.Equal(col.turns[j].TS) {
				if col.turns[i].TS.IsZero() {
					return false
				}
				if col.turns[j].TS.IsZero() {
					return true
				}
				return col.turns[i].TS.Before(col.turns[j].TS)
			}
			return col.turns[i].SessionSeq < col.turns[j].SessionSeq
		})
		sort.SliceStable(col.events, func(i, j int) bool {
			var a, b struct {
				TS         time.Time `json:"ts"`
				SessionSeq uint64    `json:"session_seq"`
			}
			_ = json.Unmarshal(col.events[i], &a)
			_ = json.Unmarshal(col.events[j], &b)
			if !a.TS.Equal(b.TS) {
				if a.TS.IsZero() {
					return false
				}
				if b.TS.IsZero() {
					return true
				}
				return a.TS.Before(b.TS)
			}
			return a.SessionSeq < b.SessionSeq
		})
	}
	sort.SliceStable(ds.outcomes, func(i, j int) bool {
		return ds.outcomes[i].TS.Before(ds.outcomes[j].TS)
	})
	sort.SliceStable(ds.feedback, func(i, j int) bool {
		return ds.feedback[i].TS.Before(ds.feedback[j].TS)
	})
	return ds, nil
}

// ErrQueryBusy indicates all concurrent telemetry shard scan slots are occupied.
var ErrQueryBusy = errors.New("telemetry query concurrency limit reached; retry shortly")

func (r *Recorder) scanShards(cutoff time.Time, newestFirst bool, ingest func([]byte), shouldStop func() bool) error {
	if r == nil || strings.TrimSpace(r.cfg.Dir) == "" {
		return nil
	}
	if r.scanSem != nil {
		select {
		case r.scanSem <- struct{}{}:
			defer func() { <-r.scanSem }()
		default:
			timer := time.NewTimer(250 * time.Millisecond)
			select {
			case r.scanSem <- struct{}{}:
				timer.Stop()
				defer func() { <-r.scanSem }()
			case <-timer.C:
				return ErrQueryBusy
			}
		}
	}
	if r.Enabled() {
		flushCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = r.Flush(flushCtx)
		cancel()
	}
	r.maintainMu.RLock()
	defer r.maintainMu.RUnlock()

	entries, err := os.ReadDir(r.cfg.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	sort.Slice(entries, func(i, j int) bool {
		if newestFirst {
			return entries[i].Name() > entries[j].Name()
		}
		return entries[i].Name() < entries[j].Name()
	})
	var totalBytes int64
	for _, ent := range entries {
		if shouldStop != nil && shouldStop() {
			break
		}
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasSuffix(name, ".jsonl") && !strings.HasSuffix(name, ".jsonl.gz") {
			continue
		}
		if !cutoff.IsZero() {
			if ub, ok := shardUpperBound(name); ok && !ub.After(cutoff) {
				continue
			}
		}
		remaining := maxDatasetUncompressedBytes - totalBytes
		if remaining <= 0 {
			if r.cfg.Logger != nil {
				r.cfg.Logger.Warn("telemetry query hit uncompressed byte cap; truncating scan", "limit_bytes", maxDatasetUncompressedBytes, "stopped_at_shard", name)
			}
			break
		}
		shardLimit := maxShardUncompressedBytes
		if remaining < shardLimit {
			shardLimit = remaining
		}
		n, rErr := readJSONLLinesLimited(filepath.Join(r.cfg.Dir, name), shardLimit, ingest)
		totalBytes += n
		if rErr != nil {
			if errors.Is(rErr, os.ErrNotExist) {
				continue
			}
			if errors.Is(rErr, errShardTooLarge) {
				if r.cfg.Logger != nil {
					r.cfg.Logger.Warn("telemetry shard exceeded uncompressed byte cap; skipping remainder", "shard", name, "limit_bytes", shardLimit)
				}
				continue
			}
			// Isolate corrupt shards so healthy telemetry remains queryable.
			r.corruptShards.Add(1)
			if r.cfg.Metrics != nil && r.cfg.Metrics.TelemetryCorruptShardsTotal != nil {
				r.cfg.Metrics.TelemetryCorruptShardsTotal.Inc()
			}
			if r.cfg.Logger != nil {
				r.cfg.Logger.Warn("skipping corrupt or unreadable telemetry shard", "shard", name, "error", rErr)
			}
			continue
		}
	}
	return nil
}

// shardUpperBound returns the exclusive UTC end time encoded in a dated telemetry shard filename.
func shardUpperBound(name string) (time.Time, bool) {
	base := strings.TrimSuffix(name, ".gz")
	if base == name {
		if !strings.HasSuffix(base, ".jsonl") {
			return time.Time{}, false
		}
		base = strings.TrimSuffix(base, ".jsonl")
	} else if strings.HasSuffix(base, ".jsonl") {
		base = strings.TrimSuffix(base, ".jsonl")
	} else {
		return time.Time{}, false
	}
	if idx := strings.Index(base, "-part-"); idx >= 0 {
		base = base[:idx]
	}
	if strings.HasPrefix(base, "interactions-") {
		day, err := time.Parse("2006-01-02", strings.TrimPrefix(base, "interactions-"))
		if err != nil {
			return time.Time{}, false
		}
		return day.UTC().AddDate(0, 0, 1), true
	}
	for _, prefix := range []string{"outcomes-", "feedback-"} {
		if strings.HasPrefix(base, prefix) {
			month, err := time.Parse("2006-01", strings.TrimPrefix(base, prefix))
			if err != nil {
				return time.Time{}, false
			}
			return month.UTC().AddDate(0, 1, 0), true
		}
	}
	return time.Time{}, false
}

func ensureSessionCollector(ds *parsedDataset, sessionID string, ts time.Time) *sessionCollector {
	col, ok := ds.sessions[sessionID]
	if !ok {
		col = &sessionCollector{
			sessionID:  sessionID,
			startedAt:  ts,
			lastActive: ts,
			workspaces: make(map[string]struct{}),
			repos:      make(map[string]struct{}),
		}
		ds.sessions[sessionID] = col
		return col
	}
	if !ts.IsZero() {
		if col.startedAt.IsZero() || ts.Before(col.startedAt) {
			col.startedAt = ts
		}
		if ts.After(col.lastActive) {
			col.lastActive = ts
		}
	}
	return col
}

func buildSessionSummaries(ds *parsedDataset) []SessionSummary {
	out := make([]SessionSummary, 0, len(ds.sessions))
	for _, col := range ds.sessions {
		wsSlice := make([]string, 0, len(col.workspaces))
		for id := range col.workspaces {
			wsSlice = append(wsSlice, id)
		}
		sort.Strings(wsSlice)

		var errs, truncs int
		for _, t := range col.turns {
			if t.Execution.IsError {
				errs++
			}
			if t.Signals.Truncated {
				truncs++
			}
		}

		rulesCompliant := checkRulesFirstCompliant(col.turns)
		testConverged := checkTestConverged(col.turns)

		var outcomes []string
		for _, o := range ds.outcomes {
			if containsString(o.SessionIDs, col.sessionID) || overlapsStrings(wsSlice, o.WorkspaceID) {
				outcomes = append(outcomes, o.OutcomeAction)
			}
		}

		var latestRating string
		var latestFBTime time.Time
		var tags []string
		for _, fb := range ds.feedback {
			if fb.TargetType == "session" && fb.TargetID == col.sessionID {
				if latestFBTime.IsZero() || fb.TS.After(latestFBTime) {
					latestFBTime = fb.TS
					latestRating = fb.Rating
				}
				tags = append(tags, fb.Tags...)
			}
		}

		out = append(out, SessionSummary{
			StartedAt:           col.startedAt,
			LastActive:          col.lastActive,
			SessionID:           col.sessionID,
			ClientName:          col.clientName,
			ClientVersion:       col.clientVer,
			PrincipalSubject:    col.subject,
			LatestRating:        latestRating,
			Workspaces:          wsSlice,
			Outcomes:            outcomes,
			FeedbackTags:        tags,
			TotalTurns:          len(col.turns),
			ToolErrors:          errs,
			Truncations:         truncs,
			RulesFirstCompliant: rulesCompliant,
			TestConverged:       testConverged,
		})
	}
	return out
}

func computeSummaryFiltered(ds *parsedDataset, cutoff, now time.Time, repoFilter, wsFilter string) SummaryReport {
	rep := SummaryReport{
		WindowStart:    cutoff,
		WindowEnd:      now,
		ByTool:         make([]ToolStats, 0),
		ByErrorCode:    make(map[string]int),
		ByOutcome:      make(map[string]int),
		FeedbackCounts: make(map[string]int),
	}

	type toolAccum struct {
		durations []int64
		calls     int
		errors    int
		truncs    int
		sumMS     int64
		respBytes int64
	}
	toolMap := make(map[string]*toolAccum)
	var allDurations []int64
	var totalDurationMS int64

	sessionsSeen := 0
	matchedSessions := make(map[string]bool)
	matchedWorkspaces := make(map[string]bool)
	matchedInteractions := make(map[string]bool)
	for _, col := range ds.sessions {
		if repoFilter != "" {
			if _, ok := col.repos[repoFilter]; !ok {
				continue
			}
		}
		if wsFilter != "" {
			if _, ok := col.workspaces[wsFilter]; !ok {
				continue
			}
		}
		sessionsSeen++
		matchedSessions[col.sessionID] = true
		filteredTurns := col.turns
		if repoFilter != "" || wsFilter != "" {
			filteredTurns = make([]LLMToolTurn, 0, len(col.turns))
			for _, t := range col.turns {
				if repoFilter != "" && t.Workspace.Repo != repoFilter {
					continue
				}
				if wsFilter != "" && t.Workspace.ID != wsFilter {
					continue
				}
				filteredTurns = append(filteredTurns, t)
			}
		}
		if len(filteredTurns) > 0 && checkRulesFirstCompliant(filteredTurns) {
			rep.RulesFirstCompliantSessions++
		}
		if checkTestConverged(filteredTurns) {
			rep.TestConvergenceCount++
		}

		for i, t := range col.turns {
			if repoFilter != "" && t.Workspace.Repo != repoFilter {
				continue
			}
			if wsFilter != "" && t.Workspace.ID != wsFilter {
				continue
			}
			if t.Workspace.ID != "" {
				matchedWorkspaces[t.Workspace.ID] = true
			}
			if t.InteractionID != "" {
				matchedInteractions[t.InteractionID] = true
			}
			rep.ToolCallsTotal++
			if t.Execution.IsError {
				rep.ToolErrorsTotal++
			}
			if t.Signals.Truncated {
				rep.TruncationsTotal++
				// Check if within next 2 turns the LLM paginated the same workspace/tool.
				for j := i + 1; j < len(col.turns) && j <= i+2; j++ {
					next := col.turns[j]
					if next.Workspace.ID == t.Workspace.ID && next.Signals.Paginated {
						rep.PostTruncationPaginations++
						break
					}
				}
			}
			if t.Signals.RepeatedPrevCall {
				rep.RepeatedPrevCallCount++
			}
			if t.Execution.Detached {
				rep.DetachedCommandCount++
			}
			if t.Tool.Name == "edit_file" {
				rep.EditCallsTotal++
				if t.Execution.ErrorCode == "E_EDIT_NO_MATCH" || t.Execution.ErrorCode == "E_EDIT_AMBIGUOUS" {
					rep.EditFrictionCount++
				} else if !t.Execution.IsError && t.Signals.FollowsErrorIxID != "" {
					rep.EditRetrySuccessCount++
				}
			}

			rep.ByErrorCode[t.Execution.ErrorCode]++
			rep.ByOutcome[t.Execution.Outcome]++

			allDurations = append(allDurations, t.Execution.DurationMS)
			totalDurationMS += t.Execution.DurationMS

			acc, ok := toolMap[t.Tool.Name]
			if !ok {
				acc = &toolAccum{}
				toolMap[t.Tool.Name] = acc
			}
			acc.calls++
			if t.Execution.IsError {
				acc.errors++
			}
			if t.Signals.Truncated {
				acc.truncs++
			}
			acc.sumMS += t.Execution.DurationMS
			acc.durations = append(acc.durations, t.Execution.DurationMS)
			acc.respBytes += int64(t.Signals.ResponseBytes)
		}
	}
	rep.SessionsTotal = sessionsSeen

	for _, fb := range ds.feedback {
		if repoFilter != "" || wsFilter != "" {
			matched := false
			switch fb.TargetType {
			case "session":
				matched = matchedSessions[fb.TargetID]
			case "workspace":
				matched = matchedWorkspaces[fb.TargetID]
			case "interaction":
				matched = matchedInteractions[fb.TargetID]
			}
			if !matched {
				continue
			}
		}
		rep.FeedbackCounts[fb.Rating]++
	}

	if rep.ToolCallsTotal > 0 {
		rep.ErrorRate = float64(rep.ToolErrorsTotal) / float64(rep.ToolCallsTotal)
		rep.TruncationRate = float64(rep.TruncationsTotal) / float64(rep.ToolCallsTotal)
		rep.AvgDurationMS = float64(totalDurationMS) / float64(rep.ToolCallsTotal)
	}
	if rep.TruncationsTotal > 0 {
		rep.TruncationRecoveryRate = float64(rep.PostTruncationPaginations) / float64(rep.TruncationsTotal)
	}
	if rep.EditCallsTotal > 0 {
		rep.EditFrictionRate = float64(rep.EditFrictionCount) / float64(rep.EditCallsTotal)
	}
	if rep.SessionsTotal > 0 {
		rep.RulesFirstComplianceRate = float64(rep.RulesFirstCompliantSessions) / float64(rep.SessionsTotal)
	}

	sort.Slice(allDurations, func(i, j int) bool { return allDurations[i] < allDurations[j] })
	rep.P50DurationMS = percentileInt64(allDurations, 50)
	rep.P95DurationMS = percentileInt64(allDurations, 95)
	rep.P99DurationMS = percentileInt64(allDurations, 99)

	var tools []string
	for name := range toolMap {
		tools = append(tools, name)
	}
	sort.Strings(tools)
	for _, name := range tools {
		acc := toolMap[name]
		sort.Slice(acc.durations, func(i, j int) bool { return acc.durations[i] < acc.durations[j] })
		avg := 0.0
		if acc.calls > 0 {
			avg = float64(acc.sumMS) / float64(acc.calls)
		}
		rep.ByTool = append(rep.ByTool, ToolStats{
			Tool:              name,
			Calls:             acc.calls,
			Errors:            acc.errors,
			Truncations:       acc.truncs,
			AvgDurationMS:     avg,
			P95DurationMS:     percentileInt64(acc.durations, 95),
			TotalResponseByte: acc.respBytes,
		})
	}
	return rep
}

func checkRulesFirstCompliant(turns []LLMToolTurn) bool {
	seenWS := make(map[string]bool)
	checkedAny := false
	for _, t := range turns {
		// fork_workspace and github_clone create/resolve a session workspace prior to workspace_context.
		if t.Workspace.ID == "" || t.Tool.Name == "fork_workspace" || t.Tool.Name == "github_clone" {
			continue
		}
		if seenWS[t.Workspace.ID] {
			continue
		}
		seenWS[t.Workspace.ID] = true
		checkedAny = true
		if t.Tool.Name != "workspace_context" {
			return false
		}
	}
	return checkedAny
}

func checkTestConverged(turns []LLMToolTurn) bool {
	sawTestFailure := make(map[string]bool)
	sawEditAfterFail := make(map[string]bool)
	for _, t := range turns {
		ws := t.Workspace.ID
		if ws == "" {
			continue
		}
		switch t.Tool.Name {
		case "run_command", "ssh_exec", "colab_exec":
			if t.Execution.ErrorCode == "E_CMD_NONZERO_EXIT" {
				sawTestFailure[ws] = true
				sawEditAfterFail[ws] = false
			} else if !t.Execution.IsError && t.Execution.TaskStatus == "completed" && t.Execution.ExitCode == 0 {
				if sawEditAfterFail[ws] {
					return true
				}
			}
		case "edit_file":
			if !t.Execution.IsError && sawTestFailure[ws] {
				sawEditAfterFail[ws] = true
			}
		}
	}
	return false
}

func percentileInt64(sorted []int64, pct int) int64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := (pct*(len(sorted)-1) + 50) / 100
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func containsString(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func overlapsStrings(slice []string, target string) bool {
	if target == "" {
		return false
	}
	return containsString(slice, target)
}

func sessionOwnsInteraction(ds *parsedDataset, sessionID, ixID string) bool {
	if ds == nil || ixID == "" {
		return false
	}
	turn, ok := ds.turns[ixID]
	return ok && turn.SessionID == sessionID
}

// ParseDurationWithDays parses a standard Go duration or non-negative day shorthand (e.g. "7d").
func ParseDurationWithDays(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("empty duration")
	}
	if strings.HasSuffix(s, "d") && !strings.ContainsAny(s[:len(s)-1], "hmsuµn") {
		days, err := strconv.ParseFloat(s[:len(s)-1], 64)
		if err != nil || math.IsNaN(days) || math.IsInf(days, 0) || days < 0 || days > 36500 {
			return 0, fmt.Errorf("invalid day duration %q", raw)
		}
		return time.Duration(days * float64(24*time.Hour)), nil
	}
	return time.ParseDuration(s)
}
