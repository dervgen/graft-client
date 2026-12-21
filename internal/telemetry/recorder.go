package telemetry

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/dervgen/graft-client/internal/atomicfile"
)

const (
	defaultQueueSize       = 4096
	defaultRingSessions    = 500
	defaultRetentionDays   = 30
	defaultMaxDirBytes     = int64(1) << 30 // 1 GiB
	maxRingTurnsPerSession = 256
	maxStoredRingTurns     = 4096
	maxRuntimeSessions     = 2048
	maxRuntimeWorkspaces   = 1024
	maxSessionsPerWS       = 64
	maxArgStringPreview    = 2048
)

// RecorderConfig configures the non-blocking LLM interaction recorder and JSONL rotation engine.
type RecorderConfig struct {
	Now             func() time.Time
	Redactor        *Redactor
	Metrics         *Metrics
	Logger          *slog.Logger
	Dir             string
	PayloadMode     PayloadMode
	MaxBytes        int64
	MaxPayloadBytes int
	RetentionDays   int
	QueueSize       int
	RingSessions    int
	Enabled         bool
}

// ToolTurnInput provides raw tool invocation/result data recorded as an LLMToolTurn.
type ToolTurnInput struct {
	Workspace          WorkspaceSnapshot
	Args               map[string]any
	SessionID          string
	RPCID              string
	PrincipalSubject   string
	ClientName         string
	ToolName           string
	Action             string
	Outcome            string
	ErrorCode          string
	ErrorSummary       string
	Engine             string
	TaskID             string
	TaskStatus         string
	ResponseText       string
	DurationMS         int64
	QueueWaitMS        int64
	TotalBytes         int64
	TotalLines         int
	ExitCode           int
	IsError            bool
	Detached           bool
	Truncated          bool
	Paginated          bool
	HasMore            bool
	UntrustedWorkspace bool
}

type writeStreamKind uint8

const (
	streamInteractions writeStreamKind = iota + 1
	streamOutcomes
	streamFeedback
)

type writeEnvelope struct {
	ts     time.Time
	data   []byte
	stream writeStreamKind
}

type sessionRuntime struct {
	startedAt     time.Time
	lastActive    time.Time
	workspaces    map[string]struct{}
	clientName    string
	clientVersion string
	protoVersion  string
	subject       string
	prevTool      string
	prevArgsSHA   string
	lastErrIxID   string
	lastErrWS     string
	lastErrPath   string
	nextSeq       int
	totalTurns    int
	toolErrors    int
}

type sessionTimelineCache struct {
	sessionID  string
	clientName string
	subject    string
	startedAt  time.Time
	lastActive time.Time
	workspaces map[string]struct{}
	events     []json.RawMessage
}

// Recorder captures MCP sessions, RPC calls, LLM tool turns, workspace outcomes, and feedback
// without blocking request handlers, persisting daily rotated JSONL files under Dir.
type Recorder struct {
	cfg            RecorderConfig
	ch             chan writeEnvelope
	maintainCh     chan struct{}
	maintainSyncCh chan chan struct{}
	flushCh        chan chan struct{}
	done           chan struct{}
	redactor       *Redactor

	gzipMu            sync.Mutex
	maintainMu        sync.RWMutex
	rotateGen         atomic.Uint64
	partSeq           atomic.Uint64
	maintainRunning   atomic.Bool
	unremovableShards map[string]struct{}
	maintainWG        sync.WaitGroup
	mu                sync.Mutex
	closed            bool
	sessions          map[string]*sessionRuntime
	ringOrder         []string
	ringSessions      map[string]*sessionTimelineCache
	turnsByID         map[string]LLMToolTurn
	turnOrder         []string
	wsSessions        map[string][]string

	written       atomic.Uint64
	dropped       atomic.Uint64
	corruptShards atomic.Uint64
	scanSem       chan struct{}
}

// ErrQueueFull indicates the telemetry writer queue is saturated and could not accept the event.
var ErrQueueFull = errors.New("telemetry queue is full")

// ErrEventTooLarge indicates a serialized telemetry event exceeded the 2 MiB JSONL line cap.
var ErrEventTooLarge = errors.New("telemetry event exceeds max JSONL line size")

const (
	maxJSONLLineBytes  = 2 << 20 // 2 MiB hard cap so bufio.Scanner (4 MiB) never poisons a shard
	maxConcurrentScans = 4
)

// CorruptShards returns the total count of unreadable or corrupt telemetry shards skipped during queries.
func (r *Recorder) CorruptShards() uint64 {
	if r == nil {
		return 0
	}
	return r.corruptShards.Load()
}

// NewRecorder constructs and starts a non-blocking telemetry Recorder.
func NewRecorder(cfg RecorderConfig) (*Recorder, error) {
	if cfg.PayloadMode == "" {
		cfg.PayloadMode = PayloadPreview
	}
	mode, err := ParsePayloadMode(string(cfg.PayloadMode))
	if err != nil {
		return nil, err
	}
	cfg.PayloadMode = mode

	if cfg.MaxPayloadBytes <= 0 {
		if cfg.PayloadMode == PayloadFull {
			cfg.MaxPayloadBytes = DefaultFullBytes
		} else {
			cfg.MaxPayloadBytes = DefaultPreviewBytes
		}
	}
	if cfg.MaxPayloadBytes > HardMaxPayloadBytes {
		cfg.MaxPayloadBytes = HardMaxPayloadBytes
	}
	if cfg.RetentionDays <= 0 {
		cfg.RetentionDays = defaultRetentionDays
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = defaultMaxDirBytes
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = defaultQueueSize
	}
	if cfg.RingSessions <= 0 {
		cfg.RingSessions = defaultRingSessions
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	redactor := cfg.Redactor
	if redactor == nil {
		redactor = NewRedactor()
	}
	cfg.Redactor = redactor

	if cfg.Enabled && strings.TrimSpace(cfg.Dir) != "" {
		if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
			return nil, fmt.Errorf("telemetry: mkdir %q: %w", cfg.Dir, err)
		}
	}

	r := &Recorder{
		cfg:            cfg,
		ch:             make(chan writeEnvelope, cfg.QueueSize),
		maintainCh:     make(chan struct{}, 1),
		maintainSyncCh: make(chan chan struct{}, 16),
		flushCh:        make(chan chan struct{}, 64),
		done:           make(chan struct{}),
		redactor:       redactor,
		sessions:       make(map[string]*sessionRuntime),
		ringSessions:   make(map[string]*sessionTimelineCache),
		turnsByID:      make(map[string]LLMToolTurn),
		wsSessions:     make(map[string][]string),
		scanSem:        make(chan struct{}, maxConcurrentScans),
	}
	go r.writeLoop()
	return r, nil
}

// Enabled reports whether telemetry persistence is active.
func (r *Recorder) Enabled() bool {
	return r != nil && r.cfg.Enabled
}

// Stats returns current queue depth, written count, and dropped count.
func (r *Recorder) Stats() (queueLen int, written, dropped uint64) {
	if r == nil {
		return 0, 0, 0
	}
	return len(r.ch), r.written.Load(), r.dropped.Load()
}

// WorkspacesSessions returns the known MCP session IDs that touched wsID.
func (r *Recorder) WorkspacesSessions(wsID string) []string {
	if r == nil || wsID == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	src := r.wsSessions[wsID]
	if len(src) == 0 {
		return nil
	}
	out := make([]string, len(src))
	copy(out, src)
	return out
}

// RecordSessionStart registers a newly initialized MCP session and emits session_start.
func (r *Recorder) RecordSessionStart(ctx context.Context, evt SessionEvent) {
	if !r.Enabled() || evt.SessionID == "" {
		return
	}
	now := r.cfg.Now().UTC()
	tc, _ := TraceFromContext(ctx)
	evt.SchemaVersion = SchemaVersion
	evt.EventType = EventSessionStart
	evt.TS = now
	if evt.TraceID == "" {
		evt.TraceID = tc.TraceID
	}
	evt.ClientName = r.redactor.RedactString(evt.ClientName)
	evt.ClientVersion = r.redactor.RedactString(evt.ClientVersion)
	evt.UserAgent = r.redactor.RedactString(evt.UserAgent)

	r.mu.Lock()
	r.sessions[evt.SessionID] = &sessionRuntime{
		startedAt:     now,
		lastActive:    now,
		workspaces:    make(map[string]struct{}),
		clientName:    evt.ClientName,
		clientVersion: evt.ClientVersion,
		protoVersion:  evt.ProtocolVersion,
		subject:       evt.PrincipalSubject,
	}
	r.pruneSessionsLocked(now)
	r.mu.Unlock()

	r.enqueueEvent(streamInteractions, evt.SessionID, evt.ClientName, evt.PrincipalSubject, "", now, evt)
}

// RecordSessionEnd emits session_end or session_evicted and clears live session tracking.
func (r *Recorder) RecordSessionEnd(ctx context.Context, sessionID, closeReason string, evicted bool) {
	if !r.Enabled() || sessionID == "" {
		return
	}
	now := r.cfg.Now().UTC()
	tc, _ := TraceFromContext(ctx)

	r.mu.Lock()
	st := r.sessions[sessionID]
	delete(r.sessions, sessionID)
	r.mu.Unlock()

	evt := SessionEvent{
		SchemaVersion: SchemaVersion,
		EventType:     EventSessionEnd,
		TS:            now,
		TraceID:       tc.TraceID,
		SessionID:     sessionID,
		CloseReason:   closeReason,
	}
	if evicted {
		evt.EventType = EventSessionEvicted
	}
	if st != nil {
		evt.PrincipalSubject = st.subject
		evt.ClientName = st.clientName
		evt.ClientVersion = st.clientVersion
		evt.ProtocolVersion = st.protoVersion
		evt.DurationMS = now.Sub(st.startedAt).Milliseconds()
		evt.TotalTurns = st.totalTurns
		evt.ToolErrorsTotal = st.toolErrors
		if len(st.workspaces) > 0 {
			wsList := make([]string, 0, len(st.workspaces))
			for wsID := range st.workspaces {
				wsList = append(wsList, wsID)
			}
			sort.Strings(wsList)
			evt.WorkspacesTouched = wsList
		}
	}

	r.enqueueEvent(streamInteractions, sessionID, evt.ClientName, evt.PrincipalSubject, "", now, evt)
}

// RecordMCPRPC emits a non-tool MCP JSON-RPC interaction record.
func (r *Recorder) RecordMCPRPC(ctx context.Context, evt MCPRPCEvent) {
	if !r.Enabled() {
		return
	}
	now := r.cfg.Now().UTC()
	tc, _ := TraceFromContext(ctx)
	evt.SchemaVersion = SchemaVersion
	evt.EventType = EventMCPRPC
	evt.TS = now
	if evt.TraceID == "" {
		evt.TraceID = tc.TraceID
	}
	if evt.SpanID == "" {
		evt.SpanID = tc.SpanID
	}
	if len(evt.PromptArgs) > 0 {
		cleanArgs := make(map[string]string, len(evt.PromptArgs))
		for k, v := range evt.PromptArgs {
			if IsSensitiveKey(k) {
				cleanArgs[k] = redactedMarker
			} else {
				cleanArgs[k] = r.redactor.RedactString(v)
			}
		}
		evt.PromptArgs = cleanArgs
	}
	evt.ErrorMessage = r.redactor.RedactString(evt.ErrorMessage)

	var clientName, subject string
	if evt.SessionID != "" {
		r.mu.Lock()
		if st := r.sessions[evt.SessionID]; st != nil {
			st.nextSeq++
			st.lastActive = now
			evt.SessionSeq = st.nextSeq
			clientName = st.clientName
			subject = st.subject
		}
		r.mu.Unlock()
	}

	r.enqueueEvent(streamInteractions, evt.SessionID, clientName, subject, "", now, evt)
}

// RecordToolTurn records an MCP tools/call interaction with redacted payloads and derived signals.
func (r *Recorder) RecordToolTurn(ctx context.Context, in ToolTurnInput) LLMToolTurn {
	if !r.Enabled() {
		return LLMToolTurn{}
	}
	now := r.cfg.Now().UTC()
	tc, _ := TraceFromContext(ctx)

	ixID := "ix_" + randomHexID(8)
	rawArgsBytes, _ := json.Marshal(in.Args)
	argsSHA := sha256Hex(rawArgsBytes)
	respSHA := sha256Hex([]byte(in.ResponseText))
	isSensitiveBlock := in.ErrorCode == "E_SENSITIVE_PATH" || in.ErrorCode == "E_GIT_INTERNAL"

	sanitizedArgs := r.sanitizeArgs(in.ToolName, in.Args, isSensitiveBlock)
	preview := r.captureResponsePreview(in.ResponseText, isSensitiveBlock)

	var seq int
	var repeated bool
	var followsErrID string

	targetPath, _ := in.Args["path"].(string)
	if r != nil {
		r.mu.Lock()
		st := r.sessions[in.SessionID]
		if st == nil && in.SessionID != "" {
			st = &sessionRuntime{
				startedAt:  now,
				lastActive: now,
				workspaces: make(map[string]struct{}),
				clientName: in.ClientName,
				subject:    in.PrincipalSubject,
			}
			r.sessions[in.SessionID] = st
			r.pruneSessionsLocked(now)
		}
		if st != nil {
			st.nextSeq++
			seq = st.nextSeq
			st.totalTurns++
			st.lastActive = now
			if in.Workspace.ID != "" {
				st.workspaces[in.Workspace.ID] = struct{}{}
			}
			if in.ClientName == "" {
				in.ClientName = st.clientName
			}
			if in.PrincipalSubject == "" {
				in.PrincipalSubject = st.subject
			}
			if st.prevTool == in.ToolName && st.prevArgsSHA == argsSHA {
				repeated = true
			}
			st.prevTool = in.ToolName
			st.prevArgsSHA = argsSHA

			if st.lastErrIxID != "" && st.lastErrWS == in.Workspace.ID {
				if st.lastErrPath == "" || targetPath == "" || st.lastErrPath == targetPath {
					followsErrID = st.lastErrIxID
				}
			}
			if in.IsError {
				st.toolErrors++
				st.lastErrIxID = ixID
				st.lastErrWS = in.Workspace.ID
				st.lastErrPath = targetPath
			} else if st.lastErrWS == in.Workspace.ID && (st.lastErrPath == "" || targetPath == "" || st.lastErrPath == targetPath) {
				st.lastErrIxID = ""
				st.lastErrPath = ""
			}
		}
		if in.Workspace.ID != "" && in.SessionID != "" {
			r.linkWorkspaceSessionLocked(in.Workspace.ID, in.SessionID)
		}
		r.mu.Unlock()
	}

	errorSummary := truncateUTF8Bytes(r.redactor.RedactString(firstLine(in.ErrorSummary)), 512)
	if isSensitiveBlock {
		errorSummary = redactedMarker + ": path rejected by sensitivity policy"
	}

	turn := LLMToolTurn{
		SchemaVersion:    SchemaVersion,
		EventType:        EventLLMToolTurn,
		InteractionID:    ixID,
		TS:               now,
		TraceID:          tc.TraceID,
		SpanID:           tc.SpanID,
		SessionID:        in.SessionID,
		SessionSeq:       seq,
		RPCID:            in.RPCID,
		PrincipalSubject: in.PrincipalSubject,
		ClientName:       in.ClientName,
		Workspace:        in.Workspace,
		Tool: ToolCallMeta{
			Name:       in.ToolName,
			Action:     in.Action,
			Args:       sanitizedArgs,
			ArgsBytes:  len(rawArgsBytes),
			ArgsSHA256: argsSHA,
		},
		Execution: ExecutionMeta{
			DurationMS:   in.DurationMS,
			QueueWaitMS:  in.QueueWaitMS,
			Outcome:      in.Outcome,
			IsError:      in.IsError,
			ErrorCode:    in.ErrorCode,
			ErrorSummary: errorSummary,
			Engine:       in.Engine,
			TaskID:       in.TaskID,
			TaskStatus:   in.TaskStatus,
			ExitCode:     in.ExitCode,
			Detached:     in.Detached,
		},
		Signals: TurnSignals{
			Truncated:            in.Truncated,
			TotalBytes:           in.TotalBytes,
			TotalLines:           in.TotalLines,
			ResponseBytes:        len(in.ResponseText),
			ResponseSHA256:       respSHA,
			Paginated:            in.Paginated,
			HasMore:              in.HasMore,
			ArgsPreviewTruncated: hasTruncatedArgFlag(sanitizedArgs),
			RepeatedPrevCall:     repeated,
			FollowsErrorIxID:     followsErrID,
			UntrustedWorkspace:   in.UntrustedWorkspace,
		},
		Payload: PayloadCapture{
			Mode:            r.cfg.PayloadMode,
			ResponsePreview: preview,
		},
	}

	if r.Enabled() {
		r.mu.Lock()
		r.storeTurnInRingLocked(turn)
		r.mu.Unlock()
		r.enqueueEvent(streamInteractions, turn.SessionID, turn.ClientName, turn.PrincipalSubject, turn.Workspace.ID, now, turn)
	}
	return turn
}

// RecordOutcome emits a workspace_outcome_event and associates known MCP sessions.
func (r *Recorder) RecordOutcome(ctx context.Context, evt WorkspaceOutcomeEvent) {
	if !r.Enabled() || evt.WorkspaceID == "" {
		return
	}
	now := r.cfg.Now().UTC()
	tc, _ := TraceFromContext(ctx)
	evt.SchemaVersion = SchemaVersion
	evt.EventType = EventWorkspaceOutcome
	evt.TS = now
	if evt.TraceID == "" {
		evt.TraceID = tc.TraceID
	}
	if len(evt.SessionIDs) == 0 {
		evt.SessionIDs = r.WorkspacesSessions(evt.WorkspaceID)
	}
	r.enqueueEvent(streamOutcomes, "", "", "", evt.WorkspaceID, now, evt)
}

// RecordFeedback persists a human or automated feedback_event for continuous improvement.
func (r *Recorder) RecordFeedback(ctx context.Context, evt FeedbackEvent) (FeedbackEvent, error) {
	if r == nil || !r.cfg.Enabled {
		return FeedbackEvent{}, errors.New("telemetry recorder is disabled")
	}
	now := r.cfg.Now().UTC()
	if evt.FeedbackID == "" {
		evt.FeedbackID = "fb_" + randomHexID(8)
	}
	evt.SchemaVersion = SchemaVersion
	evt.EventType = EventFeedback
	evt.TS = now
	evt.TargetID = r.redactor.RedactString(evt.TargetID)
	evt.Comment = r.redactor.RedactString(evt.Comment)
	evt.Reviewer = r.redactor.RedactString(evt.Reviewer)
	if len(evt.Tags) > 0 {
		redactedTags := make([]string, len(evt.Tags))
		for i, tag := range evt.Tags {
			redactedTags[i] = r.redactor.RedactString(tag)
		}
		evt.Tags = redactedTags
	}

	if err := r.enqueueEventChecked(streamFeedback, "", "", "", "", now, evt); err != nil {
		return FeedbackEvent{}, err
	}
	return evt, nil
}

// Flush drains queued telemetry events and fsyncs active JSONL files until ctx expires.
func (r *Recorder) Flush(ctx context.Context) error {
	if r == nil || !r.cfg.Enabled || strings.TrimSpace(r.cfg.Dir) == "" {
		return nil
	}
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed {
		select {
		case <-r.done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	ack := make(chan struct{})
	select {
	case r.flushCh <- ack:
	case <-r.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-ack:
		return nil
	case <-r.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close flushes queued telemetry events until ctx expires and shuts down the background writer.
func (r *Recorder) Close(ctx context.Context) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	close(r.ch)
	r.mu.Unlock()

	select {
	case <-r.done:
	case <-ctx.Done():
		return
	}
	wgDone := make(chan struct{})
	go func() {
		r.maintainWG.Wait()
		close(wgDone)
	}()
	select {
	case <-wgDone:
	case <-ctx.Done():
	}
}

func (r *Recorder) sanitizeArgs(toolName string, args map[string]any, sensitiveBlock bool) map[string]any {
	if len(args) == 0 {
		return nil
	}
	if sensitiveBlock {
		return map[string]any{"redacted_reason": "sensitive_path_blocked"}
	}
	redacted := r.redactor.RedactAny(args).(map[string]any)
	if r.cfg.PayloadMode == PayloadMetadata {
		meta := make(map[string]any, len(redacted))
		for k, v := range redacted {
			switch val := v.(type) {
			case string:
				if k == "create_content" || k == "old_text" || k == "new_text" {
					meta[k+"_bytes"] = len(val)
					meta[k+"_sha256"] = sha256Hex([]byte(val))
				} else {
					meta[k] = truncateUTF8Bytes(val, 256)
				}
			case []any:
				if k == "edits" {
					meta["edits_count"] = len(val)
				} else if k == "batch_edits" && toolName == "edit_file" {
					meta["batch_edits_count"] = len(val)
					meta["batch_edits"] = summarizeBatchEditsMetadata(val)
				} else {
					meta[k] = val
				}
			default:
				meta[k] = val
			}
		}
		return meta
	}

	limit := maxArgStringPreview
	if r.cfg.PayloadMode == PayloadFull {
		limit = r.cfg.MaxPayloadBytes
	}
	out := make(map[string]any, len(redacted))
	for k, v := range redacted {
		if k == "edits" && toolName == "edit_file" {
			if rawEdits, ok := v.([]any); ok {
				out["edits"] = summarizeEditsList(rawEdits, limit)
				continue
			}
		}
		if k == "batch_edits" && toolName == "edit_file" {
			if rawBatch, ok := v.([]any); ok {
				out["batch_edits"] = summarizeBatchEditsList(rawBatch, limit)
				continue
			}
		}
		if s, ok := v.(string); ok && len(s) > limit {
			out[k] = truncateUTF8Bytes(s, limit)
			out[k+"_truncated"] = true
			out[k+"_bytes"] = len(s)
		} else {
			out[k] = v
		}
	}
	return out
}

func hasTruncatedArgFlag(args map[string]any) bool {
	for k, v := range args {
		if strings.HasSuffix(k, "_truncated") {
			if b, ok := v.(bool); ok && b {
				return true
			}
		}
		if items, ok := v.([]any); ok {
			for _, item := range items {
				if m, ok := item.(map[string]any); ok && hasTruncatedArgFlag(m) {
					return true
				}
			}
		}
	}
	return false
}

func summarizeEditsList(rawEdits []any, limit int) []any {
	summarized := make([]any, 0, len(rawEdits))
	for _, item := range rawEdits {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		oldS, _ := m["old_text"].(string)
		newS, _ := m["new_text"].(string)
		summarized = append(summarized, map[string]any{
			"old_bytes":   len(oldS),
			"new_bytes":   len(newS),
			"old_sha256":  sha256Hex([]byte(oldS)),
			"new_sha256":  sha256Hex([]byte(newS)),
			"old_preview": truncateUTF8Bytes(oldS, limit),
			"new_preview": truncateUTF8Bytes(newS, limit),
		})
	}
	return summarized
}

func summarizeBatchEditsMetadata(rawBatch []any) []any {
	summarized := make([]any, 0, len(rawBatch))
	for _, item := range rawBatch {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		entry := make(map[string]any, len(m))
		for k, v := range m {
			switch k {
			case "path", "rename_to":
				if val, ok := v.(string); ok {
					entry[k] = truncateUTF8Bytes(val, 256)
				}
			case "delete":
				if val, ok := v.(bool); ok {
					entry[k] = val
				}
			case "create_content", "old_text", "new_text":
				if val, ok := v.(string); ok {
					entry[k+"_bytes"] = len(val)
					entry[k+"_sha256"] = sha256Hex([]byte(val))
				}
			case "edits":
				if rawEdits, ok := v.([]any); ok {
					entry["edits_count"] = len(rawEdits)
				}
			}
		}
		summarized = append(summarized, entry)
	}
	return summarized
}

func summarizeBatchEditsList(rawBatch []any, limit int) []any {
	summarized := make([]any, 0, len(rawBatch))
	for _, item := range rawBatch {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		entry := make(map[string]any, len(m))
		for k, v := range m {
			if k == "edits" {
				if rawEdits, ok := v.([]any); ok {
					entry["edits"] = summarizeEditsList(rawEdits, limit)
					continue
				}
			}
			if s, ok := v.(string); ok {
				if k == "create_content" || k == "old_text" || k == "new_text" {
					entry[k+"_bytes"] = len(s)
					entry[k+"_sha256"] = sha256Hex([]byte(s))
					entry[k+"_preview"] = truncateUTF8Bytes(s, limit)
					continue
				}
				if len(s) > limit {
					entry[k] = truncateUTF8Bytes(s, limit)
					entry[k+"_truncated"] = true
					entry[k+"_bytes"] = len(s)
					continue
				}
			}
			entry[k] = v
		}
		summarized = append(summarized, entry)
	}
	return summarized
}

func (r *Recorder) captureResponsePreview(text string, sensitiveBlock bool) string {
	if r == nil || sensitiveBlock || r.cfg.PayloadMode == PayloadMetadata || text == "" {
		return ""
	}
	clean := r.redactor.RedactString(text)
	return truncateUTF8Bytes(clean, r.cfg.MaxPayloadBytes)
}

func (r *Recorder) enqueueEvent(stream writeStreamKind, sessionID, clientName, subject, wsID string, ts time.Time, payload any) {
	_ = r.enqueueEventChecked(stream, sessionID, clientName, subject, wsID, ts, payload)
}

func (r *Recorder) enqueueEventChecked(stream writeStreamKind, sessionID, clientName, subject, wsID string, ts time.Time, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal telemetry event: %w", err)
	}
	if len(raw) > maxJSONLLineBytes {
		r.dropped.Add(1)
		if r.cfg.Metrics != nil {
			r.cfg.Metrics.TelemetryDroppedTotal.Inc()
		}
		if r.cfg.Logger != nil {
			r.cfg.Logger.Warn("dropping oversized telemetry event exceeding JSONL line cap", "bytes", len(raw), "limit", maxJSONLLineBytes, "stream", streamLabel(stream))
		}
		return ErrEventTooLarge
	}

	r.mu.Lock()
	if stream == streamInteractions && sessionID != "" {
		r.appendSessionRingLocked(sessionID, clientName, subject, wsID, ts, raw)
	}
	enqueued := false
	if !r.closed && strings.TrimSpace(r.cfg.Dir) != "" {
		select {
		case r.ch <- writeEnvelope{ts: ts, data: raw, stream: stream}:
			enqueued = true
		default:
			r.dropped.Add(1)
			if r.cfg.Metrics != nil {
				r.cfg.Metrics.TelemetryDroppedTotal.Inc()
			}
		}
	} else if !r.closed {
		// In-memory-only mode (empty Dir) succeeds via ring buffer.
		enqueued = true
	}
	r.mu.Unlock()
	if !enqueued {
		return ErrQueueFull
	}
	return nil
}

func (r *Recorder) linkWorkspaceSessionLocked(wsID, sessionID string) {
	existing := r.wsSessions[wsID]
	for _, s := range existing {
		if s == sessionID {
			return
		}
	}
	existing = append(existing, sessionID)
	if len(existing) > maxSessionsPerWS {
		existing = existing[len(existing)-maxSessionsPerWS:]
	}
	r.wsSessions[wsID] = existing
	if len(r.wsSessions) > maxRuntimeWorkspaces {
		for k := range r.wsSessions {
			if k != wsID {
				delete(r.wsSessions, k)
				if len(r.wsSessions) <= maxRuntimeWorkspaces {
					break
				}
			}
		}
	}
}

func (r *Recorder) pruneSessionsLocked(now time.Time) {
	const idleCutoff = 24 * time.Hour
	if len(r.sessions) <= maxRuntimeSessions {
		return
	}
	for sid, st := range r.sessions {
		if now.Sub(st.lastActive) > idleCutoff {
			delete(r.sessions, sid)
		}
	}
	for len(r.sessions) > maxRuntimeSessions {
		var oldestID string
		var oldestTime time.Time
		for sid, st := range r.sessions {
			if oldestID == "" || st.lastActive.Before(oldestTime) {
				oldestID = sid
				oldestTime = st.lastActive
			}
		}
		if oldestID == "" {
			break
		}
		delete(r.sessions, oldestID)
	}
}

func (r *Recorder) storeTurnInRingLocked(turn LLMToolTurn) {
	if _, exists := r.turnsByID[turn.InteractionID]; !exists {
		r.turnOrder = append(r.turnOrder, turn.InteractionID)
	}
	r.turnsByID[turn.InteractionID] = turn
	for len(r.turnOrder) > maxStoredRingTurns {
		oldest := r.turnOrder[0]
		r.turnOrder = r.turnOrder[1:]
		delete(r.turnsByID, oldest)
	}
}

func (r *Recorder) appendSessionRingLocked(sessionID, clientName, subject, wsID string, ts time.Time, raw []byte) {
	c, ok := r.ringSessions[sessionID]
	if !ok {
		c = &sessionTimelineCache{
			sessionID:  sessionID,
			clientName: clientName,
			subject:    subject,
			startedAt:  ts,
			lastActive: ts,
			workspaces: make(map[string]struct{}),
		}
		r.ringSessions[sessionID] = c
		r.ringOrder = append(r.ringOrder, sessionID)
		for len(r.ringOrder) > r.cfg.RingSessions {
			oldest := r.ringOrder[0]
			r.ringOrder = r.ringOrder[1:]
			delete(r.ringSessions, oldest)
		}
	}
	if clientName != "" && c.clientName == "" {
		c.clientName = clientName
	}
	if subject != "" && c.subject == "" {
		c.subject = subject
	}
	if wsID != "" {
		c.workspaces[wsID] = struct{}{}
	}
	c.lastActive = ts
	cp := append(json.RawMessage(nil), raw...)
	c.events = append(c.events, cp)
	if len(c.events) > maxRingTurnsPerSession {
		c.events = c.events[len(c.events)-maxRingTurnsPerSession:]
	}
}

func (r *Recorder) writeLoop() {
	defer close(r.done)

	var (
		activeDay          string
		bytesSinceMaintain int64
		lastRotateGen      uint64
		openFiles          = make(map[string]*os.File)
		flushTicker        = time.NewTicker(250 * time.Millisecond)
		maintainTicker     = time.NewTicker(10 * time.Minute)
	)
	defer flushTicker.Stop()
	defer maintainTicker.Stop()

	closeAll := func() {
		for p, f := range openFiles {
			_ = f.Sync()
			_ = f.Close()
			delete(openFiles, p)
		}
	}

	writeOne := func(env writeEnvelope) {
		if strings.TrimSpace(r.cfg.Dir) == "" {
			return
		}
		rel := r.streamFileName(env.stream, env.ts)
		full := filepath.Join(r.cfg.Dir, rel)
		r.maintainMu.RLock()
		if gen := r.rotateGen.Load(); gen != lastRotateGen {
			closeAll()
			lastRotateGen = gen
		}
		f, ok := openFiles[full]
		if !ok {
			var err error
			f, err = os.OpenFile(full, os.O_CREATE|os.O_APPEND|os.O_WRONLY|flagNoFollow, 0o600)
			if err != nil {
				r.maintainMu.RUnlock()
				r.dropped.Add(1)
				if r.cfg.Metrics != nil {
					r.cfg.Metrics.TelemetryDroppedTotal.Inc()
				}
				return
			}
			openFiles[full] = f
		}

		line := append(env.data, '\n')
		if _, err := f.Write(line); err != nil {
			r.maintainMu.RUnlock()
			r.dropped.Add(1)
			if r.cfg.Metrics != nil {
				r.cfg.Metrics.TelemetryDroppedTotal.Inc()
			}
			return
		}
		r.maintainMu.RUnlock()
		r.written.Add(1)
		if r.cfg.Metrics != nil {
			r.cfg.Metrics.TelemetryWrittenTotal.Inc(streamLabel(env.stream))
		}
		bytesSinceMaintain += int64(len(line))

		day := env.ts.UTC().Format("2006-01-02")
		needsRoll := activeDay != "" && day != activeDay
		if !needsRoll && r.cfg.MaxBytes >= 4096 {
			threshold := r.cfg.MaxBytes / 4
			if threshold < 4<<10 {
				threshold = 4 << 10
			}
			if bytesSinceMaintain >= threshold {
				needsRoll = true
			}
		}
		if needsRoll {
			closeAll()
			r.triggerMaintainAsync()
			bytesSinceMaintain = 0
		}
		activeDay = day
	}

	drainQueue := func() bool {
		for {
			select {
			case env, ok := <-r.ch:
				if !ok {
					closeAll()
					return false
				}
				writeOne(env)
			default:
				return true
			}
		}
	}

	for {
		select {
		case env, ok := <-r.ch:
			if !ok {
				closeAll()
				return
			}
			writeOne(env)
		case <-flushTicker.C:
			for name, f := range openFiles {
				if err := f.Sync(); err != nil && r.cfg.Logger != nil {
					r.cfg.Logger.Warn("telemetry shard fsync failed", "shard", name, "error", err)
				}
			}
		case <-maintainTicker.C:
			closeAll()
			r.triggerMaintainAsync()
			bytesSinceMaintain = 0
		case <-r.maintainCh:
			closeAll()
			r.triggerMaintainAsync()
			bytesSinceMaintain = 0
		case ack := <-r.maintainSyncCh:
			open := drainQueue()
			closeAll()
			r.MaintainStorage()
			bytesSinceMaintain = 0
			close(ack)
			if !open {
				return
			}
		case ack := <-r.flushCh:
			if !drainQueue() {
				close(ack)
				return
			}
			for _, f := range openFiles {
				_ = f.Sync()
			}
			close(ack)
		}
	}
}

// RequestMaintain schedules asynchronous storage maintenance on the recorder writer loop
// so file rotation never races with open file handles.
func (r *Recorder) RequestMaintain() {
	if !r.Enabled() || strings.TrimSpace(r.cfg.Dir) == "" {
		return
	}
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed {
		<-r.done
		r.MaintainStorage()
		return
	}
	select {
	case r.maintainCh <- struct{}{}:
	default:
	}
}

// Maintain synchronously closes active handles, compacts closed streams, and enforces
// telemetry age/size limits inside the writer loop until ctx expires.
func (r *Recorder) Maintain(ctx context.Context) error {
	if !r.Enabled() || strings.TrimSpace(r.cfg.Dir) == "" {
		return nil
	}
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed {
		select {
		case <-r.done:
		case <-ctx.Done():
			return ctx.Err()
		}
		r.MaintainStorage()
		return nil
	}
	ack := make(chan struct{})
	select {
	case r.maintainSyncCh <- ack:
	case <-r.done:
		r.MaintainStorage()
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-ack:
		return nil
	case <-r.done:
		r.MaintainStorage()
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *Recorder) triggerMaintainAsync() {
	if !r.maintainRunning.CompareAndSwap(false, true) {
		return
	}
	r.maintainWG.Add(1)
	go func() {
		defer r.maintainWG.Done()
		defer r.maintainRunning.Store(false)
		r.MaintainStorage()
	}()
}

// MaintainStorage gzips closed prior-day interaction JSONL files and enforces age/size retention bounds.
func (r *Recorder) MaintainStorage() {
	if r == nil || strings.TrimSpace(r.cfg.Dir) == "" {
		return
	}
	r.gzipMu.Lock()
	defer r.gzipMu.Unlock()

	type compressCandidate struct {
		srcPath string
		dstPath string
		origMod time.Time
		isPart  bool
	}
	type compressResult struct {
		cand    compressCandidate
		tmpName string
		dstPath string
		err     error
	}

	nowUTC := r.cfg.Now().UTC()
	todayName := "interactions-" + nowUTC.Format("2006-01-02") + ".jsonl"
	monthOutcomes := "outcomes-" + nowUTC.Format("2006-01") + ".jsonl"
	monthFeedback := "feedback-" + nowUTC.Format("2006-01") + ".jsonl"
	isProtectedActiveFile := func(base string) bool {
		return base == todayName || base == monthOutcomes || base == monthFeedback
	}
	cutoff := nowUTC.AddDate(0, 0, -r.cfg.RetentionDays)

	var shardCap int64
	if r.cfg.MaxBytes >= 4096 {
		shardCap = r.cfg.MaxBytes / 4
		if shardCap > 256<<20 {
			shardCap = 256 << 20
		}
		if shardCap < 2<<10 {
			shardCap = 2 << 10
		}
	}

	// Phase 1: briefly hold maintainMu to snapshot candidates and rotate oversized or colliding shards.
	var candidates []compressCandidate
	rotatedPhase1 := false
	r.maintainMu.Lock()
	entries, err := os.ReadDir(r.cfg.Dir)
	if err != nil {
		r.maintainMu.Unlock()
		return
	}
	presentPaths := make(map[string]struct{}, len(entries))
	for idx, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		full := filepath.Join(r.cfg.Dir, name)
		presentPaths[full] = struct{}{}
		// gzipMu guarantees no concurrent MaintainStorage is writing temp gzips.
		if strings.HasPrefix(name, ".telemetry-gz-") {
			_ = os.Remove(full)
			continue
		}
		info, iErr := ent.Info()
		if iErr != nil {
			continue
		}
		isStreamJSONL := strings.HasSuffix(name, ".jsonl") &&
			(strings.HasPrefix(name, "interactions-") || strings.HasPrefix(name, "outcomes-") || strings.HasPrefix(name, "feedback-"))
		if isStreamJSONL && !isProtectedActiveFile(name) {
			if r.unremovableShards != nil {
				if _, stuck := r.unremovableShards[full]; stuck {
					if rmErr := os.Remove(full); rmErr == nil {
						delete(r.unremovableShards, full)
						rotatedPhase1 = true
					}
					continue
				}
			}
			_, gzStatErr := os.Stat(full + ".gz")
			if gzStatErr != nil && !errors.Is(gzStatErr, os.ErrNotExist) {
				if r.cfg.Logger != nil {
					r.cfg.Logger.Warn("failed to stat existing telemetry gzip shard", "path", full+".gz", "error", gzStatErr)
				}
				continue
			}
			// Files already rotated to -part- are never appended to by writeLoop; compress them in place
			// so repeated Phase 2 failures cannot nest -part- suffixes up to ENAMETOOLONG.
			if strings.Contains(name, "-part-") {
				if gzStatErr == nil {
					if r.cfg.Logger != nil {
						r.cfg.Logger.Warn("skipping already-compressed rotated telemetry shard", "path", full)
					}
					continue
				}
				candidates = append(candidates, compressCandidate{srcPath: full, dstPath: full + ".gz", origMod: info.ModTime(), isPart: true})
				continue
			}
			// Always rotate non-active shards out of the active write path in Phase 1 so late Phase 2 writes
			// never land on an inode that Phase 3 will remove.
			seq := r.partSeq.Add(1)
			partPath := fmt.Sprintf("%s-part-%d-%d-%d.jsonl", strings.TrimSuffix(full, ".jsonl"), nowUTC.UnixNano(), seq, idx)
			if rErr := os.Rename(full, partPath); rErr == nil {
				rotatedPhase1 = true
				dstPath := full + ".gz"
				isPart := false
				if gzStatErr == nil {
					dstPath = partPath + ".gz"
					isPart = true
				}
				candidates = append(candidates, compressCandidate{srcPath: partPath, dstPath: dstPath, origMod: info.ModTime(), isPart: isPart})
			} else if r.cfg.Logger != nil {
				r.cfg.Logger.Warn("failed to rotate telemetry jsonl shard", "path", full, "part_path", partPath, "error", rErr)
			}
		} else if shardCap > 0 && isProtectedActiveFile(name) && info.Size() > shardCap {
			seq := r.partSeq.Add(1)
			partPath := fmt.Sprintf("%s-part-%d-%d-%d.jsonl", strings.TrimSuffix(full, ".jsonl"), nowUTC.UnixNano(), seq, idx)
			if rErr := os.Rename(full, partPath); rErr == nil {
				rotatedPhase1 = true
				candidates = append(candidates, compressCandidate{srcPath: partPath, dstPath: partPath + ".gz", origMod: info.ModTime(), isPart: true})
			} else if r.cfg.Logger != nil {
				r.cfg.Logger.Warn("failed to rotate oversized telemetry jsonl shard", "path", full, "part_path", partPath, "error", rErr)
			}
		}
	}
	if len(r.unremovableShards) > 0 {
		for p := range r.unremovableShards {
			if _, ok := presentPaths[p]; !ok {
				delete(r.unremovableShards, p)
			}
		}
	}
	if rotatedPhase1 {
		r.rotateGen.Add(1)
	}
	r.maintainMu.Unlock()

	// Phase 2: compress outside maintainMu so readers and writeLoop never stall on gzip I/O.
	results := make([]compressResult, 0, len(candidates))
	for _, cand := range candidates {
		tmpName, _, gzErr := gzipToTemp(cand.srcPath)
		dstPath := cand.dstPath
		if dstPath == "" {
			dstPath = cand.srcPath + ".gz"
		}
		results = append(results, compressResult{cand: cand, tmpName: tmpName, dstPath: dstPath, err: gzErr})
	}

	// Phase 3: briefly hold maintainMu to swap gzips into place and enforce age/size retention.
	r.maintainMu.Lock()
	mutatedPhase3 := false
	defer func() {
		if mutatedPhase3 {
			r.rotateGen.Add(1)
		}
		r.maintainMu.Unlock()
	}()
	swappedAny := false
	for _, res := range results {
		if res.err != nil {
			if r.cfg.Logger != nil {
				if res.cand.isPart {
					r.cfg.Logger.Warn("failed to gzip rotated telemetry shard jsonl", "path", res.cand.srcPath, "error", res.err)
				} else {
					r.cfg.Logger.Warn("failed to gzip closed telemetry jsonl", "path", res.cand.srcPath, "error", res.err)
				}
			}
			continue
		}
		swapped, removeErr := commitGzipSwap(res.cand.srcPath, res.tmpName, res.dstPath, res.cand.origMod, r.cfg.Logger)
		if swapped {
			swappedAny = true
			mutatedPhase3 = true
			if removeErr != nil {
				if r.unremovableShards == nil {
					r.unremovableShards = make(map[string]struct{})
				}
				r.unremovableShards[res.cand.srcPath] = struct{}{}
			}
		}
	}
	if swappedAny {
		if sErr := atomicfile.SyncDir(r.cfg.Dir); sErr != nil && r.cfg.Logger != nil {
			r.cfg.Logger.Warn("failed to sync telemetry dir after gzip swap", "dir", r.cfg.Dir, "error", sErr)
		}
	}

	entries, err = os.ReadDir(r.cfg.Dir)
	if err != nil {
		return
	}
	type fileMeta struct {
		path    string
		modTime time.Time
		size    int64
	}
	var kept []fileMeta
	var totalSize int64
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasSuffix(name, ".jsonl") && !strings.HasSuffix(name, ".jsonl.gz") {
			continue
		}
		full := filepath.Join(r.cfg.Dir, name)
		info, iErr := ent.Info()
		if iErr != nil {
			continue
		}
		if info.ModTime().Before(cutoff) && !isProtectedActiveFile(name) {
			if os.Remove(full) == nil {
				delete(r.unremovableShards, full)
				mutatedPhase3 = true
				if r.cfg.Metrics != nil {
					r.cfg.Metrics.DiskQuotaEvictionsTotal.Inc("telemetry_expired")
				}
			}
			continue
		}
		kept = append(kept, fileMeta{
			path:    full,
			modTime: info.ModTime(),
			size:    info.Size(),
		})
		totalSize += info.Size()
	}

	if totalSize <= r.cfg.MaxBytes {
		return
	}
	sort.Slice(kept, func(i, j int) bool {
		return kept[i].modTime.Before(kept[j].modTime)
	})
	for _, fm := range kept {
		if totalSize <= r.cfg.MaxBytes {
			break
		}
		if isProtectedActiveFile(filepath.Base(fm.path)) {
			continue
		}
		if err := os.Remove(fm.path); err == nil {
			delete(r.unremovableShards, fm.path)
			mutatedPhase3 = true
			totalSize -= fm.size
			if r.cfg.Metrics != nil {
				r.cfg.Metrics.DiskQuotaEvictionsTotal.Inc("telemetry_quota")
			}
		}
	}
}

func (r *Recorder) streamFileName(stream writeStreamKind, ts time.Time) string {
	utc := ts.UTC()
	switch stream {
	case streamOutcomes:
		return "outcomes-" + utc.Format("2006-01") + ".jsonl"
	case streamFeedback:
		return "feedback-" + utc.Format("2006-01") + ".jsonl"
	default:
		return "interactions-" + utc.Format("2006-01-02") + ".jsonl"
	}
}

func streamLabel(stream writeStreamKind) string {
	switch stream {
	case streamOutcomes:
		return "outcome"
	case streamFeedback:
		return "feedback"
	default:
		return "interaction"
	}
}

func openRegularNoFollow(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|flagNoFollow|flagNonBlock, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("telemetry path is not a regular file: %s", path)
	}
	return f, nil
}

func gzipToTemp(srcPath string) (string, string, error) {
	dstPath := srcPath + ".gz"
	in, err := openRegularNoFollow(srcPath)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = in.Close() }()

	tmp, err := os.CreateTemp(filepath.Dir(srcPath), ".telemetry-gz-*")
	if err != nil {
		return "", "", err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	gz := gzip.NewWriter(tmp)
	if _, err := io.Copy(gz, in); err != nil {
		_ = gz.Close()
		_ = tmp.Close()
		return "", "", err
	}
	if err := gz.Close(); err != nil {
		_ = tmp.Close()
		return "", "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", "", err
	}
	if err := tmp.Close(); err != nil {
		return "", "", err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return "", "", err
	}
	cleanup = false
	return tmpName, dstPath, nil
}

func commitGzipSwap(srcPath, tmpName, dstPath string, origMod time.Time, logger *slog.Logger) (bool, error) {
	if err := os.Rename(tmpName, dstPath); err != nil {
		_ = os.Remove(tmpName)
		if logger != nil {
			logger.Warn("failed to commit telemetry gzip rename", "src", srcPath, "dst", dstPath, "error", err)
		}
		return false, err
	}
	if err := os.Chtimes(dstPath, origMod, origMod); err != nil && logger != nil {
		logger.Warn("failed to preserve telemetry gzip mtime", "path", dstPath, "error", err)
	}
	rmErr := os.Remove(srcPath)
	if rmErr != nil && logger != nil {
		logger.Warn("failed to remove original telemetry jsonl after gzip", "path", srcPath, "error", rmErr)
	}
	return true, rmErr
}

const (
	maxShardUncompressedBytes   int64 = 128 << 20 // 128 MiB per shard
	maxDatasetUncompressedBytes int64 = 512 << 20 // 512 MiB per query
)

var errShardTooLarge = errors.New("telemetry shard uncompressed size exceeds limit")

type countingReader struct {
	r   io.Reader
	n   int64
	max int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.max > 0 && c.n >= c.max {
		var probe [1]byte
		n, err := c.r.Read(probe[:])
		if n > 0 {
			return 0, errShardTooLarge
		}
		return 0, err
	}
	if c.max > 0 {
		rem := c.max - c.n
		if int64(len(p)) > rem {
			p = p[:rem]
		}
	}
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func readJSONLLinesLimited(path string, maxBytes int64, fn func([]byte)) (int64, error) {
	f, err := openRegularNoFollow(path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()

	var reader io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, gzErr := gzip.NewReader(f)
		if gzErr != nil {
			return 0, gzErr
		}
		defer func() { _ = gz.Close() }()
		reader = gz
	}
	cr := &countingReader{r: reader, max: maxBytes}
	scanner := bufio.NewScanner(cr)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		cp := make([]byte, len(line))
		copy(cp, line)
		fn(cp)
	}
	return cr.n, scanner.Err()
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func firstLine(s string) string {
	trimmed := strings.TrimSpace(s)
	if idx := strings.IndexByte(trimmed, '\n'); idx >= 0 {
		return strings.TrimSpace(trimmed[:idx])
	}
	return trimmed
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || s == "" {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	raw := []byte(s[:maxBytes])
	for len(raw) > 0 && !utf8.Valid(raw) {
		raw = raw[:len(raw)-1]
	}
	return string(raw)
}
