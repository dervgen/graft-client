package telemetry

import "time"

// PayloadMode controls how much tool argument and response text is persisted in telemetry.
type PayloadMode string

const (
	PayloadMetadata PayloadMode = "metadata"
	PayloadPreview  PayloadMode = "preview"
	PayloadFull     PayloadMode = "full"

	DefaultPreviewBytes = 8 * 1024
	DefaultFullBytes    = 64 * 1024
	HardMaxPayloadBytes = 64 * 1024
	SchemaVersion       = 1
)

// ParsePayloadMode validates and normalizes raw into a PayloadMode.
func ParsePayloadMode(raw string) (PayloadMode, error) {
	switch PayloadMode(raw) {
	case "", PayloadPreview:
		return PayloadPreview, nil
	case PayloadMetadata:
		return PayloadMetadata, nil
	case PayloadFull:
		return PayloadFull, nil
	default:
		return "", errInvalidPayloadMode(raw)
	}
}

type invalidPayloadModeError string

func (e invalidPayloadModeError) Error() string {
	return "invalid telemetry payload mode " + string(e) + ": expected metadata, preview, or full"
}

func errInvalidPayloadMode(raw string) error {
	return invalidPayloadModeError(raw)
}

// Event types recorded in telemetry JSONL streams.
const (
	EventSessionStart     = "session_start"
	EventSessionEnd       = "session_end"
	EventSessionEvicted   = "session_evicted"
	EventMCPRPC           = "mcp_rpc"
	EventLLMToolTurn      = "llm_tool_turn"
	EventWorkspaceOutcome = "workspace_outcome"
	EventFeedback         = "feedback"
)

// SessionEvent records MCP session lifecycle transitions and aggregate session metrics.
type SessionEvent struct {
	TS                   time.Time `json:"ts"`
	EventType            string    `json:"event_type"`
	TraceID              string    `json:"trace_id,omitempty"`
	SessionID            string    `json:"session_id"`
	PrincipalSubject     string    `json:"principal_subject,omitempty"`
	ClientName           string    `json:"client_name,omitempty"`
	ClientVersion        string    `json:"client_version,omitempty"`
	ProtocolVersion      string    `json:"protocol_version,omitempty"`
	UserAgent            string    `json:"user_agent,omitempty"`
	EffectiveMaxMode     string    `json:"effective_max_mode,omitempty"`
	CloseReason          string    `json:"close_reason,omitempty"`
	WorkspacesTouched    []string  `json:"workspaces_touched,omitempty"`
	DurationMS           int64     `json:"duration_ms,omitempty"`
	SchemaVersion        int       `json:"schema_version"`
	ToolsAdvertisedCount int       `json:"tools_advertised_count,omitempty"`
	TotalTurns           int       `json:"total_turns,omitempty"`
	ToolErrorsTotal      int       `json:"tool_errors_total,omitempty"`
}

// MCPRPCEvent records non-tool MCP JSON-RPC calls (initialize, tools/list, prompts/*, protocol errors).
type MCPRPCEvent struct {
	TS            time.Time         `json:"ts"`
	PromptArgs    map[string]string `json:"prompt_args,omitempty"`
	EventType     string            `json:"event_type"`
	TraceID       string            `json:"trace_id,omitempty"`
	SpanID        string            `json:"span_id,omitempty"`
	SessionID     string            `json:"session_id,omitempty"`
	RPCID         string            `json:"rpc_id,omitempty"`
	Method        string            `json:"method"`
	PromptName    string            `json:"prompt_name,omitempty"`
	Status        string            `json:"status"`
	ErrorMessage  string            `json:"error_message,omitempty"`
	DurationMS    int64             `json:"duration_ms"`
	SchemaVersion int               `json:"schema_version"`
	SessionSeq    int               `json:"session_seq,omitempty"`
	RPCErrorCode  int               `json:"rpc_error_code,omitempty"`
	ResponseBytes int               `json:"response_bytes,omitempty"`
}

// WorkspaceSnapshot captures the target workspace metadata at the moment of a tool call.
type WorkspaceSnapshot struct {
	ID            string `json:"id,omitempty"`
	Repo          string `json:"repo,omitempty"`
	Branch        string `json:"branch,omitempty"`
	BaseSHA       string `json:"base_sha,omitempty"`
	Mode          string `json:"mode,omitempty"`
	EffectiveMode string `json:"effective_mode,omitempty"`
}

// ToolCallMeta captures sanitized tool invocation metadata.
type ToolCallMeta struct {
	Args       map[string]any `json:"args,omitempty"`
	Name       string         `json:"name"`
	Action     string         `json:"action,omitempty"`
	ArgsSHA256 string         `json:"args_sha256,omitempty"`
	ArgsBytes  int            `json:"args_bytes"`
}

// ExecutionMeta captures execution timing, engine choice, and normalized error classification.
type ExecutionMeta struct {
	Outcome      string `json:"outcome"`
	ErrorCode    string `json:"error_code"`
	ErrorSummary string `json:"error_summary,omitempty"`
	Engine       string `json:"engine,omitempty"`
	TaskID       string `json:"task_id,omitempty"`
	TaskStatus   string `json:"task_status,omitempty"`
	DurationMS   int64  `json:"duration_ms"`
	QueueWaitMS  int64  `json:"queue_wait_ms"`
	ExitCode     int    `json:"exit_code,omitempty"`
	IsError      bool   `json:"is_error"`
	Detached     bool   `json:"detached,omitempty"`
}

// TurnSignals captures behavioral and efficiency signals derived from tool responses and session history.
type TurnSignals struct {
	ResponseSHA256       string `json:"response_sha256,omitempty"`
	FollowsErrorIxID     string `json:"follows_error_ix_id,omitempty"`
	TotalBytes           int64  `json:"total_bytes,omitempty"`
	TotalLines           int    `json:"total_lines,omitempty"`
	ResponseBytes        int    `json:"response_bytes"`
	Truncated            bool   `json:"truncated"`
	Paginated            bool   `json:"paginated"`
	HasMore              bool   `json:"has_more,omitempty"`
	ArgsPreviewTruncated bool   `json:"args_preview_truncated,omitempty"`
	RepeatedPrevCall     bool   `json:"repeated_prev_call"`
	UntrustedWorkspace   bool   `json:"untrusted_workspace,omitempty"`
}

// PayloadCapture stores policy-controlled sanitized response previews.
type PayloadCapture struct {
	Mode            PayloadMode `json:"mode"`
	ResponsePreview string      `json:"response_preview,omitempty"`
}

// LLMToolTurn records a single MCP tools/call interaction between an LLM client and graft.
type LLMToolTurn struct {
	TS               time.Time         `json:"ts"`
	Workspace        WorkspaceSnapshot `json:"workspace"`
	Tool             ToolCallMeta      `json:"tool"`
	Execution        ExecutionMeta     `json:"execution"`
	Signals          TurnSignals       `json:"signals"`
	Payload          PayloadCapture    `json:"payload"`
	EventType        string            `json:"event_type"`
	InteractionID    string            `json:"interaction_id"`
	TraceID          string            `json:"trace_id,omitempty"`
	SpanID           string            `json:"span_id,omitempty"`
	SessionID        string            `json:"session_id,omitempty"`
	RPCID            string            `json:"rpc_id,omitempty"`
	PrincipalSubject string            `json:"principal_subject,omitempty"`
	ClientName       string            `json:"client_name,omitempty"`
	SchemaVersion    int               `json:"schema_version"`
	SessionSeq       int               `json:"session_seq"`
}

// WorkspaceOutcomeEvent links workspace delivery/cleanup events back to the MCP sessions that touched it.
type WorkspaceOutcomeEvent struct {
	TS               time.Time `json:"ts"`
	EventType        string    `json:"event_type"`
	TraceID          string    `json:"trace_id,omitempty"`
	WorkspaceID      string    `json:"workspace_id"`
	Repo             string    `json:"repo,omitempty"`
	Branch           string    `json:"branch,omitempty"`
	BaseSHA          string    `json:"base_sha,omitempty"`
	OutcomeAction    string    `json:"outcome_action"`
	SessionIDs       []string  `json:"session_ids,omitempty"`
	SchemaVersion    int       `json:"schema_version"`
	DiffFilesChanged int       `json:"diff_files_changed,omitempty"`
	DiffInsertions   int       `json:"diff_insertions,omitempty"`
	DiffDeletions    int       `json:"diff_deletions,omitempty"`
	PRNumber         int       `json:"pr_number,omitempty"`
}

// FeedbackEvent records explicit human or automated evaluation labels for continuous improvement.
type FeedbackEvent struct {
	TS            time.Time `json:"ts"`
	EventType     string    `json:"event_type"`
	FeedbackID    string    `json:"feedback_id"`
	TargetType    string    `json:"target_type"`
	TargetID      string    `json:"target_id"`
	Rating        string    `json:"rating"`
	Comment       string    `json:"comment,omitempty"`
	Reviewer      string    `json:"reviewer,omitempty"`
	Tags          []string  `json:"tags,omitempty"`
	SchemaVersion int       `json:"schema_version"`
}
