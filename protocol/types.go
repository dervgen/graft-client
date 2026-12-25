// Package protocol defines the shared, zero-dependency wire contract between
// graft-console (control plane), graft-agent (local cross-platform executor),
// and graft-web-plugin (Chrome Side Panel permission & live monitor extension).
package protocol

import (
	_ "embed"
	"encoding/json"
	"sync"
	"time"
)

//go:embed tools.json
var embeddedToolsJSON []byte

var (
	idempotentToolsOnce sync.Once
	idempotentToolsSet  map[string]bool
)

const (
	// ProtocolVersion identifies the v1 Console <-> Agent <-> Plugin wire schema.
	ProtocolVersion = "2026-12-21"
	// HeaderCapVer negotiates fine-grained monotonic protocol capabilities (absent header = 1).
	HeaderCapVer = "X-Graft-Cap-Ver"
	// CapVerCurrent is the highest capability version implemented by this build.
	// CapVer 4 is reserved for optional policy_sig_v1 (RFC-0016 §3); CapVer 5 adds remote config & E2E secret intake;
	// CapVer 6 adds RFC-0019 dependency health, incident sync, diagnostic probes, and supervised workers.
	CapVerCurrent = 6

	// AgentTokenPrefix prefixes per-agent device tokens issued by graft-console.
	AgentTokenPrefix = "gagt1_"
	// PluginTokenPrefix prefixes per-plugin device tokens issued by graft-console.
	PluginTokenPrefix = "gplg1_"
	// AuthKeyPrefix prefixes headless pre-auth registration keys issued by graft-console.
	AuthKeyPrefix = "gkey1_"

	// DeviceCodeExpiresInSeconds bounds pending RFC 8628-style pairing requests.
	DeviceCodeExpiresInSeconds = 600
	// DevicePollIntervalSeconds advises pairing clients how often to poll.
	DevicePollIntervalSeconds = 5

	// DefaultAgentTokenTTL is the default lifetime for newly issued device tokens (180d).
	DefaultAgentTokenTTL = 180 * 24 * time.Hour
	// DefaultPrevTokenGrace keeps the prior token valid briefly during rotation (24h).
	DefaultPrevTokenGrace = 24 * time.Hour
	// DefaultEphemeralOfflineGC is the default offline grace window before GC revokes ephemeral agents.
	DefaultEphemeralOfflineGC = 30 * time.Minute
	// MinEphemeralOfflineGC bounds the shortest allowed ephemeral offline GC interval.
	MinEphemeralOfflineGC = 5 * time.Minute
	// MaxEphemeralOfflineGC bounds the longest allowed ephemeral offline GC interval.
	MaxEphemeralOfflineGC = 24 * time.Hour
	// DefaultRotateBeforeWindow recommends rotation when remaining token lifetime falls below 14 days.
	DefaultRotateBeforeWindow = 14 * 24 * time.Hour

	// DefaultHeartbeatInterval is the expected cadence for agent heartbeats.
	DefaultHeartbeatInterval = 20 * time.Second
	// HeartbeatOfflineTimeout marks an agent offline when no heartbeat/stream activity arrives.
	HeartbeatOfflineTimeout = 60 * time.Second
	// DefaultCallAckTimeout bounds how long graft-console waits for an agent ack before E_AGENT_UNREACHABLE.
	DefaultCallAckTimeout = 5 * time.Second
	// DefaultChunkFlushInterval throttles streaming stdout/stderr chunk uploads from agents.
	DefaultChunkFlushInterval = 250 * time.Millisecond

	// MaxChunkBytes bounds a single streamed stdout/stderr chunk payload (16 KiB).
	MaxChunkBytes = 16 * 1024
	// MaxTotalStreamBytes bounds buffered live preview bytes retained per call on graft-console (64 KiB).
	MaxTotalStreamBytes = 64 * 1024
	// MaxResultTextBytes bounds the final text body returned by an agent for one MCP call (64 KiB).
	MaxResultTextBytes = 64 * 1024
	// MaxImageBytes bounds base64-encoded image payload bytes returned for multimodal tools (2 MiB raw ~ 2.8 MiB b64).
	MaxImageBytes = 3 * 1024 * 1024
	// MaxImagesPerResult bounds images attached to a single CallResult.
	MaxImagesPerResult = 4
	// MaxSSELineBytes bounds a single SSE frame line parsed by SSEReader (256 KiB).
	MaxSSELineBytes = 256 * 1024
	// MaxPolicyRules bounds allow/deny command rules persisted per user policy.
	MaxPolicyRules = 128
	// MaxProjectsPerAgent bounds project summaries advertised in an agent heartbeat.
	MaxProjectsPerAgent = 128
	// MaxWorkspacesPerAgent bounds workspace briefs advertised in an agent heartbeat.
	MaxWorkspacesPerAgent = 256

	// RTCDataChannelLabel names the ordered DTLS/SCTP DataChannel for direct task viewing.
	RTCDataChannelLabel = "graft-tasks-v1"
	// MaxRTCSDPBytes bounds relayed SDP offer/answer payloads (64 KiB).
	MaxRTCSDPBytes = 64 * 1024
	// MaxRTCCandidateBytes bounds a single relayed trickle ICE candidate string (4 KiB).
	MaxRTCCandidateBytes = 4 * 1024
	// MaxRTCDataMessageBytes bounds a single JSON frame transmitted on the DataChannel (48 KiB).
	MaxRTCDataMessageBytes = 48 * 1024
	// MaxRTCSessionsPerUser bounds concurrent WebRTC signaling sessions per user.
	MaxRTCSessionsPerUser = 8
	// MaxRTCSessionsPerAgent bounds concurrent WebRTC viewer sessions per agent.
	MaxRTCSessionsPerAgent = 4
	// RTCSignalTimeout bounds how long an unestablished signaling session stays alive.
	RTCSignalTimeout = 2 * time.Minute
	// RTCSessionMaxTTL bounds the maximum lifetime of a single signaling relay session.
	RTCSessionMaxTTL = 60 * time.Minute
)

// Plugin scopes granted to gplg1_* device tokens.
const (
	ScopePluginRead    = "plugin:read"
	ScopePluginControl = "plugin:control"
	ScopePluginPolicy  = "plugin:policy"
)

// AgentStatus reflects online reachability of a registered graft-agent.
type AgentStatus string

const (
	AgentStatusOnline  AgentStatus = "online"
	AgentStatusOffline AgentStatus = "offline"
	AgentStatusRevoked AgentStatus = "revoked"
)

// SandboxTier advertises the real OS containment enforced by a graft-agent instance.
// The control plane and plugin use this to dynamically escalate run_command risk tiers.
type SandboxTier string

const (
	SandboxLinuxBwrap           SandboxTier = "linux_bwrap"
	SandboxWindowsWSL2Bwrap     SandboxTier = "windows_wsl2_bwrap"
	SandboxMacOSSeatbelt        SandboxTier = "macos_seatbelt"
	SandboxWindowsAppContainer  SandboxTier = "windows_appcontainer_job"
	SandboxWindowsJobRestricted SandboxTier = "windows_job_restricted"
	SandboxUnsandboxedTrusted   SandboxTier = "unsandboxed_trusted"
)

// Valid reports whether t is a recognized SandboxTier.
func (t SandboxTier) Valid() bool {
	switch t {
	case SandboxLinuxBwrap,
		SandboxWindowsWSL2Bwrap,
		SandboxMacOSSeatbelt,
		SandboxWindowsAppContainer,
		SandboxWindowsJobRestricted,
		SandboxUnsandboxedTrusted:
		return true
	default:
		return false
	}
}

// IsStrongIsolation reports whether t provides kernel-enforced filesystem and network isolation.
func (t SandboxTier) IsStrongIsolation() bool {
	return t == SandboxLinuxBwrap || t == SandboxWindowsWSL2Bwrap
}

// DefaultRunCommandTier returns the conservative plugin risk tier ("A", "B", or "C")
// for run_command executing on an agent with sandbox tier t.
func (t SandboxTier) DefaultRunCommandTier() string {
	switch t {
	case SandboxLinuxBwrap, SandboxWindowsWSL2Bwrap:
		return "A"
	case SandboxMacOSSeatbelt, SandboxWindowsAppContainer, SandboxWindowsJobRestricted:
		return "B"
	default:
		return "C"
	}
}

// ErrorCode defines wire-level error codes introduced for Console <-> Agent <-> Plugin routing.
type ErrorCode string

const (
	ErrCodeAgentOffline         ErrorCode = "E_AGENT_OFFLINE"
	ErrCodeAgentUnreachable     ErrorCode = "E_AGENT_UNREACHABLE"
	ErrCodeAgentAmbiguous       ErrorCode = "E_AGENT_AMBIGUOUS"
	ErrCodeAgentDisconnected    ErrorCode = "E_AGENT_DISCONNECTED"
	ErrCodeAgentDenied          ErrorCode = "E_AGENT_DENIED"
	ErrCodeApprovalDenied       ErrorCode = "E_APPROVAL_DENIED"
	ErrCodeApprovalPending      ErrorCode = "E_APPROVAL_PENDING"
	ErrCodeApprovalTimeout      ErrorCode = "E_APPROVAL_TIMEOUT"
	ErrCodeSandboxTierBlocked   ErrorCode = "E_SANDBOX_TIER_BLOCKED"
	ErrCodeKilled               ErrorCode = "E_KILLED"
	ErrCodePlanQuotaExceeded    ErrorCode = "E_PLAN_QUOTA_EXCEEDED"
	ErrCodeSessionQuotaExceeded ErrorCode = "E_SESSION_QUOTA_EXCEEDED"
)

// SSE event names emitted by graft-console to graft-agent and graft-web-plugin.
const (
	EventHello            = "hello"
	EventPing             = "ping"
	EventToolCall         = "tool_call"
	EventCallCancel       = "call_cancel"
	EventTaskKill         = "task_kill"
	EventPolicySync       = "policy_sync"
	EventConfigSync       = "config_sync"
	EventSecretSealedPush = "secret_sealed_push"
	EventControlAction    = "control_action"
	EventAgentStatus      = "agent_status"
	EventCallStarted      = "call_started"
	EventCallChunk        = "call_chunk"
	EventCallFinished     = "call_finished"
	EventApprovalRequest  = "approval_request"
	EventApprovalDecided  = "approval_decided"
	EventPolicyUpdated    = "policy_updated"
	EventRTCSignal        = "rtc_signal"
	EventDiagProbe        = "diag_probe"
)

// AgentCapabilities mirrors the positive-polarity capability ceiling declared by an agent.
type AgentCapabilities struct {
	AllowFork             bool `json:"allow_fork"`
	AllowGitHub           bool `json:"allow_github"`
	AllowGitHubRead       bool `json:"allow_github_read"`
	AllowGitHubWrite      bool `json:"allow_github_write"`
	AllowGitLab           bool `json:"allow_gitlab,omitempty"`
	AllowGitLabRead       bool `json:"allow_gitlab_read,omitempty"`
	AllowGitLabWrite      bool `json:"allow_gitlab_write,omitempty"`
	AllowInitEnv          bool `json:"allow_initenv"`
	AllowSSH              bool `json:"allow_ssh"`
	AllowColab            bool `json:"allow_colab"`
	AllowFleet            bool `json:"allow_fleet"`
	AllowRemoteConfig     bool `json:"allow_remote_config,omitempty"`
	AllowLegacyRunCommand bool `json:"allow_legacy_run_command,omitempty"`
}

// ProjectSummary describes a registered local repository exposed by alias (never host path).
type ProjectSummary struct {
	Alias       string `json:"alias"`
	DefaultMode string `json:"default_mode"`
	DirectMount bool   `json:"direct_mount,omitempty"`
}

// WorkspaceBrief carries non-sensitive metadata for routing and UI display.
type WorkspaceBrief struct {
	ID          string `json:"id"`
	Repo        string `json:"repo,omitempty"`
	Branch      string `json:"branch,omitempty"`
	Mode        string `json:"mode"`
	Kind        string `json:"kind"`
	Immutable   bool   `json:"immutable,omitempty"`
	DirectMount bool   `json:"direct_mount,omitempty"`
}

// HelloEvent is emitted immediately upon SSE connection for cap_ver >= 2 clients.
type HelloEvent struct {
	BootEpoch               string         `json:"boot_epoch"`
	PingIntervalMS          int64          `json:"ping_interval_ms"`
	ServerTime              time.Time      `json:"server_time"`
	ServerVersion           string         `json:"server_version,omitempty"`
	MinAgentVersion         string         `json:"min_agent_version,omitempty"`
	RecommendedAgentVersion string         `json:"recommended_agent_version,omitempty"`
	PolicyRevision          int64          `json:"policy_revision,omitempty"`
	TokenExpiresAt          time.Time      `json:"token_expires_at,omitzero"`
	ServerCaps              map[string]any `json:"server_caps,omitempty"`
}

// HardwareSummary describes non-sensitive host hardware characteristics reported by graft-agent.
type HardwareSummary struct {
	CPUCores  int    `json:"cpu_cores,omitempty"`
	MemoryGB  int    `json:"memory_gb,omitempty"`
	GPU       bool   `json:"gpu,omitempty"`
	GPUVendor string `json:"gpu_vendor,omitempty"`
	GPUModel  string `json:"gpu_model,omitempty"`
	VRAMMB    int    `json:"vram_mb,omitempty"`
}

// AgentSummary is the public per-user summary of a connected or offline graft-agent.
type AgentSummary struct {
	ID                   string                      `json:"id"`
	Name                 string                      `json:"name"`
	UserID               string                      `json:"user_id"`
	OS                   string                      `json:"os"`
	Arch                 string                      `json:"arch"`
	Version              string                      `json:"version"`
	Status               AgentStatus                 `json:"status"`
	SandboxTier          SandboxTier                 `json:"sandbox_tier"`
	MaxMode              string                      `json:"max_mode"`
	Capabilities         AgentCapabilities           `json:"capabilities"`
	AllowedCommands      []string                    `json:"allowed_commands,omitempty"`
	CommandProfiles      []string                    `json:"command_profiles,omitempty"`
	Plugins              []string                    `json:"plugins,omitempty"`
	PluginTools          []PluginToolSummary         `json:"plugin_tools,omitempty"`
	Projects             []ProjectSummary            `json:"projects,omitempty"`
	Workspaces           []WorkspaceBrief            `json:"workspaces,omitempty"`
	Labels               []string                    `json:"labels,omitempty"`
	NodeLabels           map[string]string           `json:"node_labels,omitempty"`
	HardwareSummary      *HardwareSummary            `json:"hardware_summary,omitempty"`
	ActiveCalls          int                         `json:"active_calls"`
	RunningTasks         int                         `json:"running_tasks"`
	FreeDiskBytes        uint64                      `json:"free_disk_bytes,omitempty"`
	RTTMillis            int64                       `json:"rtt_ms,omitempty"`
	ClockSkewMS          int64                       `json:"clock_skew_ms,omitempty"`
	CapVer               int                         `json:"cap_ver,omitempty"`
	CapabilitiesExt      []string                    `json:"capabilities_ext,omitempty"`
	HealthCodes          []string                    `json:"health_codes,omitempty"`
	RunState             AgentRunState               `json:"run_state,omitempty"`
	LastDisconnectReason string                      `json:"last_disconnect_reason,omitempty"`
	LastOfflineAt        time.Time                   `json:"last_offline_at,omitzero"`
	LastBeaconAt         time.Time                   `json:"last_beacon_at,omitzero"`
	HealthSnapshot       []HealthSnapshotItem        `json:"health_snapshot,omitempty"`
	Dependencies         map[string]DependencyHealth `json:"dependencies,omitempty"`
	WorkerStatus         *WorkerStatus               `json:"worker_status,omitempty"`
	DegradedCapabilities []string                    `json:"degraded_capabilities,omitempty"`
	SealingPubkey        string                      `json:"sealing_pubkey,omitempty"`
	DesiredConfigRev     int64                       `json:"desired_config_rev,omitempty"`
	AppliedConfigRev     int64                       `json:"applied_config_rev,omitempty"`
	ExpiresAt            time.Time                   `json:"expires_at,omitzero"`
	Ephemeral            bool                        `json:"ephemeral,omitempty"`
	Tags                 []string                    `json:"tags,omitempty"`
	ApprovalStatus       string                      `json:"approval_status,omitempty"`
	LastHeartbeatAt      time.Time                   `json:"last_heartbeat_at,omitzero"`
	ConnectedSince       time.Time                   `json:"connected_since,omitzero"`
	CreatedAt            time.Time                   `json:"created_at,omitzero"`
}

// DeviceCodeRequest initiates pairing for either graft-agent or graft-web-plugin.
type DeviceCodeRequest struct {
	Name            string            `json:"name"`
	OS              string            `json:"os,omitempty"`
	Arch            string            `json:"arch,omitempty"`
	Version         string            `json:"version,omitempty"`
	SandboxTier     SandboxTier       `json:"sandbox_tier,omitempty"`
	MaxMode         string            `json:"max_mode,omitempty"`
	Capabilities    AgentCapabilities `json:"capabilities,omitempty"`
	RequestedScopes []string          `json:"requested_scopes,omitempty"`
	Labels          []string          `json:"labels,omitempty"`
	NodeLabels      map[string]string `json:"node_labels,omitempty"`
	HardwareSummary *HardwareSummary  `json:"hardware_summary,omitempty"`
	CapVer          int               `json:"cap_ver,omitempty"`
	CapabilitiesExt []string          `json:"capabilities_ext,omitempty"`
}

// DeviceCodeResponse returns the RFC 8628-style pairing prompt metadata.
type DeviceCodeResponse struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

// DeviceTokenRequest polls completion of a pending device pairing code.
type DeviceTokenRequest struct {
	DeviceCode string `json:"device_code"`
}

// DeviceTokenResponse returns the issued device credential once approved.
type DeviceTokenResponse struct {
	Token     string    `json:"token"`
	TokenType string    `json:"token_type"`
	DeviceID  string    `json:"device_id"`
	UserID    string    `json:"user_id"`
	MaxMode   string    `json:"max_mode,omitempty"`
	Scopes    []string  `json:"scopes,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// AgentHeartbeatRequest reports live state from graft-agent to graft-console.
type AgentHeartbeatRequest struct {
	Name                string                      `json:"name,omitempty"`
	Version             string                      `json:"version,omitempty"`
	SandboxTier         SandboxTier                 `json:"sandbox_tier,omitempty"`
	MaxMode             string                      `json:"max_mode,omitempty"`
	Capabilities        AgentCapabilities           `json:"capabilities"`
	AllowedCommands     []string                    `json:"allowed_commands,omitempty"`
	CommandProfiles     []string                    `json:"command_profiles,omitempty"`
	Plugins             []string                    `json:"plugins,omitempty"`
	PluginTools         []PluginToolSummary         `json:"plugin_tools,omitempty"`
	Projects            []ProjectSummary            `json:"projects,omitempty"`
	Workspaces          []WorkspaceBrief            `json:"workspaces,omitempty"`
	Labels              []string                    `json:"labels,omitempty"`
	NodeLabels          map[string]string           `json:"node_labels,omitempty"`
	HardwareSummary     *HardwareSummary            `json:"hardware_summary,omitempty"`
	InFlightCallIDs     []string                    `json:"in_flight_call_ids,omitempty"`
	RunningTaskIDs      []string                    `json:"running_task_ids,omitempty"`
	FreeDiskBytes       uint64                      `json:"free_disk_bytes,omitempty"`
	RTTMillis           int64                       `json:"rtt_ms,omitempty"`
	ClockSkewMS         int64                       `json:"clock_skew_ms,omitempty"`
	CapVer              int                         `json:"cap_ver,omitempty"`
	CapabilitiesExt     []string                    `json:"capabilities_ext,omitempty"`
	HealthCodes         []string                    `json:"health_codes,omitempty"`
	BeaconMode          bool                        `json:"beacon_mode,omitempty"`
	RunState            AgentRunState               `json:"run_state,omitempty"`
	HealthSnapshot      []HealthSnapshotItem        `json:"health_snapshot,omitempty"`
	Dependencies        map[string]DependencyHealth `json:"dependencies,omitempty"`
	WorkerStatus        *WorkerStatus               `json:"worker_status,omitempty"`
	RecentIncidents     []AgentIncident             `json:"recent_incidents,omitempty"`
	LocalPolicyRevision int64                       `json:"local_policy_revision,omitempty"`
	SealingPubkey       string                      `json:"sealing_pubkey,omitempty"`
	AppliedConfigRev    int64                       `json:"applied_config_rev,omitempty"`
	ConfigSnapshotJSON  string                      `json:"config_snapshot_json,omitempty"`
}

// AgentHeartbeatResponse acknowledges a heartbeat and advertises current policy revision.
type AgentHeartbeatResponse struct {
	OK                     bool           `json:"ok"`
	ServerTime             time.Time      `json:"server_time"`
	PolicyRevision         int64          `json:"policy_revision,omitempty"`
	DesiredConfigRev       int64          `json:"desired_config_rev,omitempty"`
	RotateTokenRecommended bool           `json:"rotate_token_recommended,omitempty"`
	TokenExpiresAt         time.Time      `json:"token_expires_at,omitzero"`
	ApprovalStatus         string         `json:"approval_status,omitempty"`
	AckedIncidentIDs       []string       `json:"acked_incident_ids,omitempty"`
	ServerCaps             map[string]any `json:"server_caps,omitempty"`
}

// TokenRotateResponse returns the newly minted device token and dual-token grace expiry.
type TokenRotateResponse struct {
	Token              string    `json:"token"`
	TokenType          string    `json:"token_type"`
	DeviceID           string    `json:"device_id"`
	ExpiresAt          time.Time `json:"expires_at,omitzero"`
	PrevTokenExpiresAt time.Time `json:"prev_token_expires_at,omitzero"`
}

// AuthKeyRegisterRequest registers a headless graft-agent using a gkey1_* pre-auth key.
type AuthKeyRegisterRequest struct {
	AuthKey          string            `json:"auth_key,omitempty"`
	Name             string            `json:"name"`
	OS               string            `json:"os,omitempty"`
	Arch             string            `json:"arch,omitempty"`
	Version          string            `json:"version,omitempty"`
	SandboxTier      SandboxTier       `json:"sandbox_tier,omitempty"`
	MaxMode          string            `json:"max_mode,omitempty"`
	Capabilities     AgentCapabilities `json:"capabilities,omitempty"`
	Labels           []string          `json:"labels,omitempty"`
	NodeLabels       map[string]string `json:"node_labels,omitempty"`
	HardwareSummary  *HardwareSummary  `json:"hardware_summary,omitempty"`
	Ephemeral        bool              `json:"ephemeral,omitempty"`
	OfflineGCSeconds int64             `json:"offline_gc_seconds,omitempty"`
	CapVer           int               `json:"cap_ver,omitempty"`
	CapabilitiesExt  []string          `json:"capabilities_ext,omitempty"`
}

// AuthKeySummary exposes non-sensitive metadata about a pre-auth registration key.
type AuthKeySummary struct {
	ID            string    `json:"id"`
	UserID        string    `json:"user_id"`
	KeyPrefix     string    `json:"key_prefix"`
	Description   string    `json:"description,omitempty"`
	Reusable      bool      `json:"reusable"`
	Ephemeral     bool      `json:"ephemeral"`
	PreAuthorized bool      `json:"pre_authorized"`
	MaxMode       string    `json:"max_mode"`
	Tags          []string  `json:"tags,omitempty"`
	MaxUses       int       `json:"max_uses"`
	UsedCount     int       `json:"used_count"`
	Revoked       bool      `json:"revoked"`
	ExpiresAt     time.Time `json:"expires_at"`
	CreatedAt     time.Time `json:"created_at"`
	CreatedBy     string    `json:"created_by,omitempty"`
	LastUsedAt    time.Time `json:"last_used_at,omitzero"`
}

// CreateAuthKeyRequest creates a new gkey1_* pre-auth key scoped to the caller.
type CreateAuthKeyRequest struct {
	OrgID            string   `json:"org_id,omitempty"`
	Description      string   `json:"description,omitempty"`
	Reusable         bool     `json:"reusable"`
	Ephemeral        bool     `json:"ephemeral"`
	PreAuthorized    *bool    `json:"pre_authorized,omitempty"`
	MaxMode          string   `json:"max_mode,omitempty"`
	Tags             []string `json:"tags,omitempty"`
	MaxUses          int      `json:"max_uses,omitempty"`
	ExpiresInSeconds int64    `json:"expires_in_seconds,omitempty"`
}

// CreateAuthKeyResponse returns the raw key exactly once alongside its metadata summary.
type CreateAuthKeyResponse struct {
	Key     string         `json:"key"`
	AuthKey AuthKeySummary `json:"auth_key"`
}

// CallRequest is dispatched from graft-console to graft-agent over SSE.
type CallRequest struct {
	CallID            string           `json:"call_id"`
	IdempotencyKey    string           `json:"idempotency_key,omitempty"`
	TraceID           string           `json:"trace_id,omitempty"`
	UserID            string           `json:"user_id"`
	AgentID           string           `json:"agent_id"`
	SessionID         string           `json:"session_id,omitempty"`
	ClientSessionID   string           `json:"client_session_id,omitempty"`
	ParentSessionID   string           `json:"parent_session_id,omitempty"`
	SubAgentID        string           `json:"sub_agent_id,omitempty"`
	SubAgentRole      string           `json:"sub_agent_role,omitempty"`
	AttributionSource string           `json:"attribution_source,omitempty"`
	Tool              string           `json:"tool"`
	Arguments         map[string]any   `json:"arguments,omitempty"`
	CallerMaxMode     string           `json:"caller_max_mode"`
	DeadlineUnixMS    int64            `json:"deadline_ms,omitempty"`
	RiskTier          string           `json:"risk_tier,omitempty"`
	Idempotent        bool             `json:"idempotent"`
	DispatchedAtMS    int64            `json:"dispatched_at_ms"`
	ExecutionPolicy   *ExecutionPolicy `json:"execution_policy,omitempty"`
}

// CallAckRequest confirms that graft-agent accepted a dispatched CallRequest.
type CallAckRequest struct {
	TaskID     string `json:"task_id,omitempty"`
	AcceptedAt int64  `json:"accepted_at_ms"`
}

// CallChunkRequest uploads a throttled, already-redacted stdout/stderr preview fragment.
type CallChunkRequest struct {
	Seq    int64  `json:"seq"`
	Stream string `json:"stream"` // "stdout" | "stderr" | "status"
	Data   string `json:"data"`
}

// CallImage carries a base64-encoded image returned by multimodal tools.
type CallImage struct {
	MIMEType string `json:"mime_type"`
	Data     string `json:"data"`
}

// CallTelemetry conveys structured non-sensitive metadata alongside CallResult.
type CallTelemetry struct {
	WorkspaceID        string   `json:"workspace_id,omitempty"`
	Repo               string   `json:"repo,omitempty"`
	Branch             string   `json:"branch,omitempty"`
	BaseSHA            string   `json:"base_sha,omitempty"`
	WorkspaceMode      string   `json:"workspace_mode,omitempty"`
	EffectiveMode      string   `json:"effective_mode,omitempty"`
	ErrorCode          string   `json:"error_code,omitempty"`
	Outcome            string   `json:"outcome,omitempty"`
	Action             string   `json:"action,omitempty"`
	Engine             string   `json:"engine,omitempty"`
	TaskID             string   `json:"task_id,omitempty"`
	TaskStatus         string   `json:"task_status,omitempty"`
	QueueWaitMS        int64    `json:"queue_wait_ms,omitempty"`
	TotalBytes         int64    `json:"total_bytes,omitempty"`
	TotalLines         int      `json:"total_lines,omitempty"`
	ExitCode           int      `json:"exit_code,omitempty"`
	Truncated          bool     `json:"truncated,omitempty"`
	Paginated          bool     `json:"paginated,omitempty"`
	HasMore            bool     `json:"has_more,omitempty"`
	Detached           bool     `json:"detached,omitempty"`
	UntrustedWorkspace bool     `json:"untrusted_workspace,omitempty"`
	AccessedPaths      []string `json:"accessed_paths,omitempty"`
	DeliveredRulePaths []string `json:"delivered_rule_paths,omitempty"`
	DirGuidancePaths   []string `json:"dir_guidance_paths,omitempty"`
	PartialPaths       []string `json:"partial_paths,omitempty"`
	CompletedPaths     []string `json:"completed_paths,omitempty"`
	SearchHitPaths     []string `json:"search_hit_paths,omitempty"`
	ExecutedArgv       []string `json:"executed_argv,omitempty"`
	VerifiedTreeHash   string   `json:"verified_tree_hash,omitempty"`
}

// CallResult is sent from graft-agent back to graft-console when a tool call finishes or detaches.
type CallResult struct {
	Text      string          `json:"text"`
	Images    []CallImage     `json:"images,omitempty"`
	IsError   bool            `json:"is_error,omitempty"`
	ErrorCode ErrorCode       `json:"error_code,omitempty"`
	Failure   *FailureInfo    `json:"failure,omitempty"`
	Telemetry CallTelemetry   `json:"telemetry,omitempty"`
	Warnings  []PolicyWarning `json:"warnings,omitempty"`
}

// CallCancelEvent instructs graft-agent to abort an in-flight call or background task.
type CallCancelEvent struct {
	CallID string `json:"call_id"`
	TaskID string `json:"task_id,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// TaskKillEvent instructs graft-agent to terminate an async background task directly.
type TaskKillEvent struct {
	TaskID string `json:"task_id"`
	Reason string `json:"reason,omitempty"`
}

// ApprovalRequestEvent represents a server/agent-gated confirmation pushed to graft-web-plugin.
type ApprovalRequestEvent struct {
	ApprovalID        string      `json:"approval_id"`
	CallID            string      `json:"call_id"`
	UserID            string      `json:"user_id"`
	AgentID           string      `json:"agent_id"`
	AgentName         string      `json:"agent_name,omitempty"`
	SessionID         string      `json:"session_id,omitempty"`
	ClientSessionID   string      `json:"client_session_id,omitempty"`
	ParentSessionID   string      `json:"parent_session_id,omitempty"`
	SubAgentID        string      `json:"sub_agent_id,omitempty"`
	SubAgentRole      string      `json:"sub_agent_role,omitempty"`
	AttributionSource string      `json:"attribution_source,omitempty"`
	WorkspaceID       string      `json:"workspace_id,omitempty"`
	Tool              string      `json:"tool"`
	RiskTier          string      `json:"risk_tier"`
	SandboxTier       SandboxTier `json:"sandbox_tier,omitempty"`
	Reason            string      `json:"reason"`
	Summary           string      `json:"summary"`
	Argv              []string    `json:"argv,omitempty"`
	ExpiresAtMS       int64       `json:"expires_at_ms"`
}

// ApprovalDecisionRequest records an explicit approve/deny decision from plugin or console UI.
type ApprovalDecisionRequest struct {
	Decision string `json:"decision"` // "allow" | "deny"
	Reason   string `json:"reason,omitempty"`
}

// CommandRule defines an argv-prefix allow or deny fast-approve rule.
// Deny rules always take precedence over allow rules.
type CommandRule struct {
	Effect  string   `json:"effect"` // "allow" | "deny"
	Program string   `json:"program"`
	Prefix  []string `json:"prefix,omitempty"`
	Note    string   `json:"note,omitempty"`
}

// PolicyDocument is the versioned fast-approve policy synced across Console, Plugin, and Agent.
type PolicyDocument struct {
	Revision            int64           `json:"revision"`
	DefaultMode         string          `json:"default_mode"` // "review" | "ask" | "auto" | "turbo"
	TierOverrides       map[string]bool `json:"tier_overrides,omitempty"`
	ToolOverrides       map[string]bool `json:"tool_overrides,omitempty"`
	CommandRules        []CommandRule   `json:"command_rules,omitempty"`
	EscalateUnsandboxed bool            `json:"escalate_unsandboxed"`
	UpdatedAt           time.Time       `json:"updated_at,omitzero"`
	UpdatedBy           string          `json:"updated_by,omitempty"`
}

// PluginCallSummary is a lightweight redacted view of an active or recent call for monitoring.
type PluginCallSummary struct {
	CallID            string      `json:"call_id"`
	AgentID           string      `json:"agent_id"`
	AgentName         string      `json:"agent_name,omitempty"`
	SessionID         string      `json:"session_id,omitempty"`
	ClientSessionID   string      `json:"client_session_id,omitempty"`
	ParentSessionID   string      `json:"parent_session_id,omitempty"`
	SubAgentID        string      `json:"sub_agent_id,omitempty"`
	SubAgentRole      string      `json:"sub_agent_role,omitempty"`
	AttributionSource string      `json:"attribution_source,omitempty"`
	WorkspaceID       string      `json:"workspace_id,omitempty"`
	Tool              string      `json:"tool"`
	Action            string      `json:"action,omitempty"`
	RiskTier          string      `json:"risk_tier,omitempty"`
	SandboxTier       SandboxTier `json:"sandbox_tier,omitempty"`
	ArgvPreview       string      `json:"argv_preview,omitempty"`
	Status            string      `json:"status"` // "pending_approval" | "running" | "completed" | "error" | "killed"
	TaskID            string      `json:"task_id,omitempty"`
	ExitCode          int         `json:"exit_code,omitempty"`
	ErrorCode         string      `json:"error_code,omitempty"`
	StartedAtMS       int64       `json:"started_at_ms"`
	EndedAtMS         int64       `json:"ended_at_ms,omitempty"`
	DurationMS        int64       `json:"duration_ms,omitempty"`
	TailPreview       string      `json:"tail_preview,omitempty"`
}

// PluginSnapshot returns a compact point-in-time state for Side Panel startup and SW badge polling.
type PluginSnapshot struct {
	ServerTime       time.Time              `json:"server_time"`
	UserID           string                 `json:"user_id"`
	Agents           []AgentSummary         `json:"agents"`
	ActiveCalls      []PluginCallSummary    `json:"active_calls"`
	RecentCalls      []PluginCallSummary    `json:"recent_calls"`
	PendingApprovals []ApprovalRequestEvent `json:"pending_approvals"`
	PolicyRevision   int64                  `json:"policy_revision"`
}

// IsIdempotentTool reports whether a tool call may safely be classified as idempotent
// according to protocol/tools.json (plus the control-plane list_sessions tool).
// Mutating non-idempotent tools MUST NOT be automatically retried across disconnected SSE streams.
func IsIdempotentTool(tool string) bool {
	idempotentToolsOnce.Do(func() {
		m := map[string]bool{"list_sessions": true}
		var doc struct {
			ActiveTools []struct {
				Name       string `json:"name"`
				Idempotent bool   `json:"idempotent"`
			} `json:"active_tools"`
		}
		if err := json.Unmarshal(embeddedToolsJSON, &doc); err == nil {
			for _, t := range doc.ActiveTools {
				if t.Idempotent && t.Name != "" {
					m[t.Name] = true
				}
			}
		}
		idempotentToolsSet = m
	})
	return idempotentToolsSet[tool]
}

// RTCICEServer describes a STUN/TURN endpoint advertised for WebRTC negotiation.
type RTCICEServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
}

// RTCConfigResponse exposes non-sensitive WebRTC signaling capabilities to the user portal.
type RTCConfigResponse struct {
	Enabled              bool           `json:"enabled"`
	ICEServers           []RTCICEServer `json:"ice_servers"`
	MaxSessionTTLSeconds int            `json:"max_session_ttl_seconds"`
	MaxMessageBytes      int            `json:"max_message_bytes"`
	ChannelLabel         string         `json:"channel_label"`
}

// RTCSignalMessage carries opaque WebRTC signaling (SDP offer/answer, trickle ICE, or close/error)
// relayed blindly by graft-console without persisting or observing task content.
type RTCSignalMessage struct {
	SessionID     string         `json:"session_id"`
	AgentID       string         `json:"agent_id,omitempty"`
	Kind          string         `json:"kind"` // "offer" | "answer" | "candidate" | "close" | "error"
	SDP           string         `json:"sdp,omitempty"`
	Candidate     string         `json:"candidate,omitempty"`
	SDPMid        string         `json:"sdp_mid,omitempty"`
	SDPMLineIndex *uint16        `json:"sdp_mline_index,omitempty"`
	ICEServers    []RTCICEServer `json:"ice_servers,omitempty"`
	Code          string         `json:"code,omitempty"`
	Reason        string         `json:"reason,omitempty"`
}
