package tools

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/dervgen/graft-client/internal/workspace"
)

// ErrorCode classifies tool invocation outcomes for observability and LLM self-improvement analytics.
type ErrorCode string

const (
	ErrCodeOK                 ErrorCode = "E_OK"
	ErrCodeUnknownTool        ErrorCode = "E_UNKNOWN_TOOL"
	ErrCodeInvalidParams      ErrorCode = "E_INVALID_PARAMS"
	ErrCodeWSNotFound         ErrorCode = "E_WS_NOT_FOUND"
	ErrCodeMirrorNotFound     ErrorCode = "E_MIRROR_NOT_FOUND"
	ErrCodeModeDenied         ErrorCode = "E_MODE_DENIED"
	ErrCodePathJail           ErrorCode = "E_PATH_JAIL"
	ErrCodeGitInternal        ErrorCode = "E_GIT_INTERNAL"
	ErrCodeSensitivePath      ErrorCode = "E_SENSITIVE_PATH"
	ErrCodeNotFound           ErrorCode = "E_NOT_FOUND"
	ErrCodeEditNoMatch        ErrorCode = "E_EDIT_NO_MATCH"
	ErrCodeEditAmbiguous      ErrorCode = "E_EDIT_AMBIGUOUS"
	ErrCodeCmdAllowlist       ErrorCode = "E_CMD_ALLOWLIST"
	ErrCodeExecSlotsFull      ErrorCode = "E_EXEC_SLOTS_FULL"
	ErrCodeBusyTask           ErrorCode = "E_BUSY_TASK"
	ErrCodeCmdTimeout         ErrorCode = "E_CMD_TIMEOUT"
	ErrCodeCmdNonZeroExit     ErrorCode = "E_CMD_NONZERO_EXIT"
	ErrCodeSandboxUnavailable ErrorCode = "E_SANDBOX_UNAVAILABLE"
	ErrCodeBaselineImmutable  ErrorCode = "E_BASELINE_IMMUTABLE"
	ErrCodeSessionMismatch    ErrorCode = "E_SESSION_MISMATCH"
	ErrCodeQuotaExceeded      ErrorCode = "E_QUOTA_EXCEEDED"
	ErrCodeGitHubUnavailable  ErrorCode = "E_GITHUB_UNAVAILABLE"
	ErrCodeInitEnvUnavailable ErrorCode = "E_INITENV_UNAVAILABLE"
	ErrCodeRemoteUnavailable  ErrorCode = "E_REMOTE_UNAVAILABLE"
	ErrCodeProtectedBranch    ErrorCode = "E_PROTECTED_BRANCH"
	ErrCodeConfirmRequired    ErrorCode = "E_CONFIRM_REQUIRED"
	ErrCodeGitHubAPI          ErrorCode = "E_GITHUB_API"
	ErrCodeRebaseConflict     ErrorCode = "E_REBASE_CONFLICT"
	ErrCodeRebaseInProgress   ErrorCode = "E_REBASE_IN_PROGRESS"
	ErrCodeConflictUnresolved ErrorCode = "E_CONFLICT_UNRESOLVED"
	ErrCodeFleetNotFound      ErrorCode = "E_FLEET_NOT_FOUND"
	ErrCodeReviewNotFound     ErrorCode = "E_REVIEW_NOT_FOUND"
	ErrCodePreflightFailed    ErrorCode = "E_PREFLIGHT_FAILED"
	ErrCodeInternal           ErrorCode = "E_INTERNAL"
)

// WorkspaceSnapshot carries non-sensitive workspace context captured during tool execution.
type WorkspaceSnapshot struct {
	ID            string
	Repo          string
	Branch        string
	BaseSHA       string
	Mode          string
	EffectiveMode string
}

// CallTelemetry stores structured execution signals without altering the MCP JSON-RPC wire payload.
type CallTelemetry struct {
	Workspace          WorkspaceSnapshot
	ErrorCode          ErrorCode
	Outcome            string
	Action             string
	Engine             string
	TaskID             string
	TaskStatus         string
	QueueWaitMS        int64
	TotalBytes         int64
	TotalLines         int
	ExitCode           int
	Truncated          bool
	Paginated          bool
	HasMore            bool
	Detached           bool
	UntrustedWorkspace bool
	AccessedPaths      []string
	DeliveredRulePaths []string
	DirGuidancePaths   []string
	PartialPaths       []string
	CompletedPaths     []string
	SearchHitPaths     []string
	ExecutedArgv       []string
	VerifiedTreeHash   string
}

func errorResultWithCode(code ErrorCode, format string, args ...any) CallResult {
	return CallResult{
		Text:    fmt.Sprintf(format, args...),
		IsError: true,
		Telemetry: CallTelemetry{
			ErrorCode: code,
			Outcome:   outcomeForErrorCode(code),
		},
	}
}

func jsonResultWithTelemetry(v any, meta CallTelemetry) CallResult {
	res := jsonResult(v)
	if meta.ErrorCode == "" {
		meta.ErrorCode = ErrCodeOK
	}
	if meta.Outcome == "" {
		meta.Outcome = "ok"
	}
	res.Telemetry = meta
	return res
}

func classifyWorkspaceOrPathError(err error) ErrorCode {
	switch {
	case err == nil:
		return ErrCodeOK
	case errors.Is(err, workspace.ErrNotFound):
		return ErrCodeWSNotFound
	case errors.Is(err, workspace.ErrInvalidID):
		return ErrCodeInvalidParams
	case errors.Is(err, workspace.ErrSensitiveFile):
		return ErrCodeSensitivePath
	case errors.Is(err, workspace.ErrGitDirProtected):
		return ErrCodeGitInternal
	case errors.Is(err, workspace.ErrPathEscape):
		return ErrCodePathJail
	case errors.Is(err, workspace.ErrPermissionDenied):
		return ErrCodeModeDenied
	case errors.Is(err, os.ErrNotExist):
		return ErrCodeNotFound
	default:
		msg := strings.ToLower(err.Error())
		switch {
		case strings.Contains(msg, "not found") && strings.Contains(msg, "workspace"):
			return ErrCodeWSNotFound
		case strings.Contains(msg, "no such file"):
			return ErrCodeNotFound
		default:
			return ErrCodeInternal
		}
	}
}

func outcomeForErrorCode(code ErrorCode) string {
	switch code {
	case "", ErrCodeOK:
		return "ok"
	case ErrCodeModeDenied, ErrCodePathJail, ErrCodeGitInternal, ErrCodeSensitivePath, ErrCodeCmdAllowlist, ErrCodeBaselineImmutable, ErrCodeSessionMismatch, ErrCodeProtectedBranch:
		return "denied"
	default:
		return "tool_is_error"
	}
}

// SecurityDenialReason returns the low-cardinality metric reason label when code represents a security denial.
func SecurityDenialReason(code ErrorCode) string {
	switch code {
	case ErrCodePathJail:
		return "path_escape"
	case ErrCodeGitInternal:
		return "git_internal"
	case ErrCodeSensitivePath:
		return "sensitive_path"
	case ErrCodeCmdAllowlist:
		return "cmd_allowlist"
	case ErrCodeModeDenied:
		return "mode_denied"
	case ErrCodeBaselineImmutable:
		return "baseline_immutable"
	case ErrCodeSessionMismatch:
		return "session_mismatch"
	case ErrCodeProtectedBranch:
		return "protected_branch"
	default:
		return ""
	}
}
