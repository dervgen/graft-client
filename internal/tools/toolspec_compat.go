package tools

import (
	"fmt"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

type (
	// ToolAnnotations aliases toolspec.ToolAnnotations.
	ToolAnnotations = toolspec.ToolAnnotations
	// ToolSpec aliases toolspec.ToolSpec.
	ToolSpec = toolspec.ToolSpec
	// CapabilityPolicy aliases toolspec.CapabilityPolicy.
	CapabilityPolicy = toolspec.CapabilityPolicy
	// ErrorCode aliases toolspec.ErrorCode.
	ErrorCode = toolspec.ErrorCode
	// WorkspaceSnapshot aliases toolspec.WorkspaceSnapshot.
	WorkspaceSnapshot = toolspec.WorkspaceSnapshot
	// CallTelemetry aliases toolspec.CallTelemetry.
	CallTelemetry = toolspec.CallTelemetry
)

// Error code constants forwarded from graft-common/toolspec.
const (
	ErrCodeOK                        = toolspec.ErrCodeOK
	ErrCodeUnknownTool               = toolspec.ErrCodeUnknownTool
	ErrCodeInvalidParams             = toolspec.ErrCodeInvalidParams
	ErrCodeWSNotFound                = toolspec.ErrCodeWSNotFound
	ErrCodeMirrorNotFound            = toolspec.ErrCodeMirrorNotFound
	ErrCodeModeDenied                = toolspec.ErrCodeModeDenied
	ErrCodePathJail                  = toolspec.ErrCodePathJail
	ErrCodeGitInternal               = toolspec.ErrCodeGitInternal
	ErrCodeSensitivePath             = toolspec.ErrCodeSensitivePath
	ErrCodeNotFound                  = toolspec.ErrCodeNotFound
	ErrCodeEditNoMatch               = toolspec.ErrCodeEditNoMatch
	ErrCodeEditAmbiguous             = toolspec.ErrCodeEditAmbiguous
	ErrCodeCmdAllowlist              = toolspec.ErrCodeCmdAllowlist
	ErrCodeCategoryDenied            = toolspec.ErrCodeCategoryDenied
	ErrCodeRecipeNotFound            = toolspec.ErrCodeRecipeNotFound
	ErrCodeCustomCmdNotFound         = toolspec.ErrCodeCustomCmdNotFound
	ErrCodeExecSlotsFull             = toolspec.ErrCodeExecSlotsFull
	ErrCodeBusyTask                  = toolspec.ErrCodeBusyTask
	ErrCodeCmdTimeout                = toolspec.ErrCodeCmdTimeout
	ErrCodeCmdNonZeroExit            = toolspec.ErrCodeCmdNonZeroExit
	ErrCodeSandboxUnavailable        = toolspec.ErrCodeSandboxUnavailable
	ErrCodeBaselineImmutable         = toolspec.ErrCodeBaselineImmutable
	ErrCodeSessionMismatch           = toolspec.ErrCodeSessionMismatch
	ErrCodeQuotaExceeded             = toolspec.ErrCodeQuotaExceeded
	ErrCodeGitHubUnavailable         = toolspec.ErrCodeGitHubUnavailable
	ErrCodeInitEnvUnavailable        = toolspec.ErrCodeInitEnvUnavailable
	ErrCodeRemoteUnavailable         = toolspec.ErrCodeRemoteUnavailable
	ErrCodeProtectedBranch           = toolspec.ErrCodeProtectedBranch
	ErrCodeConfirmRequired           = toolspec.ErrCodeConfirmRequired
	ErrCodeGitHubAPI                 = toolspec.ErrCodeGitHubAPI
	ErrCodeRebaseConflict            = toolspec.ErrCodeRebaseConflict
	ErrCodeRebaseInProgress          = toolspec.ErrCodeRebaseInProgress
	ErrCodeConflictUnresolved        = toolspec.ErrCodeConflictUnresolved
	ErrCodeFleetNotFound             = toolspec.ErrCodeFleetNotFound
	ErrCodeReviewNotFound            = toolspec.ErrCodeReviewNotFound
	ErrCodePreflightFailed           = toolspec.ErrCodePreflightFailed
	ErrCodeWorkdirNotFound           = toolspec.ErrCodeWorkdirNotFound
	ErrCodeWorktreeDirty             = toolspec.ErrCodeWorktreeDirty
	ErrCodeWorkdirBusy               = toolspec.ErrCodeWorkdirBusy
	ErrCodeHeadImmutable             = toolspec.ErrCodeHeadImmutable
	ErrCodeSandboxDiskLow            = toolspec.ErrCodeSandboxDiskLow
	ErrCodeStorageBackendUnavail     = toolspec.ErrCodeStorageBackendUnavail
	ErrCodeStorageBackendUnavailable = toolspec.ErrCodeStorageBackendUnavail
	ErrCodeToolchainUnknown          = toolspec.ErrCodeToolchainUnknown
	ErrCodeToolchainInstallDenied    = toolspec.ErrCodeToolchainInstallDenied
	ErrCodeGitActionDenied           = toolspec.ErrCodeGitActionDenied
	ErrCodeMirrorUnreachable         = toolspec.ErrCodeMirrorUnreachable
	ErrCodePublishDenied             = toolspec.ErrCodePublishDenied
	ErrCodeActionNotFound            = toolspec.ErrCodeActionNotFound
	ErrCodeActionUntrusted           = toolspec.ErrCodeActionUntrusted
	ErrCodeActionHashMismatch        = toolspec.ErrCodeActionHashMismatch
	ErrCodeActionParamInvalid        = toolspec.ErrCodeActionParamInvalid
	ErrCodeCloudAuthRequired         = toolspec.ErrCodeCloudAuthRequired
	ErrCodeCloudLeaseExpired         = toolspec.ErrCodeCloudLeaseExpired
	ErrCodeInternal                  = toolspec.ErrCodeInternal
)

// DefaultCatalog forwards toolspec.DefaultCatalog.
func DefaultCatalog() []ToolSpec { return toolspec.DefaultCatalog() }

// ResolveGitHubCapabilities forwards toolspec.ResolveGitHubCapabilities.
func ResolveGitHubCapabilities(allowAll bool, readOverride, writeOverride *bool) (bool, bool) {
	return toolspec.ResolveGitHubCapabilities(allowAll, readOverride, writeOverride)
}

// CatalogWithCapabilityOptions forwards toolspec.CatalogWithCapabilityOptions.
func CatalogWithCapabilityOptions(opts CapabilityPolicy) []ToolSpec {
	return toolspec.CatalogWithCapabilityOptions(opts)
}

// FleetCatalog forwards toolspec.FleetCatalog.
func FleetCatalog() []ToolSpec { return toolspec.FleetCatalog() }

// InitEnvCatalog forwards toolspec.InitEnvCatalog.
func InitEnvCatalog() []ToolSpec { return toolspec.InitEnvCatalog() }

// GitHubCatalog forwards toolspec.GitHubCatalog.
func GitHubCatalog() []ToolSpec { return toolspec.GitHubCatalog() }

// GitHubReadCatalog forwards toolspec.GitHubReadCatalog.
func GitHubReadCatalog() []ToolSpec { return toolspec.GitHubReadCatalog() }

// GitHubWriteCatalog forwards toolspec.GitHubWriteCatalog.
func GitHubWriteCatalog() []ToolSpec { return toolspec.GitHubWriteCatalog() }

// FilterByMode forwards toolspec.FilterByMode.
func FilterByMode(catalog []ToolSpec, maxMode workspace.PermissionMode) []ToolSpec {
	return toolspec.FilterByMode(catalog, maxMode)
}

// FindSpec forwards toolspec.FindSpec.
func FindSpec(catalog []ToolSpec, name string) (ToolSpec, bool) {
	return toolspec.FindSpec(catalog, name)
}

// SSHRemoteCatalog forwards toolspec.SSHRemoteCatalog.
func SSHRemoteCatalog() []ToolSpec { return toolspec.SSHRemoteCatalog() }

// ColabCatalog forwards toolspec.ColabCatalog.
func ColabCatalog() []ToolSpec { return toolspec.ColabCatalog() }

// SecurityDenialReason forwards toolspec.SecurityDenialReason.
func SecurityDenialReason(code ErrorCode) string {
	return toolspec.SecurityDenialReason(code)
}

func classifyWorkspaceOrPathError(err error) ErrorCode {
	return toolspec.ClassifyWorkspaceOrPathError(err)
}

func outcomeForErrorCode(code ErrorCode) string {
	return toolspec.OutcomeForErrorCode(code)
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
