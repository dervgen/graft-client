package tools

import (
	"fmt"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

// Thin compatibility re-exports for internal/toolspec while internal/mcp and
// legacy cmd/graft remain coupled to internal/tools.
type (
	ToolAnnotations   = toolspec.ToolAnnotations
	ToolSpec          = toolspec.ToolSpec
	CapabilityPolicy  = toolspec.CapabilityPolicy
	CatalogOptions    = toolspec.CatalogOptions
	ErrorCode         = toolspec.ErrorCode
	WorkspaceSnapshot = toolspec.WorkspaceSnapshot
	CallTelemetry     = toolspec.CallTelemetry
)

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
	ErrCodeInternal                  = toolspec.ErrCodeInternal
)

func DefaultCatalog() []ToolSpec { return toolspec.DefaultCatalog() }
func ResolveGitHubCapabilities(allowAll bool, readOverride, writeOverride *bool) (bool, bool) {
	return toolspec.ResolveGitHubCapabilities(allowAll, readOverride, writeOverride)
}
func Catalog(allowMCPGitHub bool) []ToolSpec { return toolspec.Catalog(allowMCPGitHub) }
func CatalogWithOptions(allowMCPGitHub, allowMCPInitEnv bool) []ToolSpec {
	return toolspec.CatalogWithOptions(allowMCPGitHub, allowMCPInitEnv)
}
func CatalogWithAllOptions(allowMCPGitHub, allowMCPInitEnv, allowMCPSSH, allowMCPColab bool) []ToolSpec {
	return toolspec.CatalogWithAllOptions(allowMCPGitHub, allowMCPInitEnv, allowMCPSSH, allowMCPColab)
}
func CatalogWithCapabilityOptions(opts CatalogOptions) []ToolSpec {
	return toolspec.CatalogWithCapabilityOptions(opts)
}
func FleetCatalog() []ToolSpec       { return toolspec.FleetCatalog() }
func InitEnvCatalog() []ToolSpec     { return toolspec.InitEnvCatalog() }
func GitHubCatalog() []ToolSpec      { return toolspec.GitHubCatalog() }
func GitHubReadCatalog() []ToolSpec  { return toolspec.GitHubReadCatalog() }
func GitHubWriteCatalog() []ToolSpec { return toolspec.GitHubWriteCatalog() }
func FilterByMode(catalog []ToolSpec, maxMode workspace.PermissionMode) []ToolSpec {
	return toolspec.FilterByMode(catalog, maxMode)
}
func FindSpec(catalog []ToolSpec, name string) (ToolSpec, bool) {
	return toolspec.FindSpec(catalog, name)
}
func SSHRemoteCatalog() []ToolSpec        { return toolspec.SSHRemoteCatalog() }
func ColabCatalog() []ToolSpec            { return toolspec.ColabCatalog() }
func LegacyRunCommandCatalog() []ToolSpec { return toolspec.LegacyRunCommandCatalog() }
func LegacySSHExecCatalog() []ToolSpec    { return toolspec.LegacySSHExecCatalog() }
func LegacyColabExecCatalog() []ToolSpec  { return toolspec.LegacyColabExecCatalog() }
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
