package agent

import (
	"context"
	"runtime"

	"github.com/dervgen/graft-client/internal/telemetry"
	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-client/internal/workspace"
	"github.com/dervgen/graft-client/protocol"
)

// ToolsExecutorAdapter bridges internal/tools.Executor into agent.LocalExecutor,
// ensuring local redaction before any output leaves the user's machine.
type ToolsExecutorAdapter struct {
	Executor        *tools.Executor
	Registry        *workspace.Registry
	Redactor        *telemetry.Redactor
	PluginHost      *PluginHost
	Permissions     []PermissionRule
	ApprovalHandler func(ctx context.Context, req protocol.CallRequest, rule *PermissionRule) bool
	SandboxKind     protocol.SandboxTier
}

// DetectDefaultSandboxTier reports the real OS containment tier available on this host.
func DetectDefaultSandboxTier(allowUnsandboxed bool, hasBwrap bool) protocol.SandboxTier {
	switch runtime.GOOS {
	case "linux":
		if hasBwrap {
			return protocol.SandboxLinuxBwrap
		}
		if allowUnsandboxed {
			return protocol.SandboxUnsandboxedTrusted
		}
		return protocol.SandboxLinuxBwrap
	case "darwin":
		if allowUnsandboxed {
			return protocol.SandboxUnsandboxedTrusted
		}
		return protocol.SandboxMacOSSeatbelt
	case "windows":
		if allowUnsandboxed {
			return protocol.SandboxUnsandboxedTrusted
		}
		return protocol.SandboxWindowsJobRestricted
	default:
		return protocol.SandboxUnsandboxedTrusted
	}
}

// Execute invokes the local tools.Executor and returns a redacted protocol.CallResult.
func (a *ToolsExecutorAdapter) Execute(ctx context.Context, req protocol.CallRequest, emitChunk func(stream, data string)) protocol.CallResult {
	callerMode, err := workspace.ParseMode(req.CallerMaxMode)
	if err != nil {
		return protocol.CallResult{
			Text:      "permission denied: invalid caller permission mode",
			IsError:   true,
			ErrorCode: protocol.ErrCodeAgentDenied,
		}
	}
	if emitChunk != nil {
		emitChunk("status", "executing "+req.Tool)
	}
	if len(a.Permissions) > 0 {
		eff, rule := EvaluateToolPermissions(a.Permissions, req.Tool, req.Arguments, EffectAllow)
		if eff == EffectDeny {
			msg := "permission denied by local agent rule"
			if rule != nil {
				msg = "permission denied by local agent rule (" + rule.Action + " " + rule.Resource + ")"
			}
			return protocol.CallResult{
				Text:      msg,
				IsError:   true,
				ErrorCode: protocol.ErrCodeAgentDenied,
			}
		}
		if eff == EffectAsk && (a.ApprovalHandler == nil || !a.ApprovalHandler(ctx, req, rule)) {
			msg := "approval required by local agent rule"
			if rule != nil {
				msg = "approval required by local agent rule (" + rule.Action + " " + rule.Resource + ")"
			}
			return protocol.CallResult{
				Text:      msg,
				IsError:   true,
				ErrorCode: protocol.ErrCodeApprovalDenied,
			}
		}
	}
	if a.PluginHost != nil && a.PluginHost.HasTool(req.Tool) {
		res := a.PluginHost.Call(ctx, req.Tool, req.Arguments)
		if a.Redactor != nil {
			res.Text = a.Redactor.RedactString(res.Text)
		}
		if res.Telemetry.Engine == "" {
			res.Telemetry.Engine = "mcp_plugin"
		}
		if res.Telemetry.ErrorCode == "" {
			if res.IsError {
				res.Telemetry.ErrorCode = "E_PLUGIN_ERROR"
			} else {
				res.Telemetry.ErrorCode = "E_OK"
			}
		}
		if res.Telemetry.Outcome == "" {
			if res.IsError {
				res.Telemetry.Outcome = "tool_is_error"
			} else {
				res.Telemetry.Outcome = "ok"
			}
		}
		if emitChunk != nil && res.Text != "" {
			preview := res.Text
			if len(preview) > 2048 {
				preview = preview[len(preview)-2048:]
			}
			emitChunk("stdout", preview)
		}
		return res
	}
	res := a.Executor.Execute(ctx, req.Tool, req.Arguments, callerMode)
	text := res.Text
	if a.Redactor != nil {
		text = a.Redactor.RedactString(text)
	}
	if emitChunk != nil && text != "" {
		preview := text
		if len(preview) > 2048 {
			preview = preview[len(preview)-2048:]
		}
		emitChunk("stdout", preview)
	}
	images := make([]protocol.CallImage, 0, len(res.Images))
	for _, img := range res.Images {
		images = append(images, protocol.CallImage{MIMEType: img.MIMEType, Data: img.Data})
	}
	meta := res.Telemetry
	return protocol.CallResult{
		Text:    text,
		Images:  images,
		IsError: res.IsError,
		Telemetry: protocol.CallTelemetry{
			WorkspaceID:        meta.Workspace.ID,
			Repo:               meta.Workspace.Repo,
			Branch:             meta.Workspace.Branch,
			BaseSHA:            meta.Workspace.BaseSHA,
			WorkspaceMode:      meta.Workspace.Mode,
			EffectiveMode:      meta.Workspace.EffectiveMode,
			ErrorCode:          string(meta.ErrorCode),
			Outcome:            meta.Outcome,
			Action:             meta.Action,
			Engine:             meta.Engine,
			TaskID:             meta.TaskID,
			TaskStatus:         meta.TaskStatus,
			QueueWaitMS:        meta.QueueWaitMS,
			TotalBytes:         meta.TotalBytes,
			TotalLines:         meta.TotalLines,
			ExitCode:           meta.ExitCode,
			Truncated:          meta.Truncated,
			Paginated:          meta.Paginated,
			HasMore:            meta.HasMore,
			Detached:           meta.Detached,
			UntrustedWorkspace: meta.UntrustedWorkspace,
			AccessedPaths:      meta.AccessedPaths,
			DeliveredRulePaths: meta.DeliveredRulePaths,
			DirGuidancePaths:   meta.DirGuidancePaths,
			PartialPaths:       meta.PartialPaths,
			CompletedPaths:     meta.CompletedPaths,
			SearchHitPaths:     meta.SearchHitPaths,
			ExecutedArgv:       meta.ExecutedArgv,
			VerifiedTreeHash:   meta.VerifiedTreeHash,
		},
	}
}

// SandboxTier reports the advertised real OS sandbox tier.
func (a *ToolsExecutorAdapter) SandboxTier() protocol.SandboxTier {
	return a.SandboxKind
}

// Workspaces returns non-sensitive summaries of local workspaces.
func (a *ToolsExecutorAdapter) Workspaces() []protocol.WorkspaceBrief {
	if a.Registry == nil {
		return nil
	}
	list := a.Registry.List()
	out := make([]protocol.WorkspaceBrief, 0, len(list))
	for _, ws := range list {
		if len(out) >= protocol.MaxWorkspacesPerAgent {
			break
		}
		out = append(out, protocol.WorkspaceBrief{
			ID:        ws.ID,
			Repo:      ws.Repo,
			Branch:    ws.Branch,
			Mode:      string(ws.Mode),
			Kind:      string(ws.Kind.Normalized()),
			Immutable: ws.Immutable,
		})
	}
	return out
}

// RunningTaskIDs reports active background tasks across workspaces (extended in Phase 2).
func (a *ToolsExecutorAdapter) RunningTaskIDs() []string {
	return nil
}
