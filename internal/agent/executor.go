package agent

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/mcpscope"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/workspace"
)

// ToolsExecutorAdapter bridges internal/tools.Executor into agent.LocalExecutor,
// ensuring local redaction before any output leaves the user's machine.
type ToolsExecutorAdapter struct {
	Executor        *tools.Executor
	Registry        *workspace.Registry
	Workdirs        *WorkdirManager
	Redactor        *redact.Redactor
	PluginHost      *PluginHost
	PluginLifecycle *PluginLifecycleManager
	Incidents       *IncidentStore
	MCPScopes       *protocol.AgentMCPScopePolicy
	ApprovalHandler func(ctx context.Context, req protocol.CallRequest, rule *PermissionRule) bool
	SandboxKind     protocol.SandboxTier
	Permissions     []PermissionRule
	permMu          sync.RWMutex
}

// SetIncidentStore attaches an IncidentStore to track background task lifecycles
// and ensures task details are scrubbed with the adapter's shared Redactor.
func (a *ToolsExecutorAdapter) SetIncidentStore(inc *IncidentStore) {
	if a == nil {
		return
	}
	a.permMu.Lock()
	a.Incidents = inc
	a.permMu.Unlock()
	if inc != nil {
		if a.Redactor != nil {
			inc.SetRedactor(a.Redactor)
		}
		if a.Executor != nil {
			a.Executor.SetTaskLifecycleHook(inc.TrackBackgroundTask)
		}
		return
	}
	if a.Executor != nil {
		a.Executor.SetTaskLifecycleHook(nil)
	}
}

// SetPermissions safely replaces the active local permission rules at runtime (e.g. via LocalAPI /reload).
func (a *ToolsExecutorAdapter) SetPermissions(rules []PermissionRule) {
	a.permMu.Lock()
	a.Permissions = slices.Clone(rules)
	a.permMu.Unlock()
}

func (a *ToolsExecutorAdapter) getPermissions() []PermissionRule {
	a.permMu.RLock()
	out := slices.Clone(a.Permissions)
	a.permMu.RUnlock()
	return out
}

// SetMCPScopes safely replaces the active local per-agent MCP scope policy at runtime.
// Passing nil or an empty policy restores default unrestricted execution (all scopes allowed).
func (a *ToolsExecutorAdapter) SetMCPScopes(pol *protocol.AgentMCPScopePolicy) {
	a.permMu.Lock()
	a.MCPScopes = pol.Clone()
	a.permMu.Unlock()
}

func (a *ToolsExecutorAdapter) getMCPScopes() *protocol.AgentMCPScopePolicy {
	a.permMu.RLock()
	out := a.MCPScopes.Clone()
	a.permMu.RUnlock()
	return out
}

// DetectDefaultSandboxTier reports the real OS containment tier implemented on this host.
// Currently only Linux with bubblewrap provides kernel-enforced isolation; macOS/Windows/unknown
// OSes report unsandboxed_trusted honestly until native Seatbelt/JobObject runners exist.
func DetectDefaultSandboxTier(_ bool, hasBwrap bool) protocol.SandboxTier {
	if runtime.GOOS == "linux" && hasBwrap {
		return protocol.SandboxLinuxBwrap
	}
	return protocol.SandboxUnsandboxedTrusted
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
	if pol := a.getMCPScopes(); pol != nil && !pol.IsUnrestricted() {
		if allowed, missingScope := mcpscope.AgentAllowsToolCall(pol, req.Tool, req.Arguments); !allowed {
			return protocol.CallResult{
				Text:      fmt.Sprintf("permission denied: local agent MCP scope policy blocks %s (missing scope %s)", req.Tool, missingScope),
				IsError:   true,
				ErrorCode: protocol.ErrCodeScopeDenied,
				Telemetry: protocol.CallTelemetry{
					ErrorCode: string(protocol.ErrCodeScopeDenied),
					Outcome:   "scope_denied",
				},
			}
		}
	}
	if perms := a.getPermissions(); len(perms) > 0 {
		eff, rule := EvaluateToolPermissions(perms, req.Tool, req.Arguments, EffectAllow)
		switch eff {
		case EffectAllow:
		case EffectAsk:
			if a.ApprovalHandler == nil || !a.ApprovalHandler(ctx, req, rule) {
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
		default:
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
	}
	if req.Tool == "plugin_manage" && a.PluginLifecycle != nil {
		res := a.PluginLifecycle.Execute(ctx, req.Arguments, callerMode)
		if a.Redactor != nil {
			res.Text = a.Redactor.RedactString(res.Text)
		}
		if emitChunk != nil && res.Text != "" {
			emitChunk("stdout", truncateTailUTF8(res.Text, 2048))
		}
		return res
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
		if res.IsError && res.ErrorCode == "" {
			if errors.Is(ctx.Err(), context.Canceled) {
				res.ErrorCode = protocol.ErrCodeKilled
			} else {
				res.ErrorCode = protocol.ErrorCode(res.Telemetry.ErrorCode)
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
			emitChunk("stdout", truncateTailUTF8(res.Text, 2048))
		}
		return res
	}
	ctx = tools.WithSessionOwner(ctx, tools.SessionOwner{
		SessionID:       req.SessionID,
		ClientSessionID: req.ClientSessionID,
	})
	ctx = tools.WithCallMeta(ctx, req.CallID, req.Tool)
	var toolPol *tools.ExecutionPolicy
	if req.ExecutionPolicy != nil {
		toolPol = &tools.ExecutionPolicy{
			Posture:                 req.ExecutionPolicy.Posture,
			PlaintextSecrets:        req.ExecutionPolicy.PlaintextSecrets,
			RemoteConfigApproval:    req.ExecutionPolicy.RemoteConfigApproval,
			HighRiskConfirm:         req.ExecutionPolicy.HighRiskConfirm,
			WorkspaceSensitiveFiles: req.ExecutionPolicy.WorkspaceSensitiveFiles,
			ProtectedBranchOps:      req.ExecutionPolicy.ProtectedBranchOps,
			SettingsURL:             req.ExecutionPolicy.SettingsURL,
		}
	}
	ctx, warnCol := tools.WithExecutionPolicy(ctx, toolPol)
	res := a.Executor.Execute(ctx, req.Tool, req.Arguments, callerMode)
	wireWarnings := warnCol.Snapshot()
	text := res.Text
	if a.Redactor != nil {
		text = a.Redactor.RedactString(text)
	}
	if emitChunk != nil && text != "" {
		emitChunk("stdout", truncateTailUTF8(tools.MaskLeaseHandles(text), 2048))
	}
	images := make([]protocol.CallImage, 0, len(res.Images))
	for _, img := range res.Images {
		images = append(images, protocol.CallImage{MIMEType: img.MIMEType, Data: img.Data})
	}
	meta := res.Telemetry
	var topErrCode protocol.ErrorCode
	if res.IsError {
		if errors.Is(ctx.Err(), context.Canceled) {
			topErrCode = protocol.ErrCodeKilled
		} else if meta.ErrorCode != "" {
			topErrCode = protocol.ErrorCode(meta.ErrorCode)
		}
	}
	return protocol.CallResult{
		Text:      text,
		Images:    images,
		IsError:   res.IsError,
		ErrorCode: topErrCode,
		Warnings:  wireWarnings,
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

// Workspaces returns non-sensitive summaries of local workspaces and active multi-repo workdirs
// so control-plane heartbeat routing can resolve both workspace_id and workdir_id (wd_*).
func (a *ToolsExecutorAdapter) Workspaces() []protocol.WorkspaceBrief {
	var out []protocol.WorkspaceBrief
	if a.Registry != nil {
		list := a.Registry.List()
		out = make([]protocol.WorkspaceBrief, 0, len(list))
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
	}
	if a.Workdirs != nil && len(out) < protocol.MaxWorkspacesPerAgent {
		for _, wd := range a.Workdirs.ListWorkdirs(context.Background(), false) {
			if len(out) >= protocol.MaxWorkspacesPerAgent {
				break
			}
			var wtIDs []string
			if len(wd.Worktrees) > 0 {
				wtIDs = make([]string, 0, len(wd.Worktrees))
				for _, wt := range wd.Worktrees {
					id := strings.TrimSpace(wt.ID)
					if id == "" {
						continue
					}
					wtIDs = append(wtIDs, id)
				}
				slices.Sort(wtIDs)
				if len(wtIDs) > protocol.MaxWorktreesPerWorkdirBrief {
					wtIDs = wtIDs[:protocol.MaxWorktreesPerWorkdirBrief]
				}
			}
			out = append(out, protocol.WorkspaceBrief{
				ID:        wd.ID,
				Mode:      string(wd.Mode),
				Kind:      "workdir",
				Worktrees: wtIDs,
			})
		}
	}
	return out
}

// RunningTaskIDs reports active background run_command task IDs across workspaces.
func (a *ToolsExecutorAdapter) RunningTaskIDs() []string {
	if a == nil || a.Executor == nil {
		return nil
	}
	return a.Executor.RunningTaskIDs()
}

// KillTask cancels an active background task triggered by a control-plane task_kill event.
func (a *ToolsExecutorAdapter) KillTask(taskID string) bool {
	if a == nil || a.Executor == nil {
		return false
	}
	return a.Executor.KillTask(taskID)
}
