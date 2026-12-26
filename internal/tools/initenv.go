package tools

import (
	"context"
	"errors"
	"strings"

	"github.com/dervgen/graft-client/internal/devenv"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

var (
	// ErrInitEnvUnavailable indicates host-side workspace dev env initialization is disabled or unconfigured.
	ErrInitEnvUnavailable = errors.New("tools: init_workspace_env unavailable")
	// ErrInitEnvInvalid indicates invalid workspace initenv parameters.
	ErrInitEnvInvalid = errors.New("tools: invalid init_workspace_env request")
	// ErrInitEnvBusy indicates an active run_command task prevents initializing the workspace.
	ErrInitEnvBusy = errors.New("tools: workspace busy with active task")
	// ErrInitEnvBaselineImmutable indicates init_workspace_env was targeted at an immutable baseline.
	ErrInitEnvBaselineImmutable = errors.New("tools: workspace is an immutable baseline")
	// ErrInitEnvModeDenied indicates init_workspace_env was targeted at a read-only workspace.
	ErrInitEnvModeDenied = errors.New("tools: workspace permission mode does not allow init_workspace_env")
)

// InitEnvRequest configures host-side dev environment setup for an isolated workspace via MCP.
type InitEnvRequest struct {
	ConfigureBazelRC         *bool
	WorkspaceID              string
	BazelVersion             string
	Profiles                 []string
	Prewarm                  bool
	InstallMissingToolchains bool
}

// InitEnvBridge exposes host-side workspace environment setup (caches, .bazelrc.user, safe prewarm)
// without granting bwrap network access or arbitrary shell execution.
type InitEnvBridge interface {
	InitWorkspaceEnv(ctx context.Context, req InitEnvRequest) (devenv.InitWorkspaceResult, error)
}

func (e *Executor) execInitWorkspaceEnv(ctx context.Context, ws workspace.Workspace, args map[string]any, effectiveMode workspace.PermissionMode) CallResult {
	if !e.cfg.Capabilities.AllowMCPInitEnv || e.cfg.InitEnv == nil {
		return errorResultWithCode(toolspec.ErrCodeInitEnvUnavailable, "init_workspace_env is disabled on this server (--allow-mcp-initenv=false; servers default to code browsing/editing without local compile toolchains — run builds/tests on remote SSH/Colab runners or ask an operator to enable GRAFT_ALLOW_MCP_INITENV=true)")
	}

	profiles, err := parseOptionalStringSlice(args, "profiles")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}

	var cfgBazel *bool
	if raw, exists := args["configure_bazelrc"]; exists && raw != nil {
		b, ok := raw.(bool)
		if !ok {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"configure_bazelrc\" must be a boolean")
		}
		cfgBazel = &b
	}

	prewarm := optionalBool(args, "prewarm", false)
	installMissing := optionalBool(args, "install_missing_toolchains", false)
	if (prewarm || installMissing) && !effectiveMode.Allows(workspace.ModeExec) {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: init_workspace_env with prewarm or install_missing_toolchains requires exec mode (effective mode is %q)", effectiveMode)
	}

	res, err := e.cfg.InitEnv.InitWorkspaceEnv(ctx, InitEnvRequest{
		WorkspaceID:              ws.ID,
		Profiles:                 profiles,
		BazelVersion:             strings.TrimSpace(optionalString(args, "bazel_version", "")),
		ConfigureBazelRC:         cfgBazel,
		Prewarm:                  prewarm,
		InstallMissingToolchains: installMissing,
	})
	if err != nil {
		return errorResultWithCode(classifyInitEnvError(err), "%s", err.Error())
	}

	return jsonResultWithTelemetry(res, toolspec.CallTelemetry{
		Action: "init_env",
		Engine: "devenv",
	})
}

func parseOptionalStringSlice(args map[string]any, key string) ([]string, error) {
	raw, exists := args[key]
	if !exists || raw == nil {
		return nil, nil
	}
	switch v := raw.(type) {
	case []string:
		return v, nil
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, errors.New("parameter \"" + key + "\" must be an array of strings")
			}
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		return out, nil
	case string:
		var out []string
		for _, part := range strings.Split(v, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		return out, nil
	default:
		return nil, errors.New("parameter \"" + key + "\" must be an array of strings")
	}
}

func classifyInitEnvError(err error) toolspec.ErrorCode {
	switch {
	case errors.Is(err, ErrInitEnvUnavailable):
		return toolspec.ErrCodeInitEnvUnavailable
	case errors.Is(err, ErrInitEnvInvalid), errors.Is(err, devenv.ErrInvalidRequest):
		return toolspec.ErrCodeInvalidParams
	case errors.Is(err, ErrInitEnvBusy):
		return toolspec.ErrCodeBusyTask
	case errors.Is(err, ErrInitEnvBaselineImmutable):
		return toolspec.ErrCodeBaselineImmutable
	case errors.Is(err, ErrInitEnvModeDenied):
		return toolspec.ErrCodeModeDenied
	case errors.Is(err, workspace.ErrNotFound):
		return toolspec.ErrCodeWSNotFound
	default:
		return toolspec.ErrCodeInternal
	}
}
