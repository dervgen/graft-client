package tools

import (
	"context"
	"errors"
	"strings"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

// ErrDevEnvUnavailable indicates host-side dev_env management is unavailable or disabled.
var ErrDevEnvUnavailable = errors.New("tools: dev_env bridge unavailable")

// ErrDevEnvDenied indicates a policy gate blocked a dev_env mutation.
var ErrDevEnvDenied = errors.New("tools: dev_env operation denied")

// DevEnvToolError carries a typed ErrorCode across the agent->tools bridge boundary.
type DevEnvToolError struct {
	Code toolspec.ErrorCode
	Msg  string
}

func (e *DevEnvToolError) Error() string {
	if e == nil {
		return ""
	}
	return e.Msg
}

// DevEnvRequest carries parameters for RFC-0027 dev_env actions.
type DevEnvRequest struct {
	Mirrors      map[string]string
	Versions     map[string]string
	Action       string
	MirrorPreset string
	HTTPProxy    string
	HTTPSProxy   string
	NoProxy      string
	WorkspaceID  string
	Toolchains   []string
	Ecosystems   []string
	Confirm      bool
}

// DevEnvBridge implements host-side toolchain inspection, mirror/proxy diagnostics
// and configuration, and allowlisted toolchain installation (RFC-0027).
type DevEnvBridge interface {
	HandleDevEnv(ctx context.Context, req DevEnvRequest) (any, error)
}

func parseOptionalStringMap(args map[string]any, key string) (map[string]string, error) {
	raw, exists := args[key]
	if !exists || raw == nil {
		return nil, nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("parameter \"" + key + "\" must be an object mapping strings to strings")
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		s, ok := v.(string)
		if !ok {
			return nil, errors.New("parameter \"" + key + "." + k + "\" must be a string")
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(s)
	}
	return out, nil
}

func (e *Executor) execDevEnv(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	if !e.cfg.Capabilities.AllowMCPInitEnv {
		return errorResultWithCode(toolspec.ErrCodeInitEnvUnavailable, "dev_env is disabled on this agent (allow_initenv=false)")
	}
	action, err := requiredString(args, "action")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	action = strings.ToLower(strings.TrimSpace(action))

	switch action {
	case "list_catalog":
		return jsonResultWithTelemetry(map[string]any{
			"toolchains": toolspec.BuiltinToolchains(),
			"ecosystems": toolspec.CuratedMirrorEcosystems(),
		}, toolspec.CallTelemetry{Action: "dev_env_list_catalog", Engine: "devenv"})
	case "doctor", "net_diagnose", "mirror_get", "proxy_get", "plan":
	case "mirror_set":
		if !ceiling.Allows(workspace.ModeWrite) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: dev_env(mirror_set) requires write mode (ceiling is %q)", ceiling)
		}
	case "proxy_set":
		if !ceiling.Allows(workspace.ModeWrite) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: dev_env(proxy_set) requires write mode (ceiling is %q)", ceiling)
		}
		if !optionalBool(args, "confirm", false) && RequireConfirmOrWarn(ctx, "dev_env(proxy_set)") {
			return errorResultWithCode(toolspec.ErrCodeConfirmRequired, "dev_env(proxy_set) requires confirm=true (Tier C)")
		}
	case "install", "upgrade":
		if !ceiling.Allows(workspace.ModeExec) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: dev_env(%s) requires exec mode (ceiling is %q)", action, ceiling)
		}
	case "init_workspace":
		if e.cfg.InitEnv == nil {
			return errorResultWithCode(toolspec.ErrCodeInitEnvUnavailable, "init_workspace_env bridge is not configured")
		}
		wsID, wsErr := requiredString(args, "workspace_id")
		if wsErr != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", wsErr.Error())
		}
		ws, gErr := e.cfg.Registry.Get(wsID)
		if gErr != nil {
			return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(gErr), "%s", gErr.Error())
		}
		effectiveMode := workspace.CapMode(ceiling, ws.Mode)
		if !effectiveMode.Allows(workspace.ModeWrite) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: workspace %q mode %q does not allow dev_env(init_workspace)", ws.ID, ws.Mode)
		}
		if isReadOnlyBaseline(ws) {
			return errorResultWithCode(toolspec.ErrCodeBaselineImmutable, "workspace %q is an immutable baseline; fork first", ws.ID)
		}
		if e.leases != nil {
			if _, lErr := e.leases.CheckAccessWithHandle(ws.ID, SessionOwnerFromContext(ctx), optionalString(args, "lease_handle", "")); lErr != nil {
				return errorResultWithCode(toolspec.ErrCodeSessionMismatch, "%s", lErr.Error())
			}
		}
		return e.execInitWorkspaceEnv(ctx, ws, args, effectiveMode)
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported dev_env action %q", action)
	}

	if e.cfg.DevEnv == nil {
		return errorResultWithCode(toolspec.ErrCodeInitEnvUnavailable, "dev_env bridge is not configured")
	}
	toolchains, err := parseOptionalStringSlice(args, "toolchains")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	ecosystems, err := parseOptionalStringSlice(args, "ecosystems")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	mirrors, err := parseOptionalStringMap(args, "mirrors")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	versions, err := parseOptionalStringMap(args, "versions")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	res, err := e.cfg.DevEnv.HandleDevEnv(ctx, DevEnvRequest{
		Action:       action,
		Toolchains:   toolchains,
		Ecosystems:   ecosystems,
		MirrorPreset: strings.ToLower(strings.TrimSpace(optionalString(args, "mirror_preset", ""))),
		Mirrors:      mirrors,
		HTTPProxy:    strings.TrimSpace(optionalString(args, "http_proxy", "")),
		HTTPSProxy:   strings.TrimSpace(optionalString(args, "https_proxy", "")),
		NoProxy:      strings.TrimSpace(optionalString(args, "no_proxy", "")),
		Versions:     versions,
		WorkspaceID:  strings.TrimSpace(optionalString(args, "workspace_id", "")),
		Confirm:      optionalBool(args, "confirm", false),
	})
	if err != nil {
		code := classifyDevEnvError(err)
		return errorResultWithCode(code, "%s", err.Error())
	}
	return jsonResultWithTelemetry(res, toolspec.CallTelemetry{
		Action: "dev_env_" + action,
		Engine: "devenv",
	})
}

func classifyDevEnvError(err error) toolspec.ErrorCode {
	if err == nil {
		return toolspec.ErrCodeOK
	}
	var dte *DevEnvToolError
	if errors.As(err, &dte) && dte.Code != "" {
		return dte.Code
	}
	switch {
	case errors.Is(err, ErrDevEnvUnavailable):
		return toolspec.ErrCodeInitEnvUnavailable
	case errors.Is(err, ErrDevEnvDenied):
		return toolspec.ErrCodeToolchainInstallDenied
	case errors.Is(err, ErrInitEnvInvalid):
		return toolspec.ErrCodeInvalidParams
	default:
		return toolspec.ErrCodeInternal
	}
}
