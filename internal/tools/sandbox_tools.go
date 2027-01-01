package tools

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

// SandboxListRequest configures listing managed workspaces, workdirs, and orphans.
type SandboxListRequest struct {
	Kind            string
	State           string
	Repo            string
	Offset          int
	Limit           int
	IncludeDirty    bool
	IncludeWorkdirs bool
	IncludeDisk     bool
}

// SandboxCleanupRequest configures reclaiming workspaces, workdirs, orphans, trash, and snapshots.
type SandboxCleanupRequest struct {
	Scope          string
	Repo           string
	WorkspaceIDs   []string
	Force          bool
	DeleteBranches bool
	CheckRemotePR  bool
	DryRun         bool
}

// SandboxLimitsPatch carries optional live updates to sandbox capacity and auto-GC settings.
type SandboxLimitsPatch struct {
	MaxWorkspaces         *int
	MaxWorkdirs           *int
	WorkspaceTTLHours     *int
	WorkspaceIdleTTLHours *int
	AutoGCIntervalMinutes *int
	AutoCleanupMergedPR   *bool
	DryRun                bool
}

// SandboxBridge bridges host-side sandbox maintenance, workspace/workdir GC, and live
// capacity configuration into internal/tools without creating circular imports.
type SandboxBridge interface {
	Status(ctx context.Context) (any, error)
	List(ctx context.Context, req SandboxListRequest) (any, error)
	Cleanup(ctx context.Context, req SandboxCleanupRequest) (any, error)
	SetPinned(ctx context.Context, targetID string, pinned bool) (any, error)
	ExtendTTL(ctx context.Context, targetID string, ttl time.Duration) (any, error)
	GetLimits(ctx context.Context) (any, error)
	SetLimits(ctx context.Context, patch SandboxLimitsPatch) (any, error)
	ListTrash(ctx context.Context) (any, error)
	PurgeTrash(ctx context.Context, dryRun bool) (any, error)
	MaxWorkspaces() int
}

func parseOptionalBoundedInt(args map[string]any, key string, minVal, maxVal int) (*int, error) {
	raw, exists := args[key]
	if !exists || raw == nil {
		return nil, nil
	}
	var v int
	switch n := raw.(type) {
	case float64:
		if float64(int(n)) != n {
			return nil, fmt.Errorf("parameter %q must be an integer", key)
		}
		v = int(n)
	case int:
		v = n
	case int64:
		v = int(n)
	default:
		return nil, fmt.Errorf("parameter %q must be an integer", key)
	}
	if v < minVal || v > maxVal {
		return nil, fmt.Errorf("parameter %q must be between %d and %d (got %d)", key, minVal, maxVal, v)
	}
	return &v, nil
}

func parseOptionalBoolPtr(args map[string]any, key string) (*bool, error) {
	raw, exists := args[key]
	if !exists || raw == nil {
		return nil, nil
	}
	b, ok := raw.(bool)
	if !ok {
		return nil, fmt.Errorf("parameter %q must be a boolean", key)
	}
	return &b, nil
}

func (e *Executor) execSandboxManage(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	if e.cfg.Sandbox == nil {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "sandbox_manage is unavailable: sandbox manager is not configured")
	}
	action, err := requiredString(args, "action")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	action = strings.ToLower(strings.TrimSpace(action))

	requireWrite := func() (CallResult, bool) {
		if !ceiling.Allows(workspace.ModeWrite) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: sandbox_manage(%s) requires write mode (ceiling is %q)", action, ceiling), false
		}
		return CallResult{}, true
	}

	switch action {
	case "status":
		res, err := e.cfg.Sandbox.Status(ctx)
		if err != nil {
			return errorResultWithCode(classifyWorkdirToolError(err), "%s", err.Error())
		}
		return jsonResultWithTelemetry(res, toolspec.CallTelemetry{Action: "sandbox_status", Engine: "sandbox"})

	case "list":
		kind := strings.ToLower(strings.TrimSpace(optionalString(args, "kind", "all")))
		switch kind {
		case "", "all", "session", "baseline":
			if kind == "" {
				kind = "all"
			}
		default:
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported kind %q (expected all, session, or baseline)", kind)
		}
		state := strings.ToLower(strings.TrimSpace(optionalString(args, "state", "all")))
		switch state {
		case "", "all", "active", "expired", "merged", "idle":
			if state == "" {
				state = "all"
			}
		default:
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported state %q (expected all, active, expired, merged, or idle)", state)
		}
		includeDirty, err := parseOptionalBool(args, "include_dirty", false)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		includeWorkdirs, err := parseOptionalBool(args, "include_workdirs", true)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		includeDisk, err := parseOptionalBool(args, "include_disk", false)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		offsetPtr, err := parseOptionalBoundedInt(args, "offset", 0, 100000)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		limitPtr, err := parseOptionalBoundedInt(args, "limit", 1, 200)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		offset := 0
		if offsetPtr != nil {
			offset = *offsetPtr
		}
		limit := 50
		if limitPtr != nil {
			limit = *limitPtr
		}
		res, err := e.cfg.Sandbox.List(ctx, SandboxListRequest{
			Kind:            kind,
			State:           state,
			Repo:            strings.TrimSpace(optionalString(args, "repo", "")),
			Offset:          offset,
			Limit:           limit,
			IncludeDirty:    includeDirty,
			IncludeWorkdirs: includeWorkdirs,
			IncludeDisk:     includeDisk,
		})
		if err != nil {
			return errorResultWithCode(classifyWorkdirToolError(err), "%s", err.Error())
		}
		return jsonResultWithTelemetry(res, toolspec.CallTelemetry{Action: "sandbox_list", Engine: "sandbox"})

	case "cleanup", "prune", "delete", "gc_now":
		if deny, ok := requireWrite(); !ok {
			return deny
		}
		scope := strings.ToLower(strings.TrimSpace(optionalString(args, "scope", "")))
		if action == "gc_now" {
			scope = "all"
		}
		ids, err := parseOptionalStringSlice(args, "workspace_ids")
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		if singleWS := strings.TrimSpace(optionalString(args, "workspace_id", "")); singleWS != "" {
			ids = append(ids, singleWS)
		}
		if singleWD := strings.TrimSpace(optionalString(args, "workdir_id", "")); singleWD != "" {
			ids = append(ids, singleWD)
		}
		if action == "delete" {
			if len(ids) == 0 {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "sandbox_manage(delete) requires workspace_id, workdir_id, or workspace_ids")
			}
			scope = "explicit"
		} else if len(ids) > 0 && scope == "" {
			scope = "explicit"
		} else if scope == "" {
			scope = "auto"
		}
		switch scope {
		case "auto", "expired", "merged", "idle", "clean", "orphans", "duplicates", "all", "explicit":
		default:
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported cleanup scope %q (expected auto, expired, merged, idle, clean, orphans, duplicates, or all)", scope)
		}
		force, err := parseOptionalBool(args, "force", false)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		deleteBranches, err := parseOptionalBool(args, "delete_branches", true)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		checkRemotePR, err := parseOptionalBool(args, "check_remote_pr", action == "gc_now" || scope == "merged")
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		dryRun, err := parseOptionalBool(args, "dry_run", false)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		res, err := e.cfg.Sandbox.Cleanup(ctx, SandboxCleanupRequest{
			Scope:          scope,
			Repo:           strings.TrimSpace(optionalString(args, "repo", "")),
			WorkspaceIDs:   ids,
			Force:          force,
			DeleteBranches: deleteBranches,
			CheckRemotePR:  checkRemotePR,
			DryRun:         dryRun,
		})
		if err != nil {
			return errorResultWithCode(classifyWorkdirToolError(err), "%s", err.Error())
		}
		return jsonResultWithTelemetry(res, toolspec.CallTelemetry{Action: "sandbox_" + action, Engine: "sandbox"})

	case "pin", "unpin":
		if deny, ok := requireWrite(); !ok {
			return deny
		}
		targetID := strings.TrimSpace(optionalString(args, "workspace_id", ""))
		if targetID == "" {
			targetID = strings.TrimSpace(optionalString(args, "workdir_id", ""))
		}
		if targetID == "" {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "sandbox_manage(%s) requires workspace_id or workdir_id", action)
		}
		res, err := e.cfg.Sandbox.SetPinned(ctx, targetID, action == "pin")
		if err != nil {
			return errorResultWithCode(classifyWorkdirToolError(err), "%s", err.Error())
		}
		return jsonResultWithTelemetry(res, toolspec.CallTelemetry{Action: "sandbox_" + action, Engine: "sandbox"})

	case "extend_ttl":
		if deny, ok := requireWrite(); !ok {
			return deny
		}
		targetID := strings.TrimSpace(optionalString(args, "workspace_id", ""))
		if targetID == "" {
			targetID = strings.TrimSpace(optionalString(args, "workdir_id", ""))
		}
		if targetID == "" {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "sandbox_manage(extend_ttl) requires workspace_id or workdir_id")
		}
		ttl, err := parseSandboxTTL(args)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		res, err := e.cfg.Sandbox.ExtendTTL(ctx, targetID, ttl)
		if err != nil {
			return errorResultWithCode(classifyWorkdirToolError(err), "%s", err.Error())
		}
		return jsonResultWithTelemetry(res, toolspec.CallTelemetry{Action: "sandbox_extend_ttl", Engine: "sandbox"})

	case "get_limits":
		res, err := e.cfg.Sandbox.GetLimits(ctx)
		if err != nil {
			return errorResultWithCode(classifyWorkdirToolError(err), "%s", err.Error())
		}
		return jsonResultWithTelemetry(res, toolspec.CallTelemetry{Action: "sandbox_get_limits", Engine: "sandbox"})

	case "set_limits":
		if deny, ok := requireWrite(); !ok {
			return deny
		}
		maxWS, err := parseOptionalBoundedInt(args, "max_workspaces", 1, 512)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		maxWD, err := parseOptionalBoundedInt(args, "max_workdirs", 1, 512)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		ttlHours, err := parseOptionalBoundedInt(args, "workspace_ttl_hours", 1, 720)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		idleHours, err := parseOptionalBoundedInt(args, "workspace_idle_ttl_hours", 1, 720)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		gcInterval, err := parseOptionalBoundedInt(args, "auto_gc_interval_minutes", 1, 1440)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		autoMerged, err := parseOptionalBoolPtr(args, "auto_cleanup_merged_pr")
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		dryRun, err := parseOptionalBool(args, "dry_run", false)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		if maxWS == nil && maxWD == nil && ttlHours == nil && idleHours == nil && gcInterval == nil && autoMerged == nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "specify at least one limit field (max_workspaces, max_workdirs, workspace_ttl_hours, workspace_idle_ttl_hours, auto_gc_interval_minutes, or auto_cleanup_merged_pr)")
		}
		res, err := e.cfg.Sandbox.SetLimits(ctx, SandboxLimitsPatch{
			MaxWorkspaces:         maxWS,
			MaxWorkdirs:           maxWD,
			WorkspaceTTLHours:     ttlHours,
			WorkspaceIdleTTLHours: idleHours,
			AutoGCIntervalMinutes: gcInterval,
			AutoCleanupMergedPR:   autoMerged,
			DryRun:                dryRun,
		})
		if err != nil {
			return errorResultWithCode(classifyWorkdirToolError(err), "%s", err.Error())
		}
		return jsonResultWithTelemetry(res, toolspec.CallTelemetry{Action: "sandbox_set_limits", Engine: "sandbox"})

	case "list_trash":
		res, err := e.cfg.Sandbox.ListTrash(ctx)
		if err != nil {
			return errorResultWithCode(classifyWorkdirToolError(err), "%s", err.Error())
		}
		return jsonResultWithTelemetry(res, toolspec.CallTelemetry{Action: "sandbox_list_trash", Engine: "sandbox"})

	case "purge_trash":
		if deny, ok := requireWrite(); !ok {
			return deny
		}
		dryRun, err := parseOptionalBool(args, "dry_run", false)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		res, err := e.cfg.Sandbox.PurgeTrash(ctx, dryRun)
		if err != nil {
			return errorResultWithCode(classifyWorkdirToolError(err), "%s", err.Error())
		}
		return jsonResultWithTelemetry(res, toolspec.CallTelemetry{Action: "sandbox_purge_trash", Engine: "sandbox"})

	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported sandbox_manage action %q", action)
	}
}

func parseSandboxTTL(args map[string]any) (time.Duration, error) {
	if rawHours, exists := args["ttl_hours"]; exists && rawHours != nil {
		hPtr, err := parseOptionalBoundedInt(args, "ttl_hours", 1, 720)
		if err != nil {
			return 0, err
		}
		if hPtr != nil {
			return time.Duration(*hPtr) * time.Hour, nil
		}
	}
	d, err := parseOptionalTTLSeconds(args)
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, errors.New("either \"ttl\" (e.g. '24h') or \"ttl_hours\" (1..720) is required")
	}
	if d > 720*time.Hour {
		return 0, errors.New("ttl cannot exceed 720h (30 days)")
	}
	return d, nil
}
