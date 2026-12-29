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

// Workdir-specific RFC-0026 error codes.
const (
	ErrCodeWorktreeNotFound     toolspec.ErrorCode = "E_WORKTREE_NOT_FOUND"
	ErrCodeWorkdirQuotaExceeded toolspec.ErrorCode = "E_WORKDIR_QUOTA_EXCEEDED"
)

func classifyWorkdirToolError(err error) toolspec.ErrorCode {
	if err == nil {
		return toolspec.ErrCodeOK
	}
	var wte *WorkdirToolError
	if errors.As(err, &wte) && wte.Code != "" {
		return wte.Code
	}
	return toolspec.ErrCodeInternal
}

func parseWorkdirRoMounts(raw any) ([]WorkdirRoMountInput, error) {
	if raw == nil {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, errors.New("parameter \"ro_mounts\" must be an array")
	}
	out := make([]WorkdirRoMountInput, 0, len(list))
	for i, item := range list {
		switch v := item.(type) {
		case string:
			ref := strings.TrimSpace(v)
			if ref == "" {
				continue
			}
			sourceID, alias, hasColon := strings.Cut(ref, ":")
			if hasColon {
				sourceID = strings.TrimSpace(sourceID)
				alias = strings.TrimSpace(alias)
				if sourceID == "" || alias == "" || strings.Contains(alias, ":") {
					return nil, fmt.Errorf("ro_mounts[%d] invalid '<workspace_id>:<alias>' syntax %q", i, ref)
				}
				out = append(out, WorkdirRoMountInput{SourceWorkspaceID: sourceID, Alias: alias})
			} else {
				out = append(out, WorkdirRoMountInput{SourceWorkspaceID: ref})
			}
		case map[string]any:
			fetch, fErr := parseOptionalBool(v, "fetch", false)
			if fErr != nil {
				return nil, fmt.Errorf("ro_mounts[%d]: %w", i, fErr)
			}
			m := WorkdirRoMountInput{
				Alias:             strings.TrimSpace(optionalString(v, "alias", "")),
				Repo:              strings.TrimSpace(optionalString(v, "repo", "")),
				SourceWorkspaceID: strings.TrimSpace(optionalString(v, "source_workspace_id", "")),
				SHA:               strings.TrimSpace(optionalString(v, "sha", "")),
				Ref:               strings.TrimSpace(optionalString(v, "ref", "")),
				Fetch:             fetch,
			}
			if m.Alias == "" && m.Repo == "" && m.SourceWorkspaceID == "" {
				return nil, fmt.Errorf("ro_mounts[%d] must specify source_workspace_id, repo, or alias", i)
			}
			out = append(out, m)
		default:
			return nil, fmt.Errorf("ro_mounts[%d] must be a string or object", i)
		}
	}
	return out, nil
}

func parseWorkdirWorktreeItem(m map[string]any) (WorkdirWorktreeInput, error) {
	backend := strings.TrimSpace(optionalString(m, "backend", ""))
	if backend == "" {
		backend = strings.TrimSpace(optionalString(m, "storage_backend", ""))
	}
	fetch, err := parseOptionalBool(m, "fetch", false)
	if err != nil {
		return WorkdirWorktreeInput{}, err
	}
	wt := WorkdirWorktreeInput{
		Alias:             strings.TrimSpace(optionalString(m, "alias", "")),
		Repo:              strings.TrimSpace(optionalString(m, "repo", "")),
		SourceWorkspaceID: strings.TrimSpace(optionalString(m, "source_workspace_id", "")),
		SHA:               strings.TrimSpace(optionalString(m, "sha", "")),
		Ref:               strings.TrimSpace(optionalString(m, "ref", "")),
		Branch:            strings.TrimSpace(optionalString(m, "branch", "")),
		Backend:           backend,
		Fetch:             fetch,
	}
	if wt.Alias == "" && wt.Repo == "" && wt.SourceWorkspaceID == "" {
		return WorkdirWorktreeInput{}, errors.New("worktree must specify source_workspace_id, repo, or alias")
	}
	return wt, nil
}

func parseWorkdirWorktrees(raw any) ([]WorkdirWorktreeInput, error) {
	if raw == nil {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, errors.New("parameter \"worktrees\" must be an array")
	}
	out := make([]WorkdirWorktreeInput, 0, len(list))
	for i, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("worktrees[%d] must be an object", i)
		}
		wt, err := parseWorkdirWorktreeItem(m)
		if err != nil {
			return nil, fmt.Errorf("worktrees[%d]: %w", i, err)
		}
		out = append(out, wt)
	}
	return out, nil
}

func parseOptionalTTLSeconds(args map[string]any) (time.Duration, error) {
	if rawTTL, exists := args["ttl"]; exists && rawTTL != nil {
		s, ok := rawTTL.(string)
		if !ok {
			return 0, errors.New("parameter \"ttl\" must be a duration string")
		}
		clean := strings.TrimSpace(s)
		if clean != "" {
			d, err := time.ParseDuration(clean)
			if err != nil || d <= 0 {
				return 0, fmt.Errorf("parameter \"ttl\" must be a positive duration string: %q", s)
			}
			return d, nil
		}
	}
	raw, exists := args["ttl_seconds"]
	if !exists || raw == nil {
		return 0, nil
	}
	switch v := raw.(type) {
	case float64:
		if v <= 0 {
			return 0, errors.New("parameter \"ttl_seconds\" must be positive")
		}
		return time.Duration(v) * time.Second, nil
	case int:
		if v <= 0 {
			return 0, errors.New("parameter \"ttl_seconds\" must be positive")
		}
		return time.Duration(v) * time.Second, nil
	case int64:
		if v <= 0 {
			return 0, errors.New("parameter \"ttl_seconds\" must be positive")
		}
		return time.Duration(v) * time.Second, nil
	default:
		return 0, errors.New("parameter \"ttl_seconds\" must be a number")
	}
}

func (e *Executor) execCreateWorkdir(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	if e.cfg.Workdirs == nil {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "create_workdir is unavailable: workdir manager is not configured")
	}
	purpose := workspace.SanitizePurpose(optionalString(args, "purpose", ""))
	if purpose == "" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"purpose\" is required")
	}
	mode := ceiling
	if rawMode := strings.TrimSpace(optionalString(args, "mode", "")); rawMode != "" {
		parsedMode, err := workspace.ParseMode(rawMode)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		if !ceiling.Allows(parsedMode) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: requested mode %q exceeds caller ceiling %q", parsedMode, ceiling)
		}
		mode = parsedMode
	}
	ttl, err := parseOptionalTTLSeconds(args)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	pinned, err := parseOptionalBool(args, "pinned", false)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	roMounts, err := parseWorkdirRoMounts(args["ro_mounts"])
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	worktrees, err := parseWorkdirWorktrees(args["worktrees"])
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	owner := SessionOwnerFromContext(ctx)
	sessionID := owner.DisplayID()
	if owner.IsEmpty() {
		sessionID = strings.TrimSpace(optionalString(args, "session_id", ""))
	}
	res, err := e.cfg.Workdirs.CreateWorkdir(ctx, CreateWorkdirInput{
		Purpose:   purpose,
		Mode:      mode,
		TTL:       ttl,
		SessionID: sessionID,
		Owner:     owner,
		Pinned:    pinned,
		RoMounts:  roMounts,
		Worktrees: worktrees,
	})
	if err != nil {
		return errorResultWithCode(classifyWorkdirToolError(err), "%s", err.Error())
	}
	return jsonResult(res)
}

func (e *Executor) execAddWorktree(ctx context.Context, args map[string]any) CallResult {
	if e.cfg.Workdirs == nil {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "add_worktree is unavailable: workdir manager is not configured")
	}
	workdirID, err := requiredString(args, "workdir_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	wt, err := parseWorkdirWorktreeItem(args)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	res, err := e.cfg.Workdirs.AddWorktree(ctx, AddWorktreeInput{
		WorkdirID: strings.TrimSpace(workdirID),
		Worktree:  wt,
	})
	if err != nil {
		return errorResultWithCode(classifyWorkdirToolError(err), "%s", err.Error())
	}
	return jsonResult(res)
}

func (e *Executor) execRemoveWorktree(ctx context.Context, args map[string]any) CallResult {
	if e.cfg.Workdirs == nil {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "remove_worktree is unavailable: workdir manager is not configured")
	}
	workdirID, err := requiredString(args, "workdir_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	aliasOrID := strings.TrimSpace(optionalString(args, "alias", ""))
	if aliasOrID == "" {
		aliasOrID = strings.TrimSpace(optionalString(args, "worktree_id", ""))
	}
	if aliasOrID == "" {
		aliasOrID = strings.TrimSpace(optionalString(args, "repo", ""))
	}
	if aliasOrID == "" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "either \"alias\", \"worktree_id\", or \"repo\" is required")
	}
	force, err := parseOptionalBool(args, "force", false)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	keepBranch, err := parseOptionalBool(args, "keep_branch", false)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	deleteBranch := !keepBranch
	if _, hasDelete := args["delete_branch"]; hasDelete {
		deleteBranch, err = parseOptionalBool(args, "delete_branch", deleteBranch)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
	}
	res, err := e.cfg.Workdirs.RemoveWorktree(ctx, RemoveWorktreeInput{
		WorkdirID:    strings.TrimSpace(workdirID),
		AliasOrID:    aliasOrID,
		Force:        force,
		DeleteBranch: deleteBranch,
	})
	if err != nil {
		return errorResultWithCode(classifyWorkdirToolError(err), "%s", err.Error())
	}
	return jsonResult(res)
}

func (e *Executor) execDeleteWorkdir(ctx context.Context, args map[string]any) CallResult {
	if e.cfg.Workdirs == nil {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "delete_workdir is unavailable: workdir manager is not configured")
	}
	workdirID, err := requiredString(args, "workdir_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	force, err := parseOptionalBool(args, "force", false)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	keepBranches, err := parseOptionalBool(args, "keep_branches", false)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	deleteBranches := !keepBranches
	if _, hasDelete := args["delete_branches"]; hasDelete {
		deleteBranches, err = parseOptionalBool(args, "delete_branches", deleteBranches)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
	}
	res, err := e.cfg.Workdirs.DeleteWorkdir(ctx, DeleteWorkdirInput{
		WorkdirID:      strings.TrimSpace(workdirID),
		Force:          force,
		DeleteBranches: deleteBranches,
	})
	if err != nil {
		return errorResultWithCode(classifyWorkdirToolError(err), "%s", err.Error())
	}
	return jsonResult(res)
}

func (e *Executor) execPruneWorkdirs(ctx context.Context, args map[string]any) CallResult {
	if e.cfg.Workdirs == nil {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "prune_workdirs is unavailable: workdir manager is not configured")
	}
	scope := strings.ToLower(strings.TrimSpace(optionalString(args, "scope", "")))
	if scope == "" {
		mergedOnly, mErr := parseOptionalBool(args, "merged_only", false)
		if mErr != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", mErr.Error())
		}
		expiredOnly, eErr := parseOptionalBool(args, "expired_only", false)
		if eErr != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", eErr.Error())
		}
		switch {
		case mergedOnly && !expiredOnly:
			scope = "merged"
		default:
			scope = "expired"
		}
	}
	switch scope {
	case "expired", "merged", "clean", "all":
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported prune scope %q (expected expired, merged, clean, or all)", scope)
	}
	dryRun, err := parseOptionalBool(args, "dry_run", false)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	res, err := e.cfg.Workdirs.PruneWorkdirs(ctx, PruneWorkdirsInput{
		Scope:  scope,
		DryRun: dryRun,
	})
	if err != nil {
		return errorResultWithCode(classifyWorkdirToolError(err), "%s", err.Error())
	}
	return jsonResult(res)
}
