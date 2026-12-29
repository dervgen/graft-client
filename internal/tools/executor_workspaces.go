package tools

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

const (
	defaultListWorkspacesSessionLimit = 50
	maxListWorkspacesSessionLimit     = 200
)

type baselineWorkspaceView struct {
	workspace.Workspace
	AgeHours float64 `json:"age_hours"`
	Stale    bool    `json:"stale,omitempty"`
}

type sessionWorkspaceView struct {
	LastUsedAt time.Time                `json:"last_used_at,omitzero"`
	ExpiresAt  time.Time                `json:"expires_at,omitzero"`
	ID         string                   `json:"id"`
	Repo       string                   `json:"repo,omitempty"`
	Branch     string                   `json:"branch,omitempty"`
	Purpose    string                   `json:"purpose,omitempty"`
	ParentID   string                   `json:"parent_id,omitempty"`
	Mode       workspace.PermissionMode `json:"mode"`
	Pinned     bool                     `json:"pinned,omitempty"`
	IsCurrent  bool                     `json:"is_current,omitempty"`
}

func (e *Executor) baselineStaleAfter() time.Duration {
	if e == nil || e.cfg.BaselineStaleAfter == 0 {
		return defaultBaselineStaleAfter
	}
	if e.cfg.BaselineStaleAfter < 0 {
		return 0
	}
	return e.cfg.BaselineStaleAfter
}

func computeBaselineAge(ws workspace.Workspace, now time.Time, threshold time.Duration) (float64, bool) {
	ref := ws.SyncedAt
	if ref.IsZero() {
		ref = ws.CreatedAt
	}
	if ref.IsZero() {
		return 0, false
	}
	age := now.Sub(ref)
	if age < 0 {
		age = 0
	}
	ageHours := math.Round(age.Hours()*10) / 10
	stale := threshold > 0 && age >= threshold
	return ageHours, stale
}

func (e *Executor) execListWorkspaces(ctx context.Context, args map[string]any) CallResult {
	wantAll, err := parseOptionalBool(args, "all", false)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	repoFilter := strings.ToLower(strings.TrimSpace(optionalString(args, "repo", "")))
	limitPtr, err := parseOptionalBoundedInt(args, "limit", 1, maxListWorkspacesSessionLimit)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	limit := defaultListWorkspacesSessionLimit
	if limitPtr != nil {
		limit = *limitPtr
	}

	baselines, sessionCount := e.cfg.Registry.ListBaselines()
	now := time.Now().UTC()
	threshold := e.baselineStaleAfter()
	views := make([]baselineWorkspaceView, 0, len(baselines))
	staleCount := 0
	for _, ws := range baselines {
		ageHours, stale := computeBaselineAge(ws, now, threshold)
		if stale {
			staleCount++
		}
		views = append(views, baselineWorkspaceView{
			Workspace: ws,
			AgeHours:  ageHours,
			Stale:     stale,
		})
	}
	var mirrors []string
	if e.cfg.MirrorLister != nil {
		mirrors = e.cfg.MirrorLister(ctx)
	}
	if mirrors == nil {
		mirrors = []string{}
	}
	ghRead, _ := e.cfg.GitHubCapabilities()
	payload := map[string]any{
		"workspaces":           views,
		"count":                len(views),
		"active_session_count": sessionCount,
		"mirrors":              mirrors,
		"capabilities":         e.cfg.Capabilities.ToMap(),
	}

	caller := SessionOwnerFromContext(ctx)
	ownedIDs, fallbackCurrentWSID := e.leases.OwnedWorkspaceIDs(caller)
	if wantAll || len(ownedIDs) > 0 {
		allWS := e.cfg.Registry.List()
		// Determine is_current across owned active session workspaces by LastUsedAt DESC
		// (matching markCurrentWorkdirSummary semantics rather than LeaseStore.BoundAt).
		currentWSID := ""
		var bestOwnedTime time.Time
		for _, ws := range allWS {
			if ws.Kind.Normalized() != workspace.KindSession || ws.IsExpired(now) || !ownedIDs[ws.ID] {
				continue
			}
			t := ws.LastUsedAt
			if t.IsZero() {
				t = ws.CreatedAt
			}
			if currentWSID == "" || t.After(bestOwnedTime) || (t.Equal(bestOwnedTime) && ws.ID > currentWSID) {
				currentWSID = ws.ID
				bestOwnedTime = t
			}
		}
		if currentWSID == "" {
			currentWSID = fallbackCurrentWSID
		}
		sessionViews := make([]sessionWorkspaceView, 0)
		for _, ws := range allWS {
			if ws.Kind.Normalized() != workspace.KindSession || ws.IsExpired(now) {
				continue
			}
			if !wantAll && !ownedIDs[ws.ID] {
				continue
			}
			if wantAll && repoFilter != "" && !strings.Contains(strings.ToLower(ws.Repo), repoFilter) {
				continue
			}
			lastUsed := ws.LastUsedAt
			if lastUsed.IsZero() {
				lastUsed = ws.CreatedAt
			}
			sessionViews = append(sessionViews, sessionWorkspaceView{
				LastUsedAt: lastUsed,
				ExpiresAt:  ws.ExpiresAt,
				ID:         ws.ID,
				Repo:       ws.Repo,
				Branch:     ws.Branch,
				Purpose:    ws.Purpose,
				ParentID:   ws.ParentID,
				Mode:       ws.Mode,
				Pinned:     ws.Pinned,
				IsCurrent:  currentWSID != "" && ws.ID == currentWSID,
			})
		}
		sort.Slice(sessionViews, func(i, j int) bool {
			if sessionViews[i].IsCurrent != sessionViews[j].IsCurrent {
				return sessionViews[i].IsCurrent
			}
			if !sessionViews[i].LastUsedAt.Equal(sessionViews[j].LastUsedAt) {
				return sessionViews[i].LastUsedAt.After(sessionViews[j].LastUsedAt)
			}
			return sessionViews[i].ID < sessionViews[j].ID
		})
		if wantAll {
			total := len(sessionViews)
			payload["total_session_count"] = total
			if total > limit {
				sessionViews = sessionViews[:limit]
				payload["truncated"] = true
			}
			payload["session_workspaces"] = sessionViews
		} else if len(sessionViews) > 0 {
			payload["session_workspaces"] = sessionViews
		}
	}

	wantSandboxStatus := optionalBool(args, "include_sandbox_status", false)
	wantSandboxLimits := optionalBool(args, "include_limits", false)
	if e.cfg.Sandbox != nil {
		if lim := e.cfg.Sandbox.MaxWorkspaces(); lim > 0 {
			payload["workspace_limit"] = lim
		}
		if wantSandboxStatus {
			if st, sErr := e.cfg.Sandbox.Status(ctx); sErr == nil {
				payload["sandbox_status"] = st
			} else {
				payload["sandbox_status_error"] = sErr.Error()
			}
		}
		if wantSandboxLimits {
			if lims, lErr := e.cfg.Sandbox.GetLimits(ctx); lErr == nil {
				payload["sandbox_limits"] = lims
			} else {
				payload["sandbox_limits_error"] = lErr.Error()
			}
		}
	} else {
		if wantSandboxStatus {
			payload["sandbox_status_error"] = "sandbox manager is not configured"
		}
		if wantSandboxLimits {
			payload["sandbox_limits_error"] = "sandbox manager is not configured"
		}
	}
	if wantAll && e.cfg.Workdirs != nil {
		if allLister, ok := e.cfg.Workdirs.(WorkdirAllLister); ok {
			if wds, wdTotal, wdTruncated, wErr := allLister.ListAllActiveWorkdirs(ctx, false, repoFilter, limit); wErr == nil {
				payload["workdirs"] = wds
				if wdTruncated {
					payload["total_workdir_count"] = wdTotal
					payload["workdirs_truncated"] = true
				}
			}
		} else if lister, ok := e.cfg.Workdirs.(WorkdirLister); ok {
			if wds, wErr := lister.ListOwnedWorkdirs(ctx, false); wErr == nil {
				payload["workdirs"] = wds
			}
		}
	} else if optionalBool(args, "include_workdirs", false) && e.cfg.Workdirs != nil {
		if lister, ok := e.cfg.Workdirs.(WorkdirLister); ok {
			if wds, wErr := lister.ListOwnedWorkdirs(ctx, false); wErr == nil {
				payload["workdirs"] = wds
			}
		}
	}
	if staleCount > 0 {
		payload["stale_count"] = staleCount
		payload["stale_hint"] = fmt.Sprintf("%d baseline(s) are older than %s; refresh with fork_workspace(fetch=true) or fleet_manage(action='sync') before cross-repo claims.", staleCount, threshold)
	}
	if len(baselines) == 0 && len(mirrors) == 0 {
		if ghRead {
			payload["hint"] = "No local baselines or mirrors yet. Call github_list_repos to discover accessible owner/repo names, then call github_clone directly (do not guess repo names or ask the user to run graft push)."
		} else {
			payload["hint"] = "No baselines or mirrors exist on the host and github_clone is disabled; ask the operator to clone a baseline in the Web Console or enable GRAFT_ALLOW_MCP_GITHUB=true / GRAFT_ALLOW_MCP_GITHUB_READ=true."
		}
	} else if e.cfg.Capabilities.AllowMCPFork {
		if ghRead {
			payload["hint"] = "Check base_sha and synced_at on baselines above; call fork_workspace(source_workspace_id or repo, purpose=..., fetch=true) to refresh from GitHub and fork in one step instead of calling github_clone on an already-mirrored repo."
		} else {
			payload["hint"] = "Check base_sha and synced_at on baselines above; pass source_workspace_id or repo to fork_workspace to start an isolated session workspace."
		}
	}
	return jsonResult(payload)
}

// HasRunningTask reports whether any active background task is currently executing
// against the given workspace or workdir ID.
func (e *Executor) HasRunningTask(id string) bool {
	if e == nil || e.tasks == nil || strings.TrimSpace(id) == "" {
		return false
	}
	return e.tasks.RunningForWorkspace(id) != ""
}

func (e *Executor) execForkWorkspace(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	if !e.cfg.Capabilities.AllowMCPFork {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "fork_workspace is disabled by server policy")
	}
	if e.cfg.Forker == nil {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "fork_workspace is unavailable: workspace forker is not configured")
	}

	purpose, err := requiredString(args, "purpose")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	purpose = workspace.SanitizePurpose(purpose)
	if purpose == "" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"purpose\" must not be empty")
	}

	srcID := strings.TrimSpace(optionalString(args, "source_workspace_id", ""))
	repo := strings.TrimSpace(optionalString(args, "repo", ""))
	ref := strings.TrimSpace(optionalString(args, "ref", ""))
	if srcID == "" && repo == "" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "either source_workspace_id or repo is required")
	}

	var mode workspace.PermissionMode
	if rawMode := strings.TrimSpace(optionalString(args, "mode", "")); rawMode != "" {
		parsedMode, parseErr := workspace.ParseMode(rawMode)
		if parseErr != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", parseErr.Error())
		}
		mode = parsedMode
	}

	roDeps, roDepsErr := parseOptionalStringSlice(args, "ro_deps")
	if roDepsErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", roDepsErr.Error())
	}
	fetch, fetchErr := parseOptionalBool(args, "fetch", false)
	if fetchErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", fetchErr.Error())
	}
	forceNew, forceNewErr := parseOptionalBool(args, "force_new", false)
	if forceNewErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", forceNewErr.Error())
	}
	strictLease, strictErr := parseOptionalBool(args, "strict_lease", false)
	if strictErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", strictErr.Error())
	}
	caller := SessionOwnerFromContext(ctx)
	if e.leases != nil && !caller.IsEmpty() {
		unlockOwner := e.leases.LockOwner(caller)
		defer unlockOwner()
	}
	if !forceNew && e.leases != nil && !caller.IsEmpty() {
		reusedWS, reused, rErr := e.leases.FindReusableFork(caller, srcID, repo, ref, mode, e.cfg.Registry)
		if rErr != nil {
			return errorResultWithCode(toolspec.ErrCodeSessionMismatch, "%s", rErr.Error())
		}
		if reused {
			e.cfg.Registry.Touch(reusedWS.ID)
			effectiveMode := workspace.CapMode(ceiling, reusedWS.Mode)
			hint := fmt.Sprintf("Reusing existing session workspace_id=%q; continue binding all tool calls in this conversation to it (pass force_new=true to create a new fork).", reusedWS.ID)
			respPayload := map[string]any{
				"workspace":    reusedWS,
				"workspace_id": reusedWS.ID,
				"parent_id":    reusedWS.ParentID,
				"purpose":      reusedWS.Purpose,
				"reused":       true,
			}
			if reusedWS.BaseRef != "" {
				respPayload["base_ref"] = reusedWS.BaseRef
			}
			if reusedWS.BaseRefSource != "" {
				respPayload["base_ref_source"] = string(reusedWS.BaseRefSource)
			}
			if existingLease, hasLease := e.leases.Get(reusedWS.ID); hasLease && existingLease.LeaseHandleHash != "" {
				respPayload["strict_lease"] = true
				hint += " Strict lease is active: continue passing your original lease_handle on mutating, exec, and task_cancel calls."
			} else if strictLease {
				return errorResultWithCode(toolspec.ErrCodeSessionMismatch, "%s: session is already bound to non-strict workspace %q; pass force_new=true with strict_lease=true to create a strict-leased fork", ErrSessionMismatch, reusedWS.ID)
			}
			respPayload["pinned_hint"] = hint
			if u := e.WorkspaceConsoleURL(reusedWS.ID, "diff"); u != "" {
				respPayload["console_url"] = u
			}
			if mounts := sandboxMountsPayload(reusedWS); mounts != nil {
				respPayload["sandbox_mounts"] = mounts
			}
			return jsonResultWithTelemetry(respPayload, toolspec.CallTelemetry{
				Workspace: toolspec.WorkspaceSnapshot{
					ID:            reusedWS.ID,
					Repo:          reusedWS.Repo,
					Branch:        reusedWS.Branch,
					BaseSHA:       reusedWS.BaseSHA,
					Mode:          string(reusedWS.Mode),
					EffectiveMode: string(effectiveMode),
				},
				Action: "fork",
				Engine: "git",
			})
		}
	}

	forkReq := ForkRequest{
		SourceWorkspaceID: srcID,
		Repo:              repo,
		Ref:               ref,
		Mode:              mode,
		Purpose:           purpose,
		RoDeps:            roDeps,
		CallerMaxMode:     ceiling,
		Fetch:             fetch,
	}
	var ws workspace.Workspace
	var baseRefNote string
	if detailed, ok := e.cfg.Forker.(WorkspaceForkerWithMeta); ok {
		res, fErr := detailed.ForkWorkspaceWithMeta(ctx, forkReq)
		ws, baseRefNote, err = res.Workspace, res.BaseRefNote, fErr
	} else {
		ws, err = e.cfg.Forker.ForkWorkspace(ctx, forkReq)
	}
	if err != nil {
		code := classifyForkError(err)
		if code == toolspec.ErrCodeMirrorNotFound {
			var mirrors []string
			if e.cfg.MirrorLister != nil {
				mirrors = e.cfg.MirrorLister(ctx)
			}
			var availMsg string
			if len(mirrors) > 0 {
				availMsg = fmt.Sprintf(" Available mirrors: %s.", strings.Join(mirrors, ", "))
			} else {
				availMsg = " No bare mirrors exist on the host."
			}
			if ghRead, _ := e.cfg.GitHubCapabilities(); ghRead {
				return errorResultWithCode(code, "%s.%s Do not retry fork_workspace with guessed repo names; call github_list_repos to find the exact owner/repo and then call github_clone directly.", err.Error(), availMsg)
			}
			return errorResultWithCode(code, "%s.%s Do not retry fork_workspace with guessed repo names; ask the operator to clone the repository in the Web Console or enable GRAFT_ALLOW_MCP_GITHUB=true.", err.Error(), availMsg)
		}
		return errorResultWithCode(code, "%s", err.Error())
	}
	var plainLeaseHandle, leaseHandleHash string
	if strictLease && ws.Kind == workspace.KindSession && !ws.Immutable {
		var hErr error
		plainLeaseHandle, leaseHandleHash, hErr = generateLeaseHandle()
		if hErr != nil {
			return errorResultWithCode(toolspec.ErrCodeInternal, "generate strict lease handle failed: %v", hErr)
		}
	}
	if e.leases != nil && ws.Kind == workspace.KindSession && !ws.Immutable && (!caller.IsEmpty() || leaseHandleHash != "") {
		if bErr := e.leases.Bind(WorkspaceLease{
			WorkspaceID:       ws.ID,
			Owner:             caller,
			LeaseHandleHash:   leaseHandleHash,
			SourceWorkspaceID: srcID,
			Repo:              ws.Repo,
			Ref:               ref,
			Purpose:           purpose,
			Mode:              string(ws.Mode),
		}); bErr != nil {
			if leaseHandleHash != "" {
				// Fail closed: never leave an unprotected writable workspace registered if strict lease persistence fails.
				_ = e.cfg.Registry.Delete(ws.ID)
				return errorResultWithCode(toolspec.ErrCodeInternal, "persist strict workspace lease failed: %v", bErr)
			}
			if e.cfg.Logger != nil {
				e.cfg.Logger.Warn("failed to persist workspace session lease", "workspace_id", ws.ID, "error", bErr)
			}
		}
	}

	effectiveMode := workspace.CapMode(ceiling, ws.Mode)
	hint := fmt.Sprintf("Bind all subsequent tool calls in this conversation strictly to workspace_id=%q; call workspace_context(workspace_id=%q) next.", ws.ID, ws.ID)
	respPayload := map[string]any{
		"workspace":    ws,
		"workspace_id": ws.ID,
		"parent_id":    ws.ParentID,
		"purpose":      ws.Purpose,
	}
	if ws.BaseRef != "" {
		respPayload["base_ref"] = ws.BaseRef
	}
	if ws.BaseRefSource != "" {
		respPayload["base_ref_source"] = string(ws.BaseRefSource)
	}
	if baseRefNote != "" {
		respPayload["base_ref_note"] = baseRefNote
	}
	if plainLeaseHandle != "" {
		respPayload["strict_lease"] = true
		respPayload["lease_handle"] = plainLeaseHandle
		hint += " Strict lease is active: pass this lease_handle on mutating, exec, and task_cancel calls for this workspace (only its SHA-256 hash is stored on the agent)."
	}
	respPayload["pinned_hint"] = hint
	if u := e.WorkspaceConsoleURL(ws.ID, "diff"); u != "" {
		respPayload["console_url"] = u
	}
	if mounts := sandboxMountsPayload(ws); mounts != nil {
		respPayload["sandbox_mounts"] = mounts
	}
	return jsonResultWithTelemetry(respPayload, toolspec.CallTelemetry{
		Workspace: toolspec.WorkspaceSnapshot{
			ID:            ws.ID,
			Repo:          ws.Repo,
			Branch:        ws.Branch,
			BaseSHA:       ws.BaseSHA,
			Mode:          string(ws.Mode),
			EffectiveMode: string(effectiveMode),
		},
		Action: "fork",
		Engine: "git",
	})
}

func classifyForkError(err error) toolspec.ErrorCode {
	switch {
	case errors.Is(err, workspace.ErrNotFound):
		return toolspec.ErrCodeWSNotFound
	case errors.Is(err, ErrForkMirrorNotFound):
		return toolspec.ErrCodeMirrorNotFound
	case errors.Is(err, workspace.ErrInvalidID), errors.Is(err, ErrForkInvalid):
		return toolspec.ErrCodeInvalidParams
	case errors.Is(err, workspace.ErrPermissionDenied), errors.Is(err, ErrForkModeDenied):
		return toolspec.ErrCodeModeDenied
	case errors.Is(err, ErrForkQuotaExceeded):
		return toolspec.ErrCodeQuotaExceeded
	case errors.Is(err, ErrForkBusy):
		return toolspec.ErrCodeBusyTask
	default:
		return toolspec.ErrCodeInternal
	}
}

func errorResultWithCode(code toolspec.ErrorCode, format string, args ...any) CallResult {
	return CallResult{
		Text:    fmt.Sprintf(format, args...),
		IsError: true,
		Telemetry: toolspec.CallTelemetry{
			ErrorCode: code,
			Outcome:   toolspec.OutcomeForErrorCode(code),
		},
	}
}

func legacyExecReplacement(name string) (string, bool) {
	switch name {
	case "run_command":
		return "run_tests, run_check, build_project, format_code, run_recipe, manage_deps, or run_custom", true
	case "ssh_exec":
		return "ssh_run_task", true
	case "colab_exec":
		return "colab_run_task", true
	default:
		return "", false
	}
}

func jsonResultWithTelemetry(v any, meta toolspec.CallTelemetry) CallResult {
	res := jsonResult(v)
	if meta.ErrorCode == "" {
		meta.ErrorCode = toolspec.ErrCodeOK
	}
	if meta.Outcome == "" {
		meta.Outcome = "ok"
	}
	res.Telemetry = meta
	return res
}
