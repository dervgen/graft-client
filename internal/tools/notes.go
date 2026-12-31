package tools

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func (e *Executor) execWorkspaceNotes(ctx context.Context, ws workspace.Workspace, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	action := strings.ToLower(strings.TrimSpace(optionalString(args, "action", "get")))
	if action == "" {
		action = "get"
	}
	if action != "get" && action != "set" && action != "clear" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported workspace_notes action %q: expected get, set, or clear", action)
	}

	if action == "get" {
		notes, ok, err := e.cfg.Notes.Get(ws.ID)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInternal, "%s", err.Error())
		}
		payload := map[string]any{
			"workspace_id": ws.ID,
			"exists":       ok,
		}
		if ok {
			payload["notes"] = notes
		}
		return jsonResultWithTelemetry(payload, toolspec.CallTelemetry{
			Action: "get",
			Engine: "notes_store",
		})
	}

	unlock := e.cfg.Registry.Lock(ws.ID)
	defer unlock()

	freshWS, _, err := e.resolveWorkspaceByID(ctx, ws.ID, args)
	if err != nil {
		return errorResultWithCode(classifyWorkspaceLookupError(err), "%s", err.Error())
	}
	if isReadOnlyBaseline(freshWS) {
		return errorResultWithCode(toolspec.ErrCodeBaselineImmutable, "workspace %q is an immutable baseline; call fork_workspace(source_workspace_id=%q, purpose=...) to create a conversation-scoped writable worktree first", freshWS.ID, freshWS.ID)
	}
	if !workspace.CapMode(ceiling, freshWS.Mode).Allows(workspace.ModeWrite) {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: workspace %q mode %q does not allow \"workspace_notes\" (%s)", freshWS.ID, freshWS.Mode, action)
	}

	if action == "clear" {
		if err := e.cfg.Notes.Clear(freshWS.ID); err != nil {
			return errorResultWithCode(toolspec.ErrCodeInternal, "%s", err.Error())
		}
		return jsonResultWithTelemetry(map[string]any{
			"workspace_id": freshWS.ID,
			"cleared":      true,
		}, toolspec.CallTelemetry{
			Action: "clear",
			Engine: "notes_store",
		})
	}

	upd, err := parseNotesUpdate(args)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	updated, err := e.cfg.Notes.Set(freshWS.ID, upd)
	if err != nil {
		code := toolspec.ErrCodeInternal
		if errors.Is(err, workspace.ErrNotesInvalid) {
			code = toolspec.ErrCodeInvalidParams
		}
		return errorResultWithCode(code, "%s", err.Error())
	}
	return jsonResultWithTelemetry(map[string]any{
		"workspace_id": freshWS.ID,
		"saved":        true,
		"notes":        updated,
	}, toolspec.CallTelemetry{
		Action: "set",
		Engine: "notes_store",
	})
}

func parseNotesUpdate(args map[string]any) (workspace.NotesUpdate, error) {
	var upd workspace.NotesUpdate
	hasAny := false

	if rawGoal, ok := args["goal"]; ok && rawGoal != nil {
		s, isStr := rawGoal.(string)
		if !isStr {
			return upd, fmt.Errorf("goal must be a string")
		}
		upd.Goal = &s
		hasAny = true
	}
	if rawPlan, ok := args["plan"]; ok && rawPlan != nil {
		s, isStr := rawPlan.(string)
		if !isStr {
			return upd, fmt.Errorf("plan must be a string")
		}
		upd.Plan = &s
		hasAny = true
	}
	if rawChecklist, ok := args["checklist"]; ok && rawChecklist != nil {
		items, isArr := rawChecklist.([]any)
		if !isArr {
			return upd, fmt.Errorf("checklist must be an array")
		}
		list := make([]workspace.ChecklistItem, 0, len(items))
		for idx, item := range items {
			m, isMap := item.(map[string]any)
			if !isMap {
				return upd, fmt.Errorf("checklist[%d] must be an object", idx)
			}
			title, _ := m["title"].(string)
			status, _ := m["status"].(string)
			list = append(list, workspace.ChecklistItem{Title: title, Status: status})
		}
		upd.Checklist = &list
		hasAny = true
	}
	if rawFindings, ok := args["findings"]; ok && rawFindings != nil {
		items, err := parseOptionalStringSlice(args, "findings")
		if err != nil {
			return upd, err
		}
		upd.Findings = &items
		hasAny = true
	}
	if rawAppend, ok := args["append_finding"]; ok && rawAppend != nil {
		s, isStr := rawAppend.(string)
		if !isStr {
			return upd, fmt.Errorf("append_finding must be a string")
		}
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			return upd, fmt.Errorf("append_finding must not be empty")
		}
		upd.AppendFinding = trimmed
		hasAny = true
	}
	if rawAppends, ok := args["append_findings"]; ok && rawAppends != nil {
		items, err := parseOptionalStringSlice(args, "append_findings")
		if err != nil {
			return upd, err
		}
		clean := make([]string, 0, len(items))
		for _, item := range items {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				clean = append(clean, trimmed)
			}
		}
		if len(clean) == 0 {
			return upd, fmt.Errorf("append_findings must contain at least one non-empty string")
		}
		if len(clean) > 50 {
			return upd, fmt.Errorf("append_findings exceeds maximum 50 entries")
		}
		upd.AppendFindings = clean
		hasAny = true
	}

	if !hasAny {
		return upd, fmt.Errorf("specify at least one of goal, plan, checklist, findings, append_finding, or append_findings")
	}
	return upd, nil
}
