package tools

import (
	"errors"
	"slices"
	"strings"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func (e *Executor) execReviewLedger(args map[string]any, ceiling workspace.PermissionMode) CallResult {
	if !e.cfg.Capabilities.AllowMCPFleet || e.cfg.Reviews == nil {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "review_ledger is disabled or review store is not configured")
	}
	action := strings.ToLower(strings.TrimSpace(optionalString(args, "action", "list")))
	if action == "" {
		action = "list"
	}

	switch action {
	case "list":
		return e.execReviewList()
	case "get":
		return e.execReviewGet(args)
	case "summary":
		return e.execReviewSummary(args)
	case "next_batch":
		return e.execReviewNextBatch(args)
	case "export":
		return e.execReviewExport(args)
	case "create":
		if !ceiling.Allows(workspace.ModeWrite) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: review_ledger(create) requires write mode (ceiling is %q)", ceiling)
		}
		return e.execReviewCreate(args)
	case "update_repo":
		if !ceiling.Allows(workspace.ModeWrite) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: review_ledger(update_repo) requires write mode (ceiling is %q)", ceiling)
		}
		return e.execReviewUpdateRepo(args)
	case "upsert_finding":
		if !ceiling.Allows(workspace.ModeWrite) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: review_ledger(upsert_finding) requires write mode (ceiling is %q)", ceiling)
		}
		return e.execReviewUpsertFinding(args)
	case "delete_finding":
		if !ceiling.Allows(workspace.ModeWrite) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: review_ledger(delete_finding) requires write mode (ceiling is %q)", ceiling)
		}
		return e.execReviewDeleteFinding(args)
	case "batch_record":
		if !ceiling.Allows(workspace.ModeWrite) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: review_ledger(batch_record) requires write mode (ceiling is %q)", ceiling)
		}
		return e.execReviewBatchRecord(args)
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported review_ledger action %q", action)
	}
}

func (e *Executor) liveReviewSHAs(c workspace.ReviewCampaign) map[string]string {
	out := make(map[string]string, len(c.Repos)*2)
	for _, r := range c.Repos {
		if r.WorkspaceID != "" {
			if ws, err := e.cfg.Registry.Get(r.WorkspaceID); err == nil && ws.BaseSHA != "" {
				out[strings.ToLower(r.Repo)] = ws.BaseSHA
				out[r.WorkspaceID] = ws.BaseSHA
			}
		}
	}
	return out
}

func (e *Executor) execReviewList() CallResult {
	campaigns, err := e.cfg.Reviews.List()
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "list reviews: %v", err)
	}
	items := make([]workspace.ReviewSummary, 0, len(campaigns))
	for _, c := range campaigns {
		sum := workspace.BuildReviewSummary(c, e.liveReviewSHAs(c))
		sum.OpenP0P1 = nil
		items = append(items, sum)
	}
	return jsonResultWithTelemetry(map[string]any{
		"reviews": items,
		"count":   len(items),
	}, toolspec.CallTelemetry{Action: "list", Engine: "review_store"})
}

func (e *Executor) execReviewCreate(args map[string]any) CallResult {
	reviewID, err := requiredString(args, "review_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	fleetID := strings.TrimSpace(optionalString(args, "fleet_id", ""))
	var repos []workspace.ReviewRepoEntry

	if fleetID != "" {
		if e.cfg.Fleets == nil {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "fleet store is not configured; cannot expand fleet_id %q", fleetID)
		}
		f, fErr := e.cfg.Fleets.Get(fleetID)
		if fErr != nil {
			if errors.Is(fErr, workspace.ErrFleetNotFound) {
				return errorResultWithCode(toolspec.ErrCodeFleetNotFound, "%s", fErr.Error())
			}
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", fErr.Error())
		}
		for _, fr := range f.Repos {
			tags := slices.Clone(fr.Tags)
			if fr.Layer != "" {
				tags = append(tags, "layer:"+fr.Layer)
			}
			entry := workspace.ReviewRepoEntry{
				Repo:        fr.Repo,
				WorkspaceID: fr.WorkspaceID,
				Status:      "pending",
				Tags:        tags,
			}
			if fr.WorkspaceID != "" {
				if ws, gErr := e.cfg.Registry.Get(fr.WorkspaceID); gErr == nil {
					entry.LatestSHA = ws.BaseSHA
				}
			}
			repos = append(repos, entry)
		}
	}

	if rawRepos, has := args["repos"]; has && rawRepos != nil {
		parsed, pErr := parseFleetReposArg(rawRepos)
		if pErr != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", pErr.Error())
		}
		for _, r := range parsed {
			entry := workspace.ReviewRepoEntry{
				Repo:        r.Repo,
				WorkspaceID: r.WorkspaceID,
				Status:      "pending",
				Tags:        r.Tags,
			}
			if entry.WorkspaceID != "" {
				if ws, gErr := e.cfg.Registry.Get(entry.WorkspaceID); gErr == nil {
					entry.LatestSHA = ws.BaseSHA
				}
			}
			repos = append(repos, entry)
		}
	}

	created, err := e.cfg.Reviews.Create(workspace.ReviewCampaign{
		ID:      strings.TrimSpace(reviewID),
		Title:   optionalString(args, "title", strings.TrimSpace(reviewID)),
		Goal:    optionalString(args, "goal", ""),
		FleetID: fleetID,
		Repos:   repos,
	})
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	if e.cfg.Fleet != nil {
		e.cfg.Fleet.RefreshMetrics()
	}
	return jsonResultWithTelemetry(map[string]any{
		"created": true,
		"review":  created,
	}, toolspec.CallTelemetry{Action: "create", Engine: "review_store"})
}

func (e *Executor) execReviewGet(args map[string]any) CallResult {
	reviewID, err := requiredString(args, "review_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	c, err := e.cfg.Reviews.Get(strings.TrimSpace(reviewID))
	if err != nil {
		if errors.Is(err, workspace.ErrReviewNotFound) {
			return errorResultWithCode(toolspec.ErrCodeReviewNotFound, "%s", err.Error())
		}
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	repoFilter := strings.ToLower(strings.TrimSpace(optionalString(args, "repo", "")))
	statusFilter := strings.ToLower(strings.TrimSpace(optionalString(args, "status", "")))
	sevFilter := strings.ToUpper(strings.TrimSpace(optionalString(args, "severity", "")))

	if repoFilter != "" || statusFilter != "" || sevFilter != "" {
		filteredRepos := make([]workspace.ReviewRepoEntry, 0, len(c.Repos))
		for _, r := range c.Repos {
			if repoFilter != "" && !strings.EqualFold(r.Repo, repoFilter) {
				continue
			}
			if statusFilter != "" && r.Status != statusFilter {
				continue
			}
			filteredRepos = append(filteredRepos, r)
		}
		filteredFindings := make([]workspace.ReviewFinding, 0, len(c.Findings))
		for _, f := range c.Findings {
			if repoFilter != "" && !strings.EqualFold(f.Repo, repoFilter) {
				continue
			}
			if statusFilter != "" && f.Status != statusFilter {
				continue
			}
			if sevFilter != "" && f.Severity != sevFilter {
				continue
			}
			filteredFindings = append(filteredFindings, f)
		}
		c.Repos = filteredRepos
		c.Findings = filteredFindings
	}
	return jsonResultWithTelemetry(c, toolspec.CallTelemetry{Action: "get", Engine: "review_store"})
}

func (e *Executor) execReviewSummary(args map[string]any) CallResult {
	reviewID, err := requiredString(args, "review_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	c, err := e.cfg.Reviews.Get(strings.TrimSpace(reviewID))
	if err != nil {
		if errors.Is(err, workspace.ErrReviewNotFound) {
			return errorResultWithCode(toolspec.ErrCodeReviewNotFound, "%s", err.Error())
		}
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	sum := workspace.BuildReviewSummary(c, e.liveReviewSHAs(c))
	return jsonResultWithTelemetry(sum, toolspec.CallTelemetry{Action: "summary", Engine: "review_store"})
}

func (e *Executor) execReviewNextBatch(args map[string]any) CallResult {
	reviewID, err := requiredString(args, "review_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	c, err := e.cfg.Reviews.Get(strings.TrimSpace(reviewID))
	if err != nil {
		if errors.Is(err, workspace.ErrReviewNotFound) {
			return errorResultWithCode(toolspec.ErrCodeReviewNotFound, "%s", err.Error())
		}
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	batchSize := clampInt(optionalInt(args, "batch_size", 5), 1, 10)
	tag := optionalString(args, "tag", "")
	items := workspace.SelectNextReviewBatch(c, batchSize, e.liveReviewSHAs(c), tag)

	type batchWithURL struct {
		ConsoleURL string `json:"console_url,omitempty"`
		workspace.ReviewBatchItem
	}
	out := make([]batchWithURL, 0, len(items))
	for _, it := range items {
		row := batchWithURL{ReviewBatchItem: it}
		if it.WorkspaceID != "" {
			row.ConsoleURL = e.WorkspaceConsoleURL(it.WorkspaceID, "diff")
		}
		out = append(out, row)
	}
	return jsonResultWithTelemetry(map[string]any{
		"review_id": c.ID,
		"count":     len(out),
		"batch":     out,
	}, toolspec.CallTelemetry{Action: "next_batch", Engine: "review_store"})
}

func (e *Executor) parseReviewRepoUpdateMap(args map[string]any, repo string, existing *workspace.ReviewCampaign) (workspace.ReviewRepoUpdate, error) {
	var upd workspace.ReviewRepoUpdate
	var wsIDVal string
	if rawVal, exists := args["workspace_id"]; exists && rawVal != nil {
		raw, ok := rawVal.(string)
		if !ok {
			return upd, errors.New(`parameter "workspace_id" must be a string`)
		}
		if strings.TrimSpace(raw) != "" {
			wsIDVal = strings.TrimSpace(raw)
			if err := workspace.ValidateID(wsIDVal); err != nil {
				return upd, errors.New("invalid workspace_id: " + err.Error())
			}
			upd.WorkspaceID = &wsIDVal
		}
	}
	if raw, ok := args["status"].(string); ok && strings.TrimSpace(raw) != "" {
		s := strings.TrimSpace(raw)
		upd.Status = &s
	}
	if raw, ok := args["reviewed_sha"].(string); ok && strings.TrimSpace(raw) != "" {
		s := strings.TrimSpace(raw)
		upd.ReviewedSHA = &s
	}
	if raw, ok := args["summary"].(string); ok {
		s := raw
		upd.Summary = &s
	}
	if raw, ok := args["reviewer_note"].(string); ok {
		s := raw
		upd.ReviewerNote = &s
	}
	if rawTags, has := args["tags"]; has && rawTags != nil {
		tags, tErr := parseOptionalStringSlice(args, "tags")
		if tErr != nil {
			return upd, tErr
		}
		upd.Tags = &tags
	}

	// Auto-fill reviewed_sha / latest_sha from the workspace when marking reviewed.
	if upd.WorkspaceID == nil && existing != nil {
		for _, r := range existing.Repos {
			if strings.EqualFold(r.Repo, strings.TrimSpace(repo)) && r.WorkspaceID != "" {
				wsIDVal = r.WorkspaceID
				break
			}
		}
	}
	if wsIDVal != "" && e.cfg.Registry != nil {
		if ws, gErr := e.cfg.Registry.Get(wsIDVal); gErr == nil && ws.BaseSHA != "" {
			lat := ws.BaseSHA
			upd.LatestSHA = &lat
			if upd.Status != nil && strings.EqualFold(*upd.Status, "reviewed") && upd.ReviewedSHA == nil {
				upd.ReviewedSHA = &lat
			}
		}
	}
	return upd, nil
}

func (e *Executor) execReviewUpdateRepo(args map[string]any) CallResult {
	reviewID, err := requiredString(args, "review_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	repo, err := requiredString(args, "repo")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	var existingPtr *workspace.ReviewCampaign
	if cur, gErr := e.cfg.Reviews.Get(strings.TrimSpace(reviewID)); gErr == nil {
		existingPtr = &cur
	}
	upd, err := e.parseReviewRepoUpdateMap(args, repo, existingPtr)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}

	updated, err := e.cfg.Reviews.UpdateRepo(strings.TrimSpace(reviewID), strings.TrimSpace(repo), upd)
	if err != nil {
		if errors.Is(err, workspace.ErrReviewNotFound) {
			return errorResultWithCode(toolspec.ErrCodeReviewNotFound, "%s", err.Error())
		}
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	return jsonResultWithTelemetry(map[string]any{
		"saved":   true,
		"summary": workspace.BuildReviewSummary(updated, e.liveReviewSHAs(updated)),
	}, toolspec.CallTelemetry{Action: "update_repo", Engine: "review_store"})
}

func (e *Executor) execReviewBatchRecord(args map[string]any) CallResult {
	reviewID, err := requiredString(args, "review_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	trimmedID := strings.TrimSpace(reviewID)

	var existingPtr *workspace.ReviewCampaign
	if cur, gErr := e.cfg.Reviews.Get(trimmedID); gErr == nil {
		existingPtr = &cur
	}

	var findings []workspace.ReviewFinding
	if rawFindings, exists := args["findings"]; exists && rawFindings != nil {
		items, ok := rawFindings.([]any)
		if !ok {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, `parameter "findings" must be an array of objects`)
		}
		if len(items) > workspace.MaxBatchRecordFindings {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "findings batch size %d exceeds maximum %d", len(items), workspace.MaxBatchRecordFindings)
		}
		findings = make([]workspace.ReviewFinding, 0, len(items))
		for idx, item := range items {
			m, ok := item.(map[string]any)
			if !ok {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "findings[%d] must be an object", idx)
			}
			repo, rErr := requiredString(m, "repo")
			if rErr != nil {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "findings[%d]: %s", idx, rErr.Error())
			}
			title, tErr := requiredString(m, "title")
			if tErr != nil {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "findings[%d]: %s", idx, tErr.Error())
			}
			findings = append(findings, workspace.ReviewFinding{
				ID:             optionalString(m, "finding_id", ""),
				Repo:           repo,
				WorkspaceID:    optionalString(m, "workspace_id", ""),
				Severity:       optionalString(m, "severity", "P2"),
				Category:       optionalString(m, "category", "quality"),
				Path:           optionalString(m, "path", ""),
				Line:           optionalInt(m, "line", 0),
				Title:          title,
				Evidence:       optionalString(m, "evidence", ""),
				Recommendation: optionalString(m, "recommendation", ""),
				Status:         optionalString(m, "status", "open"),
				IssueURL:       optionalString(m, "issue_url", ""),
			})
		}
	}

	var repoUpdates []workspace.ReviewRepoBatchUpdate
	rawRepoUpdates, hasRU := args["repo_updates"]
	if !hasRU || rawRepoUpdates == nil {
		if alias, hasAlias := args["repos"]; hasAlias && alias != nil {
			rawRepoUpdates = alias
			hasRU = true
		}
	}
	if hasRU && rawRepoUpdates != nil {
		items, ok := rawRepoUpdates.([]any)
		if !ok {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, `parameter "repo_updates" must be an array of objects`)
		}
		if len(items) > workspace.MaxBatchRecordRepos {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "repo_updates batch size %d exceeds maximum %d", len(items), workspace.MaxBatchRecordRepos)
		}
		repoUpdates = make([]workspace.ReviewRepoBatchUpdate, 0, len(items))
		for idx, item := range items {
			m, ok := item.(map[string]any)
			if !ok {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "repo_updates[%d] must be an object", idx)
			}
			repo, rErr := requiredString(m, "repo")
			if rErr != nil {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "repo_updates[%d]: %s", idx, rErr.Error())
			}
			upd, uErr := e.parseReviewRepoUpdateMap(m, repo, existingPtr)
			if uErr != nil {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "repo_updates[%d]: %s", idx, uErr.Error())
			}
			repoUpdates = append(repoUpdates, workspace.ReviewRepoBatchUpdate{
				Repo:   strings.TrimSpace(repo),
				Update: upd,
			})
		}
	}

	deleteIDs, dErr := parseOptionalStringSlice(args, "delete_finding_ids")
	if dErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", dErr.Error())
	}

	res, err := e.cfg.Reviews.BatchRecord(trimmedID, findings, repoUpdates, deleteIDs)
	if err != nil {
		if errors.Is(err, workspace.ErrReviewNotFound) {
			return errorResultWithCode(toolspec.ErrCodeReviewNotFound, "%s", err.Error())
		}
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	if e.cfg.Fleet != nil {
		e.cfg.Fleet.RefreshMetrics()
	}

	savedIDs := make([]string, 0, len(res.SavedFindings))
	for _, f := range res.SavedFindings {
		savedIDs = append(savedIDs, f.ID)
	}
	return jsonResultWithTelemetry(map[string]any{
		"saved":               true,
		"review_id":           trimmedID,
		"saved_count":         len(res.SavedFindings),
		"saved_finding_ids":   savedIDs,
		"saved_findings":      res.SavedFindings,
		"updated_repos":       res.UpdatedRepos,
		"deleted_finding_ids": res.DeletedFindingIDs,
		"summary":             workspace.BuildReviewSummary(res.Campaign, e.liveReviewSHAs(res.Campaign)),
	}, toolspec.CallTelemetry{Action: "batch_record", Engine: "review_store"})
}

func (e *Executor) execReviewUpsertFinding(args map[string]any) CallResult {
	reviewID, err := requiredString(args, "review_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	repo, err := requiredString(args, "repo")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	title, err := requiredString(args, "title")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	saved, err := e.cfg.Reviews.UpsertFinding(strings.TrimSpace(reviewID), workspace.ReviewFinding{
		ID:             optionalString(args, "finding_id", ""),
		Repo:           repo,
		WorkspaceID:    optionalString(args, "workspace_id", ""),
		Severity:       optionalString(args, "severity", "P2"),
		Category:       optionalString(args, "category", "quality"),
		Path:           optionalString(args, "path", ""),
		Line:           optionalInt(args, "line", 0),
		Title:          title,
		Evidence:       optionalString(args, "evidence", ""),
		Recommendation: optionalString(args, "recommendation", ""),
		Status:         optionalString(args, "status", "open"),
		IssueURL:       optionalString(args, "issue_url", ""),
	})
	if err != nil {
		if errors.Is(err, workspace.ErrReviewNotFound) {
			return errorResultWithCode(toolspec.ErrCodeReviewNotFound, "%s", err.Error())
		}
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	if e.cfg.Fleet != nil {
		e.cfg.Fleet.RefreshMetrics()
	}
	return jsonResultWithTelemetry(map[string]any{
		"saved":   true,
		"finding": saved,
	}, toolspec.CallTelemetry{Action: "upsert_finding", Engine: "review_store"})
}

func (e *Executor) execReviewDeleteFinding(args map[string]any) CallResult {
	reviewID, err := requiredString(args, "review_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	findingID, err := requiredString(args, "finding_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	if err := e.cfg.Reviews.DeleteFinding(strings.TrimSpace(reviewID), strings.TrimSpace(findingID)); err != nil {
		if errors.Is(err, workspace.ErrReviewNotFound) {
			return errorResultWithCode(toolspec.ErrCodeReviewNotFound, "%s", err.Error())
		}
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	if e.cfg.Fleet != nil {
		e.cfg.Fleet.RefreshMetrics()
	}
	return jsonResultWithTelemetry(map[string]any{
		"deleted":    true,
		"finding_id": strings.TrimSpace(findingID),
	}, toolspec.CallTelemetry{Action: "delete_finding", Engine: "review_store"})
}

func (e *Executor) execReviewExport(args map[string]any) CallResult {
	reviewID, err := requiredString(args, "review_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	c, err := e.cfg.Reviews.Get(strings.TrimSpace(reviewID))
	if err != nil {
		if errors.Is(err, workspace.ErrReviewNotFound) {
			return errorResultWithCode(toolspec.ErrCodeReviewNotFound, "%s", err.Error())
		}
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	md := workspace.RenderReviewMarkdown(c, e.liveReviewSHAs(c))
	offset := clampInt(optionalInt(args, "offset", 0), 0, len(md))
	maxBytes := clampInt(optionalInt(args, "max_bytes", hardGitDiffBytes), 256, hardGitDiffBytes)
	start := adjustUTF8OffsetStart(md, offset)
	end := minInt(start+maxBytes, len(md))
	end = adjustUTF8OffsetEnd(md, start, end)
	page := md[start:end]
	hasMore := end < len(md)
	resp := map[string]any{
		"review_id":   c.ID,
		"total_bytes": len(md),
		"offset":      start,
		"has_more":    hasMore,
		"markdown":    page,
	}
	if hasMore {
		resp["next_offset"] = end
	}
	return jsonResultWithTelemetry(resp, toolspec.CallTelemetry{
		Action:     "export",
		Engine:     "review_store",
		TotalBytes: int64(len(md)),
		Truncated:  hasMore,
		Paginated:  start > 0 || hasMore,
	})
}
