package tools

import (
	"context"
	"strings"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

// GitHubWorkflowBridge is an optional extension of GitHubBridge implementing the 6
// RFC-0027 GitHub workflow tools (Actions, Search, Issue Manage, PR Manage, PR Review, Release).
type GitHubWorkflowBridge interface {
	Actions(ctx context.Context, req GitHubActionsRequest) (any, error)
	Search(ctx context.Context, req GitHubSearchRequest) (any, error)
	IssueManage(ctx context.Context, req GitHubIssueManageRequest) (any, error)
	PRManage(ctx context.Context, req GitHubPRManageRequest) (any, error)
	PRReview(ctx context.Context, req GitHubPRReviewRequest) (any, error)
	Release(ctx context.Context, req GitHubReleaseRequest) (any, error)
}

// GitHubActionsRequest configures RFC-0027 github_actions operations.
type GitHubActionsRequest struct {
	Inputs      map[string]any
	Action      string
	WorkspaceID string
	RepoURL     string
	Workflow    string
	Ref         string
	KeyID       string
	RunID       int64
	JobID       int64
	Limit       int
	Offset      int
	Confirm     bool
}

// GitHubSearchRequest configures RFC-0027 github_search operations.
type GitHubSearchRequest struct {
	Scope string
	Query string
	Org   string
	Repo  string
	KeyID string
	Limit int
}

// GitHubIssueManageRequest configures RFC-0027 github_issue_manage operations.
type GitHubIssueManageRequest struct {
	Action      string
	WorkspaceID string
	RepoURL     string
	Title       string
	Body        string
	StateReason string
	KeyID       string
	Labels      []string
	Assignees   []string
	IssueNumber int
	Milestone   int
	Confirm     bool
}

// GitHubPRManageRequest configures RFC-0027 github_pr_manage operations.
type GitHubPRManageRequest struct {
	Action      string
	WorkspaceID string
	RepoURL     string
	Title       string
	Body        string
	Base        string
	KeyID       string
	Labels      []string
	Reviewers   []string
	PullNumber  int
	Confirm     bool
}

// GitHubPRReviewCommentInput describes one line-anchored inline diff comment in submit_review.
type GitHubPRReviewCommentInput struct {
	Path string `json:"path"`
	Side string `json:"side,omitempty"`
	Body string `json:"body"`
	Line int    `json:"line"`
}

// GitHubPRReviewRequest configures RFC-0027 github_pr_review operations.
type GitHubPRReviewRequest struct {
	ThreadID    string
	WorkspaceID string
	RepoURL     string
	Action      string
	Event       string
	Body        string
	CommitID    string
	Path        string
	KeyID       string
	Side        string
	Comments    []GitHubPRReviewCommentInput
	PullNumber  int
	InReplyTo   int64
	Line        int
	Confirm     bool
}

// GitHubReleaseRequest configures RFC-0027 github_release operations.
type GitHubReleaseRequest struct {
	Body            string
	WorkspaceID     string
	RepoURL         string
	TagName         string
	TargetCommitish string
	Name            string
	Action          string
	AssetPath       string
	KeyID           string
	AssetID         int64
	ReleaseID       int64
	Prerelease      bool
	Confirm         bool
}

func (e *Executor) workflowBridge() (GitHubWorkflowBridge, bool) {
	if e.cfg.GitHub == nil {
		return nil, false
	}
	wb, ok := e.cfg.GitHub.(GitHubWorkflowBridge)
	return wb, ok
}

func (e *Executor) execGitHubActions(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	action, err := requiredString(args, "action")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	action = strings.ToLower(strings.TrimSpace(action))
	ghRead, ghWrite := e.cfg.GitHubCapabilities()
	isWrite := false
	switch action {
	case "list_runs", "get_run", "get_job_logs":
		if !ghRead {
			return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "github_actions(%s) is disabled (github read capability off)", action)
		}
	case "rerun_failed", "cancel_run", "dispatch_workflow":
		isWrite = true
		if !ghWrite {
			return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "github_actions(%s) is disabled (github write capability off)", action)
		}
		if !ceiling.Allows(workspace.ModeWrite) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: github_actions(%s) requires write mode (ceiling is %q)", action, ceiling)
		}
		if action == "dispatch_workflow" && !optionalBool(args, "confirm", false) && RequireConfirmOrWarn(ctx, "github_actions(dispatch_workflow)") {
			return errorResultWithCode(toolspec.ErrCodeConfirmRequired, "github_actions(dispatch_workflow) requires confirm=true (Tier C)")
		}
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported github_actions action %q", action)
	}
	wb, ok := e.workflowBridge()
	if !ok {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "host GitHub workflow bridge is not configured")
	}
	limit := optionalInt(args, "limit", 15)
	if limit <= 0 {
		limit = 15
	}
	if limit > 30 {
		limit = 30
	}
	var inputs map[string]any
	if rawIn, ok := args["inputs"].(map[string]any); ok {
		inputs = rawIn
	}
	req := GitHubActionsRequest{
		Action:      action,
		WorkspaceID: strings.TrimSpace(optionalString(args, "workspace_id", "")),
		RepoURL:     strings.TrimSpace(optionalString(args, "repo_url", "")),
		RunID:       int64(optionalInt(args, "run_id", 0)),
		JobID:       int64(optionalInt(args, "job_id", 0)),
		Workflow:    strings.TrimSpace(optionalString(args, "workflow", "")),
		Ref:         strings.TrimSpace(optionalString(args, "ref", "")),
		Inputs:      inputs,
		Limit:       limit,
		Offset:      optionalInt(args, "offset", 0),
		Confirm:     optionalBool(args, "confirm", false),
		KeyID:       strings.TrimSpace(optionalString(args, "key_id", "")),
	}
	_ = isWrite
	res, err := wb.Actions(ctx, req)
	if err != nil {
		return errorResultWithCode(classifyGitHubError(err), "%s", err.Error())
	}
	return jsonResultWithTelemetry(res, toolspec.CallTelemetry{Action: "github_actions_" + action, Engine: "github"})
}

func (e *Executor) execGitHubSearch(ctx context.Context, args map[string]any) CallResult {
	if ghRead, _ := e.cfg.GitHubCapabilities(); !ghRead {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "github_search is disabled (github read capability off)")
	}
	wb, ok := e.workflowBridge()
	if !ok {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "host GitHub workflow bridge is not configured")
	}
	scope, err := requiredString(args, "scope")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	scope = strings.ToLower(strings.TrimSpace(scope))
	if scope != "issues" && scope != "prs" && scope != "code" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported github_search scope %q (expected issues, prs, or code)", scope)
	}
	query, err := requiredString(args, "query")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	limit := optionalInt(args, "limit", 20)
	if limit <= 0 {
		limit = 20
	}
	if limit > 50 {
		limit = 50
	}
	res, err := wb.Search(ctx, GitHubSearchRequest{
		Scope: scope,
		Query: strings.TrimSpace(query),
		Org:   strings.TrimSpace(optionalString(args, "org", "")),
		Repo:  strings.TrimSpace(optionalString(args, "repo", "")),
		Limit: limit,
		KeyID: strings.TrimSpace(optionalString(args, "key_id", "")),
	})
	if err != nil {
		return errorResultWithCode(classifyGitHubError(err), "%s", err.Error())
	}
	return jsonResultWithTelemetry(res, toolspec.CallTelemetry{Action: "github_search_" + scope, Engine: "github"})
}

func (e *Executor) execGitHubIssueManage(ctx context.Context, args map[string]any) CallResult {
	if _, ghWrite := e.cfg.GitHubCapabilities(); !ghWrite {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "github_issue_manage is disabled (github write capability off)")
	}
	wb, ok := e.workflowBridge()
	if !ok {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "host GitHub workflow bridge is not configured")
	}
	action, err := requiredString(args, "action")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	action = strings.ToLower(strings.TrimSpace(action))
	switch action {
	case "create", "edit", "comment", "reopen":
	case "close":
		if !optionalBool(args, "confirm", false) && RequireConfirmOrWarn(ctx, "github_issue_manage(close)") {
			return errorResultWithCode(toolspec.ErrCodeConfirmRequired, "github_issue_manage(close) requires confirm=true (Tier C)")
		}
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported github_issue_manage action %q", action)
	}
	labels, lErr := parseOptionalStringSlice(args, "labels")
	if lErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", lErr.Error())
	}
	assignees, aErr := parseOptionalStringSlice(args, "assignees")
	if aErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", aErr.Error())
	}
	res, err := wb.IssueManage(ctx, GitHubIssueManageRequest{
		Action:      action,
		WorkspaceID: strings.TrimSpace(optionalString(args, "workspace_id", "")),
		RepoURL:     strings.TrimSpace(optionalString(args, "repo_url", "")),
		IssueNumber: optionalInt(args, "issue_number", 0),
		Title:       strings.TrimSpace(optionalString(args, "title", "")),
		Body:        optionalString(args, "body", ""),
		Labels:      labels,
		Assignees:   assignees,
		Milestone:   optionalInt(args, "milestone", 0),
		StateReason: strings.ToLower(strings.TrimSpace(optionalString(args, "state_reason", ""))),
		Confirm:     optionalBool(args, "confirm", false),
		KeyID:       strings.TrimSpace(optionalString(args, "key_id", "")),
	})
	if err != nil {
		return errorResultWithCode(classifyGitHubError(err), "%s", err.Error())
	}
	return jsonResultWithTelemetry(res, toolspec.CallTelemetry{Action: "github_issue_" + action, Engine: "github"})
}

func (e *Executor) execGitHubPRManage(ctx context.Context, ws workspace.Workspace, args map[string]any) CallResult {
	if _, ghWrite := e.cfg.GitHubCapabilities(); !ghWrite {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "github_pr_manage is disabled (github write capability off)")
	}
	wb, ok := e.workflowBridge()
	if !ok {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "host GitHub workflow bridge is not configured")
	}
	action, err := requiredString(args, "action")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	action = strings.ToLower(strings.TrimSpace(action))
	switch action {
	case "edit", "request_reviewers", "ready_for_review", "convert_to_draft", "reopen", "update_branch":
	case "close":
		if !optionalBool(args, "confirm", false) && RequireConfirmOrWarn(ctx, "github_pr_manage(close)") {
			return errorResultWithCode(toolspec.ErrCodeConfirmRequired, "github_pr_manage(close) requires confirm=true (Tier C)")
		}
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported github_pr_manage action %q", action)
	}
	labels, lErr := parseOptionalStringSlice(args, "labels")
	if lErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", lErr.Error())
	}
	reviewers, rErr := parseOptionalStringSlice(args, "reviewers")
	if rErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", rErr.Error())
	}
	res, err := wb.PRManage(ctx, GitHubPRManageRequest{
		Action:      action,
		WorkspaceID: ws.ID,
		RepoURL:     strings.TrimSpace(optionalString(args, "repo_url", "")),
		PullNumber:  optionalInt(args, "pull_number", 0),
		Title:       strings.TrimSpace(optionalString(args, "title", "")),
		Body:        optionalString(args, "body", ""),
		Base:        strings.TrimSpace(optionalString(args, "base", "")),
		Labels:      labels,
		Reviewers:   reviewers,
		Confirm:     optionalBool(args, "confirm", false),
		KeyID:       strings.TrimSpace(optionalString(args, "key_id", "")),
	})
	if err != nil {
		return errorResultWithCode(classifyGitHubError(err), "%s", err.Error())
	}
	return jsonResultWithTelemetry(res, toolspec.CallTelemetry{Action: "github_pr_manage_" + action, Engine: "github"})
}

func (e *Executor) execGitHubPRReview(ctx context.Context, ws workspace.Workspace, args map[string]any) CallResult {
	if _, ghWrite := e.cfg.GitHubCapabilities(); !ghWrite {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "github_pr_review is disabled (github write capability off)")
	}
	wb, ok := e.workflowBridge()
	if !ok {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "host GitHub workflow bridge is not configured")
	}
	action, err := requiredString(args, "action")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	action = strings.ToLower(strings.TrimSpace(action))
	switch action {
	case "submit_review", "add_inline_comment", "reply_comment", "resolve_thread", "unresolve_thread":
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported github_pr_review action %q", action)
	}
	event := strings.ToUpper(strings.TrimSpace(optionalString(args, "event", "")))
	confirm := optionalBool(args, "confirm", false)
	if action == "submit_review" {
		switch event {
		case "COMMENT", "REQUEST_CHANGES":
		case "APPROVE":
			if !confirm && RequireConfirmOrWarn(ctx, "github_pr_review(submit_review, event=APPROVE)") {
				return errorResultWithCode(toolspec.ErrCodeConfirmRequired, "github_pr_review(submit_review, event='APPROVE') requires confirm=true (Tier C)")
			}
		default:
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid review event %q (expected COMMENT, REQUEST_CHANGES, or APPROVE)", event)
		}
	}
	var comments []GitHubPRReviewCommentInput
	if rawList, ok := args["comments"].([]any); ok {
		for _, item := range rawList {
			m, ok := item.(map[string]any)
			if !ok {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "comments entries must be objects")
			}
			cPath := strings.TrimSpace(optionalString(m, "path", ""))
			cBody := strings.TrimSpace(optionalString(m, "body", ""))
			cLine := optionalInt(m, "line", 0)
			cSide := strings.ToUpper(strings.TrimSpace(optionalString(m, "side", "RIGHT")))
			if cPath == "" || cBody == "" || cLine <= 0 {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "each inline comment requires path, line (>0), and body")
			}
			if cSide != "LEFT" && cSide != "RIGHT" {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "inline comment side must be LEFT or RIGHT")
			}
			comments = append(comments, GitHubPRReviewCommentInput{
				Path: cPath, Line: cLine, Side: cSide, Body: cBody,
			})
		}
	}
	side := strings.ToUpper(strings.TrimSpace(optionalString(args, "side", "RIGHT")))
	if side != "LEFT" && side != "RIGHT" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "side must be LEFT or RIGHT")
	}
	res, err := wb.PRReview(ctx, GitHubPRReviewRequest{
		Action:      action,
		WorkspaceID: ws.ID,
		RepoURL:     strings.TrimSpace(optionalString(args, "repo_url", "")),
		PullNumber:  optionalInt(args, "pull_number", 0),
		Event:       event,
		Body:        optionalString(args, "body", ""),
		CommitID:    strings.TrimSpace(optionalString(args, "commit_id", "")),
		Comments:    comments,
		Path:        strings.TrimSpace(optionalString(args, "path", "")),
		Line:        optionalInt(args, "line", 0),
		Side:        side,
		InReplyTo:   int64(optionalInt(args, "in_reply_to", 0)),
		ThreadID:    strings.TrimSpace(optionalString(args, "thread_id", "")),
		Confirm:     confirm,
		KeyID:       strings.TrimSpace(optionalString(args, "key_id", "")),
	})
	if err != nil {
		return errorResultWithCode(classifyGitHubError(err), "%s", err.Error())
	}
	return jsonResultWithTelemetry(res, toolspec.CallTelemetry{Action: "github_pr_review_" + action, Engine: "github"})
}

func (e *Executor) execGitHubRelease(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	action, err := requiredString(args, "action")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	action = strings.ToLower(strings.TrimSpace(action))
	ghRead, ghWrite := e.cfg.GitHubCapabilities()
	switch action {
	case "list", "get":
		if !ghRead {
			return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "github_release(%s) is disabled (github read capability off)", action)
		}
	case "draft", "edit", "upload_asset", "delete_asset", "generate_notes":
		if !ghWrite {
			return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "github_release(%s) is disabled (github write capability off)", action)
		}
		if !ceiling.Allows(workspace.ModeWrite) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: github_release(%s) requires write mode", action)
		}
	case "publish":
		if !ghWrite {
			return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "github_release(publish) is disabled (github write capability off)")
		}
		if !ceiling.Allows(workspace.ModeWrite) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: github_release(publish) requires write mode")
		}
		if !optionalBool(args, "confirm", false) && RequireConfirmOrWarn(ctx, "github_release(publish)") {
			return errorResultWithCode(toolspec.ErrCodeConfirmRequired, "github_release(publish) requires confirm=true (Tier C)")
		}
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported github_release action %q", action)
	}
	wb, ok := e.workflowBridge()
	if !ok {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "host GitHub workflow bridge is not configured")
	}
	wsID := strings.TrimSpace(optionalString(args, "workspace_id", ""))
	if action == "upload_asset" {
		if wsID == "" {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"workspace_id\" is required for github_release(upload_asset)")
		}
		ws, gErr := e.cfg.Registry.Get(wsID)
		if gErr != nil {
			return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(gErr), "%s", gErr.Error())
		}
		if !isReadOnlyBaseline(ws) && e.leases != nil {
			if _, lErr := e.leases.CheckAccessWithHandle(ws.ID, SessionOwnerFromContext(ctx), optionalString(args, "lease_handle", "")); lErr != nil {
				return errorResultWithCode(toolspec.ErrCodeSessionMismatch, "%s", lErr.Error())
			}
		}
	}
	res, err := wb.Release(ctx, GitHubReleaseRequest{
		Action:          action,
		WorkspaceID:     wsID,
		RepoURL:         strings.TrimSpace(optionalString(args, "repo_url", "")),
		TagName:         strings.TrimSpace(optionalString(args, "tag_name", "")),
		TargetCommitish: strings.TrimSpace(optionalString(args, "target_commitish", "")),
		Name:            strings.TrimSpace(optionalString(args, "name", "")),
		Body:            optionalString(args, "body", ""),
		Prerelease:      optionalBool(args, "prerelease", false),
		AssetPath:       strings.TrimSpace(optionalString(args, "asset_path", "")),
		AssetID:         int64(optionalInt(args, "asset_id", 0)),
		ReleaseID:       int64(optionalInt(args, "release_id", 0)),
		Confirm:         optionalBool(args, "confirm", false),
		KeyID:           strings.TrimSpace(optionalString(args, "key_id", "")),
	})
	if err != nil {
		return errorResultWithCode(classifyGitHubError(err), "%s", err.Error())
	}
	return jsonResultWithTelemetry(res, toolspec.CallTelemetry{Action: "github_release_" + action, Engine: "github"})
}
