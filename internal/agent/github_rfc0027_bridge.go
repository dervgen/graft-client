package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

const (
	maxReleaseAssetBytes = 64 << 20
	maxJobLogPageBytes   = 32 << 10
)

var (
	_ tools.GitHubWorkflowBridge = (*localGitHubBridge)(nil)
	_ tools.GitHubWorkflowBridge = (*gitMuxBridge)(nil)
)

func (b *localGitHubBridge) graphqlEndpoint(host string) string {
	h := normalizeHostURL(host)
	if h == "https://github.com" {
		return "https://api.github.com/graphql"
	}
	return h + "/api/graphql"
}

func (b *localGitHubBridge) doGraphQL(ctx context.Context, acc gitAccountRecord, query string, variables map[string]any, out any) error {
	payload, err := json.Marshal(map[string]any{
		"query":     query,
		"variables": variables,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.graphqlEndpoint(acc.Summary.Host), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+acc.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.clientForHost(acc.Summary.Host).Do(req)
	if err != nil {
		info := toolspec.ClassifyTransportError(toolspec.DomainGitHub, err)
		b.recordDepFailure(acc, info)
		return fmt.Errorf("%w: graphql: %w", tools.ErrGitHubAPI, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubRespBytes))
	if err != nil {
		return fmt.Errorf("%w: graphql read: %w", tools.ErrGitHubAPI, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := truncateSnippet(raw, maxGitHubErrBytes)
		info := toolspec.ClassifyHTTPFailure(
			toolspec.DomainGitHub,
			resp.StatusCode,
			resp.Header.Get("X-RateLimit-Remaining"),
			resp.Header.Get("Retry-After"),
			resp.Header.Get("X-RateLimit-Reset"),
			snippet,
			time.Now().UTC(),
		)
		if info.IsDependencyOutage() {
			b.recordDepFailure(acc, info)
		}
		return fmt.Errorf("%w: graphql returned HTTP %d: %s", tools.ErrGitHubAPI, resp.StatusCode, snippet)
	}
	b.recordDepSuccess(acc)
	var env struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("%w: graphql decode: %w", tools.ErrGitHubAPI, err)
	}
	if len(env.Errors) > 0 {
		return fmt.Errorf("%w: graphql error: %s", tools.ErrGitHubAPI, env.Errors[0].Message)
	}
	if out != nil && len(env.Data) > 0 {
		return json.Unmarshal(env.Data, out)
	}
	return nil
}

func (b *localGitHubBridge) fetchPRNodeID(ctx context.Context, acc gitAccountRecord, owner, repo string, prNum int) (string, error) {
	var raw struct {
		NodeID string `json:"node_id"`
	}
	apiPath := fmt.Sprintf("/repos/%s/%s/pulls/%d", url.PathEscape(owner), url.PathEscape(repo), prNum)
	if _, err := b.doAPI(ctx, acc, http.MethodGet, apiPath, nil, &raw); err != nil {
		return "", err
	}
	if raw.NodeID == "" {
		return "", fmt.Errorf("%w: PR #%d missing node_id", tools.ErrGitHubAPI, prNum)
	}
	return raw.NodeID, nil
}

func (b *localGitHubBridge) Actions(ctx context.Context, req tools.GitHubActionsRequest) (any, error) {
	_, acc, owner, repo, _, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return nil, err
	}
	escO, escR := url.PathEscape(owner), url.PathEscape(repo)
	switch req.Action {
	case "list_runs":
		q := url.Values{}
		q.Set("per_page", strconv.Itoa(req.Limit))
		if req.Ref != "" {
			q.Set("branch", req.Ref)
		}
		apiPath := fmt.Sprintf("/repos/%s/%s/actions/runs?%s", escO, escR, q.Encode())
		if req.Workflow != "" {
			apiPath = fmt.Sprintf("/repos/%s/%s/actions/workflows/%s/runs?%s", escO, escR, url.PathEscape(req.Workflow), q.Encode())
		}
		var out map[string]any
		if _, err := b.doAPI(ctx, acc, http.MethodGet, apiPath, nil, &out); err != nil {
			return nil, err
		}
		return out, nil
	case "get_run":
		if req.RunID <= 0 {
			return nil, fmt.Errorf("%w: run_id is required", tools.ErrGitHubInvalid)
		}
		var run map[string]any
		if _, err := b.doAPI(ctx, acc, http.MethodGet, fmt.Sprintf("/repos/%s/%s/actions/runs/%d", escO, escR, req.RunID), nil, &run); err != nil {
			return nil, err
		}
		var jobs map[string]any
		if _, jErr := b.doAPI(ctx, acc, http.MethodGet, fmt.Sprintf("/repos/%s/%s/actions/runs/%d/jobs?per_page=50", escO, escR, req.RunID), nil, &jobs); jErr != nil {
			return nil, jErr
		}
		return map[string]any{"run": run, "jobs": jobs["jobs"]}, nil
	case "get_job_logs":
		if req.JobID <= 0 {
			return nil, fmt.Errorf("%w: job_id is required", tools.ErrGitHubInvalid)
		}
		return b.fetchActionJobLogs(ctx, acc, owner, repo, req.JobID, req.Offset)
	case "rerun_failed":
		if req.RunID <= 0 {
			return nil, fmt.Errorf("%w: run_id is required", tools.ErrGitHubInvalid)
		}
		if _, err := b.doAPI(ctx, acc, http.MethodPost, fmt.Sprintf("/repos/%s/%s/actions/runs/%d/rerun-failed-jobs", escO, escR, req.RunID), map[string]any{}, nil); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "run_id": req.RunID, "action": "rerun_failed"}, nil
	case "cancel_run":
		if req.RunID <= 0 {
			return nil, fmt.Errorf("%w: run_id is required", tools.ErrGitHubInvalid)
		}
		if _, err := b.doAPI(ctx, acc, http.MethodPost, fmt.Sprintf("/repos/%s/%s/actions/runs/%d/cancel", escO, escR, req.RunID), map[string]any{}, nil); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "run_id": req.RunID, "action": "cancel_run"}, nil
	case "dispatch_workflow":
		if req.Workflow == "" || req.Ref == "" {
			return nil, fmt.Errorf("%w: workflow and ref are required for dispatch_workflow", tools.ErrGitHubInvalid)
		}
		body := map[string]any{"ref": req.Ref}
		if len(req.Inputs) > 0 {
			body["inputs"] = req.Inputs
		}
		if _, err := b.doAPI(ctx, acc, http.MethodPost, fmt.Sprintf("/repos/%s/%s/actions/workflows/%s/dispatches", escO, escR, url.PathEscape(req.Workflow)), body, nil); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "workflow": req.Workflow, "ref": req.Ref, "action": "dispatch_workflow"}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported actions action %q", tools.ErrGitHubInvalid, req.Action)
	}
}

func (b *localGitHubBridge) fetchActionJobLogs(ctx context.Context, acc gitAccountRecord, owner, repo string, jobID int64, offset int) (any, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/%s/actions/jobs/%d/logs", b.apiBaseURL(acc.Summary.Host), url.PathEscape(owner), url.PathEscape(repo), jobID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+acc.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	cli := b.clientForHost(acc.Summary.Host)
	resp, err := cli.Do(req)
	if err != nil {
		info := toolspec.ClassifyTransportError(toolspec.DomainGitHub, err)
		b.recordDepFailure(acc, info)
		return nil, fmt.Errorf("%w: job logs: %w", tools.ErrGitHubAPI, err)
	}
	// Follow one signed redirect WITHOUT forwarding the GitHub PAT Authorization header.
	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusTemporaryRedirect {
		loc := strings.TrimSpace(resp.Header.Get("Location"))
		_ = resp.Body.Close()
		u, pErr := url.Parse(loc)
		if pErr != nil || u == nil || (u.Scheme != "https" && (u.Scheme != "http" || !isLoopbackHostname(u.Hostname()))) {
			return nil, fmt.Errorf("%w: refused unexpected job log redirect URL", tools.ErrGitHubAPI)
		}
		r2, rErr := http.NewRequestWithContext(ctx, http.MethodGet, loc, nil)
		if rErr != nil {
			return nil, rErr
		}
		resp, err = cli.Do(r2)
		if err != nil {
			return nil, fmt.Errorf("%w: follow job logs redirect: %w", tools.ErrGitHubAPI, err)
		}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%w: job %d logs not found", tools.ErrGitHubNotFound, jobID)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		info := toolspec.ClassifyHTTPFailure(
			toolspec.DomainGitHub,
			resp.StatusCode,
			resp.Header.Get("X-RateLimit-Remaining"),
			resp.Header.Get("Retry-After"),
			resp.Header.Get("X-RateLimit-Reset"),
			"",
			time.Now().UTC(),
		)
		if info.IsDependencyOutage() {
			b.recordDepFailure(acc, info)
		}
		return nil, fmt.Errorf("%w: job logs returned HTTP %d", tools.ErrGitHubAPI, resp.StatusCode)
	}
	b.recordDepSuccess(acc)
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubRespBytes))
	if err != nil {
		return nil, err
	}
	if offset < 0 {
		offset = 0
	}
	if offset > len(raw) {
		offset = len(raw)
	}
	end := min(offset+maxJobLogPageBytes, len(raw))
	return map[string]any{
		"job_id":      jobID,
		"offset":      offset,
		"next_offset": end,
		"total_bytes": len(raw),
		"has_more":    end < len(raw),
		"logs":        string(raw[offset:end]),
	}, nil
}

func (b *localGitHubBridge) Search(ctx context.Context, req tools.GitHubSearchRequest) (any, error) {
	acc, err := b.resolveAccount(req.KeyID, "")
	if err != nil {
		return nil, err
	}
	qualifiers := []string{req.Query}
	if req.Repo != "" {
		qualifiers = append(qualifiers, "repo:"+req.Repo)
	} else if req.Org != "" {
		qualifiers = append(qualifiers, "org:"+req.Org)
	}
	endpoint := "/search/issues"
	switch req.Scope {
	case "issues":
		qualifiers = append(qualifiers, "is:issue")
	case "prs":
		qualifiers = append(qualifiers, "is:pr")
	case "code":
		endpoint = "/search/code"
	default:
		return nil, fmt.Errorf("%w: unsupported search scope %q", tools.ErrGitHubInvalid, req.Scope)
	}
	q := url.Values{}
	q.Set("q", strings.Join(qualifiers, " "))
	q.Set("per_page", strconv.Itoa(req.Limit))
	var raw struct {
		Items      []map[string]any `json:"items"`
		TotalCount int              `json:"total_count"`
	}
	if _, err := b.doAPI(ctx, acc, http.MethodGet, endpoint+"?"+q.Encode(), nil, &raw); err != nil {
		return nil, err
	}
	filtered := make([]map[string]any, 0, len(raw.Items))
	for _, item := range raw.Items {
		if len(acc.Summary.RepoAllowlist) > 0 {
			fullName := extractSearchItemRepo(item)
			if fullName != "" && !matchRepoAllowlist(acc.Summary.RepoAllowlist, fullName) {
				continue
			}
		}
		filtered = append(filtered, item)
	}
	return map[string]any{
		"scope":       req.Scope,
		"total_count": raw.TotalCount,
		"count":       len(filtered),
		"items":       filtered,
	}, nil
}

func extractSearchItemRepo(item map[string]any) string {
	if repoObj, ok := item["repository"].(map[string]any); ok {
		if fn, ok := repoObj["full_name"].(string); ok {
			return fn
		}
	}
	if ru, ok := item["repository_url"].(string); ok {
		if idx := strings.Index(ru, "/repos/"); idx >= 0 {
			return ru[idx+len("/repos/"):]
		}
	}
	return ""
}

func (b *localGitHubBridge) IssueManage(ctx context.Context, req tools.GitHubIssueManageRequest) (any, error) {
	_, acc, owner, repo, _, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return nil, err
	}
	escO, escR := url.PathEscape(owner), url.PathEscape(repo)
	switch req.Action {
	case "create":
		if strings.TrimSpace(req.Title) == "" {
			return nil, fmt.Errorf("%w: title is required to create an issue", tools.ErrGitHubInvalid)
		}
		body := map[string]any{"title": req.Title}
		if req.Body != "" {
			body["body"] = req.Body
		}
		if len(req.Labels) > 0 {
			body["labels"] = req.Labels
		}
		if len(req.Assignees) > 0 {
			body["assignees"] = req.Assignees
		}
		if req.Milestone > 0 {
			body["milestone"] = req.Milestone
		}
		var out map[string]any
		if _, err := b.doAPI(ctx, acc, http.MethodPost, fmt.Sprintf("/repos/%s/%s/issues", escO, escR), body, &out); err != nil {
			return nil, err
		}
		return out, nil
	case "edit", "close", "reopen":
		if req.IssueNumber <= 0 {
			return nil, fmt.Errorf("%w: issue_number is required", tools.ErrGitHubInvalid)
		}
		body := map[string]any{}
		switch req.Action {
		case "close":
			body["state"] = "closed"
		case "reopen":
			body["state"] = "open"
		}
		if req.StateReason != "" {
			body["state_reason"] = req.StateReason
		}
		if req.Title != "" {
			body["title"] = req.Title
		}
		if req.Body != "" {
			body["body"] = req.Body
		}
		if len(req.Labels) > 0 {
			body["labels"] = req.Labels
		}
		if len(req.Assignees) > 0 {
			body["assignees"] = req.Assignees
		}
		if req.Milestone > 0 {
			body["milestone"] = req.Milestone
		}
		var out map[string]any
		if _, err := b.doAPI(ctx, acc, http.MethodPatch, fmt.Sprintf("/repos/%s/%s/issues/%d", escO, escR, req.IssueNumber), body, &out); err != nil {
			return nil, err
		}
		return out, nil
	case "comment":
		if req.IssueNumber <= 0 || strings.TrimSpace(req.Body) == "" {
			return nil, fmt.Errorf("%w: issue_number and body are required", tools.ErrGitHubInvalid)
		}
		if len(req.Body) > maxGitHubCommentBytes {
			return nil, fmt.Errorf("%w: comment body exceeds %d byte limit", tools.ErrGitHubInvalid, maxGitHubCommentBytes)
		}
		var out map[string]any
		if _, err := b.doAPI(ctx, acc, http.MethodPost, fmt.Sprintf("/repos/%s/%s/issues/%d/comments", escO, escR, req.IssueNumber), map[string]any{"body": req.Body}, &out); err != nil {
			return nil, err
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%w: unsupported issue_manage action %q", tools.ErrGitHubInvalid, req.Action)
	}
}

func (b *localGitHubBridge) PRManage(ctx context.Context, req tools.GitHubPRManageRequest) (any, error) {
	ws, acc, owner, repo, _, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return nil, err
	}
	prNum := req.PullNumber
	if prNum <= 0 {
		prNum = ws.PRNumber
	}
	if prNum <= 0 {
		return nil, fmt.Errorf("%w: pull_number is required (workspace has no linked PR)", tools.ErrGitHubInvalid)
	}
	escO, escR := url.PathEscape(owner), url.PathEscape(repo)
	switch req.Action {
	case "edit", "close", "reopen":
		body := map[string]any{}
		switch req.Action {
		case "close":
			body["state"] = "closed"
		case "reopen":
			body["state"] = "open"
		}
		if req.Title != "" {
			body["title"] = req.Title
		}
		if req.Body != "" {
			body["body"] = req.Body
		}
		if req.Base != "" {
			body["base"] = req.Base
		}
		var out map[string]any
		if _, err := b.doAPI(ctx, acc, http.MethodPatch, fmt.Sprintf("/repos/%s/%s/pulls/%d", escO, escR, prNum), body, &out); err != nil {
			return nil, err
		}
		if len(req.Labels) > 0 {
			if _, lErr := b.doAPI(ctx, acc, http.MethodPut, fmt.Sprintf("/repos/%s/%s/issues/%d/labels", escO, escR, prNum), map[string]any{"labels": req.Labels}, nil); lErr != nil {
				return nil, lErr
			}
		}
		return out, nil
	case "request_reviewers":
		if len(req.Reviewers) == 0 {
			return nil, fmt.Errorf("%w: reviewers must be non-empty", tools.ErrGitHubInvalid)
		}
		var out map[string]any
		if _, err := b.doAPI(ctx, acc, http.MethodPost, fmt.Sprintf("/repos/%s/%s/pulls/%d/requested_reviewers", escO, escR, prNum), map[string]any{"reviewers": req.Reviewers}, &out); err != nil {
			return nil, err
		}
		return out, nil
	case "ready_for_review", "convert_to_draft":
		nodeID, nErr := b.fetchPRNodeID(ctx, acc, owner, repo, prNum)
		if nErr != nil {
			return nil, nErr
		}
		mut := `mutation($id: ID!) { markPullRequestReadyForReview(input: {pullRequestId: $id}) { pullRequest { number isDraft } } }`
		if req.Action == "convert_to_draft" {
			mut = `mutation($id: ID!) { convertPullRequestToDraft(input: {pullRequestId: $id}) { pullRequest { number isDraft } } }`
		}
		var out map[string]any
		if err := b.doGraphQL(ctx, acc, mut, map[string]any{"id": nodeID}, &out); err != nil {
			return nil, err
		}
		return out, nil
	case "update_branch":
		var out map[string]any
		if _, err := b.doAPI(ctx, acc, http.MethodPut, fmt.Sprintf("/repos/%s/%s/pulls/%d/update-branch", escO, escR, prNum), map[string]any{}, &out); err != nil {
			return nil, err
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%w: unsupported pr_manage action %q", tools.ErrGitHubInvalid, req.Action)
	}
}

func (b *localGitHubBridge) PRReview(ctx context.Context, req tools.GitHubPRReviewRequest) (any, error) {
	ws, acc, owner, repo, _, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return nil, err
	}
	escO, escR := url.PathEscape(owner), url.PathEscape(repo)
	if req.Action == "resolve_thread" || req.Action == "unresolve_thread" {
		if strings.TrimSpace(req.ThreadID) == "" {
			return nil, fmt.Errorf("%w: thread_id is required", tools.ErrGitHubInvalid)
		}
		mut := `mutation($id: ID!) { resolveReviewThread(input: {threadId: $id}) { thread { id isResolved } } }`
		if req.Action == "unresolve_thread" {
			mut = `mutation($id: ID!) { unresolveReviewThread(input: {threadId: $id}) { thread { id isResolved } } }`
		}
		var out map[string]any
		if err := b.doGraphQL(ctx, acc, mut, map[string]any{"id": req.ThreadID}, &out); err != nil {
			return nil, err
		}
		return out, nil
	}

	prNum := req.PullNumber
	if prNum <= 0 {
		prNum = ws.PRNumber
	}
	if prNum <= 0 {
		return nil, fmt.Errorf("%w: pull_number is required (workspace has no linked PR)", tools.ErrGitHubInvalid)
	}
	switch req.Action {
	case "submit_review":
		body := map[string]any{"event": req.Event}
		if req.Body != "" {
			body["body"] = req.Body
		}
		if req.CommitID != "" {
			body["commit_id"] = req.CommitID
		}
		if len(req.Comments) > 0 {
			body["comments"] = req.Comments
		}
		var out map[string]any
		if _, err := b.doAPI(ctx, acc, http.MethodPost, fmt.Sprintf("/repos/%s/%s/pulls/%d/reviews", escO, escR, prNum), body, &out); err != nil {
			return nil, err
		}
		return out, nil
	case "add_inline_comment":
		if req.Path == "" || req.Line <= 0 || strings.TrimSpace(req.Body) == "" {
			return nil, fmt.Errorf("%w: path, line (>0), and body are required", tools.ErrGitHubInvalid)
		}
		commitID := req.CommitID
		if commitID == "" {
			var prMeta rawPRPayload
			if _, pErr := b.doAPI(ctx, acc, http.MethodGet, fmt.Sprintf("/repos/%s/%s/pulls/%d", escO, escR, prNum), nil, &prMeta); pErr != nil {
				return nil, pErr
			}
			commitID = prMeta.Head.SHA
		}
		payload := map[string]any{
			"body":      req.Body,
			"commit_id": commitID,
			"path":      req.Path,
			"line":      req.Line,
			"side":      req.Side,
		}
		var out map[string]any
		if _, err := b.doAPI(ctx, acc, http.MethodPost, fmt.Sprintf("/repos/%s/%s/pulls/%d/comments", escO, escR, prNum), payload, &out); err != nil {
			return nil, err
		}
		return out, nil
	case "reply_comment":
		if req.InReplyTo <= 0 || strings.TrimSpace(req.Body) == "" {
			return nil, fmt.Errorf("%w: in_reply_to and body are required", tools.ErrGitHubInvalid)
		}
		var out map[string]any
		if _, err := b.doAPI(ctx, acc, http.MethodPost, fmt.Sprintf("/repos/%s/%s/pulls/%d/comments/%d/replies", escO, escR, prNum, req.InReplyTo), map[string]any{"body": req.Body}, &out); err != nil {
			return nil, err
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%w: unsupported pr_review action %q", tools.ErrGitHubInvalid, req.Action)
	}
}

func (b *localGitHubBridge) Release(ctx context.Context, req tools.GitHubReleaseRequest) (any, error) {
	ws, acc, owner, repo, _, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return nil, err
	}
	escO, escR := url.PathEscape(owner), url.PathEscape(repo)
	switch req.Action {
	case "list":
		var out []map[string]any
		if _, err := b.doAPI(ctx, acc, http.MethodGet, fmt.Sprintf("/repos/%s/%s/releases?per_page=30", escO, escR), nil, &out); err != nil {
			return nil, err
		}
		return map[string]any{"releases": out, "count": len(out)}, nil
	case "get":
		if req.ReleaseID <= 0 && req.TagName == "" {
			return nil, fmt.Errorf("%w: release_id or tag_name is required", tools.ErrGitHubInvalid)
		}
		apiPath := fmt.Sprintf("/repos/%s/%s/releases/%d", escO, escR, req.ReleaseID)
		if req.ReleaseID <= 0 {
			apiPath = fmt.Sprintf("/repos/%s/%s/releases/tags/%s", escO, escR, url.PathEscape(req.TagName))
		}
		var out map[string]any
		if _, err := b.doAPI(ctx, acc, http.MethodGet, apiPath, nil, &out); err != nil {
			return nil, err
		}
		return out, nil
	case "draft":
		if strings.TrimSpace(req.TagName) == "" {
			return nil, fmt.Errorf("%w: tag_name is required", tools.ErrGitHubInvalid)
		}
		body := map[string]any{
			"tag_name":   req.TagName,
			"draft":      true,
			"prerelease": req.Prerelease,
		}
		if req.TargetCommitish != "" {
			body["target_commitish"] = req.TargetCommitish
		}
		if req.Name != "" {
			body["name"] = req.Name
		}
		if req.Body != "" {
			body["body"] = req.Body
		}
		var out map[string]any
		if _, err := b.doAPI(ctx, acc, http.MethodPost, fmt.Sprintf("/repos/%s/%s/releases", escO, escR), body, &out); err != nil {
			return nil, err
		}
		return out, nil
	case "edit", "publish":
		if req.ReleaseID <= 0 {
			return nil, fmt.Errorf("%w: release_id is required", tools.ErrGitHubInvalid)
		}
		body := map[string]any{}
		if req.Action == "publish" {
			body["draft"] = false
		}
		if req.Name != "" {
			body["name"] = req.Name
		}
		if req.Body != "" {
			body["body"] = req.Body
		}
		if req.TagName != "" {
			body["tag_name"] = req.TagName
		}
		if req.Action == "edit" {
			body["prerelease"] = req.Prerelease
		}
		var out map[string]any
		if _, err := b.doAPI(ctx, acc, http.MethodPatch, fmt.Sprintf("/repos/%s/%s/releases/%d", escO, escR, req.ReleaseID), body, &out); err != nil {
			return nil, err
		}
		return out, nil
	case "generate_notes":
		if strings.TrimSpace(req.TagName) == "" {
			return nil, fmt.Errorf("%w: tag_name is required", tools.ErrGitHubInvalid)
		}
		body := map[string]any{"tag_name": req.TagName}
		if req.TargetCommitish != "" {
			body["target_commitish"] = req.TargetCommitish
		}
		var out map[string]any
		if _, err := b.doAPI(ctx, acc, http.MethodPost, fmt.Sprintf("/repos/%s/%s/releases/generate-notes", escO, escR), body, &out); err != nil {
			return nil, err
		}
		return out, nil
	case "delete_asset":
		if req.AssetID <= 0 {
			return nil, fmt.Errorf("%w: asset_id is required", tools.ErrGitHubInvalid)
		}
		if _, err := b.doAPI(ctx, acc, http.MethodDelete, fmt.Sprintf("/repos/%s/%s/releases/assets/%d", escO, escR, req.AssetID), nil, nil); err != nil {
			return nil, err
		}
		return map[string]any{"deleted": true, "asset_id": req.AssetID}, nil
	case "upload_asset":
		return b.uploadReleaseAsset(ctx, acc, ws, owner, repo, req.ReleaseID, req.AssetPath)
	default:
		return nil, fmt.Errorf("%w: unsupported release action %q", tools.ErrGitHubInvalid, req.Action)
	}
}

func (b *localGitHubBridge) uploadReleaseAsset(ctx context.Context, acc gitAccountRecord, ws workspace.Workspace, owner, repo string, releaseID int64, assetPath string) (any, error) {
	if releaseID <= 0 || strings.TrimSpace(assetPath) == "" || ws.Root == "" {
		return nil, fmt.Errorf("%w: release_id, workspace_id, and asset_path are required", tools.ErrGitHubInvalid)
	}
	cleaned, err := workspace.ValidateRelPath(assetPath, false)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", tools.ErrGitHubInvalid, err)
	}
	if workspace.IsSensitivePath(cleaned) {
		return nil, fmt.Errorf("%w: refusing to upload sensitive file %q", tools.ErrGitHubForbidden, cleaned)
	}
	root, err := os.OpenRoot(ws.Root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(cleaned)
	if err != nil {
		return nil, fmt.Errorf("%w: open asset %q: %w", tools.ErrGitHubNotFound, cleaned, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || fi.IsDir() {
		return nil, fmt.Errorf("%w: asset %q must be a regular file", tools.ErrGitHubInvalid, cleaned)
	}
	if fi.Size() > maxReleaseAssetBytes {
		return nil, fmt.Errorf("%w: asset exceeds %d byte limit", tools.ErrGitHubInvalid, maxReleaseAssetBytes)
	}
	var relMeta struct {
		UploadURL string `json:"upload_url"`
	}
	if _, err := b.doAPI(ctx, acc, http.MethodGet, fmt.Sprintf("/repos/%s/%s/releases/%d", url.PathEscape(owner), url.PathEscape(repo), releaseID), nil, &relMeta); err != nil {
		return nil, err
	}
	baseUpload := strings.TrimSpace(relMeta.UploadURL)
	if idx := strings.IndexByte(baseUpload, '{'); idx >= 0 {
		baseUpload = baseUpload[:idx]
	}
	if baseUpload == "" {
		return nil, fmt.Errorf("%w: release %d missing upload_url", tools.ErrGitHubAPI, releaseID)
	}
	if !isAllowedReleaseUploadURL(acc.Summary.Host, baseUpload) {
		return nil, fmt.Errorf("%w: refused untrusted cross-origin upload_url", tools.ErrGitHubForbidden)
	}
	uploadEndpoint := baseUpload + "?name=" + url.QueryEscape(filepath.Base(cleaned))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadEndpoint, f)
	if err != nil {
		return nil, err
	}
	req.ContentLength = fi.Size()
	req.Header.Set("Authorization", "Bearer "+acc.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := b.clientForHost(acc.Summary.Host).Do(req)
	if err != nil {
		info := toolspec.ClassifyTransportError(toolspec.DomainGitHub, err)
		b.recordDepFailure(acc, info)
		return nil, fmt.Errorf("%w: upload asset: %w", tools.ErrGitHubAPI, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxGitHubRespBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := truncateSnippet(raw, maxGitHubErrBytes)
		info := toolspec.ClassifyHTTPFailure(
			toolspec.DomainGitHub,
			resp.StatusCode,
			resp.Header.Get("X-RateLimit-Remaining"),
			resp.Header.Get("Retry-After"),
			resp.Header.Get("X-RateLimit-Reset"),
			snippet,
			time.Now().UTC(),
		)
		if info.IsDependencyOutage() {
			b.recordDepFailure(acc, info)
		}
		return nil, fmt.Errorf("%w: upload asset returned HTTP %d: %s", tools.ErrGitHubAPI, resp.StatusCode, snippet)
	}
	b.recordDepSuccess(acc)
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func isAllowedReleaseUploadURL(accountHost, rawUploadURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawUploadURL))
	if err != nil || u == nil || u.Host == "" || u.User != nil {
		return false
	}
	normAcc := normalizeHostURL(accountHost)
	accURL, err := url.Parse(normAcc)
	if err != nil || accURL == nil {
		return false
	}
	if normAcc == "https://github.com" {
		return strings.EqualFold(u.Scheme, "https") && strings.EqualFold(u.Hostname(), "uploads.github.com")
	}
	if strings.EqualFold(accURL.Scheme, "http") && isLoopbackHostname(accURL.Hostname()) {
		return strings.EqualFold(u.Scheme, "http") && isLoopbackHostname(u.Hostname()) && strings.EqualFold(u.Host, accURL.Host)
	}
	return strings.EqualFold(u.Scheme, "https") && strings.EqualFold(u.Host, accURL.Host)
}

func (m *gitMuxBridge) selectWorkflowBridge(wsID, repoURL, keyID string) (tools.GitHubWorkflowBridge, error) {
	b := m.selectBridge(wsID, repoURL, keyID)
	wb, ok := b.(tools.GitHubWorkflowBridge)
	if !ok {
		return nil, fmt.Errorf("%w: selected git provider does not support this GitHub workflow tool yet", tools.ErrGitHubUnavailable)
	}
	return wb, nil
}

func (m *gitMuxBridge) Actions(ctx context.Context, req tools.GitHubActionsRequest) (any, error) {
	wb, err := m.selectWorkflowBridge(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return nil, err
	}
	return wb.Actions(ctx, req)
}

func (m *gitMuxBridge) Search(ctx context.Context, req tools.GitHubSearchRequest) (any, error) {
	wb, err := m.selectWorkflowBridge("", "", req.KeyID)
	if err != nil {
		return nil, err
	}
	return wb.Search(ctx, req)
}

func (m *gitMuxBridge) IssueManage(ctx context.Context, req tools.GitHubIssueManageRequest) (any, error) {
	wb, err := m.selectWorkflowBridge(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return nil, err
	}
	return wb.IssueManage(ctx, req)
}

func (m *gitMuxBridge) PRManage(ctx context.Context, req tools.GitHubPRManageRequest) (any, error) {
	wb, err := m.selectWorkflowBridge(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return nil, err
	}
	return wb.PRManage(ctx, req)
}

func (m *gitMuxBridge) PRReview(ctx context.Context, req tools.GitHubPRReviewRequest) (any, error) {
	wb, err := m.selectWorkflowBridge(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return nil, err
	}
	return wb.PRReview(ctx, req)
}

func (m *gitMuxBridge) Release(ctx context.Context, req tools.GitHubReleaseRequest) (any, error) {
	wb, err := m.selectWorkflowBridge(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return nil, err
	}
	return wb.Release(ctx, req)
}
