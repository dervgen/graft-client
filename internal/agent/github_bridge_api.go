package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
)

type rawPRPayload struct {
	Mergeable *bool `json:"mergeable"`
	Head      struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
	Title          string `json:"title"`
	Body           string `json:"body"`
	State          string `json:"state"`
	HTMLURL        string `json:"html_url"`
	MergeableState string `json:"mergeable_state"`
	Base           struct {
		Ref string `json:"ref"`
	} `json:"base"`
	Number int  `json:"number"`
	Merged bool `json:"merged"`
	Draft  bool `json:"draft"`
}

func mapPRJSON(raw rawPRPayload) tools.GitHubPRInfo {
	return tools.GitHubPRInfo{
		Number:         raw.Number,
		Title:          raw.Title,
		Body:           raw.Body,
		State:          raw.State,
		Merged:         raw.Merged,
		HTMLURL:        raw.HTMLURL,
		HeadBranch:     raw.Head.Ref,
		HeadSHA:        raw.Head.SHA,
		BaseBranch:     raw.Base.Ref,
		Draft:          raw.Draft,
		Mergeable:      raw.Mergeable,
		MergeableState: raw.MergeableState,
	}
}

func (b *localGitHubBridge) PRStatus(ctx context.Context, req tools.GitHubPRStatusRequest) (*tools.GitHubPRInfo, workspace.Workspace, error) {
	ws, acc, owner, repo, _, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return nil, ws, err
	}
	prNum := req.PullNumber
	if prNum <= 0 {
		prNum = ws.PRNumber
	}
	if prNum <= 0 {
		return nil, ws, fmt.Errorf("%w: pull_number is required", tools.ErrGitHubInvalid)
	}
	basePath := fmt.Sprintf("/repos/%s/%s/pulls/%d", url.PathEscape(owner), url.PathEscape(repo), prNum)
	var rawPR rawPRPayload
	if _, err := b.doAPI(ctx, acc, http.MethodGet, basePath, nil, &rawPR); err != nil {
		return nil, ws, err
	}
	info := mapPRJSON(rawPR)
	if req.IncludeReviews {
		var rawRev []struct {
			State       string `json:"state"`
			Body        string `json:"body"`
			SubmittedAt string `json:"submitted_at"`
			CommitID    string `json:"commit_id"`
			User        struct {
				Login string `json:"login"`
			} `json:"user"`
			ID int64 `json:"id"`
		}
		if _, rErr := b.doAPI(ctx, acc, http.MethodGet, basePath+"/reviews?per_page=100", nil, &rawRev); rErr != nil {
			return nil, ws, rErr
		}
		for _, rv := range rawRev {
			info.Reviews = append(info.Reviews, tools.GitHubPRReview{
				ID: rv.ID, User: rv.User.Login, State: rv.State, Body: rv.Body, SubmittedAt: rv.SubmittedAt, CommitID: rv.CommitID,
			})
		}
	}
	if req.IncludeComments {
		var rawComments []struct {
			Body      string `json:"body"`
			CreatedAt string `json:"created_at"`
			User      struct {
				Login string `json:"login"`
			} `json:"user"`
			ID int64 `json:"id"`
		}
		issuePath := fmt.Sprintf("/repos/%s/%s/issues/%d/comments?per_page=100", url.PathEscape(owner), url.PathEscape(repo), prNum)
		if _, cErr := b.doAPI(ctx, acc, http.MethodGet, issuePath, nil, &rawComments); cErr != nil {
			return nil, ws, cErr
		}
		for _, c := range rawComments {
			info.IssueComments = append(info.IssueComments, tools.GitHubComment{
				ID: c.ID, User: c.User.Login, Body: c.Body, CreatedAt: c.CreatedAt,
			})
		}
		var rawRC []struct {
			Path      string `json:"path"`
			Body      string `json:"body"`
			CreatedAt string `json:"created_at"`
			User      struct {
				Login string `json:"login"`
			} `json:"user"`
			ID        int64 `json:"id"`
			Line      int   `json:"line"`
			InReplyTo int64 `json:"in_reply_to_id"`
		}
		if _, rcErr := b.doAPI(ctx, acc, http.MethodGet, basePath+"/comments?per_page=100", nil, &rawRC); rcErr == nil {
			for _, rc := range rawRC {
				info.ReviewComments = append(info.ReviewComments, tools.GitHubPRReviewComment{
					ID: rc.ID, User: rc.User.Login, Path: rc.Path, Line: rc.Line, Body: rc.Body, CreatedAt: rc.CreatedAt, InReplyToID: rc.InReplyTo,
				})
			}
		} else if !errors.Is(rcErr, tools.ErrGitHubNotFound) {
			return nil, ws, rcErr
		}
	}
	if req.IncludeFiles {
		var rawFiles []tools.GitHubPRFile
		if _, fErr := b.doAPI(ctx, acc, http.MethodGet, basePath+"/files?per_page=100", nil, &rawFiles); fErr != nil {
			return nil, ws, fErr
		}
		info.Files = rawFiles
	}
	if rawPR.Head.SHA != "" {
		var rawChecks struct {
			CheckRuns []struct {
				Status     string `json:"status"`
				Conclusion string `json:"conclusion"`
			} `json:"check_runs"`
		}
		checksPath := fmt.Sprintf("/repos/%s/%s/commits/%s/check-runs?per_page=100", url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(rawPR.Head.SHA))
		if _, ckErr := b.doAPI(ctx, acc, http.MethodGet, checksPath, nil, &rawChecks); ckErr == nil && len(rawChecks.CheckRuns) > 0 {
			var success, pending, failure int
			for _, cr := range rawChecks.CheckRuns {
				if cr.Status != "completed" {
					pending++
					continue
				}
				switch cr.Conclusion {
				case "success", "neutral", "skipped":
					success++
				default:
					failure++
				}
			}
			info.ChecksSummary = fmt.Sprintf("total=%d success=%d pending=%d failure=%d", len(rawChecks.CheckRuns), success, pending, failure)
		}
	}
	if info.Merged && ws.ID != "" && ws.PRNumber == prNum && !strings.EqualFold(ws.PRState, "merged") && b.registry != nil {
		unlock := b.registry.Lock(ws.ID)
		if latest, gErr := b.registry.Get(ws.ID); gErr == nil {
			latest.PRState = "merged"
			if rErr := b.registry.Register(latest); rErr == nil {
				ws = latest
			}
		}
		unlock()
	}
	return &info, ws, nil
}

func (b *localGitHubBridge) SubmitPR(ctx context.Context, req tools.GitHubSubmitPRRequest) (tools.GitHubSubmitPRResult, error) {
	if b.registry == nil {
		return tools.GitHubSubmitPRResult{}, tools.ErrGitHubUnavailable
	}
	if strings.TrimSpace(req.WorkspaceID) == "" {
		return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: workspace_id is required", tools.ErrGitHubInvalid)
	}
	unlock := b.registry.Lock(req.WorkspaceID)
	defer unlock()

	ws, acc, owner, repo, host, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return tools.GitHubSubmitPRResult{}, err
	}
	if ws.Immutable {
		return tools.GitHubSubmitPRResult{}, tools.ErrGitHubBaselineImmutable
	}
	if !ws.Mode.Allows(workspace.ModeWrite) {
		return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: workspace mode %q does not allow push/PR", tools.ErrGitHubForbidden, ws.Mode)
	}

	defaultBranch := b.fetchDefaultBranch(ctx, acc, owner, repo)
	base := strings.TrimSpace(req.Base)
	if base == "" {
		if defaultBranch != "" {
			base = defaultBranch
		} else {
			base = "main"
		}
	}
	branch := strings.TrimSpace(req.Branch)
	if branch == "" {
		res, bErr := gitx.Run(ctx, gitx.Options{Dir: ws.Root, StdoutLimit: gitOutputLimitBytes, StderrLimit: gitOutputLimitBytes}, "rev-parse", "--abbrev-ref", "HEAD")
		if bErr == nil {
			branch = strings.TrimSpace(res.Stdout)
		}
		if branch == "" || branch == "HEAD" {
			branch = "graft/" + ws.ID
		}
	}
	if !gitx.IsSafeBranchName(branch) {
		return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: invalid branch name %q", tools.ErrGitHubInvalid, branch)
	}
	if isProtectedBranchName(branch, defaultBranch) || strings.EqualFold(branch, base) {
		return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: refusing to push protected branch %q", tools.ErrGitHubProtectedBranch, branch)
	}

	if msg := strings.TrimSpace(req.CommitMessage); msg != "" {
		addArgs := append([]string{"add", "-A", "--", "."}, workspace.SensitiveGitPathspecs()...)
		if _, err := gitx.Run(ctx, gitx.Options{Dir: ws.Root, StdoutLimit: gitOutputLimitBytes, StderrLimit: gitOutputLimitBytes}, addArgs...); err != nil {
			return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: git add: %w", tools.ErrGitHubAPI, err)
		}
		statusRes, sErr := gitx.Run(ctx, gitx.Options{Dir: ws.Root, StdoutLimit: gitOutputLimitBytes, StderrLimit: gitOutputLimitBytes}, "status", "--porcelain=v1", "-z")
		if sErr != nil {
			return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: git status: %w", tools.ErrGitHubAPI, sErr)
		}
		for _, rec := range strings.Split(statusRes.Stdout, "\x00") {
			if len(rec) < 4 || rec[0] == ' ' || rec[0] == '?' {
				continue
			}
			relPath := rec[3:]
			if workspace.IsSensitivePath(relPath) {
				return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: refusing to commit sensitive file %q", tools.ErrGitHubForbidden, relPath)
			}
		}
		if hasStagedChanges(statusRes.Stdout) {
			if _, err := gitx.Run(ctx, gitx.Options{
				Dir:         ws.Root,
				ExtraEnv:    []string{"GIT_AUTHOR_NAME=graft-agent", "GIT_AUTHOR_EMAIL=graft-agent@local", "GIT_COMMITTER_NAME=graft-agent", "GIT_COMMITTER_EMAIL=graft-agent@local"},
				StdoutLimit: gitOutputLimitBytes,
				StderrLimit: gitOutputLimitBytes,
			}, "commit", "-m", msg); err != nil {
				return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: git commit: %w", tools.ErrGitHubAPI, err)
			}
		}
	}
	shaRes, err := gitx.Run(ctx, gitx.Options{Dir: ws.Root, StdoutLimit: gitOutputLimitBytes, StderrLimit: gitOutputLimitBytes}, "rev-parse", "HEAD")
	if err != nil {
		return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: resolve HEAD: %w", tools.ErrGitHubAPI, err)
	}
	headSHA := strings.TrimSpace(shaRes.Stdout)

	pushURL := fmt.Sprintf("%s/%s/%s.git", host, owner, repo)
	authEnv := gitAuthExtraEnv(host, acc.Token)
	authCfg := gitAuthConfigArgs()
	pushArgs := []string{"push"}
	if req.Force {
		lsRes, lsErr := gitx.Run(ctx, gitx.Options{
			Dir:         ws.Root,
			ConfigArgs:  authCfg,
			ExtraEnv:    authEnv,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "ls-remote", "--heads", pushURL, "refs/heads/"+branch)
		if lsErr != nil {
			return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: inspect remote branch before force push: %w", tools.ErrGitHubAPI, lsErr)
		}
		expectedSHA := ""
		if line := strings.TrimSpace(lsRes.Stdout); line != "" {
			fields := strings.Fields(line)
			if len(fields) > 0 {
				expectedSHA = fields[0]
			}
		}
		if expectedSHA != "" {
			pushArgs = append(pushArgs, "--force-with-lease=refs/heads/"+branch+":"+expectedSHA)
		}
	}
	pushArgs = append(pushArgs, pushURL, "HEAD:refs/heads/"+branch)
	if res, err := gitx.Run(ctx, gitx.Options{
		Dir:         ws.Root,
		ConfigArgs:  authCfg,
		ExtraEnv:    authEnv,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, pushArgs...); err != nil {
		info := toolspec.ClassifyGitStderr(toolspec.DomainGitHub, res.Stderr)
		b.recordDepFailure(acc, info)
		return tools.GitHubSubmitPRResult{}, &ClassifiedHostError{
			Err:     fmt.Errorf("%w: git push failed: %w", tools.ErrGitHubAPI, err),
			Failure: info,
		}
	}

	var rawPR rawPRPayload
	prExisted := false
	q := url.Values{}
	q.Set("state", "open")
	q.Set("head", owner+":"+branch)
	var existingPRs []rawPRPayload
	if _, lErr := b.doAPI(ctx, acc, http.MethodGet,
		fmt.Sprintf("/repos/%s/%s/pulls?%s", url.PathEscape(owner), url.PathEscape(repo), q.Encode()),
		nil, &existingPRs); lErr == nil && len(existingPRs) > 0 {
		rawPR = existingPRs[0]
		prExisted = true
	} else {
		if _, err := b.doAPI(ctx, acc, http.MethodPost,
			fmt.Sprintf("/repos/%s/%s/pulls", url.PathEscape(owner), url.PathEscape(repo)),
			map[string]any{
				"title": strings.TrimSpace(req.Title),
				"body":  req.Body,
				"head":  branch,
				"base":  base,
				"draft": req.Draft,
			}, &rawPR); err != nil {
			return tools.GitHubSubmitPRResult{}, err
		}
	}
	info := mapPRJSON(rawPR)
	latestWS, gErr := b.registry.Get(ws.ID)
	if gErr != nil {
		return tools.GitHubSubmitPRResult{}, gErr
	}
	latestWS.PRNumber = info.Number
	latestWS.PRURL = info.HTMLURL
	latestWS.PRHeadBranch = info.HeadBranch
	latestWS.PRBaseBranch = info.BaseBranch
	latestWS.PRState = info.State
	if err := b.registry.Register(latestWS); err != nil {
		return tools.GitHubSubmitPRResult{}, fmt.Errorf("persist workspace PR metadata: %w", err)
	}
	return tools.GitHubSubmitPRResult{
		Pushed:    true,
		Branch:    branch,
		HeadSHA:   headSHA,
		PR:        info,
		PRExisted: prExisted,
		Workspace: latestWS,
	}, nil
}

func hasStagedChanges(porcelainZ string) bool {
	for _, rec := range strings.Split(porcelainZ, "\x00") {
		if len(rec) >= 4 && rec[0] != ' ' && rec[0] != '?' {
			return true
		}
	}
	return false
}

func (b *localGitHubBridge) MergePR(ctx context.Context, req tools.GitHubMergePRRequest) (tools.GitHubMergePRResult, error) {
	ws, acc, owner, repo, _, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return tools.GitHubMergePRResult{}, err
	}
	if ws.ID != "" && ws.Immutable {
		return tools.GitHubMergePRResult{}, tools.ErrGitHubBaselineImmutable
	}
	prNum := req.PullNumber
	if prNum <= 0 {
		prNum = ws.PRNumber
	}
	if prNum <= 0 || strings.TrimSpace(req.SHA) == "" {
		return tools.GitHubMergePRResult{}, fmt.Errorf("%w: pull_number and head sha are required", tools.ErrGitHubInvalid)
	}
	method := strings.ToLower(strings.TrimSpace(req.MergeMethod))
	if method == "" {
		method = "squash"
	}
	if method != "merge" && method != "squash" && method != "rebase" {
		return tools.GitHubMergePRResult{}, fmt.Errorf("%w: unsupported merge_method %q", tools.ErrGitHubInvalid, req.MergeMethod)
	}

	var headBranch, baseBranch string
	if ws.PRNumber == prNum && strings.TrimSpace(req.RepoURL) == "" {
		headBranch = ws.PRHeadBranch
		if headBranch == "" {
			headBranch = ws.Branch
		}
		baseBranch = ws.PRBaseBranch
	}
	if req.DeleteBranch || headBranch == "" {
		var prMeta rawPRPayload
		if _, pErr := b.doAPI(ctx, acc, http.MethodGet,
			fmt.Sprintf("/repos/%s/%s/pulls/%d", url.PathEscape(owner), url.PathEscape(repo), prNum),
			nil, &prMeta); pErr == nil {
			if prMeta.Head.Ref != "" {
				headBranch = prMeta.Head.Ref
			}
			if prMeta.Base.Ref != "" {
				baseBranch = prMeta.Base.Ref
			}
		}
		if req.DeleteBranch {
			if def := b.fetchDefaultBranch(ctx, acc, owner, repo); def != "" && baseBranch == "" {
				baseBranch = def
			}
		}
	}

	payload := map[string]any{
		"sha":          strings.TrimSpace(req.SHA),
		"merge_method": method,
	}
	if strings.TrimSpace(req.CommitTitle) != "" {
		payload["commit_title"] = req.CommitTitle
	}
	if strings.TrimSpace(req.CommitMessage) != "" {
		payload["commit_message"] = req.CommitMessage
	}
	var out struct {
		SHA     string `json:"sha"`
		Message string `json:"message"`
		Merged  bool   `json:"merged"`
	}
	if _, err := b.doAPI(ctx, acc, http.MethodPut,
		fmt.Sprintf("/repos/%s/%s/pulls/%d/merge", url.PathEscape(owner), url.PathEscape(repo), prNum),
		payload, &out); err != nil {
		return tools.GitHubMergePRResult{}, err
	}
	branchDeleted := false
	msg := out.Message
	if out.Merged && req.DeleteBranch && headBranch != "" && gitx.IsSafeBranchName(headBranch) && !isProtectedBranchName(headBranch, baseBranch) {
		if _, dErr := b.doAPI(ctx, acc, http.MethodDelete,
			fmt.Sprintf("/repos/%s/%s/git/refs/heads/%s", url.PathEscape(owner), url.PathEscape(repo), escapeRefPath(headBranch)),
			nil, nil); dErr == nil {
			branchDeleted = true
		} else {
			msg = strings.TrimSpace(msg + " (branch delete failed: " + dErr.Error() + ")")
		}
	}
	mergedRepo := owner + "/" + repo
	sameRepoAsWS := ws.ID != "" && (strings.TrimSpace(req.RepoURL) == "" ||
		normalizeSandboxRepoKey(ws.Repo) == normalizeSandboxRepoKey(mergedRepo) ||
		normalizeSandboxRepoKey(ws.RepoURL) == normalizeSandboxRepoKey(mergedRepo))
	if out.Merged && sameRepoAsWS && ws.PRNumber == prNum && b.registry != nil {
		unlock := b.registry.Lock(ws.ID)
		if latest, gErr := b.registry.Get(ws.ID); gErr == nil {
			latest.PRState = "merged"
			if rErr := b.registry.Register(latest); rErr == nil {
				ws = latest
			}
		}
		unlock()
	}
	var cleanedWorkspaces []string
	if out.Merged && b.onPRMerged != nil {
		cleanupWSID := ""
		if sameRepoAsWS {
			cleanupWSID = ws.ID
		}
		cleanedWorkspaces = b.onPRMerged(ctx, cleanupWSID, mergedRepo, headBranch, prNum, req.CleanupWorktree)
	}
	return tools.GitHubMergePRResult{
		Merged:            out.Merged,
		SHA:               out.SHA,
		Message:           msg,
		BranchDeleted:     branchDeleted,
		WorkspaceCleaned:  len(cleanedWorkspaces) > 0,
		CleanedWorkspaces: cleanedWorkspaces,
		Workspace:         ws,
	}, nil
}

func (b *localGitHubBridge) Issues(ctx context.Context, req tools.GitHubIssuesRequest) (tools.GitHubIssuesResult, error) {
	_, acc, owner, repo, host, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return tools.GitHubIssuesResult{}, err
	}
	repoURL := fmt.Sprintf("%s/%s/%s", host, owner, repo)
	if req.IssueNumber > 0 {
		var raw struct {
			PullRequest any    `json:"pull_request"`
			Title       string `json:"title"`
			State       string `json:"state"`
			Body        string `json:"body"`
			HTMLURL     string `json:"html_url"`
			CreatedAt   string `json:"created_at"`
			UpdatedAt   string `json:"updated_at"`
			User        struct {
				Login string `json:"login"`
			} `json:"user"`
			Labels []struct {
				Name string `json:"name"`
			} `json:"labels"`
			Number int `json:"number"`
		}
		issuePath := fmt.Sprintf("/repos/%s/%s/issues/%d", url.PathEscape(owner), url.PathEscape(repo), req.IssueNumber)
		if _, err := b.doAPI(ctx, acc, http.MethodGet, issuePath, nil, &raw); err != nil {
			return tools.GitHubIssuesResult{}, err
		}
		var rawComments []struct {
			Body      string `json:"body"`
			CreatedAt string `json:"created_at"`
			User      struct {
				Login string `json:"login"`
			} `json:"user"`
			ID int64 `json:"id"`
		}
		var comments []tools.GitHubComment
		if _, cErr := b.doAPI(ctx, acc, http.MethodGet, issuePath+"/comments?per_page=100", nil, &rawComments); cErr == nil {
			for _, c := range rawComments {
				comments = append(comments, tools.GitHubComment{
					ID: c.ID, User: c.User.Login, Body: c.Body, CreatedAt: c.CreatedAt,
				})
			}
		} else if !errors.Is(cErr, tools.ErrGitHubNotFound) {
			return tools.GitHubIssuesResult{}, cErr
		}
		labels := make([]string, 0, len(raw.Labels))
		for _, l := range raw.Labels {
			labels = append(labels, l.Name)
		}
		item := tools.GitHubIssueSummary{
			Number: raw.Number, Title: raw.Title, State: raw.State, User: raw.User.Login,
			Labels: labels, Body: raw.Body, HTMLURL: raw.HTMLURL, CreatedAt: raw.CreatedAt,
			UpdatedAt: raw.UpdatedAt, IsPullRequest: raw.PullRequest != nil, Comments: comments,
		}
		return tools.GitHubIssuesResult{RepoURL: repoURL, Issue: &item, Count: 1}, nil
	}

	st := strings.ToLower(strings.TrimSpace(req.State))
	if st != "" && st != "open" && st != "closed" && st != "all" {
		return tools.GitHubIssuesResult{}, fmt.Errorf("%w: invalid issue state %q", tools.ErrGitHubInvalid, req.State)
	}
	limit := req.Limit
	if limit <= 0 {
		limit = 30
	}
	if limit > 100 {
		limit = 100
	}
	perPage := min(max(limit, 30), 100)
	items := make([]tools.GitHubIssueSummary, 0, limit)
	for page := 1; page <= maxAPIPages && len(items) < limit; page++ {
		q := url.Values{}
		q.Set("per_page", strconv.Itoa(perPage))
		q.Set("page", strconv.Itoa(page))
		if st != "" {
			q.Set("state", st)
		}
		if lb := strings.TrimSpace(req.Labels); lb != "" {
			q.Set("labels", lb)
		}
		var rawList []struct {
			PullRequest any    `json:"pull_request"`
			Title       string `json:"title"`
			State       string `json:"state"`
			Body        string `json:"body"`
			HTMLURL     string `json:"html_url"`
			CreatedAt   string `json:"created_at"`
			UpdatedAt   string `json:"updated_at"`
			User        struct {
				Login string `json:"login"`
			} `json:"user"`
			Labels []struct {
				Name string `json:"name"`
			} `json:"labels"`
			Number int `json:"number"`
		}
		if _, err := b.doAPI(ctx, acc, http.MethodGet,
			fmt.Sprintf("/repos/%s/%s/issues?%s", url.PathEscape(owner), url.PathEscape(repo), q.Encode()),
			nil, &rawList); err != nil {
			return tools.GitHubIssuesResult{}, err
		}
		for _, r := range rawList {
			if r.PullRequest != nil {
				continue
			}
			labels := make([]string, 0, len(r.Labels))
			for _, l := range r.Labels {
				labels = append(labels, l.Name)
			}
			items = append(items, tools.GitHubIssueSummary{
				Number: r.Number, Title: r.Title, State: r.State, User: r.User.Login,
				Labels: labels, Body: r.Body, HTMLURL: r.HTMLURL, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
			})
			if len(items) >= limit {
				break
			}
		}
		if len(rawList) < perPage {
			break
		}
	}
	return tools.GitHubIssuesResult{RepoURL: repoURL, Issues: items, Count: len(items)}, nil
}

func (b *localGitHubBridge) PostPRComment(ctx context.Context, req tools.GitHubPostPRCommentRequest) (tools.GitHubPostPRCommentResult, error) {
	ws, acc, owner, repo, _, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return tools.GitHubPostPRCommentResult{}, err
	}
	if ws.ID != "" && ws.Immutable {
		return tools.GitHubPostPRCommentResult{}, tools.ErrGitHubBaselineImmutable
	}
	prNum := req.PullNumber
	if prNum <= 0 {
		prNum = ws.PRNumber
	}
	if prNum <= 0 || strings.TrimSpace(req.Body) == "" {
		return tools.GitHubPostPRCommentResult{}, fmt.Errorf("%w: pull_number and body are required", tools.ErrGitHubInvalid)
	}
	if len(req.Body) > maxGitHubCommentBytes {
		return tools.GitHubPostPRCommentResult{}, fmt.Errorf("%w: comment body exceeds %d byte limit", tools.ErrGitHubInvalid, maxGitHubCommentBytes)
	}
	apiPath := fmt.Sprintf("/repos/%s/%s/issues/%d/comments", url.PathEscape(owner), url.PathEscape(repo), prNum)
	if req.InReplyTo > 0 {
		apiPath = fmt.Sprintf("/repos/%s/%s/pulls/%d/comments/%d/replies", url.PathEscape(owner), url.PathEscape(repo), prNum, req.InReplyTo)
	}
	var out struct {
		HTMLURL string `json:"html_url"`
		Body    string `json:"body"`
		ID      int64  `json:"id"`
	}
	if _, err := b.doAPI(ctx, acc, http.MethodPost, apiPath, map[string]any{"body": req.Body}, &out); err != nil {
		return tools.GitHubPostPRCommentResult{}, err
	}
	return tools.GitHubPostPRCommentResult{
		WorkspaceID: ws.ID,
		PullNumber:  prNum,
		CommentID:   out.ID,
		InReplyTo:   req.InReplyTo,
		HTMLURL:     out.HTMLURL,
		Body:        out.Body,
	}, nil
}
