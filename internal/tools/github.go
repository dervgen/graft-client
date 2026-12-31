package tools

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

var githubSHARe = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

var (
	// ErrGitHubUnavailable indicates host-side GitHub keyring or bridge is unavailable.
	ErrGitHubUnavailable = errors.New("tools: github bridge unavailable")
	// ErrGitHubNotFound indicates the target repo, key, workspace, or PR was not found.
	ErrGitHubNotFound = errors.New("tools: github resource not found")
	// ErrGitHubInvalid indicates malformed GitHub operation arguments.
	ErrGitHubInvalid = errors.New("tools: invalid github request")
	// ErrGitHubForbidden indicates repo/host allowlist or permission denial.
	ErrGitHubForbidden = errors.New("tools: github permission denied")
	// ErrGitHubBaselineImmutable indicates a mutating GitHub operation targeted an immutable baseline workspace.
	ErrGitHubBaselineImmutable = errors.New("tools: immutable baseline workspace refused")
	// ErrGitHubMasterKeyRequired indicates the host keyring master key is not configured for GitHub operations.
	ErrGitHubMasterKeyRequired = errors.New("tools: host keyring master key required")
	// ErrGitHubProtectedBranch indicates an attempt to push to a protected branch.
	ErrGitHubProtectedBranch = errors.New("tools: protected branch refused")
	// ErrGitHubQuota indicates workspace or rate quota exhaustion during clone.
	ErrGitHubQuota = errors.New("tools: github clone quota exceeded")
	// ErrGitHubBusy indicates an active run_command task blocking git mutation.
	ErrGitHubBusy = errors.New("tools: workspace busy with active task")
	// ErrGitHubAPI indicates an upstream GitHub API or git remote failure.
	ErrGitHubAPI = errors.New("tools: github upstream failure")
	// ErrGitHubRebaseConflict indicates rebase stopped with unresolved merge conflicts.
	ErrGitHubRebaseConflict = errors.New("tools: git rebase stopped on conflict")
	// ErrGitHubRebaseInProgress indicates a rebase operation is already active in the workspace.
	ErrGitHubRebaseInProgress = errors.New("tools: git rebase already in progress")
	// ErrGitHubConflictUnresolved indicates conflict markers or unmerged index entries remain.
	ErrGitHubConflictUnresolved = errors.New("tools: unresolved conflict markers remain")
)

// GitHubListReposRequest configures listing accessible GitHub repositories via host keyring.
type GitHubListReposRequest struct {
	KeyID           string
	Org             string
	Query           string
	IncludeArchived bool
	Limit           int
}

// GitHubRepoSummary describes one GitHub repository accessible via the host keyring.
type GitHubRepoSummary struct {
	Host            string `json:"host,omitempty"`
	FullName        string `json:"full_name"`
	Owner           string `json:"owner"`
	Name            string `json:"name"`
	DefaultBranch   string `json:"default_branch,omitempty"`
	Description     string `json:"description,omitempty"`
	BaselineID      string `json:"baseline_id,omitempty"`
	Private         bool   `json:"private"`
	Archived        bool   `json:"archived,omitempty"`
	AlreadyMirrored bool   `json:"already_mirrored,omitempty"`
}

// GitHubCloneRequest configures cloning a GitHub repository via MCP.
type GitHubCloneRequest struct {
	RepoURL       string
	Ref           string
	Mode          string
	Kind          string
	Purpose       string
	KeyID         string
	TTL           string
	CallerMaxMode workspace.PermissionMode
	Immutable     bool
}

// GitHubPRStatusRequest configures inspecting a Pull Request associated with a workspace.
type GitHubPRStatusRequest struct {
	WorkspaceID     string
	RepoURL         string
	KeyID           string
	PullNumber      int
	IncludeReviews  bool
	IncludeComments bool
	IncludeFiles    bool
}

// GitHubIssuesRequest configures listing or inspecting GitHub issues.
type GitHubIssuesRequest struct {
	WorkspaceID string
	RepoURL     string
	State       string
	Labels      string
	KeyID       string
	IssueNumber int
	Limit       int
}

// GitHubIssueSummary describes one GitHub issue returned by GitHubBridge.
type GitHubIssueSummary struct {
	Title         string          `json:"title"`
	State         string          `json:"state"`
	User          string          `json:"user,omitempty"`
	Body          string          `json:"body,omitempty"`
	HTMLURL       string          `json:"html_url,omitempty"`
	CreatedAt     string          `json:"created_at,omitempty"`
	UpdatedAt     string          `json:"updated_at,omitempty"`
	Labels        []string        `json:"labels,omitempty"`
	Comments      []GitHubComment `json:"comments,omitempty"`
	Number        int             `json:"number"`
	IsPullRequest bool            `json:"is_pull_request,omitempty"`
}

// GitHubIssuesResult summarizes listed or single-issue results.
type GitHubIssuesResult struct {
	Issue   *GitHubIssueSummary  `json:"issue,omitempty"`
	RepoURL string               `json:"repo_url"`
	Issues  []GitHubIssueSummary `json:"issues,omitempty"`
	Count   int                  `json:"count,omitempty"`
}

// GitHubPostPRCommentRequest configures posting a general PR comment or inline reply.
type GitHubPostPRCommentRequest struct {
	WorkspaceID string
	Body        string
	RepoURL     string
	KeyID       string
	PullNumber  int
	InReplyTo   int64
}

// GitHubPostPRCommentResult summarizes a newly created PR comment.
type GitHubPostPRCommentResult struct {
	WorkspaceID string `json:"workspace_id"`
	HTMLURL     string `json:"html_url,omitempty"`
	Body        string `json:"body"`
	PullNumber  int    `json:"pull_number"`
	CommentID   int64  `json:"comment_id"`
	InReplyTo   int64  `json:"in_reply_to,omitempty"`
}

// GitHubSubmitPRRequest configures pushing a branch and creating/reusing a Pull Request.
type GitHubSubmitPRRequest struct {
	WorkspaceID   string
	Title         string
	Body          string
	CommitMessage string
	Branch        string
	Base          string
	RepoURL       string
	KeyID         string
	Draft         bool
	Force         bool
}

// GitHubMergePRRequest configures merging a Pull Request with optimistic head SHA locking.
type GitHubMergePRRequest struct {
	CleanupWorktree *bool
	WorkspaceID     string
	MergeMethod     string
	SHA             string
	CommitTitle     string
	CommitMessage   string
	RepoURL         string
	KeyID           string
	PullNumber      int
	DeleteBranch    bool
}

// GitHubRebaseRequest configures a host-side git rebase lifecycle action.
type GitHubRebaseRequest struct {
	WorkspaceID string
	Action      string // "start" | "continue" | "abort"
	Onto        string
	Fetch       *bool
	KeyID       string
}

// GitHubPRReview describes a Pull Request review summary.
type GitHubPRReview struct {
	User        string `json:"user,omitempty"`
	State       string `json:"state,omitempty"`
	Body        string `json:"body,omitempty"`
	SubmittedAt string `json:"submitted_at,omitempty"`
	CommitID    string `json:"commit_id,omitempty"`
	ID          int64  `json:"id"`
}

// GitHubPRReviewComment describes an inline Pull Request diff review comment.
type GitHubPRReviewComment struct {
	User        string `json:"user,omitempty"`
	Path        string `json:"path,omitempty"`
	Side        string `json:"side,omitempty"`
	Body        string `json:"body,omitempty"`
	DiffHunk    string `json:"diff_hunk,omitempty"`
	CreatedAt   string `json:"created_at,omitempty"`
	ID          int64  `json:"id"`
	Line        int    `json:"line,omitempty"`
	InReplyToID int64  `json:"in_reply_to_id,omitempty"`
}

// GitHubComment describes a conversation comment on an Issue or Pull Request.
type GitHubComment struct {
	User      string `json:"user,omitempty"`
	Body      string `json:"body,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
	ID        int64  `json:"id"`
}

// GitHubPRFile summarizes a changed file in a Pull Request.
type GitHubPRFile struct {
	Filename  string `json:"filename"`
	Status    string `json:"status,omitempty"`
	Additions int    `json:"additions"`
	Deletions int    `json:"deletions"`
	Changes   int    `json:"changes"`
}

// GitHubPRInfo describes a GitHub Pull Request returned by host-side bridge calls.
type GitHubPRInfo struct {
	Mergeable      *bool                   `json:"mergeable,omitempty"`
	ChecksSummary  string                  `json:"checks_summary,omitempty"`
	Title          string                  `json:"title"`
	State          string                  `json:"state"`
	MergeableState string                  `json:"mergeable_state,omitempty"`
	HTMLURL        string                  `json:"html_url"`
	HeadBranch     string                  `json:"head_branch"`
	Body           string                  `json:"body,omitempty"`
	BaseBranch     string                  `json:"base_branch"`
	HeadSHA        string                  `json:"head_sha"`
	Reviews        []GitHubPRReview        `json:"reviews,omitempty"`
	ReviewComments []GitHubPRReviewComment `json:"review_comments,omitempty"`
	IssueComments  []GitHubComment         `json:"issue_comments,omitempty"`
	Files          []GitHubPRFile          `json:"files,omitempty"`
	Number         int                     `json:"number"`
	Draft          bool                    `json:"draft"`
	Merged         bool                    `json:"merged"`
}

// GitHubSubmitPRResult summarizes an end-to-end branch push and PR submission.
type GitHubSubmitPRResult struct {
	Branch     string              `json:"branch"`
	HeadSHA    string              `json:"head_sha"`
	ConsoleURL string              `json:"console_url,omitempty"`
	PR         GitHubPRInfo        `json:"pr"`
	Workspace  workspace.Workspace `json:"workspace"`
	Pushed     bool                `json:"pushed"`
	PRExisted  bool                `json:"pr_existed,omitempty"`
}

// GitHubMergePRResult summarizes a Pull Request merge operation.
type GitHubMergePRResult struct {
	SHA               string              `json:"sha"`
	Message           string              `json:"message"`
	CleanedWorkspaces []string            `json:"cleaned_workspaces,omitempty"`
	Workspace         workspace.Workspace `json:"workspace"`
	Merged            bool                `json:"merged"`
	BranchDeleted     bool                `json:"branch_deleted"`
	WorkspaceCleaned  bool                `json:"workspace_cleaned,omitempty"`
}

// GitHubRebaseResult summarizes a host-side git rebase operation.
type GitHubRebaseResult struct {
	WorkspaceID     string              `json:"workspace_id"`
	Action          string              `json:"action"`
	Status          string              `json:"status"` // "clean", "up_to_date", "conflict", "continued", "aborted"
	Onto            string              `json:"onto,omitempty"`
	HeadSHA         string              `json:"head_sha,omitempty"`
	ConflictFiles   []string            `json:"conflict_files,omitempty"`
	UnresolvedFiles []string            `json:"unresolved_files,omitempty"`
	Message         string              `json:"message,omitempty"`
	ConsoleURL      string              `json:"console_url,omitempty"`
	Workspace       workspace.Workspace `json:"workspace"`
}

// GitHubBridge exposes host-side GitHub keyring & PR operations without leaking PATs to tools or bwrap.
type GitHubBridge interface {
	ListRepos(ctx context.Context, req GitHubListReposRequest) ([]GitHubRepoSummary, error)
	CloneRepo(ctx context.Context, req GitHubCloneRequest) (workspace.Workspace, error)
	PRStatus(ctx context.Context, req GitHubPRStatusRequest) (*GitHubPRInfo, workspace.Workspace, error)
	SubmitPR(ctx context.Context, req GitHubSubmitPRRequest) (GitHubSubmitPRResult, error)
	MergePR(ctx context.Context, req GitHubMergePRRequest) (GitHubMergePRResult, error)
	Rebase(ctx context.Context, req GitHubRebaseRequest) (GitHubRebaseResult, error)
	Issues(ctx context.Context, req GitHubIssuesRequest) (GitHubIssuesResult, error)
	PostPRComment(ctx context.Context, req GitHubPostPRCommentRequest) (GitHubPostPRCommentResult, error)
}

func (e *Executor) execGitHubListRepos(ctx context.Context, args map[string]any) CallResult {
	if ghRead, _ := e.cfg.GitHubCapabilities(); !ghRead || e.cfg.GitHub == nil {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "github_list_repos is disabled or host GitHub bridge is not configured")
	}
	limit := optionalInt(args, "limit", 50)
	if limit < 1 {
		limit = 50
	}
	if limit > 128 {
		limit = 128
	}
	repos, err := e.cfg.GitHub.ListRepos(ctx, GitHubListReposRequest{
		KeyID:           strings.TrimSpace(optionalString(args, "key_id", "")),
		Org:             strings.TrimSpace(optionalString(args, "org", "")),
		Query:           strings.TrimSpace(optionalString(args, "query", "")),
		IncludeArchived: optionalBool(args, "include_archived", false),
		Limit:           limit,
	})
	if err != nil {
		return errorResultWithCode(classifyGitHubError(err), "%s", err.Error())
	}
	return jsonResultWithTelemetry(map[string]any{
		"repos": repos,
		"count": len(repos),
	}, toolspec.CallTelemetry{
		Action: "list_repos",
		Engine: "github",
	})
}

func (e *Executor) execGitHubClone(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	if ghRead, _ := e.cfg.GitHubCapabilities(); !ghRead || e.cfg.GitHub == nil {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "github_clone is disabled or host GitHub bridge is not configured")
	}

	repoURL, err := requiredString(args, "repo_url")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}

	kind := strings.ToLower(strings.TrimSpace(optionalString(args, "kind", string(workspace.KindSession))))
	if kind == "" {
		kind = string(workspace.KindSession)
	}
	if kind != string(workspace.KindSession) && kind != string(workspace.KindBaseline) {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "kind must be %q or %q", workspace.KindSession, workspace.KindBaseline)
	}

	mode := strings.TrimSpace(optionalString(args, "mode", string(workspace.ModeRead)))
	if mode == "" {
		mode = string(workspace.ModeRead)
	}
	parsedMode, parseErr := workspace.ParseMode(mode)
	if parseErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", parseErr.Error())
	}
	if !ceiling.Allows(parsedMode) {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: requested mode %q exceeds caller/server ceiling %q", parsedMode, ceiling)
	}

	purpose := strings.TrimSpace(optionalString(args, "purpose", ""))
	if purpose == "" {
		purpose = "github clone"
	}

	ws, err := e.cfg.GitHub.CloneRepo(ctx, GitHubCloneRequest{
		RepoURL:       strings.TrimSpace(repoURL),
		Ref:           strings.TrimSpace(optionalString(args, "ref", "")),
		Mode:          string(parsedMode),
		Kind:          kind,
		Purpose:       purpose,
		Immutable:     kind == string(workspace.KindBaseline),
		KeyID:         strings.TrimSpace(optionalString(args, "key_id", "")),
		TTL:           strings.TrimSpace(optionalString(args, "ttl", "")),
		CallerMaxMode: ceiling,
	})
	if err != nil {
		return errorResultWithCode(classifyGitHubError(err), "%s", err.Error())
	}
	if caller := SessionOwnerFromContext(ctx); e.leases != nil && ws.Kind == workspace.KindSession && !ws.Immutable && !caller.IsEmpty() {
		if bErr := e.leases.Bind(WorkspaceLease{
			WorkspaceID: ws.ID,
			Owner:       caller,
			Repo:        ws.Repo,
			Ref:         strings.TrimSpace(optionalString(args, "ref", "")),
			Mode:        string(ws.Mode),
		}); bErr != nil && e.cfg.Logger != nil {
			e.cfg.Logger.Warn("failed to persist github_clone workspace lease", "workspace_id", ws.ID, "error", bErr)
		}
	}

	effectiveMode := workspace.CapMode(ceiling, ws.Mode)
	nextHint := fmt.Sprintf("Bind all subsequent tool calls strictly to workspace_id=%q and call workspace_context(workspace_id=%q) next.", ws.ID, ws.ID)
	if ws.Immutable {
		nextHint = fmt.Sprintf("Workspace %q is an immutable baseline; call fork_workspace(source_workspace_id=%q, purpose=...) before editing or running tests.", ws.ID, ws.ID)
	}

	clonePayload := map[string]any{
		"workspace":    ws,
		"workspace_id": ws.ID,
		"pinned_hint":  nextHint,
	}
	if u := e.WorkspaceConsoleURL(ws.ID, "diff"); u != "" {
		clonePayload["console_url"] = u
	}

	return jsonResultWithTelemetry(clonePayload, toolspec.CallTelemetry{
		Workspace: toolspec.WorkspaceSnapshot{
			ID:            ws.ID,
			Repo:          ws.Repo,
			Branch:        ws.Branch,
			BaseSHA:       ws.BaseSHA,
			Mode:          string(ws.Mode),
			EffectiveMode: string(effectiveMode),
		},
		Action: "clone",
		Engine: "github",
	})
}

func (e *Executor) execGitHubPRStatus(ctx context.Context, ws workspace.Workspace, args map[string]any) CallResult {
	if ghRead, _ := e.cfg.GitHubCapabilities(); !ghRead || e.cfg.GitHub == nil {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "github_pr_status is disabled or host GitHub bridge is not configured")
	}

	pullNumber := optionalInt(args, "pull_number", 0)
	if pullNumber < 0 {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "pull_number must be positive when specified")
	}

	pr, updatedWS, err := e.cfg.GitHub.PRStatus(ctx, GitHubPRStatusRequest{
		WorkspaceID:     ws.ID,
		PullNumber:      pullNumber,
		IncludeReviews:  optionalBool(args, "include_reviews", false),
		IncludeComments: optionalBool(args, "include_comments", false),
		IncludeFiles:    optionalBool(args, "include_files", false),
		RepoURL:         strings.TrimSpace(optionalString(args, "repo_url", "")),
		KeyID:           strings.TrimSpace(optionalString(args, "key_id", "")),
	})
	if err != nil {
		return errorResultWithCode(classifyGitHubError(err), "%s", err.Error())
	}

	return jsonResultWithTelemetry(map[string]any{
		"workspace_id": updatedWS.ID,
		"branch":       updatedWS.Branch,
		"pr":           pr,
	}, toolspec.CallTelemetry{
		Action: "pr_status",
		Engine: "github",
	})
}

func (e *Executor) execGitHubIssue(ctx context.Context, args map[string]any) CallResult {
	if ghRead, _ := e.cfg.GitHubCapabilities(); !ghRead || e.cfg.GitHub == nil {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "github_issue is disabled or host GitHub bridge is not configured")
	}

	wsID := strings.TrimSpace(optionalString(args, "workspace_id", ""))
	if wsID != "" {
		if err := workspace.ValidateID(wsID); err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
	}
	issueNumber := optionalInt(args, "issue_number", 0)
	if issueNumber < 0 {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "issue_number must be positive when specified")
	}

	res, err := e.cfg.GitHub.Issues(ctx, GitHubIssuesRequest{
		WorkspaceID: wsID,
		RepoURL:     strings.TrimSpace(optionalString(args, "repo_url", "")),
		IssueNumber: issueNumber,
		State:       strings.TrimSpace(optionalString(args, "state", "open")),
		Labels:      strings.TrimSpace(optionalString(args, "labels", "")),
		Limit:       optionalInt(args, "limit", 20),
		KeyID:       strings.TrimSpace(optionalString(args, "key_id", "")),
	})
	if err != nil {
		return errorResultWithCode(classifyGitHubError(err), "%s", err.Error())
	}

	action := "list_issues"
	if issueNumber > 0 {
		action = "get_issue"
	}
	return jsonResultWithTelemetry(res, toolspec.CallTelemetry{
		Action: action,
		Engine: "github",
	})
}

func (e *Executor) execGitHubPRComment(ctx context.Context, ws workspace.Workspace, args map[string]any) CallResult {
	if _, ghWrite := e.cfg.GitHubCapabilities(); !ghWrite || e.cfg.GitHub == nil {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "github_pr_comment is disabled or host GitHub bridge is not configured")
	}

	body, err := requiredString(args, "body")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	if len(body) > 16<<10 {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"body\" exceeds 16384 byte limit")
	}
	pullNumber := optionalInt(args, "pull_number", 0)
	if pullNumber < 0 {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "pull_number must be positive when specified")
	}
	inReplyTo := optionalInt(args, "in_reply_to", 0)
	if inReplyTo < 0 {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "in_reply_to must be positive when specified")
	}

	res, err := e.cfg.GitHub.PostPRComment(ctx, GitHubPostPRCommentRequest{
		WorkspaceID: ws.ID,
		PullNumber:  pullNumber,
		Body:        body,
		InReplyTo:   int64(inReplyTo),
		RepoURL:     strings.TrimSpace(optionalString(args, "repo_url", "")),
		KeyID:       strings.TrimSpace(optionalString(args, "key_id", "")),
	})
	if err != nil {
		return errorResultWithCode(classifyGitHubError(err), "%s", err.Error())
	}

	return jsonResultWithTelemetry(res, toolspec.CallTelemetry{
		Action: "pr_comment",
		Engine: "github",
	})
}

func (e *Executor) execGitHubSubmitPR(ctx context.Context, ws workspace.Workspace, args map[string]any) CallResult {
	if optionalBool(args, "preflight_only", false) {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "preflight_only=true must be handled by the MCP preflight layer and will not submit a PR")
	}
	if _, ghWrite := e.cfg.GitHubCapabilities(); !ghWrite || e.cfg.GitHub == nil {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "github_submit_pr is disabled or host GitHub bridge is not configured")
	}

	title, err := requiredString(args, "title")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}

	res, err := e.cfg.GitHub.SubmitPR(ctx, GitHubSubmitPRRequest{
		WorkspaceID:   ws.ID,
		Title:         strings.TrimSpace(title),
		Body:          optionalString(args, "body", ""),
		CommitMessage: strings.TrimSpace(optionalString(args, "commit_message", "")),
		Branch:        strings.TrimSpace(optionalString(args, "branch", "")),
		Base:          strings.TrimSpace(optionalString(args, "base", "")),
		Draft:         optionalBool(args, "draft", false),
		Force:         optionalBool(args, "force", false),
		RepoURL:       strings.TrimSpace(optionalString(args, "repo_url", "")),
		KeyID:         strings.TrimSpace(optionalString(args, "key_id", "")),
	})
	if err != nil {
		return errorResultWithCode(classifyGitHubError(err), "%s", err.Error())
	}
	if u := e.WorkspaceConsoleURL(ws.ID, "delivery"); u != "" {
		res.ConsoleURL = u
	}

	return jsonResultWithTelemetry(res, toolspec.CallTelemetry{
		Action: "submit_pr",
		Engine: "github",
	})
}

func (e *Executor) execGitHubMergePR(ctx context.Context, ws workspace.Workspace, args map[string]any) CallResult {
	if _, ghWrite := e.cfg.GitHubCapabilities(); !ghWrite || e.cfg.GitHub == nil {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "github_merge_pr is disabled or host GitHub bridge is not configured")
	}

	sha, err := requiredString(args, "sha")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	sha = strings.TrimSpace(sha)
	if !githubSHARe.MatchString(sha) {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"sha\" must be a valid 40- or 64-character hex commit SHA from github_pr_status")
	}

	confirm := optionalBool(args, "confirm", false)
	if !confirm && RequireConfirmOrWarn(ctx, "github_merge_pr (sha="+sha+")") {
		return errorResultWithCode(toolspec.ErrCodeConfirmRequired,
			"explicit user confirmation required: present PR details, checks_summary, merge_method, and head_sha=%q to the user, then re-invoke github_merge_pr with confirm=true only after the user explicitly confirms",
			sha,
		)
	}

	pullNumber := optionalInt(args, "pull_number", 0)
	if pullNumber < 0 {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "pull_number must be positive when specified")
	}
	cleanupWT, err := parseOptionalBoolPtr(args, "cleanup_worktree")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}

	res, err := e.cfg.GitHub.MergePR(ctx, GitHubMergePRRequest{
		WorkspaceID:     ws.ID,
		PullNumber:      pullNumber,
		MergeMethod:     strings.TrimSpace(optionalString(args, "merge_method", "squash")),
		SHA:             sha,
		CommitTitle:     strings.TrimSpace(optionalString(args, "commit_title", "")),
		CommitMessage:   strings.TrimSpace(optionalString(args, "commit_message", "")),
		DeleteBranch:    optionalBool(args, "delete_branch", false),
		CleanupWorktree: cleanupWT,
		RepoURL:         strings.TrimSpace(optionalString(args, "repo_url", "")),
		KeyID:           strings.TrimSpace(optionalString(args, "key_id", "")),
	})
	if err != nil {
		return errorResultWithCode(classifyGitHubError(err), "%s", err.Error())
	}

	return jsonResultWithTelemetry(res, toolspec.CallTelemetry{
		Action: "merge_pr",
		Engine: "github",
	})
}

func (e *Executor) execGitHubRebase(ctx context.Context, ws workspace.Workspace, args map[string]any) CallResult {
	if _, ghWrite := e.cfg.GitHubCapabilities(); !ghWrite || e.cfg.GitHub == nil {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "github_rebase is disabled or host GitHub bridge is not configured")
	}

	action, err := requiredString(args, "action")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	action = strings.ToLower(strings.TrimSpace(action))
	switch action {
	case "start", "continue", "abort":
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported github_rebase action %q: expected start, continue, or abort", action)
	}

	onto := strings.TrimSpace(optionalString(args, "onto", ""))
	if onto != "" {
		if action != "start" {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"onto\" is only valid with action=\"start\"")
		}
		if !workspace.IsSafeGitRef(onto) {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid onto ref %q", onto)
		}
	}

	var fetchPtr *bool
	if rawFetch, exists := args["fetch"]; exists && rawFetch != nil {
		b, ok := rawFetch.(bool)
		if !ok {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"fetch\" must be a boolean")
		}
		fetchPtr = &b
	}

	res, err := e.cfg.GitHub.Rebase(ctx, GitHubRebaseRequest{
		WorkspaceID: ws.ID,
		Action:      action,
		Onto:        onto,
		Fetch:       fetchPtr,
		KeyID:       strings.TrimSpace(optionalString(args, "key_id", "")),
	})
	if err != nil {
		if errors.Is(err, ErrGitHubRebaseConflict) && res.Status == "conflict" {
			if u := e.WorkspaceConsoleURL(ws.ID, "rebase"); u != "" {
				res.ConsoleURL = u
			}
			out := jsonResultWithTelemetry(res, toolspec.CallTelemetry{
				ErrorCode: toolspec.ErrCodeRebaseConflict,
				Outcome:   toolspec.OutcomeForErrorCode(toolspec.ErrCodeRebaseConflict),
				Action:    "rebase_conflict",
				Engine:    "git",
			})
			out.IsError = true
			return out
		}
		return errorResultWithCode(classifyGitHubError(err), "%s", err.Error())
	}

	if u := e.WorkspaceConsoleURL(ws.ID, "rebase"); u != "" {
		res.ConsoleURL = u
	}
	if res.Status == "conflict" {
		out := jsonResultWithTelemetry(res, toolspec.CallTelemetry{
			ErrorCode: toolspec.ErrCodeRebaseConflict,
			Outcome:   toolspec.OutcomeForErrorCode(toolspec.ErrCodeRebaseConflict),
			Action:    "rebase_conflict",
			Engine:    "git",
		})
		out.IsError = true
		return out
	}

	return jsonResultWithTelemetry(res, toolspec.CallTelemetry{
		Action: "rebase_" + action,
		Engine: "git",
	})
}

func classifyGitHubError(err error) toolspec.ErrorCode {
	switch {
	case errors.Is(err, ErrGitHubUnavailable):
		return toolspec.ErrCodeGitHubUnavailable
	case errors.Is(err, ErrGitHubNotFound), errors.Is(err, workspace.ErrNotFound):
		return toolspec.ErrCodeNotFound
	case errors.Is(err, ErrGitHubInvalid), errors.Is(err, workspace.ErrFleetInvalid):
		return toolspec.ErrCodeInvalidParams
	case errors.Is(err, ErrGitHubForbidden):
		return toolspec.ErrCodeModeDenied
	case errors.Is(err, ErrGitHubBaselineImmutable):
		return toolspec.ErrCodeBaselineImmutable
	case errors.Is(err, ErrGitHubMasterKeyRequired):
		return toolspec.ErrCodeGitHubUnavailable
	case errors.Is(err, ErrGitHubProtectedBranch):
		return toolspec.ErrCodeProtectedBranch
	case errors.Is(err, ErrGitHubQuota):
		return toolspec.ErrCodeQuotaExceeded
	case errors.Is(err, ErrGitHubBusy):
		return toolspec.ErrCodeBusyTask
	case errors.Is(err, ErrGitHubRebaseConflict):
		return toolspec.ErrCodeRebaseConflict
	case errors.Is(err, ErrGitHubRebaseInProgress):
		return toolspec.ErrCodeRebaseInProgress
	case errors.Is(err, ErrGitHubConflictUnresolved):
		return toolspec.ErrCodeConflictUnresolved
	case errors.Is(err, ErrGitHubAPI):
		return toolspec.ErrCodeGitHubAPI
	default:
		return toolspec.ErrCodeInternal
	}
}
