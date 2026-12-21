package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/envelope"
	"github.com/dervgen/graft-common/gitx"
	"github.com/dervgen/graft-common/workspace"
)

const (
	maxGitHubRespBytes = 2 << 20
	defaultCloneTTL    = 24 * time.Hour
)

var _ tools.GitHubBridge = (*localGitHubBridge)(nil)

type localGitHubBridge struct {
	dataDir    string
	registry   *workspace.Registry
	store      *GitHostStore
	safeClient *http.Client
	loopClient *http.Client
	now        func() time.Time
}

func newLocalGitHubBridge(dataDir string, reg *workspace.Registry, store *GitHostStore) *localGitHubBridge {
	return &localGitHubBridge{
		dataDir:    strings.TrimSpace(dataDir),
		registry:   reg,
		store:      store,
		safeClient: envelope.NewSafeHTTPClient(20 * time.Second),
		loopClient: &http.Client{
			Timeout: 20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		now: func() time.Time { return time.Now().UTC() },
	}
}

func (b *localGitHubBridge) resolveAccount(keyID, wantHost string) (gitAccountRecord, error) {
	if b == nil || b.store == nil {
		return gitAccountRecord{}, tools.ErrGitHubUnavailable
	}
	wantHost = strings.TrimRight(strings.ToLower(strings.TrimSpace(wantHost)), "/")
	keyID = strings.TrimSpace(keyID)

	b.store.mu.RLock()
	defer b.store.mu.RUnlock()

	if keyID != "" {
		rec, ok := b.store.items[keyID]
		if !ok {
			return gitAccountRecord{}, fmt.Errorf("%w: git account %q not found", tools.ErrGitHubNotFound, keyID)
		}
		if rec.Summary.Provider != ProviderGitHub {
			return gitAccountRecord{}, fmt.Errorf("%w: account %q is provider %q, expected github", tools.ErrGitHubForbidden, keyID, rec.Summary.Provider)
		}
		if wantHost != "" && !strings.EqualFold(rec.Summary.Host, wantHost) {
			return gitAccountRecord{}, fmt.Errorf("%w: account %q is bound to host %q, not %q", tools.ErrGitHubForbidden, keyID, rec.Summary.Host, wantHost)
		}
		rec.Summary.RepoAllowlist = append([]string(nil), rec.Summary.RepoAllowlist...)
		return rec, nil
	}

	var candidate *gitAccountRecord
	for _, rec := range b.store.items {
		if rec.Summary.Provider != ProviderGitHub {
			continue
		}
		if wantHost != "" && !strings.EqualFold(rec.Summary.Host, wantHost) {
			continue
		}
		cp := rec
		cp.Summary.RepoAllowlist = append([]string(nil), rec.Summary.RepoAllowlist...)
		if cp.Summary.IsDefault {
			return cp, nil
		}
		if candidate == nil {
			candidate = &cp
		}
	}
	if candidate != nil {
		return *candidate, nil
	}
	return gitAccountRecord{}, fmt.Errorf("%w: no GitHub credential configured in git-hosts.enc", tools.ErrGitHubUnavailable)
}

func (b *localGitHubBridge) apiBaseURL(host string) string {
	h := strings.TrimRight(strings.TrimSpace(host), "/")
	if strings.EqualFold(h, "https://github.com") {
		return "https://api.github.com"
	}
	return h + "/api/v3"
}

func (b *localGitHubBridge) clientForHost(host string) *http.Client {
	u, err := url.Parse(host)
	if err == nil && strings.EqualFold(u.Scheme, "http") && isLoopbackHostname(u.Hostname()) {
		return b.loopClient
	}
	return b.safeClient
}

func isLoopbackHostname(h string) bool {
	h = strings.Trim(strings.ToLower(strings.TrimSpace(h)), "[]")
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func matchRepoAllowlist(allowlist []string, fullName string) bool {
	if len(allowlist) == 0 {
		return true
	}
	target := strings.ToLower(strings.TrimSpace(fullName))
	for _, pat := range allowlist {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "" {
			continue
		}
		if p == target || p == "*" {
			return true
		}
		if matched, err := path.Match(p, target); err == nil && matched {
			return true
		}
	}
	return false
}

func parseGitHubRepoURL(raw string) (host, owner, repo string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", "", fmt.Errorf("%w: repo_url is required", tools.ErrGitHubInvalid)
	}
	if !strings.Contains(s, "://") {
		// Accept owner/repo shorthand on github.com.
		parts := strings.Split(strings.Trim(s, "/"), "/")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return "", "", "", fmt.Errorf("%w: invalid repo %q", tools.ErrGitHubInvalid, raw)
		}
		return "https://github.com", parts[0], strings.TrimSuffix(parts[1], ".git"), nil
	}
	u, pErr := url.Parse(s)
	if pErr != nil || u.Host == "" {
		return "", "", "", fmt.Errorf("%w: invalid repo_url %q", tools.ErrGitHubInvalid, raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", "", fmt.Errorf("%w: repo_url must not contain credentials, query, or fragment", tools.ErrGitHubInvalid)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && (scheme != "http" || !isLoopbackHostname(u.Hostname())) {
		return "", "", "", fmt.Errorf("%w: repo_url must use https://", tools.ErrGitHubInvalid)
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", "", fmt.Errorf("%w: repo_url must include owner/repo", tools.ErrGitHubInvalid)
	}
	return scheme + "://" + strings.ToLower(u.Host), parts[0], strings.TrimSuffix(parts[1], ".git"), nil
}

func (b *localGitHubBridge) doAPI(ctx context.Context, acc gitAccountRecord, method, apiPath string, body any, out any) (int, error) {
	endpoint := b.apiBaseURL(acc.Summary.Host) + apiPath
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, rdr)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+acc.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.clientForHost(acc.Summary.Host).Do(req)
	if err != nil {
		return 0, fmt.Errorf("%w: %s %s: %w", tools.ErrGitHubAPI, method, apiPath, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubRespBytes))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("%w: read %s: %w", tools.ErrGitHubAPI, apiPath, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return resp.StatusCode, fmt.Errorf("%w: %s returned 404", tools.ErrGitHubNotFound, apiPath)
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		return resp.StatusCode, fmt.Errorf("%w: %s returned HTTP %d", tools.ErrGitHubForbidden, apiPath, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("%w: %s returned HTTP %d: %s", tools.ErrGitHubAPI, apiPath, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%w: decode %s: %w", tools.ErrGitHubAPI, apiPath, err)
		}
	}
	return resp.StatusCode, nil
}

func gitAuthExtraEnv(host, token string) []string {
	basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	origin := strings.TrimRight(host, "/") + "/"
	return []string{
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http." + origin + ".extraheader",
		"GIT_CONFIG_VALUE_0=Authorization: Basic " + basic,
	}
}

func isProtectedBranchName(branch, defaultBranch string) bool {
	b := strings.ToLower(strings.TrimSpace(branch))
	if b == "" || b == "main" || b == "master" {
		return true
	}
	if def := strings.ToLower(strings.TrimSpace(defaultBranch)); def != "" && b == def {
		return true
	}
	return false
}

func (b *localGitHubBridge) ListRepos(ctx context.Context, req tools.GitHubListReposRequest) ([]tools.GitHubRepoSummary, error) {
	acc, err := b.resolveAccount(req.KeyID, "")
	if err != nil {
		return nil, err
	}
	limit := req.Limit
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	apiPath := "/user/repos?per_page=" + strconv.Itoa(limit) + "&sort=updated"
	if org := strings.TrimSpace(req.Org); org != "" {
		apiPath = "/orgs/" + url.PathEscape(org) + "/repos?per_page=" + strconv.Itoa(limit) + "&sort=updated"
	}
	var rawRepos []struct {
		FullName      string `json:"full_name"`
		Name          string `json:"name"`
		DefaultBranch string `json:"default_branch"`
		Description   string `json:"description"`
		Private       bool   `json:"private"`
		Archived      bool   `json:"archived"`
		Owner         struct {
			Login string `json:"login"`
		} `json:"owner"`
	}
	if _, err := b.doAPI(ctx, acc, http.MethodGet, apiPath, nil, &rawRepos); err != nil {
		return nil, err
	}
	baselineByRepo := map[string]string{}
	if b.registry != nil {
		baselines, _ := b.registry.ListBaselines()
		for _, ws := range baselines {
			baselineByRepo[strings.ToLower(ws.Repo)] = ws.ID
		}
	}
	q := strings.ToLower(strings.TrimSpace(req.Query))
	out := make([]tools.GitHubRepoSummary, 0, len(rawRepos))
	for _, r := range rawRepos {
		if r.Archived && !req.IncludeArchived {
			continue
		}
		if !matchRepoAllowlist(acc.Summary.RepoAllowlist, r.FullName) {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(r.FullName), q) && !strings.Contains(strings.ToLower(r.Description), q) {
			continue
		}
		baseID := baselineByRepo[strings.ToLower(r.FullName)]
		out = append(out, tools.GitHubRepoSummary{
			Host:            acc.Summary.Host,
			FullName:        r.FullName,
			Owner:           r.Owner.Login,
			Name:            r.Name,
			DefaultBranch:   r.DefaultBranch,
			Description:     r.Description,
			Private:         r.Private,
			Archived:        r.Archived,
			AlreadyMirrored: baseID != "",
			BaselineID:      baseID,
		})
	}
	return out, nil
}

func (b *localGitHubBridge) CloneRepo(ctx context.Context, req tools.GitHubCloneRequest) (workspace.Workspace, error) {
	if b.registry == nil || b.dataDir == "" {
		return workspace.Workspace{}, tools.ErrGitHubUnavailable
	}
	host, owner, repo, err := parseGitHubRepoURL(req.RepoURL)
	if err != nil {
		return workspace.Workspace{}, err
	}
	fullName := owner + "/" + repo
	acc, err := b.resolveAccount(req.KeyID, host)
	if err != nil {
		return workspace.Workspace{}, err
	}
	if !matchRepoAllowlist(acc.Summary.RepoAllowlist, fullName) {
		return workspace.Workspace{}, fmt.Errorf("%w: repository %q is blocked by account repo_allowlist", tools.ErrGitHubForbidden, fullName)
	}
	mode := workspace.ModeRead
	if rawMode := strings.TrimSpace(req.Mode); rawMode != "" {
		m, mErr := workspace.ParseMode(rawMode)
		if mErr != nil {
			return workspace.Workspace{}, fmt.Errorf("%w: %w", tools.ErrGitHubInvalid, mErr)
		}
		mode = m
	}
	if req.CallerMaxMode != "" && !req.CallerMaxMode.Allows(mode) {
		return workspace.Workspace{}, fmt.Errorf("%w: mode %q exceeds caller ceiling %q", tools.ErrGitHubForbidden, mode, req.CallerMaxMode)
	}
	kind := workspace.KindSession
	if strings.EqualFold(strings.TrimSpace(req.Kind), string(workspace.KindBaseline)) {
		kind = workspace.KindBaseline
	}
	ttl := defaultCloneTTL
	if rawTTL := strings.TrimSpace(req.TTL); rawTTL != "" {
		if d, pErr := time.ParseDuration(rawTTL); pErr == nil && d > 0 {
			ttl = d
		}
	}
	ref := strings.TrimSpace(req.Ref)
	if ref != "" && !gitx.IsSafeRef(ref) {
		return workspace.Workspace{}, fmt.Errorf("%w: unsafe git ref %q", tools.ErrGitHubInvalid, ref)
	}

	rawID := make([]byte, 6)
	if _, err := rand.Read(rawID); err != nil {
		return workspace.Workspace{}, err
	}
	wsID := "ws_" + hex.EncodeToString(rawID)
	wsBase := filepath.Join(b.dataDir, "workspaces")
	if err := os.MkdirAll(wsBase, 0o700); err != nil {
		return workspace.Workspace{}, err
	}
	dstRoot := filepath.Join(wsBase, wsID)
	cleanupDir := true
	defer func() {
		if cleanupDir {
			_ = os.RemoveAll(dstRoot)
		}
	}()

	cloneURL := fmt.Sprintf("%s/%s/%s.git", acc.Summary.Host, owner, repo)
	args := []string{"clone", "--depth", "50"}
	if ref != "" {
		args = append(args, "--branch", ref)
	}
	args = append(args, cloneURL, dstRoot)
	if _, err := gitx.Run(ctx, gitx.Options{
		ExtraEnv:    gitAuthExtraEnv(acc.Summary.Host, acc.Token),
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, args...); err != nil {
		return workspace.Workspace{}, fmt.Errorf("%w: git clone %s failed: %w", tools.ErrGitHubAPI, fullName, err)
	}
	branch := ref
	if brRes, bErr := gitx.Run(ctx, gitx.Options{Dir: dstRoot, StdoutLimit: gitOutputLimitBytes}, "rev-parse", "--abbrev-ref", "HEAD"); bErr == nil {
		if trimmed := strings.TrimSpace(brRes.Stdout); trimmed != "" && trimmed != "HEAD" {
			branch = trimmed
		}
	}
	baseSHA := ""
	if shaRes, sErr := gitx.Run(ctx, gitx.Options{Dir: dstRoot, StdoutLimit: gitOutputLimitBytes}, "rev-parse", "HEAD"); sErr == nil {
		baseSHA = strings.TrimSpace(shaRes.Stdout)
	}
	now := b.now()
	ws := workspace.Workspace{
		ID:         wsID,
		Repo:       fullName,
		Branch:     branch,
		BaseSHA:    baseSHA,
		RepoURL:    fmt.Sprintf("%s/%s/%s", acc.Summary.Host, owner, repo),
		BoundKeyID: acc.Summary.ID,
		Root:       dstRoot,
		Mode:       mode,
		Kind:       kind,
		Purpose:    workspace.SanitizePurpose(req.Purpose),
		Immutable:  req.Immutable || kind == workspace.KindBaseline,
		CreatedAt:  now,
		LastUsedAt: now,
		ExpiresAt:  now.Add(ttl),
	}
	if err := b.registry.Register(ws); err != nil {
		return workspace.Workspace{}, err
	}
	cleanupDir = false
	return ws, nil
}

func (b *localGitHubBridge) resolveWorkspaceAndAccount(wsID, repoURL, keyID string) (workspace.Workspace, gitAccountRecord, string, string, string, error) {
	var ws workspace.Workspace
	if strings.TrimSpace(wsID) != "" {
		if b.registry == nil {
			return ws, gitAccountRecord{}, "", "", "", tools.ErrGitHubUnavailable
		}
		var err error
		ws, err = b.registry.Get(wsID)
		if err != nil {
			return ws, gitAccountRecord{}, "", "", "", err
		}
	}
	target := strings.TrimSpace(repoURL)
	if target == "" {
		target = ws.RepoURL
	}
	if target == "" {
		target = ws.Repo
	}
	host, owner, repo, err := parseGitHubRepoURL(target)
	if err != nil {
		return ws, gitAccountRecord{}, "", "", "", err
	}
	useKey := strings.TrimSpace(keyID)
	if useKey == "" {
		useKey = ws.BoundKeyID
	}
	acc, err := b.resolveAccount(useKey, host)
	if err != nil {
		return ws, gitAccountRecord{}, "", "", "", err
	}
	if !matchRepoAllowlist(acc.Summary.RepoAllowlist, owner+"/"+repo) {
		return ws, gitAccountRecord{}, "", "", "", fmt.Errorf("%w: repository %q is blocked by account repo_allowlist", tools.ErrGitHubForbidden, owner+"/"+repo)
	}
	return ws, acc, owner, repo, host, nil
}

func mapPRJSON(raw struct {
	Number         int    `json:"number"`
	Title          string `json:"title"`
	Body           string `json:"body"`
	State          string `json:"state"`
	Merged         bool   `json:"merged"`
	HTMLURL        string `json:"html_url"`
	Draft          bool   `json:"draft"`
	Mergeable      *bool  `json:"mergeable"`
	MergeableState string `json:"mergeable_state"`
	Head           struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
	} `json:"base"`
}) tools.GitHubPRInfo {
	return tools.GitHubPRInfo{
		Number:         raw.Number,
		Title:          raw.Title,
		Body:           raw.Body,
		State:          raw.State,
		Merged:         raw.Merged,
		HTMLURL:        raw.HTMLURL,
		HeadBranch:     raw.Head.Ref,
		BaseBranch:     raw.Base.Ref,
		HeadSHA:        raw.Head.SHA,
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
	var rawPR struct {
		Number         int    `json:"number"`
		Title          string `json:"title"`
		Body           string `json:"body"`
		State          string `json:"state"`
		Merged         bool   `json:"merged"`
		HTMLURL        string `json:"html_url"`
		Draft          bool   `json:"draft"`
		Mergeable      *bool  `json:"mergeable"`
		MergeableState string `json:"mergeable_state"`
		Head           struct {
			Ref string `json:"ref"`
			SHA string `json:"sha"`
		} `json:"head"`
		Base struct {
			Ref string `json:"ref"`
		} `json:"base"`
	}
	if _, err := b.doAPI(ctx, acc, http.MethodGet, basePath, nil, &rawPR); err != nil {
		return nil, ws, err
	}
	info := mapPRJSON(rawPR)
	if req.IncludeReviews {
		var rawRev []struct {
			ID          int64  `json:"id"`
			State       string `json:"state"`
			Body        string `json:"body"`
			SubmittedAt string `json:"submitted_at"`
			CommitID    string `json:"commit_id"`
			User        struct {
				Login string `json:"login"`
			} `json:"user"`
		}
		if _, rErr := b.doAPI(ctx, acc, http.MethodGet, basePath+"/reviews", nil, &rawRev); rErr == nil {
			for _, rv := range rawRev {
				info.Reviews = append(info.Reviews, tools.GitHubPRReview{
					ID: rv.ID, User: rv.User.Login, State: rv.State, Body: rv.Body, SubmittedAt: rv.SubmittedAt, CommitID: rv.CommitID,
				})
			}
		}
	}
	if req.IncludeComments {
		var rawComments []struct {
			ID        int64  `json:"id"`
			Body      string `json:"body"`
			CreatedAt string `json:"created_at"`
			User      struct {
				Login string `json:"login"`
			} `json:"user"`
		}
		issuePath := fmt.Sprintf("/repos/%s/%s/issues/%d/comments", url.PathEscape(owner), url.PathEscape(repo), prNum)
		if _, cErr := b.doAPI(ctx, acc, http.MethodGet, issuePath, nil, &rawComments); cErr == nil {
			for _, c := range rawComments {
				info.IssueComments = append(info.IssueComments, tools.GitHubComment{
					ID: c.ID, User: c.User.Login, Body: c.Body, CreatedAt: c.CreatedAt,
				})
			}
		}
	}
	if req.IncludeFiles {
		var rawFiles []tools.GitHubPRFile
		if _, fErr := b.doAPI(ctx, acc, http.MethodGet, basePath+"/files", nil, &rawFiles); fErr == nil {
			info.Files = rawFiles
		}
	}
	return &info, ws, nil
}

func (b *localGitHubBridge) SubmitPR(ctx context.Context, req tools.GitHubSubmitPRRequest) (tools.GitHubSubmitPRResult, error) {
	ws, acc, owner, repo, host, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return tools.GitHubSubmitPRResult{}, err
	}
	if ws.ID == "" {
		return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: workspace_id is required", tools.ErrGitHubInvalid)
	}
	if ws.Immutable {
		return tools.GitHubSubmitPRResult{}, tools.ErrGitHubBaselineImmutable
	}
	base := strings.TrimSpace(req.Base)
	if base == "" {
		base = "main"
	}
	branch := strings.TrimSpace(req.Branch)
	if branch == "" {
		res, bErr := gitx.Run(ctx, gitx.Options{Dir: ws.Root, StdoutLimit: gitOutputLimitBytes}, "rev-parse", "--abbrev-ref", "HEAD")
		if bErr == nil {
			branch = strings.TrimSpace(res.Stdout)
		}
	}
	if !gitx.IsSafeRef(branch) || isProtectedBranchName(branch, base) {
		return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: refusing to push protected or invalid branch %q", tools.ErrGitHubProtectedBranch, branch)
	}

	if msg := strings.TrimSpace(req.CommitMessage); msg != "" {
		if _, err := gitx.Run(ctx, gitx.Options{Dir: ws.Root}, "add", "-A"); err != nil {
			return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: git add: %w", tools.ErrGitHubAPI, err)
		}
		statusRes, _ := gitx.Run(ctx, gitx.Options{Dir: ws.Root, StdoutLimit: gitOutputLimitBytes}, "status", "--porcelain")
		if strings.TrimSpace(statusRes.Stdout) != "" {
			if _, err := gitx.Run(ctx, gitx.Options{
				Dir:      ws.Root,
				ExtraEnv: []string{"GIT_AUTHOR_NAME=graft-agent", "GIT_AUTHOR_EMAIL=graft-agent@local", "GIT_COMMITTER_NAME=graft-agent", "GIT_COMMITTER_EMAIL=graft-agent@local"},
			}, "commit", "-m", msg); err != nil {
				return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: git commit: %w", tools.ErrGitHubAPI, err)
			}
		}
	}
	shaRes, err := gitx.Run(ctx, gitx.Options{Dir: ws.Root, StdoutLimit: gitOutputLimitBytes}, "rev-parse", "HEAD")
	if err != nil {
		return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: resolve HEAD: %w", tools.ErrGitHubAPI, err)
	}
	headSHA := strings.TrimSpace(shaRes.Stdout)

	pushURL := fmt.Sprintf("%s/%s/%s.git", host, owner, repo)
	pushArgs := []string{"push"}
	if req.Force {
		pushArgs = append(pushArgs, "--force-with-lease")
	}
	pushArgs = append(pushArgs, pushURL, "HEAD:refs/heads/"+branch)
	if _, err := gitx.Run(ctx, gitx.Options{
		Dir:         ws.Root,
		ExtraEnv:    gitAuthExtraEnv(host, acc.Token),
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, pushArgs...); err != nil {
		return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: git push failed: %w", tools.ErrGitHubAPI, err)
	}

	var rawPR struct {
		Number         int    `json:"number"`
		Title          string `json:"title"`
		Body           string `json:"body"`
		State          string `json:"state"`
		Merged         bool   `json:"merged"`
		HTMLURL        string `json:"html_url"`
		Draft          bool   `json:"draft"`
		Mergeable      *bool  `json:"mergeable"`
		MergeableState string `json:"mergeable_state"`
		Head           struct {
			Ref string `json:"ref"`
			SHA string `json:"sha"`
		} `json:"head"`
		Base struct {
			Ref string `json:"ref"`
		} `json:"base"`
	}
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
	info := mapPRJSON(rawPR)
	ws.PRNumber = info.Number
	ws.PRURL = info.HTMLURL
	ws.PRHeadBranch = info.HeadBranch
	ws.PRBaseBranch = info.BaseBranch
	ws.PRState = info.State
	_ = b.registry.Register(ws)
	return tools.GitHubSubmitPRResult{
		Pushed:    true,
		Branch:    branch,
		HeadSHA:   headSHA,
		PR:        info,
		Workspace: ws,
	}, nil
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
	method := strings.TrimSpace(req.MergeMethod)
	if method == "" {
		method = "squash"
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
		Merged  bool   `json:"merged"`
		SHA     string `json:"sha"`
		Message string `json:"message"`
	}
	if _, err := b.doAPI(ctx, acc, http.MethodPut,
		fmt.Sprintf("/repos/%s/%s/pulls/%d/merge", url.PathEscape(owner), url.PathEscape(repo), prNum),
		payload, &out); err != nil {
		return tools.GitHubMergePRResult{}, err
	}
	branchDeleted := false
	if out.Merged && req.DeleteBranch && ws.PRHeadBranch != "" && !isProtectedBranchName(ws.PRHeadBranch, ws.PRBaseBranch) {
		if _, dErr := b.doAPI(ctx, acc, http.MethodDelete,
			fmt.Sprintf("/repos/%s/%s/git/refs/heads/%s", url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(ws.PRHeadBranch)),
			nil, nil); dErr == nil {
			branchDeleted = true
		}
	}
	return tools.GitHubMergePRResult{
		Merged:        out.Merged,
		SHA:           out.SHA,
		Message:       out.Message,
		BranchDeleted: branchDeleted,
		Workspace:     ws,
	}, nil
}

func (b *localGitHubBridge) Rebase(ctx context.Context, req tools.GitHubRebaseRequest) (tools.GitHubRebaseResult, error) {
	if b.registry == nil {
		return tools.GitHubRebaseResult{}, tools.ErrGitHubUnavailable
	}
	ws, err := b.registry.Get(req.WorkspaceID)
	if err != nil {
		return tools.GitHubRebaseResult{}, err
	}
	if ws.Immutable {
		return tools.GitHubRebaseResult{}, tools.ErrGitHubBaselineImmutable
	}
	res := tools.GitHubRebaseResult{
		WorkspaceID: ws.ID,
		Action:      req.Action,
		Onto:        req.Onto,
		Workspace:   ws,
	}
	switch req.Action {
	case "abort":
		if _, err := gitx.Run(ctx, gitx.Options{Dir: ws.Root}, "rebase", "--abort"); err != nil {
			return res, fmt.Errorf("%w: git rebase --abort: %w", tools.ErrGitHubAPI, err)
		}
		res.Status = "aborted"
		return res, nil
	case "continue":
		if _, err := gitx.Run(ctx, gitx.Options{
			Dir:      ws.Root,
			ExtraEnv: []string{"GIT_EDITOR=true"},
		}, "rebase", "--continue"); err != nil {
			conflictFiles, unresolvedFiles := detectRebaseConflicts(ctx, ws.Root)
			res.ConflictFiles = conflictFiles
			res.UnresolvedFiles = unresolvedFiles
			if len(conflictFiles) > 0 || len(unresolvedFiles) > 0 {
				res.Status = "conflict"
				return res, fmt.Errorf("%w: %w", tools.ErrGitHubRebaseConflict, err)
			}
			res.Status = "error"
			return res, fmt.Errorf("%w: git rebase --continue: %w", tools.ErrGitHubAPI, err)
		}
		res.Status = "continued"
		return res, nil
	case "start":
		onto := strings.TrimSpace(req.Onto)
		if onto == "" {
			onto = "main"
		}
		if !gitx.IsSafeRef(onto) {
			return res, fmt.Errorf("%w: unsafe onto ref %q", tools.ErrGitHubInvalid, onto)
		}
		if _, err := gitx.Run(ctx, gitx.Options{Dir: ws.Root}, "rebase", onto); err != nil {
			conflictFiles, unresolvedFiles := detectRebaseConflicts(ctx, ws.Root)
			res.ConflictFiles = conflictFiles
			res.UnresolvedFiles = unresolvedFiles
			if len(conflictFiles) > 0 || len(unresolvedFiles) > 0 {
				res.Status = "conflict"
				return res, fmt.Errorf("%w: %w", tools.ErrGitHubRebaseConflict, err)
			}
			res.Status = "error"
			return res, fmt.Errorf("%w: git rebase %s: %w", tools.ErrGitHubAPI, onto, err)
		}
		res.Status = "clean"
		return res, nil
	default:
		return res, fmt.Errorf("%w: unsupported rebase action %q", tools.ErrGitHubInvalid, req.Action)
	}
}

func detectRebaseConflicts(ctx context.Context, wsRoot string) ([]string, []string) {
	stRes, err := gitx.Run(ctx, gitx.Options{
		Dir:         wsRoot,
		StdoutLimit: gitOutputLimitBytes,
	}, "status", "--porcelain=v1", "-z")
	if err != nil {
		return nil, nil
	}
	recs, _ := workspace.ParseUnmergedStatusEntries(stRes.Stdout)
	if len(recs) == 0 {
		return nil, nil
	}
	conflictFiles := make([]string, 0, len(recs))
	var unresolvedFiles []string
	for _, rec := range recs {
		conflictFiles = append(conflictFiles, rec.Path)
		if rep, scanErr := workspace.ScanFileConflictMarkersFull(wsRoot, rec.Path); scanErr == nil && rep.MarkerCount > 0 {
			unresolvedFiles = append(unresolvedFiles, rec.Path)
		}
	}
	return conflictFiles, unresolvedFiles
}

func (b *localGitHubBridge) fetchBaseline(ctx context.Context, ws workspace.Workspace, ref, keyID string) (prevSHA, newSHA string, err error) {
	if b.registry == nil {
		return "", "", tools.ErrGitHubUnavailable
	}
	ref = strings.TrimSpace(ref)
	if ref != "" && !gitx.IsSafeRef(ref) {
		return "", "", fmt.Errorf("%w: unsafe git ref %q", tools.ErrGitHubInvalid, ref)
	}
	ws, acc, _, _, _, err := b.resolveWorkspaceAndAccount(ws.ID, ws.RepoURL, keyID)
	if err != nil {
		return "", "", err
	}
	unlock := b.registry.Lock(ws.ID)
	defer unlock()

	if prevRes, pErr := gitx.Run(ctx, gitx.Options{Dir: ws.Root, StdoutLimit: gitOutputLimitBytes}, "rev-parse", "HEAD"); pErr == nil {
		prevSHA = strings.TrimSpace(prevRes.Stdout)
	} else {
		prevSHA = ws.BaseSHA
	}

	targetRef := ref
	if targetRef == "" && ws.Branch != "" && ws.Branch != "HEAD" && gitx.IsSafeRef(ws.Branch) {
		targetRef = ws.Branch
	}
	fetchArgs := []string{"fetch", "--depth", "50", "origin"}
	if targetRef != "" {
		fetchArgs = append(fetchArgs, targetRef)
	}
	if _, err := gitx.Run(ctx, gitx.Options{
		Dir:         ws.Root,
		ExtraEnv:    gitAuthExtraEnv(acc.Summary.Host, acc.Token),
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, fetchArgs...); err != nil {
		return prevSHA, "", fmt.Errorf("%w: git fetch failed: %w", tools.ErrGitHubAPI, err)
	}
	shaRes, err := gitx.Run(ctx, gitx.Options{Dir: ws.Root, StdoutLimit: gitOutputLimitBytes}, "rev-parse", "FETCH_HEAD")
	if err != nil {
		return prevSHA, "", fmt.Errorf("%w: git rev-parse FETCH_HEAD failed: %w", tools.ErrGitHubAPI, err)
	}
	newSHA = strings.TrimSpace(shaRes.Stdout)
	if newSHA != prevSHA {
		if _, err := gitx.Run(ctx, gitx.Options{Dir: ws.Root, StdoutLimit: gitOutputLimitBytes, StderrLimit: gitOutputLimitBytes}, "checkout", "--detach", newSHA); err != nil {
			return prevSHA, "", fmt.Errorf("%w: git checkout --detach failed: %w", tools.ErrGitHubAPI, err)
		}
	}
	return prevSHA, newSHA, nil
}

func (b *localGitHubBridge) Issues(ctx context.Context, req tools.GitHubIssuesRequest) (tools.GitHubIssuesResult, error) {
	_, acc, owner, repo, host, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return tools.GitHubIssuesResult{}, err
	}
	repoURL := fmt.Sprintf("%s/%s/%s", host, owner, repo)
	if req.IssueNumber > 0 {
		var raw struct {
			Number    int    `json:"number"`
			Title     string `json:"title"`
			State     string `json:"state"`
			Body      string `json:"body"`
			HTMLURL   string `json:"html_url"`
			CreatedAt string `json:"created_at"`
			UpdatedAt string `json:"updated_at"`
			User      struct {
				Login string `json:"login"`
			} `json:"user"`
			Labels []struct {
				Name string `json:"name"`
			} `json:"labels"`
			PullRequest any `json:"pull_request"`
		}
		if _, err := b.doAPI(ctx, acc, http.MethodGet,
			fmt.Sprintf("/repos/%s/%s/issues/%d", url.PathEscape(owner), url.PathEscape(repo), req.IssueNumber),
			nil, &raw); err != nil {
			return tools.GitHubIssuesResult{}, err
		}
		labels := make([]string, 0, len(raw.Labels))
		for _, l := range raw.Labels {
			labels = append(labels, l.Name)
		}
		item := tools.GitHubIssueSummary{
			Number: raw.Number, Title: raw.Title, State: raw.State, User: raw.User.Login,
			Labels: labels, Body: raw.Body, HTMLURL: raw.HTMLURL, CreatedAt: raw.CreatedAt,
			UpdatedAt: raw.UpdatedAt, IsPullRequest: raw.PullRequest != nil,
		}
		return tools.GitHubIssuesResult{RepoURL: repoURL, Issue: &item, Count: 1}, nil
	}

	limit := req.Limit
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	q := url.Values{}
	q.Set("per_page", strconv.Itoa(limit))
	if st := strings.TrimSpace(req.State); st != "" {
		q.Set("state", st)
	}
	if lb := strings.TrimSpace(req.Labels); lb != "" {
		q.Set("labels", lb)
	}
	var rawList []struct {
		Number    int    `json:"number"`
		Title     string `json:"title"`
		State     string `json:"state"`
		Body      string `json:"body"`
		HTMLURL   string `json:"html_url"`
		CreatedAt string `json:"created_at"`
		UpdatedAt string `json:"updated_at"`
		User      struct {
			Login string `json:"login"`
		} `json:"user"`
		Labels []struct {
			Name string `json:"name"`
		} `json:"labels"`
		PullRequest any `json:"pull_request"`
	}
	if _, err := b.doAPI(ctx, acc, http.MethodGet,
		fmt.Sprintf("/repos/%s/%s/issues?%s", url.PathEscape(owner), url.PathEscape(repo), q.Encode()),
		nil, &rawList); err != nil {
		return tools.GitHubIssuesResult{}, err
	}
	items := make([]tools.GitHubIssueSummary, 0, len(rawList))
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
	}
	return tools.GitHubIssuesResult{RepoURL: repoURL, Issues: items, Count: len(items)}, nil
}

func (b *localGitHubBridge) PostPRComment(ctx context.Context, req tools.GitHubPostPRCommentRequest) (tools.GitHubPostPRCommentResult, error) {
	ws, acc, owner, repo, _, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return tools.GitHubPostPRCommentResult{}, err
	}
	prNum := req.PullNumber
	if prNum <= 0 {
		prNum = ws.PRNumber
	}
	if prNum <= 0 || strings.TrimSpace(req.Body) == "" {
		return tools.GitHubPostPRCommentResult{}, fmt.Errorf("%w: pull_number and body are required", tools.ErrGitHubInvalid)
	}
	apiPath := fmt.Sprintf("/repos/%s/%s/issues/%d/comments", url.PathEscape(owner), url.PathEscape(repo), prNum)
	if req.InReplyTo > 0 {
		apiPath = fmt.Sprintf("/repos/%s/%s/pulls/%d/comments/%d/replies", url.PathEscape(owner), url.PathEscape(repo), prNum, req.InReplyTo)
	}
	var out struct {
		ID      int64  `json:"id"`
		HTMLURL string `json:"html_url"`
		Body    string `json:"body"`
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
