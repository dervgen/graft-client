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
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/envelope"
	"github.com/dervgen/graft-common/gitx"
	"github.com/dervgen/graft-common/workspace"
)

var _ tools.GitHubBridge = (*localGitLabBridge)(nil)

// localGitLabBridge implements repository discovery, cloning, Merge Requests, Issues,
// notes, and host-side rebases against GitLab REST API v4 using GitHostStore credentials.
type localGitLabBridge struct {
	dataDir       string
	registry      *workspace.Registry
	store         *GitHostStore
	safeClient    *http.Client
	loopClient    *http.Client
	maxWorkspaces int
	cloneMu       sync.Mutex
	now           func() time.Time
}

func newLocalGitLabBridge(dataDir string, reg *workspace.Registry, store *GitHostStore) *localGitLabBridge {
	return &localGitLabBridge{
		dataDir:       strings.TrimSpace(dataDir),
		registry:      reg,
		store:         store,
		safeClient:    envelope.NewSafeHTTPClient(20 * time.Second),
		loopClient:    newLoopbackOnlyHTTPClient(20 * time.Second),
		maxWorkspaces: maxGitHubWorkspaces,
		now:           func() time.Time { return time.Now().UTC() },
	}
}

func (b *localGitLabBridge) resolveAccount(keyID, wantHost string) (gitAccountRecord, error) {
	if b == nil || b.store == nil {
		return gitAccountRecord{}, tools.ErrGitHubUnavailable
	}
	wantHost = normalizeHostURL(wantHost)
	keyID = strings.TrimSpace(keyID)

	b.store.mu.RLock()
	defer b.store.mu.RUnlock()

	if keyID != "" {
		rec, ok := b.store.items[keyID]
		if !ok {
			return gitAccountRecord{}, fmt.Errorf("%w: git account %q not found", tools.ErrGitHubNotFound, keyID)
		}
		if rec.Summary.Provider != ProviderGitLab {
			return gitAccountRecord{}, fmt.Errorf("%w: account %q is provider %q, expected gitlab", tools.ErrGitHubForbidden, keyID, rec.Summary.Provider)
		}
		if wantHost != "" && normalizeHostURL(rec.Summary.Host) != wantHost {
			return gitAccountRecord{}, fmt.Errorf("%w: account %q is bound to host %q, not %q", tools.ErrGitHubForbidden, keyID, rec.Summary.Host, wantHost)
		}
		rec.Summary.RepoAllowlist = append([]string(nil), rec.Summary.RepoAllowlist...)
		return rec, nil
	}

	keys := make([]string, 0, len(b.store.items))
	for k := range b.store.items {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var candidate *gitAccountRecord
	for _, k := range keys {
		rec := b.store.items[k]
		if rec.Summary.Provider != ProviderGitLab {
			continue
		}
		if wantHost != "" && normalizeHostURL(rec.Summary.Host) != wantHost {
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
	return gitAccountRecord{}, fmt.Errorf("%w: no GitLab credential configured in git-hosts.enc", tools.ErrGitHubUnavailable)
}

func (b *localGitLabBridge) clientForHost(host string) *http.Client {
	u, err := url.Parse(host)
	if err == nil && strings.EqualFold(u.Scheme, "http") && isLoopbackHostname(u.Hostname()) {
		return b.loopClient
	}
	return b.safeClient
}

func parseGitLabProjectURL(raw string) (host, namespacePath string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", fmt.Errorf("%w: repo_url is required", tools.ErrGitHubInvalid)
	}
	if !strings.Contains(s, "://") {
		if strings.ContainsAny(s, "?#@\\ \t\r\n") {
			return "", "", fmt.Errorf("%w: invalid gitlab project %q", tools.ErrGitHubInvalid, raw)
		}
		ns := strings.TrimSuffix(strings.Trim(s, "/"), ".git")
		parts := strings.Split(ns, "/")
		if len(parts) < 2 {
			return "", "", fmt.Errorf("%w: invalid gitlab project path %q", tools.ErrGitHubInvalid, raw)
		}
		for _, seg := range parts {
			if !isValidGitHubSegment(seg) {
				return "", "", fmt.Errorf("%w: invalid path segment %q in %q", tools.ErrGitHubInvalid, seg, raw)
			}
		}
		return "https://gitlab.com", ns, nil
	}
	u, pErr := url.Parse(s)
	if pErr != nil || u.Host == "" {
		return "", "", fmt.Errorf("%w: invalid repo_url %q", tools.ErrGitHubInvalid, raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", fmt.Errorf("%w: repo_url must not contain credentials, query, or fragment", tools.ErrGitHubInvalid)
	}
	if strings.ContainsAny(u.Path, "\\\x00 \t\r\n") {
		return "", "", fmt.Errorf("%w: invalid path characters in repo_url %q", tools.ErrGitHubInvalid, raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && (scheme != "http" || !isLoopbackHostname(u.Hostname())) {
		return "", "", fmt.Errorf("%w: repo_url must use https://", tools.ErrGitHubInvalid)
	}
	ns := strings.TrimSuffix(strings.Trim(u.Path, "/"), ".git")
	parts := strings.Split(ns, "/")
	if len(parts) < 2 {
		return "", "", fmt.Errorf("%w: gitlab repo_url path must contain at least <group>/<project>", tools.ErrGitHubInvalid)
	}
	for _, seg := range parts {
		if !isValidGitHubSegment(seg) {
			return "", "", fmt.Errorf("%w: invalid path segment %q in %q", tools.ErrGitHubInvalid, seg, raw)
		}
	}
	return normalizeHostURL(scheme + "://" + u.Host), ns, nil
}

func gitlabAuthExtraEnv(host, token string) []string {
	basic := base64.StdEncoding.EncodeToString([]byte("oauth2:" + token))
	origin := normalizeHostURL(host) + "/"
	return []string{
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http." + origin + ".extraheader",
		"GIT_CONFIG_VALUE_0=Authorization: Basic " + basic,
	}
}

func (b *localGitLabBridge) doAPI(ctx context.Context, acc gitAccountRecord, method, apiPath string, body, out any) (int, error) {
	endpoint := normalizeHostURL(acc.Summary.Host) + "/api/v4" + apiPath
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
	req.Header.Set("PRIVATE-TOKEN", acc.Token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.clientForHost(acc.Summary.Host).Do(req)
	if err != nil {
		return 0, fmt.Errorf("%w: gitlab %s %s: %w", tools.ErrGitHubAPI, method, apiPath, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubRespBytes))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("%w: gitlab read %s: %w", tools.ErrGitHubAPI, apiPath, err)
	}
	switch resp.StatusCode {
	case http.StatusNotFound:
		return resp.StatusCode, fmt.Errorf("%w: gitlab %s returned 404", tools.ErrGitHubNotFound, apiPath)
	case http.StatusUnauthorized:
		return resp.StatusCode, fmt.Errorf("%w: gitlab %s returned HTTP 401", tools.ErrGitHubAPI, apiPath)
	case http.StatusForbidden:
		return resp.StatusCode, fmt.Errorf("%w: gitlab %s returned HTTP 403", tools.ErrGitHubForbidden, apiPath)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("%w: gitlab %s returned HTTP %d: %s", tools.ErrGitHubAPI, apiPath, resp.StatusCode, truncateSnippet(raw, maxGitHubErrBytes))
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%w: gitlab decode %s: %w", tools.ErrGitHubAPI, apiPath, err)
		}
	}
	return resp.StatusCode, nil
}

// ListRepos lists GitLab projects accessible to the configured credential.
func (b *localGitLabBridge) ListRepos(ctx context.Context, req tools.GitHubListReposRequest) ([]tools.GitHubRepoSummary, error) {
	acc, err := b.resolveAccount(req.KeyID, "")
	if err != nil {
		return nil, err
	}
	limit := req.Limit
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	q := url.Values{}
	q.Set("membership", "true")
	q.Set("simple", "true")
	q.Set("per_page", strconv.Itoa(limit))
	if !req.IncludeArchived {
		q.Set("archived", "false")
	}
	if s := strings.TrimSpace(req.Query); s != "" {
		q.Set("search", s)
	}
	var projects []struct {
		PathWithNamespace string `json:"path_with_namespace"`
		Path              string `json:"path"`
		DefaultBranch     string `json:"default_branch"`
		Description       string `json:"description"`
		Visibility        string `json:"visibility"`
		Archived          bool   `json:"archived"`
	}
	if _, err := b.doAPI(ctx, acc, http.MethodGet, "/projects?"+q.Encode(), nil, &projects); err != nil {
		return nil, err
	}
	orgFilter := strings.ToLower(strings.TrimSpace(req.Org))
	out := make([]tools.GitHubRepoSummary, 0, len(projects))
	for _, p := range projects {
		if !matchRepoAllowlist(acc.Summary.RepoAllowlist, p.PathWithNamespace) {
			continue
		}
		ns, _, _ := strings.Cut(p.PathWithNamespace, "/")
		if orgFilter != "" && !strings.EqualFold(ns, orgFilter) && !strings.HasPrefix(strings.ToLower(p.PathWithNamespace), orgFilter+"/") {
			continue
		}
		out = append(out, tools.GitHubRepoSummary{
			Host:          acc.Summary.Host,
			FullName:      p.PathWithNamespace,
			Owner:         ns,
			Name:          p.Path,
			DefaultBranch: p.DefaultBranch,
			Description:   p.Description,
			Private:       p.Visibility != "public",
			Archived:      p.Archived,
		})
	}
	return out, nil
}

// CloneRepo clones a GitLab project into an isolated baseline or session workspace.
func (b *localGitLabBridge) CloneRepo(ctx context.Context, req tools.GitHubCloneRequest) (workspace.Workspace, error) {
	if b.registry == nil || b.dataDir == "" {
		return workspace.Workspace{}, tools.ErrGitHubUnavailable
	}
	host, nsPath, err := parseGitLabProjectURL(req.RepoURL)
	if err != nil {
		return workspace.Workspace{}, err
	}
	acc, err := b.resolveAccount(req.KeyID, host)
	if err != nil {
		return workspace.Workspace{}, err
	}
	if !matchRepoAllowlist(acc.Summary.RepoAllowlist, nsPath) {
		return workspace.Workspace{}, fmt.Errorf("%w: project %q not permitted by account allowlist", tools.ErrGitHubForbidden, nsPath)
	}
	b.cloneMu.Lock()
	defer b.cloneMu.Unlock()
	if len(b.registry.List()) >= b.maxWorkspaces {
		return workspace.Workspace{}, tools.ErrGitHubQuota
	}
	var idBytes [6]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return workspace.Workspace{}, err
	}
	wsID := "gl_" + hex.EncodeToString(idBytes[:])
	dst := filepath.Join(b.dataDir, "workspaces", wsID)
	cloneURL := acc.Summary.Host + "/" + nsPath + ".git"
	args := []string{"clone", "--depth", "1"}
	if ref := strings.TrimSpace(req.Ref); ref != "" {
		if !workspace.IsSafeGitRef(ref) {
			return workspace.Workspace{}, fmt.Errorf("%w: invalid ref %q", tools.ErrGitHubInvalid, ref)
		}
		args = append(args, "--branch", ref)
	}
	args = append(args, cloneURL, dst)
	if res, gErr := gitx.Run(ctx, gitx.Options{
		ConfigArgs: []string{"-c", "http.followRedirects=false"},
		ExtraEnv:   gitlabAuthExtraEnv(acc.Summary.Host, acc.Token),
	}, args...); gErr != nil {
		return workspace.Workspace{}, fmt.Errorf("%w: git clone failed: %s", tools.ErrGitHubAPI, truncateSnippet([]byte(res.Stderr), maxGitHubErrBytes))
	}
	shaRes, _ := gitx.Run(ctx, gitx.Options{Dir: dst}, "rev-parse", "HEAD")
	brRes, _ := gitx.Run(ctx, gitx.Options{Dir: dst}, "rev-parse", "--abbrev-ref", "HEAD")
	mode, mErr := workspace.ParseMode(req.Mode)
	if mErr != nil {
		mode = workspace.ModeRead
	}
	kind := workspace.KindSession
	if strings.EqualFold(strings.TrimSpace(req.Kind), string(workspace.KindBaseline)) {
		kind = workspace.KindBaseline
	}
	ttl := defaultCloneTTL
	if rawTTL := strings.TrimSpace(req.TTL); rawTTL != "" {
		if d, pErr := time.ParseDuration(rawTTL); pErr == nil && d > 0 && d <= maxCloneTTL {
			ttl = d
		}
	}
	now := b.now()
	ws := workspace.Workspace{
		ID:        wsID,
		Repo:      acc.Summary.Host + "/" + nsPath,
		Root:      dst,
		Branch:    strings.TrimSpace(brRes.Stdout),
		BaseSHA:   strings.TrimSpace(shaRes.Stdout),
		Mode:      mode,
		Kind:      kind,
		Immutable: req.Immutable || kind == workspace.KindBaseline,
		Purpose:   strings.TrimSpace(req.Purpose),
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}
	if err := b.registry.Register(ws); err != nil {
		return workspace.Workspace{}, err
	}
	return ws, nil
}

// PRStatus fetches GitLab Merge Request state mapped onto GitHubPRInfo.
func (b *localGitLabBridge) PRStatus(ctx context.Context, req tools.GitHubPRStatusRequest) (*tools.GitHubPRInfo, workspace.Workspace, error) {
	ws, acc, nsPath, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return nil, workspace.Workspace{}, err
	}
	encProj := url.PathEscape(nsPath)
	mrIID := req.PullNumber
	if mrIID <= 0 {
		q := url.Values{"source_branch": {ws.Branch}, "state": {"all"}, "per_page": {"1"}}
		var list []struct {
			IID int `json:"iid"`
		}
		if _, err := b.doAPI(ctx, acc, http.MethodGet, "/projects/"+encProj+"/merge_requests?"+q.Encode(), nil, &list); err != nil {
			return nil, ws, err
		}
		if len(list) == 0 {
			return nil, ws, fmt.Errorf("%w: no merge request found for branch %q", tools.ErrGitHubNotFound, ws.Branch)
		}
		mrIID = list[0].IID
	}
	var mr struct {
		IID          int    `json:"iid"`
		Title        string `json:"title"`
		Description  string `json:"description"`
		State        string `json:"state"`
		WebURL       string `json:"web_url"`
		SourceBranch string `json:"source_branch"`
		TargetBranch string `json:"target_branch"`
		SHA          string `json:"sha"`
		Draft        bool   `json:"draft"`
		MergeStatus  string `json:"merge_status"`
	}
	if _, err := b.doAPI(ctx, acc, http.MethodGet, fmt.Sprintf("/projects/%s/merge_requests/%d", encProj, mrIID), nil, &mr); err != nil {
		return nil, ws, err
	}
	mergeable := mr.MergeStatus == "can_be_merged"
	info := &tools.GitHubPRInfo{
		Number:         mr.IID,
		Title:          mr.Title,
		Body:           mr.Description,
		State:          mr.State,
		Merged:         mr.State == "merged",
		HTMLURL:        mr.WebURL,
		HeadBranch:     mr.SourceBranch,
		BaseBranch:     mr.TargetBranch,
		HeadSHA:        mr.SHA,
		Draft:          mr.Draft,
		Mergeable:      &mergeable,
		MergeableState: mr.MergeStatus,
	}
	if req.IncludeComments {
		var notes []struct {
			ID     int64  `json:"id"`
			Body   string `json:"body"`
			System bool   `json:"system"`
			Author struct {
				Username string `json:"username"`
			} `json:"author"`
			CreatedAt string `json:"created_at"`
		}
		if _, nErr := b.doAPI(ctx, acc, http.MethodGet, fmt.Sprintf("/projects/%s/merge_requests/%d/notes?per_page=50", encProj, mrIID), nil, &notes); nErr == nil {
			for _, n := range notes {
				if n.System {
					continue
				}
				info.IssueComments = append(info.IssueComments, tools.GitHubComment{
					ID: n.ID, User: n.Author.Username, Body: n.Body, CreatedAt: n.CreatedAt,
				})
			}
		}
	}
	return info, ws, nil
}

// SubmitPR pushes a feature branch to GitLab and opens or reuses a Merge Request.
func (b *localGitLabBridge) SubmitPR(ctx context.Context, req tools.GitHubSubmitPRRequest) (tools.GitHubSubmitPRResult, error) {
	ws, acc, nsPath, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return tools.GitHubSubmitPRResult{}, err
	}
	if ws.Immutable {
		return tools.GitHubSubmitPRResult{}, tools.ErrGitHubBaselineImmutable
	}
	branch := strings.TrimSpace(req.Branch)
	if branch == "" {
		branch = ws.Branch
	}
	if branch == "" || strings.EqualFold(branch, "main") || strings.EqualFold(branch, "master") {
		return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: refusing to push protected branch %q", tools.ErrGitHubProtectedBranch, branch)
	}
	if !workspace.IsSafeGitRef(branch) {
		return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: invalid branch %q", tools.ErrGitHubInvalid, branch)
	}
	pushArgs := []string{"push"}
	if req.Force {
		pushArgs = append(pushArgs, "--force-with-lease")
	}
	pushArgs = append(pushArgs, "origin", "HEAD:refs/heads/"+branch)
	if res, gErr := gitx.Run(ctx, gitx.Options{
		Dir:        ws.Root,
		ConfigArgs: []string{"-c", "http.followRedirects=false"},
		ExtraEnv:   gitlabAuthExtraEnv(acc.Summary.Host, acc.Token),
	}, pushArgs...); gErr != nil {
		return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: git push failed: %s", tools.ErrGitHubAPI, truncateSnippet([]byte(res.Stderr), maxGitHubErrBytes))
	}
	shaRes, _ := gitx.Run(ctx, gitx.Options{Dir: ws.Root}, "rev-parse", "HEAD")
	headSHA := strings.TrimSpace(shaRes.Stdout)
	base := strings.TrimSpace(req.Base)
	if base == "" {
		base = "main"
	}
	title := strings.TrimSpace(req.Title)
	if req.Draft && !strings.HasPrefix(title, "Draft:") {
		title = "Draft: " + title
	}
	encProj := url.PathEscape(nsPath)
	var created struct {
		IID          int    `json:"iid"`
		Title        string `json:"title"`
		Description  string `json:"description"`
		State        string `json:"state"`
		WebURL       string `json:"web_url"`
		SourceBranch string `json:"source_branch"`
		TargetBranch string `json:"target_branch"`
		SHA          string `json:"sha"`
		Draft        bool   `json:"draft"`
	}
	_, err = b.doAPI(ctx, acc, http.MethodPost, "/projects/"+encProj+"/merge_requests", map[string]any{
		"source_branch": branch,
		"target_branch": base,
		"title":         title,
		"description":   req.Body,
	}, &created)
	if err != nil {
		return tools.GitHubSubmitPRResult{}, err
	}
	return tools.GitHubSubmitPRResult{
		Pushed:  true,
		Branch:  branch,
		HeadSHA: headSHA,
		PR: tools.GitHubPRInfo{
			Number: created.IID, Title: created.Title, Body: created.Description,
			State: created.State, HTMLURL: created.WebURL,
			HeadBranch: created.SourceBranch, BaseBranch: created.TargetBranch,
			HeadSHA: created.SHA, Draft: created.Draft,
		},
		Workspace: ws,
	}, nil
}

// MergePR merges a GitLab Merge Request using optimistic head SHA locking.
func (b *localGitLabBridge) MergePR(ctx context.Context, req tools.GitHubMergePRRequest) (tools.GitHubMergePRResult, error) {
	ws, acc, nsPath, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return tools.GitHubMergePRResult{}, err
	}
	if ws.Immutable {
		return tools.GitHubMergePRResult{}, tools.ErrGitHubBaselineImmutable
	}
	encProj := url.PathEscape(nsPath)
	var merged struct {
		State              string `json:"state"`
		MergeCommitSHA     string `json:"merge_commit_sha"`
		SquashCommitSHA    string `json:"squash_commit_sha"`
		ShouldRemoveBranch bool   `json:"should_remove_source_branch"`
	}
	payload := map[string]any{
		"sha":                         strings.TrimSpace(req.SHA),
		"should_remove_source_branch": req.DeleteBranch,
	}
	if strings.EqualFold(req.MergeMethod, "squash") {
		payload["squash"] = true
	}
	if req.CommitMessage != "" {
		payload["merge_commit_message"] = req.CommitMessage
	}
	if _, err := b.doAPI(ctx, acc, http.MethodPut, fmt.Sprintf("/projects/%s/merge_requests/%d/merge", encProj, req.PullNumber), payload, &merged); err != nil {
		return tools.GitHubMergePRResult{}, err
	}
	sha := merged.MergeCommitSHA
	if sha == "" {
		sha = merged.SquashCommitSHA
	}
	return tools.GitHubMergePRResult{
		Merged:        merged.State == "merged",
		SHA:           sha,
		Message:       "merge request merged via GitLab API v4",
		BranchDeleted: req.DeleteBranch,
		Workspace:     ws,
	}, nil
}

// Rebase runs host-side git rebase (start/continue/abort) using GitLab credentials.
func (b *localGitLabBridge) Rebase(ctx context.Context, req tools.GitHubRebaseRequest) (tools.GitHubRebaseResult, error) {
	ws, acc, _, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, "", req.KeyID)
	if err != nil {
		return tools.GitHubRebaseResult{}, err
	}
	if ws.Immutable {
		return tools.GitHubRebaseResult{}, tools.ErrGitHubBaselineImmutable
	}
	opts := gitx.Options{
		Dir:        ws.Root,
		ConfigArgs: []string{"-c", "http.followRedirects=false"},
		ExtraEnv:   gitlabAuthExtraEnv(acc.Summary.Host, acc.Token),
	}
	switch req.Action {
	case "abort":
		if res, gErr := gitx.Run(ctx, opts, "rebase", "--abort"); gErr != nil {
			return tools.GitHubRebaseResult{}, fmt.Errorf("%w: rebase abort failed: %s", tools.ErrGitHubAPI, truncateSnippet([]byte(res.Stderr), maxGitHubErrBytes))
		}
		return tools.GitHubRebaseResult{WorkspaceID: ws.ID, Action: "abort", Status: "aborted", Workspace: ws}, nil
	case "continue":
		if res, gErr := gitx.Run(ctx, opts, "rebase", "--continue"); gErr != nil {
			return tools.GitHubRebaseResult{WorkspaceID: ws.ID, Action: "continue", Status: "conflict", Message: truncateSnippet([]byte(res.Stderr), maxGitHubErrBytes), Workspace: ws}, tools.ErrGitHubRebaseConflict
		}
		return tools.GitHubRebaseResult{WorkspaceID: ws.ID, Action: "continue", Status: "continued", Workspace: ws}, nil
	default:
		onto := strings.TrimSpace(req.Onto)
		if onto == "" {
			onto = "origin/main"
		}
		doFetch := req.Fetch == nil || *req.Fetch
		if doFetch {
			if res, gErr := gitx.Run(ctx, opts, "fetch", "origin"); gErr != nil {
				return tools.GitHubRebaseResult{}, fmt.Errorf("%w: git fetch failed: %s", tools.ErrGitHubAPI, truncateSnippet([]byte(res.Stderr), maxGitHubErrBytes))
			}
		}
		if res, gErr := gitx.Run(ctx, opts, "rebase", onto); gErr != nil {
			return tools.GitHubRebaseResult{WorkspaceID: ws.ID, Action: "start", Status: "conflict", Onto: onto, Message: truncateSnippet([]byte(res.Stderr), maxGitHubErrBytes), Workspace: ws}, tools.ErrGitHubRebaseConflict
		}
		return tools.GitHubRebaseResult{WorkspaceID: ws.ID, Action: "start", Status: "clean", Onto: onto, Workspace: ws}, nil
	}
}

// Issues lists or fetches GitLab project issues.
func (b *localGitLabBridge) Issues(ctx context.Context, req tools.GitHubIssuesRequest) (tools.GitHubIssuesResult, error) {
	ws, acc, nsPath, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return tools.GitHubIssuesResult{}, err
	}
	encProj := url.PathEscape(nsPath)
	repoURL := ws.Repo
	if repoURL == "" {
		repoURL = acc.Summary.Host + "/" + nsPath
	}
	if req.IssueNumber > 0 {
		var item struct {
			IID         int      `json:"iid"`
			Title       string   `json:"title"`
			State       string   `json:"state"`
			Description string   `json:"description"`
			Labels      []string `json:"labels"`
			WebURL      string   `json:"web_url"`
			CreatedAt   string   `json:"created_at"`
			UpdatedAt   string   `json:"updated_at"`
			Author      struct {
				Username string `json:"username"`
			} `json:"author"`
		}
		if _, err := b.doAPI(ctx, acc, http.MethodGet, fmt.Sprintf("/projects/%s/issues/%d", encProj, req.IssueNumber), nil, &item); err != nil {
			return tools.GitHubIssuesResult{}, err
		}
		return tools.GitHubIssuesResult{
			RepoURL: repoURL,
			Issue: &tools.GitHubIssueSummary{
				Number: item.IID, Title: item.Title, State: item.State,
				User: item.Author.Username, Labels: item.Labels, Body: item.Description,
				HTMLURL: item.WebURL, CreatedAt: item.CreatedAt, UpdatedAt: item.UpdatedAt,
			},
			Count: 1,
		}, nil
	}
	limit := req.Limit
	if limit <= 0 || limit > 30 {
		limit = 20
	}
	q := url.Values{"per_page": {strconv.Itoa(limit)}}
	switch strings.ToLower(strings.TrimSpace(req.State)) {
	case "open", "opened":
		q.Set("state", "opened")
	case "closed":
		q.Set("state", "closed")
	default:
		q.Set("state", "all")
	}
	if lbl := strings.TrimSpace(req.Labels); lbl != "" {
		q.Set("labels", lbl)
	}
	var items []struct {
		IID       int      `json:"iid"`
		Title     string   `json:"title"`
		State     string   `json:"state"`
		Labels    []string `json:"labels"`
		WebURL    string   `json:"web_url"`
		CreatedAt string   `json:"created_at"`
		UpdatedAt string   `json:"updated_at"`
		Author    struct {
			Username string `json:"username"`
		} `json:"author"`
	}
	if _, err := b.doAPI(ctx, acc, http.MethodGet, "/projects/"+encProj+"/issues?"+q.Encode(), nil, &items); err != nil {
		return tools.GitHubIssuesResult{}, err
	}
	out := make([]tools.GitHubIssueSummary, 0, len(items))
	for _, it := range items {
		out = append(out, tools.GitHubIssueSummary{
			Number: it.IID, Title: it.Title, State: it.State,
			User: it.Author.Username, Labels: it.Labels, HTMLURL: it.WebURL,
			CreatedAt: it.CreatedAt, UpdatedAt: it.UpdatedAt,
		})
	}
	return tools.GitHubIssuesResult{RepoURL: repoURL, Issues: out, Count: len(out)}, nil
}

// PostPRComment posts a note on a GitLab Merge Request.
func (b *localGitLabBridge) PostPRComment(ctx context.Context, req tools.GitHubPostPRCommentRequest) (tools.GitHubPostPRCommentResult, error) {
	ws, acc, nsPath, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return tools.GitHubPostPRCommentResult{}, err
	}
	encProj := url.PathEscape(nsPath)
	var created struct {
		ID   int64  `json:"id"`
		Body string `json:"body"`
	}
	if _, err := b.doAPI(ctx, acc, http.MethodPost, fmt.Sprintf("/projects/%s/merge_requests/%d/notes", encProj, req.PullNumber), map[string]any{
		"body": req.Body,
	}, &created); err != nil {
		return tools.GitHubPostPRCommentResult{}, err
	}
	return tools.GitHubPostPRCommentResult{
		WorkspaceID: ws.ID,
		PullNumber:  req.PullNumber,
		CommentID:   created.ID,
		Body:        created.Body,
	}, nil
}

func (b *localGitLabBridge) resolveWorkspaceAndAccount(wsID, repoURL, keyID string) (workspace.Workspace, gitAccountRecord, string, error) {
	var ws workspace.Workspace
	if strings.TrimSpace(wsID) != "" && b.registry != nil {
		loaded, err := b.registry.Get(wsID)
		if err != nil {
			return workspace.Workspace{}, gitAccountRecord{}, "", err
		}
		ws = loaded
	}
	target := strings.TrimSpace(repoURL)
	if target == "" {
		target = ws.Repo
	}
	host, nsPath, err := parseGitLabProjectURL(target)
	if err != nil {
		return ws, gitAccountRecord{}, "", err
	}
	acc, err := b.resolveAccount(keyID, host)
	if err != nil {
		return ws, gitAccountRecord{}, "", err
	}
	if !matchRepoAllowlist(acc.Summary.RepoAllowlist, nsPath) {
		return ws, gitAccountRecord{}, "", fmt.Errorf("%w: project %q not permitted by account allowlist", tools.ErrGitHubForbidden, nsPath)
	}
	return ws, acc, nsPath, nil
}
