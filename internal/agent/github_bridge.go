package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
	"github.com/dervgen/solum/core/netguard"
)

const (
	maxGitHubRespBytes    = 2 << 20
	maxGitHubErrBytes     = 512
	maxGitHubCommentBytes = 16 << 10
	maxGitHubWorkspaces   = DefaultMaxWorkspaces
	defaultCloneTTL       = 24 * time.Hour
	maxCloneTTL           = 30 * 24 * time.Hour
	maxAPIPages           = 10
)

var (
	githubSegPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	githubSHAPattern = regexp.MustCompile(`^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$`)
)

var _ tools.GitHubBridge = (*localGitHubBridge)(nil)

type localGitHubBridge struct {
	registry      *workspace.Registry
	store         *GitHostStore
	deps          *DependencyTracker
	safeClient    *http.Client
	loopClient    *http.Client
	onPRMerged    func(ctx context.Context, workspaceID, repo, branch string, prNumber int) []string
	preflightGC   func(ctx context.Context)
	now           func() time.Time
	dataDir       string
	maxWorkspaces int
	defaultTTL    time.Duration
	limitMu       sync.RWMutex
	cloneMu       sync.Mutex
}

func newLocalGitHubBridge(dataDir string, reg *workspace.Registry, store *GitHostStore) *localGitHubBridge {
	return &localGitHubBridge{
		dataDir:       strings.TrimSpace(dataDir),
		registry:      reg,
		store:         store,
		safeClient:    netguard.NewSafeHTTPClient(20 * time.Second),
		loopClient:    newLoopbackOnlyHTTPClient(20 * time.Second),
		maxWorkspaces: maxGitHubWorkspaces,
		defaultTTL:    defaultCloneTTL,
		now:           func() time.Time { return time.Now().UTC() },
	}
}

func (b *localGitHubBridge) SetLimits(maxWorkspaces int, defaultTTL time.Duration) {
	if b == nil {
		return
	}
	b.limitMu.Lock()
	if maxWorkspaces > 0 {
		b.maxWorkspaces = maxWorkspaces
	}
	if defaultTTL > 0 {
		b.defaultTTL = defaultTTL
	}
	b.limitMu.Unlock()
}

func (b *localGitHubBridge) SetPreflightGC(fn func(ctx context.Context)) {
	if b == nil {
		return
	}
	b.limitMu.Lock()
	b.preflightGC = fn
	b.limitMu.Unlock()
}

func (b *localGitHubBridge) limitsSnapshot() (int, time.Duration, func(ctx context.Context)) {
	b.limitMu.RLock()
	maxWS := b.maxWorkspaces
	ttl := b.defaultTTL
	gcFn := b.preflightGC
	b.limitMu.RUnlock()
	if ttl <= 0 {
		ttl = defaultCloneTTL
	}
	return maxWS, ttl, gcFn
}

// CheckPRMerged queries GitHub for whether the PR linked to ws has been merged.
func (b *localGitHubBridge) CheckPRMerged(ctx context.Context, ws workspace.Workspace) (bool, error) {
	if b == nil || ws.PRNumber <= 0 {
		return false, nil
	}
	_, acc, owner, repo, _, err := b.resolveAccountForWorkspace(ws, ws.RepoURL, ws.BoundKeyID)
	if err != nil {
		return false, err
	}
	var rawPR rawPRPayload
	if _, err := b.doAPI(ctx, acc, http.MethodGet,
		fmt.Sprintf("/repos/%s/%s/pulls/%d", url.PathEscape(owner), url.PathEscape(repo), ws.PRNumber),
		nil, &rawPR); err != nil {
		return false, err
	}
	return rawPR.Merged, nil
}

func newLoopbackOnlyHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy:               nil,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        8,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %q", host)
			}
			for _, ipAddr := range ips {
				if !ipAddr.IP.IsLoopback() {
					return nil, fmt.Errorf("refusing non-loopback IP %s on loopback client", ipAddr.IP.String())
				}
			}
			var lastErr error
			for _, ipAddr := range ips {
				conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
				if dErr == nil {
					return conn, nil
				}
				lastErr = dErr
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (b *localGitHubBridge) resolveAccount(keyID, wantHost string) (gitAccountRecord, error) {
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
		if rec.Summary.Provider != ProviderGitHub {
			return gitAccountRecord{}, fmt.Errorf("%w: account %q is provider %q, expected github", tools.ErrGitHubForbidden, keyID, rec.Summary.Provider)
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
		if rec.Summary.Provider != ProviderGitHub {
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
	return gitAccountRecord{}, fmt.Errorf("%w: no GitHub credential configured in git-hosts.enc", tools.ErrGitHubUnavailable)
}

func normalizeHostURL(raw string) string {
	h := strings.TrimRight(strings.ToLower(strings.TrimSpace(raw)), "/")
	if u, err := url.Parse(h); err == nil && u.Host != "" {
		port := u.Port()
		if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80" && isLoopbackHostname(u.Hostname())) {
			host := u.Hostname()
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
			return u.Scheme + "://" + host
		}
	}
	return h
}

func (b *localGitHubBridge) apiBaseURL(host string) string {
	h := normalizeHostURL(host)
	if h == "https://github.com" {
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
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func isValidGitHubSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." || strings.Contains(seg, "..") {
		return false
	}
	return githubSegPattern.MatchString(seg)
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
		if strings.ContainsAny(s, "?#@\\ \t\r\n") {
			return "", "", "", fmt.Errorf("%w: invalid repo %q", tools.ErrGitHubInvalid, raw)
		}
		parts := strings.Split(strings.Trim(s, "/"), "/")
		if len(parts) != 2 {
			return "", "", "", fmt.Errorf("%w: invalid repo %q", tools.ErrGitHubInvalid, raw)
		}
		o := parts[0]
		r := strings.TrimSuffix(parts[1], ".git")
		if !isValidGitHubSegment(o) || !isValidGitHubSegment(r) {
			return "", "", "", fmt.Errorf("%w: invalid owner/repo segment in %q", tools.ErrGitHubInvalid, raw)
		}
		return "https://github.com", o, r, nil
	}
	u, pErr := url.Parse(s)
	if pErr != nil || u.Host == "" {
		return "", "", "", fmt.Errorf("%w: invalid repo_url %q", tools.ErrGitHubInvalid, raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", "", fmt.Errorf("%w: repo_url must not contain credentials, query, or fragment", tools.ErrGitHubInvalid)
	}
	if strings.ContainsAny(u.Path, "\\\x00 \t\r\n") {
		return "", "", "", fmt.Errorf("%w: invalid path characters in repo_url %q", tools.ErrGitHubInvalid, raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && (scheme != "http" || !isLoopbackHostname(u.Hostname())) {
		return "", "", "", fmt.Errorf("%w: repo_url must use https://", tools.ErrGitHubInvalid)
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) != 2 {
		return "", "", "", fmt.Errorf("%w: repo_url path must be /<owner>/<repo>", tools.ErrGitHubInvalid)
	}
	o := parts[0]
	r := strings.TrimSuffix(parts[1], ".git")
	if !isValidGitHubSegment(o) || !isValidGitHubSegment(r) {
		return "", "", "", fmt.Errorf("%w: invalid owner/repo segment in %q", tools.ErrGitHubInvalid, raw)
	}
	return normalizeHostURL(scheme + "://" + u.Host), o, r, nil
}

func escapeRefPath(ref string) string {
	parts := strings.Split(ref, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

func truncateSnippet(raw []byte, limit int) string {
	s := strings.TrimSpace(string(raw))
	if len(s) <= limit {
		return s
	}
	return s[:limit] + "...(truncated)"
}

func (b *localGitHubBridge) recordDepFailure(acc gitAccountRecord, f toolspec.FailureInfo) {
	if b.deps != nil {
		b.deps.RecordFailure(toolspec.DomainGitHub, f)
		if acc.Summary.ID != "" {
			b.deps.RecordFailure(toolspec.DomainGitHub+":"+acc.Summary.ID, f)
		}
	}
	if b.store != nil && acc.Summary.ID != "" && f.ErrorClass != toolspec.ErrClassNotFound {
		b.store.RecordHostStatus(acc.Summary.ID, "error", FormatClassifiedHint(toolspec.DomainGitHub, f))
	}
}

func (b *localGitHubBridge) recordDepSuccess(acc gitAccountRecord) {
	if b.deps != nil {
		b.deps.RecordSuccess(toolspec.DomainGitHub)
		if acc.Summary.ID != "" {
			b.deps.RecordSuccess(toolspec.DomainGitHub + ":" + acc.Summary.ID)
		}
	}
	if b.store != nil && acc.Summary.ID != "" {
		b.store.RecordHostStatus(acc.Summary.ID, "verified", "")
	}
}

func (b *localGitHubBridge) doAPI(ctx context.Context, acc gitAccountRecord, method, apiPath string, body any, out any) (int, error) {
	if b.deps != nil && acc.Summary.ID != "" {
		if limited, rem := b.deps.IsRateLimited(toolspec.DomainGitHub + ":" + acc.Summary.ID); limited {
			info := toolspec.FailureInfo{
				Domain:       toolspec.DomainGitHub,
				ErrorClass:   toolspec.ErrClassRateLimited,
				HTTPStatus:   http.StatusTooManyRequests,
				Retryable:    true,
				RetryAfterMS: rem.Milliseconds(),
				Hint:         fmt.Sprintf("GitHub API rate limit cooldown active for %s", rem.Round(time.Second)),
			}
			return http.StatusTooManyRequests, &ClassifiedHostError{
				Err:     fmt.Errorf("%w: %s cooldown active (%s remaining)", tools.ErrGitHubAPI, apiPath, rem.Round(time.Second)),
				Failure: info,
			}
		}
	}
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
		info := toolspec.ClassifyTransportError(toolspec.DomainGitHub, err)
		b.recordDepFailure(acc, info)
		return 0, &ClassifiedHostError{
			Err:     fmt.Errorf("%w: %s %s: %w", tools.ErrGitHubAPI, method, apiPath, err),
			Failure: info,
		}
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubRespBytes))
	if err != nil {
		info := toolspec.ClassifyTransportError(toolspec.DomainGitHub, err)
		b.recordDepFailure(acc, info)
		return resp.StatusCode, &ClassifiedHostError{
			Err:     fmt.Errorf("%w: read %s: %w", tools.ErrGitHubAPI, apiPath, err),
			Failure: info,
		}
	}
	if resp.StatusCode == http.StatusNotFound {
		return resp.StatusCode, fmt.Errorf("%w: %s returned 404", tools.ErrGitHubNotFound, apiPath)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		info := toolspec.ClassifyHTTPFailure(toolspec.DomainGitHub, resp.StatusCode, resp.Header.Get("X-RateLimit-Remaining"), resp.Header.Get("Retry-After"), resp.Header.Get("X-RateLimit-Reset"), string(raw), b.now())
		b.recordDepFailure(acc, info)
		return resp.StatusCode, &ClassifiedHostError{
			Err:     fmt.Errorf("%w: %s returned HTTP 401 (check GitHub credential)", tools.ErrGitHubAPI, apiPath),
			Failure: info,
		}
	}
	if resp.StatusCode == http.StatusForbidden {
		info := toolspec.ClassifyHTTPFailure(toolspec.DomainGitHub, resp.StatusCode, resp.Header.Get("X-RateLimit-Remaining"), resp.Header.Get("Retry-After"), resp.Header.Get("X-RateLimit-Reset"), string(raw), b.now())
		b.recordDepFailure(acc, info)
		if info.ErrorClass == toolspec.ErrClassRateLimited {
			return resp.StatusCode, &ClassifiedHostError{
				Err:     fmt.Errorf("%w: %s rate-limited (HTTP 403)", tools.ErrGitHubAPI, apiPath),
				Failure: info,
			}
		}
		return resp.StatusCode, &ClassifiedHostError{
			Err:     fmt.Errorf("%w: %s returned HTTP 403 (%s)", tools.ErrGitHubForbidden, apiPath, info.ErrorClass),
			Failure: info,
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		info := toolspec.ClassifyHTTPFailure(toolspec.DomainGitHub, resp.StatusCode, resp.Header.Get("X-RateLimit-Remaining"), resp.Header.Get("Retry-After"), resp.Header.Get("X-RateLimit-Reset"), string(raw), b.now())
		b.recordDepFailure(acc, info)
		return resp.StatusCode, &ClassifiedHostError{
			Err:     fmt.Errorf("%w: %s returned HTTP %d: %s", tools.ErrGitHubAPI, apiPath, resp.StatusCode, truncateSnippet(raw, maxGitHubErrBytes)),
			Failure: info,
		}
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%w: decode %s: %w", tools.ErrGitHubAPI, apiPath, err)
		}
	}
	b.recordDepSuccess(acc)
	return resp.StatusCode, nil
}

func gitAuthExtraEnv(host, token string) []string {
	basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	origin := normalizeHostURL(host) + "/"
	return []string{
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http." + origin + ".extraheader",
		"GIT_CONFIG_VALUE_0=Authorization: Basic " + basic,
	}
}

func gitAuthConfigArgs() []string {
	args := gitx.SafeBaseArgs()
	return append(args, "-c", "http.followRedirects=false")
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

func parseCloneTTL(raw string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultCloneTTL, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%w: invalid ttl %q", tools.ErrGitHubInvalid, raw)
	}
	if d > maxCloneTTL {
		return maxCloneTTL, nil
	}
	return d, nil
}

func (b *localGitHubBridge) ListRepos(ctx context.Context, req tools.GitHubListReposRequest) ([]tools.GitHubRepoSummary, error) {
	acc, err := b.resolveAccount(req.KeyID, "")
	if err != nil {
		return nil, err
	}
	org := strings.TrimSpace(req.Org)
	if org != "" && !isValidGitHubSegment(org) {
		return nil, fmt.Errorf("%w: invalid org %q", tools.ErrGitHubInvalid, org)
	}
	targetLimit := req.Limit
	if targetLimit <= 0 {
		targetLimit = 50
	}
	if targetLimit > workspace.MaxReposPerFleet {
		targetLimit = workspace.MaxReposPerFleet
	}
	perPage := min(targetLimit, 100)

	baselineByRepo := map[string]string{}
	if b.registry != nil {
		baselines, _ := b.registry.ListBaselines()
		for _, ws := range baselines {
			baselineByRepo[strings.ToLower(ws.Repo)] = ws.ID
		}
	}
	q := strings.ToLower(strings.TrimSpace(req.Query))
	out := make([]tools.GitHubRepoSummary, 0, targetLimit)
	for page := 1; page <= maxAPIPages && len(out) < targetLimit; page++ {
		apiPath := fmt.Sprintf("/user/repos?per_page=%d&page=%d&sort=updated", perPage, page)
		if org != "" {
			apiPath = fmt.Sprintf("/orgs/%s/repos?per_page=%d&page=%d&sort=updated", url.PathEscape(org), perPage, page)
		}
		var rawRepos []struct {
			FullName      string `json:"full_name"`
			Name          string `json:"name"`
			DefaultBranch string `json:"default_branch"`
			Description   string `json:"description"`
			Owner         struct {
				Login string `json:"login"`
			} `json:"owner"`
			Private  bool `json:"private"`
			Archived bool `json:"archived"`
		}
		if _, err := b.doAPI(ctx, acc, http.MethodGet, apiPath, nil, &rawRepos); err != nil {
			return nil, err
		}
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
			if len(out) >= targetLimit {
				break
			}
		}
		if len(rawRepos) < perPage {
			break
		}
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
	maxWS, defaultTTL, preflightGC := b.limitsSnapshot()
	var ttl time.Duration
	if strings.TrimSpace(req.TTL) == "" {
		ttl = defaultTTL
	} else {
		var err error
		ttl, err = parseCloneTTL(req.TTL)
		if err != nil {
			return workspace.Workspace{}, err
		}
	}
	ref := strings.TrimSpace(req.Ref)
	isSHA := githubSHAPattern.MatchString(ref)
	if ref != "" && !isSHA && !gitx.IsSafeRef(ref) {
		return workspace.Workspace{}, fmt.Errorf("%w: unsafe git ref %q", tools.ErrGitHubInvalid, ref)
	}

	if maxWS > 0 && preflightGC != nil && b.registry.CountActive() >= (maxWS*4)/5 {
		preflightGC(ctx)
	}

	b.cloneMu.Lock()
	defer b.cloneMu.Unlock()
	if maxWS > 0 && b.registry.CountActive() >= maxWS {
		return workspace.Workspace{}, fmt.Errorf("%w: active workspace limit (%d) reached; run sandbox_manage(action='cleanup') or increase max_workspaces", tools.ErrGitHubQuota, maxWS)
	}

	rawID := make([]byte, 6)
	if _, err := rand.Read(rawID); err != nil {
		return workspace.Workspace{}, err
	}
	wsID := "ws_" + hex.EncodeToString(rawID)
	wsBase := filepath.Join(b.dataDir, "workspaces")
	if abs, aErr := filepath.Abs(wsBase); aErr == nil {
		wsBase = abs
	}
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

	cloneURL := fmt.Sprintf("%s/%s/%s.git", normalizeHostURL(acc.Summary.Host), owner, repo)
	args := []string{"clone", "--depth", "50"}
	if ref != "" && !isSHA {
		args = append(args, "--branch", ref)
	}
	args = append(args, cloneURL, dstRoot)
	authEnv := gitAuthExtraEnv(acc.Summary.Host, acc.Token)
	authCfg := gitAuthConfigArgs()
	cloneOpts := gitx.Options{
		ConfigArgs:  authCfg,
		ExtraEnv:    authEnv,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}
	if filepath.IsAbs(wsBase) {
		cloneOpts.Dir = wsBase
	}
	if res, err := gitx.Run(ctx, cloneOpts, args...); err != nil {
		info := toolspec.ClassifyGitStderr(toolspec.DomainGitHub, res.Stderr)
		b.recordDepFailure(acc, info)
		return workspace.Workspace{}, &ClassifiedHostError{
			Err:     fmt.Errorf("%w: git clone %s failed: %w", tools.ErrGitHubAPI, fullName, err),
			Failure: info,
		}
	}
	if isSHA {
		if _, info, err := runReadOnlyGitWithRetry(ctx, toolspec.DomainGitHub, gitx.Options{
			Dir:         dstRoot,
			ConfigArgs:  authCfg,
			ExtraEnv:    authEnv,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "fetch", "--depth", "1", cloneURL, ref); err != nil {
			b.recordDepFailure(acc, info)
			return workspace.Workspace{}, &ClassifiedHostError{
				Err:     fmt.Errorf("%w: git fetch sha %s failed: %w", tools.ErrGitHubAPI, ref, err),
				Failure: info,
			}
		}
		if _, err := gitx.Run(ctx, gitx.Options{
			Dir:         dstRoot,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "checkout", "--detach", ref); err != nil {
			return workspace.Workspace{}, fmt.Errorf("%w: git checkout sha %s failed: %w", tools.ErrGitHubAPI, ref, err)
		}
	}
	branch := ""
	if !isSHA {
		branch = ref
		if brRes, bErr := gitx.Run(ctx, gitx.Options{
			Dir:         dstRoot,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "rev-parse", "--abbrev-ref", "HEAD"); bErr == nil {
			if trimmed := strings.TrimSpace(brRes.Stdout); trimmed != "" && trimmed != "HEAD" {
				branch = trimmed
			}
		}
	}
	baseSHA := ""
	if shaRes, sErr := gitx.Run(ctx, gitx.Options{
		Dir:         dstRoot,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, "rev-parse", "HEAD"); sErr == nil {
		baseSHA = strings.TrimSpace(shaRes.Stdout)
	}
	now := b.now()
	ws := workspace.Workspace{
		ID:         wsID,
		Repo:       fullName,
		Branch:     branch,
		BaseSHA:    baseSHA,
		RepoURL:    fmt.Sprintf("%s/%s/%s", normalizeHostURL(acc.Summary.Host), owner, repo),
		BoundKeyID: acc.Summary.ID,
		Root:       dstRoot,
		Mode:       mode,
		Kind:       kind,
		Purpose:    workspace.SanitizePurpose(req.Purpose),
		Immutable:  req.Immutable || kind == workspace.KindBaseline,
		SyncedAt:   now,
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
	return b.resolveAccountForWorkspace(ws, repoURL, keyID)
}

func (b *localGitHubBridge) resolveAccountForWorkspace(ws workspace.Workspace, repoURL, keyID string) (workspace.Workspace, gitAccountRecord, string, string, string, error) {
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

func (b *localGitHubBridge) fetchDefaultBranch(ctx context.Context, acc gitAccountRecord, owner, repo string) string {
	var meta struct {
		DefaultBranch string `json:"default_branch"`
	}
	if _, err := b.doAPI(ctx, acc, http.MethodGet, fmt.Sprintf("/repos/%s/%s", url.PathEscape(owner), url.PathEscape(repo)), nil, &meta); err == nil {
		return strings.TrimSpace(meta.DefaultBranch)
	}
	return ""
}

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
	if out.Merged && ws.ID != "" && ws.PRNumber == prNum && b.registry != nil {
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
		cleanedWorkspaces = b.onPRMerged(ctx, ws.ID, owner+"/"+repo, headBranch, prNum)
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

func (b *localGitHubBridge) Rebase(ctx context.Context, req tools.GitHubRebaseRequest) (tools.GitHubRebaseResult, error) {
	if b.registry == nil {
		return tools.GitHubRebaseResult{}, tools.ErrGitHubUnavailable
	}
	unlock := b.registry.Lock(req.WorkspaceID)
	defer unlock()

	ws, err := b.registry.Get(req.WorkspaceID)
	if err != nil {
		return tools.GitHubRebaseResult{}, err
	}
	if ws.Immutable {
		return tools.GitHubRebaseResult{}, tools.ErrGitHubBaselineImmutable
	}
	if !ws.Mode.Allows(workspace.ModeWrite) {
		return tools.GitHubRebaseResult{}, fmt.Errorf("%w: workspace mode %q does not allow rebase", tools.ErrGitHubForbidden, ws.Mode)
	}
	res := tools.GitHubRebaseResult{
		WorkspaceID: ws.ID,
		Action:      req.Action,
		Onto:        req.Onto,
		Workspace:   ws,
	}
	switch req.Action {
	case "abort":
		if _, err := gitx.Run(ctx, gitx.Options{
			Dir:         ws.Root,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "rebase", "--abort"); err != nil {
			return res, fmt.Errorf("%w: git rebase --abort: %w", tools.ErrGitHubAPI, err)
		}
		res.Status = "aborted"
		return res, nil
	case "continue":
		conflictFiles, unresolvedFiles, scanErr := detectRebaseConflicts(ctx, ws.Root)
		if scanErr != nil {
			res.Status = "conflict"
			res.ConflictFiles = conflictFiles
			res.UnresolvedFiles = unresolvedFiles
			return res, fmt.Errorf("%w: %w", tools.ErrGitHubConflictUnresolved, scanErr)
		}
		if len(unresolvedFiles) > 0 {
			res.Status = "conflict"
			res.ConflictFiles = conflictFiles
			res.UnresolvedFiles = unresolvedFiles
			return res, fmt.Errorf("%w: conflict markers remain in %s", tools.ErrGitHubConflictUnresolved, strings.Join(unresolvedFiles, ", "))
		}
		if len(conflictFiles) > 0 {
			addArgs := make([]string, 0, len(conflictFiles)+3)
			addArgs = append(addArgs, "add", "-A", "--")
			addArgs = append(addArgs, conflictFiles...)
			if _, err := gitx.Run(ctx, gitx.Options{
				Dir:         ws.Root,
				StdoutLimit: gitOutputLimitBytes,
				StderrLimit: gitOutputLimitBytes,
			}, addArgs...); err != nil {
				res.Status = "error"
				return res, fmt.Errorf("%w: git add resolved conflicts: %w", tools.ErrGitHubAPI, err)
			}
		}
		if _, err := gitx.Run(ctx, gitx.Options{
			Dir:         ws.Root,
			ExtraEnv:    []string{"GIT_EDITOR=true"},
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "rebase", "--continue"); err != nil {
			conflictFiles, unresolvedFiles, _ = detectRebaseConflicts(ctx, ws.Root)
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
		if workspace.GitSubpathExists(ctx, ws.Root, "rebase-merge") || workspace.GitSubpathExists(ctx, ws.Root, "rebase-apply") {
			return res, fmt.Errorf("%w: rebase already in progress in %s", tools.ErrGitHubRebaseInProgress, ws.ID)
		}
		onto := strings.TrimSpace(req.Onto)
		if onto == "" {
			onto = "main"
		}
		if !gitx.IsSafeRef(onto) {
			return res, fmt.Errorf("%w: unsafe onto ref %q", tools.ErrGitHubInvalid, onto)
		}
		targetOnto := onto
		if req.Fetch != nil && *req.Fetch {
			_, acc, owner, repo, host, fErr := b.resolveAccountForWorkspace(ws, "", req.KeyID)
			if fErr != nil {
				return res, fErr
			}
			fetchURL := fmt.Sprintf("%s/%s/%s.git", host, owner, repo)
			if _, info, fErr := runReadOnlyGitWithRetry(ctx, toolspec.DomainGitHub, gitx.Options{
				Dir:         ws.Root,
				ConfigArgs:  gitAuthConfigArgs(),
				ExtraEnv:    gitAuthExtraEnv(host, acc.Token),
				StdoutLimit: gitOutputLimitBytes,
				StderrLimit: gitOutputLimitBytes,
			}, "fetch", fetchURL, onto); fErr != nil {
				b.recordDepFailure(acc, info)
				return res, &ClassifiedHostError{
					Err:     fmt.Errorf("%w: git fetch before rebase failed: %w", tools.ErrGitHubAPI, fErr),
					Failure: info,
				}
			}
			targetOnto = "FETCH_HEAD"
		}
		if _, err := gitx.Run(ctx, gitx.Options{
			Dir:         ws.Root,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "rebase", targetOnto); err != nil {
			conflictFiles, unresolvedFiles, scanErr := detectRebaseConflicts(ctx, ws.Root)
			res.ConflictFiles = conflictFiles
			res.UnresolvedFiles = unresolvedFiles
			if scanErr != nil || len(conflictFiles) > 0 || len(unresolvedFiles) > 0 {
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

func detectRebaseConflicts(ctx context.Context, wsRoot string) ([]string, []string, error) {
	stRes, err := gitx.Run(ctx, gitx.Options{
		Dir:         wsRoot,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, "status", "--porcelain=v1", "-z")
	if err != nil {
		return nil, nil, fmt.Errorf("git status: %w", err)
	}
	recs, truncated := workspace.ParseUnmergedStatusEntries(stRes.Stdout)
	conflictFiles := make([]string, 0, len(recs))
	var unresolvedFiles []string
	var scanIssues []string
	for _, rec := range recs {
		conflictFiles = append(conflictFiles, rec.Path)
		rep, scanErr := workspace.ScanFileConflictMarkersFull(wsRoot, rec.Path)
		if scanErr != nil {
			unresolvedFiles = append(unresolvedFiles, rec.Path)
			scanIssues = append(scanIssues, rec.Path+": "+scanErr.Error())
			continue
		}
		if rep.ScanTruncated || rep.MarkerCount > 0 {
			unresolvedFiles = append(unresolvedFiles, rec.Path)
			if rep.ScanTruncated {
				scanIssues = append(scanIssues, rec.Path+": scan truncated")
			}
		}
	}
	if stRes.Truncated || truncated {
		return conflictFiles, unresolvedFiles, errors.New("git status conflict listing truncated")
	}
	if len(scanIssues) > 0 {
		return conflictFiles, unresolvedFiles, errors.New(strings.Join(scanIssues, "; "))
	}
	return conflictFiles, unresolvedFiles, nil
}

func (b *localGitHubBridge) fetchBaseline(ctx context.Context, wsID, ref, keyID string, ttl time.Duration) (prevSHA, newSHA string, updated workspace.Workspace, err error) {
	if b.registry == nil {
		return "", "", workspace.Workspace{}, tools.ErrGitHubUnavailable
	}
	ref = strings.TrimSpace(ref)
	if ref != "" && !gitx.IsSafeRef(ref) {
		return "", "", workspace.Workspace{}, fmt.Errorf("%w: unsafe git ref %q", tools.ErrGitHubInvalid, ref)
	}

	unlock := b.registry.Lock(wsID)
	defer unlock()

	ws, acc, owner, repo, host, err := b.resolveWorkspaceAndAccount(wsID, "", keyID)
	if err != nil {
		return "", "", workspace.Workspace{}, err
	}
	if stRes, sErr := gitx.Run(ctx, gitx.Options{
		Dir:         ws.Root,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, "status", "--porcelain=v1", "-z"); sErr == nil && strings.TrimSpace(stRes.Stdout) != "" {
		return ws.BaseSHA, "", ws, fmt.Errorf("%w: baseline workspace %q has uncommitted changes", tools.ErrGitHubAPI, ws.ID)
	}
	if prevRes, pErr := gitx.Run(ctx, gitx.Options{
		Dir:         ws.Root,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, "rev-parse", "HEAD"); pErr == nil {
		prevSHA = strings.TrimSpace(prevRes.Stdout)
	} else {
		prevSHA = ws.BaseSHA
	}

	fetchURL := fmt.Sprintf("%s/%s/%s.git", host, owner, repo)
	authEnv := gitAuthExtraEnv(host, acc.Token)
	authCfg := gitAuthConfigArgs()

	targetRef := ref
	if targetRef == "" && ws.Branch != "" && ws.Branch != "HEAD" && gitx.IsSafeRef(ws.Branch) {
		targetRef = ws.Branch
	}
	if targetRef == "" {
		if symRes, _, lErr := runReadOnlyGitWithRetry(ctx, toolspec.DomainGitHub, gitx.Options{
			Dir:         ws.Root,
			ConfigArgs:  authCfg,
			ExtraEnv:    authEnv,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "ls-remote", "--symref", fetchURL, "HEAD"); lErr == nil {
			for _, line := range strings.Split(symRes.Stdout, "\n") {
				if strings.HasPrefix(line, "ref: refs/heads/") {
					parts := strings.Fields(strings.TrimPrefix(line, "ref: refs/heads/"))
					if len(parts) > 0 && gitx.IsSafeBranchName(parts[0]) {
						targetRef = parts[0]
						break
					}
				}
			}
		}
	}

	fetchArgs := []string{"fetch", "--depth", "50", fetchURL}
	if targetRef != "" {
		if gitx.IsSafeBranchName(targetRef) {
			fetchArgs = append(fetchArgs, "+refs/heads/"+targetRef+":refs/remotes/origin/"+targetRef)
		} else {
			fetchArgs = append(fetchArgs, targetRef)
		}
	} else {
		fetchArgs = append(fetchArgs, "HEAD")
	}
	if _, info, err := runReadOnlyGitWithRetry(ctx, toolspec.DomainGitHub, gitx.Options{
		Dir:         ws.Root,
		ConfigArgs:  authCfg,
		ExtraEnv:    authEnv,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, fetchArgs...); err != nil {
		b.recordDepFailure(acc, info)
		return prevSHA, "", ws, &ClassifiedHostError{
			Err:     fmt.Errorf("%w: git fetch failed: %w", tools.ErrGitHubAPI, err),
			Failure: info,
		}
	}
	b.recordDepSuccess(acc)
	revExpr := "FETCH_HEAD"
	if targetRef != "" && gitx.IsSafeBranchName(targetRef) {
		revExpr = "refs/remotes/origin/" + targetRef
	}
	shaRes, err := gitx.Run(ctx, gitx.Options{
		Dir:         ws.Root,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, "rev-parse", revExpr)
	if err != nil {
		return prevSHA, "", ws, fmt.Errorf("%w: git rev-parse %s failed: %w", tools.ErrGitHubAPI, revExpr, err)
	}
	newSHA = strings.TrimSpace(shaRes.Stdout)
	if newSHA != prevSHA {
		if _, err := gitx.Run(ctx, gitx.Options{
			Dir:         ws.Root,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "checkout", "--detach", newSHA); err != nil {
			return prevSHA, "", ws, fmt.Errorf("%w: git checkout --detach failed: %w", tools.ErrGitHubAPI, err)
		}
	}
	now := b.now()
	latest, gErr := b.registry.Get(ws.ID)
	if gErr != nil {
		return prevSHA, newSHA, ws, gErr
	}
	latest.BaseSHA = newSHA
	if targetRef != "" {
		latest.Branch = targetRef
	}
	latest.SyncedAt = now
	latest.LastUsedAt = now
	if newSHA != prevSHA {
		latest.SyncGeneration++
	}
	if ttl > 0 {
		latest.ExpiresAt = now.Add(ttl)
	}
	if err := b.registry.Register(latest); err != nil {
		return prevSHA, newSHA, latest, err
	}
	return prevSHA, newSHA, latest, nil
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
