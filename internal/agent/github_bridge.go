package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path"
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
	registry          *workspace.Registry
	store             *GitHostStore
	deps              *DependencyTracker
	safeClient        *http.Client
	loopClient        *http.Client
	onPRMerged        func(ctx context.Context, workspaceID, repo, branch string, prNumber int, cleanupWorktree *bool) []string
	preflightGC       func(ctx context.Context)
	now               func() time.Time
	dataDir           string
	sharedMirrorRoots []string
	maxWorkspaces     int
	defaultTTL        time.Duration
	limitMu           sync.RWMutex
	cloneMu           sync.Mutex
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

func (b *localGitHubBridge) SetSharedMirrorRoots(roots []string) {
	if b == nil {
		return
	}
	b.limitMu.Lock()
	b.sharedMirrorRoots = cloneStringSlice(roots)
	b.limitMu.Unlock()
}

func (b *localGitHubBridge) sharedMirrorRootsSnapshot() []string {
	if b == nil {
		return nil
	}
	b.limitMu.RLock()
	out := cloneStringSlice(b.sharedMirrorRoots)
	b.limitMu.RUnlock()
	return out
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

const lowRateLimitWarnThreshold = 5

func parseOptionalRateLimitRemaining(raw string) *int {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return nil
	}
	return &n
}

func (b *localGitHubBridge) recordDepFailure(acc gitAccountRecord, f toolspec.FailureInfo) {
	if !f.IsDependencyOutage() {
		return
	}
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
	b.recordDepSuccessWithRateLimit(acc, nil)
}

func (b *localGitHubBridge) recordDepSuccessWithRateLimit(acc gitAccountRecord, remain *int) {
	if b.deps != nil {
		b.deps.RecordSuccessWithRateLimit(toolspec.DomainGitHub, remain)
		if acc.Summary.ID != "" {
			b.deps.RecordSuccessWithRateLimit(toolspec.DomainGitHub+":"+acc.Summary.ID, remain)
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
		if info.IsDependencyOutage() {
			b.recordDepFailure(acc, info)
		}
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
	rem := parseOptionalRateLimitRemaining(resp.Header.Get("X-RateLimit-Remaining"))
	if rem != nil && *rem <= lowRateLimitWarnThreshold {
		slog.Warn("github api rate limit running low",
			"account_id", acc.Summary.ID,
			"host", acc.Summary.Host,
			"path", apiPath,
			"rate_limit_remaining", *rem,
		)
	}
	b.recordDepSuccessWithRateLimit(acc, rem)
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
