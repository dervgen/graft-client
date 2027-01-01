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
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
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
	gitlabGitStdoutLimit = 64 << 10
	gitlabGitStderrLimit = 16 << 10
)

var _ tools.GitHubBridge = (*localGitLabBridge)(nil)

// localGitLabBridge implements repository discovery, cloning, Merge Requests, Issues,
// notes, and host-side rebases against GitLab REST API v4 using GitHostStore credentials.
type localGitLabBridge struct {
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

func newLocalGitLabBridge(dataDir string, reg *workspace.Registry, store *GitHostStore) *localGitLabBridge {
	return &localGitLabBridge{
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

func (b *localGitLabBridge) SetLimits(maxWorkspaces int, defaultTTL time.Duration) {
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

func (b *localGitLabBridge) SetPreflightGC(fn func(ctx context.Context)) {
	if b == nil {
		return
	}
	b.limitMu.Lock()
	b.preflightGC = fn
	b.limitMu.Unlock()
}

func (b *localGitLabBridge) SetSharedMirrorRoots(roots []string) {
	if b == nil {
		return
	}
	b.limitMu.Lock()
	b.sharedMirrorRoots = cloneStringSlice(roots)
	b.limitMu.Unlock()
}

func (b *localGitLabBridge) sharedMirrorRootsSnapshot() []string {
	if b == nil {
		return nil
	}
	b.limitMu.RLock()
	out := cloneStringSlice(b.sharedMirrorRoots)
	b.limitMu.RUnlock()
	return out
}

func (b *localGitLabBridge) limitsSnapshot() (int, time.Duration, func(ctx context.Context)) {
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

// CheckPRMerged queries GitLab for whether the MR linked to ws has been merged.
func (b *localGitLabBridge) CheckPRMerged(ctx context.Context, ws workspace.Workspace) (bool, error) {
	if b == nil || ws.PRNumber <= 0 {
		return false, nil
	}
	_, acc, nsPath, err := b.resolveWorkspaceAndAccount(ws.ID, ws.RepoURL, ws.BoundKeyID)
	if err != nil {
		return false, err
	}
	var mr struct {
		State string `json:"state"`
	}
	if _, err := b.doAPI(ctx, acc, http.MethodGet,
		fmt.Sprintf("/projects/%s/merge_requests/%d", url.PathEscape(nsPath), ws.PRNumber),
		nil, &mr); err != nil {
		return false, err
	}
	return strings.EqualFold(mr.State, "merged"), nil
}

func redactGitLabToken(s, token string) string {
	if s == "" || token == "" {
		return s
	}
	out := strings.ReplaceAll(s, token, "[REDACTED]")
	basic := base64.StdEncoding.EncodeToString([]byte("oauth2:" + token))
	if basic != "" {
		out = strings.ReplaceAll(out, basic, "[REDACTED]")
	}
	return out
}

func matchGitLabAllowlist(allowlist []string, fullName string) bool {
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
		if strings.HasSuffix(p, "/**") {
			prefix := strings.TrimSuffix(p, "**")
			if strings.HasPrefix(target, prefix) {
				return true
			}
			continue
		}
		if strings.HasSuffix(p, "/*") {
			prefix := strings.TrimSuffix(p, "*")
			if strings.HasPrefix(target, prefix) {
				return true
			}
			continue
		}
		if matched, err := path.Match(p, target); err == nil && matched {
			return true
		}
	}
	return false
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
		trimmed := strings.TrimSuffix(strings.Trim(s, "/"), ".git")
		parts := strings.Split(trimmed, "/")
		if len(parts) < 2 {
			return "", "", fmt.Errorf("%w: invalid gitlab project path %q", tools.ErrGitHubInvalid, raw)
		}
		// Treat bare "<host>/<group>/<repo>" (when first segment looks like a domain/host:port)
		// as self-hosted HTTPS instead of silently rewriting to gitlab.com.
		if strings.Contains(parts[0], ".") || strings.Contains(parts[0], ":") {
			if len(parts) < 3 {
				return "", "", fmt.Errorf("%w: invalid self-hosted gitlab repo %q", tools.ErrGitHubInvalid, raw)
			}
			s = "https://" + s
		} else {
			for _, seg := range parts {
				if !isValidGitHubSegment(seg) {
					return "", "", fmt.Errorf("%w: invalid path segment %q in %q", tools.ErrGitHubInvalid, seg, raw)
				}
			}
			return "https://gitlab.com", trimmed, nil
		}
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

func (b *localGitLabBridge) recordDepFailure(acc gitAccountRecord, f toolspec.FailureInfo) {
	if !f.IsDependencyOutage() {
		return
	}
	if b.deps != nil {
		b.deps.RecordFailure(toolspec.DomainGitLab, f)
		if acc.Summary.ID != "" {
			b.deps.RecordFailure(toolspec.DomainGitLab+":"+acc.Summary.ID, f)
		}
	}
	if b.store != nil && acc.Summary.ID != "" && f.ErrorClass != toolspec.ErrClassNotFound {
		b.store.RecordHostStatus(acc.Summary.ID, "error", FormatClassifiedHint(toolspec.DomainGitLab, f))
	}
}

func (b *localGitLabBridge) recordDepSuccessWithRateLimit(acc gitAccountRecord, remain *int) {
	if b.deps != nil {
		b.deps.RecordSuccessWithRateLimit(toolspec.DomainGitLab, remain)
		if acc.Summary.ID != "" {
			b.deps.RecordSuccessWithRateLimit(toolspec.DomainGitLab+":"+acc.Summary.ID, remain)
		}
	}
	if b.store != nil && acc.Summary.ID != "" {
		b.store.RecordHostStatus(acc.Summary.ID, "verified", "")
	}
}

//nolint:unparam // keeps symmetric (status, error) signature with localGitHubBridge.doAPI
func (b *localGitLabBridge) doAPI(ctx context.Context, acc gitAccountRecord, method, apiPath string, body, out any) (int, error) {
	if b.deps != nil && acc.Summary.ID != "" {
		if limited, rem := b.deps.IsRateLimited(toolspec.DomainGitLab + ":" + acc.Summary.ID); limited {
			info := toolspec.FailureInfo{
				Domain:       toolspec.DomainGitLab,
				ErrorClass:   toolspec.ErrClassRateLimited,
				HTTPStatus:   http.StatusTooManyRequests,
				Retryable:    true,
				RetryAfterMS: rem.Milliseconds(),
				Hint:         fmt.Sprintf("GitLab API rate limit cooldown active for %s", rem.Round(time.Second)),
			}
			return http.StatusTooManyRequests, &ClassifiedHostError{
				Err:     fmt.Errorf("%w: gitlab %s cooldown active (%s remaining)", tools.ErrGitHubAPI, apiPath, rem.Round(time.Second)),
				Failure: info,
			}
		}
	}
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
		info := toolspec.ClassifyTransportError(toolspec.DomainGitLab, err)
		b.recordDepFailure(acc, info)
		return 0, &ClassifiedHostError{
			Err:     fmt.Errorf("%w: gitlab %s %s: %s", tools.ErrGitHubAPI, method, apiPath, redactGitLabToken(err.Error(), acc.Token)),
			Failure: info,
		}
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubRespBytes))
	if err != nil {
		info := toolspec.ClassifyTransportError(toolspec.DomainGitLab, err)
		b.recordDepFailure(acc, info)
		return resp.StatusCode, &ClassifiedHostError{
			Err:     fmt.Errorf("%w: gitlab read %s: %s", tools.ErrGitHubAPI, apiPath, redactGitLabToken(err.Error(), acc.Token)),
			Failure: info,
		}
	}
	switch resp.StatusCode {
	case http.StatusNotFound:
		return resp.StatusCode, fmt.Errorf("%w: gitlab %s returned 404", tools.ErrGitHubNotFound, apiPath)
	case http.StatusUnauthorized:
		info := toolspec.ClassifyHTTPFailure(toolspec.DomainGitLab, resp.StatusCode, resp.Header.Get("RateLimit-Remaining"), resp.Header.Get("Retry-After"), resp.Header.Get("RateLimit-Reset"), string(raw), b.now())
		b.recordDepFailure(acc, info)
		return resp.StatusCode, &ClassifiedHostError{
			Err:     fmt.Errorf("%w: gitlab %s returned HTTP 401", tools.ErrGitHubAPI, apiPath),
			Failure: info,
		}
	case http.StatusForbidden:
		info := toolspec.ClassifyHTTPFailure(toolspec.DomainGitLab, resp.StatusCode, resp.Header.Get("RateLimit-Remaining"), resp.Header.Get("Retry-After"), resp.Header.Get("RateLimit-Reset"), string(raw), b.now())
		b.recordDepFailure(acc, info)
		return resp.StatusCode, &ClassifiedHostError{
			Err:     fmt.Errorf("%w: gitlab %s returned HTTP 403 (%s)", tools.ErrGitHubForbidden, apiPath, info.ErrorClass),
			Failure: info,
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		info := toolspec.ClassifyHTTPFailure(toolspec.DomainGitLab, resp.StatusCode, resp.Header.Get("RateLimit-Remaining"), resp.Header.Get("Retry-After"), resp.Header.Get("RateLimit-Reset"), string(raw), b.now())
		if info.IsDependencyOutage() {
			b.recordDepFailure(acc, info)
		}
		return resp.StatusCode, &ClassifiedHostError{
			Err:     fmt.Errorf("%w: gitlab %s returned HTTP %d: %s", tools.ErrGitHubAPI, apiPath, resp.StatusCode, redactGitLabToken(truncateSnippet(raw, maxGitHubErrBytes), acc.Token)),
			Failure: info,
		}
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%w: gitlab decode %s: %w", tools.ErrGitHubAPI, apiPath, err)
		}
	}
	rem := parseOptionalRateLimitRemaining(resp.Header.Get("RateLimit-Remaining"))
	if rem != nil && *rem <= lowRateLimitWarnThreshold {
		slog.Warn("gitlab api rate limit running low",
			"account_id", acc.Summary.ID,
			"host", acc.Summary.Host,
			"path", apiPath,
			"rate_limit_remaining", *rem,
		)
	}
	b.recordDepSuccessWithRateLimit(acc, rem)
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
	orgFilter := strings.ToLower(strings.TrimSpace(req.Org))
	out := make([]tools.GitHubRepoSummary, 0, limit)
	for page := 1; page <= 5 && len(out) < limit; page++ {
		q := url.Values{}
		q.Set("membership", "true")
		q.Set("simple", "true")
		q.Set("per_page", "100")
		q.Set("page", strconv.Itoa(page))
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
		for _, p := range projects {
			if !matchGitLabAllowlist(acc.Summary.RepoAllowlist, p.PathWithNamespace) {
				continue
			}
			ns, _, _ := strings.Cut(p.PathWithNamespace, "/")
			if orgFilter != "" && !strings.EqualFold(ns, orgFilter) && !strings.HasPrefix(strings.ToLower(p.PathWithNamespace), orgFilter+"/") {
				continue
			}
			out = append(out, tools.GitHubRepoSummary{
				Host:          normalizeHostURL(acc.Summary.Host),
				FullName:      p.PathWithNamespace,
				Owner:         ns,
				Name:          p.Path,
				DefaultBranch: p.DefaultBranch,
				Description:   p.Description,
				Private:       p.Visibility != "public",
				Archived:      p.Archived,
			})
			if len(out) >= limit {
				break
			}
		}
		if len(projects) < 100 {
			break
		}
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
	if !matchGitLabAllowlist(acc.Summary.RepoAllowlist, nsPath) {
		return workspace.Workspace{}, fmt.Errorf("%w: project %q not permitted by account allowlist", tools.ErrGitHubForbidden, nsPath)
	}
	mode := workspace.ModeRead
	if strings.TrimSpace(req.Mode) != "" {
		parsedMode, mErr := workspace.ParseMode(req.Mode)
		if mErr != nil {
			return workspace.Workspace{}, fmt.Errorf("%w: invalid mode %q", tools.ErrGitHubInvalid, req.Mode)
		}
		mode = parsedMode
	}
	if req.CallerMaxMode.Valid() && !req.CallerMaxMode.Allows(mode) {
		return workspace.Workspace{}, fmt.Errorf("%w: requested mode %q exceeds caller ceiling %q", tools.ErrGitHubForbidden, mode, req.CallerMaxMode)
	}
	maxWS, defaultTTL, preflightGC := b.limitsSnapshot()
	ttl := defaultTTL
	if rawTTL := strings.TrimSpace(req.TTL); rawTTL != "" {
		d, pErr := time.ParseDuration(rawTTL)
		if pErr != nil || d <= 0 || d > maxCloneTTL {
			return workspace.Workspace{}, fmt.Errorf("%w: invalid ttl %q", tools.ErrGitHubInvalid, rawTTL)
		}
		ttl = d
	}

	if maxWS > 0 && preflightGC != nil && b.registry.CountActive() >= (maxWS*4)/5 {
		preflightGC(ctx)
	}

	b.cloneMu.Lock()
	defer b.cloneMu.Unlock()

	kind := workspace.KindSession
	if strings.EqualFold(strings.TrimSpace(req.Kind), string(workspace.KindBaseline)) {
		kind = workspace.KindBaseline
	}
	normHost := normalizeHostURL(acc.Summary.Host)
	repoURL := normHost + "/" + nsPath
	ref := strings.TrimSpace(req.Ref)
	if kind == workspace.KindBaseline && (ref == "" || !githubSHAPattern.MatchString(ref)) {
		if existing, ok := findReusableBaseline(b.registry, repoURL, repoURL, ref); ok {
			now := b.now()
			if !existing.Mode.Allows(mode) {
				existing.Mode = mode
			}
			existing.Immutable = existing.Immutable || req.Immutable || kind == workspace.KindBaseline
			existing.LastUsedAt = now
			if exp := now.Add(ttl); exp.After(existing.ExpiresAt) {
				existing.ExpiresAt = exp
			}
			if existing.Purpose == "" && strings.TrimSpace(req.Purpose) != "" {
				existing.Purpose = workspace.SanitizePurpose(req.Purpose)
			}
			if err := b.registry.Register(existing); err != nil {
				return workspace.Workspace{}, err
			}
			return existing, nil
		}
	}

	if maxWS > 0 && b.registry.CountActive() >= maxWS {
		return workspace.Workspace{}, fmt.Errorf("%w: active workspace limit (%d) reached; run sandbox_manage(action='cleanup') or increase max_workspaces", tools.ErrGitHubQuota, maxWS)
	}
	var idBytes [6]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return workspace.Workspace{}, err
	}
	wsID := "gl_" + hex.EncodeToString(idBytes[:])
	wsBase := filepath.Join(b.dataDir, "workspaces")
	if abs, aErr := filepath.Abs(wsBase); aErr == nil {
		wsBase = abs
	}
	if err := os.MkdirAll(wsBase, 0o700); err != nil {
		return workspace.Workspace{}, err
	}
	dst := filepath.Join(wsBase, wsID)
	registered := false
	defer func() {
		if !registered {
			_ = os.RemoveAll(dst)
		}
	}()

	cloneURL := normHost + "/" + nsPath + ".git"
	args := []string{"clone", "--depth", "1"}
	if refMirror, ok := ResolveSharedBareMirrorForPath(b.sharedMirrorRootsSnapshot(), nsPath); ok {
		args = append(args, "--reference-if-able", refMirror)
	}
	if ref != "" {
		if !workspace.IsSafeGitRef(ref) {
			return workspace.Workspace{}, fmt.Errorf("%w: invalid ref %q", tools.ErrGitHubInvalid, ref)
		}
		args = append(args, "--branch", ref)
	}
	args = append(args, cloneURL, dst)
	cloneOpts := gitx.Options{
		ConfigArgs:  []string{"-c", "http.followRedirects=false"},
		ExtraEnv:    gitlabAuthExtraEnv(normHost, acc.Token),
		StdoutLimit: gitlabGitStdoutLimit,
		StderrLimit: gitlabGitStderrLimit,
	}
	if filepath.IsAbs(wsBase) {
		cloneOpts.Dir = wsBase
	}
	if res, gErr := gitx.Run(ctx, cloneOpts, args...); gErr != nil {
		info := toolspec.ClassifyGitStderr(toolspec.DomainGitLab, res.Stderr)
		b.recordDepFailure(acc, info)
		return workspace.Workspace{}, &ClassifiedHostError{
			Err:     fmt.Errorf("%w: git clone failed: %s", tools.ErrGitHubAPI, redactGitLabToken(truncateSnippet([]byte(res.Stderr), maxGitHubErrBytes), acc.Token)),
			Failure: info,
		}
	}
	shaRes, _ := gitx.Run(ctx, gitx.Options{Dir: dst, StdoutLimit: 4096, StderrLimit: 4096}, "rev-parse", "HEAD")
	brRes, _ := gitx.Run(ctx, gitx.Options{Dir: dst, StdoutLimit: 4096, StderrLimit: 4096}, "rev-parse", "--abbrev-ref", "HEAD")
	now := b.now()
	ws := workspace.Workspace{
		ID:         wsID,
		Repo:       repoURL,
		RepoURL:    repoURL,
		BoundKeyID: acc.Summary.ID,
		Root:       dst,
		Branch:     strings.TrimSpace(brRes.Stdout),
		BaseSHA:    strings.TrimSpace(shaRes.Stdout),
		Mode:       mode,
		Kind:       kind,
		Immutable:  req.Immutable || kind == workspace.KindBaseline,
		Purpose:    workspace.SanitizePurpose(req.Purpose),
		CreatedAt:  now,
		SyncedAt:   now,
		LastUsedAt: now,
		ExpiresAt:  now.Add(ttl),
	}
	if err := b.registry.Register(ws); err != nil {
		return workspace.Workspace{}, err
	}
	registered = true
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
		if strings.TrimSpace(ws.Branch) == "" {
			return nil, ws, fmt.Errorf("%w: pull_number is required when workspace has no branch", tools.ErrGitHubInvalid)
		}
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
		Title        string `json:"title"`
		Description  string `json:"description"`
		State        string `json:"state"`
		WebURL       string `json:"web_url"`
		SourceBranch string `json:"source_branch"`
		TargetBranch string `json:"target_branch"`
		SHA          string `json:"sha"`
		MergeStatus  string `json:"merge_status"`
		IID          int    `json:"iid"`
		Draft        bool   `json:"draft"`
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
			Body   string `json:"body"`
			Author struct {
				Username string `json:"username"`
			} `json:"author"`
			CreatedAt string `json:"created_at"`
			ID        int64  `json:"id"`
			System    bool   `json:"system"`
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

// SubmitPR pushes a feature branch to the pinned GitLab repository URL and opens or reuses a Merge Request.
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
	if branch == "" || !gitx.IsSafeBranchName(branch) {
		return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: invalid branch %q", tools.ErrGitHubInvalid, branch)
	}
	encProj := url.PathEscape(nsPath)
	defaultBranch := "main"
	var projInfo struct {
		DefaultBranch string `json:"default_branch"`
	}
	if _, pErr := b.doAPI(ctx, acc, http.MethodGet, "/projects/"+encProj, nil, &projInfo); pErr == nil && strings.TrimSpace(projInfo.DefaultBranch) != "" {
		defaultBranch = strings.TrimSpace(projInfo.DefaultBranch)
	}
	if strings.EqualFold(branch, "main") || strings.EqualFold(branch, "master") || strings.EqualFold(branch, defaultBranch) {
		return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: refusing to push protected branch %q", tools.ErrGitHubProtectedBranch, branch)
	}
	normHost := normalizeHostURL(acc.Summary.Host)
	pushURL := normHost + "/" + nsPath + ".git"
	pushArgs := []string{"push"}
	if req.Force {
		pushArgs = append(pushArgs, "--force-with-lease")
	}
	pushArgs = append(pushArgs, pushURL, "HEAD:refs/heads/"+branch)
	if res, gErr := gitx.Run(ctx, gitx.Options{
		Dir:         ws.Root,
		ConfigArgs:  []string{"-c", "http.followRedirects=false"},
		ExtraEnv:    gitlabAuthExtraEnv(normHost, acc.Token),
		StdoutLimit: gitlabGitStdoutLimit,
		StderrLimit: gitlabGitStderrLimit,
	}, pushArgs...); gErr != nil {
		return tools.GitHubSubmitPRResult{}, fmt.Errorf("%w: git push failed: %s", tools.ErrGitHubAPI, redactGitLabToken(truncateSnippet([]byte(res.Stderr), maxGitHubErrBytes), acc.Token))
	}
	shaRes, _ := gitx.Run(ctx, gitx.Options{Dir: ws.Root, StdoutLimit: 4096, StderrLimit: 4096}, "rev-parse", "HEAD")
	headSHA := strings.TrimSpace(shaRes.Stdout)
	base := strings.TrimSpace(req.Base)
	if base == "" {
		base = defaultBranch
	}
	// Reuse existing open MR for the same source/target branch when present.
	q := url.Values{"source_branch": {branch}, "target_branch": {base}, "state": {"opened"}, "per_page": {"1"}}
	var existing []struct {
		Title        string `json:"title"`
		Description  string `json:"description"`
		State        string `json:"state"`
		WebURL       string `json:"web_url"`
		SourceBranch string `json:"source_branch"`
		TargetBranch string `json:"target_branch"`
		SHA          string `json:"sha"`
		IID          int    `json:"iid"`
		Draft        bool   `json:"draft"`
	}
	if _, eErr := b.doAPI(ctx, acc, http.MethodGet, "/projects/"+encProj+"/merge_requests?"+q.Encode(), nil, &existing); eErr == nil && len(existing) > 0 {
		mr := existing[0]
		return tools.GitHubSubmitPRResult{
			Pushed:  true,
			Branch:  branch,
			HeadSHA: headSHA,
			PR: tools.GitHubPRInfo{
				Number: mr.IID, Title: mr.Title, Body: mr.Description,
				State: mr.State, HTMLURL: mr.WebURL,
				HeadBranch: mr.SourceBranch, BaseBranch: mr.TargetBranch,
				HeadSHA: mr.SHA, Draft: mr.Draft,
			},
			Workspace: ws,
		}, nil
	}
	title := strings.TrimSpace(req.Title)
	if req.Draft && !strings.HasPrefix(title, "Draft:") {
		title = "Draft: " + title
	}
	var created struct {
		Title        string `json:"title"`
		Description  string `json:"description"`
		State        string `json:"state"`
		WebURL       string `json:"web_url"`
		SourceBranch string `json:"source_branch"`
		TargetBranch string `json:"target_branch"`
		SHA          string `json:"sha"`
		IID          int    `json:"iid"`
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
	if req.PullNumber <= 0 {
		return tools.GitHubMergePRResult{}, fmt.Errorf("%w: pull_number must be > 0", tools.ErrGitHubInvalid)
	}
	if strings.TrimSpace(req.SHA) == "" {
		return tools.GitHubMergePRResult{}, fmt.Errorf("%w: sha is required for optimistic merge locking", tools.ErrGitHubInvalid)
	}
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
	isMerged := strings.EqualFold(merged.State, "merged")
	sameRepoAsWS := ws.ID != "" && (strings.TrimSpace(req.RepoURL) == "" ||
		normalizeSandboxRepoKey(ws.Repo) == normalizeSandboxRepoKey(nsPath) ||
		normalizeSandboxRepoKey(ws.RepoURL) == normalizeSandboxRepoKey(nsPath))
	if isMerged && sameRepoAsWS && (ws.PRNumber == 0 || ws.PRNumber == req.PullNumber) && b.registry != nil {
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
	if isMerged && b.onPRMerged != nil {
		cleanupWSID := ""
		branch := ""
		if sameRepoAsWS {
			cleanupWSID = ws.ID
			branch = ws.PRHeadBranch
			if branch == "" {
				branch = ws.Branch
			}
		}
		cleanedWorkspaces = b.onPRMerged(ctx, cleanupWSID, nsPath, branch, req.PullNumber, req.CleanupWorktree)
	}
	return tools.GitHubMergePRResult{
		Merged:            isMerged,
		SHA:               sha,
		Message:           "merge request merged via GitLab API v4",
		BranchDeleted:     isMerged && merged.ShouldRemoveBranch,
		WorkspaceCleaned:  len(cleanedWorkspaces) > 0,
		CleanedWorkspaces: cleanedWorkspaces,
		Workspace:         ws,
	}, nil
}

// Rebase runs host-side git rebase (start/continue/abort) using pinned GitLab repository URL.
func (b *localGitLabBridge) Rebase(ctx context.Context, req tools.GitHubRebaseRequest) (tools.GitHubRebaseResult, error) {
	ws, acc, nsPath, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, "", req.KeyID)
	if err != nil {
		return tools.GitHubRebaseResult{}, err
	}
	if ws.Immutable {
		return tools.GitHubRebaseResult{}, tools.ErrGitHubBaselineImmutable
	}
	normHost := normalizeHostURL(acc.Summary.Host)
	baseEnv := gitlabAuthExtraEnv(normHost, acc.Token)
	opts := gitx.Options{
		Dir:         ws.Root,
		ConfigArgs:  []string{"-c", "http.followRedirects=false"},
		ExtraEnv:    baseEnv,
		StdoutLimit: gitlabGitStdoutLimit,
		StderrLimit: gitlabGitStderrLimit,
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "start"
	}
	switch action {
	case "abort":
		if res, gErr := gitx.Run(ctx, opts, "rebase", "--abort"); gErr != nil {
			return tools.GitHubRebaseResult{}, fmt.Errorf("%w: rebase abort failed: %s", tools.ErrGitHubAPI, redactGitLabToken(truncateSnippet([]byte(res.Stderr), maxGitHubErrBytes), acc.Token))
		}
		return tools.GitHubRebaseResult{WorkspaceID: ws.ID, Action: "abort", Status: "aborted", Workspace: ws}, nil
	case "continue":
		contOpts := opts
		contOpts.ExtraEnv = append(append([]string(nil), baseEnv...), "GIT_EDITOR=true")
		if res, gErr := gitx.Run(ctx, contOpts, "rebase", "--continue"); gErr != nil {
			return tools.GitHubRebaseResult{WorkspaceID: ws.ID, Action: "continue", Status: "conflict", Message: redactGitLabToken(truncateSnippet([]byte(res.Stderr), maxGitHubErrBytes), acc.Token), Workspace: ws}, tools.ErrGitHubRebaseConflict
		}
		return tools.GitHubRebaseResult{WorkspaceID: ws.ID, Action: "continue", Status: "continued", Workspace: ws}, nil
	case "start":
		onto := strings.TrimSpace(req.Onto)
		if onto == "" {
			onto = "origin/main"
		}
		if strings.HasPrefix(onto, "-") || !workspace.IsSafeGitRef(onto) {
			return tools.GitHubRebaseResult{}, fmt.Errorf("%w: invalid onto ref %q", tools.ErrGitHubInvalid, onto)
		}
		doFetch := req.Fetch == nil || *req.Fetch
		if doFetch {
			fetchURL := normHost + "/" + nsPath + ".git"
			if res, info, gErr := runReadOnlyGitWithRetry(ctx, toolspec.DomainGitLab, opts, "fetch", fetchURL, "+refs/heads/*:refs/remotes/origin/*"); gErr != nil {
				b.recordDepFailure(acc, info)
				return tools.GitHubRebaseResult{}, &ClassifiedHostError{
					Err:     fmt.Errorf("%w: git fetch failed: %s", tools.ErrGitHubAPI, redactGitLabToken(truncateSnippet([]byte(res.Stderr), maxGitHubErrBytes), acc.Token)),
					Failure: info,
				}
			}
		}
		if res, gErr := gitx.Run(ctx, opts, "rebase", onto); gErr != nil {
			return tools.GitHubRebaseResult{WorkspaceID: ws.ID, Action: "start", Status: "conflict", Onto: onto, Message: redactGitLabToken(truncateSnippet([]byte(res.Stderr), maxGitHubErrBytes), acc.Token), Workspace: ws}, tools.ErrGitHubRebaseConflict
		}
		return tools.GitHubRebaseResult{WorkspaceID: ws.ID, Action: "start", Status: "clean", Onto: onto, Workspace: ws}, nil
	default:
		return tools.GitHubRebaseResult{}, fmt.Errorf("%w: unsupported rebase action %q", tools.ErrGitHubInvalid, req.Action)
	}
}

// Issues lists or fetches GitLab project issues.
func (b *localGitLabBridge) Issues(ctx context.Context, req tools.GitHubIssuesRequest) (tools.GitHubIssuesResult, error) {
	if req.IssueNumber < 0 {
		return tools.GitHubIssuesResult{}, fmt.Errorf("%w: issue_number must be >= 0", tools.ErrGitHubInvalid)
	}
	ws, acc, nsPath, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return tools.GitHubIssuesResult{}, err
	}
	encProj := url.PathEscape(nsPath)
	repoURL := ws.Repo
	if repoURL == "" {
		repoURL = normalizeHostURL(acc.Summary.Host) + "/" + nsPath
	}
	if req.IssueNumber > 0 {
		var item struct {
			Title       string `json:"title"`
			State       string `json:"state"`
			Description string `json:"description"`
			WebURL      string `json:"web_url"`
			CreatedAt   string `json:"created_at"`
			UpdatedAt   string `json:"updated_at"`
			Author      struct {
				Username string `json:"username"`
			} `json:"author"`
			Labels []string `json:"labels"`
			IID    int      `json:"iid"`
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
		Title     string `json:"title"`
		State     string `json:"state"`
		WebURL    string `json:"web_url"`
		CreatedAt string `json:"created_at"`
		UpdatedAt string `json:"updated_at"`
		Author    struct {
			Username string `json:"username"`
		} `json:"author"`
		Labels []string `json:"labels"`
		IID    int      `json:"iid"`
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
	if req.PullNumber <= 0 {
		return tools.GitHubPostPRCommentResult{}, fmt.Errorf("%w: pull_number must be > 0", tools.ErrGitHubInvalid)
	}
	body := strings.TrimSpace(req.Body)
	if body == "" || len(body) > maxGitHubCommentBytes {
		return tools.GitHubPostPRCommentResult{}, fmt.Errorf("%w: comment body must be non-empty and <= %d bytes", tools.ErrGitHubInvalid, maxGitHubCommentBytes)
	}
	ws, acc, nsPath, err := b.resolveWorkspaceAndAccount(req.WorkspaceID, req.RepoURL, req.KeyID)
	if err != nil {
		return tools.GitHubPostPRCommentResult{}, err
	}
	encProj := url.PathEscape(nsPath)
	var created struct {
		Body string `json:"body"`
		ID   int64  `json:"id"`
	}
	if _, err := b.doAPI(ctx, acc, http.MethodPost, fmt.Sprintf("/projects/%s/merge_requests/%d/notes", encProj, req.PullNumber), map[string]any{
		"body": body,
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
	wsRepo := strings.TrimSpace(ws.RepoURL)
	if wsRepo == "" {
		wsRepo = strings.TrimSpace(ws.Repo)
	}
	target := strings.TrimSpace(repoURL)
	if target != "" && wsRepo != "" && !strings.EqualFold(strings.TrimRight(target, "/"), strings.TrimRight(wsRepo, "/")) {
		return ws, gitAccountRecord{}, "", fmt.Errorf("%w: repo_url %q does not match workspace repo %q", tools.ErrGitHubForbidden, target, wsRepo)
	}
	if target == "" {
		target = wsRepo
	}
	if strings.TrimSpace(keyID) == "" && ws.BoundKeyID != "" {
		keyID = ws.BoundKeyID
	}
	host, nsPath, err := parseGitLabProjectURL(target)
	if err != nil {
		return ws, gitAccountRecord{}, "", err
	}
	acc, err := b.resolveAccount(keyID, host)
	if err != nil {
		return ws, gitAccountRecord{}, "", err
	}
	if !matchGitLabAllowlist(acc.Summary.RepoAllowlist, nsPath) {
		return ws, gitAccountRecord{}, "", fmt.Errorf("%w: project %q not permitted by account allowlist", tools.ErrGitHubForbidden, nsPath)
	}
	return ws, acc, nsPath, nil
}
