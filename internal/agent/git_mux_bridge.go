package agent

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
)

var _ tools.GitHubBridge = (*gitMuxBridge)(nil)

// gitMuxBridge routes tools.GitHubBridge calls between localGitHubBridge and localGitLabBridge
// based on key_id provider, repo URL, or workspace metadata.
type gitMuxBridge struct {
	gh       tools.GitHubBridge
	gl       tools.GitHubBridge
	store    *GitHostStore
	registry *workspace.Registry
}

func newGitMuxBridge(gh, gl tools.GitHubBridge, store *GitHostStore, reg *workspace.Registry) tools.GitHubBridge {
	if gl == nil {
		return gh
	}
	if gh == nil {
		return gl
	}
	return &gitMuxBridge{gh: gh, gl: gl, store: store, registry: reg}
}

func (m *gitMuxBridge) providerForKey(keyID string) (GitProvider, bool) {
	if m == nil || m.store == nil || strings.TrimSpace(keyID) == "" {
		return "", false
	}
	m.store.mu.RLock()
	rec, ok := m.store.items[strings.TrimSpace(keyID)]
	m.store.mu.RUnlock()
	if !ok {
		return "", false
	}
	return rec.Summary.Provider, true
}

func (m *gitMuxBridge) isGitLabURL(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	var hostName, host string
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			hostName = strings.ToLower(u.Hostname())
		}
		if h, _, err := parseGitLabProjectURL(strings.ToLower(s)); err == nil {
			host = normalizeHostURL(h)
		}
	} else {
		if u, err := url.Parse("https://" + s); err == nil {
			hostName = strings.ToLower(u.Hostname())
		}
	}
	if hostName == "gitlab.com" || strings.HasPrefix(hostName, "gitlab.") {
		return true
	}
	if host != "" && m.store != nil {
		m.store.mu.RLock()
		defer m.store.mu.RUnlock()
		for _, rec := range m.store.items {
			if normalizeHostURL(rec.Summary.Host) == host {
				return rec.Summary.Provider == ProviderGitLab
			}
		}
	}
	return false
}

func (m *gitMuxBridge) selectBridge(wsID, repoURL, keyID string) tools.GitHubBridge {
	if p, ok := m.providerForKey(keyID); ok {
		if p == ProviderGitLab {
			return m.gl
		}
		return m.gh
	}
	if m.isGitLabURL(repoURL) {
		return m.gl
	}
	if strings.TrimSpace(wsID) != "" && m.registry != nil {
		if ws, err := m.registry.Get(wsID); err == nil {
			if strings.HasPrefix(ws.ID, "gl_") {
				return m.gl
			}
			if p, ok := m.providerForKey(ws.BoundKeyID); ok {
				if p == ProviderGitLab {
					return m.gl
				}
				return m.gh
			}
			if m.isGitLabURL(ws.RepoURL) || m.isGitLabURL(ws.Repo) {
				return m.gl
			}
		}
	}
	return m.gh
}

func (m *gitMuxBridge) ListRepos(ctx context.Context, req tools.GitHubListReposRequest) ([]tools.GitHubRepoSummary, error) {
	if strings.TrimSpace(req.KeyID) != "" {
		return m.selectBridge("", "", req.KeyID).ListRepos(ctx, req)
	}
	ghRepos, ghErr := m.gh.ListRepos(ctx, req)
	glRepos, glErr := m.gl.ListRepos(ctx, req)
	if ghErr != nil && glErr != nil {
		return nil, ghErr
	}
	out := make([]tools.GitHubRepoSummary, 0, len(ghRepos)+len(glRepos))
	out = append(out, ghRepos...)
	out = append(out, glRepos...)
	if req.Limit > 0 && len(out) > req.Limit {
		out = out[:req.Limit]
	}
	return out, nil
}

func (m *gitMuxBridge) CloneRepo(ctx context.Context, req tools.GitHubCloneRequest) (workspace.Workspace, error) {
	return m.selectBridge("", req.RepoURL, req.KeyID).CloneRepo(ctx, req)
}

func (m *gitMuxBridge) PRStatus(ctx context.Context, req tools.GitHubPRStatusRequest) (*tools.GitHubPRInfo, workspace.Workspace, error) {
	return m.selectBridge(req.WorkspaceID, req.RepoURL, req.KeyID).PRStatus(ctx, req)
}

func (m *gitMuxBridge) SubmitPR(ctx context.Context, req tools.GitHubSubmitPRRequest) (tools.GitHubSubmitPRResult, error) {
	return m.selectBridge(req.WorkspaceID, req.RepoURL, req.KeyID).SubmitPR(ctx, req)
}

func (m *gitMuxBridge) MergePR(ctx context.Context, req tools.GitHubMergePRRequest) (tools.GitHubMergePRResult, error) {
	return m.selectBridge(req.WorkspaceID, req.RepoURL, req.KeyID).MergePR(ctx, req)
}

func (m *gitMuxBridge) Rebase(ctx context.Context, req tools.GitHubRebaseRequest) (tools.GitHubRebaseResult, error) {
	return m.selectBridge(req.WorkspaceID, "", req.KeyID).Rebase(ctx, req)
}

func (m *gitMuxBridge) Issues(ctx context.Context, req tools.GitHubIssuesRequest) (tools.GitHubIssuesResult, error) {
	return m.selectBridge(req.WorkspaceID, req.RepoURL, req.KeyID).Issues(ctx, req)
}

func (m *gitMuxBridge) PostPRComment(ctx context.Context, req tools.GitHubPostPRCommentRequest) (tools.GitHubPostPRCommentResult, error) {
	b := m.selectBridge(req.WorkspaceID, req.RepoURL, req.KeyID)
	if b == nil {
		return tools.GitHubPostPRCommentResult{}, fmt.Errorf("%w: git bridge unavailable", tools.ErrGitHubUnavailable)
	}
	return b.PostPRComment(ctx, req)
}
