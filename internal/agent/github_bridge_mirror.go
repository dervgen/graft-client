package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
)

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

	repoURL := fmt.Sprintf("%s/%s/%s", normalizeHostURL(acc.Summary.Host), owner, repo)
	if kind == workspace.KindBaseline && !isSHA {
		if existing, ok := findReusableBaseline(b.registry, fullName, repoURL, ref); ok {
			now := b.now()
			if !existing.Mode.Allows(mode) {
				existing.Mode = mode
			}
			if !existing.EffectiveForkCeiling().Allows(mode) {
				existing.ForkCeiling = mode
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
	if refMirror, ok := ResolveSharedBareMirror(b.sharedMirrorRootsSnapshot(), owner, repo); ok {
		args = append(args, "--reference-if-able", refMirror)
	}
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
		ID:          wsID,
		Repo:        fullName,
		Branch:      branch,
		BaseSHA:     baseSHA,
		RepoURL:     repoURL,
		BoundKeyID:  acc.Summary.ID,
		Root:        dstRoot,
		Mode:        mode,
		ForkCeiling: mode,
		Kind:        kind,
		Purpose:     workspace.SanitizePurpose(req.Purpose),
		Immutable:   req.Immutable || kind == workspace.KindBaseline,
		SyncedAt:    now,
		CreatedAt:   now,
		LastUsedAt:  now,
		ExpiresAt:   now.Add(ttl),
	}
	if err := b.registry.Register(ws); err != nil {
		return workspace.Workspace{}, err
	}
	cleanupDir = false
	return ws, nil
}

// findReusableBaseline searches reg for an existing baseline matching (repo/repoURL, branch)
// whose directory still exists on disk. When multiple baselines match (e.g. legacy read + exec
// duplicates), the highest-privilege mode is preferred so callers converge onto a single baseline.
func findReusableBaseline(reg *workspace.Registry, repo, repoURL, ref string) (workspace.Workspace, bool) {
	if reg == nil {
		return workspace.Workspace{}, false
	}
	wantRepoKey := normalizeSandboxRepoKey(repo)
	wantURLKey := normalizeRepoURLKey(repoURL)
	wantBranch := strings.TrimSpace(ref)

	modeRank := func(m workspace.PermissionMode) int {
		switch m {
		case workspace.ModeExec:
			return 3
		case workspace.ModeWrite:
			return 2
		case workspace.ModeRead:
			return 1
		default:
			return 0
		}
	}

	var best workspace.Workspace
	found := false
	for _, ws := range reg.ListAll() {
		if ws.Kind.Normalized() != workspace.KindBaseline || ws.Root == "" {
			continue
		}
		if wantURLKey != "" && ws.RepoURL != "" {
			if normalizeRepoURLKey(ws.RepoURL) != wantURLKey {
				continue
			}
		} else if wantRepoKey != "" && normalizeSandboxRepoKey(ws.Repo) != wantRepoKey && normalizeSandboxRepoKey(ws.RepoURL) != wantRepoKey {
			continue
		}
		if wantBranch != "" {
			if ws.Branch != wantBranch {
				continue
			}
		}
		if info, err := os.Stat(ws.Root); err != nil || !info.IsDir() {
			continue
		}
		if !found || modeRank(ws.Mode) > modeRank(best.Mode) ||
			(modeRank(ws.Mode) == modeRank(best.Mode) && ws.ID < best.ID) {
			best = ws
			found = true
		}
	}
	return best, found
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
