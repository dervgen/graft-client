package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
)

// BaseRefResolveOptions configures zero-network local resolution of the starting
// commit for a new worktree, read-only mount, or forked session workspace (RFC-0041).
type BaseRefResolveOptions struct {
	ExplicitSHA   string
	ExplicitRef   string
	HintBranch    string
	FetchedSHA    string
	FetchedBranch string
}

// ResolvedBaseRef captures the resolved base commit SHA, human-readable ref,
// resolution provenance, and whether default resolution avoided the source checkout HEAD.
type ResolvedBaseRef struct {
	SHA                   string
	Ref                   string
	FullRef               string
	Source                workspace.BaseRefSource
	SourceHeadSHA         string
	DiffersFromSourceHead bool
}

// Note returns an actionable non-error note when default resolution intentionally
// chose a remote-aligned or default trunk commit instead of the source checkout HEAD.
func (r ResolvedBaseRef) Note() string {
	if !r.DiffersFromSourceHead || r.SHA == "" || r.SourceHeadSHA == "" {
		return ""
	}
	return fmt.Sprintf(
		"Resolved default base %q (%s) instead of source workspace HEAD (%s); pass ref=%q to start from the local checkout HEAD explicitly.",
		r.Ref, shortGitSHA(r.SHA), shortGitSHA(r.SourceHeadSHA), "HEAD",
	)
}

// BranchHint returns the logical branch name corresponding to Ref when it refers
// to a branch (e.g. "origin/main" -> "main", "main" -> "main"), or "" otherwise.
func (r ResolvedBaseRef) BranchHint() string {
	if strings.HasPrefix(r.FullRef, "refs/remotes/origin/") {
		b := strings.TrimPrefix(r.FullRef, "refs/remotes/origin/")
		if b != "" && b != "HEAD" {
			return b
		}
	}
	if strings.HasPrefix(r.FullRef, "refs/heads/") {
		return strings.TrimPrefix(r.FullRef, "refs/heads/")
	}
	if strings.HasPrefix(r.Ref, "origin/") {
		b := strings.TrimPrefix(r.Ref, "origin/")
		if b != "" && b != "HEAD" {
			return b
		}
	}
	return ""
}

func shortGitSHA(sha string) string {
	s := strings.TrimSpace(sha)
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

var temporaryBranchPrefixes = []string{
	"graft/",
	"tmp/",
	"temp/",
	"wip/",
	"feat/",
	"feature/",
	"fix/",
	"bugfix/",
	"hotfix/",
	"chore/",
	"refactor/",
	"docs/",
	"test/",
	"ci/",
	"exp/",
	"experiment/",
	"pr/",
}

func isTemporaryBranchName(branch string) bool {
	lower := strings.ToLower(strings.TrimSpace(branch))
	if lower == "" || lower == "head" {
		return true
	}
	for _, p := range temporaryBranchPrefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

// resolveRegisteredBaseline resolves a baseline workspace by explicit sourceWSID
// or case-insensitive repo slug, preferring baselines whose EffectiveForkCeiling
// allows targetMode and picking the most recently synced match (shared by
// localWorkspaceForker and workdirToolsAdapter per RFC-0041 Q-41-05).
func resolveRegisteredBaseline(
	reg *workspace.Registry,
	sourceWSID, repo string,
	targetMode workspace.PermissionMode,
) (workspace.Workspace, error) {
	if reg == nil {
		return workspace.Workspace{}, fmt.Errorf("%w: workspace registry is not configured", ErrWorkdirInvalid)
	}
	cleanID := strings.TrimSpace(sourceWSID)
	cleanRepo := strings.TrimSpace(repo)
	if cleanID != "" {
		ws, err := reg.Get(cleanID)
		if err != nil {
			if errors.Is(err, workspace.ErrNotFound) {
				return workspace.Workspace{}, fmt.Errorf("%w: source workspace %q not found", tools.ErrForkMirrorNotFound, cleanID)
			}
			return workspace.Workspace{}, fmt.Errorf("%w: %w", tools.ErrForkInvalid, err)
		}
		return ws, nil
	}
	if cleanRepo == "" {
		return workspace.Workspace{}, fmt.Errorf("%w: source_workspace_id or repo is required", tools.ErrForkInvalid)
	}
	baselines, _ := reg.ListBaselines()
	var selected, fallback workspace.Workspace
	hasFallback := false
	foundEligible := false
	for _, ws := range baselines {
		if !strings.EqualFold(ws.Repo, cleanRepo) {
			continue
		}
		if !hasFallback {
			fallback = ws
			hasFallback = true
		}
		if !targetMode.Valid() || ws.EffectiveForkCeiling().Allows(targetMode) {
			if !foundEligible || ws.SyncedAt.After(selected.SyncedAt) {
				selected = ws
				foundEligible = true
			}
		}
	}
	if foundEligible {
		return selected, nil
	}
	if hasFallback {
		return fallback, nil
	}
	return workspace.Workspace{}, fmt.Errorf("%w: no baseline registered for repo %q", tools.ErrForkMirrorNotFound, cleanRepo)
}

func revParseCommit(ctx context.Context, dir, expr string) (string, bool) {
	res, err := gitx.Run(ctx, gitx.Options{
		Dir:         dir,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, "rev-parse", "--verify", "--quiet", expr+"^{commit}")
	if err != nil {
		return "", false
	}
	sha := strings.ToLower(strings.TrimSpace(res.Stdout))
	if ValidateGitSHA(sha) != nil {
		return "", false
	}
	return sha, true
}

func hasAnyOriginRemoteRef(ctx context.Context, dir string) bool {
	res, err := gitx.Run(ctx, gitx.Options{
		Dir:         dir,
		StdoutLimit: 4096,
		StderrLimit: 4096,
	}, "for-each-ref", "--count=1", "--format=%(refname)", "refs/remotes/origin")
	if err != nil {
		return false
	}
	return strings.TrimSpace(res.Stdout) != ""
}

type localRefEntry struct {
	symref     string
	objectType string
	objectName string
}

// readBoundedLocalRefs inspects a fixed, bounded set of exact git refs in a single
// `git for-each-ref` call (avoiding both multi-process overhead on Windows and
// 64 KiB stdout truncation on repositories with thousands of remote branches).
func readBoundedLocalRefs(ctx context.Context, dir string, refs []string) map[string]localRefEntry {
	out := make(map[string]localRefEntry, len(refs))
	if len(refs) == 0 {
		return out
	}
	args := make([]string, 0, len(refs)+2)
	args = append(args, "for-each-ref", "--format=%(refname)\t%(symref)\t%(objecttype)\t%(objectname)")
	args = append(args, refs...)
	res, err := gitx.Run(ctx, gitx.Options{
		Dir:         dir,
		StdoutLimit: gitOutputLimitBytes,
		StderrLimit: gitOutputLimitBytes,
	}, args...)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 4 {
			continue
		}
		out[parts[0]] = localRefEntry{
			symref:     strings.TrimSpace(parts[1]),
			objectType: strings.TrimSpace(parts[2]),
			objectName: strings.ToLower(strings.TrimSpace(parts[3])),
		}
	}
	return out
}

func (e localRefEntry) commitSHA(ctx context.Context, dir, fullRef string) (string, bool) {
	if e.objectType == "commit" && ValidateGitSHA(e.objectName) == nil {
		return e.objectName, true
	}
	if e.objectName != "" {
		return revParseCommit(ctx, dir, fullRef)
	}
	return "", false
}

// resolveWorktreeBaseRef resolves the starting commit SHA in srcGitDir without
// touching the network (RFC-0041):
//  1. Explicit sha / ref (fail-closed if both are supplied and disagree).
//     When FetchedSHA is provided from an upstream fetch=true call, preserves
//     origin/<branch> + remote_head metadata and resolves fetched remote branches.
//  2. Local remote-aligned default trunk (single bounded for-each-ref):
//     refs/remotes/origin/HEAD -> refs/remotes/origin/main -> refs/remotes/origin/master
//     -> refs/remotes/origin/<hintBranch> (non-temporary trunk hint).
//  3. Offline fallback when no refs/remotes/origin/* exist:
//     refs/heads/main -> refs/heads/master.
//  4. Final fallback: local HEAD.
func resolveWorktreeBaseRef(ctx context.Context, srcGitDir string, opts BaseRefResolveOptions) (ResolvedBaseRef, error) {
	sourceHead, _ := revParseCommit(ctx, srcGitDir, "HEAD")

	explicitSHA := strings.ToLower(strings.TrimSpace(opts.ExplicitSHA))
	explicitRef := strings.TrimSpace(opts.ExplicitRef)
	fetchedSHA := strings.ToLower(strings.TrimSpace(opts.FetchedSHA))
	fetchedBranch := strings.TrimSpace(opts.FetchedBranch)

	var resolvedExplicitSHA string
	if explicitSHA != "" {
		if err := ValidateGitSHA(explicitSHA); err != nil {
			return ResolvedBaseRef{}, fmt.Errorf("%w: %w", ErrWorkdirInvalid, err)
		}
		sha, ok := revParseCommit(ctx, srcGitDir, explicitSHA)
		if !ok {
			return ResolvedBaseRef{}, fmt.Errorf("%w: commit %q not found in source repository", ErrWorkdirInvalid, explicitSHA)
		}
		resolvedExplicitSHA = sha
	}

	var resolvedExplicitRefSHA string
	resolvedExplicitRefDisplay := explicitRef
	resolvedExplicitRefFull := ""
	if explicitRef != "" {
		if ValidateGitSHA(strings.ToLower(explicitRef)) != nil && !gitx.IsSafeRef(explicitRef) {
			return ResolvedBaseRef{}, fmt.Errorf("%w: unsafe git ref %q", ErrWorkdirInvalid, explicitRef)
		}
		if sha, ok := revParseCommit(ctx, srcGitDir, explicitRef); ok {
			resolvedExplicitRefSHA = sha
		} else if fetchedSHA != "" && gitx.IsSafeBranchName(explicitRef) {
			// fetchBaseline updates refs/remotes/origin/<branch> without creating refs/heads/<branch>.
			remoteFull := "refs/remotes/origin/" + explicitRef
			if sha, ok := revParseCommit(ctx, srcGitDir, remoteFull); ok {
				resolvedExplicitRefSHA = sha
				resolvedExplicitRefDisplay = "origin/" + explicitRef
				resolvedExplicitRefFull = remoteFull
			} else if sha, ok := revParseCommit(ctx, srcGitDir, fetchedSHA); ok {
				resolvedExplicitRefSHA = sha
				resolvedExplicitRefDisplay = "origin/" + explicitRef
			}
		}
		if resolvedExplicitRefSHA == "" {
			return ResolvedBaseRef{}, fmt.Errorf("%w: git ref %q not found in source repository", ErrWorkdirInvalid, explicitRef)
		}
	}

	if resolvedExplicitSHA != "" && resolvedExplicitRefSHA != "" && resolvedExplicitSHA != resolvedExplicitRefSHA {
		return ResolvedBaseRef{}, fmt.Errorf("%w: conflicting sha %q and ref %q (resolved to %s)", ErrWorkdirInvalid, explicitSHA, explicitRef, resolvedExplicitRefSHA)
	}
	if resolvedExplicitSHA != "" {
		return ResolvedBaseRef{
			SHA:           resolvedExplicitSHA,
			Ref:           resolvedExplicitSHA,
			Source:        workspace.BaseRefSourceExplicitSHA,
			SourceHeadSHA: sourceHead,
		}, nil
	}
	if resolvedExplicitRefSHA != "" {
		return ResolvedBaseRef{
			SHA:           resolvedExplicitRefSHA,
			Ref:           resolvedExplicitRefDisplay,
			FullRef:       resolvedExplicitRefFull,
			Source:        workspace.BaseRefSourceExplicitRef,
			SourceHeadSHA: sourceHead,
		}, nil
	}

	finalize := func(sha, ref, fullRef string, source workspace.BaseRefSource) ResolvedBaseRef {
		return ResolvedBaseRef{
			SHA:                   sha,
			Ref:                   ref,
			FullRef:               fullRef,
			Source:                source,
			SourceHeadSHA:         sourceHead,
			DiffersFromSourceHead: sourceHead != "" && sha != sourceHead,
		}
	}

	// Step 1b: Upstream fetch=true with no explicit sha/ref preserves remote_head provenance.
	if fetchedSHA != "" {
		if err := ValidateGitSHA(fetchedSHA); err != nil {
			return ResolvedBaseRef{}, fmt.Errorf("%w: invalid fetched commit %q: %w", ErrWorkdirInvalid, fetchedSHA, err)
		}
		sha, ok := revParseCommit(ctx, srcGitDir, fetchedSHA)
		if !ok {
			return ResolvedBaseRef{}, fmt.Errorf("%w: fetched commit %q not found in source repository", ErrWorkdirInvalid, fetchedSHA)
		}
		if fetchedBranch != "" && fetchedBranch != "HEAD" && gitx.IsSafeBranchName(fetchedBranch) {
			return finalize(sha, "origin/"+fetchedBranch, "refs/remotes/origin/"+fetchedBranch, workspace.BaseRefSourceRemoteHead), nil
		}
		return finalize(sha, "origin/HEAD", "refs/remotes/origin/HEAD", workspace.BaseRefSourceRemoteHead), nil
	}

	// Step 2: Single bounded for-each-ref over exact trunk candidates (zero unbounded scans).
	candidates := []string{
		"refs/remotes/origin/HEAD",
		"refs/remotes/origin/main",
		"refs/remotes/origin/master",
		"refs/heads/main",
		"refs/heads/master",
	}
	hint := strings.TrimSpace(opts.HintBranch)
	hintFullRef := ""
	if hint != "" && gitx.IsSafeBranchName(hint) && !isTemporaryBranchName(hint) {
		hintFullRef = "refs/remotes/origin/" + hint
		if hintFullRef != "refs/remotes/origin/main" && hintFullRef != "refs/remotes/origin/master" {
			candidates = append(candidates, hintFullRef)
		}
	}
	refs := readBoundedLocalRefs(ctx, srcGitDir, candidates)

	// Step 2a: refs/remotes/origin/HEAD (symbolic ref preferred, direct commit fallback).
	if entry, ok := refs["refs/remotes/origin/HEAD"]; ok {
		if entry.symref != "" {
			if sha, ok := entry.commitSHA(ctx, srcGitDir, entry.symref); ok {
				display := strings.TrimPrefix(entry.symref, "refs/remotes/")
				return finalize(sha, display, entry.symref, workspace.BaseRefSourceRemoteHead), nil
			}
		}
		if sha, ok := entry.commitSHA(ctx, srcGitDir, "refs/remotes/origin/HEAD"); ok {
			return finalize(sha, "origin/HEAD", "refs/remotes/origin/HEAD", workspace.BaseRefSourceRemoteHead), nil
		}
	}

	// Step 2b: refs/remotes/origin/main -> refs/remotes/origin/master.
	for _, cand := range []struct {
		display string
		fullRef string
	}{
		{display: "origin/main", fullRef: "refs/remotes/origin/main"},
		{display: "origin/master", fullRef: "refs/remotes/origin/master"},
	} {
		if entry, ok := refs[cand.fullRef]; ok {
			if sha, ok := entry.commitSHA(ctx, srcGitDir, cand.fullRef); ok {
				return finalize(sha, cand.display, cand.fullRef, workspace.BaseRefSourceRemoteDefault), nil
			}
		}
	}

	// Step 2c: non-temporary baseline hintBranch on origin (e.g. develop / trunk).
	if hintFullRef != "" {
		if entry, ok := refs[hintFullRef]; ok {
			if sha, ok := entry.commitSHA(ctx, srcGitDir, hintFullRef); ok {
				return finalize(sha, "origin/"+hint, hintFullRef, workspace.BaseRefSourceRemoteHint), nil
			}
		}
	}

	// Step 3: Offline fallback when no origin remote-tracking refs exist.
	if !hasAnyOriginRemoteRef(ctx, srcGitDir) {
		for _, cand := range []struct {
			display string
			fullRef string
		}{
			{display: "main", fullRef: "refs/heads/main"},
			{display: "master", fullRef: "refs/heads/master"},
		} {
			if entry, ok := refs[cand.fullRef]; ok {
				if sha, ok := entry.commitSHA(ctx, srcGitDir, cand.fullRef); ok {
					return finalize(sha, cand.display, cand.fullRef, workspace.BaseRefSourceLocalDefault), nil
				}
			}
		}
	}

	// Step 4: Final fallback to source HEAD.
	if sourceHead != "" {
		return finalize(sourceHead, "HEAD", "HEAD", workspace.BaseRefSourceLocalHead), nil
	}
	return ResolvedBaseRef{}, fmt.Errorf("%w: failed to resolve base commit from source repository", ErrWorkdirInvalid)
}

// ensureLocalCommitReachable guarantees resolved.SHA exists in dstRoot after a
// local clone (`git clone --local --no-hardlinks`), which only copies refs/heads/*
// and refs/tags/* and omits refs/remotes/origin/*. It performs a zero-network local
// fetch from srcRoot only when the commit object is missing in dstRoot.
func ensureLocalCommitReachable(ctx context.Context, srcRoot, dstRoot string, resolved ResolvedBaseRef) error {
	if resolved.SHA == "" {
		return nil
	}
	if _, err := gitx.Run(ctx, gitx.Options{
		Dir:         dstRoot,
		StdoutLimit: 4096,
		StderrLimit: 4096,
	}, "cat-file", "-e", resolved.SHA+"^{commit}"); err == nil {
		return nil
	}
	fetchOpts := gitx.Options{
		Dir:                    dstRoot,
		AllowLocalFileProtocol: true,
		StdoutLimit:            gitOutputLimitBytes,
		StderrLimit:            gitOutputLimitBytes,
	}
	var fetchRef string
	if resolved.FullRef != "" && resolved.FullRef != "HEAD" {
		fetchRef = resolved.FullRef
	} else {
		fetchRef = resolved.SHA
	}
	if _, err := gitx.Run(ctx, fetchOpts, "fetch", "--no-tags", "--", srcRoot, fetchRef); err != nil {
		if fetchRef != resolved.SHA {
			if _, err2 := gitx.Run(ctx, fetchOpts, "fetch", "--no-tags", "--", srcRoot, resolved.SHA); err2 != nil {
				return fmt.Errorf("local fetch base commit %s from %q: %w", shortGitSHA(resolved.SHA), srcRoot, err2)
			}
		} else {
			return fmt.Errorf("local fetch base commit %s from %q: %w", shortGitSHA(resolved.SHA), srcRoot, err)
		}
	}
	if _, err := gitx.Run(ctx, gitx.Options{
		Dir:         dstRoot,
		StdoutLimit: 4096,
		StderrLimit: 4096,
	}, "cat-file", "-e", resolved.SHA+"^{commit}"); err != nil {
		return fmt.Errorf("base commit %s unreachable after local fetch: %w", shortGitSHA(resolved.SHA), err)
	}
	return nil
}
