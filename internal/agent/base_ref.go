package agent

import (
	"context"
	"fmt"
	"strings"

	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
)

// BaseRefResolveOptions configures zero-network local resolution of the starting
// commit for a new worktree, read-only mount, or forked session workspace (RFC-0041).
type BaseRefResolveOptions struct {
	ExplicitSHA string
	ExplicitRef string
	HintBranch  string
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

// resolveWorktreeBaseRef resolves the starting commit SHA in srcGitDir without
// touching the network (RFC-0041):
//  1. Explicit sha / ref (fail-closed if both are supplied and disagree).
//  2. Local remote-aligned default trunk:
//     refs/remotes/origin/HEAD -> refs/remotes/origin/main -> refs/remotes/origin/master
//     -> refs/remotes/origin/<hintBranch> (non-temporary trunk hint).
//  3. Offline fallback when no refs/remotes/origin/* exist:
//     refs/heads/main -> refs/heads/master.
//  4. Final fallback: local HEAD.
func resolveWorktreeBaseRef(ctx context.Context, srcGitDir string, opts BaseRefResolveOptions) (ResolvedBaseRef, error) {
	sourceHead, _ := revParseCommit(ctx, srcGitDir, "HEAD")

	explicitSHA := strings.ToLower(strings.TrimSpace(opts.ExplicitSHA))
	explicitRef := strings.TrimSpace(opts.ExplicitRef)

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
	if explicitRef != "" {
		if ValidateGitSHA(strings.ToLower(explicitRef)) != nil && !gitx.IsSafeRef(explicitRef) {
			return ResolvedBaseRef{}, fmt.Errorf("%w: unsafe git ref %q", ErrWorkdirInvalid, explicitRef)
		}
		sha, ok := revParseCommit(ctx, srcGitDir, explicitRef)
		if !ok {
			return ResolvedBaseRef{}, fmt.Errorf("%w: git ref %q not found in source repository", ErrWorkdirInvalid, explicitRef)
		}
		resolvedExplicitRefSHA = sha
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
			Ref:           explicitRef,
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

	// Step 2a: refs/remotes/origin/HEAD (symbolic ref preferred, direct commit fallback).
	if symRes, err := gitx.Run(ctx, gitx.Options{
		Dir:         srcGitDir,
		StdoutLimit: 4096,
		StderrLimit: 4096,
	}, "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"); err == nil {
		target := strings.TrimSpace(symRes.Stdout)
		if target != "" {
			if sha, ok := revParseCommit(ctx, srcGitDir, target); ok {
				display := strings.TrimPrefix(target, "refs/remotes/")
				return finalize(sha, display, target, workspace.BaseRefSourceRemoteHead), nil
			}
		}
	}
	if sha, ok := revParseCommit(ctx, srcGitDir, "refs/remotes/origin/HEAD"); ok {
		return finalize(sha, "origin/HEAD", "refs/remotes/origin/HEAD", workspace.BaseRefSourceRemoteHead), nil
	}

	// Step 2b: refs/remotes/origin/main -> refs/remotes/origin/master.
	for _, cand := range []struct {
		display string
		fullRef string
	}{
		{display: "origin/main", fullRef: "refs/remotes/origin/main"},
		{display: "origin/master", fullRef: "refs/remotes/origin/master"},
	} {
		if sha, ok := revParseCommit(ctx, srcGitDir, cand.fullRef); ok {
			return finalize(sha, cand.display, cand.fullRef, workspace.BaseRefSourceRemoteDefault), nil
		}
	}

	// Step 2c: non-temporary baseline hintBranch on origin (e.g. develop / trunk).
	hint := strings.TrimSpace(opts.HintBranch)
	if hint != "" && gitx.IsSafeBranchName(hint) && !isTemporaryBranchName(hint) {
		fullRef := "refs/remotes/origin/" + hint
		if sha, ok := revParseCommit(ctx, srcGitDir, fullRef); ok {
			return finalize(sha, "origin/"+hint, fullRef, workspace.BaseRefSourceRemoteHint), nil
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
			if sha, ok := revParseCommit(ctx, srcGitDir, cand.fullRef); ok {
				return finalize(sha, cand.display, cand.fullRef, workspace.BaseRefSourceLocalDefault), nil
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
