package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// ResolveSharedBareMirror locates a read-only shared bare Git repository matching owner/repo
// under one of the configured host shared_mirror_roots without allowing any symlink escape.
// Candidate layouts checked per root in order:
//  1. <root>/<owner>/<repo>.git
//  2. <root>/<repo>.git
func ResolveSharedBareMirror(roots []string, owner, repo string) (string, bool) {
	cleanOwner := strings.TrimSpace(owner)
	cleanRepo := strings.TrimSpace(repo)
	if !isValidSharedMirrorSegment(cleanOwner) || !isValidSharedMirrorSegment(cleanRepo) {
		return "", false
	}
	return ResolveSharedBareMirrorForPath(roots, cleanOwner+"/"+cleanRepo)
}

// ResolveSharedBareMirrorForPath locates a read-only shared bare Git repository matching
// a slash-separated repository path (e.g. "owner/repo" or GitLab "group/sub/repo") under
// one of the configured host shared_mirror_roots without allowing any symlink escape.
func ResolveSharedBareMirrorForPath(roots []string, repoPath string) (string, bool) {
	if len(roots) == 0 {
		return "", false
	}
	rawPath := strings.TrimSuffix(strings.TrimSpace(repoPath), ".git")
	if rawPath == "" || strings.ContainsAny(rawPath, "\\\x00") {
		return "", false
	}
	parts := strings.Split(rawPath, "/")
	for _, seg := range parts {
		if !isValidSharedMirrorSegment(seg) {
			return "", false
		}
	}
	repoName := parts[len(parts)-1]

	// Candidate relative path segments inside each shared root.
	fullSegs := make([]string, len(parts))
	copy(fullSegs, parts)
	fullSegs[len(fullSegs)-1] = repoName + ".git"

	candidates := [][]string{fullSegs}
	if len(parts) > 1 {
		candidates = append(candidates, []string{repoName + ".git"})
	}

	for _, rawRoot := range roots {
		if strings.ContainsRune(rawRoot, '\x00') {
			continue
		}
		cleanRoot := filepath.Clean(strings.TrimSpace(rawRoot))
		if cleanRoot == "" || cleanRoot == "." || !filepath.IsAbs(cleanRoot) {
			continue
		}
		resolvedRoot, err := filepath.EvalSymlinks(cleanRoot)
		if err != nil {
			continue
		}
		rootInfo, err := os.Stat(resolvedRoot)
		if err != nil || !rootInfo.IsDir() {
			continue
		}
		for _, segs := range candidates {
			if target, ok := validateSharedBareMirrorCandidate(resolvedRoot, segs); ok {
				return target, true
			}
		}
	}
	return "", false
}

func isValidSharedMirrorSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, "-") {
		return false
	}
	if strings.ContainsAny(seg, "/\\\x00") {
		return false
	}
	return true
}

func validateSharedBareMirrorCandidate(resolvedRoot string, relSegs []string) (string, bool) {
	// 1. Walk each path component under resolvedRoot with Lstat to reject any symlink component.
	cur := resolvedRoot
	for _, seg := range relSegs {
		cur = filepath.Join(cur, seg)
		info, err := os.Lstat(cur)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", false
		}
	}

	// 2. Verify canonical path containment within resolvedRoot.
	resolvedCandidate, err := filepath.EvalSymlinks(cur)
	if err != nil || !isSubpathWithinRoot(resolvedRoot, resolvedCandidate) {
		return "", false
	}

	// 3. Open the root via os.OpenRoot (O_NOFOLLOW/openat2 kernel containment) and verify
	//    required bare-repo metadata (regular HEAD file + real objects directory).
	rootFS, err := os.OpenRoot(resolvedRoot)
	if err != nil {
		return "", false
	}
	defer func() { _ = rootFS.Close() }()

	relCandidate := filepath.Join(relSegs...)
	headRel := filepath.Join(relCandidate, "HEAD")
	headInfo, err := rootFS.Lstat(headRel)
	if err != nil || headInfo.Mode()&os.ModeSymlink != 0 || !headInfo.Mode().IsRegular() {
		return "", false
	}

	objectsRel := filepath.Join(relCandidate, "objects")
	objInfo, err := rootFS.Lstat(objectsRel)
	if err != nil || objInfo.Mode()&os.ModeSymlink != 0 || !objInfo.IsDir() {
		return "", false
	}
	resolvedObjects, err := filepath.EvalSymlinks(filepath.Join(resolvedCandidate, "objects"))
	if err != nil || !isSubpathWithinRoot(resolvedRoot, resolvedObjects) {
		return "", false
	}

	// Reject symlinked config inside bare mirror so git never reads config outside root.
	if cfgInfo, cfgErr := rootFS.Lstat(filepath.Join(relCandidate, "config")); cfgErr == nil {
		if cfgInfo.Mode()&os.ModeSymlink != 0 || !cfgInfo.Mode().IsRegular() {
			return "", false
		}
	}

	return resolvedCandidate, true
}

func isSubpathWithinRoot(rootDir, candidate string) bool {
	rel, err := filepath.Rel(rootDir, candidate)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func cloneStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	return slices.Clone(in)
}
