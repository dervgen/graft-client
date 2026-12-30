package tools

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
)

const (
	maxListFilesOffset       = 10000
	maxWalkPaginationCollect = 5000
)

func (e *Executor) execListFiles(ctx context.Context, ws workspace.Workspace, args map[string]any) CallResult {
	relPath := optionalString(args, "path", ".")
	cleaned, err := workspace.ValidateRelPath(relPath, true)
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error())
	}
	globPattern := strings.TrimSpace(optionalString(args, "glob", ""))
	if globPattern != "" {
		if _, err := matchGlobPath(globPattern, "probe.txt"); err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid glob %q: %v", globPattern, err)
		}
	}
	maxEntries := clampInt(optionalInt(args, "max_entries", defaultListFilesMax), 1, hardListFilesMax)
	offset := optionalInt(args, "offset", 0)
	if offset < 0 || offset > maxListFilesOffset {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "offset must be between 0 and %d", maxListFilesOffset)
	}
	maxDepth := optionalInt(args, "max_depth", 0)
	if maxDepth < 0 {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "max_depth must be >= 0")
	}
	entryType := strings.TrimSpace(optionalString(args, "entry_type", "files"))
	if entryType == "" {
		entryType = "files"
	}
	if entryType != "files" && entryType != "dirs" && entryType != "all" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported entry_type %q: expected files, dirs, or all", entryType)
	}
	includeIgnored := optionalBool(args, "include_ignored", false)

	root, err := os.OpenRoot(ws.Root)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "failed to open workspace root: %v", err)
	}
	defer func() { _ = root.Close() }()

	if symErr := workspace.CheckNoSymlinkPrefix(root, cleaned); symErr != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(symErr), "%s", symErr.Error())
	}
	if info, err := root.Stat(cleaned); err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "stat %q: %v", relPath, err)
	} else if !info.IsDir() {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "path %q is not a directory", relPath)
	}

	isGitRepo := false
	if _, statErr := os.Stat(filepath.Join(ws.Root, ".git")); statErr == nil {
		isGitRepo = true
	}

	var entries []string
	var truncated bool
	var hasMore bool
	totalMatched := -1
	var listErr error
	engine := "walk"

	if !includeIgnored && isGitRepo && entryType == "files" {
		engine = "git"
		entries, totalMatched, hasMore, listErr = listFilesViaGit(ctx, ws.Root, root, cleaned, globPattern, maxDepth, offset, maxEntries)
		truncated = hasMore
	}
	fallbackToWalk := listErr != nil || includeIgnored || !isGitRepo || entryType != "files"
	if !fallbackToWalk && len(entries) == 0 && totalMatched == 0 && !hasMore && !isEmptyDir(root, cleaned) {
		fallbackToWalk = true
	}
	if fallbackToWalk {
		engine = "walk"
		totalMatched = -1
		entries, hasMore, listErr = listEntriesViaWalk(ctx, ws.Root, root, cleaned, globPattern, maxDepth, entryType, includeIgnored, isGitRepo, offset, maxEntries)
		truncated = hasMore
	}
	if listErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "list_files failed: %v", listErr)
	}

	if entries == nil {
		entries = []string{}
	}
	nextOffset := 0
	if hasMore {
		nextOffset = offset + len(entries)
	}
	resp := map[string]any{
		"workspace_id":     ws.ID,
		"path":             cleaned,
		"entry_type":       entryType,
		"ignored_filtered": !includeIgnored,
		"entries":          entries,
		"count":            len(entries),
		"offset":           offset,
		"has_more":         hasMore,
		"truncated":        truncated,
	}
	if hasMore && nextOffset > 0 {
		resp["next_offset"] = nextOffset
	}
	if totalMatched >= 0 {
		resp["total_matched"] = totalMatched
	}
	if hasMore {
		if nextOffset > 0 {
			resp["hint"] = fmt.Sprintf("Entry cap reached; pass offset=%d to continue, or narrow with path=\"<subdir>\", entry_type=\"dirs\", glob=\"...\", or max_entries=500 (hard max 500).", nextOffset)
		} else {
			resp["hint"] = "Entry cap reached; retry with path=\"<subdir>\", entry_type=\"dirs\", glob=\"...\", or max_entries=500 (hard max 500)."
		}
	}
	return jsonResultWithTelemetry(resp, toolspec.CallTelemetry{
		Action:    entryType,
		Engine:    engine,
		Truncated: truncated,
		Paginated: offset > 0,
		HasMore:   hasMore,
	})
}

// gitListFilesPathspecs scopes git ls-files strictly to cleaned using :(literal) when targeting
// a subdirectory, avoiding hundreds of :(exclude,icase,glob) pathspecs that break subdirectory
// scoping on Git <= 2.43. Sensitive and internal paths are still filtered in Go via
// workspace.IsGitInternal and workspace.IsSensitivePath before any path is returned.
func gitListFilesPathspecs(cleaned string) []string {
	if cleaned == "" || cleaned == "." {
		return nil
	}
	return []string{"--", ":(literal)" + cleaned}
}

func listFilesViaGit(ctx context.Context, wsRoot string, root *os.Root, cleaned, globPattern string, maxDepth, offset, maxEntries int) ([]string, int, bool, error) {
	gitCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	gitArgs := append([]string{"ls-files", "-z", "--cached", "--others", "--exclude-standard"}, gitListFilesPathspecs(cleaned)...)
	out, gitTrunc, err := runSafeGit(gitCtx, wsRoot, gitArgs...)
	if err != nil {
		return nil, -1, false, err
	}

	files := make([]string, 0, minInt(maxEntries, 64))
	seen := make(map[string]bool)
	for _, raw := range strings.Split(out, "\x00") {
		if raw == "" {
			continue
		}
		p := path.Clean(strings.ReplaceAll(raw, `\`, "/"))
		if p == "." || seen[p] {
			continue
		}
		if workspace.IsGitInternal(p) || workspace.IsSensitivePath(p) || hasDefaultIgnoredSegment(p) {
			continue
		}
		if maxDepth > 0 && relPathDepth(cleaned, p) > maxDepth {
			continue
		}
		if globPattern != "" {
			matched, mErr := matchGlobPath(globPattern, p)
			if mErr != nil || !matched {
				continue
			}
		}
		info, statErr := root.Lstat(p)
		if statErr != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		seen[p] = true
		files = append(files, p)
	}
	sort.Strings(files)
	totalMatched := -1
	if !gitTrunc {
		totalMatched = len(files)
	}
	if offset >= len(files) {
		return []string{}, totalMatched, gitTrunc, nil
	}
	end := minInt(offset+maxEntries, len(files))
	hasMore := end < len(files) || gitTrunc
	return files[offset:end], totalMatched, hasMore, nil
}

func listEntriesViaWalk(ctx context.Context, wsRoot string, root *os.Root, cleaned, globPattern string, maxDepth int, entryType string, includeIgnored, isGitRepo bool, offset, maxEntries int) ([]string, bool, error) {
	// Collect past offset+maxEntries before sorting so directory/sibling ASCII order
	// (e.g. "a/" vs "a-b.txt") never drops or duplicates entries across pages.
	collectLimit := offset + maxEntries
	if maxEntries <= hardListFilesMax && collectLimit < maxWalkPaginationCollect {
		collectLimit = maxWalkPaginationCollect
	}
	entries := make([]string, 0, minInt(collectLimit, 64))
	truncated := false
	errStop := errors.New("stop walk")
	ignoredDirs := make(map[string]bool)

	precheckTruncated := false
	if !includeIgnored && isGitRepo {
		precheckTruncated = precheckGitIgnoredAll(ctx, wsRoot, cleaned, ignoredDirs)
		if precheckTruncated {
			precheckGitIgnoredChildrenWithLimit(ctx, wsRoot, root, cleaned, ignoredDirs, maxGitCheckIgnoreStdoutBytes)
		}
	}

	walkErr := fs.WalkDir(root.FS(), cleaned, func(p string, d fs.DirEntry, wErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if wErr != nil {
			return nil //nolint:nilerr // skip unreadable directory entries during bounded listing
		}
		if p == "." || p == cleaned {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if workspace.IsGitInternal(p) || workspace.IsSensitivePath(p) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !includeIgnored {
			if d.IsDir() && isDefaultIgnoredDirName(d.Name()) {
				return fs.SkipDir
			}
			if hasDefaultIgnoredSegment(p) || ignoredDirs[p] {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
		}

		depth := relPathDepth(cleaned, p)
		if maxDepth > 0 && depth > maxDepth {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}

		if d.IsDir() {
			if !includeIgnored && isGitRepo && (entryType == "dirs" || entryType == "all") && !precheckTruncated && isEmptyDir(root, p) {
				if isGitIgnoredPath(ctx, wsRoot, p+"/") {
					return fs.SkipDir
				}
			}
			if !includeIgnored && isGitRepo && precheckTruncated {
				precheckGitIgnoredChildrenWithLimit(ctx, wsRoot, root, p, ignoredDirs, maxGitCheckIgnoreStdoutBytes)
			}
			if entryType == "dirs" || entryType == "all" {
				matched := true
				if globPattern != "" {
					var mErr error
					matched, mErr = matchGlobPath(globPattern, p)
					if mErr != nil {
						matched = false
					}
				}
				if matched {
					if len(entries) >= collectLimit {
						truncated = true
						return errStop
					}
					entries = append(entries, p+"/")
				}
			}
			if maxDepth > 0 && depth >= maxDepth {
				return fs.SkipDir
			}
			return nil
		}

		if entryType == "dirs" {
			return nil
		}
		if globPattern != "" {
			matched, mErr := matchGlobPath(globPattern, p)
			if mErr != nil || !matched {
				return nil //nolint:nilerr // non-matching or invalid glob entry is skipped
			}
		}
		if len(entries) >= collectLimit {
			truncated = true
			return errStop
		}
		entries = append(entries, p)
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, errStop) {
		return nil, false, walkErr
	}
	sort.Strings(entries)
	if offset >= len(entries) {
		return []string{}, truncated, nil
	}
	end := minInt(offset+maxEntries, len(entries))
	hasMore := end < len(entries) || truncated
	return entries[offset:end], hasMore, nil
}

const maxGitCheckIgnoreStdoutBytes = 4 << 20

func precheckGitIgnoredAll(ctx context.Context, wsRoot, startDir string, ignored map[string]bool) bool {
	gitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	args := []string{"ls-files", "--others", "--ignored", "--exclude-standard", "--directory", "-z"}
	if startDir != "" && startDir != "." {
		args = append(args, "--", ":(literal)"+startDir)
	}
	res, err := gitx.Run(gitCtx, gitx.Options{
		Dir:              wsRoot,
		ConfigArgs:       gitx.SafeBaseArgs(),
		StdoutLimit:      maxGitCheckIgnoreStdoutBytes,
		CancelOnOverflow: true,
		WaitDelay:        cmdWaitDelay,
	}, args...)
	if err != nil && res.Stdout == "" {
		return res.Truncated
	}
	raw := []byte(res.Stdout)
	if res.Truncated {
		idx := bytes.LastIndexByte(raw, 0)
		if idx < 0 {
			return true
		}
		raw = raw[:idx]
	}
	for _, ig := range bytes.Split(raw, []byte{0}) {
		if len(ig) > 0 {
			norm := strings.TrimSuffix(path.Clean(strings.ReplaceAll(string(ig), `\`, "/")), "/")
			ignored[norm] = true
		}
	}
	return res.Truncated
}

func isEmptyDir(root *os.Root, rel string) bool {
	f, err := root.Open(rel)
	if err != nil {
		return false
	}
	des, err := f.ReadDir(1)
	_ = f.Close()
	return errors.Is(err, io.EOF) && len(des) == 0
}

func isGitIgnoredPath(ctx context.Context, wsRoot, rel string) bool {
	gitCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, err := gitx.Run(gitCtx, gitx.Options{
		Dir:         wsRoot,
		ConfigArgs:  gitx.SafeBaseArgs(),
		Stdin:       strings.NewReader(rel + "\x00"),
		StdoutLimit: 4096,
		WaitDelay:   cmdWaitDelay,
	}, "check-ignore", "-q", "--stdin", "-z")
	return err == nil
}

func precheckGitIgnoredChildrenWithLimit(ctx context.Context, wsRoot string, root *os.Root, dir string, ignored map[string]bool, maxStdoutBytes int) {
	f, err := root.Open(dir)
	if err != nil {
		return
	}
	des, err := f.ReadDir(-1)
	_ = f.Close()
	if err != nil || len(des) == 0 {
		return
	}
	var candidates []string
	for _, d := range des {
		name := d.Name()
		if d.Type()&os.ModeSymlink != 0 || isDefaultIgnoredDirName(name) || strings.EqualFold(name, ".git") {
			continue
		}
		rel := name
		if dir != "." {
			rel = path.Join(dir, name)
		}
		if d.IsDir() {
			rel += "/"
		}
		candidates = append(candidates, rel)
	}
	if len(candidates) == 0 {
		return
	}
	sort.Strings(candidates)

	gitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	res, err := gitx.Run(gitCtx, gitx.Options{
		Dir:              wsRoot,
		Stdin:            strings.NewReader(strings.Join(candidates, "\x00") + "\x00"),
		StdoutLimit:      maxStdoutBytes,
		CancelOnOverflow: true,
		WaitDelay:        cmdWaitDelay,
	}, "check-ignore", "-z", "--stdin")
	if err != nil && res.Stdout == "" {
		return
	}
	raw := []byte(res.Stdout)
	if res.Truncated {
		// Drop any trailing incomplete NUL-delimited path when stdout hit the cap.
		idx := bytes.LastIndexByte(raw, 0)
		if idx < 0 {
			return
		}
		raw = raw[:idx]
	}
	for _, ig := range bytes.Split(raw, []byte{0}) {
		if len(ig) > 0 {
			norm := strings.TrimSuffix(path.Clean(strings.ReplaceAll(string(ig), `\`, "/")), "/")
			ignored[norm] = true
		}
	}
}

func isDefaultIgnoredDirName(name string) bool {
	if defaultIgnoredDirNames[name] {
		return true
	}
	return strings.HasPrefix(name, "bazel-")
}

func hasDefaultIgnoredSegment(rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		if isDefaultIgnoredDirName(seg) {
			return true
		}
	}
	return false
}

func relPathDepth(base, target string) int {
	if base == "." {
		return len(splitNonEmptySlash(target))
	}
	trimmed := strings.TrimPrefix(target, base+"/")
	if trimmed == target {
		return len(splitNonEmptySlash(target))
	}
	return len(splitNonEmptySlash(trimmed))
}
