package tools

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
)

type searchContextLine struct {
	Text string `json:"text"`
	Line int    `json:"line"`
}

type searchMatch struct {
	Path   string              `json:"path"`
	Text   string              `json:"text"`
	Before []searchContextLine `json:"before,omitempty"`
	After  []searchContextLine `json:"after,omitempty"`
	Line   int                 `json:"line"`
}

type searchFileCount struct {
	Path    string `json:"path"`
	Matches int    `json:"matches"`
}

func (e *Executor) execSearchText(ctx context.Context, ws workspace.Workspace, args map[string]any) CallResult {
	query, err := requiredString(args, "query")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	relSubpath := optionalString(args, "path", ".")
	cleanedPath, err := workspace.ValidateRelPath(relSubpath, true)
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error())
	}
	globFilter := strings.TrimSpace(optionalString(args, "glob", ""))
	if err := validateSearchGlob(globFilter); err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	excludeGlobs, err := parseOptionalExcludeGlobs(args)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	isRegex := optionalBool(args, "is_regex", false)
	caseInsensitive := optionalBool(args, "case_insensitive", false)
	contextLines := clampInt(optionalInt(args, "context_lines", 0), 0, 5)
	mode := strings.TrimSpace(optionalString(args, "mode", "matches"))
	if mode == "" {
		mode = "matches"
	}
	if mode != "matches" && mode != "files_only" && mode != "count" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported search_text mode %q: expected matches, files_only, or count", mode)
	}
	maxMatches := clampInt(optionalInt(args, "max_matches", defaultSearchMax), 1, hardSearchMax)

	root, err := os.OpenRoot(ws.Root)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "failed to open workspace root: %v", err)
	}
	if symErr := workspace.CheckNoSymlinkPrefix(root, cleanedPath); symErr != nil {
		_ = root.Close()
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(symErr), "%s", symErr.Error())
	}
	if _, statErr := root.Stat(cleanedPath); statErr != nil {
		_ = root.Close()
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(statErr), "stat %q: %v", relSubpath, statErr)
	}
	_ = root.Close()

	var matcher *regexp.Regexp
	if isRegex {
		pat := query
		if caseInsensitive {
			pat = "(?i)" + pat
		}
		matcher, err = regexp.Compile(pat)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid regex %q: %v", query, err)
		}
	}

	searchCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	engine := "go"
	rgPath, lookErr := exec.LookPath("rg")

	switch mode {
	case "matches":
		var matches []searchMatch
		var truncated bool
		if lookErr == nil {
			engine = "rg"
			matches, truncated, err = searchWithRipgrep(searchCtx, rgPath, ws.Root, cleanedPath, query, globFilter, excludeGlobs, isRegex, caseInsensitive, maxMatches)
		} else {
			matches, truncated, err = searchWithGoRootScoped(searchCtx, ws.Root, cleanedPath, query, globFilter, excludeGlobs, matcher, caseInsensitive, maxMatches)
		}
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInternal, "search_text failed: %v", err)
		}
		if contextLines > 0 && len(matches) > 0 {
			matches = attachSearchContext(ws.Root, matches, contextLines)
		}
		if matches == nil {
			matches = []searchMatch{}
		}
		return jsonResultWithTelemetry(map[string]any{
			"workspace_id": ws.ID,
			"engine":       engine,
			"mode":         mode,
			"path":         cleanedPath,
			"matches":      matches,
			"count":        len(matches),
			"truncated":    truncated,
		}, toolspec.CallTelemetry{
			Action:         mode,
			Engine:         engine,
			Truncated:      truncated,
			SearchHitPaths: collectMatchPaths(matches),
		})

	case "files_only":
		var files []string
		var truncated bool
		if lookErr == nil {
			engine = "rg"
			files, truncated, err = searchFilesWithRipgrep(searchCtx, rgPath, ws.Root, cleanedPath, query, globFilter, excludeGlobs, isRegex, caseInsensitive, maxMatches)
		} else {
			files, truncated, err = searchFilesWithGoRoot(searchCtx, ws.Root, cleanedPath, query, globFilter, excludeGlobs, matcher, caseInsensitive, maxMatches)
		}
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInternal, "search_text failed: %v", err)
		}
		if files == nil {
			files = []string{}
		}
		return jsonResultWithTelemetry(map[string]any{
			"workspace_id": ws.ID,
			"engine":       engine,
			"mode":         mode,
			"path":         cleanedPath,
			"files":        files,
			"count":        len(files),
			"truncated":    truncated,
		}, toolspec.CallTelemetry{
			Action:         mode,
			Engine:         engine,
			Truncated:      truncated,
			SearchHitPaths: capSearchHitPaths(files),
		})

	default: // "count"
		var counts []searchFileCount
		var truncated bool
		if lookErr == nil {
			engine = "rg"
			counts, truncated, err = searchCountsWithRipgrep(searchCtx, rgPath, ws.Root, cleanedPath, query, globFilter, excludeGlobs, isRegex, caseInsensitive, maxMatches)
		} else {
			counts, truncated, err = searchCountsWithGoRoot(searchCtx, ws.Root, cleanedPath, query, globFilter, excludeGlobs, matcher, caseInsensitive, maxMatches)
		}
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInternal, "search_text failed: %v", err)
		}
		if counts == nil {
			counts = []searchFileCount{}
		}
		return jsonResultWithTelemetry(map[string]any{
			"workspace_id": ws.ID,
			"engine":       engine,
			"mode":         mode,
			"path":         cleanedPath,
			"files":        counts,
			"count":        len(counts),
			"truncated":    truncated,
		}, toolspec.CallTelemetry{
			Action:         mode,
			Engine:         engine,
			Truncated:      truncated,
			SearchHitPaths: collectCountPaths(counts),
		})
	}
}

func collectMatchPaths(matches []searchMatch) []string {
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(matches))
	out := make([]string, 0, minInt(len(matches), maxSearchHitPathsRecorded))
	for _, m := range matches {
		if m.Path == "" || seen[m.Path] {
			continue
		}
		seen[m.Path] = true
		out = append(out, m.Path)
		if len(out) >= maxSearchHitPathsRecorded {
			break
		}
	}
	return out
}

func collectCountPaths(counts []searchFileCount) []string {
	if len(counts) == 0 {
		return nil
	}
	out := make([]string, 0, minInt(len(counts), maxSearchHitPathsRecorded))
	for _, c := range counts {
		if c.Path == "" {
			continue
		}
		out = append(out, c.Path)
		if len(out) >= maxSearchHitPathsRecorded {
			break
		}
	}
	return out
}

func capSearchHitPaths(files []string) []string {
	if len(files) == 0 {
		return nil
	}
	if len(files) > maxSearchHitPathsRecorded {
		files = files[:maxSearchHitPathsRecorded]
	}
	return append([]string(nil), files...)
}

func validateSearchGlob(globFilter string) error {
	if globFilter == "" {
		return nil
	}
	if strings.ContainsAny(globFilter, "\x00\r\n") || strings.HasPrefix(globFilter, "-") || strings.Contains(globFilter, "..") {
		return fmt.Errorf("invalid glob filter %q", globFilter)
	}
	if _, err := matchGlobPath(globFilter, "probe.txt"); err != nil {
		return fmt.Errorf("invalid glob filter %q: %w", globFilter, err)
	}
	return nil
}

const maxExcludeGlobs = 32

func parseOptionalExcludeGlobs(args map[string]any) ([]string, error) {
	raw, exists := args["exclude_globs"]
	if !exists || raw == nil {
		return nil, nil
	}
	var items []string
	switch v := raw.(type) {
	case []string:
		items = v
	case []any:
		items = make([]string, 0, len(v))
		for i, elem := range v {
			s, ok := elem.(string)
			if !ok {
				return nil, fmt.Errorf("exclude_globs[%d] must be a string", i)
			}
			items = append(items, s)
		}
	default:
		return nil, errors.New("exclude_globs must be an array of strings")
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		pat := strings.TrimSpace(item)
		pat = strings.TrimPrefix(pat, "!")
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		if len(out) >= maxExcludeGlobs {
			return nil, fmt.Errorf("exclude_globs exceeds maximum entries (%d)", maxExcludeGlobs)
		}
		if err := validateSearchGlob(pat); err != nil {
			return nil, fmt.Errorf("invalid exclude_globs entry: %w", err)
		}
		out = append(out, pat)
	}
	return out, nil
}

func matchesAnyGlob(patterns []string, relSlash string) bool {
	for _, pat := range patterns {
		if ok, err := matchGlobPath(pat, relSlash); err == nil && ok {
			return true
		}
	}
	return false
}

func buildBaseRipgrepArgs(cleanedPath, query, globFilter string, excludeGlobs []string, isRegex, caseInsensitive bool) []string {
	rgArgs := []string{
		"--json",
		"--no-config",
		"--line-number",
		"--no-heading",
	}
	if !isRegex {
		rgArgs = append(rgArgs, "--fixed-strings")
	}
	if caseInsensitive {
		rgArgs = append(rgArgs, "--ignore-case")
	}
	if globFilter != "" {
		rgArgs = append(rgArgs, "--glob="+globFilter)
	}
	for _, ex := range excludeGlobs {
		rgArgs = append(rgArgs, "--glob=!"+ex)
	}
	for _, pat := range workspace.SensitiveRipgrepGlobs() {
		rgArgs = append(rgArgs, "--iglob="+pat)
	}
	for _, dir := range defaultIgnoredDirs {
		rgArgs = append(rgArgs, "--glob=!"+dir+"/**", "--glob=!**/"+dir+"/**")
	}
	rgArgs = append(rgArgs, "--glob=!bazel-*/**", "--glob=!**/bazel-*/**")
	rgArgs = append(rgArgs, "--", query, cleanedPath)
	return rgArgs
}

func streamRipgrepJSON(ctx context.Context, rgPath, wsRoot string, rgArgs []string, onLine func(raw []byte) (stop bool)) (bool, error) {
	rgCtx, cancelRG := context.WithCancel(ctx)
	defer cancelRG()

	cmd := exec.CommandContext(rgCtx, rgPath, rgArgs...)
	cmd.Dir = wsRoot
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.TempDir()}
	workspace.ConfigureCommandCancellation(cmd, cmdWaitDelay)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return false, err
	}
	stderr := &gitx.CappedBuffer{Limit: 64 << 10}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return false, err
	}

	truncated := false
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), maxInspectFileBytes)
	for scanner.Scan() {
		if onLine(scanner.Bytes()) {
			truncated = true
			cancelRG()
			break
		}
	}
	scanErr := scanner.Err()
	if truncated || scanErr != nil {
		cancelRG()
		_, _ = io.Copy(io.Discard, stdout)
	}
	waitErr := cmd.Wait()
	if !truncated {
		if scanErr != nil {
			return false, fmt.Errorf("read ripgrep output: %w", scanErr)
		}
		if err := checkRipgrepExit(waitErr, stderr.String()); err != nil {
			return false, err
		}
	}
	return truncated, nil
}

func normalizeRGPath(raw string) string {
	return path.Clean(strings.TrimPrefix(filepath.ToSlash(raw), "./"))
}

func searchWithRipgrep(ctx context.Context, rgPath, wsRoot, cleanedPath, query, globFilter string, excludeGlobs []string, isRegex, caseInsensitive bool, maxMatches int) ([]searchMatch, bool, error) {
	rgArgs := buildBaseRipgrepArgs(cleanedPath, query, globFilter, excludeGlobs, isRegex, caseInsensitive)
	matches := make([]searchMatch, 0, minInt(maxMatches, 32))
	truncated, err := streamRipgrepJSON(ctx, rgPath, wsRoot, rgArgs, func(raw []byte) bool {
		var evt struct {
			Type string `json:"type"`
			Data struct {
				Path struct {
					Text string `json:"text"`
				} `json:"path"`
				Lines struct {
					Text string `json:"text"`
				} `json:"lines"`
				LineNumber int `json:"line_number"`
			} `json:"data"`
		}
		if err := json.Unmarshal(raw, &evt); err != nil || evt.Type != "match" {
			return false
		}
		rel := normalizeRGPath(evt.Data.Path.Text)
		if workspace.IsGitInternal(rel) || workspace.IsSensitivePath(rel) || hasDefaultIgnoredSegment(rel) {
			return false
		}
		if len(matches) >= maxMatches {
			return true
		}
		lineText := strings.TrimRight(evt.Data.Lines.Text, "\r\n")
		matches = append(matches, searchMatch{
			Path: rel,
			Line: evt.Data.LineNumber,
			Text: truncateRunes(lineText, maxSearchLineRunes),
		})
		return false
	})
	if err != nil {
		return nil, false, err
	}
	return matches, truncated, nil
}

func searchFilesWithRipgrep(ctx context.Context, rgPath, wsRoot, cleanedPath, query, globFilter string, excludeGlobs []string, isRegex, caseInsensitive bool, maxFiles int) ([]string, bool, error) {
	rgArgs := append([]string{"--max-count=1"}, buildBaseRipgrepArgs(cleanedPath, query, globFilter, excludeGlobs, isRegex, caseInsensitive)...)
	var files []string
	seen := make(map[string]bool)
	truncated, err := streamRipgrepJSON(ctx, rgPath, wsRoot, rgArgs, func(raw []byte) bool {
		var evt struct {
			Type string `json:"type"`
			Data struct {
				Path struct {
					Text string `json:"text"`
				} `json:"path"`
			} `json:"data"`
		}
		if err := json.Unmarshal(raw, &evt); err != nil || evt.Type != "match" {
			return false
		}
		rel := normalizeRGPath(evt.Data.Path.Text)
		if seen[rel] || workspace.IsGitInternal(rel) || workspace.IsSensitivePath(rel) || hasDefaultIgnoredSegment(rel) {
			return false
		}
		if len(files) >= maxFiles {
			return true
		}
		seen[rel] = true
		files = append(files, rel)
		return false
	})
	if err != nil {
		return nil, false, err
	}
	sort.Strings(files)
	return files, truncated, nil
}

func searchCountsWithRipgrep(ctx context.Context, rgPath, wsRoot, cleanedPath, query, globFilter string, excludeGlobs []string, isRegex, caseInsensitive bool, maxFiles int) ([]searchFileCount, bool, error) {
	rgArgs := buildBaseRipgrepArgs(cleanedPath, query, globFilter, excludeGlobs, isRegex, caseInsensitive)
	var counts []searchFileCount
	truncated, err := streamRipgrepJSON(ctx, rgPath, wsRoot, rgArgs, func(raw []byte) bool {
		var evt struct {
			Type string `json:"type"`
			Data struct {
				Path struct {
					Text string `json:"text"`
				} `json:"path"`
				Stats struct {
					MatchedLines int `json:"matched_lines"`
				} `json:"stats"`
			} `json:"data"`
		}
		if err := json.Unmarshal(raw, &evt); err != nil || evt.Type != "end" || evt.Data.Stats.MatchedLines <= 0 {
			return false
		}
		rel := normalizeRGPath(evt.Data.Path.Text)
		if workspace.IsGitInternal(rel) || workspace.IsSensitivePath(rel) || hasDefaultIgnoredSegment(rel) {
			return false
		}
		if len(counts) >= maxFiles {
			return true
		}
		counts = append(counts, searchFileCount{Path: rel, Matches: evt.Data.Stats.MatchedLines})
		return false
	})
	if err != nil {
		return nil, false, err
	}
	sort.Slice(counts, func(i, j int) bool { return counts[i].Path < counts[j].Path })
	return counts, truncated, nil
}

func checkRipgrepExit(waitErr error, stderrText string) error {
	if waitErr == nil {
		return nil
	}
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) || exitErr.ExitCode() > 1 {
		errMsg := strings.TrimSpace(stderrText)
		if errMsg == "" {
			errMsg = waitErr.Error()
		}
		return errors.New(errMsg)
	}
	return nil
}

func searchWithGoRootScoped(ctx context.Context, wsRoot, cleanedPath, query, globFilter string, excludeGlobs []string, matcher *regexp.Regexp, caseInsensitive bool, maxMatches int) ([]searchMatch, bool, error) {
	matches := make([]searchMatch, 0, minInt(maxMatches, 32))
	truncated := false
	errStop := errors.New("stop search")

	err := walkSearchableFiles(ctx, wsRoot, cleanedPath, globFilter, excludeGlobs, query, matcher, caseInsensitive, func(rel string, lineNum int, cleanLine string) (bool, error) {
		if len(matches) >= maxMatches {
			truncated = true
			return false, errStop
		}
		matches = append(matches, searchMatch{
			Path: rel,
			Line: lineNum,
			Text: truncateRunes(cleanLine, maxSearchLineRunes),
		})
		return true, nil
	})
	if err != nil && !errors.Is(err, errStop) {
		return nil, false, err
	}
	return matches, truncated, nil
}

func searchFilesWithGoRoot(ctx context.Context, wsRoot, cleanedPath, query, globFilter string, excludeGlobs []string, matcher *regexp.Regexp, caseInsensitive bool, maxFiles int) ([]string, bool, error) {
	var files []string
	seen := make(map[string]bool)
	truncated := false
	errStop := errors.New("stop search")

	err := walkSearchableFiles(ctx, wsRoot, cleanedPath, globFilter, excludeGlobs, query, matcher, caseInsensitive, func(rel string, _ int, _ string) (bool, error) {
		if seen[rel] {
			return false, nil
		}
		if len(files) >= maxFiles {
			truncated = true
			return false, errStop
		}
		seen[rel] = true
		files = append(files, rel)
		return false, nil // advance to next file
	})
	if err != nil && !errors.Is(err, errStop) {
		return nil, false, err
	}
	sort.Strings(files)
	return files, truncated, nil
}

func searchCountsWithGoRoot(ctx context.Context, wsRoot, cleanedPath, query, globFilter string, excludeGlobs []string, matcher *regexp.Regexp, caseInsensitive bool, maxFiles int) ([]searchFileCount, bool, error) {
	countByFile := make(map[string]int)
	var order []string
	truncated := false
	errStop := errors.New("stop search")

	err := walkSearchableFiles(ctx, wsRoot, cleanedPath, globFilter, excludeGlobs, query, matcher, caseInsensitive, func(rel string, _ int, _ string) (bool, error) {
		if _, exists := countByFile[rel]; !exists {
			if len(order) >= maxFiles {
				truncated = true
				return false, errStop
			}
			order = append(order, rel)
		}
		countByFile[rel]++
		return true, nil
	})
	if err != nil && !errors.Is(err, errStop) {
		return nil, false, err
	}
	sort.Strings(order)
	out := make([]searchFileCount, 0, len(order))
	for _, rel := range order {
		out = append(out, searchFileCount{Path: rel, Matches: countByFile[rel]})
	}
	return out, truncated, nil
}

func walkSearchableFiles(ctx context.Context, wsRoot, cleanedPath, globFilter string, excludeGlobs []string, query string, matcher *regexp.Regexp, caseInsensitive bool, onMatch func(rel string, lineNum int, cleanLine string) (keepScanningFile bool, err error)) error {
	root, err := os.OpenRoot(wsRoot)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	foldedQuery := query
	if caseInsensitive && matcher == nil {
		foldedQuery = strings.ToLower(query)
	}

	return fs.WalkDir(root.FS(), cleanedPath, func(p string, d fs.DirEntry, wErr error) error {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if wErr != nil {
			return nil
		}
		if p == "." {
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
		if d.IsDir() {
			if isDefaultIgnoredDirName(d.Name()) || hasDefaultIgnoredSegment(p) {
				return fs.SkipDir
			}
			return nil
		}
		if hasDefaultIgnoredSegment(p) {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if globFilter != "" {
			ok, mErr := matchGlobPath(globFilter, p)
			if mErr != nil || !ok {
				return nil
			}
		}
		if len(excludeGlobs) > 0 && matchesAnyGlob(excludeGlobs, p) {
			return nil
		}

		f, openErr := workspace.OpenReadInRoot(root, p)
		if openErr != nil {
			return nil
		}
		defer func() { _ = f.Close() }()

		reader := bufio.NewReaderSize(io.LimitReader(f, maxInspectFileBytes), 32*1024)
		peek, _ := reader.Peek(4096)
		if bytes.IndexByte(peek, 0) >= 0 {
			return nil
		}

		lineNum := 0
		for {
			if ctx != nil && lineNum%1024 == 0 && ctx.Err() != nil {
				return ctx.Err()
			}
			line, readErr := reader.ReadString('\n')
			if len(line) > 0 {
				lineNum++
				clean := strings.TrimRight(line, "\r\n")
				var matched bool
				switch {
				case matcher != nil:
					matched = matcher.MatchString(clean)
				case caseInsensitive:
					matched = strings.Contains(strings.ToLower(clean), foldedQuery)
				default:
					matched = strings.Contains(clean, query)
				}
				if matched {
					keep, cbErr := onMatch(p, lineNum, clean)
					if cbErr != nil {
						return cbErr
					}
					if !keep {
						break
					}
				}
			}
			if readErr != nil {
				break
			}
		}
		return nil
	})
}

func attachSearchContext(wsRoot string, matches []searchMatch, contextLines int) []searchMatch {
	// Group match indices by file so only one file's lines are held in memory at a time.
	byFile := make(map[string][]int)
	fileOrder := make([]string, 0)
	for idx := range matches {
		p := matches[idx].Path
		if _, seen := byFile[p]; !seen {
			fileOrder = append(fileOrder, p)
		}
		byFile[p] = append(byFile[p], idx)
	}

	for _, rel := range fileOrder {
		data, err := workspace.ReadFileRoot(wsRoot, rel, maxInspectFileBytes)
		if err != nil || bytes.IndexByte(data[:minInt(4096, len(data))], 0) >= 0 {
			continue
		}
		fileLines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
		if len(fileLines) > 0 && fileLines[len(fileLines)-1] == "" {
			fileLines = fileLines[:len(fileLines)-1]
		}
		if len(fileLines) == 0 {
			continue
		}
		for _, idx := range byFile[rel] {
			m := &matches[idx]
			if m.Line < 1 || m.Line > len(fileLines) {
				continue
			}
			startBefore := m.Line - contextLines
			if startBefore < 1 {
				startBefore = 1
			}
			for ln := startBefore; ln < m.Line; ln++ {
				m.Before = append(m.Before, searchContextLine{
					Line: ln,
					Text: truncateRunes(fileLines[ln-1], maxSearchLineRunes),
				})
			}
			endAfter := m.Line + contextLines
			if endAfter > len(fileLines) {
				endAfter = len(fileLines)
			}
			for ln := m.Line + 1; ln <= endAfter; ln++ {
				m.After = append(m.After, searchContextLine{
					Line: ln,
					Text: truncateRunes(fileLines[ln-1], maxSearchLineRunes),
				})
			}
		}
	}
	return matches
}
