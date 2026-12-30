package tools

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
)

const (
	defaultBlameLines     = 100
	maxBlameLines         = 200
	maxBlameTextBytes     = 32 * 1024
	minDiffPageBytes      = 256
	maxUntrackedList      = 200
	maxSafeGitOutputBytes = 32 * 1024 * 1024
	maxSafeGitStderrBytes = 256 * 1024
)

type blameLineEntry struct {
	Commit     string `json:"commit"`
	Author     string `json:"author,omitempty"`
	AuthorTime string `json:"author_time,omitempty"`
	Summary    string `json:"summary,omitempty"`
	Text       string `json:"text"`
	Line       int    `json:"line"`
}

type conflictFileEntry struct {
	Path           string                   `json:"path"`
	Status         string                   `json:"status"`
	Hunks          []workspace.ConflictHunk `json:"hunks,omitempty"`
	MarkerCount    int                      `json:"marker_count"`
	FileExists     bool                     `json:"file_exists"`
	Binary         bool                     `json:"binary,omitempty"`
	Unreadable     bool                     `json:"unreadable,omitempty"`
	ScanTruncated  bool                     `json:"scan_truncated,omitempty"`
	HunksTruncated bool                     `json:"hunks_truncated,omitempty"`
}

func (e *Executor) execGitInspect(ctx context.Context, ws workspace.Workspace, args map[string]any) CallResult {
	action, err := requiredString(args, "action")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}

	baseRef := strings.TrimSpace(optionalString(args, "base_ref", ""))
	if baseRef != "" && !workspace.IsSafeGitRef(baseRef) {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid base_ref %q", baseRef)
	}
	headRef := strings.TrimSpace(optionalString(args, "head_ref", ""))
	if headRef != "" && !workspace.IsSafeGitRef(headRef) {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid head_ref %q", headRef)
	}
	if headRef != "" && baseRef == "" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "head_ref requires base_ref")
	}

	diffMode := strings.TrimSpace(optionalString(args, "diff_mode", "three_dot"))
	if diffMode == "" {
		diffMode = "three_dot"
	}
	if diffMode != "three_dot" && diffMode != "two_dot" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid diff_mode %q: expected three_dot or two_dot", diffMode)
	}

	if headRef != "" && action != "diff_stat" && action != "diff" && action != "log" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "head_ref is only supported for diff_stat, diff, and log")
	}

	relFilter := strings.TrimSpace(optionalString(args, "path", ""))
	cleanedPath := "."
	if relFilter != "" {
		allowDot := action != "blame"
		cleanedPath, err = workspace.ValidateRelPath(relFilter, allowDot)
		if err != nil {
			return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error())
		}
	}

	gitCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	var res CallResult
	switch action {
	case "status":
		res = e.execGitStatus(gitCtx, ws, cleanedPath)
	case "conflicts":
		res = e.execGitConflicts(gitCtx, ws, cleanedPath)
	case "diff_stat":
		res = e.execGitDiffStat(gitCtx, ws, baseRef, headRef, diffMode, cleanedPath)
	case "diff":
		res = e.execGitDiff(gitCtx, ws, baseRef, headRef, diffMode, cleanedPath, args)
	case "log":
		res = e.execGitLog(gitCtx, ws, baseRef, headRef, diffMode, cleanedPath, args)
	case "show":
		res = e.execGitShow(gitCtx, ws, baseRef, cleanedPath, args)
	case "blame":
		if relFilter == "" {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "path is required for git_inspect action='blame'")
		}
		res = e.execGitBlame(gitCtx, ws, baseRef, cleanedPath, args)
	case "branch_list":
		res = e.execGitInspectBranchList(gitCtx, ws)
	case "stash_list":
		res = e.execGitInspectStashList(gitCtx, ws)
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported git_inspect action %q: expected status, conflicts, diff_stat, diff, log, show, blame, branch_list, or stash_list", action)
	}
	res.Telemetry.Action = action
	if res.Telemetry.Engine == "" {
		res.Telemetry.Engine = "git"
	}
	return res
}

func parseGitBranchList(stdout string) ([]map[string]any, string) {
	branches := make([]map[string]any, 0)
	currentBranch := ""
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 3 {
			continue
		}
		isCurrent := parts[1] == "*"
		if isCurrent {
			currentBranch = parts[0]
		}
		upstream := ""
		if len(parts) >= 4 {
			upstream = parts[3]
		}
		branches = append(branches, map[string]any{
			"name":     parts[0],
			"current":  isCurrent,
			"sha":      parts[2],
			"upstream": upstream,
		})
	}
	return branches, currentBranch
}

func (e *Executor) execGitInspectBranchList(ctx context.Context, ws workspace.Workspace) CallResult {
	stdout, stderr, err := runSafeHostGit(ctx, ws.Root, "branch", "--list", "--format=%(refname:short)|%(HEAD)|%(objectname:short)|%(upstream:short)")
	if err != nil {
		msg := stderr
		if msg == "" {
			msg = stdout
		}
		if msg == "" {
			msg = err.Error()
		}
		return errorResultWithCode(toolspec.ErrCodeGitActionDenied, "git_inspect(branch_list) failed: %s", msg)
	}
	branches, currentBranch := parseGitBranchList(stdout)
	return jsonResultWithTelemetry(map[string]any{
		"workspace_id":   ws.ID,
		"action":         "branch_list",
		"scope":          "workspace_local",
		"branch":         currentBranch,
		"current_branch": currentBranch,
		"branches":       branches,
		"count":          len(branches),
		"output":         stdout,
	}, toolspec.CallTelemetry{Action: "branch_list", Engine: "git"})
}

func (e *Executor) execGitInspectStashList(ctx context.Context, ws workspace.Workspace) CallResult {
	stdout, stderr, err := runSafeHostGit(ctx, ws.Root, "stash", "list")
	if err != nil {
		msg := stderr
		if msg == "" {
			msg = stdout
		}
		if msg == "" {
			msg = err.Error()
		}
		return errorResultWithCode(toolspec.ErrCodeGitActionDenied, "git_inspect(stash_list) failed: %s", msg)
	}
	stashes := make([]string, 0)
	for _, line := range strings.Split(stdout, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			stashes = append(stashes, trimmed)
		}
	}
	return jsonResultWithTelemetry(map[string]any{
		"workspace_id": ws.ID,
		"action":       "stash_list",
		"stashes":      stashes,
		"count":        len(stashes),
		"output":       stdout,
	}, toolspec.CallTelemetry{Action: "stash_list", Engine: "git"})
}

func (e *Executor) execGitStatus(ctx context.Context, ws workspace.Workspace, cleanedPath string) CallResult {
	gitArgs := append([]string{"status", "--porcelain=v1", "-b"}, gitScopedPathspecs(cleanedPath)...)
	out, gitTrunc, err := e.runSafeGit(ctx, ws.Root, gitArgs...)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "git_inspect status failed: %v", err)
	}
	untracked, untrackedTrunc := e.listUntrackedFiles(ctx, ws.Root, cleanedPath)
	truncated := gitTrunc || untrackedTrunc

	resp := map[string]any{
		"workspace_id": ws.ID,
		"action":       "status",
		"truncated":    truncated,
		"output":       strings.TrimRight(out, "\r\n"),
	}
	if len(untracked) > 0 {
		resp["untracked_files"] = untracked
		resp["untracked_truncated"] = untrackedTrunc
	}
	return jsonResultWithTelemetry(resp, toolspec.CallTelemetry{
		Action:    "status",
		Engine:    "git",
		Truncated: truncated,
	})
}

func (e *Executor) execGitConflicts(ctx context.Context, ws workspace.Workspace, cleanedPath string) CallResult {
	gitArgs := append([]string{"status", "--porcelain=v1", "-z"}, gitScopedPathspecs(cleanedPath)...)
	out, gitTrunc, err := e.runSafeGit(ctx, ws.Root, gitArgs...)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "git_inspect conflicts failed: %v", err)
	}

	inRebase := workspace.GitSubpathExists(ctx, ws.Root, "rebase-merge") || workspace.GitSubpathExists(ctx, ws.Root, "rebase-apply")
	inMerge := workspace.GitSubpathExists(ctx, ws.Root, "MERGE_HEAD")

	entries, truncated := workspace.ParseUnmergedStatusEntries(out)
	if gitTrunc {
		truncated = true
	}
	conflicts := make([]conflictFileEntry, 0, len(entries))
	totalMarkers := 0

	for _, item := range entries {
		cleanedRel, valErr := workspace.ValidateRelPath(item.Path, false)
		if valErr != nil {
			continue
		}
		rep, scanErr := workspace.ScanFileConflictHunks(ws.Root, cleanedRel)
		if scanErr != nil {
			conflicts = append(conflicts, conflictFileEntry{
				Path:       cleanedRel,
				Status:     item.Status,
				Unreadable: true,
			})
			continue
		}
		totalMarkers += rep.MarkerCount
		if rep.ScanTruncated {
			truncated = true
		}
		conflicts = append(conflicts, conflictFileEntry{
			Path:           cleanedRel,
			Status:         item.Status,
			FileExists:     rep.FileExists,
			Binary:         rep.Binary,
			ScanTruncated:  rep.ScanTruncated,
			MarkerCount:    rep.MarkerCount,
			Hunks:          rep.Hunks,
			HunksTruncated: rep.HunksTruncated,
		})
	}

	resp := map[string]any{
		"workspace_id":   ws.ID,
		"action":         "conflicts",
		"in_rebase":      inRebase,
		"in_merge":       inMerge,
		"conflict_count": len(conflicts),
		"total_markers":  totalMarkers,
		"conflicts":      conflicts,
		"truncated":      truncated,
	}
	if len(conflicts) > 0 {
		resp["hint"] = "Inspect conflicted line ranges via read_file, resolve with edit_file (removing all <<<<<<<, =======, and >>>>>>> markers), verify tests with run_tests or run_check, then call github_rebase(action=\"continue\")."
	}
	return jsonResultWithTelemetry(resp, toolspec.CallTelemetry{
		Action:    "conflicts",
		Engine:    "git",
		Truncated: truncated,
	})
}

func (e *Executor) execGitDiffStat(ctx context.Context, ws workspace.Workspace, baseRef, headRef, diffMode, cleanedPath string) CallResult {
	refSpec := buildCompareSpec(ctx, ws.Root, baseRef, headRef, diffMode)
	gitArgs := []string{"diff", "--no-ext-diff", "--no-textconv", "--stat"}
	if refSpec != "" {
		gitArgs = append(gitArgs, refSpec)
	}
	gitArgs = append(gitArgs, gitScopedPathspecs(cleanedPath)...)

	out, gitTrunc, err := e.runSafeGit(ctx, ws.Root, gitArgs...)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "git_inspect diff_stat failed: %v", err)
	}
	untracked, untrackedTrunc := e.listUntrackedFiles(ctx, ws.Root, cleanedPath)
	truncated := gitTrunc || untrackedTrunc

	resp := map[string]any{
		"workspace_id": ws.ID,
		"action":       "diff_stat",
		"truncated":    truncated,
		"output":       strings.TrimRight(out, "\r\n"),
	}
	if len(untracked) > 0 {
		resp["untracked_files"] = untracked
		resp["untracked_truncated"] = untrackedTrunc
	}
	return jsonResultWithTelemetry(resp, toolspec.CallTelemetry{
		Action:    "diff_stat",
		Engine:    "git",
		Truncated: truncated,
	})
}

func (e *Executor) execGitDiff(ctx context.Context, ws workspace.Workspace, baseRef, headRef, diffMode, cleanedPath string, args map[string]any) CallResult {
	offset := optionalInt(args, "offset", 0)
	if offset < 0 {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "offset must be >= 0")
	}
	maxBytes := clampInt(optionalInt(args, "max_bytes", hardGitDiffBytes), minDiffPageBytes, hardGitDiffBytes)
	contextLines := clampInt(optionalInt(args, "context_lines", 3), 0, 20)

	refSpec := buildCompareSpec(ctx, ws.Root, baseRef, headRef, diffMode)
	gitArgs := []string{"diff", "--no-ext-diff", "--no-textconv", fmt.Sprintf("-U%d", contextLines)}
	if refSpec != "" {
		gitArgs = append(gitArgs, refSpec)
	}
	gitArgs = append(gitArgs, gitScopedPathspecs(cleanedPath)...)

	out, gitTrunc, err := e.runSafeGit(ctx, ws.Root, gitArgs...)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "git_inspect diff failed: %v", err)
	}
	out = filterSensitiveDiffHunks(out)
	return pagedGitDiffResult(ws.ID, "diff", out, offset, maxBytes, gitTrunc)
}

func (e *Executor) execGitLog(ctx context.Context, ws workspace.Workspace, baseRef, headRef, diffMode, cleanedPath string, args map[string]any) CallResult {
	limit := clampInt(optionalInt(args, "limit", defaultGitLogLimit), 1, hardGitLogLimit)
	gitArgs := []string{"log", fmt.Sprintf("-n%d", limit), "--oneline", "--decorate"}
	if baseRef != "" && headRef != "" {
		gitArgs = append(gitArgs, joinGitRefs(baseRef, headRef, diffMode))
	} else if baseRef != "" {
		gitArgs = append(gitArgs, baseRef)
	}
	gitArgs = append(gitArgs, gitScopedPathspecs(cleanedPath)...)

	out, gitTrunc, err := e.runSafeGit(ctx, ws.Root, gitArgs...)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "git_inspect log failed: %v", err)
	}
	return jsonResultWithTelemetry(map[string]any{
		"workspace_id": ws.ID,
		"action":       "log",
		"truncated":    gitTrunc,
		"output":       strings.TrimRight(out, "\r\n"),
	}, toolspec.CallTelemetry{
		Action:    "log",
		Engine:    "git",
		Truncated: gitTrunc,
	})
}

func (e *Executor) execGitShow(ctx context.Context, ws workspace.Workspace, baseRef, cleanedPath string, args map[string]any) CallResult {
	offset := optionalInt(args, "offset", 0)
	if offset < 0 {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "offset must be >= 0")
	}
	maxBytes := clampInt(optionalInt(args, "max_bytes", hardGitDiffBytes), minDiffPageBytes, hardGitDiffBytes)
	contextLines := clampInt(optionalInt(args, "context_lines", 3), 0, 20)

	target := baseRef
	if target == "" {
		target = "HEAD"
	}
	gitArgs := []string{"show", "--no-ext-diff", "--no-textconv", "--stat", "-p", fmt.Sprintf("-U%d", contextLines), target}
	gitArgs = append(gitArgs, gitScopedPathspecs(cleanedPath)...)

	out, gitTrunc, err := e.runSafeGit(ctx, ws.Root, gitArgs...)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "git_inspect show failed: %v", err)
	}
	out = filterSensitiveDiffHunks(out)
	return pagedGitDiffResult(ws.ID, "show", out, offset, maxBytes, gitTrunc)
}

func (e *Executor) execGitBlame(ctx context.Context, ws workspace.Workspace, baseRef, cleanedPath string, args map[string]any) CallResult {
	startLine := optionalInt(args, "start_line", 1)
	if startLine < 1 {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "start_line must be >= 1")
	}
	defaultEnd := math.MaxInt
	if startLine <= math.MaxInt-(defaultBlameLines-1) {
		defaultEnd = startLine + defaultBlameLines - 1
	}
	endLine := optionalInt(args, "end_line", defaultEnd)
	if endLine < startLine {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "end_line (%d) must be >= start_line (%d)", endLine, startLine)
	}
	truncated := false
	if endLine-startLine >= maxBlameLines {
		endLine = startLine + maxBlameLines - 1
		truncated = true
	}

	if baseRef == "" {
		// Validate live workspace file safely via os.OpenRoot before running blame.
		f, err := workspace.OpenRead(ws.Root, cleanedPath)
		if err != nil {
			return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error())
		}
		info, statErr := f.Stat()
		if statErr != nil {
			_ = f.Close()
			return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(statErr), "stat %q: %v", cleanedPath, statErr)
		}
		if info.IsDir() {
			_ = f.Close()
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%q is a directory", cleanedPath)
		}
		data, readErr := io.ReadAll(io.LimitReader(f, maxInspectFileBytes+1))
		_ = f.Close()
		if readErr != nil {
			return errorResultWithCode(toolspec.ErrCodeInternal, "read %q: %v", cleanedPath, readErr)
		}
		if bytes.IndexByte(data[:minInt(8192, len(data))], 0) >= 0 {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%q appears to be a binary file", cleanedPath)
		}
		totalLines := countLines(data)
		if totalLines == 0 {
			return jsonResultWithTelemetry(map[string]any{
				"workspace_id": ws.ID,
				"action":       "blame",
				"path":         cleanedPath,
				"total_lines":  0,
				"truncated":    false,
				"lines":        []blameLineEntry{},
			}, toolspec.CallTelemetry{
				Action: "blame",
				Engine: "git",
			})
		}
		if startLine > totalLines {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "start_line (%d) exceeds file total_lines (%d)", startLine, totalLines)
		}
		if endLine > totalLines {
			endLine = totalLines
			truncated = false
		}
	}

	gitArgs := []string{"blame", "--line-porcelain", fmt.Sprintf("-L%d,%d", startLine, endLine)}
	if baseRef != "" {
		gitArgs = append(gitArgs, baseRef)
	}
	gitArgs = append(gitArgs, "--", cleanedPath)

	out, gitTrunc, err := e.runSafeGit(ctx, ws.Root, gitArgs...)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "git_inspect blame failed: %v", err)
	}

	entries, blameTruncated := parseBlamePorcelain(out)
	if blameTruncated || gitTrunc {
		truncated = true
	}
	return jsonResultWithTelemetry(map[string]any{
		"workspace_id": ws.ID,
		"action":       "blame",
		"path":         cleanedPath,
		"start_line":   startLine,
		"end_line":     endLine,
		"count":        len(entries),
		"truncated":    truncated,
		"lines":        entries,
	}, toolspec.CallTelemetry{
		Action:    "blame",
		Engine:    "git",
		Truncated: truncated,
		Paginated: startLine > 1,
	})
}

func pagedGitDiffResult(wsID, action, rawOut string, offset, maxBytes int, sourceTruncated bool) CallResult {
	trimmed := strings.TrimRight(rawOut, "\r\n")
	totalBytes := len(trimmed)
	if totalBytes == 0 || offset >= totalBytes {
		resp := map[string]any{
			"workspace_id": wsID,
			"action":       action,
			"offset":       offset,
			"total_bytes":  totalBytes,
			"next_offset":  totalBytes,
			"truncated":    sourceTruncated,
			"output":       "",
		}
		if sourceTruncated {
			resp["source_truncated"] = true
		}
		return jsonResultWithTelemetry(resp, toolspec.CallTelemetry{
			Action:     action,
			Engine:     "git",
			TotalBytes: int64(totalBytes),
			Truncated:  sourceTruncated,
			Paginated:  offset > 0,
		})
	}

	start := adjustUTF8OffsetStart(trimmed, offset)
	end := minInt(start+maxBytes, totalBytes)
	end = adjustUTF8OffsetEnd(trimmed, start, end)

	page := trimmed[start:end]
	pageTruncated := end < totalBytes
	truncated := pageTruncated || sourceTruncated
	nextOffset := end
	if pageTruncated {
		page += fmt.Sprintf("\n\n... [diff truncated at %d/%d bytes; pass offset=%d to continue, or use action=\"diff_stat\" first then action=\"diff\" with a specific path]", end, totalBytes, nextOffset)
	} else if sourceTruncated {
		page += "\n\n... [git output hit capture cap; narrow with path=... or use action=\"diff_stat\" first]"
	}

	resp := map[string]any{
		"workspace_id": wsID,
		"action":       action,
		"offset":       start,
		"total_bytes":  totalBytes,
		"next_offset":  nextOffset,
		"truncated":    truncated,
		"output":       page,
	}
	if sourceTruncated {
		resp["source_truncated"] = true
	}
	return jsonResultWithTelemetry(resp, toolspec.CallTelemetry{
		Action:     action,
		Engine:     "git",
		TotalBytes: int64(totalBytes),
		Truncated:  truncated,
		Paginated:  offset > 0,
	})
}

func adjustUTF8OffsetStart(s string, offset int) int {
	if offset <= 0 {
		return 0
	}
	if offset >= len(s) {
		return len(s)
	}
	for offset < len(s) && !utf8.RuneStart(s[offset]) {
		offset++
	}
	return offset
}

func adjustUTF8OffsetEnd(s string, start, end int) int {
	if end >= len(s) {
		return len(s)
	}
	for end > start && !utf8.RuneStart(s[end]) {
		end--
	}
	if end == start {
		_, size := utf8.DecodeRuneInString(s[start:])
		if size > 0 && start+size <= len(s) {
			return start + size
		}
	}
	return end
}

func buildCompareSpec(ctx context.Context, wsRoot, baseRef, headRef, diffMode string) string {
	if baseRef != "" && headRef != "" {
		return joinGitRefs(baseRef, headRef, diffMode)
	}
	return resolveGitBaseRef(ctx, wsRoot, baseRef)
}

func joinGitRefs(baseRef, headRef, diffMode string) string {
	if diffMode == "two_dot" {
		return baseRef + ".." + headRef
	}
	return baseRef + "..." + headRef
}

func resolveGitBaseRef(ctx context.Context, wsRoot, baseRef string) string {
	if baseRef != "" {
		return baseRef
	}
	if _, _, err := runSafeGit(ctx, wsRoot, "rev-parse", "--verify", "HEAD"); err == nil {
		return "HEAD"
	}
	return ""
}

func gitScopedPathspecs(cleanedPath string) []string {
	scoped := cleanedPath
	if scoped != "." && (strings.HasPrefix(scoped, ":") || strings.ContainsAny(scoped, "*?[")) {
		scoped = ":(literal)" + scoped
	}
	specs := []string{"--", scoped}
	specs = append(specs, workspace.SensitiveGitPathspecs()...)
	return specs
}

func (e *Executor) listUntrackedFiles(ctx context.Context, wsRoot, cleanedPath string) ([]string, bool) {
	args := append([]string{"status", "--porcelain=v1", "-z", "-uall"}, gitScopedPathspecs(cleanedPath)...)
	out, gitTrunc, err := e.runSafeGit(ctx, wsRoot, args...)
	if err != nil {
		return nil, false
	}
	var untracked []string
	truncated := gitTrunc
	for _, rec := range strings.Split(out, "\x00") {
		if len(rec) < 4 || !strings.HasPrefix(rec, "?? ") {
			continue
		}
		p := rec[3:]
		if workspace.IsGitInternal(p) || workspace.IsSensitivePath(p) {
			continue
		}
		if len(untracked) >= maxUntrackedList {
			truncated = true
			break
		}
		untracked = append(untracked, p)
	}
	return untracked, truncated
}

func isDiffSectionHeader(line string) bool {
	return strings.HasPrefix(line, "diff --git ") ||
		strings.HasPrefix(line, "diff --cc ") ||
		strings.HasPrefix(line, "diff --combined ")
}

func filterSensitiveDiffHunks(raw string) string {
	if !strings.Contains(raw, "diff --git ") && !strings.Contains(raw, "diff --cc ") && !strings.Contains(raw, "diff --combined ") {
		return raw
	}
	lines := strings.SplitAfter(raw, "\n")
	var out strings.Builder
	out.Grow(len(raw))

	// Buffer hunk header lines until @@ / next diff so ---/+++/rename headers with quoted spaces
	// are also checked before emitting any line of a sensitive file hunk.
	inHunk := false
	skipHunk := false
	var headerBuf []string
	flushHeader := func() {
		if !skipHunk {
			for _, hl := range headerBuf {
				out.WriteString(hl)
			}
		}
		headerBuf = headerBuf[:0]
	}

	for _, line := range lines {
		if isDiffSectionHeader(line) {
			if inHunk {
				flushHeader()
			}
			inHunk = true
			skipHunk = isSensitiveDiffHeader(line)
			headerBuf = append(headerBuf[:0], line)
			continue
		}
		if !inHunk {
			out.WriteString(line)
			continue
		}
		if len(headerBuf) > 0 {
			if isSensitiveDiffMetaLine(line) {
				skipHunk = true
			}
			if strings.HasPrefix(line, "@@") || strings.HasPrefix(line, "GIT binary patch") {
				flushHeader()
				if !skipHunk {
					out.WriteString(line)
				}
				continue
			}
			headerBuf = append(headerBuf, line)
			continue
		}
		if !skipHunk {
			out.WriteString(line)
		}
	}
	if inHunk && len(headerBuf) > 0 {
		flushHeader()
	}
	return out.String()
}

func isSensitiveDiffHeader(headerLine string) bool {
	var trimmed string
	switch {
	case strings.HasPrefix(headerLine, "diff --git "):
		trimmed = strings.TrimSpace(strings.TrimPrefix(headerLine, "diff --git "))
	case strings.HasPrefix(headerLine, "diff --cc "):
		trimmed = strings.TrimSpace(strings.TrimPrefix(headerLine, "diff --cc "))
	case strings.HasPrefix(headerLine, "diff --combined "):
		trimmed = strings.TrimSpace(strings.TrimPrefix(headerLine, "diff --combined "))
	default:
		return false
	}
	for _, tok := range splitDiffHeaderTokens(trimmed) {
		cand := strings.TrimPrefix(strings.TrimPrefix(tok, "a/"), "b/")
		if workspace.IsGitInternal(cand) || workspace.IsSensitivePath(cand) {
			return true
		}
	}
	if idx := strings.Index(trimmed, " b/"); idx >= 0 {
		left := unquoteGitPathToken(strings.TrimSpace(trimmed[:idx]))
		right := unquoteGitPathToken(strings.TrimSpace(trimmed[idx+3:]))
		left = strings.TrimPrefix(left, "a/")
		if workspace.IsGitInternal(left) || workspace.IsSensitivePath(left) ||
			workspace.IsGitInternal(right) || workspace.IsSensitivePath(right) {
			return true
		}
	}
	return false
}

func isSensitiveDiffMetaLine(line string) bool {
	trimmed := strings.TrimRight(line, "\r\n")
	for _, prefix := range []string{"--- ", "+++ ", "rename from ", "rename to ", "copy from ", "copy to "} {
		if strings.HasPrefix(trimmed, prefix) {
			tok := unquoteGitPathToken(strings.TrimSpace(strings.TrimPrefix(trimmed, prefix)))
			if tok == "/dev/null" {
				return false
			}
			cand := strings.TrimPrefix(strings.TrimPrefix(tok, "a/"), "b/")
			return workspace.IsGitInternal(cand) || workspace.IsSensitivePath(cand)
		}
	}
	return false
}

func splitDiffHeaderTokens(s string) []string {
	var tokens []string
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] == '"' {
			start := i
			i++
			escaped := false
			for i < len(s) {
				ch := s[i]
				i++
				if escaped {
					escaped = false
					continue
				}
				if ch == '\\' {
					escaped = true
					continue
				}
				if ch == '"' {
					break
				}
			}
			tokens = append(tokens, unquoteGitPathToken(s[start:i]))
			continue
		}
		start := i
		for i < len(s) && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		tokens = append(tokens, s[start:i])
	}
	return tokens
}

func unquoteGitPathToken(tok string) string {
	if len(tok) >= 2 && tok[0] == '"' && tok[len(tok)-1] == '"' {
		if unq, err := strconv.Unquote(tok); err == nil {
			return unq
		}
		return tok[1 : len(tok)-1]
	}
	return tok
}

func parseBlamePorcelain(raw string) ([]blameLineEntry, bool) {
	type commitMeta struct {
		Author     string
		AuthorTime string
		Summary    string
	}
	metaBySHA := make(map[string]commitMeta)
	var entries []blameLineEntry

	scanner := bufio.NewScanner(strings.NewReader(raw))
	scanner.Buffer(make([]byte, 32*1024), 1024*1024)

	var curSHA string
	var curLine int
	var curMeta commitMeta
	totalTextBytes := 0
	truncated := false

	for scanner.Scan() {
		line := scanner.Text()
		if curSHA == "" {
			fields := strings.Fields(line)
			if len(fields) >= 3 && len(fields[0]) >= 40 {
				curSHA = fields[0]
				if ln, err := strconv.Atoi(fields[2]); err == nil {
					curLine = ln
				}
				curMeta = metaBySHA[curSHA]
			}
			continue
		}

		if strings.HasPrefix(line, "\t") {
			metaBySHA[curSHA] = curMeta
			shortSHA := curSHA
			if len(shortSHA) > 12 {
				shortSHA = shortSHA[:12]
			}
			text := truncateRunes(strings.TrimPrefix(line, "\t"), maxSearchLineRunes)
			if totalTextBytes+len(text) > maxBlameTextBytes && len(entries) > 0 {
				truncated = true
				break
			}
			totalTextBytes += len(text)
			entries = append(entries, blameLineEntry{
				Line:       curLine,
				Commit:     shortSHA,
				Author:     curMeta.Author,
				AuthorTime: curMeta.AuthorTime,
				Summary:    curMeta.Summary,
				Text:       text,
			})
			curSHA = ""
			curLine = 0
			continue
		}

		switch {
		case strings.HasPrefix(line, "author "):
			curMeta.Author = strings.TrimPrefix(line, "author ")
		case strings.HasPrefix(line, "author-time "):
			if sec, err := strconv.ParseInt(strings.TrimPrefix(line, "author-time "), 10, 64); err == nil {
				curMeta.AuthorTime = time.Unix(sec, 0).UTC().Format(time.RFC3339)
			}
		case strings.HasPrefix(line, "summary "):
			curMeta.Summary = truncateRunes(strings.TrimPrefix(line, "summary "), 160)
		}
	}
	if scanner.Err() != nil {
		truncated = true
	}
	return entries, truncated
}

func (e *Executor) runSafeGit(ctx context.Context, wsRoot string, args ...string) (string, bool, error) {
	limit := maxSafeGitOutputBytes
	if e != nil && e.safeGitOutputLimit > 0 {
		limit = e.safeGitOutputLimit
	}
	return runSafeGitWithLimit(ctx, wsRoot, limit, args...)
}

func runSafeGit(ctx context.Context, wsRoot string, args ...string) (string, bool, error) {
	return runSafeGitWithLimit(ctx, wsRoot, maxSafeGitOutputBytes, args...)
}

func runSafeGitWithLimit(ctx context.Context, wsRoot string, limitBytes int, args ...string) (string, bool, error) {
	res, err := gitx.Run(ctx, gitx.Options{
		Dir:              wsRoot,
		StdoutLimit:      limitBytes,
		StderrLimit:      maxSafeGitStderrBytes,
		CancelOnOverflow: true,
		WaitDelay:        cmdWaitDelay,
	}, args...)
	if err != nil {
		if res.Truncated {
			return res.Stdout, true, nil
		}
		return "", false, err
	}
	return res.Stdout, res.Truncated, nil
}
