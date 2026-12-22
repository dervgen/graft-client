package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/dervgen/graft-common/gitx"
	"github.com/dervgen/graft-common/workspace"
)

const (
	// MaxVerifiedCommands bounds the number of normalized passing commands retained per workspace.
	MaxVerifiedCommands = 32

	maxPreflightMDFiles       = 32
	maxPreflightMDBytes       = 256 * 1024
	maxUnverifiedCitations    = 24
	maxUnverifiedTotalTracked = 512
	maxUnverifiedWarnSample   = 6
	maxFingerprintDiffBytes   = 2 * 1024 * 1024
	maxFingerprintUntracked   = 64
	maxFingerprintFileBytes   = 256 * 1024
	maxFingerprintTotalBytes  = 2 * 1024 * 1024
	maxSearchHitPathsRecorded = 64
)

var trivialVerifyCommands = map[string]bool{
	"awk":      true,
	"basename": true,
	"cat":      true,
	"date":     true,
	"dirname":  true,
	"echo":     true,
	"env":      true,
	"false":    true,
	"find":     true,
	"git":      true,
	"grep":     true,
	"head":     true,
	"id":       true,
	"ls":       true,
	"printenv": true,
	"printf":   true,
	"pwd":      true,
	"readlink": true,
	"realpath": true,
	"rg":       true,
	"sed":      true,
	"stat":     true,
	"tail":     true,
	"tree":     true,
	"true":     true,
	"type":     true,
	"uname":    true,
	"wc":       true,
	"which":    true,
	"whoami":   true,
}

var mdLinkRe = regexp.MustCompile(`\]\(([^)\s]+)(?:\s+["'][^"']*["'])?\)`)

var urlSchemeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)

var diffHunkRe = regexp.MustCompile(`^@@ -[0-9]+(?:,[0-9]+)? \+([0-9]+)(?:,([0-9]+))? @@`)

// PreflightInput captures session-scoped read/search/verification evidence evaluated before github_submit_pr.
type PreflightInput struct {
	LastEditSeq      int
	LastVerifySeq    int
	SearchCount      int
	VerifiedTreeHash string
	VerifiedCommands []string
	ReadPaths        map[string]bool
	ReadGuidance     map[string]bool
	SearchHitPaths   map[string]bool
	UnreadGuidance   []string
	PartialReads     []string
	RequiredChecks   []string
}

// PreflightReport summarizes read-only pre-submit grounding and verification checks.
type PreflightReport struct {
	TreeHash                     string   `json:"tree_hash,omitempty"`
	HasDirtyChanges              bool     `json:"has_dirty_changes,omitempty"`
	VerifyFresh                  bool     `json:"verify_fresh"`
	VerifyStale                  bool     `json:"verify_stale,omitempty"`
	VerifiedCommands             []string `json:"verified_commands,omitempty"`
	MissingRequiredChecks        []string `json:"missing_required_checks,omitempty"`
	UnreadDirGuidance            []string `json:"unread_dir_guidance,omitempty"`
	PartialReadsRemaining        []string `json:"partial_reads_remaining,omitempty"`
	CitationScope                string   `json:"citation_scope,omitempty"`
	UnverifiedCitations          []string `json:"unverified_citations,omitempty"`
	UnverifiedCitationsTotal     int      `json:"unverified_citations_total,omitempty"`
	UnverifiedCitationsTruncated bool     `json:"unverified_citations_truncated,omitempty"`
	ZeroSearchBeforeSub          bool     `json:"zero_search_before_submit,omitempty"`
	Passed                       bool     `json:"passed"`
	Warnings                     []string `json:"warnings,omitempty"`
	Hint                         string   `json:"hint,omitempty"`
}

var (
	pyAssertStmtRe = regexp.MustCompile(`\bassert\b`)
	pyRunnerCallRe = regexp.MustCompile(`\b(?:pytest|unittest)\.main\s*\(`)
)

func isRealPythonInlineCheck(code string, optimizeEnabled bool) bool {
	if strings.TrimSpace(code) == "" {
		return false
	}
	var scrubbed strings.Builder
	quote := ""
	inComment := false
	escaped := false
	for i := 0; i < len(code); i++ {
		ch := code[i]
		if inComment {
			if ch == '\n' {
				inComment = false
				scrubbed.WriteByte('\n')
			}
			continue
		}
		if quote != "" {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if strings.HasPrefix(code[i:], quote) {
				i += len(quote) - 1
				quote = ""
				scrubbed.WriteByte(' ')
			}
			continue
		}
		switch ch {
		case '#':
			inComment = true
		case '\'':
			if strings.HasPrefix(code[i:], "'''") {
				quote = "'''"
				i += 2
			} else {
				quote = "'"
			}
		case '"':
			if strings.HasPrefix(code[i:], `"""`) {
				quote = `"""`
				i += 2
			} else {
				quote = `"`
			}
		default:
			scrubbed.WriteByte(ch)
		}
	}
	clean := strings.ToLower(scrubbed.String())
	if pyRunnerCallRe.MatchString(clean) {
		return true
	}
	if optimizeEnabled {
		return false
	}
	return pyAssertStmtRe.MatchString(clean)
}

func readOnlyGitConfigArgs() []string {
	args := make([]string, 0, len(gitx.SafeBaseArgs())+1)
	args = append(args, "--no-optional-locks")
	args = append(args, gitx.SafeBaseArgs()...)
	return args
}

// NormalizeVerifyCommand canonicalizes a completed command argv for verification tracking.
// Non-verification inspection/echo commands return isTrivial=true and must not mark checks fresh.
func NormalizeVerifyCommand(argv []string) (string, bool) {
	if len(argv) == 0 {
		return "", true
	}
	bin := strings.TrimSpace(argv[0])
	if bin == "" {
		return "", true
	}
	base := path.Base(strings.ReplaceAll(bin, "\\", "/"))
	if trivialVerifyCommands[strings.ToLower(base)] {
		return "", true
	}
	if strings.EqualFold(base, "python") || strings.EqualFold(base, "python3") {
		base = "python3"
	}
	if isNonVerifyInvocation(base, argv[1:]) {
		return "", true
	}
	parts := make([]string, 0, len(argv))
	parts = append(parts, base)
	for _, tok := range argv[1:] {
		for _, f := range strings.Fields(tok) {
			if strings.HasPrefix(f, "./") && len(f) > 2 && f != "./..." && !strings.HasSuffix(f, "/...") {
				f = strings.TrimPrefix(f, "./")
			}
			parts = append(parts, f)
		}
	}
	return strings.Join(parts, " "), false
}

func isNonVerifyInvocation(base string, args []string) bool {
	if len(args) == 0 {
		return false
	}
	first := strings.ToLower(args[0])
	switch first {
	case "version", "--version", "-version", "help", "--help", "-h":
		return true
	case "-v":
		if len(args) == 1 {
			return true
		}
	}
	hasInlineCodeFlag := false
	optimizeEnabled := false
	inlineCode := ""
	if base == "python3" || base == "python" {
		for idx := 0; idx < len(args); idx++ {
			tok := args[idx]
			if tok == "--" {
				break
			}
			if !strings.HasPrefix(tok, "-") || tok == "-" {
				break
			}
			if tok == "-W" || tok == "-X" || tok == "--check-hash-based-pycs" {
				idx++
				continue
			}
			if strings.HasPrefix(tok, "--check-hash-based-pycs=") {
				continue
			}
			if tok == "-c" {
				hasInlineCodeFlag = true
				if idx+1 < len(args) {
					inlineCode = args[idx+1]
				}
				break
			}
			if tok == "-O" || tok == "-OO" {
				optimizeEnabled = true
				continue
			}
			if len(tok) > 2 && !strings.HasPrefix(tok, "--") {
				foundC := false
				for j := 1; j < len(tok); j++ {
					switch tok[j] {
					case 'O':
						optimizeEnabled = true
					case 'W', 'X':
						if j == len(tok)-1 {
							idx++
						}
						j = len(tok)
					case 'c':
						hasInlineCodeFlag = true
						rest := tok[j+1:]
						if rest != "" {
							inlineCode = rest
						} else if idx+1 < len(args) {
							inlineCode = args[idx+1]
						}
						foundC = true
						j = len(tok)
					}
				}
				if foundC {
					break
				}
			}
		}
	}
	if !hasInlineCodeFlag {
		for _, tok := range args[1:] {
			low := strings.ToLower(tok)
			if low == "--help" || low == "-h" || low == "--version" {
				return true
			}
		}
	}
	// Strip comments and string literals before accepting inline python -c assertions/runners
	// so "# assert", "print('pytest')", triple-quoted strings, -O, or leading flags (-u/-B/-W/-X) cannot spoof VerifyFresh.
	if hasInlineCodeFlag {
		return !isRealPythonInlineCheck(inlineCode, optimizeEnabled)
	}
	return false
}

// ComputeWorktreeFingerprint returns a read-only SHA-256 fingerprint of HEAD, tracked diffs,
// porcelain status, and bounded untracked file contents without touching the git index.
func ComputeWorktreeFingerprint(ctx context.Context, wsRoot string) (string, bool, bool) {
	if strings.TrimSpace(wsRoot) == "" {
		return "", false, false
	}
	cfgArgs := readOnlyGitConfigArgs()
	if _, err := gitx.Run(ctx, gitx.Options{Dir: wsRoot, ConfigArgs: cfgArgs}, "rev-parse", "--git-dir"); err != nil {
		return "", false, false
	}

	h := sha256.New()
	headRes, headErr := gitx.Run(ctx, gitx.Options{Dir: wsRoot, ConfigArgs: cfgArgs}, "rev-parse", "--verify", "--quiet", "HEAD")
	if headErr != nil {
		_, _ = io.WriteString(h, "HEAD:UNBORN\n")
	} else {
		_, _ = io.WriteString(h, "HEAD:"+strings.TrimSpace(headRes.Stdout)+"\n")
	}

	statusRes, statusErr := gitx.Run(ctx, gitx.Options{
		Dir:         wsRoot,
		ConfigArgs:  cfgArgs,
		StdoutLimit: maxFingerprintDiffBytes,
	}, "status", "--porcelain=v1", "-z", "-uall")
	if statusErr != nil {
		return "", false, false
	}
	hasDirty := len(statusRes.Stdout) > 0
	_, _ = io.WriteString(h, "STATUS:\n")
	_, _ = io.WriteString(h, statusRes.Stdout)
	if statusRes.Truncated {
		_, _ = io.WriteString(h, "\nSTATUS_TRUNCATED\n")
	}

	if headErr == nil {
		diffRes, diffErr := gitx.Run(ctx, gitx.Options{
			Dir:         wsRoot,
			ConfigArgs:  cfgArgs,
			StdoutLimit: maxFingerprintDiffBytes,
		}, "diff", "--no-ext-diff", "--binary", "HEAD")
		if diffErr == nil {
			_, _ = io.WriteString(h, "\nDIFF:\n")
			_, _ = io.WriteString(h, diffRes.Stdout)
			if diffRes.Truncated {
				_, _ = io.WriteString(h, "\nDIFF_TRUNCATED\n")
			}
		}
	}

	untracked := parsePorcelainUntracked(statusRes.Stdout)
	slices.Sort(untracked)
	if len(untracked) > 0 {
		root, err := os.OpenRoot(wsRoot)
		if err == nil {
			defer func() { _ = root.Close() }()
			var total int64
			for i, rel := range untracked {
				if i >= maxFingerprintUntracked || total >= maxFingerprintTotalBytes {
					_, _ = fmt.Fprintf(h, "\nUNTRACKED_CAP:%d\n", len(untracked)-i)
					break
				}
				if workspace.IsGitInternal(rel) || workspace.IsSensitivePath(rel) {
					_, _ = io.WriteString(h, "\nUNTRACKED_SKIP:"+rel+"\n")
					continue
				}
				if symErr := workspace.CheckNoSymlinkPrefix(root, rel); symErr != nil {
					continue
				}
				info, statErr := root.Lstat(rel)
				if statErr != nil || !info.Mode().IsRegular() {
					continue
				}
				_, _ = fmt.Fprintf(h, "\nUNTRACKED:%s:%d:%d\n", rel, info.Size(), info.ModTime().UnixNano())
				f, openErr := workspace.OpenReadInRoot(root, rel)
				if openErr != nil {
					continue
				}
				limit := int64(maxFingerprintFileBytes)
				if rem := maxFingerprintTotalBytes - total; rem < limit {
					limit = rem
				}
				n, _ := io.Copy(h, io.LimitReader(f, limit))
				_ = f.Close()
				total += n
			}
		}
	}

	return hex.EncodeToString(h.Sum(nil)), true, hasDirty
}

func parsePorcelainUntracked(raw string) []string {
	if raw == "" {
		return nil
	}
	entries := strings.Split(raw, "\x00")
	var out []string
	for i := 0; i < len(entries); i++ {
		e := entries[i]
		if len(e) < 4 {
			continue
		}
		xy := e[:2]
		p := e[3:]
		if xy[0] == 'R' || xy[0] == 'C' || xy[1] == 'R' || xy[1] == 'C' {
			i++
		}
		if xy == "??" && p != "" {
			out = append(out, path.Clean(strings.ReplaceAll(p, "\\", "/")))
		}
	}
	return out
}

func parsePorcelainPaths(raw string) []string {
	if raw == "" {
		return nil
	}
	entries := strings.Split(raw, "\x00")
	var out []string
	for i := 0; i < len(entries); i++ {
		e := entries[i]
		if len(e) < 4 {
			continue
		}
		xy := e[:2]
		p := e[3:]
		// In porcelain -z format, rename/copy records emit "XY new\0old\0"; skip the old path.
		if xy[0] == 'R' || xy[0] == 'C' || xy[1] == 'R' || xy[1] == 'C' {
			i++
		}
		if xy == " D" || xy == "D " || xy == "DD" {
			continue
		}
		if p != "" {
			out = append(out, path.Clean(strings.ReplaceAll(p, "\\", "/")))
		}
	}
	return out
}

// ChangedWorkspacePaths returns sorted added/modified/untracked workspace-relative paths
// (including commits ahead of refs/graft/sync-base when present), capped at maxChangedPaths.
func ChangedWorkspacePaths(ctx context.Context, wsRoot string, maxChangedPaths int) []string {
	if strings.TrimSpace(wsRoot) == "" {
		return nil
	}
	if maxChangedPaths <= 0 {
		maxChangedPaths = 256
	}
	cfgArgs := readOnlyGitConfigArgs()
	seen := make(map[string]bool)
	addPath := func(p string) {
		clean := path.Clean(strings.TrimPrefix(strings.ReplaceAll(p, "\\", "/"), "./"))
		if clean == "" || clean == "." || strings.HasPrefix(clean, "../") {
			return
		}
		if workspace.IsGitInternal(clean) || workspace.IsSensitivePath(clean) {
			return
		}
		seen[clean] = true
	}

	if res, err := gitx.Run(ctx, gitx.Options{
		Dir:         wsRoot,
		ConfigArgs:  cfgArgs,
		StdoutLimit: maxFingerprintDiffBytes,
	}, "status", "--porcelain=v1", "-z", "-uall"); err == nil {
		for _, p := range parsePorcelainPaths(res.Stdout) {
			addPath(p)
		}
	}

	if _, err := gitx.Run(ctx, gitx.Options{Dir: wsRoot, ConfigArgs: cfgArgs}, "rev-parse", "--verify", "--quiet", "refs/graft/sync-base"); err == nil {
		if res, diffErr := gitx.Run(ctx, gitx.Options{
			Dir:         wsRoot,
			ConfigArgs:  cfgArgs,
			StdoutLimit: 512 * 1024,
		}, "diff", "--name-only", "-z", "--diff-filter=AMR", "refs/graft/sync-base...HEAD"); diffErr == nil {
			for _, p := range strings.Split(res.Stdout, "\x00") {
				if p != "" {
					addPath(p)
				}
			}
		}
	}

	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	slices.Sort(out)
	if len(out) > maxChangedPaths {
		out = out[:maxChangedPaths]
	}
	return out
}

// ChangedMarkdownPaths returns sorted added/modified/untracked Markdown paths inside wsRoot
// (including commits ahead of refs/graft/sync-base when present), capped at maxPreflightMDFiles.
func ChangedMarkdownPaths(ctx context.Context, wsRoot string) []string {
	var out []string
	for _, p := range ChangedWorkspacePaths(ctx, wsRoot, 512) {
		if strings.EqualFold(path.Ext(p), ".md") {
			out = append(out, p)
			if len(out) >= maxPreflightMDFiles {
				break
			}
		}
	}
	return out
}

// ScanBlindCitations inspects changed Markdown files for newly added YAML frontmatter
// references: entries and relative Markdown links pointing to existing workspace files
// that were never read or matched in search_text during the session.
func ScanBlindCitations(wsRoot string, changedMD []string, knownPaths map[string]bool) []string {
	out, _ := ScanDiffBlindCitations(context.Background(), wsRoot, changedMD, knownPaths)
	return out
}

// ScanDiffBlindCitations scopes blind-citation checks to diff-added lines for tracked
// modified Markdown files (against refs/graft/sync-base when present, otherwise HEAD),
// falling back to a full-file scan for new/untracked files or unborn repositories.
// It returns at most maxUnverifiedCitations sorted paths along with the total matched count.
func ScanDiffBlindCitations(ctx context.Context, wsRoot string, changedMD []string, knownPaths map[string]bool) ([]string, int) {
	out, total, _ := scanDiffBlindCitationsWithScope(ctx, wsRoot, changedMD, knownPaths)
	return out, total
}

func scanDiffBlindCitationsWithScope(ctx context.Context, wsRoot string, changedMD []string, knownPaths map[string]bool) ([]string, int, string) {
	if strings.TrimSpace(wsRoot) == "" || len(changedMD) == 0 {
		return nil, 0, ""
	}
	root, err := os.OpenRoot(wsRoot)
	if err != nil {
		return nil, 0, ""
	}
	defer func() { _ = root.Close() }()

	baseRef := preflightDiffBaseRef(ctx, wsRoot)
	changedSet := make(map[string]bool, len(changedMD))
	for _, md := range changedMD {
		changedSet[md] = true
	}

	usedDiff := false
	usedFull := false
	unverified := make(map[string]bool)
	for _, mdPath := range changedMD {
		if workspace.IsGitInternal(mdPath) || workspace.IsSensitivePath(mdPath) {
			continue
		}
		if symErr := workspace.CheckNoSymlinkPrefix(root, mdPath); symErr != nil {
			continue
		}
		info, statErr := root.Lstat(mdPath)
		if statErr != nil || !info.Mode().IsRegular() || info.Size() > maxPreflightMDBytes {
			continue
		}
		addedLines, diffScoped := addedLineNumbersForPath(ctx, wsRoot, baseRef, mdPath)
		if diffScoped {
			usedDiff = true
			if len(addedLines) == 0 {
				continue
			}
		} else {
			usedFull = true
		}
		f, openErr := workspace.OpenReadInRoot(root, mdPath)
		if openErr != nil {
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(f, maxPreflightMDBytes))
		_ = f.Close()
		if readErr != nil {
			continue
		}
		for _, target := range extractLocalCitationsForLines(mdPath, string(raw), addedLines) {
			if target == mdPath || changedSet[target] {
				continue
			}
			if knownPaths[target] {
				continue
			}
			if workspace.IsGitInternal(target) || workspace.IsSensitivePath(target) {
				continue
			}
			if symErr := workspace.CheckNoSymlinkPrefix(root, target); symErr != nil {
				continue
			}
			tInfo, tErr := root.Lstat(target)
			if tErr != nil || !tInfo.Mode().IsRegular() {
				continue
			}
			if len(unverified) < maxUnverifiedTotalTracked {
				unverified[target] = true
			}
		}
	}

	scope := ""
	switch {
	case usedDiff && usedFull:
		scope = "mixed"
	case usedFull:
		scope = "full_file"
	case usedDiff:
		scope = "diff_added"
	}
	if len(unverified) == 0 {
		return nil, 0, scope
	}
	out := make([]string, 0, len(unverified))
	for p := range unverified {
		out = append(out, p)
	}
	slices.Sort(out)
	total := len(out)
	if total > maxUnverifiedCitations {
		out = out[:maxUnverifiedCitations]
	}
	return out, total, scope
}

func preflightDiffBaseRef(ctx context.Context, wsRoot string) string {
	cfgArgs := readOnlyGitConfigArgs()
	if _, err := gitx.Run(ctx, gitx.Options{Dir: wsRoot, ConfigArgs: cfgArgs}, "rev-parse", "--verify", "--quiet", "refs/graft/sync-base"); err == nil {
		return "refs/graft/sync-base"
	}
	if _, err := gitx.Run(ctx, gitx.Options{Dir: wsRoot, ConfigArgs: cfgArgs}, "rev-parse", "--verify", "--quiet", "HEAD"); err == nil {
		return "HEAD"
	}
	return ""
}

func addedLineNumbersForPath(ctx context.Context, wsRoot, baseRef, relPath string) (map[int]bool, bool) {
	if baseRef == "" {
		return nil, false
	}
	cfgArgs := readOnlyGitConfigArgs()
	if _, err := gitx.Run(ctx, gitx.Options{Dir: wsRoot, ConfigArgs: cfgArgs}, "cat-file", "-e", baseRef+":"+relPath); err != nil {
		// Newly added or untracked file: inspect the full file.
		return nil, false
	}
	diffRes, err := gitx.Run(ctx, gitx.Options{
		Dir:         wsRoot,
		ConfigArgs:  cfgArgs,
		StdoutLimit: maxPreflightMDBytes * 2,
	}, "diff", "--unified=0", "--no-ext-diff", "--no-color", baseRef, "--", relPath)
	if err != nil || diffRes.Truncated {
		return nil, false
	}
	return parseDiffAddedLines(diffRes.Stdout), true
}

func parseDiffAddedLines(diffOutput string) map[int]bool {
	added := make(map[int]bool)
	for _, rawLine := range strings.Split(diffOutput, "\n") {
		m := diffHunkRe.FindStringSubmatch(rawLine)
		if m == nil {
			continue
		}
		start, err := strconv.Atoi(m[1])
		if err != nil || start <= 0 {
			continue
		}
		count := 1
		if m[2] != "" {
			c, cErr := strconv.Atoi(m[2])
			if cErr != nil || c <= 0 {
				continue
			}
			count = c
		}
		for i := 0; i < count; i++ {
			added[start+i] = true
		}
	}
	return added
}

type fmRefEntry struct {
	lineNo int
	value  string
}

func extractLocalCitationsForLines(mdPath, content string, addedLines map[int]bool) []string {
	if addedLines != nil && len(addedLines) == 0 {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	addCandidate := func(raw string, repoRootRelative bool) {
		target := resolveLocalCitationTarget(mdPath, raw, repoRootRelative)
		if target == "" || seen[target] {
			return
		}
		seen[target] = true
		out = append(out, target)
	}

	lines := strings.Split(content, "\n")
	bodyStartIdx := 0
	if len(lines) > 1 && strings.TrimRight(lines[0], "\r") == "---" {
		for i := 1; i < len(lines); i++ {
			if strings.TrimRight(lines[i], "\r") == "---" {
				for _, entry := range parseFrontmatterReferenceLines(lines[1:i], 2) {
					if addedLines == nil || addedLines[entry.lineNo] {
						addCandidate(entry.value, true)
					}
				}
				bodyStartIdx = i + 1
				break
			}
		}
	}

	// Scan Markdown body outside fenced code blocks (CommonMark §4.5: max 3 leading ASCII spaces,
	// matching fence char and length).
	var fenceChar byte
	fenceLen := 0
	for i := bodyStartIdx; i < len(lines); i++ {
		lineNo := i + 1
		line := strings.TrimRight(lines[i], "\r")
		if candidate, ok := stripFenceIndent(line); ok {
			if fenceLen == 0 {
				if ch, n, matched := matchFenceOpen(candidate); matched {
					fenceChar = ch
					fenceLen = n
					continue
				}
			} else {
				if isFenceClose(candidate, fenceChar, fenceLen) {
					fenceChar = 0
					fenceLen = 0
				}
				continue
			}
		}
		if fenceLen > 0 {
			continue
		}
		if addedLines != nil && !addedLines[lineNo] {
			continue
		}
		for _, m := range mdLinkRe.FindAllStringSubmatch(line, -1) {
			if len(m) >= 2 {
				addCandidate(m[1], false)
			}
		}
	}
	return out
}

func stripFenceIndent(line string) (string, bool) {
	spaces := 0
	for spaces < len(line) && line[spaces] == ' ' {
		spaces++
		if spaces > 3 {
			return "", false
		}
	}
	if spaces < len(line) && line[spaces] == '\t' {
		return "", false
	}
	return line[spaces:], true
}

func matchFenceOpen(trimmed string) (byte, int, bool) {
	if len(trimmed) < 3 {
		return 0, 0, false
	}
	ch := trimmed[0]
	if ch != '`' && ch != '~' {
		return 0, 0, false
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0, false
	}
	if ch == '`' && strings.ContainsRune(trimmed[n:], '`') {
		return 0, 0, false
	}
	return ch, n, true
}

func isFenceClose(trimmed string, ch byte, minLen int) bool {
	if len(trimmed) < minLen || trimmed[0] != ch {
		return false
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == ch {
		n++
	}
	return n >= minLen && strings.TrimSpace(trimmed[n:]) == ""
}

func parseFrontmatterReferenceLines(fmLines []string, startLineNo int) []fmRefEntry {
	var refs []fmRefEntry
	inRefs := false
	for i, rawLine := range fmLines {
		lineNo := startLineNo + i
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "references:") {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "references:"))
			if idx := strings.Index(val, " #"); idx >= 0 {
				val = strings.TrimSpace(val[:idx])
			}
			if val == "" {
				inRefs = true
				continue
			}
			inRefs = false
			if strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]") {
				inner := strings.TrimSpace(val[1 : len(val)-1])
				for _, item := range strings.Split(inner, ",") {
					if tok := cleanYAMLScalar(item); tok != "" {
						refs = append(refs, fmRefEntry{lineNo: lineNo, value: tok})
					}
				}
			}
			continue
		}
		if !inRefs {
			continue
		}
		if strings.HasPrefix(trimmed, "- ") {
			item := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
			if idx := strings.Index(item, " #"); idx >= 0 {
				item = strings.TrimSpace(item[:idx])
			}
			if tok := cleanYAMLScalar(item); tok != "" {
				refs = append(refs, fmRefEntry{lineNo: lineNo, value: tok})
			}
			continue
		}
		// Any non-indented key ends the references block.
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			inRefs = false
		}
	}
	return refs
}

func formatUnverifiedCitationWarning(paths []string, total int) string {
	sample := paths
	if len(sample) > maxUnverifiedWarnSample {
		sample = sample[:maxUnverifiedWarnSample]
	}
	if total > len(sample) {
		return fmt.Sprintf("newly added markdown citations not read or matched in search_text: %s (+%d more in unverified_citations)", strings.Join(sample, ", "), total-len(sample))
	}
	return fmt.Sprintf("newly added markdown citations not read or matched in search_text: %s", strings.Join(sample, ", "))
}

func cleanYAMLScalar(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, `"'`)
	return strings.TrimSpace(s)
}

func resolveLocalCitationTarget(mdPath, raw string, repoRootRelative bool) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "/") {
		return ""
	}
	if strings.ContainsAny(s, "<>{}") || urlSchemeRe.MatchString(s) {
		return ""
	}
	if idx := strings.IndexAny(s, "#?"); idx >= 0 {
		s = s[:idx]
	}
	s = strings.ReplaceAll(s, "\\", "/")
	s = strings.TrimSpace(s)
	if s == "" || s == "." || s == ".." {
		return ""
	}
	var resolved string
	if repoRootRelative {
		resolved = path.Clean(strings.TrimPrefix(s, "./"))
	} else {
		dir := path.Dir(mdPath)
		resolved = path.Clean(path.Join(dir, s))
	}
	if resolved == "" || resolved == "." || resolved == ".." || strings.HasPrefix(resolved, "../") || strings.HasPrefix(resolved, "/") {
		return ""
	}
	return resolved
}

// EvaluatePreflight runs read-only grounding and tree-fingerprint freshness checks against wsRoot.
func EvaluatePreflight(ctx context.Context, wsRoot string, in PreflightInput) PreflightReport {
	treeHash, hasGit, hasDirty := ComputeWorktreeFingerprint(ctx, wsRoot)

	var verifiedCmds []string
	if len(in.VerifiedCommands) > 0 {
		verifiedCmds = slices.Clone(in.VerifiedCommands)
	}

	verifyFresh := true
	verifyStale := false
	if hasGit {
		if in.LastEditSeq > 0 || hasDirty {
			if in.VerifiedTreeHash != "" && in.VerifiedTreeHash == treeHash && len(verifiedCmds) > 0 {
				verifyFresh = true
			} else {
				verifyFresh = false
				verifyStale = true
				verifiedCmds = nil
			}
		} else if in.VerifiedTreeHash != "" && in.VerifiedTreeHash != treeHash {
			verifiedCmds = nil
		}
	} else {
		if in.LastEditSeq > 0 && in.LastEditSeq > in.LastVerifySeq {
			verifyFresh = false
			verifyStale = true
		}
	}

	readSet := make(map[string]bool, len(in.ReadPaths)+len(in.ReadGuidance))
	for p, v := range in.ReadPaths {
		if v {
			readSet[p] = true
		}
	}
	for p, v := range in.ReadGuidance {
		if v {
			readSet[p] = true
		}
	}
	known := make(map[string]bool, len(readSet)+len(in.SearchHitPaths))
	for p := range readSet {
		known[p] = true
	}
	for p, v := range in.SearchHitPaths {
		if v {
			known[p] = true
		}
	}

	var changedAll []string
	var changedMD []string
	if hasGit {
		changedAll = ChangedWorkspacePaths(ctx, wsRoot, 256)
		for _, p := range changedAll {
			if strings.EqualFold(path.Ext(p), ".md") && len(changedMD) < maxPreflightMDFiles {
				changedMD = append(changedMD, p)
			}
		}
	}
	unverified, unverifiedTotal, citationScope := scanDiffBlindCitationsWithScope(ctx, wsRoot, changedMD, known)

	unreadSet := make(map[string]bool, len(in.UnreadGuidance))
	for _, p := range in.UnreadGuidance {
		unreadSet[p] = true
	}
	required := slices.Clone(in.RequiredChecks)
	if contract, ok := LoadRepoContract(wsRoot); ok && len(changedAll) > 0 {
		required = append(required, contract.RequiredChecks(changedAll)...)
		if root, oErr := os.OpenRoot(wsRoot); oErr == nil {
			// MatchGuidance only treats ReadPaths/ReadGuidance as already read (never single-line search_text hits).
			_, contractPaths := contract.MatchGuidance(root, changedAll, readSet, false)
			_ = root.Close()
			for _, cp := range contractPaths {
				unreadSet[cp] = true
			}
		}
	}
	unread := make([]string, 0, len(unreadSet))
	for p := range unreadSet {
		unread = append(unread, p)
	}
	slices.Sort(unread)
	partial := slices.Clone(in.PartialReads)
	slices.Sort(partial)
	missingReq := MissingRequiredChecks(required, verifiedCmds)

	zeroSearch := in.LastEditSeq > 0 && in.SearchCount == 0

	var blocking []string
	var warnings []string
	if verifyStale {
		msg := "edits or worktree changes occurred without a passing non-trivial verification run (run_tests, run_check, build_project, or run_recipe) on the current tree fingerprint; re-run applicable verification gates and update the PR body"
		blocking = append(blocking, msg)
		warnings = append(warnings, msg)
	}
	if len(missingReq) > 0 {
		msg := fmt.Sprintf("missing required verification command(s) for current tree fingerprint: %s", strings.Join(missingReq, ", "))
		blocking = append(blocking, msg)
		warnings = append(warnings, msg)
	}
	if len(unread) > 0 {
		msg := "review unread subdirectory governance/index docs before finalizing this PR"
		blocking = append(blocking, msg)
		warnings = append(warnings, msg)
	}
	if len(partial) > 0 {
		msg := "some files were only partially read (has_more=true); confirm you did not cite unread sections"
		blocking = append(blocking, msg)
		warnings = append(warnings, msg)
	}
	if len(unverified) > 0 {
		msg := formatUnverifiedCitationWarning(unverified, unverifiedTotal)
		blocking = append(blocking, msg)
		warnings = append(warnings, msg)
	}
	if zeroSearch {
		warnings = append(warnings, "no search_text call was observed before submitting; confirm existing prior art and references were checked")
	}

	report := PreflightReport{
		TreeHash:                     treeHash,
		HasDirtyChanges:              hasDirty,
		VerifyFresh:                  verifyFresh,
		VerifyStale:                  verifyStale,
		VerifiedCommands:             verifiedCmds,
		MissingRequiredChecks:        missingReq,
		UnreadDirGuidance:            unread,
		PartialReadsRemaining:        partial,
		CitationScope:                citationScope,
		UnverifiedCitations:          unverified,
		UnverifiedCitationsTotal:     unverifiedTotal,
		UnverifiedCitationsTruncated: unverifiedTotal > len(unverified),
		ZeroSearchBeforeSub:          zeroSearch,
		Passed:                       len(blocking) == 0,
		Warnings:                     warnings,
	}
	if len(warnings) > 0 {
		report.Hint = strings.Join(warnings, "; ") + "."
	}
	return report
}
