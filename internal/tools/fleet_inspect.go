package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

const (
	maxFleetInspectTargets = workspace.MaxReposPerFleet
	maxFleetOverviewBytes  = 48 * 1024
	maxFleetOverviewFiles  = 500
	maxFleetDiffFiles      = 40
	maxFleetSearchErrors   = 8
	defaultFleetLimit      = 20
	hardFleetLimit         = 50
)

var bazelDepNameRE = regexp.MustCompile(`bazel_dep\s*\([^)]*name\s*=\s*"([^"]+)"`)

type fleetTarget struct {
	Repo        string
	WorkspaceID string
	Tags        []string
	WS          workspace.Workspace
	Synced      bool
}

func (e *Executor) execFleetInspect(ctx context.Context, args map[string]any) CallResult {
	if !e.cfg.Capabilities.AllowMCPFleet {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "fleet_inspect is disabled by server policy")
	}
	action := strings.ToLower(strings.TrimSpace(optionalString(args, "action", "overview")))
	if action == "" {
		action = "overview"
	}

	switch action {
	case "overview":
		return e.execFleetOverview(ctx, args)
	case "search":
		return e.execFleetSearch(ctx, args)
	case "read_batch":
		return e.execFleetReadBatch(args)
	case "diff_since":
		return e.execFleetDiffSince(ctx, args)
	case "fleet_list":
		if e.cfg.Fleets == nil {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "fleet store is not configured")
		}
		return e.execFleetList()
	case "fleet_get":
		if e.cfg.Fleets == nil {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "fleet store is not configured")
		}
		return e.execFleetGet(args)
	case "sync_status":
		if e.cfg.Fleets == nil {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "fleet store is not configured")
		}
		return e.execFleetSyncStatus(args)
	case "review_list":
		if e.cfg.Reviews == nil {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "review store is not configured")
		}
		return e.execReviewList()
	case "review_get":
		if e.cfg.Reviews == nil {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "review store is not configured")
		}
		return e.execReviewGet(args)
	case "review_summary":
		if e.cfg.Reviews == nil {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "review store is not configured")
		}
		return e.execReviewSummary(args)
	case "review_next_batch":
		if e.cfg.Reviews == nil {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "review store is not configured")
		}
		return e.execReviewNextBatch(args)
	case "review_export":
		if e.cfg.Reviews == nil {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "review store is not configured")
		}
		return e.execReviewExport(args)
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported fleet_inspect action %q: expected overview, search, read_batch, diff_since, fleet_list, fleet_get, sync_status, review_list, review_get, review_summary, review_next_batch, or review_export", action)
	}
}

func (e *Executor) resolveFleetTargets(args map[string]any) ([]fleetTarget, bool, error) {
	fleetID := strings.TrimSpace(optionalString(args, "fleet_id", ""))
	repoFilter, err := parseOptionalStringSlice(args, "repos")
	if err != nil {
		return nil, false, err
	}
	tagFilter, err := parseOptionalStringSlice(args, "tags")
	if err != nil {
		return nil, false, err
	}
	wsIDs, err := parseOptionalStringSlice(args, "workspace_ids")
	if err != nil {
		return nil, false, err
	}

	repoSet := make(map[string]bool, len(repoFilter))
	for _, rf := range repoFilter {
		repoSet[strings.ToLower(rf)] = true
	}
	tagSet := make(map[string]bool, len(tagFilter))
	for _, tf := range tagFilter {
		tagSet[strings.ToLower(tf)] = true
	}
	matchesFilter := func(repo, wsID string, tags []string) bool {
		if len(repoSet) > 0 {
			short := repo
			if idx := strings.LastIndex(short, "/"); idx >= 0 {
				short = short[idx+1:]
			}
			if !repoSet[strings.ToLower(repo)] && !repoSet[strings.ToLower(short)] && !repoSet[strings.ToLower(wsID)] {
				return false
			}
		}
		if len(tagSet) > 0 {
			ok := false
			for _, t := range tags {
				if tagSet[strings.ToLower(t)] {
					ok = true
					break
				}
			}
			if !ok {
				return false
			}
		}
		return true
	}

	var targets []fleetTarget
	switch {
	case fleetID != "":
		if e.cfg.Fleets == nil {
			return nil, false, fmt.Errorf("%w: fleet store not configured", workspace.ErrFleetNotFound)
		}
		f, fErr := e.cfg.Fleets.Get(fleetID)
		if fErr != nil {
			return nil, false, fErr
		}
		for _, r := range f.Repos {
			if !matchesFilter(r.Repo, r.WorkspaceID, r.Tags) {
				continue
			}
			t := fleetTarget{
				Repo:        r.Repo,
				WorkspaceID: r.WorkspaceID,
				Tags:        slices.Clone(r.Tags),
			}
			if r.WorkspaceID != "" {
				if ws, gErr := e.cfg.Registry.Get(r.WorkspaceID); gErr == nil {
					t.WS = ws
					t.Synced = true
				}
			}
			targets = append(targets, t)
		}
	case len(wsIDs) > 0:
		seen := make(map[string]bool, len(wsIDs))
		for _, id := range wsIDs {
			if seen[id] {
				continue
			}
			seen[id] = true
			ws, gErr := e.cfg.Registry.Get(id)
			if gErr != nil {
				return nil, false, gErr
			}
			if !matchesFilter(ws.Repo, ws.ID, nil) {
				continue
			}
			targets = append(targets, fleetTarget{
				Repo:        ws.Repo,
				WorkspaceID: ws.ID,
				WS:          ws,
				Synced:      true,
			})
		}
	default:
		baselines, _ := e.cfg.Registry.ListBaselines()
		for _, ws := range baselines {
			if !matchesFilter(ws.Repo, ws.ID, nil) {
				continue
			}
			targets = append(targets, fleetTarget{
				Repo:        ws.Repo,
				WorkspaceID: ws.ID,
				WS:          ws,
				Synced:      true,
			})
		}
	}

	sort.Slice(targets, func(i, j int) bool {
		return targets[i].Repo < targets[j].Repo
	})
	targetsTruncated := false
	if len(targets) > maxFleetInspectTargets {
		targets = targets[:maxFleetInspectTargets]
		targetsTruncated = true
	}
	return targets, targetsTruncated, nil
}

func (e *Executor) loadReviewLookup(reviewID string) (map[string]workspace.ReviewRepoEntry, error) {
	reviewID = strings.TrimSpace(reviewID)
	if reviewID == "" {
		return nil, nil
	}
	if e.cfg.Reviews == nil {
		return nil, fmt.Errorf("%w: review store not configured", workspace.ErrReviewNotFound)
	}
	c, err := e.cfg.Reviews.Get(reviewID)
	if err != nil {
		return nil, err
	}
	m := make(map[string]workspace.ReviewRepoEntry, len(c.Repos)*2)
	for _, r := range c.Repos {
		m[strings.ToLower(r.Repo)] = r
		if r.WorkspaceID != "" {
			m[r.WorkspaceID] = r
		}
	}
	return m, nil
}

type fleetOverviewCard struct {
	SyncedAt     time.Time      `json:"synced_at,omitzero"`
	Languages    map[string]int `json:"languages,omitempty"`
	BaseSHA      string         `json:"base_sha,omitempty"`
	Repo         string         `json:"repo"`
	ReviewedSHA  string         `json:"reviewed_sha,omitempty"`
	Branch       string         `json:"branch,omitempty"`
	WorkspaceID  string         `json:"workspace_id,omitempty"`
	ReviewStatus string         `json:"review_status,omitempty"`
	Entrypoints  []string       `json:"entrypoints,omitempty"`
	Manifests    []string       `json:"manifests,omitempty"`
	Deps         []string       `json:"deps,omitempty"`
	Tags         []string       `json:"tags,omitempty"`
	AgeHours     float64        `json:"age_hours,omitempty"`
	SkillsCount  int            `json:"skills_count,omitempty"`
	Stale        bool           `json:"stale,omitempty"`
	HasRules     bool           `json:"has_rules,omitempty"`
	HasAgentsMD  bool           `json:"has_agents_md,omitempty"`
	Synced       bool           `json:"synced"`
	Drifted      bool           `json:"drifted,omitempty"`
}

func (e *Executor) execFleetOverview(ctx context.Context, args map[string]any) CallResult {
	targets, targetsTrunc, err := e.resolveFleetTargets(args)
	if err != nil {
		code := toolspec.ClassifyWorkspaceOrPathError(err)
		if errors.Is(err, workspace.ErrFleetNotFound) {
			code = toolspec.ErrCodeFleetNotFound
		}
		return errorResultWithCode(code, "%s", err.Error())
	}
	offset := clampInt(optionalInt(args, "offset", 0), 0, len(targets))
	limit := clampInt(optionalInt(args, "limit", defaultFleetLimit), 1, hardFleetLimit)
	reviewLookup, rErr := e.loadReviewLookup(optionalString(args, "review_id", ""))
	if rErr != nil {
		code := toolspec.ErrCodeInvalidParams
		if errors.Is(rErr, workspace.ErrReviewNotFound) {
			code = toolspec.ErrCodeReviewNotFound
		}
		return errorResultWithCode(code, "%s", rErr.Error())
	}

	cards := make([]fleetOverviewCard, 0, minInt(limit, len(targets)-offset))
	now := time.Now().UTC()
	staleThreshold := e.baselineStaleAfter()
	staleCount := 0
	usedBytes := 512
	truncated := false
	nextOffset := 0

	for i := offset; i < len(targets) && len(cards) < limit; i++ {
		if ctx != nil && ctx.Err() != nil {
			truncated = true
			nextOffset = i
			break
		}
		t := targets[i]
		card := buildFleetOverviewCard(ctx, t, reviewLookup, now, staleThreshold)
		if card.Stale {
			staleCount++
		}
		raw, _ := json.Marshal(card)
		if len(cards) > 0 && usedBytes+len(raw)+8 > maxFleetOverviewBytes {
			truncated = true
			nextOffset = i
			break
		}
		usedBytes += len(raw) + 8
		cards = append(cards, card)
	}
	if !truncated && offset+len(cards) < len(targets) {
		truncated = true
		nextOffset = offset + len(cards)
	}

	resp := map[string]any{
		"total_repos": len(targets),
		"offset":      offset,
		"count":       len(cards),
		"repos":       cards,
		"truncated":   truncated || targetsTrunc,
	}
	if targetsTrunc {
		resp["targets_truncated"] = true
	}
	if nextOffset > 0 {
		resp["next_offset"] = nextOffset
	}
	if staleCount > 0 {
		resp["stale_count"] = staleCount
		resp["stale_hint"] = fmt.Sprintf("%d synced repo(s) are older than %s; refresh with fleet_manage(action='sync') before cross-repo ownership claims.", staleCount, staleThreshold)
	}
	return jsonResultWithTelemetry(resp, toolspec.CallTelemetry{
		Action:    "overview",
		Engine:    "fleet_open_root",
		Truncated: truncated,
		Paginated: offset > 0 || nextOffset > 0,
	})
}

func buildFleetOverviewCard(ctx context.Context, t fleetTarget, reviewLookup map[string]workspace.ReviewRepoEntry, now time.Time, staleThreshold time.Duration) fleetOverviewCard {
	card := fleetOverviewCard{
		Repo:        t.Repo,
		WorkspaceID: t.WorkspaceID,
		Synced:      t.Synced,
		Tags:        t.Tags,
	}
	if reviewLookup != nil {
		if rev, ok := reviewLookup[strings.ToLower(t.Repo)]; ok {
			card.ReviewStatus = rev.Status
			card.ReviewedSHA = rev.ReviewedSHA
		} else if t.WorkspaceID != "" {
			if rev, ok := reviewLookup[t.WorkspaceID]; ok {
				card.ReviewStatus = rev.Status
				card.ReviewedSHA = rev.ReviewedSHA
			}
		}
	}
	if !t.Synced {
		return card
	}
	card.Branch = t.WS.Branch
	card.BaseSHA = t.WS.BaseSHA
	card.SyncedAt = t.WS.SyncedAt
	card.AgeHours, card.Stale = computeBaselineAge(t.WS, now, staleThreshold)
	if card.ReviewStatus == "reviewed" && card.ReviewedSHA != "" && card.BaseSHA != "" && !strings.EqualFold(card.ReviewedSHA, card.BaseSHA) {
		card.Drifted = true
	}

	root, err := os.OpenRoot(t.WS.Root)
	if err != nil {
		return card
	}
	defer func() { _ = root.Close() }()

	isGitRepo := false
	if _, statErr := os.Stat(filepath.Join(t.WS.Root, ".git")); statErr == nil {
		isGitRepo = true
	}
	files, _, _ := listEntriesViaWalk(ctx, t.WS.Root, root, ".", "", 3, "files", false, isGitRepo, 0, maxFleetOverviewFiles)
	langs := make(map[string]int)
	var entrypoints []string
	var manifests []string
	seenManifest := make(map[string]bool)

	for _, rel := range files {
		if ext := strings.ToLower(path.Ext(rel)); ext != "" {
			langs[ext]++
		}
		if isRepoEntrypoint(rel) && len(entrypoints) < 8 {
			entrypoints = append(entrypoints, rel)
		}
		if !strings.Contains(rel, "/") {
			switch rel {
			case "AGENTS.md", "GEMINI.md":
				card.HasAgentsMD = true
			case "go.mod", "package.json", "MODULE.bazel", "pyproject.toml", "Cargo.toml":
				if !seenManifest[rel] {
					seenManifest[rel] = true
					manifests = append(manifests, rel)
				}
			}
		}
		if strings.HasPrefix(rel, ".agents/rules/") || strings.HasSuffix(rel, "/AGENTS.md") {
			card.HasRules = true
		}
	}
	langs, _ = capCountMap(langs, 5)
	sort.Strings(manifests)
	sort.Strings(entrypoints)
	card.Languages = langs
	card.Manifests = manifests
	card.Entrypoints = entrypoints
	card.Deps = extractLightweightDeps(root, manifests)
	if skills := discoverWorkspaceSkills(t.WS.Root, root); len(skills) > 0 {
		card.SkillsCount = len(skills)
	}
	return card
}

func extractLightweightDeps(root *os.Root, manifests []string) []string {
	seen := make(map[string]bool)
	var deps []string
	add := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" || seen[d] || len(deps) >= 16 {
			return
		}
		seen[d] = true
		deps = append(deps, d)
	}
	for _, m := range manifests {
		data, err := workspace.ReadFileInRoot(root, m, 64*1024)
		if err != nil {
			continue
		}
		switch m {
		case "go.mod":
			inReq := false
			for _, line := range strings.Split(string(data), "\n") {
				trim := strings.TrimSpace(line)
				if trim == "" || strings.HasPrefix(trim, "//") {
					continue
				}
				if strings.HasPrefix(trim, "require (") {
					inReq = true
					continue
				}
				if inReq && trim == ")" {
					inReq = false
					continue
				}
				if strings.HasPrefix(trim, "require ") {
					fields := strings.Fields(strings.TrimPrefix(trim, "require "))
					if len(fields) > 0 {
						add(fields[0])
					}
					continue
				}
				if inReq {
					fields := strings.Fields(trim)
					if len(fields) > 0 {
						add(fields[0])
					}
				}
			}
		case "package.json":
			var pkg struct {
				Dependencies map[string]string `json:"dependencies"`
			}
			if json.Unmarshal(data, &pkg) == nil {
				keys := make([]string, 0, len(pkg.Dependencies))
				for k := range pkg.Dependencies {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					add(k)
				}
			}
		case "MODULE.bazel":
			for _, match := range bazelDepNameRE.FindAllStringSubmatch(string(data), 16) {
				if len(match) >= 2 {
					add(match[1])
				}
			}
		}
	}
	return deps
}

type fleetSearchMatch struct {
	Repo        string              `json:"repo"`
	WorkspaceID string              `json:"workspace_id"`
	Path        string              `json:"path"`
	Text        string              `json:"text"`
	Before      []searchContextLine `json:"before,omitempty"`
	After       []searchContextLine `json:"after,omitempty"`
	Line        int                 `json:"line"`
}

type fleetSearchFile struct {
	Repo        string `json:"repo"`
	WorkspaceID string `json:"workspace_id"`
	Path        string `json:"path"`
	Matches     int    `json:"matches,omitempty"`
}

func (e *Executor) execFleetSearch(ctx context.Context, args map[string]any) CallResult {
	query, err := requiredString(args, "query")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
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
	contextLines := clampInt(optionalInt(args, "context_lines", 0), 0, 3)
	mode := strings.TrimSpace(optionalString(args, "mode", "matches"))
	if mode == "" {
		mode = "matches"
	}
	if mode != "matches" && mode != "files_only" && mode != "count" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported search mode %q: expected matches, files_only, or count", mode)
	}
	perRepoLimit := clampInt(optionalInt(args, "per_repo_limit", 5), 1, 20)
	maxMatches := clampInt(optionalInt(args, "max_matches", defaultSearchMax), 1, hardSearchMax)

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

	targets, targetsTrunc, err := e.resolveFleetTargets(args)
	if err != nil {
		code := toolspec.ClassifyWorkspaceOrPathError(err)
		if errors.Is(err, workspace.ErrFleetNotFound) {
			code = toolspec.ErrCodeFleetNotFound
		}
		return errorResultWithCode(code, "%s", err.Error())
	}
	offset := clampInt(optionalInt(args, "offset", 0), 0, len(targets))

	engine := "go"
	rgPath, lookErr := exec.LookPath("rg")
	if lookErr == nil {
		engine = "rg"
	}

	matches := make([]fleetSearchMatch, 0)
	filesOut := make([]fleetSearchFile, 0)
	reposSearched := 0
	reposWithHits := 0
	reposErrored := 0
	var repoErrors []string
	recordRepoErr := func(repo string, sErr error) {
		reposErrored++
		if len(repoErrors) < maxFleetSearchErrors {
			repoErrors = append(repoErrors, fmt.Sprintf("%s: %v", repo, sErr))
		}
	}
	usedBytes := 512
	truncated := targetsTrunc
	nextOffset := 0

	searchCtx, searchCancel := context.WithTimeout(ctx, 45*time.Second)
	defer searchCancel()
	for i := offset; i < len(targets); i++ {
		if searchCtx.Err() != nil {
			truncated = true
			nextOffset = i
			break
		}
		t := targets[i]
		if !t.Synced {
			continue
		}
		remaining := maxMatches
		if mode == "matches" {
			remaining -= len(matches)
		} else {
			remaining -= len(filesOut)
		}
		if remaining <= 0 || usedBytes >= maxFleetOverviewBytes-512 {
			truncated = true
			nextOffset = i
			break
		}
		capForRepo := minInt(perRepoLimit, remaining)
		repoCtx, cancel := context.WithTimeout(searchCtx, 5*time.Second)
		reposSearched++

		switch mode {
		case "matches":
			var rMatches []searchMatch
			var rTrunc bool
			var rErr error
			if lookErr == nil {
				rMatches, rTrunc, rErr = searchWithRipgrep(repoCtx, rgPath, t.WS.Root, ".", query, globFilter, excludeGlobs, isRegex, caseInsensitive, capForRepo)
			} else {
				rMatches, rTrunc, rErr = searchWithGoRootScoped(repoCtx, t.WS.Root, ".", query, globFilter, excludeGlobs, matcher, caseInsensitive, capForRepo)
			}
			cancel()
			if rErr != nil {
				recordRepoErr(t.Repo, rErr)
				continue
			}
			if rTrunc {
				truncated = true
			}
			if len(rMatches) > 0 {
				reposWithHits++
			}
			if contextLines > 0 && len(rMatches) > 0 {
				rMatches = attachSearchContext(t.WS.Root, rMatches, contextLines)
			}
			for _, m := range rMatches {
				fm := fleetSearchMatch{
					Repo:        t.Repo,
					WorkspaceID: t.WorkspaceID,
					Path:        m.Path,
					Line:        m.Line,
					Text:        m.Text,
					Before:      m.Before,
					After:       m.After,
				}
				raw, _ := json.Marshal(fm)
				if len(matches) > 0 && usedBytes+len(raw)+4 > maxFleetOverviewBytes {
					truncated = true
					nextOffset = i
					goto doneSearch
				}
				usedBytes += len(raw) + 4
				matches = append(matches, fm)
			}
		case "files_only":
			var rFiles []string
			var rTrunc bool
			var rErr error
			if lookErr == nil {
				rFiles, rTrunc, rErr = searchFilesWithRipgrep(repoCtx, rgPath, t.WS.Root, ".", query, globFilter, excludeGlobs, isRegex, caseInsensitive, capForRepo)
			} else {
				rFiles, rTrunc, rErr = searchFilesWithGoRoot(repoCtx, t.WS.Root, ".", query, globFilter, excludeGlobs, matcher, caseInsensitive, capForRepo)
			}
			cancel()
			if rErr != nil {
				recordRepoErr(t.Repo, rErr)
				continue
			}
			if rTrunc {
				truncated = true
			}
			if len(rFiles) > 0 {
				reposWithHits++
			}
			for _, fp := range rFiles {
				entry := fleetSearchFile{Repo: t.Repo, WorkspaceID: t.WorkspaceID, Path: fp}
				raw, _ := json.Marshal(entry)
				if len(filesOut) > 0 && usedBytes+len(raw)+4 > maxFleetOverviewBytes {
					truncated = true
					nextOffset = i
					goto doneSearch
				}
				usedBytes += len(raw) + 4
				filesOut = append(filesOut, entry)
			}
		default: // "count"
			var rCounts []searchFileCount
			var rTrunc bool
			var rErr error
			if lookErr == nil {
				rCounts, rTrunc, rErr = searchCountsWithRipgrep(repoCtx, rgPath, t.WS.Root, ".", query, globFilter, excludeGlobs, isRegex, caseInsensitive, capForRepo)
			} else {
				rCounts, rTrunc, rErr = searchCountsWithGoRoot(repoCtx, t.WS.Root, ".", query, globFilter, excludeGlobs, matcher, caseInsensitive, capForRepo)
			}
			cancel()
			if rErr != nil {
				recordRepoErr(t.Repo, rErr)
				continue
			}
			if rTrunc {
				truncated = true
			}
			if len(rCounts) > 0 {
				reposWithHits++
			}
			for _, fc := range rCounts {
				entry := fleetSearchFile{Repo: t.Repo, WorkspaceID: t.WorkspaceID, Path: fc.Path, Matches: fc.Matches}
				raw, _ := json.Marshal(entry)
				if len(filesOut) > 0 && usedBytes+len(raw)+4 > maxFleetOverviewBytes {
					truncated = true
					nextOffset = i
					goto doneSearch
				}
				usedBytes += len(raw) + 4
				filesOut = append(filesOut, entry)
			}
		}
	}

doneSearch:
	resp := map[string]any{
		"engine":          engine,
		"mode":            mode,
		"query":           query,
		"total_repos":     len(targets),
		"repos_searched":  reposSearched,
		"repos_with_hits": reposWithHits,
		"per_repo_limit":  perRepoLimit,
		"truncated":       truncated,
	}
	if targetsTrunc {
		resp["targets_truncated"] = true
	}
	if reposErrored > 0 {
		resp["repos_errored"] = reposErrored
		resp["repo_errors"] = repoErrors
	}
	if mode == "matches" {
		resp["matches"] = matches
		resp["count"] = len(matches)
	} else {
		resp["files"] = filesOut
		resp["count"] = len(filesOut)
	}
	if nextOffset > 0 {
		resp["next_offset"] = nextOffset
	}
	return jsonResultWithTelemetry(resp, toolspec.CallTelemetry{
		Action:    "search",
		Engine:    engine,
		Truncated: truncated,
		Paginated: offset > 0 || nextOffset > 0,
	})
}

type fleetReadEntry struct {
	HasMore       *bool           `json:"has_more,omitempty"`
	Content       string          `json:"content,omitempty"`
	Repo          string          `json:"repo,omitempty"`
	Path          string          `json:"path"`
	Mode          string          `json:"mode,omitempty"`
	WorkspaceID   string          `json:"workspace_id"`
	ErrorCode     string          `json:"error_code,omitempty"`
	Error         string          `json:"error,omitempty"`
	Parser        string          `json:"parser,omitempty"`
	Symbols       []outlineSymbol `json:"symbols,omitempty"`
	StartLine     int             `json:"start_line,omitempty"`
	NextStartLine int             `json:"next_start_line,omitempty"`
	Count         int             `json:"count,omitempty"`
	TotalLines    int             `json:"total_lines,omitempty"`
	EndLine       int             `json:"end_line,omitempty"`
	Truncated     bool            `json:"truncated,omitempty"`
}

func (e *Executor) execFleetReadBatch(args map[string]any) CallResult {
	rawFiles, ok := args["files"].([]any)
	if !ok || len(rawFiles) == 0 {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "files must be a non-empty array of 1..6 entries")
	}
	if len(rawFiles) > maxReadBatchFiles {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "files exceeds maximum %d entries", maxReadBatchFiles)
	}

	type reqItem struct {
		errEnt      *fleetReadEntry
		wsID        string
		repo        string
		path        string
		mode        string
		wsRoot      string
		startLine   int
		endLine     int
		explicitEnd bool
	}
	reqs := make([]reqItem, 0, len(rawFiles))
	needsLines := make([]int, len(rawFiles))
	needsBytes := make([]int, len(rawFiles))

	for i, raw := range rawFiles {
		obj, isObj := raw.(map[string]any)
		if !isObj {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "files[%d] must be an object", i)
		}
		wsID, err := requiredString(obj, "workspace_id")
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "files[%d].%s", i, err.Error())
		}
		relPath, err := requiredString(obj, "path")
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "files[%d].%s", i, err.Error())
		}
		mode := strings.ToLower(strings.TrimSpace(optionalString(obj, "mode", "lines")))
		if mode == "" {
			mode = "lines"
		}
		if mode != "lines" && mode != "outline" {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "files[%d].mode %q invalid (expected lines or outline)", i, mode)
		}
		ws, gErr := e.cfg.Registry.Get(strings.TrimSpace(wsID))
		if gErr != nil {
			reqs = append(reqs, reqItem{
				errEnt: &fleetReadEntry{
					WorkspaceID: wsID,
					Path:        relPath,
					Mode:        mode,
					Error:       gErr.Error(),
					ErrorCode:   string(toolspec.ClassifyWorkspaceOrPathError(gErr)),
				},
			})
			continue
		}
		startLine := optionalInt(obj, "start_line", 1)
		if startLine < 1 {
			startLine = 1
		}
		_, hasEnd := obj["end_line"]
		defaultEnd := math.MaxInt
		if startLine <= math.MaxInt-(defaultReadLines-1) {
			defaultEnd = startLine + defaultReadLines - 1
		}
		endLine := optionalInt(obj, "end_line", defaultEnd)
		reqs = append(reqs, reqItem{
			wsID:        ws.ID,
			repo:        ws.Repo,
			path:        relPath,
			mode:        mode,
			startLine:   startLine,
			endLine:     endLine,
			explicitEnd: hasEnd && obj["end_line"] != nil,
			wsRoot:      ws.Root,
		})
		if mode == "lines" {
			needsLines[i] = defaultReadLines
			if hasEnd && obj["end_line"] != nil && endLine >= startLine {
				needsLines[i] = minInt(endLine-startLine+1, hardReadMaxLines)
			}
			needsBytes[i] = 16 * 1024
		} else {
			needsLines[i] = 1
			needsBytes[i] = 8 * 1024
		}
	}

	lineAllocs := waterFill(needsLines, hardReadMaxLines)
	byteAllocs := waterFill(needsBytes, hardReadMaxBytes)

	entries := make([]fleetReadEntry, len(reqs))
	anyTruncated := false
	successCount := 0
	var firstCode toolspec.ErrorCode
	var firstErr string
	recordFailure := func(code toolspec.ErrorCode, msg string) {
		if firstErr == "" {
			firstCode = code
			firstErr = msg
		}
	}
	for i, req := range reqs {
		if req.errEnt != nil {
			entries[i] = *req.errEnt
			recordFailure(toolspec.ErrorCode(req.errEnt.ErrorCode), req.errEnt.Error)
			continue
		}
		lAlloc := max(lineAllocs[i], 1)
		bAlloc := max(byteAllocs[i], 512)
		if req.mode == "outline" {
			out, code, oErr := readOutlineDataFromRoot(nil, req.wsRoot, req.path)
			if oErr != nil {
				entries[i] = fleetReadEntry{
					WorkspaceID: req.wsID,
					Repo:        req.repo,
					Path:        req.path,
					Mode:        "outline",
					Error:       oErr.Error(),
					ErrorCode:   string(code),
				}
				recordFailure(code, oErr.Error())
				continue
			}
			fitted, _ := fitBatchOutlineEntryBudget(readBatchEntry{
				Path:       out.NormPath,
				Mode:       "outline",
				TotalLines: out.TotalLines,
				Truncated:  out.Truncated,
				Parser:     out.Parser,
				Symbols:    out.Symbols,
			}, bAlloc)
			if fitted.Truncated {
				anyTruncated = true
			}
			entries[i] = fleetReadEntry{
				WorkspaceID: req.wsID,
				Repo:        req.repo,
				Path:        fitted.Path,
				Mode:        "outline",
				TotalLines:  fitted.TotalLines,
				Truncated:   fitted.Truncated,
				Parser:      fitted.Parser,
				Count:       fitted.Count,
				Symbols:     fitted.Symbols,
			}
			successCount++
			continue
		}
		res, code, rErr := readLinesWindow(req.wsRoot, req.path, req.startLine, req.endLine, req.explicitEnd, lAlloc, bAlloc)
		if rErr != nil {
			entries[i] = fleetReadEntry{
				WorkspaceID: req.wsID,
				Repo:        req.repo,
				Path:        req.path,
				Mode:        "lines",
				Error:       rErr.Error(),
				ErrorCode:   string(code),
			}
			recordFailure(code, rErr.Error())
			continue
		}
		if res.Truncated {
			anyTruncated = true
		}
		entries[i] = fleetReadEntry{
			WorkspaceID:   req.wsID,
			Repo:          req.repo,
			Path:          res.NormPath,
			Mode:          "lines",
			StartLine:     res.StartLine,
			EndLine:       res.ActualEnd,
			TotalLines:    res.TotalLines,
			Truncated:     res.Truncated,
			HasMore:       boolPtrCopy(res.HasMore),
			NextStartLine: res.NextStartLine,
			Content:       res.Content,
		}
		successCount++
	}

	if successCount == 0 && len(entries) > 0 {
		if firstCode == "" {
			firstCode = toolspec.ErrCodeInternal
		}
		payload, _ := json.MarshalIndent(map[string]any{
			"files":     entries,
			"count":     len(entries),
			"truncated": anyTruncated,
			"error":     string(firstCode),
			"message":   firstErr,
		}, "", "  ")
		return CallResult{
			Text:    string(payload),
			IsError: true,
			Telemetry: toolspec.CallTelemetry{
				Action:    "read_batch",
				Engine:    "fleet_open_root",
				ErrorCode: firstCode,
				Outcome:   toolspec.OutcomeForErrorCode(firstCode),
				Truncated: anyTruncated,
			},
		}
	}

	return jsonResultWithTelemetry(map[string]any{
		"files":     entries,
		"count":     len(entries),
		"truncated": anyTruncated,
	}, toolspec.CallTelemetry{
		Action:    "read_batch",
		Engine:    "fleet_open_root",
		Truncated: anyTruncated,
	})
}

type fleetDiffEntry struct {
	Repo         string   `json:"repo"`
	WorkspaceID  string   `json:"workspace_id,omitempty"`
	SinceSHA     string   `json:"since_sha,omitempty"`
	LatestSHA    string   `json:"latest_sha,omitempty"`
	Status       string   `json:"status"`
	Stat         string   `json:"stat,omitempty"`
	Error        string   `json:"error,omitempty"`
	ChangedFiles []string `json:"changed_files,omitempty"`
	CommitsAhead int      `json:"commits_ahead,omitempty"`
	Truncated    bool     `json:"truncated,omitempty"`
}

func (e *Executor) execFleetDiffSince(ctx context.Context, args map[string]any) CallResult {
	targets, targetsTrunc, err := e.resolveFleetTargets(args)
	if err != nil {
		code := toolspec.ClassifyWorkspaceOrPathError(err)
		if errors.Is(err, workspace.ErrFleetNotFound) {
			code = toolspec.ErrCodeFleetNotFound
		}
		return errorResultWithCode(code, "%s", err.Error())
	}
	sinceMap := make(map[string]string)
	reviewLookup, rErr := e.loadReviewLookup(optionalString(args, "review_id", ""))
	if rErr != nil {
		code := toolspec.ErrCodeInvalidParams
		if errors.Is(rErr, workspace.ErrReviewNotFound) {
			code = toolspec.ErrCodeReviewNotFound
		}
		return errorResultWithCode(code, "%s", rErr.Error())
	}
	for k, r := range reviewLookup {
		if r.ReviewedSHA != "" {
			sinceMap[k] = r.ReviewedSHA
		}
	}
	if rawSince, ok := args["since_shas"].(map[string]any); ok {
		for k, v := range rawSince {
			if s, isStr := v.(string); isStr && strings.TrimSpace(s) != "" {
				sinceMap[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(s)
				sinceMap[strings.TrimSpace(k)] = strings.TrimSpace(s)
			}
		}
	}

	offset := clampInt(optionalInt(args, "offset", 0), 0, len(targets))
	limit := clampInt(optionalInt(args, "limit", defaultFleetLimit), 1, hardFleetLimit)

	entries := make([]fleetDiffEntry, 0, minInt(limit, len(targets)-offset))
	usedBytes := 512
	truncated := false
	nextOffset := 0

	diffCtx, diffCancel := context.WithTimeout(ctx, 45*time.Second)
	defer diffCancel()
	for i := offset; i < len(targets) && len(entries) < limit; i++ {
		if diffCtx.Err() != nil {
			truncated = true
			nextOffset = i
			break
		}
		t := targets[i]
		ent := fleetDiffEntry{Repo: t.Repo, WorkspaceID: t.WorkspaceID}
		if !t.Synced {
			ent.Status = "unsynced"
		} else {
			ent.LatestSHA = t.WS.BaseSHA
			since := sinceMap[strings.ToLower(t.Repo)]
			if since == "" {
				since = sinceMap[t.WorkspaceID]
			}
			ent.SinceSHA = since
			switch {
			case since == "":
				ent.Status = "unreviewed"
			case !workspace.IsSafeGitRef(since):
				ent.Status = "error"
				ent.Error = "unsafe since_sha"
			case strings.EqualFold(since, ent.LatestSHA):
				ent.Status = "unchanged"
			default:
				fillRepoDiffSince(diffCtx, t.WS.Root, since, &ent)
			}
		}
		raw, _ := json.Marshal(ent)
		if len(entries) > 0 && usedBytes+len(raw)+8 > maxFleetOverviewBytes {
			truncated = true
			nextOffset = i
			break
		}
		usedBytes += len(raw) + 8
		entries = append(entries, ent)
	}
	if !truncated && offset+len(entries) < len(targets) {
		truncated = true
		nextOffset = offset + len(entries)
	}

	resp := map[string]any{
		"total_repos": len(targets),
		"offset":      offset,
		"count":       len(entries),
		"repos":       entries,
		"truncated":   truncated || targetsTrunc,
	}
	if targetsTrunc {
		resp["targets_truncated"] = true
	}
	if nextOffset > 0 {
		resp["next_offset"] = nextOffset
	}
	return jsonResultWithTelemetry(resp, toolspec.CallTelemetry{
		Action:    "diff_since",
		Engine:    "gitx",
		Truncated: truncated,
		Paginated: offset > 0 || nextOffset > 0,
	})
}

func fillRepoDiffSince(ctx context.Context, wsRoot, since string, ent *fleetDiffEntry) {
	rCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	headOut, _, hErr := runSafeGitWithLimit(rCtx, wsRoot, 4096, "rev-parse", "--verify", "HEAD^{commit}")
	if hErr == nil && strings.TrimSpace(headOut) != "" {
		ent.LatestSHA = strings.TrimSpace(headOut)
	}
	if strings.EqualFold(since, ent.LatestSHA) {
		ent.Status = "unchanged"
		return
	}
	rangeSpec := since + "..HEAD"
	cntOut, _, cErr := runSafeGitWithLimit(rCtx, wsRoot, 4096, "rev-list", "--count", rangeSpec)
	if cErr != nil {
		ent.Status = "error"
		ent.Error = fmt.Sprintf("rev-list %s: %v", rangeSpec, cErr)
		return
	}
	var cnt int
	_, _ = fmt.Sscanf(strings.TrimSpace(cntOut), "%d", &cnt)
	ent.CommitsAhead = cnt
	statArgs := append([]string{"diff", "--no-ext-diff", "--no-textconv", "--stat", rangeSpec, "--", "."}, workspace.SensitiveGitPathspecs()...)
	statOut, statTrunc, sErr := runSafeGitWithLimit(rCtx, wsRoot, 4096, statArgs...)
	if sErr == nil {
		ent.Stat = truncateStringBytesUTF8(strings.TrimSpace(statOut), 1500)
		if statTrunc || len(statOut) > 1500 {
			ent.Truncated = true
		}
	}
	nameArgs := append([]string{"diff", "--no-ext-diff", "--no-textconv", "--name-only", rangeSpec, "--", "."}, workspace.SensitiveGitPathspecs()...)
	nameOut, nameTrunc, nErr := runSafeGitWithLimit(rCtx, wsRoot, 32*1024, nameArgs...)
	if nErr == nil {
		if nameTrunc {
			ent.Truncated = true
		}
		for _, line := range strings.Split(nameOut, "\n") {
			p := normalizeRelSlash(line)
			if p == "" || p == "." || workspace.IsGitInternal(p) || workspace.IsSensitivePath(p) {
				continue
			}
			if len(ent.ChangedFiles) >= maxFleetDiffFiles {
				ent.Truncated = true
				break
			}
			ent.ChangedFiles = append(ent.ChangedFiles, p)
		}
	}
	ent.Status = "changed"
}
