package tools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-common/workspace"
)

const (
	maxTrackedRuleSessions     = 256
	maxAutoBootstrapRulesBytes = 4 * 1024
	maxAutoSkillsEntries       = 16
	maxAutoSkillDescRunes      = 160
	statelessRuleDeliveryTTL   = 15 * time.Minute
)

// GlobalRulesSummary carries a bounded, non-symlink-followed excerpt of user-level rules
// (for example ~/.graft-agent/AGENTS.md or %APPDATA%\graft-agent\AGENTS.md).
type GlobalRulesSummary struct {
	Path      string `json:"path"`
	Bytes     int    `json:"bytes"`
	Truncated bool   `json:"truncated,omitempty"`
	Content   string `json:"content"`
}

func (g *GlobalRulesSummary) digest() string {
	if g == nil || strings.TrimSpace(g.Content) == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(g.Path + "\x00" + g.Content))
	return hex.EncodeToString(sum[:16])
}

type ruleDeliveryKey struct {
	SessionKey  string
	WorkspaceID string
}

type ruleDeliveryState struct {
	bootstrapped      bool
	skillsDelivered   bool
	contractDelivered bool
	deliveredRules    map[string]bool
	deliveredGuidance map[string]bool
	lastAccess        time.Time
}

type globalDeliveryState struct {
	digest     string
	lastAccess time.Time
}

// ruleDeliveryTracker deduplicates auto-injected rules, dir guidance, and user global rules
// per (session, workspace) within bounded memory so Gemini Web receives project conventions
// automatically without repeating the same excerpts on every tool call.
type ruleDeliveryTracker struct {
	mu      sync.Mutex
	entries map[ruleDeliveryKey]*ruleDeliveryState
	globals map[string]*globalDeliveryState
	nowFunc func() time.Time
}

func newRuleDeliveryTracker() *ruleDeliveryTracker {
	return &ruleDeliveryTracker{
		entries: make(map[ruleDeliveryKey]*ruleDeliveryState),
		globals: make(map[string]*globalDeliveryState),
		nowFunc: time.Now,
	}
}

func (t *ruleDeliveryTracker) now() time.Time {
	if t != nil && t.nowFunc != nil {
		return t.nowFunc()
	}
	return time.Now()
}

func ruleSessionKey(ctx context.Context) (key string, stateless bool) {
	owner := SessionOwnerFromContext(ctx).Normalize()
	if owner.ClientSessionID != "" {
		return "client:" + owner.ClientSessionID, false
	}
	if owner.SessionID != "" {
		return "sess:" + owner.SessionID, false
	}
	return "stateless", true
}

func (t *ruleDeliveryTracker) getLocked(k ruleDeliveryKey, stateless bool, now time.Time) *ruleDeliveryState {
	if st, ok := t.entries[k]; ok {
		if stateless && now.Sub(st.lastAccess) > statelessRuleDeliveryTTL {
			delete(t.entries, k)
		} else {
			st.lastAccess = now
			return st
		}
	}
	if len(t.entries) >= maxTrackedRuleSessions {
		var oldestKey ruleDeliveryKey
		var oldestTime time.Time
		first := true
		for ek, ev := range t.entries {
			if first || ev.lastAccess.Before(oldestTime) {
				oldestKey = ek
				oldestTime = ev.lastAccess
				first = false
			}
		}
		if !first {
			delete(t.entries, oldestKey)
		}
	}
	st := &ruleDeliveryState{
		deliveredRules:    make(map[string]bool),
		deliveredGuidance: make(map[string]bool),
		lastAccess:        now,
	}
	t.entries[k] = st
	return st
}

func (t *ruleDeliveryTracker) snapshot(sessionKey, wsID string, stateless bool) (bootstrapped, skillsDelivered, contractDelivered bool, deliveredRules, deliveredGuidance map[string]bool) {
	if t == nil || wsID == "" {
		return false, false, false, map[string]bool{}, map[string]bool{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	st := t.getLocked(ruleDeliveryKey{SessionKey: sessionKey, WorkspaceID: wsID}, stateless, now)
	rulesCopy := make(map[string]bool, len(st.deliveredRules))
	for p, v := range st.deliveredRules {
		rulesCopy[p] = v
	}
	guidCopy := make(map[string]bool, len(st.deliveredGuidance))
	for p, v := range st.deliveredGuidance {
		guidCopy[p] = v
	}
	return st.bootstrapped, st.skillsDelivered, st.contractDelivered, rulesCopy, guidCopy
}

func (t *ruleDeliveryTracker) record(sessionKey, wsID string, stateless bool, markBootstrap, markSkills, markContract bool, rules, guidance []string) {
	if t == nil || wsID == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	st := t.getLocked(ruleDeliveryKey{SessionKey: sessionKey, WorkspaceID: wsID}, stateless, now)
	if markBootstrap {
		st.bootstrapped = true
	}
	if markSkills {
		st.skillsDelivered = true
	}
	if markContract {
		st.contractDelivered = true
	}
	for _, r := range rules {
		if r != "" {
			st.deliveredRules[r] = true
		}
	}
	for _, g := range guidance {
		if g != "" {
			st.deliveredGuidance[g] = true
		}
	}
}

func (t *ruleDeliveryTracker) claimGlobal(sessionKey string, stateless bool, digest string) bool {
	if t == nil || digest == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if cur, ok := t.globals[sessionKey]; ok {
		if (!stateless || now.Sub(cur.lastAccess) <= statelessRuleDeliveryTTL) && cur.digest == digest {
			cur.lastAccess = now
			return false
		}
	}
	if len(t.globals) >= maxTrackedRuleSessions {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for gk, gv := range t.globals {
			if first || gv.lastAccess.Before(oldestTime) {
				oldestKey = gk
				oldestTime = gv.lastAccess
				first = false
			}
		}
		if !first {
			delete(t.globals, oldestKey)
		}
	}
	t.globals[sessionKey] = &globalDeliveryState{digest: digest, lastAccess: now}
	return true
}

func (t *ruleDeliveryTracker) markGlobal(sessionKey, digest string) {
	if t == nil || digest == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.globals[sessionKey] = &globalDeliveryState{digest: digest, lastAccess: t.now()}
}

func (t *ruleDeliveryTracker) evictWorkspace(wsID string) {
	if t == nil || wsID == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for k := range t.entries {
		if k.WorkspaceID == wsID {
			delete(t.entries, k)
		}
	}
}

func (e *Executor) loadGlobalRules() *GlobalRulesSummary {
	if e == nil {
		return nil
	}
	e.cfgMu.RLock()
	provider := e.cfg.GlobalRulesProvider
	e.cfgMu.RUnlock()
	if provider == nil {
		return nil
	}
	gr := provider()
	if gr == nil || strings.TrimSpace(gr.Content) == "" {
		return nil
	}
	return gr
}

// collectBootstrapRuleHints loads undelivered root AGENTS.md / GEMINI.md / CLAUDE.md
// and root always-on .agents/rules/*.md files (rules without glob frontmatter or with
// trigger: always_on) within remainingBudget.
func collectBootstrapRuleHints(wsRoot string, alreadyDelivered map[string]bool, remainingBudget int) ([]RuleHint, []string, int) {
	if wsRoot == "" || remainingBudget <= 128 {
		return nil, nil, remainingBudget
	}
	root, err := os.OpenRoot(wsRoot)
	if err != nil {
		return nil, nil, remainingBudget
	}
	defer func() { _ = root.Close() }()

	type cand struct {
		path    string
		trigger string
		cached  []byte
	}
	seen := make(map[string]bool)
	var cands []cand
	addCand := func(rel, trigger string, cached []byte) {
		rel = path.Clean(rel)
		if seen[rel] || alreadyDelivered[rel] || workspace.IsGitInternal(rel) || workspace.IsSensitivePath(rel) {
			return
		}
		seen[rel] = true
		cands = append(cands, cand{path: rel, trigger: trigger, cached: cached})
	}

	for _, base := range rootInstructionBasenames {
		addCand(base, "auto_bootstrap", nil)
	}
	for _, rulesSub := range []string{".agents/rules", ".agent/rules"} {
		for _, ruleRel := range listRegularMarkdownFiles(root, rulesSub) {
			if seen[ruleRel] || alreadyDelivered[ruleRel] || workspace.IsGitInternal(ruleRel) || workspace.IsSensitivePath(ruleRel) {
				continue
			}
			raw, rErr := workspace.ReadFileInRoot(root, ruleRel, maxRuleFileBytes)
			if rErr != nil || bytes.IndexByte(raw, 0) >= 0 {
				continue
			}
			meta := parseRuleFrontmatter(string(raw))
			// Defer glob-scoped rules until matching paths are actually accessed.
			if len(meta.Globs) > 0 || (meta.Trigger != "" && meta.Trigger != "always_on") {
				continue
			}
			addCand(ruleRel, "always_on", raw)
		}
	}

	var hints []RuleHint
	var newly []string
	rem := remainingBudget
	for _, c := range cands {
		if rem <= 128 {
			break
		}
		var (
			entry ruleContextEntry
			ok    bool
		)
		if c.cached != nil {
			entry, ok = ruleEntryFromBytes(c.path, c.cached, rem)
		} else {
			entry, ok = loadRuleEntry(wsRoot, c.path, rem)
		}
		if !ok || entry.PointerOnly || entry.Content == "" {
			continue
		}
		rem -= len(entry.Content)
		hints = append(hints, RuleHint{
			Path:      entry.Path,
			Trigger:   c.trigger,
			Bytes:     entry.Bytes,
			Truncated: entry.Truncated,
			Content:   entry.Content,
		})
		newly = append(newly, entry.Path)
	}
	return hints, newly, rem
}

func collectCompactSkillsIndex(wsRoot string) []skillIndexEntry {
	if wsRoot == "" {
		return nil
	}
	root, err := os.OpenRoot(wsRoot)
	if err != nil {
		return nil
	}
	defer func() { _ = root.Close() }()

	all := discoverWorkspaceSkills(wsRoot, root)
	if len(all) == 0 {
		return nil
	}
	limit := minInt(len(all), maxAutoSkillsEntries)
	out := make([]skillIndexEntry, 0, limit)
	for i := 0; i < limit; i++ {
		out = append(out, skillIndexEntry{
			Name:        all[i].Name,
			Description: truncateRunes(all[i].Description, maxAutoSkillDescRunes),
			Path:        all[i].Path,
		})
	}
	return out
}

func shouldAutoAugmentWorkspaceTool(toolName string) bool {
	switch toolName {
	case "list_files", "read_file", "search_text", "inspect_file", "git_inspect",
		"edit_file", "run_tests", "run_check", "format_code", "build_project",
		"run_recipe", "manage_deps", "run_custom", "run_command":
		return true
	default:
		return false
	}
}

func collectAccessedPathsForHints(args map[string]any, telemetryPaths []string) []string {
	var paths []string
	seen := make(map[string]bool, len(telemetryPaths)+2)
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || p == "." || seen[p] {
			return
		}
		seen[p] = true
		paths = append(paths, p)
	}
	for _, p := range telemetryPaths {
		add(p)
	}
	if raw, ok := args["path"].(string); ok {
		add(raw)
	}
	return paths
}

func (e *Executor) augmentEntryAutoContext(ctx context.Context, res CallResult) CallResult {
	if e == nil || res.IsError || e.ruleTracker == nil {
		return res
	}
	wsID := strings.TrimSpace(res.Telemetry.Workspace.ID)
	if wsID == "" {
		var probe struct {
			WorkspaceID string `json:"workspace_id"`
		}
		if json.Unmarshal([]byte(res.Text), &probe) == nil {
			wsID = strings.TrimSpace(probe.WorkspaceID)
		}
	}
	if wsID == "" {
		return res
	}
	ws, err := e.cfg.Registry.Get(wsID)
	if err != nil {
		return res
	}
	return e.augmentWorkspaceResult(ctx, ws, nil, res)
}

func (e *Executor) augmentWorkspaceResult(ctx context.Context, ws workspace.Workspace, args map[string]any, res CallResult) CallResult {
	if e == nil || res.IsError || ws.ID == "" || ws.Root == "" || e.ruleTracker == nil {
		return res
	}
	sessionKey, stateless := ruleSessionKey(ctx)
	bootstrapped, skillsDelivered, contractDelivered, deliveredRules, deliveredGuidance := e.ruleTracker.snapshot(sessionKey, ws.ID, stateless)

	var globalRules *GlobalRulesSummary
	if gr := e.loadGlobalRules(); gr != nil {
		if e.ruleTracker.claimGlobal(sessionKey, stateless, gr.digest()) {
			globalRules = gr
		}
	}

	var (
		allHints        []RuleHint
		newRulePaths    []string
		newGuidance     []DirGuidanceHint
		newGuidPaths    []string
		skillsIndex     []skillIndexEntry
		contractSummary *RepoContractSummary
	)
	remaining := maxAutoBootstrapRulesBytes
	markBootstrap := false
	markSkills := false
	markContract := false

	if !bootstrapped {
		markBootstrap = true
		bHints, bPaths, remAfter := collectBootstrapRuleHints(ws.Root, deliveredRules, remaining)
		remaining = remAfter
		allHints = append(allHints, bHints...)
		for _, p := range bPaths {
			deliveredRules[p] = true
			newRulePaths = append(newRulePaths, p)
		}
		if !skillsDelivered {
			markSkills = true
			skillsIndex = collectCompactSkillsIndex(ws.Root)
		}
		if !contractDelivered {
			markContract = true
			if contract, ok := LoadRepoContract(ws.Root); ok {
				contractSummary = contract.Summary()
			}
		}
	}

	accessed := collectAccessedPathsForHints(args, res.Telemetry.AccessedPaths)
	if len(accessed) > 0 {
		if remaining > 128 {
			sHints, sPaths := collectScopedRuleHintsWithBudget(ws.Root, accessed, deliveredRules, remaining)
			allHints = append(allHints, sHints...)
			for _, p := range sPaths {
				deliveredRules[p] = true
				newRulePaths = append(newRulePaths, p)
			}
		}
		gHints, gPaths := CollectDirGuidanceHints(ws.Root, accessed, deliveredGuidance)
		if len(gHints) > 0 {
			newGuidance = gHints
			newGuidPaths = gPaths
		}
	}

	// Persist tracker state even when repo has no rules so we don't re-scan empty repos on every call.
	e.ruleTracker.record(sessionKey, ws.ID, stateless, markBootstrap, markSkills, markContract, newRulePaths, newGuidPaths)

	if globalRules == nil && len(allHints) == 0 && len(newGuidance) == 0 && len(skillsIndex) == 0 && contractSummary == nil {
		return res
	}

	var payload map[string]any
	if err := json.Unmarshal([]byte(res.Text), &payload); err != nil || payload == nil {
		return res
	}
	if globalRules != nil {
		if _, exists := payload["global_rules"]; !exists {
			payload["global_rules"] = globalRules
		}
	}
	anyTruncated := false
	if len(allHints) > 0 {
		for _, h := range allHints {
			if h.Truncated {
				anyTruncated = true
				break
			}
		}
		if _, exists := payload["rule_hints"]; !exists {
			payload["rule_hints"] = allHints
		}
	}
	if len(newGuidance) > 0 {
		if _, exists := payload["dir_guidance"]; !exists {
			payload["dir_guidance"] = newGuidance
		}
	}
	if len(skillsIndex) > 0 {
		if _, exists := payload["skills_index"]; !exists {
			payload["skills_index"] = skillsIndex
		}
	}
	if contractSummary != nil {
		if _, exists := payload["repo_contract_summary"]; !exists {
			payload["repo_contract_summary"] = contractSummary
		}
	}
	if anyTruncated {
		if _, exists := payload["auto_context_hint"]; !exists {
			payload["auto_context_hint"] = "Auto-injected project rules were truncated to fit the inline budget; call workspace_context(workspace_id=...) for full rules, skills, and toolchain."
		}
	}

	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return res
	}
	res.Text = string(raw)
	if len(allHints) > 0 || len(newGuidance) > 0 || len(skillsIndex) > 0 || contractSummary != nil {
		res.Telemetry.UntrustedWorkspace = true
	}
	if len(newRulePaths) > 0 {
		res.Telemetry.DeliveredRulePaths = append(res.Telemetry.DeliveredRulePaths, newRulePaths...)
	}
	if len(newGuidPaths) > 0 {
		res.Telemetry.DirGuidancePaths = append(res.Telemetry.DirGuidancePaths, newGuidPaths...)
	}
	return res
}
