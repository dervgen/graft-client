package tools

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/dervgen/graft-common/workspace"
)

const (
	// RepoContractRelPath is the optional repository-declared read/verify/playbook contract path.
	RepoContractRelPath = ".agents/graft.json"

	maxRepoContractBytes            = 32 * 1024
	maxRepoContractSummaryBytes     = 4 * 1024
	maxRepoPlaybookAutoContextBytes = 2 * 1024
	maxRepoContractRules            = 32
	maxRepoContractItems            = 16
	maxRepoContractCmdRunes         = 256
	maxRepoContractPlaybooks        = 16
	maxRepoPlaybookArgs             = 12
	maxRepoPlaybookSummaryRunes     = 240
	maxRepoPlaybookEnumValues       = 32
	maxRepoPlaybookPatternLen       = 256
	maxRepoPlaybookUses             = 16
	maxRepoPlaybookPlugins          = 16

	repoContractV1Note = "Untrusted repo-declared read/verify contract; verify commands are never auto-executed and must be run explicitly via semantic exec tools (run_tests, run_check, build_project, or run_recipe)."
	repoContractV2Note = "Untrusted repo-declared read/verify/playbook contract; verify commands and repo_script playbooks are never auto-executed, and repo scripts require explicit local trust pinning before run_action."
)

var (
	playbookIDPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,47}$`)
	playbookFlagPattern    = regexp.MustCompile(`^--[a-z][a-z0-9-]{0,31}$`)
	playbookArgNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$`)
	playbookPluginPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)
	playbookToolPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
)

// RepoGuidanceRule maps a workspace-relative glob to pointer-only files that should be read.
type RepoGuidanceRule struct {
	Glob string   `json:"glob"`
	Read []string `json:"read"`
}

// RepoVerifyRule maps a workspace-relative glob to expected verification commands (never auto-executed).
type RepoVerifyRule struct {
	Glob     string   `json:"glob"`
	Commands []string `json:"commands"`
}

// RepoPlaybookArgSchema declares one typed argument in a playbook's args_schema (RFC-0030 §3.2).
type RepoPlaybookArgSchema struct {
	Min           *int              `json:"min,omitempty"`
	Max           *int              `json:"max,omitempty"`
	TierOverrides map[string]string `json:"tier_overrides,omitempty"`
	Type          string            `json:"type"`
	Flag          string            `json:"flag,omitempty"`
	FlagTrue      string            `json:"flag_true,omitempty"`
	FlagFalse     string            `json:"flag_false,omitempty"`
	Pattern       string            `json:"pattern,omitempty"`
	Values        []string          `json:"values,omitempty"`
	Required      bool              `json:"required,omitempty"`
}

// RepoPlaybookExecution declares how a repository playbook is executed (untrusted declaration).
type RepoPlaybookExecution struct {
	ArgsSchema     map[string]RepoPlaybookArgSchema `json:"args_schema,omitempty"`
	Kind           string                           `json:"kind"`
	Script         string                           `json:"script,omitempty"`
	Interpreter    string                           `json:"interpreter,omitempty"`
	ExtensionID    string                           `json:"extension_id,omitempty"`
	Uses           []string                         `json:"uses,omitempty"`
	SupportsDryRun bool                             `json:"supports_dry_run,omitempty"`
}

// RepoPlaybook declares one repository workflow playbook in .agents/graft.json Schema v2 (RFC-0030 §3.1).
type RepoPlaybook struct {
	ID              string                `json:"id"`
	Category        string                `json:"category"`
	Summary         string                `json:"summary"`
	Doc             string                `json:"doc,omitempty"`
	RequiredPlugins []string              `json:"required_plugins,omitempty"`
	Execution       RepoPlaybookExecution `json:"execution"`
	ArgsTruncated   bool                  `json:"args_truncated,omitempty"`
}

// RepoPlaybookCompactSummary is the compact per-playbook entry injected into auto_context / workspace_context.
type RepoPlaybookCompactSummary struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Summary  string `json:"summary"`
	Doc      string `json:"doc,omitempty"`
	Kind     string `json:"kind"`
	Trusted  bool   `json:"trusted"`
}

// RepoContract holds a validated, strictly read-only .agents/graft.json contract (Schema v1 or v2).
type RepoContract struct {
	Guidance           []RepoGuidanceRule `json:"guidance,omitempty"`
	Verify             []RepoVerifyRule   `json:"verify,omitempty"`
	Playbooks          []RepoPlaybook     `json:"playbooks,omitempty"`
	SchemaVersion      int                `json:"schema_version"`
	Truncated          bool               `json:"truncated,omitempty"`
	PlaybooksTruncated bool               `json:"playbooks_truncated,omitempty"`
}

// RepoContractSummary is the compact metadata injected into workspace_context and auto_context.
type RepoContractSummary struct {
	Path               string                       `json:"path"`
	Note               string                       `json:"note"`
	Guidance           []RepoGuidanceRule           `json:"guidance,omitempty"`
	Verify             []RepoVerifyRule             `json:"verify,omitempty"`
	Playbooks          []RepoPlaybookCompactSummary `json:"playbooks,omitempty"`
	SchemaVersion      int                          `json:"schema_version"`
	GuidanceCount      int                          `json:"guidance_count"`
	VerifyCount        int                          `json:"verify_count"`
	PlaybookCount      int                          `json:"playbook_count,omitempty"`
	Truncated          bool                         `json:"truncated,omitempty"`
	PlaybooksTruncated bool                         `json:"playbooks_truncated,omitempty"`
}

func isValidPlaybookCategory(cat string) bool {
	switch cat {
	case "deploy", "release", "test", "build", "ops", "cloud", "diag":
		return true
	default:
		return false
	}
}

func isValidPlaybookInterpreter(interp string) bool {
	switch interp {
	case "", "bash", "sh", "python3", "node", "pwsh":
		return true
	default:
		return false
	}
}

func sanitizePlaybookText(raw string, maxRunes int) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if r < 0x20 || r == 0x7f {
			if r == '\n' || r == '\r' || r == '\t' {
				b.WriteByte(' ')
			}
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.TrimSpace(b.String())
	if maxRunes > 0 {
		runes := []rune(cleaned)
		if len(runes) > maxRunes {
			cleaned = strings.TrimSpace(string(runes[:maxRunes]))
		}
	}
	return cleaned
}

// validatePlaybookRelPath validates a workspace-relative path against traversal, .git,
// sensitive paths, and symlinks inside root. If requireMarkdown is true, the path must end in .md.
// Returns (cleanedRel, existsOnDisk, safe).
func validatePlaybookRelPath(root *os.Root, raw string, requireMarkdown bool) (string, bool, bool) {
	if strings.ContainsAny(raw, "\x00\r\n") {
		return "", false, false
	}
	rel, err := workspace.ValidateRelPath(raw, false)
	if err != nil || rel == "." || workspace.IsGitInternal(rel) || workspace.IsSensitivePath(rel) {
		return "", false, false
	}
	if requireMarkdown && !strings.HasSuffix(strings.ToLower(rel), ".md") {
		return "", false, false
	}
	if root != nil {
		symErr := workspace.CheckNoSymlinkPrefix(root, rel)
		if symErr != nil {
			if errors.Is(symErr, os.ErrNotExist) {
				return rel, false, true
			}
			return "", false, false
		}
		info, statErr := root.Lstat(rel)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				return rel, false, true
			}
			return "", false, false
		}
		if !info.Mode().IsRegular() {
			return "", false, false
		}
		return rel, true, true
	}
	return rel, false, true
}

func sanitizePlaybookArgsSchema(raw map[string]RepoPlaybookArgSchema) (map[string]RepoPlaybookArgSchema, bool, bool) {
	if len(raw) == 0 {
		return nil, false, true
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	truncated := false
	if len(keys) > maxRepoPlaybookArgs {
		keys = keys[:maxRepoPlaybookArgs]
		truncated = true
	}

	out := make(map[string]RepoPlaybookArgSchema, len(keys))
	seenFlags := make(map[string]string, len(keys)*2)
	claimFlag := func(flagVal, argName string) bool {
		if flagVal == "" {
			return true
		}
		if prev, exists := seenFlags[flagVal]; exists && prev != argName {
			return false
		}
		seenFlags[flagVal] = argName
		return true
	}
	for _, k := range keys {
		if !playbookArgNamePattern.MatchString(k) {
			return nil, false, false
		}
		arg := raw[k]
		if arg.Flag != "" && !playbookFlagPattern.MatchString(arg.Flag) {
			return nil, false, false
		}
		if arg.FlagTrue != "" && !playbookFlagPattern.MatchString(arg.FlagTrue) {
			return nil, false, false
		}
		if arg.Flag != "" && arg.FlagTrue != "" && arg.Flag == arg.FlagTrue {
			return nil, false, false
		}
		if arg.FlagFalse != "" {
			if !playbookFlagPattern.MatchString(arg.FlagFalse) {
				return nil, false, false
			}
			if arg.Type != "bool" {
				return nil, false, false
			}
			if arg.FlagFalse == arg.FlagTrue || (arg.Flag != "" && arg.FlagFalse == arg.Flag) {
				return nil, false, false
			}
		}
		if !claimFlag(arg.Flag, k) || !claimFlag(arg.FlagTrue, k) || !claimFlag(arg.FlagFalse, k) {
			return nil, false, false
		}
		cleanArg := RepoPlaybookArgSchema{
			Type:      arg.Type,
			Flag:      arg.Flag,
			FlagTrue:  arg.FlagTrue,
			FlagFalse: arg.FlagFalse,
			Required:  arg.Required,
		}
		if len(arg.TierOverrides) > 0 {
			cleanOv := make(map[string]string, len(arg.TierOverrides))
			for ovVal, ovTier := range arg.TierOverrides {
				tUpper := strings.ToUpper(strings.TrimSpace(ovTier))
				if ovVal == "" || strings.ContainsAny(ovVal, "\x00\r\n") || (tUpper != "A" && tUpper != "B" && tUpper != "C") {
					return nil, false, false
				}
				cleanOv[ovVal] = tUpper
			}
			cleanArg.TierOverrides = cleanOv
		}
		switch arg.Type {
		case "string":
			if arg.Pattern != "" {
				if len(arg.Pattern) > maxRepoPlaybookPatternLen || strings.ContainsAny(arg.Pattern, "\x00\r\n") {
					return nil, false, false
				}
				if _, err := regexp.Compile(arg.Pattern); err != nil {
					return nil, false, false
				}
				cleanArg.Pattern = arg.Pattern
			}
		case "enum":
			if len(arg.Values) == 0 {
				return nil, false, false
			}
			limit := min(len(arg.Values), maxRepoPlaybookEnumValues)
			vals := make([]string, 0, limit)
			for _, v := range arg.Values[:limit] {
				if v == "" || strings.ContainsAny(v, "\x00\r\n") || strings.TrimSpace(v) != v {
					return nil, false, false
				}
				if !slices.Contains(vals, v) {
					vals = append(vals, v)
				}
			}
			if len(vals) == 0 {
				return nil, false, false
			}
			cleanArg.Values = vals
		case "int":
			if arg.Min != nil && arg.Max != nil && *arg.Min > *arg.Max {
				return nil, false, false
			}
			if arg.Min != nil {
				v := *arg.Min
				cleanArg.Min = &v
			}
			if arg.Max != nil {
				v := *arg.Max
				cleanArg.Max = &v
			}
		case "bool", "relpath":
		default:
			return nil, false, false
		}
		out[k] = cleanArg
	}
	return out, truncated, true
}

func sanitizeRepoPlaybook(root *os.Root, raw RepoPlaybook) (RepoPlaybook, bool) {
	if !playbookIDPattern.MatchString(raw.ID) {
		return RepoPlaybook{}, false
	}
	if !isValidPlaybookCategory(raw.Category) {
		return RepoPlaybook{}, false
	}
	summary := sanitizePlaybookText(raw.Summary, maxRepoPlaybookSummaryRunes)
	if summary == "" {
		return RepoPlaybook{}, false
	}

	docRel := ""
	if strings.TrimSpace(raw.Doc) != "" {
		rel, exists, ok := validatePlaybookRelPath(root, raw.Doc, true)
		if !ok {
			return RepoPlaybook{}, false
		}
		if exists {
			docRel = rel
		}
	}

	var reqPlugins []string
	for _, plg := range raw.RequiredPlugins {
		if len(reqPlugins) >= maxRepoPlaybookPlugins {
			break
		}
		p := strings.TrimSpace(plg)
		if !playbookPluginPattern.MatchString(p) {
			continue
		}
		if !slices.Contains(reqPlugins, p) {
			reqPlugins = append(reqPlugins, p)
		}
	}

	exec := RepoPlaybookExecution{
		Kind:           raw.Execution.Kind,
		SupportsDryRun: raw.Execution.SupportsDryRun,
	}
	switch raw.Execution.Kind {
	case "orchestrated":
		for _, u := range raw.Execution.Uses {
			if len(exec.Uses) >= maxRepoPlaybookUses {
				break
			}
			toolName := strings.TrimSpace(u)
			if !playbookToolPattern.MatchString(toolName) {
				continue
			}
			if !slices.Contains(exec.Uses, toolName) {
				exec.Uses = append(exec.Uses, toolName)
			}
		}
	case "repo_script":
		if strings.TrimSpace(raw.Execution.Script) == "" {
			return RepoPlaybook{}, false
		}
		scriptRel, _, ok := validatePlaybookRelPath(root, raw.Execution.Script, false)
		if !ok {
			return RepoPlaybook{}, false
		}
		if !isValidPlaybookInterpreter(raw.Execution.Interpreter) {
			return RepoPlaybook{}, false
		}
		if strings.TrimSpace(raw.Execution.Interpreter) == "" && IsDisallowedWindowsShimCommand(scriptRel) {
			return RepoPlaybook{}, false
		}
		exec.Script = scriptRel
		exec.Interpreter = raw.Execution.Interpreter
	case "host_extension":
		extID := raw.Execution.ExtensionID
		if extID == "" {
			extID = raw.ID
		}
		if !playbookIDPattern.MatchString(extID) {
			return RepoPlaybook{}, false
		}
		exec.ExtensionID = extID
	default:
		return RepoPlaybook{}, false
	}

	argsSchema, argsTrunc, ok := sanitizePlaybookArgsSchema(raw.Execution.ArgsSchema)
	if !ok {
		return RepoPlaybook{}, false
	}
	exec.ArgsSchema = argsSchema

	return RepoPlaybook{
		ID:              raw.ID,
		Category:        raw.Category,
		Summary:         summary,
		Doc:             docRel,
		RequiredPlugins: reqPlugins,
		Execution:       exec,
		ArgsTruncated:   argsTrunc,
	}, true
}

// LoadRepoContract safely reads and validates .agents/graft.json via os.OpenRoot.
// Accepts schema_version 1 and 2; invalid, oversized, symlinked, or unsupported-version
// contracts fail safe (ignored).
func LoadRepoContract(wsRoot string) (*RepoContract, bool) {
	if strings.TrimSpace(wsRoot) == "" {
		return nil, false
	}
	root, err := os.OpenRoot(wsRoot)
	if err != nil {
		return nil, false
	}
	defer func() { _ = root.Close() }()

	if symErr := workspace.CheckNoSymlinkPrefix(root, RepoContractRelPath); symErr != nil {
		return nil, false
	}
	info, err := root.Lstat(RepoContractRelPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxRepoContractBytes {
		return nil, false
	}
	f, err := workspace.OpenReadInRoot(root, RepoContractRelPath)
	if err != nil {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxRepoContractBytes+1))
	_ = f.Close()
	if err != nil || len(raw) > maxRepoContractBytes {
		return nil, false
	}

	var parsed RepoContract
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, false
	}
	if parsed.SchemaVersion != 1 && parsed.SchemaVersion != 2 {
		return nil, false
	}

	clean := &RepoContract{SchemaVersion: parsed.SchemaVersion}
	totalRules := 0
	for _, r := range parsed.Guidance {
		if totalRules >= maxRepoContractRules {
			clean.Truncated = true
			break
		}
		if strings.ContainsAny(r.Glob, "\x00\r\n") {
			continue
		}
		g := strings.TrimSpace(r.Glob)
		if g == "" || strings.Contains(g, "..") {
			continue
		}
		if _, mErr := matchGlobPath(g, "probe.txt"); mErr != nil {
			continue
		}
		var validRead []string
		for _, p := range r.Read {
			if len(validRead) >= maxRepoContractItems {
				clean.Truncated = true
				break
			}
			rel, vErr := workspace.ValidateRelPath(p, false)
			if vErr != nil || rel == "." || workspace.IsGitInternal(rel) || workspace.IsSensitivePath(rel) {
				continue
			}
			if !slices.Contains(validRead, rel) {
				validRead = append(validRead, rel)
			}
		}
		if len(validRead) == 0 {
			continue
		}
		clean.Guidance = append(clean.Guidance, RepoGuidanceRule{Glob: g, Read: validRead})
		totalRules++
	}

	for _, r := range parsed.Verify {
		if totalRules >= maxRepoContractRules {
			clean.Truncated = true
			break
		}
		if strings.ContainsAny(r.Glob, "\x00\r\n") {
			continue
		}
		g := strings.TrimSpace(r.Glob)
		if g == "" || strings.Contains(g, "..") {
			continue
		}
		if _, mErr := matchGlobPath(g, "probe.txt"); mErr != nil {
			continue
		}
		var validCmds []string
		for _, cmd := range r.Commands {
			if len(validCmds) >= maxRepoContractItems {
				clean.Truncated = true
				break
			}
			trimmed := strings.TrimSpace(cmd)
			if trimmed == "" || len([]rune(trimmed)) > maxRepoContractCmdRunes {
				continue
			}
			norm, isTrivial := NormalizeVerifyCommand(strings.Fields(trimmed))
			if isTrivial || norm == "" {
				continue
			}
			if !slices.Contains(validCmds, norm) {
				validCmds = append(validCmds, norm)
			}
		}
		if len(validCmds) == 0 {
			continue
		}
		clean.Verify = append(clean.Verify, RepoVerifyRule{Glob: g, Commands: validCmds})
		totalRules++
	}

	if parsed.SchemaVersion == 2 && len(parsed.Playbooks) > 0 {
		seenIDs := make(map[string]bool, min(len(parsed.Playbooks), maxRepoContractPlaybooks))
		for _, pb := range parsed.Playbooks {
			if len(clean.Playbooks) >= maxRepoContractPlaybooks {
				clean.PlaybooksTruncated = true
				clean.Truncated = true
				break
			}
			validPB, ok := sanitizeRepoPlaybook(root, pb)
			if !ok || seenIDs[validPB.ID] {
				continue
			}
			seenIDs[validPB.ID] = true
			if validPB.ArgsTruncated {
				clean.Truncated = true
			}
			clean.Playbooks = append(clean.Playbooks, validPB)
		}
	}

	if len(clean.Guidance) == 0 && len(clean.Verify) == 0 && len(clean.Playbooks) == 0 {
		return nil, false
	}
	return clean, true
}

// CompactPlaybooks returns a bounded (<= 2 KiB JSON) compact summary of declared playbooks
// for injection into auto_context and workspace_context.
func (c *RepoContract) CompactPlaybooks() ([]RepoPlaybookCompactSummary, bool) {
	if c == nil || len(c.Playbooks) == 0 {
		return nil, c != nil && c.PlaybooksTruncated
	}
	truncated := c.PlaybooksTruncated
	out := make([]RepoPlaybookCompactSummary, 0, len(c.Playbooks))
	usedBytes := 2 // JSON array brackets "[]"
	for _, pb := range c.Playbooks {
		entry := RepoPlaybookCompactSummary{
			ID:       pb.ID,
			Category: pb.Category,
			Summary:  pb.Summary,
			Doc:      pb.Doc,
			Kind:     pb.Execution.Kind,
			Trusted:  false,
		}
		b, err := json.Marshal(entry)
		if err != nil {
			continue
		}
		cost := len(b)
		if len(out) > 0 {
			cost++ // comma separator
		}
		if usedBytes+cost > maxRepoPlaybookAutoContextBytes {
			truncated = true
			break
		}
		out = append(out, entry)
		usedBytes += cost
	}
	return out, truncated
}

// Summary returns a read-only metadata summary bounded to maxRepoContractSummaryBytes for workspace_context
// and auto_context, with playbooks compactly capped to <= 2 KiB.
func (c *RepoContract) Summary() *RepoContractSummary {
	if c == nil {
		return nil
	}
	note := repoContractV1Note
	if c.SchemaVersion >= 2 || len(c.Playbooks) > 0 {
		note = repoContractV2Note
	}
	compactPlaybooks, pbTrunc := c.CompactPlaybooks()
	s := &RepoContractSummary{
		Path:               RepoContractRelPath,
		SchemaVersion:      c.SchemaVersion,
		GuidanceCount:      len(c.Guidance),
		VerifyCount:        len(c.Verify),
		PlaybookCount:      len(c.Playbooks),
		Guidance:           c.Guidance,
		Verify:             c.Verify,
		Playbooks:          compactPlaybooks,
		Truncated:          c.Truncated || pbTrunc,
		PlaybooksTruncated: pbTrunc,
		Note:               note,
	}
	if raw, err := json.Marshal(s); err == nil && len(raw) <= maxRepoContractSummaryBytes {
		return s
	}
	// Bound summary size cleanly while preserving compact playbooks (<= 2 KiB) and accurate counts.
	bounded := &RepoContractSummary{
		Path:               s.Path,
		SchemaVersion:      s.SchemaVersion,
		GuidanceCount:      s.GuidanceCount,
		VerifyCount:        s.VerifyCount,
		PlaybookCount:      s.PlaybookCount,
		Playbooks:          compactPlaybooks,
		Truncated:          true,
		PlaybooksTruncated: pbTrunc,
		Note:               s.Note,
	}
	baseBytes := 512
	if b, err := json.Marshal(bounded); err == nil {
		baseBytes = len(b) + 64
	}
	budget := max(0, maxRepoContractSummaryBytes-baseBytes)
	for _, r := range c.Guidance {
		if b, err := json.Marshal(r); err == nil && len(b)+2 <= budget {
			bounded.Guidance = append(bounded.Guidance, r)
			budget -= len(b) + 2
		} else {
			break
		}
	}
	for _, r := range c.Verify {
		if b, err := json.Marshal(r); err == nil && len(b)+2 <= budget {
			bounded.Verify = append(bounded.Verify, r)
			budget -= len(b) + 2
		} else {
			break
		}
	}
	return bounded
}

// MatchGuidance returns pointer-only DirGuidanceHints for existing contract-declared read paths
// triggered by accessedPaths (excluding alreadySeen and, when skipAccessed is true, directly accessed paths).
func (c *RepoContract) MatchGuidance(root *os.Root, accessedPaths []string, alreadySeen map[string]bool, skipAccessed bool) ([]DirGuidanceHint, []string) {
	if c == nil || root == nil || len(c.Guidance) == 0 || len(accessedPaths) == 0 {
		return nil, nil
	}
	var accessedSet map[string]bool
	if skipAccessed {
		accessedSet = make(map[string]bool, len(accessedPaths))
		for _, p := range accessedPaths {
			accessedSet[path.Clean(strings.ReplaceAll(p, "\\", "/"))] = true
		}
	}

	var hints []DirGuidanceHint
	var paths []string
	seen := make(map[string]bool)
	for _, rule := range c.Guidance {
		triggered := false
		for _, p := range accessedPaths {
			cand := path.Clean(strings.ReplaceAll(p, "\\", "/"))
			if matched, err := matchGlobPath(rule.Glob, cand); err == nil && matched {
				triggered = true
				break
			}
		}
		if !triggered {
			continue
		}
		for _, target := range rule.Read {
			if seen[target] || alreadySeen[target] || accessedSet[target] {
				continue
			}
			if workspace.IsGitInternal(target) || workspace.IsSensitivePath(target) {
				continue
			}
			if symErr := workspace.CheckNoSymlinkPrefix(root, target); symErr != nil {
				continue
			}
			info, statErr := root.Lstat(target)
			if statErr != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
				continue
			}
			seen[target] = true
			hints = append(hints, DirGuidanceHint{
				Path:   target,
				Bytes:  int(info.Size()),
				Reason: "Declared in " + RepoContractRelPath + " for glob " + rule.Glob + "; read before finalizing changes.",
			})
			paths = append(paths, target)
			if len(hints) >= maxDirGuidanceHints {
				return hints, paths
			}
		}
	}
	return hints, paths
}

// RequiredChecks returns sorted deduplicated normalized verification commands matching changedPaths.
func (c *RepoContract) RequiredChecks(changedPaths []string) []string {
	if c == nil || len(c.Verify) == 0 || len(changedPaths) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	for _, rule := range c.Verify {
		triggered := false
		for _, p := range changedPaths {
			cand := path.Clean(strings.ReplaceAll(p, "\\", "/"))
			if matched, err := matchGlobPath(rule.Glob, cand); err == nil && matched {
				triggered = true
				break
			}
		}
		if !triggered {
			continue
		}
		for _, cmd := range rule.Commands {
			seen[cmd] = true
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for cmd := range seen {
		out = append(out, cmd)
	}
	slices.Sort(out)
	return out
}

// MissingRequiredChecks returns required commands not satisfied by verified (using canonical normalization).
func MissingRequiredChecks(required, verified []string) []string {
	if len(required) == 0 {
		return nil
	}
	passed := make(map[string]bool, len(verified))
	for _, raw := range verified {
		norm, trivial := NormalizeVerifyCommand(strings.Fields(raw))
		if !trivial && norm != "" {
			passed[norm] = true
		}
	}
	var missing []string
	seen := make(map[string]bool)
	for _, raw := range required {
		norm, trivial := NormalizeVerifyCommand(strings.Fields(raw))
		if trivial || norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		if !passed[norm] {
			missing = append(missing, norm)
		}
	}
	slices.Sort(missing)
	return missing
}
