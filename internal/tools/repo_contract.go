package tools

import (
	"encoding/json"
	"io"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/dervgen/graft-common/workspace"
)

const (
	// RepoContractRelPath is the optional repository-declared read/verify contract path.
	RepoContractRelPath = ".agents/graft.json"

	maxRepoContractBytes        = 32 * 1024
	maxRepoContractSummaryBytes = 4 * 1024
	maxRepoContractRules        = 32
	maxRepoContractItems        = 16
	maxRepoContractCmdRunes     = 256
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

// RepoContract holds a validated, strictly read-only .agents/graft.json contract.
type RepoContract struct {
	Guidance      []RepoGuidanceRule `json:"guidance,omitempty"`
	Verify        []RepoVerifyRule   `json:"verify,omitempty"`
	SchemaVersion int                `json:"schema_version"`
}

// RepoContractSummary is the compact metadata injected into workspace_context.
type RepoContractSummary struct {
	Path          string             `json:"path"`
	Note          string             `json:"note"`
	Guidance      []RepoGuidanceRule `json:"guidance,omitempty"`
	Verify        []RepoVerifyRule   `json:"verify,omitempty"`
	SchemaVersion int                `json:"schema_version"`
	GuidanceCount int                `json:"guidance_count"`
	VerifyCount   int                `json:"verify_count"`
	Truncated     bool               `json:"truncated,omitempty"`
}

// LoadRepoContract safely reads and validates .agents/graft.json via os.OpenRoot.
// Invalid, oversized, symlinked, or unsupported-version contracts fail safe (ignored).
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
	if parsed.SchemaVersion != 1 {
		return nil, false
	}

	clean := &RepoContract{SchemaVersion: 1}
	totalRules := 0
	for _, r := range parsed.Guidance {
		if totalRules >= maxRepoContractRules {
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

	if len(clean.Guidance) == 0 && len(clean.Verify) == 0 {
		return nil, false
	}
	return clean, true
}

// Summary returns a read-only metadata summary bounded to maxRepoContractSummaryBytes for workspace_context.
func (c *RepoContract) Summary() *RepoContractSummary {
	if c == nil {
		return nil
	}
	s := &RepoContractSummary{
		Path:          RepoContractRelPath,
		SchemaVersion: c.SchemaVersion,
		GuidanceCount: len(c.Guidance),
		VerifyCount:   len(c.Verify),
		Guidance:      c.Guidance,
		Verify:        c.Verify,
		Note:          "Untrusted repo-declared read/verify contract; verify commands are never auto-executed and must be run explicitly via semantic exec tools (run_tests, run_check, build_project, or run_recipe).",
	}
	if raw, err := json.Marshal(s); err == nil && len(raw) <= maxRepoContractSummaryBytes {
		return s
	}
	// Bound summary size cleanly while keeping accurate rule counts.
	bounded := &RepoContractSummary{
		Path:          s.Path,
		SchemaVersion: s.SchemaVersion,
		GuidanceCount: s.GuidanceCount,
		VerifyCount:   s.VerifyCount,
		Truncated:     true,
		Note:          s.Note,
	}
	budget := maxRepoContractSummaryBytes - 512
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
