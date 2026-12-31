package tools

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

const (
	maxRuleFileBytes         = 24 * 1024
	maxTotalRulesBytes       = 32 * 1024
	maxRuleHintsBytes        = 4 * 1024
	maxRuleFiles             = 32
	maxSkillEntries          = 100
	maxSkillFrontmatterBytes = 16 * 1024
	maxSkillDescRunes        = 600
	maxProbeFileBytes        = 256 * 1024
)

// RuleHint delivers a concise, session-deduplicated scoped rule or ancestor AGENTS.md excerpt.
type RuleHint struct {
	Path      string `json:"path"`
	Trigger   string `json:"trigger,omitempty"`
	Content   string `json:"content"`
	Bytes     int    `json:"bytes"`
	Truncated bool   `json:"truncated,omitempty"`
}

// DirGuidanceHint points at an unread subdirectory governance, template, or index file
// without inlining its full body into the scoped rule budget.
type DirGuidanceHint struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
	Bytes  int    `json:"bytes"`
}

var rootInstructionBasenames = []string{
	"AGENTS.md",
	"GEMINI.md",
	"CLAUDE.md",
}

var dirGuidanceBasenames = []string{
	"GOVERNANCE.md",
	"CONTRIBUTING.md",
	"STYLE.md",
	"TEMPLATE.md",
	"INDEX.md",
	"README.md",
}

const maxDirGuidanceHints = 8

type ruleContextEntry struct {
	Path        string `json:"path"`
	Content     string `json:"content,omitempty"`
	Bytes       int    `json:"bytes"`
	Truncated   bool   `json:"truncated,omitempty"`
	PointerOnly bool   `json:"pointer_only,omitempty"`
}

type skillIndexEntry struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Path        string `json:"path"`
}

type toolchainProbe struct {
	PackageScripts    map[string]string `json:"package_scripts,omitempty"`
	GoModule          string            `json:"go_module,omitempty"`
	GoVersion         string            `json:"go_version,omitempty"`
	PackageManager    string            `json:"package_manager,omitempty"`
	DetectedFiles     []string          `json:"detected_files,omitempty"`
	JustRecipes       []string          `json:"just_recipes,omitempty"`
	MakeTargets       []string          `json:"make_targets,omitempty"`
	PythonTools       []string          `json:"python_tools,omitempty"`
	SuggestedCommands []string          `json:"suggested_commands,omitempty"`
	HasCargo          bool              `json:"has_cargo,omitempty"`
	HasBazel          bool              `json:"has_bazel,omitempty"`
}

func (e *Executor) execWorkspaceContext(ctx context.Context, ws workspace.Workspace, args map[string]any) CallResult {
	relPath := optionalString(args, "path", ".")
	cleaned, err := workspace.ValidateRelPath(relPath, true)
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error())
	}

	includeRules, includeSkills, includeToolchain, includeNotes, includeRepoMap, err := parseContextIncludes(args["include"])
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}

	root, err := os.OpenRoot(ws.Root)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "failed to open workspace root: %v", err)
	}
	defer func() { _ = root.Close() }()

	if cleaned != "." {
		if symErr := workspace.CheckNoSymlinkPrefix(root, cleaned); symErr != nil {
			return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(symErr), "%s", symErr.Error())
		}
	}
	startDir := cleaned
	if info, statErr := root.Stat(cleaned); statErr == nil && !info.IsDir() {
		startDir = path.Dir(cleaned)
	} else if statErr != nil && cleaned != "." {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(statErr), "stat %q: %v", relPath, statErr)
	}

	resp := map[string]any{
		"workspace_id":           ws.ID,
		"repo":                   ws.Repo,
		"branch":                 ws.Branch,
		"mode":                   ws.Mode,
		"path":                   cleaned,
		"untrusted_repo_context": true,
		"provenance":             "workspace_file",
	}
	if len(ws.RoDeps) > 0 {
		resp["ro_deps"] = ws.RoDeps
		if mounts := sandboxMountsPayload(ws); mounts != nil {
			resp["sandbox_mounts"] = mounts
		}
	}

	truncated := false
	var truncatedSections []string
	var deliveredRules []string
	var dirGuidancePaths []string
	sessionKey, stateless := ruleSessionKey(ctx)
	if includeRules {
		if gr := e.loadGlobalRules(); gr != nil {
			resp["global_rules"] = gr
			if e.ruleTracker != nil {
				e.ruleTracker.markGlobal(sessionKey, gr.digest())
			}
		}
		rules := discoverWorkspaceRules(ws.Root, root, startDir)
		rulesTrunc := false
		for _, r := range rules {
			if !r.PointerOnly {
				deliveredRules = append(deliveredRules, r.Path)
			}
			if r.Truncated || r.PointerOnly {
				rulesTrunc = true
			}
		}
		if rulesTrunc {
			truncatedSections = append(truncatedSections, "rules")
		}
		resp["rules"] = rules
		resp["rules_count"] = len(rules)
		if contract, ok := LoadRepoContract(ws.Root); ok {
			resp["repo_contract_summary"] = contract.Summary()
		}
		if startDir != "." {
			guidance, paths := CollectDirGuidanceHints(ws.Root, []string{startDir}, nil)
			if len(guidance) > 0 {
				resp["dir_guidance"] = guidance
				dirGuidancePaths = paths
			}
		}
		if e.ruleTracker != nil {
			e.ruleTracker.record(sessionKey, ws.ID, stateless, true, includeSkills, true, deliveredRules, dirGuidancePaths)
		}
	}
	if includeSkills {
		skills := discoverWorkspaceSkills(ws.Root, root)
		resp["skills"] = skills
		resp["skills_count"] = len(skills)
	}
	if includeToolchain {
		roDeps, _, _ := e.resolveJustImportDeps(ctx, ws, args)
		tcProbe := probeWorkspaceToolchainWithDeps(ws.Root, root, roDeps)
		resp["toolchain"] = tcProbe
		cfgSnap := e.cfgSnapshot()
		profiles := cfgSnap.CommandProfiles
		if profiles == nil {
			profiles = DefaultEnabledProfileIDs()
		}
		resp["command_profiles"] = DetectInstalledProfiles(nil, profiles)
		recipes := map[string]any{}
		if len(tcProbe.JustRecipes) > 0 {
			recipes["just"] = tcProbe.JustRecipes
		}
		if len(tcProbe.MakeTargets) > 0 {
			recipes["make"] = tcProbe.MakeTargets
		}
		if taskTargets := probeTaskfileTargets(ws.Root); len(taskTargets) > 0 {
			recipes["task"] = taskTargets
		}
		if len(tcProbe.PackageScripts) > 0 {
			recipes["npm_scripts"] = sortedMapKeys(tcProbe.PackageScripts)
		}
		if len(recipes) > 0 {
			resp["recipes"] = recipes
		}
		if len(cfgSnap.CustomCommands) > 0 {
			customNames := make([]map[string]any, 0, len(cfgSnap.CustomCommands))
			for _, cc := range cfgSnap.CustomCommands {
				customNames = append(customNames, map[string]any{
					"name":       cc.Name,
					"categories": cc.Categories,
					"risk_tier":  cc.RiskTier,
				})
			}
			resp["custom_commands"] = customNames
		}
	}
	if includeNotes && e.cfg.Notes != nil {
		if notes, ok, nErr := e.cfg.Notes.Get(ws.ID); nErr == nil && ok {
			resp["notes"] = notes
		}
	}
	if includeRepoMap {
		repoMap, mapTrunc := buildRepoMap(ctx, ws.Root, root)
		if mapTrunc {
			truncatedSections = append(truncatedSections, "repo_map")
		}
		resp["repo_map"] = repoMap
	}
	if len(truncatedSections) > 0 {
		truncated = true
		resp["truncated_sections"] = truncatedSections
		if len(truncatedSections) == 1 && truncatedSections[0] == "repo_map" {
			resp["truncation_hint"] = "Only repo_map hit the scan cap; rules, skills, toolchain, and notes are complete (do not re-fetch them)."
		} else {
			resp["truncation_hint"] = "Some context sections hit their size/scan caps; check truncated_sections and use read_file or scoped path queries as needed."
		}
	}

	return jsonResultWithTelemetry(resp, toolspec.CallTelemetry{
		Engine:             "open_root",
		Truncated:          truncated,
		UntrustedWorkspace: true,
		DeliveredRulePaths: deliveredRules,
		DirGuidancePaths:   dirGuidancePaths,
	})
}

func parseContextIncludes(raw any) (rules, skills, toolchain, notes, repoMap bool, err error) {
	if raw == nil {
		return true, true, true, true, false, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return false, false, false, false, false, fmt.Errorf("include must be a string array")
	}
	if len(items) == 0 {
		return true, true, true, true, false, nil
	}
	for idx, item := range items {
		s, ok := item.(string)
		if !ok {
			return false, false, false, false, false, fmt.Errorf("include[%d] must be a string", idx)
		}
		switch strings.TrimSpace(s) {
		case "rules":
			rules = true
		case "skills":
			skills = true
		case "toolchain":
			toolchain = true
		case "notes":
			notes = true
		case "repo_map":
			repoMap = true
		default:
			return false, false, false, false, false, fmt.Errorf("unsupported include section %q: expected rules, skills, toolchain, notes, or repo_map", s)
		}
	}
	return rules, skills, toolchain, notes, repoMap, nil
}

func discoverWorkspaceRules(wsRoot string, root *os.Root, startDir string) []ruleContextEntry {
	ancestors := ancestorDirs(startDir)
	seen := make(map[string]bool)
	candidates := make([]string, 0, len(ancestors)*4)

	addCandidate := func(rel string) {
		rel = path.Clean(rel)
		if seen[rel] || workspace.IsGitInternal(rel) || workspace.IsSensitivePath(rel) {
			return
		}
		seen[rel] = true
		candidates = append(candidates, rel)
	}

	// Prioritize concise directory-level AGENTS.md / GEMINI.md / CLAUDE.md across ancestors first,
	// then load bulkier .agents/rules/*.md files.
	for _, dir := range ancestors {
		for _, base := range rootInstructionBasenames {
			if dir == "." {
				addCandidate(base)
			} else {
				addCandidate(path.Join(dir, base))
			}
		}
		if dir == "." {
			addCandidate("CONTRIBUTING.md")
		}
	}
	for _, dir := range ancestors {
		for _, rulesSub := range []string{".agents/rules", ".agent/rules"} {
			rulesDir := rulesSub
			if dir != "." {
				rulesDir = path.Join(dir, rulesSub)
			}
			for _, rel := range listRegularMarkdownFiles(root, rulesDir) {
				addCandidate(rel)
			}
		}
	}

	entries := make([]ruleContextEntry, 0, minInt(len(candidates), maxRuleFiles))
	totalInlineBytes := 0
	for _, rel := range candidates {
		if len(entries) >= maxRuleFiles {
			break
		}
		entry, ok := loadRuleEntry(wsRoot, rel, maxTotalRulesBytes-totalInlineBytes)
		if !ok {
			continue
		}
		if !entry.PointerOnly {
			totalInlineBytes += len(entry.Content)
		}
		entries = append(entries, entry)
	}
	return entries
}

func ancestorDirs(startDir string) []string {
	cur := path.Clean(startDir)
	if cur == "" || cur == "." {
		return []string{"."}
	}
	var chain []string
	for {
		chain = append(chain, cur)
		if cur == "." {
			break
		}
		parent := path.Dir(cur)
		if parent == cur {
			chain = append(chain, ".")
			break
		}
		cur = parent
	}
	// Reverse to order from workspace root down to startDir.
	for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
		chain[i], chain[j] = chain[j], chain[i]
	}
	return chain
}

func listRegularMarkdownFiles(root *os.Root, relDir string) []string {
	info, err := root.Lstat(relDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	dirFile, err := root.Open(relDir)
	if err != nil {
		return nil
	}
	defer func() { _ = dirFile.Close() }()

	des, err := dirFile.ReadDir(256)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(des))
	for _, d := range des {
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := d.Name()
		if !strings.EqualFold(path.Ext(name), ".md") {
			continue
		}
		out = append(out, path.Join(relDir, name))
	}
	sort.Strings(out)
	return out
}

func loadRuleEntry(wsRoot, rel string, remainingBudget int) (ruleContextEntry, bool) {
	f, err := workspace.OpenRead(wsRoot, rel)
	if err != nil {
		return ruleContextEntry{}, false
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil || info.IsDir() {
		return ruleContextEntry{}, false
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxRuleFileBytes+1))
	if err != nil || bytes.IndexByte(raw, 0) >= 0 {
		return ruleContextEntry{}, false
	}

	fileBytes := int(info.Size())
	if remainingBudget <= 0 || (remainingBudget < 512 && len(raw) > remainingBudget) {
		return ruleContextEntry{
			Path:        rel,
			Bytes:       fileBytes,
			Truncated:   true,
			PointerOnly: true,
		}, true
	}

	capLimit := minInt(maxRuleFileBytes, remainingBudget)
	truncated := len(raw) > capLimit
	if truncated {
		raw = truncateOnLineOrUTF8(raw, capLimit)
	}
	return ruleContextEntry{
		Path:      rel,
		Bytes:     fileBytes,
		Truncated: truncated,
		Content:   string(raw),
	}, true
}

func truncateOnLineOrUTF8(data []byte, limit int) []byte {
	if len(data) <= limit {
		return data
	}
	slice := data[:limit]
	if idx := bytes.LastIndexByte(slice, '\n'); idx > limit/2 {
		return slice[:idx+1]
	}
	for len(slice) > 0 && !utf8.Valid(slice) {
		slice = slice[:len(slice)-1]
	}
	return slice
}

func discoverWorkspaceSkills(wsRoot string, root *os.Root) []skillIndexEntry {
	var skills []skillIndexEntry
	seen := make(map[string]bool)

	for _, base := range []string{".agents/skills", ".agent/skills"} {
		info, err := root.Lstat(base)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		dirFile, err := root.Open(base)
		if err != nil {
			continue
		}
		des, err := dirFile.ReadDir(256)
		_ = dirFile.Close()
		if err != nil {
			continue
		}
		sort.Slice(des, func(i, j int) bool { return des[i].Name() < des[j].Name() })
		for _, d := range des {
			if len(skills) >= maxSkillEntries {
				break
			}
			if !d.IsDir() || d.Type()&os.ModeSymlink != 0 {
				continue
			}
			skillPath := path.Join(base, d.Name(), "SKILL.md")
			if seen[skillPath] {
				continue
			}
			data, err := workspace.ReadFileRoot(wsRoot, skillPath, maxSkillFrontmatterBytes)
			if err != nil || bytes.IndexByte(data, 0) >= 0 {
				continue
			}
			name, desc := parseSkillFrontmatter(string(data))
			if name == "" {
				name = d.Name()
			}
			seen[skillPath] = true
			skills = append(skills, skillIndexEntry{
				Name:        name,
				Description: truncateRunes(desc, maxSkillDescRunes),
				Path:        skillPath,
			})
		}
	}
	return skills
}

// parseSkillFrontmatter extracts name and description from YAML frontmatter without external YAML libs.
func parseSkillFrontmatter(content string) (string, string) {
	norm := strings.ReplaceAll(content, "\r\n", "\n")
	if !strings.HasPrefix(norm, "---\n") {
		return "", ""
	}
	rest := norm[len("---\n"):]
	endIdx := strings.Index(rest, "\n---")
	if strings.HasPrefix(rest, "---") {
		endIdx = 0
	} else if endIdx < 0 {
		return "", ""
	}
	block := rest[:endIdx]
	lines := strings.Split(block, "\n")

	var name string
	var desc string
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// Only parse top-level keys (no leading whitespace).
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:colon])
		val := strings.TrimSpace(line[colon+1:])

		if isYAMLBlockScalar(val) || val == "" {
			var blockLines []string
			for i+1 < len(lines) {
				next := lines[i+1]
				if strings.TrimSpace(next) == "" {
					blockLines = append(blockLines, "")
					i++
					continue
				}
				if !strings.HasPrefix(next, " ") && !strings.HasPrefix(next, "\t") {
					break
				}
				blockLines = append(blockLines, strings.TrimSpace(next))
				i++
			}
			joined := strings.TrimSpace(strings.Join(blockLines, " "))
			switch key {
			case "name":
				name = joined
			case "description":
				desc = joined
			}
			continue
		}

		var contLines []string
		contLines = append(contLines, unquoteYAMLScalar(val))
		for i+1 < len(lines) {
			next := lines[i+1]
			if !strings.HasPrefix(next, " ") && !strings.HasPrefix(next, "\t") {
				break
			}
			if trimmedNext := strings.TrimSpace(next); trimmedNext != "" {
				contLines = append(contLines, trimmedNext)
			}
			i++
		}
		joined := strings.TrimSpace(strings.Join(contLines, " "))
		switch key {
		case "name":
			name = joined
		case "description":
			desc = joined
		}
	}
	return strings.TrimSpace(name), strings.TrimSpace(desc)
}

func isYAMLBlockScalar(val string) bool {
	return val == ">" || val == ">-" || val == ">+" || val == "|" || val == "|-" || val == "|+"
}

func unquoteYAMLScalar(val string) string {
	if len(val) >= 2 {
		if (val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'') {
			return val[1 : len(val)-1]
		}
	}
	return val
}

var (
	justAssignPattern  = regexp.MustCompile(`^@?[A-Za-z0-9_-]+\s*:=`)
	justRecipePattern  = regexp.MustCompile(`^@?([A-Za-z0-9][A-Za-z0-9_-]*)(?:\s+(?:[*+$]?[A-Za-z_][A-Za-z0-9_-]*(?:=(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s:]+))?))*\s*:(?:[^=]|$)`)
	justImportPattern  = regexp.MustCompile(`^import\??\s+["']([^"'\r\n]+)["']\s*$`)
	makeTargetPattern  = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_.-]*):(?:\s|$)`)
	pyprojectToolRegex = regexp.MustCompile(`^\[tool\.([A-Za-z0-9_-]+)`)
)

const (
	maxJustImportDepth     = 4
	maxJustImportFileBytes = 128 * 1024
)

func probeWorkspaceToolchain(wsRoot string, root *os.Root) toolchainProbe {
	return probeWorkspaceToolchainWithDeps(wsRoot, root, nil)
}

func probeWorkspaceToolchainWithDeps(wsRoot string, root *os.Root, roDeps []ReadOnlyDepMount) toolchainProbe {
	probe := toolchainProbe{}
	seenCmd := make(map[string]bool)
	addSuggested := func(cmd string) {
		if cmd == "" || seenCmd[cmd] {
			return
		}
		seenCmd[cmd] = true
		probe.SuggestedCommands = append(probe.SuggestedCommands, cmd)
	}

	readText := func(rel string) (string, bool) {
		data, err := workspace.ReadFileRoot(wsRoot, rel, maxProbeFileBytes)
		if err != nil || bytes.IndexByte(data, 0) >= 0 {
			return "", false
		}
		return string(data), true
	}

	if data, ok := readText("go.mod"); ok {
		probe.DetectedFiles = append(probe.DetectedFiles, "go.mod")
		scanner := bufio.NewScanner(strings.NewReader(data))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if strings.HasPrefix(line, "module ") && probe.GoModule == "" {
				probe.GoModule = strings.TrimSpace(strings.TrimPrefix(line, "module "))
			} else if strings.HasPrefix(line, "go ") && probe.GoVersion == "" {
				probe.GoVersion = strings.TrimSpace(strings.TrimPrefix(line, "go "))
			}
		}
		addSuggested("go test ./...")
		addSuggested("go vet ./...")
	}

	for _, jf := range []string{"justfile", "Justfile"} {
		if data, ok := readText(jf); ok {
			probe.DetectedFiles = append(probe.DetectedFiles, jf)
			probe.JustRecipes = parseJustRecipesWithImports(wsRoot, roDeps, jf, data)
			for _, rec := range probe.JustRecipes {
				if rec == "check" || rec == "test" || rec == "lint" || rec == "fmt-check" {
					addSuggested("just " + rec)
				}
			}
			break
		}
	}

	if data, ok := readText("Makefile"); ok {
		probe.DetectedFiles = append(probe.DetectedFiles, "Makefile")
		probe.MakeTargets = parseMakeTargets(data)
		for _, tgt := range probe.MakeTargets {
			if tgt == "test" || tgt == "check" || tgt == "lint" {
				addSuggested("make " + tgt)
			}
		}
	}

	if data, ok := readText("package.json"); ok {
		probe.DetectedFiles = append(probe.DetectedFiles, "package.json")
		var pkg struct {
			Scripts        map[string]string `json:"scripts"`
			PackageManager string            `json:"packageManager"`
		}
		if json.Unmarshal([]byte(data), &pkg) == nil {
			probe.PackageManager = pkg.PackageManager
			if len(pkg.Scripts) > 0 {
				probe.PackageScripts = pkg.Scripts
				runner := "npm"
				if strings.HasPrefix(pkg.PackageManager, "pnpm") {
					runner = "pnpm"
				} else if _, err := root.Lstat("pnpm-lock.yaml"); err == nil {
					runner = "pnpm"
				}
				for _, key := range []string{"test", "lint", "typecheck", "check"} {
					if _, exists := pkg.Scripts[key]; exists {
						addSuggested(runner + " run " + key)
					}
				}
			}
		}
	}

	if data, ok := readText("pyproject.toml"); ok {
		probe.DetectedFiles = append(probe.DetectedFiles, "pyproject.toml")
		seenTool := make(map[string]bool)
		scanner := bufio.NewScanner(strings.NewReader(data))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if m := pyprojectToolRegex.FindStringSubmatch(line); len(m) == 2 {
				tool := strings.ToLower(m[1])
				if !seenTool[tool] {
					seenTool[tool] = true
					probe.PythonTools = append(probe.PythonTools, tool)
				}
			}
		}
		sort.Strings(probe.PythonTools)
		for _, tool := range probe.PythonTools {
			switch tool {
			case "pytest":
				addSuggested("pytest")
			case "ruff":
				addSuggested("ruff check .")
			case "mypy":
				addSuggested("mypy .")
			case "pyright":
				addSuggested("pyright")
			}
		}
	}

	if _, ok := readText("Cargo.toml"); ok {
		probe.DetectedFiles = append(probe.DetectedFiles, "Cargo.toml")
		probe.HasCargo = true
		addSuggested("cargo test")
	}

	for _, bf := range []string{"MODULE.bazel", "WORKSPACE.bazel", "WORKSPACE"} {
		if _, err := root.Lstat(bf); err == nil {
			probe.DetectedFiles = append(probe.DetectedFiles, bf)
			probe.HasBazel = true
			addSuggested("bazel test //...")
			break
		}
	}

	if _, ok := readText("pubspec.yaml"); ok {
		probe.DetectedFiles = append(probe.DetectedFiles, "pubspec.yaml")
		if isFlutterProject(wsRoot) {
			addSuggested("flutter test")
			addSuggested("flutter analyze")
		} else {
			addSuggested("dart test")
			addSuggested("dart analyze")
		}
	}

	if _, ok := readText("src-tauri/tauri.conf.json"); ok {
		probe.DetectedFiles = append(probe.DetectedFiles, "src-tauri/tauri.conf.json")
		addSuggested("cargo tauri build")
	}

	if xc := findFirstRootEntryWithSuffix(wsRoot, ".xcworkspace", ".xcodeproj"); xc != "" {
		probe.DetectedFiles = append(probe.DetectedFiles, xc)
		addSuggested("xcodebuild test")
	} else if _, ok := readText("Package.swift"); ok {
		probe.DetectedFiles = append(probe.DetectedFiles, "Package.swift")
		addSuggested("swift test")
	}

	if _, err := root.Lstat("gradlew"); err == nil {
		probe.DetectedFiles = append(probe.DetectedFiles, "gradlew")
		if isAndroidGradleProject(wsRoot) {
			addSuggested("./gradlew testDebugUnitTest")
		} else {
			addSuggested("./gradlew test")
		}
	}

	if cs := findFirstRootEntryWithSuffix(wsRoot, ".csproj", ".fsproj", ".vbproj"); cs != "" {
		probe.DetectedFiles = append(probe.DetectedFiles, cs)
		addSuggested("dotnet test")
	} else if sln := findFirstRootEntryWithSuffix(wsRoot, ".sln", ".vcxproj"); sln != "" {
		probe.DetectedFiles = append(probe.DetectedFiles, sln)
		addSuggested("msbuild -t:Test " + sln)
	}

	return probe
}

func parseJustRecipes(content string) []string {
	recipes, _ := parseJustRecipesAndImports(content)
	return recipes
}

func parseJustRecipesAndImports(content string) ([]string, []string) {
	var recipes []string
	var imports []string
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") || strings.HasPrefix(line, "#") {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if m := justImportPattern.FindStringSubmatch(trimmed); len(m) == 2 {
			imports = append(imports, strings.TrimSpace(m[1]))
			continue
		}
		if strings.HasPrefix(trimmed, "set ") || strings.HasPrefix(trimmed, "alias ") || strings.HasPrefix(trimmed, "export ") || strings.HasPrefix(trimmed, "mod ") {
			continue
		}
		if justAssignPattern.MatchString(trimmed) {
			continue
		}
		if m := justRecipePattern.FindStringSubmatch(trimmed); len(m) == 2 {
			name := m[1]
			if !seen[name] {
				seen[name] = true
				recipes = append(recipes, name)
			}
		}
	}
	return recipes, imports
}

// parseJustRecipesWithImports parses top-level recipes and recursively follows
// bounded import / import? directives staying strictly within wsRoot or declared roDeps.
func parseJustRecipesWithImports(wsRoot string, roDeps []ReadOnlyDepMount, initialRel, initialContent string) []string {
	var out []string
	seenRecipe := make(map[string]bool)
	visited := make(map[string]bool)

	depByName := make(map[string]string, len(roDeps))
	for _, dep := range roDeps {
		name := strings.ToLower(strings.TrimSpace(dep.MountName))
		host := strings.TrimSpace(dep.HostRoot)
		if name != "" && host != "" {
			depByName[name] = host
		}
	}

	var walk func(baseRoot, scopeKey, curRel, content string, depth int)
	walk = func(baseRoot, scopeKey, curRel, content string, depth int) {
		visitKey := scopeKey + ":" + path.Clean(curRel)
		if visited[visitKey] {
			return
		}
		visited[visitKey] = true

		recs, imps := parseJustRecipesAndImports(content)
		for _, r := range recs {
			if !seenRecipe[r] {
				seenRecipe[r] = true
				out = append(out, r)
			}
		}
		if depth >= maxJustImportDepth {
			return
		}
		curDir := path.Dir(path.Clean(curRel))
		for _, imp := range imps {
			imp = strings.ReplaceAll(strings.TrimSpace(imp), "\\", "/")
			if imp == "" || strings.HasPrefix(imp, "/") {
				continue
			}
			joined := path.Clean(path.Join(curDir, imp))
			if joined == "." || joined == ".." {
				continue
			}
			nextRoot := baseRoot
			nextScope := scopeKey
			nextRel := joined
			if strings.HasPrefix(joined, "../") {
				if scopeKey != "ws" {
					continue
				}
				rest := strings.TrimPrefix(joined, "../")
				slashIdx := strings.IndexByte(rest, '/')
				if slashIdx <= 0 || slashIdx >= len(rest)-1 {
					continue
				}
				depName := strings.ToLower(rest[:slashIdx])
				subRel := path.Clean(rest[slashIdx+1:])
				if subRel == "." || subRel == ".." || strings.HasPrefix(subRel, "../") {
					continue
				}
				hostDir, ok := depByName[depName]
				if !ok {
					continue
				}
				nextRoot = hostDir
				nextScope = "dep:" + depName
				nextRel = subRel
			}
			data, err := workspace.ReadFileRoot(nextRoot, nextRel, maxJustImportFileBytes)
			if err != nil || bytes.IndexByte(data, 0) >= 0 {
				continue
			}
			walk(nextRoot, nextScope, nextRel, string(data), depth+1)
		}
	}

	walk(wsRoot, "ws", initialRel, initialContent, 0)
	return out
}

// resolveJustImportDeps merges explicit/workspace ro_deps with sibling mounts from an active
// RFC-0026 workdir (workdir_id) so bounded justfile `import? '../<alias>/...'` resolution works
// consistently across both single-repo ro_deps and multi-repo workdirs.
func (e *Executor) resolveJustImportDeps(ctx context.Context, ws workspace.Workspace, args map[string]any) ([]ReadOnlyDepMount, toolspec.ErrorCode, error) {
	deps, _, depCode, depErr := e.resolveReadOnlyDeps(ws, args)
	if depErr != nil {
		return nil, depCode, depErr
	}
	workdirID := strings.TrimSpace(optionalString(args, "workdir_id", ""))
	if workdirID == "" && strings.HasPrefix(ws.ID, "wd_") {
		workdirID = ws.ID
	}
	if workdirID == "" {
		return deps, toolspec.ErrCodeOK, nil
	}
	cfgSnap := e.cfgSnapshot()
	if cfgSnap.Workdirs == nil {
		return deps, toolspec.ErrCodeOK, nil
	}
	if accErr := cfgSnap.Workdirs.CheckWorkdirAccess(ctx, workdirID); accErr != nil {
		return nil, classifyWorkdirToolError(accErr), accErr
	}
	repoAlias := strings.TrimSpace(optionalString(args, "repo", ""))
	if repoAlias == "" {
		repoAlias = strings.TrimSpace(optionalString(args, "repo_alias", ""))
	}
	spec, wdErr := cfgSnap.Workdirs.ResolveWorkdirSandbox(workdirID, repoAlias)
	if wdErr != nil {
		return nil, classifyWorkdirToolError(wdErr), wdErr
	}
	seen := make(map[string]bool, len(deps))
	for _, d := range deps {
		seen[strings.ToLower(strings.TrimSpace(d.MountName))] = true
	}
	cleanPrimaryRoot := filepath.Clean(ws.Root)
	for _, m := range spec.Mounts {
		alias := strings.TrimSpace(m.Alias)
		hostRoot := strings.TrimSpace(m.HostRoot)
		if alias == "" || hostRoot == "" {
			continue
		}
		if strings.EqualFold(alias, spec.PrimaryAlias) || filepath.Clean(hostRoot) == cleanPrimaryRoot {
			continue
		}
		key := strings.ToLower(alias)
		if seen[key] {
			continue
		}
		seen[key] = true
		deps = append(deps, ReadOnlyDepMount{
			MountName: alias,
			HostRoot:  hostRoot,
		})
	}
	return deps, toolspec.ErrCodeOK, nil
}

func parseMakeTargets(content string) []string {
	var targets []string
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ".") {
			continue
		}
		if m := makeTargetPattern.FindStringSubmatch(line); len(m) == 2 {
			name := m[1]
			if !seen[name] {
				seen[name] = true
				targets = append(targets, name)
			}
		}
	}
	return targets
}

type ruleFrontmatter struct {
	Trigger string
	Globs   []string
}

func parseRuleFrontmatter(content string) ruleFrontmatter {
	norm := strings.ReplaceAll(content, "\r\n", "\n")
	if !strings.HasPrefix(norm, "---\n") {
		return ruleFrontmatter{}
	}
	rest := norm[len("---\n"):]
	endIdx := strings.Index(rest, "\n---")
	if strings.HasPrefix(rest, "---") {
		endIdx = 0
	} else if endIdx < 0 {
		return ruleFrontmatter{}
	}
	lines := strings.Split(rest[:endIdx], "\n")
	var meta ruleFrontmatter

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:colon]))
		val := strings.TrimSpace(line[colon+1:])

		switch key {
		case "trigger":
			meta.Trigger = strings.ToLower(unquoteYAMLScalar(val))
		case "glob", "globs":
			if val == "" {
				for i+1 < len(lines) {
					next := lines[i+1]
					tNext := strings.TrimSpace(next)
					if tNext == "" {
						i++
						continue
					}
					if !strings.HasPrefix(next, " ") && !strings.HasPrefix(next, "\t") && !strings.HasPrefix(tNext, "-") {
						break
					}
					if strings.HasPrefix(tNext, "-") {
						item := strings.TrimSpace(strings.TrimPrefix(tNext, "-"))
						if clean := unquoteYAMLScalar(item); clean != "" {
							meta.Globs = append(meta.Globs, clean)
						}
					}
					i++
				}
				continue
			}
			meta.Globs = append(meta.Globs, parseRuleGlobValue(val)...)
		}
	}
	return meta
}

func parseRuleGlobValue(val string) []string {
	cleaned := strings.TrimSpace(val)
	if strings.HasPrefix(cleaned, "[") && strings.HasSuffix(cleaned, "]") {
		cleaned = strings.TrimSpace(cleaned[1 : len(cleaned)-1])
	}
	if cleaned == "" {
		return nil
	}
	parts := strings.Split(cleaned, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if item := strings.TrimSpace(unquoteYAMLScalar(strings.TrimSpace(p))); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// CollectScopedRuleHints collects undelivered ancestor AGENTS.md/GEMINI.md/CLAUDE.md and glob-matched
// .agents/rules/*.md excerpts for accessedPaths within a strict 4 KiB budget.
func CollectScopedRuleHints(wsRoot string, accessedPaths []string, alreadyDelivered map[string]bool) ([]RuleHint, []string) {
	return collectScopedRuleHintsWithBudget(wsRoot, accessedPaths, alreadyDelivered, maxRuleHintsBytes)
}

func collectScopedRuleHintsWithBudget(wsRoot string, accessedPaths []string, alreadyDelivered map[string]bool, budget int) ([]RuleHint, []string) {
	if wsRoot == "" || len(accessedPaths) == 0 || budget <= 128 {
		return nil, nil
	}
	root, err := os.OpenRoot(wsRoot)
	if err != nil {
		return nil, nil
	}
	defer func() { _ = root.Close() }()

	cleanAccessed := make([]string, 0, len(accessedPaths))
	for _, raw := range accessedPaths {
		if cleaned, vErr := workspace.ValidateRelPath(raw, false); vErr == nil {
			cleanAccessed = append(cleanAccessed, cleaned)
		}
	}
	if len(cleanAccessed) == 0 {
		return nil, nil
	}

	type candidateRule struct {
		path    string
		trigger string
		cached  []byte
	}
	seenCand := make(map[string]bool)
	var candidates []candidateRule
	addCand := func(rel, trigger string, cached []byte) {
		rel = path.Clean(rel)
		if seenCand[rel] || alreadyDelivered[rel] || workspace.IsGitInternal(rel) || workspace.IsSensitivePath(rel) {
			return
		}
		seenCand[rel] = true
		candidates = append(candidates, candidateRule{path: rel, trigger: trigger, cached: cached})
	}

	// 1. Ancestor AGENTS.md / GEMINI.md / CLAUDE.md and ancestor .agents/rules/*.md directories.
	ancestorRuleDirs := make([]string, 0, 8)
	seenDirs := make(map[string]bool)
	for _, ap := range cleanAccessed {
		dir := path.Dir(ap)
		for _, anc := range ancestorDirs(dir) {
			for _, base := range rootInstructionBasenames {
				rel := base
				if anc != "." {
					rel = path.Join(anc, base)
				}
				addCand(rel, "ancestor", nil)
			}
			for _, rulesSub := range []string{".agents/rules", ".agent/rules"} {
				rulesDir := rulesSub
				if anc != "." {
					rulesDir = path.Join(anc, rulesSub)
				}
				if !seenDirs[rulesDir] {
					seenDirs[rulesDir] = true
					ancestorRuleDirs = append(ancestorRuleDirs, rulesDir)
				}
			}
		}
	}

	// 2. Glob-triggered rules matching any accessed path.
	for _, rulesDir := range ancestorRuleDirs {
		ruleBaseDir := path.Dir(path.Dir(rulesDir))
		for _, ruleRel := range listRegularMarkdownFiles(root, rulesDir) {
			if seenCand[ruleRel] || alreadyDelivered[ruleRel] || workspace.IsGitInternal(ruleRel) || workspace.IsSensitivePath(ruleRel) {
				continue
			}
			raw, rErr := workspace.ReadFileInRoot(root, ruleRel, maxRuleFileBytes)
			if rErr != nil || bytes.IndexByte(raw, 0) >= 0 {
				continue
			}
			meta := parseRuleFrontmatter(string(raw))
			if len(meta.Globs) == 0 {
				continue
			}
			if meta.Trigger != "" && meta.Trigger != "glob" {
				continue
			}
			matched := false
			for _, pat := range meta.Globs {
				for _, ap := range cleanAccessed {
					if ok, mErr := matchGlobPath(pat, ap); mErr == nil && ok {
						matched = true
						break
					}
					if ruleBaseDir != "." && strings.HasPrefix(ap, ruleBaseDir+"/") {
						subRel := strings.TrimPrefix(ap, ruleBaseDir+"/")
						if ok, mErr := matchGlobPath(pat, subRel); mErr == nil && ok {
							matched = true
							break
						}
					}
				}
				if matched {
					break
				}
			}
			if matched {
				addCand(ruleRel, "glob", raw)
			}
		}
	}

	var hints []RuleHint
	var newly []string
	remaining := budget
	for _, cand := range candidates {
		if remaining <= 128 {
			break
		}
		var (
			entry ruleContextEntry
			ok    bool
		)
		if cand.cached != nil {
			entry, ok = ruleEntryFromBytes(cand.path, cand.cached, remaining)
		} else {
			entry, ok = loadRuleEntry(wsRoot, cand.path, remaining)
		}
		if !ok || entry.PointerOnly || entry.Content == "" {
			continue
		}
		remaining -= len(entry.Content)
		hints = append(hints, RuleHint{
			Path:      entry.Path,
			Trigger:   cand.trigger,
			Bytes:     entry.Bytes,
			Truncated: entry.Truncated,
			Content:   entry.Content,
		})
		newly = append(newly, entry.Path)
	}
	return hints, newly
}

//nolint:unparam // symmetric (ruleContextEntry, bool) return signature with loadRuleEntry
func ruleEntryFromBytes(rel string, raw []byte, remainingBudget int) (ruleContextEntry, bool) {
	fileBytes := len(raw)
	if remainingBudget <= 0 || (remainingBudget < 512 && len(raw) > remainingBudget) {
		return ruleContextEntry{
			Path:        rel,
			Bytes:       fileBytes,
			Truncated:   true,
			PointerOnly: true,
		}, true
	}
	capLimit := minInt(maxRuleFileBytes, remainingBudget)
	truncated := len(raw) > capLimit
	if truncated {
		raw = truncateOnLineOrUTF8(raw, capLimit)
	}
	return ruleContextEntry{
		Path:      rel,
		Bytes:     fileBytes,
		Truncated: truncated,
		Content:   string(raw),
	}, true
}

// CollectDirGuidanceHints discovers pointer-only governance, template, and index docs
// in non-root ancestor directories of accessedPaths (excluding alreadySeen and directly accessed paths).
func CollectDirGuidanceHints(wsRoot string, accessedPaths []string, alreadySeen map[string]bool) ([]DirGuidanceHint, []string) {
	if wsRoot == "" || len(accessedPaths) == 0 {
		return nil, nil
	}
	root, err := os.OpenRoot(wsRoot)
	if err != nil {
		return nil, nil
	}
	defer func() { _ = root.Close() }()

	accessedSet := make(map[string]bool, len(accessedPaths))
	var cleanDirs []string
	seenDirs := make(map[string]bool)
	for _, raw := range accessedPaths {
		cleaned, vErr := workspace.ValidateRelPath(raw, true)
		if vErr != nil || cleaned == "." {
			continue
		}
		accessedSet[cleaned] = true
		dir := cleaned
		if info, statErr := root.Stat(cleaned); statErr == nil && !info.IsDir() {
			dir = path.Dir(cleaned)
		} else if statErr != nil {
			dir = path.Dir(cleaned)
		}
		for _, anc := range ancestorDirs(dir) {
			if anc == "." || seenDirs[anc] {
				continue
			}
			seenDirs[anc] = true
			cleanDirs = append(cleanDirs, anc)
		}
	}
	if len(cleanDirs) == 0 {
		return nil, nil
	}
	sort.Strings(cleanDirs)

	var hints []DirGuidanceHint
	var paths []string
	seenHint := make(map[string]bool)
	for _, dir := range cleanDirs {
		if len(hints) >= maxDirGuidanceHints {
			break
		}
		for _, base := range dirGuidanceBasenames {
			if len(hints) >= maxDirGuidanceHints {
				break
			}
			rel := path.Join(dir, base)
			if seenHint[rel] || alreadySeen[rel] || accessedSet[rel] || workspace.IsGitInternal(rel) || workspace.IsSensitivePath(rel) {
				continue
			}
			if symErr := workspace.CheckNoSymlinkPrefix(root, rel); symErr != nil {
				continue
			}
			info, statErr := root.Lstat(rel)
			if statErr != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 {
				continue
			}
			seenHint[rel] = true
			reason := "Subdirectory index/documentation file; check before adding, renaming, or editing entries here."
			if strings.EqualFold(base, "GOVERNANCE.md") || strings.EqualFold(base, "CONTRIBUTING.md") || strings.EqualFold(base, "STYLE.md") || strings.EqualFold(base, "TEMPLATE.md") {
				reason = "Subdirectory governance/template rules exist; read before editing or adding files here."
			}
			hints = append(hints, DirGuidanceHint{
				Path:   rel,
				Bytes:  int(info.Size()),
				Reason: reason,
			})
			paths = append(paths, rel)
		}
	}
	if len(hints) < maxDirGuidanceHints {
		if contract, ok := LoadRepoContract(wsRoot); ok {
			extraHints, extraPaths := contract.MatchGuidance(root, accessedPaths, alreadySeen, true)
			for i, h := range extraHints {
				if len(hints) >= maxDirGuidanceHints {
					break
				}
				if seenHint[h.Path] {
					continue
				}
				seenHint[h.Path] = true
				hints = append(hints, h)
				paths = append(paths, extraPaths[i])
			}
		}
	}
	return hints, paths
}
