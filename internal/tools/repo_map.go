package tools

import (
	"context"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const (
	maxRepoMapFiles      = 1500
	maxRepoMapSymbolFile = 24
	maxRepoMapDocFiles   = 12
	maxRepoMapBytes      = 16 * 1024
	maxRepoMapTopDirs    = 20
	maxRepoMapLanguages  = 15
)

type repoMapFileSymbols struct {
	Path    string   `json:"path"`
	Symbols []string `json:"symbols"`
}

type repoMapSummary struct {
	TotalFilesScanned int                  `json:"total_files_scanned"`
	TopDirs           map[string]int       `json:"top_dirs,omitempty"`
	Languages         map[string]int       `json:"languages,omitempty"`
	Entrypoints       []string             `json:"entrypoints,omitempty"`
	KeySymbols        []repoMapFileSymbols `json:"key_symbols,omitempty"`
	DocSections       []repoMapFileSymbols `json:"doc_sections,omitempty"`
	Truncated         bool                 `json:"truncated,omitempty"`
}

func buildRepoMap(ctx context.Context, wsRoot string, root *os.Root) (repoMapSummary, bool) {
	isGitRepo := false
	if _, statErr := os.Stat(filepath.Join(wsRoot, ".git")); statErr == nil {
		isGitRepo = true
	}
	files, walkedTrunc, err := listEntriesViaWalk(ctx, wsRoot, root, ".", "", 0, "files", false, isGitRepo, 0, maxRepoMapFiles)
	if err != nil {
		return repoMapSummary{Truncated: walkedTrunc}, walkedTrunc
	}

	topDirs := make(map[string]int)
	langs := make(map[string]int)
	var entrypoints []string
	var sourceFiles []string
	var shallowDocs []string
	mdCount := 0

	for _, rel := range files {
		if idx := strings.IndexByte(rel, '/'); idx > 0 {
			topDirs[rel[:idx]]++
		} else {
			topDirs["."]++
		}

		ext := strings.ToLower(path.Ext(rel))
		if ext != "" {
			langs[ext]++
		}
		if ext == ".md" {
			mdCount++
			if strings.Count(rel, "/") <= 1 {
				shallowDocs = append(shallowDocs, rel)
			}
		}

		if isRepoEntrypoint(rel) {
			entrypoints = append(entrypoints, rel)
		}
		if isRepoMapSourceExt(ext) && !isLikelyTestFile(rel) {
			sourceFiles = append(sourceFiles, rel)
		}
	}
	topDirs, dirsCapped := capCountMap(topDirs, maxRepoMapTopDirs)
	langs, langsCapped := capCountMap(langs, maxRepoMapLanguages)

	sort.Strings(entrypoints)
	if len(entrypoints) > 32 {
		entrypoints = entrypoints[:32]
	}

	// Prioritize shorter paths (cmd/, internal/, src/, root files) for symbol extraction.
	sort.Slice(sourceFiles, func(i, j int) bool {
		di := strings.Count(sourceFiles[i], "/")
		dj := strings.Count(sourceFiles[j], "/")
		if di != dj {
			return di < dj
		}
		return sourceFiles[i] < sourceFiles[j]
	})

	summary := repoMapSummary{
		TotalFilesScanned: len(files),
		TopDirs:           topDirs,
		Languages:         langs,
		Entrypoints:       entrypoints,
		Truncated:         walkedTrunc || dirsCapped || langsCapped,
	}

	budget := maxRepoMapBytes - 1024
	if encoded, mErr := json.Marshal(summary); mErr == nil {
		budget = maxRepoMapBytes - len(encoded)
	}

	for _, rel := range sourceFiles {
		if ctx != nil && ctx.Err() != nil {
			summary.Truncated = true
			break
		}
		if len(summary.KeySymbols) >= maxRepoMapSymbolFile || budget <= 128 {
			if len(sourceFiles) > len(summary.KeySymbols) {
				summary.Truncated = true
			}
			break
		}
		out, _, oErr := readOutlineDataFromRoot(root, wsRoot, rel)
		if oErr != nil || len(out.Symbols) == 0 {
			continue
		}
		var sigs []string
		for _, sym := range out.Symbols {
			if sym.Kind == "package" || sym.Kind == "imports" || sym.Kind == "heading" {
				continue
			}
			sig := strings.TrimSpace(sym.Signature)
			if sig == "" {
				sig = sym.Kind + " " + sym.Name
			}
			sigs = append(sigs, truncateRunes(sig, 100))
			if len(sigs) >= 8 {
				break
			}
		}
		if len(sigs) == 0 {
			continue
		}
		entry := repoMapFileSymbols{Path: rel, Symbols: sigs}
		if raw, mErr := json.Marshal(entry); mErr == nil {
			if len(raw)+4 > budget {
				summary.Truncated = true
				break
			}
			budget -= len(raw) + 4
		}
		summary.KeySymbols = append(summary.KeySymbols, entry)
	}

	// For doc-heavy or low-symbol repositories, add shallow Markdown H1/H2 heading outlines within the shared 16 KiB budget.
	isDocHeavy := len(files) > 0 && (mdCount*2 > len(files) || len(summary.KeySymbols) < 4)
	if isDocHeavy && len(shallowDocs) > 0 && budget > 128 {
		sort.Slice(shallowDocs, func(i, j int) bool {
			pi := docOutlinePriority(shallowDocs[i])
			pj := docOutlinePriority(shallowDocs[j])
			if pi != pj {
				return pi < pj
			}
			di := strings.Count(shallowDocs[i], "/")
			dj := strings.Count(shallowDocs[j], "/")
			if di != dj {
				return di < dj
			}
			return shallowDocs[i] < shallowDocs[j]
		})
		for _, rel := range shallowDocs {
			if ctx != nil && ctx.Err() != nil {
				summary.Truncated = true
				break
			}
			if len(summary.DocSections) >= maxRepoMapDocFiles || budget <= 128 {
				break
			}
			out, _, oErr := readOutlineDataFromRoot(root, wsRoot, rel)
			if oErr != nil || len(out.Symbols) == 0 {
				continue
			}
			var headings []string
			for _, sym := range out.Symbols {
				if sym.Kind != "heading" {
					continue
				}
				sig := strings.TrimSpace(sym.Signature)
				if !strings.HasPrefix(sig, "# ") && !strings.HasPrefix(sig, "## ") {
					continue
				}
				headings = append(headings, truncateRunes(sig, 100))
				if len(headings) >= 8 {
					break
				}
			}
			if len(headings) == 0 {
				continue
			}
			entry := repoMapFileSymbols{Path: rel, Symbols: headings}
			if raw, mErr := json.Marshal(entry); mErr == nil {
				if len(raw)+4 > budget {
					summary.Truncated = true
					break
				}
				budget -= len(raw) + 4
			}
			summary.DocSections = append(summary.DocSections, entry)
		}
	}

	return summary, summary.Truncated
}

func docOutlinePriority(rel string) int {
	switch strings.ToUpper(path.Base(rel)) {
	case "AGENTS.MD", "GEMINI.MD":
		return 0
	case "README.MD", "GOVERNANCE.MD", "INDEX.MD":
		return 1
	default:
		return 2
	}
}

func capCountMap(counts map[string]int, limit int) (map[string]int, bool) {
	if limit <= 0 || len(counts) <= limit {
		return counts, false
	}
	type kv struct {
		key   string
		count int
	}
	items := make([]kv, 0, len(counts))
	for k, c := range counts {
		items = append(items, kv{key: k, count: c})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].count != items[j].count {
			return items[i].count > items[j].count
		}
		return items[i].key < items[j].key
	})
	out := make(map[string]int, limit)
	for i := 0; i < limit; i++ {
		out[items[i].key] = items[i].count
	}
	return out, true
}

func isRepoEntrypoint(rel string) bool {
	base := path.Base(rel)
	switch base {
	case "go.mod", "justfile", "Justfile", "Makefile", "package.json", "pyproject.toml",
		"Cargo.toml", "MODULE.bazel", "WORKSPACE.bazel", "WORKSPACE", "BUILD.bazel",
		"AGENTS.md", "GEMINI.md", "README.md", "GOVERNANCE.md", "INDEX.md", "index.md", "routing.json":
		return strings.Count(rel, "/") <= 1
	}
	if strings.HasPrefix(rel, "cmd/") && base == "main.go" {
		return true
	}
	if rel == "src/App.tsx" || rel == "web/src/App.tsx" || rel == "main.py" || rel == "src/main.rs" {
		return true
	}
	return false
}

func isRepoMapSourceExt(ext string) bool {
	switch ext {
	case ".go", ".py", ".ts", ".tsx", ".js", ".jsx", ".rs", ".cpp", ".cc", ".h", ".hpp":
		return true
	default:
		return false
	}
}

func isLikelyTestFile(rel string) bool {
	base := strings.ToLower(path.Base(rel))
	return strings.HasSuffix(base, "_test.go") ||
		strings.Contains(base, ".test.") ||
		strings.Contains(base, ".spec.") ||
		strings.HasPrefix(base, "test_")
}
