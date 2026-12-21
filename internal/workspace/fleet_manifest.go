package workspace

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// MaxFleetManifestBytes caps manifest input parsed by ParseFleetManifest (256 KiB).
const MaxFleetManifestBytes = 256 * 1024

// FleetManifestOptions controls filtering when importing repositories from a generic manifest.
type FleetManifestOptions struct {
	DefaultOwner    string
	IncludeArchived bool
	IncludePlanned  bool
}

type manifestJSONEntry struct {
	Name       string   `json:"name"`
	Repo       string   `json:"repo"`
	URL        string   `json:"url"`
	RepoURL    string   `json:"repo_url"`
	Ref        string   `json:"ref"`
	Layer      string   `json:"layer"`
	Category   string   `json:"category"`
	Status     string   `json:"status"`
	Deprecated bool     `json:"deprecated"`
	Tags       []string `json:"tags"`
	Keywords   []string `json:"keywords"`
}

type rawManifestEntry struct {
	repo       FleetRepo
	deprecated bool
	keywords   []string
}

func isArchivedOrRetiredStatus(status string, deprecated bool) bool {
	if deprecated {
		return true
	}
	switch status {
	case "archived", "deprecated", "consolidated", "deleted":
		return true
	default:
		return false
	}
}

func isPlannedOrUnreadyStatus(status string) bool {
	switch status {
	case "planned", "reserved", "incubating":
		return true
	default:
		return false
	}
}

// ParseFleetManifest parses a JSON, YAML, or Markdown-fenced YAML repository registry
// manifest using Go stdlib only, returning normalized FleetRepo entries.
func ParseFleetManifest(data []byte, opts FleetManifestOptions) ([]FleetRepo, error) {
	if len(data) > MaxFleetManifestBytes {
		return nil, fmt.Errorf("%w: manifest exceeds %d bytes", ErrFleetInvalid, MaxFleetManifestBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: manifest is empty", ErrFleetInvalid)
	}

	var rawEntries []rawManifestEntry
	var err error
	if trimmed[0] == '{' || trimmed[0] == '[' {
		rawEntries, err = parseJSONFleetManifest(trimmed)
	} else {
		yamlText := extractYAMLBlockIfMarkdown(string(trimmed))
		rawEntries, err = parseYAMLFleetManifest(yamlText)
	}
	if err != nil {
		return nil, err
	}
	if len(rawEntries) == 0 {
		return nil, fmt.Errorf("%w: manifest contained no repository entries", ErrFleetInvalid)
	}

	seen := make(map[string]bool, len(rawEntries))
	out := make([]FleetRepo, 0, len(rawEntries))
	for _, entry := range rawEntries {
		item := entry.repo
		status := strings.ToLower(strings.TrimSpace(item.Status))
		if isArchivedOrRetiredStatus(status, entry.deprecated) && !opts.IncludeArchived {
			continue
		}
		if isPlannedOrUnreadyStatus(status) && !opts.IncludePlanned {
			continue
		}
		if len(item.Tags) == 0 && len(entry.keywords) > 0 {
			item.Tags = entry.keywords
		}
		norm, nErr := NormalizeFleetRepo(opts.DefaultOwner, item)
		if nErr != nil {
			return nil, nErr
		}
		key := strings.ToLower(norm.RepoURL)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, norm)
		if len(out) > MaxReposPerFleet {
			return nil, fmt.Errorf("%w: manifest exceeds maximum %d repositories", ErrFleetInvalid, MaxReposPerFleet)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: manifest had no active repositories after lifecycle filtering", ErrFleetInvalid)
	}
	return out, nil
}

func parseJSONFleetManifest(trimmed []byte) ([]rawManifestEntry, error) {
	var rawList []manifestJSONEntry
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &rawList); err != nil {
			return nil, fmt.Errorf("%w: decode JSON manifest array: %w", ErrFleetInvalid, err)
		}
	} else {
		var obj struct {
			Repos []manifestJSONEntry `json:"repos"`
		}
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return nil, fmt.Errorf("%w: decode JSON manifest object: %w", ErrFleetInvalid, err)
		}
		rawList = obj.Repos
	}
	out := make([]rawManifestEntry, 0, len(rawList))
	for _, e := range rawList {
		repo := strings.TrimSpace(e.Repo)
		if repo == "" {
			repo = strings.TrimSpace(e.Name)
		}
		repoURL := strings.TrimSpace(e.RepoURL)
		if repoURL == "" {
			repoURL = strings.TrimSpace(e.URL)
		}
		out = append(out, rawManifestEntry{
			repo: FleetRepo{
				Repo:     repo,
				RepoURL:  repoURL,
				Ref:      e.Ref,
				Layer:    e.Layer,
				Category: e.Category,
				Status:   e.Status,
				Tags:     e.Tags,
			},
			deprecated: e.Deprecated,
			keywords:   e.Keywords,
		})
	}
	return out, nil
}

func isYAMLFenceOpener(trim string) bool {
	if !strings.HasPrefix(trim, "```") {
		return false
	}
	info := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trim, "```")))
	fields := strings.Fields(info)
	if len(fields) == 0 {
		return false
	}
	return fields[0] == "yaml" || fields[0] == "yml"
}

func hasTopLevelReposKey(block string) bool {
	for _, rawLine := range strings.Split(block, "\n") {
		trim := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if isReposHeaderLine(trim) {
			return true
		}
	}
	return false
}

func isReposHeaderLine(trim string) bool {
	if !strings.HasPrefix(trim, "repos:") {
		return false
	}
	rest := strings.TrimPrefix(trim, "repos:")
	if rest == "" {
		return true
	}
	return (rest[0] == ' ' || rest[0] == '\t') && (strings.TrimSpace(rest) == "" || strings.HasPrefix(strings.TrimSpace(rest), "#"))
}

func extractYAMLBlockIfMarkdown(text string) string {
	lines := strings.Split(text, "\n")
	inFence := false
	var buf []string
	var best string
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if !inFence {
			if isYAMLFenceOpener(trim) {
				inFence = true
				buf = buf[:0]
			}
			continue
		}
		if strings.HasPrefix(trim, "```") {
			candidate := strings.Join(buf, "\n")
			if hasTopLevelReposKey(candidate) {
				return candidate
			}
			if best == "" {
				best = candidate
			}
			inFence = false
			continue
		}
		buf = append(buf, line)
	}
	if best != "" {
		return best
	}
	return text
}

func parseYAMLFleetManifest(text string) ([]rawManifestEntry, error) {
	lines := strings.Split(text, "\n")
	inRepos := false
	reposIndent := -1
	listIndent := -1
	itemKeyIndent := -1
	var out []rawManifestEntry
	var cur *rawManifestEntry
	flush := func() {
		if cur != nil && (strings.TrimSpace(cur.repo.Repo) != "" || strings.TrimSpace(cur.repo.RepoURL) != "") {
			out = append(out, *cur)
		}
		cur = nil
		itemKeyIndent = -1
	}

	for _, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := leadingSpaces(line)
		if !inRepos {
			if isReposHeaderLine(trimmed) {
				inRepos = true
				reposIndent = indent
			}
			continue
		}
		if indent <= reposIndent && !isYAMLListItem(trimmed) {
			break
		}
		if isYAMLListItem(trimmed) {
			// Only treat list items matching the repo list's own indent as new repos.
			if listIndent >= 0 && indent != listIndent {
				continue
			}
			flush()
			listIndent = indent
			cur = &rawManifestEntry{}
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			if k, v, ok := splitYAMLKV(rest); ok {
				applyManifestKV(cur, k, v)
				itemKeyIndent = indent + 2
			} else if rest != "" {
				cur.repo.Repo = unquoteYAML(rest)
			}
			continue
		}
		if cur != nil && listIndent >= 0 && indent > listIndent {
			if itemKeyIndent < 0 {
				itemKeyIndent = indent
			}
			// Ignore nested map children (e.g., meta:\n  name: child) so they cannot clobber repo fields.
			if indent != itemKeyIndent {
				continue
			}
			if k, v, ok := splitYAMLKV(trimmed); ok {
				applyManifestKV(cur, k, v)
			}
		}
	}
	flush()
	return out, nil
}

func isYAMLListItem(trimmed string) bool {
	return trimmed == "-" || strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "-\t")
}

func leadingSpaces(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ':
			n++
		case '\t':
			n += 2
		default:
			return n
		}
	}
	return n
}

func splitYAMLKV(s string) (key, val string, ok bool) {
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", "", false
	}
	key = strings.ToLower(strings.TrimSpace(s[:idx]))
	val = strings.TrimSpace(s[idx+1:])
	return key, val, true
}

func stripYAMLComment(v string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		if escaped {
			escaped = false
			continue
		}
		if quote != 0 {
			if quote == '"' && c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '#' && (i == 0 || v[i-1] == ' ' || v[i-1] == '\t') {
			return strings.TrimSpace(v[:i])
		}
	}
	return strings.TrimSpace(v)
}

func unquoteYAML(v string) string {
	v = stripYAMLComment(strings.TrimSpace(v))
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		inner := v[1 : len(v)-1]
		inner = strings.ReplaceAll(inner, `\"`, `"`)
		inner = strings.ReplaceAll(inner, `\\`, `\`)
		return inner
	}
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return strings.ReplaceAll(v[1:len(v)-1], `''`, `'`)
	}
	return v
}

func parseYAMLInlineList(v string) []string {
	v = stripYAMLComment(strings.TrimSpace(v))
	if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
		inner := strings.TrimSpace(v[1 : len(v)-1])
		if inner == "" {
			return nil
		}
		var out []string
		var cur strings.Builder
		var quote byte
		escaped := false
		flush := func() {
			if clean := unquoteYAML(cur.String()); clean != "" {
				out = append(out, clean)
			}
			cur.Reset()
		}
		for i := 0; i < len(inner); i++ {
			c := inner[i]
			if escaped {
				cur.WriteByte(c)
				escaped = false
				continue
			}
			if quote != 0 {
				cur.WriteByte(c)
				if quote == '"' && c == '\\' {
					escaped = true
				} else if c == quote {
					quote = 0
				}
				continue
			}
			if c == '"' || c == '\'' {
				quote = c
				cur.WriteByte(c)
				continue
			}
			if c == ',' {
				flush()
				continue
			}
			cur.WriteByte(c)
		}
		flush()
		return out
	}
	if clean := unquoteYAML(v); clean != "" {
		return []string{clean}
	}
	return nil
}

func applyManifestKV(item *rawManifestEntry, key, val string) {
	switch key {
	case "name", "repo":
		if item.repo.Repo == "" || key == "repo" {
			item.repo.Repo = unquoteYAML(val)
		}
	case "url", "repo_url":
		item.repo.RepoURL = unquoteYAML(val)
	case "ref", "branch":
		item.repo.Ref = unquoteYAML(val)
	case "layer":
		item.repo.Layer = unquoteYAML(val)
	case "category":
		item.repo.Category = unquoteYAML(val)
	case "status":
		item.repo.Status = unquoteYAML(val)
	case "deprecated":
		if strings.EqualFold(unquoteYAML(val), "true") {
			item.deprecated = true
		}
	case "tags":
		item.repo.Tags = parseYAMLInlineList(val)
	case "keywords":
		item.keywords = parseYAMLInlineList(val)
	}
}
