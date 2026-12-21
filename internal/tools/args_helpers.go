package tools

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"path"
	"strings"
	"unicode/utf8"
)

func parseArgv(raw any) ([]string, error) {
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return nil, errors.New("argv must be a non-empty string array")
	}
	out := make([]string, 0, len(items))
	for i, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("argv[%d] must be a string", i)
		}
		out = append(out, s)
	}
	return out, nil
}

func matchGlobPath(pattern, relSlash string) (bool, error) {
	norm := strings.ReplaceAll(strings.TrimSpace(pattern), `\`, "/")
	if norm == "" {
		return true, nil
	}
	if !strings.Contains(norm, "/") {
		return path.Match(norm, path.Base(relSlash))
	}
	patSegs := splitNonEmptySlash(norm)
	pathSegs := splitNonEmptySlash(strings.TrimPrefix(relSlash, "./"))
	return matchGlobSegments(patSegs, pathSegs)
}

func splitNonEmptySlash(s string) []string {
	raw := strings.Split(s, "/")
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg != "" && seg != "." {
			out = append(out, seg)
		}
	}
	return out
}

func matchGlobSegments(patSegs, pathSegs []string) (bool, error) {
	// Collapse adjacent "**" segments so patterns like "**/**/**/**" cannot explode combinatorially.
	collapsed := make([]string, 0, len(patSegs))
	for _, seg := range patSegs {
		if seg == "**" {
			if len(collapsed) > 0 && collapsed[len(collapsed)-1] == "**" {
				continue
			}
		} else {
			if _, err := path.Match(seg, "probe"); err != nil {
				return false, err
			}
		}
		collapsed = append(collapsed, seg)
	}
	if len(collapsed) > 64 {
		return false, errors.New("glob pattern exceeds maximum path segments (64)")
	}

	m := len(collapsed)
	n := len(pathSegs)
	dp := make([]bool, n+1)
	dp[0] = true
	for i := 0; i < m; i++ {
		next := make([]bool, n+1)
		pat := collapsed[i]
		if pat == "**" {
			matched := false
			for j := 0; j <= n; j++ {
				if dp[j] {
					matched = true
				}
				next[j] = matched
			}
		} else {
			for j := 0; j < n; j++ {
				if dp[j] {
					ok, err := path.Match(pat, pathSegs[j])
					if err != nil {
						return false, err
					}
					if ok {
						next[j+1] = true
					}
				}
			}
		}
		dp = next
	}
	return dp[n], nil
}

func truncateStringBytesUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	return string(trimIncompleteTrailingUTF8([]byte(s[:maxBytes])))
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxRunes]) + "..."
}

func requiredString(args map[string]any, key string) (string, error) {
	if args == nil {
		return "", fmt.Errorf("missing required parameter %q", key)
	}
	v, ok := args[key]
	if !ok {
		return "", fmt.Errorf("missing required parameter %q", key)
	}
	s, ok := v.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return "", fmt.Errorf("parameter %q must be a non-empty string", key)
	}
	return s, nil
}

func optionalString(args map[string]any, key, defVal string) string {
	if args == nil {
		return defVal
	}
	v, ok := args[key]
	if !ok || v == nil {
		return defVal
	}
	s, ok := v.(string)
	if !ok {
		return defVal
	}
	return s
}

func parseOptionalBool(args map[string]any, key string, defVal bool) (bool, error) {
	if args == nil {
		return defVal, nil
	}
	v, exists := args[key]
	if !exists || v == nil {
		return defVal, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("%s must be a boolean", key)
	}
	return b, nil
}

func optionalBool(args map[string]any, key string, defVal bool) bool {
	if args == nil {
		return defVal
	}
	v, ok := args[key]
	if !ok || v == nil {
		return defVal
	}
	b, ok := v.(bool)
	if !ok {
		return defVal
	}
	return b
}

func optionalInt(args map[string]any, key string, defVal int) int {
	if args == nil {
		return defVal
	}
	v, ok := args[key]
	if !ok || v == nil {
		return defVal
	}
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return defVal
		}
		const maxSafeInt = float64(math.MaxInt)
		if n < float64(math.MinInt) {
			return math.MinInt
		}
		if n >= maxSafeInt {
			return math.MaxInt
		}
		return int(n)
	default:
		return defVal
	}
}

func clampInt(val, low, high int) int {
	if val < low {
		return low
	}
	if val > high {
		return high
	}
	return val
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// WorkspaceConsoleURL returns the companion Web Console deep-link URL for wsID and tab.
func (e *Executor) WorkspaceConsoleURL(wsID, tab string) string {
	if e == nil {
		return ""
	}
	base := strings.TrimRight(strings.TrimSpace(e.cfg.ConsoleBaseURL), "/")
	if base == "" || strings.TrimSpace(wsID) == "" {
		return ""
	}
	if tab == "" {
		tab = "diff"
	}
	return base + "/workspaces?ws=" + url.QueryEscape(wsID) + "&tab=" + url.QueryEscape(tab)
}

func jsonResult(v any) CallResult {
	b, _ := json.MarshalIndent(v, "", "  ")
	return CallResult{
		Text:    string(b),
		IsError: false,
	}
}
