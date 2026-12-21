package agent

import (
	"fmt"
	"path"
	"strings"
)

// PermissionEffect is the action outcome of an ordered permission rule.
type PermissionEffect string

const (
	EffectAllow PermissionEffect = "allow"
	EffectAsk   PermissionEffect = "ask"
	EffectDeny  PermissionEffect = "deny"
)

// PermissionRule mirrors OpenCode-style ordered rules: rules are evaluated in order
// and the last matching rule wins (broad catch-alls first, specific overrides last).
// Rules can only tighten or gate local execution; they can never escalate past MaxMode.
type PermissionRule struct {
	Action   string           `json:"action"`   // e.g. "*", "read", "edit", "build", "test", "check", "deps", "run_command", "external_directory", "ext_playwright_*"
	Resource string           `json:"resource"` // glob pattern over path, argv string, or origin
	Effect   PermissionEffect `json:"effect"`   // "allow" | "ask" | "deny"
}

// ValidatePermissionRules ensures all configured rules use valid effects and non-empty actions.
func ValidatePermissionRules(rules []PermissionRule) error {
	for i, r := range rules {
		if strings.TrimSpace(r.Action) == "" {
			return fmt.Errorf("agent: permissions[%d].action is required", i)
		}
		if strings.TrimSpace(r.Resource) == "" {
			return fmt.Errorf("agent: permissions[%d].resource is required", i)
		}
		switch r.Effect {
		case EffectAllow, EffectAsk, EffectDeny:
		default:
			return fmt.Errorf("agent: permissions[%d].effect %q must be allow, ask, or deny", i, r.Effect)
		}
	}
	return nil
}

// EvaluatePermissions evaluates ordered rules against (action, resource) and returns the
// winning effect (last match wins). When no rule matches, defaultEffect is returned.
func EvaluatePermissions(rules []PermissionRule, action, resource string, defaultEffect PermissionEffect) (PermissionEffect, *PermissionRule) {
	act := strings.ToLower(strings.TrimSpace(action))
	res := strings.TrimSpace(resource)
	effect := defaultEffect
	var matched *PermissionRule
	for i := range rules {
		r := &rules[i]
		if !wildcardMatch(strings.ToLower(strings.TrimSpace(r.Action)), act) {
			continue
		}
		if !wildcardMatch(strings.TrimSpace(r.Resource), res) {
			continue
		}
		effect = r.Effect
		matched = r
	}
	return effect, matched
}

// wildcardMatch supports '*' (any sequence including '/') and '?' (single byte/rune),
// falling back to case-insensitive matching on Windows-like or normalized resource strings.
func wildcardMatch(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	// Fast path via path.Match when pattern has no '**' or slash-spanning '*'.
	if !strings.Contains(pattern, "*") {
		return strings.EqualFold(pattern, value)
	}
	return matchStar(strings.ToLower(pattern), strings.ToLower(value))
}

func matchStar(p, s string) bool {
	pi, si := 0, 0
	starIdx := -1
	matchIdx := 0
	for si < len(s) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// ExtractPermissionResource extracts a stable matching string from tool arguments
// for rule evaluation (joined argv for command calls, path for file calls, or URL/selector).
func ExtractPermissionResource(tool string, args map[string]any) string {
	if rawArgv, ok := args["argv"]; ok {
		if slice, ok := rawArgv.([]any); ok {
			parts := make([]string, 0, len(slice))
			for _, item := range slice {
				if s, ok := item.(string); ok {
					parts = append(parts, s)
				}
			}
			if len(parts) > 0 {
				return strings.Join(parts, " ")
			}
		} else if slice, ok := rawArgv.([]string); ok && len(slice) > 0 {
			return strings.Join(slice, " ")
		}
	}
	for _, key := range []string{"url", "path", "repo_url", "target_id"} {
		if v, ok := args[key].(string); ok && strings.TrimSpace(v) != "" {
			if key == "path" {
				return path.Clean(strings.ReplaceAll(strings.TrimSpace(v), `\`, "/"))
			}
			return strings.TrimSpace(v)
		}
	}
	return tool
}
