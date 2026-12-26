package agent

import (
	"fmt"
	"path"
	"strings"
)

// PermissionEffect is the action outcome of an ordered permission rule.
type PermissionEffect string

// Permission rule evaluation outcomes.
const (
	EffectAllow PermissionEffect = "allow"
	EffectAsk   PermissionEffect = "ask"
	EffectDeny  PermissionEffect = "deny"
)

// PermissionRule mirrors OpenCode-style ordered rules: rules are evaluated in order
// and the last matching rule wins (broad catch-alls first, specific overrides last).
// Rules can only tighten or gate local execution; they can never escalate past MaxMode.
type PermissionRule struct {
	Action   string           `json:"action"`   // e.g. "*", "read_file", "edit_file", "run_command", "ext_playwright_*"
	Resource string           `json:"resource"` // glob pattern over path, argv string, or URL
	Effect   PermissionEffect `json:"effect"`   // "allow" | "ask" | "deny"
}

// ValidatePermissionRules ensures all configured rules use valid effects and non-empty fields.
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

func effectSeverity(e PermissionEffect) int {
	switch e {
	case EffectDeny:
		return 3
	case EffectAsk:
		return 2
	case EffectAllow:
		return 1
	default:
		return 3 // fail-closed
	}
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

// EvaluateToolPermissions evaluates ordered rules across ALL candidate resources extracted
// from tool args (including batch_edits[*].path, rename_to, and files[*].path) and returns
// the strictest outcome (deny > ask > allow) so batch payloads cannot bypass path rules.
func EvaluateToolPermissions(rules []PermissionRule, tool string, args map[string]any, defaultEffect PermissionEffect) (PermissionEffect, *PermissionRule) {
	resources := ExtractPermissionResources(tool, args)
	worst := defaultEffect
	var worstRule *PermissionRule
	first := true
	for _, res := range resources {
		eff, rule := EvaluatePermissions(rules, tool, res, defaultEffect)
		if first || effectSeverity(eff) > effectSeverity(worst) {
			worst = eff
			worstRule = rule
			first = false
		}
		if worst == EffectDeny {
			return worst, worstRule
		}
	}
	return worst, worstRule
}

// wildcardMatch supports '*' (any sequence including '/') and '?' (single Unicode rune),
// matching case-insensitively so rules behave consistently across Windows and POSIX.
func wildcardMatch(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	if !strings.ContainsAny(pattern, "*?") {
		return strings.EqualFold(pattern, value)
	}
	return matchStar([]rune(strings.ToLower(pattern)), []rune(strings.ToLower(value)))
}

func matchStar(p, s []rune) bool {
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

func cleanRulePath(raw string) string {
	return path.Clean(strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/"))
}

// ExtractPermissionResources returns every target resource referenced by a tool call
// (argv, path, rename_to, batch_edits[*], files[*], url, repo_url, target_id).
func ExtractPermissionResources(tool string, args map[string]any) []string {
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v != "" {
			out = append(out, v)
		}
	}
	if rawArgv, ok := args["argv"]; ok {
		if slice, ok := rawArgv.([]any); ok {
			parts := make([]string, 0, len(slice))
			for _, item := range slice {
				if s, ok := item.(string); ok {
					parts = append(parts, s)
				}
			}
			if len(parts) > 0 {
				add(strings.Join(parts, " "))
			}
		} else if slice, ok := rawArgv.([]string); ok && len(slice) > 0 {
			add(strings.Join(slice, " "))
		}
	}
	for _, key := range []string{
		"url", "path", "compare_path", "rename_to", "asset_path", "repo_url", "target_id",
		"action", "cwd", "subdir", "workspace_id", "source_workspace_id", "workdir_id",
		"repo", "repo_alias", "base_ref", "head_ref", "branch", "onto",
		"fleet_id", "review_id", "lease_id",
		"runner", "recipe", "name", "tool", "category", "ecosystem",
		"registry_url", "package_filter", "version", "workflow", "tag", "tag_name",
	} {
		if v, ok := args[key].(string); ok && strings.TrimSpace(v) != "" {
			if key == "path" || key == "compare_path" || key == "rename_to" || key == "asset_path" || key == "cwd" || key == "subdir" {
				add(cleanRulePath(v))
			} else {
				add(v)
			}
		}
	}
	for _, listKey := range []string{"targets", "paths", "checks", "ro_mounts"} {
		switch items := args[listKey].(type) {
		case []any:
			for _, item := range items {
				switch v := item.(type) {
				case string:
					if strings.TrimSpace(v) != "" {
						if listKey == "paths" {
							add(cleanRulePath(v))
						} else {
							add(v)
						}
					}
				case map[string]any:
					if listKey != "checks" {
						continue
					}
					if toolName, ok := v["tool"].(string); ok && strings.TrimSpace(toolName) != "" {
						add(toolName)
					}
					for _, subKey := range []string{"targets", "paths"} {
						switch sub := v[subKey].(type) {
						case []any:
							for _, si := range sub {
								if s, ok := si.(string); ok && strings.TrimSpace(s) != "" {
									if subKey == "paths" {
										add(cleanRulePath(s))
									} else {
										add(s)
									}
								}
							}
						case []string:
							for _, s := range sub {
								if strings.TrimSpace(s) != "" {
									if subKey == "paths" {
										add(cleanRulePath(s))
									} else {
										add(s)
									}
								}
							}
						}
					}
				}
			}
		case []string:
			for _, s := range items {
				if strings.TrimSpace(s) != "" {
					if listKey == "paths" {
						add(cleanRulePath(s))
					} else {
						add(s)
					}
				}
			}
		}
	}
	addEntryMap := func(m map[string]any) {
		if p, ok := m["path"].(string); ok && strings.TrimSpace(p) != "" {
			add(cleanRulePath(p))
		}
		if rt, ok := m["rename_to"].(string); ok && strings.TrimSpace(rt) != "" {
			add(cleanRulePath(rt))
		}
		for _, k := range []string{"repo", "repo_alias", "branch", "ref", "source_workspace_id"} {
			if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
				add(v)
			}
		}
	}
	for _, listKey := range []string{"batch_edits", "files", "worktrees"} {
		switch items := args[listKey].(type) {
		case []any:
			for _, item := range items {
				if m, ok := item.(map[string]any); ok {
					addEntryMap(m)
				}
			}
		case []map[string]any:
			for _, m := range items {
				addEntryMap(m)
			}
		}
	}
	if len(out) == 0 {
		return []string{tool}
	}
	return out
}

// ExtractPermissionResource returns the primary target resource for backwards compatibility.
func ExtractPermissionResource(tool string, args map[string]any) string {
	return ExtractPermissionResources(tool, args)[0]
}
