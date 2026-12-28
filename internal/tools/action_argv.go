package tools

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/dervgen/graft-common/workspace"
)

var (
	defaultActionSafeStringRe = regexp.MustCompile(`^[A-Za-z0-9._:/@-]{1,128}$`)

	disallowedBareShells = map[string]bool{
		"sh":             true,
		"sh.exe":         true,
		"bash":           true,
		"bash.exe":       true,
		"zsh":            true,
		"dash":           true,
		"fish":           true,
		"ksh":            true,
		"csh":            true,
		"tcsh":           true,
		"cmd":            true,
		"cmd.exe":        true,
		"powershell":     true,
		"powershell.exe": true,
		"pwsh":           true,
		"pwsh.exe":       true,
	}

	disallowedWindowsShimExts = []string{
		".cmd", ".bat", ".ps1", ".vbs", ".js", ".hta",
	}
)

// IsDisallowedBareShell reports whether cmd refers to a bare shell interpreter
// prohibited as a direct host extension entrypoint (RFC-0030 §1.4, §4.1).
func IsDisallowedBareShell(cmd string) bool {
	return disallowedBareShells[cleanBaseFilename(cmd)]
}

// IsDisallowedWindowsShimCommand reports whether cmd targets a Windows script shim
// extension (.cmd/.bat/.ps1/.vbs/.js/.hta) permanently rejected by RFC-0030 §1.4.
func IsDisallowedWindowsShimCommand(cmd string) bool {
	base := cleanBaseFilename(cmd)
	for _, ext := range disallowedWindowsShimExts {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

// ValidateActionCommandEntrypoint enforces zero bare-shell and Windows shim rejection
// for direct extension commands.
func ValidateActionCommandEntrypoint(cmd string) error {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return errors.New("entrypoint command must not be empty")
	}
	if strings.ContainsAny(trimmed, "\x00\r\n") {
		return errors.New("entrypoint command contains forbidden control characters")
	}
	if IsDisallowedBareShell(trimmed) {
		return fmt.Errorf("bare shell %q is prohibited as an action entrypoint", cleanBaseFilename(trimmed))
	}
	if IsDisallowedWindowsShimCommand(trimmed) {
		return fmt.Errorf("windows script shim %q is prohibited as a direct action command", cleanBaseFilename(trimmed))
	}
	return nil
}

func buildRepoScriptArgv(interpreter, cachedScriptPath string, paramArgs []string, appendDryRunFlag bool) ([]string, error) {
	interp := strings.ToLower(strings.TrimSpace(interpreter))
	var argv []string
	switch interp {
	case "":
		if IsDisallowedWindowsShimCommand(cachedScriptPath) {
			return nil, fmt.Errorf("windows script shim %q cannot be executed directly", cachedScriptPath)
		}
		argv = []string{cachedScriptPath}
	case "bash", "sh", "node":
		argv = []string{interp, "--", cachedScriptPath}
	case "python3":
		argv = []string{"python3", cachedScriptPath}
	case "pwsh":
		argv = []string{"pwsh", "-NoProfile", "-File", cachedScriptPath}
	default:
		return nil, fmt.Errorf("unsupported interpreter %q", interpreter)
	}
	argv = append(argv, paramArgs...)
	if appendDryRunFlag && !slices.Contains(argv, "--dry-run") {
		argv = append(argv, "--dry-run")
	}
	return argv, nil
}

func containsControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func reconcileActionDryRunParams(specs map[string]ActionParamSpec, params map[string]any, effectiveDryRun bool) (map[string]any, error) {
	var dryRunParamName string
	var dryRunSpec ActionParamSpec
	for name, spec := range specs {
		if strings.EqualFold(name, "dry_run") {
			dryRunParamName = name
			dryRunSpec = spec
			break
		}
	}
	if dryRunParamName == "" || !strings.EqualFold(strings.TrimSpace(dryRunSpec.Type), "bool") {
		return params, nil
	}

	if raw, exists := params[dryRunParamName]; exists && raw != nil {
		paramDryRun, ok := raw.(bool)
		if !ok {
			return nil, fmt.Errorf("parameter %q must be a boolean", dryRunParamName)
		}
		if paramDryRun != effectiveDryRun {
			return nil, fmt.Errorf("conflicting dry_run values: effective dry_run=%v disagrees with params.%s=%v", effectiveDryRun, dryRunParamName, paramDryRun)
		}
	}

	cloned := make(map[string]any, len(params)+1)
	for k, v := range params {
		cloned[k] = v
	}
	cloned[dryRunParamName] = effectiveDryRun
	return cloned, nil
}

func validateAndBuildActionArgv(order []string, specs map[string]ActionParamSpec, params map[string]any, suppressDefaultDryRun bool) ([]string, error) {
	for k := range params {
		if _, exists := specs[k]; !exists {
			return nil, fmt.Errorf("unknown action parameter %q", k)
		}
	}
	var out []string
	for _, name := range order {
		spec := specs[name]
		rawVal, provided := params[name]
		if !provided || rawVal == nil {
			if spec.Required {
				return nil, fmt.Errorf("missing required parameter %q", name)
			}
			// P1-6: When caller explicitly sets top-level dry_run=false, do not allow
			// a dry_run param's Default:true to silently re-append --dry-run.
			if suppressDefaultDryRun && strings.EqualFold(name, "dry_run") {
				continue
			}
			if spec.Default == nil {
				continue
			}
			rawVal = spec.Default
		}
		kind := strings.ToLower(strings.TrimSpace(spec.Type))
		switch kind {
		case "string":
			s, ok := rawVal.(string)
			if !ok {
				return nil, fmt.Errorf("parameter %q must be a string", name)
			}
			if containsControlChars(s) {
				return nil, fmt.Errorf("parameter %q contains forbidden control characters", name)
			}
			if strings.HasPrefix(s, "-") {
				return nil, fmt.Errorf("parameter %q must not start with '-' (got %q)", name, s)
			}
			if spec.Pattern != "" {
				re, err := regexp.Compile(spec.Pattern)
				if err != nil || !re.MatchString(s) {
					return nil, fmt.Errorf("parameter %q value %q does not match required pattern %q", name, s, spec.Pattern)
				}
			} else if !defaultActionSafeStringRe.MatchString(s) {
				return nil, fmt.Errorf("parameter %q value %q violates safe string pattern", name, s)
			}
			if spec.Flag != "" {
				out = append(out, spec.Flag, s)
			} else {
				out = append(out, s)
			}
		case "enum":
			s, ok := rawVal.(string)
			if !ok {
				return nil, fmt.Errorf("parameter %q must be a string enum", name)
			}
			if containsControlChars(s) {
				return nil, fmt.Errorf("parameter %q contains forbidden control characters", name)
			}
			if !slices.Contains(spec.Values, s) {
				return nil, fmt.Errorf("parameter %q value %q not in allowed values %v", name, s, spec.Values)
			}
			if spec.Flag != "" {
				out = append(out, spec.Flag, s)
			} else {
				out = append(out, s)
			}
		case "int":
			n, ok := parseActionInt(rawVal)
			if !ok {
				return nil, fmt.Errorf("parameter %q must be an integer", name)
			}
			if spec.Min != nil && n < *spec.Min {
				return nil, fmt.Errorf("parameter %q value %d is below min %d", name, n, *spec.Min)
			}
			if spec.Max != nil && n > *spec.Max {
				return nil, fmt.Errorf("parameter %q value %d exceeds max %d", name, n, *spec.Max)
			}
			valStr := strconv.Itoa(n)
			if spec.Flag != "" {
				out = append(out, spec.Flag, valStr)
			} else {
				out = append(out, valStr)
			}
		case "bool":
			b, ok := rawVal.(bool)
			if !ok {
				return nil, fmt.Errorf("parameter %q must be a boolean", name)
			}
			if b {
				if spec.FlagTrue != "" {
					out = append(out, spec.FlagTrue)
				} else if spec.Flag != "" {
					out = append(out, spec.Flag)
				}
			} else if spec.FlagFalse != "" {
				out = append(out, spec.FlagFalse)
			}
		case "relpath":
			s, ok := rawVal.(string)
			if !ok {
				return nil, fmt.Errorf("parameter %q must be a relative path string", name)
			}
			if containsControlChars(s) || strings.HasPrefix(s, "-") {
				return nil, fmt.Errorf("parameter %q contains invalid characters or leading '-'", name)
			}
			rel, err := workspace.ValidateRelPath(s, false)
			if err != nil || rel == "." || workspace.IsGitInternal(rel) || workspace.IsSensitivePath(rel) {
				return nil, fmt.Errorf("parameter %q path %q rejected (path traversal or sensitive path)", name, s)
			}
			if spec.Flag != "" {
				out = append(out, spec.Flag, rel)
			} else {
				out = append(out, rel)
			}
		default:
			return nil, fmt.Errorf("parameter %q has unsupported schema type %q", name, spec.Type)
		}
	}
	return out, nil
}

func parseActionInt(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Trunc(x) != x {
			return 0, false
		}
		return int(x), true
	case json.Number:
		n, err := x.Int64()
		return int(n), err == nil
	default:
		return 0, false
	}
}
