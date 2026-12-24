package tools

import (
	"fmt"
	"path/filepath"
	"strings"
)

// validateExplicitAllowedCommand enforces user-configured agent.json allowed_commands
// uniformly across all semantic tools, including skipCategoryCheck paths (run_custom,
// package_publish) and repository wrapper scripts (./gradlew, ./mvnw).
func validateExplicitAllowedCommand(argv []string, allowed []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("argv must not be empty")
	}
	bin := strings.TrimSpace(argv[0])
	if bin == "" || bin != argv[0] {
		return fmt.Errorf("argv[0] must be a non-empty binary name without leading/trailing whitespace")
	}
	for _, a := range argv {
		if strings.ContainsRune(a, '\x00') {
			return fmt.Errorf("command argument contains null byte")
		}
	}
	if strings.HasPrefix(bin, "./") || strings.HasPrefix(bin, `.\`) {
		base := strings.TrimPrefix(strings.TrimPrefix(bin, "./"), `.\`)
		if base == "" || strings.ContainsAny(base, `/\`) {
			return fmt.Errorf("command %q is not in allowed_commands allowlist", bin)
		}
		normBase := strings.ToLower(strings.TrimSuffix(base, filepath.Ext(base)))
		for _, entry := range allowed {
			e := strings.TrimSpace(entry)
			if e == "" {
				continue
			}
			if strings.EqualFold(bin, e) || strings.EqualFold(base, e) || strings.EqualFold(normBase, e) {
				return nil
			}
		}
		return fmt.Errorf("command %q is not in allowed_commands allowlist", bin)
	}
	return ValidateCommandArgv(argv, allowed)
}
