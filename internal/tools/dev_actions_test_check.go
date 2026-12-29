package tools

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func fileExistsInWS(wsRoot, rel string) bool {
	_, err := os.Lstat(filepath.Join(wsRoot, rel))
	return err == nil
}

func autoDetectTestRunner(wsRoot string) string {
	switch {
	case fileExistsInWS(wsRoot, "MODULE.bazel") || fileExistsInWS(wsRoot, "WORKSPACE.bazel") || fileExistsInWS(wsRoot, "WORKSPACE"):
		return "bazel"
	case fileExistsInWS(wsRoot, "go.mod"):
		return "go"
	case fileExistsInWS(wsRoot, "Cargo.toml"):
		return "cargo"
	case fileExistsInWS(wsRoot, "pyproject.toml") || fileExistsInWS(wsRoot, "pytest.ini"):
		return "pytest"
	case fileExistsInWS(wsRoot, "package.json"):
		if fileExistsInWS(wsRoot, "jest.config.js") || fileExistsInWS(wsRoot, "jest.config.ts") || fileExistsInWS(wsRoot, "jest.config.cjs") {
			return "jest"
		}
		if fileExistsInWS(wsRoot, ".mocharc.json") || fileExistsInWS(wsRoot, ".mocharc.js") || fileExistsInWS(wsRoot, ".mocharc.yml") {
			return "mocha"
		}
		return "vitest"
	case fileExistsInWS(wsRoot, "CMakeLists.txt"):
		return "ctest"
	case fileExistsInWS(wsRoot, "gradlew"):
		return "gradle"
	case fileExistsInWS(wsRoot, "mvnw"):
		return "maven"
	case fileExistsInWS(wsRoot, "pubspec.yaml"):
		if isFlutterProject(wsRoot) {
			return "flutter"
		}
		return "dart"
	case hasXcodeProject(wsRoot):
		return "xcodebuild"
	case fileExistsInWS(wsRoot, "Package.swift"):
		return "swift"
	case hasDotnetProject(wsRoot):
		return "dotnet"
	case hasMSBuildProject(wsRoot):
		return "msbuild"
	case fileExistsInWS(wsRoot, "build.zig"):
		return "zig"
	case fileExistsInWS(wsRoot, "mix.exs"):
		return "mix"
	default:
		return ""
	}
}

func validateSemanticTargets(targets []string) error {
	for _, t := range targets {
		if strings.ContainsAny(t, "\x00\r\n") {
			return fmt.Errorf("target %q contains control characters", t)
		}
		if strings.HasPrefix(t, "-") {
			return fmt.Errorf("target %q must not start with '-' (flags are not allowed in semantic targets)", t)
		}
	}
	return nil
}

func buildTestArgv(wsRoot, runner string, targets []string, filter string, race, verbose, failFast bool) ([]string, error) {
	if strings.ContainsAny(filter, "\x00\r\n") {
		return nil, fmt.Errorf("filter contains control characters")
	}
	if err := validateSemanticTargets(targets); err != nil {
		return nil, err
	}
	if runner == "cargo" && strings.HasPrefix(filter, "-") {
		return nil, fmt.Errorf("cargo filter %q must not start with '-'", filter)
	}
	switch runner {
	case "go":
		argv := []string{"go", "test"}
		if race {
			argv = append(argv, "-race")
		}
		if verbose {
			argv = append(argv, "-v")
		}
		if failFast {
			argv = append(argv, "-failfast")
		}
		if filter != "" {
			argv = append(argv, "-run", filter)
		}
		if len(targets) == 0 {
			targets = []string{"./..."}
		}
		return append(argv, targets...), nil
	case "pytest":
		argv := []string{"pytest"}
		if verbose {
			argv = append(argv, "-v")
		}
		if failFast {
			argv = append(argv, "-x")
		}
		if filter != "" {
			argv = append(argv, "-k", filter)
		}
		return append(argv, targets...), nil
	case "vitest":
		argv := []string{"vitest", "run"}
		if failFast {
			argv = append(argv, "--bail=1")
		}
		if filter != "" {
			argv = append(argv, "-t", filter)
		}
		return append(argv, targets...), nil
	case "jest":
		argv := []string{"jest"}
		if verbose {
			argv = append(argv, "--verbose")
		}
		if failFast {
			argv = append(argv, "--bail")
		}
		if filter != "" {
			argv = append(argv, "-t", filter)
		}
		return append(argv, targets...), nil
	case "mocha":
		argv := []string{"mocha"}
		if failFast {
			argv = append(argv, "--bail")
		}
		if filter != "" {
			argv = append(argv, "--grep", filter)
		}
		return append(argv, targets...), nil
	case "pnpm", "npm", "yarn", "bun":
		argv := []string{runner, "test"}
		if len(targets) > 0 || filter != "" {
			argv = append(argv, "--")
			argv = append(argv, targets...)
			if filter != "" {
				argv = append(argv, filter)
			}
		}
		return argv, nil
	case "turbo":
		argv := []string{"turbo", "run", "test"}
		return append(argv, targets...), nil
	case "cargo":
		argv := []string{"cargo", "test"}
		if len(targets) > 0 {
			argv = append(argv, targets...)
		}
		if filter != "" {
			argv = append(argv, filter)
		}
		return argv, nil
	case "ctest":
		argv := []string{"ctest", "--output-on-failure"}
		if verbose {
			argv = append(argv, "-V")
		}
		if failFast {
			argv = append(argv, "--stop-on-failure")
		}
		if filter != "" {
			argv = append(argv, "-R", filter)
		}
		return append(argv, targets...), nil
	case "bazel", "bazelisk":
		argv := []string{runner, "test"}
		if filter != "" {
			argv = append(argv, "--test_filter="+filter)
		}
		if len(targets) == 0 {
			targets = []string{"//..."}
		}
		return append(argv, targets...), nil
	case "dotnet":
		argv := []string{"dotnet", "test"}
		if filter != "" {
			argv = append(argv, "--filter", filter)
		}
		return append(argv, targets...), nil
	case "gradle":
		bin := "gradle"
		if fileExistsInWS(wsRoot, "gradlew") {
			bin = "./gradlew"
		}
		argv := []string{bin, "test"}
		if filter != "" {
			argv = append(argv, "--tests", filter)
		}
		return argv, nil
	case "maven":
		bin := "mvn"
		if fileExistsInWS(wsRoot, "mvnw") {
			bin = "./mvnw"
		}
		argv := []string{bin, "test"}
		if filter != "" {
			argv = append(argv, "-Dtest="+filter)
		}
		return argv, nil
	case "rspec":
		argv := []string{"rspec"}
		if failFast {
			argv = append(argv, "--fail-fast")
		}
		if filter != "" {
			argv = append(argv, "-e", filter)
		}
		return append(argv, targets...), nil
	case "phpunit":
		argv := []string{"phpunit"}
		if filter != "" {
			argv = append(argv, "--filter", filter)
		}
		return append(argv, targets...), nil
	case "dart", "flutter":
		argv := []string{runner, "test"}
		if filter != "" {
			argv = append(argv, "--name", filter)
		}
		return append(argv, targets...), nil
	case "swift":
		argv := []string{"swift", "test"}
		if filter != "" {
			argv = append(argv, "--filter", filter)
		}
		return argv, nil
	case "zig":
		return append([]string{"zig", "build", "test"}, targets...), nil
	case "mix":
		return append([]string{"mix", "test"}, targets...), nil
	default:
		return nil, fmt.Errorf("unsupported test runner %q", runner)
	}
}

func buildCheckCommands(wsRoot string, checks, targets []string) ([][]string, error) {
	if err := validateSemanticTargets(targets); err != nil {
		return nil, err
	}
	want := make(map[string]bool, len(checks))
	for _, c := range checks {
		norm := strings.ToLower(strings.TrimSpace(c))
		switch norm {
		case "all", "fmt_check", "lint", "typecheck", "vet", "security":
			want[norm] = true
		default:
			return nil, fmt.Errorf("unsupported check category %q", c)
		}
	}
	isAll := want["all"]
	var cmds [][]string
	if fileExistsInWS(wsRoot, "go.mod") {
		pkgs := targets
		if len(pkgs) == 0 {
			pkgs = []string{"./..."}
		}
		if isAll || want["fmt_check"] {
			cmds = append(cmds, []string{"gofmt", "-l", "."})
		}
		if isAll || want["vet"] {
			cmds = append(cmds, append([]string{"go", "vet"}, pkgs...))
		}
		if isAll || want["lint"] {
			cmds = append(cmds, append([]string{"golangci-lint", "run"}, pkgs...))
		}
		if want["security"] {
			cmds = append(cmds, append([]string{"govulncheck"}, pkgs...))
		}
	}
	if fileExistsInWS(wsRoot, "pubspec.yaml") {
		if isAll || want["lint"] || want["typecheck"] {
			analyzer := "dart"
			if isFlutterProject(wsRoot) {
				analyzer = "flutter"
			}
			cmds = append(cmds, append([]string{analyzer, "analyze"}, targets...))
		}
	}
	if fileExistsInWS(wsRoot, "pyproject.toml") {
		paths := targets
		if len(paths) == 0 {
			paths = []string{"."}
		}
		if isAll || want["lint"] {
			cmds = append(cmds, append([]string{"ruff", "check"}, paths...))
		}
		if isAll || want["fmt_check"] {
			cmds = append(cmds, append([]string{"ruff", "format", "--check"}, paths...))
		}
		if isAll || want["typecheck"] {
			cmds = append(cmds, append([]string{"mypy"}, paths...))
		}
	}
	if fileExistsInWS(wsRoot, "package.json") {
		if isAll || want["typecheck"] {
			cmds = append(cmds, []string{"tsc", "--noEmit"})
		}
		if isAll || want["lint"] {
			cmds = append(cmds, []string{"eslint", "."})
		}
		if want["fmt_check"] {
			cmds = append(cmds, []string{"prettier", "--check", "."})
		}
	}
	if fileExistsInWS(wsRoot, "Cargo.toml") {
		if isAll || want["fmt_check"] {
			cmds = append(cmds, []string{"rustfmt", "--check"})
		}
		if isAll || want["lint"] {
			cmds = append(cmds, []string{"cargo", "clippy", "--all-targets"})
		}
	}
	if len(cmds) == 0 {
		return nil, fmt.Errorf("no default static checks matched workspace manifests; specify 'tool' explicitly")
	}
	return cmds, nil
}
