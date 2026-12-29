package tools

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/dervgen/graft-common/workspace"
)

func autoDetectFormatter(wsRoot string) string {
	switch {
	case fileExistsInWS(wsRoot, "go.mod"):
		return "gofmt"
	case fileExistsInWS(wsRoot, "pyproject.toml"):
		return "ruff"
	case fileExistsInWS(wsRoot, "Cargo.toml"):
		return "rustfmt"
	case fileExistsInWS(wsRoot, "package.json"):
		if fileExistsInWS(wsRoot, "biome.json") {
			return "biome"
		}
		return "prettier"
	case fileExistsInWS(wsRoot, ".clang-format"):
		return "clang-format"
	default:
		return ""
	}
}

func buildFormatArgv(tool string, paths []string, checkOnly bool) ([]string, error) {
	switch tool {
	case "gofmt":
		if checkOnly {
			return append([]string{"gofmt", "-l"}, paths...), nil
		}
		return append([]string{"gofmt", "-s", "-w"}, paths...), nil
	case "ruff":
		if checkOnly {
			return append([]string{"ruff", "format", "--check"}, paths...), nil
		}
		return append([]string{"ruff", "format"}, paths...), nil
	case "black":
		if checkOnly {
			return append([]string{"black", "--check"}, paths...), nil
		}
		return append([]string{"black"}, paths...), nil
	case "prettier":
		if checkOnly {
			return append([]string{"prettier", "--check"}, paths...), nil
		}
		return append([]string{"prettier", "--write"}, paths...), nil
	case "biome":
		if checkOnly {
			return append([]string{"biome", "format"}, paths...), nil
		}
		return append([]string{"biome", "format", "--write"}, paths...), nil
	case "rustfmt":
		if checkOnly {
			return append([]string{"rustfmt", "--check"}, paths...), nil
		}
		return append([]string{"rustfmt"}, paths...), nil
	case "clang-format":
		if checkOnly {
			return append([]string{"clang-format", "--dry-run", "--Werror"}, paths...), nil
		}
		return append([]string{"clang-format", "-i"}, paths...), nil
	case "ktlint":
		if checkOnly {
			return append([]string{"ktlint"}, paths...), nil
		}
		return append([]string{"ktlint", "-F"}, paths...), nil
	case "dotnet":
		if checkOnly {
			return []string{"dotnet", "format", "--verify-no-changes"}, nil
		}
		return []string{"dotnet", "format"}, nil
	default:
		return nil, fmt.Errorf("unsupported formatter %q", tool)
	}
}

func autoDetectBuildTool(wsRoot string) string {
	switch {
	case fileExistsInWS(wsRoot, "MODULE.bazel") || fileExistsInWS(wsRoot, "WORKSPACE.bazel") || fileExistsInWS(wsRoot, "WORKSPACE"):
		return "bazel"
	case fileExistsInWS(wsRoot, "go.mod"):
		return "go"
	case fileExistsInWS(wsRoot, "Cargo.toml"):
		return "cargo"
	case fileExistsInWS(wsRoot, "CMakeLists.txt"):
		return "cmake"
	case fileExistsInWS(wsRoot, "build.ninja"):
		return "ninja"
	case fileExistsInWS(wsRoot, "gradlew"):
		return "gradle"
	case fileExistsInWS(wsRoot, "mvnw"):
		return "maven"
	case fileExistsInWS(wsRoot, "src-tauri/tauri.conf.json"):
		return "tauri"
	case fileExistsInWS(wsRoot, "pubspec.yaml") && isFlutterProject(wsRoot):
		return "flutter"
	case hasXcodeProject(wsRoot):
		return "xcodebuild"
	case fileExistsInWS(wsRoot, "package.json"):
		return "tsc"
	case fileExistsInWS(wsRoot, "Package.swift"):
		return "swift"
	case hasDotnetProject(wsRoot):
		return "dotnet"
	case hasMSBuildProject(wsRoot):
		return "msbuild"
	case fileExistsInWS(wsRoot, "build.zig"):
		return "zig"
	default:
		return ""
	}
}

func buildProjectArgv(wsRoot, tool string, targets []string, profile string) ([]string, error) {
	if err := validateSemanticTargets(targets); err != nil {
		return nil, err
	}
	switch tool {
	case "go":
		if len(targets) == 0 {
			targets = []string{"./..."}
		}
		return append([]string{"go", "build"}, targets...), nil
	case "bazel", "bazelisk":
		argv := []string{tool, "build"}
		switch profile {
		case "release":
			argv = append(argv, "-c", "opt")
		case "debug":
			argv = append(argv, "-c", "dbg")
		}
		if len(targets) == 0 {
			targets = []string{"//..."}
		}
		return append(argv, targets...), nil
	case "cmake":
		dir := "build"
		if len(targets) > 0 {
			dir = targets[0]
		}
		argv := []string{"cmake", "--build", dir}
		switch profile {
		case "release":
			argv = append(argv, "--config", "Release")
		case "debug":
			argv = append(argv, "--config", "Debug")
		}
		return argv, nil
	case "ninja", "meson", "esbuild", "maturin", "nvcc":
		return append([]string{tool}, targets...), nil
	case "cargo":
		argv := []string{"cargo", "build"}
		if profile == "release" {
			argv = append(argv, "--release")
		}
		return append(argv, targets...), nil
	case "tsc":
		return append([]string{"tsc"}, targets...), nil
	case "vite":
		return append([]string{"vite", "build"}, targets...), nil
	case "pnpm", "npm", "yarn", "bun":
		argv := []string{tool, "run", "build"}
		if len(targets) > 0 {
			argv = append(argv, "--")
			argv = append(argv, targets...)
		}
		return argv, nil
	case "turbo":
		return append([]string{"turbo", "run", "build"}, targets...), nil
	case "dotnet":
		argv := []string{"dotnet", "build"}
		switch profile {
		case "release":
			argv = append(argv, "-c", "Release")
		case "debug":
			argv = append(argv, "-c", "Debug")
		}
		return append(argv, targets...), nil
	case "gradle":
		bin := "gradle"
		if fileExistsInWS(wsRoot, "gradlew") {
			bin = "./gradlew"
		}
		return append([]string{bin, "build"}, targets...), nil
	case "maven":
		bin := "mvn"
		if fileExistsInWS(wsRoot, "mvnw") {
			bin = "./mvnw"
		}
		return append([]string{bin, "package", "-DskipTests"}, targets...), nil
	case "swift":
		argv := []string{"swift", "build"}
		if profile == "release" {
			argv = append(argv, "-c", "release")
		}
		return argv, nil
	case "zig":
		return append([]string{"zig", "build"}, targets...), nil
	default:
		return nil, fmt.Errorf("unsupported build tool %q", tool)
	}
}

func autoDetectDepsEcosystem(wsRoot string) string {
	switch {
	case fileExistsInWS(wsRoot, "go.mod"):
		return "go"
	case fileExistsInWS(wsRoot, "pnpm-lock.yaml"):
		return "pnpm"
	case fileExistsInWS(wsRoot, "yarn.lock"):
		return "yarn"
	case fileExistsInWS(wsRoot, "bun.lock") || fileExistsInWS(wsRoot, "bun.lockb"):
		return "bun"
	case fileExistsInWS(wsRoot, "package.json"):
		return "npm"
	case fileExistsInWS(wsRoot, "uv.lock"):
		return "uv"
	case fileExistsInWS(wsRoot, "pyproject.toml"):
		return "python"
	case fileExistsInWS(wsRoot, "Cargo.toml"):
		return "cargo"
	case fileExistsInWS(wsRoot, "MODULE.bazel"):
		return "bazel"
	default:
		return ""
	}
}

func buildDepsArgv(ecosystem, action string, offline bool) ([]string, error) {
	switch ecosystem {
	case "go":
		switch action {
		case "check", "verify":
			return []string{"go", "mod", "verify"}, nil
		case "list_outdated":
			return []string{"go", "list", "-m", "all"}, nil
		case "sync_locked":
			return []string{"go", "mod", "download"}, nil
		}
	case "pnpm":
		switch action {
		case "check", "verify":
			return []string{"pnpm", "list", "--depth=0"}, nil
		case "list_outdated":
			return []string{"pnpm", "outdated"}, nil
		case "sync_locked":
			if offline {
				return []string{"pnpm", "install", "--frozen-lockfile", "--offline", "--ignore-scripts"}, nil
			}
			return []string{"pnpm", "fetch", "--frozen-lockfile", "--ignore-scripts"}, nil
		}
	case "npm":
		switch action {
		case "check", "verify":
			return []string{"npm", "ls", "--depth=0"}, nil
		case "list_outdated":
			return []string{"npm", "outdated"}, nil
		case "sync_locked":
			if offline {
				return []string{"npm", "ci", "--offline", "--ignore-scripts"}, nil
			}
			return []string{"npm", "ci", "--ignore-scripts"}, nil
		}
	case "yarn":
		switch action {
		case "check", "verify":
			return []string{"yarn", "check", "--integrity"}, nil
		case "list_outdated":
			return []string{"yarn", "outdated"}, nil
		case "sync_locked":
			if offline {
				return []string{"yarn", "install", "--frozen-lockfile", "--offline", "--ignore-scripts"}, nil
			}
			return []string{"yarn", "install", "--frozen-lockfile", "--ignore-scripts"}, nil
		}
	case "bun":
		switch action {
		case "check", "verify", "sync_locked":
			return []string{"bun", "install", "--frozen-lockfile", "--ignore-scripts"}, nil
		case "list_outdated":
			return []string{"bun", "outdated"}, nil
		}
	case "uv", "python":
		switch action {
		case "check", "verify":
			return []string{"uv", "tree", "--depth", "1"}, nil
		case "list_outdated":
			return []string{"uv", "pip", "list", "--outdated"}, nil
		case "sync_locked":
			if offline {
				return []string{"uv", "sync", "--offline", "--frozen", "--no-install-project"}, nil
			}
			return []string{"uv", "sync", "--frozen", "--no-install-project"}, nil
		}
	case "cargo":
		switch action {
		case "check", "verify":
			return []string{"cargo", "metadata", "--format-version", "1", "--offline", "--locked"}, nil
		case "list_outdated":
			return []string{"cargo", "tree", "--depth", "1"}, nil
		case "sync_locked":
			if offline {
				return []string{"cargo", "fetch", "--locked", "--offline"}, nil
			}
			return []string{"cargo", "fetch", "--locked"}, nil
		}
	case "dotnet":
		switch action {
		case "check", "verify", "list_outdated":
			return []string{"dotnet", "list", "package"}, nil
		case "sync_locked":
			return []string{"dotnet", "restore", "--locked-mode"}, nil
		}
	case "bazel":
		switch action {
		case "check", "verify", "list_outdated":
			return []string{"bazel", "query", "//..."}, nil
		case "sync_locked":
			return []string{"bazel", "fetch", "//..."}, nil
		}
	default:
		return nil, fmt.Errorf("unsupported dependency ecosystem %q", ecosystem)
	}
	return nil, fmt.Errorf("unsupported action %q for ecosystem %q", action, ecosystem)
}

func probeTaskfileTargets(wsRoot string) []string {
	for _, tf := range []string{"Taskfile.yml", "Taskfile.yaml"} {
		data, err := workspace.ReadFileRoot(wsRoot, tf, maxProbeFileBytes)
		if err != nil || bytes.IndexByte(data, 0) >= 0 {
			continue
		}
		parsed, pErr := parseMinimalYAML(string(data))
		if pErr != nil {
			continue
		}
		obj, ok := parsed.(map[string]any)
		if !ok {
			continue
		}
		tasksMap, ok := obj["tasks"].(map[string]any)
		if !ok {
			continue
		}
		return sortedMapKeys(tasksMap)
	}
	return nil
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
