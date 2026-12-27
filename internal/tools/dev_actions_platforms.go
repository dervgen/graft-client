package tools

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strings"

	"github.com/dervgen/graft-common/workspace"
)

func buildToolOverrideCheckArgv(baseTool, toolOverride string, targets []string) []string {
	switch baseTool {
	case "golangci-lint":
		if len(targets) > 0 && targets[0] == "run" {
			return append([]string{toolOverride}, targets...)
		}
		pkgs := targets
		if len(pkgs) == 0 {
			pkgs = []string{"./..."}
		}
		return append([]string{toolOverride, "run"}, pkgs...)
	case "ruff":
		if len(targets) > 0 && (targets[0] == "check" || targets[0] == "format") {
			return append([]string{toolOverride}, targets...)
		}
		paths := targets
		if len(paths) == 0 {
			paths = []string{"."}
		}
		return append([]string{toolOverride, "check"}, paths...)
	case "tsc":
		return append([]string{toolOverride, "--noEmit"}, targets...)
	case "flutter", "dart":
		if len(targets) > 0 && targets[0] == "analyze" {
			return append([]string{toolOverride}, targets...)
		}
		return append([]string{toolOverride, "analyze"}, targets...)
	default:
		return append([]string{toolOverride}, targets...)
	}
}

func validateCrossPlatformParams(platform, scheme, destination string) error {
	if platform != "" {
		switch platform {
		case "ios", "ios_simulator", "macos", "windows", "android", "linux", "web":
		default:
			return fmt.Errorf("unsupported platform %q (expected ios, ios_simulator, macos, windows, android, linux, or web)", platform)
		}
	}
	if scheme != "" {
		if len(scheme) > 128 || strings.HasPrefix(scheme, "-") || strings.ContainsAny(scheme, "\x00\r\n") {
			return fmt.Errorf("invalid scheme %q", scheme)
		}
	}
	if destination != "" {
		if len(destination) > 256 || strings.HasPrefix(destination, "-") || strings.ContainsAny(destination, "\x00\r\n") {
			return fmt.Errorf("invalid destination %q", destination)
		}
	}
	return nil
}

func isFlutterProject(wsRoot string) bool {
	raw, err := workspace.ReadFileRoot(wsRoot, "pubspec.yaml", maxProbeFileBytes)
	if err != nil || bytes.IndexByte(raw, 0) >= 0 {
		return false
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		rawLine := strings.TrimRight(scanner.Text(), "\r")
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(rawLine, " ") && !strings.HasPrefix(rawLine, "\t") && strings.HasPrefix(trimmed, "flutter:") {
			return true
		}
		if strings.HasPrefix(trimmed, "sdk:") {
			val := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "sdk:")), `"'`)
			if val == "flutter" {
				return true
			}
		}
	}
	return false
}

func findFirstRootEntryWithSuffix(wsRoot string, suffixes ...string) string {
	entries, err := os.ReadDir(wsRoot)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := entry.Name()
		lower := strings.ToLower(name)
		for _, sfx := range suffixes {
			if strings.HasSuffix(lower, sfx) {
				return name
			}
		}
	}
	return ""
}

func hasXcodeProject(wsRoot string) bool {
	return findFirstRootEntryWithSuffix(wsRoot, ".xcworkspace", ".xcodeproj") != ""
}

func findXcodeContainerArg(wsRoot string) (string, string) {
	if ws := findFirstRootEntryWithSuffix(wsRoot, ".xcworkspace"); ws != "" {
		return "-workspace", ws
	}
	if proj := findFirstRootEntryWithSuffix(wsRoot, ".xcodeproj"); proj != "" {
		return "-project", proj
	}
	return "", ""
}

func hasDotnetProject(wsRoot string) bool {
	return findFirstRootEntryWithSuffix(wsRoot, ".csproj", ".fsproj", ".vbproj") != ""
}

func hasMSBuildProject(wsRoot string) bool {
	return findFirstRootEntryWithSuffix(wsRoot, ".sln", ".vcxproj") != ""
}

func isAndroidGradleProject(wsRoot string) bool {
	return fileExistsInWS(wsRoot, "app/build.gradle") ||
		fileExistsInWS(wsRoot, "app/build.gradle.kts") ||
		fileExistsInWS(wsRoot, "android/gradlew")
}

func defaultXcodeDestination(platform string) string {
	switch platform {
	case "ios":
		return "generic/platform=iOS"
	case "ios_simulator":
		return "generic/platform=iOS Simulator"
	case "macos":
		return "platform=macOS"
	default:
		return ""
	}
}

func buildTestArgvWithPlatform(wsRoot, runner string, targets []string, filter string, race, verbose, failFast bool, platform, scheme, destination string) ([]string, error) {
	if err := validateCrossPlatformParams(platform, scheme, destination); err != nil {
		return nil, err
	}
	if err := validateSemanticTargets(targets); err != nil {
		return nil, err
	}
	if strings.ContainsAny(filter, "\x00\r\n") {
		return nil, fmt.Errorf("filter contains control characters")
	}

	switch runner {
	case "xcodebuild":
		argv := []string{"xcodebuild", "test"}
		if flag, container := findXcodeContainerArg(wsRoot); flag != "" {
			argv = append(argv, flag, container)
		}
		if scheme != "" {
			argv = append(argv, "-scheme", scheme)
		}
		dest := destination
		if dest == "" {
			dest = defaultXcodeDestination(platform)
		}
		if dest != "" {
			argv = append(argv, "-destination", dest)
		}
		if filter != "" {
			if strings.HasPrefix(filter, "-") {
				return nil, fmt.Errorf("xcodebuild filter %q must not start with '-'", filter)
			}
			argv = append(argv, "-only-testing:"+filter)
		}
		return append(argv, targets...), nil

	case "msbuild":
		argv := []string{"msbuild", "-t:Test"}
		if len(targets) > 0 {
			argv = append(argv, targets...)
		} else if sln := findFirstRootEntryWithSuffix(wsRoot, ".sln", ".vcxproj", ".csproj"); sln != "" {
			argv = append(argv, sln)
		}
		return argv, nil

	case "gradle":
		if platform == "android" || (platform == "" && isAndroidGradleProject(wsRoot)) {
			bin := "gradle"
			if fileExistsInWS(wsRoot, "gradlew") {
				bin = "./gradlew"
			}
			tasks := []string{"testDebugUnitTest"}
			if len(targets) > 0 {
				tasks = targets
			}
			argv := append([]string{bin}, tasks...)
			if filter != "" {
				argv = append(argv, "--tests", filter)
			}
			return argv, nil
		}
		return buildTestArgv(wsRoot, runner, targets, filter, race, verbose, failFast)

	case "flutter":
		argv := []string{"flutter", "test"}
		if destination != "" {
			argv = append(argv, "-d", destination)
		}
		if filter != "" {
			argv = append(argv, "--name", filter)
		}
		return append(argv, targets...), nil

	default:
		return buildTestArgv(wsRoot, runner, targets, filter, race, verbose, failFast)
	}
}

func buildProjectArgvWithPlatform(wsRoot, tool string, targets []string, profile, platform, scheme, destination string) ([]string, error) {
	if err := validateCrossPlatformParams(platform, scheme, destination); err != nil {
		return nil, err
	}
	if err := validateSemanticTargets(targets); err != nil {
		return nil, err
	}

	switch tool {
	case "xcodebuild":
		argv := []string{"xcodebuild", "build"}
		if flag, container := findXcodeContainerArg(wsRoot); flag != "" {
			argv = append(argv, flag, container)
		}
		if scheme != "" {
			argv = append(argv, "-scheme", scheme)
		}
		switch profile {
		case "release":
			argv = append(argv, "-configuration", "Release")
		case "debug":
			argv = append(argv, "-configuration", "Debug")
		}
		dest := destination
		if dest == "" {
			dest = defaultXcodeDestination(platform)
		}
		if dest != "" {
			argv = append(argv, "-destination", dest)
		}
		return append(argv, targets...), nil

	case "msbuild":
		argv := []string{"msbuild"}
		switch profile {
		case "release":
			argv = append(argv, "-p:Configuration=Release")
		case "debug":
			argv = append(argv, "-p:Configuration=Debug")
		}
		if len(targets) > 0 {
			argv = append(argv, targets...)
		} else if sln := findFirstRootEntryWithSuffix(wsRoot, ".sln", ".vcxproj", ".csproj"); sln != "" {
			argv = append(argv, sln)
		}
		return argv, nil

	case "flutter":
		sub := "apk"
		switch platform {
		case "ios":
			sub = "ipa"
		case "ios_simulator":
			sub = "ios"
		case "macos":
			sub = "macos"
		case "windows":
			sub = "windows"
		case "linux":
			sub = "linux"
		case "web":
			sub = "web"
		case "android", "":
			if profile == "release" {
				sub = "appbundle"
			} else {
				sub = "apk"
			}
		}
		argv := []string{"flutter", "build", sub}
		if platform == "ios_simulator" {
			argv = append(argv, "--simulator")
		}
		switch profile {
		case "release":
			if sub != "web" {
				argv = append(argv, "--release")
			}
		case "debug":
			if sub != "web" && sub != "ipa" {
				argv = append(argv, "--debug")
			}
		}
		return append(argv, targets...), nil

	case "tauri":
		argv := []string{"cargo", "tauri", "build"}
		if profile == "debug" {
			argv = append(argv, "--debug")
		}
		return append(argv, targets...), nil

	case "gradle":
		if platform == "android" || (platform == "" && isAndroidGradleProject(wsRoot)) {
			bin := "gradle"
			if fileExistsInWS(wsRoot, "gradlew") {
				bin = "./gradlew"
			}
			if len(targets) > 0 {
				return append([]string{bin}, targets...), nil
			}
			task := "assembleDebug"
			if profile == "release" {
				task = "bundleRelease"
			}
			return []string{bin, task}, nil
		}
		return buildProjectArgv(wsRoot, tool, targets, profile)

	case "dotnet":
		argv, err := buildProjectArgv(wsRoot, tool, targets, profile)
		if err != nil {
			return nil, err
		}
		switch platform {
		case "windows":
			argv = append(argv, "-r", "win-x64")
		case "macos":
			argv = append(argv, "-r", "osx-arm64")
		case "linux":
			argv = append(argv, "-r", "linux-x64")
		}
		return argv, nil

	default:
		return buildProjectArgv(wsRoot, tool, targets, profile)
	}
}
