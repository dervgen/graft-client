package tools

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestBuiltinCommandProfilesCoverMajorLanguagesAndBlockShells(t *testing.T) {
	cmds := ResolveProfileCommands(nil, nil)
	mustHave := []string{
		"go", "uv", "pytest", "ruff", "bazel", "just", "make", "cmake", "ninja",
		"clang", "gcc", "node", "pnpm", "yarn", "bun", "deno", "vitest", "biome",
		"cargo", "rustc", "java", "mvn", "gradle", "dotnet", "bundle", "composer",
		"zig", "swift", "dart", "flutter", "jq", "diff",
	}
	for _, c := range mustHave {
		if !slices.Contains(cmds, c) {
			t.Errorf("default profiles missing expected command %q", c)
		}
	}
	mustDeny := []string{"sh", "bash", "zsh", "pwsh", "cmd", "curl", "wget", "ssh", "scp", "sudo", "docker"}
	for _, d := range mustDeny {
		if slices.Contains(cmds, d) {
			t.Errorf("default profiles must NOT contain %q", d)
		}
	}
	// gpu-diag is opt-in and excluded unless explicitly requested.
	if slices.Contains(cmds, "nvidia-smi") {
		t.Errorf("nvidia-smi should be opt-in (gpu-diag), not in default profiles")
	}
	withGPU := ResolveProfileCommands([]string{"all"}, nil)
	if !slices.Contains(withGPU, "nvidia-smi") {
		t.Errorf("expected nvidia-smi when profile 'all' is requested")
	}
}

func TestValidateCommandForCategoryAndWrappers(t *testing.T) {
	ws := t.TempDir()
	gradlew := filepath.Join(ws, "gradlew")
	if err := os.WriteFile(gradlew, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatalf("write gradlew: %v", err)
	}

	if err := ValidateCommandForCategory(ws, []string{"go", "test", "./..."}, CategoryTest, nil, nil); err != nil {
		t.Errorf("go test rejected: %v", err)
	}
	if err := ValidateCommandForCategory(ws, []string{"./gradlew", "test"}, CategoryTest, nil, nil); err != nil {
		t.Errorf("./gradlew rejected: %v", err)
	}
	if err := ValidateCommandForCategory(ws, []string{"jq", ".a"}, CategoryBuild, nil, nil); err == nil {
		t.Errorf("diag-only jq should not be permitted under build category")
	}
	if err := ValidateCommandForCategory(ws, []string{"jq", ".a"}, CategoryDiag, nil, nil); err != nil {
		t.Errorf("jq should be permitted under diag category: %v", err)
	}
	if err := ValidateCommandForCategory(ws, []string{"bash", "-c", "id"}, CategoryBuild, nil, nil); err == nil {
		t.Errorf("bash must be rejected")
	}
	if err := ValidateCommandForCategory(ws, []string{"../evil.sh"}, CategoryBuild, nil, nil); err == nil {
		t.Errorf("traversal wrapper must be rejected")
	}

	custom := []CustomCommandSpec{{Name: "mytool", Categories: []CommandCategory{CategoryBuild}}}
	if err := ValidateCommandForCategory(ws, []string{"mytool", "run"}, CategoryBuild, nil, custom); err != nil {
		t.Errorf("custom build tool rejected: %v", err)
	}
	if err := ValidateCommandForCategory(ws, []string{"mytool", "run"}, CategoryTest, nil, custom); err == nil {
		t.Errorf("custom build-only tool should be rejected for test category")
	}
}

func TestDetectInstalledProfiles(t *testing.T) {
	fakeLook := func(bin string) (string, error) {
		if bin == "go" || bin == "jq" {
			return "/usr/bin/" + bin, nil
		}
		return "", errors.New("not found")
	}
	summaries := DetectInstalledProfiles(fakeLook, []string{"core-safe", "go"})
	if len(summaries) != 2 {
		t.Fatalf("expected 2 summaries, got %d", len(summaries))
	}
	if !slices.Contains(summaries[0].InstalledCommands, "jq") || !slices.Contains(summaries[1].InstalledCommands, "go") {
		t.Fatalf("unexpected detected summaries: %+v", summaries)
	}
}

func TestValidateProfileIDsAndCustomCommands(t *testing.T) {
	if err := ValidateProfileIDs([]string{"go", "python", "all"}); err != nil {
		t.Errorf("valid profiles rejected: %v", err)
	}
	if err := ValidateProfileIDs([]string{"pythn"}); err == nil {
		t.Errorf("typo profile should fail validation")
	}
	if err := ValidateCustomCommands([]CustomCommandSpec{{Name: "mytool", Categories: []CommandCategory{CategoryBuild}, RiskTier: "B"}}); err != nil {
		t.Errorf("valid custom command rejected: %v", err)
	}
	if err := ValidateCustomCommands([]CustomCommandSpec{{Name: "evil.cmd"}}); err == nil {
		t.Errorf("unsafe Windows shim must be rejected")
	}
	if err := ValidateCustomCommands([]CustomCommandSpec{{Name: "../bin/x"}}); err == nil {
		t.Errorf("path separator in custom command must be rejected")
	}
}
