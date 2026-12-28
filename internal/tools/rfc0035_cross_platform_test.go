package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestRFC0035CrossPlatformProfiles(t *testing.T) {
	profiles := BuiltinCommandProfiles()
	byID := make(map[string]CommandProfile, len(profiles))
	for _, p := range profiles {
		byID[p.ID] = p
	}
	for _, id := range []string{"apple", "android", "windows-native"} {
		p, ok := byID[id]
		if !ok {
			t.Fatalf("missing command profile %q", id)
		}
		if len(p.Commands) == 0 {
			t.Errorf("profile %q has no commands", id)
		}
	}
	if !slices.Contains(byID["apple"].Commands, "xcodebuild") {
		t.Errorf("apple profile missing xcodebuild")
	}
	if !slices.Contains(byID["android"].Commands, "bundletool") {
		t.Errorf("android profile missing bundletool")
	}
	if !slices.Contains(byID["windows-native"].Commands, "signtool") {
		t.Errorf("windows-native profile missing signtool")
	}
	if !slices.Contains(byID["modern-sys"].Commands, "tauri") {
		t.Errorf("modern-sys profile missing tauri")
	}
}

func TestRFC0035BuildAndTestArgvCrossPlatform(t *testing.T) {
	dir := t.TempDir()

	// Xcode project detection & argv
	if err := os.Mkdir(filepath.Join(dir, "MyApp.xcodeproj"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := autoDetectBuildTool(dir); got != "xcodebuild" {
		t.Fatalf("autoDetectBuildTool(xcode) = %q, want xcodebuild", got)
	}
	if got := autoDetectTestRunner(dir); got != "xcodebuild" {
		t.Fatalf("autoDetectTestRunner(xcode) = %q, want xcodebuild", got)
	}
	argv, err := buildProjectArgvWithPlatform(dir, "xcodebuild", nil, "release", "ios", "MyApp", "")
	if err != nil {
		t.Fatalf("buildProjectArgvWithPlatform(xcodebuild): %v", err)
	}
	wantBuild := []string{"xcodebuild", "build", "-project", "MyApp.xcodeproj", "-scheme", "MyApp", "-configuration", "Release", "-destination", "generic/platform=iOS"}
	if !slices.Equal(argv, wantBuild) {
		t.Errorf("xcodebuild build argv = %v, want %v", argv, wantBuild)
	}
	testArgv, err := buildTestArgvWithPlatform(dir, "xcodebuild", nil, "MyAppTests", false, false, false, "ios_simulator", "MyApp", "")
	if err != nil {
		t.Fatalf("buildTestArgvWithPlatform(xcodebuild): %v", err)
	}
	if !slices.Contains(testArgv, "-only-testing:MyAppTests") || !slices.Contains(testArgv, "generic/platform=iOS Simulator") {
		t.Errorf("unexpected xcodebuild test argv: %v", testArgv)
	}

	// Flutter build across platforms (including Windows CRLF pubspec.yaml) & static analyze check
	flutterDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(flutterDir, "pubspec.yaml"), []byte("flutter:\r\n  uses-material-design: true\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := autoDetectBuildTool(flutterDir); got != "flutter" {
		t.Fatalf("autoDetectBuildTool(flutter) = %q, want flutter", got)
	}
	if got := autoDetectTestRunner(flutterDir); got != "flutter" {
		t.Fatalf("autoDetectTestRunner(flutter) = %q, want flutter", got)
	}
	fArgv, err := buildProjectArgvWithPlatform(flutterDir, "flutter", nil, "release", "android", "", "")
	if err != nil {
		t.Fatalf("flutter android release: %v", err)
	}
	if !slices.Equal(fArgv, []string{"flutter", "build", "appbundle", "--release"}) {
		t.Errorf("flutter android release argv = %v", fArgv)
	}
	checkCmds, err := buildCheckCommands(flutterDir, []string{"lint"}, nil)
	if err != nil || len(checkCmds) != 1 || !slices.Equal(checkCmds[0], []string{"flutter", "analyze"}) {
		t.Errorf("flutter buildCheckCommands = %v, err=%v", checkCmds, err)
	}
	if got := buildToolOverrideCheckArgv("golangci-lint", "golangci-lint", []string{"./internal/tools/..."}); !slices.Equal(got, []string{"golangci-lint", "run", "./internal/tools/..."}) {
		t.Errorf("golangci-lint override argv = %v", got)
	}
	rootXcode, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	xcProbe := probeWorkspaceToolchain(dir, rootXcode)
	_ = rootXcode.Close()
	if !slices.Contains(xcProbe.DetectedFiles, "MyApp.xcodeproj") || !slices.Contains(xcProbe.SuggestedCommands, "xcodebuild test") {
		t.Errorf("probeWorkspaceToolchain(xcode) = %+v", xcProbe)
	}
	androidDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(androidDir, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(androidDir, "gradlew"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(androidDir, "app", "build.gradle.kts"), []byte("plugins {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gTestArgv, err := buildTestArgvWithPlatform(androidDir, "gradle", []string{"testDebugUnitTest", "lintDebug"}, "", false, false, false, "android", "", "")
	if err != nil || !slices.Equal(gTestArgv, []string{"./gradlew", "testDebugUnitTest", "lintDebug"}) {
		t.Errorf("android gradle multi-target argv = %v, err=%v", gTestArgv, err)
	}

	// Tauri build
	tauriDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tauriDir, "src-tauri"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tauriDir, "src-tauri", "tauri.conf.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := autoDetectBuildTool(tauriDir); got != "tauri" {
		t.Fatalf("autoDetectBuildTool(tauri) = %q, want tauri", got)
	}

	// MSBuild build & test
	msDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(msDir, "DesktopApp.sln"), []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := autoDetectBuildTool(msDir); got != "msbuild" {
		t.Fatalf("autoDetectBuildTool(msbuild) = %q, want msbuild", got)
	}
	msArgv, err := buildProjectArgvWithPlatform(msDir, "msbuild", nil, "release", "windows", "", "")
	if err != nil {
		t.Fatalf("msbuild build: %v", err)
	}
	if !slices.Equal(msArgv, []string{"msbuild", "-p:Configuration=Release", "DesktopApp.sln"}) {
		t.Errorf("msbuild argv = %v", msArgv)
	}

	// Injection / leading-dash rejection
	if _, err := buildProjectArgvWithPlatform(dir, "xcodebuild", nil, "", "ios", "-evil", ""); err == nil {
		t.Errorf("expected error for leading-dash scheme")
	}
	if _, err := buildProjectArgvWithPlatform(dir, "xcodebuild", nil, "", "bogus", "App", ""); err == nil {
		t.Errorf("expected error for unsupported platform")
	}
	if _, err := buildTestArgvWithPlatform(dir, "xcodebuild", nil, "-evil", false, false, false, "ios", "App", ""); err == nil {
		t.Errorf("expected error for leading-dash xcodebuild filter")
	}
}

func TestRFC0035AppStorePackagePublishGuards(t *testing.T) {
	wsRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsRoot, "dist"), 0o755); err != nil {
		t.Fatal(err)
	}
	aabPath := filepath.Join(wsRoot, "dist", "app-release.aab")
	if err := os.WriteFile(aabPath, []byte("fake-aab-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	ws := workspace.Workspace{
		ID:   "ws_rfc0035_pub",
		Root: wsRoot,
		Mode: workspace.ModeExec,
	}
	reg.Register(ws)
	execTool, err := NewExecutor(ExecutorConfig{Registry: reg})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}

	// 1. Cross-platform Google Play preflight succeeds on any host OS.
	res := execTool.execPackagePublish(context.Background(), ws, map[string]any{
		"ecosystem":     "google_play",
		"action":        "preflight",
		"artifact_path": "dist/app-release.aab",
		"track":         "internal",
	}, workspace.ModeExec)
	if res.IsError {
		t.Fatalf("google_play preflight failed unexpectedly: %s", res.Text)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(res.Text), &payload); err != nil {
		t.Fatalf("unmarshal preflight json: %v", err)
	}
	if payload["artifact_path"] != "dist/app-release.aab" {
		t.Errorf("artifact_path = %v, want dist/app-release.aab", payload["artifact_path"])
	}
	if payload["artifact_sha256"] == "" {
		t.Errorf("expected non-empty artifact_sha256")
	}

	// 2. Path traversal and symlink escape are rejected with E_PREFLIGHT_FAILED.
	res = execTool.execPackagePublish(context.Background(), ws, map[string]any{
		"ecosystem":     "google_play",
		"action":        "preflight",
		"artifact_path": "../secret.aab",
	}, workspace.ModeExec)
	if !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodePreflightFailed {
		t.Errorf("expected E_PREFLIGHT_FAILED for path traversal, got code=%s", res.Telemetry.ErrorCode)
	}
	if runtime.GOOS != "windows" {
		symPath := filepath.Join(wsRoot, "dist", "symlink.aab")
		if sErr := os.Symlink(aabPath, symPath); sErr == nil {
			res = execTool.execPackagePublish(context.Background(), ws, map[string]any{
				"ecosystem":     "google_play",
				"action":        "preflight",
				"artifact_path": "dist/symlink.aab",
			}, workspace.ModeExec)
			if !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodePreflightFailed {
				t.Errorf("expected E_PREFLIGHT_FAILED for symlink artifact_path, got code=%s", res.Telemetry.ErrorCode)
			}
		}
	}

	// 2b. Pure-Go Homebrew formula dry_run validates statically without executing host Ruby.
	goodFormula := "class GraftAgent < Formula\n  url \"https://example.com/graft-agent.tar.gz\"\n  sha256 \"0123456789abcdef\"\nend\n"
	if err := os.WriteFile(filepath.Join(wsRoot, "dist", "graft-agent.rb"), []byte(goodFormula), 0o644); err != nil {
		t.Fatal(err)
	}
	res = execTool.execPackagePublish(context.Background(), ws, map[string]any{
		"ecosystem":     "homebrew",
		"action":        "dry_run",
		"artifact_path": "dist/graft-agent.rb",
	}, workspace.ModeExec)
	if res.IsError {
		t.Fatalf("homebrew pure-Go dry_run failed unexpectedly: %s", res.Text)
	}
	if err := os.WriteFile(filepath.Join(wsRoot, "dist", "broken.rb"), []byte("system('id')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res = execTool.execPackagePublish(context.Background(), ws, map[string]any{
		"ecosystem":     "homebrew",
		"action":        "dry_run",
		"artifact_path": "dist/broken.rb",
	}, workspace.ModeExec)
	if !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodePreflightFailed {
		t.Errorf("expected E_PREFLIGHT_FAILED for invalid Homebrew formula, got code=%s", res.Telemetry.ErrorCode)
	}

	// 3. Disallowed extension is rejected.
	if err := os.WriteFile(filepath.Join(wsRoot, "dist", "bad.exe"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	res = execTool.execPackagePublish(context.Background(), ws, map[string]any{
		"ecosystem":     "google_play",
		"action":        "preflight",
		"artifact_path": "dist/bad.exe",
	}, workspace.ModeExec)
	if !res.IsError {
		t.Errorf("expected error for disallowed .exe extension on google_play")
	}

	// 4. Tier C confirm=true is always enforced on publish.
	res = execTool.execPackagePublish(context.Background(), ws, map[string]any{
		"ecosystem":     "google_play",
		"action":        "publish",
		"artifact_path": "dist/app-release.aab",
		"confirm":       false,
	}, workspace.ModeExec)
	if !res.IsError || !strings.Contains(res.Text, "confirm=true") {
		t.Errorf("expected E_CONFIRM_REQUIRED on publish without confirm=true, got: isErr=%v text=%s", res.IsError, res.Text)
	}

	// 5. OS mismatch returns actionable list_agents label_selector hint.
	if runtime.GOOS != "darwin" {
		res = execTool.execPackagePublish(context.Background(), ws, map[string]any{
			"ecosystem":     "appstore",
			"action":        "preflight",
			"artifact_path": "dist/app-release.aab",
		}, workspace.ModeExec)
		if !res.IsError || !strings.Contains(res.Text, "graft.somlab.top/os=darwin") {
			t.Errorf("expected darwin routing hint on non-darwin host, got: %s", res.Text)
		}
	}
	if runtime.GOOS != "windows" {
		res = execTool.execPackagePublish(context.Background(), ws, map[string]any{
			"ecosystem":     "msstore",
			"action":        "preflight",
			"artifact_path": "dist/app-release.aab",
		}, workspace.ModeExec)
		if !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodePreflightFailed || !strings.Contains(res.Text, "graft.somlab.top/os=windows") {
			t.Errorf("expected windows routing hint on non-windows host, got: %s", res.Text)
		}
	}
}
