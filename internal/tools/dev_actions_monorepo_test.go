package tools

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestBuildTestArgvMonorepoPackageFilter(t *testing.T) {
	ws := t.TempDir()

	got, err := buildTestArgvWithPackageFilter(ws, "pnpm", nil, "", "@dervgen/forgekit-mcp-server", false, false, false)
	if err != nil {
		t.Fatalf("pnpm filter failed: %v", err)
	}
	want := []string{"pnpm", "--filter", "@dervgen/forgekit-mcp-server", "test"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("pnpm argv = %v, want %v", got, want)
	}

	gotNPM, err := buildTestArgvWithPackageFilter(ws, "npm", nil, "", "@dervgen/pkg", false, false, false)
	if err != nil {
		t.Fatalf("npm workspace failed: %v", err)
	}
	if wantNPM := []string{"npm", "--workspace", "@dervgen/pkg", "test"}; !reflect.DeepEqual(gotNPM, wantNPM) {
		t.Fatalf("npm argv = %v, want %v", gotNPM, wantNPM)
	}

	gotYarn, err := buildTestArgvWithPackageFilter(ws, "yarn", nil, "", "@dervgen/pkg", false, false, false)
	if err != nil {
		t.Fatalf("yarn workspace failed: %v", err)
	}
	if wantYarn := []string{"yarn", "workspace", "@dervgen/pkg", "test"}; !reflect.DeepEqual(gotYarn, wantYarn) {
		t.Fatalf("yarn argv = %v, want %v", gotYarn, wantYarn)
	}

	gotTurbo, err := buildTestArgvWithPackageFilter(ws, "turbo", nil, "", "@dervgen/pkg", false, false, false)
	if err != nil {
		t.Fatalf("turbo filter failed: %v", err)
	}
	if wantTurbo := []string{"turbo", "run", "test", "--filter=@dervgen/pkg"}; !reflect.DeepEqual(gotTurbo, wantTurbo) {
		t.Fatalf("turbo argv = %v, want %v", gotTurbo, wantTurbo)
	}

	gotCargo, err := buildTestArgvWithPackageFilter(ws, "cargo", nil, "", "forgekit-core", false, false, false)
	if err != nil {
		t.Fatalf("cargo -p failed: %v", err)
	}
	if wantCargo := []string{"cargo", "test", "-p", "forgekit-core"}; !reflect.DeepEqual(gotCargo, wantCargo) {
		t.Fatalf("cargo argv = %v, want %v", gotCargo, wantCargo)
	}

	if _, err := buildTestArgvWithPackageFilter(ws, "pnpm", nil, "", "--evil-flag", false, false, false); err == nil {
		t.Fatal("expected leading '-' in package_filter to be rejected")
	}
	if _, err := buildTestArgvWithPackageFilter(ws, "pnpm", nil, "", "pkg && rm -rf /", false, false, false); err == nil {
		t.Fatal("expected whitespace in package_filter to be rejected")
	}
}

func TestAutoDetectMonorepoTestRunner(t *testing.T) {
	ws := t.TempDir()
	if got := autoDetectMonorepoTestRunner(ws); got != "" {
		t.Fatalf("empty dir runner = %q, want empty", got)
	}
	if err := os.WriteFile(filepath.Join(ws, "pnpm-workspace.yaml"), []byte("packages:\n  - packages/*\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := autoDetectMonorepoTestRunner(ws); got != "pnpm" {
		t.Fatalf("pnpm-workspace.yaml runner = %q, want pnpm", got)
	}
}
