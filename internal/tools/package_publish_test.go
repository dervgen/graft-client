package tools

import (
	"slices"
	"strings"
	"testing"
)

func TestValidateSafeRegistryURL_BlocksSSRF(t *testing.T) {
	valid := []string{
		"",
		"https://registry.npmjs.org",
		"https://upload.pypi.org/legacy/",
		"https://ghcr.io/dervgen/app",
	}
	for _, u := range valid {
		if err := validateSafeRegistryURL(u); err != nil {
			t.Fatalf("expected valid registry_url %q, got error: %v", u, err)
		}
	}

	blocked := []string{
		"http://registry.npmjs.org",
		"https://user:pass@registry.npmjs.org",
		"https://localhost:8443",
		"https://sub.localhost/pkg",
		"https://127.0.0.1:8443",
		"https://[::1]:8443",
		"https://169.254.169.254/latest/meta-data",
		"https://10.0.0.1/registry",
		"https://172.16.0.5/registry",
		"https://192.168.1.10/registry",
		"https://metadata.google.internal/computeMetadata/v1",
		"https://metadata.goog/",
		"-https://registry.npmjs.org",
	}
	for _, u := range blocked {
		if err := validateSafeRegistryURL(u); err == nil {
			t.Fatalf("expected blocked registry_url %q, got nil error", u)
		}
	}
}

func TestBuildPublishTwoStageIsolation(t *testing.T) {
	// npm: Stage 1 runs dry-run in sandbox; Stage 2 enforces --ignore-scripts on host.
	s1 := buildPublishStage1Argv("npm", "@scope/pkg", "next", "public", "https://registry.npmjs.org", true)
	if !slices.Contains(s1, "--dry-run") {
		t.Fatalf("npm stage1 must include --dry-run, got %v", s1)
	}
	s2, err := buildPublishStage2Argv("npm", "@scope/pkg", "next", "public", "https://registry.npmjs.org", "/ws", "1.0.0", true)
	if err != nil {
		t.Fatalf("npm stage2 error: %v", err)
	}
	if !slices.Contains(s2, "--ignore-scripts") {
		t.Fatalf("npm stage2 must enforce --ignore-scripts, got %v", s2)
	}

	// pnpm: Stage 2 enforces --ignore-scripts and --no-git-checks.
	p1 := buildPublishStage1Argv("pnpm", "@scope/pkg", "latest", "public", "", false)
	if !slices.Contains(p1, "--dry-run") {
		t.Fatalf("pnpm stage1 must include --dry-run, got %v", p1)
	}
	p2, err := buildPublishStage2Argv("pnpm", "@scope/pkg", "latest", "public", "", "/ws", "1.0.0", false)
	if err != nil {
		t.Fatalf("pnpm stage2 error: %v", err)
	}
	if !slices.Contains(p2, "--ignore-scripts") {
		t.Fatalf("pnpm stage2 must enforce --ignore-scripts, got %v", p2)
	}

	// pypi: Stage 1 builds in sandbox (uv build); Stage 2 uploads only (uv publish).
	py1 := buildPublishStage1Argv("pypi", "", "", "", "", false)
	if !slices.Equal(py1, []string{"uv", "build"}) {
		t.Fatalf("pypi stage1 must be [uv build], got %v", py1)
	}
	py2, err := buildPublishStage2Argv("pypi", "", "", "", "https://upload.pypi.org/legacy/", "/ws", "1.0.0", false)
	if err != nil {
		t.Fatalf("pypi stage2 error: %v", err)
	}
	if !slices.Equal(py2, []string{"uv", "publish", "--publish-url", "https://upload.pypi.org/legacy/"}) {
		t.Fatalf("unexpected pypi stage2 argv: %v", py2)
	}

	// crates: Stage 1 verifies in sandbox; Stage 2 disables host build.rs via --no-verify.
	c1 := buildPublishStage1Argv("crates", "mycrate", "", "", "", false)
	if !slices.Contains(c1, "--dry-run") {
		t.Fatalf("crates stage1 must include --dry-run, got %v", c1)
	}
	c2, err := buildPublishStage2Argv("crates", "mycrate", "", "", "", "/ws", "1.0.0", false)
	if err != nil {
		t.Fatalf("crates stage2 error: %v", err)
	}
	if !slices.Contains(c2, "--no-verify") {
		t.Fatalf("crates stage2 must enforce --no-verify, got %v", c2)
	}
}

func TestScrubSecretOutput(t *testing.T) {
	got := scrubSecretOutput("upload failed with token npm_secret_1234567890 in header", "npm_secret_1234567890")
	if strings.Contains(got, "npm_secret_1234567890") || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected secret to be redacted, got %q", got)
	}
}
