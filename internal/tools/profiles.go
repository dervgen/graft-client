package tools

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/dervgen/graft-common/workspace"
)

// CommandCategory classifies a dev command by intent and risk boundary.
type CommandCategory string

const (
	CategoryEnv      CommandCategory = "env"
	CategoryDeps     CommandCategory = "deps"
	CategoryBuild    CommandCategory = "build"
	CategoryTest     CommandCategory = "test"
	CategoryQuality  CommandCategory = "quality"
	CategoryCheck    CommandCategory = "check" // backward-compatible alias of CategoryQuality
	CategoryVCS      CommandCategory = "vcs"
	CategoryWorkflow CommandCategory = "workflow"
	CategoryRelease  CommandCategory = "release"
	CategoryDiag     CommandCategory = "diag"
)

// CustomCommandSpec allows a user to register a local command in agent.json
// without changing graft-connector.
type CustomCommandSpec struct {
	Name       string            `json:"name"`
	Categories []CommandCategory `json:"categories,omitempty"`
	RiskTier   string            `json:"risk_tier,omitempty"` // "A" | "B" | "C"
	Network    bool              `json:"network,omitempty"`
}

// CommandProfile groups binaries for one language ecosystem or diagnostic capability.
type CommandProfile struct {
	ID             string            `json:"id"`
	Description    string            `json:"description"`
	Categories     []CommandCategory `json:"categories"`
	Commands       []string          `json:"commands"`
	WrapperScripts []string          `json:"wrapper_scripts,omitempty"` // workspace-relative safe wrappers like "./gradlew"
	NetworkClass   string            `json:"network_class"`             // "offline" | "deps_proxy"
	OptIn          bool              `json:"opt_in,omitempty"`
}

// DetectedProfileSummary reports which profiles are enabled and which binaries exist on host.
type DetectedProfileSummary struct {
	ID                string            `json:"id"`
	Categories        []CommandCategory `json:"categories"`
	InstalledCommands []string          `json:"installed_commands,omitempty"`
	NetworkClass      string            `json:"network_class"`
	OptIn             bool              `json:"opt_in,omitempty"`
}

// BuiltinCommandProfiles returns the modular multi-language command profiles.
// Shells (sh/bash/pwsh/cmd) and raw network downloaders (curl/wget/ssh) are intentionally excluded.
func BuiltinCommandProfiles() []CommandProfile {
	return []CommandProfile{
		{
			ID:           "core-safe",
			Description:  "Read-only text and file inspection utilities (no in-place edit or network).",
			Categories:   []CommandCategory{CategoryDiag},
			Commands:     []string{"jq", "yq", "diff", "wc", "stat", "file", "sha256sum", "echo", "pwd", "which"},
			NetworkClass: "offline",
		},
		{
			ID:           "build-meta",
			Description:  "Language-agnostic build orchestrators and task runners.",
			Categories:   []CommandCategory{CategoryBuild, CategoryTest, CategoryCheck},
			Commands:     []string{"just", "make", "task", "bazel", "bazelisk"},
			NetworkClass: "offline",
		},
		{
			ID:           "go",
			Description:  "Go toolchain, linters, security checks, and protobuf tooling.",
			Categories:   []CommandCategory{CategoryBuild, CategoryTest, CategoryCheck, CategoryDeps},
			Commands:     []string{"go", "gofmt", "golangci-lint", "staticcheck", "govulncheck", "buf", "protoc"},
			NetworkClass: "offline",
		},
		{
			ID:           "cpp",
			Description:  "C/C++ compilers, LLVM/Clang toolchain, CMake/Ninja/Meson build tools, formatters, and binary inspectors.",
			Categories:   []CommandCategory{CategoryBuild, CategoryTest, CategoryCheck, CategoryQuality, CategoryDiag},
			Commands:     []string{"clang", "clang++", "gcc", "g++", "cmake", "ninja", "ctest", "meson", "clang-format", "clang-tidy", "ccache", "pkg-config", "ar", "nm", "objdump", "lld", "lldb", "gdb", "llvm-symbolizer", "llvm-cov", "llvm-profdata", "readelf", "ldd", "vcpkg", "conan", "bear"},
			NetworkClass: "offline",
		},
		{
			ID:           "python",
			Description:  "Python runtimes, uv/poetry/pdm managers, test runners, and static analyzers.",
			Categories:   []CommandCategory{CategoryBuild, CategoryTest, CategoryCheck, CategoryQuality, CategoryDeps},
			Commands:     []string{"uv", "python", "python3", "pytest", "ruff", "mypy", "pyright", "poetry", "pdm", "tox", "nox", "black", "flake8", "maturin", "pip-audit", "bandit"},
			NetworkClass: "offline",
		},
		{
			ID:           "node-ts",
			Description:  "JavaScript/TypeScript runtimes, package managers, monorepo orchestrators, bundlers, linters, and test runners.",
			Categories:   []CommandCategory{CategoryBuild, CategoryTest, CategoryCheck, CategoryQuality, CategoryDeps},
			Commands:     []string{"node", "npm", "pnpm", "yarn", "bun", "deno", "tsc", "tsx", "eslint", "prettier", "biome", "oxlint", "knip", "vitest", "jest", "mocha", "turbo", "nx", "vite", "esbuild"},
			NetworkClass: "offline",
		},
		{
			ID:           "rust",
			Description:  "Rust Cargo toolchain, formatter, clippy, nextest, and security audit tools.",
			Categories:   []CommandCategory{CategoryBuild, CategoryTest, CategoryCheck, CategoryQuality, CategoryDeps},
			Commands:     []string{"cargo", "rustc", "rustfmt", "clippy-driver", "cargo-nextest", "cargo-audit", "cargo-deny", "cargo-expand"},
			NetworkClass: "offline",
		},
		{
			ID:             "jvm",
			Description:    "Java/Kotlin/Scala build tools, wrappers, and static checks.",
			Categories:     []CommandCategory{CategoryBuild, CategoryTest, CategoryCheck, CategoryDeps},
			Commands:       []string{"java", "javac", "mvn", "mvnw", "gradle", "gradlew", "sbt", "ktlint", "checkstyle"},
			WrapperScripts: []string{"./mvnw", "./gradlew"},
			NetworkClass:   "offline",
		},
		{
			ID:           "dotnet",
			Description:  ".NET SDK and MSBuild.",
			Categories:   []CommandCategory{CategoryBuild, CategoryTest, CategoryCheck, CategoryDeps},
			Commands:     []string{"dotnet", "msbuild"},
			NetworkClass: "offline",
		},
		{
			ID:           "ruby-php",
			Description:  "Ruby and PHP package, test, and lint tools.",
			Categories:   []CommandCategory{CategoryBuild, CategoryTest, CategoryCheck, CategoryDeps},
			Commands:     []string{"bundle", "rake", "rspec", "rubocop", "composer", "phpunit", "phpstan"},
			NetworkClass: "offline",
		},
		{
			ID:           "modern-sys",
			Description:  "Zig, Swift, Dart/Flutter, and Elixir toolchains.",
			Categories:   []CommandCategory{CategoryBuild, CategoryTest, CategoryCheck},
			Commands:     []string{"zig", "swift", "dart", "flutter", "mix"},
			NetworkClass: "offline",
		},
		{
			ID:           "codegen",
			Description:  "IDL, schema, and API code generators (Protobuf, Buf, SQLC, FlatBuffers, OpenAPI).",
			Categories:   []CommandCategory{CategoryBuild, CategoryCheck, CategoryQuality},
			Commands:     []string{"protoc", "buf", "sqlc", "flatc", "thrift", "openapi-generator-cli"},
			NetworkClass: "offline",
		},
		{
			ID:           "sec-scan",
			Description:  "Read-only SAST, SCA, and secret-scanning security analyzers.",
			Categories:   []CommandCategory{CategoryCheck, CategoryQuality, CategoryDiag},
			Commands:     []string{"govulncheck", "trivy", "semgrep", "gitleaks", "osv-scanner", "pip-audit", "cargo-audit"},
			NetworkClass: "offline",
		},
		{
			ID:           "perf-diag",
			Description:  "Read-only binary inspection and micro-benchmarking diagnostics.",
			Categories:   []CommandCategory{CategoryDiag},
			Commands:     []string{"pprof", "hyperfine", "readelf", "ldd", "objdump", "nm"},
			NetworkClass: "offline",
		},
		{
			ID:           "gpu-diag",
			Description:  "Opt-in GPU hardware diagnostics and CUDA compiler.",
			Categories:   []CommandCategory{CategoryDiag, CategoryBuild},
			Commands:     []string{"nvidia-smi", "vulkaninfo", "nvcc"},
			NetworkClass: "offline",
			OptIn:        true,
		},
	}
}

// DefaultEnabledProfileIDs returns all non-opt-in built-in command profile IDs.
func DefaultEnabledProfileIDs() []string {
	profiles := BuiltinCommandProfiles()
	out := make([]string, 0, len(profiles))
	for _, p := range profiles {
		if !p.OptIn {
			out = append(out, p.ID)
		}
	}
	return out
}

func selectProfiles(profileIDs []string) []CommandProfile {
	all := BuiltinCommandProfiles()
	if len(profileIDs) == 0 {
		out := make([]CommandProfile, 0, len(all))
		for _, p := range all {
			if !p.OptIn {
				out = append(out, p)
			}
		}
		return out
	}
	want := make(map[string]bool, len(profileIDs))
	for _, id := range profileIDs {
		norm := strings.ToLower(strings.TrimSpace(id))
		if norm == "all" {
			return all
		}
		if norm != "" {
			want[norm] = true
		}
	}
	out := make([]CommandProfile, 0, len(want))
	for _, p := range all {
		if want[p.ID] {
			out = append(out, p)
		}
	}
	return out
}

// ResolveProfileCommands expands the selected profile IDs and custom commands into a
// deduplicated, lowercased allowlist of bare binary names.
func ResolveProfileCommands(profileIDs []string, custom []CustomCommandSpec) []string {
	selected := selectProfiles(profileIDs)
	seen := make(map[string]bool, 64)
	out := make([]string, 0, 64)
	add := func(raw string) {
		norm := strings.ToLower(strings.TrimSpace(raw))
		if norm == "" || strings.ContainsAny(norm, `/\`) || strings.ContainsRune(norm, '\x00') || seen[norm] {
			return
		}
		seen[norm] = true
		out = append(out, norm)
	}
	for _, p := range selected {
		for _, c := range p.Commands {
			add(c)
		}
	}
	for _, c := range custom {
		add(c.Name)
	}
	return out
}

// DetectInstalledProfiles inspects the host PATH (via lookPath, defaulting to exec.LookPath)
// and returns non-sensitive summaries of enabled profiles and available binaries.
func DetectInstalledProfiles(lookPath func(string) (string, error), profileIDs []string) []DetectedProfileSummary {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	selected := selectProfiles(profileIDs)
	out := make([]DetectedProfileSummary, 0, len(selected))
	for _, p := range selected {
		var installed []string
		for _, bin := range p.Commands {
			if _, err := lookPath(bin); err == nil {
				installed = append(installed, bin)
			}
		}
		out = append(out, DetectedProfileSummary{
			ID:                p.ID,
			Categories:        slices.Clone(p.Categories),
			InstalledCommands: installed,
			NetworkClass:      p.NetworkClass,
			OptIn:             p.OptIn,
		})
	}
	return out
}

// ValidateCommandForCategory verifies that argv[0] is permitted for the requested lifecycle
// category under the selected profiles (supporting safe workspace-local wrappers like ./gradlew
// when wsRoot is supplied and symlink-free).
func ValidateCommandForCategory(wsRoot string, argv []string, category CommandCategory, profileIDs []string, custom []CustomCommandSpec) error {
	if len(argv) == 0 {
		return fmt.Errorf("argv must not be empty")
	}
	bin := strings.TrimSpace(argv[0])
	if bin == "" || bin != argv[0] {
		return fmt.Errorf("argv[0] must be a non-empty binary name without surrounding whitespace")
	}
	for _, a := range argv {
		if strings.ContainsRune(a, '\x00') {
			return fmt.Errorf("command argument contains null byte")
		}
	}

	selected := selectProfiles(profileIDs)
	// Safe workspace-relative wrapper scripts (e.g. ./gradlew, ./mvnw) must match an exact allowlist
	// and reside as a regular file inside wsRoot without symlink traversal.
	if strings.HasPrefix(bin, "./") || strings.HasPrefix(bin, `.\`) {
		normWrap := "./" + strings.TrimPrefix(strings.ReplaceAll(bin, `\`, "/"), "./")
		for _, p := range selected {
			if !slices.Contains(p.Categories, category) || !slices.Contains(p.WrapperScripts, normWrap) {
				continue
			}
			if strings.TrimSpace(wsRoot) == "" {
				return fmt.Errorf("wrapper script %q requires a workspace root", bin)
			}
			rel := strings.TrimPrefix(normWrap, "./")
			if err := verifyRegularWorkspaceFile(wsRoot, rel); err != nil {
				return fmt.Errorf("wrapper script %q rejected: %w", bin, err)
			}
			return nil
		}
		return fmt.Errorf("wrapper script %q is not allowlisted for category %q", bin, category)
	}

	if strings.ContainsAny(bin, `/\`) {
		return fmt.Errorf("argv[0] %q must be a bare command name or allowlisted workspace wrapper", bin)
	}
	normBin := strings.ToLower(bin)
	if strings.EqualFold(filepath.Ext(bin), ".exe") {
		normBin = strings.ToLower(strings.TrimSuffix(bin, filepath.Ext(bin)))
	}
	for _, p := range selected {
		if !slices.Contains(p.Categories, category) {
			continue
		}
		for _, c := range p.Commands {
			if strings.EqualFold(normBin, c) {
				return nil
			}
		}
	}
	for _, c := range custom {
		if !strings.EqualFold(normBin, strings.TrimSpace(c.Name)) {
			continue
		}
		if len(c.Categories) == 0 || slices.Contains(c.Categories, category) {
			return nil
		}
	}
	return fmt.Errorf("command %q is not in allowlisted profiles for category %q", bin, category)
}

// ValidateProfileIDs ensures every configured profile ID is recognized (or "all").
func ValidateProfileIDs(profileIDs []string) error {
	known := make(map[string]bool)
	for _, p := range BuiltinCommandProfiles() {
		known[p.ID] = true
	}
	for _, raw := range profileIDs {
		id := strings.ToLower(strings.TrimSpace(raw))
		if id == "" {
			return fmt.Errorf("command_profiles entry must not be empty")
		}
		if id == "all" {
			continue
		}
		if !known[id] {
			return fmt.Errorf("unknown command profile %q", raw)
		}
	}
	return nil
}

// ValidateCustomCommands checks user-defined command specs for path traversal,
// unsafe Windows script shims, invalid categories, and invalid risk tiers.
func ValidateCustomCommands(custom []CustomCommandSpec) error {
	validCats := []CommandCategory{
		CategoryEnv, CategoryDeps, CategoryBuild, CategoryTest,
		CategoryQuality, CategoryCheck, CategoryVCS, CategoryWorkflow,
		CategoryRelease, CategoryDiag,
	}
	for i, c := range custom {
		name := strings.TrimSpace(c.Name)
		if name == "" || name != c.Name {
			return fmt.Errorf("custom_commands[%d].name must be non-empty without surrounding whitespace", i)
		}
		if strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, '\x00') {
			return fmt.Errorf("custom_commands[%d].name %q must be a bare binary name", i, name)
		}
		ext := strings.ToLower(filepath.Ext(name))
		if ext == ".cmd" || ext == ".bat" || ext == ".ps1" || ext == ".vbs" || ext == ".js" || ext == ".hta" {
			return fmt.Errorf("custom_commands[%d].name %q uses unsafe Windows script shim", i, name)
		}
		for _, cat := range c.Categories {
			if !slices.Contains(validCats, cat) {
				return fmt.Errorf("custom_commands[%d] invalid category %q", i, cat)
			}
		}
		if tier := strings.ToUpper(strings.TrimSpace(c.RiskTier)); tier != "" && tier != "A" && tier != "B" && tier != "C" {
			return fmt.Errorf("custom_commands[%d] invalid risk_tier %q (expected A, B, or C)", i, c.RiskTier)
		}
	}
	return nil
}

func verifyRegularWorkspaceFile(wsRoot, rel string) error {
	root, err := os.OpenRoot(wsRoot)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := workspace.CheckNoSymlinkPrefix(root, rel); err != nil {
		return err
	}
	info, err := root.Stat(rel)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%q is not a regular file", rel)
	}
	return nil
}
