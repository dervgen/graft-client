package devenv

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/sandbox"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/atomicfile"
)

const (
	bazelrcUserFileName  = ".bazelrc.user"
	bazelrcManagedHeader = "# Managed by graft init-env (excluded via .git/info/exclude)"
	prewarmStepTimeout   = 4 * time.Minute
	maxStepOutputRunes   = 1024
)

// InitWorkspaceRequest configures host-side dev environment setup for an isolated workspace.
type InitWorkspaceRequest struct {
	ConfigureBazelRC         *bool    `json:"configure_bazelrc,omitempty"`
	WorkspaceID              string   `json:"workspace_id"`
	WorkspaceRoot            string   `json:"-"`
	BazelVersion             string   `json:"bazel_version,omitempty"`
	Profiles                 []string `json:"profiles,omitempty"`
	Prewarm                  bool     `json:"prewarm,omitempty"`
	InstallMissingToolchains bool     `json:"install_missing_toolchains,omitempty"`
}

// InitStepResult reports the outcome of one workspace initialization or prewarm step.
type InitStepResult struct {
	Profile    string `json:"profile"`
	Action     string `json:"action"`
	Command    string `json:"command,omitempty"`
	Status     string `json:"status"`
	Message    string `json:"message,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// InitWorkspaceResult summarizes detected manifests, generated configs, toolchain availability,
// cache bindings, and optional dependency prewarm steps.
type InitWorkspaceResult struct {
	CacheMounts       map[string]string `json:"cache_mounts"`
	WorkspaceID       string            `json:"workspace_id"`
	BazelVersion      string            `json:"bazel_version,omitempty"`
	BazelRCPath       string            `json:"bazelrc_path,omitempty"`
	Profiles          []string          `json:"profiles"`
	DetectedManifests []string          `json:"detected_manifests,omitempty"`
	Toolchains        []ToolchainInfo   `json:"toolchains"`
	Steps             []InitStepResult  `json:"steps"`
	Warnings          []string          `json:"warnings,omitempty"`
	BazelRCConfigured bool              `json:"bazelrc_configured"`
	Ready             bool              `json:"ready"`
}

// InitWorkspaceEnv configures shared caches, workspace-local Bazel settings (.bazelrc.user
// hidden from git status via .git/info/exclude), optional managed toolchain installs, and
// strictly allowlisted host-side dependency prewarming (never executing arbitrary repo scripts).
func (m *Manager) InitWorkspaceEnv(ctx context.Context, req InitWorkspaceRequest) (InitWorkspaceResult, error) {
	if m == nil {
		return InitWorkspaceResult{}, fmt.Errorf("%w: devenv manager unavailable", ErrInvalidRequest)
	}
	wsRoot := strings.TrimSpace(req.WorkspaceRoot)
	if wsRoot == "" {
		return InitWorkspaceResult{}, fmt.Errorf("%w: workspace root is required", ErrInvalidRequest)
	}
	if err := m.EnsureLayout(); err != nil {
		return InitWorkspaceResult{}, err
	}

	root, err := os.OpenRoot(wsRoot)
	if err != nil {
		return InitWorkspaceResult{}, fmt.Errorf("open workspace root: %w", err)
	}
	defer func() { _ = root.Close() }()

	manifests, detectedProfiles, detectedBazelVer := detectWorkspaceManifests(root)
	profiles, err := resolveProfiles(req.Profiles, detectedProfiles)
	if err != nil {
		return InitWorkspaceResult{}, err
	}

	profileSet := make(map[string]bool, len(profiles))
	for _, p := range profiles {
		profileSet[p] = true
	}

	bazelVer := strings.TrimSpace(req.BazelVersion)
	if bazelVer == "" {
		bazelVer = detectedBazelVer
	}
	if bazelVer == "" && profileSet["bazel"] {
		bazelVer = DefaultBazelVersion
	}
	if bazelVer != "" && !validVersionRe.MatchString(bazelVer) {
		return InitWorkspaceResult{}, fmt.Errorf("%w: invalid bazel_version %q", ErrInvalidRequest, bazelVer)
	}

	res := InitWorkspaceResult{
		WorkspaceID:       req.WorkspaceID,
		Profiles:          profiles,
		DetectedManifests: manifests,
		BazelVersion:      bazelVer,
		CacheMounts: map[string]string{
			"gomod":            SandboxMountCacheRoot + "/gomod",
			"go_gocache":       SandboxMountCacheRoot + "/go/gocache",
			"go_golangci_lint": SandboxMountCacheRoot + "/go/golangci-lint",
			"bazel_disk_cache": SandboxMountCacheRoot + "/bazel/disk_cache",
			"bazel_repo_cache": SandboxMountCacheRoot + "/bazel/repo_cache",
			"bazel_distdir":    SandboxMountCacheRoot + "/bazel/distdir",
			"cpp_ccache":       SandboxMountCacheRoot + "/cpp/ccache",
			"npm_pnpm_store":   SandboxMountCacheRoot + "/npm/pnpm-store",
			"npm_corepack":     SandboxMountCacheRoot + "/npm/corepack",
			"python_uv":        SandboxMountCacheRoot + "/python/uv",
			"python_pip":       SandboxMountCacheRoot + "/python/pip",
		},
		Ready: true,
	}

	// Step 1: Optionally install missing managed toolchains for active profiles (non-root DataDir/toolchains).
	if req.InstallMissingToolchains {
		for _, toolName := range requiredToolsForProfiles(profiles) {
			binPath, _ := m.LookupBinary(primaryBinName(toolName))
			if binPath != "" {
				continue
			}
			ver := ""
			if toolName == "bazel" && bazelVer != "" {
				ver = bazelVer
			}
			st := time.Now()
			inst, instErr := m.InstallToolchain(ctx, InstallToolchainRequest{
				Name:    toolName,
				Version: ver,
			})
			if instErr != nil {
				res.Steps = append(res.Steps, InitStepResult{
					Profile:    toolName,
					Action:     "install_toolchain",
					Status:     "warn",
					DurationMS: time.Since(st).Milliseconds(),
					Message:    instErr.Error(),
				})
				res.Warnings = append(res.Warnings, fmt.Sprintf("failed to install %s: %v", toolName, instErr))
				res.Ready = false
			} else {
				res.Steps = append(res.Steps, InitStepResult{
					Profile:    toolName,
					Action:     "install_toolchain",
					Status:     "ok",
					DurationMS: time.Since(st).Milliseconds(),
					Message:    fmt.Sprintf("installed %s %s to %s", inst.Name, inst.Version, inst.InstallDir),
				})
			}
		}
	}

	// Step 2: Configure local .bazelrc.user (with disk_cache, repo_cache, distdir, BCR, and sandbox-safe flags).
	configureBazel := profileSet["bazel"]
	if req.ConfigureBazelRC != nil {
		configureBazel = *req.ConfigureBazelRC
	}
	if configureBazel {
		st := time.Now()
		if cfgErr := m.writeWorkspaceBazelRC(ctx, root, wsRoot, bazelVer, profileSet["llvm"]); cfgErr != nil {
			res.Steps = append(res.Steps, InitStepResult{
				Profile:    "bazel",
				Action:     "configure_bazelrc",
				Status:     "failed",
				DurationMS: time.Since(st).Milliseconds(),
				Message:    cfgErr.Error(),
			})
			res.Warnings = append(res.Warnings, cfgErr.Error())
			res.Ready = false
		} else {
			res.BazelRCPath = bazelrcUserFileName
			res.BazelRCConfigured = true
			res.Steps = append(res.Steps, InitStepResult{
				Profile:    "bazel",
				Action:     "configure_bazelrc",
				Status:     "ok",
				DurationMS: time.Since(st).Milliseconds(),
				Message:    fmt.Sprintf("wrote %s (bazel=%s, disk_cache+distdir+BCR) and excluded from git status", bazelrcUserFileName, bazelVer),
			})
		}
	}

	// Step 3: Safe host-side dependency prewarming (zero arbitrary repo scripts).
	if req.Prewarm {
		cachePaths := m.CachePaths()
		if profileSet["go"] && hasFile(root, "go.mod") {
			res.Steps = append(res.Steps, m.prewarmGo(ctx, wsRoot, cachePaths))
		}
		if profileSet["bazel"] && (hasFile(root, "MODULE.bazel") || hasFile(root, "WORKSPACE.bazel") || hasFile(root, "WORKSPACE")) {
			res.Steps = append(res.Steps, m.prewarmBazel(ctx, wsRoot, cachePaths))
		}
		if profileSet["npm"] && (hasFile(root, "package.json") || hasFile(root, "web/package.json")) {
			res.Steps = append(res.Steps, m.prewarmNPM(ctx, root, wsRoot, cachePaths))
		}
		if profileSet["python"] && (hasFile(root, "pyproject.toml") || hasFile(root, "requirements.txt")) {
			res.Steps = append(res.Steps, m.prewarmPython(ctx, root, wsRoot, cachePaths))
		}
		if profileSet["llvm"] {
			res.Steps = append(res.Steps, m.checkLLVMReady(cachePaths))
		}
	}

	// Step 4: Probe active toolchain status for the selected profiles.
	status := m.Status(ctx)
	res.Toolchains = filterToolchainsForProfiles(status.Toolchains, profiles)
	for _, tc := range res.Toolchains {
		if !tc.Available && isPrimaryToolForProfile(tc.Name, profileSet) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("toolchain %q (%s) is missing on host/managed toolchains", tc.Name, tc.DesiredVersion))
			res.Ready = false
		}
	}
	for _, step := range res.Steps {
		if step.Status == "failed" {
			res.Ready = false
		}
	}

	return res, nil
}

func detectWorkspaceManifests(root *os.Root) (manifests []string, profiles []string, bazelVersion string) {
	profSet := make(map[string]bool)
	addManifest := func(name, profile string) {
		if hasFile(root, name) {
			manifests = append(manifests, name)
			if profile != "" {
				profSet[profile] = true
			}
		}
	}

	addManifest(".bazelversion", "bazel")
	addManifest("MODULE.bazel", "bazel")
	addManifest("WORKSPACE.bazel", "bazel")
	addManifest("WORKSPACE", "bazel")
	addManifest(".bazelrc", "bazel")
	addManifest("go.mod", "go")
	addManifest("package.json", "npm")
	addManifest("pnpm-lock.yaml", "npm")
	addManifest("pyproject.toml", "python")
	addManifest(".python-version", "python")
	addManifest("requirements.txt", "python")
	addManifest("CMakeLists.txt", "llvm")
	addManifest(".clang-format", "llvm")
	addManifest(".clang-tidy", "llvm")

	if hasFile(root, "web/package.json") {
		manifests = append(manifests, "web/package.json")
		profSet["npm"] = true
	}

	if data, err := root.ReadFile(".bazelversion"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") && validVersionRe.MatchString(trimmed) {
				bazelVersion = trimmed
				break
			}
		}
	}

	for _, p := range []string{"bazel", "go", "npm", "python", "llvm"} {
		if profSet[p] {
			profiles = append(profiles, p)
		}
	}
	return manifests, profiles, bazelVersion
}

func resolveProfiles(requested, detected []string) ([]string, error) {
	if len(requested) == 0 {
		if len(detected) > 0 {
			return detected, nil
		}
		return []string{"bazel", "go", "npm", "python", "llvm"}, nil
	}
	valid := map[string]bool{
		"bazel":  true,
		"go":     true,
		"npm":    true,
		"python": true,
		"llvm":   true,
	}
	outSet := make(map[string]bool)
	for _, raw := range requested {
		p := strings.ToLower(strings.TrimSpace(raw))
		switch p {
		case "":
			continue
		case "auto":
			for _, d := range detected {
				outSet[d] = true
			}
		case "all":
			for k := range valid {
				outSet[k] = true
			}
		case "pnpm", "node":
			outSet["npm"] = true
		case "uv", "py":
			outSet["python"] = true
		case "cpp", "c++", "clang":
			outSet["llvm"] = true
		default:
			if !valid[p] {
				return nil, fmt.Errorf("%w: unsupported profile %q (valid: auto, all, bazel, go, npm, python, llvm)", ErrInvalidRequest, raw)
			}
			outSet[p] = true
		}
	}
	if len(outSet) == 0 {
		return []string{"bazel", "go", "npm", "python", "llvm"}, nil
	}
	out := make([]string, 0, len(outSet))
	for _, k := range []string{"bazel", "go", "npm", "python", "llvm"} {
		if outSet[k] {
			out = append(out, k)
		}
	}
	return out, nil
}

func requiredToolsForProfiles(profiles []string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(t string) {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	for _, p := range profiles {
		switch p {
		case "bazel":
			add("bazel")
		case "go":
			add("go")
		case "npm":
			add("node")
			add("pnpm")
		case "python":
			add("uv")
		case "llvm":
			add("llvm")
		}
	}
	return out
}

func filterToolchainsForProfiles(all []ToolchainInfo, profiles []string) []ToolchainInfo {
	want := make(map[string]bool)
	for _, p := range profiles {
		switch p {
		case "bazel":
			want["bazel"] = true
		case "go":
			want["go"] = true
			want["golangci-lint"] = true
			want["just"] = true
		case "npm":
			want["node"] = true
			want["pnpm"] = true
			want["npm"] = true
		case "python":
			want["python"] = true
			want["uv"] = true
		case "llvm":
			want["llvm"] = true
			want["clang-format"] = true
			want["clang-tidy"] = true
			want["ccache"] = true
		}
	}
	out := make([]ToolchainInfo, 0, len(want))
	for _, tc := range all {
		if want[tc.Name] {
			out = append(out, tc)
		}
	}
	return out
}

func isPrimaryToolForProfile(toolName string, profiles map[string]bool) bool {
	switch toolName {
	case "bazel":
		return profiles["bazel"]
	case "go":
		return profiles["go"]
	case "node":
		return profiles["npm"]
	case "python":
		return profiles["python"]
	case "llvm":
		return profiles["llvm"]
	default:
		return false
	}
}

func (m *Manager) writeWorkspaceBazelRC(ctx context.Context, root *os.Root, wsRoot, bazelVer string, includeLLVM bool) error {
	if info, err := root.Lstat(bazelrcUserFileName); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
			return fmt.Errorf("%s is not a regular file", bazelrcUserFileName)
		}
	}

	var b strings.Builder
	b.WriteString(bazelrcManagedHeader + "\n")
	if bazelVer != "" {
		fmt.Fprintf(&b, "# Target Bazel version: %s\n", bazelVer)
	}
	b.WriteString("startup --output_user_root=/tmp/bazel-out\n")
	for _, reg := range m.cfg.Mirrors.BCRURLs {
		cleanReg, err := validateMirrorURL("BCRURLs", reg, m.cfg.AllowLoopbackURL)
		if err != nil {
			return fmt.Errorf("invalid BCR registry URL: %w", err)
		}
		if cleanReg != "" {
			fmt.Fprintf(&b, "common --registry=%s\n", cleanReg)
		}
	}
	cacheRoot := SandboxMountCacheRoot
	if m.cfg.UseHostCachePaths {
		cacheRoot = m.CacheDir()
	}
	fmt.Fprintf(&b, "build --disk_cache=%s/bazel/disk_cache\n", cacheRoot)
	fmt.Fprintf(&b, "common --repository_cache=%s/bazel/repo_cache\n", cacheRoot)
	fmt.Fprintf(&b, "common --distdir=%s/bazel/distdir\n", cacheRoot)
	if !m.cfg.UseHostCachePaths {
		// Sandboxed bwrap mounts shared caches read-only; disable local uploads so cache hits work
		// without EROFS, and redirect Bazel 9 repo_contents_cache to writable /tmp to avoid lock errors.
		b.WriteString("build --noremote_upload_local_results\n")
		b.WriteString("common --repo_contents_cache=/tmp/bazel-repo-contents\n")
	}
	if includeLLVM {
		if clangPath, _ := m.LookupBinary("clang"); clangPath != "" {
			fmt.Fprintf(&b, "build --action_env=CC=%s\n", clangPath)
		}
		if clangXXPath, _ := m.LookupBinary("clang++"); clangXXPath != "" {
			fmt.Fprintf(&b, "build --action_env=CXX=%s\n", clangXXPath)
		}
	}

	// Hide generated .bazelrc.user from git status/diff/pull using .git/info/exclude before writing the file.
	if err := ensureGitInfoExclude(ctx, wsRoot, bazelrcUserFileName); err != nil {
		return fmt.Errorf("update .git/info/exclude for %s: %w", bazelrcUserFileName, err)
	}

	// Write .bazelrc.user atomically inside the pinned os.Root without closing caller's root handle.
	tmpName := fmt.Sprintf(".%s.tmp-%d", bazelrcUserFileName, time.Now().UTC().UnixNano())
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("create temp %s: %w", bazelrcUserFileName, err)
	}
	if _, err := f.WriteString(b.String()); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpName)
		return fmt.Errorf("write %s content: %w", bazelrcUserFileName, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpName)
		return fmt.Errorf("sync %s: %w", bazelrcUserFileName, err)
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpName)
		return fmt.Errorf("close %s: %w", bazelrcUserFileName, err)
	}
	if err := root.Rename(tmpName, bazelrcUserFileName); err != nil {
		_ = root.Remove(tmpName)
		return fmt.Errorf("rename %s: %w", bazelrcUserFileName, err)
	}
	_ = atomicfile.SyncDir(wsRoot)
	return nil
}

func ensureGitInfoExclude(ctx context.Context, wsRoot, pattern string) error {
	excludeFile, ok := workspace.ResolveGitSubpath(ctx, wsRoot, "info/exclude")
	if !ok {
		// Fallback for non-git or synthetic directory-only .git fixtures in unit tests.
		gitPath := filepath.Join(wsRoot, ".git")
		info, err := os.Stat(gitPath)
		if err != nil || !info.IsDir() {
			return nil //nolint:nilerr // non-git workspace does not require .git/info/exclude
		}
		excludeFile = filepath.Join(gitPath, "info", "exclude")
	}
	if err := os.MkdirAll(filepath.Dir(excludeFile), 0o750); err != nil {
		return err
	}
	existing, rErr := os.ReadFile(excludeFile)
	if rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
		return rErr
	}
	for _, line := range strings.Split(string(existing), "\n") {
		if strings.TrimSpace(line) == pattern {
			return nil
		}
	}
	var buf bytes.Buffer
	buf.Write(existing)
	if len(existing) > 0 && existing[len(existing)-1] != '\n' {
		buf.WriteByte('\n')
	}
	buf.WriteString(pattern + "\n")
	return atomicfile.WriteFile(excludeFile, buf.Bytes(), 0o755, 0o644)
}

func (m *Manager) prewarmGo(ctx context.Context, wsRoot string, cachePaths map[string]string) InitStepResult {
	goBin, _ := m.LookupBinary("go")
	if goBin == "" {
		return InitStepResult{Profile: "go", Action: "prewarm", Status: "skipped", Message: "go binary not found"}
	}
	env := m.basePrewarmEnv(cachePaths)
	env = append(env,
		"GOPROXY="+m.cfg.Mirrors.GoProxy,
		"GOTOOLCHAIN=local",
		"CGO_ENABLED=0",
	)
	return m.runPrewarmCommand(ctx, "go", wsRoot, wsRoot, env, goBin, "mod", "download")
}

func (m *Manager) prewarmBazel(ctx context.Context, wsRoot string, cachePaths map[string]string) InitStepResult {
	st := time.Now()
	if m != nil && m.cfg.DisableBazelPrewarm {
		return InitStepResult{Profile: "bazel", Action: "prewarm", Status: "skipped", DurationMS: time.Since(st).Milliseconds(), Message: "bazel prewarm disabled by server policy"}
	}
	bazelBin, _ := m.LookupBinary("bazel")
	if bazelBin == "" {
		bazelBin, _ = m.LookupBinary("bazelisk")
	}
	if bazelBin == "" {
		return InitStepResult{Profile: "bazel", Action: "prewarm", Status: "skipped", DurationMS: time.Since(st).Milliseconds(), Message: "bazel/bazelisk binary not found"}
	}
	outBase := filepath.Join(cachePaths["bazel_outputs"], "prewarm")
	_ = os.MkdirAll(outBase, 0o750)
	env := m.basePrewarmEnv(cachePaths)
	if strings.TrimSpace(m.cfg.Mirrors.BazelMirrorURL) != "" {
		env = append(env, "BAZELISK_BASE_URL="+strings.TrimSpace(m.cfg.Mirrors.BazelMirrorURL))
	}
	args := []string{
		"--output_user_root=" + outBase,
		"fetch",
		"--repository_cache=" + cachePaths["bazel_repo_cache"],
		"--distdir=" + cachePaths["bazel_distdir"],
		"--disk_cache=" + cachePaths["bazel_disk_cache"],
		"--remote_upload_local_results=false",
	}
	for _, reg := range m.cfg.Mirrors.BCRURLs {
		if strings.TrimSpace(reg) != "" {
			args = append(args, "--registry="+strings.TrimSpace(reg))
		}
	}
	args = append(args, "//...")
	return m.runPrewarmCommand(ctx, "bazel", wsRoot, wsRoot, env, bazelBin, args...)
}

func (m *Manager) prewarmNPM(ctx context.Context, root *os.Root, wsRoot string, cachePaths map[string]string) InitStepResult {
	pkgDir := wsRoot
	relPrefix := ""
	if !hasFile(root, "package.json") && hasFile(root, "web/package.json") {
		pkgDir = filepath.Join(wsRoot, "web")
		relPrefix = "web/"
	}
	env := m.basePrewarmEnv(cachePaths)
	env = append(env,
		"npm_config_registry="+m.cfg.Mirrors.NPMRegistry,
		"npm_config_ignore_scripts=true",
		"npm_config_userconfig=/dev/null",
	)
	if hasFile(root, relPrefix+"pnpm-lock.yaml") {
		if pnpmBin, _ := m.LookupBinary("pnpm"); pnpmBin != "" {
			// pnpm fetch populates the content-addressable store without running package scripts.
			return m.runPrewarmCommand(ctx, "npm", wsRoot, pkgDir, env, pnpmBin, "fetch", "--store-dir", cachePaths["npm_pnpm_store"], "--ignore-scripts")
		}
	}
	if npmBin, _ := m.LookupBinary("npm"); npmBin != "" && hasFile(root, relPrefix+"package-lock.json") {
		return m.runPrewarmCommand(ctx, "npm", wsRoot, pkgDir, env, npmBin, "ci", "--ignore-scripts", "--cache", cachePaths["npm_cache"])
	}
	return InitStepResult{Profile: "npm", Action: "prewarm", Status: "skipped", Message: "pnpm/npm or lockfile not found"}
}

func (m *Manager) prewarmPython(ctx context.Context, root *os.Root, wsRoot string, cachePaths map[string]string) InitStepResult {
	env := m.basePrewarmEnv(cachePaths)
	env = append(env, "UV_INDEX_URL="+m.cfg.Mirrors.PyPIIndexURL)
	if uvBin, _ := m.LookupBinary("uv"); uvBin != "" && hasFile(root, "uv.lock") {
		return m.runPrewarmCommand(ctx, "python", wsRoot, wsRoot, env, uvBin, "sync", "--frozen", "--no-install-project", "--no-build", "--cache-dir", cachePaths["python_uv"])
	}
	return InitStepResult{Profile: "python", Action: "prewarm", Status: "skipped", Message: "uv + uv.lock required for safe lockfile-only Python prewarm"}
}

func (m *Manager) checkLLVMReady(cachePaths map[string]string) InitStepResult {
	clangPath, src := m.LookupBinary("clang")
	if clangPath == "" {
		return InitStepResult{Profile: "llvm", Action: "verify", Status: "warn", Message: "clang not installed; install managed LLVM or host clang"}
	}
	return InitStepResult{
		Profile: "llvm",
		Action:  "verify",
		Status:  "ok",
		Message: fmt.Sprintf("clang ready (%s: %s); ccache dir %s", src, clangPath, cachePaths["cpp_ccache"]),
	}
}

func (m *Manager) basePrewarmEnv(cachePaths map[string]string) []string {
	return []string{
		"PATH=" + m.HostPathEnv(),
		"HOME=" + m.CacheDir(),
		"NO_COLOR=1",
		"TERM=dumb",
		"CI=true",
		"GOMODCACHE=" + cachePaths["go_gomod"],
		"GOCACHE=" + cachePaths["go_gocache"],
		"CCACHE_DIR=" + cachePaths["cpp_ccache"],
		"npm_config_cache=" + cachePaths["npm_cache"],
		"npm_config_store_dir=" + cachePaths["npm_pnpm_store"],
		"COREPACK_HOME=" + cachePaths["npm_corepack"],
		"COREPACK_ENABLE_DOWNLOAD_PROMPT=0",
		"UV_CACHE_DIR=" + cachePaths["python_uv"],
		"PIP_CACHE_DIR=" + cachePaths["python_pip"],
		"BAZELISK_HOME=" + cachePaths["bazel_bazelisk"],
	}
}

const maxPrewarmOutputBytes = 64 * 1024

type boundedBuffer struct {
	buf       bytes.Buffer
	maxBytes  int
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.maxBytes <= 0 {
		return len(p), nil
	}
	rem := b.maxBytes - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = b.buf.Write(p[:rem])
			b.truncated = true
		} else {
			_, _ = b.buf.Write(p)
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

func (m *Manager) lookupBwrap() string {
	if m != nil && m.cfg.LookupBwrap != nil {
		return strings.TrimSpace(m.cfg.LookupBwrap())
	}
	p, err := exec.LookPath("bwrap")
	if err != nil {
		return ""
	}
	return p
}

type prewarmBwrapOpts struct {
	SanitizedTempDir string
	ProxySocketPath  string
	BridgeBin        string
	BridgePrefixArgs []string
	OmitTmpfsSize    bool
}

// buildPrewarmBwrapArgs builds a filesystem-isolated bubblewrap invocation for dependency prewarming.
// When paired with a host SSRFProxy + NetBridgeBinary, `--unshare-net` physically isolates the
// sandbox from host loopback/IMDS while still permitting public package downloads via the proxy.
func (m *Manager) buildPrewarmBwrapArgs(wsRoot, workDir, bin string, binArgs []string) ([]string, error) {
	return m.buildPrewarmBwrapArgsWithOpts(wsRoot, workDir, bin, binArgs, prewarmBwrapOpts{})
}

func (m *Manager) buildPrewarmBwrapArgsWithOpts(wsRoot, workDir, bin string, binArgs []string, opts prewarmBwrapOpts) ([]string, error) {
	cleanWS := filepath.Clean(strings.TrimSpace(wsRoot))
	cleanDir := filepath.Clean(strings.TrimSpace(workDir))
	if cleanWS == "" || !filepath.IsAbs(cleanWS) {
		return nil, fmt.Errorf("%w: workspace root must be an absolute path", ErrInvalidRequest)
	}
	if cleanDir == "" || !filepath.IsAbs(cleanDir) {
		cleanDir = cleanWS
	}

	useNetBridge := strings.TrimSpace(opts.ProxySocketPath) != "" && strings.TrimSpace(opts.BridgeBin) != ""
	args := sandbox.BaseIsolationArgs(sandbox.BaseOptions{
		ClearEnv:       true,
		UnshareNet:     useNetBridge,
		TmpfsSizeBytes: "2147483648",
		OmitTmpfsSize:  opts.OmitTmpfsSize,
	})

	for _, sysDir := range []string{"/usr", "/lib", "/lib64", "/bin", "/sbin", "/opt"} {
		if _, err := os.Stat(sysDir); err == nil {
			args = append(args, "--ro-bind-try", sysDir, sysDir)
		}
	}
	for _, etcPath := range []string{
		"/etc/ssl",
		"/etc/ca-certificates",
		"/etc/pki",
		"/etc/resolv.conf",
		"/etc/hosts",
		"/etc/nsswitch.conf",
		"/etc/passwd",
		"/etc/group",
		"/etc/localtime",
		"/etc/alternatives",
		"/etc/ld.so.cache",
		"/etc/ld.so.conf",
		"/etc/ld.so.conf.d",
	} {
		if _, err := os.Stat(etcPath); err == nil {
			args = append(args, "--ro-bind-try", etcPath, etcPath)
		}
	}

	tcDir := filepath.Clean(m.ToolchainsDir())
	if info, err := os.Lstat(tcDir); err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
		args = append(args, "--ro-bind-try", tcDir, tcDir)
	}

	cacheDir := filepath.Clean(m.CacheDir())
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		return nil, fmt.Errorf("prepare cache dir: %w", err)
	}
	args = append(args, "--bind", cacheDir, cacheDir)

	gomodDir := filepath.Clean(m.GomodCacheDir())
	if gomodDir != "" && !isPathWithin(gomodDir, cacheDir) {
		if err := os.MkdirAll(gomodDir, 0o750); err != nil {
			return nil, fmt.Errorf("prepare gomod cache dir: %w", err)
		}
		args = append(args, "--bind", gomodDir, gomodDir)
	}

	binDir := filepath.Clean(filepath.Dir(bin))
	if filepath.IsAbs(binDir) && !isCoveredByPrewarmMounts(binDir, tcDir, cacheDir, gomodDir, cleanWS) {
		if info, err := os.Lstat(binDir); err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
			args = append(args, "--ro-bind-try", binDir, binDir)
		}
	}

	if useNetBridge {
		bridgeClean := filepath.Clean(opts.BridgeBin)
		args = append(args,
			"--bind", filepath.Clean(opts.ProxySocketPath), sandbox.ContainerProxySocketPath,
			"--ro-bind", bridgeClean, sandbox.ContainerNetBridgePath,
		)
	}

	args = append(args, "--bind", cleanWS, cleanWS)

	// Isolate top-level .git metadata (case-insensitive) and recursively mask nested .git
	// and sensitive files (with safe .npmrc projection) via the unified sandbox builder.
	var err error
	args, err = sandbox.AppendTopLevelGitMask(args, cleanWS, cleanWS, false, false, opts.OmitTmpfsSize)
	if err != nil {
		return nil, err
	}
	maskArgs, err := sandbox.CollectSensitiveMasks(cleanWS, cleanWS, false, opts.SanitizedTempDir, opts.OmitTmpfsSize)
	if err != nil {
		return nil, err
	}
	args = append(args, maskArgs...)

	args = append(args, "--chdir", cleanDir, "--")
	if useNetBridge {
		args = append(args, sandbox.ContainerNetBridgePath)
		args = append(args, opts.BridgePrefixArgs...)
		args = append(args, "--uds", sandbox.ContainerProxySocketPath, "--")
	}
	args = append(args, bin)
	args = append(args, binArgs...)
	return args, nil
}

func isPathWithin(path, root string) bool {
	if root == "" {
		return false
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func isCoveredByPrewarmMounts(dir, tcDir, cacheDir, gomodDir, wsRoot string) bool {
	for _, root := range []string{"/usr", "/lib", "/lib64", "/bin", "/sbin", "/opt", tcDir, cacheDir, gomodDir, wsRoot} {
		if isPathWithin(dir, root) {
			return true
		}
	}
	return false
}

func (m *Manager) runPrewarmCommand(ctx context.Context, profile, wsRoot, dir string, env []string, bin string, args ...string) InitStepResult {
	st := time.Now()
	pctx, cancel := context.WithTimeout(ctx, prewarmStepTimeout)
	defer cancel()

	cmdLabel := filepath.Base(bin) + " " + strings.Join(args, " ")
	if m != nil {
		// Prevent concurrent cache GC from deleting or chmodding files under active prewarm runs.
		releaseCache := m.AcquireCacheReadLock()
		defer releaseCache()
	}
	var cmd *exec.Cmd
	if m != nil && !m.cfg.UseHostCachePaths {
		bwrapBin := m.lookupBwrap()
		if bwrapBin == "" {
			return InitStepResult{
				Profile:    profile,
				Action:     "prewarm",
				Command:    cmdLabel,
				Status:     "failed",
				DurationMS: time.Since(st).Milliseconds(),
				Message:    "refused unsandboxed host prewarm: bwrap binary not found (install bubblewrap or run with --unsafe-no-sandbox on loopback)",
			}
		}
		sanitizedDir, sErr := sandbox.CreateSanitizedTempDir()
		if sErr == nil {
			defer func() { _ = os.RemoveAll(sanitizedDir) }()
		}
		bOpts := prewarmBwrapOpts{
			OmitTmpfsSize:    !workspace.BwrapSupportsTmpfsSize(bwrapBin),
			SanitizedTempDir: sanitizedDir,
		}
		if !sandbox.PrewarmDirectNetEnabled(m.cfg.PrewarmDirectNet) && strings.TrimSpace(m.cfg.NetBridgeBinary) != "" {
			if stBridge, stErr := os.Stat(m.cfg.NetBridgeBinary); stErr == nil && stBridge.Mode().IsRegular() {
				proxyDir, pDirErr := os.MkdirTemp("", "graft-prewarm-proxy-*")
				if pDirErr == nil {
					_ = os.Chmod(proxyDir, 0o700) //nolint:gosec // directory requires rwx (0700)
					defer func() { _ = os.RemoveAll(proxyDir) }()
					proxySock := filepath.Join(proxyDir, "proxy.sock")
					proxy, pErr := sandbox.StartSSRFProxy(pctx, proxySock, sandbox.SSRFProxyOptions{})
					if pErr == nil {
						defer func() { _ = proxy.Close() }()
						bOpts.ProxySocketPath = proxySock
						bOpts.BridgeBin = m.cfg.NetBridgeBinary
						bOpts.BridgePrefixArgs = m.cfg.NetBridgePrefixArgs
					}
				}
			}
		}
		bwrapArgs, err := m.buildPrewarmBwrapArgsWithOpts(wsRoot, dir, bin, args, bOpts)
		if err != nil {
			return InitStepResult{
				Profile:    profile,
				Action:     "prewarm",
				Command:    cmdLabel,
				Status:     "failed",
				DurationMS: time.Since(st).Milliseconds(),
				Message:    fmt.Sprintf("prepare bwrap prewarm sandbox: %v", err),
			}
		}
		// Inject allowlisted environment explicitly after `--clearenv`, ensuring USER/LOGNAME/HOME
		// and isolated per-run scratch caches are always populated inside bwrap (#437).
		var envArgs []string
		hasUser, hasLogname, hasHome, hasXDG, hasGoCache := false, false, false, false, false
		for _, kv := range env {
			if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
				switch k {
				case "USER":
					hasUser = true
				case "LOGNAME":
					hasLogname = true
				case "HOME":
					hasHome = true
				case "XDG_CACHE_HOME":
					hasXDG = true
				case "GOCACHE":
					hasGoCache = true
				}
				envArgs = append(envArgs, "--setenv", k, v)
			}
		}
		if !hasUser {
			envArgs = append(envArgs, "--setenv", "USER", "sandbox")
		}
		if !hasLogname {
			envArgs = append(envArgs, "--setenv", "LOGNAME", "sandbox")
		}
		if !hasHome {
			envArgs = append(envArgs, "--setenv", "HOME", "/tmp")
		}
		if !hasXDG {
			envArgs = append(envArgs, "--setenv", "XDG_CACHE_HOME", "/tmp/xdg-cache")
		}
		if !hasGoCache {
			envArgs = append(envArgs, "--setenv", "GOCACHE", "/tmp/gocache")
		}
		// Place --setenv flags immediately before `--chdir`.
		insertAt := len(bwrapArgs)
		for i, tok := range bwrapArgs {
			if tok == "--chdir" {
				insertAt = i
				break
			}
		}
		finalArgs := make([]string, 0, len(bwrapArgs)+len(envArgs))
		finalArgs = append(finalArgs, bwrapArgs[:insertAt]...)
		finalArgs = append(finalArgs, envArgs...)
		finalArgs = append(finalArgs, bwrapArgs[insertAt:]...)
		cmd = exec.CommandContext(pctx, bwrapBin, finalArgs...)
		cmd.Env = []string{}
	} else {
		cmd = exec.CommandContext(pctx, bin, args...)
		cmd.Dir = dir
		cmd.Env = env
	}
	workspace.ConfigureCommandCancellation(cmd, 2*time.Second)
	out := &boundedBuffer{maxBytes: maxPrewarmOutputBytes}
	cmd.Stdout = out
	cmd.Stderr = out

	err := cmd.Run()
	msg := trimRunes(strings.TrimSpace(out.buf.String()), maxStepOutputRunes)
	if err != nil {
		if msg == "" {
			msg = err.Error()
		} else {
			msg = fmt.Sprintf("%v: %s", err, msg)
		}
		return InitStepResult{
			Profile:    profile,
			Action:     "prewarm",
			Command:    cmdLabel,
			Status:     "failed",
			DurationMS: time.Since(st).Milliseconds(),
			Message:    msg,
		}
	}
	if msg == "" {
		msg = "ok"
	}
	return InitStepResult{
		Profile:    profile,
		Action:     "prewarm",
		Command:    cmdLabel,
		Status:     "ok",
		DurationMS: time.Since(st).Milliseconds(),
		Message:    msg,
	}
}

func hasFile(root *os.Root, rel string) bool {
	info, err := root.Stat(rel)
	return err == nil && !info.IsDir()
}

func trimRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "..."
}

// SortedCachePaths returns deterministic key order for display/logging.
func SortedCachePaths(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
