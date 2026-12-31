// Package devenv manages host & non-root DataDir toolchains (Bazel, Go, Node/pnpm,
// Python/uv, LLVM/C++), shared offline build caches, periodic LRU/TTL cache cleanup,
// and controlled workspace environment initialization.
package devenv

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/netguard"
)

const (
	// DefaultMaxCacheBytes is the default budget for shared build/dependency caches (32 GiB of 60 GiB total quota).
	DefaultMaxCacheBytes int64 = 32 << 30
	// DefaultCacheRetentionDays is the default TTL before unused cache files are evicted.
	DefaultCacheRetentionDays = 14
	// DefaultCacheGCInterval is the minimum interval between periodic cache GC runs in the background reaper.
	DefaultCacheGCInterval = 30 * time.Minute

	// DefaultBazelVersion is the pinned default Bazel version.
	DefaultBazelVersion = "9.4.0"
	// DefaultGoVersion is the pinned default Go toolchain version.
	DefaultGoVersion = "1.27.4"
	// DefaultNodeVersion is the pinned default Node.js version.
	DefaultNodeVersion = "22.23.5"
	// DefaultPnpmVersion is the pinned default pnpm version.
	DefaultPnpmVersion = "10.34.9"
	// DefaultPythonVersion is the pinned default Python version.
	DefaultPythonVersion = "3.12"
	// DefaultUVVersion is the pinned default uv version.
	DefaultUVVersion = "0.6.14"
	// DefaultLLVMVersion is the pinned default LLVM version.
	DefaultLLVMVersion = "19.1.7"

	// SandboxMountCacheRoot is the read-only mount root for shared caches inside Linux bwrap.
	SandboxMountCacheRoot = "/var/lib/graft/cache"
)

var (
	// ErrInvalidRequest indicates invalid toolchain, category, or workspace init parameters.
	ErrInvalidRequest = errors.New("devenv: invalid request")
	// ErrDownloadHostDenied indicates a download URL host is outside the configured allowlist.
	ErrDownloadHostDenied = errors.New("devenv: download host not allowed")
	// ErrChecksumMismatch indicates a downloaded archive or binary failed SHA-256 verification.
	ErrChecksumMismatch = errors.New("devenv: checksum mismatch")
	// ErrUnsupportedPlatform indicates an operation requires linux/amd64.
	ErrUnsupportedPlatform = errors.New("devenv: managed toolchain installation requires linux/amd64")

	validVersionRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}([.-][A-Za-z0-9._-]+)?$`)
)

// MirrorConfig defines optional private mirror overrides and upstream URLs for toolchains and caches.
type MirrorConfig struct {
	BazelMirrorURL string   `json:"bazel_mirror_url"`
	GoProxy        string   `json:"goproxy"`
	NPMRegistry    string   `json:"npm_registry"`
	ScopedNPMReg   string   `json:"scoped_npm_registry"`
	PyPIIndexURL   string   `json:"pypi_index_url"`
	LLVMBaseURL    string   `json:"llvm_base_url"`
	ToolsBaseURL   string   `json:"tools_base_url"`
	DistdirBaseURL string   `json:"distdir_base_url"`
	BCRURLs        []string `json:"bcr_urls"`
}

// DefaultMirrors returns neutral public upstream defaults with no vendor-specific mirrors.
func DefaultMirrors() MirrorConfig {
	return MirrorConfig{
		BCRURLs: []string{
			"https://bcr.bazel.build",
		},
		GoProxy:      "https://proxy.golang.org,direct",
		NPMRegistry:  "https://registry.npmjs.org",
		PyPIIndexURL: "https://pypi.org/simple/",
	}
}

var validDownloadHostRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)

func hasControlOrWhitespace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validateMirrorURL(field, raw string, allowLoopback bool) (string, error) {
	if strings.ContainsAny(raw, "\r\n") {
		return "", fmt.Errorf("%w: %s contains disallowed newline character", ErrInvalidRequest, field)
	}
	uStr := strings.TrimSpace(raw)
	if uStr == "" {
		return "", nil
	}
	if hasControlOrWhitespace(uStr) || strings.HasPrefix(uStr, "-") {
		return "", fmt.Errorf("%w: %s contains disallowed whitespace, control characters, or leading dash", ErrInvalidRequest, field)
	}
	u, err := url.Parse(uStr)
	if err != nil || u == nil || u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("%w: invalid %s URL %q", ErrInvalidRequest, field, raw)
	}
	if u.User != nil || u.Fragment != "" {
		return "", fmt.Errorf("%w: %s must not contain userinfo or fragment", ErrInvalidRequest, field)
	}
	if strings.EqualFold(u.Scheme, "https") {
		return uStr, nil
	}
	if allowLoopback && strings.EqualFold(u.Scheme, "http") && isLoopbackHost(strings.ToLower(u.Hostname())) {
		return uStr, nil
	}
	return "", fmt.Errorf("%w: %s must use https://", ErrInvalidRequest, field)
}

func validateGoProxy(raw string, allowLoopback bool) (string, error) {
	if strings.ContainsAny(raw, "\r\n") {
		return "", fmt.Errorf("%w: GRAFT_GOPROXY contains disallowed newline character", ErrInvalidRequest)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if hasControlOrWhitespace(trimmed) {
		return "", fmt.Errorf("%w: GRAFT_GOPROXY contains whitespace or control characters", ErrInvalidRequest)
	}
	var cleaned []string
	for _, part := range strings.Split(trimmed, ",") {
		tok := strings.TrimSpace(part)
		if tok == "" {
			continue
		}
		if tok == "direct" || tok == "off" {
			cleaned = append(cleaned, tok)
			continue
		}
		if _, err := validateMirrorURL("GRAFT_GOPROXY", tok, allowLoopback); err != nil {
			return "", err
		}
		cleaned = append(cleaned, tok)
	}
	if len(cleaned) == 0 {
		return "", fmt.Errorf("%w: GRAFT_GOPROXY has no valid entries", ErrInvalidRequest)
	}
	return strings.Join(cleaned, ","), nil
}

func normalizeDownloadHost(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n") {
		return "", fmt.Errorf("%w: invalid download host %q (contains newline)", ErrInvalidRequest, raw)
	}
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" {
		return "", nil
	}
	if hasControlOrWhitespace(h) || strings.ContainsAny(h, "/:*?#@\\") {
		return "", fmt.Errorf("%w: invalid download host %q (expected bare hostname or IP without scheme, port, path, or wildcard)", ErrInvalidRequest, raw)
	}
	if ip := net.ParseIP(h); ip != nil {
		return h, nil
	}
	if len(h) > 253 || !validDownloadHostRe.MatchString(h) {
		return "", fmt.Errorf("%w: invalid download host %q", ErrInvalidRequest, raw)
	}
	return h, nil
}

func validateMirrorConfig(m *MirrorConfig, allowLoopback bool) error {
	cleanBCR := make([]string, 0, len(m.BCRURLs))
	for _, reg := range m.BCRURLs {
		u, err := validateMirrorURL("GRAFT_BCR_URLS", reg, allowLoopback)
		if err != nil {
			return err
		}
		if u != "" {
			cleanBCR = append(cleanBCR, u)
		}
	}
	m.BCRURLs = cleanBCR
	var err error
	if m.BazelMirrorURL, err = validateMirrorURL("GRAFT_BAZEL_MIRROR_URL", m.BazelMirrorURL, allowLoopback); err != nil {
		return err
	}
	if m.GoProxy, err = validateGoProxy(m.GoProxy, allowLoopback); err != nil {
		return err
	}
	if m.NPMRegistry, err = validateMirrorURL("GRAFT_NPM_REGISTRY", m.NPMRegistry, allowLoopback); err != nil {
		return err
	}
	if m.PyPIIndexURL, err = validateMirrorURL("GRAFT_PYPI_INDEX_URL", m.PyPIIndexURL, allowLoopback); err != nil {
		return err
	}
	if m.LLVMBaseURL, err = validateMirrorURL("GRAFT_LLVM_BASE_URL", m.LLVMBaseURL, allowLoopback); err != nil {
		return err
	}
	if m.ToolsBaseURL, err = validateMirrorURL("GRAFT_TOOLS_BASE_URL", m.ToolsBaseURL, allowLoopback); err != nil {
		return err
	}
	return nil
}

// ParseMirrorsFromEnv overlays validated MirrorConfig fields from GRAFT_* mirror environment
// variables onto DefaultMirrors(). Returns an error on malformed URLs or unsafe characters.
func ParseMirrorsFromEnv(allowLoopback bool) (MirrorConfig, error) {
	m := DefaultMirrors()
	rawEnv := func(key string) (string, error) {
		raw := os.Getenv(key)
		if strings.ContainsAny(raw, "\r\n") {
			return "", fmt.Errorf("%w: %s contains disallowed newline character", ErrInvalidRequest, key)
		}
		return strings.TrimSpace(raw), nil
	}
	if raw, err := rawEnv("GRAFT_BCR_URLS"); err != nil {
		return MirrorConfig{}, err
	} else if raw != "" {
		var urls []string
		for _, part := range strings.Split(raw, ",") {
			if strings.TrimSpace(part) == "" {
				continue
			}
			urls = append(urls, part)
		}
		if len(urls) > 0 {
			m.BCRURLs = urls
		}
	}
	var err error
	if v, e := rawEnv("GRAFT_BAZEL_MIRROR_URL"); e != nil {
		return MirrorConfig{}, e
	} else if v != "" {
		m.BazelMirrorURL = v
	}
	if v, e := rawEnv("GRAFT_GOPROXY"); e != nil {
		return MirrorConfig{}, e
	} else if v != "" {
		m.GoProxy = v
	}
	if v, e := rawEnv("GRAFT_NPM_REGISTRY"); e != nil {
		return MirrorConfig{}, e
	} else if v != "" {
		m.NPMRegistry = v
	}
	if v, e := rawEnv("GRAFT_PYPI_INDEX_URL"); e != nil {
		return MirrorConfig{}, e
	} else if v != "" {
		m.PyPIIndexURL = v
	}
	if v, e := rawEnv("GRAFT_LLVM_BASE_URL"); e != nil {
		return MirrorConfig{}, e
	} else if v != "" {
		m.LLVMBaseURL = v
	}
	if v, e := rawEnv("GRAFT_TOOLS_BASE_URL"); e != nil {
		return MirrorConfig{}, e
	} else if v != "" {
		m.ToolsBaseURL = v
	}
	if err = validateMirrorConfig(&m, allowLoopback); err != nil {
		return MirrorConfig{}, err
	}
	return m, nil
}

// ParseAllowedDownloadHostsFromEnv merges validated GRAFT_ALLOWED_DOWNLOAD_HOSTS entries onto
// DefaultAllowedDownloadHosts().
func ParseAllowedDownloadHostsFromEnv() ([]string, error) {
	rawEnv := os.Getenv("GRAFT_ALLOWED_DOWNLOAD_HOSTS")
	if strings.ContainsAny(rawEnv, "\r\n") {
		return nil, fmt.Errorf("%w: GRAFT_ALLOWED_DOWNLOAD_HOSTS contains disallowed newline character", ErrInvalidRequest)
	}
	hosts := DefaultAllowedDownloadHosts()
	raw := strings.TrimSpace(rawEnv)
	if raw == "" {
		return hosts, nil
	}
	seen := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		seen[strings.ToLower(strings.TrimSpace(h))] = true
	}
	for _, part := range strings.Split(raw, ",") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		h, err := normalizeDownloadHost(part)
		if err != nil {
			return nil, err
		}
		if !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	return hosts, nil
}

// Config configures the host DevEnv Manager.
type Config struct {
	Now                 func() time.Time
	Logger              *slog.Logger
	HTTPClient          *http.Client
	LookupBwrap         func() string
	Mirrors             MirrorConfig
	NetBridgeBinary     string
	GomodCacheDir       string
	DataDir             string
	AllowedDownloadHost []string
	NetBridgePrefixArgs []string
	CacheGCInterval     time.Duration
	CacheRetentionDays  int
	MaxCacheBytes       int64
	PrewarmDirectNet    bool
	DisableBazelPrewarm bool
	UseHostCachePaths   bool
	AllowLoopbackURL    bool
}

// ToolchainInfo describes the resolved state of a single developer toolchain.
type ToolchainInfo struct {
	Name             string `json:"name"`
	DesiredVersion   string `json:"desired_version"`
	InstalledVersion string `json:"installed_version,omitempty"`
	Source           string `json:"source"`
	BinaryPath       string `json:"binary_path,omitempty"`
	BinDir           string `json:"bin_dir,omitempty"`
	RootDir          string `json:"root_dir,omitempty"`
	Available        bool   `json:"available"`
	Installable      bool   `json:"installable"`
}

// SandboxCacheSpec describes a cache bind mount and optional env var for bwrap.
type SandboxCacheSpec struct {
	Category  string
	HostDir   string
	MountPath string
	EnvVar    string
	Writable  bool
}

// EnvStatus aggregates managed/host toolchains, cache breakdown, and mirror policy.
type EnvStatus struct {
	CheckedAt      time.Time         `json:"checked_at"`
	Mirrors        MirrorConfig      `json:"mirrors"`
	OS             string            `json:"os"`
	Arch           string            `json:"arch"`
	DataDir        string            `json:"data_dir"`
	ToolchainsDir  string            `json:"toolchains_dir"`
	CacheDir       string            `json:"cache_dir"`
	Toolchains     []ToolchainInfo   `json:"toolchains"`
	ManagedBinDirs []string          `json:"managed_bin_dirs,omitempty"`
	Caches         CacheStatusReport `json:"caches"`
}

// Manager coordinates non-root managed toolchains, shared build caches, cache GC, and workspace init.
type Manager struct {
	lastGCAt  time.Time
	lastGCRep *CacheGCReport
	cfg       Config
	gcMu      sync.RWMutex
	stateMu   sync.RWMutex
	installMu sync.Mutex
}

// AcquireCacheReadLock acquires a shared read lock preventing cache GC mutations while
// a sandboxed build/test command holds read-only binds into managed caches.
func (m *Manager) AcquireCacheReadLock() func() {
	if m == nil {
		return func() {}
	}
	m.gcMu.RLock()
	var once sync.Once
	return func() {
		once.Do(m.gcMu.RUnlock)
	}
}

// DefaultAllowedDownloadHosts lists trusted public HTTPS origins for non-root toolchain installs.
func DefaultAllowedDownloadHosts() []string {
	return []string{
		"bcr.bazel.build",
		"github.com",
		"objects.githubusercontent.com",
		"release-assets.githubusercontent.com",
		"go.dev",
		"dl.google.com",
		"nodejs.org",
		"registry.npmjs.org",
		"pypi.org",
	}
}

// NewManager creates a validated Manager backed by cfg.DataDir.
func NewManager(cfg Config) (*Manager, error) {
	if strings.TrimSpace(cfg.DataDir) == "" {
		return nil, fmt.Errorf("%w: DataDir is required", ErrInvalidRequest)
	}
	cfg.DataDir = filepath.Clean(cfg.DataDir)
	if cfg.MaxCacheBytes == 0 {
		cfg.MaxCacheBytes = DefaultMaxCacheBytes
	}
	if cfg.CacheRetentionDays == 0 {
		cfg.CacheRetentionDays = DefaultCacheRetentionDays
	}
	if cfg.CacheGCInterval <= 0 {
		cfg.CacheGCInterval = DefaultCacheGCInterval
	}
	defaults := DefaultMirrors()
	if len(cfg.Mirrors.BCRURLs) == 0 {
		cfg.Mirrors.BCRURLs = defaults.BCRURLs
	}
	if strings.TrimSpace(cfg.Mirrors.BazelMirrorURL) == "" {
		cfg.Mirrors.BazelMirrorURL = defaults.BazelMirrorURL
	}
	if strings.TrimSpace(cfg.Mirrors.GoProxy) == "" {
		cfg.Mirrors.GoProxy = defaults.GoProxy
	}
	if strings.TrimSpace(cfg.Mirrors.NPMRegistry) == "" {
		cfg.Mirrors.NPMRegistry = defaults.NPMRegistry
	}
	if strings.TrimSpace(cfg.Mirrors.ScopedNPMReg) == "" {
		cfg.Mirrors.ScopedNPMReg = defaults.ScopedNPMReg
	}
	if strings.TrimSpace(cfg.Mirrors.PyPIIndexURL) == "" {
		cfg.Mirrors.PyPIIndexURL = defaults.PyPIIndexURL
	}
	if strings.TrimSpace(cfg.Mirrors.LLVMBaseURL) == "" {
		cfg.Mirrors.LLVMBaseURL = defaults.LLVMBaseURL
	}
	if strings.TrimSpace(cfg.Mirrors.ToolsBaseURL) == "" {
		cfg.Mirrors.ToolsBaseURL = defaults.ToolsBaseURL
	}
	if strings.TrimSpace(cfg.Mirrors.DistdirBaseURL) == "" {
		cfg.Mirrors.DistdirBaseURL = defaults.DistdirBaseURL
	}
	if err := validateMirrorConfig(&cfg.Mirrors, cfg.AllowLoopbackURL); err != nil {
		return nil, err
	}
	if len(cfg.AllowedDownloadHost) == 0 {
		cfg.AllowedDownloadHost = DefaultAllowedDownloadHosts()
	} else {
		cleanHosts := make([]string, 0, len(cfg.AllowedDownloadHost))
		for _, rawHost := range cfg.AllowedDownloadHost {
			h, err := normalizeDownloadHost(rawHost)
			if err != nil {
				return nil, err
			}
			if h != "" {
				cleanHosts = append(cleanHosts, h)
			}
		}
		if len(cleanHosts) == 0 {
			cleanHosts = DefaultAllowedDownloadHosts()
		}
		cfg.AllowedDownloadHost = cleanHosts
	}
	if cfg.HTTPClient == nil {
		if cfg.AllowLoopbackURL {
			cfg.HTTPClient = &http.Client{Timeout: 10 * time.Minute}
		} else {
			cfg.HTTPClient = netguard.NewSafeHTTPClient(10 * time.Minute)
		}
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Manager{cfg: cfg}, nil
}

// DataDir returns the root graft data directory.
func (m *Manager) DataDir() string {
	if m == nil {
		return ""
	}
	return m.cfg.DataDir
}

// ToolchainsDir returns DataDir/toolchains.
func (m *Manager) ToolchainsDir() string {
	return filepath.Join(m.cfg.DataDir, "toolchains")
}

// CacheDir returns DataDir/cache.
func (m *Manager) CacheDir() string {
	return filepath.Join(m.cfg.DataDir, "cache")
}

// GomodCacheDir returns the effective host GOMODCACHE directory.
func (m *Manager) GomodCacheDir() string {
	if m == nil {
		return ""
	}
	if g := strings.TrimSpace(m.cfg.GomodCacheDir); g != "" {
		return filepath.Clean(g)
	}
	return filepath.Join(m.CacheDir(), "gomod")
}

// CachePaths returns the canonical host directories for all managed language/build caches.
// Inside Linux bwrap, SandboxCacheMounts() exposes verified non-symlink build caches
// (go_gocache, go_golangci_lint, bazel_disk_cache) read-write with /tmp/* fallback when absent,
// while immutable dependency stores (go_gomod, bazel_repo_cache, bazel_distdir, bazel_bazelisk,
// npm_pnpm_store, npm_corepack, python_*) stay strictly read-only. npm_cache, bazel_outputs,
// and cpp_llvm_tmp remain host-side prewarm/scratch caches.
func (m *Manager) CachePaths() map[string]string {
	c := m.CacheDir()
	return map[string]string{
		"go_gomod":         m.GomodCacheDir(),
		"go_gocache":       filepath.Join(c, "gocache"),
		"go_golangci_lint": filepath.Join(c, "golangci-lint"),
		"bazel_disk_cache": filepath.Join(c, "bazel", "disk_cache"),
		"bazel_repo_cache": filepath.Join(c, "bazel", "repo_cache"),
		"bazel_distdir":    filepath.Join(c, "bazel", "distdir"),
		"bazel_outputs":    filepath.Join(c, "bazel", "output_bases"),
		"bazel_bazelisk":   filepath.Join(c, "bazel", "bazelisk"),
		"cpp_ccache":       filepath.Join(c, "cpp", "ccache"),
		"cpp_llvm_tmp":     filepath.Join(c, "cpp", "llvm-tmp"),
		"npm_cache":        filepath.Join(c, "npm", "cache"),
		"npm_pnpm_store":   filepath.Join(c, "npm", "pnpm-store"),
		"npm_corepack":     filepath.Join(c, "npm", "corepack"),
		"python_uv":        filepath.Join(c, "python", "uv"),
		"python_pip":       filepath.Join(c, "python", "pip"),
	}
}

// EnsureLayout creates the managed toolchains and shared cache directory hierarchy with world-readable
// permissions (0755) so isolated Linux bwrap sandboxes can mount them read-only.
func (m *Manager) EnsureLayout() error {
	if m == nil {
		return nil
	}
	dirs := []string{
		m.ToolchainsDir(),
		filepath.Join(m.ToolchainsDir(), "bin"),
		m.CacheDir(),
	}
	for _, p := range m.CachePaths() {
		dirs = append(dirs, p)
	}
	sort.Strings(dirs)
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return fmt.Errorf("create devenv dir %s: %w", d, err)
		}
	}
	return m.EnsureSandboxBazelRC()
}

// EnsureSandboxBazelRC writes the default sandbox.bazelrc under DataDir/cache/bazel/
// if it does not already exist (never overwriting operator-customized files or symlinks).
func (m *Manager) EnsureSandboxBazelRC() error {
	if m == nil {
		return nil
	}
	bazelDir := filepath.Join(m.CacheDir(), "bazel")
	if err := os.MkdirAll(bazelDir, 0o750); err != nil {
		return fmt.Errorf("create bazel cache dir %s: %w", bazelDir, err)
	}
	rcPath := filepath.Join(bazelDir, "sandbox.bazelrc")
	if _, err := os.Lstat(rcPath); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat sandbox.bazelrc: %w", err)
	}
	content := strings.Join([]string{
		"# Auto-generated by graft-agent devenv for offline bwrap sandboxes.",
		"common --repository_cache=" + SandboxMountCacheRoot + "/bazel/repo_cache",
		"common --distdir=" + SandboxMountCacheRoot + "/bazel/distdir",
		"build --disk_cache=" + SandboxMountCacheRoot + "/bazel/disk_cache",
		"build --modify_execution_info=CppLink=+no-remote-cache",
		"build --copt=-ffile-compilation-dir=.",
		"build --experimental_inmemory_dotd_files",
		"build --experimental_inmemory_jdeps_files",
		"build --experimental_cpp_compile_resource_estimation",
		"",
	}, "\n")
	tmpFile, err := os.CreateTemp(bazelDir, "sandbox.bazelrc.*.tmp")
	if err != nil {
		return fmt.Errorf("create sandbox.bazelrc temp: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmpFile.WriteString(content); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write sandbox.bazelrc temp: %w", err)
	}
	if err := tmpFile.Chmod(0o644); err != nil { //nolint:gosec // G306: world-readable rc mounted read-only into bwrap
		_ = tmpFile.Close()
		return fmt.Errorf("chmod sandbox.bazelrc temp: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close sandbox.bazelrc temp: %w", err)
	}
	if err := os.Rename(tmpPath, rcPath); err != nil {
		return fmt.Errorf("install sandbox.bazelrc: %w", err)
	}
	cleanupTmp = false
	return nil
}

// HostPrewarmCacheKeys returns CachePaths keys used exclusively on the host (not bound into bwrap).
func HostPrewarmCacheKeys() []string {
	return []string{"npm_cache", "bazel_outputs", "cpp_llvm_tmp"}
}

// CorepackCacheDir returns the host Corepack cache directory to expose read-only as COREPACK_HOME
// inside offline sandboxes. Prefers a populated managed cache under DataDir/cache/npm/corepack,
// then falls back to host COREPACK_HOME / XDG_CACHE_HOME/node/corepack / ~/.cache/node/corepack.
func (m *Manager) CorepackCacheDir() string {
	if m == nil {
		return ""
	}
	managed := filepath.Join(m.CacheDir(), "npm", "corepack")
	if entries, err := os.ReadDir(managed); err == nil && len(entries) > 0 {
		return managed
	}
	var candidates []string
	if envHome := strings.TrimSpace(os.Getenv("COREPACK_HOME")); envHome != "" {
		candidates = append(candidates, filepath.Clean(envHome))
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); xdg != "" {
		candidates = append(candidates, filepath.Join(filepath.Clean(xdg), "node", "corepack"))
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		candidates = append(candidates, filepath.Join(filepath.Clean(home), ".cache", "node", "corepack"))
	}
	for _, dir := range candidates {
		if info, err := os.Stat(dir); err == nil && info.IsDir() { //nolint:gosec // G703: stat-only probe of operator-configured host Corepack cache directory
			return dir
		}
	}
	return managed
}

// SandboxCacheMounts returns the cache mounts and sandbox env vars for bwrap.
func (m *Manager) SandboxCacheMounts() []SandboxCacheSpec {
	if m == nil {
		return nil
	}
	paths := m.CachePaths()
	return []SandboxCacheSpec{
		{
			Category:  "go",
			HostDir:   paths["go_gocache"],
			MountPath: SandboxMountCacheRoot + "/go/gocache",
			EnvVar:    "GOCACHE",
			Writable:  true,
		},
		{
			Category:  "go",
			HostDir:   paths["go_golangci_lint"],
			MountPath: SandboxMountCacheRoot + "/go/golangci-lint",
			EnvVar:    "GOLANGCI_LINT_CACHE",
			Writable:  true,
		},
		{
			Category:  "bazel",
			HostDir:   paths["bazel_disk_cache"],
			MountPath: SandboxMountCacheRoot + "/bazel/disk_cache",
			EnvVar:    "BAZEL_DISK_CACHE",
			Writable:  true,
		},
		{
			Category:  "bazel",
			HostDir:   paths["bazel_repo_cache"],
			MountPath: SandboxMountCacheRoot + "/bazel/repo_cache",
			EnvVar:    "BAZEL_REPOSITORY_CACHE",
		},
		{
			Category:  "bazel",
			HostDir:   paths["bazel_distdir"],
			MountPath: SandboxMountCacheRoot + "/bazel/distdir",
			EnvVar:    "BAZEL_DISTDIR",
		},
		{
			Category:  "bazel",
			HostDir:   paths["bazel_bazelisk"],
			MountPath: SandboxMountCacheRoot + "/bazel/bazelisk",
			EnvVar:    "BAZELISK_HOME",
		},
		{
			Category:  "cpp",
			HostDir:   paths["cpp_ccache"],
			MountPath: SandboxMountCacheRoot + "/cpp/ccache",
			EnvVar:    "CCACHE_DIR",
		},
		{
			Category:  "npm",
			HostDir:   paths["npm_pnpm_store"],
			MountPath: SandboxMountCacheRoot + "/npm/pnpm-store",
			EnvVar:    "npm_config_store_dir",
		},
		{
			Category:  "npm",
			HostDir:   m.CorepackCacheDir(),
			MountPath: SandboxMountCacheRoot + "/npm/corepack",
			EnvVar:    "COREPACK_HOME",
		},
		{
			Category:  "python",
			HostDir:   paths["python_uv"],
			MountPath: SandboxMountCacheRoot + "/python/uv",
			EnvVar:    "UV_CACHE_DIR",
		},
		{
			Category:  "python",
			HostDir:   paths["python_pip"],
			MountPath: SandboxMountCacheRoot + "/python/pip",
			EnvVar:    "PIP_CACHE_DIR",
		},
	}
}

// SandboxToolchainDirs returns read-only toolchain root directories and PATH bin directories
// under DataDir/toolchains to expose inside bwrap without exposing DataDir/state or DataDir/workspaces.
func (m *Manager) SandboxToolchainDirs() (bindDirs []string, pathDirs []string) {
	if m == nil {
		return nil, nil
	}
	tcDir := m.ToolchainsDir()
	info, err := os.Stat(tcDir)
	if err != nil || !info.IsDir() {
		return nil, nil
	}
	bindDirs = append(bindDirs, tcDir)
	binRoot := filepath.Join(tcDir, "bin")
	if binfo, bErr := os.Stat(binRoot); bErr == nil && binfo.IsDir() {
		pathDirs = append(pathDirs, binRoot)
	}
	// Also append active managed tool bin dirs (e.g. toolchains/go/current/bin, toolchains/llvm/current/bin).
	for _, tool := range []string{"bazel", "go", "node", "pnpm", "uv", "python", "llvm"} {
		cand := filepath.Join(tcDir, tool, "current", "bin")
		if s, sErr := os.Stat(cand); sErr == nil && s.IsDir() {
			pathDirs = append(pathDirs, cand)
		}
	}
	return bindDirs, dedupeStrings(pathDirs)
}

// HostPathEnv returns an augmented PATH string with managed DataDir/toolchains bin directories
// prepended ahead of the inherited host PATH.
func (m *Manager) HostPathEnv() string {
	_, managedBins := m.SandboxToolchainDirs()
	cur := os.Getenv("PATH")
	if len(managedBins) == 0 {
		return cur
	}
	if cur == "" {
		return strings.Join(managedBins, string(os.PathListSeparator))
	}
	return strings.Join(managedBins, string(os.PathListSeparator)) + string(os.PathListSeparator) + cur
}

// LookupBinary resolves name first inside managed DataDir/toolchains bin dirs, then host PATH.
func (m *Manager) LookupBinary(name string) (binaryPath, source string) {
	_, managedBins := m.SandboxToolchainDirs()
	for _, dir := range managedBins {
		cands := []string{filepath.Join(dir, name)}
		if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(name), ".exe") {
			cands = append(cands, filepath.Join(dir, name+".exe"))
		}
		for _, cand := range cands {
			if info, err := os.Stat(cand); err == nil && info.Mode().IsRegular() && (runtime.GOOS == "windows" || info.Mode()&0o111 != 0) {
				return cand, "managed"
			}
		}
	}
	if p, err := exec.LookPath(name); err == nil && strings.TrimSpace(p) != "" {
		return p, "host"
	}
	if name == "go" {
		const fallback = "/usr/local/go/bin/go"
		if info, err := os.Stat(fallback); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return fallback, "host"
		}
	}
	return "", "missing"
}

type probeToolDef struct {
	name           string
	desiredVersion string
	binaries       []string
	versionArgs    []string
	installable    bool
}

var monitoredTools = []probeToolDef{
	{name: "bazel", binaries: []string{"bazel", "bazelisk"}, versionArgs: []string{"--version"}, desiredVersion: DefaultBazelVersion, installable: true},
	{name: "go", binaries: []string{"go"}, versionArgs: []string{"version"}, desiredVersion: DefaultGoVersion, installable: true},
	{name: "node", binaries: []string{"node"}, versionArgs: []string{"--version"}, desiredVersion: DefaultNodeVersion, installable: true},
	{name: "pnpm", binaries: []string{"pnpm"}, versionArgs: []string{"--version"}, desiredVersion: DefaultPnpmVersion, installable: true},
	{name: "npm", binaries: []string{"npm"}, versionArgs: []string{"--version"}, desiredVersion: "bundled", installable: false},
	{name: "python", binaries: []string{"python3", "python"}, versionArgs: []string{"--version"}, desiredVersion: DefaultPythonVersion, installable: false},
	{name: "uv", binaries: []string{"uv"}, versionArgs: []string{"--version"}, desiredVersion: DefaultUVVersion, installable: true},
	{name: "llvm", binaries: []string{"clang"}, versionArgs: []string{"--version"}, desiredVersion: DefaultLLVMVersion, installable: true},
	{name: "clang-format", binaries: []string{"clang-format"}, versionArgs: []string{"--version"}, desiredVersion: "18+", installable: false},
	{name: "clang-tidy", binaries: []string{"clang-tidy"}, versionArgs: []string{"--version"}, desiredVersion: DefaultLLVMVersion, installable: false},
	{name: "ccache", binaries: []string{"ccache", "sccache"}, versionArgs: []string{"--version"}, desiredVersion: "any", installable: false},
	{name: "just", binaries: []string{"just"}, versionArgs: []string{"--version"}, desiredVersion: "1.x", installable: false},
	{name: "golangci-lint", binaries: []string{"golangci-lint"}, versionArgs: []string{"--version"}, desiredVersion: "2.x", installable: false},
}

// Status probes managed and host toolchains plus cache usage and GC metadata.
func (m *Manager) Status(ctx context.Context) EnvStatus {
	_, managedBins := m.SandboxToolchainDirs()
	toolsList := make([]ToolchainInfo, 0, len(monitoredTools))
	for _, def := range monitoredTools {
		ti := ToolchainInfo{
			Name:           def.name,
			DesiredVersion: def.desiredVersion,
			Source:         "missing",
			Installable:    def.installable,
		}
		for _, bin := range def.binaries {
			p, src := m.LookupBinary(bin)
			if p != "" {
				ti.Available = true
				ti.Source = src
				ti.BinaryPath = p
				ti.BinDir = filepath.Dir(p)
				if src == "managed" {
					ti.RootDir = filepath.Join(m.ToolchainsDir(), def.name, "current")
				}
				ti.InstalledVersion = probeBinaryVersion(ctx, p, def.versionArgs, m.HostPathEnv())
				break
			}
		}
		toolsList = append(toolsList, ti)
	}

	return EnvStatus{
		CheckedAt:      m.cfg.Now().UTC(),
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
		DataDir:        m.cfg.DataDir,
		ToolchainsDir:  m.ToolchainsDir(),
		CacheDir:       m.CacheDir(),
		Toolchains:     toolsList,
		Caches:         m.ComputeCacheStatus(),
		Mirrors:        m.cfg.Mirrors,
		ManagedBinDirs: managedBins,
	}
}

func probeBinaryVersion(ctx context.Context, binPath string, args []string, pathEnv string) string {
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	resolvedBin := binPath
	if absBin, err := filepath.Abs(binPath); err == nil {
		resolvedBin = absBin
	}
	cmd := exec.CommandContext(pctx, resolvedBin, args...)
	workspace.ConfigureCommandCancellation(cmd, 2*time.Second)
	// Run probes in an accessible directory so invoking CLI commands as User=graft
	// from restricted directories (e.g. 0700 /root) does not fail tools like pnpm.
	if tmpDir := os.TempDir(); tmpDir != "" {
		if info, err := os.Stat(tmpDir); err == nil && info.IsDir() {
			cmd.Dir = tmpDir
		}
	}
	cmd.Env = []string{
		"PATH=" + pathEnv,
		"HOME=" + os.TempDir(),
		"NO_COLOR=1",
		"TERM=dumb",
	}
	out := &boundedBuffer{maxBytes: 64 << 10}
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Run(); err != nil {
		return ""
	}
	for _, line := range strings.Split(out.buf.String(), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			return trimRunes(trimmed, 120)
		}
	}
	return ""
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
