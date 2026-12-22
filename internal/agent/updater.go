package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/dervgen/graft-common/atomicfile"
	"github.com/dervgen/graft-common/diskfree"
	"github.com/dervgen/graft-common/envelope"
)

const (
	maxManifestBytes       = 512 * 1024
	maxSignatureBytes      = 4096
	maxUpdateBinaryBytes   = 128 << 20
	maxUpdateRedirects     = 3
	maxManifestTTL         = 30 * 24 * time.Hour
	minUpdateFreeDiskBytes = 256 << 20
	windowsSwapRetries     = 5
	windowsSwapRetryDelay  = 200 * time.Millisecond
)

var (
	// DefaultUpdatePubKeys holds pinned Ed25519 release signing keys (hex-encoded, populated at release build time via ldflags or caller config).
	DefaultUpdatePubKeys = ""
	// DefaultUpdateManifestURL holds the release manifest URL template (populated at release build time via ldflags, optional "%s" for track).
	DefaultUpdateManifestURL = ""

	// ErrUpdateBusy is returned when an update is deferred because the daemon could not drain active calls in time.
	ErrUpdateBusy = errors.New("agent: update deferred because active calls are still running")
)

// UpdateArtifact describes one OS/Arch raw binary artifact inside a signed UpdateManifest.
type UpdateArtifact struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size,omitempty"`
}

// UpdateManifest is the Ed25519-signed release catalog fetched by graft-agent update.
// Schema v2 adds monotonic seq, staged rollout_percent, min_from_version, urgency, and notes_url
// while remaining backward-compatible with v1 manifests.
type UpdateManifest struct {
	SchemaVersion  int              `json:"schema_version,omitempty"`
	Track          string           `json:"track"` // "stable" | "canary"
	Seq            uint64           `json:"seq,omitempty"`
	Version        string           `json:"version"`
	MinFromVersion string           `json:"min_from_version,omitempty"`
	ReleasedAt     time.Time        `json:"released_at"`
	ExpiresAt      time.Time        `json:"expires_at,omitzero"`
	RolloutPercent *int             `json:"rollout_percent,omitempty"`
	Urgency        string           `json:"urgency,omitempty"` // "" | "normal" | "security"
	NotesURL       string           `json:"notes_url,omitempty"`
	Artifacts      []UpdateArtifact `json:"artifacts"`
}

// ManifestVerifyPolicy configures additional anti-rollback and freshness checks for manifest verification.
type ManifestVerifyPolicy struct {
	Unattended bool   // When true, ExpiresAt is mandatory and bounded to <= maxManifestTTL.
	MinSeq     uint64 // Reject manifests whose Seq is strictly lower than MinSeq (when MinSeq > 0).
}

// UpdateOptions configures signature verification, download, and atomic binary replacement.
type UpdateOptions struct {
	Track             string
	CurrentVersion    string
	Commit            string
	ManifestURL       string
	SignatureURL      string // defaults to ManifestURL + ".sig"
	TrustedPubKeys    []ed25519.PublicKey
	TargetPath        string
	TargetOS          string
	TargetArch        string
	ConfigPath        string // optional: validated against staged binary when provided
	StateDir          string // optional: acquires update.lock and checks/updates persistent state
	InstallID         string // optional: deterministic cohort ID for staged rollout_percent
	AutoUpdateMode    string // "apply" (default) | "notify" | "off"
	CheckOnly         bool
	StageOnly         bool // download, verify, and self-check into StagedPath without swapping TargetPath
	KeepBackup        bool // preserve "<target>.old" after swap for post-restart health verification
	Unattended        bool // enforce mandatory ExpiresAt and maintenance/rollout/env guards
	AllowPrerelease   bool
	AllowLoopbackHTTP bool
	UseBackupSwap     bool // defaults to runtime.GOOS == "windows"
	IfNoneMatch       string
	MinSeq            uint64
	FailedVersions    []string
	MaintenanceWindow string
	IgnoreWindow      bool
	Now               func() time.Time
	HTTPClient        *http.Client
	SelfCheck         func(ctx context.Context, binaryPath, expectedVersion string) error
	DiskFreeFn        func(path string) (uint64, error)
}

// UpdateResult reports the outcome of a manifest verification, staging, or self-update run.
type UpdateResult struct {
	Track           string `json:"track"`
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version"`
	ManifestSeq     uint64 `json:"manifest_seq,omitempty"`
	ManifestETag    string `json:"manifest_etag,omitempty"`
	NotModified     bool   `json:"not_modified,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	Staged          bool   `json:"staged,omitempty"`
	StagedPath      string `json:"staged_path,omitempty"`
	BackupPath      string `json:"backup_path,omitempty"`
	Applied         bool   `json:"applied"`
	Mode            string `json:"mode"`
	Status          string `json:"status,omitempty"`
	Urgency         string `json:"urgency,omitempty"`
	NotesURL        string `json:"notes_url,omitempty"`
	ArtifactURL     string `json:"artifact_url,omitempty"`
	Message         string `json:"message,omitempty"`
}

// UpdateEnvironment describes whether the current binary is eligible for unattended auto-update.
type UpdateEnvironment struct {
	TargetPath        string
	IsDevBuild        bool
	ManagedExternally bool
	ReadOnlyDir       bool
	Reason            string
}

// ResolveDefaultManifestURL formats DefaultUpdateManifestURL (or override) for track.
func ResolveDefaultManifestURL(override, track string) string {
	t := strings.ToLower(strings.TrimSpace(track))
	if t == "" {
		t = "stable"
	}
	raw := strings.TrimSpace(override)
	if raw == "" {
		raw = strings.TrimSpace(DefaultUpdateManifestURL)
	}
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "%s") {
		return strings.Replace(raw, "%s", t, 1)
	}
	if strings.Contains(raw, "{track}") {
		return strings.ReplaceAll(raw, "{track}", t)
	}
	return raw
}

// ParseEd25519PubKeys parses comma-separated hex-encoded 32-byte Ed25519 public keys.
func ParseEd25519PubKeys(raw string) ([]ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	var out []ed25519.PublicKey
	for _, part := range strings.Split(trimmed, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("agent: invalid Ed25519 public key %q (expected %d hex chars)", s, ed25519.PublicKeySize*2)
		}
		out = append(out, ed25519.PublicKey(b))
	}
	return out, nil
}

// ParseEd25519PrivKey parses a hex-encoded Ed25519 private key (128 hex chars / 64 bytes)
// or seed (64 hex chars / 32 bytes).
func ParseEd25519PrivKey(raw string) (ed25519.PrivateKey, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("agent: empty Ed25519 private key")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("agent: invalid Ed25519 private key hex: %w", err)
	}
	switch len(b) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(b), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(b), nil
	default:
		return nil, fmt.Errorf("agent: invalid Ed25519 private key length %d (expected %d seed or %d private key bytes)", len(b), ed25519.SeedSize, ed25519.PrivateKeySize)
	}
}

// BuildAndSignManifest validates, marshals, Ed25519-signs, and self-verifies an UpdateManifest.
// Returns the exact manifest JSON bytes and hex-encoded detached signature bytes.
func BuildAndSignManifest(manifest UpdateManifest, priv ed25519.PrivateKey, now time.Time) (manifestRaw, sigHex []byte, err error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, nil, errors.New("agent: invalid Ed25519 private key")
	}
	m := manifest
	m.Track = strings.ToLower(strings.TrimSpace(m.Track))
	m.Version = strings.TrimSpace(m.Version)
	m.MinFromVersion = strings.TrimSpace(m.MinFromVersion)
	m.Urgency = strings.ToLower(strings.TrimSpace(m.Urgency))
	m.NotesURL = strings.TrimSpace(m.NotesURL)
	if m.Track != "stable" && m.Track != "canary" {
		return nil, nil, fmt.Errorf("agent: unsupported update track %q", m.Track)
	}
	if m.Version == "" {
		return nil, nil, errors.New("agent: update manifest missing version")
	}
	if m.Urgency != "" && m.Urgency != "normal" && m.Urgency != "security" {
		return nil, nil, fmt.Errorf("agent: unsupported update urgency %q (expected normal or security)", m.Urgency)
	}
	if m.RolloutPercent != nil && (*m.RolloutPercent < 0 || *m.RolloutPercent > 100) {
		return nil, nil, fmt.Errorf("agent: rollout_percent must be between 0 and 100 (got %d)", *m.RolloutPercent)
	}
	if m.NotesURL != "" {
		if _, uErr := validateUpdateURL(m.NotesURL, false); uErr != nil {
			return nil, nil, fmt.Errorf("agent: notes_url invalid: %w", uErr)
		}
	}
	if len(m.Artifacts) == 0 {
		return nil, nil, errors.New("agent: update manifest requires at least one artifact")
	}
	if m.ReleasedAt.IsZero() {
		m.ReleasedAt = now.UTC()
	}
	if m.SchemaVersion >= 2 {
		if m.Seq == 0 {
			return nil, nil, errors.New("agent: schema_version=2 manifest requires seq > 0")
		}
		if m.ExpiresAt.IsZero() {
			return nil, nil, errors.New("agent: schema_version=2 manifest requires expires_at")
		}
		if !m.ExpiresAt.After(m.ReleasedAt) {
			return nil, nil, errors.New("agent: manifest expires_at must be after released_at")
		}
		if m.ExpiresAt.Sub(m.ReleasedAt) > maxManifestTTL {
			return nil, nil, fmt.Errorf("agent: manifest expires_at exceeds maximum TTL (%s)", maxManifestTTL)
		}
	}
	artifacts := make([]UpdateArtifact, len(m.Artifacts))
	for i, a := range m.Artifacts {
		a.OS = strings.ToLower(strings.TrimSpace(a.OS))
		a.Arch = strings.ToLower(strings.TrimSpace(a.Arch))
		a.URL = strings.TrimSpace(a.URL)
		a.SHA256 = strings.ToLower(strings.TrimSpace(a.SHA256))
		if a.OS == "" || a.Arch == "" || a.URL == "" {
			return nil, nil, fmt.Errorf("agent: artifact[%d] missing os, arch, or url", i)
		}
		if len(a.SHA256) != 64 {
			return nil, nil, fmt.Errorf("agent: artifact[%d] sha256 must be 64 hex characters", i)
		}
		if _, hErr := hex.DecodeString(a.SHA256); hErr != nil {
			return nil, nil, fmt.Errorf("agent: artifact[%d] sha256 is not valid hex", i)
		}
		if a.Size < 0 || a.Size > maxUpdateBinaryBytes {
			return nil, nil, fmt.Errorf("agent: artifact[%d] size %d out of range", i, a.Size)
		}
		artifacts[i] = a
	}
	m.Artifacts = artifacts
	manifestRaw, err = json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("agent: marshal update manifest: %w", err)
	}
	manifestRaw = append(manifestRaw, '\n')
	sig := ed25519.Sign(priv, manifestRaw)
	sigHex = []byte(hex.EncodeToString(sig) + "\n")
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, nil, errors.New("agent: derive Ed25519 public key failed")
	}
	if _, err := VerifyManifestSignature(manifestRaw, sigHex, []ed25519.PublicKey{pub}, m.Track, now); err != nil {
		return nil, nil, fmt.Errorf("agent: self-verify signed manifest: %w", err)
	}
	return manifestRaw, sigHex, nil
}

func validateUpdateURL(raw string, allowLoopbackHTTP bool) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("agent: invalid update URL %q", raw)
	}
	if u.User != nil {
		return "", fmt.Errorf("agent: update URL %q must not contain userinfo", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u.String(), nil
	case "http":
		h := strings.Trim(strings.ToLower(u.Hostname()), "[]")
		if allowLoopbackHTTP && (h == "127.0.0.1" || h == "localhost" || h == "::1") {
			return u.String(), nil
		}
		return "", fmt.Errorf("agent: update URL %q must use https://", raw)
	default:
		return "", fmt.Errorf("agent: unsupported update URL scheme %q", u.Scheme)
	}
}

func configuredProxyAddrs() map[string]bool {
	out := make(map[string]bool)
	for _, envKey := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		raw := strings.TrimSpace(os.Getenv(envKey))
		if raw == "" {
			continue
		}
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		port := u.Port()
		if port == "" {
			if strings.EqualFold(u.Scheme, "https") {
				port = "443"
			} else {
				port = "80"
			}
		}
		out[strings.ToLower(net.JoinHostPort(u.Hostname(), port))] = true
	}
	return out
}

func newUpdateHTTPClient(allowLoopbackHTTP bool, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	proxyAddrs := configuredProxyAddrs()
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			// Explicitly allow dialing a user-configured HTTP(S)_PROXY host:port so
			// developers behind local/corporate proxies can still fetch signed updates.
			if proxyAddrs[strings.ToLower(net.JoinHostPort(host, port))] {
				return dialer.DialContext(ctx, network, addr)
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("agent: update host %q resolved to no addresses", host)
			}
			var allowed []net.IP
			for _, ia := range ips {
				ip := ia.IP
				if allowLoopbackHTTP && ip.IsLoopback() {
					allowed = append(allowed, ip)
					continue
				}
				if envelope.IsDisallowedDialIP(ip) {
					return nil, fmt.Errorf("agent: update host %q resolved to disallowed IP %s", host, ip)
				}
				allowed = append(allowed, ip)
			}
			var lastErr error
			for _, ip := range allowed {
				conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dErr == nil {
					return conn, nil
				}
				lastErr = dErr
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxUpdateRedirects {
				return fmt.Errorf("agent: update request exceeded %d redirects", maxUpdateRedirects)
			}
			if _, err := validateUpdateURL(req.URL.String(), allowLoopbackHTTP); err != nil {
				return fmt.Errorf("agent: blocked update redirect: %w", err)
			}
			// Never leak auth/cookie headers across redirects.
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			return nil
		},
	}
}

func decodeSignatureBytes(raw []byte) ([]byte, error) {
	if len(raw) == ed25519.SignatureSize {
		return raw, nil
	}
	s := strings.TrimSpace(string(raw))
	if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
		return b, nil
	}
	return nil, errors.New("agent: invalid Ed25519 signature encoding (expected 64-byte raw, hex, or base64)")
}

// VerifyManifestSignature verifies an Ed25519-signed UpdateManifest and checks expiry and track.
// Fails closed when no trusted public keys are configured.
func VerifyManifestSignature(manifestRaw, sigRaw []byte, trusted []ed25519.PublicKey, expectedTrack string, now time.Time) (UpdateManifest, error) {
	return VerifyManifestWithPolicy(manifestRaw, sigRaw, trusted, expectedTrack, now, ManifestVerifyPolicy{})
}

// VerifyManifestWithPolicy verifies an Ed25519-signed UpdateManifest with optional unattended
// freshness (mandatory ExpiresAt, bounded TTL) and monotonic sequence anti-rollback checks.
func VerifyManifestWithPolicy(manifestRaw, sigRaw []byte, trusted []ed25519.PublicKey, expectedTrack string, now time.Time, policy ManifestVerifyPolicy) (UpdateManifest, error) {
	if len(trusted) == 0 {
		return UpdateManifest{}, errors.New("agent: no trusted Ed25519 release public keys configured (fail-closed)")
	}
	sig, err := decodeSignatureBytes(sigRaw)
	if err != nil {
		return UpdateManifest{}, err
	}
	verified := false
	for _, pub := range trusted {
		if len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, manifestRaw, sig) {
			verified = true
			break
		}
	}
	if !verified {
		return UpdateManifest{}, errors.New("agent: manifest Ed25519 signature verification failed")
	}
	var m UpdateManifest
	if err := json.Unmarshal(manifestRaw, &m); err != nil {
		return UpdateManifest{}, fmt.Errorf("agent: decode update manifest: %w", err)
	}
	if strings.TrimSpace(m.Version) == "" {
		return UpdateManifest{}, errors.New("agent: update manifest missing version")
	}
	track := strings.ToLower(strings.TrimSpace(m.Track))
	if track != "stable" && track != "canary" {
		return UpdateManifest{}, fmt.Errorf("agent: unsupported update track %q", m.Track)
	}
	if expectedTrack != "" && track != strings.ToLower(strings.TrimSpace(expectedTrack)) {
		return UpdateManifest{}, fmt.Errorf("agent: manifest track %q does not match requested track %q", m.Track, expectedTrack)
	}
	if m.RolloutPercent != nil && (*m.RolloutPercent < 0 || *m.RolloutPercent > 100) {
		return UpdateManifest{}, fmt.Errorf("agent: invalid rollout_percent %d", *m.RolloutPercent)
	}
	if u := strings.ToLower(strings.TrimSpace(m.Urgency)); u != "" && u != "normal" && u != "security" {
		return UpdateManifest{}, fmt.Errorf("agent: unsupported update urgency %q", m.Urgency)
	}
	if policy.Unattended && m.ExpiresAt.IsZero() {
		return UpdateManifest{}, errors.New("agent: unattended auto-update requires manifest expires_at")
	}
	if policy.Unattended && m.SchemaVersion >= 2 && m.ReleasedAt.IsZero() {
		return UpdateManifest{}, errors.New("agent: unattended schema_version=2 manifest requires released_at")
	}
	if !m.ExpiresAt.IsZero() {
		if !now.Before(m.ExpiresAt) {
			return UpdateManifest{}, errors.New("agent: update manifest has expired")
		}
		if policy.Unattended {
			if !m.ReleasedAt.IsZero() {
				if !m.ExpiresAt.After(m.ReleasedAt) {
					return UpdateManifest{}, errors.New("agent: update manifest expires_at must be after released_at")
				}
				if m.ExpiresAt.Sub(m.ReleasedAt) > maxManifestTTL {
					return UpdateManifest{}, fmt.Errorf("agent: update manifest TTL exceeds %s", maxManifestTTL)
				}
			}
			// Bound TTL relative to local clock even when released_at is omitted or skewed into the future.
			if m.ExpiresAt.Sub(now) > maxManifestTTL {
				return UpdateManifest{}, fmt.Errorf("agent: update manifest expiry exceeds maximum TTL (%s)", maxManifestTTL)
			}
		}
	}
	if policy.MinSeq > 0 && m.Seq < policy.MinSeq {
		return UpdateManifest{}, fmt.Errorf("agent: update manifest seq %d regressed below local watermark %d", m.Seq, policy.MinSeq)
	}
	return m, nil
}

// ResolveUpdateTargetPath resolves symlinks so atomic binary replacement targets the real binary.
func ResolveUpdateTargetPath(override string) (string, error) {
	targetPath := strings.TrimSpace(override)
	if targetPath == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("agent: resolve executable path: %w", err)
		}
		targetPath = exe
	}
	if resolved, err := filepath.EvalSymlinks(targetPath); err == nil && resolved != "" {
		targetPath = resolved
	}
	if abs, err := filepath.Abs(targetPath); err == nil {
		targetPath = abs
	}
	return targetPath, nil
}

func isManagedPackagePath(targetPath string) bool {
	norm := strings.ToLower(filepath.ToSlash(targetPath))
	markers := []string{
		"/cellar/",
		"/opt/homebrew/",
		"/home/linuxbrew/",
		"/nix/store/",
		"/scoop/apps/",
		"/microsoft/winget/packages/",
		"/usr/lib/node_modules/",
	}
	for _, m := range markers {
		if strings.Contains(norm, m) {
			return true
		}
	}
	return false
}

func isDirWritable(dir string) bool {
	f, err := os.CreateTemp(dir, ".graft-agent-writecheck-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

// DetectUpdateEnvironment checks whether the current binary is eligible for unattended replacement.
func DetectUpdateEnvironment(targetPath, currentVersion, commit string, pubKeys []ed25519.PublicKey) UpdateEnvironment {
	env := UpdateEnvironment{TargetPath: targetPath}
	if IsDevVersion(currentVersion) || strings.EqualFold(strings.TrimSpace(commit), "dev") || len(pubKeys) == 0 {
		env.IsDevBuild = true
		env.Reason = "development build or no pinned Ed25519 release public keys"
		return env
	}
	if targetPath != "" && isManagedPackagePath(targetPath) {
		env.ManagedExternally = true
		env.Reason = "binary appears managed by an external package manager"
		return env
	}
	if targetPath != "" && !isDirWritable(filepath.Dir(targetPath)) {
		env.ReadOnlyDir = true
		env.Reason = "binary directory is not writable by current user"
		return env
	}
	return env
}

func defaultSelfCheck(ctx context.Context, binaryPath, expectedVersion string) error {
	cCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cCtx, binaryPath, "version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("staged binary self-check failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" {
		return errors.New("staged binary self-check returned empty output")
	}
	if want := strings.TrimPrefix(strings.TrimSpace(expectedVersion), "v"); want != "" {
		matched := false
		for _, tok := range strings.Fields(trimmed) {
			norm := strings.TrimPrefix(strings.Trim(tok, "(),;"), "v")
			if norm == want {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("staged binary version mismatch: got %q, want %q", trimmed, want)
		}
	}
	return nil
}

// CleanupOldBinary best-effort removes any stale "<exePath>.old" left behind after a swap.
// Callers must pass stateDir or verify !ShouldPreserveOldBinary(stateDir) before removing.
func CleanupOldBinary(exePath string) {
	if strings.TrimSpace(exePath) == "" {
		return
	}
	_ = os.Remove(exePath + ".old")
}

// CleanupOldBinaryIfSafe removes "<exePath>.old" only when no pending_verify rollback is active.
func CleanupOldBinaryIfSafe(exePath, stateDir string) {
	if ShouldPreserveOldBinary(stateDir) {
		return
	}
	CleanupOldBinary(exePath)
}

func copyFileAtomicMode(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".graft-agent-bak-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return atomicfile.SyncDir(filepath.Dir(dst))
}

func renameWithRetry(src, dst string) error {
	var lastErr error
	attempts := 1
	if runtime.GOOS == "windows" {
		attempts = windowsSwapRetries
	}
	for i := range attempts {
		err := os.Rename(src, dst)
		if err == nil {
			return nil
		}
		lastErr = err
		if i+1 < attempts {
			time.Sleep(windowsSwapRetryDelay)
		}
	}
	return lastErr
}

func cleanupStaleUpdateTempFiles(dir string, now time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := now.Add(-time.Hour)
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasPrefix(name, ".graft-agent-update-") &&
			!strings.HasPrefix(name, ".graft-agent-bak-") &&
			!strings.HasPrefix(name, ".graft-agent-writecheck-") {
			continue
		}
		info, iErr := ent.Info()
		if iErr != nil || !info.ModTime().Before(cutoff) {
			continue
		}
		_ = os.Remove(filepath.Join(dir, name))
	}
}

// InstallStagedBinary atomically swaps stagedPath onto targetPath, optionally retaining "<targetPath>.old".
func InstallStagedBinary(stagedPath, targetPath string, useBackupSwap, keepBackup bool) (backupPath string, err error) {
	dir := filepath.Dir(targetPath)
	oldPath := targetPath + ".old"
	if useBackupSwap || runtime.GOOS == "windows" {
		_ = os.Remove(oldPath)
		if err := renameWithRetry(targetPath, oldPath); err != nil {
			return "", fmt.Errorf("agent: backup current binary to .old: %w", err)
		}
		if err := renameWithRetry(stagedPath, targetPath); err != nil {
			// Roll back immediately so installation is never left broken.
			_ = renameWithRetry(oldPath, targetPath)
			return "", fmt.Errorf("agent: install updated binary (rolled back .old): %w", err)
		}
		_ = atomicfile.SyncDir(dir)
		if keepBackup {
			return oldPath, nil
		}
		return "", nil
	}
	var createdBackup string
	if keepBackup {
		mode := os.FileMode(0o755)
		if srcInfo, sErr := os.Stat(targetPath); sErr == nil && srcInfo.Mode().Perm() != 0 {
			mode = srcInfo.Mode().Perm()
		}
		if bErr := copyFileAtomicMode(targetPath, oldPath, mode); bErr != nil {
			return "", fmt.Errorf("agent: create rollback backup %q: %w", oldPath, bErr)
		}
		createdBackup = oldPath
	}
	if err := os.Rename(stagedPath, targetPath); err != nil {
		// Return empty backupPath because targetPath was NOT replaced.
		return "", fmt.Errorf("agent: atomic replace binary: %w", err)
	}
	if err := atomicfile.SyncDir(dir); err != nil {
		// Rename already succeeded; return createdBackup so caller keeps pending_verify rollback metadata.
		return createdBackup, fmt.Errorf("agent: sync target dir after update: %w", err)
	}
	return createdBackup, nil
}

// RollbackFromBackup restores backupPath over targetPath atomically.
func RollbackFromBackup(backupPath, targetPath string) error {
	if strings.TrimSpace(backupPath) == "" {
		backupPath = targetPath + ".old"
	}
	info, err := os.Stat(backupPath)
	if err != nil || info.IsDir() {
		return fmt.Errorf("agent: rollback backup %q is missing or invalid", backupPath)
	}
	if runtime.GOOS == "windows" {
		badPath := targetPath + ".bad"
		_ = os.Remove(badPath)
		if err := renameWithRetry(targetPath, badPath); err != nil {
			return fmt.Errorf("agent: move broken binary aside: %w", err)
		}
		if err := renameWithRetry(backupPath, targetPath); err != nil {
			_ = renameWithRetry(badPath, targetPath)
			return fmt.Errorf("agent: restore backup binary: %w", err)
		}
		_ = atomicfile.SyncDir(filepath.Dir(targetPath))
		return nil
	}
	if err := os.Rename(backupPath, targetPath); err != nil {
		return fmt.Errorf("agent: restore backup binary: %w", err)
	}
	return atomicfile.SyncDir(filepath.Dir(targetPath))
}

func fetchBounded(ctx context.Context, cli *http.Client, targetURL string, limit int64, ifNoneMatch string) (data []byte, etag string, notModified bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, "", false, err
	}
	req.Header.Set("Cache-Control", "no-cache")
	if strings.TrimSpace(ifNoneMatch) != "" {
		req.Header.Set("If-None-Match", strings.TrimSpace(ifNoneMatch))
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, "", false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified {
		return nil, strings.TrimSpace(resp.Header.Get("ETag")), true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", false, fmt.Errorf("agent: GET %s returned HTTP %d", targetURL, resp.StatusCode)
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, "", false, err
	}
	if int64(len(data)) > limit {
		return nil, "", false, fmt.Errorf("agent: response from %s exceeded %d bytes", targetURL, limit)
	}
	return data, strings.TrimSpace(resp.Header.Get("ETag")), false, nil
}

func versionInList(ver string, list []string) bool {
	norm := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	if norm == "" {
		return false
	}
	for _, item := range list {
		if strings.TrimPrefix(strings.TrimSpace(item), "v") == norm {
			return true
		}
	}
	return false
}

// RunSelfUpdate verifies a signed update manifest and, when mode=="apply" and !CheckOnly,
// downloads, verifies SHA-256, self-checks, and stages or atomically replaces the target binary.
func RunSelfUpdate(ctx context.Context, opts UpdateOptions) (UpdateResult, error) {
	mode := strings.ToLower(strings.TrimSpace(opts.AutoUpdateMode))
	if mode == "" {
		mode = "apply"
	}
	if mode != "off" && mode != "notify" && mode != "apply" {
		return UpdateResult{}, fmt.Errorf("agent: invalid auto-update mode %q (expected off, notify, or apply)", mode)
	}
	track := strings.ToLower(strings.TrimSpace(opts.Track))
	if track == "" {
		track = "stable"
	}
	if track != "stable" && track != "canary" {
		return UpdateResult{}, fmt.Errorf("agent: invalid update track %q (expected stable or canary)", track)
	}
	res := UpdateResult{
		Track:          track,
		CurrentVersion: opts.CurrentVersion,
		Mode:           mode,
		Status:         "idle",
	}
	if mode == "off" {
		res.Status = "disabled"
		res.Message = "auto-update disabled"
		return res, nil
	}

	manifestURL, err := validateUpdateURL(opts.ManifestURL, opts.AllowLoopbackHTTP)
	if err != nil {
		return res, err
	}
	sigURL := strings.TrimSpace(opts.SignatureURL)
	if sigURL == "" {
		sigURL = manifestURL + ".sig"
	}
	sigURL, err = validateUpdateURL(sigURL, opts.AllowLoopbackHTTP)
	if err != nil {
		return res, err
	}
	cli := opts.HTTPClient
	if cli == nil {
		cli = newUpdateHTTPClient(opts.AllowLoopbackHTTP, 60*time.Second)
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn()

	manifestRaw, etag, notMod, err := fetchBounded(ctx, cli, manifestURL, maxManifestBytes, opts.IfNoneMatch)
	if err != nil {
		return res, err
	}
	res.ManifestETag = etag
	if notMod {
		res.NotModified = true
		res.Status = "up_to_date"
		res.Message = "manifest not modified"
		return res, nil
	}
	sigRaw, _, _, err := fetchBounded(ctx, cli, sigURL, maxSignatureBytes, "")
	if err != nil {
		return res, err
	}
	manifest, err := VerifyManifestWithPolicy(manifestRaw, sigRaw, opts.TrustedPubKeys, track, now, ManifestVerifyPolicy{
		Unattended: opts.Unattended,
		MinSeq:     opts.MinSeq,
	})
	if err != nil {
		return res, err
	}
	res.LatestVersion = manifest.Version
	res.ManifestSeq = manifest.Seq
	res.Urgency = manifest.Urgency
	res.NotesURL = manifest.NotesURL

	if track == "stable" && !opts.AllowPrerelease && HasPrerelease(manifest.Version) {
		res.Status = "up_to_date"
		res.Message = fmt.Sprintf("skipping prerelease %s on stable track", manifest.Version)
		return res, nil
	}
	res.UpdateAvailable = CompareSemVer(manifest.Version, opts.CurrentVersion) > 0
	if !res.UpdateAvailable {
		res.Status = "up_to_date"
		res.Message = "already up to date"
		return res, nil
	}
	if manifest.MinFromVersion != "" && CompareSemVer(opts.CurrentVersion, manifest.MinFromVersion) < 0 {
		res.Status = "blocked_min_from_version"
		res.Message = fmt.Sprintf("current version %s is older than required bridge version %s", opts.CurrentVersion, manifest.MinFromVersion)
		return res, fmt.Errorf("agent: %s", res.Message)
	}
	if versionInList(manifest.Version, opts.FailedVersions) {
		res.Status = "skipped_failed_version"
		res.Message = fmt.Sprintf("skipping previously rolled-back version %s", manifest.Version)
		return res, nil
	}
	if opts.Unattended && manifest.RolloutPercent != nil {
		pct := *manifest.RolloutPercent
		if pct == 0 {
			res.Status = "deferred_rollout"
			res.Message = fmt.Sprintf("rollout paused for %s (rollout_percent=0)", manifest.Version)
			return res, nil
		}
		if pct < 100 {
			id := strings.TrimSpace(opts.InstallID)
			if id == "" {
				id = "default"
			}
			if RolloutBucket(id, manifest.Version) >= pct {
				res.Status = "deferred_rollout"
				res.Message = fmt.Sprintf("deferring %s due to staged rollout (%d%%)", manifest.Version, pct)
				return res, nil
			}
		}
	}

	targetOS := opts.TargetOS
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	targetArch := opts.TargetArch
	if targetArch == "" {
		targetArch = runtime.GOARCH
	}
	var art *UpdateArtifact
	for i := range manifest.Artifacts {
		if manifest.Artifacts[i].OS == targetOS && manifest.Artifacts[i].Arch == targetArch {
			art = &manifest.Artifacts[i]
			break
		}
	}
	if art == nil {
		return res, fmt.Errorf("agent: no artifact in manifest %s for %s/%s", manifest.Version, targetOS, targetArch)
	}
	artURL, err := validateUpdateURL(art.URL, opts.AllowLoopbackHTTP)
	if err != nil {
		return res, err
	}
	res.ArtifactURL = artURL
	wantSHA := strings.ToLower(strings.TrimSpace(art.SHA256))
	if len(wantSHA) != 64 {
		return res, errors.New("agent: artifact sha256 must be 64 hex characters")
	}
	if _, hErr := hex.DecodeString(wantSHA); hErr != nil {
		return res, errors.New("agent: artifact sha256 is not valid hex")
	}
	if art.Size < 0 || art.Size > maxUpdateBinaryBytes {
		return res, fmt.Errorf("agent: artifact size %d exceeds maximum allowed %d bytes", art.Size, maxUpdateBinaryBytes)
	}

	if opts.CheckOnly || mode == "notify" {
		res.Status = "update_available"
		res.Message = fmt.Sprintf("update available: %s -> %s (track=%s)", opts.CurrentVersion, manifest.Version, track)
		return res, nil
	}

	if opts.Unattended && !opts.IgnoreWindow && manifest.Urgency != "security" && strings.TrimSpace(opts.MaintenanceWindow) != "" && !InMaintenanceWindow(opts.MaintenanceWindow, now) {
		res.Status = "deferred_window"
		res.Message = fmt.Sprintf("update %s deferred until maintenance window %s", manifest.Version, opts.MaintenanceWindow)
		return res, nil
	}

	targetPath, err := ResolveUpdateTargetPath(opts.TargetPath)
	if err != nil {
		return res, err
	}
	if opts.Unattended && isManagedPackagePath(targetPath) {
		res.Status = "notify_managed_externally"
		res.Message = fmt.Sprintf("update available: %s -> %s (upgrade via your package manager)", opts.CurrentVersion, manifest.Version)
		return res, nil
	}
	targetDir := filepath.Dir(targetPath)
	if !isDirWritable(targetDir) {
		if opts.Unattended {
			res.Status = "notify_readonly"
			res.Message = fmt.Sprintf("update available: %s -> %s (%s is not writable)", opts.CurrentVersion, manifest.Version, targetDir)
			return res, nil
		}
		return res, fmt.Errorf("agent: target directory %q is not writable", targetDir)
	}

	diskFreeFn := opts.DiskFreeFn
	if diskFreeFn == nil {
		diskFreeFn = diskfree.AvailableBytes
	}
	minFree := uint64(minUpdateFreeDiskBytes)
	if art.Size > 0 && uint64(art.Size)*3 > minFree {
		minFree = uint64(art.Size) * 3
	}
	if avail, dErr := diskFreeFn(targetDir); dErr == nil && avail < minFree {
		res.Status = "deferred_disk_low"
		res.Message = fmt.Sprintf("insufficient disk space in %s (available=%d, required=%d)", targetDir, avail, minFree)
		return res, nil
	}

	if strings.TrimSpace(opts.StateDir) != "" {
		if err := os.MkdirAll(opts.StateDir, 0o700); err != nil {
			return res, err
		}
		lock, lErr := atomicfile.AcquireDirLock(filepath.Join(opts.StateDir, updateLockFileName))
		if lErr != nil {
			return res, fmt.Errorf("agent: another update is already in progress: %w", lErr)
		}
		defer func() { _ = lock.Close() }()
		cleanupStaleUpdateTempFiles(targetDir, now)
	}

	tmpFile, err := os.CreateTemp(targetDir, ".graft-agent-update-*")
	if err != nil {
		return res, fmt.Errorf("agent: create temp update file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, artURL, nil)
	if err != nil {
		_ = tmpFile.Close()
		return res, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		_ = tmpFile.Close()
		return res, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = tmpFile.Close()
		return res, fmt.Errorf("agent: download %s returned HTTP %d", artURL, resp.StatusCode)
	}
	limitBytes := int64(maxUpdateBinaryBytes)
	if art.Size > 0 {
		limitBytes = art.Size
	}
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(tmpFile, hasher), io.LimitReader(resp.Body, limitBytes+1))
	_ = resp.Body.Close()
	if copyErr != nil {
		_ = tmpFile.Close()
		return res, fmt.Errorf("agent: download artifact: %w", copyErr)
	}
	if written > limitBytes {
		_ = tmpFile.Close()
		return res, errors.New("agent: artifact exceeded maximum allowed size")
	}
	if art.Size > 0 && written != art.Size {
		_ = tmpFile.Close()
		return res, fmt.Errorf("agent: artifact size mismatch (got %d, want %d)", written, art.Size)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return res, fmt.Errorf("agent: sync temp update file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return res, err
	}
	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(gotSHA), []byte(wantSHA)) != 1 {
		return res, fmt.Errorf("agent: artifact sha256 mismatch (got %s, want %s)", gotSHA, wantSHA)
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return res, err
	}

	selfCheck := opts.SelfCheck
	if selfCheck == nil {
		selfCheck = defaultSelfCheck
	}
	if err := selfCheck(ctx, tmpPath, manifest.Version); err != nil {
		return res, err
	}
	if opts.SelfCheck == nil && strings.TrimSpace(opts.ConfigPath) != "" {
		if _, statErr := os.Stat(opts.ConfigPath); statErr == nil {
			vCtx, vCancel := context.WithTimeout(ctx, 10*time.Second)
			cmd := exec.CommandContext(vCtx, tmpPath, "config", "validate", "--config", opts.ConfigPath)
			out, vErr := cmd.CombinedOutput()
			vCancel()
			if vErr != nil {
				return res, fmt.Errorf("staged binary config compatibility check failed: %w (%s)", vErr, strings.TrimSpace(string(out)))
			}
		}
	}

	if opts.StageOnly {
		cleanupTmp = false
		res.Staged = true
		res.StagedPath = tmpPath
		res.Status = "staged"
		res.Message = fmt.Sprintf("staged %s -> %s", opts.CurrentVersion, manifest.Version)
		return res, nil
	}

	backupPath, err := InstallStagedBinary(tmpPath, targetPath, opts.UseBackupSwap, opts.KeepBackup)
	if err != nil {
		return res, err
	}
	cleanupTmp = false
	res.Applied = true
	res.BackupPath = backupPath
	res.Status = "applied"
	res.Message = fmt.Sprintf("updated %s -> %s", opts.CurrentVersion, manifest.Version)
	return res, nil
}
