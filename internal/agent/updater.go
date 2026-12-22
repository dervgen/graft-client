package agent

import (
	"bytes"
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
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	maxManifestBytes     = 512 * 1024
	maxSignatureBytes    = 4096
	maxUpdateBinaryBytes = 128 << 20
)

// DefaultUpdatePubKeys holds pinned Ed25519 release signing keys (hex-encoded, populated at release build time via ldflags or caller config).
var DefaultUpdatePubKeys = ""

// UpdateArtifact describes one OS/Arch binary artifact inside a signed UpdateManifest.
type UpdateArtifact struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

// UpdateManifest is the Ed25519-signed release catalog fetched by graft-agent update.
type UpdateManifest struct {
	Track      string           `json:"track"` // "stable" | "canary"
	Version    string           `json:"version"`
	ReleasedAt time.Time        `json:"released_at"`
	ExpiresAt  time.Time        `json:"expires_at,omitzero"`
	Artifacts  []UpdateArtifact `json:"artifacts"`
}

// UpdateOptions configures signature verification, download, and atomic binary replacement.
type UpdateOptions struct {
	Track             string
	CurrentVersion    string
	ManifestURL       string
	SignatureURL      string // defaults to ManifestURL + ".sig"
	TrustedPubKeys    []ed25519.PublicKey
	TargetPath        string
	TargetOS          string
	TargetArch        string
	AutoUpdateMode    string // "off" | "notify" | "apply" (default "notify")
	CheckOnly         bool
	AllowLoopbackHTTP bool
	UseBackupSwap     bool // defaults to runtime.GOOS == "windows"
	Now               func() time.Time
	HTTPClient        *http.Client
	SelfCheck         func(ctx context.Context, binaryPath string) error
}

// UpdateResult reports the outcome of a manifest verification or self-update run.
type UpdateResult struct {
	Track           string `json:"track"`
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version"`
	UpdateAvailable bool   `json:"update_available"`
	Applied         bool   `json:"applied"`
	Mode            string `json:"mode"`
	ArtifactURL     string `json:"artifact_url,omitempty"`
	Message         string `json:"message,omitempty"`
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
	if m.Track != "stable" && m.Track != "canary" {
		return nil, nil, fmt.Errorf("agent: unsupported update track %q", m.Track)
	}
	if m.Version == "" {
		return nil, nil, errors.New("agent: update manifest missing version")
	}
	if len(m.Artifacts) == 0 {
		return nil, nil, errors.New("agent: update manifest requires at least one artifact")
	}
	if m.ReleasedAt.IsZero() {
		m.ReleasedAt = now.UTC()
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
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u.String(), nil
	case "http":
		h := strings.ToLower(u.Hostname())
		if allowLoopbackHTTP && (h == "127.0.0.1" || h == "localhost" || h == "::1") {
			return u.String(), nil
		}
		return "", fmt.Errorf("agent: update URL %q must use https://", raw)
	default:
		return "", fmt.Errorf("agent: unsupported update URL scheme %q", u.Scheme)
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
	if !m.ExpiresAt.IsZero() && !now.Before(m.ExpiresAt) {
		return UpdateManifest{}, errors.New("agent: update manifest has expired")
	}
	return m, nil
}

func defaultSelfCheck(ctx context.Context, binaryPath string) error {
	cCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cCtx, binaryPath, "version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("staged binary self-check failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return errors.New("staged binary self-check returned empty output")
	}
	return nil
}

// CleanupOldBinary best-effort removes any stale "<exePath>.old" left behind after a Windows atomic swap.
func CleanupOldBinary(exePath string) {
	if strings.TrimSpace(exePath) == "" {
		return
	}
	_ = os.Remove(exePath + ".old")
}

func fetchBounded(ctx context.Context, cli *http.Client, targetURL string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("agent: GET %s returned HTTP %d", targetURL, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("agent: response from %s exceeded %d bytes", targetURL, limit)
	}
	return data, nil
}

// RunSelfUpdate verifies a signed update manifest and, when mode=="apply" and !CheckOnly,
// downloads, verifies SHA-256, self-checks, and atomically replaces the target binary.
func RunSelfUpdate(ctx context.Context, opts UpdateOptions) (UpdateResult, error) {
	mode := strings.ToLower(strings.TrimSpace(opts.AutoUpdateMode))
	if mode == "" {
		mode = "notify"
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
	}
	if mode == "off" {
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
		cli = newAgentHTTPClient(30 * time.Second)
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	manifestRaw, err := fetchBounded(ctx, cli, manifestURL, maxManifestBytes)
	if err != nil {
		return res, err
	}
	sigRaw, err := fetchBounded(ctx, cli, sigURL, maxSignatureBytes)
	if err != nil {
		return res, err
	}
	manifest, err := VerifyManifestSignature(manifestRaw, sigRaw, opts.TrustedPubKeys, track, nowFn())
	if err != nil {
		return res, err
	}
	res.LatestVersion = manifest.Version
	res.UpdateAvailable = CompareSemVer(manifest.Version, opts.CurrentVersion) > 0
	if !res.UpdateAvailable {
		res.Message = "already up to date"
		return res, nil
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

	if opts.CheckOnly || mode == "notify" {
		res.Message = fmt.Sprintf("update available: %s -> %s (track=%s)", opts.CurrentVersion, manifest.Version, track)
		return res, nil
	}

	targetPath := strings.TrimSpace(opts.TargetPath)
	if targetPath == "" {
		exe, eErr := os.Executable()
		if eErr != nil {
			return res, fmt.Errorf("agent: resolve executable path: %w", eErr)
		}
		targetPath = exe
	}
	targetDir := filepath.Dir(targetPath)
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
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(tmpFile, hasher), io.LimitReader(resp.Body, maxUpdateBinaryBytes+1))
	_ = resp.Body.Close()
	if copyErr != nil {
		_ = tmpFile.Close()
		return res, fmt.Errorf("agent: download artifact: %w", copyErr)
	}
	if written > maxUpdateBinaryBytes {
		_ = tmpFile.Close()
		return res, errors.New("agent: artifact exceeded maximum allowed size")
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
	if err := selfCheck(ctx, tmpPath); err != nil {
		return res, err
	}

	useSwap := opts.UseBackupSwap || runtime.GOOS == "windows"
	if useSwap {
		oldPath := targetPath + ".old"
		_ = os.Remove(oldPath)
		if err := os.Rename(targetPath, oldPath); err != nil {
			return res, fmt.Errorf("agent: backup current binary to .old: %w", err)
		}
		if err := os.Rename(tmpPath, targetPath); err != nil {
			// Roll back immediately so installation is never left broken.
			_ = os.Rename(oldPath, targetPath)
			return res, fmt.Errorf("agent: install updated binary (rolled back .old): %w", err)
		}
	} else {
		if err := os.Rename(tmpPath, targetPath); err != nil {
			return res, fmt.Errorf("agent: atomic replace binary: %w", err)
		}
	}
	cleanupTmp = false
	res.Applied = true
	res.Message = fmt.Sprintf("updated %s -> %s", opts.CurrentVersion, manifest.Version)
	return res, nil
}
