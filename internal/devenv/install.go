package devenv

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/netguard"
)

const (
	maxToolchainDownloadBytes = 2 << 30 // 2 GiB safety ceiling (covers LLVM tarball)
	maxTarXzEntries           = 100000
	maxSymlinkResolveDepth    = 32
)

var tarVerboseLineRe = regexp.MustCompile(`^([-dlh][rwxstST-]{9})\s+\S+\s+(\d+)\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}(?::\d{2})? (.*)$`)

// pinnedToolchainSHA256LinuxAmd64 pins official upstream SHA-256 digests for the default
// linux/amd64 toolchain versions declared in manager.go.
var pinnedToolchainSHA256LinuxAmd64 = map[string]string{
	"bazel@" + DefaultBazelVersion: "7f775b54bbec487efaf0f49ccda1d2ed02cd34f582edfdd6aeeec76e39ef585c",
	"go@" + DefaultGoVersion:       "7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840",
	"node@" + DefaultNodeVersion:   "cdeb8670a0c81f51b4dc4ac61919f9b1ad917b304bf8221eb939570663d240f8",
	"pnpm@" + DefaultPnpmVersion:   "3ec79240658f0ee4e8977f21ee2c598c7a8b8d06b86dc564f2ec6cb099fd8ac2",
	"uv@" + DefaultUVVersion:       "0aaf451c391d3913823bfb8ed354b446dcfd0553a32ed8266611e4181c61fd51",
	"llvm@" + DefaultLLVMVersion:   "4a5ec53951a584ed36f80240f6fbf8fdd46b4cf6c7ee87cc2d5018dc37caf679",
}

// PinnedToolchainSHA256 returns the built-in linux/amd64 SHA-256 digest for a toolchain version, if pinned.
func PinnedToolchainSHA256(name, version string) (string, bool) {
	sum, ok := pinnedToolchainSHA256LinuxAmd64[strings.ToLower(strings.TrimSpace(name))+"@"+strings.TrimSpace(version)]
	return sum, ok
}

// InstallToolchainRequest configures non-root installation of one toolchain into DataDir/toolchains.
type InstallToolchainRequest struct {
	Name               string `json:"name"`
	Version            string `json:"version,omitempty"`
	URL                string `json:"url,omitempty"`
	SHA256             string `json:"sha256,omitempty"`
	Force              bool   `json:"force,omitempty"`
	AllowUnverifiedURL bool   `json:"allow_unverified_url,omitempty"`
	AllowHost          bool   `json:"-"` // internal test flag
}

// InstallToolchainResult describes the outcome of a managed toolchain installation.
type InstallToolchainResult struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	SourceURL  string `json:"source_url,omitempty"`
	InstallDir string `json:"install_dir"`
	BinaryPath string `json:"binary_path"`
	SHA256     string `json:"sha256,omitempty"`
	AlreadySet bool   `json:"already_installed,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// InstallToolchain downloads and installs a supported toolchain (bazel, go, node, pnpm, uv, llvm)
// into DataDir/toolchains without requiring root privileges.
func (m *Manager) InstallToolchain(ctx context.Context, req InstallToolchainRequest) (InstallToolchainResult, error) {
	if m == nil {
		return InstallToolchainResult{}, fmt.Errorf("%w: manager is nil", ErrInvalidRequest)
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		if !req.AllowHost {
			return InstallToolchainResult{}, fmt.Errorf("%w: current platform is %s/%s", ErrUnsupportedPlatform, runtime.GOOS, runtime.GOARCH)
		}
	}

	name := strings.ToLower(strings.TrimSpace(req.Name))
	ver := strings.TrimSpace(req.Version)
	switch name {
	case "bazel":
		if ver == "" {
			ver = DefaultBazelVersion
		}
	case "go":
		if ver == "" {
			ver = DefaultGoVersion
		}
	case "node":
		if ver == "" {
			ver = DefaultNodeVersion
		}
	case "pnpm":
		if ver == "" {
			ver = DefaultPnpmVersion
		}
	case "uv":
		if ver == "" {
			ver = DefaultUVVersion
		}
	case "llvm":
		if ver == "" {
			ver = DefaultLLVMVersion
		}
	default:
		return InstallToolchainResult{}, fmt.Errorf("%w: unsupported installable toolchain %q (supported: bazel, go, node, pnpm, uv, llvm)", ErrInvalidRequest, req.Name)
	}
	if !validVersionRe.MatchString(ver) {
		return InstallToolchainResult{}, fmt.Errorf("%w: invalid version %q", ErrInvalidRequest, ver)
	}
	expectedSHA := strings.ToLower(strings.TrimSpace(req.SHA256))
	if expectedSHA != "" && (len(expectedSHA) != 64 || !isHexString(expectedSHA)) {
		return InstallToolchainResult{}, fmt.Errorf("%w: sha256 must be 64 lowercase hex characters", ErrInvalidRequest)
	}
	if strings.TrimSpace(req.URL) != "" {
		if expectedSHA == "" && !req.AllowUnverifiedURL && !req.AllowHost {
			return InstallToolchainResult{}, fmt.Errorf("%w: sha256 is required for custom toolchain URLs (or set allow_unverified_url=true)", ErrInvalidRequest)
		}
	} else if expectedSHA == "" && !req.AllowUnverifiedURL && !req.AllowHost {
		if pinned, ok := PinnedToolchainSHA256(name, ver); ok {
			expectedSHA = pinned
		} else {
			return InstallToolchainResult{}, fmt.Errorf("%w: sha256 is required for unpinned toolchain version %s %s (or set allow_unverified_url=true)", ErrInvalidRequest, name, ver)
		}
	}

	if err := m.EnsureLayout(); err != nil {
		return InstallToolchainResult{}, err
	}

	m.installMu.Lock()
	defer m.installMu.Unlock()

	start := time.Now()
	toolBase := filepath.Join(m.ToolchainsDir(), name)
	targetDir := filepath.Join(toolBase, ver)
	binRel := primaryBinaryRelPath(name)
	targetBin := filepath.Join(targetDir, binRel)

	if !req.Force {
		if info, err := os.Stat(targetBin); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			if err := m.activateManagedToolchain(name, targetDir); err != nil {
				return InstallToolchainResult{}, err
			}
			return InstallToolchainResult{
				Name:       name,
				Version:    ver,
				InstallDir: targetDir,
				BinaryPath: filepath.Join(m.ToolchainsDir(), "bin", primaryBinName(name)),
				AlreadySet: true,
				DurationMS: time.Since(start).Milliseconds(),
			}, nil
		}
	}

	candidates, err := m.resolveDownloadCandidates(name, ver, req.URL)
	if err != nil {
		return InstallToolchainResult{}, err
	}

	tmpDir, err := os.MkdirTemp(m.ToolchainsDir(), ".install-"+name+"-*")
	if err != nil {
		return InstallToolchainResult{}, fmt.Errorf("create temp install dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	var downloadedFile string
	var usedURL string
	var gotSHA string
	var lastErr error
	for _, candURL := range candidates {
		if valErr := m.validateDownloadURL(candURL); valErr != nil {
			lastErr = valErr
			continue
		}
		dlPath := filepath.Join(tmpDir, "download.pkg")
		shaHex, dlErr := m.downloadFile(ctx, candURL, dlPath, expectedSHA)
		if dlErr != nil {
			lastErr = dlErr
			_ = os.Remove(dlPath)
			continue
		}
		downloadedFile = dlPath
		usedURL = candURL
		gotSHA = shaHex
		break
	}
	if downloadedFile == "" {
		return InstallToolchainResult{}, fmt.Errorf("download %s %s failed: %w", name, ver, lastErr)
	}

	stageDir := filepath.Join(tmpDir, "stage")
	if err := os.MkdirAll(stageDir, 0o750); err != nil {
		return InstallToolchainResult{}, err
	}

	if err := unpackToolchainArtifact(ctx, name, usedURL, downloadedFile, stageDir); err != nil {
		return InstallToolchainResult{}, fmt.Errorf("unpack %s %s: %w", name, ver, err)
	}
	if _, err := os.Stat(filepath.Join(stageDir, binRel)); err != nil {
		return InstallToolchainResult{}, fmt.Errorf("installed %s %s missing expected binary %s: %w", name, ver, binRel, err)
	}

	if err := os.MkdirAll(toolBase, 0o750); err != nil {
		return InstallToolchainResult{}, err
	}
	if err := ensureWorldReadableTree(stageDir); err != nil {
		return InstallToolchainResult{}, fmt.Errorf("normalize permissions for %s %s: %w", name, ver, err)
	}

	var backupDir string
	if _, statErr := os.Lstat(targetDir); statErr == nil {
		backupDir = filepath.Join(toolBase, fmt.Sprintf(".bak-%s-%d", ver, time.Now().UnixNano()))
		if err := os.Rename(targetDir, backupDir); err != nil {
			return InstallToolchainResult{}, fmt.Errorf("backup existing toolchain dir: %w", err)
		}
	}
	if err := os.Rename(stageDir, targetDir); err != nil {
		if backupDir != "" {
			if rbErr := os.Rename(backupDir, targetDir); rbErr != nil {
				return InstallToolchainResult{}, fmt.Errorf("commit toolchain dir: %w (rollback of %s failed: %w)", err, backupDir, rbErr)
			}
		}
		return InstallToolchainResult{}, fmt.Errorf("commit toolchain dir: %w", err)
	}
	if backupDir != "" {
		_ = os.RemoveAll(backupDir)
	}

	if err := m.activateManagedToolchain(name, targetDir); err != nil {
		return InstallToolchainResult{}, err
	}

	return InstallToolchainResult{
		Name:       name,
		Version:    ver,
		SourceURL:  usedURL,
		InstallDir: targetDir,
		BinaryPath: filepath.Join(m.ToolchainsDir(), "bin", primaryBinName(name)),
		SHA256:     gotSHA,
		DurationMS: time.Since(start).Milliseconds(),
	}, nil
}

func primaryBinName(tool string) string {
	if tool == "llvm" {
		return "clang"
	}
	return tool
}

func primaryBinaryRelPath(tool string) string {
	return filepath.Join("bin", primaryBinName(tool))
}

func exposedBinaries(tool string) []string {
	switch tool {
	case "bazel":
		return []string{"bazel"}
	case "go":
		return []string{"go", "gofmt"}
	case "node":
		return []string{"node", "npm", "npx", "corepack"}
	case "pnpm":
		return []string{"pnpm"}
	case "uv":
		return []string{"uv", "uvx"}
	case "llvm":
		return []string{"clang", "clang++", "clang-format", "clang-tidy", "lld", "ld.lld", "llvm-ar", "llvm-symbolizer"}
	default:
		return []string{primaryBinName(tool)}
	}
}

func atomicSymlink(target, linkPath string) error {
	parent := filepath.Dir(linkPath)
	base := filepath.Base(linkPath)
	tmpLink := filepath.Join(parent, fmt.Sprintf(".%s.tmp-%d", base, time.Now().UnixNano()))
	_ = os.Remove(tmpLink)
	if err := os.Symlink(target, tmpLink); err != nil {
		return err
	}
	if err := os.Rename(tmpLink, linkPath); err != nil {
		_ = os.Remove(tmpLink)
		return err
	}
	return nil
}

func (m *Manager) activateManagedToolchain(name, versionDir string) error {
	toolBase := filepath.Join(m.ToolchainsDir(), name)
	currentLink := filepath.Join(toolBase, "current")
	if err := atomicSymlink(versionDir, currentLink); err != nil {
		return fmt.Errorf("symlink current toolchain: %w", err)
	}

	binDir := filepath.Join(m.ToolchainsDir(), "bin")
	if err := os.MkdirAll(binDir, 0o750); err != nil {
		return err
	}
	for _, binName := range exposedBinaries(name) {
		src := filepath.Join(currentLink, "bin", binName)
		if info, err := os.Stat(src); err != nil || info.IsDir() {
			continue
		}
		dst := filepath.Join(binDir, binName)
		if err := atomicSymlink(src, dst); err != nil {
			return fmt.Errorf("symlink %s: %w", binName, err)
		}
	}
	return nil
}

func (m *Manager) resolveDownloadCandidates(name, ver, explicitURL string) ([]string, error) {
	if strings.TrimSpace(explicitURL) != "" {
		if err := m.validateDownloadURL(explicitURL); err != nil {
			return nil, err
		}
		return []string{strings.TrimSpace(explicitURL)}, nil
	}

	toolsBase := strings.TrimRight(m.cfg.Mirrors.ToolsBaseURL, "/")
	bazelBase := strings.TrimRight(m.cfg.Mirrors.BazelMirrorURL, "/")
	llvmBase := strings.TrimRight(m.cfg.Mirrors.LLVMBaseURL, "/")

	var candidates []string
	addIfBase := func(base, suffix string) {
		if base != "" {
			candidates = append(candidates, base+suffix)
		}
	}

	switch name {
	case "bazel":
		addIfBase(bazelBase, fmt.Sprintf("/%s/bazel-%s-linux-x86_64", ver, ver))
		addIfBase(toolsBase, fmt.Sprintf("/bazel-%s-linux-x86_64", ver))
		candidates = append(candidates, fmt.Sprintf("https://github.com/bazelbuild/bazel/releases/download/%s/bazel-%s-linux-x86_64", ver, ver))
		return candidates, nil
	case "go":
		addIfBase(toolsBase, fmt.Sprintf("/go%s.linux-amd64.tar.gz", ver))
		candidates = append(candidates, fmt.Sprintf("https://go.dev/dl/go%s.linux-amd64.tar.gz", ver))
		return candidates, nil
	case "node":
		addIfBase(toolsBase, fmt.Sprintf("/node-v%s-linux-x64.tar.xz", ver))
		candidates = append(candidates, fmt.Sprintf("https://nodejs.org/dist/v%s/node-v%s-linux-x64.tar.xz", ver, ver))
		return candidates, nil
	case "pnpm":
		addIfBase(toolsBase, fmt.Sprintf("/pnpm-%s-linux-x64", ver))
		candidates = append(candidates, fmt.Sprintf("https://github.com/pnpm/pnpm/releases/download/v%s/pnpm-linux-x64", ver))
		return candidates, nil
	case "uv":
		addIfBase(toolsBase, fmt.Sprintf("/uv-%s-x86_64-unknown-linux-gnu.tar.gz", ver))
		candidates = append(candidates, fmt.Sprintf("https://github.com/astral-sh/uv/releases/download/%s/uv-x86_64-unknown-linux-gnu.tar.gz", ver))
		return candidates, nil
	case "llvm":
		addIfBase(llvmBase, fmt.Sprintf("/LLVM-%s-Linux-X64.tar.xz", ver))
		candidates = append(candidates, fmt.Sprintf("https://github.com/llvm/llvm-project/releases/download/llvmorg-%s/LLVM-%s-Linux-X64.tar.xz", ver, ver))
		return candidates, nil
	default:
		return nil, fmt.Errorf("%w: no download candidates for %s", ErrInvalidRequest, name)
	}
}

func (m *Manager) validateDownloadURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u == nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("%w: malformed download URL", ErrInvalidRequest)
	}
	host := strings.ToLower(u.Hostname())
	if m.cfg.AllowLoopbackURL && isLoopbackHost(host) && (u.Scheme == "http" || u.Scheme == "https") {
		return nil
	}
	if u.Scheme != "https" {
		return fmt.Errorf("%w: download URL must use https", ErrDownloadHostDenied)
	}
	for _, allowed := range m.cfg.AllowedDownloadHost {
		if strings.EqualFold(strings.TrimSpace(allowed), host) {
			return nil
		}
	}
	return fmt.Errorf("%w: host %q is not in allowed toolchain download hosts", ErrDownloadHostDenied, host)
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (m *Manager) downloadFile(ctx context.Context, rawURL, destPath, expectedSHA string) (string, error) {
	client := m.cfg.HTTPClient
	if client == nil {
		if m.cfg.AllowLoopbackURL {
			client = &http.Client{Timeout: 10 * time.Minute}
		} else {
			client = netguard.NewSafeHTTPClient(10 * time.Minute)
		}
	}
	// Clone client with redirect validation so redirects cannot escape the host allowlist.
	checkedClient := *client
	checkedClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 6 {
			return fmt.Errorf("too many redirects")
		}
		return m.validateDownloadURL(req.URL.String())
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "graft-devenv/1.0")
	resp, err := checkedClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}

	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	hasher := sha256.New()
	limited := io.LimitReader(resp.Body, maxToolchainDownloadBytes+1)
	written, copyErr := io.Copy(io.MultiWriter(f, hasher), limited)
	closeErr := f.Close()
	if copyErr != nil {
		return "", copyErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	if written > maxToolchainDownloadBytes {
		return "", fmt.Errorf("download exceeds %d byte safety limit", maxToolchainDownloadBytes)
	}

	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if expectedSHA != "" && gotSHA != expectedSHA {
		return "", fmt.Errorf("%w: got %s want %s", ErrChecksumMismatch, gotSHA, expectedSHA)
	}
	return gotSHA, nil
}

func unpackToolchainArtifact(ctx context.Context, name, sourceURL, pkgPath, stageDir string) error {
	lowerURL := strings.ToLower(sourceURL)
	switch {
	case name == "bazel" || name == "pnpm":
		binDir := filepath.Join(stageDir, "bin")
		if err := os.MkdirAll(binDir, 0o750); err != nil {
			return err
		}
		dst := filepath.Join(binDir, primaryBinName(name))
		if err := copyFileMode(pkgPath, dst, 0o755); err != nil {
			return err
		}
		return nil
	case strings.HasSuffix(lowerURL, ".tar.gz") || strings.HasSuffix(lowerURL, ".tgz"):
		if err := extractTarGzStripTopContext(ctx, pkgPath, stageDir, name == "uv"); err != nil {
			return err
		}
		return validateExtractedTree(stageDir)
	case strings.HasSuffix(lowerURL, ".tar.xz"):
		return extractTarXzStripTop(ctx, pkgPath, stageDir)
	default:
		// Detect gzip magic bytes; otherwise treat as standalone binary.
		if isGzipFile(pkgPath) {
			if err := extractTarGzStripTopContext(ctx, pkgPath, stageDir, name == "uv"); err != nil {
				return err
			}
			return validateExtractedTree(stageDir)
		}
		binDir := filepath.Join(stageDir, "bin")
		if err := os.MkdirAll(binDir, 0o750); err != nil {
			return err
		}
		return copyFileMode(pkgPath, filepath.Join(binDir, primaryBinName(name)), 0o755)
	}
}

func isAbsSymlinkTarget(target string) bool {
	return filepath.IsAbs(target) || strings.HasPrefix(target, "/") || strings.HasPrefix(target, "\\")
}

func extractTarGzStripTop(archivePath, destDir string, placeTopBinsInBinDir bool) error {
	return extractTarGzStripTopContext(context.Background(), archivePath, destDir, placeTopBinsInBinDir)
}

func extractTarGzStripTopContext(ctx context.Context, archivePath, destDir string, placeTopBinsInBinDir bool) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer func() { _ = gzr.Close() }()

	tr := tar.NewReader(gzr)
	cleanDest := filepath.Clean(destDir)
	root, err := os.OpenRoot(cleanDest)
	if err != nil {
		return fmt.Errorf("open stage root %q: %w", cleanDest, err)
	}
	defer func() { _ = root.Close() }()

	var entryCount int
	var totalBytes int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		entryCount++
		if entryCount > maxTarXzEntries {
			return fmt.Errorf("tar.gz archive exceeds max entry limit (%d)", maxTarXzEntries)
		}
		if err := validateTarManifestPath(hdr.Name); err != nil {
			return fmt.Errorf("tar entry escapes destination: %q: %w", hdr.Name, err)
		}
		rel := stripFirstPathSegment(hdr.Name)
		if rel == "" {
			continue
		}
		if !isSafeArchiveRelPath(rel) {
			return fmt.Errorf("tar entry escapes destination: %q", hdr.Name)
		}
		if placeTopBinsInBinDir && !strings.Contains(rel, "/") && hdr.Typeflag == tar.TypeReg {
			rel = "bin/" + rel
		}
		target := filepath.Clean(filepath.Join(cleanDest, filepath.FromSlash(rel)))
		if target != cleanDest && !strings.HasPrefix(target, cleanDest+string(filepath.Separator)) {
			return fmt.Errorf("tar entry escapes destination: %q", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := mkdirAllRoot(root, rel); err != nil {
				return err
			}
		case tar.TypeReg:
			if parent := path.Dir(rel); parent != "." && parent != "" {
				if err := mkdirAllRoot(root, parent); err != nil {
					return err
				}
			}
			mode := os.FileMode(hdr.Mode & 0o777)
			if mode == 0 {
				mode = 0o644
			}
			if mode&0o100 != 0 {
				mode |= 0o555
			} else {
				mode |= 0o444
			}
			out, err := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			remaining := maxToolchainDownloadBytes - totalBytes
			if remaining < 0 {
				_ = out.Close()
				return fmt.Errorf("tar.gz archive exceeds cumulative extraction limit (%d bytes)", maxToolchainDownloadBytes)
			}
			n, err := io.Copy(out, io.LimitReader(tr, remaining+1))
			if err != nil {
				_ = out.Close()
				return err
			}
			totalBytes += n
			if totalBytes > maxToolchainDownloadBytes {
				_ = out.Close()
				return fmt.Errorf("tar.gz archive exceeds cumulative extraction limit (%d bytes)", maxToolchainDownloadBytes)
			}
			if err := out.Close(); err != nil {
				return err
			}
		case tar.TypeLink:
			if err := validateTarManifestPath(hdr.Linkname); err != nil {
				return fmt.Errorf("hardlink escapes destination: %q -> %q: %w", hdr.Name, hdr.Linkname, err)
			}
			linkRel := stripFirstPathSegment(hdr.Linkname)
			if linkRel == "" || !isSafeArchiveRelPath(linkRel) {
				return fmt.Errorf("hardlink escapes destination: %q -> %q", hdr.Name, hdr.Linkname)
			}
			if placeTopBinsInBinDir && !strings.Contains(linkRel, "/") {
				linkRel = "bin/" + linkRel
			}
			linkInfo, stErr := root.Lstat(linkRel)
			if stErr != nil || !linkInfo.Mode().IsRegular() {
				return fmt.Errorf("hardlink target must be an existing regular file: %q -> %q", hdr.Name, hdr.Linkname)
			}
			if parent := path.Dir(rel); parent != "." && parent != "" {
				if err := mkdirAllRoot(root, parent); err != nil {
					return err
				}
			}
			_ = root.Remove(rel)
			if err := root.Link(linkRel, rel); err != nil {
				return err
			}
		case tar.TypeSymlink:
			linkTarget := filepath.Clean(hdr.Linkname)
			if isAbsSymlinkTarget(hdr.Linkname) || isAbsSymlinkTarget(linkTarget) {
				return fmt.Errorf("absolute symlink in archive refused: %q -> %q", hdr.Name, hdr.Linkname)
			}
			resolved := filepath.Clean(filepath.Join(filepath.Dir(target), linkTarget))
			if resolved != cleanDest && !strings.HasPrefix(resolved, cleanDest+string(filepath.Separator)) {
				return fmt.Errorf("symlink escapes destination: %q -> %q", hdr.Name, hdr.Linkname)
			}
			if parent := path.Dir(rel); parent != "." && parent != "" {
				if err := mkdirAllRoot(root, parent); err != nil {
					return err
				}
			}
			_ = root.Remove(rel)
			if err := root.Symlink(hdr.Linkname, rel); err != nil {
				return err
			}
		}
	}
	return nil
}

func isSafeArchiveRelPath(rel string) bool {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsRune(rel, '\x00') {
		return false
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func mkdirAllRoot(root *os.Root, relDir string) error {
	if !isSafeArchiveRelPath(relDir) {
		return fmt.Errorf("unsafe archive directory %q", relDir)
	}
	var cur string
	for _, seg := range strings.Split(relDir, "/") {
		if cur == "" {
			cur = seg
		} else {
			cur += "/" + seg
		}
		info, err := root.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return fmt.Errorf("archive directory collides with non-directory %q", cur)
			}
			continue
		}
		if mkdirErr := root.Mkdir(cur, 0o755); mkdirErr != nil {
			// Handle benign concurrent/duplicate directory entries cleanly.
			if againInfo, againErr := root.Lstat(cur); againErr == nil && againInfo.IsDir() && againInfo.Mode()&os.ModeSymlink == 0 {
				continue
			}
			return mkdirErr
		}
	}
	return nil
}

func extractTarXzStripTop(ctx context.Context, archivePath, destDir string) error {
	tarBin, err := exec.LookPath("tar")
	if err != nil {
		return fmt.Errorf("tar is required to extract .tar.xz archives: %w", err)
	}
	tarEnv := []string{"PATH=" + os.Getenv("PATH"), "LC_ALL=C", "LANG=C"}
	listCtx, listCancel := context.WithCancel(ctx)
	defer listCancel()
	listCmd := exec.CommandContext(listCtx, tarBin, "-tvJf", archivePath)
	listCmd.Env = tarEnv
	workspace.ConfigureCommandCancellation(listCmd, 2*time.Second)
	const maxTarListBytes = 16 << 20 // 16 MiB safety cap for verbose manifest
	listBuf := &cancelOnOverflowBuffer{maxBytes: maxTarListBytes, onOverflow: listCancel}
	errBuf := &boundedBuffer{maxBytes: 64 << 10}
	listCmd.Stdout = listBuf
	listCmd.Stderr = errBuf
	if listErr := listCmd.Run(); listErr != nil {
		if listBuf.truncated {
			return fmt.Errorf("tar -tvJf manifest exceeded %d byte safety limit", maxTarListBytes)
		}
		detail := strings.TrimSpace(errBuf.buf.String())
		if detail == "" {
			detail = strings.TrimSpace(listBuf.buf.String())
		}
		return fmt.Errorf("tar -tvJf pre-check failed: %w (%s)", listErr, trimRunes(detail, 512))
	}
	if listBuf.truncated {
		return fmt.Errorf("tar -tvJf manifest exceeded %d byte safety limit", maxTarListBytes)
	}
	if err := inspectTarXzVerboseManifest(listBuf.buf.String()); err != nil {
		return fmt.Errorf("tar -tvJf safety check failed: %w", err)
	}

	cmd := exec.CommandContext(ctx, tarBin, "--no-same-owner", "--no-same-permissions", "--strip-components=1", "-xJf", archivePath, "-C", destDir)
	cmd.Env = tarEnv
	workspace.ConfigureCommandCancellation(cmd, 2*time.Second)
	out := &boundedBuffer{maxBytes: maxPrewarmOutputBytes}
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("tar -xJf failed: %w (%s)", err, trimRunes(strings.TrimSpace(out.buf.String()), 512))
	}
	return validateExtractedTree(destDir)
}

func inspectTarXzVerboseManifest(rawList string) error {
	lines := strings.Split(rawList, "\n")
	entryCount := 0
	var totalBytes int64
	seenRegular := make(map[string]bool)
	symlinks := make(map[string]string)
	for _, raw := range lines {
		line := strings.TrimSuffix(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		entryCount++
		if entryCount > maxTarXzEntries {
			return fmt.Errorf("archive exceeds max entry limit (%d)", maxTarXzEntries)
		}
		if strings.ContainsRune(line, '\x00') {
			return fmt.Errorf("archive entry contains null byte")
		}
		for i := 0; i < len(line); i++ {
			if line[i] < 0x20 || line[i] == 0x7f {
				return fmt.Errorf("archive entry contains control character: %q", line)
			}
		}
		typeChar := line[0]
		switch typeChar {
		case '-', 'd', 'l', 'h':
		default:
			return fmt.Errorf("archive entry uses forbidden file type %q: %q", string(typeChar), line)
		}
		// GNU/BSD tar -tv format (LC_ALL=C): "<mode> <owner> <size> <date> <time> <name>[ -> <target> | link to <target>]"
		m := tarVerboseLineRe.FindStringSubmatch(line)
		if m == nil {
			return fmt.Errorf("unparseable tar verbose manifest line: %q", line)
		}
		if typeChar == '-' {
			sz, szErr := strconv.ParseInt(m[2], 10, 64)
			if szErr != nil || sz < 0 {
				return fmt.Errorf("unparseable tar entry size %q: %q", m[2], line)
			}
			if sz > maxToolchainDownloadBytes-totalBytes {
				return fmt.Errorf("archive exceeds cumulative extraction limit (%d bytes)", maxToolchainDownloadBytes)
			}
			totalBytes += sz
		}
		entryPath := m[3]
		linkTarget := ""
		switch typeChar {
		case 'l':
			if strings.Count(entryPath, " -> ") != 1 {
				return fmt.Errorf("archive symlink entry has ambiguous target separator: %q", line)
			}
			parts := strings.SplitN(entryPath, " -> ", 2)
			entryPath = parts[0]
			linkTarget = parts[1]
		case 'h':
			if strings.Count(entryPath, " link to ") != 1 {
				return fmt.Errorf("archive hardlink entry has ambiguous target separator: %q", line)
			}
			parts := strings.SplitN(entryPath, " link to ", 2)
			entryPath = parts[0]
			linkTarget = parts[1]
		}
		if err := validateTarManifestPath(entryPath); err != nil {
			return err
		}
		strippedEntry := stripFirstPathSegment(entryPath)
		if strippedEntry != "" {
			cur := ""
			parts := strings.Split(path.Dir(strippedEntry), "/")
			for _, seg := range parts {
				if seg == "" || seg == "." {
					continue
				}
				if cur == "" {
					cur = seg
				} else {
					cur = cur + "/" + seg
				}
				if _, isSym := symlinks[cur]; isSym {
					return fmt.Errorf("archive entry traverses preceding symlink %q: %q", cur, entryPath)
				}
			}
		}
		switch typeChar {
		case '-':
			seenRegular[path.Clean(strings.TrimPrefix(entryPath, "./"))] = true
		case 'l':
			if strippedEntry == "" {
				return fmt.Errorf("archive symlink entry must reside under top-level directory: %q", entryPath)
			}
			if linkTarget != "" {
				if strings.HasPrefix(linkTarget, "/") || strings.HasPrefix(linkTarget, `\`) || strings.ContainsRune(linkTarget, '\\') {
					return fmt.Errorf("archive symlink uses unsafe absolute or backslash target: %q -> %q", entryPath, linkTarget)
				}
				resolved := path.Clean(path.Join(path.Dir(strippedEntry), linkTarget))
				if resolved == ".." || strings.HasPrefix(resolved, "../") || strings.HasPrefix(resolved, "/") {
					return fmt.Errorf("archive symlink escapes archive root: %q -> %q", entryPath, linkTarget)
				}
				normLink := path.Clean(strippedEntry)
				symlinks[normLink] = linkTarget
			}
		case 'h':
			if strippedEntry == "" {
				return fmt.Errorf("archive hardlink entry must reside under top-level directory: %q", entryPath)
			}
			if linkTarget == "" {
				return fmt.Errorf("archive hardlink missing target: %q", line)
			}
			if err := validateTarManifestPath(linkTarget); err != nil {
				return fmt.Errorf("archive hardlink target unsafe (%q -> %q): %w", entryPath, linkTarget, err)
			}
			if stripFirstPathSegment(linkTarget) == "" {
				return fmt.Errorf("archive hardlink target must reside under top-level directory: %q -> %q", entryPath, linkTarget)
			}
			if firstPathSegment(entryPath) != firstPathSegment(linkTarget) {
				return fmt.Errorf("archive hardlink crosses top-level directory: %q -> %q", entryPath, linkTarget)
			}
			normTarget := path.Clean(strings.TrimPrefix(linkTarget, "./"))
			if !seenRegular[normTarget] {
				return fmt.Errorf("archive hardlink target is not a preceding regular file: %q -> %q", entryPath, linkTarget)
			}
		}
	}
	if entryCount == 0 {
		return fmt.Errorf("archive manifest is empty")
	}
	if len(symlinks) > 0 {
		if err := validateManifestSymlinkChains(symlinks); err != nil {
			return err
		}
	}
	return nil
}

type cancelOnOverflowBuffer struct {
	onOverflow func()
	buf        strings.Builder
	maxBytes   int
	truncated  bool
}

func (b *cancelOnOverflowBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 || b.maxBytes <= 0 {
		return len(p), nil
	}
	remaining := b.maxBytes - b.buf.Len()
	if remaining <= 0 {
		if !b.truncated {
			b.truncated = true
			if b.onOverflow != nil {
				b.onOverflow()
			}
		}
		return len(p), nil
	}
	if len(p) > remaining {
		b.buf.Write(p[:remaining])
		if !b.truncated {
			b.truncated = true
			if b.onOverflow != nil {
				b.onOverflow()
			}
		}
		return len(p), nil
	}
	return b.buf.Write(p)
}

func validateManifestSymlinkChains(symlinks map[string]string) error {
	for link := range symlinks {
		cur := link
		for depth := 0; depth < 16; depth++ {
			target, ok := symlinks[cur]
			if !ok {
				break
			}
			segs := strings.Split(path.Dir(cur), "/")
			if len(segs) == 1 && segs[0] == "." {
				segs = nil
			}
			expanded := false
			tSegs := strings.Split(target, "/")
			for i, tSeg := range tSegs {
				switch tSeg {
				case "", ".":
				case "..":
					if len(segs) == 0 {
						return fmt.Errorf("archive symlink chain escapes archive root: %q", link)
					}
					segs = segs[:len(segs)-1]
				default:
					segs = append(segs, tSeg)
					candidate := strings.Join(segs, "/")
					if _, isSym := symlinks[candidate]; isSym {
						rest := strings.Join(tSegs[i+1:], "/")
						if rest == "" {
							cur = candidate
						} else {
							return fmt.Errorf("archive symlink chain traverses intermediate symlink %q from %q", candidate, link)
						}
						expanded = true
					}
				}
				if expanded {
					break
				}
			}
			if !expanded {
				break
			}
			if depth == 15 {
				return fmt.Errorf("archive symlink chain exceeded depth limit: %q", link)
			}
		}
	}
	return nil
}

func validateTarManifestPath(entry string) error {
	if entry == "" {
		return fmt.Errorf("archive entry path is empty")
	}
	if strings.HasPrefix(entry, "/") || strings.HasPrefix(entry, `\`) || strings.ContainsRune(entry, '\\') {
		return fmt.Errorf("archive entry uses unsafe absolute or backslash path: %q", entry)
	}
	for _, seg := range strings.Split(entry, "/") {
		if seg == ".." {
			return fmt.Errorf("archive entry uses parent traversal: %q", entry)
		}
	}
	return nil
}

func validateExtractedTree(destDir string) error {
	cleanDest := filepath.Clean(destDir)
	evalDest, evalErr := filepath.EvalSymlinks(cleanDest)
	if evalErr != nil {
		evalDest = cleanDest
	}
	var totalBytes int64
	return filepath.WalkDir(cleanDest, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if p == cleanDest {
			return nil
		}
		rel, _ := filepath.Rel(cleanDest, p)
		mode := d.Type()
		if mode&(os.ModeDevice|os.ModeNamedPipe|os.ModeSocket|os.ModeCharDevice) != 0 {
			return fmt.Errorf("unsupported non-regular entry in archive: %q", rel)
		}
		if mode.IsRegular() {
			info, iErr := d.Info()
			if iErr != nil {
				return iErr
			}
			sz := info.Size()
			if sz > maxToolchainDownloadBytes-totalBytes {
				return fmt.Errorf("extracted archive exceeds cumulative limit (%d bytes)", maxToolchainDownloadBytes)
			}
			totalBytes += sz
			return nil
		}
		if mode&os.ModeSymlink != 0 {
			linkTarget, err := os.Readlink(p)
			if err != nil {
				return err
			}
			if isAbsSymlinkTarget(linkTarget) {
				return fmt.Errorf("absolute symlink in archive refused: %q -> %q", rel, linkTarget)
			}
			lexResolved := filepath.Clean(filepath.Join(filepath.Dir(p), linkTarget))
			if lexResolved != cleanDest && !strings.HasPrefix(lexResolved, cleanDest+string(filepath.Separator)) {
				return fmt.Errorf("symlink escapes destination: %q -> %q", rel, linkTarget)
			}
			if err := checkRelativeSymlinkChainWithinRoot(cleanDest, p); err != nil {
				return err
			}
			targetEval, eErr := filepath.EvalSymlinks(p)
			if eErr != nil {
				if !errors.Is(eErr, os.ErrNotExist) {
					return fmt.Errorf("resolve symlink %q: %w", rel, eErr)
				}
				return nil
			}
			if targetEval != evalDest && !strings.HasPrefix(targetEval, evalDest+string(filepath.Separator)) {
				return fmt.Errorf("symlink resolves outside destination: %q -> %q", rel, linkTarget)
			}
		}
		return nil
	})
}

func checkRelativeSymlinkChainWithinRoot(cleanDest, startPath string) error {
	sep := string(filepath.Separator)
	inRoot := func(p string) bool {
		return p == cleanDest || strings.HasPrefix(p, cleanDest+sep)
	}
	target, err := os.Readlink(startPath)
	if err != nil {
		return err
	}
	if isAbsSymlinkTarget(target) {
		rel, _ := filepath.Rel(cleanDest, startPath)
		return fmt.Errorf("absolute symlink in chain refused: %q -> %q", rel, target)
	}
	cur := filepath.Dir(startPath)
	queue := strings.Split(filepath.ToSlash(target), "/")
	hops := 0
	for len(queue) > 0 {
		seg := queue[0]
		queue = queue[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			next := filepath.Dir(cur)
			if !inRoot(next) {
				rel, _ := filepath.Rel(cleanDest, startPath)
				return fmt.Errorf("chained symlink escapes destination: %q", rel)
			}
			cur = next
			continue
		}
		next := filepath.Join(cur, seg)
		if !inRoot(next) {
			rel, _ := filepath.Rel(cleanDest, startPath)
			return fmt.Errorf("chained symlink escapes destination: %q", rel)
		}
		info, lErr := os.Lstat(next)
		if lErr != nil {
			if errors.Is(lErr, os.ErrNotExist) {
				cur = next
				continue
			}
			return lErr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxSymlinkResolveDepth {
				rel, _ := filepath.Rel(cleanDest, startPath)
				return fmt.Errorf("symlink chain exceeds max depth (%d): %q", maxSymlinkResolveDepth, rel)
			}
			linkTgt, rErr := os.Readlink(next)
			if rErr != nil {
				return rErr
			}
			if isAbsSymlinkTarget(linkTgt) {
				rel, _ := filepath.Rel(cleanDest, startPath)
				return fmt.Errorf("absolute symlink in chain refused: %q -> %q", rel, linkTgt)
			}
			expanded := strings.Split(filepath.ToSlash(linkTgt), "/")
			queue = append(expanded, queue...)
			continue
		}
		cur = next
	}
	return nil
}

func firstPathSegment(raw string) string {
	norm := strings.ReplaceAll(raw, `\`, "/")
	for strings.HasPrefix(norm, "./") {
		norm = strings.TrimPrefix(norm, "./")
	}
	norm = strings.TrimPrefix(norm, "/")
	if norm == "" || norm == "." {
		return ""
	}
	seg, _, _ := strings.Cut(norm, "/")
	return seg
}

func stripFirstPathSegment(raw string) string {
	norm := strings.ReplaceAll(raw, `\`, "/")
	for strings.HasPrefix(norm, "./") {
		norm = strings.TrimPrefix(norm, "./")
	}
	norm = strings.TrimPrefix(norm, "/")
	norm = strings.TrimSuffix(norm, "/")
	if norm == "" || norm == "." {
		return ""
	}
	parts := strings.Split(norm, "/")
	for _, p := range parts {
		if p == ".." {
			return ""
		}
	}
	if len(parts) <= 1 {
		return ""
	}
	return strings.Join(parts[1:], "/")
}

func isGzipFile(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	var hdr [2]byte
	n, err := f.Read(hdr[:])
	return err == nil && n == 2 && hdr[0] == 0x1f && hdr[1] == 0x8b
}

func copyFileMode(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func ensureWorldReadableTree(root string) error {
	return filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, iErr := d.Info()
		if iErr != nil {
			if errors.Is(iErr, os.ErrNotExist) {
				return nil
			}
			return iErr
		}
		perm := info.Mode().Perm()
		if d.IsDir() {
			if perm&0o555 != 0o555 {
				if chErr := os.Chmod(p, perm|0o555); chErr != nil && !errors.Is(chErr, os.ErrNotExist) { //nolint:gosec // symlinks skipped inside managed toolchain dir
					return chErr
				}
			}
			return nil
		}
		if perm&0o100 != 0 {
			if perm&0o555 != 0o555 {
				if chErr := os.Chmod(p, perm|0o555); chErr != nil && !errors.Is(chErr, os.ErrNotExist) { //nolint:gosec // symlinks skipped inside managed toolchain dir
					return chErr
				}
			}
		} else if perm&0o444 != 0o444 {
			if chErr := os.Chmod(p, perm|0o444); chErr != nil && !errors.Is(chErr, os.ErrNotExist) { //nolint:gosec // symlinks skipped inside managed toolchain dir
				return chErr
			}
		}
		return nil
	})
}

func isHexString(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}
