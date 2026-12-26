package remoterun

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dervgen/graft-common/workspace"
)

const (
	maxArtifactPaths       = 16
	defaultDeployTimeoutS  = 30
	maxDeployTimeoutS      = 300
	maxSingleArtifactBytes = 512 << 20
)

var (
	artifactPathSafeRe  = regexp.MustCompile(`^[A-Za-z0-9._/+-]+$`)
	posixAbsPathSafeRe  = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	deployNameSafeRe    = regexp.MustCompile(`^[A-Za-z0-9._@-]+$`)
	deployCommitSafeRe  = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	deployBaseURLSafeRe = regexp.MustCompile(`^https?://[A-Za-z0-9._:/-]+$`)
	sha256HexRe         = regexp.MustCompile(`^[0-9a-f]{64}$`)

	extraForbiddenArtifactSegments = map[string]bool{
		".ssh":             true,
		".gnupg":           true,
		".aws":             true,
		".kube":            true,
		".docker":          true,
		".git-credentials": true,
		"master.key":       true,
	}
)

func isForbiddenArtifactPath(clean string) bool {
	if workspace.IsGitInternal(clean) || workspace.IsSensitivePath(clean) {
		return true
	}
	for _, seg := range strings.Split(strings.ReplaceAll(clean, `\`, "/"), "/") {
		if extraForbiddenArtifactSegments[strings.ToLower(seg)] {
			return true
		}
	}
	return false
}

// ArtifactEntry describes one verified file inside a collected artifact tarball.
type ArtifactEntry struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// ArtifactBundle holds host-local path and integrity metadata for a collected artifact archive.
type ArtifactBundle struct {
	Path    string          `json:"-"`
	Name    string          `json:"name"`
	SHA256  string          `json:"sha256"`
	Entries []ArtifactEntry `json:"entries"`
	Size    int64           `json:"size"`
}

// PublishSpec configures atomic artifact publishing into a remote POSIX directory.
type PublishSpec struct {
	TargetID string `json:"target_id,omitempty"`
	DestDir  string `json:"dest_dir"`
}

// DeploySpec configures atomic remote service deployment mirroring scripts/deploy-host.sh.
type DeploySpec struct {
	TargetID         string `json:"target_id,omitempty"`
	Service          string `json:"service,omitempty"`
	BinPath          string `json:"bin_path,omitempty"`
	EnvFile          string `json:"env_file,omitempty"`
	BaseURL          string `json:"base_url,omitempty"`
	ExpectedCommit   string `json:"expected_commit,omitempty"`
	BundleBinaryName string `json:"bundle_binary_name,omitempty"`
	TimeoutSeconds   int    `json:"timeout_seconds,omitempty"`
	SkipProbe        bool   `json:"skip_probe,omitempty"`
	DryRun           bool   `json:"dry_run,omitempty"`
}

// ValidateArtifactPaths checks relative artifact paths against traversal, secrets, and shell metacharacters.
func ValidateArtifactPaths(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > maxArtifactPaths {
		return nil, fmt.Errorf("%w: at most %d artifact paths allowed", ErrInvalidInput, maxArtifactPaths)
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	for _, entry := range raw {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if strings.ContainsAny(trimmed, "\r\n\x00\\") || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "-") {
			return nil, fmt.Errorf("%w: invalid artifact path %q", ErrInvalidInput, entry)
		}
		clean := path.Clean(trimmed)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || path.IsAbs(clean) || !artifactPathSafeRe.MatchString(clean) {
			return nil, fmt.Errorf("%w: invalid artifact path %q", ErrInvalidInput, entry)
		}
		if isForbiddenArtifactPath(clean) {
			return nil, fmt.Errorf("%w: artifact path %q is forbidden", ErrForbidden, entry)
		}
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	return out, nil
}

// ValidatePublishDir ensures destDir is a safe non-root absolute POSIX path.
func ValidatePublishDir(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "/" || !posixAbsPathSafeRe.MatchString(trimmed) {
		return "", fmt.Errorf("%w: invalid publish dest_dir %q (expected absolute POSIX path)", ErrInvalidInput, raw)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: publish dest_dir %q must not contain '..'", ErrInvalidInput, raw)
		}
	}
	clean := path.Clean(trimmed)
	if clean == "/" || !strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("%w: publish dest_dir %q must be non-root", ErrInvalidInput, raw)
	}
	return clean, nil
}

// ValidateDeploySpec validates and fills defaults for atomic remote service deployment.
func ValidateDeploySpec(in DeploySpec) (DeploySpec, error) {
	out := in
	out.Service = strings.TrimSpace(out.Service)
	if out.Service == "" {
		out.Service = "graft"
	}
	if !deployNameSafeRe.MatchString(out.Service) || strings.HasPrefix(out.Service, "-") {
		return DeploySpec{}, fmt.Errorf("%w: invalid deploy service %q", ErrInvalidInput, out.Service)
	}
	out.BundleBinaryName = strings.TrimSpace(out.BundleBinaryName)
	if out.BundleBinaryName == "" {
		out.BundleBinaryName = out.Service
	}
	if !deployCommitSafeRe.MatchString(out.BundleBinaryName) || strings.HasPrefix(out.BundleBinaryName, "-") {
		return DeploySpec{}, fmt.Errorf("%w: invalid bundle binary name %q", ErrInvalidInput, out.BundleBinaryName)
	}
	out.BinPath = strings.TrimSpace(out.BinPath)
	if out.BinPath == "" {
		out.BinPath = "/usr/local/bin/" + out.BundleBinaryName
	}
	cleanBin, err := ValidatePublishDir(out.BinPath)
	if err != nil {
		return DeploySpec{}, fmt.Errorf("%w: invalid deploy bin_path %q", ErrInvalidInput, out.BinPath)
	}
	out.BinPath = cleanBin
	out.EnvFile = strings.TrimSpace(out.EnvFile)
	if out.EnvFile == "" && out.Service == "graft" && !out.SkipProbe {
		out.EnvFile = "/etc/graft/graft.env"
	}
	if out.EnvFile != "" {
		cleanEnv, envErr := ValidatePublishDir(out.EnvFile)
		if envErr != nil {
			return DeploySpec{}, fmt.Errorf("%w: invalid deploy env_file %q", ErrInvalidInput, out.EnvFile)
		}
		out.EnvFile = cleanEnv
	}
	out.BaseURL = strings.TrimRight(strings.TrimSpace(out.BaseURL), "/")
	if out.BaseURL == "" && out.Service == "graft" && !out.SkipProbe {
		out.BaseURL = "http://127.0.0.1:8790"
	}
	if out.BaseURL != "" && !deployBaseURLSafeRe.MatchString(out.BaseURL) {
		return DeploySpec{}, fmt.Errorf("%w: invalid deploy base_url %q", ErrInvalidInput, out.BaseURL)
	}
	out.ExpectedCommit = strings.TrimSpace(out.ExpectedCommit)
	if out.ExpectedCommit != "" && !deployCommitSafeRe.MatchString(out.ExpectedCommit) {
		return DeploySpec{}, fmt.Errorf("%w: invalid expected_commit %q", ErrInvalidInput, out.ExpectedCommit)
	}
	if out.TimeoutSeconds <= 0 {
		out.TimeoutSeconds = defaultDeployTimeoutS
	}
	if out.TimeoutSeconds > maxDeployTimeoutS {
		out.TimeoutSeconds = maxDeployTimeoutS
	}
	return out, nil
}

// FetchRemoteArtifacts streams selected build artifacts (or auto-discovered dist/ or bin/)
// from a POSIX SSH build workspace into dstPath and verifies tarball integrity + SHA-256 checksums.
func (s *Store) FetchRemoteArtifacts(ctx context.Context, targetID, wsID, multiRepoPrimary string, relPaths []string, dstPath string) (ArtifactBundle, error) {
	if !wsSegSafePattern.MatchString(wsID) {
		return ArtifactBundle{}, fmt.Errorf("%w: invalid workspace id %q", ErrInvalidInput, wsID)
	}
	cleanPaths, err := ValidateArtifactPaths(relPaths)
	if err != nil {
		return ArtifactBundle{}, err
	}
	rec, err := s.resolveSSHTargetRecord(targetID)
	if err != nil {
		return ArtifactBundle{}, err
	}
	return s.fetchRemoteArtifactsRecord(ctx, rec, wsID, multiRepoPrimary, cleanPaths, dstPath)
}

func (s *Store) fetchRemoteArtifactsRecord(ctx context.Context, rec sshTargetRecord, wsID, multiRepoPrimary string, cleanPaths []string, dstPath string) (ArtifactBundle, error) {
	if rec.Summary.OS == "windows" {
		return ArtifactBundle{}, fmt.Errorf("%w: remote artifact collection currently requires a linux/darwin SSH target", ErrInvalidInput)
	}
	remoteDir, err := resolveRemoteSubdir(rec.Summary.OS, RemoteWorkspaceDir(rec.Summary, wsID), multiRepoPrimary, ".")
	if err != nil {
		return ArtifactBundle{}, err
	}
	cmdScript, err := buildRemoteArtifactPackCommand(rec.Summary.OS, remoteDir, cleanPaths)
	if err != nil {
		return ArtifactBundle{}, err
	}

	if mkErr := os.MkdirAll(filepath.Dir(dstPath), 0o700); mkErr != nil {
		return ArtifactBundle{}, fmt.Errorf("mkdir artifact dir: %w", mkErr)
	}
	outFile, err := openArchiveFileNoFollow(dstPath)
	if err != nil {
		return ArtifactBundle{}, fmt.Errorf("create artifact archive: %w", err)
	}
	lw := &cappedFileWriter{w: outFile, limit: maxSingleArtifactBytes}
	stderr, rc, runErr := s.runSSHScriptToWriter(ctx, rec, cmdScript, nil, lw)
	closeErr := outFile.Close()
	if runErr != nil || rc != 0 || lw.overflow {
		_ = os.Remove(dstPath)
		if lw.overflow {
			return ArtifactBundle{}, fmt.Errorf("%w: remote artifact archive exceeds %d byte limit", ErrQuotaExceeded, maxSingleArtifactBytes)
		}
		msg := sanitizeSecrets(strings.TrimSpace(string(stderr)), rec.PrivateKeyPEM, rec.Passphrase)
		if msg == "" && runErr != nil {
			msg = sanitizeSecrets(runErr.Error(), rec.PrivateKeyPEM, rec.Passphrase)
		}
		if runErr != nil {
			return ArtifactBundle{}, fmt.Errorf("fetch remote artifacts (exit %d): %s: %w", rc, msg, runErr)
		}
		return ArtifactBundle{}, fmt.Errorf("fetch remote artifacts (exit %d): %s", rc, msg)
	}
	if closeErr != nil {
		_ = os.Remove(dstPath)
		return ArtifactBundle{}, closeErr
	}

	bundle, verifyErr := InspectAndVerifyArtifactTarball(dstPath)
	if verifyErr != nil {
		_ = os.Remove(dstPath)
		return ArtifactBundle{}, verifyErr
	}
	return bundle, nil
}

// PublishArtifactBundle atomically uploads, verifies SHA-256, and publishes a verified artifact tarball
// into spec.DestDir on a remote POSIX SSH target.
func (s *Store) PublishArtifactBundle(ctx context.Context, spec PublishSpec, bundle ArtifactBundle, tarballName string) error {
	cleanDir, err := ValidatePublishDir(spec.DestDir)
	if err != nil {
		return err
	}
	cleanName, err := validateTarballName(tarballName)
	if err != nil {
		return err
	}
	if !sha256HexRe.MatchString(bundle.SHA256) {
		return fmt.Errorf("%w: invalid artifact sha256", ErrInvalidInput)
	}
	rec, err := s.resolveSSHTargetRecord(spec.TargetID)
	if err != nil {
		return err
	}
	releasePin, pinnedRec, pinErr := s.pinSSHTargetInFlight(rec.Summary.ID)
	if pinErr != nil {
		return pinErr
	}
	defer releasePin()
	rec = pinnedRec
	if rec.Summary.OS == "windows" {
		return fmt.Errorf("%w: remote publish currently requires a linux/darwin SSH target", ErrInvalidInput)
	}
	script, err := buildRemotePublishCommand(cleanDir, cleanName, bundle.SHA256)
	if err != nil {
		return err
	}
	stdout, stderr, rc, runErr := s.runSSHFileInput(ctx, rec, script, bundle.Path)
	if runErr != nil || rc != 0 {
		msg := sanitizeSecrets(strings.TrimSpace(string(stdout)+"\n"+string(stderr)), rec.PrivateKeyPEM, rec.Passphrase)
		if msg == "" && runErr != nil {
			msg = sanitizeSecrets(runErr.Error(), rec.PrivateKeyPEM, rec.Passphrase)
		}
		if runErr != nil {
			return fmt.Errorf("remote publish failed (exit %d): %s: %w", rc, msg, runErr)
		}
		return fmt.Errorf("remote publish failed (exit %d): %s", rc, msg)
	}
	return nil
}

// DeployArtifactBundle atomically installs, restarts, probes, and rolls back a service binary
// on a remote POSIX SSH target using a verified artifact bundle.
func (s *Store) DeployArtifactBundle(ctx context.Context, spec DeploySpec, bundle ArtifactBundle, tarballName string) (string, error) {
	cleanSpec, err := ValidateDeploySpec(spec)
	if err != nil {
		return "", err
	}
	cleanName, err := validateTarballName(tarballName)
	if err != nil {
		return "", err
	}
	if !sha256HexRe.MatchString(bundle.SHA256) {
		return "", fmt.Errorf("%w: invalid artifact sha256", ErrInvalidInput)
	}
	rec, err := s.resolveSSHTargetRecord(cleanSpec.TargetID)
	if err != nil {
		return "", err
	}
	releasePin, pinnedRec, pinErr := s.pinSSHTargetInFlight(rec.Summary.ID)
	if pinErr != nil {
		return "", pinErr
	}
	defer releasePin()
	rec = pinnedRec
	if rec.Summary.OS != "linux" {
		return "", fmt.Errorf("%w: remote systemd deploy requires a linux SSH target (got %q)", ErrInvalidInput, rec.Summary.OS)
	}
	if cleanSpec.DryRun {
		plan := fmt.Sprintf("[deploy dry-run]\n  target_id:       %s (%s@%s:%d)\n  tarball:         %s (sha256=%s, size=%d)\n  bin_path:        %s\n  service:         %s\n  env_file:        %s\n  base_url:        %s\n  expected_commit: %s\n  timeout_secs:    %d\n  skip_probe:      %v\n",
			rec.Summary.ID, rec.Summary.User, rec.Summary.Host, rec.Summary.Port,
			cleanName, bundle.SHA256, bundle.Size,
			cleanSpec.BinPath, cleanSpec.Service, cleanSpec.EnvFile, cleanSpec.BaseURL,
			cleanSpec.ExpectedCommit, cleanSpec.TimeoutSeconds, cleanSpec.SkipProbe,
		)
		return plan, nil
	}

	script, err := buildRemoteDeployCommand(cleanSpec, cleanName, bundle.SHA256)
	if err != nil {
		return "", err
	}
	stdout, stderr, rc, runErr := s.runSSHFileInput(ctx, rec, script, bundle.Path)
	combined := sanitizeSecrets(strings.TrimSpace(string(stdout)+"\n"+string(stderr)), rec.PrivateKeyPEM, rec.Passphrase)
	if runErr != nil || rc != 0 {
		if combined == "" && runErr != nil {
			combined = sanitizeSecrets(runErr.Error(), rec.PrivateKeyPEM, rec.Passphrase)
		}
		if runErr != nil {
			return combined, fmt.Errorf("remote deploy failed (exit %d): %s: %w", rc, combined, runErr)
		}
		return combined, fmt.Errorf("remote deploy failed (exit %d): %s", rc, combined)
	}
	return combined, nil
}

// InspectAndVerifyArtifactTarball validates archive safety and returns whole-file and per-entry SHA-256 digests.
func InspectAndVerifyArtifactTarball(tarPath string) (ArtifactBundle, error) {
	f, err := openReadFileNoFollow(tarPath)
	if err != nil {
		return ArtifactBundle{}, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return ArtifactBundle{}, err
	}
	if !info.Mode().IsRegular() {
		return ArtifactBundle{}, fmt.Errorf("%w: artifact archive is not a regular file", ErrInvalidInput)
	}
	if info.Size() > maxSingleArtifactBytes {
		return ArtifactBundle{}, fmt.Errorf("%w: artifact archive exceeds %d byte limit", ErrQuotaExceeded, maxSingleArtifactBytes)
	}

	hasher := sha256.New()
	tr := io.TeeReader(f, hasher)
	gr, err := gzip.NewReader(tr)
	if err != nil {
		return ArtifactBundle{}, fmt.Errorf("open artifact gzip: %w", err)
	}
	defer func() { _ = gr.Close() }()

	tarReader := tar.NewReader(gr)
	var entries []ArtifactEntry
	seenFiles := make(map[string]bool)
	var totalBytes int64
	for {
		hdr, nextErr := tarReader.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			return ArtifactBundle{}, fmt.Errorf("read artifact tar: %w", nextErr)
		}
		rawSlash := strings.ReplaceAll(hdr.Name, "\\", "/")
		if strings.ContainsRune(rawSlash, '\x00') || strings.HasPrefix(rawSlash, "/") {
			return ArtifactBundle{}, fmt.Errorf("%w: unsafe artifact tar member %q", ErrForbidden, hdr.Name)
		}
		for _, seg := range strings.Split(rawSlash, "/") {
			if seg == ".." {
				return ArtifactBundle{}, fmt.Errorf("%w: unsafe artifact tar member %q", ErrForbidden, hdr.Name)
			}
		}
		clean := path.Clean(strings.TrimPrefix(rawSlash, "./"))
		if clean == "." {
			continue
		}
		if strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") {
			return ArtifactBundle{}, fmt.Errorf("%w: unsafe artifact tar member %q", ErrForbidden, hdr.Name)
		}
		if isForbiddenArtifactPath(clean) {
			return ArtifactBundle{}, fmt.Errorf("%w: forbidden artifact tar member %q", ErrForbidden, hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
		default:
			return ArtifactBundle{}, fmt.Errorf("%w: disallowed artifact tar entry type %d for %q", ErrForbidden, hdr.Typeflag, hdr.Name)
		}
		if seenFiles[clean] {
			return ArtifactBundle{}, fmt.Errorf("%w: duplicate artifact tar member %q", ErrInvalidInput, clean)
		}
		seenFiles[clean] = true
		if len(entries) >= MaxSyncFileCount {
			return ArtifactBundle{}, fmt.Errorf("%w: artifact archive exceeds %d files limit", ErrQuotaExceeded, MaxSyncFileCount)
		}
		if hdr.Size < 0 || hdr.Size > MaxSyncArchiveBytes-totalBytes {
			return ArtifactBundle{}, fmt.Errorf("%w: artifact archive exceeds %d bytes uncompressed limit", ErrQuotaExceeded, MaxSyncArchiveBytes)
		}
		eh := sha256.New()
		n, cErr := io.CopyN(eh, tarReader, hdr.Size)
		if cErr != nil {
			return ArtifactBundle{}, fmt.Errorf("read artifact member %q: %w", clean, cErr)
		}
		totalBytes += n
		entries = append(entries, ArtifactEntry{
			Name:   clean,
			Size:   n,
			SHA256: hex.EncodeToString(eh.Sum(nil)),
		})
	}
	if _, err := io.Copy(io.Discard, tr); err != nil {
		return ArtifactBundle{}, fmt.Errorf("drain artifact archive: %w", err)
	}
	if len(entries) == 0 {
		return ArtifactBundle{}, fmt.Errorf("%w: artifact archive contains no regular files", ErrInvalidInput)
	}
	return ArtifactBundle{
		Path:    tarPath,
		Name:    filepath.Base(tarPath),
		SHA256:  hex.EncodeToString(hasher.Sum(nil)),
		Size:    info.Size(),
		Entries: entries,
	}, nil
}

func validateTarballName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" || strings.ContainsAny(name, `/\`) || !strings.HasSuffix(name, ".tar.gz") || !deployCommitSafeRe.MatchString(name) {
		return "", fmt.Errorf("%w: invalid artifact tarball name %q", ErrInvalidInput, raw)
	}
	return name, nil
}

func buildRemoteArtifactPackCommand(osName, remoteDir string, relPaths []string) (string, error) {
	if osName == "windows" {
		return "", fmt.Errorf("%w: windows artifact pack is not supported", ErrInvalidInput)
	}
	excludes := strings.Join([]string{
		"--exclude=.git", "--exclude=*/.git",
		"--exclude=.env", "--exclude=*/.env",
		"--exclude=.env.*", "--exclude=*/.env.*",
		"--exclude=*.pem", "--exclude=*.key",
		"--exclude=*.p12", "--exclude=*.pfx",
		"--exclude=.npmrc", "--exclude=*/.npmrc",
		"--exclude=.netrc", "--exclude=*/.netrc",
		"--exclude=id_rsa", "--exclude=*/id_rsa",
		"--exclude=id_dsa", "--exclude=*/id_dsa",
		"--exclude=id_ecdsa", "--exclude=*/id_ecdsa",
		"--exclude=id_ed25519", "--exclude=*/id_ed25519",
		"--exclude=*[Ss][Ee][Cc][Rr][Ee][Tt]*", "--exclude=*[Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll][Ss]*.json",
		"--exclude=.ssh", "--exclude=*/.ssh",
		"--exclude=.gnupg", "--exclude=*/.gnupg",
		"--exclude=.aws", "--exclude=*/.aws",
		"--exclude=.kube", "--exclude=*/.kube",
		"--exclude=.docker", "--exclude=*/.docker",
		"--exclude=.git-credentials", "--exclude=*/.git-credentials",
		"--exclude=master.key", "--exclude=*/master.key",
	}, " ")
	if len(relPaths) > 0 {
		var checks strings.Builder
		var quoted []string
		for _, p := range relPaths {
			parts := strings.Split(p, "/")
			cur := ""
			for _, seg := range parts {
				cur = path.Join(cur, seg)
				qc := posixShellQuote(cur)
				fmt.Fprintf(&checks, "if [ -L %s ]; then echo '[graft-artifact] symlink forbidden in artifact path: '%s >&2; exit 1; fi; ", qc, qc)
			}
			q := posixShellQuote(p)
			fmt.Fprintf(&checks, "if [ ! -e %s ]; then echo '[graft-artifact] missing artifact: '%s >&2; exit 1; fi; ", q, q)
			quoted = append(quoted, q)
		}
		return fmt.Sprintf("cd %s && %star %s -czf - -- %s", posixShellQuote(remoteDir), checks.String(), excludes, strings.Join(quoted, " ")), nil
	}
	return fmt.Sprintf(
		"cd %s && if [ -d dist ] && [ ! -L dist ] && [ -n \"$(ls -A dist 2>/dev/null)\" ]; then tar %s -czf - -- dist; "+
			"elif [ -d bin ] && [ ! -L bin ] && [ -n \"$(ls -A bin 2>/dev/null)\" ]; then tar %s -czf - -- bin; "+
			"else echo '[graft-artifact] no artifacts found in dist/ or bin/; specify --artifact <path>' >&2; exit 1; fi",
		posixShellQuote(remoteDir), excludes, excludes,
	), nil
}

//nolint:unparam // returns error for consistent builder contract with validation hooks
func buildRemotePublishCommand(destDir, tarballName, expectedSHA string) (string, error) {
	qDir := posixShellQuote(destDir)
	qName := posixShellQuote(tarballName)
	qNameSHA := posixShellQuote(tarballName + ".sha256")
	qSHA := posixShellQuote(expectedSHA)
	qFinalTar := posixShellQuote(destDir + "/" + tarballName)
	qFinalSHA := posixShellQuote(destDir + "/" + tarballName + ".sha256")
	return fmt.Sprintf(
		"set -eu; umask 022; mkdir -p %s; stage=$(mktemp -d %s/.graft-pub.XXXXXX); trap 'rm -rf \"$stage\"' EXIT INT TERM; "+
			"cat > \"$stage/\"%s; "+
			"actual_line=$(if command -v sha256sum >/dev/null 2>&1; then sha256sum \"$stage/\"%s; else shasum -a 256 \"$stage/\"%s; fi); actual=${actual_line%%%% *}; "+
			"if [ \"$actual\" != %s ]; then echo '[graft-publish] sha256 mismatch: expected '%s' got '\"$actual\" >&2; exit 1; fi; "+
			"printf '%%s  %%s\\n' \"$actual\" %s > \"$stage/\"%s; "+
			"chmod 0644 \"$stage/\"%s \"$stage/\"%s; "+
			"mv -f \"$stage/\"%s %s; "+
			"mv -f \"$stage/\"%s %s; "+
			"echo '[graft-publish] published '%s\" sha256=$actual\"",
		qDir, qDir,
		qName,
		qName, qName,
		qSHA, qSHA,
		qName, qNameSHA,
		qName, qNameSHA,
		qName, qFinalTar,
		qNameSHA, qFinalSHA,
		qFinalTar,
	), nil
}

//nolint:unparam // returns error for consistent builder contract with validation hooks
func buildRemoteDeployCommand(spec DeploySpec, tarballName, expectedSHA string) (string, error) {
	skipProbe := "0"
	if spec.SkipProbe {
		skipProbe = "1"
	}
	return fmt.Sprintf(
		"set -euo pipefail\n"+
			"umask 077\n"+
			"TARBALL_NAME=%s\nEXPECTED_SHA=%s\nBIN_PATH=%s\nSERVICE=%s\nBUNDLE_BIN=%s\nENV_FILE=%s\nBASE_URL=%s\nEXPECTED_COMMIT=%s\nTIMEOUT_SECS=%d\nSKIP_PROBE=%s\n"+
			"REMOTE_DIR=$(mktemp -d /tmp/graft-deploy.XXXXXX)\n"+
			"BACKUP_PATH=\"\"\nREPLACED=0\nINFO_FILE=\"\"\n"+
			"cleanup() {\n"+
			"  rc=$?\n"+
			"  [ -z \"$INFO_FILE\" ] || rm -f \"$INFO_FILE\" || true\n"+
			"  if [ \"$rc\" -ne 0 ] && [ \"$REPLACED\" -eq 1 ] && [ -n \"$BACKUP_PATH\" ] && [ -f \"$BACKUP_PATH\" ]; then\n"+
			"    echo \"[graft-deploy] failed (exit $rc); rolling back $BACKUP_PATH -> $BIN_PATH\" >&2\n"+
			"    ${SUDO:-} install -m 0755 \"$BACKUP_PATH\" \"${BIN_PATH}.rb.$$\" && ${SUDO:-} mv -f \"${BIN_PATH}.rb.$$\" \"$BIN_PATH\" || true\n"+
			"    ${SUDO:-} systemctl restart \"$SERVICE\" || true\n"+
			"    ${SUDO:-} systemctl is-active \"$SERVICE\" || true\n"+
			"  fi\n"+
			"  rm -rf \"$REMOTE_DIR\" || true\n"+
			"}\n"+
			"trap cleanup EXIT\n"+
			"cat > \"${REMOTE_DIR}/${TARBALL_NAME}\"\n"+
			"actual_line=$(sha256sum \"${REMOTE_DIR}/${TARBALL_NAME}\")\n"+
			"actual=${actual_line%%%% *}\n"+
			"if [ \"$actual\" != \"$EXPECTED_SHA\" ]; then echo \"[graft-deploy] sha256 mismatch: expected $EXPECTED_SHA got $actual\" >&2; exit 1; fi\n"+
			"mkdir -p \"${REMOTE_DIR}/extract\"\n"+
			"tar -xzf \"${REMOTE_DIR}/${TARBALL_NAME}\" -C \"${REMOTE_DIR}/extract\"\n"+
			"if [ -n \"$(find \"${REMOTE_DIR}/extract\" -type l -print -quit)\" ]; then echo \"[graft-deploy] symlink found in extracted archive\" >&2; exit 1; fi\n"+
			"FOUND_BIN=\"\"\n"+
			"for cand in \"${REMOTE_DIR}/extract/${BUNDLE_BIN}\" \"${REMOTE_DIR}/extract/bin/${BUNDLE_BIN}\" \"${REMOTE_DIR}/extract/dist/${BUNDLE_BIN}\"; do\n"+
			"  if [ -f \"$cand\" ] && [ ! -L \"$cand\" ]; then FOUND_BIN=\"$cand\"; break; fi\n"+
			"done\n"+
			"if [ -z \"$FOUND_BIN\" ]; then\n"+
			"  nested=$(find \"${REMOTE_DIR}/extract\" -maxdepth 3 -type f -name \"$BUNDLE_BIN\" -print -quit || true)\n"+
			"  if [ -n \"$nested\" ]; then FOUND_BIN=\"$nested\"; fi\n"+
			"fi\n"+
			"if [ -z \"$FOUND_BIN\" ]; then echo \"[graft-deploy] binary '$BUNDLE_BIN' not found in artifact archive\" >&2; exit 1; fi\n"+
			"PKG_DIR=$(dirname \"$FOUND_BIN\")\n"+
			"if [ \"$SERVICE\" = \"graft\" ]; then\n"+
			"  if [ ! -f \"${PKG_DIR}/MANIFEST.json\" ]; then echo \"[graft-deploy] MANIFEST.json missing in graft artifact archive\" >&2; exit 1; fi\n"+
			"  grep -Eq '\"service\"[[:space:]]*:[[:space:]]*\"graft\"' \"${PKG_DIR}/MANIFEST.json\" || { echo \"[graft-deploy] MANIFEST.json service mismatch\" >&2; exit 1; }\n"+
			"fi\n"+
			"if [ -f \"${PKG_DIR}/SHA256SUMS\" ]; then\n"+
			"  echo \"[graft-deploy] verifying SHA256SUMS\"\n"+
			"  (cd \"$PKG_DIR\" && sha256sum -c SHA256SUMS >/dev/null)\n"+
			"elif [ \"$SERVICE\" = \"graft\" ]; then\n"+
			"  echo \"[graft-deploy] SHA256SUMS missing in graft artifact archive\" >&2; exit 1\n"+
			"fi\n"+
			"SUDO=\"\"\n"+
			"if [ \"$(id -u)\" -ne 0 ]; then SUDO=\"sudo\"; fi\n"+
			"if [ -f \"$BIN_PATH\" ]; then\n"+
			"  OLD_VER=\"prev\"\n"+
			"  if [ -x \"$BIN_PATH\" ]; then ver_out=$(\"$BIN_PATH\" version 2>/dev/null || true); OLD_VER=$(printf '%%s' \"$ver_out\" | awk '{print $2}' | tr -d '\\r\\n' | tr -c 'A-Za-z0-9._-' '_'); [ -n \"$OLD_VER\" ] || OLD_VER=\"prev\"; fi\n"+
			"  BACKUP_TS=$(date -u +%%Y%%m%%dT%%H%%M%%SZ)\n"+
			"  BACKUP_PATH=\"${BIN_PATH}.bak.${OLD_VER}.${BACKUP_TS}\"\n"+
			"  echo \"[graft-deploy] backing up $BIN_PATH -> $BACKUP_PATH\"\n"+
			"  ${SUDO} cp -p \"$BIN_PATH\" \"$BACKUP_PATH\"\n"+
			"fi\n"+
			"TMP_INSTALL=\"${BIN_PATH}.new.$$\"\n"+
			"${SUDO} install -m 0755 \"$FOUND_BIN\" \"$TMP_INSTALL\"\n"+
			"${SUDO} mv -f \"$TMP_INSTALL\" \"$BIN_PATH\"\n"+
			"REPLACED=1\n"+
			"echo \"[graft-deploy] restarting $SERVICE\"\n"+
			"${SUDO} systemctl restart \"$SERVICE\"\n"+
			"deadline=$(( $(date +%%s) + TIMEOUT_SECS ))\n"+
			"while ! ${SUDO} systemctl is-active --quiet \"$SERVICE\"; do\n"+
			"  if [ \"$(date +%%s)\" -ge \"$deadline\" ]; then echo \"[graft-deploy] service $SERVICE failed to become active\" >&2; exit 1; fi\n"+
			"  sleep 1\n"+
			"done\n"+
			"if [ \"$SKIP_PROBE\" -eq 0 ] && [ -n \"$BASE_URL\" ]; then\n"+
			"  echo \"[graft-deploy] probing ${BASE_URL}/readyz\"\n"+
			"  rdead=$(( $(date +%%s) + TIMEOUT_SECS ))\n"+
			"  rok=0\n"+
			"  while [ \"$(date +%%s)\" -lt \"$rdead\" ]; do\n"+
			"    if curl -fsS --max-time 3 \"${BASE_URL}/readyz\" >/dev/null 2>&1; then rok=1; break; fi\n"+
			"    sleep 1\n"+
			"  done\n"+
			"  if [ \"$rok\" -ne 1 ]; then echo \"[graft-deploy] /readyz probe failed\" >&2; exit 1; fi\n"+
			"  if [ \"$SERVICE\" = \"graft\" ] && [ -n \"$ENV_FILE\" ]; then\n"+
			"    if ! ${SUDO} test -f \"$ENV_FILE\"; then\n"+
			"      if [ -n \"$EXPECTED_COMMIT\" ]; then echo \"[graft-deploy] env file missing for expected commit probe: $ENV_FILE\" >&2; exit 1; fi\n"+
			"    else\n"+
			"      ADMIN_TOKEN=$( (${SUDO} grep -E '^GRAFT_ADMIN_TOKEN=' \"$ENV_FILE\" || true) | head -n 1 | cut -d= -f2- | tr -d '\\r' | sed -e 's/^\"//' -e 's/\"$//' -e \"s/^'//\" -e \"s/'$//\" )\n"+
			"      if [ -z \"$ADMIN_TOKEN\" ]; then\n"+
			"        if [ -n \"$EXPECTED_COMMIT\" ]; then echo \"[graft-deploy] GRAFT_ADMIN_TOKEN missing in $ENV_FILE\" >&2; exit 1; fi\n"+
			"      else\n"+
			"        INFO_FILE=$(mktemp); chmod 0600 \"$INFO_FILE\"\n"+
			"        printf 'Authorization: Bearer %%s\\n' \"$ADMIN_TOKEN\" | curl -fsS --max-time 5 -H @- -o \"$INFO_FILE\" \"${BASE_URL}/api/v1/connection-info\"\n"+
			"        unset ADMIN_TOKEN\n"+
			"        if ! grep -Eq '\"ui_embedded\"[[:space:]]*:[[:space:]]*true' \"$INFO_FILE\"; then echo \"[graft-deploy] ui_embedded is not true in connection-info\" >&2; exit 1; fi\n"+
			"        if ! grep -Eq '\"sandbox_active\"[[:space:]]*:[[:space:]]*true' \"$INFO_FILE\"; then echo \"[graft-deploy] sandbox_active is not true in connection-info\" >&2; exit 1; fi\n"+
			"        ver_val=$(grep -oE '\"server\"[[:space:]]*:[[:space:]]*\\{[^{}]*\"version\"[[:space:]]*:[[:space:]]*\"[^\"]*\"' \"$INFO_FILE\" | head -n 1 | sed -E 's/.*\"version\"[[:space:]]*:[[:space:]]*\"([^\"]*)\"/\\1/' || true)\n"+
			"        if [ -z \"$ver_val\" ]; then\n"+
			"          ver_val=$(grep -oE '\"version\"[[:space:]]*:[[:space:]]*\"[^\"]*\"' \"$INFO_FILE\" | head -n 1 | sed -E 's/.*\"version\"[[:space:]]*:[[:space:]]*\"([^\"]*)\"/\\1/' || true)\n"+
			"        fi\n"+
			"        if [ -z \"$ver_val\" ]; then echo \"[graft-deploy] server.version missing in connection-info\" >&2; exit 1; fi\n"+
			"        if [ -n \"$EXPECTED_COMMIT\" ]; then\n"+
			"          case \"$ver_val\" in *\"$EXPECTED_COMMIT\"*) ;; *) echo \"[graft-deploy] expected commit $EXPECTED_COMMIT missing in $ver_val\" >&2; exit 1 ;; esac\n"+
			"        fi\n"+
			"        rm -f \"$INFO_FILE\"; INFO_FILE=\"\"\n"+
			"      fi\n"+
			"    fi\n"+
			"  fi\n"+
			"fi\n"+
			"if [ -n \"$BACKUP_PATH\" ]; then\n"+
			"  if ! ( ${SUDO} find \"$(dirname \"$BIN_PATH\")\" -maxdepth 1 -type f -name \"$(basename \"$BIN_PATH\").bak.*\" ! -path \"$BACKUP_PATH\" -printf '%%C@ %%p\\n' 2>/dev/null | sort -rn | cut -d' ' -f2- | tail -n +3 | while IFS= read -r stale_bak; do [ -n \"$stale_bak\" ] && ${SUDO} rm -f \"$stale_bak\" || true; done ); then\n"+
			"    echo \"[graft-deploy] warning: backup pruning skipped\" >&2\n"+
			"  fi\n"+
			"fi\n"+
			"echo \"[graft-deploy] deploy OK: $SERVICE ($BIN_PATH)\"\n",
		posixShellQuote(tarballName),
		posixShellQuote(expectedSHA),
		posixShellQuote(spec.BinPath),
		posixShellQuote(spec.Service),
		posixShellQuote(spec.BundleBinaryName),
		posixShellQuote(spec.EnvFile),
		posixShellQuote(spec.BaseURL),
		posixShellQuote(spec.ExpectedCommit),
		spec.TimeoutSeconds,
		skipProbe,
	), nil
}

type cappedFileWriter struct {
	w        io.Writer
	limit    int64
	written  int64
	overflow bool
}

func (c *cappedFileWriter) Write(p []byte) (int, error) {
	if c.limit > 0 && c.written+int64(len(p)) > c.limit {
		c.overflow = true
		return 0, errors.New("artifact stream exceeded limit")
	}
	n, err := c.w.Write(p)
	c.written += int64(n)
	return n, err
}
