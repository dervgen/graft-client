//go:build ignore

// Command sign_release manages offline Ed25519 signing keys and signed update manifests
// for graft-agent releases. Run via:
//
//	go run ./scripts/sign_release.go keygen -priv-out <path> -pub-out <path>
//	go run ./scripts/sign_release.go validate-pubkeys -pubkey-hex <hex[,hex]>
//	go run ./scripts/sign_release.go sign -priv-file <path> -track stable -version 1.1.0 -base-url https://... -artifact linux/amd64=dist/graft-agent-linux-amd64 -out dist/manifest.json
//	go run ./scripts/sign_release.go verify -manifest dist/manifest.json -pubkey-hex <hex[,hex]>
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
)

type artifactList []string

func (a *artifactList) String() string { return strings.Join(*a, ",") }
func (a *artifactList) Set(v string) error {
	*a = append(*a, v)
	return nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sign_release <keygen|validate-pubkeys|sign|verify> [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "validate-pubkeys":
		err = cmdValidatePubKeys(os.Args[2:])
	case "sign":
		err = cmdSign(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	default:
		err = fmt.Errorf("unknown subcommand %q (expected keygen, validate-pubkeys, sign, or verify)", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	privOut := fs.String("priv-out", "", "Output path for offline Ed25519 private key hex (0600)")
	pubOut := fs.String("pub-out", "", "Output path for Ed25519 public key hex (0644)")
	force := fs.Bool("force", false, "Overwrite existing output files")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*privOut) == "" || strings.TrimSpace(*pubOut) == "" {
		return errors.New("-priv-out and -pub-out are required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate Ed25519 keypair: %w", err)
	}
	flags := os.O_CREATE | os.O_WRONLY
	if *force {
		flags |= os.O_TRUNC
	} else {
		flags |= os.O_EXCL
	}
	if err := os.MkdirAll(filepath.Dir(*privOut), 0o700); err != nil {
		return err
	}
	privF, err := os.OpenFile(*privOut, flags, 0o600)
	if err != nil {
		return fmt.Errorf("open private key output: %w", err)
	}
	privHex := hex.EncodeToString(priv) + "\n"
	if _, err := privF.WriteString(privHex); err != nil {
		_ = privF.Close()
		return err
	}
	if err := privF.Close(); err != nil {
		return err
	}
	pubHex := hex.EncodeToString(pub)
	if err := os.MkdirAll(filepath.Dir(*pubOut), 0o755); err != nil {
		return err
	}
	pubF, err := os.OpenFile(*pubOut, flags, 0o644)
	if err != nil {
		return fmt.Errorf("open public key output: %w", err)
	}
	if _, err := pubF.WriteString(pubHex + "\n"); err != nil {
		_ = pubF.Close()
		return err
	}
	if err := pubF.Close(); err != nil {
		return err
	}
	fmt.Println(pubHex)
	fmt.Fprintln(os.Stderr, "generated Ed25519 keypair; store the private key offline and NEVER commit it to git")
	return nil
}

func cmdValidatePubKeys(args []string) error {
	fs := flag.NewFlagSet("validate-pubkeys", flag.ContinueOnError)
	raw := fs.String("pubkey-hex", "", "Comma-separated 64-hex Ed25519 public keys")
	if err := fs.Parse(args); err != nil {
		return err
	}
	keys, err := agent.ParseEd25519PubKeys(*raw)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return errors.New("at least one 64-hex Ed25519 public key is required")
	}
	fmt.Printf("validated %d Ed25519 public key(s)\n", len(keys))
	return nil
}

func validateBaseURL(raw string, allowLoopbackHTTP bool) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid -base-url %q", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		h := strings.ToLower(u.Hostname())
		if !allowLoopbackHTTP || (h != "127.0.0.1" && h != "localhost" && h != "::1") {
			return "", fmt.Errorf("-base-url %q must use https://", raw)
		}
	default:
		return "", fmt.Errorf("unsupported -base-url scheme %q", u.Scheme)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func hashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	privFile := fs.String("priv-file", "", "Path to hex-encoded Ed25519 private key or seed")
	track := fs.String("track", "stable", "Release track (stable|canary)")
	ver := fs.String("version", "", "Release version (e.g. 1.1.0)")
	baseURL := fs.String("base-url", "", "HTTPS base URL where release binaries are hosted")
	ttl := fs.Duration("ttl", 14*24*time.Hour, "Manifest validity duration (max 720h for schema v2)")
	schemaVer := fs.Int("schema-version", 2, "Manifest schema version (1 or 2)")
	seq := fs.Uint64("seq", 0, "Strictly monotonic sequence number per track (required for schema v2)")
	rolloutPct := fs.Int("rollout-percent", 100, "Staged rollout percentage (0..100)")
	minFromVer := fs.String("min-from-version", "", "Optional minimum current version required to upgrade")
	urgency := fs.String("urgency", "normal", "Release urgency (normal|security)")
	notesURL := fs.String("notes-url", "", "Optional HTTPS release notes URL")
	outPath := fs.String("out", "", "Output path for manifest.json (signature written to <out>.sig)")
	allowLoopback := fs.Bool("allow-loopback-http", false, "Allow loopback http:// URLs for local tests")
	var specs artifactList
	fs.Var(&specs, "artifact", "Artifact spec os/arch=path (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*privFile) == "" || strings.TrimSpace(*ver) == "" || strings.TrimSpace(*baseURL) == "" || strings.TrimSpace(*outPath) == "" {
		return errors.New("-priv-file, -version, -base-url, and -out are required")
	}
	if *ttl <= 0 {
		return errors.New("-ttl must be positive")
	}
	if len(specs) == 0 {
		return errors.New("at least one -artifact os/arch=path is required")
	}
	base, err := validateBaseURL(*baseURL, *allowLoopback)
	if err != nil {
		return err
	}
	privRaw, err := os.ReadFile(*privFile)
	if err != nil {
		return fmt.Errorf("read private key: %w", err)
	}
	priv, err := agent.ParseEd25519PrivKey(string(privRaw))
	if err != nil {
		return err
	}
	artifacts := make([]agent.UpdateArtifact, 0, len(specs))
	for _, spec := range specs {
		target, filePath, ok := strings.Cut(spec, "=")
		if !ok || strings.TrimSpace(filePath) == "" {
			return fmt.Errorf("invalid -artifact %q (expected os/arch=path)", spec)
		}
		osName, archName, ok := strings.Cut(strings.TrimSpace(target), "/")
		if !ok || osName == "" || archName == "" {
			return fmt.Errorf("invalid -artifact target %q (expected os/arch)", target)
		}
		info, stErr := os.Stat(filePath)
		if stErr != nil {
			return fmt.Errorf("stat %s: %w", filePath, stErr)
		}
		sum, err := hashFileSHA256(filePath)
		if err != nil {
			return fmt.Errorf("hash %s: %w", filePath, err)
		}
		artifacts = append(artifacts, agent.UpdateArtifact{
			OS:     osName,
			Arch:   archName,
			URL:    base + "/" + filepath.Base(filePath),
			SHA256: sum,
			Size:   info.Size(),
		})
	}
	now := time.Now().UTC()
	pct := *rolloutPct
	manifest := agent.UpdateManifest{
		SchemaVersion:  *schemaVer,
		Track:          *track,
		Seq:            *seq,
		Version:        *ver,
		MinFromVersion: *minFromVer,
		ReleasedAt:     now,
		ExpiresAt:      now.Add(*ttl),
		RolloutPercent: &pct,
		Urgency:        *urgency,
		NotesURL:       *notesURL,
		Artifacts:      artifacts,
	}
	manifestRaw, sigHex, err := agent.BuildAndSignManifest(manifest, priv, now)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		return err
	}
	// Publish signature atomically before manifest so polling clients never see a new manifest
	// paired with a stale or half-written .sig file.
	sigPath := *outPath + ".sig"
	if err := writeFileAtomic(sigPath, sigHex, 0o644); err != nil {
		return err
	}
	if err := writeFileAtomic(*outPath, manifestRaw, 0o644); err != nil {
		return err
	}
	fmt.Printf("signed manifest=%s sig=%s version=%s track=%s artifacts=%d\n", *outPath, sigPath, manifest.Version, manifest.Track, len(artifacts))
	return nil
}

func writeFileAtomic(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".sign-release-*")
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
	if _, err := tmp.Write(data); err != nil {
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
	return nil
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	manifestPath := fs.String("manifest", "", "Path to manifest.json")
	sigPath := fs.String("sig", "", "Path to signature file (defaults to <manifest>.sig)")
	pubRaw := fs.String("pubkey-hex", "", "Comma-separated 64-hex Ed25519 public keys")
	track := fs.String("track", "", "Expected track (stable|canary, optional)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*manifestPath) == "" {
		return errors.New("-manifest is required")
	}
	keys, err := agent.ParseEd25519PubKeys(*pubRaw)
	if err != nil {
		return err
	}
	manifestRaw, err := os.ReadFile(*manifestPath)
	if err != nil {
		return err
	}
	sp := strings.TrimSpace(*sigPath)
	if sp == "" {
		sp = *manifestPath + ".sig"
	}
	sigRaw, err := os.ReadFile(sp)
	if err != nil {
		return err
	}
	m, err := agent.VerifyManifestSignature(manifestRaw, sigRaw, keys, *track, time.Now().UTC())
	if err != nil {
		return err
	}
	fmt.Printf("verified version=%s track=%s expires_at=%s artifacts=%d\n", m.Version, m.Track, m.ExpiresAt.Format(time.RFC3339), len(m.Artifacts))
	return nil
}
