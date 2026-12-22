package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSignedSelfUpdateVerifyApplyAndRollbackGuards(t *testing.T) {
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("new-graft-agent-binary-v1.3.0")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	var manifestRaw []byte
	var sigRaw []byte
	artPayload := payload

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			_, _ = w.Write(manifestRaw)
		case "/manifest.json.sig":
			_, _ = w.Write(sigRaw)
		case "/graft-agent.bin":
			_, _ = w.Write(artPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	makeManifest := func(track, version, artSHA string, exp time.Time, signer ed25519.PrivateKey) {
		m := UpdateManifest{
			Track:      track,
			Version:    version,
			ReleasedAt: time.Now().UTC(),
			ExpiresAt:  exp,
			Artifacts: []UpdateArtifact{
				{OS: runtime.GOOS, Arch: runtime.GOARCH, URL: srv.URL + "/graft-agent.bin", SHA256: artSHA},
			},
		}
		manifestRaw, _ = json.Marshal(m)
		sig := ed25519.Sign(signer, manifestRaw)
		sigRaw = []byte(hex.EncodeToString(sig))
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "graft-agent")
	if err := os.WriteFile(target, []byte("old-binary-v1.1.0"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Fail-closed when no trusted keys configured.
	makeManifest("stable", "1.3.0", wantSHA, time.Now().UTC().Add(time.Hour), priv1)
	if _, err := RunSelfUpdate(context.Background(), UpdateOptions{
		Track:             "stable",
		CurrentVersion:    "1.1.0",
		ManifestURL:       srv.URL + "/manifest.json",
		AllowLoopbackHTTP: true,
		TargetPath:        target,
		AutoUpdateMode:    "apply",
	}); err == nil {
		t.Fatalf("expected fail-closed error without trusted public keys")
	}

	// 2. Non-loopback http:// rejected.
	if _, err := RunSelfUpdate(context.Background(), UpdateOptions{
		Track:          "stable",
		CurrentVersion: "1.1.0",
		ManifestURL:    "http://example.com/manifest.json",
		TrustedPubKeys: []ed25519.PublicKey{pub1},
		AutoUpdateMode: "notify",
	}); err == nil {
		t.Fatalf("expected plain http:// non-loopback URL rejected")
	}

	// 3. Tampered manifest rejected.
	manifestRaw = append(manifestRaw, ' ')
	if _, err := RunSelfUpdate(context.Background(), UpdateOptions{
		Track:             "stable",
		CurrentVersion:    "1.1.0",
		ManifestURL:       srv.URL + "/manifest.json",
		TrustedPubKeys:    []ed25519.PublicKey{pub1},
		AllowLoopbackHTTP: true,
		AutoUpdateMode:    "notify",
	}); err == nil {
		t.Fatalf("expected tampered manifest rejected")
	}

	// 4. Expired manifest rejected.
	makeManifest("stable", "1.3.0", wantSHA, time.Now().UTC().Add(-time.Minute), priv1)
	if _, err := RunSelfUpdate(context.Background(), UpdateOptions{
		Track:             "stable",
		CurrentVersion:    "1.1.0",
		ManifestURL:       srv.URL + "/manifest.json",
		TrustedPubKeys:    []ed25519.PublicKey{pub1},
		AllowLoopbackHTTP: true,
		AutoUpdateMode:    "notify",
	}); err == nil {
		t.Fatalf("expected expired manifest rejected")
	}

	// 5. SHA-256 mismatch rejected without replacing target.
	makeManifest("stable", "1.3.0", wantSHA, time.Now().UTC().Add(time.Hour), priv1)
	artPayload = []byte("corrupted-bytes")
	if _, err := RunSelfUpdate(context.Background(), UpdateOptions{
		Track:             "stable",
		CurrentVersion:    "1.1.0",
		ManifestURL:       srv.URL + "/manifest.json",
		TrustedPubKeys:    []ed25519.PublicKey{pub1},
		AllowLoopbackHTTP: true,
		TargetPath:        target,
		AutoUpdateMode:    "apply",
		SelfCheck:         func(context.Context, string, string) error { return nil },
	}); err == nil {
		t.Fatalf("expected sha256 mismatch rejected")
	}
	if raw, _ := os.ReadFile(target); string(raw) != "old-binary-v1.1.0" {
		t.Fatalf("expected original binary untouched on checksum failure, got %q", string(raw))
	}

	// 6. Failed self-check rejected without replacing target.
	artPayload = payload
	if _, err := RunSelfUpdate(context.Background(), UpdateOptions{
		Track:             "stable",
		CurrentVersion:    "1.1.0",
		ManifestURL:       srv.URL + "/manifest.json",
		TrustedPubKeys:    []ed25519.PublicKey{pub1},
		AllowLoopbackHTTP: true,
		TargetPath:        target,
		AutoUpdateMode:    "apply",
		SelfCheck:         func(context.Context, string, string) error { return errors.New("boom") },
	}); err == nil {
		t.Fatalf("expected self-check failure rejected")
	}

	// 7. Explicit notify mode reports update available without modifying target.
	notifyRes, err := RunSelfUpdate(context.Background(), UpdateOptions{
		Track:             "stable",
		CurrentVersion:    "1.1.0",
		ManifestURL:       srv.URL + "/manifest.json",
		TrustedPubKeys:    []ed25519.PublicKey{pub1},
		AllowLoopbackHTTP: true,
		TargetPath:        target,
		AutoUpdateMode:    "notify",
	})
	if err != nil || !notifyRes.UpdateAvailable || notifyRes.Applied {
		t.Fatalf("unexpected notify result: %+v err=%v", notifyRes, err)
	}

	// 8. Default mode (empty) is apply; dual-key rotation applies cleanly with .old backup swap.
	makeManifest("canary", "1.3.0", wantSHA, time.Now().UTC().Add(time.Hour), priv2)
	applyRes, err := RunSelfUpdate(context.Background(), UpdateOptions{
		Track:             "canary",
		CurrentVersion:    "1.1.0",
		ManifestURL:       srv.URL + "/manifest.json",
		TrustedPubKeys:    []ed25519.PublicKey{pub1, pub2},
		AllowLoopbackHTTP: true,
		TargetPath:        target,
		UseBackupSwap:     true,
		SelfCheck:         func(context.Context, string, string) error { return nil },
	})
	if err != nil || !applyRes.Applied || applyRes.Mode != "apply" {
		t.Fatalf("expected canary default-on apply success: %+v err=%v", applyRes, err)
	}
	if raw, _ := os.ReadFile(target); string(raw) != string(payload) {
		t.Fatalf("expected updated binary installed, got %q", string(raw))
	}
	CleanupOldBinary(target)
	if _, err := os.Stat(target + ".old"); !os.IsNotExist(err) {
		t.Fatalf("expected .old removed by CleanupOldBinary")
	}

	// 9. ParseEd25519PubKeys round-trip check.
	parsed, err := ParseEd25519PubKeys(hex.EncodeToString(pub1) + ", " + hex.EncodeToString(pub2))
	if err != nil || len(parsed) != 2 || !strings.EqualFold(hex.EncodeToString(parsed[1]), hex.EncodeToString(pub2)) {
		t.Fatalf("ParseEd25519PubKeys failed: len=%d err=%v", len(parsed), err)
	}
}

func TestParseEd25519PrivKeyAndBuildAndSignManifest(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pFull, err := ParseEd25519PrivKey(hex.EncodeToString(priv))
	if err != nil || !pub.Equal(pFull.Public()) {
		t.Fatalf("full private key parse failed: err=%v", err)
	}
	pSeed, err := ParseEd25519PrivKey(hex.EncodeToString(priv.Seed()))
	if err != nil || !pub.Equal(pSeed.Public()) {
		t.Fatalf("seed private key parse failed: err=%v", err)
	}
	if _, err := ParseEd25519PrivKey("deadbeef"); err == nil {
		t.Fatal("expected short private key rejected")
	}
	now := time.Date(2026, 12, 22, 6, 0, 0, 0, time.UTC)
	sum := sha256.Sum256([]byte("artifact"))
	m := UpdateManifest{
		Track:     "stable",
		Version:   "1.2.0",
		ExpiresAt: now.Add(24 * time.Hour),
		Artifacts: []UpdateArtifact{
			{OS: "linux", Arch: "amd64", URL: "https://example.com/graft-agent-linux-amd64", SHA256: hex.EncodeToString(sum[:])},
		},
	}
	raw, sigHex, err := BuildAndSignManifest(m, pSeed, now)
	if err != nil {
		t.Fatalf("BuildAndSignManifest failed: %v", err)
	}
	verified, err := VerifyManifestSignature(raw, sigHex, []ed25519.PublicKey{pub}, "stable", now)
	if err != nil {
		t.Fatalf("VerifyManifestSignature failed: %v", err)
	}
	if verified.Version != "1.2.0" || len(verified.Artifacts) != 1 || verified.ReleasedAt.IsZero() {
		t.Fatalf("unexpected verified manifest: %+v", verified)
	}
	if _, _, err := BuildAndSignManifest(UpdateManifest{Track: "stable", Version: "1.2.0"}, pSeed, now); err == nil {
		t.Fatal("expected empty artifacts rejected")
	}
	expired := m
	expired.ExpiresAt = now.Add(-time.Second)
	if _, _, err := BuildAndSignManifest(expired, pSeed, now); err == nil {
		t.Fatal("expected expired manifest rejected")
	}
}
