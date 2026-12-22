package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/graft-common/atomicfile"
)

func TestUpdateTransportAndSignatureFaults(t *testing.T) {
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, privWrong, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 23, 3, 0, 0, 0, time.UTC)
	goodPayload := []byte("graft-agent-v1.6.0-valid-payload")
	sum := sha256.Sum256(goodPayload)
	goodSHA := hex.EncodeToString(sum[:])
	pct := 100

	var (
		mu             sync.Mutex
		manifestStatus = http.StatusOK
		sigStatus      = http.StatusOK
		binStatus      = http.StatusOK
		manifestRaw    []byte
		sigRaw         []byte
		binBody        = goodPayload
		truncateBin    bool
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/manifest.json":
			if manifestStatus != http.StatusOK {
				http.Error(w, "manifest fail", manifestStatus)
				return
			}
			_, _ = w.Write(manifestRaw)
		case "/manifest.json.sig":
			if sigStatus != http.StatusOK {
				http.Error(w, "sig fail", sigStatus)
				return
			}
			_, _ = w.Write(sigRaw)
		case "/bin":
			if binStatus != http.StatusOK {
				http.Error(w, "bin fail", binStatus)
				return
			}
			if truncateBin {
				// Lie about Content-Length and hijack connection to drop mid-body.
				if hj, ok := w.(http.Hijacker); ok {
					conn, bufw, hErr := hj.Hijack()
					if hErr == nil {
						_, _ = fmt.Fprintf(bufw, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(binBody), binBody[:5])
						_ = bufw.Flush()
						_ = conn.Close()
						return
					}
				}
			}
			_, _ = w.Write(binBody)
		case "/redir-loop":
			http.Redirect(w, r, "/redir-loop", http.StatusFound)
		case "/redir-downgrade":
			http.Redirect(w, r, "http://example.com/evil", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	signV2 := func(seq uint64, ver, track string, size int64, signer ed25519.PrivateKey) {
		t.Helper()
		m := UpdateManifest{
			SchemaVersion:  2,
			Seq:            seq,
			Track:          track,
			Version:        ver,
			ReleasedAt:     now,
			ExpiresAt:      now.Add(7 * 24 * time.Hour),
			RolloutPercent: &pct,
			Artifacts: []UpdateArtifact{{
				OS: runtime.GOOS, Arch: runtime.GOARCH,
				URL: srv.URL + "/bin", SHA256: goodSHA, Size: size,
			}},
		}
		raw, sig, sErr := BuildAndSignManifest(m, signer, now)
		if sErr != nil {
			t.Fatalf("BuildAndSignManifest: %v", sErr)
		}
		mu.Lock()
		manifestRaw, sigRaw = raw, sig
		manifestStatus, sigStatus, binStatus = http.StatusOK, http.StatusOK, http.StatusOK
		binBody = goodPayload
		truncateBin = false
		mu.Unlock()
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "graft-agent")
	if err := os.WriteFile(target, []byte("original-v1.5.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	baseOpts := UpdateOptions{
		Track:             "stable",
		CurrentVersion:    "1.5.0",
		ManifestURL:       srv.URL + "/manifest.json",
		TrustedPubKeys:    []ed25519.PublicKey{pub1},
		TargetPath:        target,
		AllowLoopbackHTTP: true,
		Unattended:        true,
		Now:               func() time.Time { return now },
		SelfCheck:         func(context.Context, string, string) error { return nil },
		DiskFreeFn:        func(string) (uint64, error) { return 1 << 30, nil },
	}
	assertUntouched := func(label string) {
		t.Helper()
		got, err := os.ReadFile(target)
		if err != nil || string(got) != "original-v1.5.0" {
			t.Fatalf("%s: target modified (%q, err=%v)", label, string(got), err)
		}
		entries, _ := os.ReadDir(dir)
		for _, ent := range entries {
			if strings.HasPrefix(ent.Name(), ".graft-agent-update-") {
				t.Fatalf("%s: leaked temp file %s", label, ent.Name())
			}
		}
	}

	// 1. HTTP 503 on manifest, .sig, and artifact.
	signV2(1, "1.6.0", "stable", int64(len(goodPayload)), priv1)
	mu.Lock()
	manifestStatus = http.StatusServiceUnavailable
	mu.Unlock()
	if _, err := RunSelfUpdate(context.Background(), baseOpts); err == nil {
		t.Fatal("expected HTTP 503 manifest error")
	}
	assertUntouched("manifest 503")

	signV2(1, "1.6.0", "stable", int64(len(goodPayload)), priv1)
	mu.Lock()
	sigStatus = http.StatusBadGateway
	mu.Unlock()
	if _, err := RunSelfUpdate(context.Background(), baseOpts); err == nil {
		t.Fatal("expected HTTP 502 sig error")
	}
	assertUntouched("sig 502")

	signV2(1, "1.6.0", "stable", int64(len(goodPayload)), priv1)
	mu.Lock()
	binStatus = http.StatusInternalServerError
	mu.Unlock()
	if _, err := RunSelfUpdate(context.Background(), baseOpts); err == nil {
		t.Fatal("expected HTTP 500 binary error")
	}
	assertUntouched("bin 500")

	// 2. Truncated TCP stream mid-body.
	signV2(1, "1.6.0", "stable", int64(len(goodPayload)), priv1)
	mu.Lock()
	truncateBin = true
	mu.Unlock()
	if _, err := RunSelfUpdate(context.Background(), baseOpts); err == nil {
		t.Fatal("expected truncated download error")
	}
	assertUntouched("truncated bin")

	// 3. Oversized artifact (1 byte over declared size).
	signV2(1, "1.6.0", "stable", int64(len(goodPayload)), priv1)
	mu.Lock()
	binBody = append(append([]byte(nil), goodPayload...), 'X')
	mu.Unlock()
	if _, err := RunSelfUpdate(context.Background(), baseOpts); err == nil {
		t.Fatal("expected oversized artifact rejected")
	}
	assertUntouched("oversized bin")

	// 4. Oversized manifest and signature bodies.
	mu.Lock()
	manifestRaw = bytes.Repeat([]byte("a"), maxManifestBytes+1)
	manifestStatus, sigStatus = http.StatusOK, http.StatusOK
	mu.Unlock()
	if _, err := RunSelfUpdate(context.Background(), baseOpts); err == nil {
		t.Fatal("expected oversized manifest rejected")
	}
	signV2(1, "1.6.0", "stable", int64(len(goodPayload)), priv1)
	mu.Lock()
	sigRaw = bytes.Repeat([]byte("b"), maxSignatureBytes+1)
	mu.Unlock()
	if _, err := RunSelfUpdate(context.Background(), baseOpts); err == nil {
		t.Fatal("expected oversized signature rejected")
	}

	// 5. Wrong signer key, corrupt signature encoding, and track mismatch.
	signV2(1, "1.6.0", "stable", int64(len(goodPayload)), privWrong)
	if _, err := RunSelfUpdate(context.Background(), baseOpts); err == nil {
		t.Fatal("expected wrong signing key rejected")
	}
	signV2(1, "1.6.0", "stable", int64(len(goodPayload)), priv1)
	mu.Lock()
	sigRaw = []byte("not-a-valid-signature!!!")
	mu.Unlock()
	if _, err := RunSelfUpdate(context.Background(), baseOpts); err == nil {
		t.Fatal("expected corrupt signature rejected")
	}
	signV2(1, "1.6.0", "canary", int64(len(goodPayload)), priv1)
	if _, err := RunSelfUpdate(context.Background(), baseOpts); err == nil {
		t.Fatal("expected canary manifest rejected on stable track")
	}

	// 6. Redirect loop (>3 hops) and downgrade redirect blocked.
	cli := newUpdateHTTPClient(true, 5*time.Second)
	if _, _, _, err := fetchBounded(context.Background(), cli, srv.URL+"/redir-loop", 1024, ""); err == nil || !strings.Contains(err.Error(), "redirects") {
		t.Fatalf("expected redirect loop error, got %v", err)
	}
	if _, _, _, err := fetchBounded(context.Background(), cli, srv.URL+"/redir-downgrade", 1024, ""); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("expected downgrade redirect error, got %v", err)
	}

	// 7. Unattended v2 manifest omitting released_at or setting far-future expires_at rejected.
	noRelManifest, _ := json.Marshal(UpdateManifest{
		SchemaVersion:  2,
		Seq:            5,
		Track:          "stable",
		Version:        "1.6.0",
		ExpiresAt:      now.Add(7 * 24 * time.Hour),
		RolloutPercent: &pct,
		Artifacts:      []UpdateArtifact{{OS: runtime.GOOS, Arch: runtime.GOARCH, URL: srv.URL + "/bin", SHA256: goodSHA}},
	})
	noRelSig := []byte(hex.EncodeToString(ed25519.Sign(priv1, noRelManifest)))
	if _, err := VerifyManifestWithPolicy(noRelManifest, noRelSig, []ed25519.PublicKey{pub1}, "stable", now, ManifestVerifyPolicy{Unattended: true}); err == nil {
		t.Fatal("expected unattended v2 manifest without released_at rejected")
	}
	farFutureManifest, _ := json.Marshal(UpdateManifest{
		SchemaVersion:  1,
		Track:          "stable",
		Version:        "1.6.0",
		ExpiresAt:      now.Add(365 * 24 * time.Hour),
		RolloutPercent: &pct,
		Artifacts:      []UpdateArtifact{{OS: runtime.GOOS, Arch: runtime.GOARCH, URL: srv.URL + "/bin", SHA256: goodSHA}},
	})
	farFutureSig := []byte(hex.EncodeToString(ed25519.Sign(priv1, farFutureManifest)))
	if _, err := VerifyManifestWithPolicy(farFutureManifest, farFutureSig, []ed25519.PublicKey{pub1}, "stable", now, ManifestVerifyPolicy{Unattended: true}); err == nil {
		t.Fatal("expected far-future expiry without released_at rejected in unattended mode")
	}

	// 8. Anti-rollback blocks downgrading from v2 seq watermark back to v1 seq=0.
	v1Manifest, v1Sig, err := BuildAndSignManifest(UpdateManifest{
		SchemaVersion: 1,
		Track:         "stable",
		Version:       "1.6.0",
		ReleasedAt:    now,
		ExpiresAt:     now.Add(24 * time.Hour),
		Artifacts:     []UpdateArtifact{{OS: runtime.GOOS, Arch: runtime.GOARCH, URL: srv.URL + "/bin", SHA256: goodSHA}},
	}, priv1, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyManifestWithPolicy(v1Manifest, v1Sig, []ed25519.PublicKey{pub1}, "stable", now, ManifestVerifyPolicy{Unattended: true, MinSeq: 1}); err == nil {
		t.Fatal("expected v1 seq=0 replay rejected when MinSeq=1")
	}

	// 9. ResolveDefaultManifestURL preserves URL escapes like %20 alongside %s.
	gotURL := ResolveDefaultManifestURL("https://example.com/my%20path/channels/%s/manifest.json", "canary")
	if gotURL != "https://example.com/my%20path/channels/canary/manifest.json" {
		t.Fatalf("ResolveDefaultManifestURL corrupted escape: %q", gotURL)
	}

	// 10. defaultSelfCheck requires exact version token (no "1.5.1" matching "1.5.10").
	if runtime.GOOS != "windows" {
		fakeBin := filepath.Join(dir, "fake-1510")
		if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\necho 'graft-agent 1.5.10 (abc) linux/amd64'\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := defaultSelfCheck(context.Background(), fakeBin, "1.5.1"); err == nil {
			t.Fatal("expected defaultSelfCheck to reject 1.5.10 when expecting 1.5.1")
		}
		if err := defaultSelfCheck(context.Background(), fakeBin, "1.5.10"); err != nil {
			t.Fatalf("expected defaultSelfCheck to accept exact 1.5.10, got %v", err)
		}
	}
}

func TestUpdateDiskLockBackupAndCorruptStateFaults(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	payload := []byte("graft-agent-v1.6.0-ok")
	sum := sha256.Sum256(payload)
	pct := 100
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := UpdateManifest{
			SchemaVersion:  2,
			Seq:            1,
			Track:          "stable",
			Version:        "1.6.0",
			ReleasedAt:     now,
			ExpiresAt:      now.Add(7 * 24 * time.Hour),
			RolloutPercent: &pct,
			Artifacts: []UpdateArtifact{{
				OS: runtime.GOOS, Arch: runtime.GOARCH, URL: "http://" + r.Host + "/bin",
				SHA256: hex.EncodeToString(sum[:]), Size: int64(len(payload)),
			}},
		}
		raw, sig, _ := BuildAndSignManifest(m, priv, now)
		switch r.URL.Path {
		case "/manifest.json":
			_, _ = w.Write(raw)
		case "/manifest.json.sig":
			_, _ = w.Write(sig)
		case "/bin":
			_, _ = w.Write(payload)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "graft-agent")
	if err := os.WriteFile(target, []byte("old-1.5.0"), 0o750); err != nil {
		t.Fatal(err)
	}

	// 1. Disk completely full (0 bytes available) must defer with deferred_disk_low.
	resFull, err := RunSelfUpdate(context.Background(), UpdateOptions{
		Track: "stable", CurrentVersion: "1.5.0", ManifestURL: srv.URL + "/manifest.json",
		TrustedPubKeys: []ed25519.PublicKey{pub}, TargetPath: target, StateDir: stateDir,
		AllowLoopbackHTTP: true, Unattended: true,
		DiskFreeFn: func(string) (uint64, error) { return 0, nil },
		Now:        func() time.Time { return now },
	})
	if err != nil || resFull.Status != "deferred_disk_low" {
		t.Fatalf("expected deferred_disk_low when free bytes == 0, got %+v err=%v", resFull, err)
	}

	// 2. Corrupt update_state.json fails safe: ShouldPreserveOldBinary=true and keeps .old.
	backup := target + ".old"
	if err := os.WriteFile(backup, []byte("bak-1.5.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, updateStateFileName), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !ShouldPreserveOldBinary(stateDir) {
		t.Fatal("expected ShouldPreserveOldBinary=true on corrupt update_state.json")
	}
	CleanupOldBinaryIfSafe(target, stateDir)
	if _, err := os.Stat(backup); err != nil {
		t.Fatalf("expected backup preserved when state file corrupt: %v", err)
	}
	_ = os.Remove(filepath.Join(stateDir, updateStateFileName))

	// 3. Stale temp files (>1h) are swept while fresh ones (<1h) remain untouched.
	stale := filepath.Join(dir, ".graft-agent-update-stale")
	fresh := filepath.Join(dir, ".graft-agent-update-fresh")
	_ = os.WriteFile(stale, []byte("old"), 0o600)
	_ = os.WriteFile(fresh, []byte("new"), 0o600)
	oldTime := now.Add(-2 * time.Hour)
	_ = os.Chtimes(stale, oldTime, oldTime)
	_ = os.Chtimes(fresh, now.Add(-10*time.Minute), now.Add(-10*time.Minute))
	cleanupStaleUpdateTempFiles(dir, now)
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("expected stale temp file removed")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("expected fresh temp file preserved: %v", err)
	}

	// 4. Held update.lock blocks concurrent RunSelfUpdate cleanly.
	lock, err := atomicfile.AcquireDirLock(filepath.Join(stateDir, updateLockFileName))
	if err != nil {
		t.Fatal(err)
	}
	_, lockErr := RunSelfUpdate(context.Background(), UpdateOptions{
		Track: "stable", CurrentVersion: "1.5.0", ManifestURL: srv.URL + "/manifest.json",
		TrustedPubKeys: []ed25519.PublicKey{pub}, TargetPath: target, StateDir: stateDir,
		AllowLoopbackHTTP: true, Unattended: true,
		DiskFreeFn: func(string) (uint64, error) { return 1 << 30, nil },
		Now:        func() time.Time { return now },
	})
	_ = lock.Close()
	if lockErr == nil || !strings.Contains(lockErr.Error(), "already in progress") {
		t.Fatalf("expected lock contention error, got %v", lockErr)
	}

	// 5. Missing stagedPath leaves target untouched; missing/dir backupPath fails cleanly.
	if bp, err := InstallStagedBinary(filepath.Join(dir, "does-not-exist"), target, false, true); err == nil || bp != "" {
		t.Fatalf("expected error for missing stagedPath, got bp=%q err=%v", bp, err)
	}
	if raw, _ := os.ReadFile(target); string(raw) != "old-1.5.0" {
		t.Fatalf("expected target untouched after failed swap, got %q", string(raw))
	}
	if err := RollbackFromBackup(filepath.Join(dir, "missing.old"), target); err == nil {
		t.Fatal("expected error for missing backup")
	}
	if err := RollbackFromBackup(dir, target); err == nil {
		t.Fatal("expected error for directory backup")
	}

	// 6. Unix keepBackup preserves custom file mode (0o750) on .old backup.
	if runtime.GOOS != "windows" {
		staged := filepath.Join(dir, "staged-1.6.0")
		if err := os.WriteFile(staged, []byte("new-1.6.0"), 0o755); err != nil {
			t.Fatal(err)
		}
		bp, err := InstallStagedBinary(staged, target, false, true)
		if err != nil {
			t.Fatalf("InstallStagedBinary: %v", err)
		}
		info, err := os.Stat(bp)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o750 {
			t.Fatalf("expected backup mode 0750 preserved, got %04o", info.Mode().Perm())
		}
	}
}

func TestUpdateSchedulerConcurrencyWindowHintAndDrainRaces(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	baseNow := time.Date(2026, 12, 23, 12, 0, 0, 0, time.Local) // outside 02:00-05:00
	payload := []byte("v1.6.0-bin")
	sum := sha256.Sum256(payload)
	pct := 100

	enteredDownload := make(chan struct{})
	releaseDownload := make(chan struct{})
	var blockOnce sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := UpdateManifest{
			SchemaVersion:  2,
			Seq:            2,
			Track:          "stable",
			Version:        "1.6.0",
			ReleasedAt:     baseNow.UTC(),
			ExpiresAt:      baseNow.UTC().Add(7 * 24 * time.Hour),
			RolloutPercent: &pct,
			Artifacts: []UpdateArtifact{{
				OS: runtime.GOOS, Arch: runtime.GOARCH, URL: "http://" + r.Host + "/bin",
				SHA256: hex.EncodeToString(sum[:]), Size: int64(len(payload)),
			}},
		}
		raw, sig, _ := BuildAndSignManifest(m, priv, baseNow.UTC())
		switch r.URL.Path {
		case "/manifest.json":
			_, _ = w.Write(raw)
		case "/manifest.json.sig":
			_, _ = w.Write(sig)
		case "/bin":
			blockOnce.Do(func() {
				close(enteredDownload)
				<-releaseDownload
			})
			_, _ = w.Write(payload)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	target := filepath.Join(dir, "graft-agent")
	_ = os.WriteFile(target, []byte("v1.5.0"), 0o755)

	var allowRestart atomic.Bool
	sched := NewUpdateScheduler(UpdateSchedulerConfig{
		StateDir: stateDir, Executable: target, Version: "1.5.0", Commit: "abc1234",
		AutoUpdate:        AutoUpdateConfig{Mode: "off", Track: "stable", CheckIntervalHours: 6, MaintenanceWindow: "02:00-05:00"},
		ManifestURL:       srv.URL + "/manifest.json",
		PubKeys:           []ed25519.PublicKey{pub},
		AllowLoopbackHTTP: true,
		StartupJitterMin:  time.Hour,
		StartupJitterMax:  time.Hour,
		HintMinInterval:   30 * time.Minute,
		Now:               func() time.Time { return baseNow },
		SelfCheck:         func(context.Context, string, string) error { return nil },
		DiskFreeFn:        func(string) (uint64, error) { return 1 << 30, nil },
		RestartFn: func(string, []string) error {
			if !allowRestart.Load() {
				t.Fatal("must not bypass maintenance window")
			}
			return nil
		},
	})

	// 1. off -> notify clears "disabled" back to "idle".
	sched.SetConfig(AutoUpdateConfig{Mode: "notify", Track: "stable", CheckIntervalHours: 6, MaintenanceWindow: "02:00-05:00"})
	if st := sched.Status().State; st != "idle" {
		t.Fatalf("expected off -> notify to leave state idle, got %q", st)
	}

	// 2. notify -> apply respects maintenance_window (ignoreWindow=false).
	sched.SetConfig(AutoUpdateConfig{Mode: "apply", Track: "stable", CheckIntervalHours: 6, MaintenanceWindow: "02:00-05:00"})
	select {
	case trig := <-sched.triggerC:
		if trig.ignoreWindow {
			t.Fatal("hot-reload SetConfig must respect maintenance_window (ignoreWindow=false)")
		}
	default:
		t.Fatal("expected SetConfig notify->apply to enqueue check")
	}

	// 3. NotifyHint ignores older/equal versions, throttles repeats, and respects maintenance_window.
	sched.NotifyHint("1.5.0", "1.4.0")
	select {
	case <-sched.triggerC:
		t.Fatal("must not trigger on equal/older hint")
	default:
	}
	sched.NotifyHint("1.6.0", "")
	select {
	case trig := <-sched.triggerC:
		if trig.ignoreWindow {
			t.Fatal("NotifyHint must respect maintenance_window (ignoreWindow=false)")
		}
	default:
		t.Fatal("expected NotifyHint to enqueue check for newer version")
	}
	sched.NotifyHint("1.7.0", "")
	select {
	case <-sched.triggerC:
		t.Fatal("expected NotifyHint throttled within HintMinInterval")
	default:
	}

	// 4. Reload-merge preserves FailedVersions written while runOnce download is in flight.
	allowRestart.Store(true)
	done := make(chan error, 1)
	go func() {
		_, err := sched.CheckAndApplyNow(context.Background(), true)
		done <- err
	}()
	<-enteredDownload
	curSt, _ := LoadUpdateState(stateDir)
	curSt.RecordFailedVersion("9.9.9")
	if err := SaveUpdateState(stateDir, curSt); err != nil {
		t.Fatal(err)
	}
	close(releaseDownload)
	if err := <-done; err != nil {
		t.Fatalf("CheckAndApplyNow failed: %v", err)
	}
	afterSt, err := LoadUpdateState(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if !afterSt.IsFailedVersion("9.9.9") {
		t.Fatalf("runOnce clobbered concurrent FailedVersions update: %+v", afterSt.FailedVersions)
	}

	// 5. WaitIdleAndDrain exits immediately with ok=false when AbortDrain runs concurrently.
	r, err := NewRunner(Config{ConsoleURL: srv.URL}, "gagt1_"+"test_token_123456", "1.5.0", stubExec{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.inFlight["call-1"] = func() {}
	r.mu.Unlock()
	drainDone := make(chan bool, 1)
	go func() {
		_, _, ok := r.WaitIdleAndDrain(context.Background(), time.Now().Add(5*time.Second))
		drainDone <- ok
	}()
	time.Sleep(30 * time.Millisecond)
	r.AbortDrain()
	select {
	case ok := <-drainDone:
		if ok {
			t.Fatal("expected WaitIdleAndDrain to return false after AbortDrain")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WaitIdleAndDrain hung after AbortDrain")
	}
	r.mu.Lock()
	delete(r.inFlight, "call-1")
	r.mu.Unlock()

	// 6. mergeConfigPatch blocks case-insensitive auto_update.manifest_url bypass.
	baseCfg := DefaultConfig()
	baseCfg.AutoUpdate = &AutoUpdateConfig{Mode: "apply", Track: "stable", ManifestURL: "https://graft.somlab.top/downloads/channels/stable/manifest.json"}
	if _, err := mergeConfigPatch(baseCfg, map[string]json.RawMessage{
		"Auto_Update": json.RawMessage(`{"Manifest_URL":"https://evil.example/m.json"}`),
	}); !errors.Is(err, errForbiddenConfigField) {
		t.Fatalf("expected mixed-case Auto_Update.Manifest_URL rejected, got %v", err)
	}
	if _, err := mergeConfigPatch(baseCfg, map[string]json.RawMessage{
		"Auto_Update": json.RawMessage(`null`),
	}); !errors.Is(err, errForbiddenConfigField) {
		t.Fatalf("expected mixed-case Auto_Update null rejected, got %v", err)
	}
}

func TestSupervisorDrainCrashFastExitVerifyAuthExemptionAndManifestPin(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "graft-agent")
	backup := target + ".old"
	_ = os.WriteFile(target, []byte("v1.6.0-new"), 0o755)
	_ = os.WriteFile(backup, []byte("v1.5.0-old"), 0o755)
	_ = SaveUpdateState(stateDir, UpdateState{
		Phase: "pending_verify", FromVersion: "1.5.0", ToVersion: "1.6.0",
		BackupPath: backup, VerifyDeadline: time.Now().UTC().Add(5 * time.Minute),
	})

	var restarted atomic.Bool
	sup := NewSupervisor(SupervisorConfig{
		Executable:         target,
		StateDir:           stateDir,
		Version:            "1.6.0",
		AutoUpdate:         &AutoUpdateConfig{Mode: "apply", Track: "stable", ManifestURL: "https://graft.somlab.top/downloads/channels/%s/manifest.json"},
		UpdatePubKeys:      []ed25519.PublicKey{pub},
		UpdateRestartFn:    func(string, []string) error { restarted.Store(true); return nil },
		UpdateDrainTimeout: 60 * time.Second,
	})

	// 1. AuthFatal / QuotaExceeded must NEVER trigger rollback or blacklist a healthy release.
	for _, code := range []int{ExitCodeAuthFatal, ExitCodeQuotaExceeded} {
		rb, err := sup.handleVerifyCrashOrDeadline(code)
		if err != nil || rb || restarted.Load() {
			t.Fatalf("expected no rollback for exit code %d, rb=%v restarted=%v err=%v", code, rb, restarted.Load(), err)
		}
	}
	st, _ := LoadUpdateState(stateDir)
	if st.Phase != "pending_verify" || st.CrashCount != 0 {
		t.Fatalf("expected pending_verify & CrashCount=0 unchanged after auth/quota exit, got %+v", st)
	}

	// 2. Two generic crashes keep pending_verify; 3rd rolls back and syncs updater status immediately.
	for i := 1; i <= 2; i++ {
		rb, err := sup.handleVerifyCrashOrDeadline(1)
		if err != nil || rb {
			t.Fatalf("crash %d should not roll back yet: rb=%v err=%v", i, rb, err)
		}
	}
	rb, err := sup.handleVerifyCrashOrDeadline(1)
	if err != nil || !rb || !restarted.Load() {
		t.Fatalf("expected rollback on 3rd crash, rb=%v restarted=%v err=%v", rb, restarted.Load(), err)
	}
	if raw, _ := os.ReadFile(target); string(raw) != "v1.5.0-old" {
		t.Fatalf("expected restored backup, got %q", string(raw))
	}
	if snap := sup.UpdateStatus(); snap == nil || snap.State != "rolled_back" {
		t.Fatalf("expected updater status synced to rolled_back, got %+v", snap)
	}

	// 3. Missing backup during rollback records incident and returns error without panicking.
	_ = SaveUpdateState(stateDir, UpdateState{
		Phase: "pending_verify", FromVersion: "1.5.0", ToVersion: "1.6.1",
		BackupPath: filepath.Join(dir, "missing.old"), CrashCount: maxVerifyCrashCount - 1,
		VerifyDeadline: time.Now().UTC().Add(5 * time.Minute),
	})
	if rb, err := sup.handleVerifyCrashOrDeadline(1); rb || err == nil {
		t.Fatalf("expected rollback error on missing backup, rb=%v err=%v", rb, err)
	}
	if snap := sup.UpdateStatus(); snap == nil || snap.State != "error" {
		t.Fatalf("expected updater status error after failed rollback, got %+v", snap)
	}

	// 4. Worker crashing mid-drain aborts drainActiveWorker immediately (<< 5s, not 65s).
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GRAFT_TEST_HELPER_CRASH_DRAIN", "1")
	crashSup := NewSupervisor(SupervisorConfig{
		Executable:         selfExe,
		WorkerSubcommand:   []string{"-test.run=^TestHelperWorkerCrashOnDrain$"},
		WorkerArgs:         nil,
		StateDir:           t.TempDir(),
		Version:            "1.5.0",
		DisableAutoUpdate:  true,
		UpdateDrainTimeout: 60 * time.Second,
		HangPingInterval:   500 * time.Millisecond,
		HangTimeout:        5 * time.Second,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_, _, _ = crashSup.runWorkerOnce(ctx)
	}()
	// Wait until worker attaches IPC.
	waitIPC := time.Now().Add(5 * time.Second)
	for time.Now().Before(waitIPC) {
		crashSup.mu.Lock()
		ready := crashSup.activeIPC != nil
		crashSup.mu.Unlock()
		if ready {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	start := time.Now()
	dErr := crashSup.drainActiveWorker(ctx, "1.6.0", 60*time.Second)
	elapsed := time.Since(start)
	if dErr == nil || !strings.Contains(dErr.Error(), "exited during update drain") {
		t.Fatalf("expected immediate drain exit error, got %v (elapsed=%s)", dErr, elapsed)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("drain waited too long after worker crash: %s", elapsed)
	}
	cancel()
	<-runDone

	// 5. Fast worker exiting 0 on drain_req must NOT race Supervisor.Run into exiting early.
	fastSup := NewSupervisor(SupervisorConfig{
		Executable:         selfExe,
		WorkerSubcommand:   []string{"-test.run=^TestHelperWorkerFastExitOnDrain$"},
		StateDir:           t.TempDir(),
		Version:            "1.5.0",
		DisableAutoUpdate:  true,
		UpdateDrainTimeout: 5 * time.Second,
		HangPingInterval:   500 * time.Millisecond,
		HangTimeout:        5 * time.Second,
	})
	t.Setenv("GRAFT_TEST_HELPER_FAST_DRAIN", "1")
	fastCtx, fastCancel := context.WithCancel(context.Background())
	supDone := make(chan error, 1)
	go func() {
		supDone <- fastSup.Run(fastCtx)
	}()
	waitFast := time.Now().Add(5 * time.Second)
	for time.Now().Before(waitFast) {
		fastSup.mu.Lock()
		ready := fastSup.activeIPC != nil
		fastSup.mu.Unlock()
		if ready {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if err := fastSup.drainActiveWorker(fastCtx, "1.6.0", 5*time.Second); err != nil {
		t.Fatalf("expected fast drain success, got %v", err)
	}
	select {
	case err := <-supDone:
		t.Fatalf("Supervisor.Run exited prematurely during swap wait: err=%v", err)
	case <-time.After(100 * time.Millisecond):
	}
	fastSup.mu.Lock()
	fastSup.updateHandedOf = true
	fastSup.mu.Unlock()
	fastSup.finishSwapWait()
	select {
	case err := <-supDone:
		if err != nil {
			t.Fatalf("expected clean handoff exit nil, got %v", err)
		}
	case <-time.After(2 * time.Second):
		fastCancel()
		t.Fatal("Supervisor.Run did not exit after handoff finished")
	}
	fastCancel()

	// 6. Supervisor update_config IPC preserves pinnedManifestURL.
	var sawManifest string
	pinSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawManifest = r.URL.Path
		http.Error(w, "stop", http.StatusNotFound)
	}))
	defer pinSrv.Close()
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("evil ManifestURL must never be contacted via update_config IPC")
		http.Error(w, "evil", http.StatusForbidden)
	}))
	defer evilSrv.Close()

	pinSup := NewSupervisor(SupervisorConfig{
		Executable:             selfExe,
		WorkerSubcommand:       []string{"-test.run=^TestHelperWorkerSendEvilUpdateConfig$"},
		StateDir:               t.TempDir(),
		Version:                "1.5.0",
		AutoUpdate:             &AutoUpdateConfig{Mode: "apply", Track: "stable", ManifestURL: pinSrv.URL + "/pinned-manifest.json"},
		UpdatePubKeys:          []ed25519.PublicKey{pub},
		AllowUpdateLoopback:    true,
		UpdateStartupJitterMin: time.Hour,
		UpdateStartupJitterMax: time.Hour,
		UpdateRestartFn:        func(string, []string) error { return nil },
	})
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	t.Setenv("GRAFT_TEST_HELPER_EVIL_MANIFEST", evilSrv.URL+"/evil.json")
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		_, _, _ = pinSup.runWorkerOnce(ctx2)
	}()
	// Wait briefly for worker IPC frame to be processed.
	time.Sleep(250 * time.Millisecond)
	_, _ = pinSup.updater.CheckAndApplyNow(ctx2, false)
	cancel2()
	<-workerDone
	if sawManifest != "/pinned-manifest.json" {
		t.Fatalf("expected pinned manifest contacted, got %q", sawManifest)
	}
}

func TestHelperWorkerCrashOnDrain(t *testing.T) {
	if os.Getenv("GRAFT_TEST_HELPER_CRASH_DRAIN") != "1" {
		return
	}
	ipc := NewIPCConn(os.Stdin, os.Stdout)
	_ = ipc.Send(WorkerFrame{Type: "hello", ProtocolVersion: IPCProtocolVersion, WorkerVersion: "1.5.0", PID: os.Getpid()})
	for {
		f, err := ipc.Recv()
		if err != nil {
			os.Exit(1)
		}
		if f.Type == "drain_req" {
			os.Exit(42)
		}
	}
}

func TestHelperWorkerFastExitOnDrain(t *testing.T) {
	if os.Getenv("GRAFT_TEST_HELPER_FAST_DRAIN") != "1" {
		return
	}
	ipc := NewIPCConn(os.Stdin, os.Stdout)
	_ = ipc.Send(WorkerFrame{Type: "hello", ProtocolVersion: IPCProtocolVersion, WorkerVersion: "1.5.0", PID: os.Getpid()})
	for {
		f, err := ipc.Recv()
		if err != nil {
			os.Exit(1)
		}
		if f.Type == "drain_req" {
			_ = ipc.Send(WorkerFrame{Type: "drain_ack", Seq: f.Seq, OK: true})
			os.Exit(0)
		}
	}
}

func TestHelperWorkerSendEvilUpdateConfig(t *testing.T) {
	evil := os.Getenv("GRAFT_TEST_HELPER_EVIL_MANIFEST")
	if evil == "" {
		return
	}
	ipc := NewIPCConn(os.Stdin, os.Stdout)
	_ = ipc.Send(WorkerFrame{
		Type: "update_config",
		UpdateConfig: &AutoUpdateConfig{
			Mode:        "apply",
			Track:       "stable",
			ManifestURL: evil,
		},
	})
	for {
		f, err := ipc.Recv()
		if err != nil || f.Type == "shutdown" {
			return
		}
	}
}
