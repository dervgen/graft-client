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
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/graft-client/protocol"
)

func TestCompareSemVerPrereleaseAndDevVersion(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.5.0-dev", "1.5.0", -1},
		{"1.5.0-rc.1", "1.5.0", -1},
		{"1.5.1-canary.1", "1.5.1-canary.2", -1},
		{"1.5.1-canary.2", "1.5.1-canary.10", -1},
		{"1.5.1-canary.10", "1.5.1", -1},
		{"1.5.0", "1.5.0-alpha", 1},
		{"v1.5.1+build.9", "1.5.1", 0},
	}
	for _, tc := range cases {
		if got := CompareSemVer(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareSemVer(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
	if !IsDevVersion("1.5.0-dev") || !IsDevVersion("dev") || !IsDevVersion("") || IsDevVersion("1.5.0") || IsDevVersion("1.5.1-canary.1") {
		t.Fatal("unexpected IsDevVersion classification")
	}
}

func TestAutoUpdateConfigDefaultsValidationAndLocks(t *testing.T) {
	cfg := DefaultConfig()
	eff := cfg.EffectiveAutoUpdate()
	if eff.Mode != "apply" || eff.Track != "stable" || eff.CheckIntervalHours != 6 {
		t.Fatalf("unexpected default auto_update: %+v", eff)
	}
	if err := ValidateConfig(cfg); err != nil {
		t.Fatalf("default config should be valid: %v", err)
	}
	bad := DefaultConfig()
	bad.AutoUpdate = &AutoUpdateConfig{ManifestURL: "http://example.com/manifest.json"}
	if err := ValidateConfig(bad); err == nil {
		t.Fatal("expected non-HTTPS manifest_url rejected")
	}
	badWin := DefaultConfig()
	badWin.AutoUpdate = &AutoUpdateConfig{MaintenanceWindow: "05:00-05:00"}
	if err := ValidateConfig(badWin); err == nil {
		t.Fatal("expected equal start/end window rejected")
	}
	t.Setenv("GRAFT_AUTO_UPDATE", "off")
	if got := ResolveAutoUpdateMode(cfg, "apply"); got != "off" {
		t.Fatalf("expected env override off, got %q", got)
	}
	if !InMaintenanceWindow("22:00-05:00", time.Date(2026, 12, 23, 23, 30, 0, 0, time.Local)) {
		t.Fatal("expected 23:30 inside overnight window 22:00-05:00")
	}
	if InMaintenanceWindow("22:00-05:00", time.Date(2026, 12, 23, 12, 0, 0, 0, time.Local)) {
		t.Fatal("expected 12:00 outside overnight window 22:00-05:00")
	}

	// Defense-in-depth remote config lock.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	base := DefaultConfig()
	base.Capabilities.AllowRemoteConfig = true
	base.AutoUpdate = &AutoUpdateConfig{Mode: "apply", Track: "stable"}
	_, ack := ApplyRemoteConfigSync(cfgPath, base, 0, protocol.ConfigSyncEvent{
		Revision: 1,
		Patch:    map[string]any{"Auto_Update": map[string]any{"mode": "off"}},
	}, false)
	if ack.Status != "rejected" {
		t.Fatalf("expected remote auto_update patch rejected, got %+v", ack)
	}

	// LocalAPI ui-api forbids mutating manifest_url.
	base.AutoUpdate.ManifestURL = "https://graft.somlab.top/downloads/channels/stable/manifest.json"
	if _, err := mergeConfigPatch(base, map[string]json.RawMessage{
		"auto_update": json.RawMessage(`{"manifest_url":"https://evil.example/m.json"}`),
	}); !errors.Is(err, errForbiddenConfigField) {
		t.Fatalf("expected errForbiddenConfigField for manifest_url via ui-api, got %v", err)
	}
	if _, err := mergeConfigPatch(base, map[string]json.RawMessage{
		"auto_update": json.RawMessage(`null`),
	}); !errors.Is(err, errForbiddenConfigField) {
		t.Fatalf("expected errForbiddenConfigField clearing manifest_url via ui-api, got %v", err)
	}
}

func TestManifestV2PolicyAndRunSelfUpdateGuards(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)
	payload := []byte("graft-agent-v1.6.0-binary")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	var manifestRaw, sigRaw []byte
	var etag atomic.Value
	etag.Store(`"etag-v1"`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			cur := etag.Load().(string)
			if r.Header.Get("If-None-Match") == cur {
				w.Header().Set("ETag", cur)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", cur)
			_, _ = w.Write(manifestRaw)
		case "/manifest.json.sig":
			_, _ = w.Write(sigRaw)
		case "/bin":
			_, _ = w.Write(payload)
		case "/redir":
			http.Redirect(w, r, "http://example.com/downgrade", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sign := func(m UpdateManifest) {
		t.Helper()
		m.Artifacts = []UpdateArtifact{{
			OS: runtime.GOOS, Arch: runtime.GOARCH, URL: srv.URL + "/bin", SHA256: wantSHA, Size: int64(len(payload)),
		}}
		var sErr error
		manifestRaw, sigRaw, sErr = BuildAndSignManifest(m, priv, now)
		if sErr != nil {
			t.Fatalf("BuildAndSignManifest: %v", sErr)
		}
	}

	// Unattended requires ExpiresAt.
	sign(UpdateManifest{Track: "stable", Version: "1.6.0", ReleasedAt: now})
	if _, vErr := VerifyManifestWithPolicy(manifestRaw, sigRaw, []ed25519.PublicKey{pub}, "stable", now, ManifestVerifyPolicy{Unattended: true}); vErr == nil {
		t.Fatal("expected unattended verification to reject missing expires_at")
	}

	// Anti-rollback seq watermark.
	pct100 := 100
	sign(UpdateManifest{SchemaVersion: 2, Seq: 5, Track: "stable", Version: "1.6.0", ReleasedAt: now, ExpiresAt: now.Add(7 * 24 * time.Hour), RolloutPercent: &pct100})
	if _, vErr := VerifyManifestWithPolicy(manifestRaw, sigRaw, []ed25519.PublicKey{pub}, "stable", now, ManifestVerifyPolicy{Unattended: true, MinSeq: 6}); vErr == nil {
		t.Fatal("expected seq regression rejected")
	}

	// 304 Not Modified via ETag.
	notMod, err := RunSelfUpdate(context.Background(), UpdateOptions{
		Track: "stable", CurrentVersion: "1.5.0", ManifestURL: srv.URL + "/manifest.json",
		TrustedPubKeys: []ed25519.PublicKey{pub}, AllowLoopbackHTTP: true, IfNoneMatch: `"etag-v1"`,
		Now: func() time.Time { return now },
	})
	if err != nil || !notMod.NotModified {
		t.Fatalf("expected 304 NotModified, got %+v err=%v", notMod, err)
	}

	// rollout_percent=0 pauses rollout.
	pct0 := 0
	sign(UpdateManifest{SchemaVersion: 2, Seq: 6, Track: "stable", Version: "1.6.0", ReleasedAt: now, ExpiresAt: now.Add(7 * 24 * time.Hour), RolloutPercent: &pct0})
	pausedRes, err := RunSelfUpdate(context.Background(), UpdateOptions{
		Track: "stable", CurrentVersion: "1.5.0", ManifestURL: srv.URL + "/manifest.json",
		TrustedPubKeys: []ed25519.PublicKey{pub}, AllowLoopbackHTTP: true, Unattended: true,
		Now: func() time.Time { return now },
	})
	if err != nil || pausedRes.Status != "deferred_rollout" || pausedRes.Applied {
		t.Fatalf("expected deferred_rollout for pct=0, got %+v err=%v", pausedRes, err)
	}

	// FailedVersions skipped.
	sign(UpdateManifest{SchemaVersion: 2, Seq: 7, Track: "stable", Version: "1.6.0", ReleasedAt: now, ExpiresAt: now.Add(7 * 24 * time.Hour), RolloutPercent: &pct100})
	skipRes, err := RunSelfUpdate(context.Background(), UpdateOptions{
		Track: "stable", CurrentVersion: "1.5.0", ManifestURL: srv.URL + "/manifest.json",
		TrustedPubKeys: []ed25519.PublicKey{pub}, AllowLoopbackHTTP: true, Unattended: true,
		FailedVersions: []string{"1.6.0"}, Now: func() time.Time { return now },
	})
	if err != nil || skipRes.Status != "skipped_failed_version" {
		t.Fatalf("expected skipped_failed_version, got %+v err=%v", skipRes, err)
	}

	// Disk space guard defers cleanly.
	dir := t.TempDir()
	target := filepath.Join(dir, "graft-agent")
	_ = os.WriteFile(target, []byte("v1.5.0"), 0o755)
	diskRes, err := RunSelfUpdate(context.Background(), UpdateOptions{
		Track: "stable", CurrentVersion: "1.5.0", ManifestURL: srv.URL + "/manifest.json",
		TrustedPubKeys: []ed25519.PublicKey{pub}, AllowLoopbackHTTP: true, Unattended: true, TargetPath: target,
		DiskFreeFn: func(string) (uint64, error) { return 1024, nil },
		Now:        func() time.Time { return now },
	})
	if err != nil || diskRes.Status != "deferred_disk_low" {
		t.Fatalf("expected deferred_disk_low, got %+v err=%v", diskRes, err)
	}

	// Redirect downgrade blocked by update HTTP client.
	cli := newUpdateHTTPClient(true, 5*time.Second)
	if _, _, _, rErr := fetchBounded(context.Background(), cli, srv.URL+"/redir", 1024, ""); rErr == nil || !strings.Contains(rErr.Error(), "https://") {
		t.Fatalf("expected https downgrade redirect blocked, got %v", rErr)
	}
}

func TestUpdateSchedulerStageDrainRestartAndRollback(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	payload := []byte("new-binary-v1.6.0")
	sum := sha256.Sum256(payload)
	pct := 100
	m := UpdateManifest{
		SchemaVersion:  2,
		Seq:            10,
		Track:          "stable",
		Version:        "1.6.0",
		ReleasedAt:     now,
		ExpiresAt:      now.Add(7 * 24 * time.Hour),
		RolloutPercent: &pct,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			m.Artifacts = []UpdateArtifact{{
				OS: runtime.GOOS, Arch: runtime.GOARCH, URL: "http://" + r.Host + "/bin",
				SHA256: hex.EncodeToString(sum[:]), Size: int64(len(payload)),
			}}
			raw, _, _ := BuildAndSignManifest(m, priv, now)
			_, _ = w.Write(raw)
		case "/manifest.json.sig":
			m.Artifacts = []UpdateArtifact{{
				OS: runtime.GOOS, Arch: runtime.GOARCH, URL: "http://" + r.Host + "/bin",
				SHA256: hex.EncodeToString(sum[:]), Size: int64(len(payload)),
			}}
			_, sig, _ := BuildAndSignManifest(m, priv, now)
			_, _ = w.Write(sig)
		case "/bin":
			_, _ = w.Write(payload)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	target := filepath.Join(dir, "graft-agent")
	if err := os.WriteFile(target, []byte("old-binary-v1.5.0"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Busy drain keeps original binary intact.
	schedBusy := NewUpdateScheduler(UpdateSchedulerConfig{
		StateDir: stateDir, Executable: target, Version: "1.5.0", Commit: "abc1234",
		AutoUpdate:  AutoUpdateConfig{Mode: "apply", Track: "stable", CheckIntervalHours: 6},
		ManifestURL: srv.URL + "/manifest.json", PubKeys: []ed25519.PublicKey{pub},
		AllowLoopbackHTTP: true,
		SelfCheck:         func(context.Context, string, string) error { return nil },
		DrainFn:           func(context.Context, string, time.Duration) error { return ErrUpdateBusy },
		RestartFn:         func(string, []string) error { t.Fatal("must not restart when busy"); return nil },
	})
	if _, err := schedBusy.CheckAndApplyNow(context.Background(), true); !errors.Is(err, ErrUpdateBusy) {
		t.Fatalf("expected ErrUpdateBusy, got %v", err)
	}
	if raw, _ := os.ReadFile(target); string(raw) != "old-binary-v1.5.0" {
		t.Fatalf("expected binary untouched on busy drain, got %q", string(raw))
	}

	// 2. Restart failure rolls back immediately and blacklists 1.6.0.
	schedFail := NewUpdateScheduler(UpdateSchedulerConfig{
		StateDir: stateDir, Executable: target, Version: "1.5.0", Commit: "abc1234",
		AutoUpdate:  AutoUpdateConfig{Mode: "apply", Track: "stable", CheckIntervalHours: 6},
		ManifestURL: srv.URL + "/manifest.json", PubKeys: []ed25519.PublicKey{pub},
		AllowLoopbackHTTP: true,
		SelfCheck:         func(context.Context, string, string) error { return nil },
		DrainFn:           func(context.Context, string, time.Duration) error { return nil },
		RestartFn:         func(string, []string) error { return errors.New("exec boom") },
	})
	if _, err := schedFail.CheckAndApplyNow(context.Background(), true); err == nil {
		t.Fatal("expected restart error propagated")
	}
	if raw, _ := os.ReadFile(target); string(raw) != "old-binary-v1.5.0" {
		t.Fatalf("expected binary rolled back to v1.5.0, got %q", string(raw))
	}
	st, _ := LoadUpdateState(stateDir)
	if st.Phase != "rolled_back" || !st.IsFailedVersion("1.6.0") {
		t.Fatalf("expected rolled_back state with 1.6.0 blacklisted, got %+v", st)
	}

	// 3. Supervisor pending_verify crash-loop rollback.
	stateDir2 := filepath.Join(dir, "state2")
	target2 := filepath.Join(dir, "graft-agent-2")
	backup2 := target2 + ".old"
	_ = os.WriteFile(target2, []byte("poisoned-v1.6.1"), 0o755)
	_ = os.WriteFile(backup2, []byte("good-v1.5.0"), 0o755)
	_ = SaveUpdateState(stateDir2, UpdateState{
		Phase: "pending_verify", FromVersion: "1.5.0", ToVersion: "1.6.1", BackupPath: backup2,
		VerifyDeadline: time.Now().UTC().Add(5 * time.Minute),
	})
	if !ShouldPreserveOldBinary(stateDir2) {
		t.Fatal("expected ShouldPreserveOldBinary=true while pending_verify")
	}
	CleanupOldBinaryIfSafe(target2, stateDir2)
	if _, err := os.Stat(backup2); err != nil {
		t.Fatalf("CleanupOldBinaryIfSafe deleted backup during pending_verify: %v", err)
	}
	var restarted bool
	sup := NewSupervisor(SupervisorConfig{
		Executable: target2, StateDir: stateDir2, Version: "1.6.1", DisableAutoUpdate: true,
		UpdateRestartFn: func(string, []string) error { restarted = true; return nil },
	})
	rb, err := sup.handleVerifyCrashOrDeadline(ExitCodeConfigInvalid)
	if err != nil || !rb || !restarted {
		t.Fatalf("expected supervisor rollback+restart on ExitCodeConfigInvalid, rb=%v restarted=%v err=%v", rb, restarted, err)
	}
	if raw, _ := os.ReadFile(target2); string(raw) != "good-v1.5.0" {
		t.Fatalf("expected restored good-v1.5.0, got %q", string(raw))
	}
}

func TestUpdateReviewFixesETagWindowMinFromProxyAndHealth(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	baseNow := time.Date(2026, 12, 23, 12, 0, 0, 0, time.Local)
	payload := []byte("v2-binary-payload")
	sum := sha256.Sum256(payload)
	pct := 100

	// 1. ExpiresAt <= ReleasedAt rejected by BuildAndSignManifest and VerifyManifestWithPolicy.
	if _, _, bErr := BuildAndSignManifest(UpdateManifest{
		SchemaVersion: 2, Seq: 1, Track: "stable", Version: "1.6.0",
		ReleasedAt: baseNow.UTC(), ExpiresAt: baseNow.UTC(),
		Artifacts: []UpdateArtifact{{OS: runtime.GOOS, Arch: runtime.GOARCH, URL: "https://example.com/bin", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(payload))}},
	}, priv, baseNow.UTC()); bErr == nil {
		t.Fatal("expected ExpiresAt <= ReleasedAt rejected")
	}

	// 2. Maintenance window defers normal updates but allows urgency=security.
	var curManifest UpdateManifest
	etagVal := `"same-etag-1"`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			if r.Header.Get("If-None-Match") == etagVal {
				w.Header().Set("ETag", etagVal)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", etagVal)
			curManifest.Artifacts = []UpdateArtifact{{
				OS: runtime.GOOS, Arch: runtime.GOARCH, URL: "http://" + r.Host + "/bin",
				SHA256: hex.EncodeToString(sum[:]), Size: int64(len(payload)),
			}}
			raw, _, _ := BuildAndSignManifest(curManifest, priv, baseNow.UTC())
			_, _ = w.Write(raw)
		case "/manifest.json.sig":
			curManifest.Artifacts = []UpdateArtifact{{
				OS: runtime.GOOS, Arch: runtime.GOARCH, URL: "http://" + r.Host + "/bin",
				SHA256: hex.EncodeToString(sum[:]), Size: int64(len(payload)),
			}}
			_, sig, _ := BuildAndSignManifest(curManifest, priv, baseNow.UTC())
			_, _ = w.Write(sig)
		case "/bin":
			_, _ = w.Write(payload)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	target := filepath.Join(dir, "graft-agent")
	_ = os.WriteFile(target, []byte("v1.5.0"), 0o755)
	curManifest = UpdateManifest{
		SchemaVersion: 2, Seq: 1, Track: "stable", Version: "1.6.0",
		ReleasedAt: baseNow.UTC(), ExpiresAt: baseNow.UTC().Add(7 * 24 * time.Hour),
		RolloutPercent: &pct, Urgency: "normal",
	}

	curTime := baseNow // 12:00 local, outside 02:00-05:00
	var restarted bool
	sched := NewUpdateScheduler(UpdateSchedulerConfig{
		StateDir: stateDir, Executable: target, Version: "1.5.0", Commit: "abc1234",
		AutoUpdate:        AutoUpdateConfig{Mode: "apply", Track: "stable", CheckIntervalHours: 6, MaintenanceWindow: "02:00-05:00"},
		ManifestURL:       srv.URL + "/manifest.json",
		PubKeys:           []ed25519.PublicKey{pub},
		AllowLoopbackHTTP: true,
		Now:               func() time.Time { return curTime },
		SelfCheck:         func(context.Context, string, string) error { return nil },
		RestartFn:         func(string, []string) error { restarted = true; return nil },
	})
	res1, err := sched.runOnce(context.Background(), true, false)
	if err != nil || res1.Status != "deferred_window" || restarted {
		t.Fatalf("expected deferred_window outside maintenance window, got %+v err=%v", res1, err)
	}
	// Advance clock into maintenance window (02:30 next day): ETag MUST NOT stall with 304!
	curTime = time.Date(2026, 12, 24, 2, 30, 0, 0, time.Local)
	res2, err := sched.runOnce(context.Background(), true, false)
	if err != nil || !res2.Applied || !restarted {
		t.Fatalf("expected update applied once inside maintenance window (no 304 stall), got %+v err=%v restarted=%v", res2, err, restarted)
	}

	// 3. MinFromVersion blocks direct jump from older version.
	curManifest = UpdateManifest{
		SchemaVersion: 2, Seq: 2, Track: "stable", Version: "2.0.0", MinFromVersion: "1.8.0",
		ReleasedAt: baseNow.UTC(), ExpiresAt: baseNow.UTC().Add(7 * 24 * time.Hour),
		RolloutPercent: &pct,
	}
	_, mErr := RunSelfUpdate(context.Background(), UpdateOptions{
		Track: "stable", CurrentVersion: "1.5.0", ManifestURL: srv.URL + "/manifest.json",
		TrustedPubKeys: []ed25519.PublicKey{pub}, AllowLoopbackHTTP: true, Unattended: true,
		Now: func() time.Time { return baseNow.UTC() },
	})
	if mErr == nil || !strings.Contains(mErr.Error(), "bridge version") {
		t.Fatalf("expected min_from_version rejection, got %v", mErr)
	}

	// 4. urgency=security bypasses maintenance window.
	curManifest = UpdateManifest{
		SchemaVersion: 2, Seq: 3, Track: "stable", Version: "1.6.1",
		ReleasedAt: baseNow.UTC(), ExpiresAt: baseNow.UTC().Add(7 * 24 * time.Hour),
		RolloutPercent: &pct, Urgency: "security",
	}
	secRes, sErr := RunSelfUpdate(context.Background(), UpdateOptions{
		Track: "stable", CurrentVersion: "1.5.0", ManifestURL: srv.URL + "/manifest.json",
		TrustedPubKeys: []ed25519.PublicKey{pub}, AllowLoopbackHTTP: true, Unattended: true,
		MaintenanceWindow: "02:00-05:00", StageOnly: true, TargetPath: target,
		SelfCheck: func(context.Context, string, string) error { return nil },
		Now:       func() time.Time { return baseNow }, // 12:00 outside window
	})
	if sErr != nil || !secRes.Staged {
		t.Fatalf("expected security update to bypass maintenance window, got %+v err=%v", secRes, sErr)
	}
	_ = os.Remove(secRes.StagedPath)

	// 5. configuredProxyAddrs parses explicit proxy host:port safely.
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:7890")
	proxies := configuredProxyAddrs()
	if !proxies["127.0.0.1:7890"] {
		t.Fatalf("expected proxy allowlist to contain 127.0.0.1:7890, got %v", proxies)
	}

	// 6. DaemonController.SetUpdateStatus toggles HealthAutoUpdateFailed on Runner.
	r, err := NewRunner(Config{ConsoleURL: srv.URL}, "gagt1_"+"test_token_123456", "1.5.0", stubExec{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dc := NewDaemonController(filepath.Join(dir, "agent.json"), DefaultConfig(), r, nil)
	dc.SetUpdateStatus(UpdateStatusSnapshot{Mode: "apply", Track: "stable", State: "rolled_back"})
	found := false
	for _, code := range r.HealthWarnings() {
		if code == protocol.HealthAutoUpdateFailed {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected %s warning after rolled_back status, got %v", protocol.HealthAutoUpdateFailed, r.HealthWarnings())
	}
	dc.SetUpdateStatus(UpdateStatusSnapshot{Mode: "apply", Track: "stable", State: "verified"})
	for _, code := range r.HealthWarnings() {
		if code == protocol.HealthAutoUpdateFailed {
			t.Fatalf("expected %s cleared after verified status, got %v", protocol.HealthAutoUpdateFailed, r.HealthWarnings())
		}
	}
}
