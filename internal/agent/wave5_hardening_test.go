package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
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

	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/workspace"
)

func TestWave5P01TrustActionSchemaPinAndCrossWorkspaceMonotonicMerge(t *testing.T) {
	dataDir := t.TempDir()
	ws1 := t.TempDir()
	ws2 := t.TempDir()
	for _, ws := range []string{ws1, ws2} {
		sp := filepath.Join(ws, "scripts", "deploy.sh")
		if err := os.MkdirAll(filepath.Dir(sp), 0o755); err != nil {
			t.Fatalf("mkdir scripts: %v", err)
		}
		if err := os.WriteFile(sp, []byte("#!/bin/sh\necho deploy\n"), 0o700); err != nil {
			t.Fatalf("write script: %v", err)
		}
	}

	store, err := NewActionTrustStore(dataDir)
	if err != nil {
		t.Fatalf("NewActionTrustStore: %v", err)
	}

	// Reject tier downgrade in ArgsSchema tier_overrides.
	if _, err := store.TrustAction(TrustActionInput{
		WorkspaceRoot: ws1,
		RepoKey:       "github.com/example/a",
		ActionID:      "deploy",
		ScriptRelPath: "scripts/deploy.sh",
		Interpreter:   "sh",
		RiskTier:      "B",
		ArgsSchema: map[string]tools.RepoPlaybookArgSchema{
			"env": {
				Type:          "enum",
				Values:        []string{"dev"},
				TierOverrides: map[string]string{"dev": "A"},
			},
		},
	}); err == nil {
		t.Fatal("P0-1 expected TrustAction to reject tier downgrade in args_schema")
	}

	// Pin ws1 with looser settings (Tier A, non-destructive, DefaultDryRun=false, env.staging=B).
	pin1, err := store.TrustAction(TrustActionInput{
		WorkspaceRoot: ws1,
		RepoKey:       "github.com/example/a",
		ActionID:      "deploy",
		ScriptRelPath: "scripts/deploy.sh",
		Interpreter:   "sh",
		RiskTier:      "A",
		DefaultDryRun: false,
		Destructive:   false,
		ArgsSchema: map[string]tools.RepoPlaybookArgSchema{
			"env": {
				Type:          "enum",
				Values:        []string{"staging", "prod"},
				TierOverrides: map[string]string{"staging": "B"},
			},
		},
	})
	if err != nil {
		t.Fatalf("TrustAction ws1: %v", err)
	}
	if len(pin1.ArgsSchemaSHA256) != 64 || pin1.ParamTierOverrides["env"]["staging"] != "B" {
		t.Fatalf("P0-1 expected pinned ArgsSchemaSHA256 and ParamTierOverrides, got %+v", pin1)
	}

	// Pin ws2 with stricter settings (Tier C, Destructive=true, DefaultDryRun=true, env.staging=C, env.prod=C).
	if _, err := store.TrustAction(TrustActionInput{
		WorkspaceRoot: ws2,
		RepoKey:       "github.com/example/b",
		ActionID:      "deploy",
		ScriptRelPath: "scripts/deploy.sh",
		Interpreter:   "sh",
		RiskTier:      "C",
		DefaultDryRun: true,
		Destructive:   true,
		ArgsSchema: map[string]tools.RepoPlaybookArgSchema{
			"env": {
				Type:          "enum",
				Values:        []string{"staging", "prod"},
				TierOverrides: map[string]string{"staging": "C", "prod": "C"},
			},
		},
	}); err != nil {
		t.Fatalf("TrustAction ws2: %v", err)
	}

	bridge := &ActionBridge{DataDir: dataDir, TrustStore: store}
	descs := bridge.SanitizedDescriptors()
	if len(descs) != 1 {
		t.Fatalf("P0-1 expected 1 merged descriptor for repo:deploy, got %+v", descs)
	}
	d := descs[0]
	if d.ActionID != "repo:deploy" || d.BaseTier != "C" || !d.Destructive || !d.DefaultDryRun {
		t.Fatalf("P0-1 expected monotonic merge (BaseTier=C, Destructive=true, DefaultDryRun=true), got %+v", d)
	}
	if d.ParamTierOverrides["env"]["staging"] != "C" || d.ParamTierOverrides["env"]["prod"] != "C" {
		t.Fatalf("P0-1 expected monotonic union of ParamTierOverrides, got %+v", d.ParamTierOverrides)
	}
}

func TestWave5P02ActionTrustStoreLiveReloadOnDiskChange(t *testing.T) {
	dataDir := t.TempDir()
	wsDir := t.TempDir()
	sp := filepath.Join(wsDir, "scripts", "live.sh")
	if err := os.MkdirAll(filepath.Dir(sp), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(sp, []byte("#!/bin/sh\necho live\n"), 0o700); err != nil {
		t.Fatalf("write script: %v", err)
	}

	// Simulate long-running daemon store started BEFORE CLI trust command.
	daemonStore, err := NewActionTrustStore(dataDir)
	if err != nil {
		t.Fatalf("NewActionTrustStore daemon: %v", err)
	}
	if _, ok := daemonStore.GetPin(wsDir, "github.com/example/live", "live-act"); ok {
		t.Fatal("expected no pin initially")
	}

	// Simulate out-of-process CLI `graft-agent action trust`.
	cliStore, err := NewActionTrustStore(dataDir)
	if err != nil {
		t.Fatalf("NewActionTrustStore cli: %v", err)
	}
	if _, err := cliStore.TrustAction(TrustActionInput{
		WorkspaceRoot: wsDir,
		RepoKey:       "github.com/example/live",
		ActionID:      "live-act",
		ScriptRelPath: "scripts/live.sh",
		Interpreter:   "sh",
		RiskTier:      "B",
	}); err != nil {
		t.Fatalf("cli TrustAction: %v", err)
	}

	// Daemon store must pick up new pin immediately without restart.
	if pin, ok := daemonStore.GetPin(wsDir, "github.com/example/live", "live-act"); !ok || pin.ActionID != "live-act" {
		t.Fatalf("P0-2 daemonStore.GetPin did not live-reload after CLI trust: ok=%v pin=%+v", ok, pin)
	}
	if pins := daemonStore.ListPins(); len(pins) != 1 {
		t.Fatalf("P0-2 daemonStore.ListPins expected 1 pin, got %d", len(pins))
	}

	// Simulate out-of-process CLI `graft-agent action revoke`.
	if removed, err := cliStore.RevokeAction(wsDir, "github.com/example/live", "live-act"); err != nil || !removed {
		t.Fatalf("cli RevokeAction: removed=%v err=%v", removed, err)
	}
	if _, ok := daemonStore.GetPin(wsDir, "github.com/example/live", "live-act"); ok {
		t.Fatal("P0-2 daemonStore.GetPin still saw revoked pin after CLI revoke")
	}

	// Re-trust then delete trusted-actions.json completely -> daemonStore clears immediately.
	if _, err := cliStore.TrustAction(TrustActionInput{
		WorkspaceRoot: wsDir,
		RepoKey:       "github.com/example/live",
		ActionID:      "live-act",
		ScriptRelPath: "scripts/live.sh",
		Interpreter:   "sh",
		RiskTier:      "B",
	}); err != nil {
		t.Fatalf("cli re-trust: %v", err)
	}
	if _, ok := daemonStore.GetPin(wsDir, "github.com/example/live", "live-act"); !ok {
		t.Fatal("P0-2 expected re-trusted pin visible")
	}
	if err := os.Remove(filepath.Join(dataDir, trustedActionsFileName)); err != nil {
		t.Fatalf("remove trusted-actions.json: %v", err)
	}
	if pins := daemonStore.ListPins(); len(pins) != 0 {
		t.Fatalf("P0-2 expected 0 pins after file removal, got %d", len(pins))
	}
}

func TestWave5P03RuntimeCloseWaitsForReaperBeforeClosingStore(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "logs", "agent.db")
	store, err := remoterun.OpenSQLiteCloudLeaseStore(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLiteCloudLeaseStore: %v", err)
	}
	now := time.Now().UTC()
	if err := store.UpsertCloudLease(context.Background(), remoterun.CloudLease{
		LeaseID:       "gcp_shutdown_wait",
		Provider:      remoterun.CloudProviderGCP,
		ResourceRef:   "us-central1-a/graft-shut",
		CreatedAt:     now,
		LastUsedAt:    now,
		TTLExpiresAt:  now.Add(time.Hour),
		IdleExpiresAt: now.Add(time.Hour),
		Status:        remoterun.CloudLeaseStatusActive,
	}); err != nil {
		t.Fatalf("UpsertCloudLease: %v", err)
	}

	var reapedCount atomic.Int32
	reaper := remoterun.NewCloudLeaseReaper(remoterun.CloudLeaseReaperConfig{
		Ledger:         store,
		ReapOnShutdown: true,
		SweepInterval:  time.Hour,
		Providers: map[string]remoterun.CloudReapProvider{
			remoterun.CloudProviderGCP: remoterun.CloudReapFunc(func(_ context.Context, _ remoterun.CloudLease) error {
				time.Sleep(120 * time.Millisecond)
				reapedCount.Add(1)
				return nil
			}),
		},
	})

	rCtx, rCancel := context.WithCancel(context.Background())
	reaperDone := make(chan struct{})
	go func() {
		defer close(reaperDone)
		reaper.Run(rCtx)
	}()

	rt := &Runtime{
		CloudReaper:     reaper,
		cloudLeaseStore: store,
		reaperCancel:    rCancel,
		reaperDone:      reaperDone,
	}
	// Close must wait for reaperDone BEFORE closing cloudLeaseStore.
	rt.Close()

	if reapedCount.Load() != 1 {
		t.Fatalf("P0-3 expected shutdown reap to complete before store close, got count=%d", reapedCount.Load())
	}

	// Re-open DB from disk and verify lease was persisted as released (store was not closed prematurely).
	verifyStore, err := remoterun.OpenSQLiteCloudLeaseStore(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = verifyStore.Close() }()
	got, ok, err := verifyStore.GetCloudLease(context.Background(), "gcp_shutdown_wait")
	if err != nil || !ok || got.Status != remoterun.CloudLeaseStatusReleased {
		t.Fatalf("P0-3 expected lease persisted as released on shutdown, got ok=%v status=%q err=%v", ok, got.Status, err)
	}
}

func TestWave5P11ServerCapsPausesAndResumesUpdateScheduler(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	stateDir := t.TempDir()
	sup := NewSupervisor(SupervisorConfig{
		StateDir:          stateDir,
		Executable:        filepath.Join(t.TempDir(), "graft-agent"),
		Version:           "1.12.0",
		UpdatePubKeys:     []ed25519.PublicKey{pub},
		UpdateManifestURL: "https://updates.example.test/%s/manifest.json",
		AutoUpdate: &AutoUpdateConfig{
			Mode:  "apply",
			Track: "canary",
		},
	})
	if sup.updater == nil {
		t.Fatal("expected supervisor updater to be initialized")
	}
	if sup.updater.Status().Mode != "apply" {
		t.Fatalf("initial updater mode = %q, want apply", sup.updater.Status().Mode)
	}

	// Global update_paused=true disables UpdateScheduler.
	sup.ApplyServerCaps(map[string]any{"update_paused": true, "update_paused_version": "v1.13.0"})
	if !sup.IsServerUpdatePaused() || sup.updater.Status().Mode != "off" {
		t.Fatalf("P1-1 expected updater paused (mode=off), got paused=%v status=%+v", sup.IsServerUpdatePaused(), sup.updater.Status())
	}

	// Clearing update_paused resumes UpdateScheduler.
	sup.ApplyServerCaps(map[string]any{"update_paused": false})
	if sup.IsServerUpdatePaused() || sup.updater.Status().Mode != "apply" {
		t.Fatalf("P1-1 expected updater resumed (mode=apply), got paused=%v status=%+v", sup.IsServerUpdatePaused(), sup.updater.Status())
	}

	// Track-scoped pause matching local track ("canary") pauses UpdateScheduler.
	sup.ApplyServerCaps(map[string]any{"update_paused_tracks": []any{"canary"}})
	if !sup.IsServerUpdatePaused() || sup.updater.Status().Mode != "off" {
		t.Fatalf("P1-1 expected canary track pause, got paused=%v status=%+v", sup.IsServerUpdatePaused(), sup.updater.Status())
	}

	// Track-scoped pause for a different track ("stable") resumes "canary".
	sup.ApplyServerCaps(map[string]any{"update_paused_tracks": []any{"stable"}})
	if sup.IsServerUpdatePaused() || sup.updater.Status().Mode != "apply" {
		t.Fatalf("P1-1 expected canary resumed when only stable is paused, got paused=%v status=%+v", sup.IsServerUpdatePaused(), sup.updater.Status())
	}

	// End-to-end Runner -> DaemonController.HandleServerCaps -> Supervisor.ApplyServerCaps.
	var (
		mu       sync.Mutex
		sendStop bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		paused := sendStop
		mu.Unlock()
		resp := protocol.AgentHeartbeatResponse{OK: true, ServerTime: time.Now().UTC()}
		if paused {
			resp.ServerCaps = map[string]any{"update_paused": true}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.ConsoleURL = srv.URL
	cfg.DataDir = t.TempDir()
	runner, err := NewRunner(cfg, "gagt1_"+"testtoken1234567890", "1.12.0", killingStubExec{}, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	dc := NewDaemonController("", cfg, runner, nil)
	dc.SetServerCapsForwarder(sup.ApplyServerCaps)
	runner.SetServerCapsHandler(dc.HandleServerCaps)

	mu.Lock()
	sendStop = true
	mu.Unlock()
	runner.sendHeartbeat(context.Background())
	if !sup.IsServerUpdatePaused() || sup.updater.Status().Mode != "off" {
		t.Fatal("P1-1 expected heartbeat server_caps update_paused=true to pause Supervisor updater")
	}

	// Subsequent heartbeat omitting ServerCaps must resume updater cleanly.
	mu.Lock()
	sendStop = false
	mu.Unlock()
	runner.sendHeartbeat(context.Background())
	if sup.IsServerUpdatePaused() || sup.updater.Status().Mode != "apply" {
		t.Fatal("P1-1 expected cleared heartbeat server_caps to resume Supervisor updater")
	}
}

func TestWave5P14P17TrustActionShimRejectAtomicCommitAndExtDirCheck(t *testing.T) {
	dataDir := t.TempDir()
	wsDir := t.TempDir()
	batPath := filepath.Join(wsDir, "scripts", "evil.bat")
	shPath := filepath.Join(wsDir, "scripts", "ok.sh")
	if err := os.MkdirAll(filepath.Dir(batPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(batPath, []byte("@echo hi\r\n"), 0o600); err != nil {
		t.Fatalf("write bat: %v", err)
	}
	if err := os.WriteFile(shPath, []byte("#!/bin/sh\necho ok\n"), 0o700); err != nil {
		t.Fatalf("write sh: %v", err)
	}

	store, err := NewActionTrustStore(dataDir)
	if err != nil {
		t.Fatalf("NewActionTrustStore: %v", err)
	}

	// P1-4: TrustAction rejects Windows shim when interpreter == "".
	if _, err := store.TrustAction(TrustActionInput{
		WorkspaceRoot: wsDir,
		ActionID:      "bad-bat",
		ScriptRelPath: "scripts/evil.bat",
		Interpreter:   "",
		RiskTier:      "B",
	}); err == nil {
		t.Fatal("P1-4 expected TrustAction to reject direct .bat shim without interpreter")
	}

	// P1-7: TrustAction does NOT commit s.pins in memory if persistPinsLocked fails.
	blockerDir := filepath.Join(t.TempDir(), trustedActionsFileName)
	if err := os.MkdirAll(blockerDir, 0o700); err != nil {
		t.Fatalf("mkdir blocker: %v", err)
	}
	badStore := &ActionTrustStore{path: blockerDir}
	if _, err := badStore.TrustAction(TrustActionInput{
		WorkspaceRoot: wsDir,
		ActionID:      "should-not-commit",
		ScriptRelPath: "scripts/ok.sh",
		Interpreter:   "sh",
		RiskTier:      "B",
	}); err == nil {
		t.Fatal("P1-7 expected persist failure when target path is a directory")
	}
	if len(badStore.pins) != 0 {
		t.Fatalf("P1-7 s.pins mutated despite persist failure: %+v", badStore.pins)
	}

	// P1-7: LoadHostExtensions validates extensions dir via os.Lstat (!ModeSymlink and 0700 on Unix).
	if runtime.GOOS != "windows" {
		permDataDir := t.TempDir()
		extDir := ExtensionsDir(permDataDir)
		if err := os.MkdirAll(extDir, 0o755); err != nil {
			t.Fatalf("mkdir extDir: %v", err)
		}
		if err := os.Chmod(extDir, 0o755); err != nil {
			t.Fatalf("chmod extDir: %v", err)
		}
		exts, errs := LoadHostExtensions(permDataDir)
		if len(exts) != 0 || len(errs) == 0 || !strings.Contains(errs[0].Error, "too permissive") {
			t.Fatalf("P1-7 expected permissive extensions dir rejected, got exts=%+v errs=%+v", exts, errs)
		}

		symDataDir := t.TempDir()
		targetDir := t.TempDir()
		if err := os.Symlink(targetDir, ExtensionsDir(symDataDir)); err == nil {
			exts, errs := LoadHostExtensions(symDataDir)
			if len(exts) != 0 || len(errs) == 0 || !strings.Contains(errs[0].Error, "non-symlink") {
				t.Fatalf("P1-7 expected symlink extensions dir rejected, got exts=%+v errs=%+v", exts, errs)
			}
		}
	}
}

func TestWave5P19BuildRuntimeWiresCloudReadiness(t *testing.T) {
	dataDir := t.TempDir()
	cfg := DefaultConfig()
	cfg.DataDir = dataDir
	cfg.ConsoleURL = "https://console.example.test"
	cfg.Plugins = map[string]PluginConfig{
		"gcp":    {Enabled: false, Transport: TransportStdio, Command: "graft-agent", Args: []string{"plugin-serve", "gcp"}},
		"gdrive": {Enabled: false, Transport: TransportStdio, Command: "graft-agent", Args: []string{"plugin-serve", "gdrive"}},
	}

	rt, err := BuildRuntime(context.Background(), RuntimeOptions{
		Config:  cfg,
		Token:   "gagt1_" + "testtoken1234567890",
		Version: "1.12.0",
	})
	if err != nil {
		t.Fatalf("BuildRuntime: %v", err)
	}
	defer rt.Close()

	now := time.Now().UTC()
	if err := rt.cloudLeaseStore.UpsertCloudLease(context.Background(), remoterun.CloudLease{
		LeaseID:       "gcp_cr_1",
		Provider:      remoterun.CloudProviderGCP,
		ResourceRef:   "us-central1-a/graft-cr-1",
		CreatedAt:     now,
		LastUsedAt:    now,
		TTLExpiresAt:  now.Add(time.Hour),
		IdleExpiresAt: now.Add(time.Hour),
		Status:        remoterun.CloudLeaseStatusActive,
	}); err != nil {
		t.Fatalf("UpsertCloudLease: %v", err)
	}

	res := rt.Executor.Execute(context.Background(), "list_actions", map[string]any{}, workspace.ModeRead)
	if res.IsError {
		t.Fatalf("list_actions failed: %s", res.Text)
	}
	var payload struct {
		CloudReadiness map[string]map[string]any `json:"cloud_readiness"`
	}
	if err := json.Unmarshal([]byte(res.Text), &payload); err != nil {
		t.Fatalf("decode list_actions: %v", err)
	}
	for _, prov := range []string{"gcp", "colab", "gdrive"} {
		entry, ok := payload.CloudReadiness[prov]
		if !ok {
			t.Fatalf("P1-9 missing cloud_readiness[%q] in %+v", prov, payload.CloudReadiness)
		}
		if _, hasHint := entry["auth_hint"]; !hasHint {
			t.Fatalf("P1-9 missing auth_hint for %q: %+v", prov, entry)
		}
	}
	if got, _ := payload.CloudReadiness["gcp"]["active_leases"].(float64); int(got) != 1 {
		t.Fatalf("P1-9 expected gcp active_leases=1, got %v", payload.CloudReadiness["gcp"]["active_leases"])
	}
}
