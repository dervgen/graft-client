package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dervgen/graft-common/protocol"
)

func TestSummarizeUpdateStateSanitizesPathsAndErrors(t *testing.T) {
	if got := SummarizeUpdateState(UpdateState{}); got != nil {
		t.Fatalf("expected nil for zero state, got %+v", got)
	}

	got := SummarizeUpdateState(UpdateState{
		Phase:          "rolled_back",
		ToVersion:      "v2.1.0",
		BackupPath:     "/Users/alice/.graft/bin/graft-agent.old",
		LastError:      "verify failed: signature mismatch at /Users/alice/.graft/tmp/pkg.tar.gz",
		FailedVersions: []string{"v2.1.0"},
		CrashCount:     3,
	})
	if got == nil {
		t.Fatal("expected summary, got nil")
	}
	if got.Phase != UpdatePhaseRolledBack {
		t.Fatalf("phase = %q, want %q", got.Phase, UpdatePhaseRolledBack)
	}
	if got.TargetVersion != "v2.1.0" {
		t.Fatalf("target_version = %q, want v2.1.0", got.TargetVersion)
	}
	if got.LastErrorCode != "e_signature_invalid" {
		t.Fatalf("last_error_code = %q, want e_signature_invalid", got.LastErrorCode)
	}
	if got.FailedCount != 3 {
		t.Fatalf("failed_count = %d, want 3", got.FailedCount)
	}
	if strings.Contains(got.LastErrorCode, "/") || strings.Contains(got.LastErrorCode, "alice") {
		t.Fatalf("error code leaked host path: %q", got.LastErrorCode)
	}

	deferred := SummarizeUpdateState(UpdateState{
		Phase:         "idle",
		LatestVersion: "v2.2.0",
		LastStatus:    "deferred_rollout",
	})
	if deferred == nil {
		t.Fatal("expected deferred summary, got nil")
	}
	if deferred.Phase != UpdatePhaseDeferred || deferred.LastErrorCode != "deferred_rollout" {
		t.Fatalf("unexpected deferred summary: %+v", deferred)
	}
}

func TestRunnerHeartbeatReportsUpdateStatusAndActionDescriptors(t *testing.T) {
	var (
		mu       sync.Mutex
		gotHB    protocol.AgentHeartbeatRequest
		gotCaps  map[string]any
		capsDone = make(chan struct{}, 1)
	)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		var req protocol.AgentHeartbeatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		gotHB = req
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(protocol.AgentHeartbeatResponse{
			OK:         true,
			ServerTime: time.Now().UTC(),
			ServerCaps: map[string]any{
				"update_paused":         true,
				"update_paused_version": "v2.1.0",
			},
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "state")
	if err := SaveUpdateState(stateDir, UpdateState{
		Phase:          "rolled_back",
		ToVersion:      "v2.1.0",
		LastError:      "worker crash-loop after upgrade; rollback executed",
		FailedVersions: []string{"v2.1.0"},
	}); err != nil {
		t.Fatalf("SaveUpdateState: %v", err)
	}

	cfg := DefaultConfig()
	cfg.ConsoleURL = srv.URL
	cfg.DataDir = tmp
	runner, err := NewRunner(cfg, "gagt1_"+"testtoken1234567890", "2.0.0", killingStubExec{}, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	runner.SetServerCapsHandler(func(caps map[string]any) {
		mu.Lock()
		gotCaps = caps
		mu.Unlock()
		select {
		case capsDone <- struct{}{}:
		default:
		}
	})
	runner.SetActionDescriptorsProvider(func() []protocol.ActionDescriptor {
		return []protocol.ActionDescriptor{
			{
				ActionID:      "host:corp-deploy",
				Category:      "deploy",
				BaseTier:      "B",
				Source:        "host_extension",
				DefaultDryRun: true,
				ParamTierOverrides: map[string]map[string]string{
					"env": {"prod": "C"},
				},
			},
		}
	})

	runner.sendHeartbeat(context.Background())

	select {
	case <-capsDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SetServerCapsHandler")
	}

	mu.Lock()
	defer mu.Unlock()
	if gotHB.UpdateStatus == nil {
		t.Fatal("expected heartbeat UpdateStatus to be populated from update_state.json")
	}
	if gotHB.UpdateStatus.Phase != UpdatePhaseRolledBack ||
		gotHB.UpdateStatus.TargetVersion != "v2.1.0" ||
		gotHB.UpdateStatus.LastErrorCode != "e_verify_rollback" ||
		gotHB.UpdateStatus.FailedCount != 1 {
		t.Fatalf("unexpected heartbeat UpdateStatus: %+v", gotHB.UpdateStatus)
	}
	if len(gotHB.ActionDescriptors) != 1 || gotHB.ActionDescriptors[0].ActionID != "host:corp-deploy" {
		t.Fatalf("unexpected heartbeat ActionDescriptors: %+v", gotHB.ActionDescriptors)
	}
	if paused, _ := gotCaps["update_paused"].(bool); !paused {
		t.Fatalf("expected ServerCaps update_paused=true, got %+v", gotCaps)
	}
}

func TestDetectExternalPackageManagerGuidance(t *testing.T) {
	cases := []struct {
		name        string
		path        string
		wantManaged bool
		wantManager string
		wantCmdSub  string
	}{
		{
			name:        "homebrew arm64",
			path:        "/opt/homebrew/Cellar/graft-agent/1.12.0/bin/graft-agent",
			wantManaged: true,
			wantManager: "homebrew",
			wantCmdSub:  "brew upgrade graft-agent",
		},
		{
			name:        "homebrew intel cellar",
			path:        "/usr/local/Cellar/graft-agent/1.12.0/bin/graft-agent",
			wantManaged: true,
			wantManager: "homebrew",
			wantCmdSub:  "brew upgrade graft-agent",
		},
		{
			name:        "apt rpm usr bin",
			path:        "/usr/bin/graft-agent",
			wantManaged: true,
			wantManager: "system_package",
			wantCmdSub:  "graft-agent",
		},
		{
			name:        "user local bin",
			path:        filepath.Join(t.TempDir(), "graft-agent"),
			wantManaged: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info := DetectExternalPackageManager(tc.path)
			if info.Managed != tc.wantManaged {
				t.Fatalf("Managed = %v, want %v (info=%+v)", info.Managed, tc.wantManaged, info)
			}
			if tc.wantManager != "" && info.Manager != tc.wantManager {
				t.Fatalf("Manager = %q, want %q", info.Manager, tc.wantManager)
			}
			if tc.wantCmdSub != "" && !strings.Contains(info.UpgradeCommand, tc.wantCmdSub) {
				t.Fatalf("UpgradeCommand = %q, want substring %q", info.UpgradeCommand, tc.wantCmdSub)
			}
		})
	}

	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		roDir := filepath.Join(t.TempDir(), "readonly")
		if err := os.MkdirAll(roDir, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.Chmod(roDir, 0o500); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		defer func() { _ = os.Chmod(roDir, 0o700) }()
		info := DetectExternalPackageManager(filepath.Join(roDir, "graft-agent"))
		if !info.ReadOnlyDir {
			t.Fatalf("expected ReadOnlyDir=true for 0500 dir, got %+v", info)
		}
	}
}

func TestRunSelfUpdateAbortsAndPreservesBinaryOnBadConfigDryRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script staged binary test runs on Unix")
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	// Staged binary passes `version` but fails `config validate --config ...`.
	stagedScript := []byte("#!/bin/sh\nif [ \"$1\" = \"version\" ]; then\n  echo \"graft-agent 2.0.0\"\n  exit 0\nfi\nif [ \"$1\" = \"config\" ] && [ \"$2\" = \"validate\" ]; then\n  echo \"invalid config field\" >&2\n  exit 1\nfi\nexit 1\n")
	sum := sha256.Sum256(stagedScript)
	shaHex := hex.EncodeToString(sum[:])

	var srvURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/bin/graft-agent", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(stagedScript)
	})
	var manifestRaw, sigRaw []byte
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(manifestRaw)
	})
	mux.HandleFunc("/manifest.json.sig", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(sigRaw)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	now := time.Now().UTC()
	manifest := UpdateManifest{
		SchemaVersion: 2,
		Seq:           1,
		Track:         "stable",
		Version:       "2.0.0",
		ReleasedAt:    now.Add(-time.Minute),
		ExpiresAt:     now.Add(24 * time.Hour),
		Artifacts: []UpdateArtifact{
			{
				OS:     runtime.GOOS,
				Arch:   runtime.GOARCH,
				URL:    srvURL + "/bin/graft-agent",
				SHA256: shaHex,
				Size:   int64(len(stagedScript)),
			},
		},
	}
	manifestRaw, sigRaw, err = BuildAndSignManifest(manifest, priv, now)
	if err != nil {
		t.Fatalf("BuildAndSignManifest: %v", err)
	}

	tmp := t.TempDir()
	origContent := []byte("original-binary-v1.0.0")
	targetPath := filepath.Join(tmp, "graft-agent")
	if err := os.WriteFile(targetPath, origContent, 0o755); err != nil {
		t.Fatalf("write target: %v", err)
	}
	badConfigPath := filepath.Join(tmp, "agent.json")
	if err := os.WriteFile(badConfigPath, []byte("{bad-json"), 0o600); err != nil {
		t.Fatalf("write bad config: %v", err)
	}

	// StageOnly dry-run must fail config validation and leave target untouched.
	res, err := RunSelfUpdate(context.Background(), UpdateOptions{
		Track:             "stable",
		CurrentVersion:    "1.0.0",
		ManifestURL:       srvURL + "/manifest.json",
		TrustedPubKeys:    []ed25519.PublicKey{pub},
		TargetPath:        targetPath,
		ConfigPath:        badConfigPath,
		StageOnly:         true,
		AllowLoopbackHTTP: true,
		HTTPClient:        srv.Client(),
	})
	if err == nil || !strings.Contains(err.Error(), "config validate") {
		t.Fatalf("expected staged config validate error, got res=%+v err=%v", res, err)
	}
	if res.Staged || res.Applied {
		t.Fatalf("expected Staged=false and Applied=false on bad config, got %+v", res)
	}
	after, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if string(after) != string(origContent) {
		t.Fatalf("existing binary was mutated on failed config dry-run: got %q", string(after))
	}

	// Managed package-manager path returns clean guidance without downloading or erroring.
	managedRes, err := RunSelfUpdate(context.Background(), UpdateOptions{
		Track:             "stable",
		CurrentVersion:    "1.0.0",
		ManifestURL:       srvURL + "/manifest.json",
		TrustedPubKeys:    []ed25519.PublicKey{pub},
		TargetPath:        "/opt/homebrew/Cellar/graft-agent/1.0.0/bin/graft-agent",
		Unattended:        true,
		AllowLoopbackHTTP: true,
		HTTPClient:        srv.Client(),
	})
	if err != nil {
		t.Fatalf("expected clean guidance for Homebrew binary, got err=%v", err)
	}
	if managedRes.Status != "notify_managed_externally" || !strings.Contains(managedRes.Message, "brew upgrade graft-agent") {
		t.Fatalf("unexpected managed package guidance: %+v", managedRes)
	}
}
