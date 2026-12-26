package pluginsrv

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-common/toolspec"
)

func TestPluginGCPAuthProvisionAndReap(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	// TC-CLD-01: gcp_auth_status returns masked account, active project/zone, zero token fields.
	runnerAuthed := &fakeCommandRunner{
		bins: map[string]string{"gcloud": "/usr/bin/gcloud"},
		handle: func(_ string, args []string) ([]byte, []byte, error) {
			if len(args) >= 2 && args[0] == "auth" && args[1] == "list" {
				return []byte(`[{"account":"alice.dev@example.com","status":"ACTIVE"}]`), nil, nil
			}
			if len(args) >= 2 && args[0] == "config" && args[1] == "list" {
				return []byte(`{"core":{"project":"demo-proj-1"},"compute":{"zone":"us-central1-a"}}`), nil, nil
			}
			return nil, nil, errors.New("unexpected call")
		},
	}
	srvAuthed := NewGCPServer(GCPOptions{Runner: runnerAuthed, Now: func() time.Time { return now }})
	resps := runRPCExchange(t, srvAuthed, []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "gcp_auth_status", "arguments": map[string]any{}}},
	})
	txt, isErr := extractToolResultText(t, resps[0])
	if isErr {
		t.Fatalf("TC-CLD-01 gcp_auth_status failed: %s", txt)
	}
	if !strings.Contains(txt, `"authenticated": true`) || !strings.Contains(txt, `"al***@example.com"`) ||
		strings.Contains(txt, "alice.dev@example.com") || strings.Contains(strings.ToLower(txt), "access_token") {
		t.Fatalf("TC-CLD-01 unexpected auth_status output: %s", txt)
	}

	// TC-CLD-02: Unauthenticated & missing CLI return E_CLOUD_AUTH_REQUIRED + action_required.local_command.
	for _, tc := range []struct {
		name   string
		runner *fakeCommandRunner
	}{
		{
			name:   "cli missing",
			runner: &fakeCommandRunner{bins: map[string]string{}},
		},
		{
			name: "no active account",
			runner: &fakeCommandRunner{
				bins: map[string]string{"gcloud": "/usr/bin/gcloud"},
				handle: func(_ string, _ []string) ([]byte, []byte, error) {
					return []byte(`[]`), nil, nil
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewGCPServer(GCPOptions{Runner: tc.runner})
			r := runRPCExchange(t, s, []map[string]any{
				{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "gcp_auth_status", "arguments": map[string]any{}}},
			})
			body, errFlag := extractToolResultText(t, r[0])
			if errFlag {
				t.Fatalf("TC-CLD-02 expected structured payload, got isError=true: %s", body)
			}
			if !strings.Contains(body, string(toolspec.ErrCodeCloudAuthRequired)) ||
				!strings.Contains(body, `"local_command"`) ||
				!strings.Contains(body, `"authenticated": false`) {
				t.Fatalf("TC-CLD-02 missing structured auth guidance: %s", body)
			}
		})
	}

	// Setup local cloud-templates.json + SQLite cloud_leases ledger.
	dataDir := t.TempDir()
	tmpls := CloudTemplatesFile{
		SchemaVersion: 1,
		Templates: []CloudTemplate{
			{
				ID:          "dev-spot",
				MachineType: "e2-standard-4",
				Zone:        "us-central1-a",
				Project:     "demo-proj-1",
				Spot:        true,
				DefaultTTL:  "1h",
			},
			{
				ID:          "gpu-a100",
				MachineType: "a2-highgpu-1g",
				Zone:        "us-central1-a",
				Project:     "demo-proj-1",
				Accelerator: "type=nvidia-tesla-a100,count=1",
				Expensive:   true,
			},
		},
	}
	rawTmpl, _ := json.MarshalIndent(tmpls, "", "  ")
	if err := os.WriteFile(filepath.Join(dataDir, cloudTemplatesFileName), rawTmpl, 0o600); err != nil {
		t.Fatalf("write cloud-templates.json: %v", err)
	}

	ledger, err := remoterun.OpenSQLiteCloudLeaseStore(filepath.Join(dataDir, "logs", "agent.db"))
	if err != nil {
		t.Fatalf("OpenSQLiteCloudLeaseStore: %v", err)
	}
	defer func() { _ = ledger.Close() }()

	var createdCalls int
	var stoppedInstances []string
	runner := &fakeCommandRunner{
		bins: map[string]string{"gcloud": "/usr/bin/gcloud"},
		handle: func(_ string, args []string) ([]byte, []byte, error) {
			if len(args) >= 3 && args[2] == "create" {
				createdCalls++
				return []byte("created"), nil, nil
			}
			if len(args) >= 3 && args[2] == "list" {
				return []byte(`[
					{"name":"graft-dev-spot-1","zone":"projects/p/zones/us-central1-a","status":"RUNNING","labels":{"managed-by":"graft-agent","graft-lease":"gcp-111","graft-ttl":"1000"}},
					{"name":"prod-db-primary","zone":"projects/p/zones/us-central1-a","status":"RUNNING","labels":{"env":"prod"}}
				]`), nil, nil
			}
			if len(args) >= 4 && args[2] == "describe" {
				if args[3] == "prod-db-primary" {
					return []byte(`{"name":"prod-db-primary","zone":"projects/p/zones/us-central1-a","status":"RUNNING","labels":{"env":"prod"}}`), nil, nil
				}
				return []byte(`{"name":"graft-dev-spot-1","zone":"projects/p/zones/us-central1-a","status":"RUNNING","labels":{"managed-by":"graft-agent","graft-lease":"gcp-111"}}`), nil, nil
			}
			if len(args) >= 4 && args[2] == "stop" {
				stoppedInstances = append(stoppedInstances, args[3])
				return []byte("stopped"), nil, nil
			}
			return []byte("ok"), nil, nil
		},
	}

	srv := NewGCPServer(GCPOptions{
		Runner:      runner,
		DataDir:     dataDir,
		LeaseLedger: ledger,
		Now:         func() time.Time { return now },
	})

	// TC-CLD-03: gcp_provision defaults to dry_run=true and injects managed-by=graft-agent + TTL labels.
	r3 := runRPCExchange(t, srv, []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
			"name":      "gcp_provision",
			"arguments": map[string]any{"template": "dev-spot"},
		}},
	})
	txt, isErr = extractToolResultText(t, r3[0])
	if isErr || !strings.Contains(txt, `"dry_run": true`) || !strings.Contains(txt, "managed-by=graft-agent") || !strings.Contains(txt, "graft-ttl=") {
		t.Fatalf("TC-CLD-03 dry_run preview mismatch: isErr=%v txt=%s", isErr, txt)
	}
	if createdCalls != 0 {
		t.Fatalf("TC-CLD-03 dry_run must not execute gcloud create")
	}

	// TC-CLD-04: Unknown template, invalid zone flag injection, and expensive GPU without confirm=true rejected with zero calls.
	badCases := []struct {
		args    map[string]any
		wantSub string
	}{
		{map[string]any{"template": "nonexistent"}, "unknown GCP template"},
		{map[string]any{"template": "dev-spot", "zone": "--evil-zone"}, "invalid GCP zone"},
		{map[string]any{"template": "gpu-a100", "dry_run": false}, string(toolspec.ErrCodeConfirmRequired)},
	}
	for i, bc := range badCases {
		r := runRPCExchange(t, srv, []map[string]any{
			{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "gcp_provision", "arguments": bc.args}},
		})
		body, errFlag := extractToolResultText(t, r[0])
		if !errFlag || !strings.Contains(body, bc.wantSub) {
			t.Fatalf("TC-CLD-04 case %d expected error containing %q, got isErr=%v body=%s", i, bc.wantSub, errFlag, body)
		}
	}
	if createdCalls != 0 {
		t.Fatalf("TC-CLD-04 rejected calls must invoke zero external commands, got %d", createdCalls)
	}

	// TC-CLD-05: Real provision creates once, second call with reuse_existing=true reuses existing lease & refreshes last_used_at.
	r5a := runRPCExchange(t, srv, []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
			"name": "gcp_provision",
			"arguments": map[string]any{
				"template":       "dev-spot",
				"session_scope":  "sess-1",
				"workspace_id":   "ws-1",
				"dry_run":        false,
				"reuse_existing": true,
			},
		}},
	})
	txt, isErr = extractToolResultText(t, r5a[0])
	if isErr || createdCalls != 1 {
		t.Fatalf("TC-CLD-05 first provision failed: isErr=%v createdCalls=%d txt=%s", isErr, createdCalls, txt)
	}
	var firstProv map[string]any
	_ = json.Unmarshal([]byte(txt), &firstProv)
	leaseID, _ := firstProv["lease_id"].(string)

	now = now.Add(2 * time.Minute)
	r5b := runRPCExchange(t, srv, []map[string]any{
		{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{
			"name": "gcp_provision",
			"arguments": map[string]any{
				"template":       "dev-spot",
				"session_scope":  "sess-1",
				"workspace_id":   "ws-1",
				"dry_run":        false,
				"reuse_existing": true,
			},
		}},
	})
	txt, isErr = extractToolResultText(t, r5b[0])
	if isErr || !strings.Contains(txt, `"reused": true`) || createdCalls != 1 {
		t.Fatalf("TC-CLD-05 expected lease reuse without new VM: isErr=%v createdCalls=%d txt=%s", isErr, createdCalls, txt)
	}
	stored, ok, _ := ledger.GetCloudLease(context.Background(), leaseID)
	if !ok || !stored.LastUsedAt.Equal(now) {
		t.Fatalf("TC-CLD-05 expected last_used_at refreshed to %v, got %+v", now, stored)
	}

	// TC-CLD-06: gcp_reap stops ONLY managed-by=graft-agent instances and hard-rejects unmanaged prod instance.
	r6a := runRPCExchange(t, srv, []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
			"name":      "gcp_reap",
			"arguments": map[string]any{"dry_run": false},
		}},
	})
	txt, isErr = extractToolResultText(t, r6a[0])
	if isErr || len(stoppedInstances) != 1 || stoppedInstances[0] != "graft-dev-spot-1" {
		t.Fatalf("TC-CLD-06 expected only managed instance stopped, got isErr=%v stopped=%v txt=%s", isErr, stoppedInstances, txt)
	}
	r6b := runRPCExchange(t, srv, []map[string]any{
		{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{
			"name":      "gcp_reap",
			"arguments": map[string]any{"instance": "prod-db-primary", "zone": "us-central1-a", "dry_run": false},
		}},
	})
	txt, isErr = extractToolResultText(t, r6b[0])
	if !isErr || !strings.Contains(txt, "managed-by=graft-agent") {
		t.Fatalf("TC-CLD-06 unmanaged instance must be hard-rejected, got isErr=%v txt=%s", isErr, txt)
	}
}

type mockColabLifecycleBackend struct {
	available  bool
	accounts   []remoterun.ColabAccountSummary
	leases     []remoterun.ColabLease
	applyCount int
	released   []string
}

func (m *mockColabLifecycleBackend) ListColab() remoterun.ListColabResult {
	return remoterun.ListColabResult{
		ColabAvailable: m.available,
		Accounts:       m.accounts,
		Leases:         m.leases,
	}
}

func (m *mockColabLifecycleBackend) ApplyColabLease(_ context.Context, in remoterun.ApplyColabInput) (remoterun.ColabLease, error) {
	m.applyCount++
	acc := in.Accelerator
	if acc == "" {
		acc = "T4"
	}
	l := remoterun.ColabLease{
		ID:             "cl_new_1",
		SessionName:    "graft-acct-1",
		AccountAlias:   "acct-1",
		Accelerator:    acc,
		WorkspaceID:    in.WorkspaceID,
		Status:         remoterun.LeaseActive,
		TTLSeconds:     3600,
		IdleTTLSeconds: 900,
		CreatedAt:      time.Now().UTC(),
		ExpiresAt:      time.Now().UTC().Add(time.Hour),
	}
	m.leases = append(m.leases, l)
	return l, nil
}

func (m *mockColabLifecycleBackend) ReleaseColabLease(_ context.Context, leaseID string) (remoterun.ReleaseColabResult, error) {
	m.released = append(m.released, leaseID)
	return remoterun.ReleaseColabResult{
		Lease:           remoterun.ColabLease{ID: leaseID, Status: remoterun.LeaseReleased},
		VerifiedStopped: true,
	}, nil
}

func (m *mockColabLifecycleBackend) SyncAndPrepareColabExec(_ context.Context, _ string, _ []remoterun.SyncSource, _ bool, _, _ string, _ []string, _ time.Duration) (*exec.Cmd, func(), error) {
	return nil, nil, errors.New("unused")
}

func (m *mockColabLifecycleBackend) CleanupColabRunArtifacts(_ context.Context, _, _ string) {}

func TestPluginColabAuthGuidanceAndLeaseReuse(t *testing.T) {
	// TC-CLD-07: colab_list with expired/missing ADC accounts returns auth_status.authenticated=false + action_required.
	unauthBackend := &mockColabLifecycleBackend{
		available: true,
		accounts: []remoterun.ColabAccountSummary{
			{ID: "ca_expired", Alias: "acct-exp", Status: remoterun.StatusError},
		},
	}
	srvUnauth := NewColabServer(ColabOptions{Backend: unauthBackend})
	r7 := runRPCExchange(t, srvUnauth, []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "colab_list", "arguments": map[string]any{}}},
	})
	txt, isErr := extractToolResultText(t, r7[0])
	if isErr || !strings.Contains(txt, `"authenticated": false`) || !strings.Contains(txt, string(toolspec.ErrCodeCloudAuthRequired)) || !strings.Contains(txt, `"action_required"`) {
		t.Fatalf("TC-CLD-07 expected structured unauthenticated auth_status, got isErr=%v txt=%s", isErr, txt)
	}

	// TC-CLD-08: colab_apply with reuse_existing=true reuses active T4 lease without bloating cloud_leases; colab_release marks released.
	dataDir := t.TempDir()
	ledger, err := remoterun.OpenSQLiteCloudLeaseStore(filepath.Join(dataDir, "logs", "agent.db"))
	if err != nil {
		t.Fatalf("OpenSQLiteCloudLeaseStore: %v", err)
	}
	defer func() { _ = ledger.Close() }()

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	healthyBackend := &mockColabLifecycleBackend{
		available: true,
		accounts: []remoterun.ColabAccountSummary{
			{ID: "ca_ok", Alias: "acct-1", Status: remoterun.StatusVerified},
		},
	}
	srv := NewColabServer(ColabOptions{
		Backend:     healthyBackend,
		LeaseLedger: ledger,
		Now:         func() time.Time { return now },
	})

	r8a := runRPCExchange(t, srv, []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
			"name": "colab_apply",
			"arguments": map[string]any{
				"accelerator":   "T4",
				"session_scope": "sess-colab",
				"workspace_id":  "ws-colab",
			},
		}},
		{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{
			"name": "colab_apply",
			"arguments": map[string]any{
				"accelerator":    "T4",
				"session_scope":  "sess-colab",
				"workspace_id":   "ws-colab",
				"reuse_existing": true,
			},
		}},
		{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{
			"name":      "colab_release",
			"arguments": map[string]any{"lease_id": "cl_new_1"},
		}},
	})
	if healthyBackend.applyCount != 1 {
		t.Fatalf("TC-CLD-08 expected exactly 1 ApplyColabLease call (second reused), got %d", healthyBackend.applyCount)
	}
	txt2, isErr2 := extractToolResultText(t, r8a[1])
	if isErr2 || !strings.Contains(txt2, `"reused": true`) {
		t.Fatalf("TC-CLD-08 second apply expected reused=true, got isErr=%v txt=%s", isErr2, txt2)
	}
	stored, ok, _ := ledger.GetCloudLease(context.Background(), "cl_new_1")
	if !ok || stored.Status != remoterun.CloudLeaseStatusReleased {
		t.Fatalf("TC-CLD-08 expected cloud_leases status=released after colab_release, got ok=%v stored=%+v", ok, stored)
	}
}
