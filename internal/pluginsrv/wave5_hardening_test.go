package pluginsrv

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-common/toolspec"
)

func TestWave5P18GCPExpensiveDryRunSkipTouchAndStopOnlyReap(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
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
		t.Fatalf("write templates: %v", err)
	}
	ledger, err := remoterun.OpenSQLiteCloudLeaseStore(filepath.Join(dataDir, "logs", "agent.db"))
	if err != nil {
		t.Fatalf("OpenSQLiteCloudLeaseStore: %v", err)
	}
	defer func() { _ = ledger.Close() }()

	// Seed an active lease at t=now.
	if err := ledger.UpsertCloudLease(context.Background(), remoterun.CloudLease{
		LeaseID:              "gcp_existing_1",
		Provider:             remoterun.CloudProviderGCP,
		ResourceRef:          "demo-proj-1/us-central1-a/graft-dev-1",
		OwnerSessionID:       "sess-1",
		WorkspaceID:          "ws-1",
		AcceleratorOrMachine: "e2-standard-4",
		CreatedAt:            now,
		LastUsedAt:           now,
		TTLExpiresAt:         now.Add(time.Hour),
		IdleExpiresAt:        now.Add(20 * time.Minute),
		Status:               remoterun.CloudLeaseStatusActive,
	}); err != nil {
		t.Fatalf("seed lease: %v", err)
	}

	curTime := now.Add(5 * time.Minute)
	var cmdCalls int
	runner := &fakeCommandRunner{
		bins: map[string]string{"gcloud": "/usr/bin/gcloud"},
		handle: func(_ string, _ []string) ([]byte, []byte, error) {
			cmdCalls++
			return []byte("[]"), nil, nil
		},
	}
	srv := NewGCPServer(GCPOptions{
		Runner:      runner,
		DataDir:     dataDir,
		LeaseLedger: ledger,
		Now:         func() time.Time { return curTime },
	})

	// 1. P1-8: dry_run=true preview on expensive GPU template succeeds WITHOUT confirm=true.
	rPreview := runRPCExchange(t, srv, []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
			"name":      "gcp_provision",
			"arguments": map[string]any{"template": "gpu-a100", "dry_run": true},
		}},
	})
	txt, isErr := extractToolResultText(t, rPreview[0])
	if isErr || !strings.Contains(txt, `"dry_run": true`) || !strings.Contains(txt, "a2-highgpu-1g") {
		t.Fatalf("P1-8 expected expensive template dry_run=true preview to succeed, got isErr=%v txt=%s", isErr, txt)
	}
	if cmdCalls != 0 {
		t.Fatalf("P1-8 dry_run preview must invoke zero gcloud commands, got %d", cmdCalls)
	}

	// 2. P1-8: Reuse check with dry_run=true MUST NOT touch last_used_at in ledger.
	rReuseDry := runRPCExchange(t, srv, []map[string]any{
		{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{
			"name": "gcp_provision",
			"arguments": map[string]any{
				"template":       "dev-spot",
				"session_scope":  "sess-1",
				"workspace_id":   "ws-1",
				"reuse_existing": true,
				"dry_run":        true,
			},
		}},
	})
	txt, isErr = extractToolResultText(t, rReuseDry[0])
	if isErr || !strings.Contains(txt, `"reused": true`) {
		t.Fatalf("P1-8 expected dry_run reuse preview, got isErr=%v txt=%s", isErr, txt)
	}
	stored, ok, _ := ledger.GetCloudLease(context.Background(), "gcp_existing_1")
	if !ok || !stored.LastUsedAt.Equal(now) {
		t.Fatalf("P1-8 dry_run=true must NOT mutate last_used_at (want %v, got %v)", now, stored.LastUsedAt)
	}

	// 3. P1-8: gcp_reap is strictly stop-only; delete=true is always rejected directing to gcp_delete.
	rReapDel := runRPCExchange(t, srv, []map[string]any{
		{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{
			"name": "gcp_reap",
			"arguments": map[string]any{
				"delete":  true,
				"dry_run": false,
				"confirm": true,
			},
		}},
	})
	txt, isErr = extractToolResultText(t, rReapDel[0])
	if !isErr || !strings.Contains(txt, "gcp_delete") || !strings.Contains(txt, string(toolspec.ErrCodeConfirmRequired)) {
		t.Fatalf("P1-8 expected gcp_reap delete=true rejected directing to gcp_delete, got isErr=%v txt=%s", isErr, txt)
	}
	if cmdCalls != 0 {
		t.Fatalf("P1-8 rejected gcp_reap delete=true must invoke zero gcloud commands, got %d", cmdCalls)
	}
}

func TestWave5P24ColabFallbackRespectsSessionScope(t *testing.T) {
	dataDir := t.TempDir()
	ledger, err := remoterun.OpenSQLiteCloudLeaseStore(filepath.Join(dataDir, "logs", "agent.db"))
	if err != nil {
		t.Fatalf("OpenSQLiteCloudLeaseStore: %v", err)
	}
	defer func() { _ = ledger.Close() }()

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	backend := &mockColabLifecycleBackend{
		available: true,
		accounts:  []remoterun.ColabAccountSummary{{ID: "ca_1", Alias: "acct-1", Status: remoterun.StatusVerified}},
	}
	srv := NewColabServer(ColabOptions{
		Backend:     backend,
		LeaseLedger: ledger,
		Now:         func() time.Time { return now },
	})

	// Session A allocates a T4 lease.
	rA := runRPCExchange(t, srv, []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
			"name": "colab_apply",
			"arguments": map[string]any{
				"accelerator":    "T4",
				"session_scope":  "session-A",
				"workspace_id":   "ws-shared",
				"reuse_existing": true,
			},
		}},
	})
	txtA, errA := extractToolResultText(t, rA[0])
	if errA || backend.applyCount != 1 {
		t.Fatalf("session-A apply failed: isErr=%v count=%d txt=%s", errA, backend.applyCount, txtA)
	}

	// Session B requests a T4 lease on the same workspace_id with a different session_scope:
	// MUST NOT hijack Session A's lease via fallback ListColab() loop.
	rB := runRPCExchange(t, srv, []map[string]any{
		{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{
			"name": "colab_apply",
			"arguments": map[string]any{
				"accelerator":    "T4",
				"session_scope":  "session-B",
				"workspace_id":   "ws-shared",
				"reuse_existing": true,
			},
		}},
	})
	txtB, errB := extractToolResultText(t, rB[0])
	if errB {
		t.Fatalf("session-B apply failed: %s", txtB)
	}
	if strings.Contains(txtB, `"reused": true`) || backend.applyCount != 2 {
		t.Fatalf("P2-4 session-B hijacked session-A lease! count=%d txt=%s", backend.applyCount, txtB)
	}
}
