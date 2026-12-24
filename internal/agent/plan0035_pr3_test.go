package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
)

func TestMinimalSystemPkgInstallEnvStripsHostSecrets(t *testing.T) {
	t.Setenv("NPM_TOKEN", "npm_secret_value")
	t.Setenv("GITHUB_TOKEN", "ghp_secret_value")
	t.Setenv("GRAFT_MASTER_KEY", "master_secret")
	t.Setenv("PATH", "/usr/bin:/bin")

	env := minimalSystemPkgInstallEnv("apt")
	joined := strings.Join(env, "\n")
	for _, secret := range []string{"NPM_TOKEN", "GITHUB_TOKEN", "GRAFT_MASTER_KEY", "npm_secret_value", "ghp_secret_value", "master_secret"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("minimalSystemPkgInstallEnv leaked secret %q in %v", secret, env)
		}
	}
	if !strings.Contains(joined, "DEBIAN_FRONTEND=noninteractive") {
		t.Fatalf("expected DEBIAN_FRONTEND=noninteractive for apt, got %v", env)
	}
	if !strings.Contains(joined, "PATH=/usr/bin:/bin") {
		t.Fatalf("expected PATH preserved, got %v", env)
	}
}

func TestPruneWorkdirsDryRunEnforcesOwnership(t *testing.T) {
	layout, err := EnsureSandboxLayout(t.TempDir())
	if err != nil {
		t.Fatalf("EnsureSandboxLayout: %v", err)
	}
	snaps, err := NewHeadSnapshotStore(layout)
	if err != nil {
		t.Fatalf("NewHeadSnapshotStore: %v", err)
	}
	mgr, err := NewWorkdirManager(layout, snaps, StorageCapabilities{DefaultBackend: StorageBackendGitWorktree})
	if err != nil {
		t.Fatalf("NewWorkdirManager: %v", err)
	}

	now := time.Now().UTC()
	expired := now.Add(-2 * time.Hour)

	ctxA := tools.WithSessionOwner(context.Background(), tools.SessionOwner{SessionID: "sess-a"})
	ctxB := tools.WithSessionOwner(context.Background(), tools.SessionOwner{SessionID: "sess-b"})

	wdA, err := mgr.CreateWorkdir(ctxA, CreateWorkdirRequest{
		Purpose: "session-a-expired",
		Mode:    workspace.ModeExec,
		TTL:     time.Minute,
	})
	if err != nil {
		t.Fatalf("CreateWorkdir A: %v", err)
	}
	wdB, err := mgr.CreateWorkdir(ctxB, CreateWorkdirRequest{
		Purpose: "session-b-expired",
		Mode:    workspace.ModeExec,
		TTL:     time.Minute,
	})
	if err != nil {
		t.Fatalf("CreateWorkdir B: %v", err)
	}

	// Force both workdirs expired
	mgr.mu.Lock()
	a := mgr.workdirs[wdA.ID]
	a.ExpiresAt = expired
	mgr.workdirs[wdA.ID] = a
	b := mgr.workdirs[wdB.ID]
	b.ExpiresAt = expired
	mgr.workdirs[wdB.ID] = b
	mgr.mu.Unlock()

	// Session B dry-run must NOT see Session A's workdir
	dryRes, err := mgr.PruneWorkdirs(ctxB, now, PruneWorkdirsOptions{
		DryRun:      true,
		ExpiredOnly: true,
	}, nil)
	if err != nil {
		t.Fatalf("PruneWorkdirs dry-run B: %v", err)
	}
	if len(dryRes.RemovedWorkdirs) != 1 || dryRes.RemovedWorkdirs[0] != wdB.ID {
		t.Fatalf("Session B dry-run leaked or mismatched workdirs: got %v, want [%s]", dryRes.RemovedWorkdirs, wdB.ID)
	}

	// Live prune by Session B must match dry-run exactly and leave Session A intact
	liveRes, err := mgr.PruneWorkdirs(ctxB, now, PruneWorkdirsOptions{
		DryRun:      false,
		ExpiredOnly: true,
	}, nil)
	if err != nil {
		t.Fatalf("PruneWorkdirs live B: %v", err)
	}
	if len(liveRes.RemovedWorkdirs) != 1 || liveRes.RemovedWorkdirs[0] != wdB.ID {
		t.Fatalf("Session B live prune mismatch: got %v, want [%s]", liveRes.RemovedWorkdirs, wdB.ID)
	}
	// GetWorkdir hides expired entries, so inspect the registry directly to verify ownership enforcement.
	mgr.mu.RLock()
	_, okA := mgr.workdirs[wdA.ID]
	_, okB := mgr.workdirs[wdB.ID]
	mgr.mu.RUnlock()
	if !okA {
		t.Fatalf("Session A workdir %s should remain in registry after Session B prune", wdA.ID)
	}
	if okB {
		t.Fatalf("Session B workdir %s should have been removed by Session B prune", wdB.ID)
	}
}
