package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/workspace"
)

func TestActionBridgeSanitizedDescriptorsDeduplicatesSameIDHostExtensionAlias(t *testing.T) {
	dataDir := t.TempDir()
	extDir := ExtensionsDir(dataDir)
	if err := os.MkdirAll(extDir, 0o700); err != nil {
		t.Fatalf("mkdir extensions: %v", err)
	}
	extManifest := `{
  "schema_version": 1,
  "id": "demo-e2e",
  "category": "test",
  "risk_tier": "B",
  "default_dry_run": true,
  "network": "host",
  "entrypoint": { "command": "/usr/local/bin/demo-e2e" }
}`
	if err := os.WriteFile(filepath.Join(extDir, "demo-e2e.json"), []byte(extManifest), 0o600); err != nil {
		t.Fatalf("write extManifest: %v", err)
	}

	wsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsDir, ".agents"), 0o755); err != nil {
		t.Fatalf("mkdir .agents: %v", err)
	}
	graftJSON := `{
  "schema_version": 2,
  "playbooks": [
    {
      "id": "demo-e2e",
      "category": "test",
      "summary": "Same-ID host extension alias must not emit duplicate repo:demo-e2e",
      "execution": { "kind": "host_extension", "extension_id": "demo-e2e" }
    },
    {
      "id": "demo-e2e-alias",
      "category": "test",
      "summary": "Distinct alias must still emit repo:demo-e2e-alias",
      "execution": { "kind": "host_extension", "extension_id": "demo-e2e" }
    }
  ]
}`
	if err := os.WriteFile(filepath.Join(wsDir, ".agents", "graft.json"), []byte(graftJSON), 0o600); err != nil {
		t.Fatalf("write graft.json: %v", err)
	}

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:   "ws-dedup",
		Root: wsDir,
		Repo: "github.com/example/demo",
		Mode: workspace.ModeExec,
		Kind: workspace.KindSession,
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	store, err := NewActionTrustStore(dataDir)
	if err != nil {
		t.Fatalf("NewActionTrustStore: %v", err)
	}
	bridge := &ActionBridge{
		DataDir:    dataDir,
		TrustStore: store,
		Registry:   reg,
	}

	descs := bridge.SanitizedDescriptors()
	byID := make(map[string]protocol.ActionDescriptor, len(descs))
	for _, d := range descs {
		byID[d.ActionID] = d
	}
	if _, ok := byID["host:demo-e2e"]; !ok {
		t.Fatalf("expected host:demo-e2e in descriptors: %+v", descs)
	}
	if _, dup := byID["repo:demo-e2e"]; dup {
		t.Fatalf("redundant repo:demo-e2e must not be advertised alongside host:demo-e2e: %+v", descs)
	}
	if _, ok := byID["repo:demo-e2e-alias"]; !ok {
		t.Fatalf("distinct alias repo:demo-e2e-alias must remain advertised: %+v", descs)
	}
}

func TestWorkdirManagerResolveParentWorkdirAndRootWithMounts(t *testing.T) {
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
	fixedNow := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)
	mgr.now = func() time.Time { return fixedNow }

	wdRoot := filepath.Join(t.TempDir(), "wd_parent_01")
	wtRoot := filepath.Join(wdRoot, "repos", "app")
	roRoot := filepath.Join(t.TempDir(), "heads", "lib", "sha1")
	now := mgr.now().UTC()
	mgr.mu.Lock()
	mgr.workdirs["wd_parent_01"] = ManagedWorkdir{
		ID:        "wd_parent_01",
		Root:      wdRoot,
		TmpDir:    filepath.Join(wdRoot, "tmp"),
		Mode:      workspace.ModeExec,
		Owner:     tools.SessionOwner{SessionID: "mcp_owner_1"},
		CreatedAt: now,
		ExpiresAt: now.Add(24 * time.Hour),
		Worktrees: map[string]ManagedWorktree{
			"app": {
				ID:        "wt_child_01",
				Alias:     "app",
				Repo:      "github.com/example/app",
				Root:      wtRoot,
				WorkdirID: "wd_parent_01",
			},
		},
		RoMounts: map[string]ManagedRoMount{
			"lib": {
				Alias: "lib",
				Repo:  "github.com/example/lib",
				Root:  roRoot,
			},
		},
	}
	mgr.mu.Unlock()

	ownerCtx := tools.WithSessionOwner(context.Background(), tools.SessionOwner{SessionID: "mcp_owner_1"})
	adapter := &workdirToolsAdapter{mgr: mgr}

	gotWD, found, err := adapter.ResolveWorktreeParentWorkdir(ownerCtx, "wt_child_01")
	if err != nil || !found || gotWD != "wd_parent_01" {
		t.Fatalf("ResolveWorktreeParentWorkdir = (%q, %v, %v), want (wd_parent_01, true, nil)", gotWD, found, err)
	}

	// Ownership guard: another session MUST be rejected fail-closed.
	otherCtx := tools.WithSessionOwner(context.Background(), tools.SessionOwner{SessionID: "mcp_other_2"})
	if _, _, err := adapter.ResolveWorktreeParentWorkdir(otherCtx, "wt_child_01"); err == nil {
		t.Fatal("expected session mismatch error for non-owner ResolveWorktreeParentWorkdir")
	} else if !errors.Is(err, tools.ErrSessionMismatch) && !isWorkdirSessionMismatchErr(err) {
		t.Fatalf("unexpected error type for non-owner: %v", err)
	}

	spec, err := adapter.ResolveWorkdirSandbox("wd_parent_01", "app")
	if err != nil {
		t.Fatalf("ResolveWorkdirSandbox: %v", err)
	}
	if spec.WorkdirRoot != wdRoot || len(spec.Mounts) != 2 {
		t.Fatalf("unexpected WorkdirSandboxSpec: %+v", spec)
	}
}

func isWorkdirSessionMismatchErr(err error) bool {
	var wdErr *tools.WorkdirToolError
	return errors.As(err, &wdErr) && wdErr.Code == "E_SESSION_MISMATCH"
}
