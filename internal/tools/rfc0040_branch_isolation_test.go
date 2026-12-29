package tools

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestRFC0040_WorkspaceLeasePurposePersistenceAndPooledDebounce(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ws-leases.json")

	// 1. Legacy JSON without purpose field must load cleanly.
	legacyJSON := `{"version":1,"leases":{"ws_legacy":{"bound_at":"2026-12-29T00:00:00Z","owner":{"session_id":"mcp_old"},"workspace_id":"ws_legacy","repo":"demo","mode":"exec"}}}`
	if err := os.WriteFile(path, []byte(legacyJSON), 0o600); err != nil {
		t.Fatalf("write legacy lease file: %v", err)
	}
	store, err := NewLeaseStore(path)
	if err != nil {
		t.Fatalf("NewLeaseStore legacy reload: %v", err)
	}
	if _, ok := store.Get("ws_legacy"); !ok {
		t.Fatal("expected legacy lease to load cleanly")
	}

	reg := workspace.NewRegistry()
	now := time.Now().UTC()
	ws1Root := filepath.Join(dir, "ws_1")
	if err := os.MkdirAll(ws1Root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_1",
		Repo:      "demo",
		Branch:    "feat/alpha",
		Root:      ws1Root,
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindSession,
		Purpose:   "task-alpha",
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Bind lease with Purpose and verify reload preserves it.
	if err := store.Bind(WorkspaceLease{
		WorkspaceID:       "ws_1",
		Owner:             SessionOwner{SessionID: "mcp_pool_1"},
		SourceWorkspaceID: "base_demo",
		Repo:              "demo",
		Purpose:           "task-alpha",
		Mode:              "exec",
		BoundAt:           now,
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	reloaded, err := NewLeaseStore(path)
	if err != nil {
		t.Fatalf("reload NewLeaseStore: %v", err)
	}
	gotLease, ok := reloaded.Get("ws_1")
	if !ok || gotLease.Purpose != "task-alpha" {
		t.Fatalf("expected persisted Purpose=task-alpha, got %+v (ok=%v)", gotLease, ok)
	}

	callerPooled := SessionOwner{SessionID: "mcp_pool_1"}

	// 3. Pooled client: same (source, repo, mode, purpose) within 60s reuses ws_1 idempotently.
	wsReuse, reused, err := reloaded.FindReusableForkWithPurpose(callerPooled, "base_demo", "demo", "", "task-alpha", workspace.ModeExec, reg, true)
	if err != nil || !reused || wsReuse.ID != "ws_1" {
		t.Fatalf("expected pooled debounce reuse of ws_1, got ws=%q reused=%v err=%v", wsReuse.ID, reused, err)
	}

	// 4. Pooled client: different purpose on same SessionID does NOT reuse and does NOT error.
	wsDiff, reused, err := reloaded.FindReusableForkWithPurpose(callerPooled, "base_demo", "demo", "", "task-beta", workspace.ModeExec, reg, true)
	if err != nil || reused || wsDiff.ID != "" {
		t.Fatalf("expected fresh fork (reused=false, err=nil) for different pooled purpose, got ws=%q reused=%v err=%v", wsDiff.ID, reused, err)
	}

	// 5. Pooled client: different repo on same SessionID does NOT return ErrSessionMismatch.
	_, reused, err = reloaded.FindReusableForkWithPurpose(callerPooled, "base_other", "other", "", "task-gamma", workspace.ModeExec, reg, true)
	if err != nil || reused {
		t.Fatalf("expected fresh fork (reused=false, err=nil) for different pooled repo, got reused=%v err=%v", reused, err)
	}

	// 6. Pooled client: stale lease older than 60s does NOT reuse even with identical purpose.
	if err := reloaded.Bind(WorkspaceLease{
		WorkspaceID:       "ws_1",
		Owner:             callerPooled,
		SourceWorkspaceID: "base_demo",
		Repo:              "demo",
		Purpose:           "task-alpha",
		Mode:              "exec",
		BoundAt:           now.Add(-2 * time.Minute),
	}); err != nil {
		t.Fatalf("rebind old timestamp: %v", err)
	}
	_, reused, err = reloaded.FindReusableForkWithPurpose(callerPooled, "base_demo", "demo", "", "task-alpha", workspace.ModeExec, reg, true)
	if err != nil || reused {
		t.Fatalf("expected stale pooled lease (>60s) not to reuse, got reused=%v err=%v", reused, err)
	}

	// 7. Explicit ClientSessionID keeps strict single-conversation reuse & mismatch protection even when pooled=true.
	explicitOwner := SessionOwner{SessionID: "mcp_x", ClientSessionID: "conv_strict_1"}
	if err := reloaded.Bind(WorkspaceLease{
		WorkspaceID:       "ws_1",
		Owner:             explicitOwner,
		SourceWorkspaceID: "base_demo",
		Repo:              "demo",
		Purpose:           "task-alpha",
		Mode:              "exec",
		BoundAt:           now.Add(-5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if _, reused, err := reloaded.FindReusableForkWithPurpose(explicitOwner, "base_other", "other", "", "task-beta", workspace.ModeExec, reg, true); err == nil || reused {
		t.Fatalf("expected ErrSessionMismatch for explicit ClientSessionID incompatible fork, got reused=%v err=%v", reused, err)
	}
}

func TestRFC0040_ExecForkPersistsPurposeAndBranchListIncludesScope(t *testing.T) {
	dir := t.TempDir()
	reg := workspace.NewRegistry()
	leaseStore, err := NewLeaseStore(filepath.Join(dir, "ws-leases.json"))
	if err != nil {
		t.Fatal(err)
	}
	forker := &stubLeaseForker{reg: reg, dir: dir}
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:   reg,
		Forker:     forker,
		LeaseStore: leaseStore,
		MaxMode:    workspace.ModeExec,
		Capabilities: toolspec.CapabilityPolicy{
			AllowMCPFork: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	ctx := WithSessionOwner(context.Background(), SessionOwner{SessionID: "mcp_purpose"})
	res := execSvc.Execute(ctx, "fork_workspace", map[string]any{
		"repo":    "demo",
		"purpose": "Fix OAuth Flow",
	}, workspace.ModeExec)
	if res.IsError {
		t.Fatalf("fork_workspace failed: %s", res.Text)
	}
	wsID := res.Telemetry.Workspace.ID
	lease, ok := leaseStore.Get(wsID)
	if !ok {
		t.Fatalf("expected lease recorded for %q", wsID)
	}
	if lease.Purpose != workspace.SanitizePurpose("Fix OAuth Flow") {
		t.Fatalf("expected sanitized purpose stored in lease, got %q", lease.Purpose)
	}

	// Verify git_inspect(branch_list) includes scope="workspace_local" and current_branch.
	if _, lookErr := exec.LookPath("git"); lookErr != nil {
		t.Skip("git binary not in PATH")
	}
	gitRepo := filepath.Join(dir, "git_ws")
	if err := os.MkdirAll(gitRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = gitRepo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
	runGit("init", "-b", "feat/rfc0040-check")
	if err := os.WriteFile(filepath.Join(gitRepo, "README.md"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "init")

	if err := reg.Register(workspace.Workspace{
		ID:        "ws_git_scope",
		Repo:      "demo",
		Branch:    "feat/rfc0040-check",
		Root:      gitRepo,
		Mode:      workspace.ModeRead,
		Kind:      workspace.KindSession,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	blRes := execSvc.Execute(ctx, "git_inspect", map[string]any{
		"workspace_id": "ws_git_scope",
		"action":       "branch_list",
	}, workspace.ModeRead)
	if blRes.IsError {
		t.Fatalf("git_inspect(branch_list) failed: %s", blRes.Text)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(blRes.Text), &payload); err != nil {
		t.Fatalf("unmarshal branch_list: %v", err)
	}
	if payload["scope"] != "workspace_local" {
		t.Fatalf("expected scope=workspace_local, got %v", payload["scope"])
	}
	if payload["current_branch"] != "feat/rfc0040-check" {
		t.Fatalf("expected current_branch=feat/rfc0040-check, got %v", payload["current_branch"])
	}
}
