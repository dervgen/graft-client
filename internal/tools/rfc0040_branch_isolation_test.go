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

func TestRFC0040Phase2_ListWorkspacesSessionScopedAndAllFlag(t *testing.T) {
	dir := t.TempDir()
	reg := workspace.NewRegistry()
	leaseStore, err := NewLeaseStore(filepath.Join(dir, "ws-leases.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	mkDir := func(name string) string {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Register 1 baseline + 3 session workspaces across two sessions & two repos.
	for _, ws := range []workspace.Workspace{
		{ID: "base_app", Repo: "org/app", Branch: "main", Root: mkDir("base_app"), Mode: workspace.ModeRead, Kind: workspace.KindBaseline, Immutable: true, CreatedAt: now},
		{ID: "ws_a1", Repo: "org/app", Branch: "feat/a1", Purpose: "task-a1", ParentID: "base_app", Root: mkDir("ws_a1"), Mode: workspace.ModeExec, Kind: workspace.KindSession, CreatedAt: now.Add(-3 * time.Minute), LastUsedAt: now.Add(-3 * time.Minute), ExpiresAt: now.Add(time.Hour)},
		{ID: "ws_a2", Repo: "org/app", Branch: "feat/a2", Purpose: "task-a2", ParentID: "base_app", Root: mkDir("ws_a2"), Mode: workspace.ModeExec, Kind: workspace.KindSession, CreatedAt: now.Add(-1 * time.Minute), LastUsedAt: now.Add(-1 * time.Minute), ExpiresAt: now.Add(time.Hour)},
		{ID: "ws_b1", Repo: "org/other", Branch: "fix/b1", Purpose: "task-b1", ParentID: "base_app", Root: mkDir("ws_b1"), Mode: workspace.ModeExec, Kind: workspace.KindSession, CreatedAt: now, LastUsedAt: now, ExpiresAt: now.Add(time.Hour)},
	} {
		if err := reg.Register(ws); err != nil {
			t.Fatal(err)
		}
	}
	if err := leaseStore.Bind(WorkspaceLease{WorkspaceID: "ws_a1", Owner: SessionOwner{SessionID: "mcp_A"}, Repo: "org/app", Purpose: "task-a1", BoundAt: now.Add(-3 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := leaseStore.Bind(WorkspaceLease{WorkspaceID: "ws_a2", Owner: SessionOwner{SessionID: "mcp_A"}, Repo: "org/app", Purpose: "task-a2", BoundAt: now.Add(-1 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := leaseStore.Bind(WorkspaceLease{WorkspaceID: "ws_b1", Owner: SessionOwner{SessionID: "mcp_B"}, Repo: "org/other", Purpose: "task-b1", BoundAt: now}); err != nil {
		t.Fatal(err)
	}

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:   reg,
		LeaseStore: leaseStore,
		MaxMode:    workspace.ModeExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	// 1. Default list_workspaces with empty owner hides ALL session workspaces (fail-closed).
	resEmpty := execSvc.Execute(context.Background(), "list_workspaces", map[string]any{}, workspace.ModeRead)
	if resEmpty.IsError {
		t.Fatalf("list_workspaces empty failed: %s", resEmpty.Text)
	}
	var docEmpty map[string]any
	if err := json.Unmarshal([]byte(resEmpty.Text), &docEmpty); err != nil {
		t.Fatal(err)
	}
	if _, hasSW := docEmpty["session_workspaces"]; hasSW {
		t.Fatalf("empty owner default list_workspaces must not return session_workspaces: %s", resEmpty.Text)
	}

	// 2. Default list_workspaces for Session A returns ONLY A's session workspaces (ws_a2 is_current=true first, ws_a1 second), hiding ws_b1.
	ctxA := WithSessionOwner(context.Background(), SessionOwner{SessionID: "mcp_A"})
	resA := execSvc.Execute(ctxA, "list_workspaces", map[string]any{}, workspace.ModeRead)
	if resA.IsError {
		t.Fatalf("list_workspaces A failed: %s", resA.Text)
	}
	var docA struct {
		SessionWorkspaces []sessionWorkspaceView `json:"session_workspaces"`
	}
	if err := json.Unmarshal([]byte(resA.Text), &docA); err != nil {
		t.Fatal(err)
	}
	if len(docA.SessionWorkspaces) != 2 || docA.SessionWorkspaces[0].ID != "ws_a2" || !docA.SessionWorkspaces[0].IsCurrent || docA.SessionWorkspaces[1].ID != "ws_a1" || docA.SessionWorkspaces[1].IsCurrent {
		t.Fatalf("unexpected Session A default session_workspaces: %+v", docA.SessionWorkspaces)
	}

	// 3. list_workspaces(all=true) returns ALL 3 session workspaces with ws_a2 marked is_current and placed first.
	resAll := execSvc.Execute(ctxA, "list_workspaces", map[string]any{"all": true}, workspace.ModeRead)
	if resAll.IsError {
		t.Fatalf("list_workspaces(all=true) failed: %s", resAll.Text)
	}
	var docAll struct {
		SessionWorkspaces []sessionWorkspaceView `json:"session_workspaces"`
		TotalSessionCount int                    `json:"total_session_count"`
		Truncated         bool                   `json:"truncated"`
	}
	if err := json.Unmarshal([]byte(resAll.Text), &docAll); err != nil {
		t.Fatal(err)
	}
	if docAll.TotalSessionCount != 3 || docAll.Truncated || len(docAll.SessionWorkspaces) != 3 {
		t.Fatalf("unexpected all=true payload: %+v", docAll)
	}
	if docAll.SessionWorkspaces[0].ID != "ws_a2" || !docAll.SessionWorkspaces[0].IsCurrent {
		t.Fatalf("expected current ws_a2 first in all=true, got %+v", docAll.SessionWorkspaces)
	}
	if docAll.SessionWorkspaces[1].ID != "ws_b1" || docAll.SessionWorkspaces[2].ID != "ws_a1" {
		t.Fatalf("expected remaining sorted by last_used_at DESC (ws_b1, ws_a1), got %+v", docAll.SessionWorkspaces)
	}

	// 4. list_workspaces(all=true, repo="other") filters by repo substring; limit=1 truncates with total_session_count.
	resRepo := execSvc.Execute(ctxA, "list_workspaces", map[string]any{"all": true, "repo": "OTHER"}, workspace.ModeRead)
	if resRepo.IsError {
		t.Fatalf("list_workspaces(all=true, repo=OTHER) failed: %s", resRepo.Text)
	}
	var docRepo struct {
		SessionWorkspaces []sessionWorkspaceView `json:"session_workspaces"`
		TotalSessionCount int                    `json:"total_session_count"`
	}
	if err := json.Unmarshal([]byte(resRepo.Text), &docRepo); err != nil {
		t.Fatal(err)
	}
	if docRepo.TotalSessionCount != 1 || len(docRepo.SessionWorkspaces) != 1 || docRepo.SessionWorkspaces[0].ID != "ws_b1" {
		t.Fatalf("unexpected repo-filtered all=true payload: %+v", docRepo)
	}

	resLim := execSvc.Execute(ctxA, "list_workspaces", map[string]any{"all": true, "limit": 1}, workspace.ModeRead)
	if resLim.IsError {
		t.Fatalf("list_workspaces(all=true, limit=1) failed: %s", resLim.Text)
	}
	var docLim struct {
		SessionWorkspaces []sessionWorkspaceView `json:"session_workspaces"`
		TotalSessionCount int                    `json:"total_session_count"`
		Truncated         bool                   `json:"truncated"`
	}
	if err := json.Unmarshal([]byte(resLim.Text), &docLim); err != nil {
		t.Fatal(err)
	}
	if docLim.TotalSessionCount != 3 || !docLim.Truncated || len(docLim.SessionWorkspaces) != 1 || docLim.SessionWorkspaces[0].ID != "ws_a2" {
		t.Fatalf("unexpected limit=1 payload: %+v", docLim)
	}

	// 5. Invalid parameter types fail closed with E_INVALID_PARAMS.
	if badAll := execSvc.Execute(ctxA, "list_workspaces", map[string]any{"all": "yes"}, workspace.ModeRead); !badAll.IsError || badAll.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams {
		t.Fatalf("expected E_INVALID_PARAMS for non-bool all, got %+v", badAll)
	}
	if badLim := execSvc.Execute(ctxA, "list_workspaces", map[string]any{"all": true, "limit": 999}, workspace.ModeRead); !badLim.IsError || badLim.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams {
		t.Fatalf("expected E_INVALID_PARAMS for limit=999, got %+v", badLim)
	}

	// 6. is_current follows newest LastUsedAt across owned workspaces even if bound earlier.
	reg.Touch("ws_a1")
	resTouched := execSvc.Execute(ctxA, "list_workspaces", map[string]any{}, workspace.ModeRead)
	if resTouched.IsError {
		t.Fatalf("list_workspaces after touch failed: %s", resTouched.Text)
	}
	var docTouched struct {
		SessionWorkspaces []sessionWorkspaceView `json:"session_workspaces"`
	}
	if err := json.Unmarshal([]byte(resTouched.Text), &docTouched); err != nil {
		t.Fatal(err)
	}
	if len(docTouched.SessionWorkspaces) != 2 || docTouched.SessionWorkspaces[0].ID != "ws_a1" || !docTouched.SessionWorkspaces[0].IsCurrent {
		t.Fatalf("expected recently-used ws_a1 to become is_current=true first, got %+v", docTouched.SessionWorkspaces)
	}
}

type mockWorkdirAllBridge struct {
	items          []map[string]any
	lastRepoFilter string
	lastLimit      int
	total          int
	truncated      bool
}

func (m *mockWorkdirAllBridge) CheckWorkdirAccess(context.Context, string) error { return nil }

func (m *mockWorkdirAllBridge) ResolveWorkdirSandbox(string, string) (WorkdirSandboxSpec, error) {
	return WorkdirSandboxSpec{}, nil
}

func (m *mockWorkdirAllBridge) CreateWorkdir(context.Context, CreateWorkdirInput) (any, error) {
	return nil, nil
}

func (m *mockWorkdirAllBridge) AddWorktree(context.Context, AddWorktreeInput) (any, error) {
	return nil, nil
}

func (m *mockWorkdirAllBridge) RemoveWorktree(context.Context, RemoveWorktreeInput) (any, error) {
	return nil, nil
}

func (m *mockWorkdirAllBridge) DeleteWorkdir(context.Context, DeleteWorkdirInput) (any, error) {
	return nil, nil
}

func (m *mockWorkdirAllBridge) PruneWorkdirs(context.Context, PruneWorkdirsInput) (any, error) {
	return nil, nil
}

func (m *mockWorkdirAllBridge) ListAllActiveWorkdirs(_ context.Context, _ bool, repoFilter string, limit int) (any, int, bool, error) {
	m.lastRepoFilter = repoFilter
	m.lastLimit = limit
	return m.items, m.total, m.truncated, nil
}

func TestRFC0040Hardening_ListWorkspacesAllForwardsRepoLimitToWorkdirs(t *testing.T) {
	baseDir := t.TempDir()
	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{ID: "base_app", Repo: "org/app", Branch: "main", Root: baseDir, Mode: workspace.ModeExec, Kind: workspace.KindBaseline, Immutable: true}); err != nil {
		t.Fatal(err)
	}
	bridge := &mockWorkdirAllBridge{
		items:     []map[string]any{{"id": "wd_1", "is_current": true}},
		total:     3,
		truncated: true,
	}
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		Workdirs: bridge,
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	// 1. Truncated workdirs under all=true emit workdirs_truncated=true and total_workdir_count,
	// and forward lowercased repoFilter + limit to WorkdirAllLister.
	resTrunc := execSvc.Execute(context.Background(), "list_workspaces", map[string]any{
		"all":   true,
		"repo":  "Alpha",
		"limit": 1,
	}, workspace.ModeRead)
	if resTrunc.IsError {
		t.Fatalf("list_workspaces(all=true, limit=1) failed: %s", resTrunc.Text)
	}
	if bridge.lastRepoFilter != "alpha" || bridge.lastLimit != 1 {
		t.Fatalf("expected repoFilter='alpha' and limit=1 forwarded to WorkdirAllLister, got repoFilter=%q limit=%d", bridge.lastRepoFilter, bridge.lastLimit)
	}
	var docTrunc map[string]any
	if err := json.Unmarshal([]byte(resTrunc.Text), &docTrunc); err != nil {
		t.Fatal(err)
	}
	if docTrunc["workdirs_truncated"] != true || docTrunc["total_workdir_count"] != float64(3) {
		t.Fatalf("expected workdirs_truncated=true and total_workdir_count=3, got %s", resTrunc.Text)
	}

	// 2. Non-truncated workdirs omit workdirs_truncated and total_workdir_count.
	bridge.truncated = false
	bridge.total = 1
	resFull := execSvc.Execute(context.Background(), "list_workspaces", map[string]any{
		"all":   true,
		"limit": 10,
	}, workspace.ModeRead)
	if resFull.IsError {
		t.Fatalf("list_workspaces(all=true, limit=10) failed: %s", resFull.Text)
	}
	var docFull map[string]any
	if err := json.Unmarshal([]byte(resFull.Text), &docFull); err != nil {
		t.Fatal(err)
	}
	if _, hasTrunc := docFull["workdirs_truncated"]; hasTrunc {
		t.Fatalf("expected workdirs_truncated omitted when not truncated, got %s", resFull.Text)
	}
	if _, hasTot := docFull["total_workdir_count"]; hasTot {
		t.Fatalf("expected total_workdir_count omitted when not truncated, got %s", resFull.Text)
	}
}
