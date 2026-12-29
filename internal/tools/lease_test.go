package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

type stubLeaseForker struct {
	reg   *workspace.Registry
	dir   string
	delay time.Duration
	count atomic.Int32
}

func (f *stubLeaseForker) ForkWorkspace(_ context.Context, req ForkRequest) (workspace.Workspace, error) {
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	n := f.count.Add(1)
	id := fmt.Sprintf("ws_sess_%d", n)
	root := filepath.Join(f.dir, id)
	if err := os.MkdirAll(root, 0o755); err != nil {
		return workspace.Workspace{}, err
	}
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello\n"), 0o644); err != nil {
		return workspace.Workspace{}, err
	}
	repo := req.Repo
	if repo == "" {
		repo = "demo"
	}
	mode := req.Mode
	if mode == "" {
		mode = workspace.ModeExec
	}
	now := time.Now().UTC()
	ws := workspace.Workspace{
		ID:        id,
		Repo:      repo,
		Branch:    fmt.Sprintf("feat/s%d", n),
		Root:      root,
		Mode:      mode,
		Kind:      workspace.KindSession,
		ParentID:  req.SourceWorkspaceID,
		Purpose:   req.Purpose,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}
	if err := f.reg.Register(ws); err != nil {
		return workspace.Workspace{}, err
	}
	return ws, nil
}

func TestLeaseStorePersistenceAndEvict(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ws-leases.json")
	store, err := NewLeaseStore(path)
	if err != nil {
		t.Fatalf("NewLeaseStore: %v", err)
	}
	if err := store.Bind(WorkspaceLease{
		WorkspaceID: "ws_1",
		Owner:       SessionOwner{SessionID: "mcp_a", ClientSessionID: "gem_aaa"},
		Repo:        "demo",
		Mode:        "exec",
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	reloaded, err := NewLeaseStore(path)
	if err != nil {
		t.Fatalf("reload NewLeaseStore: %v", err)
	}
	if _, err := reloaded.CheckAccess("ws_1", SessionOwner{SessionID: "mcp_b", ClientSessionID: "gem_bbb"}); err == nil {
		t.Fatal("expected mismatch for different session owner")
	}
	// Reconnect with same client_session_id succeeds even with a new transport session ID.
	if _, err := reloaded.CheckAccess("ws_1", SessionOwner{SessionID: "mcp_a2", ClientSessionID: "gem_aaa"}); err != nil {
		t.Fatalf("expected reconnect with same client_session_id to pass, got %v", err)
	}
	// Stateless caller with empty identifiers is allowed for graceful degradation.
	if _, err := reloaded.CheckAccess("ws_1", SessionOwner{}); err != nil {
		t.Fatalf("expected stateless empty caller to pass, got %v", err)
	}
	if err := reloaded.Delete("ws_1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	afterDel, err := NewLeaseStore(path)
	if err != nil {
		t.Fatalf("reload after delete: %v", err)
	}
	if _, ok := afterDel.Get("ws_1"); ok {
		t.Fatal("expected deleted lease to stay absent after reload")
	}
}

func TestExecutorParallelSessionIsolationAndIdempotentFork(t *testing.T) {
	dir := t.TempDir()
	reg := workspace.NewRegistry()
	leaseStore, err := NewLeaseStore(filepath.Join(dir, "ws-leases.json"))
	if err != nil {
		t.Fatalf("NewLeaseStore: %v", err)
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
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	ctxA := WithSessionOwner(context.Background(), SessionOwner{SessionID: "mcp_A"})
	ctxB := WithSessionOwner(context.Background(), SessionOwner{SessionID: "mcp_B"})

	resA1 := execSvc.Execute(ctxA, "fork_workspace", map[string]any{"repo": "demo", "purpose": "task a"}, workspace.ModeExec)
	if resA1.IsError {
		t.Fatalf("fork A1 failed: %s", resA1.Text)
	}
	wsA := resA1.Telemetry.Workspace.ID

	// Retrying fork_workspace in same session reuses wsA idempotently.
	resA2 := execSvc.Execute(ctxA, "fork_workspace", map[string]any{"repo": "demo", "purpose": "retry a"}, workspace.ModeExec)
	if resA2.IsError {
		t.Fatalf("fork A2 failed: %s", resA2.Text)
	}
	if resA2.Telemetry.Workspace.ID != wsA {
		t.Fatalf("expected reused workspace %q, got %q", wsA, resA2.Telemetry.Workspace.ID)
	}
	var payloadA2 map[string]any
	if err := json.Unmarshal([]byte(resA2.Text), &payloadA2); err != nil || payloadA2["reused"] != true {
		t.Fatalf("expected reused=true in fork response, got %s", resA2.Text)
	}
	if got := forker.count.Load(); got != 1 {
		t.Fatalf("expected forker called once on idempotent retry, got %d", got)
	}

	// Forking an incompatible repo without force_new=true returns E_SESSION_MISMATCH.
	resAConflict := execSvc.Execute(ctxA, "fork_workspace", map[string]any{"repo": "other", "purpose": "wrong repo"}, workspace.ModeExec)
	if !resAConflict.IsError || resAConflict.Telemetry.ErrorCode != toolspec.ErrCodeSessionMismatch {
		t.Fatalf("expected E_SESSION_MISMATCH on incompatible repo fork, got %+v", resAConflict)
	}

	// force_new=true creates a second workspace for session A.
	resA3 := execSvc.Execute(ctxA, "fork_workspace", map[string]any{"repo": "other", "purpose": "new fork", "force_new": true}, workspace.ModeExec)
	if resA3.IsError {
		t.Fatalf("fork A3 (force_new) failed: %s", resA3.Text)
	}
	if resA3.Telemetry.Workspace.ID == wsA {
		t.Fatalf("expected new workspace with force_new=true, still got %q", wsA)
	}

	// Session B forks its own workspace cleanly.
	resB := execSvc.Execute(ctxB, "fork_workspace", map[string]any{"repo": "demo", "purpose": "task b"}, workspace.ModeExec)
	if resB.IsError {
		t.Fatalf("fork B failed: %s", resB.Text)
	}
	wsB := resB.Telemetry.Workspace.ID
	if wsB == wsA {
		t.Fatalf("expected distinct workspace for session B, got %q", wsB)
	}

	// Session B cannot edit Session A's workspace.
	crossEdit := execSvc.Execute(ctxB, "edit_file", map[string]any{
		"workspace_id": wsA,
		"path":         "a.txt",
		"edits":        []any{map[string]any{"old_text": "hello", "new_text": "hijacked"}},
	}, workspace.ModeExec)
	if !crossEdit.IsError || crossEdit.Telemetry.ErrorCode != toolspec.ErrCodeSessionMismatch {
		t.Fatalf("expected E_SESSION_MISMATCH for cross-session edit, got %+v", crossEdit)
	}

	// Session A can edit its own workspace, and read-only inspection from B still succeeds.
	okEdit := execSvc.Execute(ctxA, "edit_file", map[string]any{
		"workspace_id": wsA,
		"path":         "a.txt",
		"edits":        []any{map[string]any{"old_text": "hello", "new_text": "world"}},
	}, workspace.ModeExec)
	if okEdit.IsError {
		t.Fatalf("expected owner edit to succeed, got %s", okEdit.Text)
	}
	okRead := execSvc.Execute(ctxB, "read_file", map[string]any{
		"workspace_id": wsA,
		"path":         "a.txt",
	}, workspace.ModeExec)
	if okRead.IsError {
		t.Fatalf("expected read-only inspection to succeed, got %s", okRead.Text)
	}

	// Evicting wsA cleans up its lease record.
	if err := reg.Delete(wsA); err != nil {
		t.Fatalf("reg.Delete: %v", err)
	}
	if _, ok := leaseStore.Get(wsA); ok {
		t.Fatal("expected evict hook to remove lease for evicted workspace")
	}
}

func TestTaskOwnerIsolationBlocksCrossSessionRemoteAndLocalAccess(t *testing.T) {
	dir := t.TempDir()
	reg := workspace.NewRegistry()
	wsRoot := filepath.Join(dir, "ws_a")
	if err := os.MkdirAll(wsRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_a",
		Repo:      "demo",
		Branch:    "feat/alpha",
		Purpose:   "alpha task",
		Root:      wsRoot,
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindSession,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	// Standalone remote task (sourceWSID == "") owned by session A.
	_, cancelRemote := context.WithCancel(context.Background())
	remoteTask, _, _, err := execSvc.tasks.reserveWithConflict("ssh:target1:standalone", "", []string{"sleep", "60"}, cancelRemote, false)
	if err != nil {
		t.Fatal(err)
	}
	remoteTask.setOwner(SessionOwner{SessionID: "mcp_A"})

	ctxA := WithSessionOwner(context.Background(), SessionOwner{SessionID: "mcp_A"})
	ctxB := WithSessionOwner(context.Background(), SessionOwner{SessionID: "mcp_B"})

	// Session B calling task_status or task_cancel with empty workspace_id must be denied!
	statusB := execSvc.Execute(ctxB, "task_status", map[string]any{"task_id": remoteTask.id}, workspace.ModeExec)
	if !statusB.IsError || statusB.Telemetry.ErrorCode != toolspec.ErrCodeSessionMismatch {
		t.Fatalf("expected E_SESSION_MISMATCH on cross-session remote task_status, got %+v", statusB)
	}
	cancelB := execSvc.Execute(ctxB, "task_cancel", map[string]any{"task_id": remoteTask.id}, workspace.ModeExec)
	if !cancelB.IsError || cancelB.Telemetry.ErrorCode != toolspec.ErrCodeSessionMismatch {
		t.Fatalf("expected E_SESSION_MISMATCH on cross-session remote task_cancel, got %+v", cancelB)
	}

	// Session A can poll and cancel its own standalone remote task.
	statusA := execSvc.Execute(ctxA, "task_status", map[string]any{"task_id": remoteTask.id}, workspace.ModeExec)
	if statusA.IsError {
		t.Fatalf("expected owner task_status to succeed, got %s", statusA.Text)
	}
	cancelA := execSvc.Execute(ctxA, "task_cancel", map[string]any{"task_id": remoteTask.id}, workspace.ModeExec)
	if cancelA.IsError {
		t.Fatalf("expected owner task_cancel to succeed, got %s", cancelA.Text)
	}

	// Local task metadata includes branch and purpose on status poll.
	_, cancelLocal := context.WithCancel(context.Background())
	localTask, _, _, err := execSvc.tasks.reserveWithConflict("ws_a", "ws_a", []string{"go", "test"}, cancelLocal, false)
	if err != nil {
		t.Fatal(err)
	}
	localTask.setOwner(SessionOwner{SessionID: "mcp_A"})
	localTask.setWorkspaceMeta("feat/alpha", "alpha task")
	pollLocal := execSvc.Execute(ctxA, "task_status", map[string]any{"workspace_id": "ws_a", "task_id": localTask.id}, workspace.ModeExec)
	if pollLocal.IsError {
		t.Fatalf("expected local task_status to succeed, got %s", pollLocal.Text)
	}
	if !strings.Contains(pollLocal.Text, `"branch": "feat/alpha"`) || !strings.Contains(pollLocal.Text, `"purpose": "alpha task"`) {
		t.Fatalf("expected branch and purpose in task_status output, got %s", pollLocal.Text)
	}
	cancelLocal()
}

func TestForkWorkspaceConcurrentSameOwnerSingleflight(t *testing.T) {
	dir := t.TempDir()
	reg := workspace.NewRegistry()
	leaseStore, err := NewLeaseStore(filepath.Join(dir, "ws-leases.json"))
	if err != nil {
		t.Fatal(err)
	}
	forker := &stubLeaseForker{reg: reg, dir: dir, delay: 40 * time.Millisecond}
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

	const n = 8
	results := make([]CallResult, n)
	ctx := WithSessionOwner(context.Background(), SessionOwner{SessionID: "mcp_parallel"})
	var wg sync.WaitGroup
	wg.Add(n)
	for i := range n {
		go func(idx int) {
			defer wg.Done()
			results[idx] = execSvc.Execute(ctx, "fork_workspace", map[string]any{
				"repo":    "demo",
				"purpose": "concurrent fork",
			}, workspace.ModeExec)
		}(i)
	}
	wg.Wait()

	if got := forker.count.Load(); got != 1 {
		t.Fatalf("expected exactly 1 underlying fork for concurrent retries, got %d", got)
	}
	var firstWS string
	reusedCount := 0
	for i, res := range results {
		if res.IsError {
			t.Fatalf("call %d failed: %s", i, res.Text)
		}
		if firstWS == "" {
			firstWS = res.Telemetry.Workspace.ID
		} else if res.Telemetry.Workspace.ID != firstWS {
			t.Fatalf("call %d got workspace %q, want %q", i, res.Telemetry.Workspace.ID, firstWS)
		}
		var body map[string]any
		if err := json.Unmarshal([]byte(res.Text), &body); err != nil {
			t.Fatalf("call %d bad json: %v", i, err)
		}
		if body["reused"] == true {
			reusedCount++
		}
	}
	if reusedCount != n-1 {
		t.Fatalf("expected %d reused calls, got %d", n-1, reusedCount)
	}
	leaseStore.ownerMu.Lock()
	leftoverLocks := len(leaseStore.ownerLocks)
	leaseStore.ownerMu.Unlock()
	if leftoverLocks != 0 {
		t.Fatalf("expected 0 leaked ownerLocks, got %d", leftoverLocks)
	}
}

func TestStrictLeaseHandleProtectsStatelessWorkspaces(t *testing.T) {
	dir := t.TempDir()
	leasePath := filepath.Join(dir, "ws-leases.json")
	reg := workspace.NewRegistry()
	leaseStore, err := NewLeaseStore(leasePath)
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

	// Completely stateless caller (no SessionID, no ClientSessionID).
	forkRes := execSvc.Execute(context.Background(), "fork_workspace", map[string]any{
		"repo":         "demo",
		"purpose":      "strict stateless",
		"strict_lease": true,
	}, workspace.ModeExec)
	if forkRes.IsError {
		t.Fatalf("strict fork failed: %s", forkRes.Text)
	}

	// Verify redact.Redactor does NOT scrub lease_handle before returning to the caller.
	redacted := redact.NewRedactor().RedactString(forkRes.Text)
	var body map[string]any
	if err := json.Unmarshal([]byte(redacted), &body); err != nil {
		t.Fatalf("unmarshal redacted fork response: %v", err)
	}
	wsID, _ := body["workspace_id"].(string)
	handle, _ := body["lease_handle"].(string)
	if !strings.HasPrefix(handle, "wlh_") || len(handle) < 20 {
		t.Fatalf("expected intact wlh_ lease_handle after redaction, got %q (raw=%s)", handle, redacted)
	}

	// Persisted ws-leases.json must store only the SHA-256 hash, never plaintext wlh_.
	diskRaw, err := os.ReadFile(leasePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(diskRaw), handle) || !strings.Contains(string(diskRaw), "lease_handle_hash") {
		t.Fatalf("expected only hashed lease_handle on disk, got %s", string(diskRaw))
	}

	// Reload LeaseStore to confirm strict_lease survives restart.
	reloaded, err := NewLeaseStore(leasePath)
	if err != nil {
		t.Fatal(err)
	}
	execSvc.leases = reloaded

	// Missing and wrong lease_handle must fail with E_SESSION_MISMATCH even with empty SessionOwner.
	for _, tc := range []struct {
		name   string
		handle string
	}{
		{"missing", ""},
		{"wrong", "wlh_00000000000000000000000000000000"},
	} {
		args := map[string]any{
			"workspace_id": wsID,
			"path":         "a.txt",
			"edits":        []any{map[string]any{"old_text": "hello", "new_text": "bad"}},
		}
		if tc.handle != "" {
			args["lease_handle"] = tc.handle
		}
		res := execSvc.Execute(context.Background(), "edit_file", args, workspace.ModeExec)
		if !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeSessionMismatch {
			t.Fatalf("%s handle: expected E_SESSION_MISMATCH, got %+v", tc.name, res)
		}
	}

	// Valid lease_handle succeeds even with a completely stateless caller.
	okRes := execSvc.Execute(context.Background(), "edit_file", map[string]any{
		"workspace_id": wsID,
		"path":         "a.txt",
		"edits":        []any{map[string]any{"old_text": "hello", "new_text": "strict-ok"}},
		"lease_handle": handle,
	}, workspace.ModeExec)
	if okRes.IsError {
		t.Fatalf("expected valid lease_handle edit to succeed, got %s", okRes.Text)
	}

	// Background task on strict_lease workspace enforces lease_handle on status and cancel.
	task, _, _, err := execSvc.tasks.reserveWithConflict(wsID, wsID, []string{"go", "test"}, func() {}, false)
	if err != nil {
		t.Fatal(err)
	}
	close(task.done)
	badPoll := execSvc.Execute(context.Background(), "task_status", map[string]any{"workspace_id": wsID, "task_id": task.id}, workspace.ModeExec)
	if !badPoll.IsError || badPoll.Telemetry.ErrorCode != toolspec.ErrCodeSessionMismatch {
		t.Fatalf("expected E_SESSION_MISMATCH on task_status without lease_handle, got %+v", badPoll)
	}
	okPoll := execSvc.Execute(context.Background(), "task_status", map[string]any{"workspace_id": wsID, "task_id": task.id, "lease_handle": handle}, workspace.ModeExec)
	if okPoll.IsError {
		t.Fatalf("expected task_status with valid lease_handle to succeed, got %s", okPoll.Text)
	}
	badKill := execSvc.Execute(context.Background(), "task_cancel", map[string]any{"workspace_id": wsID, "task_id": task.id, "lease_handle": "wlh_bad"}, workspace.ModeExec)
	if !badKill.IsError || badKill.Telemetry.ErrorCode != toolspec.ErrCodeSessionMismatch {
		t.Fatalf("expected E_SESSION_MISMATCH on task_cancel with wrong lease_handle, got %+v", badKill)
	}
	okKill := execSvc.Execute(context.Background(), "task_cancel", map[string]any{"workspace_id": wsID, "task_id": task.id, "lease_handle": handle}, workspace.ModeExec)
	if okKill.IsError {
		t.Fatalf("expected task_cancel with valid lease_handle to succeed, got %s", okKill.Text)
	}
}

func TestSessionOwnerNormalizationNoPrefixCollisionAndUTF8Safe(t *testing.T) {
	prefix := strings.Repeat("a", maxOwnerClientIDLen)
	o1 := SessionOwner{ClientSessionID: prefix + "1"}
	o2 := SessionOwner{ClientSessionID: prefix + "2"}
	if !o1.ConflictsWith(o2) {
		t.Fatalf("expected over-long client IDs differing after %d bytes to conflict, got o1=%+v o2=%+v", maxOwnerClientIDLen, o1.Normalize(), o2.Normalize())
	}
	if o1.MatchesOwner(o2) {
		t.Fatal("expected over-long client IDs differing after maxLen not to match")
	}
	if !o1.MatchesOwner(o1) {
		t.Fatal("expected identical over-long client IDs to match deterministically")
	}

	utf8ID := strings.Repeat("界", 30)
	norm := SessionOwner{ClientSessionID: utf8ID}.Normalize()
	if len(norm.ClientSessionID) > maxOwnerClientIDLen || !strings.HasPrefix(norm.ClientSessionID, "h_") {
		t.Fatalf("expected hashed ASCII ID for over-long UTF-8 input, got %q", norm.ClientSessionID)
	}
}

func TestLeaseMixedSessionAndClientIDLockAndReuse(t *testing.T) {
	dir := t.TempDir()
	reg := workspace.NewRegistry()
	leaseStore, err := NewLeaseStore(filepath.Join(dir, "ws-leases.json"))
	if err != nil {
		t.Fatal(err)
	}
	forker := &stubLeaseForker{reg: reg, dir: dir, delay: 30 * time.Millisecond}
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

	// Concurrent calls from same transport session, one carrying ClientSessionID and one without.
	ctxOnlySID := WithSessionOwner(context.Background(), SessionOwner{SessionID: "mcp_mix"})
	ctxBoth := WithSessionOwner(context.Background(), SessionOwner{SessionID: "mcp_mix", ClientSessionID: "gem_mix"})
	var r1, r2 CallResult
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		r1 = execSvc.Execute(ctxOnlySID, "fork_workspace", map[string]any{"repo": "demo", "purpose": "mix 1"}, workspace.ModeExec)
	}()
	go func() {
		defer wg.Done()
		r2 = execSvc.Execute(ctxBoth, "fork_workspace", map[string]any{"repo": "demo", "purpose": "mix 2"}, workspace.ModeExec)
	}()
	wg.Wait()

	if r1.IsError || r2.IsError {
		t.Fatalf("expected both mixed calls to succeed, got r1=%+v r2=%+v", r1, r2)
	}
	if got := forker.count.Load(); got != 1 {
		t.Fatalf("expected mixed SessionID/ClientSessionID concurrent forks to serialize to 1 fork, got %d", got)
	}
	if r1.Telemetry.Workspace.ID != r2.Telemetry.Workspace.ID {
		t.Fatalf("expected identical workspace ID, got %q vs %q", r1.Telemetry.Workspace.ID, r2.Telemetry.Workspace.ID)
	}
	leaseStore.ownerMu.Lock()
	leftover := len(leaseStore.ownerLocks)
	leaseStore.ownerMu.Unlock()
	if leftover != 0 {
		t.Fatalf("expected 0 leaked ownerLocks, got %d", leftover)
	}
}

func TestStrictLeaseRejectsSilentDowngradeAndCleansOrphanOnBindFailure(t *testing.T) {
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

	ctx := WithSessionOwner(context.Background(), SessionOwner{SessionID: "mcp_upgrade"})
	first := execSvc.Execute(ctx, "fork_workspace", map[string]any{"repo": "demo", "purpose": "non-strict"}, workspace.ModeExec)
	if first.IsError {
		t.Fatalf("first fork failed: %s", first.Text)
	}
	// Requesting strict_lease=true without force_new=true must NOT silently reuse a non-strict workspace.
	upgrade := execSvc.Execute(ctx, "fork_workspace", map[string]any{"repo": "demo", "purpose": "upgrade", "strict_lease": true}, workspace.ModeExec)
	if !upgrade.IsError || upgrade.Telemetry.ErrorCode != toolspec.ErrCodeSessionMismatch {
		t.Fatalf("expected E_SESSION_MISMATCH rejecting silent strict_lease downgrade, got %+v", upgrade)
	}

	// Simulate lease persistence failure (point store path at an existing directory).
	badPath := filepath.Join(dir, "bad-dir")
	if err := os.MkdirAll(badPath, 0o700); err != nil {
		t.Fatal(err)
	}
	failStore, err := NewLeaseStore("")
	if err != nil {
		t.Fatal(err)
	}
	failStore.path = badPath
	execSvc.leases = failStore

	res := execSvc.Execute(context.Background(), "fork_workspace", map[string]any{
		"repo":         "demo",
		"purpose":      "orphan-check",
		"strict_lease": true,
	}, workspace.ModeExec)
	if !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeInternal {
		t.Fatalf("expected E_INTERNAL when strict lease Bind fails, got %+v", res)
	}
	if _, err := reg.Get("ws_sess_2"); err == nil {
		t.Fatal("expected orphaned workspace ws_sess_2 to be deleted when strict lease Bind fails")
	}
}

func TestLeaseStoreCorruptFailsClosedAndPruneMissing(t *testing.T) {
	dir := t.TempDir()
	corruptPath := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewLeaseStore(corruptPath); err == nil {
		t.Fatal("expected NewLeaseStore to fail closed on corrupt JSON")
	}

	reg := workspace.NewRegistry()
	now := time.Now().UTC()
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_live",
		Repo:      "demo",
		Branch:    "main",
		Root:      dir,
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindSession,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_expired",
		Repo:      "demo",
		Branch:    "main",
		Root:      dir,
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindSession,
		CreatedAt: now.Add(-2 * time.Hour),
		ExpiresAt: now.Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	storePath := filepath.Join(dir, "leases.json")
	store, err := NewLeaseStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Bind(WorkspaceLease{WorkspaceID: "ws_live", Owner: SessionOwner{SessionID: "s1"}})
	_ = store.Bind(WorkspaceLease{WorkspaceID: "ws_expired", Owner: SessionOwner{SessionID: "s2"}})
	_ = store.Bind(WorkspaceLease{WorkspaceID: "ws_missing", Owner: SessionOwner{SessionID: "s3"}})

	pruned, err := store.PruneMissing(reg)
	if err != nil || pruned != 2 {
		t.Fatalf("expected 2 pruned leases, got pruned=%d err=%v", pruned, err)
	}
	if _, ok := store.Get("ws_live"); !ok {
		t.Fatal("expected ws_live lease to remain")
	}
	reloaded, err := NewLeaseStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reloaded.Get("ws_missing"); ok {
		t.Fatal("expected ws_missing to stay pruned after reload")
	}
}

func TestMaskLeaseHandlesAndArgs(t *testing.T) {
	const handle = "wlh_0123456789abcdef0123456789abcdef"
	in := `{"workspace_id":"ws_1","lease_handle":"` + handle + `"}`
	out := MaskLeaseHandles(in)
	if strings.Contains(out, handle) || !strings.Contains(out, "[MASKED_HANDLE]") {
		t.Fatalf("expected handle masked, got %s", out)
	}
	orig := map[string]any{"workspace_id": "ws_1", "lease_handle": handle}
	masked := MaskLeaseHandleArgs(orig)
	if masked["lease_handle"] != "[MASKED_HANDLE]" {
		t.Fatalf("expected masked lease_handle arg, got %+v", masked)
	}
	if orig["lease_handle"] != handle {
		t.Fatal("MaskLeaseHandleArgs must not mutate original map")
	}
}
