package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/dervgen/graft-common/workspace"
)

func TestParseExecWorkerModeAndDaemonFlags(t *testing.T) {
	if m, err := ParseExecWorkerMode(""); err != nil || m != ExecWorkerModeInline {
		t.Fatalf("empty mode: got (%q, %v), want (inline, nil)", m, err)
	}
	if m, err := ParseExecWorkerMode("INLINE"); err != nil || m != ExecWorkerModeInline {
		t.Fatalf("INLINE mode: got (%q, %v), want (inline, nil)", m, err)
	}
	if m, err := ParseExecWorkerMode("isolated"); err != nil || m != ExecWorkerModeIsolated {
		t.Fatalf("isolated mode: got (%q, %v), want (isolated, nil)", m, err)
	}
	if _, err := ParseExecWorkerMode("remote"); err == nil {
		t.Fatal("expected invalid exec-worker mode to fail")
	}

	pm, em, rest, err := ParseDaemonSupervisorFlags([]string{"--config", "/tmp/a.json", "--exec-worker=isolated", "--process-mode", "supervised", "--log-level=debug"})
	if err != nil {
		t.Fatalf("ParseDaemonSupervisorFlags: %v", err)
	}
	if pm != "supervised" || em != ExecWorkerModeIsolated {
		t.Fatalf("unexpected modes: pm=%q em=%q", pm, em)
	}
	if !slices.Equal(rest, []string{"--config", "/tmp/a.json", "--log-level=debug"}) {
		t.Fatalf("unexpected remaining args: %v", rest)
	}

	if _, _, _, err := ParseDaemonSupervisorFlags([]string{"--exec-worker"}); err == nil {
		t.Fatal("expected missing --exec-worker value to error")
	}
	if _, _, _, err := ParseDaemonSupervisorFlags([]string{"--exec-worker=bogus"}); err == nil {
		t.Fatal("expected invalid --exec-worker value to error")
	}
	if _, _, _, err := ParseDaemonSupervisorFlags([]string{"--process-mode=bogus"}); err == nil {
		t.Fatal("expected invalid --process-mode value to error")
	}
}

// TestExecWorkerHelperProcess is invoked as a subprocess by TestExecWorkerLifecycleRestartReattachAndShutdown.
func TestExecWorkerHelperProcess(t *testing.T) {
	if os.Getenv("GRAFT_TEST_EXEC_WORKER_HELPER") != "1" {
		return
	}
	exe, _ := os.Executable()
	if err := RunExecWorkerLoop(os.Stdin, os.Stdout, "1.13.0-test", exe); err != nil {
		os.Exit(2)
	}
	os.Exit(0)
}

func TestExecWorkerLifecycleRestartReattachAndShutdown(t *testing.T) {
	t.Setenv("GRAFT_TEST_EXEC_WORKER_HELPER", "1")
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	stateDir := t.TempDir()
	mgr := NewExecWorkerManager(ExecWorkerConfig{
		Executable:       exe,
		Subcommand:       []string{"-test.run=^TestExecWorkerHelperProcess$"},
		StateDir:         stateDir,
		Version:          "1.13.0-test",
		HangPingInterval: 200 * time.Millisecond,
		HangTimeout:      2 * time.Second,
		HandshakeTimeout: 5 * time.Second,
		ShutdownTimeout:  3 * time.Second,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := mgr.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	firstPID := mgr.PID()
	if firstPID <= 0 {
		t.Fatalf("expected positive exec worker PID, got %d", firstPID)
	}
	st := mgr.Status()
	if st.Role != "exec" || st.State != "running" || st.WorkerVersion != "1.13.0-test" {
		t.Fatalf("unexpected running status: %+v", st)
	}

	// Register tasks and verify reattach contract & persisted exec-worker.json.
	if err := mgr.RegisterTask(ctx, "task_alpha"); err != nil {
		t.Fatalf("RegisterTask alpha: %v", err)
	}
	if err := mgr.RegisterTask(ctx, "task_beta"); err != nil {
		t.Fatalf("RegisterTask beta: %v", err)
	}
	reattached, err := mgr.ReattachTasks(ctx)
	if err != nil {
		t.Fatalf("ReattachTasks: %v", err)
	}
	if !slices.Equal(reattached, []string{"task_alpha", "task_beta"}) {
		t.Fatalf("expected [task_alpha task_beta], got %v", reattached)
	}
	meta, err := ReadExecWorkerMetadata(stateDir)
	if err != nil {
		t.Fatalf("ReadExecWorkerMetadata: %v", err)
	}
	if meta.PID != firstPID || !slices.Equal(meta.ActiveTaskIDs, []string{"task_alpha", "task_beta"}) {
		t.Fatalf("unexpected persisted metadata: %+v", meta)
	}

	if err := mgr.CompleteTask(ctx, "task_alpha"); err != nil {
		t.Fatalf("CompleteTask alpha: %v", err)
	}
	reattached2, err := mgr.ReattachTasks(ctx)
	if err != nil {
		t.Fatalf("ReattachTasks after complete: %v", err)
	}
	if !slices.Equal(reattached2, []string{"task_beta"}) {
		t.Fatalf("expected [task_beta], got %v", reattached2)
	}

	// Restart exec worker and wait for a new PID to come online.
	if err := mgr.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	restartedPID := 0
	for time.Now().Before(deadline) {
		pid := mgr.PID()
		if pid > 0 && pid != firstPID {
			restartedPID = pid
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if restartedPID == 0 {
		t.Fatalf("expected exec worker to relaunch with a new PID (old=%d)", firstPID)
	}

	// Clean process-group shutdown must exit cleanly and remove exec-worker.json.
	if err := mgr.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if mgr.Status().State != "stopped" {
		t.Fatalf("expected stopped state after Stop, got %+v", mgr.Status())
	}
	if _, err := ReadExecWorkerMetadata(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected exec-worker.json removed after Stop, got err=%v", err)
	}
}

func TestLocalAPI_WorkersRoleRestartAndStatusDependencies(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "agent.json")
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(tmp, "data")
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	gitStore, err := NewGitHostStore(filepath.Join(tmp, "state"))
	if err != nil {
		t.Fatal(err)
	}
	const tok = "test-local-api-workers-role-token-123"
	srv, err := NewLocalAPIServer(cfgPath, tok, "1.13.0", true, gitStore)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := NewRunner(Config{ConsoleURL: "https://console.example.com", DataDir: cfg.DataDir, MaxMode: "read"}, "gagt1_"+"workerrole123456", "1.13.0", stubExec{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner.Dependencies().RecordSuccess("github")
	dc := NewDaemonController(cfgPath, cfg, runner, nil)
	srv.SetDaemonController(dc)

	var mu sync.Mutex
	var roles []string
	srv.SetWorkerRestartByRoleHandler(func(role string) error {
		mu.Lock()
		roles = append(roles, role)
		mu.Unlock()
		return nil
	})
	h := srv.Handler()
	auth := "Bearer " + tok

	// GET /local/v1/status exposes dependencies and supervised=true.
	stReq := httptest.NewRequest(http.MethodGet, "/local/v1/status", nil)
	stReq.Header.Set("Authorization", auth)
	stRec := httptest.NewRecorder()
	h.ServeHTTP(stRec, stReq)
	if stRec.Code != http.StatusOK {
		t.Fatalf("status failed %d: %s", stRec.Code, stRec.Body.String())
	}
	var statusResp struct {
		Dependencies map[string]any `json:"dependencies"`
		Supervised   bool           `json:"supervised"`
	}
	if err := json.Unmarshal(stRec.Body.Bytes(), &statusResp); err != nil {
		t.Fatal(err)
	}
	if !statusResp.Supervised {
		t.Fatal("expected supervised=true when worker restart handler is registered")
	}
	if _, ok := statusResp.Dependencies["github"]; !ok {
		t.Fatalf("expected github dependency in /local/v1/status, got %+v", statusResp.Dependencies)
	}

	// POST /local/v1/workers/core/restart & /exec/restart succeed.
	for _, role := range []string{"core", "exec"} {
		req := httptest.NewRequest(http.MethodPost, "/local/v1/workers/"+role+"/restart", nil)
		req.Header.Set("Authorization", auth)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("restart role=%s failed %d: %s", role, rec.Code, rec.Body.String())
		}
	}
	// Invalid role returns 400.
	badReq := httptest.NewRequest(http.MethodPost, "/local/v1/workers/unknown/restart", nil)
	badReq.Header.Set("Authorization", auth)
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid worker role, got %d: %s", badRec.Code, badRec.Body.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(roles, []string{"core", "exec"}) {
		t.Fatalf("expected restarted roles [core exec], got %v", roles)
	}
}

func TestWorkdirModelConvergenceWithGraftCommon(t *testing.T) {
	if !errors.Is(ErrWorkdirNotFound, workspace.ErrWorkdirNotFound) {
		t.Fatal("ErrWorkdirNotFound must alias workspace.ErrWorkdirNotFound")
	}
	if !errors.Is(ErrWorktreeDirty, workspace.ErrWorktreeDirty) {
		t.Fatal("ErrWorktreeDirty must alias workspace.ErrWorktreeDirty")
	}
	if !errors.Is(ErrSandboxDiskLow, workspace.ErrSandboxDiskLow) {
		t.Fatal("ErrSandboxDiskLow must alias workspace.ErrSandboxDiskLow")
	}
	if StorageBackendGitWorktree != workspace.StorageBackendGitWorktree {
		t.Fatal("StorageBackendKind must alias workspace.StorageBackendKind")
	}
	wd := ManagedWorkdir{
		ID:      "wd_0123456789ab",
		Purpose: "convergence",
		Mode:    workspace.ModeExec,
		Root:    "/tmp/wd",
		RoMounts: map[string]ManagedRoMount{
			"common": {Alias: "common", Repo: "dervgen/graft-common", PinnedHeadSHA: "abc123", Root: "/tmp/ro"},
		},
		Worktrees: map[string]ManagedWorktree{
			"client": {ID: "wt_0123456789ab", WorkdirID: "wd_0123456789ab", Alias: "client", Repo: "dervgen/graft-client", Branch: "feat/x", Backend: StorageBackendReflinkShared, Root: "/tmp/wt"},
		},
	}
	conv := wd.ToWorkspaceWorkdir()
	if conv.ID != wd.ID || conv.Worktrees["client"].Backend != workspace.StorageBackendReflinkShared || conv.RoMounts["common"].BaseSHA != "abc123" {
		t.Fatalf("unexpected ToWorkspaceWorkdir result: %+v", conv)
	}
}
