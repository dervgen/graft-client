package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-client/internal/telemetry"
	"github.com/dervgen/graft-client/internal/workspace"
)

type spyGitHubListBridge struct {
	GitHubBridge
	lastLimit int
}

func (s *spyGitHubListBridge) ListRepos(_ context.Context, req GitHubListReposRequest) ([]GitHubRepoSummary, error) {
	s.lastLimit = req.Limit
	return []GitHubRepoSummary{}, nil
}

type spyRemoteRunner struct {
	RemoteRunnerBridge
	started chan struct{}
	release chan struct{}
}

func (s *spyRemoteRunner) ListSSHTargets() ([]remoterun.SSHTargetSummary, string) {
	return []remoterun.SSHTargetSummary{
		{ID: "t1", Name: "Target 1", Host: "100.64.0.4", Port: 22, User: "root", OS: "linux"},
	}, "/usr/bin/ssh"
}

func (s *spyRemoteRunner) ValidateSSHExec(targetID string, _ []string) (remoterun.SSHTargetSummary, error) {
	return remoterun.SSHTargetSummary{ID: targetID, Name: "Target 1", Host: "100.64.0.4", Port: 22, User: "root", OS: "linux"}, nil
}

func (s *spyRemoteRunner) PrepareSSHExecCmd(ctx context.Context, _, _, _, _ string, _ []string) (*exec.Cmd, func(), error) {
	cmd := exec.CommandContext(ctx, "sh", "-c", "sleep 5")
	return cmd, func() {}, nil
}

func (s *spyRemoteRunner) SyncWorkspaceToSSH(_ context.Context, _, _ string, _ []remoterun.SyncSource, _ bool) (string, remoterun.SyncManifest, error) {
	if s.started != nil {
		select {
		case s.started <- struct{}{}:
		default:
		}
	}
	if s.release != nil {
		<-s.release
	}
	return "", remoterun.SyncManifest{}, nil
}

func TestPlan0013_ToolchainMountsCaseInsensitiveAndRecursive(t *testing.T) {
	blocked := buildBlockedToolchainRoots(toolchainProbeEnv{DataDir: "/custom/graft-data"})
	for _, path := range []string{
		"/custom/graft-data/state/secret.enc",
		"/opt/tool/.ENV",
		"/opt/tool/.SSH/id_rsa",
		"/opt/tool/ID_RSA",
		"/opt/tool/server.PEM",
		"/opt/tool/service-credentials.json",
		"/opt/tool/secret.key",
	} {
		if !isBlockedToolchainPath(path, blocked) {
			t.Errorf("expected isBlockedToolchainPath(%q) = true", path)
		}
	}

	// Verify BuildBwrapArgsWithOptions actually threads DataDir (not just buildBlockedToolchainRoots).
	dataDir := t.TempDir()
	wsDir := t.TempDir()
	stateBin := filepath.Join(dataDir, "state", "bin")
	if err := os.MkdirAll(stateBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateBin, "fake-tool"), []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", stateBin+":"+os.Getenv("PATH"))
	bwrapArgs, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot:          wsDir,
		DataDir:         dataDir,
		AllowedCommands: []string{"fake-tool"},
		Argv:            []string{"fake-tool"},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions: %v", err)
	}
	joinedArgs := strings.Join(bwrapArgs, "\n")
	if strings.Contains(joinedArgs, stateBin) {
		t.Fatalf("expected DataDir/state/bin blocked from bwrap mounts via DataDir wiring, got:\n%s", joinedArgs)
	}

	// Depth-1 sensitive credentials must be caught; depth-1 public CA bundle must be allowed.
	for _, fname := range []string{"server.key", "server.pem", "service-credentials.json", "id_ecdsa", "id_dsa"} {
		root := t.TempDir()
		sub := filepath.Join(root, "sub")
		if err := os.MkdirAll(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sub, fname), []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
		if !dirContainsSensitiveEntries(root) {
			t.Errorf("expected dirContainsSensitiveEntries to flag depth-1 %s", fname)
		}
	}

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sub", ".ssh"), 0o700); err != nil {
		t.Fatalf("mkdir nested .ssh: %v", err)
	}
	if !dirContainsSensitiveEntries(root) {
		t.Fatalf("expected dirContainsSensitiveEntries to detect nested .ssh directory")
	}

	cleanRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cleanRoot, "sub"), 0o755); err != nil {
		t.Fatalf("mkdir clean sub: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cleanRoot, "sub", "cacert.pem"), []byte("cert"), 0o644); err != nil {
		t.Fatalf("write cacert.pem: %v", err)
	}
	if dirContainsSensitiveEntries(cleanRoot) {
		t.Fatalf("expected depth-1 public cacert.pem not to be false-positively flagged")
	}

	// readShebangInterpreter must reject symlinks via os.OpenRoot + O_NOFOLLOW.
	shebangDir := t.TempDir()
	realScript := filepath.Join(shebangDir, "real.sh")
	if err := os.WriteFile(realScript, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	symScript := filepath.Join(shebangDir, "link.sh")
	if err := os.Symlink(realScript, symScript); err != nil {
		t.Fatal(err)
	}
	if got := readShebangInterpreter(symScript); got != "" {
		t.Fatalf("expected readShebangInterpreter to reject symlink, got %q", got)
	}
	if got := readShebangInterpreter(realScript); got != "/bin/sh" {
		t.Fatalf("expected readShebangInterpreter(real.sh) = /bin/sh, got %q", got)
	}
}

func TestPlan0013_RemoteExecSemIndependentAndPreflightOnlyGuard(t *testing.T) {
	dataDir := t.TempDir()
	wsDir := filepath.Join(dataDir, "workspaces", "wt_p13")
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}
	reg := workspace.NewRegistry()
	ws := workspace.Workspace{
		ID:   "wt_p13",
		Repo: "repo",
		Root: wsDir,
		Mode: workspace.ModeExec,
	}
	if err := reg.Register(ws); err != nil {
		t.Fatalf("Register: %v", err)
	}
	m := telemetry.NewMetrics()
	m.ExecSlotsInUse.Set(0)
	spyGH := &spyGitHubListBridge{}
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:           reg,
		GitHub:             spyGH,
		Metrics:            m,
		MaxMode:            workspace.ModeExec,
		MaxExecConcurrency: 2,
		Capabilities:       CapabilityPolicy{AllowMCPGitHub: true, AllowMCPSSH: true},
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	// Saturate local execSem completely and verify remoteExecSem still acquires immediately
	// without touching local ExecSlotsInUse metric.
	execSvc.execSem <- struct{}{}
	execSvc.execSem <- struct{}{}
	release, _, errRes, ok := execSvc.acquireRemoteExecSlot(context.Background(), 0, "ssh_exec")
	<-execSvc.execSem
	<-execSvc.execSem
	if !ok {
		t.Fatalf("expected remoteExecSem independent of saturated local execSem, got %+v", errRes)
	}
	var metricsBuf bytes.Buffer
	if err := m.Registry.RenderText(&metricsBuf); err != nil {
		t.Fatalf("RenderText: %v", err)
	}
	if !strings.Contains(metricsBuf.String(), "graft_exec_slots_in_use 0") {
		t.Fatalf("expected local ExecSlotsInUse untouched by remote slot, got:\n%s", metricsBuf.String())
	}
	release()

	// Verify execGitHubSubmitPR rejects preflight_only=true if invoked directly bypassing mcp.Server.
	res := execSvc.execGitHubSubmitPR(context.Background(), ws, map[string]any{
		"title":          "Should not submit",
		"preflight_only": true,
	})
	if !res.IsError || res.Telemetry.ErrorCode != ErrCodeInvalidParams {
		t.Fatalf("expected E_INVALID_PARAMS for direct preflight_only=true, got %+v", res)
	}

	// Verify github_list_repos caps at 128 (not 100).
	_ = execSvc.execGitHubListRepos(context.Background(), map[string]any{"limit": 128})
	if spyGH.lastLimit != 128 {
		t.Fatalf("expected limit 128 passed to ListRepos, got %d", spyGH.lastLimit)
	}
	_ = execSvc.execGitHubListRepos(context.Background(), map[string]any{"limit": 500})
	if spyGH.lastLimit != 128 {
		t.Fatalf("expected limit clamped to 128, got %d", spyGH.lastLimit)
	}
}

func TestPlan0013_RemoteExecReportsBusyBeforeSlotWaitAndAbortsOnFullSlot(t *testing.T) {
	wsDir := t.TempDir()
	wsDir2 := t.TempDir()
	reg := workspace.NewRegistry()
	for _, ws := range []workspace.Workspace{
		{ID: "wt_busy", Repo: "repo", Root: wsDir, Mode: workspace.ModeExec},
		{ID: "wt_full", Repo: "repo2", Root: wsDir2, Mode: workspace.ModeExec},
	} {
		if err := reg.Register(ws); err != nil {
			t.Fatalf("Register(%s): %v", ws.ID, err)
		}
	}
	spy := &spyRemoteRunner{
		started: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:           reg,
		RemoteRunner:       spy,
		MaxMode:            workspace.ModeExec,
		MaxExecConcurrency: 1,
		Capabilities:       CapabilityPolicy{AllowMCPSSH: true},
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	// First call starts detached and holds the task key.
	first := execSvc.Execute(context.Background(), "ssh_exec", map[string]any{
		"workspace_id": "wt_busy",
		"target_id":    "t1",
		"argv":         []any{"go", "version"},
		"wait_seconds": 0,
	}, workspace.ModeExec)
	if first.IsError {
		t.Fatalf("first ssh_exec failed: %+v", first)
	}
	<-spy.started

	// Saturate all remaining remoteExecSem slots (first call already holds 1);
	// duplicate call on wt_busy must still fail fast with E_BUSY_TASK.
	filled := 0
fillLoop:
	for i := 0; i < cap(execSvc.remoteExecSem); i++ {
		select {
		case execSvc.remoteExecSem <- struct{}{}:
			filled++
		default:
			break fillLoop
		}
	}
	second := execSvc.Execute(context.Background(), "ssh_exec", map[string]any{
		"workspace_id": "wt_busy",
		"target_id":    "t1",
		"argv":         []any{"go", "version"},
		"wait_seconds": 0,
	}, workspace.ModeExec)

	// Separate workspace hitting full remoteExecSem must abort its reserved task (no phantom failed entry).
	fullRes := execSvc.Execute(context.Background(), "ssh_exec", map[string]any{
		"workspace_id": "wt_full",
		"target_id":    "t1",
		"argv":         []any{"go", "version"},
		"wait_seconds": 0,
	}, workspace.ModeExec)
	for i := 0; i < filled; i++ {
		<-execSvc.remoteExecSem
	}
	close(spy.release)
	if !second.IsError || second.Telemetry.ErrorCode != ErrCodeBusyTask {
		t.Fatalf("expected E_BUSY_TASK even when remoteExecSem is full, got code=%s text=%s", second.Telemetry.ErrorCode, second.Text)
	}
	if !fullRes.IsError || fullRes.Telemetry.ErrorCode != ErrCodeExecSlotsFull {
		t.Fatalf("expected E_EXEC_SLOTS_FULL on wt_full, got code=%s text=%s", fullRes.Telemetry.ErrorCode, fullRes.Text)
	}
	foundBusyTask := false
	execSvc.tasks.mu.Lock()
	for _, task := range execSvc.tasks.tasks {
		if task.sourceWSID == "wt_busy" {
			foundBusyTask = true
		}
		if task.sourceWSID == "wt_full" {
			execSvc.tasks.mu.Unlock()
			t.Fatalf("expected aborted slot-full task for wt_full not retained in task registry, found %+v", task)
		}
	}
	execSvc.tasks.mu.Unlock()
	if !foundBusyTask {
		t.Fatal("expected first active task for wt_busy still tracked")
	}
}

func TestPlan0013_EditDeleteReportsRealSizeAboveMaxEditableBytes(t *testing.T) {
	wsDir := t.TempDir()
	reg := workspace.NewRegistry()
	ws := workspace.Workspace{ID: "wt_del", Repo: "repo", Root: wsDir, Mode: workspace.ModeWrite}
	if err := reg.Register(ws); err != nil {
		t.Fatalf("Register: %v", err)
	}
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeWrite})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	wantSize := int64(maxEditableBytes + 123)
	data := bytes.Repeat([]byte("a"), int(wantSize))
	for _, includeDiff := range []bool{false, true} {
		if err := os.WriteFile(filepath.Join(wsDir, "big.bin"), data, 0o644); err != nil {
			t.Fatalf("write big.bin: %v", err)
		}
		res := execSvc.execEditDeleteLocked(ws, "big.bin", includeDiff)
		if res.IsError {
			t.Fatalf("execEditDeleteLocked(includeDiff=%v) failed: %s", includeDiff, res.Text)
		}
		var out struct {
			BytesRemoved int64 `json:"bytes_removed"`
		}
		if err := json.Unmarshal([]byte(res.Text), &out); err != nil {
			t.Fatalf("decode delete payload: %v", err)
		}
		if out.BytesRemoved != wantSize {
			t.Fatalf("includeDiff=%v bytes_removed = %d, want %d", includeDiff, out.BytesRemoved, wantSize)
		}
	}
}

func TestPlan0013_RepoContractAndPreflightRejectFIFO(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("FIFO test runs on linux")
	}
	wsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsDir, ".agents"), 0o755); err != nil {
		t.Fatalf("mkdir .agents: %v", err)
	}
	contractFIFO := filepath.Join(wsDir, RepoContractRelPath)
	if err := syscall.Mkfifo(contractFIFO, 0o600); err != nil {
		t.Fatalf("mkfifo contract: %v", err)
	}
	if _, ok := LoadRepoContract(wsDir); ok {
		t.Fatal("expected LoadRepoContract to reject FIFO without hanging")
	}

	mdFIFO := filepath.Join(wsDir, "notes.md")
	if err := syscall.Mkfifo(mdFIFO, 0o600); err != nil {
		t.Fatalf("mkfifo md: %v", err)
	}
	if cites := ScanBlindCitations(wsDir, []string{"notes.md"}, nil); len(cites) != 0 {
		t.Fatalf("expected ScanBlindCitations to skip FIFO, got %v", cites)
	}
	if _, _, ok := ComputeWorktreeFingerprint(context.Background(), wsDir); ok {
		// Note: ok=true/false depends on git; key contract is that FIFO does not hang.
		t.Log("ComputeWorktreeFingerprint completed without hanging on FIFO")
	}
}

func TestPlan0013_FleetInspectDeadlineAndAllFailedReadBatch(t *testing.T) {
	wsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wsDir, "hello.txt"), []byte("needle\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:        "wt_fl",
		Repo:      "acme/demo",
		Root:      wsDir,
		Mode:      workspace.ModeRead,
		Kind:      workspace.KindBaseline,
		Immutable: true,
	}); err != nil {
		t.Fatal(err)
	}
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:     reg,
		MaxMode:      workspace.ModeRead,
		Capabilities: CapabilityPolicy{AllowMCPFleet: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	// All-failed read_batch must return IsError: true.
	rbRes := execSvc.execFleetReadBatch(map[string]any{
		"files": []any{
			map[string]any{"workspace_id": "missing_ws", "path": "a.txt"},
			map[string]any{"workspace_id": "wt_fl", "path": "missing.txt"},
		},
	})
	if !rbRes.IsError {
		t.Fatalf("expected execFleetReadBatch with zero successes to return IsError=true, got:\n%s", rbRes.Text)
	}

	// Pre-canceled context in search and diff_since must return truncated=true cleanly.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	sRes := execSvc.execFleetSearch(canceledCtx, map[string]any{
		"query":         "needle",
		"workspace_ids": []any{"wt_fl"},
	})
	if sRes.IsError {
		t.Fatalf("expected canceled execFleetSearch to return partial truncated result, got error: %s", sRes.Text)
	}
	var sOut struct {
		Truncated  bool `json:"truncated"`
		NextOffset int  `json:"next_offset"`
	}
	if err := json.Unmarshal([]byte(sRes.Text), &sOut); err != nil {
		t.Fatalf("decode fleet search result: %v", err)
	}
	if !sOut.Truncated {
		t.Fatalf("expected truncated=true on canceled execFleetSearch, got %s", sRes.Text)
	}

	dRes := execSvc.execFleetDiffSince(canceledCtx, map[string]any{
		"workspace_ids": []any{"wt_fl"},
	})
	if dRes.IsError {
		t.Fatalf("expected canceled execFleetDiffSince to return partial truncated result, got error: %s", dRes.Text)
	}
	var dOut struct {
		Truncated bool `json:"truncated"`
	}
	if err := json.Unmarshal([]byte(dRes.Text), &dOut); err != nil {
		t.Fatalf("decode fleet diff result: %v", err)
	}
	if !dOut.Truncated {
		t.Fatalf("expected truncated=true on canceled execFleetDiffSince, got %s", dRes.Text)
	}
}
