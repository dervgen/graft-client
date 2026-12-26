package tools

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

type fakeRemoteRunner struct {
	sshTargets     []remoterun.SSHTargetSummary
	sshSyncCalls   int
	sshSyncSources []remoterun.SyncSource
	sshMultiRepo   bool
	sshExitCode    int
	sshOutput      string

	colabResult      remoterun.ListColabResult
	applyCalls       int
	lastApplyIn      remoterun.ApplyColabInput
	releaseCalls     int
	lastReleaseID    string
	colabOutputLines string
	colabExecErr     error
}

func (f *fakeRemoteRunner) SSHBinary() string   { return "/usr/bin/ssh" }
func (f *fakeRemoteRunner) ColabBinary() string { return "/usr/local/bin/colab" }

func (f *fakeRemoteRunner) ListSSHTargets() ([]remoterun.SSHTargetSummary, string) {
	return f.sshTargets, "env"
}

func (f *fakeRemoteRunner) ValidateSSHExec(targetID string, argv []string) (remoterun.SSHTargetSummary, error) {
	if len(f.sshTargets) == 0 {
		return remoterun.SSHTargetSummary{}, remoterun.ErrNotFound
	}
	tgt := f.sshTargets[0]
	if targetID != "" {
		found := false
		for _, cand := range f.sshTargets {
			if cand.ID == targetID {
				tgt = cand
				found = true
				break
			}
		}
		if !found {
			return remoterun.SSHTargetSummary{}, remoterun.ErrNotFound
		}
	}
	if err := remoterun.ValidateRemoteCommandArgv(argv, tgt.AllowedCommands); err != nil {
		return remoterun.SSHTargetSummary{}, err
	}
	return tgt, nil
}

func (f *fakeRemoteRunner) SyncWorkspaceToSSH(_ context.Context, targetID, wsID string, sources []remoterun.SyncSource, multiRepoLayout bool) (string, remoterun.SyncManifest, error) {
	f.sshSyncCalls++
	f.sshSyncSources = append([]remoterun.SyncSource(nil), sources...)
	f.sshMultiRepo = multiRepoLayout
	return "/tmp/graft-runs/" + wsID, remoterun.SyncManifest{Files: len(sources)}, nil
}

func (f *fakeRemoteRunner) PrepareSSHExecCmd(ctx context.Context, _, _, _, _ string, _ []string) (*exec.Cmd, func(), error) {
	return helperCommand(ctx, f.sshOutput, f.sshExitCode), func() {}, nil
}

func (f *fakeRemoteRunner) ListColab() remoterun.ListColabResult {
	return f.colabResult
}

func (f *fakeRemoteRunner) ApplyColabLease(_ context.Context, in remoterun.ApplyColabInput) (remoterun.ColabLease, error) {
	f.applyCalls++
	f.lastApplyIn = in
	tier, err := remoterun.NormalizeColabAccelerator(in.Accelerator)
	if err != nil {
		return remoterun.ColabLease{}, err
	}
	if remoterun.IsExpensiveColabGPU(tier) && !in.Confirm {
		return remoterun.ColabLease{}, remoterun.ErrConfirmRequired
	}
	now := time.Now().UTC()
	return remoterun.ColabLease{
		ID:           "cl_0123456789abcdef",
		AccountID:    "ca_0123456789abcdef",
		AccountAlias: "paid-1",
		SessionName:  "graft-paid-1-012345",
		Accelerator:  tier,
		Status:       remoterun.LeaseActive,
		CreatedAt:    now,
		LastActiveAt: now,
		ExpiresAt:    now.Add(time.Hour),
	}, nil
}

func (f *fakeRemoteRunner) ReleaseColabLease(_ context.Context, leaseID string) (remoterun.ReleaseColabResult, error) {
	f.releaseCalls++
	f.lastReleaseID = leaseID
	return remoterun.ReleaseColabResult{
		Lease: remoterun.ColabLease{
			ID:     leaseID,
			Status: remoterun.LeaseReleased,
		},
		VerifiedStopped: true,
		Message:         "stopped",
	}, nil
}

func (f *fakeRemoteRunner) SyncAndPrepareColabExec(ctx context.Context, _ string, _ []remoterun.SyncSource, _ bool, _, _ string, _ []string, _ time.Duration) (*exec.Cmd, func(), error) {
	if f.colabExecErr != nil {
		return nil, nil, f.colabExecErr
	}
	return helperCommand(ctx, f.colabOutputLines, 0), func() {}, nil
}

func helperCommand(ctx context.Context, output string, exitCode int) *exec.Cmd {
	if runtime.GOOS == "windows" {
		return exec.CommandContext(ctx, "cmd", "/C", "echo", output)
	}
	return exec.CommandContext(ctx, "sh", "-c", "printf '%s' \"$1\"; exit \"$2\"", "sh", output, jsonExitString(exitCode), ".graft-colab-exec-run_deadbeef0001-0.py")
}

func jsonExitString(code int) string {
	return string([]byte{'0' + byte(code%10)})
}

func TestBuildBwrapArgsWithReadOnlyDeps(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	wsMain := filepath.Join(dir, "fulgur")
	wsDep := filepath.Join(dir, "shared-lib")
	for _, p := range []string{
		filepath.Join(wsMain, ".git"),
		filepath.Join(wsDep, ".git"),
	} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(wsMain, ".env"), []byte("SECRET=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDep, ".env.prod"), []byte("SECRET=2"), 0o600); err != nil {
		t.Fatal(err)
	}

	bwrapArgs, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot:           wsMain,
		PrimaryMountName: "fulgur",
		ReadOnlyDeps: []ReadOnlyDepMount{
			{WorkspaceID: "base_lib", MountName: "aether", HostRoot: wsDep},
		},
		AllowedCommands: []string{"bazel"},
		Argv:            []string{"bazel", "test", "//tests:test_core"},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions failed: %v", err)
	}
	joined := strings.Join(bwrapArgs, " ")
	for _, want := range []string{
		"--bind " + wsMain + " /workspace/fulgur",
		"--ro-bind " + wsDep + " /workspace/aether",
		"--chdir /workspace/fulgur",
		"--tmpfs /workspace/aether/.git",
		"--ro-bind /dev/null /workspace/fulgur/.env",
		"--ro-bind /dev/null /workspace/aether/.env.prod",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing expected bwrap arg fragment %q in %s", want, joined)
		}
	}

	// Duplicate mount name must fail closed.
	if _, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot:           wsMain,
		PrimaryMountName: "aether",
		ReadOnlyDeps: []ReadOnlyDepMount{
			{WorkspaceID: "base_lib", MountName: "aether", HostRoot: wsDep},
		},
		Argv: []string{"go", "test"},
	}); err == nil {
		t.Fatal("expected duplicate mount name error")
	}
}

func TestRemoteSSHandColabMCPTools(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	wsMain := filepath.Join(dir, "fulgur")
	wsDep := filepath.Join(dir, "shared-lib")
	_ = os.MkdirAll(wsMain, 0o755)
	_ = os.MkdirAll(wsDep, 0o755)

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{
		ID:        "base_app",
		Repo:      "acme/demo-engine",
		Branch:    "main",
		Root:      wsMain,
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindBaseline,
		Immutable: true,
	})
	_ = reg.Register(workspace.Workspace{
		ID:        "base_lib",
		Repo:      "acme/demo-lib",
		Branch:    "main",
		Root:      wsDep,
		Mode:      workspace.ModeRead,
		Kind:      workspace.KindBaseline,
		Immutable: true,
	})
	_ = reg.Register(workspace.Workspace{
		ID:   "ws_ro",
		Repo: "acme/ro",
		Root: wsDep,
		Mode: workspace.ModeRead,
		Kind: workspace.KindSession,
	})

	fake := &fakeRemoteRunner{
		sshTargets: []remoterun.SSHTargetSummary{
			{ID: "linux-runner", Name: "Dev 2", Host: "198.51.100.4", Port: 22, User: "root", OS: "linux", WorkRoot: "/root/work/workspaces/graft", IsDefault: true},
		},
		sshOutput:        "PASS remote tests\n",
		colabOutputLines: "pytest ran 12 tests\nGRAFT_EXIT_CODE_run_deadbeef0001=0\n",
		colabResult: remoterun.ListColabResult{
			ColabAvailable: true,
			ColabBinary:    "/usr/local/bin/colab",
		},
	}

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:     reg,
		Capabilities: toolspec.CapabilityPolicy{AllowMCPSSH: true, AllowMCPColab: true},
		RemoteRunner: fake,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	// 1. ssh_list_targets
	listRes := execSvc.Execute(context.Background(), "ssh_list_targets", map[string]any{}, workspace.ModeExec)
	if listRes.IsError || !strings.Contains(listRes.Text, "linux-runner") {
		t.Fatalf("unexpected ssh_list_targets result: %+v", listRes)
	}

	// 2. Disallow read-only workspace for remote ssh_run_task
	roDeny := execSvc.Execute(context.Background(), "ssh_run_task", map[string]any{
		"target_id":    "linux-runner",
		"workspace_id": "ws_ro",
		"category":     "test",
		"argv":         []any{"go", "test", "./..."},
	}, workspace.ModeExec)
	if !roDeny.IsError || roDeny.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied {
		t.Fatalf("expected ErrCodeModeDenied on ws_ro, got %+v", roDeny)
	}

	// 3. Allowed on immutable mode=exec baseline + ro_deps
	if runtime.GOOS != "windows" {
		sshRes := execSvc.Execute(context.Background(), "ssh_run_task", map[string]any{
			"target_id":    "linux-runner",
			"workspace_id": "base_app",
			"ro_deps":      []any{"base_lib"},
			"category":     "test",
			"argv":         []any{"bazel", "test", "//tests:test_core"},
			"wait_seconds": 10,
		}, workspace.ModeExec)
		if sshRes.IsError || !strings.Contains(sshRes.Text, "PASS remote tests") {
			t.Fatalf("unexpected ssh_run_task result: %+v", sshRes)
		}
		if fake.sshSyncCalls != 1 || !fake.sshMultiRepo || len(fake.sshSyncSources) != 2 {
			t.Fatalf("expected multi-repo sync on SSH, calls=%d multi=%v sources=%+v", fake.sshSyncCalls, fake.sshMultiRepo, fake.sshSyncSources)
		}
	}

	// 4. Colab confirm guard + lease + exec sentinel + release
	a100Deny := execSvc.Execute(context.Background(), "colab_apply", map[string]any{
		"accelerator": "A100",
	}, workspace.ModeExec)
	if !a100Deny.IsError || a100Deny.Telemetry.ErrorCode != toolspec.ErrCodeConfirmRequired {
		t.Fatalf("expected ErrCodeConfirmRequired for A100, got %+v", a100Deny)
	}

	applyRes := execSvc.Execute(context.Background(), "colab_apply", map[string]any{
		"accelerator":  "T4",
		"workspace_id": "base_app",
		"purpose":      "gpu-test",
	}, workspace.ModeExec)
	if applyRes.IsError {
		t.Fatalf("colab_apply failed: %+v", applyRes)
	}
	var parsedApply struct {
		LeaseID string `json:"lease_id"`
	}
	if err := json.Unmarshal([]byte(applyRes.Text), &parsedApply); err != nil || parsedApply.LeaseID == "" {
		t.Fatalf("invalid colab_apply payload: %s (%v)", applyRes.Text, err)
	}

	if runtime.GOOS != "windows" {
		colabExecOK := execSvc.Execute(context.Background(), "colab_run_task", map[string]any{
			"lease_id":     parsedApply.LeaseID,
			"workspace_id": "base_app",
			"category":     "test",
			"argv":         []any{"pytest", "-q"},
			"wait_seconds": 10,
		}, workspace.ModeExec)
		if colabExecOK.IsError || !strings.Contains(colabExecOK.Text, "pytest ran 12 tests") {
			t.Fatalf("expected colab_run_task pass, got %+v", colabExecOK)
		}

		// Non-zero sentinel must mark IsError=true even though colab CLI exited 0.
		fake.colabOutputLines = "FAIL assertion\nGRAFT_EXIT_CODE_run_deadbeef0001=1\n"
		colabExecFail := execSvc.Execute(context.Background(), "colab_run_task", map[string]any{
			"lease_id": parsedApply.LeaseID,
			"category": "test",
			"argv":     []any{"pytest", "-q"},
		}, workspace.ModeExec)
		if !colabExecFail.IsError || colabExecFail.Telemetry.ExitCode != 1 {
			t.Fatalf("expected IsError=true and ExitCode=1 from sentinel, got %+v", colabExecFail)
		}

		// Missing sentinel must fail closed.
		fake.colabOutputLines = "output truncated without sentinel"
		colabNoSentinel := execSvc.Execute(context.Background(), "colab_run_task", map[string]any{
			"lease_id": parsedApply.LeaseID,
			"category": "test",
			"argv":     []any{"pytest", "-q"},
		}, workspace.ModeExec)
		if !colabNoSentinel.IsError || !strings.Contains(colabNoSentinel.Text, "GRAFT_EXIT_CODE") {
			t.Fatalf("expected missing sentinel error, got %+v", colabNoSentinel)
		}
	}

	relRes := execSvc.Execute(context.Background(), "colab_release", map[string]any{
		"lease_id": parsedApply.LeaseID,
	}, workspace.ModeExec)
	if relRes.IsError || fake.releaseCalls != 1 || fake.lastReleaseID != parsedApply.LeaseID {
		t.Fatalf("unexpected colab_release result: %+v", relRes)
	}
}

func TestBuildSandboxWorkspaceBindArgs_WorktreeFileDotGit(t *testing.T) {
	wtRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(wtRoot, ".git"), []byte("gitdir: /var/lib/graft/repos/aether.git/worktrees/base_aether\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fileArgs, err := buildSandboxWorkspaceBindArgs(wtRoot, "/workspace/aether", true)
	if err != nil {
		t.Fatalf("buildSandboxWorkspaceBindArgs worktree file: %v", err)
	}
	joinedFile := strings.Join(fileArgs, " ")
	if strings.Contains(joinedFile, "--tmpfs /workspace/aether/.git") {
		t.Fatalf("expected /dev/null mask instead of --tmpfs on worktree .git file, got %v", fileArgs)
	}
	if !strings.Contains(joinedFile, "--ro-bind /dev/null /workspace/aether/.git") {
		t.Fatalf("expected --ro-bind /dev/null on worktree .git file, got %v", fileArgs)
	}

	dirRoot := t.TempDir()
	if err := os.Mkdir(filepath.Join(dirRoot, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	dirArgs, err := buildSandboxWorkspaceBindArgs(dirRoot, "/workspace/aether", true)
	if err != nil {
		t.Fatalf("buildSandboxWorkspaceBindArgs dir: %v", err)
	}
	if !strings.Contains(strings.Join(dirArgs, " "), "--tmpfs /workspace/aether/.git") {
		t.Fatalf("expected --tmpfs mask on .git directory, got %v", dirArgs)
	}
}

func TestRunningForWorkspaceMatchesSourceWSID(t *testing.T) {
	tm := newTaskManager(time.Minute, 16)
	task, busy, err := tm.ReserveWithSource("ssh:target1:ws_src", "ws_src", []string{"go", "test"}, func() {})
	if err != nil || busy != "" || task == nil {
		t.Fatalf("ReserveWithSource failed: task=%v busy=%q err=%v", task, busy, err)
	}
	if got := tm.RunningForWorkspace("ws_src"); got != task.id {
		t.Fatalf("RunningForWorkspace(ws_src) = %q, want %q", got, task.id)
	}
	tm.Complete(task, commandExecResult{ExitCode: 0}, nil)
	if got := tm.RunningForWorkspace("ws_src"); got != "" {
		t.Fatalf("expected empty RunningForWorkspace after Finish, got %q", got)
	}

	// Concurrent RunningForWorkspace vs Complete must be race-free under -race.
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		ct, b, rErr := tm.ReserveWithSource("ssh:t1:ws_race", "ws_race", []string{"true"}, func() {})
		if rErr != nil || b != "" || ct == nil {
			t.Fatalf("ReserveWithSource race iter %d failed: %v %q", i, rErr, b)
		}
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = tm.RunningForWorkspace("ws_race")
			}
		}()
		go func(tk *commandTask) {
			defer wg.Done()
			tm.Complete(tk, commandExecResult{ExitCode: 0}, nil)
		}(ct)
		wg.Wait()
	}
}
