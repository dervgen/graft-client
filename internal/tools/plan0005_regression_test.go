package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/devenv"
	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

type stubPlan0005InitEnv struct {
	called int
}

func (s *stubPlan0005InitEnv) InitWorkspaceEnv(_ context.Context, req InitEnvRequest) (devenv.InitWorkspaceResult, error) {
	s.called++
	return devenv.InitWorkspaceResult{WorkspaceID: req.WorkspaceID, Ready: true}, nil
}

func TestBuildSandboxWorkspaceBindArgs_SymlinkAndUppercaseDotGit(t *testing.T) {
	t.Parallel()

	// 1. Symlinked nested .git must NEVER be --ro-bind-ed from host.
	wsRoot := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "host_secret.txt")
	if err := os.WriteFile(outsideFile, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(wsRoot, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(wsRoot, "sub", ".git")); err != nil {
		t.Fatal(err)
	}
	// Top-level uppercase .GIT directory must be masked case-insensitively.
	if err := os.MkdirAll(filepath.Join(wsRoot, ".GIT"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsRoot, ".GIT", "config"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}

	rwArgs, err := buildSandboxWorkspaceBindArgs(wsRoot, "/work", false)
	if err != nil {
		t.Fatalf("buildSandboxWorkspaceBindArgs rw: %v", err)
	}
	rwJoined := strings.Join(rwArgs, " ")
	if strings.Contains(rwJoined, "/work/sub/.git") {
		t.Fatalf("symlinked nested .git must not be bind-mounted into bwrap, got %v", rwArgs)
	}
	if !strings.Contains(rwJoined, "--size 4096 --tmpfs /work/.GIT") {
		t.Fatalf("expected top-level uppercase .GIT to be masked with tmpfs, got %v", rwArgs)
	}

	// 2. Read-only dep with nested .git directory must mask with --tmpfs (not expose via --ro-bind).
	depRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(depRoot, "nested", ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(depRoot, ".GIT"), 0o755); err != nil {
		t.Fatal(err)
	}
	roArgs, err := buildSandboxWorkspaceBindArgs(depRoot, "/workspace/dep", true)
	if err != nil {
		t.Fatalf("buildSandboxWorkspaceBindArgs ro: %v", err)
	}
	roJoined := strings.Join(roArgs, " ")
	if !strings.Contains(roJoined, "--tmpfs /workspace/dep/.GIT") {
		t.Fatalf("expected uppercase .GIT in ro_dep masked with --tmpfs, got %v", roArgs)
	}
	if !strings.Contains(roJoined, "--tmpfs /workspace/dep/nested/.git") {
		t.Fatalf("expected nested .git in ro_dep masked with --tmpfs, got %v", roArgs)
	}
}

func TestExecutor_InvalidCallerCeilingFailsClosed(t *testing.T) {
	t.Parallel()

	reg := workspace.NewRegistry()
	ex, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()

	res := ex.Execute(context.Background(), "list_workspaces", nil, workspace.PermissionMode(""))
	if !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied {
		t.Fatalf("expected invalid callerCeiling to fail closed with ErrCodeModeDenied, got %+v", res)
	}
}

func TestInitWorkspaceEnv_PrewarmRequiresExecMode(t *testing.T) {
	t.Parallel()

	reg := workspace.NewRegistry()
	wsDir := t.TempDir()
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_write_only",
		Repo:      "demo",
		Branch:    "main",
		Root:      wsDir,
		Mode:      workspace.ModeWrite,
		Kind:      workspace.KindSession,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	stub := &stubPlan0005InitEnv{}
	ex, err := NewExecutor(ExecutorConfig{
		Registry:     reg,
		InitEnv:      stub,
		MaxMode:      workspace.ModeExec,
		Capabilities: toolspec.CapabilityPolicy{AllowMCPInitEnv: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()

	// prewarm=true must be refused on mode=write workspace.
	deny := ex.Execute(context.Background(), "init_workspace_env", map[string]any{
		"workspace_id": "ws_write_only",
		"prewarm":      true,
	}, workspace.ModeExec)
	if !deny.IsError || deny.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied {
		t.Fatalf("expected prewarm=true on mode=write to return ErrCodeModeDenied, got %+v", deny)
	}
	if stub.called != 0 {
		t.Fatalf("initenv bridge should not be called on mode denial, called=%d", stub.called)
	}

	// prewarm=false (config-only .bazelrc.user) remains allowed on mode=write.
	okRes := ex.Execute(context.Background(), "init_workspace_env", map[string]any{
		"workspace_id": "ws_write_only",
		"prewarm":      false,
	}, workspace.ModeExec)
	if okRes.IsError || stub.called != 1 {
		t.Fatalf("expected config-only init_workspace_env on mode=write to succeed, got %+v (called=%d)", okRes, stub.called)
	}
}

func TestOutline_MarkdownFencedCodeAndRustLifetime(t *testing.T) {
	t.Parallel()

	md := "# Real Heading\n```bash\n# shell comment inside fence\n```\n## Second Heading\n"
	mdSyms, mdTrunc := extractMarkdownOutline([]byte(md))
	if mdTrunc || len(mdSyms) != 2 || mdSyms[0].Name != "Real Heading" || mdSyms[1].Name != "Second Heading" {
		t.Fatalf("unexpected markdown outline: %+v trunc=%v", mdSyms, mdTrunc)
	}

	rs := "pub fn parse<'a>(input: &'a str) -> &'a str {\n    let c = 'x';\n    input\n}\n"
	rsSyms, rsTrunc := extractBraceOutline(".rs", []byte(rs))
	if rsTrunc || len(rsSyms) != 1 {
		t.Fatalf("unexpected rust outline: %+v trunc=%v", rsSyms, rsTrunc)
	}
	if rsSyms[0].StartLine != 1 || rsSyms[0].EndLine != 4 {
		t.Fatalf("expected Rust lifetime fn EndLine=4, got %+v", rsSyms[0])
	}
}

type blockingSSHRemoteRunner struct {
	fakeRemoteRunner
	started chan struct{}
}

func (b *blockingSSHRemoteRunner) SyncWorkspaceToSSH(ctx context.Context, _ string, _ string, _ []remoterun.SyncSource, _ bool) (string, remoterun.SyncManifest, error) {
	close(b.started)
	<-ctx.Done()
	return "", remoterun.SyncManifest{}, ctx.Err()
}

func TestRemoteCatalog_DeclaresSwitchWorkspace(t *testing.T) {
	t.Parallel()

	specs := append(toolspec.SSHRemoteCatalog(), toolspec.ColabCatalog()...)
	for _, name := range []string{"ssh_run_task", "colab_apply", "colab_run_task"} {
		spec, ok := toolspec.FindSpec(specs, name)
		if !ok {
			t.Fatalf("missing remote tool %q in catalog", name)
		}
		props, _ := spec.InputSchema["properties"].(map[string]any)
		if _, exists := props["switch_workspace"]; !exists {
			t.Fatalf("tool %q inputSchema missing switch_workspace property", name)
		}
	}
}

func TestRemoteTaskCancelWorkspace_NoDeadlockDuringDestroy(t *testing.T) {
	t.Parallel()

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_remote_lock",
		Repo:      "demo",
		Branch:    "main",
		Root:      t.TempDir(),
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindSession,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	runner := &blockingSSHRemoteRunner{
		fakeRemoteRunner: fakeRemoteRunner{
			sshTargets: []remoterun.SSHTargetSummary{
				{ID: "build-host-2", Name: "Dev 2", Host: "198.51.100.4", Port: 22, User: "root", OS: "linux", WorkRoot: "/tmp/graft", IsDefault: true},
			},
		},
		started: make(chan struct{}),
	}
	ex, err := NewExecutor(ExecutorConfig{
		Registry:     reg,
		MaxMode:      workspace.ModeExec,
		Capabilities: toolspec.CapabilityPolicy{AllowMCPSSH: true, AllowMCPColab: true},
		RemoteRunner: runner,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()

	res := ex.Execute(context.Background(), "ssh_run_task", map[string]any{
		"target_id":    "build-host-2",
		"workspace_id": "ws_remote_lock",
		"category":     "test",
		"argv":         []any{"go", "test", "./..."},
		"wait_seconds": 0,
	}, workspace.ModeExec)
	if res.IsError {
		t.Fatalf("expected detached ssh_run_task to start, got %+v", res)
	}

	select {
	case <-runner.started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for background ssh sync to start")
	}

	// Mirror destroyWorkspace lock order: hold Registry.Lock(ws.ID) while calling Registry.Delete(ws.ID),
	// which triggers CancelWorkspace -> waitTaskDoneBounded. Must complete promptly without AB-BA deadlock.
	done := make(chan error, 1)
	go func() {
		unlock := reg.Lock("ws_remote_lock")
		delErr := reg.Delete("ws_remote_lock")
		unlock()
		done <- delErr
	}()

	select {
	case delErr := <-done:
		if delErr != nil {
			t.Fatalf("reg.Delete returned unexpected error: %v", delErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Registry.Lock + Registry.Delete deadlocked while canceling running ssh_exec task")
	}
}

func TestColabApply_PopulatesWorkspaceTelemetry(t *testing.T) {
	t.Parallel()

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_colab_bind",
		Repo:      "demo",
		Branch:    "main",
		Root:      t.TempDir(),
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindSession,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	ex, err := NewExecutor(ExecutorConfig{
		Registry:     reg,
		MaxMode:      workspace.ModeExec,
		Capabilities: toolspec.CapabilityPolicy{AllowMCPColab: true},
		RemoteRunner: &fakeRemoteRunner{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()

	res := ex.Execute(context.Background(), "colab_apply", map[string]any{
		"accelerator":  "T4",
		"workspace_id": "ws_colab_bind",
		"purpose":      "gpu-smoke",
	}, workspace.ModeExec)
	if res.IsError {
		t.Fatalf("colab_apply failed: %+v", res)
	}
	if res.Telemetry.Workspace.ID != "ws_colab_bind" {
		t.Fatalf("expected Telemetry.Workspace.ID=ws_colab_bind, got %+v", res.Telemetry.Workspace)
	}
}
