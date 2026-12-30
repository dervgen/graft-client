package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

type overlayStubWorkdirBridge struct {
	stubWorkdirBridge
	spec WorkdirSandboxSpec
}

func (s *overlayStubWorkdirBridge) CheckWorkdirAccess(context.Context, string) error { return nil }
func (s *overlayStubWorkdirBridge) ResolveWorkdirSandbox(string, string) (WorkdirSandboxSpec, error) {
	return s.spec, nil
}

func TestResolveToolWorkspaceRoot_RejectsBwrapOverlay(t *testing.T) {
	t.Parallel()
	reg := workspace.NewRegistry()
	ws := workspace.Workspace{ID: "ws_ov", Repo: "demo", Root: t.TempDir(), Mode: workspace.ModeExec, Kind: workspace.KindSession}
	_ = reg.Register(ws)
	wd := &overlayStubWorkdirBridge{
		spec: WorkdirSandboxSpec{
			WorkdirID:    "wd_ov",
			PrimaryAlias: "app",
			Mounts: []WorkdirRepoMount{
				{
					Alias:           "app",
					HostRoot:        ws.Root,
					ReadOnly:        false,
					OverlayUpperDir: t.TempDir(),
					OverlayWorkDir:  t.TempDir(),
				},
			},
		},
	}
	ex, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeExec, Workdirs: wd})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()

	_, _, errRes, ok := ex.resolveToolWorkspaceRoot(context.Background(), ws, map[string]any{"workdir_id": "wd_ov"})
	if ok || !errRes.IsError || errRes.Telemetry.ErrorCode != toolspec.ErrCodeHeadImmutable {
		t.Fatalf("expected ErrCodeHeadImmutable for bwrap_overlay mount, got ok=%v res=%+v", ok, errRes)
	}
}

func TestControlledGoModProxyValidationAndEnv(t *testing.T) {
	if got, err := validateControlledGoProxy("", false); err != nil || got != defaultControlledGoProxy {
		t.Fatalf("empty proxy = (%q, %v)", got, err)
	}
	if got, err := validateControlledGoProxy("https://proxy.golang.org,https://goproxy.cn", false); err != nil || got != "https://proxy.golang.org,https://goproxy.cn" {
		t.Fatalf("valid proxies = (%q, %v)", got, err)
	}
	if _, err := validateControlledGoProxy("https://proxy.golang.org,direct", false); err == nil {
		t.Fatal("expected direct to be rejected when allowDirect=false")
	}
	if got, err := validateControlledGoProxy("https://proxy.golang.org,direct", true); err != nil || got != "https://proxy.golang.org,direct" {
		t.Fatalf("direct allowed = (%q, %v)", got, err)
	}
	for _, bad := range []string{
		"http://proxy.golang.org",
		"file:///tmp/cache",
		"https://127.0.0.1:8443",
		"https://169.254.169.254",
		"https://user:pass@proxy.golang.org",
		"https://proxy.golang.org|direct",
	} {
		if _, err := validateControlledGoProxy(bad, true); err == nil {
			t.Errorf("expected validateControlledGoProxy(%q) to fail", bad)
		}
	}

	t.Setenv("GITHUB_TOKEN", "must-strip")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "must-strip")
	t.Setenv("HOME", "")
	env := strings.Join(buildControlledGoModEnv("/var/lib/graft/cache/gomod", "https://proxy.golang.org", ""), "\n")
	for _, forbid := range []string{"GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "must-strip"} {
		if strings.Contains(env, forbid) {
			t.Fatalf("controlled go mod env leaked %q:\n%s", forbid, env)
		}
	}
	for _, want := range []string{
		"GOMODCACHE=/var/lib/graft/cache/gomod",
		"GOPATH=" + filepath.Join(filepath.Dir(filepath.Clean("/var/lib/graft/cache/gomod")), "gopath"),
		"GOPROXY=https://proxy.golang.org",
		"GOSUMDB=sum.golang.org",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	} {
		if !strings.Contains(env, want) {
			t.Fatalf("controlled go mod env missing %q:\n%s", want, env)
		}
	}
	if !strings.Contains(env, "HOME=") && !strings.Contains(env, "USERPROFILE=") {
		t.Fatalf("controlled go mod env missing HOME/USERPROFILE fallback:\n%s", env)
	}
}

func TestManageDeps_GoOnlinePolicyGates(t *testing.T) {
	dir := initTempGitRepo(t)
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/demo\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "ws_go", Repo: "demo", Root: dir, Mode: workspace.ModeExec, Kind: workspace.KindSession})
	ex, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeExec})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()

	// Requires exec mode.
	if r := ex.Execute(context.Background(), "manage_deps", map[string]any{
		"workspace_id": "ws_go",
		"ecosystem":    "go",
		"action":       "sync_locked",
		"offline":      false,
	}, workspace.ModeWrite); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied {
		t.Fatalf("expected E_MODE_DENIED on write ceiling, got %+v", r)
	}

	// Rejects unsafe GRAFT_GOPROXY.
	t.Setenv("GRAFT_GOPROXY", "https://127.0.0.1:9999")
	if r := ex.Execute(context.Background(), "manage_deps", map[string]any{
		"workspace_id": "ws_go",
		"ecosystem":    "go",
		"action":       "sync_locked",
		"offline":      false,
	}, workspace.ModeExec); !r.IsError || r.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams {
		t.Fatalf("expected E_INVALID_PARAMS for loopback GRAFT_GOPROXY, got %+v", r)
	}
}
