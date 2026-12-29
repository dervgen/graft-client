package agent

import (
	"testing"
	"time"

	"github.com/dervgen/graft-common/workspace"
)

func TestToolsExecutorAdapterWorkspacesIncludesActiveWorkdirs(t *testing.T) {
	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:   "ws_base_1",
		Repo: "org/repo",
		Root: t.TempDir(),
		Mode: workspace.ModeRead,
		Kind: workspace.KindBaseline,
	}); err != nil {
		t.Fatalf("reg.Register: %v", err)
	}

	wm := &WorkdirManager{
		workdirs: map[string]ManagedWorkdir{
			"wd_active_1111": {
				ID:        "wd_active_1111",
				Mode:      workspace.ModeExec,
				ExpiresAt: time.Now().UTC().Add(time.Hour),
			},
			"wd_expired_2222": {
				ID:        "wd_expired_2222",
				Mode:      workspace.ModeWrite,
				ExpiresAt: time.Now().UTC().Add(-time.Hour),
			},
		},
		now: time.Now,
	}

	adapter := &ToolsExecutorAdapter{
		Registry: reg,
		Workdirs: wm,
	}
	got := adapter.Workspaces()
	if len(got) != 2 {
		t.Fatalf("len(Workspaces()) = %d, want 2 (1 workspace + 1 active workdir): %+v", len(got), got)
	}
	seen := make(map[string]string, len(got))
	for _, item := range got {
		seen[item.ID] = item.Kind
	}
	if seen["ws_base_1"] == "" {
		t.Fatalf("expected ws_base_1 in advertised workspaces: %+v", got)
	}
	if seen["wd_active_1111"] != "workdir" {
		t.Fatalf("expected wd_active_1111 with kind=workdir in advertised workspaces: %+v", got)
	}
	if _, leakedExpired := seen["wd_expired_2222"]; leakedExpired {
		t.Fatalf("expired workdir wd_expired_2222 should not be advertised: %+v", got)
	}
}
