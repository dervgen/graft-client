package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

type mirrorMissingForker struct{}

func (mirrorMissingForker) ForkWorkspace(_ context.Context, req ForkRequest) (workspace.Workspace, error) {
	return workspace.Workspace{}, fmt.Errorf("%w: %q", ErrForkMirrorNotFound, req.Repo)
}

func TestListWorkspacesCapabilitiesAndMirrorNotFoundHint(t *testing.T) {
	reg := workspace.NewRegistry()
	execGH, err := NewExecutor(ExecutorConfig{
		Registry:     reg,
		Forker:       mirrorMissingForker{},
		GitHub:       &fakeGitHubBridge{},
		Capabilities: toolspec.CapabilityPolicy{AllowMCPFork: true, AllowMCPGitHub: true},
		MirrorLister: func(context.Context) []string { return nil },
		MaxMode:      workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}

	listRes := execGH.Execute(context.Background(), "list_workspaces", map[string]any{}, workspace.ModeRead)
	if listRes.IsError {
		t.Fatalf("list_workspaces unexpected error: %s", listRes.Text)
	}
	var payload struct {
		Count        int             `json:"count"`
		Mirrors      []string        `json:"mirrors"`
		Capabilities map[string]bool `json:"capabilities"`
		Hint         string          `json:"hint"`
	}
	if err := json.Unmarshal([]byte(listRes.Text), &payload); err != nil {
		t.Fatalf("decode list_workspaces: %v", err)
	}
	if payload.Count != 0 || !payload.Capabilities["allow_mcp_github"] || payload.Capabilities["allow_mcp_initenv"] {
		t.Fatalf("unexpected capabilities payload: %+v", payload)
	}
	if !strings.Contains(payload.Hint, "github_list_repos") || !strings.Contains(payload.Hint, "github_clone") {
		t.Fatalf("expected github discovery hint, got %q", payload.Hint)
	}

	forkRes := execGH.Execute(context.Background(), "fork_workspace", map[string]any{
		"repo":    "demo-core",
		"purpose": "arch-review",
	}, workspace.ModeExec)
	if !forkRes.IsError || forkRes.Telemetry.ErrorCode != toolspec.ErrCodeMirrorNotFound {
		t.Fatalf("expected E_MIRROR_NOT_FOUND, got isErr=%v code=%s text=%s", forkRes.IsError, forkRes.Telemetry.ErrorCode, forkRes.Text)
	}
	if strings.Contains(forkRes.Text, "invalid fork request") || !strings.Contains(forkRes.Text, "github_list_repos") {
		t.Fatalf("expected actionable non-double-wrapped message, got %q", forkRes.Text)
	}

	ghList := execGH.Execute(context.Background(), "github_list_repos", map[string]any{"org": "acme"}, workspace.ModeRead)
	if ghList.IsError || !strings.Contains(ghList.Text, "acme/demo-core") {
		t.Fatalf("github_list_repos failed: isErr=%v text=%s", ghList.IsError, ghList.Text)
	}
}
