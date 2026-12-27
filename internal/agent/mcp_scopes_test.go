package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/mcpscope"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/workspace"
)

func TestConfigMCPScopesDefaultAndRoundTrip(t *testing.T) {
	def := DefaultConfig()
	if got := def.Capabilities.EffectiveMCPScopePolicy(); got != nil {
		t.Fatalf("DefaultConfig().Capabilities.EffectiveMCPScopePolicy() = %+v, want nil (all scopes allowed)", got)
	}
	if err := ValidateConfig(def); err != nil {
		t.Fatalf("ValidateConfig(DefaultConfig) unexpected error: %v", err)
	}

	// Valid restriction round-trips through SaveConfig / LoadConfig cleanly.
	cfgPath := filepath.Join(t.TempDir(), "agent.json")
	restricted := def
	restricted.Capabilities.AllowedMCPScopes = []string{mcpscope.ScopeWorkspaceRead, mcpscope.ScopeVCSRead}
	restricted.Capabilities.DeniedMCPScopes = []string{mcpscope.ScopeRemoteSSH}
	if err := ValidateConfig(restricted); err != nil {
		t.Fatalf("ValidateConfig(restricted) unexpected error: %v", err)
	}
	if err := SaveConfig(cfgPath, restricted); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	loaded, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	pol := loaded.Capabilities.EffectiveMCPScopePolicy()
	if pol == nil || pol.IsUnrestricted() {
		t.Fatalf("loaded EffectiveMCPScopePolicy = %+v, want restricted", pol)
	}
	if !loaded.Capabilities.AllowGitHub || !loaded.Capabilities.AllowSSH {
		t.Fatalf("embedded AgentCapabilities flags should be preserved alongside mcp scopes: %+v", loaded.Capabilities)
	}
	if len(pol.AllowedScopes) != 2 || len(pol.DeniedScopes) != 1 || pol.DeniedScopes[0] != mcpscope.ScopeRemoteSSH {
		t.Fatalf("unexpected normalized policy: %+v", pol)
	}

	// Unknown scope must be rejected by ValidateConfig.
	invalid := def
	invalid.Capabilities.DeniedMCPScopes = []string{"mcp:bogus:scope"}
	if err := ValidateConfig(invalid); err == nil {
		t.Fatalf("ValidateConfig accepted unknown scope ID")
	}
}

func TestToolsExecutorAdapterMCPScopesEnforcementAndHotReload(t *testing.T) {
	reg := workspace.NewRegistry()
	execSvc, err := tools.NewExecutor(tools.ExecutorConfig{
		Registry: reg,
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	t.Cleanup(execSvc.Close)

	adapter := &ToolsExecutorAdapter{
		Executor: execSvc,
		Registry: reg,
	}

	// 1. Default nil MCPScopes allows all tools (reaches underlying Executor, not E_SCOPE_DENIED).
	res := adapter.Execute(context.Background(), protocol.CallRequest{
		Tool:          "list_workspaces",
		CallerMaxMode: "exec",
	}, nil)
	if res.IsError {
		t.Fatalf("default unrestricted adapter rejected list_workspaces: %+v", res)
	}

	// 2. Restrict via DeniedMCPScopes -> blocks matching tool with E_SCOPE_DENIED.
	adapter.SetMCPScopes(&protocol.AgentMCPScopePolicy{
		DeniedScopes: []string{mcpscope.ScopeRemoteSSH},
	})
	sshRes := adapter.Execute(context.Background(), protocol.CallRequest{
		Tool:          "ssh_run_task",
		CallerMaxMode: "exec",
	}, nil)
	if !sshRes.IsError || sshRes.ErrorCode != protocol.ErrCodeScopeDenied {
		t.Fatalf("ssh_run_task with denied mcp:remote:ssh = %+v, want IsError=true ErrorCode=E_SCOPE_DENIED", sshRes)
	}
	if !strings.Contains(sshRes.Text, mcpscope.ScopeRemoteSSH) {
		t.Fatalf("expected missing scope in message, got %q", sshRes.Text)
	}

	// Non-denied tool still succeeds.
	wsRes := adapter.Execute(context.Background(), protocol.CallRequest{
		Tool:          "list_workspaces",
		CallerMaxMode: "exec",
	}, nil)
	if wsRes.IsError {
		t.Fatalf("list_workspaces should still pass when only ssh is denied: %+v", wsRes)
	}

	// 3. Restrict via AllowedMCPScopes -> blocks write/exec tools, allows read tools.
	adapter.SetMCPScopes(&protocol.AgentMCPScopePolicy{
		AllowedScopes: []string{mcpscope.ScopeWorkspaceRead},
	})
	editRes := adapter.Execute(context.Background(), protocol.CallRequest{
		Tool:          "edit_file",
		CallerMaxMode: "exec",
	}, nil)
	if !editRes.IsError || editRes.ErrorCode != protocol.ErrCodeScopeDenied {
		t.Fatalf("edit_file with only workspace:read allowed = %+v, want E_SCOPE_DENIED", editRes)
	}
	runRes := adapter.Execute(context.Background(), protocol.CallRequest{
		Tool:          "run_tests",
		CallerMaxMode: "exec",
	}, nil)
	if !runRes.IsError || runRes.ErrorCode != protocol.ErrCodeScopeDenied {
		t.Fatalf("run_tests with only workspace:read allowed = %+v, want E_SCOPE_DENIED", runRes)
	}

	// 4. Hot-reload back to nil restores unrestricted default.
	adapter.SetMCPScopes(nil)
	wsAfter := adapter.Execute(context.Background(), protocol.CallRequest{
		Tool:          "list_workspaces",
		CallerMaxMode: "exec",
	}, nil)
	if wsAfter.IsError {
		t.Fatalf("list_workspaces after clearing MCPScopes failed: %+v", wsAfter)
	}
}

func TestHeartbeatReportsLocalMCPScopes(t *testing.T) {
	var gotHB protocol.AgentHeartbeatRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agent/heartbeat" {
			if err := json.NewDecoder(r.Body).Decode(&gotHB); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(protocol.AgentHeartbeatResponse{OK: true})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.ConsoleURL = srv.URL
	cfg.Capabilities.DeniedMCPScopes = []string{mcpscope.ScopeRemoteSSH, mcpscope.ScopeRemoteColab}

	adapter := &ToolsExecutorAdapter{SandboxKind: protocol.SandboxUnsandboxedTrusted}
	runner, err := NewRunner(cfg, protocol.AgentTokenPrefix+"testtoken", "1.13.1", adapter, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	runner.sendHeartbeat(context.Background())

	if gotHB.MCPScopes == nil {
		t.Fatalf("expected heartbeat to report local mcp_scopes")
	}
	if len(gotHB.MCPScopes.DeniedScopes) != 2 {
		t.Fatalf("heartbeat mcp_scopes.denied_scopes = %v, want 2 entries", gotHB.MCPScopes.DeniedScopes)
	}
}
