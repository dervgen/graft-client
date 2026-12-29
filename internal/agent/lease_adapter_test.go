package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

type adapterTestForker struct {
	reg *workspace.Registry
	dir string
}

func (f *adapterTestForker) ForkWorkspace(_ context.Context, req tools.ForkRequest) (workspace.Workspace, error) {
	id := "ws_adapter_1"
	root := filepath.Join(f.dir, id)
	if err := os.MkdirAll(root, 0o755); err != nil {
		return workspace.Workspace{}, err
	}
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello\n"), 0o644); err != nil {
		return workspace.Workspace{}, err
	}
	now := time.Now().UTC()
	ws := workspace.Workspace{
		ID:        id,
		Repo:      req.Repo,
		Branch:    "feat/adapter",
		Root:      root,
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindSession,
		Purpose:   req.Purpose,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}
	if err := f.reg.Register(ws); err != nil {
		return workspace.Workspace{}, err
	}
	return ws, nil
}

func TestToolsExecutorAdapterSessionForwardingAndHandleChunkMasking(t *testing.T) {
	dir := t.TempDir()
	reg := workspace.NewRegistry()
	leaseStore, err := tools.NewLeaseStore(filepath.Join(dir, "ws-leases.json"))
	if err != nil {
		t.Fatal(err)
	}
	execSvc, err := tools.NewExecutor(tools.ExecutorConfig{
		Registry:   reg,
		Forker:     &adapterTestForker{reg: reg, dir: dir},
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

	adapter := &ToolsExecutorAdapter{
		Executor: execSvc,
		Registry: reg,
		Redactor: redact.NewRedactor(),
	}

	var streamed []string
	forkRes := adapter.Execute(context.Background(), protocol.CallRequest{
		SessionID:       "mcp_owner",
		ClientSessionID: "gem_owner",
		Tool:            "fork_workspace",
		Arguments: map[string]any{
			"repo":         "demo",
			"purpose":      "adapter strict",
			"strict_lease": true,
		},
		CallerMaxMode: "exec",
	}, func(_, data string) {
		streamed = append(streamed, data)
	})
	if forkRes.IsError {
		t.Fatalf("fork via adapter failed: %s", forkRes.Text)
	}

	var body map[string]any
	if err := json.Unmarshal([]byte(forkRes.Text), &body); err != nil {
		t.Fatalf("decode fork response: %v", err)
	}
	wsID, _ := body["workspace_id"].(string)
	handle, _ := body["lease_handle"].(string)
	if !strings.HasPrefix(handle, "wlh_") {
		t.Fatalf("expected intact lease_handle in direct response, got %q", handle)
	}
	for _, chunk := range streamed {
		if strings.Contains(chunk, handle) {
			t.Fatalf("lease_handle leaked in streamed chunk: %s", chunk)
		}
	}

	// Cross-session call without matching handle must fail with E_SESSION_MISMATCH.
	denied := adapter.Execute(context.Background(), protocol.CallRequest{
		SessionID:       "mcp_other",
		ClientSessionID: "gem_other",
		Tool:            "edit_file",
		Arguments: map[string]any{
			"workspace_id": wsID,
			"path":         "a.txt",
			"edits":        []any{map[string]any{"old_text": "hello", "new_text": "bad"}},
		},
		CallerMaxMode: "exec",
	}, nil)
	if !denied.IsError || denied.Telemetry.ErrorCode != string(toolspec.ErrCodeSessionMismatch) {
		t.Fatalf("expected E_SESSION_MISMATCH via adapter, got %+v", denied)
	}

	// Verify soft owner forwarding without strict_lease also blocks cross-session edit.
	wsSoft := "ws_soft_1"
	softRoot := filepath.Join(dir, wsSoft)
	if err := os.MkdirAll(softRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(softRoot, "a.txt"), []byte("hello\n"), 0o644)
	now := time.Now().UTC()
	_ = reg.Register(workspace.Workspace{
		ID:        wsSoft,
		Repo:      "demo",
		Branch:    "feat/soft",
		Root:      softRoot,
		Mode:      workspace.ModeExec,
		Kind:      workspace.KindSession,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	})
	_ = leaseStore.Bind(tools.WorkspaceLease{
		WorkspaceID: wsSoft,
		Owner:       tools.SessionOwner{SessionID: "mcp_owner", ClientSessionID: "gem_owner"},
	})
	softDenied := adapter.Execute(context.Background(), protocol.CallRequest{
		SessionID:       "mcp_other",
		ClientSessionID: "gem_other",
		Tool:            "edit_file",
		Arguments: map[string]any{
			"workspace_id": wsSoft,
			"path":         "a.txt",
			"edits":        []any{map[string]any{"old_text": "hello", "new_text": "bad"}},
		},
		CallerMaxMode: "exec",
	}, nil)
	if !softDenied.IsError || softDenied.Telemetry.ErrorCode != string(toolspec.ErrCodeSessionMismatch) {
		t.Fatalf("expected soft E_SESSION_MISMATCH via adapter, got %+v", softDenied)
	}
}
