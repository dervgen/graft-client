package toolspec

import (
	"testing"

	"github.com/dervgen/graft-client/internal/workspace"
)

func TestDefaultCatalogAndAnnotations(t *testing.T) {
	all := DefaultCatalog()
	if len(all) != 11 {
		t.Fatalf("expected 11 orthogonal tools, got %d", len(all))
	}

	readOnly := FilterByMode(all, workspace.ModeRead)
	if len(readOnly) != 7 {
		t.Fatalf("expected 7 read-tier tools, got %d", len(readOnly))
	}
	for _, spec := range readOnly {
		if spec.RequiredMode != workspace.ModeRead {
			t.Fatalf("unexpected tool %q in read mode", spec.Name)
		}
		if spec.Name == "fork_workspace" {
			if spec.Annotations.ReadOnlyHint == nil || *spec.Annotations.ReadOnlyHint {
				t.Fatalf("fork_workspace should declare readOnlyHint=false")
			}
			if spec.Annotations.DestructiveHint == nil || *spec.Annotations.DestructiveHint {
				t.Fatalf("fork_workspace should declare destructiveHint=false")
			}
			continue
		}
		if spec.Annotations.ReadOnlyHint == nil || !*spec.Annotations.ReadOnlyHint {
			t.Fatalf("read tool %q missing readOnlyHint=true", spec.Name)
		}
	}

	writeTools := FilterByMode(all, workspace.ModeWrite)
	if len(writeTools) != 9 {
		t.Fatalf("expected 9 tools in write mode, got %d", len(writeTools))
	}

	execTools := FilterByMode(all, workspace.ModeExec)
	if len(execTools) != 11 {
		t.Fatalf("expected 11 tools in exec mode, got %d", len(execTools))
	}

	for _, name := range []string{"workspace_context", "fork_workspace", "task_status"} {
		if _, ok := FindSpec(all, name); !ok {
			t.Fatalf("missing %s tool", name)
		}
	}
	ts, _ := FindSpec(all, "task_status")
	if ts.RequiredMode != workspace.ModeExec {
		t.Fatalf("task_status RequiredMode = %q, want exec", ts.RequiredMode)
	}
	if ts.Annotations.ReadOnlyHint == nil || !*ts.Annotations.ReadOnlyHint || ts.Annotations.DestructiveHint == nil || *ts.Annotations.DestructiveHint {
		t.Fatalf("task_status annotations = %+v, want readOnlyHint=true and destructiveHint=false", ts.Annotations)
	}

	for _, name := range []string{"edit_file", "run_command"} {
		spec, ok := FindSpec(all, name)
		if !ok {
			t.Fatalf("missing tool %q", name)
		}
		if spec.Annotations.DestructiveHint == nil || !*spec.Annotations.DestructiveHint {
			t.Fatalf("tool %q missing destructiveHint=true", name)
		}
	}
}

func TestCapabilityPolicyHelpers(t *testing.T) {
	tFalse := false
	p := CapabilityPolicy{
		AllowMCPFork:        true,
		AllowMCPGitHub:      true,
		AllowMCPGitHubWrite: &tFalse,
		AllowMCPInitEnv:     true,
		AllowMCPSSH:         false,
		AllowMCPColab:       true,
		AllowMCPFleet:       true,
	}
	if r, w := p.ResolveGitHub(); !r || w {
		t.Fatalf("ResolveGitHub() = (%v, %v), want (true, false)", r, w)
	}
	allGH := CapabilityPolicy{AllowMCPGitHub: true}
	if r, w := allGH.ResolveGitHubForMode(workspace.ModeRead); !r || w {
		t.Fatalf("ResolveGitHubForMode(read) = (%v, %v), want (true, false)", r, w)
	}
	if r, w := allGH.ResolveGitHubForMode(workspace.ModeWrite); !r || !w {
		t.Fatalf("ResolveGitHubForMode(write) = (%v, %v), want (true, true)", r, w)
	}
	m := p.ToMap()
	if !m["allow_mcp_fork"] || !m["allow_mcp_github"] || !m["allow_mcp_github_read"] || m["allow_mcp_github_write"] || !m["allow_mcp_initenv"] || m["allow_mcp_ssh"] || !m["allow_mcp_colab"] || !m["allow_mcp_fleet"] {
		t.Fatalf("unexpected ToMap(): %v", m)
	}
}
