package protocol

import "testing"

func TestToolsContractValidAndInvariants(t *testing.T) {
	c, err := LoadToolContract()
	if err != nil {
		t.Fatalf("LoadToolContract: %v", err)
	}
	if err := ValidateToolContract(c); err != nil {
		t.Fatalf("ValidateToolContract: %v", err)
	}
	if c.SchemaVersion != ProtocolVersion {
		t.Fatalf("schema_version mismatch: got %q want %q", c.SchemaVersion, ProtocolVersion)
	}

	var agentCount, connectorCount int
	seen := make(map[string]ToolContractSpec, len(c.ActiveTools))
	for _, tool := range c.ActiveTools {
		switch tool.Scope {
		case "agent":
			agentCount++
		case "connector":
			connectorCount++
		}
		seen[tool.Name] = tool
	}
	if agentCount != 51 || connectorCount != 2 {
		t.Fatalf("unexpected active tool counts: agent=%d connector=%d (want 51/2)", agentCount, connectorCount)
	}
	for _, legacy := range []string{"run_command", "ssh_exec", "colab_exec"} {
		if _, exists := seen[legacy]; exists {
			t.Fatalf("deprecated tool %q must not appear in default active_tools", legacy)
		}
	}
	for _, required := range []string{
		"inspect_file", "run_tests", "run_check", "format_code", "build_project",
		"run_recipe", "manage_deps", "run_custom", "task_status", "task_cancel",
		"ssh_run_task", "colab_run_task",
	} {
		if _, ok := seen[required]; !ok {
			t.Fatalf("missing semantic tool %q in tools.json", required)
		}
	}
	if got := seen["github_merge_pr"].EffectiveRiskTier(SandboxLinuxBwrap); got != "C" {
		t.Errorf("github_merge_pr risk tier = %q, want C", got)
	}
	if got := seen["colab_apply"].EffectiveRiskTier(SandboxLinuxBwrap); got != "C" {
		t.Errorf("colab_apply risk tier = %q, want C", got)
	}

	// Ensure irreversible v2 tools remain separate Tier C entries with confirm_required=true.
	mustBeC := map[string]bool{"pr_merge": false, "release_publish": false}
	for _, v := range c.V2LifecycleBlueprint {
		if _, ok := mustBeC[v.Name]; ok {
			if v.DefaultTier != "C" || !v.ConfirmRequired {
				t.Errorf("v2 tool %q must be Tier C with confirm_required=true, got tier=%s confirm=%v", v.Name, v.DefaultTier, v.ConfirmRequired)
			}
			mustBeC[v.Name] = true
		}
	}
	for name, seen := range mustBeC {
		if !seen {
			t.Errorf("v2 blueprint missing irreversible tool %q", name)
		}
	}
}
