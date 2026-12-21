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
	var runCmd *ToolContractSpec
	for i := range c.ActiveTools {
		tool := &c.ActiveTools[i]
		switch tool.Scope {
		case "agent":
			agentCount++
		case "connector":
			connectorCount++
		}
		if tool.Name == "run_command" {
			runCmd = tool
		}
	}
	if agentCount != 29 || connectorCount != 2 {
		t.Fatalf("unexpected active tool counts: agent=%d connector=%d (want 29/2)", agentCount, connectorCount)
	}
	if runCmd == nil {
		t.Fatal("missing run_command in tools.json")
	}
	if got := runCmd.EffectiveRiskTier(SandboxLinuxBwrap); got != "A" {
		t.Errorf("run_command on linux_bwrap = %q, want A", got)
	}
	if got := runCmd.EffectiveRiskTier(SandboxMacOSSeatbelt); got != "B" {
		t.Errorf("run_command on macos_seatbelt = %q, want B", got)
	}
	if got := runCmd.EffectiveRiskTier(SandboxUnsandboxedTrusted); got != "C" {
		t.Errorf("run_command on unsandboxed_trusted = %q, want C", got)
	}

	// Ensure irreversible v2 tools remain separate Tier C entries with confirm_required=true.
	mustBeC := map[string]bool{"pr_merge": false, "release_publish": false, "run_command": false}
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
