package tools

import (
	"testing"

	"github.com/dervgen/graft-client/internal/workspace"
	"github.com/dervgen/graft-client/protocol"
)

func TestCatalogMatchesProtocolToolsSSOT(t *testing.T) {
	contract, err := protocol.LoadToolContract()
	if err != nil {
		t.Fatalf("LoadToolContract: %v", err)
	}
	full := CatalogWithCapabilityOptions(CapabilityPolicy{
		AllowMCPFork:    true,
		AllowMCPGitHub:  true,
		AllowMCPInitEnv: true,
		AllowMCPSSH:     true,
		AllowMCPColab:   true,
		AllowMCPFleet:   true,
	})
	byName := make(map[string]ToolSpec, len(full))
	for _, spec := range full {
		byName[spec.Name] = spec
	}

	var agentSpecs int
	for _, entry := range contract.ActiveTools {
		if entry.Scope != "agent" {
			continue
		}
		agentSpecs++
		spec, ok := byName[entry.Name]
		if !ok {
			t.Errorf("protocol/tools.json tool %q missing from Go catalog", entry.Name)
			continue
		}
		if spec.Annotations.Title != entry.Title {
			t.Errorf("title mismatch for %q: catalog=%q ssot=%q", entry.Name, spec.Annotations.Title, entry.Title)
		}
		if string(spec.RequiredMode) != entry.RequiredMode {
			t.Errorf("required_mode mismatch for %q: catalog=%q ssot=%q", entry.Name, spec.RequiredMode, entry.RequiredMode)
		}
		if spec.RequiredMode != workspace.PermissionMode(entry.RequiredMode) {
			t.Errorf("invalid mode for %q: %q", entry.Name, entry.RequiredMode)
		}
	}
	if agentSpecs != len(full) {
		t.Errorf("agent tool count mismatch: ssot=%d catalog=%d", agentSpecs, len(full))
	}
}
