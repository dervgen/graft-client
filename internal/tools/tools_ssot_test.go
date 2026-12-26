package tools

import (
	"testing"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestCatalogMatchesProtocolToolsSSOT(t *testing.T) {
	contract, err := protocol.LoadToolContract()
	if err != nil {
		t.Fatalf("LoadToolContract: %v", err)
	}
	full := toolspec.CatalogWithCapabilityOptions(toolspec.CapabilityPolicy{
		AllowMCPFork:    true,
		AllowMCPGitHub:  true,
		AllowMCPInitEnv: true,
		AllowMCPSSH:     true,
		AllowMCPColab:   true,
		AllowMCPFleet:   true,
	})
	byName := make(map[string]toolspec.ToolSpec, len(full))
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
		for _, chk := range []struct {
			field string
			ptr   *bool
			want  bool
		}{
			{"read_only", spec.Annotations.ReadOnlyHint, entry.ReadOnly},
			{"destructive", spec.Annotations.DestructiveHint, entry.Destructive},
			{"idempotent", spec.Annotations.IdempotentHint, entry.Idempotent},
			{"open_world", spec.Annotations.OpenWorldHint, entry.OpenWorld},
		} {
			if chk.ptr == nil || *chk.ptr != chk.want {
				got := "<nil>"
				if chk.ptr != nil {
					if *chk.ptr {
						got = "true"
					} else {
						got = "false"
					}
				}
				t.Errorf("annotation %s mismatch for %q: catalog=%s ssot=%v", chk.field, entry.Name, got, chk.want)
			}
		}
	}
	if agentSpecs != len(full) {
		t.Errorf("agent tool count mismatch: ssot=%d catalog=%d", agentSpecs, len(full))
	}
}
