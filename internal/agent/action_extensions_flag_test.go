package agent

import (
	"testing"

	"github.com/dervgen/graft-client/internal/tools"
)

func TestValidateHostExtensionFlagFalseAndConfirmFlag(t *testing.T) {
	validBase := func() HostExtension {
		return HostExtension{
			SchemaVersion: 1,
			ID:            "ops-disk-clean",
			Category:      "ops",
			RiskTier:      "B",
			DefaultDryRun: true,
			Network:       "host",
			Entrypoint: ExtensionEntrypoint{
				Command:   "/usr/local/bin/ops-ctl",
				FixedArgs: []string{"disk", "clean"},
			},
		}
	}

	// Valid: bool with flag_true + flag_false and valid confirm_flag.
	ext := validBase()
	ext.ConfirmFlag = "--yes-i-know"
	ext.Params = []tools.ActionParamSpec{
		{
			Name:      "dry_run",
			Type:      "bool",
			FlagTrue:  "--dry-run",
			FlagFalse: "--apply",
		},
	}
	if err := ValidateHostExtension(&ext); err != nil {
		t.Fatalf("expected valid extension with flag_false + confirm_flag, got: %v", err)
	}
	spec := ext.ToActionExtensionSpec()
	if spec.ConfirmFlag != "--yes-i-know" || spec.Params[0].FlagFalse != "--apply" {
		t.Fatalf("ToActionExtensionSpec did not preserve ConfirmFlag/FlagFalse: %+v", spec)
	}

	// NEG-EXT-04: Invalid flag_false syntax rejected.
	badFlagFalse := validBase()
	badFlagFalse.Params = []tools.ActionParamSpec{
		{Name: "dry_run", Type: "bool", FlagFalse: "apply;rm -rf /"},
	}
	if err := ValidateHostExtension(&badFlagFalse); err == nil {
		t.Fatalf("NEG-EXT-04: expected invalid flag_false syntax to be rejected")
	}

	// NEG-EXT-04b: Invalid confirm_flag syntax rejected.
	badConfirm := validBase()
	badConfirm.ConfirmFlag = "-y"
	if err := ValidateHostExtension(&badConfirm); err == nil {
		t.Fatalf("NEG-EXT-04b: expected invalid confirm_flag syntax to be rejected")
	}

	// NEG-EXT-05: flag_false on non-bool param rejected.
	nonBool := validBase()
	nonBool.Params = []tools.ActionParamSpec{
		{Name: "host", Type: "string", Flag: "--host", FlagFalse: "--no-host"},
	}
	if err := ValidateHostExtension(&nonBool); err == nil {
		t.Fatalf("NEG-EXT-05: expected flag_false on non-bool param to be rejected")
	}

	// NEG-EXT-06: flag_false == flag_true rejected.
	dupFlags := validBase()
	dupFlags.Params = []tools.ActionParamSpec{
		{Name: "dry_run", Type: "bool", FlagTrue: "--dry-run", FlagFalse: "--dry-run"},
	}
	if err := ValidateHostExtension(&dupFlags); err == nil {
		t.Fatalf("NEG-EXT-06: expected identical flag_true and flag_false to be rejected")
	}

	// Collision between confirm_flag and param flag rejected.
	collide := validBase()
	collide.ConfirmFlag = "--apply"
	collide.Params = []tools.ActionParamSpec{
		{Name: "dry_run", Type: "bool", FlagTrue: "--dry-run", FlagFalse: "--apply"},
	}
	if err := ValidateHostExtension(&collide); err == nil {
		t.Fatalf("expected confirm_flag colliding with param flag_false to be rejected")
	}

	// Cross-parameter flag collision rejected.
	crossCollide := validBase()
	crossCollide.Params = []tools.ActionParamSpec{
		{Name: "dry_run", Type: "bool", FlagTrue: "--dry-run", FlagFalse: "--apply"},
		{Name: "force_apply", Type: "bool", FlagTrue: "--apply"},
	}
	if err := ValidateHostExtension(&crossCollide); err == nil {
		t.Fatalf("expected cross-parameter flag collision to be rejected")
	}
}
