package tools

import (
	"context"
	"testing"

	"github.com/dervgen/graft-common/toolspec"
)

func TestExecutionPolicyHelpers(t *testing.T) {
	// Absent policy defaults to strict fail-closed compatibility.
	if !RequireConfirmOrWarn(context.Background(), "op") {
		t.Fatal("expected nil policy to require confirm")
	}
	if AllowPlaintextOrBlock(context.Background()) {
		t.Fatal("expected nil policy to block plaintext")
	}
	if AllowSensitivePathOrWarn(context.Background(), ".env") {
		t.Fatal("expected nil policy to block sensitive path")
	}
	if AllowProtectedBranchOrWarn(context.Background(), "main") {
		t.Fatal("expected nil policy to block protected branch")
	}

	// UX-first policy permits actions and records structured warnings.
	ctx, col := WithExecutionPolicy(context.Background(), &ExecutionPolicy{
		Posture:                 "ux_first",
		PlaintextSecrets:        "warn_and_allow",
		HighRiskConfirm:         "warn_and_allow",
		WorkspaceSensitiveFiles: "warn_and_allow",
		ProtectedBranchOps:      "warn_and_allow",
		SettingsURL:             "https://console.example.com/console/app?tab=settings#security-posture",
	})
	if RequireConfirmOrWarn(ctx, "github_merge_pr") {
		t.Fatal("expected ux_first to skip confirm gate")
	}
	if !AllowPlaintextOrBlock(ctx) {
		t.Fatal("expected ux_first to allow plaintext with warning")
	}
	if !AllowSensitivePathOrWarn(ctx, ".env") {
		t.Fatal("expected ux_first to allow workspace sensitive path with warning")
	}
	// Immutable graft-agent credential files remain permanently blocked even under UX-first posture.
	for _, imm := range []string{
		"agent.token",
		"state/sealing.key",
		"dir\\git-hosts.enc",
		"AGENT.TOKEN",
		"console-cookie.key",
		"auth-keys.json",
		"master.key",
	} {
		if AllowSensitivePathOrWarn(ctx, imm) {
			t.Fatalf("expected immutable agent secret %q to stay blocked even in ux_first", imm)
		}
	}
	if !AllowProtectedBranchOrWarn(ctx, "main") {
		t.Fatal("expected ux_first to allow protected branch op with warning")
	}
	warnings := col.Snapshot()
	if len(warnings) != 3 {
		t.Fatalf("expected 3 recorded warnings, got %+v", warnings)
	}
	if warnings[0].Code != toolspec.WarnConfirmSkipped ||
		warnings[1].Code != toolspec.WarnSensitivePathAccessed ||
		warnings[2].Code != toolspec.WarnProtectedBranchOp {
		t.Fatalf("unexpected warning codes: %+v", warnings)
	}
	if warnings[0].SettingsURL == "" {
		t.Fatal("expected SettingsURL propagated onto warning")
	}
}
