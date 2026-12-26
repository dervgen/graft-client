package tools

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

// TestActionRunnerWindowsShimRejection verifies TC-EXT-16: direct execution of Windows script shims
// (.cmd/.bat/.ps1/.vbs/.js/.hta) and bare shells is permanently rejected, while legitimate .exe
// binaries execute cleanly on Windows.
func TestActionRunnerWindowsShimRejection(t *testing.T) {
	shims := []string{
		`C:\tools\deploy.cmd`,
		`C:\tools\deploy.BAT`,
		`C:\tools\deploy.ps1`,
		`C:\tools\deploy.vbs`,
		`C:\tools\deploy.js`,
		`C:\tools\deploy.hta`,
		`cmd.exe`,
		`powershell.exe`,
		`pwsh.exe`,
	}

	reg := workspace.NewRegistry()
	prov := newStubActionProvider()
	exts := make([]ActionExtensionSpec, 0, len(shims)+1)
	for i, s := range shims {
		exts = append(exts, ActionExtensionSpec{
			ID:       "shim-" + string(rune('a'+i)),
			Category: "ops",
			RiskTier: "A",
			Network:  "host",
			Command:  s,
		})
	}
	if runtime.GOOS == "windows" {
		// Use the current test binary (a legitimate .exe) with -test.list=^$ so it exits 0 cleanly.
		exePath, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		exts = append(exts, ActionExtensionSpec{
			ID:        "valid-exe",
			Category:  "diag",
			RiskTier:  "A",
			Network:   "host",
			Command:   exePath,
			FixedArgs: []string{"-test.list=^$"},
		})
	}
	prov.SetExtensions(exts)

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		DataDir:  t.TempDir(),
		Actions:  prov,
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	for i, s := range shims {
		if err := ValidateActionCommandEntrypoint(s); err == nil {
			t.Fatalf("ValidateActionCommandEntrypoint(%q) unexpectedly succeeded", s)
		}
		id := "host:shim-" + string(rune('a'+i))
		res := execSvc.Execute(context.Background(), "run_action", map[string]any{
			"action_id": id,
			"dry_run":   false,
		}, workspace.ModeExec)
		if !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeActionParamInvalid {
			t.Fatalf("TC-EXT-16 shim %q (%s) must be rejected with E_ACTION_PARAM_INVALID, got %+v", s, id, res)
		}
	}

	if runtime.GOOS == "windows" {
		res := execSvc.Execute(context.Background(), "run_action", map[string]any{
			"action_id": "host:valid-exe",
			"dry_run":   false,
		}, workspace.ModeExec)
		if res.IsError {
			t.Fatalf("TC-EXT-16 legitimate .exe action failed on Windows: %s", res.Text)
		}
		// Verify absolute Windows script path without .cmd/.bat/.ps1 extension guard still rejects .bat in buildRepoScriptArgv.
		if _, err := buildRepoScriptArgv("", filepath.Join(t.TempDir(), "evil.bat"), nil, false); err == nil || !strings.Contains(strings.ToLower(err.Error()), "windows script shim") {
			t.Fatalf("buildRepoScriptArgv must reject direct .bat script, got err=%v", err)
		}
	}
}
