package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/redact"
)

func writeArgEchoScript(t *testing.T, dir string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test helper skipped on windows")
	}
	// Use a tiny compiled or python3/sh-free binary? Wait: direct executable script
	// is allowed for host extensions as long as command itself is not a bare shell.
	scriptPath := filepath.Join(dir, "echo-argv")
	body := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done\n"
	if err := os.WriteFile(scriptPath, []byte(body), 0o700); err != nil {
		t.Fatalf("write echo-argv: %v", err)
	}
	return scriptPath
}

func TestActionFlagFalseAndConfirmFlagMatrix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX executable script test skipped on windows")
	}
	ws, reg, dataDir := setupActionTestWorkspace(t, "", "", "")
	binDir := t.TempDir()
	echoBin := writeArgEchoScript(t, binDir)

	prov := newStubActionProvider()
	prov.SetExtensions([]ActionExtensionSpec{
		{
			ID:            "disk-clean",
			Category:      "ops",
			RiskTier:      "B",
			DefaultDryRun: true,
			Network:       "host",
			Command:       echoBin,
			FixedArgs:     []string{"disk", "clean"},
			ConfirmFlag:   "--yes-i-know",
			Params: []ActionParamSpec{
				{
					Name:     "op",
					Type:     "enum",
					Values:   []string{"safe", "force"},
					Flag:     "--op",
					Required: true,
					TierOverrides: map[string]string{
						"force": "C",
					},
				},
				{
					Name:      "dry_run",
					Type:      "bool",
					FlagTrue:  "--dry-run",
					FlagFalse: "--apply",
				},
				{
					Name:      "verbose",
					Type:      "bool",
					FlagTrue:  "--verbose",
					FlagFalse: "--quiet",
				},
			},
		},
	})

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		DataDir:  dataDir,
		Actions:  prov,
		Redactor: redact.NewRedactor(),
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	run := func(args map[string]any) CallResult {
		return execSvc.Execute(context.Background(), "run_action", args, workspace.ModeExec)
	}

	parseStdoutLines := func(t *testing.T, res CallResult) []string {
		t.Helper()
		if res.IsError {
			t.Fatalf("expected success, got error: text=%s", res.Text)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(res.Text), &payload); err != nil {
			t.Fatalf("unmarshal result: %v (%s)", err, res.Text)
		}
		out, _ := payload["output"].(string)
		return strings.Fields(out)
	}

	// 1. Default dry_run=true on Tier B emits FlagTrue (--dry-run), never FlagFalse (--apply) or ConfirmFlag.
	lines := parseStdoutLines(t, run(map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "host:disk-clean",
		"params":       map[string]any{"op": "safe", "verbose": false},
	}))
	if !slices.Contains(lines, "--dry-run") || slices.Contains(lines, "--apply") {
		t.Fatalf("default dry_run should emit --dry-run without --apply, got %v", lines)
	}
	if !slices.Contains(lines, "--quiet") || slices.Contains(lines, "--verbose") {
		t.Fatalf("verbose=false should emit --quiet without --verbose, got %v", lines)
	}
	if slices.Contains(lines, "--yes-i-know") {
		t.Fatalf("confirm_flag must not be emitted on Tier B, got %v", lines)
	}

	// 2. Explicit dry_run=false on Tier B emits FlagFalse (--apply), never FlagTrue (--dry-run).
	// NEG-EXT-03: Even with confirm=true, Tier B must NOT inject ConfirmFlag.
	lines = parseStdoutLines(t, run(map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "host:disk-clean",
		"dry_run":      false,
		"confirm":      true,
		"params":       map[string]any{"op": "safe"},
	}))
	if !slices.Contains(lines, "--apply") || slices.Contains(lines, "--dry-run") {
		t.Fatalf("dry_run=false should emit --apply without --dry-run, got %v", lines)
	}
	if slices.Contains(lines, "--yes-i-know") {
		t.Fatalf("NEG-EXT-03 violated: confirm_flag emitted on Tier B, got %v", lines)
	}

	// 3. NEG-EXT-01: Conflicting top-level dry_run=true vs params.dry_run=false rejected with E_ACTION_PARAM_INVALID.
	res := run(map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "host:disk-clean",
		"dry_run":      true,
		"params":       map[string]any{"op": "safe", "dry_run": false},
	})
	if !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeActionParamInvalid {
		t.Fatalf("NEG-EXT-01: expected E_ACTION_PARAM_INVALID on dry_run conflict, got isErr=%v code=%s text=%s", res.IsError, res.Telemetry.ErrorCode, res.Text)
	}

	// 3b. NEG-EXT-01b: Omitted top-level dry_run (defaults true on Tier B) vs params.dry_run=false must also reject.
	res = run(map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "host:disk-clean",
		"params":       map[string]any{"op": "safe", "dry_run": false},
	})
	if !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeActionParamInvalid {
		t.Fatalf("NEG-EXT-01b: expected E_ACTION_PARAM_INVALID when params.dry_run=false bypasses default dry_run, got isErr=%v code=%s text=%s", res.IsError, res.Telemetry.ErrorCode, res.Text)
	}

	// 4. NEG-EXT-02: Tier C with confirm=true but dry_run=true (preview) must NOT inject ConfirmFlag.
	lines = parseStdoutLines(t, run(map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "host:disk-clean",
		"dry_run":      true,
		"confirm":      true,
		"params":       map[string]any{"op": "force"},
	}))
	if !slices.Contains(lines, "--dry-run") || slices.Contains(lines, "--apply") {
		t.Fatalf("Tier C dry_run=true should emit --dry-run without --apply, got %v", lines)
	}
	if slices.Contains(lines, "--yes-i-know") {
		t.Fatalf("NEG-EXT-02 violated: confirm_flag injected during dry_run=true preview, got %v", lines)
	}

	// 5. Tier C with confirm=true and dry_run=false injects both --apply and --yes-i-know.
	lines = parseStdoutLines(t, run(map[string]any{
		"workspace_id": ws.ID,
		"action_id":    "host:disk-clean",
		"dry_run":      false,
		"confirm":      true,
		"params":       map[string]any{"op": "force"},
	}))
	if !slices.Contains(lines, "--apply") || !slices.Contains(lines, "--yes-i-know") {
		t.Fatalf("Tier C confirm=true dry_run=false must emit --apply and --yes-i-know, got %v", lines)
	}
	if slices.Contains(lines, "--dry-run") {
		t.Fatalf("Tier C dry_run=false must not emit --dry-run, got %v", lines)
	}
}

func TestCanonicalArgsSchemaSHA256FlagFalse(t *testing.T) {
	// NEG-EXT-07: Empty FlagFalse preserves existing canonical hash; non-empty FlagFalse changes digest.
	base := map[string]RepoPlaybookArgSchema{
		"dry_run": {
			Type:     "bool",
			FlagTrue: "--dry-run",
		},
	}
	withEmptyFalse := map[string]RepoPlaybookArgSchema{
		"dry_run": {
			Type:      "bool",
			FlagTrue:  "--dry-run",
			FlagFalse: "",
		},
	}
	withFlagFalse := map[string]RepoPlaybookArgSchema{
		"dry_run": {
			Type:      "bool",
			FlagTrue:  "--dry-run",
			FlagFalse: "--apply",
		},
	}
	hBase := CanonicalArgsSchemaSHA256(base)
	hEmpty := CanonicalArgsSchemaSHA256(withEmptyFalse)
	hFalse := CanonicalArgsSchemaSHA256(withFlagFalse)
	if hBase != hEmpty {
		t.Fatalf("empty FlagFalse changed canonical digest: %s != %s", hBase, hEmpty)
	}
	if hBase == hFalse {
		t.Fatalf("NEG-EXT-07: adding FlagFalse did not change canonical digest (%s)", hBase)
	}
}
