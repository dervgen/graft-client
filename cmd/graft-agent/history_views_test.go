package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
)

func TestHistoryAuditViewsCLI(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "agent.json")
	cfg := agent.DefaultConfig()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.TokenFile = filepath.Join(tmp, "agent.token")
	if err := agent.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	act, _, err := openActivity(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seed := []agent.OperationRecord{
		{
			Timestamp:     t0,
			Event:         "tool_call",
			SessionID:     "sess_cli",
			WorkspaceID:   "ws_cli",
			Repo:          "acme/cli",
			Tool:          "run_command",
			Status:        "completed",
			ExitCode:      0,
			DurationMS:    45,
			ArgvPreview:   "go test ./cmd/...",
			ArgsPreview:   `{"argv":["go","test","./cmd/..."],"cwd":"."}`,
			AccessedPaths: []string{},
		},
		{
			Timestamp:     t0.Add(time.Second),
			Event:         "tool_call",
			SessionID:     "sess_cli",
			WorkspaceID:   "ws_cli",
			Repo:          "acme/cli",
			Tool:          "edit_file",
			Action:        "replace",
			Status:        "ok",
			AccessedPaths: []string{"cmd/graft-agent/main.go"},
		},
		{
			Timestamp:     t0.Add(2 * time.Second),
			Event:         "tool_call",
			SessionID:     "sess_cli",
			WorkspaceID:   "ws_cli",
			Repo:          "acme/cli",
			Tool:          "github_submit_pr",
			Status:        "ok",
			ResultPreview: `{"branch":"feat/cli","head_sha":"abc999","pr":{"number":88,"url":"https://github.com/acme/cli/pull/88","title":"feat cli"}}`,
		},
	}
	for _, r := range seed {
		if err := act.RecordOperation(r); err != nil {
			_ = act.Close()
			t.Fatal(err)
		}
	}
	if err := act.Close(); err != nil {
		t.Fatal(err)
	}

	// Sessions view (text + json).
	sessText, err := captureStdout(t, func() error {
		return cmdHistory([]string{"--config", cfgPath, "--view", "sessions", "--workspace", "ws_cli", "--repo", "acme/cli"})
	})
	if err != nil || !strings.Contains(sessText, "sess_cli") || !strings.Contains(sessText, "ops=3") {
		t.Fatalf("sessions text = (%q, %v)", sessText, err)
	}
	sessJSON, err := captureStdout(t, func() error {
		return cmdHistory([]string{"--config", cfgPath, "--view", "sessions", "--json"})
	})
	if err != nil {
		t.Fatalf("sessions json err: %v", err)
	}
	var sessDoc struct {
		Total int `json:"total"`
	}
	if err := json.Unmarshal([]byte(sessJSON), &sessDoc); err != nil || sessDoc.Total != 1 {
		t.Fatalf("sessions json = %s err=%v", sessJSON, err)
	}

	// Commands view (text + json).
	cmdText, err := captureStdout(t, func() error {
		return cmdHistory([]string{"--config", cfgPath, "--view", "commands", "--session", "sess_cli", "--q", "go test"})
	})
	if err != nil || !strings.Contains(cmdText, "go test ./cmd/...") {
		t.Fatalf("commands text = (%q, %v)", cmdText, err)
	}
	cmdJSON, err := captureStdout(t, func() error {
		return cmdHistory([]string{"--config", cfgPath, "--view", "commands", "--json"})
	})
	if err != nil || !strings.Contains(cmdJSON, `"total": 1`) {
		t.Fatalf("commands json = (%q, %v)", cmdJSON, err)
	}

	// Files view (text + json) with --path and --kind.
	filesText, err := captureStdout(t, func() error {
		return cmdHistory([]string{"--config", cfgPath, "--view", "files", "--session", "sess_cli", "--path", "main.go", "--kind", "edit"})
	})
	if err != nil || !strings.Contains(filesText, "cmd/graft-agent/main.go") || !strings.Contains(filesText, "edit") {
		t.Fatalf("files text = (%q, %v)", filesText, err)
	}
	filesJSON, err := captureStdout(t, func() error {
		return cmdHistory([]string{"--config", cfgPath, "--view", "files", "--kind", "edit", "--json"})
	})
	if err != nil || !strings.Contains(filesJSON, `"total": 1`) {
		t.Fatalf("files json = (%q, %v)", filesJSON, err)
	}

	// PRs view (text + json) with --repo.
	prsText, err := captureStdout(t, func() error {
		return cmdHistory([]string{"--config", cfgPath, "--view", "prs", "--session", "sess_cli", "--repo", "acme/cli"})
	})
	if err != nil || !strings.Contains(prsText, "#88") || !strings.Contains(prsText, "feat/cli") {
		t.Fatalf("prs text = (%q, %v)", prsText, err)
	}
	prsJSON, err := captureStdout(t, func() error {
		return cmdHistory([]string{"--config", cfgPath, "--view", "prs", "--json"})
	})
	if err != nil || !strings.Contains(prsJSON, `"total": 1`) {
		t.Fatalf("prs json = (%q, %v)", prsJSON, err)
	}

	// Invalid --view fails clearly.
	if err := cmdHistory([]string{"--config", cfgPath, "--view", "unknown_view"}); err == nil || !strings.Contains(err.Error(), "unknown --view") {
		t.Fatalf("expected invalid --view error, got %v", err)
	}
}
