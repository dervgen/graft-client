package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dervgen/graft-client/internal/agent"
)

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	fnErr := fn()
	_ = w.Close()
	os.Stdout = orig
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	return buf.String(), fnErr
}

func TestConfigShowSetStatusDoctorAndValidation(t *testing.T) {
	tmp := t.TempDir()
	// Isolate default config/token/data lookup from any live agent running on the host.
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, ".config"))
	t.Setenv("APPDATA", tmp)
	t.Setenv("LOCALAPPDATA", tmp)
	cfgPath := filepath.Join(tmp, "agent.json")
	allowedDir := filepath.Join(tmp, "projects")
	if err := os.MkdirAll(allowedDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// config set validates absolute root path and persists fields.
	if err := cmdConfig([]string{"set", "--config", cfgPath, "--add-allowed-root", "relative/path"}); err == nil {
		t.Fatal("expected relative --add-allowed-root to fail")
	}
	if err := cmdConfig([]string{"bogus"}); err == nil {
		t.Fatal("expected unknown config subcommand to fail")
	}

	out, err := captureStdout(t, func() error {
		return cmdConfig([]string{
			"set",
			"--config", cfgPath,
			"--console", "https://graft.example.com",
			"--name", "dev-box",
			"--max-mode", "exec",
			"--max-memory-mb", "2048",
			"--tmpfs-mb", "4096",
			"--max-disk-gb", "10",
			"--timeout-seconds", "120",
			"--max-concurrency", "4",
			"--log-level", "debug",
			"--log-retention-days", "3",
			"--log-max-file-mb", "10",
			"--log-payload-mode", "preview",
			"--add-allowed-root", allowedDir,
		})
	})
	if err != nil || !strings.Contains(out, "Saved config") {
		t.Fatalf("cmdConfig set = (%q, %v)", out, err)
	}

	// Duplicate allowed root stays idempotent.
	if _, err := captureStdout(t, func() error {
		return cmdConfig([]string{"set", "--config", cfgPath, "--add-allowed-root", allowedDir})
	}); err != nil {
		t.Fatalf("duplicate add-allowed-root failed: %v", err)
	}

	showOut, err := captureStdout(t, func() error {
		return cmdConfig([]string{"show", "--config", cfgPath})
	})
	if err != nil {
		t.Fatalf("cmdConfig show: %v", err)
	}
	var cfg agent.Config
	if err := json.Unmarshal([]byte(showOut), &cfg); err != nil {
		t.Fatalf("decode config show: %v\n%s", err, showOut)
	}
	if cfg.AgentName != "dev-box" || cfg.ConsoleURL != "https://graft.example.com" || cfg.MaxMode != "exec" ||
		cfg.Resources.MaxMemoryMB != 2048 || cfg.Resources.TmpfsMB != 4096 || cfg.Resources.MaxDiskGB != 10 ||
		cfg.Resources.CommandTimeoutSeconds != 120 || cfg.MaxExecConcurrency != 4 ||
		cfg.Logging.Level != "debug" || cfg.Logging.RetentionDays != 3 || cfg.Logging.MaxFileMB != 10 ||
		cfg.Logging.PayloadMode != "preview" || len(cfg.AllowedRoots) != 1 {
		t.Fatalf("unexpected persisted config: %+v", cfg)
	}

	// status (text and JSON).
	stText, err := captureStdout(t, func() error {
		return cmdStatus([]string{"--config", cfgPath})
	})
	if err != nil || !strings.Contains(stText, "name=dev-box") || !strings.Contains(stText, "paired=false") {
		t.Fatalf("cmdStatus text = (%q, %v)", stText, err)
	}
	stJSON, err := captureStdout(t, func() error {
		return cmdStatus([]string{"--config", cfgPath, "--json"})
	})
	if err != nil {
		t.Fatalf("cmdStatus json: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(stJSON), &parsed); err != nil {
		t.Fatalf("decode status json: %v", err)
	}
	if parsed["cli_only_ready"] != true || parsed["paired"] != false {
		t.Fatalf("unexpected status json: %+v", parsed)
	}

	// doctor outputs core diagnostics, 8/8 bridges incl. gitlab, and standalone Electron fallback.
	docOut, err := captureStdout(t, func() error {
		return cmdDoctor([]string{"--config", cfgPath})
	})
	if err != nil || !strings.Contains(docOut, "sandbox_tier=") || !strings.Contains(docOut, "electron_ui=") ||
		!strings.Contains(docOut, "/8 (") || !strings.Contains(docOut, "gitlab=") {
		t.Fatalf("cmdDoctor = (%q, %v)", docOut, err)
	}

	// Corrupt git-hosts.enc degrades both github and gitlab in doctor output.
	stateDir := filepath.Join(cfg.DataDir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "git-hosts.enc"), []byte("corrupted-vault"), 0o600); err != nil {
		t.Fatal(err)
	}
	docCorrupt, err := captureStdout(t, func() error {
		return cmdDoctor([]string{"--config", cfgPath})
	})
	if err != nil || !strings.Contains(docCorrupt, "github=false gitlab=false") {
		t.Fatalf("expected corrupt vault to degrade github & gitlab in doctor, got (%q, %v)", docCorrupt, err)
	}
	_ = os.Remove(filepath.Join(stateDir, "git-hosts.enc"))

	// D-05: cmdBugreport redacts active GitHostStore secrets and includes incidents & dependencies.
	gs, err := agent.NewGitHostStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	customGitSecret := "custom_opaque_git_secret_987654321"
	if _, err := gs.Add(agent.AddGitAccountInput{
		Provider: agent.ProviderGitLab,
		Host:     "https://gitlab.example.com",
		Label:    "Corp GL",
		Token:    customGitSecret,
	}); err != nil {
		t.Fatal(err)
	}
	logsDir := agent.DefaultLogsDir(cfg)
	if err := os.MkdirAll(logsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logsDir, "agent.log"), []byte("leaked="+customGitSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "incidents.jsonl"), []byte(`{"id":"inc_bug1","kind":"crash","summary_code":"worker_crashed"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bugOut, err := captureStdout(t, func() error {
		return cmdBugreport([]string{"--config", cfgPath, "--no-netcheck"})
	})
	if err != nil {
		t.Fatalf("cmdBugreport: %v", err)
	}
	if strings.Contains(bugOut, customGitSecret) {
		t.Fatalf("cmdBugreport leaked active GitHostStore secret:\n%s", bugOut)
	}
	if !strings.Contains(bugOut, "[incidents_tail_redacted]") || !strings.Contains(bugOut, "worker_crashed") {
		t.Fatalf("cmdBugreport missing incidents section:\n%s", bugOut)
	}
	if !strings.Contains(bugOut, "[dependencies_summary]") || !strings.Contains(bugOut, "git_hosts") {
		t.Fatalf("cmdBugreport missing dependencies summary:\n%s", bugOut)
	}
}

func TestHistoryLogsUIFallbackAndUIAPIGuards(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "agent.json")
	cfg := agent.DefaultConfig()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.TokenFile = filepath.Join(tmp, "agent.token")
	if err := agent.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	act, _, err := openActivity(cfg, "secret-token-value")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = act.Close() }()
	if err := act.RecordOperation(agent.OperationRecord{
		Event:       "tool_call",
		Tool:        "read_file",
		Status:      "completed",
		Action:      "main.go",
		ArgvPreview: "read main.go",
		DurationMS:  12,
	}); err != nil {
		t.Fatal(err)
	}
	slog.New(act.NewLogHandler(io.Discard)).Info("hello-log-entry")

	histText, err := captureStdout(t, func() error {
		return cmdHistory([]string{"--config", cfgPath, "--tool", "read_file"})
	})
	if err != nil || !strings.Contains(histText, "tool_call:read_file") {
		t.Fatalf("cmdHistory text = (%q, %v)", histText, err)
	}
	histJSON, err := captureStdout(t, func() error {
		return cmdHistory([]string{"--config", cfgPath, "--json"})
	})
	if err != nil || !strings.Contains(histJSON, `"total": 1`) {
		t.Fatalf("cmdHistory json = (%q, %v)", histJSON, err)
	}
	if _, err := captureStdout(t, func() error {
		return cmdHistory([]string{"--config", cfgPath, "--clear"})
	}); err != nil {
		t.Fatalf("cmdHistory clear: %v", err)
	}
	emptyHist, err := captureStdout(t, func() error {
		return cmdHistory([]string{"--config", cfgPath})
	})
	if err != nil || !strings.Contains(emptyHist, "No operation records found") {
		t.Fatalf("empty cmdHistory = (%q, %v)", emptyHist, err)
	}

	logsText, err := captureStdout(t, func() error {
		return cmdLogs([]string{"--config", cfgPath, "--lines", "10"})
	})
	if err != nil || !strings.Contains(logsText, "hello-log-entry") {
		t.Fatalf("cmdLogs text = (%q, %v)", logsText, err)
	}
	logsJSON, err := captureStdout(t, func() error {
		return cmdLogs([]string{"--config", cfgPath, "--json"})
	})
	if err != nil || !strings.Contains(logsJSON, `"total": 1`) {
		t.Fatalf("cmdLogs json = (%q, %v)", logsJSON, err)
	}
	if _, err := captureStdout(t, func() error {
		return cmdLogs([]string{"--config", cfgPath, "--clear"})
	}); err != nil {
		t.Fatalf("cmdLogs clear: %v", err)
	}
	emptyLogs, err := captureStdout(t, func() error {
		return cmdLogs([]string{"--config", cfgPath})
	})
	if err != nil || !strings.Contains(emptyLogs, "No log entries found") {
		t.Fatalf("empty cmdLogs = (%q, %v)", emptyLogs, err)
	}

	// cmdUI with unbuilt desktop directory reports actionable error.
	unbuilt := filepath.Join(tmp, "desktop-unbuilt")
	if err := os.MkdirAll(unbuilt, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unbuilt, "package.json"), []byte(`{"name":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GRAFT_AGENT_DESKTOP_DIR", "")
	if err := cmdUI([]string{"--config", cfgPath, "--desktop-dir", unbuilt}); err == nil || !strings.Contains(err.Error(), "not built yet") {
		t.Fatalf("expected unbuilt desktop error, got %v", err)
	}

	// cmdUIAPI rejects non-loopback bind before opening a listener.
	if err := cmdUIAPI([]string{"--config", cfgPath, "--listen", "0.0.0.0:9999"}); err == nil || !strings.Contains(err.Error(), "refusing non-loopback") {
		t.Fatalf("expected non-loopback refusal, got %v", err)
	}

	// cmdRun fails loudly when unpaired.
	if err := cmdRun([]string{"--config", cfgPath}); err == nil || !strings.Contains(err.Error(), "agent not paired") {
		t.Fatalf("expected unpaired cmdRun error, got %v", err)
	}
	// cmdLogout succeeds cleanly even when token file does not exist.
	if _, err := captureStdout(t, func() error {
		return cmdLogout([]string{"--config", cfgPath})
	}); err != nil {
		t.Fatalf("cmdLogout without token failed: %v", err)
	}
}

func TestCmdLoginTokenStdinConsoleSwitch(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "agent.json")
	tokPath := filepath.Join(tmp, "agent.token")
	cfg := agent.DefaultConfig()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.TokenFile = tokPath
	cfg.ConsoleURL = "HTTPS://CONSOLE-A.EXAMPLE.COM/"
	cfg.AgentID = "agt_0123456789abcdef"
	cfg.AgentName = "accept-box"
	if err := agent.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	runStdinLogin := func(consoleURL, tok string) agent.Config {
		t.Helper()
		origStdin := os.Stdin
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.WriteString(tok + "\n"); err != nil {
			t.Fatal(err)
		}
		_ = w.Close()
		os.Stdin = r
		_, loginErr := captureStdout(t, func() error {
			return cmdLogin([]string{"--config", cfgPath, "--console", consoleURL, "--token-stdin"})
		})
		os.Stdin = origStdin
		_ = r.Close()
		if loginErr != nil {
			t.Fatalf("cmdLogin --token-stdin (%s): %v", consoleURL, loginErr)
		}
		loaded, err := agent.LoadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		return loaded
	}

	// Same console origin (different casing / trailing slash) preserves existing agent_id.
	same := runStdinLogin("https://console-a.example.com", "gagt1_"+"token_same_origin_123")
	if same.AgentID != "agt_0123456789abcdef" {
		t.Fatalf("expected agent_id preserved for normalized same console URL, got %q", same.AgentID)
	}

	// Switching to a different console URL must clear stale agent_id.
	switched := runStdinLogin("https://console-b.example.com", "gagt1_"+"token_other_origin_456")
	if switched.AgentID != "" {
		t.Fatalf("expected stale agent_id cleared when switching console URL, got %q", switched.AgentID)
	}
	if switched.ConsoleURL != "https://console-b.example.com" {
		t.Fatalf("unexpected console URL after switch: %q", switched.ConsoleURL)
	}
}

func TestCmdConfigRejectsSpaceSeparatedAutoStart(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "agent.json")
	cfg := agent.DefaultConfig()
	cfg.ConsoleURL = "https://console.example.com"
	cfg.DataDir = filepath.Join(tmp, "data")
	if err := agent.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	err := cmdConfig([]string{"set", "--config", cfgPath, "--auto-start", "false"})
	if err == nil || !strings.Contains(err.Error(), "unexpected positional arguments") {
		t.Fatalf("expected positional argument rejection for space-separated --auto-start false, got %v", err)
	}
	loaded, lErr := agent.LoadConfig(cfgPath)
	if lErr != nil || loaded.AutoStart {
		t.Fatalf("expected auto_start to remain false, got auto_start=%v err=%v", loaded.AutoStart, lErr)
	}
}

func TestSyncAutoStartConfigScope(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "agent.json")
	cfg := agent.DefaultConfig()
	cfg.ConsoleURL = "https://console.example.com"
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.AutoStart = false
	if err := agent.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	// Non-default service name must not modify primary agent.json.
	syncAutoStartConfig(cfgPath, "graft-test-secondary", true)
	if got, _ := agent.LoadConfig(cfgPath); got.AutoStart {
		t.Fatal("non-default service name must not flip auto_start")
	}

	// Default service name updates agent.json.
	syncAutoStartConfig(cfgPath, "graft-agent", true)
	if got, _ := agent.LoadConfig(cfgPath); !got.AutoStart {
		t.Fatal("expected default service name to set auto_start=true")
	}
	syncAutoStartConfig(cfgPath, "graft-agent", false)
	if got, _ := agent.LoadConfig(cfgPath); got.AutoStart {
		t.Fatal("expected default service name to set auto_start=false")
	}
}

func TestNEG400_05_CLIOpenPreservesDaemonCleanShutdownAndSkipsQuickCheck(t *testing.T) {
	tmp := t.TempDir()
	cfg := agent.DefaultConfig()
	cfg.DataDir = filepath.Join(tmp, "data")

	// 1. Exclusive daemon holds ActivityStore (clean_shutdown='0' while running).
	daemonAct, _, err := openDaemonActivity(cfg)
	if err != nil {
		t.Fatalf("openDaemonActivity: %v", err)
	}
	defer func() { _ = daemonAct.Close() }()
	if err := daemonAct.RecordOperation(agent.OperationRecord{
		Event:  "tool_call",
		Tool:   "status_check",
		Status: "ok",
	}); err != nil {
		t.Fatalf("daemon RecordOperation: %v", err)
	}

	// 2. Short-lived CLI opens activity store via openActivity(cfg) and closes it.
	cliAct, _, err := openActivity(cfg)
	if err != nil {
		t.Fatalf("CLI openActivity: %v", err)
	}
	if _, _, qErr := cliAct.QueryOperations(agent.OperationFilter{Limit: 10}); qErr != nil {
		t.Fatalf("CLI QueryOperations: %v", qErr)
	}
	if err := cliAct.Close(); err != nil {
		t.Fatalf("CLI Close: %v", err)
	}

	// 3. audit_meta.clean_shutdown must still be '0' (daemon still owns lifecycle).
	db, err := sql.Open("sqlite", daemonAct.DBPath())
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = db.Close() }()
	var cleanVal string
	if err := db.QueryRow("SELECT value FROM audit_meta WHERE key = 'clean_shutdown'").Scan(&cleanVal); err != nil {
		t.Fatalf("query clean_shutdown: %v", err)
	}
	if cleanVal != "0" {
		t.Fatalf("NEG-400-05 violation: CLI openActivity/Close overwrote clean_shutdown to %q, want '0'", cleanVal)
	}
}
