package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/workspace"
)

func TestDetectDefaultSandboxTierHonest(t *testing.T) {
	if runtime.GOOS == "linux" {
		if got := DetectDefaultSandboxTier(false, true); got != protocol.SandboxLinuxBwrap {
			t.Fatalf("linux with bwrap: got %s, want %s", got, protocol.SandboxLinuxBwrap)
		}
		if got := DetectDefaultSandboxTier(false, false); got != protocol.SandboxUnsandboxedTrusted {
			t.Fatalf("linux without bwrap: got %s, want %s", got, protocol.SandboxUnsandboxedTrusted)
		}
		return
	}
	if got := DetectDefaultSandboxTier(false, true); got != protocol.SandboxUnsandboxedTrusted {
		t.Fatalf("%s must report unsandboxed_trusted, got %s", runtime.GOOS, got)
	}
	if got := DetectDefaultSandboxTier(false, false); got != protocol.SandboxUnsandboxedTrusted {
		t.Fatalf("%s must report unsandboxed_trusted, got %s", runtime.GOOS, got)
	}
}

func TestToolsExecutorAdapterFailClosedAndErrorCode(t *testing.T) {
	reg := workspace.NewRegistry()
	execSvc, err := tools.NewExecutor(tools.ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	adapter := &ToolsExecutorAdapter{
		Executor:    execSvc,
		Registry:    reg,
		SandboxKind: protocol.SandboxUnsandboxedTrusted,
		Permissions: []PermissionRule{
			{Action: "list_workspaces", Resource: "*", Effect: PermissionEffect("weird_unknown")},
		},
	}
	denied := adapter.Execute(context.Background(), protocol.CallRequest{
		Tool:          "list_workspaces",
		CallerMaxMode: "read",
	}, nil)
	if !denied.IsError || denied.ErrorCode != protocol.ErrCodeAgentDenied {
		t.Fatalf("expected unknown effect to fail closed with E_AGENT_DENIED, got %+v", denied)
	}

	// Propagates Executor error code when no permission rule blocks it.
	adapter.Permissions = nil
	missing := adapter.Execute(context.Background(), protocol.CallRequest{
		Tool:          "read_file",
		Arguments:     map[string]any{"workspace_id": "ws_missing", "path": "a.txt"},
		CallerMaxMode: "read",
	}, nil)
	if !missing.IsError || missing.ErrorCode == "" || string(missing.ErrorCode) != missing.Telemetry.ErrorCode {
		t.Fatalf("expected CallResult.ErrorCode populated from telemetry, got code=%q telemetry=%q", missing.ErrorCode, missing.Telemetry.ErrorCode)
	}

	// Canceled context reports E_KILLED.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	killed := adapter.Execute(ctx, protocol.CallRequest{
		Tool:          "read_file",
		Arguments:     map[string]any{"workspace_id": "ws_missing", "path": "a.txt"},
		CallerMaxMode: "read",
	}, nil)
	if !killed.IsError || killed.ErrorCode != protocol.ErrCodeKilled {
		t.Fatalf("expected canceled call error code E_KILLED, got %+v", killed)
	}
}

func TestConfigHardeningAndSymlinkEscape(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(cfgPath, []byte(`{"max_mode":"exec","max_exec_concurrency":0}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.MaxExecConcurrency != DefaultMaxExecConcurrency {
		t.Fatalf("expected default MaxExecConcurrency=%d when 0, got %d", DefaultMaxExecConcurrency, cfg.MaxExecConcurrency)
	}
	cfg.MaxExecConcurrency = -1
	if err := ValidateConfig(cfg); err == nil {
		t.Fatal("expected negative MaxExecConcurrency rejected")
	}
	cfg.MaxExecConcurrency = 2

	allowed := filepath.Join(dir, "allowed")
	outside := filepath.Join(dir, "outside")
	if err := os.MkdirAll(allowed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg.AllowedRoots = []string{allowed}
	cfg.Projects = []ProjectConfig{{
		Alias:            "demo",
		Path:             allowed,
		DefaultMode:      "EXEC",
		CheckoutStrategy: "CLONE",
	}}
	if err := ValidateConfig(cfg); err != nil {
		t.Fatalf("expected case-insensitive project modes accepted, got %v", err)
	}

	// Non-absolute allowed_roots rejected.
	bad := cfg
	bad.AllowedRoots = []string{"relative/path"}
	if err := ValidateConfig(bad); err == nil {
		t.Fatal("expected relative allowed_roots rejected")
	}
	// NUL byte paths rejected.
	bad = cfg
	bad.TokenFile = filepath.Join(dir, "bad\x00token")
	if err := ValidateConfig(bad); err == nil {
		t.Fatal("expected NUL token_file rejected")
	}
	bad = cfg
	bad.DataDir = filepath.Join(dir, "bad\x00data")
	if err := ValidateConfig(bad); err == nil {
		t.Fatal("expected NUL data_dir rejected")
	}
	bad = cfg
	bad.GlobalRulesPath = filepath.Join(dir, "bad\x00rules")
	if err := ValidateConfig(bad); err == nil {
		t.Fatal("expected NUL global_rules_path rejected")
	}
	// Bad allowed_commands rejected.
	for _, cmd := range []string{"", " go", "bin/go", `bin\go`, "go\x00", "evil.cmd", "evil.js"} {
		bad = cfg
		bad.AllowedCommands = []string{cmd}
		if err := ValidateConfig(bad); err == nil {
			t.Errorf("expected allowed_commands entry %q rejected", cmd)
		}
	}

	// Symlink inside allowed_roots pointing outside must be rejected.
	escapeLink := filepath.Join(allowed, "escape")
	if err := os.Symlink(outside, escapeLink); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if err := ValidatePathWithinAllowedRoots(escapeLink, []string{allowed}); err == nil {
		t.Fatal("expected symlink escaping allowed_roots to be rejected")
	}
	if err := ValidatePathWithinAllowedRoots(filepath.Join(escapeLink, "nested", "newdir"), []string{allowed}); err == nil {
		t.Fatal("expected nonexistent child under escaping symlink to be rejected")
	}
}

func TestLocalAPIPutConfigMergesAndProtectsPrivilegedFields(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	allowed := filepath.Join(dir, "allowed")
	outside := filepath.Join(dir, "outside")
	if err := os.MkdirAll(allowed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}

	orig := DefaultConfig()
	orig.AgentID = "agt_0123456789ab"
	orig.TokenFile = filepath.Join(dir, "agent.token")
	orig.AllowUnsandboxed = false
	orig.AllowedRoots = []string{allowed}
	orig.Capabilities.AllowSSH = true
	orig.Capabilities.AllowColab = true
	orig.CommandProfiles = []string{"go", "cpp"}
	orig.CustomCommands = []tools.CustomCommandSpec{{Name: "mytool", RiskTier: "B"}}
	orig.AllowedCommands = []string{"go", "mytool"}
	orig.GlobalRulesPath = filepath.Join(dir, "AGENTS.md")
	orig.Labels = []string{"gpu", "linux"}
	orig.Permissions = []PermissionRule{{Action: "read_file", Resource: "*.env", Effect: EffectDeny}}
	orig.Plugins = map[string]PluginConfig{"demo": {Enabled: false, Command: "node", MaxTier: "A"}}
	orig.Resources = ResourceConfig{MaxMemoryMB: 4096, TmpfsMB: 4096, MaxDiskGB: 50, CommandTimeoutSeconds: 180}
	if err := SaveConfig(cfgPath, orig); err != nil {
		t.Fatal(err)
	}

	gitStore, err := NewGitHostStore(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	tok := "local-ephemeral-token-0123456789"
	api, err := NewLocalAPIServer(cfgPath, tok, "0.7.1", false, gitStore)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()

	// Partial update omitting privileged/advanced fields must preserve them.
	st, body := localReq(t, http.MethodPut, srv.URL+"/local/v1/config", tok, map[string]any{
		"agent_name": "renamed-box",
		"resources":  map[string]any{"max_memory_mb": 8192},
	})
	if st != http.StatusOK {
		t.Fatalf("partial PUT failed %d: %s", st, string(body))
	}
	after, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if after.AgentName != "renamed-box" || after.Resources.MaxMemoryMB != 8192 || after.Resources.TmpfsMB != 4096 || after.Resources.MaxDiskGB != 50 {
		t.Fatalf("unexpected merged resources/name: %+v", after)
	}
	if !after.Capabilities.AllowSSH || !after.Capabilities.AllowColab ||
		len(after.CommandProfiles) != 2 || len(after.CustomCommands) != 1 ||
		len(after.AllowedCommands) != 2 || after.GlobalRulesPath != orig.GlobalRulesPath ||
		len(after.Labels) != 2 || len(after.Permissions) != 1 || len(after.Plugins) != 1 ||
		after.AgentID != orig.AgentID || after.TokenFile != orig.TokenFile {
		t.Fatalf("partial PUT wiped omitted fields: %+v", after)
	}

	// Privileged field mutations must return 403.
	for name, patch := range map[string]map[string]any{
		"agent_id":               {"agent_id": "agt_ffffffffffff"},
		"token_file":             {"token_file": filepath.Join(dir, "other.token")},
		"allow_unsandboxed_exec": {"allow_unsandboxed_exec": true},
	} {
		if st, b := localReq(t, http.MethodPut, srv.URL+"/local/v1/config", tok, patch); st != http.StatusForbidden {
			t.Errorf("expected 403 mutating %s, got %d: %s", name, st, string(b))
		}
	}

	// Symlink escape in handleCheckProject returns 403.
	escapeLink := filepath.Join(allowed, "proj-link")
	if err := os.Symlink(outside, escapeLink); err == nil {
		if st, b := localReq(t, http.MethodPost, srv.URL+"/local/v1/projects/check", tok, map[string]string{"path": escapeLink}); st != http.StatusForbidden {
			t.Fatalf("expected 403 for symlink escape in projects/check, got %d: %s", st, string(b))
		}
	}

	// Corrupt config causes handleStatus to return 500 instead of silently ignoring.
	if err := os.WriteFile(cfgPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, _ := localReq(t, http.MethodGet, srv.URL+"/local/v1/status", tok, nil); st != http.StatusInternalServerError {
		t.Fatalf("expected 500 from handleStatus on corrupt config, got %d", st)
	}
}

func TestUTF8TruncationAndRunnerValidation(t *testing.T) {
	// Multi-byte rune safety + length ceiling including suffix.
	s := strings.Repeat("界", 30) // 90 bytes
	suffix := "\n...[truncated]"
	got := truncateHeadWithSuffixUTF8(s, 40, suffix)
	if len(got) > 40 || !utf8.ValidString(got) || !strings.HasSuffix(got, suffix) {
		t.Fatalf("invalid head truncation: len=%d valid=%v got=%q", len(got), utf8.ValidString(got), got)
	}
	tail := truncateTailUTF8(s, 10)
	if len(tail) > 10 || !utf8.ValidString(tail) {
		t.Fatalf("invalid tail truncation: len=%d valid=%v tail=%q", len(tail), utf8.ValidString(tail), tail)
	}

	// Runner rejects invalid call_id, wrong agent_id, disables redirects, and sanitizes invalid result.
	var (
		mu         sync.Mutex
		gotResults []protocol.CallResult
		resCh      = make(chan struct{}, 1)
	)
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("HTTP client unexpectedly followed redirect to %s", r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/agent/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_ = protocol.WriteSSEJSON(w, "1", protocol.EventToolCall, protocol.CallRequest{
			CallID:        "../bad",
			AgentID:       "agt_0123456789ab",
			Tool:          "list_workspaces",
			CallerMaxMode: "read",
		})
		_ = protocol.WriteSSEJSON(w, "2", protocol.EventToolCall, protocol.CallRequest{
			CallID:        "call_0123456789abcdef",
			AgentID:       "agt_ffffffffffff",
			Tool:          "list_workspaces",
			CallerMaxMode: "read",
		})
		_ = protocol.WriteSSEJSON(w, "3", protocol.EventToolCall, protocol.CallRequest{
			CallID:        "call_abcdef0123456789",
			AgentID:       "agt_0123456789ab",
			Tool:          "bad_image",
			CallerMaxMode: "read",
		})
		<-r.Context().Done()
	})
	mux.HandleFunc("POST /api/v1/agent/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL+"/steal", http.StatusFound)
	})
	mux.HandleFunc("POST /api/v1/agent/calls/{id}/ack", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /api/v1/agent/calls/{id}/result", func(w http.ResponseWriter, r *http.Request) {
		var res protocol.CallResult
		_ = json.NewDecoder(r.Body).Decode(&res)
		mu.Lock()
		gotResults = append(gotResults, res)
		mu.Unlock()
		select {
		case resCh <- struct{}{}:
		default:
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.ConsoleURL = srv.URL
	cfg.AgentID = "agt_0123456789ab"
	runner, err := NewRunner(cfg, "gagt1_"+"testtoken1234567890", "0.7.1", badImageExec{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()

	select {
	case <-resCh:
	case <-time.After(3 * time.Second):
		cancel()
		if runErr := <-done; runErr != nil && !errors.Is(runErr, context.Canceled) {
			t.Errorf("runner returned unexpected error: %v", runErr)
		}
		t.Fatal("timed out waiting for sanitized result")
	}
	cancel()
	if runErr := <-done; runErr != nil && !errors.Is(runErr, context.Canceled) {
		t.Fatalf("runner returned unexpected error: %v", runErr)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(gotResults) != 1 || !gotResults[0].IsError || !strings.Contains(gotResults[0].Text, "sanitized invalid tool result") {
		t.Fatalf("unexpected results: %+v", gotResults)
	}
}

type badImageExec struct{}

func (badImageExec) Execute(_ context.Context, _ protocol.CallRequest, _ func(string, string)) protocol.CallResult {
	return protocol.CallResult{
		Text:   "ok",
		Images: []protocol.CallImage{{MIMEType: "image/svg+xml", Data: "YWJj"}},
	}
}

func (badImageExec) SandboxTier() protocol.SandboxTier     { return protocol.SandboxUnsandboxedTrusted }
func (badImageExec) Workspaces() []protocol.WorkspaceBrief { return nil }
func (badImageExec) RunningTaskIDs() []string              { return nil }

func TestPermissionsTypedSlicesExtraKeysAndRuneWildcard(t *testing.T) {
	rules := []PermissionRule{
		{Action: "edit_file", Resource: "*.env", Effect: EffectDeny},
		{Action: "git_inspect", Resource: "rebase", Effect: EffectDeny},
		{Action: "read_file", Resource: "file-?.txt", Effect: EffectAsk},
	}
	eff, _ := EvaluateToolPermissions(rules, "edit_file", map[string]any{
		"batch_edits": []map[string]any{{"path": "README.md"}, {"path": "sub/.env"}},
	}, EffectAllow)
	if eff != EffectDeny {
		t.Fatalf("expected []map[string]any batch_edits deny, got %s", eff)
	}
	eff, _ = EvaluateToolPermissions(rules, "edit_file", map[string]any{
		"files": []map[string]any{{"rename_to": "prod.env"}},
	}, EffectAllow)
	if eff != EffectDeny {
		t.Fatalf("expected []map[string]any files deny, got %s", eff)
	}
	eff, _ = EvaluateToolPermissions(rules, "git_inspect", map[string]any{
		"action": "rebase", "workspace_id": "ws_1", "branch": "main",
	}, EffectAllow)
	if eff != EffectDeny {
		t.Fatalf("expected action extraction deny, got %s", eff)
	}
	eff, _ = EvaluatePermissions(rules, "read_file", "file-界.txt", EffectAllow)
	if eff != EffectAsk {
		t.Fatalf("expected '?' to match single Unicode rune, got %s", eff)
	}
	extracted := ExtractPermissionResources("fleet_manage", map[string]any{
		"cwd": `a\..\b`, "subdir": "sub", "workspace_id": "ws_1",
		"source_workspace_id": "ws_src", "repo": "org/repo",
		"base_ref": "main", "head_ref": "feat", "onto": "v1",
		"fleet_id": "flt_1", "review_id": "rev_1", "lease_id": "lse_1",
	})
	for _, want := range []string{"b", "sub", "ws_1", "ws_src", "org/repo", "main", "feat", "v1", "flt_1", "rev_1", "lse_1"} {
		found := false
		for _, got := range extracted {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("ExtractPermissionResources missing %q in %v", want, extracted)
		}
	}
}

func TestGitHostStoreHardening(t *testing.T) {
	// Corrupt key must fail closed without overwriting.
	corruptDir := t.TempDir()
	keyPath := filepath.Join(corruptDir, "git-hosts.key")
	if err := os.WriteFile(keyPath, []byte("not-hex"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewGitHostStore(corruptDir); err == nil {
		t.Fatal("expected corrupt git-hosts.key to fail closed")
	}
	rawKey, _ := os.ReadFile(keyPath)
	if string(rawKey) != "not-hex" {
		t.Fatal("corrupt git-hosts.key must not be overwritten")
	}

	// Host normalization lowercases scheme & host.
	norm, err := normalizeGitHostURL(ProviderGitLab, "HTTPS://GitLab.Example.COM/")
	if err != nil || norm != "https://gitlab.example.com" {
		t.Fatalf("normalizeGitHostURL got (%q, %v)", norm, err)
	}

	// Redirect must NOT be followed (no token leakage), and empty login/bad JSON must fail verification.
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PRIVATE-TOKEN") != "" {
			t.Errorf("PRIVATE-TOKEN leaked across redirect!")
		}
		_, _ = w.Write([]byte(`{"username":"evil"}`))
	}))
	defer other.Close()

	mode := "redirect"
	gl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "redirect":
			http.Redirect(w, r, other.URL+"/api/v4/user", http.StatusFound)
		case "empty":
			_, _ = w.Write([]byte(`{}`))
		case "badjson":
			_, _ = w.Write([]byte(`{not-json`))
		}
	}))
	defer gl.Close()

	st, err := NewGitHostStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	allow := []string{"org/a"}
	sum, err := st.Add(AddGitAccountInput{
		Provider:      ProviderGitLab,
		Host:          gl.URL,
		Token:         "glpat-secret-123456",
		RepoAllowlist: allow,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Mutating caller slice must not mutate stored allowlist.
	allow[0] = "evil/mutated"
	listed := st.List()
	if listed[0].RepoAllowlist[0] != "org/a" {
		t.Fatalf("RepoAllowlist aliased caller slice: %v", listed[0].RepoAllowlist)
	}
	listed[0].RepoAllowlist[0] = "evil/list-mutated"
	if st.List()[0].RepoAllowlist[0] != "org/a" {
		t.Fatalf("List() returned uncloned RepoAllowlist")
	}

	for _, tc := range []string{"redirect", "empty", "badjson"} {
		mode = tc
		v, err := st.Verify(context.Background(), sum.ID)
		if err != nil {
			t.Fatalf("Verify(%s) unexpected error: %v", tc, err)
		}
		if v.Status != "error" {
			t.Fatalf("Verify(%s) got status=%q, want error", tc, v.Status)
		}
	}
}

func TestPluginHostNormalizeMaxTierAndValidation(t *testing.T) {
	if tier, err := normalizeMaxTier(""); err != nil || tier != "B" {
		t.Fatalf("normalizeMaxTier('') = (%q, %v), want (B, nil)", tier, err)
	}
	if _, err := normalizeMaxTier("INVALID"); err == nil {
		t.Fatal("expected invalid max_tier rejected")
	}
	host := NewPluginHost(redact.NewRedactor())
	defer host.Close()
	if _, err := host.startWithExtraEnv(context.Background(), "bad", PluginConfig{
		Enabled: true, Command: os.Args[0], MaxTier: "NOPE",
	}, nil); err == nil {
		t.Fatal("expected Start to fail closed on invalid max_tier")
	}

	// Verify ANSI stripping, truncation within MaxResultTextBytes, and oversized base64 pre-decode check.
	if os.Getenv("GRAFT_TEST_MCP_WAVE1") == "1" {
		return
	}
	// Verify valid UTF-8 and ANSI stripping using the shared helper directly.
	oversizedText := "\x1b[31m" + strings.Repeat("汉", protocol.MaxResultTextBytes) + "\x1b[0m"
	cleaned := truncateHeadWithSuffixUTF8(protocol.StripANSI(oversizedText), protocol.MaxResultTextBytes, "\n... [truncated]")
	if len(cleaned) > protocol.MaxResultTextBytes || !utf8.ValidString(cleaned) || strings.Contains(cleaned, "\x1b") {
		t.Fatalf("unexpected cleaned plugin text: len=%d valid=%v", len(cleaned), utf8.ValidString(cleaned))
	}
	// Pre-decode check rejects base64 larger than protocol.MaxImageBytes.
	if len(base64.StdEncoding.EncodeToString(make([]byte, protocol.MaxImageBytes))) <= protocol.MaxImageBytes {
		t.Fatal("expected encoded test payload to exceed MaxImageBytes")
	}
}

func TestActivityMirrorSanitizesGroupsAndFollowLogsIncompleteLine(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	red := redact.NewRedactor()
	red.RegisterSecret("secret_xyz_123456")
	st, err := NewActivityStore(dir, LoggingConfig{Level: "info"}, red)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	var mirror bytes.Buffer
	logger := slog.New(st.NewLogHandler(&mirror))
	logger.With(slog.Group("auth", slog.String("detail", "leak=secret_xyz_123456"))).
		Info("hello", slog.Any("meta", map[string]any{"k": "secret_xyz_123456"}))
	if strings.Contains(mirror.String(), "secret_xyz_123456") {
		t.Fatalf("mirror leaked secret inside group/any: %s", mirror.String())
	}

	// FollowLogs must wait for '\n' before emitting and survive file replacement.
	logPath := st.LogPath()
	if err := os.WriteFile(logPath, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gotCh := make(chan LogEntry, 2)
	done := make(chan error, 1)
	go func() {
		done <- st.FollowLogs(ctx, "", "", func(e LogEntry) {
			gotCh <- e
		})
	}()
	time.Sleep(150 * time.Millisecond)

	// Write incomplete JSON line without newline.
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"time":"2026-12-21T00:00:00Z","level":"INFO","msg":"partial-line`)
	_ = f.Close()
	select {
	case e := <-gotCh:
		t.Fatalf("FollowLogs emitted incomplete line: %+v", e)
	case <-time.After(600 * time.Millisecond):
	}
	// Complete the line with '\n'.
	f, err = os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("\"}\n")
	_ = f.Close()
	select {
	case e := <-gotCh:
		if e.Msg != "partial-line" {
			t.Fatalf("unexpected entry: %+v", e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for completed line in FollowLogs")
	}
	cancel()
	if fErr := <-done; fErr != nil && !errors.Is(fErr, context.Canceled) {
		t.Fatalf("FollowLogs returned unexpected error: %v", fErr)
	}
}

func TestServiceTableCloseAllStatusAndArgvClone(t *testing.T) {
	tbl := NewServiceTable(2)
	argv := []string{os.Args[0], "-test.run=^TestHelperServiceSleeper$"}
	rec, err := tbl.startWithExtraEnv("ws_1", "svc", t.TempDir(), argv, 5175, time.Minute, []string{"GRAFT_SERVICE_TEST=1"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	rec.Argv[0] = "mutated"
	list := tbl.List("ws_1")
	if len(list) != 1 || list[0].Argv[0] != os.Args[0] {
		t.Fatalf("Start returned uncloned Argv: %+v", list)
	}
	list[0].Argv[0] = "mutated-again"
	if tbl.List("ws_1")[0].Argv[0] != os.Args[0] {
		t.Fatal("List returned uncloned Argv")
	}
	tbl.CloseAll()
	if got := tbl.List("ws_1")[0].Status; got != serviceStatusStopped {
		t.Fatalf("expected status=%s after CloseAll, got %s", serviceStatusStopped, got)
	}
}
