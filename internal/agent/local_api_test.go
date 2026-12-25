package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func localReq(t *testing.T, method, url, bearer string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func TestLocalAPIConfigAllowedRootsAndGitHubGitLab(t *testing.T) {
	dir := t.TempDir()
	allowed := filepath.Join(dir, "work")
	repoDir := filepath.Join(allowed, "demo")
	outside := filepath.Join(dir, "outside")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}

	// Mock GitLab API v4 server.
	glSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v4/user" && r.Header.Get("PRIVATE-TOKEN") == "glpat-secret-123456" {
			_, _ = w.Write([]byte(`{"username":"alice-gl"}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer glSrv.Close()

	cfgPath := filepath.Join(dir, "agent.json")
	gitStore, err := NewGitHostStore(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	tok := "local-ephemeral-token-0123456789"
	api, err := NewLocalAPIServer(cfgPath, tok, "0.7.1", true, gitStore)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()

	if !IsLoopbackBind("127.0.0.1:0") || IsLoopbackBind("0.0.0.0:8799") {
		t.Fatal("IsLoopbackBind mismatch")
	}

	// Unauthorized request must fail closed.
	if st, _ := localReq(t, http.MethodGet, srv.URL+"/local/v1/config", "wrong-token", nil); st != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", st)
	}

	// Save valid config with memory, disk, timeout, and AllowedRoots.
	cfg := DefaultConfig()
	cfg.Resources = ResourceConfig{MaxMemoryMB: 4096, TmpfsMB: 1024, MaxDiskGB: 50, CommandTimeoutSeconds: 300}
	cfg.AllowedRoots = []string{allowed}
	cfg.Projects = []ProjectConfig{{Alias: "demo", Path: repoDir, DefaultMode: "exec", CheckoutStrategy: "clone"}}
	if st, b := localReq(t, http.MethodPut, srv.URL+"/local/v1/config", tok, cfg); st != http.StatusOK {
		t.Fatalf("PUT config failed %d: %s", st, string(b))
	}

	// Project outside AllowedRoots must be rejected.
	if st, _ := localReq(t, http.MethodPost, srv.URL+"/local/v1/projects/check", tok, map[string]string{"path": outside}); st != http.StatusForbidden {
		t.Fatalf("expected 403 outside_allowed_roots, got %d", st)
	}
	if st, b := localReq(t, http.MethodPost, srv.URL+"/local/v1/projects/check", tok, map[string]string{"path": repoDir}); st != http.StatusOK || !strings.Contains(string(b), `"is_git":true`) {
		t.Fatalf("expected valid git dir inside allowed_roots, got %d: %s", st, string(b))
	}

	// Invalid memory bound rejected.
	badCfg := cfg
	badCfg.Resources.MaxMemoryMB = 16
	if st, _ := localReq(t, http.MethodPut, srv.URL+"/local/v1/config", tok, badCfg); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for tiny memory limit, got %d", st)
	}

	// Add and verify GitLab account; plaintext token must never appear in response or on disk.
	stAdd, rawAdd := localReq(t, http.MethodPost, srv.URL+"/local/v1/git-accounts", tok, AddGitAccountInput{
		Provider: ProviderGitLab,
		Host:     glSrv.URL,
		Label:    "Corp GitLab",
		Token:    "glpat-secret-123456",
	})
	if stAdd != http.StatusCreated {
		t.Fatalf("add git account failed %d: %s", stAdd, string(rawAdd))
	}
	if strings.Contains(string(rawAdd), "glpat-secret-123456") {
		t.Fatalf("API leaked plaintext GitLab token: %s", string(rawAdd))
	}
	var added GitAccountSummary
	_ = json.Unmarshal(rawAdd, &added)

	stVer, rawVer := localReq(t, http.MethodPost, srv.URL+"/local/v1/git-accounts/"+added.ID+"/verify", tok, nil)
	if stVer != http.StatusOK || !strings.Contains(string(rawVer), `"status":"verified"`) || !strings.Contains(string(rawVer), `"username":"alice-gl"`) {
		t.Fatalf("verify GitLab failed %d: %s", stVer, string(rawVer))
	}
	diskRaw, _ := os.ReadFile(filepath.Join(dir, "state", "git-hosts.enc"))
	if strings.Contains(string(diskRaw), "glpat-secret-123456") {
		t.Fatal("git-hosts.enc leaked plaintext token on disk")
	}

	// D-05: handleBugreport passes IncidentsPath, Dependencies, and active GitHostStore secrets.
	customOpaqueSecret := "opaque_custom_git_token_not_prefixed_12345"
	if _, err := gitStore.Add(AddGitAccountInput{
		Provider: ProviderGitHub,
		Host:     "https://github.com",
		Label:    "Opaque GH",
		Token:    customOpaqueSecret,
	}); err != nil {
		t.Fatal(err)
	}
	cfg.DataDir = dir
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	logsDir := DefaultLogsDir(cfg)
	if err := os.MkdirAll(logsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logsDir, "agent.log"), []byte("git_secret="+customOpaqueSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state", "incidents.jsonl"), []byte(`{"id":"inc_lapi1","kind":"crash","summary_code":"worker_crashed"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner, err := NewRunner(Config{ConsoleURL: "https://console.example.com", DataDir: dir, MaxMode: "read"}, "gagt1_"+"localapibugreport123", "1.11.0", stubExec{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner.Dependencies().RecordSuccess("github")
	dc := NewDaemonController(cfgPath, cfg, runner, nil)
	api.SetDaemonController(dc)

	stBug, rawBug := localReq(t, http.MethodPost, srv.URL+"/local/v1/bugreport?netcheck=0", tok, nil)
	if stBug != http.StatusOK {
		t.Fatalf("POST /local/v1/bugreport failed %d: %s", stBug, string(rawBug))
	}
	var bugResp struct {
		ReportID string `json:"report_id"`
		Content  string `json:"content"`
	}
	if err := json.Unmarshal(rawBug, &bugResp); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(bugResp.Content, customOpaqueSecret) {
		t.Fatalf("LocalAPI bugreport leaked active GitHostStore secret:\n%s", bugResp.Content)
	}
	if !strings.Contains(bugResp.Content, "[incidents_tail_redacted]") || !strings.Contains(bugResp.Content, "worker_crashed") {
		t.Fatalf("LocalAPI bugreport missing incidents section:\n%s", bugResp.Content)
	}
	if !strings.Contains(bugResp.Content, "[dependencies_summary]") || !strings.Contains(bugResp.Content, `"github"`) {
		t.Fatalf("LocalAPI bugreport missing dependencies snapshot:\n%s", bugResp.Content)
	}
}
