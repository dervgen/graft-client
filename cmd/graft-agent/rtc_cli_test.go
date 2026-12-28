package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/dervgen/graft-client/internal/agent"
)

func TestCmdConfigAllowRemoteViewAndCmdRTC(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	cfg := agent.DefaultConfig()
	cfg.DataDir = dir
	cfg.AllowedRoots = []string{dir}
	if err := agent.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	// 1. Toggle --allow-remote-view=false via CLI config set.
	if err := cmdConfig([]string{"set", "--config", cfgPath, "--allow-remote-view=false"}); err != nil {
		t.Fatalf("cmdConfig set --allow-remote-view=false: %v", err)
	}
	loaded, err := agent.LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if loaded.RemoteViewEnabled() {
		t.Fatalf("expected RemoteViewEnabled()=false after --allow-remote-view=false")
	}

	// 2. Offline rtc status and reject --disable work cleanly without daemon.
	if err := cmdConfig([]string{"set", "--config", cfgPath, "--allow-remote-view=true"}); err != nil {
		t.Fatalf("cmdConfig set --allow-remote-view=true: %v", err)
	}
	if err := cmdRTC([]string{"status", "--config", cfgPath}); err != nil {
		t.Fatalf("offline cmdRTC status: %v", err)
	}
	if err := cmdRTC([]string{"reject", "--config", cfgPath, "--disable"}); err != nil {
		t.Fatalf("offline cmdRTC reject --disable: %v", err)
	}
	loaded2, err := agent.LoadConfig(cfgPath)
	if err != nil || loaded2.RemoteViewEnabled() {
		t.Fatalf("expected RemoteViewEnabled()=false after offline rtc reject --disable (err=%v)", err)
	}

	// 3. Online daemon LocalAPI integration via daemon.json.
	gitStore, err := agent.NewGitHostStore(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatalf("NewGitHostStore: %v", err)
	}
	tok := "local_test_bearer_token_0123456789"
	api, err := agent.NewLocalAPIServer(cfgPath, tok, "1.15.0", false, gitStore)
	if err != nil {
		t.Fatalf("NewLocalAPIServer: %v", err)
	}
	dc := agent.NewDaemonController(cfgPath, loaded2, nil, nil)
	api.SetDaemonController(dc)

	srv := httptest.NewServer(api.Handler())
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	stateDir := filepath.Join(dir, "state")
	if err := agent.WriteDaemonRuntimeInfo(stateDir, agent.DaemonRuntimeInfo{
		Addr:  u.Host,
		Token: tok,
		PID:   12345,
	}); err != nil {
		t.Fatalf("WriteDaemonRuntimeInfo: %v", err)
	}
	defer agent.RemoveDaemonRuntimeInfo(stateDir)

	if err := cmdRTC([]string{"status", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("online cmdRTC status --json: %v", err)
	}
	if err := cmdRTC([]string{"reject", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("online cmdRTC reject --json: %v", err)
	}
	if err := cmdRTC([]string{"reject", "--config", cfgPath, "--session", "bad_id"}); err == nil {
		t.Fatal("expected invalid session id to be rejected")
	}
	_ = http.StatusOK
}
