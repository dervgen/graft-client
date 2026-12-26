package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dervgen/graft-common/protocol"
)

func TestDaemonReloadAllowUnsandboxedMonotonic(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.TokenFile = filepath.Join(dir, "agent.token")
	cfg.ConsoleURL = "https://console.example.com"
	cfg.AllowUnsandboxed = true
	if err := os.WriteFile(cfg.TokenFile, []byte(protocol.AgentTokenPrefix+"monotonictoken123456\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	dc := NewDaemonController(cfgPath, cfg, nil, nil)

	// Narrowing allow_unsandboxed_exec from true -> false succeeds.
	cfg.AllowUnsandboxed = false
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := dc.Reload(); err != nil {
		t.Fatalf("expected disabling allow_unsandboxed_exec to succeed: %v", err)
	}

	// Re-enabling allow_unsandboxed_exec false -> true via reload must fail closed.
	cfg.AllowUnsandboxed = true
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := dc.Reload(); !errors.Is(err, errForbiddenConfigField) {
		t.Fatalf("expected errForbiddenConfigField when re-enabling allow_unsandboxed_exec, got %v", err)
	}
}

func TestDaemonRequestApprovalFailsClosedOnLastSubscriberDisconnect(t *testing.T) {
	dc := NewDaemonController("", DefaultConfig(), nil, nil)
	dc.SetApprovalTimeout(10 * time.Second)
	_, unsub, err := dc.Subscribe()
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	done := make(chan bool, 1)
	go func() {
		done <- dc.RequestApproval(context.Background(), protocol.CallRequest{CallID: "c1", Tool: "run_command"}, &PermissionRule{Action: "exec", Resource: "*"})
	}()
	time.Sleep(50 * time.Millisecond)
	unsub()
	select {
	case allowed := <-done:
		if allowed {
			t.Fatal("expected approval to fail closed when last /watch subscriber disconnects")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RequestApproval did not return promptly after last subscriber disconnected")
	}
}
