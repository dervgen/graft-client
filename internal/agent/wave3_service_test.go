package agent

import (
	"context"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderSystemdUserUnitEscapingAndHardening(t *testing.T) {
	unit, err := RenderSystemdUserUnit(ServiceConfig{
		ServiceName: "graft-agent",
		BinaryPath:  "/opt/my tools/graft-agent",
		ConfigPath:  "/home/dev/.config/graft 100%/$HOME/agent.json",
		SocketPath:  "/run/user/1000/graft.sock",
		ListenAddr:  "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("RenderSystemdUserUnit failed: %v", err)
	}
	for _, want := range []string{
		`ExecStart="/opt/my tools/graft-agent" "daemon" "--config" "/home/dev/.config/graft 100%%/$$HOME/agent.json" "--socket" "/run/user/1000/graft.sock" "--listen" "127.0.0.1:0"`,
		"Restart=on-failure",
		"WantedBy=default.target",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("unit missing %q:\n%s", want, unit)
		}
	}
	for _, forbid := range []string{"NoNewPrivileges=true", "PrivateTmp=true"} {
		if strings.Contains(unit, forbid) {
			t.Fatalf("unit must omit %q (breaks setuid bwrap / /tmp workspaces):\n%s", forbid, unit)
		}
	}
}

func TestRenderLaunchAgentPlistValidXML(t *testing.T) {
	plist, err := RenderLaunchAgentPlist(ServiceConfig{
		ServiceName: "graft-dev",
		BinaryPath:  "/usr/local/bin/graft-agent",
		ConfigPath:  "/Users/alice/a&b/agent.json",
		LogsDir:     "/Users/alice/a&b/logs",
	})
	if err != nil {
		t.Fatalf("RenderLaunchAgentPlist failed: %v", err)
	}
	if !strings.Contains(plist, "com.dervgen.graft-dev") {
		t.Fatalf("missing label:\n%s", plist)
	}
	if !strings.Contains(plist, "/Users/alice/a&amp;b/agent.json") {
		t.Fatalf("missing XML escaping:\n%s", plist)
	}
	var sink any
	if err := xml.Unmarshal([]byte(plist), &sink); err != nil {
		t.Fatalf("plist is not valid XML: %v\n%s", err, plist)
	}
}

func TestBuildSchtasksArgsSafety(t *testing.T) {
	args, err := BuildSchtasksArgs("install", ServiceConfig{
		ServiceName: "graft-agent",
		BinaryPath:  `C:\Program Files\Graft\graft-agent.exe`,
		ConfigPath:  `C:\Users\dev\AppData\Roaming\graft\agent.json`,
	})
	if err != nil {
		t.Fatalf("BuildSchtasksArgs failed: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"/Create", "/F", "/TN graft-agent", "/SC ONLOGON", "/RL LIMITED", `"C:\Program Files\Graft\graft-agent.exe" daemon --config C:\Users\dev\AppData\Roaming\graft\agent.json`} {
		if !strings.Contains(joined, want) {
			t.Fatalf("schtasks args missing %q: %s", want, joined)
		}
	}

	if _, err := BuildSchtasksArgs("install", ServiceConfig{
		BinaryPath: `C:\graft\graft-agent.exe`,
		ConfigPath: `C:\graft\%TEMP%\agent.json`,
	}); err == nil {
		t.Fatal("expected percent char rejection in schtasks args")
	}

	if _, err := BuildSchtasksArgs("install", ServiceConfig{
		BinaryPath: `C:\graft\graft-agent.exe`,
		ConfigPath: `C:\graft\agent.json`,
		ListenAddr: "0.0.0.0:8799",
	}); err == nil {
		t.Fatal("expected non-loopback listen rejection")
	}
}

func TestServiceValidationRejectsInjection(t *testing.T) {
	for _, tc := range []ServiceConfig{
		{ServiceName: "bad/name", BinaryPath: "/bin/graft-agent", ConfigPath: "/tmp/a.json"},
		{ServiceName: "ok", BinaryPath: "/bin/graft-agent\nExecStart=/bin/sh", ConfigPath: "/tmp/a.json"},
		{ServiceName: "ok", BinaryPath: "relative/graft-agent", ConfigPath: "/tmp/a.json"},
	} {
		if _, err := RenderSystemdUserUnit(tc); err == nil {
			t.Fatalf("expected error for invalid config %+v", tc)
		}
	}
}

func TestServiceManagerLifecycleWithMockExec(t *testing.T) {
	tmp := t.TempDir()
	var cmds []string
	mgr := &ServiceManager{
		GOOS: "linux",
		UID:  1000,
		Exec: func(_ context.Context, name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			if len(args) >= 2 && args[1] == "is-active" {
				return "active", nil
			}
			return "ok", nil
		},
	}
	cfg := ServiceConfig{
		ServiceName: "graft-test",
		BinaryPath:  "/usr/local/bin/graft-agent",
		ConfigPath:  "/home/dev/.config/graft/agent.json",
		ConfigHome:  tmp,
	}
	st, err := mgr.Install(context.Background(), cfg, true)
	if err != nil {
		t.Fatalf("Install failed: %v", err)
	}
	if !st.Installed || !st.Running {
		t.Fatalf("unexpected status: %+v", st)
	}
	unitPath := filepath.Join(tmp, "systemd", "user", "graft-test.service")
	if _, err := os.Stat(unitPath); err != nil {
		t.Fatalf("expected unit file at %s: %v", unitPath, err)
	}
	queried, err := mgr.Status(context.Background(), cfg)
	if err != nil || !queried.Installed || !queried.Running {
		t.Fatalf("unexpected Status: %+v err=%v", queried, err)
	}
	if err := mgr.Uninstall(context.Background(), cfg); err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	if _, err := os.Stat(unitPath); !os.IsNotExist(err) {
		t.Fatalf("expected unit removed, got err=%v", err)
	}
	if len(cmds) < 5 {
		t.Fatalf("expected >=5 mock service commands, got %v", cmds)
	}

	// Verify darwin and windows command flows without touching host OS.
	cmds = nil
	mgr.GOOS = "darwin"
	dCfg := ServiceConfig{
		ServiceName: "graft-mac",
		BinaryPath:  "/usr/local/bin/graft-agent",
		ConfigPath:  "/Users/alice/.config/graft/agent.json",
		HomeDir:     tmp,
		LogsDir:     filepath.Join(tmp, "logs"),
	}
	if _, err := mgr.Install(context.Background(), dCfg, true); err != nil {
		t.Fatalf("darwin Install failed: %v", err)
	}
	if err := mgr.Uninstall(context.Background(), dCfg); err != nil {
		t.Fatalf("darwin Uninstall failed: %v", err)
	}
	if len(cmds) < 3 || !strings.Contains(cmds[1], "launchctl bootstrap gui/1000") {
		t.Fatalf("unexpected darwin commands: %v", cmds)
	}

	cmds = nil
	mgr.GOOS = "windows"
	wCfg := ServiceConfig{
		ServiceName: "graft-win",
		BinaryPath:  `C:\graft\graft-agent.exe`,
		ConfigPath:  `C:\graft\agent.json`,
	}
	if _, err := mgr.Install(context.Background(), wCfg, true); err != nil {
		t.Fatalf("windows Install failed: %v", err)
	}
	if err := mgr.Stop(context.Background(), wCfg); err != nil {
		t.Fatalf("windows Stop failed: %v", err)
	}
	if err := mgr.Uninstall(context.Background(), wCfg); err != nil {
		t.Fatalf("windows Uninstall failed: %v", err)
	}
	if len(cmds) != 4 || !strings.HasPrefix(cmds[0], "schtasks /Create") || !strings.HasPrefix(cmds[1], "schtasks /Run") {
		t.Fatalf("unexpected windows commands: %v", cmds)
	}
}
