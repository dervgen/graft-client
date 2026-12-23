package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/toolspec"
)

func TestAutoStartDefaultFalse(t *testing.T) {
	def := DefaultConfig()
	if def.AutoStart {
		t.Fatal("expected DefaultConfig().AutoStart to be false")
	}
	raw, err := json.Marshal(def)
	if err != nil {
		t.Fatalf("marshal default config: %v", err)
	}
	if strings.Contains(string(raw), `"auto_start"`) {
		t.Fatalf("expected false auto_start to be omitted from JSON, got %s", raw)
	}

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "agent.json")
	if err := os.WriteFile(cfgPath, []byte(`{"console_url":"https://console.example.com","agent_name":"box","max_mode":"read"}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	loaded, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if loaded.AutoStart {
		t.Fatal("expected omitted auto_start to load as false")
	}
	loaded.AutoStart = true
	if err := SaveConfig(cfgPath, loaded); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	reloaded, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig reload: %v", err)
	}
	if !reloaded.AutoStart {
		t.Fatal("expected auto_start=true to round-trip")
	}
}

func TestDisableAutoStartPreservesRunningDaemon(t *testing.T) {
	tmp := t.TempDir()
	ctx := context.Background()

	// Linux: disable without --now, remove unit, daemon-reload.
	var cmds []string
	mgr := &ServiceManager{
		GOOS: "linux",
		UID:  1000,
		Exec: func(_ context.Context, name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			return "ok", nil
		},
	}
	lCfg := ServiceConfig{
		ServiceName: "graft-test",
		BinaryPath:  "/usr/local/bin/graft-agent",
		ConfigPath:  "/home/dev/.graft-agent/agent.json",
		ConfigHome:  tmp,
	}
	specPath, err := ServiceSpecPath("linux", lCfg)
	if err != nil {
		t.Fatalf("ServiceSpecPath linux: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(specPath), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(specPath, []byte("[Unit]\n"), 0o600); err != nil {
		t.Fatalf("write unit: %v", err)
	}
	if err := mgr.DisableAutoStart(ctx, lCfg); err != nil {
		t.Fatalf("DisableAutoStart linux: %v", err)
	}
	if _, err := os.Stat(specPath); !os.IsNotExist(err) {
		t.Fatalf("expected unit file removed, got %v", err)
	}
	for _, c := range cmds {
		if strings.Contains(c, "--now") {
			t.Fatalf("DisableAutoStart must not pass --now: %v", cmds)
		}
	}

	// macOS: remove plist without launchctl bootout.
	cmds = nil
	mgr.GOOS = "darwin"
	dCfg := ServiceConfig{
		ServiceName: "graft-mac",
		BinaryPath:  "/usr/local/bin/graft-agent",
		ConfigPath:  "/Users/dev/.graft-agent/agent.json",
		HomeDir:     tmp,
		LogsDir:     filepath.Join(tmp, "logs"),
	}
	dSpec, err := ServiceSpecPath("darwin", dCfg)
	if err != nil {
		t.Fatalf("ServiceSpecPath darwin: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(dSpec), 0o700); err != nil {
		t.Fatalf("mkdir darwin: %v", err)
	}
	if err := os.WriteFile(dSpec, []byte("<plist/>"), 0o600); err != nil {
		t.Fatalf("write plist: %v", err)
	}
	if err := mgr.DisableAutoStart(ctx, dCfg); err != nil {
		t.Fatalf("DisableAutoStart darwin: %v", err)
	}
	if _, err := os.Stat(dSpec); !os.IsNotExist(err) {
		t.Fatalf("expected plist removed, got %v", err)
	}
	if len(cmds) != 0 {
		t.Fatalf("expected zero launchctl calls on macOS DisableAutoStart, got %v", cmds)
	}

	// Windows: schtasks /Delete without /End.
	cmds = nil
	mgr.GOOS = "windows"
	wCfg := ServiceConfig{
		ServiceName: "graft-win",
		BinaryPath:  `C:\graft\graft-agent.exe`,
		ConfigPath:  `C:\graft\agent.json`,
	}
	if err := mgr.DisableAutoStart(ctx, wCfg); err != nil {
		t.Fatalf("DisableAutoStart windows: %v", err)
	}
	if len(cmds) != 1 || !strings.HasPrefix(cmds[0], "schtasks /Delete") {
		t.Fatalf("unexpected windows commands: %v", cmds)
	}
}

func TestReconcileAutoStartIdempotentAndUpdate(t *testing.T) {
	tmp := t.TempDir()
	ctx := context.Background()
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
		ServiceName: "graft-reconcile",
		BinaryPath:  "/usr/local/bin/graft-agent",
		ConfigPath:  "/home/dev/.graft-agent/agent.json",
		ConfigHome:  tmp,
	}

	// Disabled when absent: status check only, zero mutating commands.
	if _, err := ReconcileAutoStart(ctx, mgr, cfg, false); err != nil {
		t.Fatalf("ReconcileAutoStart(false) when absent: %v", err)
	}
	if len(cmds) != 1 || !strings.Contains(cmds[0], "is-active") {
		t.Fatalf("expected only is-active check, got %v", cmds)
	}

	// Enable when absent: installs with startNow=false (no --now).
	cmds = nil
	st, err := ReconcileAutoStart(ctx, mgr, cfg, true)
	if err != nil || !st.Installed {
		t.Fatalf("ReconcileAutoStart(true): st=%+v err=%v", st, err)
	}
	for _, c := range cmds {
		if strings.Contains(c, "--now") {
			t.Fatalf("ReconcileAutoStart must not pass --now: %v", cmds)
		}
	}

	// Enable again when spec already matches: idempotent no-op.
	cmds = nil
	if _, err := ReconcileAutoStart(ctx, mgr, cfg, true); err != nil {
		t.Fatalf("ReconcileAutoStart(true) idempotent: %v", err)
	}
	if len(cmds) != 1 || !strings.Contains(cmds[0], "is-active") {
		t.Fatalf("expected idempotent no-op, got %v", cmds)
	}

	// Enable when binary path changed: rewrites spec without --now.
	cmds = nil
	cfg.BinaryPath = "/opt/graft/graft-agent"
	if _, err := ReconcileAutoStart(ctx, mgr, cfg, true); err != nil {
		t.Fatalf("ReconcileAutoStart(true) updated path: %v", err)
	}
	foundEnable := false
	for _, c := range cmds {
		if strings.Contains(c, "enable graft-reconcile.service") {
			foundEnable = true
		}
		if strings.Contains(c, "--now") {
			t.Fatalf("unexpected --now on update: %v", cmds)
		}
	}
	if !foundEnable {
		t.Fatalf("expected systemctl enable after path change, got %v", cmds)
	}

	// Disable when installed: removes without --now.
	cmds = nil
	st, err = ReconcileAutoStart(ctx, mgr, cfg, false)
	if err != nil || st.Installed {
		t.Fatalf("ReconcileAutoStart(false): st=%+v err=%v", st, err)
	}
	for _, c := range cmds {
		if strings.Contains(c, "--now") {
			t.Fatalf("unexpected --now on disable: %v", cmds)
		}
	}
}

func TestRemoteConfigBlocksAutoStartImmutable(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "agent.json")
	cur := DefaultConfig()
	cur.ConsoleURL = "https://console.example.com"
	cur.Capabilities.AllowRemoteConfig = true
	cur.AutoStart = false
	if err := SaveConfig(cfgPath, cur); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	for _, key := range []string{"auto_start", "AUTO_START"} {
		next, ack := ApplyRemoteConfigSync(cfgPath, cur, 0, protocol.ConfigSyncEvent{
			Revision: 1,
			Patch:    map[string]any{key: true},
		}, true)
		if ack.Status != "rejected" || ack.ErrorCode != string(toolspec.ErrCodeConfigImmutable) {
			t.Fatalf("expected immutable rejection for %q, got ack=%+v", key, ack)
		}
		if next.AutoStart {
			t.Fatalf("expected AutoStart to remain false for %q", key)
		}
	}

	// Unrelated remote tighten patch must preserve existing AutoStart=true.
	cur.AutoStart = true
	if err := SaveConfig(cfgPath, cur); err != nil {
		t.Fatalf("SaveConfig true: %v", err)
	}
	next, ack := ApplyRemoteConfigSync(cfgPath, cur, 1, protocol.ConfigSyncEvent{
		Revision: 2,
		Patch:    map[string]any{"max_mode": "write"},
	}, true)
	if ack.Status != "applied" {
		t.Fatalf("expected applied for unrelated patch, got ack=%+v", ack)
	}
	if !next.AutoStart {
		t.Fatal("expected AutoStart=true to be preserved across remote config_sync")
	}
}

func TestLocalAPIPutConfigAutoStart(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "agent.json")
	tok := "local-bearer-token-123456"
	cfg := DefaultConfig()
	cfg.ConsoleURL = "https://console.example.com"
	cfg.DataDir = tmp
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	gitStore, err := NewGitHostStore(tmp)
	if err != nil {
		t.Fatalf("NewGitHostStore: %v", err)
	}
	api, err := NewLocalAPIServer(cfgPath, tok, "1.5.0-test", false, gitStore)
	if err != nil {
		t.Fatalf("NewLocalAPIServer: %v", err)
	}
	put := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/local/v1/config", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		api.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Unchanged false -> false works even without ServiceControl.
	if rec := put(`{"auto_start":false}`); rec.Code != http.StatusOK {
		t.Fatalf("unchanged false expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	// Changing without ServiceControl fails closed (501) and leaves config false.
	if rec := put(`{"auto_start":true}`); rec.Code != http.StatusNotImplemented {
		t.Fatalf("missing serviceMgr expected 501, got %d: %s", rec.Code, rec.Body.String())
	}
	if got, _ := LoadConfig(cfgPath); got.AutoStart {
		t.Fatal("config must remain false after 501")
	}

	// Attach failing ServiceManager -> 500 and config remains false.
	var cmds []string
	failExec := true
	mgr := &ServiceManager{
		GOOS: "linux",
		UID:  1000,
		Exec: func(_ context.Context, name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			if failExec && len(args) >= 2 && args[1] == "enable" {
				return "bus offline", errors.New("exit status 1")
			}
			return "inactive", nil
		},
	}
	api.SetServiceControl(mgr, ServiceConfig{
		ServiceName: "graft-ui-test",
		BinaryPath:  "/usr/local/bin/graft-agent",
		ConfigPath:  "/home/dev/.graft-agent/agent.json",
		ConfigHome:  tmp,
	})
	if rec := put(`{"auto_start":true}`); rec.Code != http.StatusInternalServerError {
		t.Fatalf("failing serviceMgr expected 500, got %d: %s", rec.Code, rec.Body.String())
	}
	if got, _ := LoadConfig(cfgPath); got.AutoStart {
		t.Fatal("config must remain false after OS registration failure")
	}

	// Succeeding enable -> 200, config true, no --now.
	failExec = false
	cmds = nil
	if rec := put(`{"auto_start":true}`); rec.Code != http.StatusOK {
		t.Fatalf("enable expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if got, _ := LoadConfig(cfgPath); !got.AutoStart {
		t.Fatal("expected auto_start=true persisted")
	}
	for _, c := range cmds {
		if strings.Contains(c, "--now") {
			t.Fatalf("unexpected --now via LocalAPI: %v", cmds)
		}
	}

	// Disable -> 200, config false, no --now.
	cmds = nil
	if rec := put(`{"auto_start":false}`); rec.Code != http.StatusOK {
		t.Fatalf("disable expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if got, _ := LoadConfig(cfgPath); got.AutoStart {
		t.Fatal("expected auto_start=false persisted")
	}
	for _, c := range cmds {
		if strings.Contains(c, "--now") {
			t.Fatalf("unexpected --now on disable via LocalAPI: %v", cmds)
		}
	}

	// Re-enable through LocalAPI so the unit file exists on disk before null/rollback tests.
	if rec := put(`{"auto_start":true}`); rec.Code != http.StatusOK {
		t.Fatalf("re-enable expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	for _, body := range []string{`{"auto_start":null}`, `{"AUTO_START":null}`, `{"auto_start":"true"}`} {
		if rec := put(body); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s expected 400, got %d: %s", body, rec.Code, rec.Body.String())
		}
		if got, _ := LoadConfig(cfgPath); !got.AutoStart {
			t.Fatalf("%s must leave auto_start=true", body)
		}
	}

	// SaveConfig failure after ReconcileAutoStart(false) must roll back OS auto-start to true.
	cmds = nil
	api.saveConfig = func(string, Config) error { return errors.New("disk full") }
	if rec := put(`{"auto_start":false}`); rec.Code != http.StatusInternalServerError {
		t.Fatalf("save failure expected 500, got %d: %s", rec.Code, rec.Body.String())
	}
	api.saveConfig = nil
	var sawDisable, sawRollbackEnable bool
	for _, c := range cmds {
		if strings.Contains(c, "disable graft-ui-test.service") {
			sawDisable = true
		}
		if strings.Contains(c, "enable graft-ui-test.service") {
			sawRollbackEnable = true
		}
	}
	if !sawDisable || !sawRollbackEnable {
		t.Fatalf("expected disable followed by rollback enable, got %v", cmds)
	}
}

func TestReconcileAutoStartPreservesSocketAndListen(t *testing.T) {
	ctx := context.Background()

	// Linux systemd unit with custom --socket and --listen.
	lTmp := t.TempDir()
	lMgr := &ServiceManager{
		GOOS: "linux",
		UID:  1000,
		Exec: func(_ context.Context, name string, args ...string) (string, error) {
			if len(args) >= 2 && args[1] == "is-active" {
				return "active", nil
			}
			return "ok", nil
		},
	}
	customLinux := ServiceConfig{
		ServiceName: "graft-custom",
		BinaryPath:  "/usr/local/bin/graft-agent",
		ConfigPath:  "/home/dev/.graft-agent/agent.json",
		SocketPath:  "/run/user/1000/custom.sock",
		ListenAddr:  "127.0.0.1:0",
		ConfigHome:  lTmp,
	}
	if _, err := lMgr.Install(ctx, customLinux, false); err != nil {
		t.Fatalf("linux Install: %v", err)
	}
	// Caller omits SocketPath and ListenAddr (like daemon startup / config set).
	var cmds []string
	lMgr.Exec = func(_ context.Context, name string, args ...string) (string, error) {
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		if len(args) >= 2 && args[1] == "is-active" {
			return "active", nil
		}
		return "ok", nil
	}
	minimalLinux := customLinux
	minimalLinux.SocketPath = ""
	minimalLinux.ListenAddr = ""
	if _, err := ReconcileAutoStart(ctx, lMgr, minimalLinux, true); err != nil {
		t.Fatalf("linux ReconcileAutoStart: %v", err)
	}
	if len(cmds) != 1 || !strings.Contains(cmds[0], "is-active") {
		t.Fatalf("expected linux ReconcileAutoStart to preserve flags without rewriting, got %v", cmds)
	}
	specPath, _ := ServiceSpecPath("linux", customLinux)
	unitRaw, _ := os.ReadFile(specPath)
	if !strings.Contains(string(unitRaw), "/run/user/1000/custom.sock") || !strings.Contains(string(unitRaw), "127.0.0.1:0") {
		t.Fatalf("linux unit lost custom flags:\n%s", unitRaw)
	}

	// macOS LaunchAgent plist with custom --socket and --listen.
	dTmp := t.TempDir()
	dMgr := &ServiceManager{
		GOOS: "darwin",
		UID:  501,
		Exec: func(_ context.Context, _ string, _ ...string) (string, error) { return "", nil },
	}
	customMac := ServiceConfig{
		ServiceName: "graft-mac-custom",
		BinaryPath:  "/usr/local/bin/graft-agent",
		ConfigPath:  "/Users/dev/.graft-agent/agent.json",
		SocketPath:  "/Users/dev/.graft-agent/custom.sock",
		ListenAddr:  "127.0.0.1:0",
		HomeDir:     dTmp,
		LogsDir:     filepath.Join(dTmp, "data", "logs"),
	}
	if _, err := dMgr.Install(ctx, customMac, false); err != nil {
		t.Fatalf("darwin Install: %v", err)
	}
	minimalMac := customMac
	minimalMac.SocketPath = ""
	minimalMac.ListenAddr = ""
	minimalMac.BinaryPath = "/opt/graft/graft-agent"
	if _, err := ReconcileAutoStart(ctx, dMgr, minimalMac, true); err != nil {
		t.Fatalf("darwin ReconcileAutoStart: %v", err)
	}
	dSpec, _ := ServiceSpecPath("darwin", customMac)
	plistRaw, _ := os.ReadFile(dSpec)
	if !strings.Contains(string(plistRaw), "/Users/dev/.graft-agent/custom.sock") || !strings.Contains(string(plistRaw), "127.0.0.1:0") || !strings.Contains(string(plistRaw), "/opt/graft/graft-agent") {
		t.Fatalf("macOS plist lost custom flags or failed binary update:\n%s", plistRaw)
	}
}

func TestDisableAutoStartLinuxCleansDanglingWantsSymlink(t *testing.T) {
	tmp := t.TempDir()
	mgr := &ServiceManager{
		GOOS: "linux",
		UID:  1000,
		Exec: func(_ context.Context, _ string, args ...string) (string, error) {
			if len(args) >= 2 && args[1] == "disable" {
				return "Failed to connect to bus", errors.New("exit status 1")
			}
			return "", nil
		},
	}
	cfg := ServiceConfig{
		ServiceName: "graft-dangling",
		BinaryPath:  "/usr/local/bin/graft-agent",
		ConfigPath:  "/home/dev/.graft-agent/agent.json",
		ConfigHome:  tmp,
	}
	specPath, err := ServiceSpecPath("linux", cfg)
	if err != nil {
		t.Fatalf("ServiceSpecPath: %v", err)
	}
	wantsDir := filepath.Join(filepath.Dir(specPath), "default.target.wants")
	if err := os.MkdirAll(wantsDir, 0o700); err != nil {
		t.Fatalf("mkdir wants: %v", err)
	}
	if err := os.WriteFile(specPath, []byte("[Unit]\n"), 0o600); err != nil {
		t.Fatalf("write unit: %v", err)
	}
	wantsLink := filepath.Join(wantsDir, "graft-dangling.service")
	if err := os.Symlink(specPath, wantsLink); err != nil {
		t.Skipf("symlinks unavailable on this environment: %v", err)
	}
	if err := mgr.DisableAutoStart(context.Background(), cfg); err != nil {
		t.Fatalf("DisableAutoStart: %v", err)
	}
	if _, err := os.Lstat(specPath); !os.IsNotExist(err) {
		t.Fatalf("expected unit file removed, got %v", err)
	}
	if _, err := os.Lstat(wantsLink); !os.IsNotExist(err) {
		t.Fatalf("expected dangling wants symlink removed, got %v", err)
	}
}

func TestReconcileAutoStartWindowsXMLIdempotency(t *testing.T) {
	ctx := context.Background()
	var cmds []string
	xmlMatch := `<?xml version="1.0" encoding="UTF-16"?>
<Task><Actions><Exec>
  <Command>C:\Program Files\Graft\graft-agent.exe</Command>
  <Arguments>daemon --config C:\graft\agent.json</Arguments>
</Exec></Actions></Task>`
	mgr := &ServiceManager{
		GOOS: "windows",
		UID:  0,
		Exec: func(_ context.Context, name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			if len(args) >= 1 && args[0] == "/Query" {
				for _, a := range args {
					if a == "/XML" {
						return xmlMatch, nil
					}
				}
				return `"graft-agent","N/A","Ready"`, nil
			}
			return "SUCCESS", nil
		},
	}
	cfg := ServiceConfig{
		ServiceName: "graft-agent",
		BinaryPath:  `C:\Program Files\Graft\graft-agent.exe`,
		ConfigPath:  `C:\graft\agent.json`,
	}
	if _, err := ReconcileAutoStart(ctx, mgr, cfg, true); err != nil {
		t.Fatalf("windows ReconcileAutoStart match: %v", err)
	}
	for _, c := range cmds {
		if strings.Contains(c, "/Create") {
			t.Fatalf("expected windows ReconcileAutoStart to skip /Create when XML matches, got %v", cmds)
		}
	}

	// Mismatched binary path must recreate the task.
	cmds = nil
	cfg.BinaryPath = `D:\Graft\graft-agent.exe`
	if _, err := ReconcileAutoStart(ctx, mgr, cfg, true); err != nil {
		t.Fatalf("windows ReconcileAutoStart mismatch: %v", err)
	}
	var sawCreate bool
	for _, c := range cmds {
		if strings.Contains(c, "/Create") {
			sawCreate = true
		}
	}
	if !sawCreate {
		t.Fatalf("expected /Create on mismatched Windows task XML, got %v", cmds)
	}

	// Raw UTF-16LE XML (with and without BOM) must also be parsed without unnecessary /Create.
	encodeUTF16LE := func(s string, withBOM bool) string {
		u := utf16.Encode([]rune(s))
		var buf bytes.Buffer
		if withBOM {
			buf.Write([]byte{0xff, 0xfe})
		}
		for _, v := range u {
			_ = binary.Write(&buf, binary.LittleEndian, v)
		}
		return buf.String()
	}
	wantTR := `"C:\Program Files\Graft\graft-agent.exe" daemon --config C:\graft\agent.json`
	for _, bom := range []bool{true, false} {
		if !windowsTaskMatches(encodeUTF16LE(xmlMatch, bom), wantTR) {
			t.Fatalf("expected windowsTaskMatches=true for UTF-16LE XML (bom=%t)", bom)
		}
	}
}
