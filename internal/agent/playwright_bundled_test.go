package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	playwrightassets "github.com/dervgen/graft-client/plugins/playwright"
	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/workspace"
)

func TestMaterializeBundledPlaywrightAndLifecycleCatalogKeys(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "custom-data")
	cfgPath := filepath.Join(tmp, "agent.json")

	// Run outside the repository root to prove zero reliance on repo-relative files.
	t.Chdir(t.TempDir())

	cfg := DefaultConfig()
	cfg.DataDir = dataDir
	cfg.ConsoleURL = "http://127.0.0.1:18790"
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	host := NewPluginHost(redact.NewRedactor())
	defer host.Close()

	mgr := &PluginLifecycleManager{
		ConfigPath: cfgPath,
		PluginHost: host,
	}

	// 1. Catalog exposes secret_header_env_keys for stitch.
	catRes := mgr.Execute(context.Background(), map[string]any{
		"action": "catalog",
		"query":  "stitch",
	}, workspace.ModeRead)
	if catRes.IsError {
		t.Fatalf("catalog(stitch) failed: %s", catRes.Text)
	}
	var catDoc struct {
		Presets []struct {
			ID                  string   `json:"id"`
			SecretHeaderEnvKeys []string `json:"secret_header_env_keys"`
		} `json:"presets"`
		Count int `json:"count"`
	}
	if err := json.Unmarshal([]byte(catRes.Text), &catDoc); err != nil {
		t.Fatalf("unmarshal catalog: %v", err)
	}
	if catDoc.Count != 1 || catDoc.Presets[0].ID != "stitch" || !slices.Equal(catDoc.Presets[0].SecretHeaderEnvKeys, []string{"STITCH_API_KEY"}) {
		t.Fatalf("unexpected stitch catalog entry: %+v", catDoc)
	}

	// 2. Install playwright materializes embedded assets into <DataDir>/plugins/playwright and binds absolute entrypoint.
	instRes := mgr.Execute(context.Background(), map[string]any{
		"action":    "install",
		"plugin_id": "playwright",
		"enable":    false,
	}, workspace.ModeWrite)
	if instRes.IsError {
		t.Fatalf("install playwright failed: %s", instRes.Text)
	}

	wantDir := filepath.Join(dataDir, "plugins", "playwright")
	wantEntry := filepath.Join(wantDir, "server.mjs")
	loaded, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	pwCfg, ok := loaded.Plugins["playwright"]
	if !ok || !slices.Equal(pwCfg.Args, []string{wantEntry}) {
		t.Fatalf("expected playwright args=[%s], got %+v", wantEntry, pwCfg)
	}

	gotServer, err := os.ReadFile(wantEntry)
	if err != nil || !bytes.Equal(gotServer, playwrightassets.ServerMJS) {
		t.Fatalf("materialized server.mjs mismatch: err=%v", err)
	}
	if runtime.GOOS != "windows" {
		if st, sErr := os.Stat(wantEntry); sErr != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 file perms on %s, got err=%v mode=%v", wantEntry, sErr, st.Mode().Perm())
		}
	}

	// 3. Simulate existing node_modules/ + drifted server.mjs: re-materializing heals server.mjs and preserves node_modules/.
	fakePkgPath := filepath.Join(wantDir, "node_modules", "playwright", "package.json")
	if err := os.MkdirAll(filepath.Dir(fakePkgPath), 0o700); err != nil {
		t.Fatalf("mkdir fake node_modules: %v", err)
	}
	if err := os.WriteFile(fakePkgPath, []byte(`{"name":"playwright"}`), 0o600); err != nil {
		t.Fatalf("write fake package.json: %v", err)
	}
	if err := os.WriteFile(wantEntry, []byte("// drifted\n"), 0o600); err != nil {
		t.Fatalf("write drifted server.mjs: %v", err)
	}

	healedEntry, err := MaterializeBundledPlaywright(dataDir)
	if err != nil || healedEntry != wantEntry {
		t.Fatalf("MaterializeBundledPlaywright heal: entry=%q err=%v", healedEntry, err)
	}
	healedBytes, err := os.ReadFile(wantEntry)
	if err != nil || !bytes.Equal(healedBytes, playwrightassets.ServerMJS) {
		t.Fatalf("expected drifted server.mjs healed to embedded content")
	}
	if _, err := os.Stat(fakePkgPath); err != nil {
		t.Fatalf("expected node_modules preserved across materialization: %v", err)
	}

	// 4. List surfaces structured readiness with package_installed=true once fake node_modules/playwright exists.
	listRes := mgr.Execute(context.Background(), map[string]any{"action": "list"}, workspace.ModeRead)
	if listRes.IsError || !strings.Contains(listRes.Text, `"package_installed": true`) {
		t.Fatalf("expected readiness package_installed=true in list output: %s", listRes.Text)
	}

	// 5. Legacy relative args ("plugins/playwright/server.mjs") auto-fallback to materialized entrypoint on PluginHost.Start.
	if _, lookErr := exec.LookPath("node"); lookErr == nil {
		legacyHost := NewPluginHost(redact.NewRedactor())
		legacyHost.SetDataDir(filepath.Join(tmp, "legacy-data"))
		defer legacyHost.Close()

		legacyPreset, _, _ := FindPluginPreset("playwright")
		legacyCfg := BuildPluginConfigFromPreset(legacyPreset)
		legacyCfg.Enabled = true
		legacyCfg.Args = []string{"plugins/playwright/server.mjs"}

		descs, sErr := legacyHost.Start(context.Background(), "playwright", legacyCfg)
		if sErr != nil {
			t.Fatalf("legacy relative playwright Start failed from non-repo CWD: %v", sErr)
		}
		var toolNames []string
		for _, d := range descs {
			toolNames = append(toolNames, d.Name)
		}
		for _, wantTool := range []string{"ext_playwright_navigate", "ext_playwright_resize", "ext_playwright_pointer", "ext_playwright_inspect_element", "ext_playwright_screenshot"} {
			if !slices.Contains(toolNames, wantTool) {
				t.Fatalf("expected %s from materialized playwright server, got %v", wantTool, toolNames)
			}
		}
	}
}

func TestPlaywrightConfigValidationAndLoopbackCDPProbe(t *testing.T) {
	if _, err := ValidateLoopbackCDPEndpoint("http://127.0.0.1:9222"); err != nil {
		t.Fatalf("expected valid loopback CDP endpoint, got %v", err)
	}
	if _, err := ValidateLoopbackCDPEndpoint("http://localhost:9222/"); err != nil {
		t.Fatalf("expected valid localhost CDP endpoint, got %v", err)
	}
	for _, bad := range []string{
		"https://127.0.0.1:9222",
		"http://10.0.0.5:9222",
		"http://100.64.250.2:9222",
		"http://169.254.169.254:9222",
		"http://0.0.0.0:9222",
		"http://127.0.0.1",
		"http://127.0.0.1:9222/json/version",
		"http://user:pw@127.0.0.1:9222",
	} {
		if _, err := ValidateLoopbackCDPEndpoint(bad); err == nil {
			t.Fatalf("expected ValidateLoopbackCDPEndpoint(%q) to fail", bad)
		}
	}

	// ValidatePluginConfig rejects invalid playwright config keys fail-closed.
	badCfg := PluginConfig{
		Enabled: true,
		Command: "node",
		Args:    []string{"server.mjs"},
		Config: map[string]any{
			"cdp_endpoint": "http://10.0.0.5:9222",
		},
	}
	if err := ValidatePluginConfig("playwright", badCfg); err == nil {
		t.Fatalf("expected ValidatePluginConfig to reject non-loopback cdp_endpoint")
	}

	// Mock loopback CDP /json/version endpoint for ProbePlaywrightReadiness.
	cdpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/json/version" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"Browser":"Chrome/132.0.0.0"}`))
	}))
	defer cdpSrv.Close()

	dataDir := t.TempDir()
	entryPath, err := MaterializeBundledPlaywright(dataDir)
	if err != nil {
		t.Fatalf("MaterializeBundledPlaywright: %v", err)
	}
	fakePkg := filepath.Join(filepath.Dir(entryPath), "node_modules", "playwright", "package.json")
	if err := os.MkdirAll(filepath.Dir(fakePkg), 0o700); err != nil {
		t.Fatalf("mkdir fake pkg: %v", err)
	}
	if err := os.WriteFile(fakePkg, []byte(`{"name":"playwright"}`), 0o600); err != nil {
		t.Fatalf("write fake pkg: %v", err)
	}

	pcfg := PluginConfig{
		Enabled: true,
		Command: ResolvePresetCommand([]string{"node.exe", "node"}),
		Args:    []string{entryPath},
		Config: map[string]any{
			"headless":            false,
			"enable_webgpu":       true,
			"device_scale_factor": 1.5,
			"cdp_endpoint":        cdpSrv.URL,
		},
	}
	if err := ValidatePluginConfig("playwright", pcfg); err != nil {
		t.Fatalf("expected valid playwright config, got %v", err)
	}
	pr := ProbePlaywrightReadiness(dataDir, pcfg)
	if !pr.CDPReachable || pr.CDPBrowser != "Chrome/132.0.0.0" {
		t.Fatalf("expected reachable CDP probe, got %+v", pr)
	}
}
