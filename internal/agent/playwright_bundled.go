package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	playwrightassets "github.com/dervgen/graft-client/plugins/playwright"
	"github.com/dervgen/solum/core/atomicfile"
)

const (
	playwrightPluginID      = "playwright"
	legacyPlaywrightRelPath = "plugins/playwright/server.mjs"
	playwrightServerFile    = "server.mjs"
	cdpProbeTimeout         = 2 * time.Second
	maxCDPVersionBytes      = 64 * 1024
)

// PlaywrightReadiness reports non-blocking host runtime readiness for the bundled Playwright plugin.
type PlaywrightReadiness struct {
	EntryPath        string   `json:"entry_path"`
	NodeCommand      string   `json:"node_command,omitempty"`
	InstallCommand   string   `json:"install_command"`
	CDPEndpoint      string   `json:"cdp_endpoint,omitempty"`
	CDPBrowser       string   `json:"cdp_browser,omitempty"`
	Issues           []string `json:"issues,omitempty"`
	Ready            bool     `json:"ready"`
	EntryExists      bool     `json:"entry_exists"`
	NodeFound        bool     `json:"node_found"`
	PackageInstalled bool     `json:"package_installed"`
	CDPReachable     bool     `json:"cdp_reachable,omitempty"`
}

type embeddedPlaywrightAsset struct {
	name    string
	content []byte
}

func resolveEffectiveDataDir(dataDir string) string {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		return DefaultDataDir()
	}
	return trimmed
}

// BundledPlaywrightDir returns <DataDir>/plugins/playwright resolved against DefaultDataDir when dataDir is empty.
func BundledPlaywrightDir(dataDir string) string {
	return filepath.Join(resolveEffectiveDataDir(dataDir), "plugins", playwrightPluginID)
}

// ValidateLoopbackCDPEndpoint validates a local Chrome DevTools Protocol HTTP endpoint,
// permitting strictly loopback HTTP origins with an explicit port (1..65535).
func ValidateLoopbackCDPEndpoint(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("cdp_endpoint is empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid cdp_endpoint URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return "", fmt.Errorf("cdp_endpoint must use http:// loopback (got %q)", u.Scheme)
	}
	if u.User != nil {
		return "", errors.New("cdp_endpoint must not contain credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("cdp_endpoint must not contain path, query, or fragment")
	}
	host := strings.Trim(strings.ToLower(strings.TrimSpace(u.Hostname())), "[]")
	if host == "" || isBlockedPluginHost(host) || !isLoopbackHost(host) {
		return "", fmt.Errorf("cdp_endpoint host %q must be loopback (127.0.0.1, localhost, or ::1)", u.Hostname())
	}
	portStr := u.Port()
	portNum, pErr := strconv.Atoi(portStr)
	if portStr == "" || pErr != nil || portNum < 1 || portNum > 65535 {
		return "", errors.New("cdp_endpoint must specify an explicit port (1..65535)")
	}
	return fmt.Sprintf("http://%s", u.Host), nil
}

// ValidatePlaywrightPluginConfig validates optional local runtime settings under plugins.playwright.config.
func ValidatePlaywrightPluginConfig(cfg map[string]any) error {
	if len(cfg) == 0 {
		return nil
	}
	for _, boolKey := range []string{"headless", "enable_webgpu", "software_gpu", "allow_cdp_file_urls"} {
		if raw, ok := cfg[boolKey]; ok && raw != nil {
			if _, isBool := raw.(bool); !isBool {
				return fmt.Errorf("config.%s must be a boolean", boolKey)
			}
		}
	}
	if raw, ok := cfg["cdp_endpoint"]; ok && raw != nil {
		s, isStr := raw.(string)
		if !isStr {
			return errors.New("config.cdp_endpoint must be a string")
		}
		if strings.TrimSpace(s) != "" {
			if _, err := ValidateLoopbackCDPEndpoint(s); err != nil {
				return fmt.Errorf("config.%w", err)
			}
		}
	}
	if raw, ok := cfg["device_scale_factor"]; ok && raw != nil {
		dsf, isNum := asFloat64(raw)
		if !isNum || dsf < 0.5 || dsf > 3.0 {
			return errors.New("config.device_scale_factor must be a number between 0.5 and 3.0")
		}
	}
	if raw, ok := cfg["trace_max_files"]; ok && raw != nil {
		n, isInt := asInt(raw)
		if !isInt || n < 1 || n > 50 {
			return errors.New("config.trace_max_files must be an integer between 1 and 50")
		}
	}
	return nil
}

func asFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		if float64(int(n)) == n {
			return int(n), true
		}
		return 0, false
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	default:
		return 0, false
	}
}

// MaterializeBundledPlaywright idempotently writes the embedded Playwright MCP server files
// (server.mjs, policy.mjs, package.json) into <DataDir>/plugins/playwright with 0700/0600 permissions,
// updating files only when missing or content-drifted while preserving any existing node_modules/.
func MaterializeBundledPlaywright(dataDir string) (string, error) {
	dir := BundledPlaywrightDir(dataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("playwright: create plugin dir %q: %w", dir, err)
	}
	assets := []embeddedPlaywrightAsset{
		{name: playwrightServerFile, content: playwrightassets.ServerMJS},
		{name: "policy.mjs", content: playwrightassets.PolicyMJS},
		{name: "package.json", content: playwrightassets.PackageJSON},
		{name: filepath.Join("lib", "schemas.mjs"), content: playwrightassets.LibSchemasMJS},
		{name: filepath.Join("lib", "http_pin.mjs"), content: playwrightassets.LibHTTPPinMJS},
		{name: filepath.Join("lib", "tool_handlers.mjs"), content: playwrightassets.LibToolHandlersMJS},
	}
	for _, asset := range assets {
		if len(asset.content) == 0 {
			return "", fmt.Errorf("playwright: embedded asset %q is empty", asset.name)
		}
		dst := filepath.Join(dir, asset.name)
		if mkErr := os.MkdirAll(filepath.Dir(dst), 0o700); mkErr != nil {
			return "", fmt.Errorf("playwright: create asset dir %q: %w", filepath.Dir(dst), mkErr)
		}
		existing, rErr := atomicfile.ReadFileNoFollow(dst, int64(len(asset.content))+4096)
		if rErr == nil && sha256.Sum256(existing) == sha256.Sum256(asset.content) {
			continue
		}
		if wErr := atomicfile.WriteFile0600(dst, asset.content); wErr != nil {
			return "", fmt.Errorf("playwright: materialize %q: %w", dst, wErr)
		}
	}
	return filepath.Join(dir, playwrightServerFile), nil
}

func isDefaultPlaywrightRelArg(args []string) bool {
	if len(args) == 0 {
		return true
	}
	if len(args) == 1 && filepath.ToSlash(strings.TrimSpace(args[0])) == legacyPlaywrightRelPath {
		return true
	}
	return false
}

// ResolveBundledPlaywrightConfig ensures the bundled playwright stdio plugin points at a valid
// materialized entrypoint under <DataDir>/plugins/playwright when legacy relative args are absent
// in the current working directory, and refreshes materialized scripts on self-updated binaries.
func ResolveBundledPlaywrightConfig(id string, pcfg PluginConfig, dataDir string) (PluginConfig, error) {
	if !strings.EqualFold(strings.TrimSpace(id), playwrightPluginID) {
		return pcfg, nil
	}
	tr, err := NormalizePluginTransport(pcfg.Transport)
	if err != nil {
		return pcfg, err
	}
	if tr != TransportStdio {
		return pcfg, nil
	}
	targetEntry := filepath.Join(BundledPlaywrightDir(dataDir), playwrightServerFile)
	if len(pcfg.Args) == 1 && filepath.Clean(strings.TrimSpace(pcfg.Args[0])) == filepath.Clean(targetEntry) {
		entryPath, mErr := MaterializeBundledPlaywright(dataDir)
		if mErr != nil {
			return pcfg, mErr
		}
		out := pcfg
		out.Args = []string{entryPath}
		return out, nil
	}
	if !isDefaultPlaywrightRelArg(pcfg.Args) {
		return pcfg, nil
	}
	if len(pcfg.Args) == 1 {
		if st, sErr := os.Stat(strings.TrimSpace(pcfg.Args[0])); sErr == nil && !st.IsDir() {
			return pcfg, nil
		}
	}
	entryPath, mErr := MaterializeBundledPlaywright(dataDir)
	if mErr != nil {
		return pcfg, mErr
	}
	out := pcfg
	out.Args = []string{entryPath}
	return out, nil
}

func hasPlaywrightNodePackage(pluginDir string, pcfg PluginConfig) bool {
	searchRoots := []string{filepath.Join(pluginDir, "node_modules")}
	if rawList := strings.TrimSpace(pcfg.Env["NODE_PATH"]); rawList != "" {
		for _, dir := range filepath.SplitList(rawList) {
			if d := strings.TrimSpace(dir); d != "" {
				searchRoots = append(searchRoots, filepath.Clean(d))
			}
		}
	}
	relPkg := filepath.Join(playwrightPluginID, "package.json")
	for _, rootDir := range searchRoots {
		root, err := os.OpenRoot(rootDir)
		if err != nil {
			continue
		}
		st, sErr := root.Stat(relPkg)
		_ = root.Close()
		if sErr == nil && !st.IsDir() {
			return true
		}
	}
	return false
}

func probeLoopbackCDP(ctx context.Context, rawEndpoint string) (string, error) {
	base, err := ValidateLoopbackCDPEndpoint(rawEndpoint)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/json/version", nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{
		Timeout: cdpProbeTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req) //nolint:gosec // G704: base is strictly validated as loopback http:// by ValidateLoopbackCDPEndpoint
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d from %s/json/version", resp.StatusCode, base)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCDPVersionBytes))
	if err != nil {
		return "", err
	}
	var meta struct {
		Browser string `json:"Browser"`
	}
	if jErr := json.Unmarshal(body, &meta); jErr == nil && strings.TrimSpace(meta.Browser) != "" {
		return strings.TrimSpace(meta.Browser), nil
	}
	return "connected", nil
}

// ProbePlaywrightReadiness performs a read-only host check for Node.js, the materialized
// Playwright server entrypoint, the local playwright npm package, and any configured loopback CDP target.
func ProbePlaywrightReadiness(dataDir string, pcfg PluginConfig) PlaywrightReadiness {
	defaultEntry := filepath.Join(BundledPlaywrightDir(dataDir), playwrightServerFile)
	entryPath := defaultEntry
	if len(pcfg.Args) > 0 && strings.TrimSpace(pcfg.Args[0]) != "" {
		cand := strings.TrimSpace(pcfg.Args[0])
		if !isDefaultPlaywrightRelArg(pcfg.Args) {
			entryPath = cand
		} else if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			entryPath = cand
		}
	}
	pluginDir := filepath.Dir(entryPath)
	installCmd := fmt.Sprintf("cd %s && npm install playwright && npx playwright install chromium", pluginDir)
	out := PlaywrightReadiness{
		EntryPath:      entryPath,
		InstallCommand: installCmd,
	}

	cmdName := strings.TrimSpace(pcfg.Command)
	if cmdName == "" {
		cmdName = ResolvePresetCommand([]string{"node.exe", "node"})
	}
	if cmdName == "" {
		out.Issues = append(out.Issues, "node executable is not configured or missing from PATH")
	} else if IsUnsafeWindowsShim(cmdName) {
		out.Issues = append(out.Issues, fmt.Sprintf("command %q is an unsafe Windows shim; use node.exe", cmdName))
	} else if resolved, err := exec.LookPath(cmdName); err != nil {
		out.Issues = append(out.Issues, fmt.Sprintf("command %q not found on PATH: %v", cmdName, err))
	} else if IsUnsafeWindowsShim(resolved) {
		out.Issues = append(out.Issues, fmt.Sprintf("command %q resolved to unsafe Windows shim %q", cmdName, resolved))
	} else {
		out.NodeFound = true
		out.NodeCommand = cmdName
	}

	if st, err := os.Stat(entryPath); err == nil && !st.IsDir() {
		out.EntryExists = true
	} else {
		out.Issues = append(out.Issues, fmt.Sprintf("entrypoint %q is not materialized yet (re-install or start playwright plugin to materialize)", entryPath))
	}

	if hasPlaywrightNodePackage(pluginDir, pcfg) {
		out.PackageInstalled = true
	} else {
		out.Issues = append(out.Issues, fmt.Sprintf("playwright package is not installed; run `%s`", installCmd))
	}

	cdpOK := true
	if rawCDP, ok := pcfg.Config["cdp_endpoint"].(string); ok && strings.TrimSpace(rawCDP) != "" {
		out.CDPEndpoint = strings.TrimSpace(rawCDP)
		ctx, cancel := context.WithTimeout(context.Background(), cdpProbeTimeout)
		browserVer, cdpErr := probeLoopbackCDP(ctx, out.CDPEndpoint)
		cancel()
		if cdpErr != nil {
			cdpOK = false
			out.Issues = append(out.Issues, fmt.Sprintf("cdp_endpoint %q is unreachable: %v (start Chrome/Electron with --remote-debugging-port)", out.CDPEndpoint, cdpErr))
		} else {
			out.CDPReachable = true
			out.CDPBrowser = browserVer
		}
	}

	if headlessVal, ok := pcfg.Config["headless"].(bool); ok && !headlessVal {
		if runtime.GOOS == "linux" && strings.TrimSpace(os.Getenv("DISPLAY")) == "" && strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) == "" {
			out.Issues = append(out.Issues, "config.headless=false on headless Linux without DISPLAY/WAYLAND_DISPLAY; switch to headless=true with software_gpu=true")
		}
	}

	out.Ready = out.NodeFound && out.EntryExists && out.PackageInstalled && cdpOK
	return out
}
