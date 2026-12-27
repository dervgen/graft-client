package agent

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	playwrightassets "github.com/dervgen/graft-client/plugins/playwright"
	"github.com/dervgen/solum/core/atomicfile"
)

const (
	playwrightPluginID      = "playwright"
	legacyPlaywrightRelPath = "plugins/playwright/server.mjs"
	playwrightServerFile    = "server.mjs"
)

// PlaywrightReadiness reports non-blocking host runtime readiness for the bundled Playwright plugin.
type PlaywrightReadiness struct {
	EntryPath        string   `json:"entry_path"`
	NodeCommand      string   `json:"node_command,omitempty"`
	InstallCommand   string   `json:"install_command"`
	Issues           []string `json:"issues,omitempty"`
	Ready            bool     `json:"ready"`
	EntryExists      bool     `json:"entry_exists"`
	NodeFound        bool     `json:"node_found"`
	PackageInstalled bool     `json:"package_installed"`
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
	}
	for _, asset := range assets {
		if len(asset.content) == 0 {
			return "", fmt.Errorf("playwright: embedded asset %q is empty", asset.name)
		}
		dst := filepath.Join(dir, asset.name)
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

// ProbePlaywrightReadiness performs a read-only host check for Node.js, the materialized
// Playwright server entrypoint, and the local playwright npm package.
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

	out.Ready = out.NodeFound && out.EntryExists && out.PackageInstalled
	return out
}
