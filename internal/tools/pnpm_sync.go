package tools

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
	"github.com/dervgen/solum/core/netguard"
)

const (
	defaultControlledNPMRegistry = "https://registry.npmjs.org"
	maxWorkspaceNPMRCBytes       = 64 * 1024
)

var (
	controlledNPMScopeRe      = regexp.MustCompile(`^@[a-z0-9][a-z0-9._-]{0,63}$`)
	standardPnpmSubdirs       = []string{"web", "web/frontend", "frontend", "desktop", "packages/ui"}
	disallowedNPMRCDirectives = map[string]bool{
		"script-shell":  true,
		"onload-script": true,
		"store-dir":     true,
		"cache":         true,
		"cache-dir":     true,
		"state-dir":     true,
		"userconfig":    true,
		"globalconfig":  true,
		"proxy":         true,
		"http-proxy":    true,
		"https-proxy":   true,
		"noproxy":       true,
		"cafile":        true,
		"ca":            true,
		"cert":          true,
		"key":           true,
	}
)

type scopedNPMRegistry struct {
	Scope string
	URL   string
}

// validateControlledNPMRegistry validates an HTTPS npm/pnpm registry URL for host-side store
// warming. Blocks non-HTTPS schemes, userinfo, whitespace/control characters, loopback, private,
// and cloud metadata addresses via netguard.ValidateURL.
func validateControlledNPMRegistry(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultControlledNPMRegistry, nil
	}
	if strings.ContainsAny(trimmed, "\x00\r\n \t") {
		return "", errors.New("npm registry URL contains disallowed whitespace or control characters")
	}
	if !strings.HasPrefix(strings.ToLower(trimmed), "https://") {
		return "", fmt.Errorf("unsafe npm registry URL %q: must use https://", trimmed)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil || u.Host == "" {
		return "", fmt.Errorf("invalid npm registry URL %q", trimmed)
	}
	if u.User != nil || u.Fragment != "" {
		return "", fmt.Errorf("unsafe npm registry URL %q: userinfo and fragment are disallowed", trimmed)
	}
	if err := netguard.ValidateURL(trimmed, netguard.Policy{}); err != nil {
		return "", fmt.Errorf("unsafe npm registry URL %q: %w", trimmed, err)
	}
	return trimmed, nil
}

// parseControlledScopedNPMRegistries parses optional comma-separated `@scope=https://...` mappings
// from GRAFT_NPM_SCOPED_REGISTRIES and validates each scope and HTTPS registry URL.
func parseControlledScopedNPMRegistries(raw string) ([]scopedNPMRegistry, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if strings.ContainsAny(trimmed, "\x00\r\n") {
		return nil, errors.New("GRAFT_NPM_SCOPED_REGISTRIES contains disallowed control characters")
	}
	seen := make(map[string]string)
	for _, entry := range strings.Split(trimmed, ",") {
		part := strings.TrimSpace(entry)
		if part == "" {
			continue
		}
		scope, regRaw, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("invalid scoped npm registry entry %q: expected @scope=https://registry-host", part)
		}
		scope = strings.ToLower(strings.TrimSpace(scope))
		if !controlledNPMScopeRe.MatchString(scope) {
			return nil, fmt.Errorf("invalid npm scope %q in GRAFT_NPM_SCOPED_REGISTRIES", scope)
		}
		regURL, err := validateControlledNPMRegistry(regRaw)
		if err != nil {
			return nil, fmt.Errorf("scoped registry %s: %w", scope, err)
		}
		seen[scope] = regURL
	}
	out := make([]scopedNPMRegistry, 0, len(seen))
	for scope, regURL := range seen {
		out = append(out, scopedNPMRegistry{Scope: scope, URL: regURL})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Scope < out[j].Scope })
	return out, nil
}

// validateWorkspaceNPMRC inspects an optional workspace .npmrc via os.OpenRoot and fails closed on
// symlinks, embedded credentials, script/config overrides, or unsafe registry URLs before host sync.
func validateWorkspaceNPMRC(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open workspace dir: %w", err)
	}
	defer func() { _ = root.Close() }()

	info, err := root.Lstat(".npmrc")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat .npmrc: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New(".npmrc must be a regular file (symlinks are disallowed)")
	}
	f, err := root.Open(".npmrc")
	if err != nil {
		return fmt.Errorf("open .npmrc: %w", err)
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, maxWorkspaceNPMRCBytes+1))
	if err != nil {
		return fmt.Errorf("read .npmrc: %w", err)
	}
	if len(raw) > maxWorkspaceNPMRCBytes {
		return fmt.Errorf(".npmrc exceeds maximum allowed size (%d bytes)", maxWorkspaceNPMRCBytes)
	}

	for lineNo, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		keyRaw, valRaw, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(keyRaw))
		val := strings.TrimSpace(valRaw)
		if disallowedNPMRCDirectives[key] {
			return fmt.Errorf(".npmrc:%d disallows directive %q during controlled host sync", lineNo+1, key)
		}
		if key == "ignore-scripts" && !strings.EqualFold(val, "true") {
			return fmt.Errorf(".npmrc:%d must not disable ignore-scripts", lineNo+1)
		}
		if strings.Contains(key, ":_auth") || strings.Contains(key, ":_password") || strings.Contains(key, ":username") || key == "_auth" || key == "_authtoken" || key == "_password" {
			return fmt.Errorf(".npmrc:%d must not embed registry credentials", lineNo+1)
		}
		if key == "registry" || strings.HasSuffix(key, ":registry") {
			if strings.HasPrefix(key, "@") {
				scope := strings.TrimSuffix(key, ":registry")
				if !controlledNPMScopeRe.MatchString(scope) {
					return fmt.Errorf(".npmrc:%d has invalid scoped registry key %q", lineNo+1, key)
				}
			}
			if val == "" {
				return fmt.Errorf(".npmrc:%d has empty registry URL", lineNo+1)
			}
			if _, err := validateControlledNPMRegistry(val); err != nil {
				return fmt.Errorf(".npmrc:%d: %w", lineNo+1, err)
			}
		}
	}
	return nil
}

// resolvePnpmCacheDirs resolves host pnpm store and Corepack cache paths so host-side warming
// writes into the exact directories bound read-only into Linux bwrap sandboxes.
func resolvePnpmCacheDirs(cfg ExecutorConfig) (storeDir, corepackDir string) {
	for _, cm := range cfg.ReadOnlyCaches {
		hostDir := strings.TrimSpace(cm.HostDir)
		if hostDir == "" {
			continue
		}
		switch strings.TrimSpace(cm.EnvVar) {
		case "npm_config_store_dir":
			if storeDir == "" {
				storeDir = filepath.Clean(hostDir)
			}
		case "COREPACK_HOME":
			if corepackDir == "" {
				corepackDir = filepath.Clean(hostDir)
			}
		}
	}
	if dataDir := strings.TrimSpace(cfg.DataDir); dataDir != "" {
		cleanData := filepath.Clean(dataDir)
		if storeDir == "" {
			storeDir = filepath.Join(cleanData, "cache", "npm", "pnpm-store")
		}
		if corepackDir == "" {
			corepackDir = filepath.Join(cleanData, "cache", "npm", "corepack")
		}
	}
	return storeDir, corepackDir
}

// resolvePnpmSyncDirs locates workspace directories containing pnpm-lock.yaml, preferring the
// workspace root and falling back to standard embedded frontend subdirectories.
func resolvePnpmSyncDirs(wsRoot string) ([]string, error) {
	if fileExistsInWS(wsRoot, "pnpm-lock.yaml") {
		return []string{"."}, nil
	}
	dirs := make([]string, 0, len(standardPnpmSubdirs))
	for _, sub := range standardPnpmSubdirs {
		if fileExistsInWS(wsRoot, filepath.Join(sub, "pnpm-lock.yaml")) {
			dirs = append(dirs, sub)
		}
	}
	if len(dirs) == 0 {
		return nil, errors.New("pnpm-lock.yaml not found in workspace root or standard frontend subdirectories")
	}
	return dirs, nil
}

func buildControlledPnpmEnv(storeDir, corepackDir, registry string, scoped []scopedNPMRegistry) []string {
	env := make([]string, 0, 26+len(scoped))
	hasHome := false
	hasUserProfile := false
	for _, k := range []string{"PATH", "HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "SYSTEMROOT"} {
		if v := lookupEnvTrim(k); v != "" {
			if k == "HOME" {
				hasHome = true
			}
			if k == "USERPROFILE" {
				hasUserProfile = true
			}
			env = append(env, k+"="+v)
		}
	}
	fallbackHome := resolveHostFallbackHomeDir()
	if runtime.GOOS == "windows" {
		if !hasUserProfile && fallbackHome != "" {
			env = append(env, "USERPROFILE="+fallbackHome)
		}
	} else if !hasHome && fallbackHome != "" {
		env = append(env, "HOME="+fallbackHome)
	}
	if trimmed := strings.TrimSpace(storeDir); trimmed != "" {
		env = append(env, "npm_config_store_dir="+trimmed)
	}
	if trimmed := strings.TrimSpace(corepackDir); trimmed != "" {
		env = append(env, "COREPACK_HOME="+trimmed)
	}
	if strings.TrimSpace(registry) == "" {
		registry = defaultControlledNPMRegistry
	}
	env = append(env,
		"CI=true",
		"NO_COLOR=1",
		"TERM=dumb",
		"COREPACK_ENABLE_NETWORK=1",
		"COREPACK_ENABLE_DOWNLOAD_PROMPT=0",
		"COREPACK_NPM_REGISTRY="+registry,
		"npm_config_registry="+registry,
		"npm_config_ignore_scripts=true",
		"npm_config_userconfig=/dev/null",
		"npm_config_globalconfig=/dev/null",
		"npm_config_manage_package_manager_versions=false",
		"npm_config_offline=false",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	)
	for _, sc := range scoped {
		env = append(env, fmt.Sprintf("npm_config_%s:registry=%s", sc.Scope, sc.URL))
	}
	return env
}

var normalizedPnpmStoreDirs sync.Map

// normalizePnpmStoreExecModes restores execute bits on pnpm CAS `*-exec` regular
// files under <storeDir>/v*/files/<shard>/ without following symlinks. Under a
// restrictive service umask (e.g. 0077), pnpm fetch can write `*-exec` entries
// with mode 0600, which causes `package-import-method=copy` offline installs
// inside linux_bwrap to materialize non-executable native binaries (e.g. esbuild)
// and fail with EACCES.
func normalizePnpmStoreExecModes(storeDir string) (int, error) {
	cleanStore := filepath.Clean(strings.TrimSpace(storeDir))
	if cleanStore == "" || cleanStore == "." {
		return 0, nil
	}
	info, err := os.Lstat(cleanStore)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return 0, nil
	}
	entries, err := os.ReadDir(cleanStore)
	if err != nil {
		return 0, err
	}
	fixed := 0
	for _, ent := range entries {
		if ent.Type()&os.ModeSymlink != 0 || !ent.IsDir() || !isPnpmStoreVersionDir(ent.Name()) {
			continue
		}
		filesDir := filepath.Join(cleanStore, ent.Name(), "files")
		fInfo, fErr := os.Lstat(filesDir)
		if fErr != nil || fInfo.Mode()&os.ModeSymlink != 0 || !fInfo.IsDir() {
			continue
		}
		shards, sErr := os.ReadDir(filesDir)
		if sErr != nil {
			continue
		}
		for _, shard := range shards {
			if shard.Type()&os.ModeSymlink != 0 || !shard.IsDir() {
				continue
			}
			shardDir := filepath.Join(filesDir, shard.Name())
			casEntries, cErr := os.ReadDir(shardDir)
			if cErr != nil {
				continue
			}
			for _, cas := range casEntries {
				if cas.Type()&os.ModeSymlink != 0 || cas.IsDir() || !strings.HasSuffix(cas.Name(), "-exec") {
					continue
				}
				cInfo, iErr := cas.Info()
				if iErr != nil || !cInfo.Mode().IsRegular() {
					continue
				}
				perm := cInfo.Mode().Perm()
				want := perm | ((perm & 0o444) >> 2)
				if perm&0o400 != 0 {
					want |= 0o100
				}
				if want == perm {
					continue
				}
				if chErr := os.Chmod(filepath.Join(shardDir, cas.Name()), want); chErr == nil {
					fixed++
				}
			}
		}
	}
	return fixed, nil
}

func ensurePnpmStoreExecModesNormalizedOnce(storeDir string) {
	cleanStore := filepath.Clean(strings.TrimSpace(storeDir))
	if cleanStore == "" || cleanStore == "." {
		return
	}
	if _, already := normalizedPnpmStoreDirs.Load(cleanStore); already {
		return
	}
	if _, err := normalizePnpmStoreExecModes(cleanStore); err == nil {
		normalizedPnpmStoreDirs.Store(cleanStore, struct{}{})
	}
}

func isNodeOrMetaSandboxCmd(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	base := strings.ToLower(filepath.Base(strings.TrimSpace(argv[0])))
	switch base {
	case "pnpm", "npm", "npx", "yarn", "bun", "node", "corepack", "just", "make", "task", "turbo":
		return true
	default:
		return false
	}
}

// execControlledPnpmSync handles manage_deps(ecosystem="pnpm", action="sync_locked", offline=false)
// on the host using an allowlisted HTTPS registry, stripped credentials, and `--ignore-scripts`.
// Regular build/test/check tools stay 100% offline inside linux_bwrap, reading the warmed pnpm
// content-addressable store and Corepack cache read-only.
func (e *Executor) execControlledPnpmSync(
	ctx context.Context,
	ws workspace.Workspace,
	args map[string]any,
	ceiling workspace.PermissionMode,
	argv []string,
) CallResult {
	cfgSnap := e.cfgSnapshot()
	if ceiling < workspace.ModeExec || cfgSnap.MaxMode < workspace.ModeExec || ws.Mode < workspace.ModeExec {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "manage_deps(ecosystem=pnpm, offline=false) requires exec mode")
	}
	profiles := cfgSnap.CommandProfiles
	if profiles == nil {
		profiles = DefaultEnabledProfileIDs()
	}
	if err := ValidateCommandForCategory(ws.Root, argv, CategoryDeps, profiles, cfgSnap.CustomCommands); err != nil {
		return errorResultWithCode(classifyCategoryValidationErr(err), "%s", err.Error())
	}
	if len(cfgSnap.AllowedCommands) > 0 {
		if err := validateExplicitAllowedCommand(argv, cfgSnap.AllowedCommands); err != nil {
			return errorResultWithCode(toolspec.ErrCodeCmdAllowlist, "%s", err.Error())
		}
	}

	rawRegistry := lookupEnvTrim("GRAFT_NPM_REGISTRY")
	if rawRegistry == "" {
		rawRegistry = lookupEnvTrim("npm_config_registry")
	}
	registry, rErr := validateControlledNPMRegistry(rawRegistry)
	if rErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", rErr.Error())
	}
	scoped, sErr := parseControlledScopedNPMRegistries(lookupEnvTrim("GRAFT_NPM_SCOPED_REGISTRIES"))
	if sErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", sErr.Error())
	}

	unlock := e.cfg.Registry.Lock(ws.ID)
	defer unlock()

	wsRoot, wdID, errRes, ok := e.resolveToolWorkspaceRoot(ctx, ws, args)
	if !ok {
		return errRes
	}
	if e.HasRunningTask(ws.ID) {
		return errorResultWithCode(toolspec.ErrCodeBusyTask, "workspace %q has an active command task", ws.ID)
	}

	syncDirs, dErr := resolvePnpmSyncDirs(wsRoot)
	if dErr != nil {
		return errorResultWithCode(toolspec.ErrCodePreflightFailed, "manage_deps(pnpm, sync_locked) preflight failed: %s", dErr.Error())
	}
	for _, relDir := range syncDirs {
		targetDir := wsRoot
		if relDir != "." {
			targetDir = filepath.Join(wsRoot, relDir)
		}
		if err := requireWorkspaceFile(targetDir, "pnpm-lock.yaml"); err != nil {
			return errorResultWithCode(toolspec.ErrCodePreflightFailed, "manage_deps(pnpm, sync_locked) preflight failed (%s): %s", relDir, err.Error())
		}
		if err := validateWorkspaceNPMRC(targetDir); err != nil {
			return errorResultWithCode(toolspec.ErrCodePreflightFailed, "manage_deps(pnpm, sync_locked) preflight failed (%s): %s", relDir, err.Error())
		}
	}

	if cfgSnap.AcquireCacheReadLock != nil {
		releaseCache := cfgSnap.AcquireCacheReadLock()
		defer releaseCache()
	}

	storeDir, corepackDir := resolvePnpmCacheDirs(cfgSnap)
	if storeDir != "" {
		if err := os.MkdirAll(storeDir, 0o750); err != nil {
			return errorResultWithCode(toolspec.ErrCodeInternal, "prepare pnpm store %q: %v", storeDir, err)
		}
	}
	if corepackDir != "" {
		if err := os.MkdirAll(corepackDir, 0o750); err != nil {
			return errorResultWithCode(toolspec.ErrCodeInternal, "prepare corepack cache %q: %v", corepackDir, err)
		}
	}

	cmdArgv := append([]string(nil), argv...)
	if storeDir != "" {
		cmdArgv = append(cmdArgv, "--store-dir", storeDir)
	}

	_, timeoutSec := e.resolveWaitAndTimeout(args, int(defaultCmdTimeout.Seconds()), hardCmdMaxSeconds)
	dlCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	env := buildControlledPnpmEnv(storeDir, corepackDir, registry, scoped)
	stdout := &gitx.CappedBuffer{Limit: maxGitManageOutputSize}
	stderr := &gitx.CappedBuffer{Limit: maxGitManageOutputSize}

	start := time.Now()
	var runErr error
	var failedDir string
	for _, relDir := range syncDirs {
		targetDir := wsRoot
		if relDir != "." {
			targetDir = filepath.Join(wsRoot, relDir)
		}
		cmd := exec.CommandContext(dlCtx, cmdArgv[0], cmdArgv[1:]...)
		cmd.Dir = targetDir
		cmd.Env = env
		workspace.ConfigureCommandCancellation(cmd, 2*time.Second)
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		if err := cmd.Run(); err != nil {
			runErr = err
			failedDir = relDir
			break
		}
	}

	var execModesFixed int
	if runErr == nil && storeDir != "" {
		if fixed, nErr := normalizePnpmStoreExecModes(storeDir); nErr == nil {
			execModesFixed = fixed
			normalizedPnpmStoreDirs.Store(filepath.Clean(storeDir), struct{}{})
		}
	}

	payload := map[string]any{
		"workspace_id":     ws.ID,
		"ecosystem":        "pnpm",
		"action":           "sync_locked",
		"offline":          false,
		"execution_mode":   "controlled_host_pnpm_store",
		"registry":         registry,
		"store_dir":        storeDir,
		"corepack_home":    corepackDir,
		"synced_dirs":      syncDirs,
		"exec_modes_fixed": execModesFixed,
		"argv":             cmdArgv,
		"duration_ms":      time.Since(start).Milliseconds(),
		"stdout":           strings.TrimSpace(stdout.String()),
		"stderr":           strings.TrimSpace(stderr.String()),
	}
	if wdID != "" {
		payload["workdir_id"] = wdID
	}
	if runErr != nil {
		if errors.Is(dlCtx.Err(), context.DeadlineExceeded) {
			return errorResultWithCode(toolspec.ErrCodeCmdTimeout, "controlled pnpm fetch timed out after %ds", timeoutSec)
		}
		if failedDir != "" {
			payload["failed_dir"] = failedDir
		}
		payload["error"] = runErr.Error()
		out := jsonResultWithTelemetry(payload, toolspec.CallTelemetry{
			ErrorCode: toolspec.ErrCodeInternal,
			Outcome:   toolspec.OutcomeForErrorCode(toolspec.ErrCodeInternal),
			Action:    "manage_deps",
			Engine:    "pnpm_sync",
		})
		out.IsError = true
		return out
	}
	payload["ok"] = true
	return jsonResultWithTelemetry(payload, toolspec.CallTelemetry{
		Action: "manage_deps",
		Engine: "pnpm_sync",
	})
}
