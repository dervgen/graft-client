package tools

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
	"github.com/dervgen/solum/core/netguard"
)

const (
	defaultControlledGoProxy = "https://proxy.golang.org"
	defaultControlledGoSumDB = "sum.golang.org"
)

// validateControlledGoProxy validates a GOPROXY list for host-side Go module warming (#177).
// Each comma-separated entry must be "off" or a safe public HTTPS URL vetted by
// httpx.ValidateSafeHTTPSURL (blocking file://, loopback, private, metadata IPs, and userinfo).
// "direct" is rejected unless allowDirect is true.
func validateControlledGoProxy(raw string, allowDirect bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultControlledGoProxy, nil
	}
	if strings.ContainsAny(trimmed, "\x00\r\n ") {
		return "", errors.New("GOPROXY contains disallowed whitespace or control characters")
	}
	parts := strings.Split(trimmed, ",")
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		entry := strings.TrimSpace(p)
		if entry == "" {
			continue
		}
		// Strip optional fallback delimiter '|'? Reject ambiguous pipe syntax in controlled mode.
		if strings.Contains(entry, "|") {
			return "", fmt.Errorf("GOPROXY entry %q contains unsupported '|' delimiter", entry)
		}
		switch strings.ToLower(entry) {
		case "off":
			cleaned = append(cleaned, "off")
		case "direct":
			if !allowDirect {
				return "", errors.New("GOPROXY 'direct' is disallowed in controlled Go module sync (use HTTPS proxy or set GRAFT_GOPROXY_ALLOW_DIRECT=1)")
			}
			cleaned = append(cleaned, "direct")
		default:
			if !strings.HasPrefix(strings.ToLower(entry), "https://") {
				return "", fmt.Errorf("unsafe GOPROXY entry %q: must use https://", entry)
			}
			if u, pErr := url.Parse(entry); pErr != nil || u.User != nil {
				return "", fmt.Errorf("unsafe GOPROXY entry %q: userinfo is disallowed", entry)
			}
			if err := netguard.ValidateURL(entry, netguard.Policy{}); err != nil {
				return "", fmt.Errorf("unsafe GOPROXY entry %q: %w", entry, err)
			}
			cleaned = append(cleaned, entry)
		}
	}
	if len(cleaned) == 0 {
		return defaultControlledGoProxy, nil
	}
	return strings.Join(cleaned, ","), nil
}

func resolveHostFallbackHomeDir() string {
	if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
		return strings.TrimSpace(h)
	}
	if u, err := user.Current(); err == nil && strings.TrimSpace(u.HomeDir) != "" {
		return strings.TrimSpace(u.HomeDir)
	}
	return strings.TrimSpace(os.TempDir())
}

func buildControlledGoModEnv(gomodCacheDir, goProxy, goSumDB string) []string {
	env := make([]string, 0, 20)
	hasHome := false
	hasUserProfile := false
	hasGoCache := false
	for _, k := range []string{"PATH", "HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP", "GOCACHE", "LANG", "LC_ALL", "SYSTEMROOT"} {
		if v := lookupEnvTrim(k); v != "" {
			if k == "HOME" {
				hasHome = true
			}
			if k == "USERPROFILE" {
				hasUserProfile = true
			}
			if k == "GOCACHE" {
				hasGoCache = true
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
	if trimmed := strings.TrimSpace(gomodCacheDir); trimmed != "" {
		cleanMod := filepath.Clean(trimmed)
		env = append(env,
			"GOMODCACHE="+cleanMod,
			"GOPATH="+filepath.Join(filepath.Dir(cleanMod), "gopath"),
		)
		if !hasGoCache {
			env = append(env, "GOCACHE="+filepath.Join(filepath.Dir(cleanMod), "gocache"))
		}
	} else if fallbackHome != "" {
		env = append(env, "GOPATH="+filepath.Join(fallbackHome, "go"))
	}
	if strings.TrimSpace(goSumDB) == "" || strings.ContainsAny(goSumDB, "\x00\r\n ") {
		goSumDB = defaultControlledGoSumDB
	}
	env = append(env,
		"GOPROXY="+goProxy,
		"GOSUMDB="+goSumDB,
		"CGO_ENABLED=0",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	)
	return env
}

// execControlledGoModDownload handles manage_deps(ecosystem="go", action="sync_locked", offline=false)
// on the host with an allowlisted HTTPS GOPROXY and stripped credentials (issue #177).
// Regular build/test/check tools stay 100% offline inside linux_bwrap, reading the warmed
// GOMODCACHE read-only.
func (e *Executor) execControlledGoModDownload(
	ctx context.Context,
	ws workspace.Workspace,
	args map[string]any,
	ceiling workspace.PermissionMode,
	argv []string,
) CallResult {
	cfgSnap := e.cfgSnapshot()
	if ceiling < workspace.ModeExec || cfgSnap.MaxMode < workspace.ModeExec || ws.Mode < workspace.ModeExec {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "manage_deps(ecosystem=go, offline=false) requires exec mode")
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

	rawProxy := lookupEnvTrim("GRAFT_GOPROXY")
	if rawProxy == "" {
		rawProxy = lookupEnvTrim("GOPROXY")
	}
	allowDirect := strings.EqualFold(lookupEnvTrim("GRAFT_GOPROXY_ALLOW_DIRECT"), "1") || strings.EqualFold(lookupEnvTrim("GRAFT_GOPROXY_ALLOW_DIRECT"), "true")
	goProxy, pErr := validateControlledGoProxy(rawProxy, allowDirect)
	if pErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", pErr.Error())
	}
	goSumDB := lookupEnvTrim("GOSUMDB")
	if goSumDB == "" {
		goSumDB = defaultControlledGoSumDB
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
	if err := requireWorkspaceFile(wsRoot, "go.mod"); err != nil {
		return errorResultWithCode(toolspec.ErrCodePreflightFailed, "manage_deps(go, sync_locked) preflight failed: %s", err.Error())
	}

	if cfgSnap.AcquireCacheReadLock != nil {
		releaseCache := cfgSnap.AcquireCacheReadLock()
		defer releaseCache()
	}
	if g := strings.TrimSpace(cfgSnap.GomodCacheDir); g != "" {
		if err := os.MkdirAll(g, 0o750); err != nil {
			return errorResultWithCode(toolspec.ErrCodeInternal, "prepare GOMODCACHE %q: %v", g, err)
		}
	}

	_, timeoutSec := e.resolveWaitAndTimeout(args, int(defaultCmdTimeout.Seconds()), hardCmdMaxSeconds)
	dlCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	start := time.Now()
	cmd := exec.CommandContext(dlCtx, argv[0], argv[1:]...)
	cmd.Dir = wsRoot
	cmd.Env = buildControlledGoModEnv(cfgSnap.GomodCacheDir, goProxy, goSumDB)
	workspace.ConfigureCommandCancellation(cmd, 2*time.Second)
	stdout := &gitx.CappedBuffer{Limit: maxGitManageOutputSize}
	stderr := &gitx.CappedBuffer{Limit: maxGitManageOutputSize}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	runErr := cmd.Run()

	payload := map[string]any{
		"workspace_id":   ws.ID,
		"ecosystem":      "go",
		"action":         "sync_locked",
		"offline":        false,
		"execution_mode": "controlled_host_goproxy",
		"goproxy":        goProxy,
		"gosumdb":        goSumDB,
		"gomodcache":     cfgSnap.GomodCacheDir,
		"argv":           argv,
		"duration_ms":    time.Since(start).Milliseconds(),
		"stdout":         strings.TrimSpace(stdout.String()),
		"stderr":         strings.TrimSpace(stderr.String()),
	}
	if wdID != "" {
		payload["workdir_id"] = wdID
	}
	if runErr != nil {
		if errors.Is(dlCtx.Err(), context.DeadlineExceeded) {
			return errorResultWithCode(toolspec.ErrCodeCmdTimeout, "controlled go mod download timed out after %ds", timeoutSec)
		}
		payload["error"] = runErr.Error()
		out := jsonResultWithTelemetry(payload, toolspec.CallTelemetry{
			ErrorCode: toolspec.ErrCodeInternal,
			Outcome:   toolspec.OutcomeForErrorCode(toolspec.ErrCodeInternal),
			Action:    "manage_deps",
			Engine:    "go_mod_sync",
		})
		out.IsError = true
		return out
	}
	payload["ok"] = true
	return jsonResultWithTelemetry(payload, toolspec.CallTelemetry{
		Action: "manage_deps",
		Engine: "go_mod_sync",
	})
}
