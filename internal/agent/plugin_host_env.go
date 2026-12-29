package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/dervgen/graft-common/configspec"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/redact"
)

var allowedPluginEnvKeys = []string{
	"PATH", "PATHEXT", "HOME", "USERPROFILE", "TMP", "TEMP", "TMPDIR",
	"SYSTEMROOT", "WINDIR", "COMSPEC", "LOCALAPPDATA", "APPDATA",
	"XDG_CACHE_HOME", "XDG_RUNTIME_DIR", "DISPLAY", "WAYLAND_DISPLAY",
}

var resolvePluginFallbackHomeDir = defaultPluginFallbackHomeDir

func defaultPluginFallbackHomeDir() string {
	if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
		return strings.TrimSpace(h)
	}
	if u, err := user.Current(); err == nil && strings.TrimSpace(u.HomeDir) != "" {
		return strings.TrimSpace(u.HomeDir)
	}
	return ""
}

// ScrubbedPluginEnv constructs a minimal child environment block that strips
// cloud credentials, Git tokens, LLM API keys, and graft-agent device tokens.
// When HOME (or USERPROFILE on Windows) is absent from base—such as under a
// minimal systemd unit—it falls back to the OS account home directory so
// child stdio plugins resolving user config paths do not fail with "$HOME is not defined".
func ScrubbedPluginEnv(base []string, pluginID string, cfg map[string]any) []string {
	out := make([]string, 0, len(allowedPluginEnvKeys)+4)
	hasHome := false
	hasUserProfile := false
	for _, kv := range base {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(strings.TrimSpace(k))
		if slices.Contains(allowedPluginEnvKeys, upper) {
			if upper == "HOME" {
				if strings.TrimSpace(v) == "" {
					continue
				}
				hasHome = true
			}
			if upper == "USERPROFILE" {
				if strings.TrimSpace(v) == "" {
					continue
				}
				hasUserProfile = true
			}
			out = append(out, kv)
		}
	}
	if runtime.GOOS == "windows" {
		if !hasUserProfile {
			if home := strings.TrimSpace(resolvePluginFallbackHomeDir()); home != "" && !strings.ContainsRune(home, '\x00') {
				out = append(out, "USERPROFILE="+home)
			}
		}
	} else if !hasHome {
		if home := strings.TrimSpace(resolvePluginFallbackHomeDir()); home != "" && !strings.ContainsRune(home, '\x00') {
			out = append(out, "HOME="+home)
		}
	}
	out = append(out, "GRAFT_PLUGIN_ID="+pluginID)
	if len(cfg) > 0 {
		if raw, err := json.Marshal(cfg); err == nil {
			out = append(out, "GRAFT_PLUGIN_CONFIG="+string(raw))
		}
	}
	return out
}

// isProtectedPluginHostSecretEnvKey delegates to configspec.IsProtectedEnvKey while
// permitting the documented opt-in GRAFT_SECRET_* namespace (e.g. GRAFT_SECRET_PG_DSN).
func isProtectedPluginHostSecretEnvKey(hostKey string) bool {
	k := strings.ToUpper(strings.TrimSpace(hostKey))
	if strings.HasPrefix(k, "GRAFT_SECRET_") && len(k) > len("GRAFT_SECRET_") {
		return false
	}
	return configspec.IsProtectedEnvKey(k)
}

func validatePluginEnvOverride(key, val string) error {
	k := strings.TrimSpace(key)
	if !validEnvKeyRe.MatchString(k) {
		return fmt.Errorf("invalid env var name %q", key)
	}
	if configspec.IsProtectedEnvKey(k) {
		return fmt.Errorf("env var %q is protected and cannot be overridden", key)
	}
	if strings.ContainsRune(val, '\x00') {
		return fmt.Errorf("env var %q value contains NUL byte", key)
	}
	return nil
}

// BuildPluginEnv constructs the child environment block from ScrubbedPluginEnv plus validated
// non-secret cfg.Env overrides and opt-in host-referenced cfg.SecretEnv values.
// Secret values >= 8 bytes are automatically registered with redactor.
func BuildPluginEnv(base []string, pluginID string, cfg PluginConfig, redactor *redact.Redactor) ([]string, error) {
	out := ScrubbedPluginEnv(base, pluginID, cfg.Config)
	keys := make([]string, 0, len(cfg.Env))
	for k := range cfg.Env {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		v := cfg.Env[k]
		if err := validatePluginEnvOverride(k, v); err != nil {
			return nil, err
		}
		out = append(out, strings.TrimSpace(k)+"="+v)
	}
	secretKeys := make([]string, 0, len(cfg.SecretEnv))
	for k := range cfg.SecretEnv {
		secretKeys = append(secretKeys, k)
	}
	slices.Sort(secretKeys)
	for _, childKey := range secretKeys {
		hostKey := strings.TrimSpace(cfg.SecretEnv[childKey])
		if err := validatePluginEnvOverride(childKey, ""); err != nil {
			return nil, err
		}
		if !validEnvKeyRe.MatchString(hostKey) {
			return nil, fmt.Errorf("invalid secret_env host variable %q", hostKey)
		}
		if isProtectedPluginHostSecretEnvKey(hostKey) {
			return nil, fmt.Errorf("secret_env host variable %q is protected and cannot be exported to plugins", hostKey)
		}
		val, ok := os.LookupEnv(hostKey)
		if !ok || strings.TrimSpace(val) == "" {
			return nil, fmt.Errorf("required host env var %q for plugin %q secret_env[%q] is not set", hostKey, pluginID, childKey)
		}
		if strings.ContainsRune(val, '\x00') {
			return nil, fmt.Errorf("host env var %q contains NUL byte", hostKey)
		}
		if redactor != nil && len(val) >= 8 {
			redactor.RegisterSecret(val)
		}
		out = append(out, strings.TrimSpace(childKey)+"="+val)
	}
	return out, nil
}

// NormalizeRemoteToolName maps any MCP tool name into ^[a-z0-9][a-z0-9_-]{0,47}$ while preserving
// uniqueness across collisions (truncating + appending a 6-hex-char SHA-256 suffix when needed).
func NormalizeRemoteToolName(remote string, used map[string]bool) string {
	trimmed := strings.TrimSpace(remote)
	if validPluginRemoteToolRe.MatchString(trimmed) && !used[trimmed] {
		used[trimmed] = true
		return trimmed
	}
	var b strings.Builder
	prevUnderscore := false
	for _, r := range strings.ToLower(trimmed) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
			prevUnderscore = false
		} else if !prevUnderscore && b.Len() > 0 {
			b.WriteByte('_')
			prevUnderscore = true
		}
	}
	norm := strings.Trim(b.String(), "_-")
	if norm == "" {
		norm = "tool"
	}
	if len(norm) <= 48 && validPluginRemoteToolRe.MatchString(norm) && !used[norm] {
		used[norm] = true
		return norm
	}
	sum := sha256.Sum256([]byte(trimmed))
	suffix := "_" + hex.EncodeToString(sum[:3])
	base := norm
	if len(base) > 48-len(suffix) {
		base = strings.TrimRight(base[:48-len(suffix)], "_-")
	}
	if base == "" {
		base = "tool"
	}
	cand := base + suffix
	for i := 1; used[cand]; i++ {
		altSuffix := fmt.Sprintf("_%s%d", hex.EncodeToString(sum[:2]), i)
		prefix := norm
		if len(prefix) > 48-len(altSuffix) {
			prefix = strings.TrimRight(prefix[:48-len(altSuffix)], "_-")
		}
		if prefix == "" {
			prefix = "tool"
		}
		cand = prefix + altSuffix
	}
	used[cand] = true
	return cand
}

func matchesAnyWildcard(patterns []string, values ...string) bool {
	for _, p := range patterns {
		pat := strings.ToLower(strings.TrimSpace(p))
		if pat == "" {
			continue
		}
		for _, v := range values {
			if wildcardMatch(pat, strings.ToLower(strings.TrimSpace(v))) {
				return true
			}
		}
	}
	return false
}

func shouldExposePluginTool(remoteName, normName string, include, exclude []string) bool {
	if len(exclude) > 0 && matchesAnyWildcard(exclude, remoteName, normName) {
		return false
	}
	if len(include) > 0 && !matchesAnyWildcard(include, remoteName, normName) {
		return false
	}
	return true
}

func applyToolTierOverrides(remoteName, normName, baseTier string, overrides map[string]string) string {
	tier := protocol.NormalizePluginRiskTier(baseTier)
	if len(overrides) == 0 {
		return tier
	}
	patterns := make([]string, 0, len(overrides))
	for k := range overrides {
		patterns = append(patterns, k)
	}
	slices.Sort(patterns)
	for _, pat := range patterns {
		if matchesAnyWildcard([]string{pat}, remoteName, normName) {
			ov := protocol.NormalizePluginRiskTier(overrides[pat])
			// Monotonic clamping: overrides may raise risk tier, never lower it.
			if riskTierRank(ov) > riskTierRank(tier) {
				tier = ov
			}
		}
	}
	return tier
}

// resolvePluginExecutable resolves cmdName on PATH, preferring the currently running
// graft-agent executable when a bundled preset invokes "graft-agent" or "graft-agent.exe".
func resolvePluginExecutable(cmdName string) (string, error) {
	lower := strings.ToLower(strings.TrimSpace(cmdName))
	if lower == "graft-agent" || lower == "graft-agent.exe" {
		if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
			base := strings.ToLower(filepath.Base(exe))
			if strings.HasPrefix(base, "graft-agent") && !IsUnsafeWindowsShim(exe) {
				return exe, nil
			}
		}
	}
	return exec.LookPath(cmdName)
}
