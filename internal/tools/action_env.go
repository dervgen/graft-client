package tools

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-common/configspec"
	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/atomicfile"
)

const (
	maxActionScriptBytes    = 1 * 1024 * 1024
	maxActionOutputBytes    = 4 * 1024 * 1024
	defaultActionTimeoutSec = 300
	hardActionMaxTimeoutSec = 1800
)

type actionExecSpec struct {
	SecretEnv      map[string]string
	WorkdirRepos   map[string]string
	ActionID       string
	Source         string
	WorkspaceID    string
	WorkDir        string
	WorkdirRoot    string
	DataDir        string
	RunCacheDir    string
	ScriptSHA256   string
	Network        string
	EffectiveTier  string
	Argv           []string
	AllowedEnvKeys []string
	TimeoutSeconds int
	DryRun         bool
	Async          bool
}

func recordActionAuditEvent(actions ActionProvider, red *redact.Redactor, spec actionExecSpec, exitCode int, dur time.Duration, status, outputText string) {
	if actions == nil {
		return
	}
	actions.RecordActionAudit(ActionAuditEvent{
		ActionID:      spec.ActionID,
		WorkspaceID:   spec.WorkspaceID,
		EffectiveTier: spec.EffectiveTier,
		DryRun:        spec.DryRun,
		SHA256:        spec.ScriptSHA256,
		ExitCode:      exitCode,
		DurationMS:    dur.Milliseconds(),
		Status:        status,
		OutputPreview: red.RedactString(truncateTailForAudit(outputText, 1024)),
		ArgvPreview:   red.RedactString(strings.Join(spec.Argv, " ")),
	})
}

var (
	validActionEnvKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

	actionAllowedBaseEnvKeys = []string{
		"PATH", "PATHEXT", "HOME", "USERPROFILE", "TMP", "TEMP", "TMPDIR",
		"SYSTEMROOT", "WINDIR", "COMSPEC", "LOCALAPPDATA", "APPDATA",
		"XDG_CACHE_HOME", "XDG_RUNTIME_DIR",
	}

	actionSensitiveHomeSubdirs = []string{
		".ssh",
		filepath.Join(".config", "gcloud"),
		".graft-agent",
	}

	// actionLookPath allows unit tests to simulate missing or present bwrap deterministically.
	actionLookPath = exec.LookPath
)

type actionTailBuffer struct {
	buf       []byte
	max       int
	head      int
	size      int
	total     int64
	mu        sync.Mutex
	truncated bool
}

func newActionTailBuffer(maxBytes int) *actionTailBuffer {
	if maxBytes <= 0 {
		maxBytes = maxActionOutputBytes
	}
	return &actionTailBuffer{max: maxBytes}
}

func (b *actionTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	b.total += int64(n)
	if n == 0 {
		return 0, nil
	}
	if n >= b.max {
		if cap(b.buf) < b.max {
			b.buf = make([]byte, b.max)
		} else {
			b.buf = b.buf[:b.max]
		}
		copy(b.buf, p[n-b.max:])
		b.head = 0
		b.size = b.max
		if b.total > int64(b.max) {
			b.truncated = true
		}
		return n, nil
	}
	if b.size+n <= b.max && b.head == 0 {
		b.buf = append(b.buf, p...)
		b.size = len(b.buf)
		return n, nil
	}
	// Transition to fixed-size circular ring buffer without O(N^2) shifts.
	if len(b.buf) < b.max {
		ring := make([]byte, b.max)
		copy(ring, b.buf)
		b.buf = ring
	}
	b.truncated = true
	writePos := (b.head + b.size) % b.max
	first := min(n, b.max-writePos)
	copy(b.buf[writePos:writePos+first], p[:first])
	if first < n {
		copy(b.buf[0:n-first], p[first:])
	}
	overflow := b.size + n - b.max
	if overflow > 0 {
		b.head = (b.head + overflow) % b.max
		b.size = b.max
	} else {
		b.size += n
	}
	return n, nil
}

func (b *actionTailBuffer) Snapshot() (text string, total int64, truncated bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.size == 0 {
		return "", b.total, b.truncated
	}
	if b.head == 0 && b.size <= len(b.buf) {
		return string(b.buf[:b.size]), b.total, b.truncated
	}
	out := make([]byte, b.size)
	first := min(b.size, b.max-b.head)
	copy(out[:first], b.buf[b.head:b.head+first])
	if first < b.size {
		copy(out[first:], b.buf[:b.size-first])
	}
	return string(out), b.total, b.truncated
}

type dualActionWriter struct {
	tail *actionTailBuffer
	task *taskOutputBuffer
	red  *redact.Redactor
}

func (w *dualActionWriter) Write(p []byte) (int, error) {
	if w.tail != nil {
		_, _ = w.tail.Write(p)
	}
	if w.task != nil {
		data := p
		if w.red != nil {
			data = []byte(w.red.RedactString(string(p)))
		}
		_, _ = w.task.Write(data)
	}
	return len(p), nil
}

func truncateTailForAudit(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[len(s)-maxBytes:]
}

func stageVerifiedScriptInRunCache(dataDir, shaHex string, data []byte) (scriptPath, cacheDir string, err error) {
	base := strings.TrimSpace(dataDir)
	if base == "" {
		return "", "", errors.New("data_dir is required for action run-cache")
	}
	if baseInfo, lErr := os.Lstat(base); lErr == nil {
		if baseInfo.Mode()&os.ModeSymlink != 0 || !baseInfo.IsDir() {
			return "", "", fmt.Errorf("data_dir %q must be a real non-symlink directory", base)
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return "", "", lErr
	}

	cacheDir = filepath.Join(base, "run-cache")
	if info, lErr := os.Lstat(cacheDir); lErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", "", fmt.Errorf("run-cache %q must be a real non-symlink directory", cacheDir)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			return "", "", fmt.Errorf("run-cache %q permissions %04o too permissive (require 0700)", cacheDir, info.Mode().Perm())
		}
	} else if errors.Is(lErr, os.ErrNotExist) {
		if mkErr := os.MkdirAll(cacheDir, 0o700); mkErr != nil {
			return "", "", mkErr
		}
		info, reErr := os.Lstat(cacheDir)
		if reErr != nil {
			return "", "", reErr
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", "", fmt.Errorf("run-cache %q must be a real non-symlink directory", cacheDir)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			return "", "", fmt.Errorf("run-cache %q permissions %04o too permissive (require 0700)", cacheDir, info.Mode().Perm())
		}
	} else {
		return "", "", lErr
	}

	target := filepath.Join(cacheDir, shaHex)
	if tInfo, tErr := os.Lstat(target); tErr == nil {
		if tInfo.Mode()&os.ModeSymlink != 0 || !tInfo.Mode().IsRegular() {
			return "", "", fmt.Errorf("run-cache entry %q rejected (symlink or non-regular file)", shaHex)
		}
		if existing, rErr := atomicfile.ReadFileNoFollow(target, maxActionScriptBytes); rErr == nil {
			sum := sha256.Sum256(existing)
			if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(shaHex)) == 1 {
				if runtime.GOOS == "windows" || tInfo.Mode().Perm() == 0o500 {
					return target, cacheDir, nil
				}
			}
		}
	} else if !errors.Is(tErr, os.ErrNotExist) {
		return "", "", tErr
	}

	tmp, err := os.CreateTemp(cacheDir, ".stage-*")
	if err != nil {
		return "", "", err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return "", "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", "", err
	}
	if err := tmp.Close(); err != nil {
		return "", "", err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tmpPath, 0o500); err != nil { //nolint:gosec // G302: immutable 0500 read+exec owner-only script cache
			return "", "", err
		}
	}
	if err := os.Rename(tmpPath, target); err != nil {
		// On Windows, replacing an existing read-only target may require removing the verified regular file first.
		if tInfo, lErr := os.Lstat(target); lErr == nil && tInfo.Mode()&os.ModeSymlink == 0 && tInfo.Mode().IsRegular() {
			_ = os.Remove(target)
			if rErr := os.Rename(tmpPath, target); rErr == nil {
				cleanup = false
				return target, cacheDir, nil
			}
		}
		return "", "", err
	}
	cleanup = false
	return target, cacheDir, nil
}

func isReservedActionEnvKey(key string) bool {
	switch strings.ToUpper(strings.TrimSpace(key)) {
	case "GRAFT_ACTION_DRY_RUN", "GRAFT_WORKDIR_ROOT", "GRAFT_WORKDIR_REPOS_JSON":
		return true
	default:
		return false
	}
}

func validateActionWorkdirHostPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("workdir path must not be empty")
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", fmt.Errorf("workdir path %q contains NUL byte", raw)
	}
	rawSegs := strings.FieldsFunc(trimmed, func(r rune) bool { return r == '/' || r == '\\' })
	for i, seg := range rawSegs {
		if seg == ".." {
			return "", fmt.Errorf("workdir path %q contains forbidden traversal segment", raw)
		}
		switch strings.ToLower(seg) {
		case ".git", ".ssh", ".env":
			return "", fmt.Errorf("workdir path %q targets forbidden sensitive segment %q", raw, seg)
		case ".graft-agent":
			rest := rawSegs[i+1:]
			allowed := (len(rest) >= 4 && strings.EqualFold(rest[0], "data") && strings.EqualFold(rest[1], "sandbox") &&
				(strings.EqualFold(rest[2], "workdirs") || strings.EqualFold(rest[2], "heads"))) ||
				(len(rest) >= 3 && strings.EqualFold(rest[0], "sandbox") &&
					(strings.EqualFold(rest[1], "workdirs") || strings.EqualFold(rest[1], "heads")))
			if !allowed {
				return "", fmt.Errorf("workdir path %q targets forbidden agent state directory", raw)
			}
		}
	}
	cleaned := filepath.Clean(trimmed)
	if !filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("workdir path %q must be absolute", raw)
	}
	return cleaned, nil
}

func injectWorkdirActionEnv(envMap map[string]string, workdirRoot string, workdirRepos map[string]string) error {
	if strings.TrimSpace(workdirRoot) != "" {
		cleanRoot, err := validateActionWorkdirHostPath(workdirRoot)
		if err != nil {
			return fmt.Errorf("invalid GRAFT_WORKDIR_ROOT: %w", err)
		}
		envMap["GRAFT_WORKDIR_ROOT"] = cleanRoot
	}
	if len(workdirRepos) > 0 {
		cleanRepos := make(map[string]string, len(workdirRepos))
		aliases := make([]string, 0, len(workdirRepos))
		for alias := range workdirRepos {
			aliases = append(aliases, alias)
		}
		sort.Strings(aliases)
		for _, alias := range aliases {
			if err := workspace.ValidateMountAlias(alias); err != nil {
				return fmt.Errorf("invalid workdir repo alias %q: %w", alias, err)
			}
			cleanPath, err := validateActionWorkdirHostPath(workdirRepos[alias])
			if err != nil {
				return fmt.Errorf("invalid workdir repo path for %q: %w", alias, err)
			}
			cleanRepos[alias] = cleanPath
		}
		rawJSON, err := json.Marshal(cleanRepos)
		if err != nil {
			return fmt.Errorf("marshal GRAFT_WORKDIR_REPOS_JSON: %w", err)
		}
		envMap["GRAFT_WORKDIR_REPOS_JSON"] = string(rawJSON)
	}
	return nil
}

func buildScrubbedActionEnv(
	base []string,
	allowedKeys []string,
	secretEnv map[string]string,
	dryRun bool,
	red *redact.Redactor,
	workdirRoot string,
	workdirRepos map[string]string,
) ([]string, error) {
	envMap := make(map[string]string, len(actionAllowedBaseEnvKeys)+len(allowedKeys)+len(secretEnv)+4)
	for _, kv := range base {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(strings.TrimSpace(k))
		if slices.Contains(actionAllowedBaseEnvKeys, upper) {
			envMap[k] = v
		}
	}

	// Whitelisted non-secret host env keys.
	for _, k := range allowedKeys {
		key := strings.TrimSpace(k)
		if !validActionEnvKeyRe.MatchString(key) || configspec.IsProtectedEnvKey(key) || isReservedActionEnvKey(key) {
			return nil, fmt.Errorf("allowed_env_keys contains invalid or protected variable %q", k)
		}
		if val, ok := os.LookupEnv(key); ok {
			if strings.ContainsRune(val, '\x00') {
				return nil, fmt.Errorf("host env var %q contains NUL byte", key)
			}
			envMap[key] = val
		}
	}

	// Host-referenced secret_env pinned into Redactor before process start (RFC-0030 §1.4 #6).
	secretKeys := make([]string, 0, len(secretEnv))
	for k := range secretEnv {
		secretKeys = append(secretKeys, k)
	}
	sort.Strings(secretKeys)
	for _, childKey := range secretKeys {
		hostKey := strings.TrimSpace(secretEnv[childKey])
		ck := strings.TrimSpace(childKey)
		if !validActionEnvKeyRe.MatchString(ck) || configspec.IsProtectedEnvKey(ck) || isReservedActionEnvKey(ck) {
			return nil, fmt.Errorf("secret_env child key %q is invalid or protected", childKey)
		}
		if !validActionEnvKeyRe.MatchString(hostKey) || isProtectedActionSecretHostKey(hostKey) {
			return nil, fmt.Errorf("secret_env host var %q is invalid or protected", hostKey)
		}
		val, ok := os.LookupEnv(hostKey)
		if !ok || strings.TrimSpace(val) == "" {
			return nil, fmt.Errorf("required host env var %q for secret_env[%q] is not set", hostKey, childKey)
		}
		if strings.ContainsRune(val, '\x00') {
			return nil, fmt.Errorf("host env var %q contains NUL byte", hostKey)
		}
		if red != nil && len(val) >= 6 {
			red.PinSecret(val)
		}
		envMap[ck] = val
	}

	if err := injectWorkdirActionEnv(envMap, workdirRoot, workdirRepos); err != nil {
		return nil, err
	}

	if dryRun {
		envMap["GRAFT_ACTION_DRY_RUN"] = "1"
	}

	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+envMap[k])
	}
	return out, nil
}

func isProtectedActionSecretHostKey(hostKey string) bool {
	upper := strings.ToUpper(strings.TrimSpace(hostKey))
	if strings.HasPrefix(upper, "GRAFT_SECRET_") && len(upper) > len("GRAFT_SECRET_") {
		return false
	}
	return configspec.IsProtectedEnvKey(upper)
}

func collectActionBwrapMaskedDirs(env []string) []string {
	seen := make(map[string]bool)
	var homes []string
	if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
		homes = append(homes, filepath.Clean(h))
	}
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == "HOME" && strings.TrimSpace(v) != "" {
			ch := filepath.Clean(v)
			if !slices.Contains(homes, ch) {
				homes = append(homes, ch)
			}
		}
	}
	var dirs []string
	for _, home := range homes {
		for _, sub := range actionSensitiveHomeSubdirs {
			cand := filepath.Join(home, sub)
			if seen[cand] {
				continue
			}
			if info, err := os.Stat(cand); err == nil && info.IsDir() {
				seen[cand] = true
				dirs = append(dirs, cand)
			}
		}
	}
	return dirs
}

func actionBwrapDirContains(parent, child string) bool {
	p := strings.TrimSpace(parent)
	c := strings.TrimSpace(child)
	if p == "" || c == "" {
		return false
	}
	if absP, err := filepath.Abs(p); err == nil {
		p = absP
	}
	if absC, err := filepath.Abs(c); err == nil {
		c = absC
	}
	p = filepath.Clean(p)
	c = filepath.Clean(c)
	if p == c {
		return true
	}
	rel, err := filepath.Rel(p, c)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func buildActionExecCommand(ctx context.Context, spec actionExecSpec, env []string, allowUnsandboxed bool) (cmd *exec.Cmd, engine string, err error) {
	if runtime.GOOS == "linux" && spec.Network == "offline" {
		bwrapPath, lookErr := actionLookPath("bwrap")
		if lookErr != nil {
			if !allowUnsandboxed {
				return nil, "", fmt.Errorf("offline action %q requires bubblewrap (bwrap) on Linux; install bwrap or enable allow_unsandboxed_exec", spec.ActionID)
			}
		} else {
			bArgs := []string{
				"--unshare-net",
				"--die-with-parent",
				"--ro-bind", "/", "/",
				"--dev", "/dev",
				"--proc", "/proc",
				"--tmpfs", "/tmp",
			}
			// Mask sensitive credential/config directories and any non-default DataDir
			// before binding WorkDir and RunCacheDir so secrets stay hidden while
			// WorkDir and RunCacheDir remain accessible inside offline bwrap.
			maskedDirs := collectActionBwrapMaskedDirs(env)
			if dataDir := strings.TrimSpace(spec.DataDir); dataDir != "" {
				cleanData := filepath.Clean(dataDir)
				if !actionBwrapDirContains(cleanData, spec.WorkDir) && !slices.Contains(maskedDirs, cleanData) {
					if info, statErr := os.Stat(cleanData); statErr == nil && info.IsDir() {
						maskedDirs = append(maskedDirs, cleanData)
					}
				}
			}
			for _, maskDir := range maskedDirs {
				bArgs = append(bArgs, "--tmpfs", maskDir)
			}
			if spec.WorkDir != "" {
				bArgs = append(bArgs, "--bind", spec.WorkDir, spec.WorkDir, "--chdir", spec.WorkDir)
			}
			if spec.RunCacheDir != "" {
				bArgs = append(bArgs, "--ro-bind", spec.RunCacheDir, spec.RunCacheDir)
			}
			bArgs = append(bArgs, "--clearenv")
			for _, kv := range env {
				if k, v, ok := strings.Cut(kv, "="); ok {
					bArgs = append(bArgs, "--setenv", k, v)
				}
			}
			bArgs = append(bArgs, "--")
			bArgs = append(bArgs, spec.Argv...)
			cmd = exec.CommandContext(ctx, bwrapPath, bArgs...)
			if spec.WorkDir != "" {
				cmd.Dir = spec.WorkDir
			}
			return cmd, "action_bwrap_offline", nil
		}
	}
	cmd = exec.CommandContext(ctx, spec.Argv[0], spec.Argv[1:]...)
	if spec.WorkDir != "" {
		cmd.Dir = spec.WorkDir
	}
	cmd.Env = env
	if spec.Network == "host" {
		return cmd, "action_host", nil
	}
	return cmd, "action_offline", nil
}
