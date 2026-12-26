package tools

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-common/configspec"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/redact"
)

const (
	maxActionScriptBytes    = 1 * 1024 * 1024
	maxActionOutputBytes    = 4 * 1024 * 1024
	defaultActionTimeoutSec = 300
	hardActionMaxTimeoutSec = 1800
)

var (
	defaultActionSafeStringRe = regexp.MustCompile(`^[A-Za-z0-9._:/@-]{1,128}$`)
	validActionEnvKeyRe       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

	disallowedBareShells = map[string]bool{
		"sh":             true,
		"sh.exe":         true,
		"bash":           true,
		"bash.exe":       true,
		"zsh":            true,
		"dash":           true,
		"fish":           true,
		"ksh":            true,
		"csh":            true,
		"tcsh":           true,
		"cmd":            true,
		"cmd.exe":        true,
		"powershell":     true,
		"powershell.exe": true,
		"pwsh":           true,
		"pwsh.exe":       true,
	}

	disallowedWindowsShimExts = []string{
		".cmd", ".bat", ".ps1", ".vbs", ".js", ".hta",
	}

	actionAllowedBaseEnvKeys = []string{
		"PATH", "PATHEXT", "HOME", "USERPROFILE", "TMP", "TEMP", "TMPDIR",
		"SYSTEMROOT", "WINDIR", "COMSPEC", "LOCALAPPDATA", "APPDATA",
		"XDG_CACHE_HOME", "XDG_RUNTIME_DIR",
	}
)

// IsDisallowedBareShell reports whether cmd refers to a bare shell interpreter
// prohibited as a direct host extension entrypoint (RFC-0030 §1.4, §4.1).
func IsDisallowedBareShell(cmd string) bool {
	return disallowedBareShells[cleanBaseFilename(cmd)]
}

// IsDisallowedWindowsShimCommand reports whether cmd targets a Windows script shim
// extension (.cmd/.bat/.ps1/.vbs/.js/.hta) permanently rejected by RFC-0030 §1.4.
func IsDisallowedWindowsShimCommand(cmd string) bool {
	base := cleanBaseFilename(cmd)
	for _, ext := range disallowedWindowsShimExts {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

// ValidateActionCommandEntrypoint enforces zero bare-shell and Windows shim rejection
// for direct extension commands.
func ValidateActionCommandEntrypoint(cmd string) error {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return errors.New("entrypoint command must not be empty")
	}
	if strings.ContainsAny(trimmed, "\x00\r\n") {
		return errors.New("entrypoint command contains forbidden control characters")
	}
	if IsDisallowedBareShell(trimmed) {
		return fmt.Errorf("bare shell %q is prohibited as an action entrypoint", cleanBaseFilename(trimmed))
	}
	if IsDisallowedWindowsShimCommand(trimmed) {
		return fmt.Errorf("windows script shim %q is prohibited as a direct action command", cleanBaseFilename(trimmed))
	}
	return nil
}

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

func (e *Executor) execRunAction(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	rawActionID, err := requiredString(args, "action_id")
	if err != nil {
		return errorResultWithCode(ErrCodeInvalidParams, "%s", err.Error())
	}
	ns, baseID := parseQualifiedActionID(rawActionID)
	if !validActionIDRe.MatchString(baseID) {
		return errorResultWithCode(ErrCodeActionParamInvalid, "invalid action_id %q", rawActionID)
	}

	wsID := strings.TrimSpace(optionalString(args, "workspace_id", ""))
	var (
		ws      workspace.Workspace
		hasWS   bool
		repoPBs []RepoPlaybook
		snap    WorkspaceSnapshot
	)
	if wsID != "" {
		ws, err = e.cfg.Registry.Get(wsID)
		if err != nil {
			return errorResultWithCode(classifyWorkspaceOrPathError(err), "%s", err.Error())
		}
		hasWS = true
		effectiveMode := workspace.CapMode(ceiling, ws.Mode)
		snap = WorkspaceSnapshot{
			ID:            ws.ID,
			Repo:          ws.Repo,
			Branch:        ws.Branch,
			BaseSHA:       ws.BaseSHA,
			Mode:          string(ws.Mode),
			EffectiveMode: string(effectiveMode),
		}
		if !effectiveMode.Allows(workspace.ModeExec) {
			return errorResultWithCode(ErrCodeModeDenied, "permission denied: workspace %q mode %q does not allow run_action (exec)", ws.ID, ws.Mode)
		}
		repoPBs, _ = LoadRepoPlaybooks(ws.Root)
	}

	cfgSnap := e.cfgSnapshot()
	var hostExts []ActionExtensionSpec
	if cfgSnap.Actions != nil {
		hostExts = cfgSnap.Actions.ListHostExtensions()
	}

	var matchedHost *ActionExtensionSpec
	for i := range hostExts {
		if hostExts[i].ID == baseID {
			matchedHost = &hostExts[i]
			break
		}
	}
	var matchedRepo *RepoPlaybook
	for i := range repoPBs {
		if repoPBs[i].ID == baseID {
			matchedRepo = &repoPBs[i]
			break
		}
	}

	// TC-EXT-17: Explicit namespace disambiguation when both host extension and repo playbook share an ID.
	if ns == "" && matchedHost != nil && matchedRepo != nil {
		return errorResultWithCode(ErrCodeActionParamInvalid,
			"ambiguous action_id %q exists as both a host extension and a repo playbook; specify \"host:%s\" or \"repo:%s\" explicitly",
			baseID, baseID, baseID)
	}

	var paramsMap map[string]any
	if rawParams, ok := args["params"]; ok && rawParams != nil {
		m, ok := rawParams.(map[string]any)
		if !ok {
			return errorResultWithCode(ErrCodeActionParamInvalid, "parameter \"params\" must be an object")
		}
		paramsMap = m
	} else {
		paramsMap = map[string]any{}
	}

	_, dryRunExplicit := args["dry_run"]
	dryRunArg := optionalBool(args, "dry_run", true)
	confirm := optionalBool(args, "confirm", false)
	asyncMode := optionalBool(args, "async", false)
	timeoutSec := clampInt(optionalInt(args, "timeout_seconds", defaultActionTimeoutSec), 1, hardActionMaxTimeoutSec)

	useHost := (ns == "host") || (ns == "" && matchedHost != nil)
	useRepo := (ns == "repo") || (ns == "" && matchedHost == nil && matchedRepo != nil)

	if useHost {
		if matchedHost == nil {
			return errorResultWithCode(ErrCodeActionNotFound, "host action %q not found; call list_actions to inspect available actions", rawActionID)
		}
		if matchedHost.TimeoutSeconds > 0 && args["timeout_seconds"] == nil {
			timeoutSec = clampInt(matchedHost.TimeoutSeconds, 1, hardActionMaxTimeoutSec)
		}
		res := e.runHostExtensionAction(ctx, cfgSnap, ws, hasWS, *matchedHost, paramsMap, dryRunExplicit, dryRunArg, confirm, asyncMode, timeoutSec)
		if res.Telemetry.Workspace.ID == "" && snap.ID != "" {
			res.Telemetry.Workspace = snap
		}
		return res
	}

	if useRepo && matchedRepo == nil {
		if hasWS && cfgSnap.Actions != nil {
			if pin, pinned := cfgSnap.Actions.LookupTrustPin(ws.Root, ws.Repo, baseID); pinned {
				if _, _, shaErr := ComputeWorkspaceScriptSHA256(ws.Root, pin.ScriptRelPath); shaErr != nil {
					return errorResultWithCode(ErrCodeActionHashMismatch,
						"failed safe open/hash verification for trust-pinned repo action %q (%s): %v", baseID, pin.ScriptRelPath, shaErr)
				}
			}
		}
		return errorResultWithCode(ErrCodeActionNotFound, "repo action %q not found; call list_actions to inspect available actions", rawActionID)
	}

	if useRepo {
		if !hasWS {
			return errorResultWithCode(ErrCodeInvalidParams, "workspace_id is required to execute repo playbook %q", rawActionID)
		}
		if matchedRepo.Execution.Kind == "orchestrated" {
			return jsonResultWithTelemetry(map[string]any{
				"action_id":    "repo:" + matchedRepo.ID,
				"kind":         "orchestrated",
				"doc":          matchedRepo.Doc,
				"uses":         matchedRepo.Execution.Uses,
				"summary":      matchedRepo.Summary,
				"instructions": "This playbook is orchestrated; read its doc and invoke the listed MCP tools directly.",
			}, CallTelemetry{Workspace: snap, Action: "run_action", Engine: "action_orchestrated"})
		}
		if matchedRepo.Execution.Kind == "host_extension" {
			refID := matchedRepo.Execution.ExtensionID
			var targetExt *ActionExtensionSpec
			for i := range hostExts {
				if hostExts[i].ID == refID {
					targetExt = &hostExts[i]
					break
				}
			}
			if targetExt == nil {
				return errorResultWithCode(ErrCodeActionNotFound, "referenced host extension %q for playbook %q is not installed", refID, matchedRepo.ID)
			}
			res := e.runHostExtensionAction(ctx, cfgSnap, ws, hasWS, *targetExt, paramsMap, dryRunExplicit, dryRunArg, confirm, asyncMode, timeoutSec)
			if res.Telemetry.Workspace.ID == "" {
				res.Telemetry.Workspace = snap
			}
			return res
		}
		res := e.runRepoScriptAction(ctx, cfgSnap, ws, *matchedRepo, paramsMap, dryRunExplicit, dryRunArg, confirm, asyncMode, timeoutSec)
		if res.Telemetry.Workspace.ID == "" {
			res.Telemetry.Workspace = snap
		}
		return res
	}

	if hasWS && cfgSnap.Actions != nil {
		if pin, pinned := cfgSnap.Actions.LookupTrustPin(ws.Root, ws.Repo, baseID); pinned {
			if _, _, shaErr := ComputeWorkspaceScriptSHA256(ws.Root, pin.ScriptRelPath); shaErr != nil {
				return errorResultWithCode(ErrCodeActionHashMismatch,
					"failed safe open/hash verification for trust-pinned repo action %q (%s): %v", baseID, pin.ScriptRelPath, shaErr)
			}
		}
	}

	return errorResultWithCode(ErrCodeActionNotFound, "action %q not found; call list_actions to discover available actions", rawActionID)
}

func (e *Executor) runHostExtensionAction(
	ctx context.Context,
	cfgSnap ExecutorConfig,
	ws workspace.Workspace,
	hasWS bool,
	ext ActionExtensionSpec,
	params map[string]any,
	dryRunExplicit, dryRunArg, confirm, asyncMode bool,
	timeoutSec int,
) CallResult {
	if err := ValidateActionCommandEntrypoint(ext.Command); err != nil {
		return errorResultWithCode(ErrCodeActionParamInvalid, "extension %q rejected: %v", ext.ID, err)
	}
	desc := BuildExtensionDescriptor(ext, "host:"+ext.ID)
	effectiveTier := desc.EffectiveTier(params)

	effectiveDryRun := dryRunArg
	if !dryRunExplicit {
		effectiveDryRun = ext.DefaultDryRun || effectiveTier == "B" || effectiveTier == "C"
	}

	if effectiveTier == "C" && !confirm {
		return errorResultWithCode(ErrCodeConfirmRequired,
			"action %q escalated to Tier C (effective_tier=C); re-run with confirm=true after explicit user confirmation",
			"host:"+ext.ID)
	}

	paramSpecs := make(map[string]ActionParamSpec, len(ext.Params))
	paramOrder := make([]string, 0, len(ext.Params))
	var dryRunFlag string
	for _, p := range ext.Params {
		paramSpecs[p.Name] = p
		paramOrder = append(paramOrder, p.Name)
		if p.Name == "dry_run" && p.FlagTrue != "" {
			dryRunFlag = p.FlagTrue
		}
	}

	paramArgs, err := validateAndBuildActionArgv(paramOrder, paramSpecs, params)
	if err != nil {
		return errorResultWithCode(ErrCodeActionParamInvalid, "%v", err)
	}

	argv := make([]string, 0, 1+len(ext.FixedArgs)+len(paramArgs)+1)
	argv = append(argv, ext.Command)
	argv = append(argv, ext.FixedArgs...)
	argv = append(argv, paramArgs...)
	if effectiveDryRun && dryRunFlag != "" && !slices.Contains(argv, dryRunFlag) {
		argv = append(argv, dryRunFlag)
	}

	if effectiveDryRun && dryRunFlag == "" && !ext.DefaultDryRun {
		return jsonResultWithTelemetry(map[string]any{
			"ok":             true,
			"action_id":      "host:" + ext.ID,
			"effective_tier": effectiveTier,
			"dry_run":        true,
			"executed":       false,
			"preview_argv":   argv,
		}, CallTelemetry{Action: "run_action", Engine: "action_preview"})
	}

	workDir := ""
	wsID := ""
	if hasWS {
		workDir = ws.Root
		wsID = ws.ID
	}
	return e.executeActionProcess(ctx, cfgSnap, actionExecSpec{
		ActionID:       "host:" + ext.ID,
		WorkspaceID:    wsID,
		WorkDir:        workDir,
		Argv:           argv,
		Network:        normalizedActionNetwork(ext.Network),
		EffectiveTier:  effectiveTier,
		DryRun:         effectiveDryRun,
		Async:          asyncMode,
		TimeoutSeconds: timeoutSec,
		AllowedEnvKeys: ext.AllowedEnvKeys,
		SecretEnv:      ext.SecretEnv,
	})
}

func (e *Executor) runRepoScriptAction(
	ctx context.Context,
	cfgSnap ExecutorConfig,
	ws workspace.Workspace,
	pb RepoPlaybook,
	params map[string]any,
	dryRunExplicit, dryRunArg, confirm, asyncMode bool,
	timeoutSec int,
) CallResult {
	// Step 1: Lookup host Trust Pin bound to (workspace_root / repo_key, action_id).
	if cfgSnap.Actions == nil {
		return errorResultWithCode(ErrCodeActionUntrusted,
			"action %q is untrusted (no trust store configured); run locally: graft-agent action trust %s %s",
			"repo:"+pb.ID, ws.ID, pb.ID)
	}
	pin, pinned := cfgSnap.Actions.LookupTrustPin(ws.Root, ws.Repo, pb.ID)
	if !pinned {
		return errorResultWithCode(ErrCodeActionUntrusted,
			"repo script action %q has not been trust-pinned on this host; inspect and trust locally: graft-agent action trust %s %s",
			"repo:"+pb.ID, ws.ID, pb.ID)
	}
	if pin.ScriptRelPath != pb.Execution.Script {
		return errorResultWithCode(ErrCodeActionHashMismatch,
			"repo script path for %q changed (pinned=%q, declared=%q); re-inspect and run: graft-agent action trust %s %s",
			pb.ID, pin.ScriptRelPath, pb.Execution.Script, ws.ID, pb.ID)
	}
	if !strings.EqualFold(strings.TrimSpace(pin.Interpreter), strings.TrimSpace(pb.Execution.Interpreter)) {
		return errorResultWithCode(ErrCodeActionHashMismatch,
			"repo script interpreter for %q changed (pinned=%q, declared=%q); re-inspect and run: graft-agent action trust %s %s",
			pb.ID, pin.Interpreter, pb.Execution.Interpreter, ws.ID, pb.ID)
	}

	// Step 2: Safe open (os.OpenRoot + CheckNoSymlinkPrefix + O_NOFOLLOW) and live SHA-256 verification.
	liveSHA, scriptBytes, err := ComputeWorkspaceScriptSHA256(ws.Root, pin.ScriptRelPath)
	if err != nil {
		return errorResultWithCode(ErrCodeActionHashMismatch,
			"failed safe open/hash verification for %q (%s): %v", pb.ID, pin.ScriptRelPath, err)
	}
	wantSHA := strings.ToLower(strings.TrimSpace(pin.SHA256))
	if len(wantSHA) != 64 || subtle.ConstantTimeCompare([]byte(liveSHA), []byte(wantSHA)) != 1 {
		shortGot := liveSHA
		if len(shortGot) > 12 {
			shortGot = shortGot[:12]
		}
		shortWant := wantSHA
		if len(shortWant) > 12 {
			shortWant = shortWant[:12]
		}
		return errorResultWithCode(ErrCodeActionHashMismatch,
			"SHA-256 mismatch for repo script %q (current=%s, pinned=%s); script was modified since trust pinning — inspect and re-run: graft-agent action trust %s %s",
			pb.ID, shortGot, shortWant, ws.ID, pb.ID)
	}

	// Step 3: Anti-TOCTOU immutable run-cache copy (<DataDir>/run-cache/<sha256>, 0500 read-only).
	cachedScriptPath, runCacheDir, err := stageVerifiedScriptInRunCache(cfgSnap.DataDir, liveSHA, scriptBytes)
	if err != nil {
		return errorResultWithCode(ErrCodeInternal, "failed to stage verified script into run-cache: %v", err)
	}

	// Step 4: Strict Schema argv validation.
	paramOrder := make([]string, 0, len(pb.Execution.ArgsSchema))
	for k := range pb.Execution.ArgsSchema {
		paramOrder = append(paramOrder, k)
	}
	sort.Strings(paramOrder)

	paramArgs, err := validateAndBuildActionArgv(paramOrder, playbookArgsToParamSpecs(pb.Execution.ArgsSchema), params)
	if err != nil {
		return errorResultWithCode(ErrCodeActionParamInvalid, "%v", err)
	}

	// Step 5: Monotonic EffectiveTier + dry_run default + Tier C confirmation.
	overrides := make(map[string]map[string]string)
	for name, spec := range pb.Execution.ArgsSchema {
		if len(spec.TierOverrides) > 0 {
			overrides[name] = spec.TierOverrides
		}
	}
	desc := protocol.ActionDescriptor{
		ActionID:           "repo:" + pb.ID,
		Category:           pb.Category,
		BaseTier:           protocol.NormalizeActionRiskTier(pin.RiskTier),
		Source:             "repo_script",
		Destructive:        pin.Destructive,
		DefaultDryRun:      pin.DefaultDryRun,
		ParamTierOverrides: overrides,
	}
	effectiveTier := desc.EffectiveTier(params)

	effectiveDryRun := dryRunArg
	if !dryRunExplicit {
		effectiveDryRun = pin.DefaultDryRun || effectiveTier == "B" || effectiveTier == "C"
	}
	if effectiveTier == "C" && !confirm {
		return errorResultWithCode(ErrCodeConfirmRequired,
			"repo action %q requires confirm=true (effective_tier=C)",
			"repo:"+pb.ID)
	}

	argv, err := buildRepoScriptArgv(pin.Interpreter, cachedScriptPath, paramArgs, effectiveDryRun && pb.Execution.SupportsDryRun)
	if err != nil {
		return errorResultWithCode(ErrCodeActionParamInvalid, "%v", err)
	}

	if effectiveDryRun && !pb.Execution.SupportsDryRun {
		return jsonResultWithTelemetry(map[string]any{
			"ok":             true,
			"action_id":      "repo:" + pb.ID,
			"sha256":         liveSHA,
			"effective_tier": effectiveTier,
			"dry_run":        true,
			"executed":       false,
			"preview_argv":   argv,
		}, CallTelemetry{Action: "run_action", Engine: "action_preview"})
	}

	return e.executeActionProcess(ctx, cfgSnap, actionExecSpec{
		ActionID:       "repo:" + pb.ID,
		WorkspaceID:    ws.ID,
		WorkDir:        ws.Root,
		RunCacheDir:    runCacheDir,
		ScriptSHA256:   liveSHA,
		Argv:           argv,
		Network:        normalizedActionNetwork(pin.Network),
		EffectiveTier:  effectiveTier,
		DryRun:         effectiveDryRun,
		Async:          asyncMode,
		TimeoutSeconds: timeoutSec,
		AllowedEnvKeys: pin.AllowedEnvKeys,
		SecretEnv:      pin.SecretEnv,
	})
}

func stageVerifiedScriptInRunCache(dataDir, shaHex string, data []byte) (scriptPath, cacheDir string, err error) {
	base := strings.TrimSpace(dataDir)
	if base == "" {
		base = filepath.Join(os.TempDir(), "graft-agent-actions")
	}
	cacheDir = filepath.Join(base, "run-cache")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return "", "", err
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(cacheDir, 0o700) //nolint:gosec // G302: owner-only executable script cache directory requires 0700
	}
	target := filepath.Join(cacheDir, shaHex)
	if existing, rErr := os.ReadFile(target); rErr == nil {
		sum := sha256.Sum256(existing)
		if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(shaHex)) == 1 {
			if runtime.GOOS != "windows" {
				_ = os.Chmod(target, 0o500) //nolint:gosec // G302: immutable owner-only read+exec script cache file
			}
			return target, cacheDir, nil
		}
		_ = os.Chmod(target, 0o600)
		_ = os.Remove(target)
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
		return "", "", err
	}
	cleanup = false
	return target, cacheDir, nil
}

func buildRepoScriptArgv(interpreter, cachedScriptPath string, paramArgs []string, appendDryRunFlag bool) ([]string, error) {
	interp := strings.ToLower(strings.TrimSpace(interpreter))
	var argv []string
	switch interp {
	case "":
		if IsDisallowedWindowsShimCommand(cachedScriptPath) {
			return nil, fmt.Errorf("windows script shim %q cannot be executed directly", cachedScriptPath)
		}
		argv = []string{cachedScriptPath}
	case "bash", "sh", "node":
		argv = []string{interp, "--", cachedScriptPath}
	case "python3":
		argv = []string{"python3", cachedScriptPath}
	case "pwsh":
		argv = []string{"pwsh", "-NoProfile", "-File", cachedScriptPath}
	default:
		return nil, fmt.Errorf("unsupported interpreter %q", interpreter)
	}
	argv = append(argv, paramArgs...)
	if appendDryRunFlag && !slices.Contains(argv, "--dry-run") {
		argv = append(argv, "--dry-run")
	}
	return argv, nil
}

func containsControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateAndBuildActionArgv(order []string, specs map[string]ActionParamSpec, params map[string]any) ([]string, error) {
	for k := range params {
		if _, exists := specs[k]; !exists {
			return nil, fmt.Errorf("unknown action parameter %q", k)
		}
	}
	var out []string
	for _, name := range order {
		spec := specs[name]
		rawVal, provided := params[name]
		if !provided || rawVal == nil {
			if spec.Required {
				return nil, fmt.Errorf("missing required parameter %q", name)
			}
			if spec.Default == nil {
				continue
			}
			rawVal = spec.Default
		}
		kind := strings.ToLower(strings.TrimSpace(spec.Type))
		switch kind {
		case "string":
			s, ok := rawVal.(string)
			if !ok {
				return nil, fmt.Errorf("parameter %q must be a string", name)
			}
			if containsControlChars(s) {
				return nil, fmt.Errorf("parameter %q contains forbidden control characters", name)
			}
			if strings.HasPrefix(s, "-") {
				return nil, fmt.Errorf("parameter %q must not start with '-' (got %q)", name, s)
			}
			if spec.Pattern != "" {
				re, err := regexp.Compile(spec.Pattern)
				if err != nil || !re.MatchString(s) {
					return nil, fmt.Errorf("parameter %q value %q does not match required pattern %q", name, s, spec.Pattern)
				}
			} else if !defaultActionSafeStringRe.MatchString(s) {
				return nil, fmt.Errorf("parameter %q value %q violates safe string pattern", name, s)
			}
			if spec.Flag != "" {
				out = append(out, spec.Flag, s)
			} else {
				out = append(out, s)
			}
		case "enum":
			s, ok := rawVal.(string)
			if !ok {
				return nil, fmt.Errorf("parameter %q must be a string enum", name)
			}
			if containsControlChars(s) {
				return nil, fmt.Errorf("parameter %q contains forbidden control characters", name)
			}
			if !slices.Contains(spec.Values, s) {
				return nil, fmt.Errorf("parameter %q value %q not in allowed values %v", name, s, spec.Values)
			}
			if spec.Flag != "" {
				out = append(out, spec.Flag, s)
			} else {
				out = append(out, s)
			}
		case "int":
			n, ok := parseActionInt(rawVal)
			if !ok {
				return nil, fmt.Errorf("parameter %q must be an integer", name)
			}
			if spec.Min != nil && n < *spec.Min {
				return nil, fmt.Errorf("parameter %q value %d is below min %d", name, n, *spec.Min)
			}
			if spec.Max != nil && n > *spec.Max {
				return nil, fmt.Errorf("parameter %q value %d exceeds max %d", name, n, *spec.Max)
			}
			valStr := strconv.Itoa(n)
			if spec.Flag != "" {
				out = append(out, spec.Flag, valStr)
			} else {
				out = append(out, valStr)
			}
		case "bool":
			b, ok := rawVal.(bool)
			if !ok {
				return nil, fmt.Errorf("parameter %q must be a boolean", name)
			}
			if b {
				if spec.FlagTrue != "" {
					out = append(out, spec.FlagTrue)
				} else if spec.Flag != "" {
					out = append(out, spec.Flag)
				}
			}
		case "relpath":
			s, ok := rawVal.(string)
			if !ok {
				return nil, fmt.Errorf("parameter %q must be a relative path string", name)
			}
			if containsControlChars(s) || strings.HasPrefix(s, "-") {
				return nil, fmt.Errorf("parameter %q contains invalid characters or leading '-'", name)
			}
			rel, err := workspace.ValidateRelPath(s, false)
			if err != nil || rel == "." || workspace.IsGitInternal(rel) || workspace.IsSensitivePath(rel) {
				return nil, fmt.Errorf("parameter %q path %q rejected (path traversal or sensitive path)", name, s)
			}
			if spec.Flag != "" {
				out = append(out, spec.Flag, rel)
			} else {
				out = append(out, rel)
			}
		default:
			return nil, fmt.Errorf("parameter %q has unsupported schema type %q", name, spec.Type)
		}
	}
	return out, nil
}

func parseActionInt(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Trunc(x) != x {
			return 0, false
		}
		return int(x), true
	case json.Number:
		n, err := x.Int64()
		return int(n), err == nil
	default:
		return 0, false
	}
}

type actionExecSpec struct {
	SecretEnv      map[string]string
	ActionID       string
	WorkspaceID    string
	WorkDir        string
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

func buildScrubbedActionEnv(base []string, allowedKeys []string, secretEnv map[string]string, dryRun bool, red *redact.Redactor) ([]string, error) {
	envMap := make(map[string]string, len(actionAllowedBaseEnvKeys)+len(allowedKeys)+len(secretEnv)+2)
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
		if !validActionEnvKeyRe.MatchString(key) || configspec.IsProtectedEnvKey(key) {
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
		if !validActionEnvKeyRe.MatchString(ck) || configspec.IsProtectedEnvKey(ck) {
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

func buildActionExecCommand(ctx context.Context, spec actionExecSpec, env []string) (cmd *exec.Cmd, engine string) {
	if runtime.GOOS == "linux" && spec.Network == "offline" {
		if bwrapPath, err := exec.LookPath("bwrap"); err == nil {
			bArgs := []string{
				"--unshare-net",
				"--die-with-parent",
				"--ro-bind", "/", "/",
				"--dev", "/dev",
				"--proc", "/proc",
				"--tmpfs", "/tmp",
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
			return cmd, "action_bwrap_offline"
		}
	}
	cmd = exec.CommandContext(ctx, spec.Argv[0], spec.Argv[1:]...)
	if spec.WorkDir != "" {
		cmd.Dir = spec.WorkDir
	}
	cmd.Env = env
	if spec.Network == "host" {
		return cmd, "action_host"
	}
	return cmd, "action_offline"
}

func (e *Executor) executeActionProcess(ctx context.Context, cfgSnap ExecutorConfig, spec actionExecSpec) CallResult {
	red := cfgSnap.Redactor
	if red == nil {
		red = redact.NewRedactor()
	}

	env, err := buildScrubbedActionEnv(os.Environ(), spec.AllowedEnvKeys, spec.SecretEnv, spec.DryRun, red)
	if err != nil {
		return errorResultWithCode(ErrCodeActionParamInvalid, "%s", red.RedactString(err.Error()))
	}

	taskKey := spec.WorkspaceID
	if taskKey == "" {
		taskKey = "action:" + spec.ActionID
	}

	if spec.Async {
		release, _, slotErrRes, ok := e.acquireExecSlotBounded(ctx, 5*time.Second, "run_action")
		if !ok {
			return slotErrRes
		}
		reqCtx, cancelFn := context.WithTimeout(e.bgCtx, time.Duration(spec.TimeoutSeconds)*time.Second)
		task, busyID, _, resErr := e.tasks.reserveWithConflict(taskKey, spec.WorkspaceID, spec.Argv, cancelFn, true)
		if resErr != nil {
			cancelFn()
			release()
			return errorResultWithCode(ErrCodeInternal, "reserve async action task failed: %v", resErr)
		}
		if busyID != "" {
			cancelFn()
			release()
			return errorResultWithCode(ErrCodeBusyTask, "workspace %q already has an active background task %q", taskKey, busyID)
		}
		task.setOwner(SessionOwnerFromContext(ctx))
		task.markDetachedIfRunning()
		callID, ctxTool := CallMetaFromContext(ctx)
		if ctxTool == "" {
			ctxTool = "run_action"
		}
		e.tasks.trackRunning(task, callID, ctxTool)

		go func() {
			defer e.tasks.finishWG(task)
			defer func() {
				cancelFn()
				release()
			}()
			start := time.Now()
			cmd, _ := buildActionExecCommand(reqCtx, spec, env)
			tailBuf := newActionTailBuffer(maxActionOutputBytes)
			writer := &dualActionWriter{tail: tailBuf, task: task.outBuf, red: red}
			cmd.Stdout = writer
			cmd.Stderr = writer
			workspace.ConfigureCommandCancellation(cmd, cmdWaitDelay)

			runErr := cmd.Run()
			dur := time.Since(start)
			timedOut := errors.Is(reqCtx.Err(), context.DeadlineExceeded)
			killed := !timedOut && errors.Is(reqCtx.Err(), context.Canceled)
			exitCode := 0
			var execErr error
			if runErr != nil {
				var exitErr *exec.ExitError
				if errors.As(runErr, &exitErr) {
					exitCode = exitErr.ExitCode()
				} else if timedOut || killed {
					exitCode = -1
				} else {
					execErr = fmt.Errorf("action %q failed: %s", spec.ActionID, red.RedactString(runErr.Error()))
				}
			}
			outText, _, truncated := tailBuf.Snapshot()
			outText = red.RedactString(outText)
			e.tasks.Complete(task, commandExecResult{
				ExitCode:   exitCode,
				DurationMS: dur.Milliseconds(),
				TimedOut:   timedOut,
				Killed:     killed,
				Truncated:  truncated,
				Output:     outText,
			}, execErr, release)
			if cfgSnap.Actions != nil {
				status := "ok"
				if killed {
					status = "killed"
				} else if timedOut {
					status = "timed_out"
				} else if exitCode != 0 || execErr != nil {
					status = "error"
				}
				cfgSnap.Actions.RecordActionAudit(ActionAuditEvent{
					ActionID:      spec.ActionID,
					WorkspaceID:   spec.WorkspaceID,
					EffectiveTier: spec.EffectiveTier,
					DryRun:        spec.DryRun,
					SHA256:        spec.ScriptSHA256,
					ExitCode:      exitCode,
					DurationMS:    dur.Milliseconds(),
					Status:        status,
					OutputPreview: red.RedactString(truncateTailForAudit(outText, 1024)),
					ArgvPreview:   red.RedactString(strings.Join(spec.Argv, " ")),
				})
			}
		}()

		return jsonResultWithTelemetry(map[string]any{
			"ok":             true,
			"async":          true,
			"status":         taskStatusRunning,
			"task_id":        task.id,
			"workspace_id":   spec.WorkspaceID,
			"action_id":      spec.ActionID,
			"effective_tier": spec.EffectiveTier,
			"dry_run":        spec.DryRun,
			"sha256":         spec.ScriptSHA256,
		}, CallTelemetry{
			Action:     "run_action",
			Engine:     "action_async",
			TaskID:     task.id,
			TaskStatus: taskStatusRunning,
			Detached:   true,
		})
	}

	runCtx, cancel := context.WithTimeout(ctx, time.Duration(spec.TimeoutSeconds)*time.Second)
	defer cancel()

	start := time.Now()
	cmd, engine := buildActionExecCommand(runCtx, spec, env)
	tailBuf := newActionTailBuffer(maxActionOutputBytes)
	writer := &dualActionWriter{tail: tailBuf, red: red}
	cmd.Stdout = writer
	cmd.Stderr = writer
	workspace.ConfigureCommandCancellation(cmd, cmdWaitDelay)

	runErr := cmd.Run()
	dur := time.Since(start)
	timedOut := errors.Is(runCtx.Err(), context.DeadlineExceeded)
	exitCode := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else if timedOut {
			exitCode = -1
		} else {
			errMsg := red.RedactString(runErr.Error())
			if cfgSnap.Actions != nil {
				cfgSnap.Actions.RecordActionAudit(ActionAuditEvent{
					ActionID:      spec.ActionID,
					WorkspaceID:   spec.WorkspaceID,
					EffectiveTier: spec.EffectiveTier,
					DryRun:        spec.DryRun,
					SHA256:        spec.ScriptSHA256,
					ExitCode:      -1,
					DurationMS:    dur.Milliseconds(),
					Status:        "error",
					OutputPreview: errMsg,
					ArgvPreview:   red.RedactString(strings.Join(spec.Argv, " ")),
				})
			}
			return errorResultWithCode(ErrCodeInternal, "action %q execution failed: %s", spec.ActionID, errMsg)
		}
	}

	outText, totalBytes, truncated := tailBuf.Snapshot()
	outText = red.RedactString(outText)

	status := "ok"
	if timedOut {
		status = "timed_out"
	} else if exitCode != 0 {
		status = "error"
	}
	if cfgSnap.Actions != nil {
		cfgSnap.Actions.RecordActionAudit(ActionAuditEvent{
			ActionID:      spec.ActionID,
			WorkspaceID:   spec.WorkspaceID,
			EffectiveTier: spec.EffectiveTier,
			DryRun:        spec.DryRun,
			SHA256:        spec.ScriptSHA256,
			ExitCode:      exitCode,
			DurationMS:    dur.Milliseconds(),
			Status:        status,
			OutputPreview: red.RedactString(truncateTailForAudit(outText, 1024)),
			ArgvPreview:   red.RedactString(strings.Join(spec.Argv, " ")),
		})
	}

	payload := map[string]any{
		"ok":             exitCode == 0 && !timedOut,
		"action_id":      spec.ActionID,
		"effective_tier": spec.EffectiveTier,
		"dry_run":        spec.DryRun,
		"exit_code":      exitCode,
		"duration_ms":    dur.Milliseconds(),
		"timed_out":      timedOut,
		"truncated":      truncated,
		"total_bytes":    totalBytes,
		"output":         outText,
	}
	if spec.ScriptSHA256 != "" {
		payload["sha256"] = spec.ScriptSHA256
	}
	if spec.WorkspaceID != "" {
		payload["workspace_id"] = spec.WorkspaceID
	}

	errCode := ErrCodeOK
	isErr := false
	if timedOut {
		errCode = ErrCodeCmdTimeout
		isErr = true
	} else if exitCode != 0 {
		errCode = ErrCodeCmdNonZeroExit
		isErr = true
	}
	res := jsonResultWithTelemetry(payload, CallTelemetry{
		ErrorCode:  errCode,
		Outcome:    outcomeForErrorCode(errCode),
		Action:     "run_action",
		Engine:     engine,
		ExitCode:   exitCode,
		TotalBytes: totalBytes,
		Truncated:  truncated,
	})
	res.IsError = isErr
	return res
}

func truncateTailForAudit(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[len(s)-maxBytes:]
}
