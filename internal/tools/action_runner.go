package tools

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/atomicfile"
)

func (e *Executor) execRunAction(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	rawActionID, err := requiredString(args, "action_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	ns, baseID := parseQualifiedActionID(rawActionID)
	if !validActionIDRe.MatchString(baseID) {
		return errorResultWithCode(toolspec.ErrCodeActionParamInvalid, "invalid action_id %q", rawActionID)
	}

	wsID := strings.TrimSpace(optionalString(args, "workspace_id", ""))
	var (
		ws      workspace.Workspace
		hasWS   bool
		repoPBs []RepoPlaybook
		snap    toolspec.WorkspaceSnapshot
	)
	if wsID != "" {
		ws, _, err = e.resolveWorkspaceByID(ctx, wsID, args)
		if err != nil {
			return errorResultWithCode(classifyWorkspaceLookupError(err), "%s", err.Error())
		}
		hasWS = true
		effectiveMode := workspace.CapMode(ceiling, ws.Mode)
		snap = toolspec.WorkspaceSnapshot{
			ID:            ws.ID,
			Repo:          ws.Repo,
			Branch:        ws.Branch,
			BaseSHA:       ws.BaseSHA,
			Mode:          string(ws.Mode),
			EffectiveMode: string(effectiveMode),
		}
		if !effectiveMode.Allows(workspace.ModeExec) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: workspace %q mode %q does not allow run_action (exec)", ws.ID, ws.Mode)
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

	// TC-EXT-17: Explicit namespace disambiguation when both host extension and repo playbook share an ID,
	// except when both unambiguously refer to the exact same host extension or verified script SHA-256.
	if ns == "" && matchedHost != nil && matchedRepo != nil {
		if canAutoDisambiguateToHost(cfgSnap, ws, hasWS, *matchedHost, *matchedRepo) {
			ns = "host"
		} else {
			return errorResultWithCode(toolspec.ErrCodeActionParamInvalid,
				"ambiguous action_id %q exists as both a host extension and a repo playbook; specify \"host:%s\" or \"repo:%s\" explicitly",
				baseID, baseID, baseID)
		}
	}

	wdRoot, wdRepos, wdErrRes := e.resolveActionWorkdirEnv(ctx, cfgSnap, args, ws, hasWS)
	if wdErrRes != nil {
		return *wdErrRes
	}

	var paramsMap map[string]any
	if rawParams, ok := args["params"]; ok && rawParams != nil {
		m, ok := rawParams.(map[string]any)
		if !ok {
			return errorResultWithCode(toolspec.ErrCodeActionParamInvalid, "parameter \"params\" must be an object")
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
			return errorResultWithCode(toolspec.ErrCodeActionNotFound, "host action %q not found; call list_actions to inspect available actions", rawActionID)
		}
		if matchedHost.TimeoutSeconds > 0 && args["timeout_seconds"] == nil {
			timeoutSec = clampInt(matchedHost.TimeoutSeconds, 1, hardActionMaxTimeoutSec)
		}
		res := e.runHostExtensionAction(ctx, cfgSnap, ws, hasWS, wdRoot, wdRepos, *matchedHost, "host_extension", paramsMap, dryRunExplicit, dryRunArg, confirm, asyncMode, timeoutSec)
		if res.Telemetry.Workspace.ID == "" && snap.ID != "" {
			res.Telemetry.Workspace = snap
		}
		return res
	}

	if useRepo && matchedRepo == nil {
		if hasWS && cfgSnap.Actions != nil {
			if pin, pinned := cfgSnap.Actions.LookupTrustPin(ws.Root, ws.Repo, baseID); pinned {
				if _, _, shaErr := ComputeWorkspaceScriptSHA256(ws.Root, pin.ScriptRelPath); shaErr != nil {
					return errorResultWithCode(toolspec.ErrCodeActionHashMismatch,
						"failed safe open/hash verification for trust-pinned repo action %q (%s): %v", baseID, pin.ScriptRelPath, shaErr)
				}
			}
		}
		return errorResultWithCode(toolspec.ErrCodeActionNotFound, "repo action %q not found; call list_actions to inspect available actions", rawActionID)
	}

	if useRepo {
		if !hasWS {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "workspace_id is required to execute repo playbook %q", rawActionID)
		}
		if matchedRepo.Execution.Kind == "orchestrated" {
			return jsonResultWithTelemetry(map[string]any{
				"ok":             true,
				"action_id":      "repo:" + matchedRepo.ID,
				"source":         "repo_playbook",
				"effective_tier": "A",
				"dry_run":        false,
				"status":         "orchestrated",
				"kind":           "orchestrated",
				"doc":            matchedRepo.Doc,
				"uses":           matchedRepo.Execution.Uses,
				"summary":        matchedRepo.Summary,
				"instructions":   "This playbook is orchestrated; read its doc and invoke the listed MCP tools directly.",
			}, toolspec.CallTelemetry{Workspace: snap, Action: "run_action", Engine: "action_orchestrated"})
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
				return errorResultWithCode(toolspec.ErrCodeActionNotFound, "referenced host extension %q for playbook %q is not installed", refID, matchedRepo.ID)
			}
			res := e.runHostExtensionAction(ctx, cfgSnap, ws, hasWS, wdRoot, wdRepos, *targetExt, "host_extension", paramsMap, dryRunExplicit, dryRunArg, confirm, asyncMode, timeoutSec)
			if res.Telemetry.Workspace.ID == "" {
				res.Telemetry.Workspace = snap
			}
			return res
		}
		res := e.runRepoScriptAction(ctx, cfgSnap, ws, wdRoot, wdRepos, *matchedRepo, paramsMap, dryRunExplicit, dryRunArg, confirm, asyncMode, timeoutSec)
		if res.Telemetry.Workspace.ID == "" {
			res.Telemetry.Workspace = snap
		}
		return res
	}

	if hasWS && cfgSnap.Actions != nil {
		if pin, pinned := cfgSnap.Actions.LookupTrustPin(ws.Root, ws.Repo, baseID); pinned {
			if _, _, shaErr := ComputeWorkspaceScriptSHA256(ws.Root, pin.ScriptRelPath); shaErr != nil {
				return errorResultWithCode(toolspec.ErrCodeActionHashMismatch,
					"failed safe open/hash verification for trust-pinned repo action %q (%s): %v", baseID, pin.ScriptRelPath, shaErr)
			}
		}
	}

	return errorResultWithCode(toolspec.ErrCodeActionNotFound, "action %q not found; call list_actions to discover available actions", rawActionID)
}

func isActionScriptInterpreterBase(base string) bool {
	switch strings.ToLower(strings.TrimSpace(base)) {
	case "sh", "bash", "python", "python3", "node", "pwsh", "powershell",
		"python.exe", "python3.exe", "node.exe", "pwsh.exe", "powershell.exe":
		return true
	default:
		return false
	}
}

func computeHostExtensionScriptSHA256(ext ActionExtensionSpec) (string, bool) {
	candidate := ""
	base := cleanBaseFilename(ext.Command)
	if isActionScriptInterpreterBase(base) {
		for _, arg := range ext.FixedArgs {
			trimmed := strings.TrimSpace(arg)
			if trimmed == "" || strings.HasPrefix(trimmed, "-") {
				continue
			}
			if filepath.IsAbs(trimmed) {
				candidate = trimmed
				break
			}
		}
	} else if filepath.IsAbs(strings.TrimSpace(ext.Command)) {
		candidate = strings.TrimSpace(ext.Command)
	}
	if candidate == "" {
		return "", false
	}
	info, err := os.Lstat(candidate)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", false
	}
	if info.Size() <= 0 || info.Size() > maxActionScriptBytes {
		return "", false
	}
	raw, err := atomicfile.ReadFileNoFollow(candidate, maxActionScriptBytes)
	if err != nil || len(raw) == 0 || len(raw) > maxActionScriptBytes {
		return "", false
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), true
}

// canAutoDisambiguateToHost returns true when a bare action_id collides between a host extension
// and a repo playbook that provably reference the exact same target (either a host_extension alias
// with matching extension_id, or a trust-pinned repo_script with identical live SHA-256).
func canAutoDisambiguateToHost(cfgSnap ExecutorConfig, ws workspace.Workspace, hasWS bool, hostExt ActionExtensionSpec, repoPB RepoPlaybook) bool {
	switch repoPB.Execution.Kind {
	case "host_extension":
		return strings.EqualFold(strings.TrimSpace(repoPB.Execution.ExtensionID), strings.TrimSpace(hostExt.ID))
	case "repo_script":
		if !hasWS || cfgSnap.Actions == nil {
			return false
		}
		pin, pinned := cfgSnap.Actions.LookupTrustPin(ws.Root, ws.Repo, repoPB.ID)
		if !pinned || pin.ScriptRelPath != repoPB.Execution.Script {
			return false
		}
		liveRepoSHA, _, err := ComputeWorkspaceScriptSHA256(ws.Root, pin.ScriptRelPath)
		if err != nil {
			return false
		}
		wantPinSHA := strings.ToLower(strings.TrimSpace(pin.SHA256))
		if len(wantPinSHA) != 64 || subtle.ConstantTimeCompare([]byte(liveRepoSHA), []byte(wantPinSHA)) != 1 {
			return false
		}
		hostSHA, ok := computeHostExtensionScriptSHA256(hostExt)
		if !ok || len(hostSHA) != 64 {
			return false
		}
		return subtle.ConstantTimeCompare([]byte(liveRepoSHA), []byte(hostSHA)) == 1
	default:
		return false
	}
}

func (e *Executor) resolveActionWorkdirEnv(
	ctx context.Context,
	cfgSnap ExecutorConfig,
	args map[string]any,
	ws workspace.Workspace,
	hasWS bool,
) (string, map[string]string, *CallResult) {
	explicitWDID := strings.TrimSpace(optionalString(args, "workdir_id", ""))
	wsIDArg := strings.TrimSpace(optionalString(args, "workspace_id", ""))
	wdID := explicitWDID
	if wdID == "" && strings.HasPrefix(wsIDArg, "wd_") {
		wdID = wsIDArg
	}
	if wdID == "" && cfgSnap.Workdirs != nil {
		wtID := ""
		if hasWS && strings.HasPrefix(ws.ID, "wt_") {
			wtID = ws.ID
		} else if strings.HasPrefix(wsIDArg, "wt_") {
			wtID = wsIDArg
		}
		if wtID != "" {
			if parentRes, ok := cfgSnap.Workdirs.(WorkdirParentResolver); ok {
				parentWD, found, err := parentRes.ResolveWorktreeParentWorkdir(ctx, wtID)
				if err != nil {
					res := errorResultWithCode(classifyWorkdirToolError(err), "%s", err.Error())
					return "", nil, &res
				}
				if found {
					wdID = parentWD
				}
			}
		}
	}
	if wdID == "" {
		return "", nil, nil
	}
	if cfgSnap.Workdirs == nil {
		if explicitWDID != "" {
			res := errorResultWithCode(toolspec.ErrCodeInvalidParams, "workdir_id %q specified, but workdir bridge is not enabled on this agent", explicitWDID)
			return "", nil, &res
		}
		return "", nil, nil
	}
	if err := cfgSnap.Workdirs.CheckWorkdirAccess(ctx, wdID); err != nil {
		res := errorResultWithCode(classifyWorkdirToolError(err), "%s", err.Error())
		return "", nil, &res
	}
	spec, err := cfgSnap.Workdirs.ResolveWorkdirSandbox(wdID, strings.TrimSpace(optionalString(args, "repo", "")))
	if err != nil {
		res := errorResultWithCode(classifyWorkdirToolError(err), "resolve workdir %q mounts: %v", wdID, err)
		return "", nil, &res
	}
	var repos map[string]string
	if len(spec.Mounts) > 0 {
		repos = make(map[string]string, len(spec.Mounts))
		for _, m := range spec.Mounts {
			alias := strings.TrimSpace(m.Alias)
			hostRoot := strings.TrimSpace(m.HostRoot)
			if alias == "" || hostRoot == "" {
				continue
			}
			repos[alias] = hostRoot
		}
	}
	return strings.TrimSpace(spec.WorkdirRoot), repos, nil
}

func (e *Executor) runHostExtensionAction(
	ctx context.Context,
	cfgSnap ExecutorConfig,
	ws workspace.Workspace,
	hasWS bool,
	workdirRoot string,
	workdirRepos map[string]string,
	ext ActionExtensionSpec,
	source string,
	params map[string]any,
	dryRunExplicit, dryRunArg, confirm, asyncMode bool,
	timeoutSec int,
) CallResult {
	if err := ValidateActionCommandEntrypoint(ext.Command); err != nil {
		return errorResultWithCode(toolspec.ErrCodeActionParamInvalid, "extension %q rejected: %v", ext.ID, err)
	}
	desc := BuildExtensionDescriptor(ext, "host:"+ext.ID)
	effectiveTier := desc.EffectiveTier(params)

	effectiveDryRun := dryRunArg
	if !dryRunExplicit {
		effectiveDryRun = ext.DefaultDryRun || effectiveTier == "B" || effectiveTier == "C"
	}

	if effectiveTier == "C" && !confirm {
		return errorResultWithCode(toolspec.ErrCodeConfirmRequired,
			"action %q escalated to Tier C (effective_tier=C); re-run with confirm=true after explicit user confirmation",
			"host:"+ext.ID)
	}

	paramSpecs := make(map[string]ActionParamSpec, len(ext.Params))
	paramOrder := make([]string, 0, len(ext.Params))
	var dryRunFlag string
	for _, p := range ext.Params {
		paramSpecs[p.Name] = p
		paramOrder = append(paramOrder, p.Name)
		if strings.EqualFold(p.Name, "dry_run") && p.FlagTrue != "" {
			dryRunFlag = p.FlagTrue
		}
	}

	effectiveParams, err := reconcileActionDryRunParams(paramSpecs, params, effectiveDryRun)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeActionParamInvalid, "%v", err)
	}

	suppressDefaultDryRun := dryRunExplicit && !effectiveDryRun
	paramArgs, err := validateAndBuildActionArgv(paramOrder, paramSpecs, effectiveParams, suppressDefaultDryRun)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeActionParamInvalid, "%v", err)
	}

	argv := make([]string, 0, 1+len(ext.FixedArgs)+len(paramArgs)+2)
	argv = append(argv, ext.Command)
	argv = append(argv, ext.FixedArgs...)
	argv = append(argv, paramArgs...)
	if effectiveDryRun && dryRunFlag != "" && !slices.Contains(argv, dryRunFlag) {
		argv = append(argv, dryRunFlag)
	}
	if effectiveTier == "C" && confirm && !effectiveDryRun && ext.ConfirmFlag != "" && !slices.Contains(argv, ext.ConfirmFlag) {
		argv = append(argv, ext.ConfirmFlag)
	}

	if source == "" {
		source = "host_extension"
	}
	if effectiveDryRun && dryRunFlag == "" && !ext.DefaultDryRun {
		return jsonResultWithTelemetry(map[string]any{
			"ok":             true,
			"action_id":      "host:" + ext.ID,
			"source":         source,
			"status":         "preview",
			"effective_tier": effectiveTier,
			"dry_run":        true,
			"executed":       false,
			"preview_argv":   argv,
		}, toolspec.CallTelemetry{Action: "run_action", Engine: "action_preview"})
	}

	workDir := ""
	wsID := ""
	if hasWS {
		workDir = ws.Root
		wsID = ws.ID
	}
	return e.executeActionProcess(ctx, cfgSnap, actionExecSpec{
		ActionID:       "host:" + ext.ID,
		Source:         source,
		WorkspaceID:    wsID,
		WorkDir:        workDir,
		WorkdirRoot:    workdirRoot,
		WorkdirRepos:   workdirRepos,
		DataDir:        cfgSnap.DataDir,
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
	workdirRoot string,
	workdirRepos map[string]string,
	pb RepoPlaybook,
	params map[string]any,
	dryRunExplicit, dryRunArg, confirm, asyncMode bool,
	timeoutSec int,
) CallResult {
	// Step 1: Lookup host Trust Pin bound to (workspace_root / repo_key, action_id).
	if cfgSnap.Actions == nil {
		return errorResultWithCode(toolspec.ErrCodeActionUntrusted,
			"action %q is untrusted (no trust store configured); run locally: graft-agent action trust %s %s",
			"repo:"+pb.ID, ws.ID, pb.ID)
	}
	pin, pinned := cfgSnap.Actions.LookupTrustPin(ws.Root, ws.Repo, pb.ID)
	if !pinned {
		return errorResultWithCode(toolspec.ErrCodeActionUntrusted,
			"repo script action %q has not been trust-pinned on this host; inspect and trust locally: graft-agent action trust %s %s",
			"repo:"+pb.ID, ws.ID, pb.ID)
	}
	if pin.ScriptRelPath != pb.Execution.Script {
		return errorResultWithCode(toolspec.ErrCodeActionHashMismatch,
			"repo script path for %q changed (pinned=%q, declared=%q); re-inspect and run: graft-agent action trust %s %s",
			pb.ID, pin.ScriptRelPath, pb.Execution.Script, ws.ID, pb.ID)
	}
	if !strings.EqualFold(strings.TrimSpace(pin.Interpreter), strings.TrimSpace(pb.Execution.Interpreter)) {
		return errorResultWithCode(toolspec.ErrCodeActionHashMismatch,
			"repo script interpreter for %q changed (pinned=%q, declared=%q); re-inspect and run: graft-agent action trust %s %s",
			pb.ID, pin.Interpreter, pb.Execution.Interpreter, ws.ID, pb.ID)
	}
	// P1-4: Reject direct execution of Windows script shims when interpreter is omitted.
	if strings.TrimSpace(pin.Interpreter) == "" && IsDisallowedWindowsShimCommand(pin.ScriptRelPath) {
		return errorResultWithCode(toolspec.ErrCodeActionParamInvalid,
			"windows script shim %q cannot be executed directly without an explicit interpreter", pin.ScriptRelPath)
	}
	// P0-1: Verify playbook args_schema has not drifted from the host-trusted pin.
	liveSchemaSHA := CanonicalArgsSchemaSHA256(pb.Execution.ArgsSchema)
	if wantSchemaSHA := strings.ToLower(strings.TrimSpace(pin.ArgsSchemaSHA256)); wantSchemaSHA != "" {
		if len(wantSchemaSHA) != 64 || subtle.ConstantTimeCompare([]byte(liveSchemaSHA), []byte(wantSchemaSHA)) != 1 {
			return errorResultWithCode(toolspec.ErrCodeActionHashMismatch,
				"args_schema for repo script %q changed since trust pinning; re-inspect and run: graft-agent action trust %s %s",
				pb.ID, ws.ID, pb.ID)
		}
	} else if len(pin.ArgsSchema) > 0 {
		pinnedSchemaSHA := CanonicalArgsSchemaSHA256(pin.ArgsSchema)
		if subtle.ConstantTimeCompare([]byte(liveSchemaSHA), []byte(pinnedSchemaSHA)) != 1 {
			return errorResultWithCode(toolspec.ErrCodeActionHashMismatch,
				"args_schema for repo script %q changed since trust pinning; re-inspect and run: graft-agent action trust %s %s",
				pb.ID, ws.ID, pb.ID)
		}
	}

	// Step 2: Safe open (os.OpenRoot + CheckNoSymlinkPrefix + O_NOFOLLOW) and live SHA-256 verification.
	liveSHA, scriptBytes, err := ComputeWorkspaceScriptSHA256(ws.Root, pin.ScriptRelPath)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeActionHashMismatch,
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
		return errorResultWithCode(toolspec.ErrCodeActionHashMismatch,
			"SHA-256 mismatch for repo script %q (current=%s, pinned=%s); script was modified since trust pinning — inspect and re-run: graft-agent action trust %s %s",
			pb.ID, shortGot, shortWant, ws.ID, pb.ID)
	}

	// Step 3: Anti-TOCTOU immutable run-cache copy (<DataDir>/run-cache/<sha256>, 0500 read-only).
	cachedScriptPath, runCacheDir, err := stageVerifiedScriptInRunCache(cfgSnap.DataDir, liveSHA, scriptBytes)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "failed to stage verified script into run-cache: %v", err)
	}

	// Step 4: Strict Schema argv validation against pinned/verified schema.
	activeSchema := pb.Execution.ArgsSchema
	if len(pin.ArgsSchema) > 0 {
		activeSchema = pin.ArgsSchema
	}
	paramOrder := make([]string, 0, len(activeSchema))
	for k := range activeSchema {
		paramOrder = append(paramOrder, k)
	}
	sort.Strings(paramOrder)

	// Step 5: Monotonic EffectiveTier + dry_run default + Tier C confirmation.
	baseTier := protocol.NormalizeActionRiskTier(pin.RiskTier)
	overrides := MergeParamTierOverridesMonotonic(baseTier, pin.ParamTierOverrides, ExtractParamTierOverrides(activeSchema))
	desc := protocol.ActionDescriptor{
		ActionID:           "repo:" + pb.ID,
		Category:           pb.Category,
		BaseTier:           baseTier,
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

	paramSpecs := playbookArgsToParamSpecs(activeSchema)
	effectiveParams, err := reconcileActionDryRunParams(paramSpecs, params, effectiveDryRun)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeActionParamInvalid, "%v", err)
	}

	suppressDefaultDryRun := dryRunExplicit && !effectiveDryRun
	paramArgs, err := validateAndBuildActionArgv(paramOrder, paramSpecs, effectiveParams, suppressDefaultDryRun)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeActionParamInvalid, "%v", err)
	}

	if effectiveTier == "C" && !confirm {
		return errorResultWithCode(toolspec.ErrCodeConfirmRequired,
			"repo action %q requires confirm=true (effective_tier=C)",
			"repo:"+pb.ID)
	}

	hasExplicitDryRunFlag := false
	for name, spec := range paramSpecs {
		if strings.EqualFold(name, "dry_run") && strings.EqualFold(strings.TrimSpace(spec.Type), "bool") && (spec.FlagTrue != "" || spec.Flag != "") {
			hasExplicitDryRunFlag = true
			break
		}
	}
	argv, err := buildRepoScriptArgv(pin.Interpreter, cachedScriptPath, paramArgs, effectiveDryRun && pb.Execution.SupportsDryRun && !hasExplicitDryRunFlag)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeActionParamInvalid, "%v", err)
	}

	if effectiveDryRun && !pb.Execution.SupportsDryRun {
		return jsonResultWithTelemetry(map[string]any{
			"ok":             true,
			"action_id":      "repo:" + pb.ID,
			"source":         "repo_playbook",
			"status":         "preview",
			"sha256":         liveSHA,
			"effective_tier": effectiveTier,
			"dry_run":        true,
			"executed":       false,
			"preview_argv":   argv,
		}, toolspec.CallTelemetry{Action: "run_action", Engine: "action_preview"})
	}

	return e.executeActionProcess(ctx, cfgSnap, actionExecSpec{
		ActionID:       "repo:" + pb.ID,
		Source:         "repo_playbook",
		WorkspaceID:    ws.ID,
		WorkDir:        ws.Root,
		WorkdirRoot:    workdirRoot,
		WorkdirRepos:   workdirRepos,
		DataDir:        cfgSnap.DataDir,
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

func (e *Executor) executeActionProcess(ctx context.Context, cfgSnap ExecutorConfig, spec actionExecSpec) CallResult {
	red := cfgSnap.Redactor
	if red == nil {
		red = redact.NewRedactor()
	}

	env, err := buildScrubbedActionEnv(os.Environ(), spec.AllowedEnvKeys, spec.SecretEnv, spec.DryRun, red, spec.WorkdirRoot, spec.WorkdirRepos)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeActionParamInvalid, "%s", red.RedactString(err.Error()))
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
		// Pre-validate sandbox command creation (fail closed on missing bwrap before spawning async task).
		reqCtx, cancelFn := context.WithTimeout(e.bgCtx, time.Duration(spec.TimeoutSeconds)*time.Second)
		cmd, _, cmdErr := buildActionExecCommand(reqCtx, spec, env, cfgSnap.UnsafeNoSandbox)
		if cmdErr != nil {
			cancelFn()
			release()
			return errorResultWithCode(toolspec.ErrCodeSandboxUnavailable, "%s", red.RedactString(cmdErr.Error()))
		}
		task, busyID, _, resErr := e.tasks.reserveWithConflict(taskKey, spec.WorkspaceID, spec.Argv, cancelFn, true)
		if resErr != nil {
			cancelFn()
			release()
			return errorResultWithCode(toolspec.ErrCodeInternal, "reserve async action task failed: %v", resErr)
		}
		if busyID != "" {
			cancelFn()
			release()
			return errorResultWithCode(toolspec.ErrCodeBusyTask, "workspace %q already has an active background task %q", taskKey, busyID)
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
			status := "ok"
			if killed {
				status = "killed"
			} else if timedOut {
				status = "timed_out"
			} else if exitCode != 0 || execErr != nil {
				status = "error"
			}
			recordActionAuditEvent(cfgSnap.Actions, red, spec, exitCode, dur, status, outText)
		}()

		return jsonResultWithTelemetry(map[string]any{
			"ok":             true,
			"async":          true,
			"status":         taskStatusRunning,
			"source":         spec.Source,
			"task_id":        task.id,
			"workspace_id":   spec.WorkspaceID,
			"action_id":      spec.ActionID,
			"effective_tier": spec.EffectiveTier,
			"dry_run":        spec.DryRun,
			"sha256":         spec.ScriptSHA256,
		}, toolspec.CallTelemetry{
			Action:     "run_action",
			Engine:     "action_async",
			TaskID:     task.id,
			TaskStatus: taskStatusRunning,
			Detached:   true,
		})
	}

	// P1-6: Enforce global execSem concurrency limit on synchronous action execution.
	release, _, slotErrRes, ok := e.acquireExecSlotBounded(ctx, 5*time.Second, "run_action")
	if !ok {
		return slotErrRes
	}
	defer release()

	runCtx, cancel := context.WithTimeout(ctx, time.Duration(spec.TimeoutSeconds)*time.Second)
	defer cancel()

	cmd, engine, cmdErr := buildActionExecCommand(runCtx, spec, env, cfgSnap.UnsafeNoSandbox)
	if cmdErr != nil {
		return errorResultWithCode(toolspec.ErrCodeSandboxUnavailable, "%s", red.RedactString(cmdErr.Error()))
	}

	start := time.Now()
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
			recordActionAuditEvent(cfgSnap.Actions, red, spec, -1, dur, "error", errMsg)
			return errorResultWithCode(toolspec.ErrCodeInternal, "action %q execution failed: %s", spec.ActionID, errMsg)
		}
	}

	outText, totalBytes, truncated := tailBuf.Snapshot()
	outText = red.RedactString(outText)

	auditStatus := "ok"
	resultStatus := taskStatusCompleted
	if timedOut {
		auditStatus = "timed_out"
		resultStatus = taskStatusTimedOut
	} else if exitCode != 0 {
		auditStatus = "error"
		resultStatus = taskStatusFailed
	}
	recordActionAuditEvent(cfgSnap.Actions, red, spec, exitCode, dur, auditStatus, outText)

	payload := map[string]any{
		"ok":             exitCode == 0 && !timedOut,
		"action_id":      spec.ActionID,
		"source":         spec.Source,
		"status":         resultStatus,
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

	errCode := toolspec.ErrCodeOK
	isErr := false
	if timedOut {
		errCode = toolspec.ErrCodeCmdTimeout
		isErr = true
	} else if exitCode != 0 {
		errCode = toolspec.ErrCodeCmdNonZeroExit
		isErr = true
	}
	res := jsonResultWithTelemetry(payload, toolspec.CallTelemetry{
		ErrorCode:  errCode,
		Outcome:    toolspec.OutcomeForErrorCode(errCode),
		Action:     "run_action",
		Engine:     engine,
		ExitCode:   exitCode,
		TotalBytes: totalBytes,
		Truncated:  truncated,
	})
	res.IsError = isErr
	return res
}
