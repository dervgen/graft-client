package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func validatePackageFilter(raw string) error {
	f := strings.TrimSpace(raw)
	if f == "" {
		return nil
	}
	if len(f) > 128 || strings.HasPrefix(f, "-") || strings.ContainsAny(f, "\x00\r\n \t") {
		return fmt.Errorf("invalid package_filter %q", raw)
	}
	return nil
}

func applyPackageFilter(argv []string, runner, pkgFilter string) []string {
	f := strings.TrimSpace(pkgFilter)
	if f == "" || len(argv) == 0 {
		return argv
	}
	switch runner {
	case "pnpm", "turbo", "bun":
		return append([]string{argv[0], "--filter", f}, argv[1:]...)
	case "npm":
		return append([]string{argv[0], "--workspace=" + f}, argv[1:]...)
	case "yarn":
		return append([]string{argv[0], "workspace", f}, argv[1:]...)
	case "cargo":
		return append([]string{argv[0], argv[1], "-p", f}, argv[2:]...)
	default:
		return argv
	}
}

func (e *Executor) execRunTests(ctx context.Context, ws workspace.Workspace, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	runner := strings.ToLower(strings.TrimSpace(optionalString(args, "runner", "auto")))
	if runner == "" {
		runner = "auto"
	}
	pkgFilter := strings.TrimSpace(optionalString(args, "package_filter", ""))
	if err := validatePackageFilter(pkgFilter); err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	targets, err := parseOptionalStringSlice(args, "targets")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	filter := strings.TrimSpace(optionalString(args, "filter", ""))
	race := optionalBool(args, "race", false)
	verbose := optionalBool(args, "verbose", false)
	failFast := optionalBool(args, "fail_fast", false)
	platform := strings.ToLower(strings.TrimSpace(optionalString(args, "platform", "")))
	scheme := strings.TrimSpace(optionalString(args, "scheme", ""))
	destination := strings.TrimSpace(optionalString(args, "destination", ""))

	if runner == "auto" {
		runner = autoDetectTestRunner(ws.Root)
		if runner == "" {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "could not auto-detect test runner in workspace %q; specify runner explicitly or use run_recipe", ws.ID)
		}
	}
	argv, bErr := buildTestArgvWithPlatform(ws.Root, runner, targets, filter, race, verbose, failFast, platform, scheme, destination)
	if bErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", bErr.Error())
	}
	argv = applyPackageFilter(argv, runner, pkgFilter)
	return e.execCategorizedArgv(ctx, ws, args, ceiling, argv, CategoryTest, "run_tests", false)
}

func (e *Executor) execRunCheck(ctx context.Context, ws workspace.Workspace, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	toolOverride := strings.TrimSpace(optionalString(args, "tool", ""))
	targets, err := parseOptionalStringSlice(args, "targets")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	if tErr := validateSemanticTargets(targets); tErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", tErr.Error())
	}
	for _, t := range targets {
		if strings.Contains(t, "=") {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "run_check rejects target %q containing '=' (variable overrides are blocked; use run_recipe for declared Makefile/justfile/Taskfile targets)", t)
		}
	}
	if toolOverride != "" {
		baseTool := strings.TrimSuffix(strings.ToLower(filepath.Base(toolOverride)), ".exe")
		switch baseTool {
		case "make", "gmake", "just", "task":
			recRunner := baseTool
			if recRunner == "gmake" {
				recRunner = "make"
			}
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "run_check does not allow declarative recipe runner %q (variable overrides bypass recipe allowlists); use run_recipe(runner=%q, recipe=...) instead", toolOverride, recRunner)
		}
		argv := buildToolOverrideCheckArgv(baseTool, toolOverride, targets)
		return e.execCategorizedArgv(ctx, ws, args, ceiling, argv, CategoryCheck, "run_check", false)
	}
	checks, err := parseOptionalStringSlice(args, "checks")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	if len(checks) == 0 {
		checks = []string{"all"}
	}
	commands, cErr := buildCheckCommands(ws.Root, checks, targets)
	if cErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", cErr.Error())
	}
	if len(commands) == 1 {
		return e.execCategorizedArgv(ctx, ws, args, ceiling, commands[0], CategoryCheck, "run_check", false)
	}
	return e.execCategorizedSequence(ctx, ws, args, ceiling, commands, CategoryCheck, "run_check")
}

func (e *Executor) execFormatCode(ctx context.Context, ws workspace.Workspace, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	tool := strings.ToLower(strings.TrimSpace(optionalString(args, "tool", "auto")))
	if tool == "" {
		tool = "auto"
	}
	checkOnly := optionalBool(args, "check_only", false)
	paths, err := parseOptionalStringSlice(args, "paths")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	cleanedPaths := make([]string, 0, len(paths))
	for _, p := range paths {
		clean, pErr := workspace.ValidateRelPath(p, true)
		if pErr != nil {
			return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(pErr), "%s", pErr.Error())
		}
		if workspace.IsSensitivePath(clean) && !AllowSensitivePathOrWarn(ctx, clean) {
			return errorResultWithCode(toolspec.ErrCodeSensitivePath, "access to sensitive path %q is blocked", clean)
		}
		if strings.HasPrefix(clean, "-") {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "path %q must not start with '-' (prefix with './' if literal filename)", clean)
		}
		cleanedPaths = append(cleanedPaths, clean)
	}
	if len(cleanedPaths) == 0 {
		cleanedPaths = []string{"."}
	}
	if tool == "auto" {
		tool = autoDetectFormatter(ws.Root)
		if tool == "" {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "could not auto-detect formatter in workspace %q; specify tool explicitly", ws.ID)
		}
	}
	argv, bErr := buildFormatArgv(tool, cleanedPaths, checkOnly)
	if bErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", bErr.Error())
	}
	return e.execCategorizedArgv(ctx, ws, args, ceiling, argv, CategoryCheck, "format_code", false)
}

func (e *Executor) execBuildProject(ctx context.Context, ws workspace.Workspace, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	tool := strings.ToLower(strings.TrimSpace(optionalString(args, "tool", "auto")))
	if tool == "" {
		tool = "auto"
	}
	pkgFilter := strings.TrimSpace(optionalString(args, "package_filter", ""))
	if err := validatePackageFilter(pkgFilter); err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	profile := strings.ToLower(strings.TrimSpace(optionalString(args, "profile", "")))
	if profile != "" && profile != "debug" && profile != "release" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid profile %q: expected debug or release", profile)
	}
	targets, err := parseOptionalStringSlice(args, "targets")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	platform := strings.ToLower(strings.TrimSpace(optionalString(args, "platform", "")))
	scheme := strings.TrimSpace(optionalString(args, "scheme", ""))
	destination := strings.TrimSpace(optionalString(args, "destination", ""))
	if tool == "auto" {
		tool = autoDetectBuildTool(ws.Root)
		if tool == "" {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "could not auto-detect build tool in workspace %q; specify tool explicitly or use run_recipe", ws.ID)
		}
	}
	argv, bErr := buildProjectArgvWithPlatform(ws.Root, tool, targets, profile, platform, scheme, destination)
	if bErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", bErr.Error())
	}
	argv = applyPackageFilter(argv, tool, pkgFilter)
	return e.execCategorizedArgv(ctx, ws, args, ceiling, argv, CategoryBuild, "build_project", false)
}

func (e *Executor) execRunRecipe(ctx context.Context, ws workspace.Workspace, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	runner := strings.ToLower(strings.TrimSpace(optionalString(args, "runner", "")))
	recipe, err := requiredString(args, "recipe")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	recipe = strings.TrimSpace(recipe)
	if recipe == "" || strings.HasPrefix(recipe, "-") || strings.ContainsAny(recipe, "\x00\r\n") {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid recipe name %q", recipe)
	}
	extraArgs, err := parseOptionalStringSlice(args, "args")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}

	var roDeps []ReadOnlyDepMount
	if runner == "just" {
		deps, depCode, depErr := e.resolveJustImportDeps(ctx, ws, args)
		if depErr != nil {
			return errorResultWithCode(depCode, "%s", depErr.Error())
		}
		roDeps = deps
	}
	root, rErr := os.OpenRoot(ws.Root)
	if rErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "open workspace root: %v", rErr)
	}
	probe := probeWorkspaceToolchainWithDeps(ws.Root, root, roDeps)
	taskTargets := probeTaskfileTargets(ws.Root)
	_ = root.Close()

	validateDeclarativeRecipeArgs := func(runnerName string, rawArgs []string) error {
		for _, a := range rawArgs {
			trimmed := strings.TrimSpace(a)
			if trimmed == "" || strings.HasPrefix(trimmed, "-") || strings.Contains(trimmed, "=") || strings.ContainsAny(a, "\x00\r\n") {
				return fmt.Errorf("run_recipe(%s) rejects option/variable argument %q (flags starting with '-' and key=value overrides are blocked)", runnerName, a)
			}
		}
		return nil
	}

	var argv []string
	switch runner {
	case "just":
		if !slices.Contains(probe.JustRecipes, recipe) {
			return errorResultWithCode(toolspec.ErrCodeRecipeNotFound, "recipe %q is not declared in workspace justfile (available: %s)", recipe, strings.Join(probe.JustRecipes, ", "))
		}
		if aErr := validateDeclarativeRecipeArgs("just", extraArgs); aErr != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", aErr.Error())
		}
		argv = append([]string{"just", recipe}, extraArgs...)
	case "make":
		if !slices.Contains(probe.MakeTargets, recipe) {
			return errorResultWithCode(toolspec.ErrCodeRecipeNotFound, "target %q is not declared in workspace Makefile (available: %s)", recipe, strings.Join(probe.MakeTargets, ", "))
		}
		if aErr := validateDeclarativeRecipeArgs("make", extraArgs); aErr != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", aErr.Error())
		}
		argv = append([]string{"make", recipe}, extraArgs...)
	case "task":
		if !slices.Contains(taskTargets, recipe) {
			return errorResultWithCode(toolspec.ErrCodeRecipeNotFound, "task %q is not declared in workspace Taskfile (available: %s)", recipe, strings.Join(taskTargets, ", "))
		}
		if aErr := validateDeclarativeRecipeArgs("task", extraArgs); aErr != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", aErr.Error())
		}
		argv = append([]string{"task", recipe}, extraArgs...)
	case "npm", "pnpm", "yarn", "bun":
		if probe.PackageScripts == nil {
			return errorResultWithCode(toolspec.ErrCodeRecipeNotFound, "workspace has no package.json scripts for runner %q", runner)
		}
		if _, exists := probe.PackageScripts[recipe]; !exists {
			keys := sortedMapKeys(probe.PackageScripts)
			return errorResultWithCode(toolspec.ErrCodeRecipeNotFound, "script %q is not declared in package.json (available: %s)", recipe, strings.Join(keys, ", "))
		}
		argv = []string{runner, "run", recipe}
		if len(extraArgs) > 0 {
			argv = append(argv, "--")
			argv = append(argv, extraArgs...)
		}
		if pkgFilter := strings.TrimSpace(optionalString(args, "package_filter", "")); pkgFilter != "" {
			if pfErr := validatePackageFilter(pkgFilter); pfErr != nil {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", pfErr.Error())
			}
			argv = applyPackageFilter(argv, runner, pkgFilter)
		}
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported recipe runner %q: expected just, make, task, npm, pnpm, yarn, or bun", runner)
	}
	return e.execCategorizedArgv(ctx, ws, args, ceiling, argv, CategoryBuild, "run_recipe", false)
}

func (e *Executor) execManageDeps(ctx context.Context, ws workspace.Workspace, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	action := strings.ToLower(strings.TrimSpace(optionalString(args, "action", "")))
	if action == "" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"action\" is required")
	}
	ecosystem := strings.ToLower(strings.TrimSpace(optionalString(args, "ecosystem", "auto")))
	if ecosystem == "" {
		ecosystem = "auto"
	}
	offline := optionalBool(args, "offline", true)
	if ecosystem == "auto" {
		ecosystem = autoDetectDepsEcosystem(ws.Root)
		if ecosystem == "" {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "could not auto-detect dependency ecosystem in workspace %q; specify ecosystem explicitly", ws.ID)
		}
	}
	argv, bErr := buildDepsArgv(ecosystem, action, offline)
	if bErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", bErr.Error())
	}
	if pkgFilter := strings.TrimSpace(optionalString(args, "package_filter", "")); pkgFilter != "" {
		if pfErr := validatePackageFilter(pkgFilter); pfErr != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", pfErr.Error())
		}
		argv = applyPackageFilter(argv, ecosystem, pkgFilter)
	}
	// Issue #177: allow controlled, script-free host-side Go module download when
	// ecosystem=go, action=sync_locked, offline=false so warmed read-only GOMODCACHE
	// serves subsequent offline bwrap test/build runs without granting network access to tests.
	if ecosystem == "go" && action == "sync_locked" && !offline {
		return e.execControlledGoModDownload(ctx, ws, args, ceiling, argv)
	}
	// Mirror the same controlled host-side prewarm for pnpm lockfiles so offline bwrap
	// installs/builds read the warmed content-addressable store and Corepack cache read-only.
	if ecosystem == "pnpm" && action == "sync_locked" && !offline {
		return e.execControlledPnpmSync(ctx, ws, args, ceiling, argv)
	}
	if ecosystem == "pnpm" && offline {
		if storeDir, _ := resolvePnpmCacheDirs(e.cfgSnapshot()); storeDir != "" {
			ensurePnpmStoreExecModesNormalizedOnce(storeDir)
		}
	}
	return e.execCategorizedArgv(ctx, ws, args, ceiling, argv, CategoryDeps, "manage_deps", false)
}

func (e *Executor) execRunCustom(ctx context.Context, ws workspace.Workspace, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	alias, err := requiredString(args, "name")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	alias = strings.TrimSpace(alias)
	if alias == "" || strings.ContainsAny(alias, `/\`) || strings.ContainsRune(alias, '\x00') {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid custom command name %q", alias)
	}
	extraArgs, err := parseOptionalStringSlice(args, "args")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	cfgSnap := e.cfgSnapshot()
	var matched *CustomCommandSpec
	for i := range cfgSnap.CustomCommands {
		if cfgSnap.CustomCommands[i].Name == alias {
			matched = &cfgSnap.CustomCommands[i]
			break
		}
	}
	if matched == nil {
		names := make([]string, 0, len(cfgSnap.CustomCommands))
		for _, c := range cfgSnap.CustomCommands {
			names = append(names, c.Name)
		}
		if len(names) == 0 {
			return errorResultWithCode(toolspec.ErrCodeCustomCmdNotFound, "custom command %q is not registered in agent.json custom_commands[] (none configured)", alias)
		}
		return errorResultWithCode(toolspec.ErrCodeCustomCmdNotFound, "custom command %q is not registered (available: %s)", alias, strings.Join(names, ", "))
	}
	if vErr := ValidateCustomCommands([]CustomCommandSpec{*matched}); vErr != nil {
		return errorResultWithCode(toolspec.ErrCodeCmdAllowlist, "%s", vErr.Error())
	}
	argv := append([]string{matched.Name}, extraArgs...)
	return e.execCategorizedArgv(ctx, ws, args, ceiling, argv, "", "run_custom", true)
}

func (e *Executor) execTaskCancel(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	wsID := strings.TrimSpace(optionalString(args, "workspace_id", ""))
	runner := strings.ToLower(strings.TrimSpace(optionalString(args, "runner", "auto")))
	if runner == "" {
		runner = "auto"
	}
	if runner != "auto" && runner != "local" && runner != "ssh" && runner != "colab" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported runner %q: expected auto, local, ssh, or colab", runner)
	}
	if runner == "local" && wsID == "" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"workspace_id\" is required when runner='local'")
	}

	var snap toolspec.WorkspaceSnapshot
	if wsID != "" {
		ws, _, err := e.resolveWorkspaceByID(ctx, wsID, args)
		if err != nil {
			res := errorResultWithCode(classifyWorkspaceLookupError(err), "%s", err.Error())
			res.Telemetry.Workspace = toolspec.WorkspaceSnapshot{ID: wsID}
			res.Telemetry.Action = "task_cancel"
			return res
		}
		wsID = ws.ID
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
			res := errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: workspace %q mode %q does not allow task_cancel (exec)", ws.ID, ws.Mode)
			res.Telemetry.Workspace = snap
			res.Telemetry.Action = "task_cancel"
			return res
		}
	}

	var matchedEngine string
	res := e.execTaskKillByLookup(ctx, args, wsID, func(taskID string) (*commandTask, bool) {
		switch runner {
		case "local":
			t, ok := e.tasks.Get(wsID, taskID)
			if ok {
				matchedEngine = "sandbox"
			}
			return t, ok
		case "ssh":
			t, ok := e.tasks.GetByPrefix("ssh:", taskID)
			if !ok || t.sourceWSID != wsID {
				return nil, false
			}
			matchedEngine = "ssh"
			return t, true
		case "colab":
			t, ok := e.tasks.GetByPrefix("colab:", taskID)
			if !ok || t.sourceWSID != wsID {
				return nil, false
			}
			matchedEngine = "colab"
			return t, true
		default:
			if wsID != "" {
				if t, ok := e.tasks.Get(wsID, taskID); ok {
					matchedEngine = "sandbox"
					return t, true
				}
			}
			if t, ok := e.tasks.GetByPrefix("action:", taskID); ok && t.sourceWSID == wsID {
				matchedEngine = "action_async"
				return t, true
			}
			if t, ok := e.tasks.GetByPrefix("ssh:", taskID); ok && t.sourceWSID == wsID {
				matchedEngine = "ssh"
				return t, true
			}
			if t, ok := e.tasks.GetByPrefix("colab:", taskID); ok && t.sourceWSID == wsID {
				matchedEngine = "colab"
				return t, true
			}
			return nil, false
		}
	})
	if wsID != "" {
		res.Telemetry.Workspace = snap
	}
	res.Telemetry.Action = "task_cancel"
	if matchedEngine != "" {
		res.Telemetry.Engine = matchedEngine
	}
	return res
}

func (e *Executor) execCategorizedArgv(
	ctx context.Context,
	ws workspace.Workspace,
	args map[string]any,
	ceiling workspace.PermissionMode,
	argv []string,
	category CommandCategory,
	toolLabel string,
	skipCategoryCheck bool,
) CallResult {
	cfgSnap := e.cfgSnapshot()
	if !skipCategoryCheck {
		profiles := cfgSnap.CommandProfiles
		if profiles == nil {
			profiles = DefaultEnabledProfileIDs()
		}
		if err := ValidateCommandForCategory(ws.Root, argv, category, profiles, cfgSnap.CustomCommands); err != nil {
			return errorResultWithCode(classifyCategoryValidationErr(err), "%s", err.Error())
		}
	}
	// Preserve explicit agent.json allowed_commands tightening if configured.
	// Applies uniformly across all tools including skipCategoryCheck paths (run_custom,
	// package_publish) and relative wrapper scripts (./gradlew, ./mvnw) per RFC-0028.
	if len(cfgSnap.AllowedCommands) > 0 {
		if err := validateExplicitAllowedCommand(argv, cfgSnap.AllowedCommands); err != nil {
			return errorResultWithCode(toolspec.ErrCodeCmdAllowlist, "%s", err.Error())
		}
	}

	waitSec, timeoutSec := e.resolveWaitAndTimeout(args, int(defaultCmdTimeout.Seconds()), hardCmdMaxSeconds)
	queueStart := time.Now()
	queueDeadline := queueStart.Add(time.Duration(waitSec) * time.Second)
	var busyWaitDeadline time.Time
	if waitSec > 0 {
		busyWaitDeadline = queueStart.Add(minDuration(time.Duration(waitSec)*time.Second, maxBusyTaskWait))
	}

	res, errRes, ok := e.reserveRunCommandTask(ctx, ws.ID, args, argv, ceiling, waitSec, timeoutSec, queueDeadline, busyWaitDeadline)
	if !ok {
		return errRes
	}
	queueWaitMS := time.Since(queueStart).Milliseconds()
	engine := e.commandEngine()
	remWait := max(time.Duration(0), time.Until(queueDeadline))
	if waitSec == 0 {
		res.task.markDetachedIfRunning()
	}
	callID, ctxTool := CallMetaFromContext(ctx)
	if ctxTool == "" {
		ctxTool = toolLabel
	}
	e.tasks.trackRunning(res.task, callID, ctxTool)
	go func() {
		defer e.tasks.finishWG(res.task)
		completed := false
		defer func() {
			if r := recover(); r != nil && !completed {
				if e.cfg.Metrics != nil {
					e.cfg.Metrics.PanicsTotal.Inc(toolLabel)
				}
				if e.cfg.Logger != nil {
					e.cfg.Logger.Error("panic in categorized command runner", "tool", toolLabel, "workspace_id", ws.ID, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
				}
				e.tasks.Complete(res.task, commandExecResult{}, fmt.Errorf("internal panic in %s: %v", toolLabel, r), res.releaseSlot)
			}
			res.taskCancel()
			res.releaseSlot()
		}()
		cmdRes, runErr := runSandboxedCommandWithWorkdir(res.taskCtx, cfgSnap, res.wsRoot, res.primaryMount, res.roDeps, res.workdirSpec, argv, res.task.outBuf)
		if runErr == nil && cfgSnap.MaxWorkspaceBytes > 0 {
			used, sizeErr := workspace.DirSizeBytesChecked(res.wsRoot)
			if sizeErr != nil {
				runErr = fmt.Errorf("workspace %q quota audit failed (unreadable path): %w", ws.ID, sizeErr)
			} else if used > cfgSnap.MaxWorkspaceBytes {
				runErr = fmt.Errorf("workspace %q reached %d bytes, exceeding per-workspace quota (%d bytes)", ws.ID, used, cfgSnap.MaxWorkspaceBytes)
			}
		}
		e.tasks.Complete(res.task, cmdRes, runErr, res.releaseSlot)
		completed = true
		if e.cfg.Metrics != nil {
			finalSnap := res.task.snapshot()
			e.cfg.Metrics.ExecTasksTotal.Inc(finalSnap.Status, strconv.FormatBool(res.task.wasDetached()))
		}
	}()
	out := e.awaitOrDetachTaskDuration(ctx, ws.ID, res.task, res.taskCancel, toolLabel, remWait, timeoutSec, engine, queueWaitMS, waitSec >= timeoutSec && remWait > 0)
	out.Telemetry.Action = toolLabel
	return out
}

func (e *Executor) execCategorizedSequence(
	ctx context.Context,
	ws workspace.Workspace,
	args map[string]any,
	ceiling workspace.PermissionMode,
	commands [][]string,
	category CommandCategory,
	toolLabel string,
) CallResult {
	cfgSnap := e.cfgSnapshot()
	profiles := cfgSnap.CommandProfiles
	if profiles == nil {
		profiles = DefaultEnabledProfileIDs()
	}
	for _, argv := range commands {
		if err := ValidateCommandForCategory(ws.Root, argv, category, profiles, cfgSnap.CustomCommands); err != nil {
			return errorResultWithCode(classifyCategoryValidationErr(err), "%s", err.Error())
		}
		if len(cfgSnap.AllowedCommands) > 0 {
			if err := validateExplicitAllowedCommand(argv, cfgSnap.AllowedCommands); err != nil {
				return errorResultWithCode(toolspec.ErrCodeCmdAllowlist, "%s", err.Error())
			}
		}
	}
	displayArgv := make([]string, 0, len(commands))
	for _, c := range commands {
		displayArgv = append(displayArgv, strings.Join(c, " "))
	}

	waitSec, timeoutSec := e.resolveWaitAndTimeout(args, int(defaultCmdTimeout.Seconds()), hardCmdMaxSeconds)
	queueStart := time.Now()
	queueDeadline := queueStart.Add(time.Duration(waitSec) * time.Second)
	var busyWaitDeadline time.Time
	if waitSec > 0 {
		busyWaitDeadline = queueStart.Add(minDuration(time.Duration(waitSec)*time.Second, maxBusyTaskWait))
	}
	res, errRes, ok := e.reserveRunCommandTask(ctx, ws.ID, args, displayArgv, ceiling, waitSec, timeoutSec, queueDeadline, busyWaitDeadline)
	if !ok {
		return errRes
	}
	queueWaitMS := time.Since(queueStart).Milliseconds()
	engine := e.commandEngine()
	remWait := max(time.Duration(0), time.Until(queueDeadline))
	if waitSec == 0 {
		res.task.markDetachedIfRunning()
	}
	callID, ctxTool := CallMetaFromContext(ctx)
	if ctxTool == "" {
		ctxTool = toolLabel
	}
	e.tasks.trackRunning(res.task, callID, ctxTool)
	go func() {
		defer e.tasks.finishWG(res.task)
		completed := false
		defer func() {
			if r := recover(); r != nil && !completed {
				e.tasks.Complete(res.task, commandExecResult{}, fmt.Errorf("internal panic in %s: %v", toolLabel, r), res.releaseSlot)
			}
			res.taskCancel()
			res.releaseSlot()
		}()
		start := time.Now()
		var lastRes commandExecResult
		var finalErr error
		firstNonZero := 0
		for _, argv := range commands {
			_, _ = fmt.Fprintf(res.task.outBuf, "\n==> %s\n", strings.Join(argv, " "))
			stepRes, stepErr := runSandboxedCommandWithWorkdir(res.taskCtx, cfgSnap, res.wsRoot, res.primaryMount, res.roDeps, res.workdirSpec, argv, res.task.outBuf)
			if stepErr != nil {
				finalErr = stepErr
				break
			}
			lastRes = stepRes
			if stepRes.ExitCode != 0 && firstNonZero == 0 {
				firstNonZero = stepRes.ExitCode
			}
			if stepRes.TimedOut || stepRes.Killed {
				break
			}
		}
		lastRes.DurationMS = time.Since(start).Milliseconds()
		if firstNonZero != 0 {
			lastRes.ExitCode = firstNonZero
		}
		e.tasks.Complete(res.task, lastRes, finalErr, res.releaseSlot)
		completed = true
		if e.cfg.Metrics != nil {
			finalSnap := res.task.snapshot()
			e.cfg.Metrics.ExecTasksTotal.Inc(finalSnap.Status, strconv.FormatBool(res.task.wasDetached()))
		}
	}()
	out := e.awaitOrDetachTaskDuration(ctx, ws.ID, res.task, res.taskCancel, toolLabel, remWait, timeoutSec, engine, queueWaitMS, waitSec >= timeoutSec && remWait > 0)
	out.Telemetry.Action = toolLabel
	return out
}

func classifyCategoryValidationErr(err error) toolspec.ErrorCode {
	if err == nil {
		return toolspec.ErrCodeOK
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "not in allowlisted profiles for category") || strings.Contains(msg, "not allowlisted for category") {
		return toolspec.ErrCodeCategoryDenied
	}
	return toolspec.ErrCodeCmdAllowlist
}
