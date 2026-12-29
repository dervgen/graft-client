package tools

import (
	"bytes"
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

	root, rErr := os.OpenRoot(ws.Root)
	if rErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "open workspace root: %v", rErr)
	}
	probe := probeWorkspaceToolchain(ws.Root, root)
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
		ws, err := e.cfg.Registry.Get(wsID)
		if err != nil {
			res := errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error())
			res.Telemetry.Workspace = toolspec.WorkspaceSnapshot{ID: wsID}
			res.Telemetry.Action = "task_cancel"
			return res
		}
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

func fileExistsInWS(wsRoot, rel string) bool {
	_, err := os.Lstat(filepath.Join(wsRoot, rel))
	return err == nil
}

func autoDetectTestRunner(wsRoot string) string {
	switch {
	case fileExistsInWS(wsRoot, "MODULE.bazel") || fileExistsInWS(wsRoot, "WORKSPACE.bazel") || fileExistsInWS(wsRoot, "WORKSPACE"):
		return "bazel"
	case fileExistsInWS(wsRoot, "go.mod"):
		return "go"
	case fileExistsInWS(wsRoot, "Cargo.toml"):
		return "cargo"
	case fileExistsInWS(wsRoot, "pyproject.toml") || fileExistsInWS(wsRoot, "pytest.ini"):
		return "pytest"
	case fileExistsInWS(wsRoot, "package.json"):
		if fileExistsInWS(wsRoot, "jest.config.js") || fileExistsInWS(wsRoot, "jest.config.ts") || fileExistsInWS(wsRoot, "jest.config.cjs") {
			return "jest"
		}
		if fileExistsInWS(wsRoot, ".mocharc.json") || fileExistsInWS(wsRoot, ".mocharc.js") || fileExistsInWS(wsRoot, ".mocharc.yml") {
			return "mocha"
		}
		return "vitest"
	case fileExistsInWS(wsRoot, "CMakeLists.txt"):
		return "ctest"
	case fileExistsInWS(wsRoot, "gradlew"):
		return "gradle"
	case fileExistsInWS(wsRoot, "mvnw"):
		return "maven"
	case fileExistsInWS(wsRoot, "pubspec.yaml"):
		if isFlutterProject(wsRoot) {
			return "flutter"
		}
		return "dart"
	case hasXcodeProject(wsRoot):
		return "xcodebuild"
	case fileExistsInWS(wsRoot, "Package.swift"):
		return "swift"
	case hasDotnetProject(wsRoot):
		return "dotnet"
	case hasMSBuildProject(wsRoot):
		return "msbuild"
	case fileExistsInWS(wsRoot, "build.zig"):
		return "zig"
	case fileExistsInWS(wsRoot, "mix.exs"):
		return "mix"
	default:
		return ""
	}
}

func validateSemanticTargets(targets []string) error {
	for _, t := range targets {
		if strings.ContainsAny(t, "\x00\r\n") {
			return fmt.Errorf("target %q contains control characters", t)
		}
		if strings.HasPrefix(t, "-") {
			return fmt.Errorf("target %q must not start with '-' (flags are not allowed in semantic targets)", t)
		}
	}
	return nil
}

func buildTestArgv(wsRoot, runner string, targets []string, filter string, race, verbose, failFast bool) ([]string, error) {
	if strings.ContainsAny(filter, "\x00\r\n") {
		return nil, fmt.Errorf("filter contains control characters")
	}
	if err := validateSemanticTargets(targets); err != nil {
		return nil, err
	}
	if runner == "cargo" && strings.HasPrefix(filter, "-") {
		return nil, fmt.Errorf("cargo filter %q must not start with '-'", filter)
	}
	switch runner {
	case "go":
		argv := []string{"go", "test"}
		if race {
			argv = append(argv, "-race")
		}
		if verbose {
			argv = append(argv, "-v")
		}
		if failFast {
			argv = append(argv, "-failfast")
		}
		if filter != "" {
			argv = append(argv, "-run", filter)
		}
		if len(targets) == 0 {
			targets = []string{"./..."}
		}
		return append(argv, targets...), nil
	case "pytest":
		argv := []string{"pytest"}
		if verbose {
			argv = append(argv, "-v")
		}
		if failFast {
			argv = append(argv, "-x")
		}
		if filter != "" {
			argv = append(argv, "-k", filter)
		}
		return append(argv, targets...), nil
	case "vitest":
		argv := []string{"vitest", "run"}
		if failFast {
			argv = append(argv, "--bail=1")
		}
		if filter != "" {
			argv = append(argv, "-t", filter)
		}
		return append(argv, targets...), nil
	case "jest":
		argv := []string{"jest"}
		if verbose {
			argv = append(argv, "--verbose")
		}
		if failFast {
			argv = append(argv, "--bail")
		}
		if filter != "" {
			argv = append(argv, "-t", filter)
		}
		return append(argv, targets...), nil
	case "mocha":
		argv := []string{"mocha"}
		if failFast {
			argv = append(argv, "--bail")
		}
		if filter != "" {
			argv = append(argv, "--grep", filter)
		}
		return append(argv, targets...), nil
	case "pnpm", "npm", "yarn", "bun":
		argv := []string{runner, "test"}
		if len(targets) > 0 || filter != "" {
			argv = append(argv, "--")
			argv = append(argv, targets...)
			if filter != "" {
				argv = append(argv, filter)
			}
		}
		return argv, nil
	case "turbo":
		argv := []string{"turbo", "run", "test"}
		return append(argv, targets...), nil
	case "cargo":
		argv := []string{"cargo", "test"}
		if len(targets) > 0 {
			argv = append(argv, targets...)
		}
		if filter != "" {
			argv = append(argv, filter)
		}
		return argv, nil
	case "ctest":
		argv := []string{"ctest", "--output-on-failure"}
		if verbose {
			argv = append(argv, "-V")
		}
		if failFast {
			argv = append(argv, "--stop-on-failure")
		}
		if filter != "" {
			argv = append(argv, "-R", filter)
		}
		return append(argv, targets...), nil
	case "bazel", "bazelisk":
		argv := []string{runner, "test"}
		if filter != "" {
			argv = append(argv, "--test_filter="+filter)
		}
		if len(targets) == 0 {
			targets = []string{"//..."}
		}
		return append(argv, targets...), nil
	case "dotnet":
		argv := []string{"dotnet", "test"}
		if filter != "" {
			argv = append(argv, "--filter", filter)
		}
		return append(argv, targets...), nil
	case "gradle":
		bin := "gradle"
		if fileExistsInWS(wsRoot, "gradlew") {
			bin = "./gradlew"
		}
		argv := []string{bin, "test"}
		if filter != "" {
			argv = append(argv, "--tests", filter)
		}
		return argv, nil
	case "maven":
		bin := "mvn"
		if fileExistsInWS(wsRoot, "mvnw") {
			bin = "./mvnw"
		}
		argv := []string{bin, "test"}
		if filter != "" {
			argv = append(argv, "-Dtest="+filter)
		}
		return argv, nil
	case "rspec":
		argv := []string{"rspec"}
		if failFast {
			argv = append(argv, "--fail-fast")
		}
		if filter != "" {
			argv = append(argv, "-e", filter)
		}
		return append(argv, targets...), nil
	case "phpunit":
		argv := []string{"phpunit"}
		if filter != "" {
			argv = append(argv, "--filter", filter)
		}
		return append(argv, targets...), nil
	case "dart", "flutter":
		argv := []string{runner, "test"}
		if filter != "" {
			argv = append(argv, "--name", filter)
		}
		return append(argv, targets...), nil
	case "swift":
		argv := []string{"swift", "test"}
		if filter != "" {
			argv = append(argv, "--filter", filter)
		}
		return argv, nil
	case "zig":
		return append([]string{"zig", "build", "test"}, targets...), nil
	case "mix":
		return append([]string{"mix", "test"}, targets...), nil
	default:
		return nil, fmt.Errorf("unsupported test runner %q", runner)
	}
}

func buildCheckCommands(wsRoot string, checks, targets []string) ([][]string, error) {
	if err := validateSemanticTargets(targets); err != nil {
		return nil, err
	}
	want := make(map[string]bool, len(checks))
	for _, c := range checks {
		norm := strings.ToLower(strings.TrimSpace(c))
		switch norm {
		case "all", "fmt_check", "lint", "typecheck", "vet", "security":
			want[norm] = true
		default:
			return nil, fmt.Errorf("unsupported check category %q", c)
		}
	}
	isAll := want["all"]
	var cmds [][]string
	if fileExistsInWS(wsRoot, "go.mod") {
		pkgs := targets
		if len(pkgs) == 0 {
			pkgs = []string{"./..."}
		}
		if isAll || want["fmt_check"] {
			cmds = append(cmds, []string{"gofmt", "-l", "."})
		}
		if isAll || want["vet"] {
			cmds = append(cmds, append([]string{"go", "vet"}, pkgs...))
		}
		if isAll || want["lint"] {
			cmds = append(cmds, append([]string{"golangci-lint", "run"}, pkgs...))
		}
		if want["security"] {
			cmds = append(cmds, append([]string{"govulncheck"}, pkgs...))
		}
	}
	if fileExistsInWS(wsRoot, "pubspec.yaml") {
		if isAll || want["lint"] || want["typecheck"] {
			analyzer := "dart"
			if isFlutterProject(wsRoot) {
				analyzer = "flutter"
			}
			cmds = append(cmds, append([]string{analyzer, "analyze"}, targets...))
		}
	}
	if fileExistsInWS(wsRoot, "pyproject.toml") {
		paths := targets
		if len(paths) == 0 {
			paths = []string{"."}
		}
		if isAll || want["lint"] {
			cmds = append(cmds, append([]string{"ruff", "check"}, paths...))
		}
		if isAll || want["fmt_check"] {
			cmds = append(cmds, append([]string{"ruff", "format", "--check"}, paths...))
		}
		if isAll || want["typecheck"] {
			cmds = append(cmds, append([]string{"mypy"}, paths...))
		}
	}
	if fileExistsInWS(wsRoot, "package.json") {
		if isAll || want["typecheck"] {
			cmds = append(cmds, []string{"tsc", "--noEmit"})
		}
		if isAll || want["lint"] {
			cmds = append(cmds, []string{"eslint", "."})
		}
		if want["fmt_check"] {
			cmds = append(cmds, []string{"prettier", "--check", "."})
		}
	}
	if fileExistsInWS(wsRoot, "Cargo.toml") {
		if isAll || want["fmt_check"] {
			cmds = append(cmds, []string{"rustfmt", "--check"})
		}
		if isAll || want["lint"] {
			cmds = append(cmds, []string{"cargo", "clippy", "--all-targets"})
		}
	}
	if len(cmds) == 0 {
		return nil, fmt.Errorf("no default static checks matched workspace manifests; specify 'tool' explicitly")
	}
	return cmds, nil
}

func autoDetectFormatter(wsRoot string) string {
	switch {
	case fileExistsInWS(wsRoot, "go.mod"):
		return "gofmt"
	case fileExistsInWS(wsRoot, "pyproject.toml"):
		return "ruff"
	case fileExistsInWS(wsRoot, "Cargo.toml"):
		return "rustfmt"
	case fileExistsInWS(wsRoot, "package.json"):
		if fileExistsInWS(wsRoot, "biome.json") {
			return "biome"
		}
		return "prettier"
	case fileExistsInWS(wsRoot, ".clang-format"):
		return "clang-format"
	default:
		return ""
	}
}

func buildFormatArgv(tool string, paths []string, checkOnly bool) ([]string, error) {
	switch tool {
	case "gofmt":
		if checkOnly {
			return append([]string{"gofmt", "-l"}, paths...), nil
		}
		return append([]string{"gofmt", "-s", "-w"}, paths...), nil
	case "ruff":
		if checkOnly {
			return append([]string{"ruff", "format", "--check"}, paths...), nil
		}
		return append([]string{"ruff", "format"}, paths...), nil
	case "black":
		if checkOnly {
			return append([]string{"black", "--check"}, paths...), nil
		}
		return append([]string{"black"}, paths...), nil
	case "prettier":
		if checkOnly {
			return append([]string{"prettier", "--check"}, paths...), nil
		}
		return append([]string{"prettier", "--write"}, paths...), nil
	case "biome":
		if checkOnly {
			return append([]string{"biome", "format"}, paths...), nil
		}
		return append([]string{"biome", "format", "--write"}, paths...), nil
	case "rustfmt":
		if checkOnly {
			return append([]string{"rustfmt", "--check"}, paths...), nil
		}
		return append([]string{"rustfmt"}, paths...), nil
	case "clang-format":
		if checkOnly {
			return append([]string{"clang-format", "--dry-run", "--Werror"}, paths...), nil
		}
		return append([]string{"clang-format", "-i"}, paths...), nil
	case "ktlint":
		if checkOnly {
			return append([]string{"ktlint"}, paths...), nil
		}
		return append([]string{"ktlint", "-F"}, paths...), nil
	case "dotnet":
		if checkOnly {
			return []string{"dotnet", "format", "--verify-no-changes"}, nil
		}
		return []string{"dotnet", "format"}, nil
	default:
		return nil, fmt.Errorf("unsupported formatter %q", tool)
	}
}

func autoDetectBuildTool(wsRoot string) string {
	switch {
	case fileExistsInWS(wsRoot, "MODULE.bazel") || fileExistsInWS(wsRoot, "WORKSPACE.bazel") || fileExistsInWS(wsRoot, "WORKSPACE"):
		return "bazel"
	case fileExistsInWS(wsRoot, "go.mod"):
		return "go"
	case fileExistsInWS(wsRoot, "Cargo.toml"):
		return "cargo"
	case fileExistsInWS(wsRoot, "CMakeLists.txt"):
		return "cmake"
	case fileExistsInWS(wsRoot, "build.ninja"):
		return "ninja"
	case fileExistsInWS(wsRoot, "gradlew"):
		return "gradle"
	case fileExistsInWS(wsRoot, "mvnw"):
		return "maven"
	case fileExistsInWS(wsRoot, "src-tauri/tauri.conf.json"):
		return "tauri"
	case fileExistsInWS(wsRoot, "pubspec.yaml") && isFlutterProject(wsRoot):
		return "flutter"
	case hasXcodeProject(wsRoot):
		return "xcodebuild"
	case fileExistsInWS(wsRoot, "package.json"):
		return "tsc"
	case fileExistsInWS(wsRoot, "Package.swift"):
		return "swift"
	case hasDotnetProject(wsRoot):
		return "dotnet"
	case hasMSBuildProject(wsRoot):
		return "msbuild"
	case fileExistsInWS(wsRoot, "build.zig"):
		return "zig"
	default:
		return ""
	}
}

func buildProjectArgv(wsRoot, tool string, targets []string, profile string) ([]string, error) {
	if err := validateSemanticTargets(targets); err != nil {
		return nil, err
	}
	switch tool {
	case "go":
		if len(targets) == 0 {
			targets = []string{"./..."}
		}
		return append([]string{"go", "build"}, targets...), nil
	case "bazel", "bazelisk":
		argv := []string{tool, "build"}
		switch profile {
		case "release":
			argv = append(argv, "-c", "opt")
		case "debug":
			argv = append(argv, "-c", "dbg")
		}
		if len(targets) == 0 {
			targets = []string{"//..."}
		}
		return append(argv, targets...), nil
	case "cmake":
		dir := "build"
		if len(targets) > 0 {
			dir = targets[0]
		}
		argv := []string{"cmake", "--build", dir}
		switch profile {
		case "release":
			argv = append(argv, "--config", "Release")
		case "debug":
			argv = append(argv, "--config", "Debug")
		}
		return argv, nil
	case "ninja", "meson", "esbuild", "maturin", "nvcc":
		return append([]string{tool}, targets...), nil
	case "cargo":
		argv := []string{"cargo", "build"}
		if profile == "release" {
			argv = append(argv, "--release")
		}
		return append(argv, targets...), nil
	case "tsc":
		return append([]string{"tsc"}, targets...), nil
	case "vite":
		return append([]string{"vite", "build"}, targets...), nil
	case "pnpm", "npm", "yarn", "bun":
		argv := []string{tool, "run", "build"}
		if len(targets) > 0 {
			argv = append(argv, "--")
			argv = append(argv, targets...)
		}
		return argv, nil
	case "turbo":
		return append([]string{"turbo", "run", "build"}, targets...), nil
	case "dotnet":
		argv := []string{"dotnet", "build"}
		switch profile {
		case "release":
			argv = append(argv, "-c", "Release")
		case "debug":
			argv = append(argv, "-c", "Debug")
		}
		return append(argv, targets...), nil
	case "gradle":
		bin := "gradle"
		if fileExistsInWS(wsRoot, "gradlew") {
			bin = "./gradlew"
		}
		return append([]string{bin, "build"}, targets...), nil
	case "maven":
		bin := "mvn"
		if fileExistsInWS(wsRoot, "mvnw") {
			bin = "./mvnw"
		}
		return append([]string{bin, "package", "-DskipTests"}, targets...), nil
	case "swift":
		argv := []string{"swift", "build"}
		if profile == "release" {
			argv = append(argv, "-c", "release")
		}
		return argv, nil
	case "zig":
		return append([]string{"zig", "build"}, targets...), nil
	default:
		return nil, fmt.Errorf("unsupported build tool %q", tool)
	}
}

func autoDetectDepsEcosystem(wsRoot string) string {
	switch {
	case fileExistsInWS(wsRoot, "go.mod"):
		return "go"
	case fileExistsInWS(wsRoot, "pnpm-lock.yaml"):
		return "pnpm"
	case fileExistsInWS(wsRoot, "yarn.lock"):
		return "yarn"
	case fileExistsInWS(wsRoot, "bun.lock") || fileExistsInWS(wsRoot, "bun.lockb"):
		return "bun"
	case fileExistsInWS(wsRoot, "package.json"):
		return "npm"
	case fileExistsInWS(wsRoot, "uv.lock"):
		return "uv"
	case fileExistsInWS(wsRoot, "pyproject.toml"):
		return "python"
	case fileExistsInWS(wsRoot, "Cargo.toml"):
		return "cargo"
	case fileExistsInWS(wsRoot, "MODULE.bazel"):
		return "bazel"
	default:
		return ""
	}
}

func buildDepsArgv(ecosystem, action string, offline bool) ([]string, error) {
	switch ecosystem {
	case "go":
		switch action {
		case "check", "verify":
			return []string{"go", "mod", "verify"}, nil
		case "list_outdated":
			return []string{"go", "list", "-m", "all"}, nil
		case "sync_locked":
			return []string{"go", "mod", "download"}, nil
		}
	case "pnpm":
		switch action {
		case "check", "verify":
			return []string{"pnpm", "list", "--depth=0"}, nil
		case "list_outdated":
			return []string{"pnpm", "outdated"}, nil
		case "sync_locked":
			if offline {
				return []string{"pnpm", "install", "--frozen-lockfile", "--offline", "--ignore-scripts"}, nil
			}
			return []string{"pnpm", "fetch", "--frozen-lockfile", "--ignore-scripts"}, nil
		}
	case "npm":
		switch action {
		case "check", "verify":
			return []string{"npm", "ls", "--depth=0"}, nil
		case "list_outdated":
			return []string{"npm", "outdated"}, nil
		case "sync_locked":
			if offline {
				return []string{"npm", "ci", "--offline", "--ignore-scripts"}, nil
			}
			return []string{"npm", "ci", "--ignore-scripts"}, nil
		}
	case "yarn":
		switch action {
		case "check", "verify":
			return []string{"yarn", "check", "--integrity"}, nil
		case "list_outdated":
			return []string{"yarn", "outdated"}, nil
		case "sync_locked":
			if offline {
				return []string{"yarn", "install", "--frozen-lockfile", "--offline", "--ignore-scripts"}, nil
			}
			return []string{"yarn", "install", "--frozen-lockfile", "--ignore-scripts"}, nil
		}
	case "bun":
		switch action {
		case "check", "verify", "sync_locked":
			return []string{"bun", "install", "--frozen-lockfile", "--ignore-scripts"}, nil
		case "list_outdated":
			return []string{"bun", "outdated"}, nil
		}
	case "uv", "python":
		switch action {
		case "check", "verify":
			return []string{"uv", "tree", "--depth", "1"}, nil
		case "list_outdated":
			return []string{"uv", "pip", "list", "--outdated"}, nil
		case "sync_locked":
			if offline {
				return []string{"uv", "sync", "--offline", "--frozen", "--no-install-project"}, nil
			}
			return []string{"uv", "sync", "--frozen", "--no-install-project"}, nil
		}
	case "cargo":
		switch action {
		case "check", "verify":
			return []string{"cargo", "metadata", "--format-version", "1", "--offline", "--locked"}, nil
		case "list_outdated":
			return []string{"cargo", "tree", "--depth", "1"}, nil
		case "sync_locked":
			if offline {
				return []string{"cargo", "fetch", "--locked", "--offline"}, nil
			}
			return []string{"cargo", "fetch", "--locked"}, nil
		}
	case "dotnet":
		switch action {
		case "check", "verify", "list_outdated":
			return []string{"dotnet", "list", "package"}, nil
		case "sync_locked":
			return []string{"dotnet", "restore", "--locked-mode"}, nil
		}
	case "bazel":
		switch action {
		case "check", "verify", "list_outdated":
			return []string{"bazel", "query", "//..."}, nil
		case "sync_locked":
			return []string{"bazel", "fetch", "//..."}, nil
		}
	default:
		return nil, fmt.Errorf("unsupported dependency ecosystem %q", ecosystem)
	}
	return nil, fmt.Errorf("unsupported action %q for ecosystem %q", action, ecosystem)
}

func probeTaskfileTargets(wsRoot string) []string {
	for _, tf := range []string{"Taskfile.yml", "Taskfile.yaml"} {
		data, err := workspace.ReadFileRoot(wsRoot, tf, maxProbeFileBytes)
		if err != nil || bytes.IndexByte(data, 0) >= 0 {
			continue
		}
		parsed, pErr := parseMinimalYAML(string(data))
		if pErr != nil {
			continue
		}
		obj, ok := parsed.(map[string]any)
		if !ok {
			continue
		}
		tasksMap, ok := obj["tasks"].(map[string]any)
		if !ok {
			continue
		}
		return sortedMapKeys(tasksMap)
	}
	return nil
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
