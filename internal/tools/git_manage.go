package tools

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
)

const (
	maxGitManagePaths      = 256
	maxGitManageMsgBytes   = 16 << 10
	maxGitManageOutputSize = 256 << 10
	gitManageTimeout       = 30 * time.Second
)

var validGitManageActions = map[string]bool{
	"branch_list":   true,
	"branch_create": true,
	"branch_switch": true,
	"branch_delete": true,
	"stage":         true,
	"unstage":       true,
	"commit":        true,
	"stash_push":    true,
	"stash_list":    true,
	"stash_pop":     true,
	"stash_drop":    true,
	"cherry_pick":   true,
	"revert":        true,
	"reset":         true,
	"tag_create":    true,
	"tag_delete":    true,
	"fetch":         true,
	"pull":          true,
}

func isProtectedLocalBranch(branch string) bool {
	b := strings.ToLower(strings.TrimSpace(branch))
	return b == "" || b == "main" || b == "master" || b == "trunk"
}

func isSafeLocalTagName(tag string) bool {
	t := strings.TrimSpace(tag)
	if t == "" || len(t) > 128 || strings.HasPrefix(t, "-") || strings.Contains(t, "..") || strings.ContainsAny(t, " \t\r\n\x00~^:?*[\\") {
		return false
	}
	return workspace.IsSafeGitRef(t)
}

func isSafeStashRef(ref string) bool {
	r := strings.TrimSpace(ref)
	if r == "" {
		return true
	}
	if !strings.HasPrefix(r, "stash@{") || !strings.HasSuffix(r, "}") {
		return false
	}
	idx := r[len("stash@{") : len(r)-1]
	if idx == "" {
		return false
	}
	for _, ch := range idx {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}

// resolveToolWorkspaceRoot resolves either a standalone workspace root or an RFC-0026
// multi-repo workdir mount when workdir_id is provided (enforcing session ownership).
func (e *Executor) resolveToolWorkspaceRoot(ctx context.Context, ws workspace.Workspace, args map[string]any) (string, string, CallResult, bool) {
	wdID := strings.TrimSpace(optionalString(args, "workdir_id", ""))
	if wdID == "" {
		return ws.Root, "", CallResult{}, true
	}
	if e.cfg.Workdirs == nil {
		return "", wdID, errorResultWithCode(toolspec.ErrCodeWorkdirNotFound, "workdir manager is not configured"), false
	}
	if err := e.cfg.Workdirs.CheckWorkdirAccess(ctx, wdID); err != nil {
		return "", wdID, errorResultWithCode(classifyWorkdirToolError(err), "%s", err.Error()), false
	}
	alias := strings.TrimSpace(optionalString(args, "repo_alias", ""))
	if alias == "" {
		alias = strings.TrimSpace(optionalString(args, "repo", ""))
	}
	spec, err := e.cfg.Workdirs.ResolveWorkdirSandbox(wdID, alias)
	if err != nil {
		return "", wdID, errorResultWithCode(classifyWorkdirToolError(err), "%s", err.Error()), false
	}
	for _, m := range spec.Mounts {
		if (alias == "" && !m.ReadOnly) || (alias != "" && m.Alias == alias) {
			if m.ReadOnly {
				return "", wdID, errorResultWithCode(toolspec.ErrCodeHeadImmutable, "workdir mount %q is read-only", m.Alias), false
			}
			if strings.TrimSpace(m.OverlayUpperDir) != "" || strings.TrimSpace(m.OverlayWorkDir) != "" {
				return "", wdID, errorResultWithCode(toolspec.ErrCodeHeadImmutable, "workdir mount %q uses bwrap_overlay and cannot be operated directly on the host (shared immutable HEAD snapshot); use git_worktree or reflink_shared", m.Alias), false
			}
			return m.HostRoot, wdID, CallResult{}, true
		}
	}
	return "", wdID, errorResultWithCode(toolspec.ErrCodeWorkdirNotFound, "writable mount %q not found in workdir %q", alias, wdID), false
}

func runSafeHostGit(ctx context.Context, dir string, args ...string) (string, string, error) {
	stdout, stderr, err := runSafeHostGitRaw(ctx, dir, args...)
	return strings.TrimSpace(stdout), strings.TrimSpace(stderr), err
}

func runSafeHostGitRaw(ctx context.Context, dir string, args ...string) (string, string, error) {
	var extraEnv []string
	for _, k := range []string{"HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "SYSTEMROOT"} {
		if v := lookupEnvTrim(k); v != "" {
			extraEnv = append(extraEnv, k+"="+v)
		}
	}
	res, err := gitx.Run(ctx, gitx.Options{
		Dir:         dir,
		ConfigArgs:  []string{"-c", "http.followRedirects=false"},
		ExtraEnv:    extraEnv,
		StdoutLimit: maxGitManageOutputSize,
		StderrLimit: maxGitManageOutputSize,
	}, args...)
	return res.Stdout, res.Stderr, err
}

func validateCleanGitStagePaths(ctx context.Context, gitCtx context.Context, wsRoot, action string, rawPaths []string, checkSensitiveStatus bool) ([]string, *CallResult) {
	if len(rawPaths) == 0 {
		res := errorResultWithCode(toolspec.ErrCodeInvalidParams, `parameter "paths" must be a non-empty array of workspace-relative paths`)
		return nil, &res
	}
	if len(rawPaths) > maxGitManagePaths {
		res := errorResultWithCode(toolspec.ErrCodeInvalidParams, "too many paths (%d > %d)", len(rawPaths), maxGitManagePaths)
		return nil, &res
	}
	cleanPaths := make([]string, 0, len(rawPaths))
	for _, p := range rawPaths {
		cleaned, vErr := workspace.ValidateRelPath(p, true)
		if vErr != nil {
			res := errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(vErr), "%s", vErr.Error())
			return nil, &res
		}
		if cleaned != "." && workspace.IsSensitivePath(cleaned) && !AllowSensitivePathOrWarn(ctx, cleaned) {
			res := errorResultWithCode(toolspec.ErrCodeSensitivePath, "refusing to %s sensitive path %q", action, cleaned)
			return nil, &res
		}
		cleanPaths = append(cleanPaths, cleaned)
	}
	if checkSensitiveStatus {
		// Guard against directory/dot staging (e.g. `git add -- .`) smuggling sensitive files.
		// Use raw output so leading space in porcelain entries (" M .env") is preserved.
		statusOut, _, sErr := runSafeHostGitRaw(gitCtx, wsRoot, append([]string{"status", "--porcelain", "-z", "-uall", "--"}, cleanPaths...)...)
		if sErr == nil && statusOut != "" {
			tokens := strings.Split(statusOut, "\x00")
			for i := 0; i < len(tokens); i++ {
				entry := tokens[i]
				if len(entry) < 4 {
					continue
				}
				candidate := strings.TrimSpace(entry[3:])
				if candidate != "" && workspace.IsSensitivePath(candidate) && !AllowSensitivePathOrWarn(ctx, candidate) {
					res := errorResultWithCode(toolspec.ErrCodeSensitivePath, "refusing to stage sensitive path %q matched under %v", candidate, cleanPaths)
					return nil, &res
				}
				if entry[0] == 'R' || entry[0] == 'C' || entry[1] == 'R' || entry[1] == 'C' {
					i++ // skip rename/copy source path token in -z format
				}
			}
		}
	}
	return cleanPaths, nil
}

func (e *Executor) execGitManage(ctx context.Context, ws workspace.Workspace, args map[string]any) CallResult {
	action, err := requiredString(args, "action")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	action = strings.ToLower(strings.TrimSpace(action))
	if !validGitManageActions[action] {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported git_manage action %q", action)
	}

	unlock := e.cfg.Registry.Lock(ws.ID)
	defer unlock()

	wsRoot, wdID, errRes, ok := e.resolveToolWorkspaceRoot(ctx, ws, args)
	if !ok {
		return errRes
	}
	if action != "branch_list" && action != "stash_list" && e.HasRunningTask(ws.ID) {
		return errorResultWithCode(toolspec.ErrCodeBusyTask, "workspace %q has an active command task; wait or cancel before git_manage(%s)", ws.ID, action)
	}
	if wdID != "" && action != "branch_list" && action != "stash_list" && e.HasRunningTask(wdID) {
		return errorResultWithCode(toolspec.ErrCodeBusyTask, "workdir %q has an active command task; wait or cancel before git_manage(%s)", wdID, action)
	}

	gitCtx, cancel := context.WithTimeout(ctx, gitManageTimeout)
	defer cancel()

	branch := strings.TrimSpace(optionalString(args, "branch", ""))
	baseRef := strings.TrimSpace(optionalString(args, "base_ref", ""))
	message := optionalString(args, "message", "")
	tag := strings.TrimSpace(optionalString(args, "tag", ""))
	stashRef := strings.TrimSpace(optionalString(args, "stash_ref", ""))
	mode := strings.ToLower(strings.TrimSpace(optionalString(args, "mode", "mixed")))
	amend := optionalBool(args, "amend", false)
	force := optionalBool(args, "force", false)
	confirm := optionalBool(args, "confirm", false)

	if len(message) > maxGitManageMsgBytes {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "message exceeds %d byte limit", maxGitManageMsgBytes)
	}
	if baseRef != "" && !workspace.IsSafeGitRef(baseRef) {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid base_ref %q", baseRef)
	}
	if !isSafeStashRef(stashRef) {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid stash_ref %q (expected stash@{N})", stashRef)
	}

	var gitArgs []string
	var compoundCreatedBranch string
	var compoundPrevBranch string
	var compoundStaged bool
	rollbackCompoundCommit := func() string {
		var notes []string
		if compoundStaged {
			if _, _, rErr := runSafeHostGit(gitCtx, wsRoot, "reset", "HEAD"); rErr == nil {
				notes = append(notes, "unstaged")
			}
		}
		if compoundCreatedBranch != "" && compoundPrevBranch != "" && compoundPrevBranch != "HEAD" {
			if _, _, coErr := runSafeHostGit(gitCtx, wsRoot, "checkout", compoundPrevBranch); coErr == nil {
				if _, _, delErr := runSafeHostGit(gitCtx, wsRoot, "branch", "-D", "--", compoundCreatedBranch); delErr == nil {
					notes = append(notes, "rolled_back_branch="+compoundCreatedBranch)
				}
			}
		}
		if len(notes) == 0 {
			return ""
		}
		return " [" + strings.Join(notes, ", ") + "]"
	}
	switch action {
	case "branch_list":
		gitArgs = []string{"branch", "--list", "--format=%(refname:short)|%(HEAD)|%(objectname:short)|%(upstream:short)"}
	case "branch_create":
		if !gitx.IsSafeBranchName(branch) {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid branch name %q", branch)
		}
		if isProtectedLocalBranch(branch) {
			return errorResultWithCode(toolspec.ErrCodeProtectedBranch, "refusing to create protected branch %q", branch)
		}
		gitArgs = []string{"checkout", "-b", branch}
		if baseRef != "" {
			gitArgs = append(gitArgs, baseRef)
		}
	case "branch_switch":
		if !gitx.IsSafeBranchName(branch) {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid branch name %q", branch)
		}
		gitArgs = []string{"checkout", branch}
	case "branch_delete":
		if !gitx.IsSafeBranchName(branch) {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid branch name %q", branch)
		}
		if isProtectedLocalBranch(branch) && !AllowProtectedBranchOrWarn(ctx, branch) {
			return errorResultWithCode(toolspec.ErrCodeProtectedBranch, "refusing to delete protected branch %q", branch)
		}
		if force && !confirm && RequireConfirmOrWarn(ctx, "git_manage(branch_delete --force "+branch+")") {
			return errorResultWithCode(toolspec.ErrCodeConfirmRequired, "force deleting branch %q requires confirm=true (Tier C)", branch)
		}
		flag := "-d"
		if force {
			flag = "-D"
		}
		gitArgs = []string{"branch", flag, "--", branch}
	case "stage", "unstage":
		rawPaths, pErr := parseOptionalStringSlice(args, "paths")
		if pErr != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", pErr.Error())
		}
		cleanPaths, errRes := validateCleanGitStagePaths(ctx, gitCtx, wsRoot, action, rawPaths, action == "stage")
		if errRes != nil {
			return *errRes
		}
		if action == "stage" {
			gitArgs = append([]string{"add", "--"}, cleanPaths...)
		} else {
			gitArgs = append([]string{"reset", "HEAD", "--"}, cleanPaths...)
		}
	case "commit":
		msg := strings.TrimSpace(message)
		if msg == "" {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"message\" is required for commit")
		}
		createBranch := strings.TrimSpace(optionalString(args, "create_branch", ""))
		stageAll := optionalBool(args, "stage_all", false)
		rawStagePaths, hasStagePaths := args["stage_paths"]
		stagePaths, spErr := parseOptionalStringSlice(args, "stage_paths")
		if spErr != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", spErr.Error())
		}
		if hasStagePaths && rawStagePaths != nil && len(stagePaths) == 0 {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, `parameter "stage_paths" must be a non-empty array when provided`)
		}
		if stageAll && len(stagePaths) > 0 {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "stage_all and stage_paths are mutually exclusive")
		}
		if createBranch != "" {
			if !gitx.IsSafeBranchName(createBranch) {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid create_branch name %q", createBranch)
			}
			if isProtectedLocalBranch(createBranch) {
				return errorResultWithCode(toolspec.ErrCodeProtectedBranch, "refusing to create protected branch %q", createBranch)
			}
		}
		var cleanStagePaths []string
		if stageAll {
			var errRes *CallResult
			cleanStagePaths, errRes = validateCleanGitStagePaths(ctx, gitCtx, wsRoot, "stage", []string{"."}, true)
			if errRes != nil {
				return *errRes
			}
		} else if len(stagePaths) > 0 {
			var errRes *CallResult
			cleanStagePaths, errRes = validateCleanGitStagePaths(ctx, gitCtx, wsRoot, "stage", stagePaths, true)
			if errRes != nil {
				return *errRes
			}
		}
		if createBranch != "" {
			if prev, _, pErr := runSafeHostGit(gitCtx, wsRoot, "rev-parse", "--abbrev-ref", "HEAD"); pErr == nil {
				compoundPrevBranch = strings.TrimSpace(prev)
			}
			coArgs := []string{"checkout", "-b", createBranch}
			if baseRef != "" {
				coArgs = append(coArgs, baseRef)
			}
			if out, serr, bErr := runSafeHostGit(gitCtx, wsRoot, coArgs...); bErr != nil {
				errMsg := serr
				if errMsg == "" {
					errMsg = out
				}
				if errMsg == "" {
					errMsg = bErr.Error()
				}
				return errorResultWithCode(toolspec.ErrCodeGitActionDenied, "git_manage(commit/create_branch) failed: %s", errMsg)
			}
			compoundCreatedBranch = createBranch
		}
		if len(cleanStagePaths) > 0 {
			if out, serr, sErr := runSafeHostGit(gitCtx, wsRoot, append([]string{"add", "--"}, cleanStagePaths...)...); sErr != nil {
				errMsg := serr
				if errMsg == "" {
					errMsg = out
				}
				if errMsg == "" {
					errMsg = sErr.Error()
				}
				return errorResultWithCode(toolspec.ErrCodeGitActionDenied, "git_manage(commit/stage) failed: %s%s", errMsg, rollbackCompoundCommit())
			}
			compoundStaged = true
		}
		gitArgs = []string{"commit", "-m", msg}
		if amend {
			gitArgs = append(gitArgs, "--amend")
		}
	case "stash_push":
		gitArgs = []string{"stash", "push"}
		if msg := strings.TrimSpace(message); msg != "" {
			gitArgs = append(gitArgs, "-m", msg)
		}
	case "stash_list":
		gitArgs = []string{"stash", "list"}
	case "stash_pop":
		gitArgs = []string{"stash", "pop"}
		if stashRef != "" {
			gitArgs = append(gitArgs, stashRef)
		}
	case "stash_drop":
		gitArgs = []string{"stash", "drop"}
		if stashRef != "" {
			gitArgs = append(gitArgs, stashRef)
		}
	case "cherry_pick":
		if baseRef == "" {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"base_ref\" is required for cherry_pick")
		}
		gitArgs = []string{"cherry-pick", baseRef}
	case "revert":
		if baseRef == "" {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"base_ref\" is required for revert")
		}
		gitArgs = []string{"revert", "--no-edit", baseRef}
	case "reset":
		switch mode {
		case "soft", "mixed":
		case "hard":
			if !confirm && RequireConfirmOrWarn(ctx, "git_manage(reset --hard)") {
				return errorResultWithCode(toolspec.ErrCodeConfirmRequired, "git reset --hard requires confirm=true (Tier C)")
			}
		default:
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported reset mode %q (expected soft, mixed, or hard)", mode)
		}
		gitArgs = []string{"reset", "--" + mode}
		if baseRef != "" {
			gitArgs = append(gitArgs, baseRef)
		}
	case "tag_create":
		if !isSafeLocalTagName(tag) {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid tag name %q", tag)
		}
		if msg := strings.TrimSpace(message); msg != "" {
			gitArgs = []string{"tag", "-a", tag, "-m", msg}
		} else {
			gitArgs = []string{"tag", tag}
		}
		if baseRef != "" {
			gitArgs = append(gitArgs, baseRef)
		}
	case "tag_delete":
		if !isSafeLocalTagName(tag) {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid tag name %q", tag)
		}
		gitArgs = []string{"tag", "-d", "--", tag}
	case "fetch":
		gitArgs = []string{"fetch", "--no-tags"}
	case "pull":
		curBranch, _, bErr := runSafeHostGit(gitCtx, wsRoot, "rev-parse", "--abbrev-ref", "HEAD")
		if bErr == nil && curBranch != "" && curBranch != "HEAD" {
			gitArgs = []string{"pull", "--ff-only", "origin", curBranch}
		} else {
			gitArgs = []string{"pull", "--ff-only"}
		}
	}

	stdout, stderr, runErr := runSafeHostGit(gitCtx, wsRoot, gitArgs...)
	if runErr != nil {
		msg := stderr
		if msg == "" {
			msg = stdout
		}
		if msg == "" {
			msg = runErr.Error()
		}
		code := toolspec.ErrCodeGitActionDenied
		if errors.Is(gitCtx.Err(), context.DeadlineExceeded) {
			code = toolspec.ErrCodeCmdTimeout
		}
		rollbackNote := ""
		if action == "commit" && (compoundCreatedBranch != "" || compoundStaged) {
			rollbackNote = rollbackCompoundCommit()
		}
		return errorResultWithCode(code, "git_manage(%s) failed: %s%s", action, msg, rollbackNote)
	}

	headSHA, _, _ := runSafeHostGit(gitCtx, wsRoot, "rev-parse", "HEAD")
	curBranch, _, _ := runSafeHostGit(gitCtx, wsRoot, "rev-parse", "--abbrev-ref", "HEAD")
	if wdID == "" && (action == "branch_create" || action == "branch_switch" || action == "commit" || action == "reset" || action == "cherry_pick" || action == "revert" || action == "pull") {
		if latest, gErr := e.cfg.Registry.Get(ws.ID); gErr == nil {
			changed := false
			if curBranch != "" && curBranch != "HEAD" && latest.Branch != curBranch {
				latest.Branch = curBranch
				changed = true
			}
			if headSHA != "" && latest.BaseSHA != headSHA {
				latest.BaseSHA = headSHA
				changed = true
			}
			if changed {
				_ = e.cfg.Registry.Register(latest)
			}
		}
	}
	resp := map[string]any{
		"workspace_id": ws.ID,
		"action":       action,
		"branch":       curBranch,
		"head_sha":     headSHA,
		"output":       stdout,
	}
	if wdID != "" {
		resp["workdir_id"] = wdID
	}
	if stderr != "" {
		resp["stderr"] = stderr
	}
	if action == "branch_list" {
		branches, _ := parseGitBranchList(stdout)
		resp["branches"] = branches
	}
	return jsonResultWithTelemetry(resp, toolspec.CallTelemetry{
		Action: "git_manage_" + action,
		Engine: "git",
	})
}
