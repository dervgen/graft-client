package tools

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func (e *Executor) execEditFileLocked(ctx context.Context, ws workspace.Workspace, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	rawBatch, hasBatch := args["batch_edits"]
	rawPath, hasPath := args["path"]
	pathStr, pathOK := rawPath.(string)
	hasNonEmptyPath := hasPath && pathOK && strings.TrimSpace(pathStr) != ""

	if hasBatch && rawBatch != nil {
		if hasNonEmptyPath || args["edits"] != nil || args["create_content"] != nil || args["delete"] != nil || args["rename_to"] != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits cannot be combined with top-level path, edits, create_content, delete, or rename_to")
		}
		return e.execEditBatchLocked(ctx, ws, rawBatch, args, ceiling)
	}

	relPath, err := requiredString(args, "path")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	cleaned, err := workspace.ValidateRelPath(relPath, false)
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error())
	}

	unlock := e.cfg.Registry.Lock(ws.ID)
	defer unlock()

	// Re-check workspace existence and effective permission under the workspace lock.
	freshWS, err := e.cfg.Registry.Get(ws.ID)
	if err != nil && errors.Is(err, workspace.ErrNotFound) && e.cfg.Workdirs != nil {
		if resolver, ok := e.cfg.Workdirs.(WorkdirWorkspaceResolver); ok {
			repoAlias := strings.TrimSpace(optionalString(args, "repo_alias", ""))
			if repoAlias == "" {
				repoAlias = strings.TrimSpace(optionalString(args, "repo", ""))
			}
			if resolvedWS, found, wdErr := resolver.ResolveWorktreeWorkspace(ctx, ws.ID, repoAlias); wdErr == nil && found {
				freshWS = resolvedWS
				err = nil
			}
		}
	}
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error())
	}
	if isReadOnlyBaseline(freshWS) {
		return errorResultWithCode(toolspec.ErrCodeBaselineImmutable, "workspace %q is an immutable baseline; call fork_workspace(source_workspace_id=%q, purpose=...) to create a conversation-scoped writable worktree first", freshWS.ID, freshWS.ID)
	}
	if !workspace.CapMode(ceiling, freshWS.Mode).Allows(workspace.ModeWrite) {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: workspace %q mode %q does not allow \"edit_file\" (write)", freshWS.ID, freshWS.Mode)
	}
	if runningID := e.tasks.RunningForWorkspace(freshWS.ID); runningID != "" {
		return errorResultWithCode(toolspec.ErrCodeBusyTask, "workspace %q has active background task %q; poll status or kill it before editing", freshWS.ID, runningID)
	}
	ws = freshWS

	createContent, hasCreate := args["create_content"]
	rawEdits, hasEdits := args["edits"]
	rawDelete, hasDelete := args["delete"]
	rawRename, hasRename := args["rename_to"]

	deleteFlag := false
	if hasDelete && rawDelete != nil {
		b, ok := rawDelete.(bool)
		if !ok {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "delete must be a boolean")
		}
		deleteFlag = b
	}
	renameTo := ""
	hasRenameVal := false
	if hasRename && rawRename != nil {
		s, ok := rawRename.(string)
		if !ok {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "rename_to must be a string")
		}
		renameTo = strings.TrimSpace(s)
		if renameTo == "" {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "rename_to must not be empty when provided")
		}
		hasRenameVal = true
	}

	opModes := 0
	if hasCreate && createContent != nil {
		opModes++
	}
	if hasEdits && rawEdits != nil {
		opModes++
	}
	if deleteFlag {
		opModes++
	}
	if hasRenameVal {
		opModes++
	}
	if opModes != 1 {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "specify exactly one of edits, create_content, delete=true, or rename_to")
	}
	includeDiff, diffOptErr := parseOptionalBool(args, "include_diff", true)
	if diffOptErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", diffOptErr.Error())
	}

	if deleteFlag {
		return e.execEditDeleteLocked(ws, cleaned, includeDiff)
	}
	if hasRenameVal {
		return e.execEditRenameLocked(ws, cleaned, renameTo, includeDiff)
	}

	if hasCreate && createContent != nil {
		contentStr, ok := createContent.(string)
		if !ok {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "create_content must be a string")
		}
		if len(contentStr) > maxEditableBytes {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "create_content exceeds editable size limit (%d bytes)", maxEditableBytes)
		}
		root, err := os.OpenRoot(ws.Root)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInternal, "open workspace root: %v", err)
		}
		_, statErr := root.Lstat(cleaned)
		_ = root.Close()
		if statErr == nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "cannot create %q: file already exists", cleaned)
		}
		if !errors.Is(statErr, os.ErrNotExist) {
			return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(statErr), "stat %q: %v", cleaned, statErr)
		}
		if qRes, exceeded := e.checkWorkspaceQuota(ws.ID, ws.Root, int64(len(contentStr))); exceeded {
			return qRes
		}
		if err := workspace.AtomicWrite(ws.Root, cleaned, []byte(contentStr), 0o644); err != nil {
			return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "create %q failed: %v", cleaned, err)
		}
		autoDiff, diffTrunc := "", false
		if includeDiff && !bytes.Contains([]byte(contentStr), []byte{0}) {
			autoDiff, diffTrunc = buildBoundedUnifiedDiff("/dev/null", cleaned, "", contentStr, maxEditAutoDiffBytes)
		}
		payload := map[string]any{
			"workspace_id": ws.ID,
			"path":         cleaned,
			"created":      true,
			"bytes":        len(contentStr),
		}
		if autoDiff != "" {
			payload["auto_diff"] = autoDiff
			if diffTrunc {
				payload["auto_diff_truncated"] = true
			}
		}
		if u := e.WorkspaceConsoleURL(ws.ID, "diff"); u != "" {
			payload["console_url"] = u
		}
		effectiveMode := workspace.CapMode(ceiling, ws.Mode)
		if optionalBool(args, "lint_hints", true) {
			if hints := e.collectEditLintHints(ctx, ws, effectiveMode, []editedFileSnapshot{{Path: cleaned, Content: []byte(contentStr)}}, optionalBool(args, "verify", false)); len(hints) > 0 {
				payload["lint_hints"] = hints
			}
		}
		return jsonResultWithTelemetry(payload, toolspec.CallTelemetry{
			Action:        "create",
			Engine:        "open_root",
			Truncated:     diffTrunc,
			AccessedPaths: []string{cleaned},
		})
	}

	edits, err := parseEdits(rawEdits)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}

	data, err := workspace.ReadFileRoot(ws.Root, cleaned, maxEditableBytes)
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "read %q: %v", cleaned, err)
	}
	if len(data) > maxEditableBytes {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%q exceeds editable size limit (%d bytes)", cleaned, maxEditableBytes)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%q appears to be a binary file", cleaned)
	}

	updated := string(data)
	snippets := make([]string, 0, len(edits))
	for idx, ed := range edits {
		if ed.OldText == "" {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "edit[%d]: old_text must not be empty", idx)
		}
		count := strings.Count(updated, ed.OldText)
		if count == 0 {
			return errorResultWithCode(toolspec.ErrCodeEditNoMatch, "edit[%d]: old_text not found in %q", idx, cleaned)
		}
		if count > 1 {
			lines := matchLineNumbers(updated, ed.OldText)
			return errorResultWithCode(toolspec.ErrCodeEditAmbiguous, "edit[%d]: old_text matched %d times in %q at lines %v; include more surrounding context", idx, count, cleaned, lines)
		}
		pos := strings.Index(updated, ed.OldText)
		startLine := 1 + strings.Count(updated[:pos], "\n")
		updated = strings.Replace(updated, ed.OldText, ed.NewText, 1)
		if len(updated) > maxEditableBytes {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%q edited content (%d bytes) exceeds editable size limit (%d bytes)", cleaned, len(updated), maxEditableBytes)
		}
		snippets = append(snippets, fmt.Sprintf("edit[%d] line %d: -%d/+%d chars", idx, startLine, len(ed.OldText), len(ed.NewText)))
	}

	deltaBytes := int64(len(updated)) - int64(len(data))
	if deltaBytes < 0 {
		deltaBytes = 0
	}
	if qRes, exceeded := e.checkWorkspaceQuota(ws.ID, ws.Root, deltaBytes); exceeded {
		return qRes
	}
	if err := workspace.AtomicWrite(ws.Root, cleaned, []byte(updated), 0); err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "write %q failed: %v", cleaned, err)
	}

	autoDiff, diffTrunc := "", false
	if includeDiff {
		autoDiff, diffTrunc = buildBoundedUnifiedDiff(cleaned, cleaned, string(data), updated, maxEditAutoDiffBytes)
	}
	payload := map[string]any{
		"workspace_id":  ws.ID,
		"path":          cleaned,
		"edits_applied": len(edits),
		"summary":       snippets,
	}
	if autoDiff != "" {
		payload["auto_diff"] = autoDiff
		if diffTrunc {
			payload["auto_diff_truncated"] = true
		}
	}
	if u := e.WorkspaceConsoleURL(ws.ID, "diff"); u != "" {
		payload["console_url"] = u
	}
	effectiveMode := workspace.CapMode(ceiling, ws.Mode)
	if optionalBool(args, "lint_hints", true) {
		if hints := e.collectEditLintHints(ctx, ws, effectiveMode, []editedFileSnapshot{{Path: cleaned, Content: []byte(updated)}}, optionalBool(args, "verify", false)); len(hints) > 0 {
			payload["lint_hints"] = hints
		}
	}
	return jsonResultWithTelemetry(payload, toolspec.CallTelemetry{
		Action:        "patch",
		Engine:        "open_root",
		Truncated:     diffTrunc,
		AccessedPaths: []string{cleaned},
	})
}

func (e *Executor) execEditDeleteLocked(ws workspace.Workspace, cleaned string, includeDiff bool) CallResult {
	var oldContent string
	var isText bool
	var sizeBytes int64
	var statOK bool
	var isRegular bool
	if root, openErr := os.OpenRoot(ws.Root); openErr == nil {
		if info, stErr := root.Lstat(cleaned); stErr == nil {
			statOK = true
			isRegular = info.Mode().IsRegular()
			sizeBytes = info.Size()
		}
		if includeDiff && statOK && isRegular && sizeBytes <= maxEditableBytes {
			if f, fErr := workspace.OpenReadInRoot(root, cleaned); fErr == nil {
				raw, rErr := io.ReadAll(io.LimitReader(f, maxEditableBytes+1))
				_ = f.Close()
				if rErr == nil && len(raw) <= maxEditableBytes {
					sizeBytes = int64(len(raw))
					if bytes.IndexByte(raw, 0) < 0 {
						oldContent = string(raw)
						isText = true
					}
				}
			}
		}
		_ = root.Close()
	}

	if err := workspace.RemoveRegularRoot(ws.Root, cleaned); err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "delete %q failed: %v", cleaned, err)
	}

	var autoDiff string
	var diffTrunc bool
	if includeDiff {
		if isText {
			autoDiff, diffTrunc = buildBoundedUnifiedDiff(cleaned, "/dev/null", oldContent, "", maxEditAutoDiffBytes)
		} else {
			autoDiff = fmt.Sprintf("--- a/%s\n+++ /dev/null\n@@ deleted (%d bytes) @@\n", cleaned, sizeBytes)
		}
	}
	payload := map[string]any{
		"workspace_id":  ws.ID,
		"path":          cleaned,
		"deleted":       true,
		"bytes_removed": sizeBytes,
	}
	if autoDiff != "" {
		payload["auto_diff"] = autoDiff
	}
	if u := e.WorkspaceConsoleURL(ws.ID, "diff"); u != "" {
		payload["console_url"] = u
	}
	if diffTrunc {
		payload["auto_diff_truncated"] = true
	}
	return jsonResultWithTelemetry(payload, toolspec.CallTelemetry{
		Action:        "delete",
		Engine:        "open_root",
		Truncated:     diffTrunc,
		AccessedPaths: []string{cleaned},
	})
}

func (e *Executor) execEditRenameLocked(ws workspace.Workspace, cleaned, renameTo string, includeDiff bool) CallResult {
	dstCleaned, err := workspace.ValidateRelPath(renameTo, false)
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error())
	}
	sizeBytes, err := workspace.RenameRegularRoot(ws.Root, cleaned, dstCleaned)
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "rename %q -> %q failed: %v", cleaned, dstCleaned, err)
	}
	renamePayload := map[string]any{
		"workspace_id": ws.ID,
		"path":         cleaned,
		"renamed_to":   dstCleaned,
		"bytes":        sizeBytes,
	}
	if includeDiff {
		renamePayload["auto_diff"] = fmt.Sprintf("--- a/%s\n+++ b/%s\n@@ renamed (%d bytes) @@\n", cleaned, dstCleaned, sizeBytes)
	}
	if u := e.WorkspaceConsoleURL(ws.ID, "diff"); u != "" {
		renamePayload["console_url"] = u
	}
	return jsonResultWithTelemetry(renamePayload, toolspec.CallTelemetry{
		Action:        "rename",
		Engine:        "open_root",
		AccessedPaths: []string{cleaned, dstCleaned},
	})
}

type plannedBatchOp struct {
	action        string
	path          string
	renameTo      string
	diffText      string
	origBytes     []byte
	newBytes      []byte
	snippets      []string
	editsApplied  int
	sizeBytes     int64
	origPerm      os.FileMode
	existed       bool
	diffTruncated bool
}

func (e *Executor) execEditBatchLocked(ctx context.Context, ws workspace.Workspace, rawBatch any, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	items, ok := rawBatch.([]any)
	if !ok || len(items) == 0 {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits must be a non-empty array")
	}
	if len(items) > maxBatchEditFiles {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits supports at most %d files per call (got %d)", maxBatchEditFiles, len(items))
	}
	includeDiff, diffOptErr := parseOptionalBool(args, "include_diff", true)
	if diffOptErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", diffOptErr.Error())
	}

	unlock := e.cfg.Registry.Lock(ws.ID)
	defer unlock()

	freshWS, err := e.cfg.Registry.Get(ws.ID)
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error())
	}
	if isReadOnlyBaseline(freshWS) {
		return errorResultWithCode(toolspec.ErrCodeBaselineImmutable, "workspace %q is an immutable baseline; call fork_workspace(source_workspace_id=%q, purpose=...) to create a conversation-scoped writable worktree first", freshWS.ID, freshWS.ID)
	}
	if !workspace.CapMode(ceiling, freshWS.Mode).Allows(workspace.ModeWrite) {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: workspace %q mode %q does not allow \"edit_file\" (write)", freshWS.ID, freshWS.Mode)
	}
	if runningID := e.tasks.RunningForWorkspace(freshWS.ID); runningID != "" {
		return errorResultWithCode(toolspec.ErrCodeBusyTask, "workspace %q has active background task %q; poll status or kill it before editing", freshWS.ID, runningID)
	}
	ws = freshWS

	// Phase 1: Validate and stage all operations in memory before mutating disk.
	seenTargets := make(map[string]bool, len(items)*2)
	planned := make([]plannedBatchOp, 0, len(items))
	var totalPositiveDelta int64

	for idx, rawItem := range items {
		m, ok := rawItem.(map[string]any)
		if !ok {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d] must be an object", idx)
		}
		relPath, err := requiredString(m, "path")
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: %s", idx, err.Error())
		}
		cleaned, err := workspace.ValidateRelPath(relPath, false)
		if err != nil {
			return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "batch_edits[%d]: %s", idx, err.Error())
		}
		if seenTargets[cleaned] {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: duplicate target path %q", idx, cleaned)
		}
		seenTargets[cleaned] = true

		createContent, hasCreate := m["create_content"]
		rawEdits, hasEdits := m["edits"]
		rawDelete, hasDelete := m["delete"]
		rawRename, hasRename := m["rename_to"]

		deleteFlag := false
		if hasDelete && rawDelete != nil {
			b, ok := rawDelete.(bool)
			if !ok {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: delete must be a boolean", idx)
			}
			deleteFlag = b
		}
		renameTo := ""
		hasRenameVal := false
		if hasRename && rawRename != nil {
			s, ok := rawRename.(string)
			if !ok {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: rename_to must be a string", idx)
			}
			renameTo = strings.TrimSpace(s)
			if renameTo == "" {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: rename_to must not be empty when provided", idx)
			}
			hasRenameVal = true
		}

		opModes := 0
		if hasCreate && createContent != nil {
			opModes++
		}
		if hasEdits && rawEdits != nil {
			opModes++
		}
		if deleteFlag {
			opModes++
		}
		if hasRenameVal {
			opModes++
		}
		if opModes != 1 {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: specify exactly one of edits, create_content, delete=true, or rename_to", idx)
		}

		switch {
		case deleteFlag:
			root, openErr := os.OpenRoot(ws.Root)
			if openErr != nil {
				return errorResultWithCode(toolspec.ErrCodeInternal, "open workspace root: %v", openErr)
			}
			symErr := workspace.CheckNoSymlinkPrefix(root, cleaned)
			info, stErr := root.Lstat(cleaned)
			_ = root.Close()
			if symErr != nil {
				return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(symErr), "batch_edits[%d]: %s", idx, symErr.Error())
			}
			if stErr != nil {
				return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(stErr), "batch_edits[%d]: delete %q: %v", idx, cleaned, stErr)
			}
			if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: %q is not a regular file", idx, cleaned)
			}
			orig, rErr := workspace.ReadFileRoot(ws.Root, cleaned, maxEditableBytes)
			if rErr != nil {
				return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(rErr), "batch_edits[%d]: read %q: %v", idx, cleaned, rErr)
			}
			if len(orig) > maxEditableBytes {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: %q exceeds editable size limit (%d bytes) for atomic batch delete", idx, cleaned, maxEditableBytes)
			}
			var (
				diffText      string
				diffTruncated bool
			)
			if includeDiff {
				diffText = fmt.Sprintf("--- a/%s\n+++ /dev/null\n@@ deleted (%d bytes) @@\n", cleaned, len(orig))
				if bytes.IndexByte(orig, 0) < 0 {
					diffText, diffTruncated = buildBoundedUnifiedDiff(cleaned, "/dev/null", string(orig), "", maxBatchAutoDiffBytes)
				}
			}
			planned = append(planned, plannedBatchOp{
				action:        "delete",
				path:          cleaned,
				existed:       true,
				origBytes:     orig,
				origPerm:      info.Mode().Perm(),
				sizeBytes:     int64(len(orig)),
				diffText:      diffText,
				diffTruncated: diffTruncated,
			})

		case hasRenameVal:
			dstCleaned, dstErr := workspace.ValidateRelPath(renameTo, false)
			if dstErr != nil {
				return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(dstErr), "batch_edits[%d]: %s", idx, dstErr.Error())
			}
			if seenTargets[dstCleaned] {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: rename_to %q collides with another path in batch_edits", idx, dstCleaned)
			}
			seenTargets[dstCleaned] = true

			root, openErr := os.OpenRoot(ws.Root)
			if openErr != nil {
				return errorResultWithCode(toolspec.ErrCodeInternal, "open workspace root: %v", openErr)
			}
			symErr := workspace.CheckNoSymlinkPrefix(root, cleaned)
			dstSymErr := workspace.CheckNoSymlinkPrefix(root, dstCleaned)
			srcInfo, srcErr := root.Lstat(cleaned)
			_, dstStatErr := root.Lstat(dstCleaned)
			_ = root.Close()
			if symErr != nil {
				return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(symErr), "batch_edits[%d]: %s", idx, symErr.Error())
			}
			if dstSymErr != nil && !errors.Is(dstSymErr, os.ErrNotExist) {
				return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(dstSymErr), "batch_edits[%d]: %s", idx, dstSymErr.Error())
			}
			if srcErr != nil {
				return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(srcErr), "batch_edits[%d]: rename %q: %v", idx, cleaned, srcErr)
			}
			if srcInfo.Mode()&os.ModeSymlink != 0 || srcInfo.IsDir() || !srcInfo.Mode().IsRegular() {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: %q is not a regular file", idx, cleaned)
			}
			if dstStatErr == nil {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: rename destination %q already exists", idx, dstCleaned)
			} else if !errors.Is(dstStatErr, os.ErrNotExist) {
				return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(dstStatErr), "batch_edits[%d]: stat %q: %v", idx, dstCleaned, dstStatErr)
			}
			var diffText string
			if includeDiff {
				diffText = fmt.Sprintf("--- a/%s\n+++ b/%s\n@@ renamed (%d bytes) @@\n", cleaned, dstCleaned, srcInfo.Size())
			}
			planned = append(planned, plannedBatchOp{
				action:    "rename",
				path:      cleaned,
				renameTo:  dstCleaned,
				existed:   true,
				sizeBytes: srcInfo.Size(),
				diffText:  diffText,
			})

		case hasCreate && createContent != nil:
			contentStr, ok := createContent.(string)
			if !ok {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: create_content must be a string", idx)
			}
			if len(contentStr) > maxEditableBytes {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: create_content exceeds editable size limit (%d bytes)", idx, maxEditableBytes)
			}
			root, openErr := os.OpenRoot(ws.Root)
			if openErr != nil {
				return errorResultWithCode(toolspec.ErrCodeInternal, "open workspace root: %v", openErr)
			}
			symErr := workspace.CheckNoSymlinkPrefix(root, cleaned)
			_, statErr := root.Lstat(cleaned)
			_ = root.Close()
			if symErr != nil && !errors.Is(symErr, os.ErrNotExist) {
				return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(symErr), "batch_edits[%d]: %s", idx, symErr.Error())
			}
			if statErr == nil {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: cannot create %q: file already exists", idx, cleaned)
			}
			if !errors.Is(statErr, os.ErrNotExist) {
				return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(statErr), "batch_edits[%d]: stat %q: %v", idx, cleaned, statErr)
			}
			totalPositiveDelta += int64(len(contentStr))
			var (
				diffText      string
				diffTruncated bool
			)
			if includeDiff && !bytes.Contains([]byte(contentStr), []byte{0}) {
				diffText, diffTruncated = buildBoundedUnifiedDiff("/dev/null", cleaned, "", contentStr, maxBatchAutoDiffBytes)
			}
			planned = append(planned, plannedBatchOp{
				action:        "create",
				path:          cleaned,
				newBytes:      []byte(contentStr),
				sizeBytes:     int64(len(contentStr)),
				diffText:      diffText,
				diffTruncated: diffTruncated,
			})

		default:
			edits, parseErr := parseEdits(rawEdits)
			if parseErr != nil {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: %s", idx, parseErr.Error())
			}
			root, openErr := os.OpenRoot(ws.Root)
			if openErr != nil {
				return errorResultWithCode(toolspec.ErrCodeInternal, "open workspace root: %v", openErr)
			}
			symErr := workspace.CheckNoSymlinkPrefix(root, cleaned)
			info, stErr := root.Lstat(cleaned)
			_ = root.Close()
			if symErr != nil {
				return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(symErr), "batch_edits[%d]: %s", idx, symErr.Error())
			}
			if stErr != nil {
				return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(stErr), "batch_edits[%d]: stat %q: %v", idx, cleaned, stErr)
			}
			if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: %q is not a regular file", idx, cleaned)
			}
			origPerm := info.Mode().Perm()
			data, rErr := workspace.ReadFileRoot(ws.Root, cleaned, maxEditableBytes)
			if rErr != nil {
				return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(rErr), "batch_edits[%d]: read %q: %v", idx, cleaned, rErr)
			}
			if len(data) > maxEditableBytes {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: %q exceeds editable size limit (%d bytes)", idx, cleaned, maxEditableBytes)
			}
			if bytes.IndexByte(data, 0) >= 0 {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: %q appears to be a binary file", idx, cleaned)
			}
			updated := string(data)
			snippets := make([]string, 0, len(edits))
			for eIdx, ed := range edits {
				if ed.OldText == "" {
					return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d].edit[%d]: old_text must not be empty", idx, eIdx)
				}
				count := strings.Count(updated, ed.OldText)
				if count == 0 {
					return errorResultWithCode(toolspec.ErrCodeEditNoMatch, "batch_edits[%d].edit[%d]: old_text not found in %q", idx, eIdx, cleaned)
				}
				if count > 1 {
					lines := matchLineNumbers(updated, ed.OldText)
					return errorResultWithCode(toolspec.ErrCodeEditAmbiguous, "batch_edits[%d].edit[%d]: old_text matched %d times in %q at lines %v; include more surrounding context", idx, eIdx, count, cleaned, lines)
				}
				pos := strings.Index(updated, ed.OldText)
				startLine := 1 + strings.Count(updated[:pos], "\n")
				updated = strings.Replace(updated, ed.OldText, ed.NewText, 1)
				if len(updated) > maxEditableBytes {
					return errorResultWithCode(toolspec.ErrCodeInvalidParams, "batch_edits[%d]: %q edited content (%d bytes) exceeds editable size limit (%d bytes)", idx, cleaned, len(updated), maxEditableBytes)
				}
				snippets = append(snippets, fmt.Sprintf("edit[%d] line %d: -%d/+%d chars", eIdx, startLine, len(ed.OldText), len(ed.NewText)))
			}
			if delta := int64(len(updated)) - int64(len(data)); delta > 0 {
				totalPositiveDelta += delta
			}
			var (
				diffText      string
				diffTruncated bool
			)
			if includeDiff {
				diffText, diffTruncated = buildBoundedUnifiedDiff(cleaned, cleaned, string(data), updated, maxBatchAutoDiffBytes)
			}
			planned = append(planned, plannedBatchOp{
				action:        "patch",
				path:          cleaned,
				existed:       true,
				origBytes:     data,
				origPerm:      origPerm,
				newBytes:      []byte(updated),
				editsApplied:  len(edits),
				snippets:      snippets,
				diffText:      diffText,
				diffTruncated: diffTruncated,
			})
		}
	}

	if qRes, exceeded := e.checkWorkspaceQuota(ws.ID, ws.Root, totalPositiveDelta); exceeded {
		return qRes
	}

	// Phase 2: Apply operations and roll back prior steps if an unexpected write error occurs.
	appliedCount := 0
	rollback := func() {
		for i := appliedCount - 1; i >= 0; i-- {
			op := planned[i]
			var rbErr error
			switch op.action {
			case "create":
				rbErr = workspace.RemoveRegularRoot(ws.Root, op.path)
			case "patch", "delete":
				rbErr = workspace.AtomicWrite(ws.Root, op.path, op.origBytes, op.origPerm)
			case "rename":
				_, rbErr = workspace.RenameRegularRoot(ws.Root, op.renameTo, op.path)
			}
			if rbErr != nil && e.cfg.Logger != nil {
				e.cfg.Logger.Error("edit_file batch rollback step failed", "workspace_id", ws.ID, "action", op.action, "path", op.path, "error", rbErr)
			}
		}
	}

	results := make([]map[string]any, 0, len(planned))
	accessed := make([]string, 0, len(planned)*2)
	var diffBuf strings.Builder
	diffTrunc := false

	for idx, op := range planned {
		var applyErr error
		switch op.action {
		case "create":
			applyErr = workspace.AtomicWrite(ws.Root, op.path, op.newBytes, 0o644)
		case "patch":
			applyErr = workspace.AtomicWrite(ws.Root, op.path, op.newBytes, 0)
		case "delete":
			applyErr = workspace.RemoveRegularRoot(ws.Root, op.path)
		case "rename":
			_, applyErr = workspace.RenameRegularRoot(ws.Root, op.path, op.renameTo)
		}
		if applyErr != nil {
			rollback()
			return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(applyErr), "batch_edits[%d] (%s %q) failed (rolled back): %v", idx, op.action, op.path, applyErr)
		}
		appliedCount++
		accessed = append(accessed, op.path)
		if op.renameTo != "" {
			accessed = append(accessed, op.renameTo)
		}

		entry := map[string]any{
			"path":   op.path,
			"action": op.action,
		}
		switch op.action {
		case "create":
			entry["created"] = true
			entry["bytes"] = op.sizeBytes
		case "patch":
			entry["edits_applied"] = op.editsApplied
			entry["summary"] = op.snippets
		case "delete":
			entry["deleted"] = true
			entry["bytes_removed"] = op.sizeBytes
		case "rename":
			entry["renamed_to"] = op.renameTo
			entry["bytes"] = op.sizeBytes
		}
		results = append(results, entry)

		if op.diffText != "" && !diffTrunc {
			if diffBuf.Len()+len(op.diffText) > maxBatchAutoDiffBytes {
				rem := maxBatchAutoDiffBytes - diffBuf.Len() - 48
				if rem > 0 {
					diffBuf.WriteString(truncateStringBytesUTF8(op.diffText, rem))
				}
				diffBuf.WriteString("\n... [auto_diff truncated at 16 KiB]\n")
				diffTrunc = true
			} else {
				diffBuf.WriteString(op.diffText)
			}
			if op.diffTruncated {
				diffTrunc = true
			}
		} else if op.diffTruncated {
			diffTrunc = true
		}
	}

	payload := map[string]any{
		"workspace_id":  ws.ID,
		"action":        "batch",
		"files_applied": len(results),
		"results":       results,
	}
	if diffBuf.Len() > 0 {
		payload["auto_diff"] = diffBuf.String()
		if diffTrunc {
			payload["auto_diff_truncated"] = true
		}
	}
	if u := e.WorkspaceConsoleURL(ws.ID, "diff"); u != "" {
		payload["console_url"] = u
	}
	effectiveMode := workspace.CapMode(ceiling, ws.Mode)
	if optionalBool(args, "lint_hints", true) {
		var lintFiles []editedFileSnapshot
		for _, op := range planned {
			if op.action == "create" || op.action == "patch" {
				lintFiles = append(lintFiles, editedFileSnapshot{Path: op.path, Content: op.newBytes})
			}
		}
		if hints := e.collectEditLintHints(ctx, ws, effectiveMode, lintFiles, optionalBool(args, "verify", false)); len(hints) > 0 {
			payload["lint_hints"] = hints
		}
	}
	return jsonResultWithTelemetry(payload, toolspec.CallTelemetry{
		Action:        "batch",
		Engine:        "open_root",
		Truncated:     diffTrunc,
		AccessedPaths: accessed,
	})
}

type textEdit struct {
	OldText string
	NewText string
}

func parseEdits(raw any) ([]textEdit, error) {
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return nil, errors.New("edits must be a non-empty array or create_content must be provided")
	}
	out := make([]textEdit, 0, len(items))
	for idx, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("edit[%d] must be an object", idx)
		}
		oldText, ok := m["old_text"].(string)
		if !ok {
			return nil, fmt.Errorf("edit[%d].old_text must be a string", idx)
		}
		newText, ok := m["new_text"].(string)
		if !ok {
			return nil, fmt.Errorf("edit[%d].new_text must be a string", idx)
		}
		out = append(out, textEdit{OldText: oldText, NewText: newText})
	}
	return out, nil
}

func matchLineNumbers(content, needle string) []int {
	var lines []int
	offset := 0
	for {
		idx := strings.Index(content[offset:], needle)
		if idx < 0 {
			break
		}
		abs := offset + idx
		lines = append(lines, 1+strings.Count(content[:abs], "\n"))
		offset = abs + len(needle)
	}
	return lines
}
