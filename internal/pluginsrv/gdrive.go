package pluginsrv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dervgen/graft-common/workspace"
)

var (
	validRcloneRemoteRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
)

const (
	maxDriveLSEntries = 500
	maxDriveLSDepth   = 5
)

// GDriveOptions configures the bundled Google Drive (rclone) MCP plugin server.
type GDriveOptions struct {
	Runner CommandRunner
}

// NewGDriveServer constructs the bundled Google Drive MCP stdio server backed by local rclone.
func NewGDriveServer(opts GDriveOptions) *Server {
	runner := opts.Runner
	if runner == nil {
		runner = osCommandRunner{}
	}
	h := &gdriveHandler{runner: runner}
	return NewServer("graft-plugin-gdrive", "1.0.0", []ToolDef{
		{
			Name:        "drive_status",
			Description: "Inspect local rclone readiness, configured Google Drive remote aliases, and optional quota summary (read-only, zero credentials exposed).",
			Annotations: ToolAnnotations{
				Title:           "Google Drive Status",
				ReadOnlyHint:    boolPtr(true),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"remote": map[string]any{"type": "string", "description": "Optional specific rclone remote alias (without trailing colon)."},
					"quota":  map[string]any{"type": "boolean", "description": "Query rclone about quota for the selected remote(s)."},
				},
			},
			Handler: h.handleStatus,
		},
		{
			Name:        "drive_ls",
			Description: "List files and directories under a configured rclone Google Drive remote (bounded up to 500 entries).",
			Annotations: ToolAnnotations{
				Title:           "List Google Drive Path",
				ReadOnlyHint:    boolPtr(true),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"remote":    map[string]any{"type": "string", "description": "Configured rclone remote alias (e.g. gdrive or models_ro)."},
					"path":      map[string]any{"type": "string", "description": "Relative directory path inside the remote (default root)."},
					"recursive": map[string]any{"type": "boolean", "description": "List recursively up to max_depth."},
					"max_depth": map[string]any{"type": "integer", "description": "Maximum recursion depth (1..5, default 1)."},
					"limit":     map[string]any{"type": "integer", "description": "Maximum entries to return (1..500, default 100)."},
				},
				"required": []string{"remote"},
			},
			Handler: h.handleLS,
		},
		{
			Name:        "drive_download",
			Description: "Download a file or directory from a configured rclone Google Drive remote to a local destination path (defaults to dry_run=true).",
			Annotations: ToolAnnotations{
				Title:           "Download from Google Drive",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"remote":      map[string]any{"type": "string", "description": "Configured rclone remote alias."},
					"remote_path": map[string]any{"type": "string", "description": "Relative path inside the remote."},
					"local_path":  map[string]any{"type": "string", "description": "Local destination path."},
					"dry_run":     map[string]any{"type": "boolean", "description": "Preview transfer only (default true)."},
				},
				"required": []string{"remote", "remote_path", "local_path"},
			},
			Handler: h.handleDownload,
		},
		{
			Name:        "drive_upload",
			Description: "Upload a local file or directory to a configured rclone Google Drive remote path (defaults to dry_run=true).",
			Annotations: ToolAnnotations{
				Title:           "Upload to Google Drive",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"local_path":  map[string]any{"type": "string", "description": "Local file or directory path to upload."},
					"remote":      map[string]any{"type": "string", "description": "Configured rclone remote alias."},
					"remote_path": map[string]any{"type": "string", "description": "Destination relative path inside the remote."},
					"dry_run":     map[string]any{"type": "boolean", "description": "Preview transfer only (default true)."},
				},
				"required": []string{"local_path", "remote", "remote_path"},
			},
			Handler: h.handleUpload,
		},
		{
			Name:        "drive_delete",
			Description: "Delete a remote file on Google Drive via rclone deletefile (Tier C destructive; defaults to dry_run=true and requires confirm=true).",
			Annotations: ToolAnnotations{
				Title:           "Delete Google Drive File",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(true),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"remote":      map[string]any{"type": "string", "description": "Configured rclone remote alias."},
					"remote_path": map[string]any{"type": "string", "description": "Relative file path inside the remote to delete."},
					"dry_run":     map[string]any{"type": "boolean", "description": "Preview only (default true)."},
					"confirm":     map[string]any{"type": "boolean", "description": "Must be true when dry_run=false."},
				},
				"required": []string{"remote", "remote_path"},
			},
			Handler: h.handleDelete,
		},
	})
}

type gdriveHandler struct {
	runner CommandRunner
}

func (h *gdriveHandler) requireRclone() (string, error) {
	bin, err := h.runner.LookPath("rclone")
	if err != nil {
		return "", errors.New("rclone binary not found on PATH; install rclone and configure a Google Drive remote (`rclone config`) on the agent host")
	}
	return bin, nil
}

func validateRcloneRemote(raw string) (string, error) {
	clean := strings.TrimSuffix(strings.TrimSpace(raw), ":")
	if !validRcloneRemoteRe.MatchString(clean) {
		return "", fmt.Errorf("invalid rclone remote alias %q (expected ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$)", raw)
	}
	return clean, nil
}

func validateRemotePath(raw string, allowEmpty bool) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		if allowEmpty {
			return "", nil
		}
		return "", errors.New("remote_path is required")
	}
	if strings.ContainsAny(p, "\x00\r\n") {
		return "", errors.New("remote_path contains invalid control characters")
	}
	if strings.HasPrefix(p, "-") {
		return "", errors.New("remote_path must not start with '-'")
	}
	norm := strings.ReplaceAll(p, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return "", errors.New("remote_path must not contain '..' traversal")
		}
	}
	return strings.TrimLeft(norm, "/"), nil
}

func validateLocalTransferPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", errors.New("local_path is required")
	}
	if strings.ContainsAny(p, "\x00\r\n") {
		return "", errors.New("local_path contains invalid control characters")
	}
	if strings.HasPrefix(p, "-") {
		return "", errors.New("local_path must not start with '-'")
	}
	clean := filepath.Clean(p)
	slash := filepath.ToSlash(clean)
	for _, seg := range strings.Split(slash, "/") {
		if seg == ".." {
			return "", errors.New("local_path must not contain '..' traversal")
		}
		if strings.EqualFold(seg, ".git") {
			return "", fmt.Errorf("refusing to access .git directory in local_path %q", clean)
		}
	}
	if workspace.IsSensitivePath(slash) || workspace.IsSensitivePath(filepath.Base(clean)) {
		return "", fmt.Errorf("refusing to access sensitive local path %q", clean)
	}
	return clean, nil
}

func (h *gdriveHandler) handleStatus(ctx context.Context, args map[string]any) (any, error) {
	bin, err := h.requireRclone()
	if err != nil {
		return nil, err
	}
	out, stderr, err := h.runner.Run(ctx, bin, "listremotes", "--ask-password=false")
	if err != nil {
		return nil, fmt.Errorf("rclone listremotes failed: %w (%s)", err, truncateOutput(strings.TrimSpace(string(stderr)), 400))
	}
	var remotes []string
	for _, line := range strings.Split(string(out), "\n") {
		name := strings.TrimSuffix(strings.TrimSpace(line), ":")
		if name != "" {
			remotes = append(remotes, name)
		}
	}
	filterRemote := stringArg(args, "remote")
	if filterRemote != "" {
		clean, vErr := validateRcloneRemote(filterRemote)
		if vErr != nil {
			return nil, vErr
		}
		found := false
		for _, r := range remotes {
			if r == clean {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("rclone remote %q is not configured (available: %v)", clean, remotes)
		}
		remotes = []string{clean}
	}
	res := map[string]any{
		"rclone_available": true,
		"remotes":          remotes,
	}
	if boolArg(args, "quota", false) && len(remotes) > 0 {
		quotas := make(map[string]any, len(remotes))
		for _, r := range remotes {
			qOut, qErrBuf, qErr := h.runner.Run(ctx, bin, "about", r+":", "--json", "--ask-password=false")
			if qErr != nil {
				quotas[r] = map[string]any{"error": truncateOutput(strings.TrimSpace(string(qErrBuf)), 200)}
				continue
			}
			var qMap map[string]any
			if jErr := json.Unmarshal(qOut, &qMap); jErr == nil {
				quotas[r] = qMap
			} else {
				quotas[r] = map[string]any{"raw": truncateOutput(strings.TrimSpace(string(qOut)), 300)}
			}
		}
		res["quotas"] = quotas
	}
	return res, nil
}

func (h *gdriveHandler) handleLS(ctx context.Context, args map[string]any) (any, error) {
	bin, err := h.requireRclone()
	if err != nil {
		return nil, err
	}
	remote, err := validateRcloneRemote(stringArg(args, "remote"))
	if err != nil {
		return nil, err
	}
	relPath, err := validateRemotePath(stringArg(args, "path"), true)
	if err != nil {
		return nil, err
	}
	recursive := boolArg(args, "recursive", false)
	maxDepth := intArg(args, "max_depth", 1)
	if maxDepth < 1 {
		maxDepth = 1
	}
	if maxDepth > maxDriveLSDepth {
		maxDepth = maxDriveLSDepth
	}
	limit := intArg(args, "limit", 100)
	if limit < 1 {
		limit = 1
	}
	if limit > maxDriveLSEntries {
		limit = maxDriveLSEntries
	}

	target := remote + ":" + relPath
	cmdArgs := []string{"lsjson", "--fast-list", "--ask-password=false"}
	if recursive {
		cmdArgs = append(cmdArgs, "-R", fmt.Sprintf("--max-depth=%d", maxDepth))
	}
	cmdArgs = append(cmdArgs, "--", target)
	out, stderr, err := h.runner.Run(ctx, bin, cmdArgs...)
	if err != nil {
		return nil, fmt.Errorf("rclone lsjson failed: %w (%s)", err, truncateOutput(strings.TrimSpace(string(stderr)), 400))
	}
	var entries []map[string]any
	if err := json.Unmarshal(out, &entries); err != nil {
		return nil, fmt.Errorf("parse rclone lsjson output: %w", err)
	}
	truncated := false
	if len(entries) > limit {
		entries = entries[:limit]
		truncated = true
	}
	return map[string]any{
		"remote":    remote,
		"path":      relPath,
		"count":     len(entries),
		"truncated": truncated,
		"entries":   entries,
	}, nil
}

func (h *gdriveHandler) handleDownload(ctx context.Context, args map[string]any) (any, error) {
	bin, err := h.requireRclone()
	if err != nil {
		return nil, err
	}
	remote, err := validateRcloneRemote(stringArg(args, "remote"))
	if err != nil {
		return nil, err
	}
	relPath, err := validateRemotePath(stringArg(args, "remote_path"), false)
	if err != nil {
		return nil, err
	}
	localPath, err := validateLocalTransferPath(stringArg(args, "local_path"))
	if err != nil {
		return nil, err
	}
	dryRun := boolArg(args, "dry_run", true)
	src := remote + ":" + relPath
	cmdArgs := []string{"copy", "--ask-password=false", "--multi-thread-streams=4", "--stats-one-line", "-v"}
	if dryRun {
		cmdArgs = append(cmdArgs, "--dry-run")
	}
	cmdArgs = append(cmdArgs, "--", src, localPath)
	out, stderr, err := h.runner.Run(ctx, bin, cmdArgs...)
	if err != nil {
		return nil, fmt.Errorf("rclone copy (download) failed: %w (%s)", err, truncateOutput(strings.TrimSpace(string(stderr)), 600))
	}
	return map[string]any{
		"ok":         true,
		"dry_run":    dryRun,
		"src":        src,
		"local_path": localPath,
		"output":     truncateOutput(strings.TrimSpace(string(out)+"\n"+string(stderr)), 2048),
	}, nil
}

func (h *gdriveHandler) handleUpload(ctx context.Context, args map[string]any) (any, error) {
	bin, err := h.requireRclone()
	if err != nil {
		return nil, err
	}
	localPath, err := validateLocalTransferPath(stringArg(args, "local_path"))
	if err != nil {
		return nil, err
	}
	remote, err := validateRcloneRemote(stringArg(args, "remote"))
	if err != nil {
		return nil, err
	}
	relPath, err := validateRemotePath(stringArg(args, "remote_path"), false)
	if err != nil {
		return nil, err
	}
	dryRun := boolArg(args, "dry_run", true)
	dst := remote + ":" + relPath
	cmdArgs := []string{"copy", "--ask-password=false", "--stats-one-line", "-v"}
	if dryRun {
		cmdArgs = append(cmdArgs, "--dry-run")
	}
	cmdArgs = append(cmdArgs, "--", localPath, dst)
	out, stderr, err := h.runner.Run(ctx, bin, cmdArgs...)
	if err != nil {
		return nil, fmt.Errorf("rclone copy (upload) failed: %w (%s)", err, truncateOutput(strings.TrimSpace(string(stderr)), 600))
	}
	return map[string]any{
		"ok":         true,
		"dry_run":    dryRun,
		"local_path": localPath,
		"dst":        dst,
		"output":     truncateOutput(strings.TrimSpace(string(out)+"\n"+string(stderr)), 2048),
	}, nil
}

func (h *gdriveHandler) handleDelete(ctx context.Context, args map[string]any) (any, error) {
	bin, err := h.requireRclone()
	if err != nil {
		return nil, err
	}
	remote, err := validateRcloneRemote(stringArg(args, "remote"))
	if err != nil {
		return nil, err
	}
	relPath, err := validateRemotePath(stringArg(args, "remote_path"), false)
	if err != nil {
		return nil, err
	}
	dryRun := boolArg(args, "dry_run", true)
	confirm := boolArg(args, "confirm", false)
	if !dryRun && !confirm {
		return nil, errors.New("drive_delete with dry_run=false requires confirm=true")
	}
	target := remote + ":" + relPath
	cmdArgs := []string{"deletefile", "--ask-password=false", "-v"}
	if dryRun {
		cmdArgs = append(cmdArgs, "--dry-run")
	}
	cmdArgs = append(cmdArgs, "--", target)
	out, stderr, err := h.runner.Run(ctx, bin, cmdArgs...)
	if err != nil {
		return nil, fmt.Errorf("rclone deletefile failed: %w (%s)", err, truncateOutput(strings.TrimSpace(string(stderr)), 600))
	}
	return map[string]any{
		"ok":      true,
		"dry_run": dryRun,
		"target":  target,
		"output":  truncateOutput(strings.TrimSpace(string(out)+"\n"+string(stderr)), 2048),
	}, nil
}
