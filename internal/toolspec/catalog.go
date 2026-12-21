package toolspec

import "github.com/dervgen/graft-client/internal/workspace"

// ToolAnnotations conveys MCP behavioral hints to Gemini Web.
type ToolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
}

// ToolSpec describes one MCP tool exposed by graft to Gemini Web.
type ToolSpec struct {
	Name         string                   `json:"name"`
	Description  string                   `json:"description"`
	RequiredMode workspace.PermissionMode `json:"-"`
	Annotations  ToolAnnotations          `json:"annotations"`
	InputSchema  map[string]any           `json:"inputSchema"`
}

func boolPtr(v bool) *bool {
	return &v
}

func readOnlyToolAnnotations(title string) ToolAnnotations {
	return ToolAnnotations{
		Title:           title,
		ReadOnlyHint:    boolPtr(true),
		DestructiveHint: boolPtr(false),
		IdempotentHint:  boolPtr(true),
		OpenWorldHint:   boolPtr(false),
	}
}

func destructiveToolAnnotations(title string) ToolAnnotations {
	return ToolAnnotations{
		Title:           title,
		ReadOnlyHint:    boolPtr(false),
		DestructiveHint: boolPtr(true),
		IdempotentHint:  boolPtr(false),
		OpenWorldHint:   boolPtr(false),
	}
}

// DefaultCatalog returns the 11 orthogonal MCP tools defined in RFC-0001, RFC-0003, RFC-0005, and PLAN-0007:
// list_workspaces, fork_workspace, workspace_context, list_files, read_file, search_text, git_inspect, edit_file, run_command, task_status, workspace_notes.
func DefaultCatalog() []ToolSpec {
	wsProp := map[string]any{
		"type":        "string",
		"description": "Opaque workspace / worktree identifier (e.g. wt_pr98).",
	}

	readOnlyAnn := readOnlyToolAnnotations
	destructiveAnn := destructiveToolAnnotations

	return []ToolSpec{
		{
			Name:         "list_workspaces",
			Description:  "List active baseline workspaces, host bare mirrors, and enabled server capabilities (call this before fork_workspace; session forks are hidden).",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyAnn("List Workspaces"),
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			Name:         "fork_workspace",
			Description:  "Fork an isolated conversation-scoped session workspace from a baseline workspace_id or mirror listed by list_workspaces (do not guess repo names).",
			RequiredMode: workspace.ModeRead,
			Annotations: ToolAnnotations{
				Title:           "Fork Workspace",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(false),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"source_workspace_id": map[string]any{"type": "string", "description": "Optional baseline or source workspace_id to fork from (inherits source mode ceiling and baseline overlay)."},
					"repo":                map[string]any{"type": "string", "description": "Repository name or owner/repo slug in host mirror when source_workspace_id is omitted (e.g. 'graft' or 'sautille-stroke/graft')."},
					"ref":                 map[string]any{"type": "string", "description": "Optional git branch, tag, or commit ref when forking by repo."},
					"purpose":             map[string]any{"type": "string", "description": "Concise task label derived from the conversation context (e.g. 'fix-oauth-redirect')."},
					"mode":                map[string]any{"type": "string", "enum": []string{"read", "write", "exec"}, "description": "Requested workspace mode (cannot exceed source workspace or token ceiling)."},
					"ro_deps":             map[string]any{"type": "array", "description": "Optional read-only companion workspaces ('<workspace_id>' or '<workspace_id>:<mount_name>') mounted under /workspace/<name> in run_command alongside /workspace/<repo>.", "items": map[string]any{"type": "string"}},
					"fetch":               map[string]any{"type": "boolean", "description": "When true, fetch the latest upstream commits from GitHub before creating the session workspace (requires a configured repository URL / GitHub key)."},
					"force_new":           map[string]any{"type": "boolean", "description": "Force creating a new session workspace even if the active MCP session already bound one."},
				},
				"required": []string{"purpose"},
			},
		},
		{
			Name:         "workspace_context",
			Description:  "Discover repo guidelines (AGENTS.md, GEMINI.md, .agents/rules), progressive skill index (.agents/skills), toolchain hints, persisted workspace_notes, and optional repo_map.",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyAnn("Workspace Context"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id": wsProp,
					"path":         map[string]any{"type": "string", "description": "Optional relative directory/file path to collect ancestor rules from (default '.')."},
					"include": map[string]any{
						"type":        "array",
						"description": "Sections to include (default: rules, skills, toolchain, notes; pass 'repo_map' for compact directory & symbol summary).",
						"items": map[string]any{
							"type": "string",
							"enum": []string{"rules", "skills", "toolchain", "notes", "repo_map"},
						},
					},
				},
				"required": []string{"workspace_id"},
			},
		},
		{
			Name:         "list_files",
			Description:  "List files or directories in entries[] inside a workspace (respects .gitignore and skips build caches/secrets, capped at 500 entries per page; supports offset/has_more/next_offset pagination).",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyAnn("List Files"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id":    wsProp,
					"path":            map[string]any{"type": "string", "description": "Relative directory path (default '.')."},
					"glob":            map[string]any{"type": "string", "description": "Optional filename or path glob filter."},
					"max_entries":     map[string]any{"type": "integer", "description": "Maximum entries to return (default 200, max 500)."},
					"offset":          map[string]any{"type": "integer", "description": "Zero-based pagination offset (default 0; pass next_offset when has_more=true)."},
					"max_depth":       map[string]any{"type": "integer", "description": "Optional directory depth limit relative to path (e.g. 1 for direct children only)."},
					"entry_type":      map[string]any{"type": "string", "enum": []string{"files", "dirs", "all"}, "description": "Entries to return: files (default), dirs, or all."},
					"include_ignored": map[string]any{"type": "boolean", "description": "Include gitignored or build-cache paths when true (secrets/.git remain blocked)."},
				},
				"required": []string{"workspace_id"},
			},
		},
		{
			Name:         "read_file",
			Description:  "Read line ranges, structural symbol outline, fair-budget batch slices (files), or multimodal images (mode='image') from a workspace via os.OpenRoot (capped at 500 lines / 48 KiB text or 2 MiB image; reports has_more when additional lines remain).",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyAnn("Read File"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id": wsProp,
					"path":         map[string]any{"type": "string", "description": "Workspace-relative file path (required unless files is provided)."},
					"mode":         map[string]any{"type": "string", "enum": []string{"lines", "outline", "image"}, "description": "Read mode: lines (default), outline (Go AST / heuristic), or image (PNG/JPEG/GIF/WebP <= 2 MiB)."},
					"start_line":   map[string]any{"type": "integer", "description": "1-based start line (default 1)."},
					"end_line":     map[string]any{"type": "integer", "description": "1-based inclusive end line (default start_line + 249)."},
					"ranges": map[string]any{
						"type":        "array",
						"description": "Optional multi-range slice requests (up to 6 segments sharing the 500-line / 48 KiB budget).",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"start_line": map[string]any{"type": "integer"},
								"end_line":   map[string]any{"type": "integer"},
							},
							"required": []string{"start_line", "end_line"},
						},
					},
					"files": map[string]any{
						"type":        "array",
						"description": "Optional batch read of 1..6 files sharing a unified 500-line / 48 KiB budget with fair per-file allocation (mutually exclusive with path).",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"path":       map[string]any{"type": "string", "description": "Workspace-relative file path."},
								"mode":       map[string]any{"type": "string", "enum": []string{"lines", "outline"}, "description": "Per-file read mode: lines (default) or outline."},
								"start_line": map[string]any{"type": "integer", "description": "1-based start line (default 1)."},
								"end_line":   map[string]any{"type": "integer", "description": "1-based inclusive end line."},
							},
							"required": []string{"path"},
						},
					},
				},
				"required": []string{"workspace_id"},
			},
		},
		{
			Name:         "search_text",
			Description:  "Search code and docs inside a workspace (uses ripgrep when available, Go sandbox fallback otherwise; excludes secrets, max 100 results).",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyAnn("Search Text"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id":     wsProp,
					"query":            map[string]any{"type": "string", "description": "Literal or regex search query."},
					"path":             map[string]any{"type": "string", "description": "Optional workspace-relative subdirectory to search (default '.')."},
					"glob":             map[string]any{"type": "string", "description": "Optional file glob filter."},
					"is_regex":         map[string]any{"type": "boolean", "description": "Treat query as regular expression when true."},
					"case_insensitive": map[string]any{"type": "boolean", "description": "Perform case-insensitive matching when true."},
					"context_lines":    map[string]any{"type": "integer", "description": "Lines of before/after context to attach per match (0..5)."},
					"mode":             map[string]any{"type": "string", "enum": []string{"matches", "files_only", "count"}, "description": "Output mode: matches (default), files_only, or per-file count."},
					"max_matches":      map[string]any{"type": "integer", "description": "Maximum items to return (default 50, max 100)."},
				},
				"required": []string{"workspace_id", "query"},
			},
		},
		{
			Name:         "git_inspect",
			Description:  "Inspect workspace git state (status, conflicts, diff_stat, diff, log, show, or blame; supports safe base_ref/head_ref ranges and 48 KiB diff pagination).",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyAnn("Inspect Git"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id": wsProp,
					"action": map[string]any{
						"type":        "string",
						"enum":        []string{"status", "conflicts", "diff_stat", "diff", "log", "show", "blame"},
						"description": "Inspection action: status, conflicts, diff_stat, diff, log, show, or blame.",
					},
					"base_ref":      map[string]any{"type": "string", "description": "Optional single commit, branch, or ref (e.g. main, HEAD~1, or refs/graft/sync-base)."},
					"head_ref":      map[string]any{"type": "string", "description": "Optional second commit/ref paired with base_ref to compare base_ref...head_ref (or ..)."},
					"diff_mode":     map[string]any{"type": "string", "enum": []string{"three_dot", "two_dot"}, "description": "Comparison operator when both base_ref and head_ref are supplied (default three_dot)."},
					"path":          map[string]any{"type": "string", "description": "Optional workspace-relative path filter (required for blame)."},
					"limit":         map[string]any{"type": "integer", "description": "Maximum log entries (default 20, max 100)."},
					"start_line":    map[string]any{"type": "integer", "description": "1-based start line for blame (default 1)."},
					"end_line":      map[string]any{"type": "integer", "description": "1-based inclusive end line for blame (max 200 lines per call)."},
					"offset":        map[string]any{"type": "integer", "description": "Byte offset for diff/show pagination (default 0)."},
					"max_bytes":     map[string]any{"type": "integer", "description": "Maximum bytes per diff/show page (default and max 49152)."},
					"context_lines": map[string]any{"type": "integer", "description": "Unified diff context lines (-U, 0..20, default 3)."},
				},
				"required": []string{"workspace_id", "action"},
			},
		},
		{
			Name:         "edit_file",
			Description:  "Apply exact unique text replacements, create, delete, rename, or transactionally batch-edit up to 8 files inside a writable workspace (returns bounded auto_diff and read-only lint_hints).",
			RequiredMode: workspace.ModeWrite,
			Annotations:  destructiveAnn("Edit File"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id": wsProp,
					"path":         map[string]any{"type": "string", "description": "Workspace-relative file path (required unless batch_edits is provided)."},
					"edits": map[string]any{
						"type":        "array",
						"description": "Ordered list of exact single-match replacements.",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"old_text": map[string]any{"type": "string", "description": "Exact unique target text to replace."},
								"new_text": map[string]any{"type": "string", "description": "Replacement text."},
							},
							"required": []string{"old_text", "new_text"},
						},
					},
					"create_content": map[string]any{"type": "string", "description": "Full content to write when creating a new file."},
					"delete":         map[string]any{"type": "boolean", "description": "When true, safely delete the regular file at path (cannot combine with edits, create_content, or rename_to)."},
					"rename_to":      map[string]any{"type": "string", "description": "Workspace-relative destination path to move/rename the regular file at path."},
					"batch_edits": map[string]any{
						"type":        "array",
						"description": "Transactional multi-file edit batch (1..8 items, validated in full before applying; mutually exclusive with top-level path/edits/create_content/delete/rename_to).",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"path": map[string]any{"type": "string", "description": "Workspace-relative file path."},
								"edits": map[string]any{
									"type": "array",
									"items": map[string]any{
										"type": "object",
										"properties": map[string]any{
											"old_text": map[string]any{"type": "string"},
											"new_text": map[string]any{"type": "string"},
										},
										"required": []string{"old_text", "new_text"},
									},
								},
								"create_content": map[string]any{"type": "string"},
								"delete":         map[string]any{"type": "boolean"},
								"rename_to":      map[string]any{"type": "string"},
							},
							"required": []string{"path"},
						},
					},
					"lint_hints":       map[string]any{"type": "boolean", "description": "Attach fast read-only Go/JSON lint_hints after editing (default true)."},
					"include_diff":     map[string]any{"type": "boolean", "description": "Include bounded unified auto_diff in the response (default true; pass false when creating large files to save context tokens)."},
					"verify":           map[string]any{"type": "boolean", "description": "When true in exec workspaces, also run fast read-only sandboxed linter checks (e.g. ruff for Python)."},
					"switch_workspace": map[string]any{"type": "boolean", "description": "Explicitly allow switching away from the session's bound workspace."},
				},
				"required": []string{"workspace_id"},
			},
		},
		{
			Name:         "run_command",
			Description:  "Run an allowlisted command inside an isolated sandboxed exec workspace (prefer wait_seconds=180..300 to avoid polling; if detached, poll with read-only task_status; output capped at 32 KiB).",
			RequiredMode: workspace.ModeExec,
			Annotations:  destructiveAnn("Run Command"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id": wsProp,
					"action": map[string]any{
						"type":        "string",
						"enum":        []string{"run", "status", "kill"},
						"description": "Execution action: run (default), status (legacy alias for read-only task_status), or kill (terminate task_id).",
					},
					"argv": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Direct command argv when action='run' (e.g. [\"go\", \"test\", \"./...\"]).",
					},
					"task_id":         map[string]any{"type": "string", "description": "Background task identifier for action='status' or 'kill'."},
					"wait_seconds":    map[string]any{"type": "integer", "description": "Max seconds to wait synchronously before returning running + task_id (0..300; prefer 180..300 to minimize polling prompts)."},
					"timeout_seconds": map[string]any{"type": "integer", "description": "Execution timeout ceiling (default 60, max 300)."},
					"offset_bytes":    map[string]any{"type": "integer", "description": "Optional byte offset for paging status output."},
					"max_bytes":       map[string]any{"type": "integer", "description": "Optional page size in bytes when offset_bytes is provided (max 32768)."},
					"ro_deps": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Optional read-only sibling workspace/baseline IDs (max 4, '<ws_id>' or '<ws_id>:<mount_name>') mounted under /workspace/<name> alongside the writable target workspace under /workspace/<target_repo>.",
					},
					"switch_workspace": map[string]any{"type": "boolean", "description": "Explicitly allow switching away from the session's bound workspace."},
				},
				"required": []string{"workspace_id"},
			},
		},
		{
			Name:         "task_status",
			Description:  "Read-only status check and paginated output reader for an async background task started by run_command, ssh_exec, or colab_exec (safe to poll without mutating workspace state).",
			RequiredMode: workspace.ModeExec,
			Annotations:  readOnlyAnn("Poll Task Status"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"task_id":      map[string]any{"type": "string", "description": "Background task identifier returned by run_command, ssh_exec, or colab_exec."},
					"workspace_id": map[string]any{"type": "string", "description": "Workspace identifier associated with the task (required for local tasks and tasks started with workspace_id; omit only for standalone ssh_exec/colab_exec tasks)."},
					"runner": map[string]any{
						"type":        "string",
						"enum":        []string{"auto", "local", "ssh", "colab"},
						"description": "Optional task runner filter: auto (default), local, ssh, or colab.",
					},
					"offset_bytes": map[string]any{"type": "integer", "description": "Optional byte offset for paging captured output."},
					"max_bytes":    map[string]any{"type": "integer", "description": "Optional page size in bytes when offset_bytes is provided (max 32768)."},
				},
				"required": []string{"task_id"},
			},
		},
		{
			Name:         "workspace_notes",
			Description:  "Persist or inspect per-workspace task goal, plan, checklist, and findings outside git diff (surfaced automatically by workspace_context).",
			RequiredMode: workspace.ModeWrite,
			Annotations: ToolAnnotations{
				Title:           "Workspace Notes",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(false),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id": wsProp,
					"action": map[string]any{
						"type":        "string",
						"enum":        []string{"get", "set", "clear"},
						"description": "Action: get (default), set (update goal/plan/checklist/findings), or clear.",
					},
					"goal": map[string]any{"type": "string", "description": "Concise task objective for action='set'."},
					"plan": map[string]any{"type": "string", "description": "Structured execution plan markdown for action='set'."},
					"checklist": map[string]any{
						"type":        "array",
						"description": "Ordered task checklist steps for action='set'.",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"title":  map[string]any{"type": "string"},
								"status": map[string]any{"type": "string", "enum": []string{"pending", "in_progress", "done", "blocked"}},
							},
							"required": []string{"title"},
						},
					},
					"findings": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Full replacement list of key findings for action='set'.",
					},
					"append_finding":   map[string]any{"type": "string", "description": "Append a single finding without overwriting existing findings."},
					"switch_workspace": map[string]any{"type": "boolean", "description": "Explicitly allow switching away from the session's bound workspace."},
				},
				"required": []string{"workspace_id"},
			},
		},
	}
}

// CapabilityPolicy holds unified opt-in MCP capability flags with positive Allow* polarity.
type CapabilityPolicy struct {
	AllowMCPFork        bool
	AllowMCPGitHub      bool
	AllowMCPGitHubRead  *bool
	AllowMCPGitHubWrite *bool
	AllowMCPInitEnv     bool
	AllowMCPSSH         bool
	AllowMCPColab       bool
	AllowMCPFleet       bool
}

// CatalogOptions aliases CapabilityPolicy for backward compatibility with catalog callers.
type CatalogOptions = CapabilityPolicy

// ResolveGitHub computes effective read and write GitHub MCP permissions.
func (p CapabilityPolicy) ResolveGitHub() (allowRead, allowWrite bool) {
	return ResolveGitHubCapabilities(p.AllowMCPGitHub, p.AllowMCPGitHubRead, p.AllowMCPGitHubWrite)
}

// ResolveGitHubForMode computes effective read/write GitHub MCP permissions clamped to mode.
func (p CapabilityPolicy) ResolveGitHubForMode(mode workspace.PermissionMode) (allowRead, allowWrite bool) {
	allowRead, allowWrite = p.ResolveGitHub()
	if !mode.Allows(workspace.ModeWrite) {
		allowWrite = false
	}
	return allowRead, allowWrite
}

// ToMap returns the JSON wire capabilities map exposed by list_workspaces and /api/v1/connection-info.
func (p CapabilityPolicy) ToMap() map[string]bool {
	ghRead, ghWrite := p.ResolveGitHub()
	return map[string]bool{
		"allow_mcp_fork":         p.AllowMCPFork,
		"allow_mcp_github":       ghRead || ghWrite,
		"allow_mcp_github_read":  ghRead,
		"allow_mcp_github_write": ghWrite,
		"allow_mcp_initenv":      p.AllowMCPInitEnv,
		"allow_mcp_ssh":          p.AllowMCPSSH,
		"allow_mcp_colab":        p.AllowMCPColab,
		"allow_mcp_fleet":        p.AllowMCPFleet,
	}
}

// ResolveGitHubCapabilities computes effective read vs write GitHub MCP permissions while
// preserving backwards compatibility with AllowMCPGitHub when granular overrides are nil.
func ResolveGitHubCapabilities(allowAll bool, readOverride, writeOverride *bool) (allowRead, allowWrite bool) {
	allowRead = allowAll
	if readOverride != nil {
		allowRead = *readOverride
	}
	allowWrite = allowAll
	if writeOverride != nil {
		allowWrite = *writeOverride
	}
	return allowRead, allowWrite
}

// Catalog returns the full tool catalog, optionally including host-side GitHub workflow tools
// when allowMCPGitHub is explicitly enabled.
func Catalog(allowMCPGitHub bool) []ToolSpec {
	return CatalogWithOptions(allowMCPGitHub, false)
}

// CatalogWithOptions returns the tool catalog with opt-in GitHub and InitEnv host-side tools.
func CatalogWithOptions(allowMCPGitHub, allowMCPInitEnv bool) []ToolSpec {
	return CatalogWithAllOptions(allowMCPGitHub, allowMCPInitEnv, false, false)
}

// CatalogWithAllOptions returns the tool catalog including opt-in GitHub, InitEnv, SSH, and Colab tools.
func CatalogWithAllOptions(allowMCPGitHub, allowMCPInitEnv, allowMCPSSH, allowMCPColab bool) []ToolSpec {
	return CatalogWithCapabilityOptions(CatalogOptions{
		AllowMCPGitHub:  allowMCPGitHub,
		AllowMCPInitEnv: allowMCPInitEnv,
		AllowMCPSSH:     allowMCPSSH,
		AllowMCPColab:   allowMCPColab,
	})
}

// CatalogWithCapabilityOptions returns the tool catalog filtered by granular GitHub read/write,
// InitEnv, SSH, and Colab capability flags.
func CatalogWithCapabilityOptions(opts CatalogOptions) []ToolSpec {
	base := DefaultCatalog()
	out := make([]ToolSpec, 0, len(base)+18)
	out = append(out, base...)
	ghRead, ghWrite := opts.ResolveGitHub()
	if ghRead {
		out = append(out, GitHubReadCatalog()...)
	}
	if ghWrite {
		out = append(out, GitHubWriteCatalog()...)
	}
	if opts.AllowMCPInitEnv {
		out = append(out, InitEnvCatalog()...)
	}
	if opts.AllowMCPSSH {
		out = append(out, SSHRemoteCatalog()...)
	}
	if opts.AllowMCPColab {
		out = append(out, ColabCatalog()...)
	}
	if opts.AllowMCPFleet {
		out = append(out, FleetCatalog()...)
	}
	return out
}

// FleetCatalog returns the 3 orthogonal cross-repo review tools (RFC-0009):
// fleet_manage, fleet_inspect, and review_ledger.
func FleetCatalog() []ToolSpec {
	return []ToolSpec{
		{
			Name:         "fleet_manage",
			Description:  "Manage repo-agnostic repository fleets (list, get, upsert, delete, import_manifest from JSON/YAML/Markdown-YAML, sync baseline mirrors, sync_status). Does not rebind the active session workspace.",
			RequiredMode: workspace.ModeRead,
			Annotations: ToolAnnotations{
				Title:           "Manage Repo Fleets",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action": map[string]any{
						"type":        "string",
						"enum":        []string{"list", "get", "upsert", "delete", "import_manifest", "sync", "sync_status"},
						"description": "Fleet action (default 'list'). Mutating actions (upsert, delete, import_manifest, sync) require write mode; sync also requires GitHub read capability.",
					},
					"fleet_id":         map[string]any{"type": "string", "description": "Fleet identifier matching ^[a-z0-9][a-z0-9_-]{1,31}$."},
					"name":             map[string]any{"type": "string", "description": "Human-readable fleet display name."},
					"description":      map[string]any{"type": "string", "description": "Optional fleet description."},
					"source_org":       map[string]any{"type": "string", "description": "Optional GitHub org name for auto-populating repositories."},
					"source_query":     map[string]any{"type": "string", "description": "Optional substring filter when listing org repositories."},
					"include_archived": map[string]any{"type": "boolean", "description": "Include archived repos during org resolution or manifest import (default false)."},
					"include_planned":  map[string]any{"type": "boolean", "description": "Include status=planned entries during manifest import (default false)."},
					"exclude_repos":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Repo names or owner/repo slugs excluded from org sync."},
					"default_ref":      map[string]any{"type": "string", "description": "Optional default git branch/tag/commit for fleet repos."},
					"repos": map[string]any{
						"type":        "array",
						"description": "For upsert: repo strings ('owner/repo' or HTTPS URL) or objects ({repo, repo_url, ref, layer, category, status, tags}). For sync: optional subset filter.",
						"items":       map[string]any{"oneOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "object"}}},
					},
					"resolve_org":         map[string]any{"type": "boolean", "description": "When true on upsert with source_org and empty repos, resolve repos via github_list_repos."},
					"source_workspace_id": map[string]any{"type": "string", "description": "For import_manifest: workspace_id containing the manifest file."},
					"path":                map[string]any{"type": "string", "description": "For import_manifest: workspace-relative JSON/YAML/Markdown manifest path (<= 256 KiB)."},
					"manifest_content":    map[string]any{"type": "string", "description": "For import_manifest: inline JSON/YAML/Markdown manifest content (mutually exclusive with path)."},
					"default_owner":       map[string]any{"type": "string", "description": "Optional fallback GitHub owner when manifest entries only specify bare repo names."},
					"sync_id":             map[string]any{"type": "string", "description": "Optional sync job ID for action='sync_status'."},
					"ref":                 map[string]any{"type": "string", "description": "Optional git ref override for action='sync'."},
					"key_id":              map[string]any{"type": "string", "description": "Optional host GitHub keyring key_id for org listing or sync."},
					"refresh_org":         map[string]any{"type": "boolean", "description": "Refresh fleet repo list from source_org before syncing."},
					"ttl":                 map[string]any{"type": "string", "description": "Optional baseline TTL duration for action='sync' (default 720h)."},
					"wait_seconds":        map[string]any{"type": "integer", "description": "Seconds to wait for sync completion before returning live status (0..60, default 10)."},
				},
			},
		},
		{
			Name:         "fleet_inspect",
			Description:  "Read-only cross-repo inspection across a fleet or workspace_ids[] (overview with manifests/deps/rules/drift, fair-budget search, cross-repo read_batch up to 6 slices, and incremental diff_since). Never modifies bound session workspace.",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyToolAnnotations("Inspect Repo Fleet"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action": map[string]any{
						"type":        "string",
						"enum":        []string{"overview", "search", "read_batch", "diff_since"},
						"description": "Inspection action (default 'overview').",
					},
					"fleet_id":         map[string]any{"type": "string", "description": "Optional target fleet_id (falls back to workspace_ids or all active baselines)."},
					"workspace_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional explicit list of baseline/workspace IDs (max 64)."},
					"repos":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional repo name filter within the target set."},
					"tags":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional fleet tag filter."},
					"review_id":        map[string]any{"type": "string", "description": "Optional review campaign ID to overlay review status/reviewed_sha/drifted or drive diff_since."},
					"since_shas":       map[string]any{"type": "object", "description": "Optional map of repo or workspace_id -> base SHA for action='diff_since'."},
					"offset":           map[string]any{"type": "integer", "description": "Repository pagination offset (default 0)."},
					"limit":            map[string]any{"type": "integer", "description": "Maximum repos per overview/diff_since page (default 20, max 50)."},
					"query":            map[string]any{"type": "string", "description": "Search literal or regex query for action='search'."},
					"glob":             map[string]any{"type": "string", "description": "Optional filename/path glob filter for action='search'."},
					"is_regex":         map[string]any{"type": "boolean", "description": "Treat query as regex for action='search'."},
					"case_insensitive": map[string]any{"type": "boolean", "description": "Case-insensitive matching for action='search'."},
					"context_lines":    map[string]any{"type": "integer", "description": "Before/after lines per match (0..3) for action='search'."},
					"mode":             map[string]any{"type": "string", "enum": []string{"matches", "files_only", "count"}, "description": "Output mode for action='search' (default 'matches')."},
					"per_repo_limit":   map[string]any{"type": "integer", "description": "Max hits per repo in action='search' (default 5, max 20) for cross-repo fairness."},
					"max_matches":      map[string]any{"type": "integer", "description": "Max total hits returned in action='search' (default 50, max 100)."},
					"files": map[string]any{
						"type":        "array",
						"description": "For action='read_batch': 1..6 cross-repo slices sharing a 500-line / 48 KiB budget.",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"workspace_id": map[string]any{"type": "string"},
								"path":         map[string]any{"type": "string"},
								"mode":         map[string]any{"type": "string", "enum": []string{"lines", "outline"}},
								"start_line":   map[string]any{"type": "integer"},
								"end_line":     map[string]any{"type": "integer"},
							},
							"required": []string{"workspace_id", "path"},
						},
					},
				},
				"required": []string{"action"},
			},
		},
		{
			Name:         "review_ledger",
			Description:  "Persistent cross-conversation, cross-repo audit campaign ledger stored outside git trees (list, create, get, summary, next_batch, update_repo, upsert_finding, delete_finding, export Markdown). Tracks reviewed_sha drift and structured P0-P3 findings.",
			RequiredMode: workspace.ModeRead,
			Annotations: ToolAnnotations{
				Title:           "Cross-Repo Review Ledger",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(false),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action": map[string]any{
						"type":        "string",
						"enum":        []string{"list", "create", "get", "summary", "next_batch", "update_repo", "upsert_finding", "delete_finding", "export"},
						"description": "Ledger action (default 'list'). Mutating actions require write mode.",
					},
					"review_id":      map[string]any{"type": "string", "description": "Review campaign identifier matching ^[a-z0-9][a-z0-9_-]{1,31}$."},
					"title":          map[string]any{"type": "string", "description": "Campaign title or finding title depending on action."},
					"goal":           map[string]any{"type": "string", "description": "Optional campaign objective/scope."},
					"fleet_id":       map[string]any{"type": "string", "description": "Optional fleet_id to populate repos on action='create'."},
					"repos":          map[string]any{"type": "array", "items": map[string]any{"oneOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "object"}}}, "description": "Optional explicit repository entries on action='create'."},
					"repo":           map[string]any{"type": "string", "description": "Target repository key for update_repo, upsert_finding, or get filter."},
					"workspace_id":   map[string]any{"type": "string", "description": "Optional associated baseline workspace_id."},
					"status":         map[string]any{"type": "string", "description": "Repo status (pending|in_progress|reviewed|skipped|blocked) or finding status (open|fixed|wontfix|issue_filed)."},
					"reviewed_sha":   map[string]any{"type": "string", "description": "Reviewed commit SHA (auto-filled from workspace BaseSHA when status='reviewed' and omitted)."},
					"summary":        map[string]any{"type": "string", "description": "Concise repository audit summary."},
					"reviewer_note":  map[string]any{"type": "string", "description": "Optional handoff note for subsequent conversations."},
					"tags":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional tags (e.g. 'layer:2')."},
					"tag":            map[string]any{"type": "string", "description": "Optional tag filter for action='next_batch'."},
					"batch_size":     map[string]any{"type": "integer", "description": "Repos returned by action='next_batch' (default 5, max 10)."},
					"finding_id":     map[string]any{"type": "string", "description": "Existing finding ID to update or delete."},
					"severity":       map[string]any{"type": "string", "enum": []string{"P0", "P1", "P2", "P3"}, "description": "Finding severity or get filter."},
					"category":       map[string]any{"type": "string", "enum": []string{"arch", "security", "quality", "debt", "docs", "deps", "perf", "test"}, "description": "Finding category."},
					"path":           map[string]any{"type": "string", "description": "Repository-relative file path for the finding."},
					"line":           map[string]any{"type": "integer", "description": "1-based source line number for the finding."},
					"evidence":       map[string]any{"type": "string", "description": "Concrete grounded evidence snippet/summary."},
					"recommendation": map[string]any{"type": "string", "description": "Recommended remediation."},
					"issue_url":      map[string]any{"type": "string", "description": "Optional http(s) URL of a linked GitHub Issue."},
					"offset":         map[string]any{"type": "integer", "description": "Byte offset for action='export' pagination (default 0)."},
					"max_bytes":      map[string]any{"type": "integer", "description": "Maximum bytes per export page (default and max 49152)."},
				},
			},
		},
	}
}

// InitEnvCatalog returns the opt-in host-side workspace dev environment bootstrap tool.
func InitEnvCatalog() []ToolSpec {
	wsProp := map[string]any{
		"type":        "string",
		"description": "Target mutable session workspace identifier.",
	}
	return []ToolSpec{
		{
			Name:         "init_workspace_env",
			Description:  "Initialize a workspace's dev environment on the host: detect manifests, bind shared offline caches (Bazel disk_cache/distdir, Go, npm/pnpm, Python/uv, LLVM/ccache), generate untracked .bazelrc.user, and optionally run safe lockfile-only dependency prewarm (--ignore-scripts, zero arbitrary scripts).",
			RequiredMode: workspace.ModeWrite,
			Annotations: ToolAnnotations{
				Title:           "Initialize Workspace Dev Env",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id": wsProp,
					"profiles": map[string]any{
						"type":        "array",
						"description": "Tool profiles to initialize (default auto-detected from manifests: bazel, go, npm, python, llvm).",
						"items": map[string]any{
							"type": "string",
							"enum": []string{"auto", "all", "bazel", "go", "npm", "python", "llvm"},
						},
					},
					"bazel_version":              map[string]any{"type": "string", "description": "Optional Bazel version override (defaults to workspace .bazelversion or 9.3.1)."},
					"configure_bazelrc":          map[string]any{"type": "boolean", "description": "Write git-excluded .bazelrc.user pointing to shared disk_cache, repository_cache, distdir, and BCR (default true when Bazel profile active)."},
					"prewarm":                    map[string]any{"type": "boolean", "description": "Run allowlisted host-side dependency prewarm (go mod download, bazel fetch, pnpm fetch --ignore-scripts, uv sync --frozen --no-install-project)."},
					"install_missing_toolchains": map[string]any{"type": "boolean", "description": "Install missing managed toolchains into DataDir/toolchains without root when true."},
					"switch_workspace":           map[string]any{"type": "boolean", "description": "Explicitly allow switching away from the session's bound workspace."},
				},
				"required": []string{"workspace_id"},
			},
		},
	}
}

// GitHubCatalog returns all 8 opt-in MCP tools bridging host-managed GitHub keyring, issues & PR operations.
func GitHubCatalog() []ToolSpec {
	out := make([]ToolSpec, 0, 8)
	out = append(out, GitHubReadCatalog()...)
	out = append(out, GitHubWriteCatalog()...)
	return out
}

// GitHubReadCatalog returns the read-only and local-clone GitHub MCP tools (list_repos, clone, pr_status, issue).
func GitHubReadCatalog() []ToolSpec {
	wsProp := map[string]any{
		"type":        "string",
		"description": "Target workspace / worktree identifier.",
	}

	return []ToolSpec{
		{
			Name:         "github_list_repos",
			Description:  "List GitHub repositories accessible via the host-managed PAT (including default_branch, already_mirrored, and baseline_id) so you never have to guess owner/repo.",
			RequiredMode: workspace.ModeRead,
			Annotations: ToolAnnotations{
				Title:           "List GitHub Repos",
				ReadOnlyHint:    boolPtr(true),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"org":              map[string]any{"type": "string", "description": "Optional GitHub organization login (e.g. 'my-org')."},
					"query":            map[string]any{"type": "string", "description": "Optional case-insensitive substring filter on full_name or description."},
					"include_archived": map[string]any{"type": "boolean", "description": "Include archived repositories when true (default false)."},
					"limit":            map[string]any{"type": "integer", "description": "Maximum repositories to return (default 50, max 100)."},
					"key_id":           map[string]any{"type": "string", "description": "Optional host keyring PAT identifier."},
				},
			},
		},
		{
			Name:         "github_clone",
			Description:  "Clone a GitHub repository (using host-managed PAT, never exposed to bwrap or workspace files) into an isolated session or immutable baseline workspace.",
			RequiredMode: workspace.ModeRead,
			Annotations: ToolAnnotations{
				Title:           "Clone GitHub Repo",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"repo_url":  map[string]any{"type": "string", "description": "GitHub HTTPS URL (https://github.com/owner/repo) or owner/repo shorthand."},
					"ref":       map[string]any{"type": "string", "description": "Optional branch, tag, or commit SHA to check out (defaults to repo default branch)."},
					"mode":      map[string]any{"type": "string", "enum": []string{"read", "write", "exec"}, "description": "Workspace permission ceiling (default read; cannot exceed token/server max mode)."},
					"kind":      map[string]any{"type": "string", "enum": []string{"session", "baseline"}, "description": "Workspace role: session (default, mutable/isolated) or baseline (immutable shared template)."},
					"purpose":   map[string]any{"type": "string", "description": "Concise task label for this cloned workspace."},
					"key_id":    map[string]any{"type": "string", "description": "Optional host keyring PAT identifier (uses default or repo-matched key when omitted)."},
					"ttl":       map[string]any{"type": "string", "description": "Optional workspace TTL duration (e.g. 12h, 24h)."},
					"force_new": map[string]any{"type": "boolean", "description": "Explicitly allow cloning and re-binding when the current MCP session already has a bound workspace."},
				},
				"required": []string{"repo_url"},
			},
		},
		{
			Name:         "github_pr_status",
			Description:  "Inspect the GitHub Pull Request linked to a workspace, including mergeability, head_sha, CI checks, and optional reviews, inline comments, and changed files.",
			RequiredMode: workspace.ModeRead,
			Annotations: ToolAnnotations{
				Title:           "GitHub PR Status",
				ReadOnlyHint:    boolPtr(true),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id":     wsProp,
					"pull_number":      map[string]any{"type": "integer", "description": "Optional explicit Pull Request number (defaults to workspace-linked PR or branch lookup)."},
					"include_reviews":  map[string]any{"type": "boolean", "description": "Include PR review summaries when true."},
					"include_comments": map[string]any{"type": "boolean", "description": "Include inline diff review comments and PR conversation comments when true."},
					"include_files":    map[string]any{"type": "boolean", "description": "Include changed file stats when true."},
					"repo_url":         map[string]any{"type": "string", "description": "Optional GitHub repository URL override when workspace was not cloned from GitHub."},
					"key_id":           map[string]any{"type": "string", "description": "Optional host keyring PAT identifier."},
				},
				"required": []string{"workspace_id"},
			},
		},
		{
			Name:         "github_issue",
			Description:  "List GitHub repository issues or inspect a specific issue (with comments) via the host-managed PAT.",
			RequiredMode: workspace.ModeRead,
			Annotations: ToolAnnotations{
				Title:           "Inspect GitHub Issues",
				ReadOnlyHint:    boolPtr(true),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id": map[string]any{"type": "string", "description": "Optional workspace_id to infer repo_url and key_id."},
					"repo_url":     map[string]any{"type": "string", "description": "GitHub HTTPS URL or owner/repo shorthand (optional if workspace_id has repo_url)."},
					"issue_number": map[string]any{"type": "integer", "description": "Optional issue number to inspect full details and comments (lists issues when omitted)."},
					"state":        map[string]any{"type": "string", "enum": []string{"open", "closed", "all"}, "description": "Issue state filter when listing (default open)."},
					"labels":       map[string]any{"type": "string", "description": "Optional comma-separated label names when listing."},
					"limit":        map[string]any{"type": "integer", "description": "Maximum issues to return when listing (default 20, max 30)."},
					"key_id":       map[string]any{"type": "string", "description": "Optional host keyring PAT identifier."},
				},
			},
		},
	}
}

// GitHubWriteCatalog returns remote-mutating GitHub MCP tools (submit_pr, merge_pr, rebase, pr_comment).
func GitHubWriteCatalog() []ToolSpec {
	wsProp := map[string]any{
		"type":        "string",
		"description": "Target workspace / worktree identifier.",
	}

	return []ToolSpec{
		{
			Name:         "github_submit_pr",
			Description:  "Commit pending edits (if commit_message provided), push a non-protected feature branch, and create (or reuse an open) GitHub Pull Request. Pass preflight_only=true to run read-only verification/citation/governance checks without committing or pushing.",
			RequiredMode: workspace.ModeWrite,
			Annotations: ToolAnnotations{
				Title:           "Submit GitHub PR",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(true),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id":     wsProp,
					"title":            map[string]any{"type": "string", "description": "Pull Request title (follow repo conventions, e.g. '<type>(<scope>): <desc> [<model-tag>]')."},
					"body":             map[string]any{"type": "string", "description": "Pull Request markdown description (include '> **Operated by**: `<model-tag>`' when required)."},
					"commit_message":   map[string]any{"type": "string", "description": "Commit message used when the workspace has uncommitted changes."},
					"branch":           map[string]any{"type": "string", "description": "Feature branch name to push (protected main/master/base branches are blocked; defaults to graft/<workspace_id>)."},
					"base":             map[string]any{"type": "string", "description": "Optional target base branch (defaults to repository default branch)."},
					"draft":            map[string]any{"type": "boolean", "description": "Create Pull Request as draft when true."},
					"force":            map[string]any{"type": "boolean", "description": "Use --force-with-lease when updating an existing feature branch."},
					"repo_url":         map[string]any{"type": "string", "description": "Optional GitHub repository URL override when workspace was pushed via Zero-SSH CLI."},
					"key_id":           map[string]any{"type": "string", "description": "Optional host keyring PAT identifier."},
					"preflight_only":   map[string]any{"type": "boolean", "description": "When true, run read-only preflight checks (tree fingerprint, unread governance docs, partial reads, blind citations) and return without committing or pushing."},
					"switch_workspace": map[string]any{"type": "boolean", "description": "Explicitly allow switching away from the session's bound workspace."},
				},
				"required": []string{"workspace_id", "title"},
			},
		},
		{
			Name:         "github_merge_pr",
			Description:  "Merge a GitHub Pull Request using optimistic head_sha locking; requires confirm=true ONLY after explicit user confirmation in chat.",
			RequiredMode: workspace.ModeWrite,
			Annotations: ToolAnnotations{
				Title:           "Merge GitHub PR",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(true),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id":     wsProp,
					"sha":              map[string]any{"type": "string", "description": "Expected PR head commit SHA from github_pr_status (optimistic lock)."},
					"confirm":          map[string]any{"type": "boolean", "description": "Must be true ONLY after showing PR summary + head_sha + checks to the user and receiving explicit confirmation."},
					"pull_number":      map[string]any{"type": "integer", "description": "Optional Pull Request number (defaults to workspace-linked PR)."},
					"merge_method":     map[string]any{"type": "string", "enum": []string{"squash", "merge", "rebase"}, "description": "Merge strategy (default squash)."},
					"commit_title":     map[string]any{"type": "string", "description": "Optional merge commit title."},
					"commit_message":   map[string]any{"type": "string", "description": "Optional merge commit message."},
					"delete_branch":    map[string]any{"type": "boolean", "description": "Delete non-protected feature head branch after merge when true."},
					"repo_url":         map[string]any{"type": "string", "description": "Optional GitHub repository URL override."},
					"key_id":           map[string]any{"type": "string", "description": "Optional host keyring PAT identifier."},
					"switch_workspace": map[string]any{"type": "boolean", "description": "Explicitly allow switching away from the session's bound workspace."},
				},
				"required": []string{"workspace_id", "sha", "confirm"},
			},
		},
		{
			Name:         "github_rebase",
			Description:  "Rebase a writable workspace branch onto upstream base (or continue/abort an active rebase) on the host without exposing git or PATs inside bwrap.",
			RequiredMode: workspace.ModeWrite,
			Annotations: ToolAnnotations{
				Title:           "Rebase Workspace Branch",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(true),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id":     wsProp,
					"action":           map[string]any{"type": "string", "enum": []string{"start", "continue", "abort"}, "description": "Rebase action: start, continue, or abort."},
					"onto":             map[string]any{"type": "string", "description": "Optional target branch/ref to rebase onto for action='start' (defaults to origin/<base> or main)."},
					"fetch":            map[string]any{"type": "boolean", "description": "Fetch origin refs before rebasing when true (default true for start)."},
					"key_id":           map[string]any{"type": "string", "description": "Optional host keyring PAT identifier when fetching a private repository."},
					"switch_workspace": map[string]any{"type": "boolean", "description": "Explicitly allow switching away from the session's bound workspace."},
				},
				"required": []string{"workspace_id", "action"},
			},
		},
		{
			Name:         "github_pr_comment",
			Description:  "Post a general Pull Request comment or reply to an inline review comment (in_reply_to) on a linked GitHub PR.",
			RequiredMode: workspace.ModeWrite,
			Annotations: ToolAnnotations{
				Title:           "Comment on GitHub PR",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id":     wsProp,
					"body":             map[string]any{"type": "string", "description": "Markdown comment body (non-empty, max 16 KiB)."},
					"pull_number":      map[string]any{"type": "integer", "description": "Optional Pull Request number (defaults to workspace-linked PR)."},
					"in_reply_to":      map[string]any{"type": "integer", "description": "Optional inline review comment ID to reply to (posts a general PR comment when omitted)."},
					"repo_url":         map[string]any{"type": "string", "description": "Optional GitHub repository URL override."},
					"key_id":           map[string]any{"type": "string", "description": "Optional host keyring PAT identifier."},
					"switch_workspace": map[string]any{"type": "boolean", "description": "Explicitly allow switching away from the session's bound workspace."},
				},
				"required": []string{"workspace_id", "body"},
			},
		},
	}
}

// FilterByMode returns only tools permitted under maxMode.
func FilterByMode(catalog []ToolSpec, maxMode workspace.PermissionMode) []ToolSpec {
	out := make([]ToolSpec, 0, len(catalog))
	for _, spec := range catalog {
		if maxMode.Allows(spec.RequiredMode) {
			out = append(out, spec)
		}
	}
	return out
}

// FindSpec looks up a tool specification by name.
func FindSpec(catalog []ToolSpec, name string) (ToolSpec, bool) {
	for _, spec := range catalog {
		if spec.Name == name {
			return spec, true
		}
	}
	return ToolSpec{}, false
}

// SSHRemoteCatalog returns host-mediated SSH target inspection and execution tools.
func SSHRemoteCatalog() []ToolSpec {
	roDepsProp := map[string]any{
		"type":        "array",
		"items":       map[string]any{"type": "string"},
		"description": "Optional sibling workspace/baseline IDs (max 4) synced read-only alongside workspace_id.",
	}
	return []ToolSpec{
		{
			Name:         "ssh_list_targets",
			Description:  "List registered remote SSH test targets (host, port, OS, isolated work_root, allowed commands, verification status; never exposes private keys).",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyToolAnnotations("List SSH Targets"),
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			Name:         "ssh_exec",
			Description:  "Sync sanitized workspace code (never .git or secrets) to a host-registered SSH machine and execute an allowlisted build/test command (prefer wait_seconds=180..300; if detached, poll with read-only task_status and offset_bytes paging).",
			RequiredMode: workspace.ModeExec,
			Annotations:  destructiveToolAnnotations("Run Test via SSH Target"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_id":        map[string]any{"type": "string", "description": "Registered SSH target identifier (optional when a single or default target is configured)."},
					"workspace_id":     map[string]any{"type": "string", "description": "Optional workspace or baseline ID to sync and execute inside."},
					"ro_deps":          roDepsProp,
					"subdir":           map[string]any{"type": "string", "description": "Optional relative working directory inside the synced workspace."},
					"sync":             map[string]any{"type": "boolean", "description": "Sync workspace snapshot before executing (default true when workspace_id is set)."},
					"action":           map[string]any{"type": "string", "enum": []string{"run", "status", "kill"}, "description": "Execution action: run (default), status (legacy alias for read-only task_status), or kill."},
					"argv":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Allowlisted command argv to run remotely (e.g. [\"bazel\", \"test\", \"//tests:test_core\"])."},
					"task_id":          map[string]any{"type": "string", "description": "Background task identifier for action='status' or 'kill'."},
					"wait_seconds":     map[string]any{"type": "integer", "description": "Synchronous wait window before returning running + task_id (0..300; prefer 180..300 to minimize polling prompts)."},
					"timeout_seconds":  map[string]any{"type": "integer", "description": "Remote command timeout ceiling (default 120, max 1800)."},
					"offset_bytes":     map[string]any{"type": "integer", "description": "Optional byte offset for paging status output."},
					"max_bytes":        map[string]any{"type": "integer", "description": "Optional page size in bytes when offset_bytes is provided (max 32768)."},
					"switch_workspace": map[string]any{"type": "boolean", "description": "Explicitly allow switching away from the session's bound workspace."},
				},
			},
		},
	}
}

// ColabCatalog returns host-mediated Google Colab runtime lifecycle and test execution tools.
func ColabCatalog() []ToolSpec {
	roDepsProp := map[string]any{
		"type":        "array",
		"items":       map[string]any{"type": "string"},
		"description": "Optional sibling workspace/baseline IDs (max 4) packed read-only alongside workspace_id.",
	}
	return []ToolSpec{
		{
			Name:         "colab_list",
			Description:  "List host Google Colab CLI availability, enrolled ADC account slots (CU balance/allowed GPUs without credentials), and active/recent VM leases.",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyToolAnnotations("List Colab Accounts & Leases"),
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			Name:         "colab_apply",
			Description:  "Allocate a bounded Google Colab VM lease (CPU, CPU --high-mem, T4, T4 --high-mem, L4, A100/H100/G4 with confirm=true) with automatic account/tier failover and anti-idle auto-release TTL.",
			RequiredMode: workspace.ModeExec,
			Annotations:  destructiveToolAnnotations("Apply Colab Runtime Lease"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"account_id":       map[string]any{"type": "string", "description": "Optional Colab account ID or alias (auto-selects eligible lowest-load account when omitted)."},
					"accelerator":      map[string]any{"type": "string", "description": "Requested runtime tier: CPU, CPU --high-mem, T4 (default), T4 --high-mem, L4, A100, H100, or G4."},
					"fallback_gpus":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional ordered fallback tiers on quota/availability errors."},
					"purpose":          map[string]any{"type": "string", "description": "Concise task label for lease tracking."},
					"workspace_id":     map[string]any{"type": "string", "description": "Optional associated workspace_id."},
					"ttl":              map[string]any{"type": "string", "description": "Max lease duration (e.g. 30m, 1h; default 1h, max 4h)."},
					"idle_ttl":         map[string]any{"type": "string", "description": "Auto-stop inactivity timeout (default 15m)."},
					"confirm":          map[string]any{"type": "boolean", "description": "Required confirm=true when requesting expensive A100, H100, or G4 GPUs."},
					"switch_workspace": map[string]any{"type": "boolean", "description": "Explicitly allow switching away from the session's bound workspace."},
				},
			},
		},
		{
			Name:         "colab_exec",
			Description:  "Upload sanitized workspace files (optional) to an active Colab lease and execute an allowlisted test/probe command inside an isolated timestamped /tmp directory with strict GRAFT_EXIT_CODE sentinel checking (prefer wait_seconds=180..300; if detached, poll with read-only task_status).",
			RequiredMode: workspace.ModeExec,
			Annotations:  destructiveToolAnnotations("Run Test on Colab Lease"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"lease_id":         map[string]any{"type": "string", "description": "Active Colab lease identifier from colab_apply (required for action='run')."},
					"workspace_id":     map[string]any{"type": "string", "description": "Optional workspace or baseline ID to upload cleanly into the Colab run dir."},
					"ro_deps":          roDepsProp,
					"subdir":           map[string]any{"type": "string", "description": "Optional relative working directory inside the uploaded workspace."},
					"python_env":       map[string]any{"type": "string", "enum": []string{"auto", "venv312", "system"}, "description": "Python interpreter selection for python/pytest (auto prefers /content/.cache/venv312 or /content/venv312 when present)."},
					"action":           map[string]any{"type": "string", "enum": []string{"run", "status", "kill"}, "description": "Execution action: run (default), status (legacy alias for read-only task_status), or kill."},
					"argv":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Allowlisted command argv to run inside Colab (e.g. [\"pytest\", \"-q\"] or [\"nvidia-smi\"])."},
					"task_id":          map[string]any{"type": "string", "description": "Background task identifier for action='status' or 'kill'."},
					"wait_seconds":     map[string]any{"type": "integer", "description": "Synchronous wait window before returning running + task_id (0..300; prefer 180..300 to minimize polling prompts)."},
					"timeout_seconds":  map[string]any{"type": "integer", "description": "Execution timeout ceiling (default 300, max 1800)."},
					"offset_bytes":     map[string]any{"type": "integer", "description": "Optional byte offset for paging status output."},
					"max_bytes":        map[string]any{"type": "integer", "description": "Optional page size in bytes when offset_bytes is provided (max 32768)."},
					"switch_workspace": map[string]any{"type": "boolean", "description": "Explicitly allow switching away from the session's bound workspace."},
				},
			},
		},
		{
			Name:         "colab_release",
			Description:  "Immediately stop and release an active Google Colab VM lease to halt billing, verifying disappearance from active Colab sessions.",
			RequiredMode: workspace.ModeExec,
			Annotations:  destructiveToolAnnotations("Release Colab Lease"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"lease_id": map[string]any{"type": "string", "description": "Colab lease identifier to stop and release."},
				},
				"required": []string{"lease_id"},
			},
		},
	}
}
