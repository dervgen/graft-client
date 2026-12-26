package tools

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

// ErrFleetNotFound indicates the requested fleet definition does not exist on the host.
var ErrFleetNotFound = errors.New("fleet not found")

// FleetSyncRequest configures a host-side fleet baseline sync triggered via MCP.
type FleetSyncRequest struct {
	FleetID     string
	RefOverride string
	KeyID       string
	TTL         string
	CallerMax   workspace.PermissionMode
	ReposFilter []string
	WaitSeconds int
	RefreshOrg  bool
	EnforceRate bool
}

// FleetSyncRepoResult describes the outcome for one repo inside a fleet sync job.
type FleetSyncRepoResult struct {
	Repo        string `json:"repo"`
	RepoURL     string `json:"repo_url"`
	WorkspaceID string `json:"workspace_id"`
	Status      string `json:"status"`
	PrevSHA     string `json:"prev_sha,omitempty"`
	BaseSHA     string `json:"base_sha,omitempty"`
	Error       string `json:"error,omitempty"`
	Changed     bool   `json:"changed,omitempty"`
}

// FleetSyncResult mirrors provisioner.FleetSyncJob without coupling tools to provisioner.
type FleetSyncResult struct {
	StartedAt  time.Time             `json:"started_at"`
	FinishedAt time.Time             `json:"finished_at,omitzero"`
	SyncID     string                `json:"sync_id"`
	FleetID    string                `json:"fleet_id"`
	Status     string                `json:"status"`
	Error      string                `json:"error,omitempty"`
	Repos      []FleetSyncRepoResult `json:"repos"`
	Total      int                   `json:"total"`
	Succeeded  int                   `json:"succeeded"`
	Unchanged  int                   `json:"unchanged"`
	Skipped    int                   `json:"skipped"`
	Failed     int                   `json:"failed"`
}

// FleetBridge decouples fleet sync orchestration in internal/tools from internal/provisioner.
type FleetBridge interface {
	StartSync(ctx context.Context, req FleetSyncRequest) (FleetSyncResult, error)
	GetSyncStatus(fleetID, syncID string) (FleetSyncResult, bool)
	RefreshMetrics()
}

func (e *Executor) execFleetManage(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	if !e.cfg.Capabilities.AllowMCPFleet || e.cfg.Fleets == nil {
		return errorResultWithCode(toolspec.ErrCodeModeDenied, "fleet_manage is disabled or fleet store is not configured")
	}
	action := strings.ToLower(strings.TrimSpace(optionalString(args, "action", "list")))
	if action == "" {
		action = "list"
	}

	switch action {
	case "list":
		return e.execFleetList()
	case "get":
		return e.execFleetGet(args)
	case "sync_status":
		return e.execFleetSyncStatus(args)
	case "upsert":
		if !ceiling.Allows(workspace.ModeWrite) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: fleet_manage(upsert) requires write mode (ceiling is %q)", ceiling)
		}
		return e.execFleetUpsert(ctx, args)
	case "delete":
		if !ceiling.Allows(workspace.ModeWrite) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: fleet_manage(delete) requires write mode (ceiling is %q)", ceiling)
		}
		return e.execFleetDelete(args)
	case "import_manifest":
		if !ceiling.Allows(workspace.ModeWrite) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: fleet_manage(import_manifest) requires write mode (ceiling is %q)", ceiling)
		}
		return e.execFleetImportManifest(args)
	case "sync":
		if !ceiling.Allows(workspace.ModeWrite) {
			return errorResultWithCode(toolspec.ErrCodeModeDenied, "permission denied: fleet_manage(sync) requires write mode (ceiling is %q)", ceiling)
		}
		ghRead, _ := e.cfg.GitHubCapabilities()
		if !ghRead || e.cfg.Fleet == nil {
			return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "fleet_manage(sync) requires GitHub read capability and configured host fleet bridge")
		}
		return e.execFleetSync(ctx, args, ceiling)
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported fleet_manage action %q", action)
	}
}

func (e *Executor) execFleetList() CallResult {
	fleets, err := e.cfg.Fleets.List()
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "list fleets: %v", err)
	}
	type fleetSummary struct {
		UpdatedAt   time.Time `json:"updated_at"`
		ID          string    `json:"id"`
		Name        string    `json:"name"`
		SourceOrg   string    `json:"source_org,omitempty"`
		RepoCount   int       `json:"repo_count"`
		SyncedCount int       `json:"synced_count"`
	}
	items := make([]fleetSummary, 0, len(fleets))
	for _, f := range fleets {
		synced := 0
		for _, r := range f.Repos {
			if r.WorkspaceID != "" {
				if _, gErr := e.cfg.Registry.Get(r.WorkspaceID); gErr == nil {
					synced++
				}
			}
		}
		items = append(items, fleetSummary{
			ID:          f.ID,
			Name:        f.Name,
			SourceOrg:   f.SourceOrg,
			RepoCount:   len(f.Repos),
			SyncedCount: synced,
			UpdatedAt:   f.UpdatedAt,
		})
	}
	return jsonResultWithTelemetry(map[string]any{
		"fleets": items,
		"count":  len(items),
	}, toolspec.CallTelemetry{Action: "list", Engine: "fleet_store"})
}

func (e *Executor) execFleetGet(args map[string]any) CallResult {
	fleetID, err := requiredString(args, "fleet_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	f, err := e.cfg.Fleets.Get(strings.TrimSpace(fleetID))
	if err != nil {
		if errors.Is(err, workspace.ErrFleetNotFound) {
			return errorResultWithCode(toolspec.ErrCodeFleetNotFound, "%s", err.Error())
		}
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	type memberStatus struct {
		SyncedAt time.Time `json:"synced_at,omitzero"`
		BaseSHA  string    `json:"base_sha,omitempty"`
		Branch   string    `json:"branch,omitempty"`
		Mode     string    `json:"mode,omitempty"`
		workspace.FleetRepo
		Synced bool `json:"synced"`
	}
	members := make([]memberStatus, 0, len(f.Repos))
	syncedCount := 0
	for _, r := range f.Repos {
		m := memberStatus{FleetRepo: r}
		if r.WorkspaceID != "" {
			if ws, gErr := e.cfg.Registry.Get(r.WorkspaceID); gErr == nil {
				m.Synced = true
				m.BaseSHA = ws.BaseSHA
				m.Branch = ws.Branch
				m.Mode = string(ws.Mode)
				m.SyncedAt = ws.SyncedAt
				syncedCount++
			}
		}
		members = append(members, m)
	}
	resp := map[string]any{
		"fleet":        f,
		"members":      members,
		"repo_count":   len(members),
		"synced_count": syncedCount,
	}
	if e.cfg.Fleet != nil {
		if job, ok := e.cfg.Fleet.GetSyncStatus(f.ID, ""); ok {
			resp["latest_sync"] = job
		}
	}
	return jsonResultWithTelemetry(resp, toolspec.CallTelemetry{Action: "get", Engine: "fleet_store"})
}

func parseFleetReposArg(raw any) ([]workspace.FleetRepo, error) {
	if raw == nil {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, errors.New("repos must be an array")
	}
	out := make([]workspace.FleetRepo, 0, len(items))
	for i, item := range items {
		switch v := item.(type) {
		case string:
			t := strings.TrimSpace(v)
			if t != "" {
				out = append(out, workspace.FleetRepo{Repo: t})
			}
		case map[string]any:
			var r workspace.FleetRepo
			r.Repo = optionalString(v, "repo", optionalString(v, "name", ""))
			r.RepoURL = optionalString(v, "repo_url", optionalString(v, "url", ""))
			r.Ref = optionalString(v, "ref", optionalString(v, "branch", ""))
			r.Layer = optionalString(v, "layer", "")
			r.Category = optionalString(v, "category", "")
			r.Status = optionalString(v, "status", "")
			r.WorkspaceID = optionalString(v, "workspace_id", "")
			if rawTags, has := v["tags"]; has && rawTags != nil {
				tags, err := parseOptionalStringSlice(v, "tags")
				if err != nil {
					return nil, err
				}
				r.Tags = tags
			}
			out = append(out, r)
		default:
			return nil, fmt.Errorf("repos[%d] must be a string or object", i)
		}
	}
	return out, nil
}

func (e *Executor) execFleetUpsert(ctx context.Context, args map[string]any) CallResult {
	fleetID, err := requiredString(args, "fleet_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	fleetID = strings.TrimSpace(fleetID)
	if err := workspace.ValidateID(fleetID); err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	excludes, err := parseOptionalStringSlice(args, "exclude_repos")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	repos, err := parseFleetReposArg(args["repos"])
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	sourceOrg := strings.TrimSpace(optionalString(args, "source_org", ""))
	sourceQuery := strings.TrimSpace(optionalString(args, "source_query", ""))
	includeArchived := optionalBool(args, "include_archived", false)
	resolveOrg := optionalBool(args, "resolve_org", true)

	if len(repos) == 0 && sourceOrg != "" && resolveOrg {
		ghRead, _ := e.cfg.GitHubCapabilities()
		if !ghRead || e.cfg.GitHub == nil {
			return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "resolve_org=true requires GitHub read capability and configured keyring")
		}
		listed, lErr := e.cfg.GitHub.ListRepos(ctx, GitHubListReposRequest{
			KeyID:           strings.TrimSpace(optionalString(args, "key_id", "")),
			Org:             sourceOrg,
			Query:           sourceQuery,
			IncludeArchived: includeArchived,
			Limit:           workspace.MaxReposPerFleet,
		})
		if lErr != nil {
			return errorResultWithCode(classifyGitHubError(lErr), "resolve org %q repos: %v", sourceOrg, lErr)
		}
		exSet := make(map[string]bool, len(excludes))
		for _, ex := range excludes {
			exSet[strings.ToLower(ex)] = true
		}
		for _, r := range listed {
			if exSet[strings.ToLower(r.FullName)] || exSet[strings.ToLower(r.Name)] {
				continue
			}
			host := strings.TrimRight(strings.ToLower(strings.TrimSpace(r.Host)), "/")
			if host == "" {
				host = "https://github.com"
			} else if !strings.Contains(host, "://") {
				host = "https://" + host
			}
			if !strings.HasPrefix(host, "https://") {
				return errorResultWithCode(toolspec.ErrCodeInvalidParams, "resolve org %q returned non-https host %q for %s", sourceOrg, r.Host, r.FullName)
			}
			repos = append(repos, workspace.FleetRepo{
				Repo:    r.FullName,
				RepoURL: host + "/" + r.FullName,
			})
		}
	}

	saved, err := e.cfg.Fleets.Upsert(workspace.Fleet{
		ID:              fleetID,
		Name:            optionalString(args, "name", fleetID),
		Description:     optionalString(args, "description", ""),
		SourceOrg:       sourceOrg,
		SourceQuery:     sourceQuery,
		IncludeArchived: includeArchived,
		ExcludeRepos:    excludes,
		DefaultRef:      optionalString(args, "default_ref", ""),
		Repos:           repos,
	})
	if err != nil {
		if errors.Is(err, workspace.ErrFleetInvalid) {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		return errorResultWithCode(toolspec.ErrCodeInternal, "%s", err.Error())
	}
	if e.cfg.Fleet != nil {
		e.cfg.Fleet.RefreshMetrics()
	}
	return jsonResultWithTelemetry(map[string]any{
		"saved":      true,
		"fleet":      saved,
		"repo_count": len(saved.Repos),
	}, toolspec.CallTelemetry{Action: "upsert", Engine: "fleet_store"})
}

func (e *Executor) execFleetDelete(args map[string]any) CallResult {
	fleetID, err := requiredString(args, "fleet_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	if err := e.cfg.Fleets.Delete(strings.TrimSpace(fleetID)); err != nil {
		if errors.Is(err, workspace.ErrFleetNotFound) {
			return errorResultWithCode(toolspec.ErrCodeFleetNotFound, "%s", err.Error())
		}
		if errors.Is(err, workspace.ErrFleetInvalid) {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		return errorResultWithCode(toolspec.ErrCodeInternal, "%s", err.Error())
	}
	if e.cfg.Fleet != nil {
		e.cfg.Fleet.RefreshMetrics()
	}
	return jsonResultWithTelemetry(map[string]any{
		"deleted":  true,
		"fleet_id": strings.TrimSpace(fleetID),
	}, toolspec.CallTelemetry{Action: "delete", Engine: "fleet_store"})
}

func (e *Executor) execFleetImportManifest(args map[string]any) CallResult {
	fleetID, err := requiredString(args, "fleet_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	fleetID = strings.TrimSpace(fleetID)
	if err := workspace.ValidateID(fleetID); err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	inline := optionalString(args, "manifest_content", "")
	relPath := strings.TrimSpace(optionalString(args, "path", ""))
	if inline != "" && relPath != "" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "specify either manifest_content or path, not both")
	}

	var raw []byte
	if inline != "" {
		if len(inline) > workspace.MaxFleetManifestBytes {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "manifest_content exceeds %d bytes", workspace.MaxFleetManifestBytes)
		}
		raw = []byte(inline)
	} else {
		srcWSID, err := requiredString(args, "source_workspace_id")
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "source_workspace_id and path (or manifest_content) are required")
		}
		if relPath == "" {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "path is required when manifest_content is empty")
		}
		ws, err := e.cfg.Registry.Get(strings.TrimSpace(srcWSID))
		if err != nil {
			return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error())
		}
		f, err := workspace.OpenRead(ws.Root, relPath)
		if err != nil {
			return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error())
		}
		defer func() { _ = f.Close() }()
		raw, err = io.ReadAll(io.LimitReader(f, workspace.MaxFleetManifestBytes+1))
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInternal, "read manifest %q: %v", relPath, err)
		}
	}

	defaultOwner := strings.TrimSpace(optionalString(args, "default_owner", optionalString(args, "source_org", "")))
	repos, err := workspace.ParseFleetManifest(raw, workspace.FleetManifestOptions{
		DefaultOwner:    defaultOwner,
		IncludeArchived: optionalBool(args, "include_archived", false),
		IncludePlanned:  optionalBool(args, "include_planned", false),
	})
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}

	_, hasIncArchived := args["include_archived"]
	incArchivedVal := optionalBool(args, "include_archived", false)
	saved, err := e.cfg.Fleets.Mutate(fleetID, func(existing workspace.Fleet, _ bool) (workspace.Fleet, error) {
		name := optionalString(args, "name", existing.Name)
		if name == "" {
			name = fleetID
		}
		sourceOrg := strings.TrimSpace(optionalString(args, "source_org", existing.SourceOrg))
		if sourceOrg == "" {
			sourceOrg = defaultOwner
		}
		incArchived := existing.IncludeArchived
		if hasIncArchived && args["include_archived"] != nil {
			incArchived = incArchivedVal
		}
		return workspace.Fleet{
			ID:              fleetID,
			Name:            name,
			Description:     optionalString(args, "description", existing.Description),
			SourceOrg:       sourceOrg,
			SourceQuery:     optionalString(args, "source_query", existing.SourceQuery),
			IncludeArchived: incArchived,
			ExcludeRepos:    existing.ExcludeRepos,
			DefaultRef:      optionalString(args, "default_ref", existing.DefaultRef),
			Repos:           repos,
		}, nil
	})
	if err != nil {
		if errors.Is(err, workspace.ErrFleetInvalid) {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		return errorResultWithCode(toolspec.ErrCodeInternal, "%s", err.Error())
	}
	if e.cfg.Fleet != nil {
		e.cfg.Fleet.RefreshMetrics()
	}
	return jsonResultWithTelemetry(map[string]any{
		"imported":   true,
		"fleet":      saved,
		"repo_count": len(saved.Repos),
	}, toolspec.CallTelemetry{Action: "import_manifest", Engine: "fleet_store"})
}

func (e *Executor) execFleetSync(ctx context.Context, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	fleetID, err := requiredString(args, "fleet_id")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	fleetID = strings.TrimSpace(fleetID)
	if err := workspace.ValidateID(fleetID); err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid fleet_id %q: %v", fleetID, err)
	}
	var reposFilter []string
	if rawRepos, has := args["repos"]; has && rawRepos != nil {
		items, parseErr := parseOptionalStringSlice(args, "repos")
		if parseErr != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", parseErr.Error())
		}
		reposFilter = items
	}
	waitSec := clampInt(optionalInt(args, "wait_seconds", 10), 0, 60)
	job, err := e.cfg.Fleet.StartSync(ctx, FleetSyncRequest{
		FleetID:     strings.TrimSpace(fleetID),
		RefOverride: strings.TrimSpace(optionalString(args, "ref", "")),
		KeyID:       strings.TrimSpace(optionalString(args, "key_id", "")),
		TTL:         strings.TrimSpace(optionalString(args, "ttl", "")),
		RefreshOrg:  optionalBool(args, "refresh_org", false),
		ReposFilter: reposFilter,
		WaitSeconds: waitSec,
		CallerMax:   ceiling,
		EnforceRate: true,
	})
	if err != nil {
		code := classifyGitHubError(err)
		if errors.Is(err, ErrFleetNotFound) || errors.Is(err, workspace.ErrFleetNotFound) || strings.Contains(strings.ToLower(err.Error()), "fleet not found") {
			code = toolspec.ErrCodeFleetNotFound
		}
		return errorResultWithCode(code, "%s", err.Error())
	}
	return jsonResultWithTelemetry(job, toolspec.CallTelemetry{
		Action:     "sync",
		Engine:     "fleet_sync",
		TaskID:     job.SyncID,
		TaskStatus: job.Status,
		Detached:   job.Status == "running",
	})
}

func (e *Executor) execFleetSyncStatus(args map[string]any) CallResult {
	if e.cfg.Fleet == nil {
		return errorResultWithCode(toolspec.ErrCodeGitHubUnavailable, "host fleet bridge is not configured")
	}
	fleetID := strings.TrimSpace(optionalString(args, "fleet_id", ""))
	syncID := strings.TrimSpace(optionalString(args, "sync_id", ""))
	if fleetID == "" && syncID == "" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "fleet_id or sync_id is required")
	}
	job, ok := e.cfg.Fleet.GetSyncStatus(fleetID, syncID)
	if !ok {
		return errorResultWithCode(toolspec.ErrCodeNotFound, "no fleet sync job found for fleet_id=%q sync_id=%q", fleetID, syncID)
	}
	return jsonResultWithTelemetry(job, toolspec.CallTelemetry{
		Action:     "sync_status",
		Engine:     "fleet_sync",
		TaskID:     job.SyncID,
		TaskStatus: job.Status,
	})
}
