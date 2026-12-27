package agent

import (
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/httpx"
)

// SetSandboxRuntime attaches the live daemon/runtime SandboxManager so /local/v1/sandbox/*
// endpoints share in-memory locks, running-task checks, and hot-reload hooks.
func (s *LocalAPIServer) SetSandboxRuntime(mgr *SandboxManager) {
	s.actMu.Lock()
	s.sandboxMgr = mgr
	s.actMu.Unlock()
}

func (s *LocalAPIServer) openSandboxManager() (*SandboxManager, error) {
	s.actMu.RLock()
	attached := s.sandboxMgr
	tunnel := s.tunnel
	s.actMu.RUnlock()
	if attached != nil {
		return attached, nil
	}
	if tunnel != nil {
		if live := tunnel.SandboxRuntime(); live != nil {
			return live, nil
		}
	}
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		return nil, fmt.Errorf("%w: agent data_dir is not configured", ErrWorkdirInvalid)
	}
	stateDir := filepath.Join(cfg.DataDir, "state")
	reg, err := workspace.NewPersistentRegistry(filepath.Join(stateDir, "workspaces.json"))
	if err != nil {
		return nil, err
	}
	layout, err := EnsureSandboxLayout(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	snaps, err := NewHeadSnapshotStore(layout)
	if err != nil {
		return nil, err
	}
	caps := ProbeStorageCapabilities(layout.Root)
	wdMgr, err := NewWorkdirManager(layout, snaps, caps)
	if err != nil {
		return nil, err
	}
	wdMgr.SetLimits(cfg.Resources.EffectiveMaxWorkdirs(), cfg.Resources.EffectiveWorkspaceTTL())
	mgr := NewSandboxManager(cfg.DataDir, reg, wdMgr, layout, caps, cfg.Resources, nil)
	mgr.SetApplyLimitsHandler(func(nextRes ResourceConfig) (ResourceConfig, error) {
		var savedCfg Config
		var saveErr error
		s.WithConfigLock(func() {
			curCfg, lErr := LoadConfig(s.configPath)
			if lErr != nil {
				saveErr = lErr
				return
			}
			curCfg.Resources.MaxWorkspaces = nextRes.MaxWorkspaces
			curCfg.Resources.MaxWorkdirs = nextRes.MaxWorkdirs
			curCfg.Resources.WorkspaceTTLHours = nextRes.WorkspaceTTLHours
			curCfg.Resources.WorkspaceIdleTTLHours = nextRes.WorkspaceIdleTTLHours
			curCfg.Resources.AutoGCIntervalMinutes = nextRes.AutoGCIntervalMinutes
			curCfg.Resources.AutoCleanupMergedPR = nextRes.AutoCleanupMergedPR
			if vErr := ValidateConfig(curCfg); vErr != nil {
				saveErr = vErr
				return
			}
			writeFn := s.saveConfig
			if writeFn == nil {
				writeFn = SaveConfig
			}
			if wErr := writeFn(s.configPath, curCfg); wErr != nil {
				saveErr = wErr
				return
			}
			savedCfg = curCfg
		})
		if saveErr != nil {
			return ResourceConfig{}, saveErr
		}
		if dc := s.getDaemon(); dc != nil {
			dc.UpdateConfig(savedCfg)
		}
		return savedCfg.Resources, nil
	})
	return mgr, nil
}

func parseOptionalIntQuery(r *http.Request, key string, defaultVal, minVal, maxVal int) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return defaultVal, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < minVal || v > maxVal {
		return 0, fmt.Errorf("invalid integer query parameter %q (expected %d..%d)", key, minVal, maxVal)
	}
	return v, nil
}

func (s *LocalAPIServer) handleSandboxStatus(w http.ResponseWriter, r *http.Request) {
	mgr, err := s.openSandboxManager()
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	res, err := mgr.Status(r.Context())
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

func (s *LocalAPIServer) handleSandboxList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	kind := strings.ToLower(strings.TrimSpace(q.Get("kind")))
	if kind == "" {
		kind = "all"
	}
	switch kind {
	case "all", "session", "baseline":
	default:
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_request", "kind must be all, session, or baseline")
		return
	}
	state := strings.ToLower(strings.TrimSpace(q.Get("state")))
	if state == "" {
		state = "all"
	}
	switch state {
	case "all", "active", "expired", "merged", "idle":
	default:
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_request", "state must be all, active, expired, merged, or idle")
		return
	}
	includeDirty, err := parseOptionalBoolQuery(r, "include_dirty", false)
	if err != nil {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	includeWorkdirs, err := parseOptionalBoolQuery(r, "include_workdirs", true)
	if err != nil {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	includeDisk, err := parseOptionalBoolQuery(r, "include_disk", false)
	if err != nil {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	offset, err := parseOptionalIntQuery(r, "offset", 0, 0, 100000)
	if err != nil {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	limit, err := parseOptionalIntQuery(r, "limit", 50, 1, 200)
	if err != nil {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	mgr, err := s.openSandboxManager()
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	res, err := mgr.List(r.Context(), tools.SandboxListRequest{
		Kind:            kind,
		State:           state,
		Repo:            strings.TrimSpace(q.Get("repo")),
		Offset:          offset,
		Limit:           limit,
		IncludeDirty:    includeDirty,
		IncludeWorkdirs: includeWorkdirs,
		IncludeDisk:     includeDisk,
	})
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

func (s *LocalAPIServer) handleSandboxCleanup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DeleteBranches *bool    `json:"delete_branches"`
		Scope          string   `json:"scope"`
		Repo           string   `json:"repo"`
		WorkspaceIDs   []string `json:"workspace_ids"`
		Force          bool     `json:"force"`
		CheckRemotePR  bool     `json:"check_remote_pr"`
		DryRun         bool     `json:"dry_run"`
	}
	if !decodeOptionalWorkdirJSON(w, r, &body) {
		return
	}
	scope := strings.ToLower(strings.TrimSpace(body.Scope))
	if scope == "" {
		if len(body.WorkspaceIDs) > 0 {
			scope = "explicit"
		} else {
			scope = "auto"
		}
	}
	switch scope {
	case "auto", "expired", "merged", "idle", "clean", "orphans", "all", "explicit":
	default:
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_request", "unsupported cleanup scope (expected auto, expired, merged, idle, clean, orphans, all, or explicit)")
		return
	}
	delBranches := true
	if body.DeleteBranches != nil {
		delBranches = *body.DeleteBranches
	}
	mgr, err := s.openSandboxManager()
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	res, err := mgr.Cleanup(r.Context(), tools.SandboxCleanupRequest{
		Scope:          scope,
		Repo:           strings.TrimSpace(body.Repo),
		WorkspaceIDs:   body.WorkspaceIDs,
		Force:          body.Force,
		DeleteBranches: delBranches,
		CheckRemotePR:  body.CheckRemotePR,
		DryRun:         body.DryRun,
	})
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

func (s *LocalAPIServer) handleSandboxDeleteWorkspace(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_request", "workspace id is required")
		return
	}
	force, err := parseOptionalBoolQuery(r, "force", false)
	if err != nil {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	keepBranches, err := parseOptionalBoolQuery(r, "keep_branches", false)
	if err != nil {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	mgr, err := s.openSandboxManager()
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	resAny, err := mgr.Cleanup(r.Context(), tools.SandboxCleanupRequest{
		Scope:          "explicit",
		WorkspaceIDs:   []string{id},
		Force:          force,
		DeleteBranches: !keepBranches,
	})
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	res, ok := resAny.(SandboxCleanupResult)
	if !ok {
		writeLocalAPIError(w, http.StatusInternalServerError, "internal_error", "unexpected cleanup response type")
		return
	}
	if len(res.RemovedWorkspaces) == 0 && len(res.RemovedWorkdirs) == 0 {
		reason := "workspace could not be deleted"
		if len(res.Skipped) > 0 {
			reason = res.Skipped[0].Reason
		}
		if strings.Contains(strings.ToLower(reason), "not found") {
			writeLocalAPIError(w, http.StatusNotFound, "not_found", reason)
			return
		}
		writeLocalAPIError(w, http.StatusConflict, "workspace_delete_blocked", reason)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"deleted":         true,
		"id":              id,
		"reclaimed_bytes": res.ReclaimedBytes,
	})
}

func (s *LocalAPIServer) handleSandboxPinWorkspace(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_request", "workspace or workdir id is required")
		return
	}
	var body struct {
		Pinned bool `json:"pinned"`
	}
	if !decodeOptionalWorkdirJSON(w, r, &body) {
		return
	}
	mgr, err := s.openSandboxManager()
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	res, err := mgr.SetPinned(r.Context(), id, body.Pinned)
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

func (s *LocalAPIServer) handleSandboxExtendTTL(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_request", "workspace or workdir id is required")
		return
	}
	var body struct {
		TTL      string `json:"ttl"`
		TTLHours int    `json:"ttl_hours"`
	}
	if !decodeOptionalWorkdirJSON(w, r, &body) {
		return
	}
	var ttl time.Duration
	switch {
	case body.TTLHours > 0:
		if body.TTLHours > MaxWorkspaceTTLHours {
			writeLocalAPIError(w, http.StatusBadRequest, "invalid_request", fmt.Sprintf("ttl_hours must be between 1 and %d", MaxWorkspaceTTLHours))
			return
		}
		ttl = time.Duration(body.TTLHours) * time.Hour
	case strings.TrimSpace(body.TTL) != "":
		d, pErr := time.ParseDuration(strings.TrimSpace(body.TTL))
		if pErr != nil || d <= 0 || d > time.Duration(MaxWorkspaceTTLHours)*time.Hour {
			writeLocalAPIError(w, http.StatusBadRequest, "invalid_request", "ttl must be a positive duration up to 720h")
			return
		}
		ttl = d
	default:
		ttl = time.Duration(DefaultWorkspaceTTLHours) * time.Hour
	}
	mgr, err := s.openSandboxManager()
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	res, err := mgr.ExtendTTL(r.Context(), id, ttl)
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

func (s *LocalAPIServer) handleSandboxGetLimits(w http.ResponseWriter, r *http.Request) {
	mgr, err := s.openSandboxManager()
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	res, err := mgr.GetLimits(r.Context())
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

func (s *LocalAPIServer) handleSandboxSetLimits(w http.ResponseWriter, r *http.Request) {
	var body struct {
		MaxWorkspaces         *int  `json:"max_workspaces"`
		MaxWorkdirs           *int  `json:"max_workdirs"`
		WorkspaceTTLHours     *int  `json:"workspace_ttl_hours"`
		WorkspaceIdleTTLHours *int  `json:"workspace_idle_ttl_hours"`
		AutoGCIntervalMinutes *int  `json:"auto_gc_interval_minutes"`
		AutoCleanupMergedPR   *bool `json:"auto_cleanup_merged_pr"`
		DryRun                bool  `json:"dry_run"`
	}
	if !decodeOptionalWorkdirJSON(w, r, &body) {
		return
	}
	if body.MaxWorkspaces == nil && body.MaxWorkdirs == nil && body.WorkspaceTTLHours == nil &&
		body.WorkspaceIdleTTLHours == nil && body.AutoGCIntervalMinutes == nil && body.AutoCleanupMergedPR == nil {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_request", "specify at least one limit field to update")
		return
	}
	checkBound := func(name string, p *int, hi int) bool {
		if p != nil && (*p < 1 || *p > hi) {
			writeLocalAPIError(w, http.StatusBadRequest, "invalid_request", fmt.Sprintf("%s must be between 1 and %d", name, hi))
			return false
		}
		return true
	}
	if !checkBound("max_workspaces", body.MaxWorkspaces, MaxAllowedWorkspaces) ||
		!checkBound("max_workdirs", body.MaxWorkdirs, MaxAllowedWorkdirs) ||
		!checkBound("workspace_ttl_hours", body.WorkspaceTTLHours, MaxWorkspaceTTLHours) ||
		!checkBound("workspace_idle_ttl_hours", body.WorkspaceIdleTTLHours, MaxWorkspaceIdleTTLHours) ||
		!checkBound("auto_gc_interval_minutes", body.AutoGCIntervalMinutes, MaxAutoGCIntervalMinutes) {
		return
	}
	mgr, err := s.openSandboxManager()
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	res, err := mgr.SetLimits(r.Context(), tools.SandboxLimitsPatch{
		MaxWorkspaces:         body.MaxWorkspaces,
		MaxWorkdirs:           body.MaxWorkdirs,
		WorkspaceTTLHours:     body.WorkspaceTTLHours,
		WorkspaceIdleTTLHours: body.WorkspaceIdleTTLHours,
		AutoGCIntervalMinutes: body.AutoGCIntervalMinutes,
		AutoCleanupMergedPR:   body.AutoCleanupMergedPR,
		DryRun:                body.DryRun,
	})
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

func (s *LocalAPIServer) handleSandboxListTrash(w http.ResponseWriter, r *http.Request) {
	mgr, err := s.openSandboxManager()
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	res, err := mgr.ListTrash(r.Context())
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

func (s *LocalAPIServer) handleSandboxPurgeTrash(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DryRun bool `json:"dry_run"`
	}
	if !decodeOptionalWorkdirJSON(w, r, &body) {
		return
	}
	mgr, err := s.openSandboxManager()
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	res, err := mgr.PurgeTrash(r.Context(), body.DryRun)
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}
