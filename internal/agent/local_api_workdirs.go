package agent

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dervgen/graft-common/httpx"
)

func (s *LocalAPIServer) openWorkdirManager() (*SandboxLayout, *WorkdirManager, StorageCapabilities, error) {
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		return nil, nil, StorageCapabilities{}, err
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		return nil, nil, StorageCapabilities{}, errors.New("agent data_dir is not configured")
	}
	layout, err := EnsureSandboxLayout(cfg.DataDir)
	if err != nil {
		return nil, nil, StorageCapabilities{}, err
	}
	snaps, err := NewHeadSnapshotStore(layout)
	if err != nil {
		return nil, nil, StorageCapabilities{}, err
	}
	caps := ProbeStorageCapabilities(layout.Root)
	mgr, err := NewWorkdirManager(layout, snaps, caps)
	if err != nil {
		return nil, nil, StorageCapabilities{}, err
	}
	return layout, mgr, caps, nil
}

func writeWorkdirAPIError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrWorkdirNotFound), errors.Is(err, ErrWorktreeNotFound):
		httpx.WriteErrorJSON(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, ErrWorkdirBusy):
		httpx.WriteErrorJSON(w, http.StatusConflict, "workdir_busy", err.Error())
	case errors.Is(err, ErrWorktreeDirty):
		httpx.WriteErrorJSON(w, http.StatusConflict, "worktree_dirty", err.Error())
	case errors.Is(err, ErrWorkdirInvalid):
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, ErrSandboxDiskLow):
		httpx.WriteErrorJSON(w, http.StatusInsufficientStorage, "sandbox_disk_low", err.Error())
	default:
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "workdir_error", err.Error())
	}
}

func (s *LocalAPIServer) handleListWorkdirs(w http.ResponseWriter, r *http.Request) {
	_, mgr, _, err := s.openWorkdirManager()
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "workdir_init_failed", err.Error())
		return
	}
	includeStatus := !strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("include_status")), "false")
	items := mgr.ListWorkdirs(r.Context(), includeStatus)
	if items == nil {
		items = []WorkdirSummary{}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"workdirs": items})
}

func (s *LocalAPIServer) handleDeleteWorkdir(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_request", "workdir id is required")
		return
	}
	force := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("force")), "true")
	deleteBranches := !strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("keep_branches")), "true")
	_, mgr, _, err := s.openWorkdirManager()
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "workdir_init_failed", err.Error())
		return
	}
	deleted, err := mgr.DeleteWorkdir(r.Context(), id, force, deleteBranches, nil)
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"deleted": true,
		"workdir": deleted,
	})
}

func (s *LocalAPIServer) handleDeleteWorktree(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	alias := strings.TrimSpace(r.PathValue("alias"))
	if id == "" || alias == "" {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_request", "workdir id and worktree alias are required")
		return
	}
	force := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("force")), "true")
	deleteBranch := !strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("keep_branch")), "true")
	_, mgr, _, err := s.openWorkdirManager()
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "workdir_init_failed", err.Error())
		return
	}
	_, updated, err := mgr.RemoveWorktree(r.Context(), id, alias, force, deleteBranch, nil)
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"removed": true,
		"alias":   alias,
		"workdir": updated,
	})
}

func (s *LocalAPIServer) handlePruneWorkdirs(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Scope  string `json:"scope"`
		DryRun bool   `json:"dry_run"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body)
	}
	scope := strings.ToLower(strings.TrimSpace(body.Scope))
	if scope == "" {
		scope = "expired"
	}
	_, mgr, _, err := s.openWorkdirManager()
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "workdir_init_failed", err.Error())
		return
	}
	now := time.Now().UTC()
	switch scope {
	case "expired", "merged":
		res, pErr := mgr.PruneWorkdirs(r.Context(), now, PruneWorkdirsOptions{
			ExpiredOnly: scope == "expired",
			MergedOnly:  scope == "merged",
			DryRun:      body.DryRun,
		}, nil)
		if pErr != nil {
			writeWorkdirAPIError(w, pErr)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, res)
	case "clean", "all":
		res, gcErr := mgr.RunTieredGC(r.Context(), now, TieredGCOptions{
			DryRun: body.DryRun,
		}, nil)
		if gcErr != nil {
			writeWorkdirAPIError(w, gcErr)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, res)
	default:
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_request", "unsupported prune scope (expected expired, merged, clean, or all)")
	}
}

func (s *LocalAPIServer) handleStorageCapabilities(w http.ResponseWriter, _ *http.Request) {
	layout, _, caps, err := s.openWorkdirManager()
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "storage_probe_failed", err.Error())
		return
	}
	var diskFree uint64
	if df, dfErr := sandboxDiskFreeBytes(layout.Root); dfErr == nil {
		diskFree = df
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"sandbox_root":    layout.Root,
		"disk_free_bytes": diskFree,
		"capabilities":    caps,
	})
}
