package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/graft-common/httpx"
)

const maxWorkdirAPIJSONBytes = 64 << 10

func (s *LocalAPIServer) openWorkdirManager() (*SandboxLayout, *WorkdirManager, StorageCapabilities, error) {
	s.actMu.RLock()
	attachedLayout := s.workdirLayout
	attachedMgr := s.workdirMgr
	attachedCaps := s.storageCaps
	tunnel := s.tunnel
	s.actMu.RUnlock()
	if attachedMgr != nil && attachedLayout != nil {
		return attachedLayout, attachedMgr, attachedCaps, nil
	}
	if tunnel != nil {
		if tLayout, tMgr, tCaps := tunnel.WorkdirRuntime(); tMgr != nil && tLayout != nil {
			return tLayout, tMgr, tCaps, nil
		}
	}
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
	case errors.Is(err, ErrWorkdirQuotaExceeded):
		httpx.WriteErrorJSON(w, http.StatusTooManyRequests, "workdir_quota_exceeded", err.Error())
	case errors.Is(err, ErrWorkdirInvalid), errors.Is(err, ErrSandboxInvalid):
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, ErrStorageBackendUnavailable):
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "storage_backend_unavailable", err.Error())
	case errors.Is(err, ErrSandboxDiskLow):
		httpx.WriteErrorJSON(w, http.StatusInsufficientStorage, "sandbox_disk_low", err.Error())
	default:
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "workdir_error", err.Error())
	}
}

func parseOptionalBoolQuery(r *http.Request, key string, defaultVal bool) (bool, error) {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return defaultVal, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("invalid boolean query parameter %q: %q", key, raw)
	}
	return v, nil
}

func decodeOptionalWorkdirJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	defer func() { _ = r.Body.Close() }()
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWorkdirAPIJSONBytes))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			httpx.WriteErrorJSON(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds maximum allowed size")
			return false
		}
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_json", "failed to read JSON request body")
		return false
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return true
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_json", "malformed JSON request")
		return false
	}
	var extra struct{}
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_json", "unexpected trailing JSON data")
		return false
	}
	return true
}

func (s *LocalAPIServer) handleListWorkdirs(w http.ResponseWriter, r *http.Request) {
	includeStatus, err := parseOptionalBoolQuery(r, "include_status", true)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	_, mgr, _, err := s.openWorkdirManager()
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "workdir_init_failed", err.Error())
		return
	}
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
	force, err := parseOptionalBoolQuery(r, "force", false)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	keepBranches, err := parseOptionalBoolQuery(r, "keep_branches", false)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	deleteBranches := !keepBranches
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
	force, err := parseOptionalBoolQuery(r, "force", false)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	keepBranch, err := parseOptionalBoolQuery(r, "keep_branch", false)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	deleteBranch := !keepBranch
	_, mgr, _, err := s.openWorkdirManager()
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "workdir_init_failed", err.Error())
		return
	}
	removed, updated, err := mgr.RemoveWorktree(r.Context(), id, alias, force, deleteBranch, nil)
	if err != nil {
		writeWorkdirAPIError(w, err)
		return
	}
	removedAlias := removed.Alias
	if removedAlias == "" {
		removedAlias = alias
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"removed":  true,
		"alias":    removedAlias,
		"worktree": removed,
		"workdir":  updated,
	})
}

func (s *LocalAPIServer) handlePruneWorkdirs(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Scope  string `json:"scope"`
		DryRun bool   `json:"dry_run"`
	}
	if !decodeOptionalWorkdirJSON(w, r, &body) {
		return
	}
	scope := strings.ToLower(strings.TrimSpace(body.Scope))
	if scope == "" {
		scope = "expired"
	}
	switch scope {
	case "expired", "merged", "clean", "all":
	default:
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_request", "unsupported prune scope (expected expired, merged, clean, or all)")
		return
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
			DryRun:    body.DryRun,
			CleanOnly: scope == "clean",
		}, nil)
		if gcErr != nil {
			writeWorkdirAPIError(w, gcErr)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, res)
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
