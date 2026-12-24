package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalAPI_WorkdirsAndStorageCapabilities(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(tmp, "data")
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	layout, err := EnsureSandboxLayout(cfg.DataDir)
	if err != nil {
		t.Fatalf("EnsureSandboxLayout: %v", err)
	}
	snaps, err := NewHeadSnapshotStore(layout)
	if err != nil {
		t.Fatalf("NewHeadSnapshotStore: %v", err)
	}
	mgr, err := NewWorkdirManager(layout, snaps, StorageCapabilities{DefaultBackend: StorageBackendGitWorktree})
	if err != nil {
		t.Fatalf("NewWorkdirManager: %v", err)
	}
	wd, err := mgr.CreateWorkdir(context.Background(), CreateWorkdirRequest{Purpose: "local-api-test"})
	if err != nil {
		t.Fatalf("CreateWorkdir: %v", err)
	}

	gitStore, err := NewGitHostStore(filepath.Join(tmp, "state"))
	if err != nil {
		t.Fatalf("NewGitHostStore: %v", err)
	}
	const tok = "test-local-api-token-0123456789"
	srv, err := NewLocalAPIServer(cfgPath, tok, "1.8.0", true, gitStore)
	if err != nil {
		t.Fatalf("NewLocalAPIServer: %v", err)
	}
	h := srv.Handler()
	authHeader := "Bearer " + tok

	// 1. Unauthenticated request is rejected.
	unauthReq := httptest.NewRequest(http.MethodGet, "/local/v1/workdirs", nil)
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", unauthRec.Code)
	}

	// 2. GET /local/v1/storage/capabilities returns probed capabilities.
	capReq := httptest.NewRequest(http.MethodGet, "/local/v1/storage/capabilities", nil)
	capReq.Header.Set("Authorization", authHeader)
	capRec := httptest.NewRecorder()
	h.ServeHTTP(capRec, capReq)
	if capRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for storage capabilities, got %d: %s", capRec.Code, capRec.Body.String())
	}

	// 3. GET /local/v1/workdirs lists our created workdir.
	listReq := httptest.NewRequest(http.MethodGet, "/local/v1/workdirs", nil)
	listReq.Header.Set("Authorization", authHeader)
	listRec := httptest.NewRecorder()
	h.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for list workdirs, got %d: %s", listRec.Code, listRec.Body.String())
	}
	var listResp struct {
		Workdirs []WorkdirSummary `json:"workdirs"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list workdirs: %v", err)
	}
	if len(listResp.Workdirs) != 1 || listResp.Workdirs[0].ID != wd.ID {
		t.Fatalf("expected 1 workdir %q, got %+v", wd.ID, listResp.Workdirs)
	}

	// 4. POST /local/v1/workdirs/prune dry_run succeeds, and empty body defaults to expired.
	pruneReq := httptest.NewRequest(http.MethodPost, "/local/v1/workdirs/prune", bytes.NewBufferString(`{"scope":"all","dry_run":true}`))
	pruneReq.Header.Set("Authorization", authHeader)
	pruneRec := httptest.NewRecorder()
	h.ServeHTTP(pruneRec, pruneReq)
	if pruneRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for prune dry_run, got %d: %s", pruneRec.Code, pruneRec.Body.String())
	}

	emptyPruneReq := httptest.NewRequest(http.MethodPost, "/local/v1/workdirs/prune", nil)
	emptyPruneReq.Header.Set("Authorization", authHeader)
	emptyPruneRec := httptest.NewRecorder()
	h.ServeHTTP(emptyPruneRec, emptyPruneReq)
	if emptyPruneRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for empty prune body, got %d: %s", emptyPruneRec.Code, emptyPruneRec.Body.String())
	}

	// 5. DELETE /local/v1/workdirs/{id}/worktrees/{alias} returns 404 for unknown alias.
	wtMissingReq := httptest.NewRequest(http.MethodDelete, "/local/v1/workdirs/"+wd.ID+"/worktrees/missing", nil)
	wtMissingReq.Header.Set("Authorization", authHeader)
	wtMissingRec := httptest.NewRecorder()
	h.ServeHTTP(wtMissingRec, wtMissingReq)
	if wtMissingRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing worktree, got %d: %s", wtMissingRec.Code, wtMissingRec.Body.String())
	}

	// 6. DELETE /local/v1/workdirs/{id} removes the workdir.
	delReq := httptest.NewRequest(http.MethodDelete, "/local/v1/workdirs/"+wd.ID, nil)
	delReq.Header.Set("Authorization", authHeader)
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for delete workdir, got %d: %s", delRec.Code, delRec.Body.String())
	}

	// 7. Second DELETE returns 404.
	del2Req := httptest.NewRequest(http.MethodDelete, "/local/v1/workdirs/"+wd.ID, nil)
	del2Req.Header.Set("Authorization", authHeader)
	del2Rec := httptest.NewRecorder()
	h.ServeHTTP(del2Rec, del2Req)
	if del2Rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for deleted workdir, got %d: %s", del2Rec.Code, del2Rec.Body.String())
	}
}

func TestLocalAPI_WorkdirsStrictValidation(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(tmp, "data")
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	gitStore, err := NewGitHostStore(filepath.Join(tmp, "state"))
	if err != nil {
		t.Fatalf("NewGitHostStore: %v", err)
	}
	const tok = "test-local-api-token-0123456789"
	srv, err := NewLocalAPIServer(cfgPath, tok, "1.8.0", true, gitStore)
	if err != nil {
		t.Fatalf("NewLocalAPIServer: %v", err)
	}
	h := srv.Handler()
	authHeader := "Bearer " + tok

	// Strict JSON validation for POST /local/v1/workdirs/prune.
	jsonCases := []struct {
		name       string
		body       string
		wantStatus int
	}{
		{name: "malformed_json", body: `{"scope":`, wantStatus: http.StatusBadRequest},
		{name: "wrong_type", body: `{"dry_run":"yes"}`, wantStatus: http.StatusBadRequest},
		{name: "unknown_field", body: `{"scope":"expired","unexpected":true}`, wantStatus: http.StatusBadRequest},
		{name: "trailing_json", body: `{"scope":"expired"}{}`, wantStatus: http.StatusBadRequest},
		{name: "invalid_scope", body: `{"scope":"everything"}`, wantStatus: http.StatusBadRequest},
		{name: "oversized_body", body: `{"scope":"` + strings.Repeat("a", maxWorkdirAPIJSONBytes+128) + `"}`, wantStatus: http.StatusRequestEntityTooLarge},
	}
	for _, tc := range jsonCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/local/v1/workdirs/prune", strings.NewReader(tc.body))
			req.Header.Set("Authorization", authHeader)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("expected %d, got %d: %s", tc.wantStatus, rec.Code, rec.Body.String())
			}
		})
	}

	// Strict boolean query parameter validation.
	queryCases := []struct {
		name   string
		method string
		target string
	}{
		{name: "list_bad_include_status", method: http.MethodGet, target: "/local/v1/workdirs?include_status=maybe"},
		{name: "delete_workdir_bad_force", method: http.MethodDelete, target: "/local/v1/workdirs/wd_1234567890ab?force=notabool"},
		{name: "delete_workdir_bad_keep_branches", method: http.MethodDelete, target: "/local/v1/workdirs/wd_1234567890ab?keep_branches=nope"},
		{name: "delete_worktree_bad_force", method: http.MethodDelete, target: "/local/v1/workdirs/wd_1234567890ab/worktrees/app?force=nope"},
		{name: "delete_worktree_bad_keep_branch", method: http.MethodDelete, target: "/local/v1/workdirs/wd_1234567890ab/worktrees/app?keep_branch=nope"},
	}
	for _, tc := range queryCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.target, nil)
			req.Header.Set("Authorization", authHeader)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestWriteWorkdirAPIErrorMapping(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantStatus int
	}{
		{name: "workdir_not_found", err: fmt.Errorf("wrap: %w", ErrWorkdirNotFound), wantStatus: http.StatusNotFound},
		{name: "worktree_not_found", err: ErrWorktreeNotFound, wantStatus: http.StatusNotFound},
		{name: "workdir_busy", err: ErrWorkdirBusy, wantStatus: http.StatusConflict},
		{name: "worktree_dirty", err: ErrWorktreeDirty, wantStatus: http.StatusConflict},
		{name: "quota_exceeded", err: ErrWorkdirQuotaExceeded, wantStatus: http.StatusTooManyRequests},
		{name: "workdir_invalid", err: ErrWorkdirInvalid, wantStatus: http.StatusBadRequest},
		{name: "sandbox_invalid", err: ErrSandboxInvalid, wantStatus: http.StatusBadRequest},
		{name: "backend_unavailable", err: ErrStorageBackendUnavailable, wantStatus: http.StatusBadRequest},
		{name: "disk_low", err: ErrSandboxDiskLow, wantStatus: http.StatusInsufficientStorage},
		{name: "unknown_error", err: errors.New("boom"), wantStatus: http.StatusInternalServerError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			writeWorkdirAPIError(rec, tc.err)
			if rec.Code != tc.wantStatus {
				t.Fatalf("expected %d, got %d: %s", tc.wantStatus, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestLocalAPI_WorkdirsUsesAttachedRuntimeAndRunningTaskGuard(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(tmp, "data")
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	layout, err := EnsureSandboxLayout(cfg.DataDir)
	if err != nil {
		t.Fatalf("EnsureSandboxLayout: %v", err)
	}
	snaps, err := NewHeadSnapshotStore(layout)
	if err != nil {
		t.Fatalf("NewHeadSnapshotStore: %v", err)
	}
	caps := StorageCapabilities{DefaultBackend: StorageBackendGitWorktree}
	mgr, err := NewWorkdirManager(layout, snaps, caps)
	if err != nil {
		t.Fatalf("NewWorkdirManager: %v", err)
	}
	wd, err := mgr.CreateWorkdir(context.Background(), CreateWorkdirRequest{Purpose: "attached-busy"})
	if err != nil {
		t.Fatalf("CreateWorkdir: %v", err)
	}
	mgr.SetRunningTaskChecker(func(id string) bool { return id == wd.ID })

	gitStore, err := NewGitHostStore(filepath.Join(tmp, "state"))
	if err != nil {
		t.Fatalf("NewGitHostStore: %v", err)
	}
	const tok = "test-local-api-token-attached-123"
	srv, err := NewLocalAPIServer(cfgPath, tok, "1.8.0", true, gitStore)
	if err != nil {
		t.Fatalf("NewLocalAPIServer: %v", err)
	}
	srv.SetWorkdirRuntime(layout, mgr, caps)
	h := srv.Handler()

	delReq := httptest.NewRequest(http.MethodDelete, "/local/v1/workdirs/"+wd.ID, nil)
	delReq.Header.Set("Authorization", "Bearer "+tok)
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 workdir_busy from attached live manager, got %d: %s", delRec.Code, delRec.Body.String())
	}
	if !strings.Contains(delRec.Body.String(), "workdir_busy") {
		t.Fatalf("expected workdir_busy error code in body, got %s", delRec.Body.String())
	}
}
