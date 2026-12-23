package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
	srv, err := NewLocalAPIServer(cfgPath, "test-token-123456", "1.8.0", true, gitStore)
	if err != nil {
		t.Fatalf("NewLocalAPIServer: %v", err)
	}
	h := srv.Handler()

	// 1. Unauthenticated request is rejected.
	unauthReq := httptest.NewRequest(http.MethodGet, "/local/v1/workdirs", nil)
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", unauthRec.Code)
	}

	// 2. GET /local/v1/storage/capabilities returns probed capabilities.
	capReq := httptest.NewRequest(http.MethodGet, "/local/v1/storage/capabilities", nil)
	capReq.Header.Set("Authorization", "Bearer test-token-123456")
	capRec := httptest.NewRecorder()
	h.ServeHTTP(capRec, capReq)
	if capRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for storage capabilities, got %d: %s", capRec.Code, capRec.Body.String())
	}

	// 3. GET /local/v1/workdirs lists our created workdir.
	listReq := httptest.NewRequest(http.MethodGet, "/local/v1/workdirs", nil)
	listReq.Header.Set("Authorization", "Bearer test-token-123456")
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

	// 4. POST /local/v1/workdirs/prune dry_run succeeds.
	pruneReq := httptest.NewRequest(http.MethodPost, "/local/v1/workdirs/prune", bytes.NewBufferString(`{"scope":"all","dry_run":true}`))
	pruneReq.Header.Set("Authorization", "Bearer test-token-123456")
	pruneRec := httptest.NewRecorder()
	h.ServeHTTP(pruneRec, pruneReq)
	if pruneRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for prune dry_run, got %d: %s", pruneRec.Code, pruneRec.Body.String())
	}

	// 5. DELETE /local/v1/workdirs/{id} removes the workdir.
	delReq := httptest.NewRequest(http.MethodDelete, "/local/v1/workdirs/"+wd.ID, nil)
	delReq.Header.Set("Authorization", "Bearer test-token-123456")
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for delete workdir, got %d: %s", delRec.Code, delRec.Body.String())
	}

	// 6. Second DELETE returns 404.
	del2Req := httptest.NewRequest(http.MethodDelete, "/local/v1/workdirs/"+wd.ID, nil)
	del2Req.Header.Set("Authorization", "Bearer test-token-123456")
	del2Rec := httptest.NewRecorder()
	h.ServeHTTP(del2Rec, del2Req)
	if del2Rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for deleted workdir, got %d: %s", del2Rec.Code, del2Rec.Body.String())
	}
}
