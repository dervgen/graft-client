package agent

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dervgen/graft-common/workspace"
)

func TestLocalAPISandboxEndpoints(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	stateDir := filepath.Join(dataDir, "state")
	wsDir := filepath.Join(dataDir, "workspaces")
	for _, p := range []string{stateDir, wsDir} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfg := DefaultConfig()
	cfg.DataDir = dataDir
	cfgPath := filepath.Join(dir, "agent.json")
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	reg, err := workspace.NewPersistentRegistry(filepath.Join(stateDir, "workspaces.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	sessRoot := initSandboxTestGitRepo(t, filepath.Join(wsDir, "ws_api001"))
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_api001",
		Repo:       "org/demo",
		Branch:     "feat/api",
		Root:       sessRoot,
		Mode:       workspace.ModeExec,
		Kind:       workspace.KindSession,
		CreatedAt:  now.Add(-2 * time.Hour),
		LastUsedAt: now.Add(-1 * time.Hour),
		ExpiresAt:  now.Add(22 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	gitStore, err := NewGitHostStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	const tok = "local_test_token_1234567890"
	srv, err := NewLocalAPIServer(cfgPath, tok, "test", false, gitStore)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	doReq := func(method, target string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequest(method, target, &buf)
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. GET /local/v1/sandbox/status
	stRec := doReq(http.MethodGet, "/local/v1/sandbox/status", nil)
	if stRec.Code != http.StatusOK {
		t.Fatalf("status HTTP %d: %s", stRec.Code, stRec.Body.String())
	}
	var stBody SandboxStatusResult
	if err := json.Unmarshal(stRec.Body.Bytes(), &stBody); err != nil {
		t.Fatal(err)
	}
	if stBody.WorkspacesActive != 1 || stBody.Limits.MaxWorkspaces != 128 {
		t.Fatalf("unexpected sandbox status: %+v", stBody)
	}

	// 2. GET /local/v1/sandbox/workspaces
	listRec := doReq(http.MethodGet, "/local/v1/sandbox/workspaces?kind=session&include_dirty=true", nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list HTTP %d: %s", listRec.Code, listRec.Body.String())
	}
	var listBody struct {
		Workspaces    []SandboxWorkspaceItem `json:"workspaces"`
		MaxWorkspaces int                    `json:"max_workspaces"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listBody); err != nil {
		t.Fatal(err)
	}
	if len(listBody.Workspaces) != 1 || listBody.Workspaces[0].ID != "ws_api001" || listBody.MaxWorkspaces != 128 {
		t.Fatalf("unexpected sandbox list: %+v", listBody)
	}

	// 3. POST /local/v1/sandbox/workspaces/{id}/pin & ttl
	pinRec := doReq(http.MethodPost, "/local/v1/sandbox/workspaces/ws_api001/pin", map[string]any{"pinned": true})
	if pinRec.Code != http.StatusOK {
		t.Fatalf("pin HTTP %d: %s", pinRec.Code, pinRec.Body.String())
	}
	ttlRec := doReq(http.MethodPost, "/local/v1/sandbox/workspaces/ws_api001/ttl", map[string]any{"ttl_hours": 48})
	if ttlRec.Code != http.StatusOK {
		t.Fatalf("ttl HTTP %d: %s", ttlRec.Code, ttlRec.Body.String())
	}

	// 4. PATCH /local/v1/sandbox/limits & GET /local/v1/sandbox/limits
	badLim := doReq(http.MethodPatch, "/local/v1/sandbox/limits", map[string]any{"max_workspaces": 999})
	if badLim.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for max_workspaces=999, got %d: %s", badLim.Code, badLim.Body.String())
	}
	setLim := doReq(http.MethodPatch, "/local/v1/sandbox/limits", map[string]any{
		"max_workspaces":           200,
		"auto_gc_interval_minutes": 15,
		"auto_cleanup_merged_pr":   false,
	})
	if setLim.Code != http.StatusOK {
		t.Fatalf("set limits HTTP %d: %s", setLim.Code, setLim.Body.String())
	}
	reloaded, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Resources.EffectiveMaxWorkspaces() != 200 || reloaded.Resources.AutoGCIntervalMinutes != 15 || reloaded.Resources.EffectiveAutoCleanupMergedPR() {
		t.Fatalf("unexpected persisted config after PATCH limits: %+v", reloaded.Resources)
	}

	// 5. Unpin + DELETE /local/v1/sandbox/workspaces/{id}
	_ = doReq(http.MethodPost, "/local/v1/sandbox/workspaces/ws_api001/pin", map[string]any{"pinned": false})
	delRec := doReq(http.MethodDelete, "/local/v1/sandbox/workspaces/ws_api001", nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete HTTP %d: %s", delRec.Code, delRec.Body.String())
	}

	// 6. GET & POST /local/v1/sandbox/trash
	trashRec := doReq(http.MethodGet, "/local/v1/sandbox/trash", nil)
	if trashRec.Code != http.StatusOK {
		t.Fatalf("trash HTTP %d: %s", trashRec.Code, trashRec.Body.String())
	}
	purgeRec := doReq(http.MethodPost, "/local/v1/sandbox/trash/purge", map[string]any{"dry_run": true})
	if purgeRec.Code != http.StatusOK {
		t.Fatalf("purge trash HTTP %d: %s", purgeRec.Code, purgeRec.Body.String())
	}
}
