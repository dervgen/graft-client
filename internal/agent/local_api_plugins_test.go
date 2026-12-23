package agent

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalAPIPluginsLifecycleAndOAuthNoTokenLeak(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "agent.json")
	dataDir := filepath.Join(tmp, "data")
	cfg := DefaultConfig()
	cfg.DataDir = dataDir
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	tok := "local-api-test-token-1234567890"
	gitStore, err := NewGitHostStore(filepath.Join(tmp, "state"))
	if err != nil {
		t.Fatalf("NewGitHostStore: %v", err)
	}
	srv, err := NewLocalAPIServer(cfgPath, tok, "1.7.1", false, gitStore)
	if err != nil {
		t.Fatalf("NewLocalAPIServer: %v", err)
	}
	act, err := NewActivityStore(filepath.Join(dataDir, "logs"), LoggingConfig{RetentionDays: 3, MaxFileMB: 10}, nil)
	if err != nil {
		t.Fatalf("NewActivityStore: %v", err)
	}
	defer func() { _ = act.Close() }()
	srv.SetActivityStore(act)
	h := srv.Handler()

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Add linear preset (streamable_http) with oauth2 auth_mode.
	addRec := doReq(http.MethodPost, "/local/v1/plugins/linear/add", map[string]any{"auth_mode": "oauth2"})
	if addRec.Code != http.StatusOK {
		t.Fatalf("add linear status=%d body=%s", addRec.Code, addRec.Body.String())
	}

	// Seed an encrypted OAuth token and verify GET /local/v1/plugins never leaks plaintext tokens.
	store, err := NewPluginOAuthStore(dataDir, nil)
	if err != nil {
		t.Fatalf("NewPluginOAuthStore: %v", err)
	}
	secretTok := "secret_desktop_oauth_token_never_leak_777"
	if err := store.Save("linear", PluginOAuthRecord{
		Issuer:       "https://mcp.linear.app",
		AccessToken:  secretTok,
		RefreshToken: "secret_desktop_refresh_never_leak_888",
		Scopes:       []string{"read"},
		ExpiresAt:    time.Now().UTC().Add(1 * time.Hour),
	}); err != nil {
		t.Fatalf("store.Save: %v", err)
	}

	listRec := doReq(http.MethodGet, "/local/v1/plugins", nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list plugins status=%d body=%s", listRec.Code, listRec.Body.String())
	}
	if strings.Contains(listRec.Body.String(), secretTok) || strings.Contains(listRec.Body.String(), "secret_desktop_refresh") {
		t.Fatalf("plaintext OAuth token leaked in GET /local/v1/plugins: %s", listRec.Body.String())
	}
	var listResp struct {
		Plugins []LocalPluginSummary `json:"plugins"`
		Catalog []PluginPreset       `json:"catalog"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	if len(listResp.Catalog) < 18 {
		t.Fatalf("expected >= 18 catalog presets, got %d", len(listResp.Catalog))
	}
	if len(listResp.Plugins) != 1 || listResp.Plugins[0].ID != "linear" || listResp.Plugins[0].Enabled {
		t.Fatalf("unexpected plugins list: %+v", listResp.Plugins)
	}
	if listResp.Plugins[0].OAuthStatus == nil || listResp.Plugins[0].OAuthStatus.Status != "valid" {
		t.Fatalf("expected valid OAuthStatus, got %+v", listResp.Plugins[0].OAuthStatus)
	}

	// 2. Toggle enabled -> true.
	togRec := doReq(http.MethodPost, "/local/v1/plugins/linear/toggle", map[string]any{"enabled": true})
	if togRec.Code != http.StatusOK || !strings.Contains(togRec.Body.String(), `"enabled":true`) {
		t.Fatalf("toggle linear failed: status=%d body=%s", togRec.Code, togRec.Body.String())
	}

	// 3. Logout OAuth removes local encrypted record.
	loRec := doReq(http.MethodPost, "/local/v1/plugins/linear/oauth/logout", nil)
	if loRec.Code != http.StatusOK {
		t.Fatalf("logout linear failed: status=%d body=%s", loRec.Code, loRec.Body.String())
	}
	st, err := store.Status("linear")
	if err != nil || st.Status != "not_logged_in" {
		t.Fatalf("expected not_logged_in after logout, got %+v err=%v", st, err)
	}

	// 4. Delete removes plugin from config.
	delRec := doReq(http.MethodDelete, "/local/v1/plugins/linear", nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete linear failed: status=%d body=%s", delRec.Code, delRec.Body.String())
	}
	afterCfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if _, exists := afterCfg.Plugins["linear"]; exists {
		t.Fatal("expected linear removed from agent.json")
	}

	// 5. Non-oauth2 plugin must reject OAuth login with 400, and busy login returns 409.
	if rec := doReq(http.MethodPost, "/local/v1/plugins/obsidian/add", nil); rec.Code != http.StatusOK {
		t.Fatalf("add obsidian status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/local/v1/plugins/obsidian/oauth/login", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oauth login on non-oauth2 plugin, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/local/v1/plugins/linear/add", map[string]any{"auth_mode": "oauth2"}); rec.Code != http.StatusOK {
		t.Fatalf("add linear status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !srv.tryBeginPluginOAuthLogin("linear") {
		t.Fatal("expected to acquire oauth login lock")
	}
	if rec := doReq(http.MethodPost, "/local/v1/plugins/linear/oauth/login", nil); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for concurrent oauth login, got %d body=%s", rec.Code, rec.Body.String())
	}
	srv.endPluginOAuthLogin("linear")

	// Verify audit operations were recorded.
	ops, _, err := act.QueryOperations(OperationFilter{Limit: 20})
	if err != nil {
		t.Fatalf("QueryOperations: %v", err)
	}
	if len(ops) < 4 {
		t.Fatalf("expected >= 4 plugin audit operations recorded, got %d", len(ops))
	}
}
