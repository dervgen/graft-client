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

	"github.com/dervgen/graft-common/configspec"
)

func TestLocalAPIProposalsListAndOperatorDecide(t *testing.T) {
	var sawDeviceTokOnList bool
	var sawOpTokOnApprove bool
	var sawApprovePath string
	mockConsole := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agent/config/proposals":
			sawDeviceTokOnList = r.Header.Get("Authorization") == "Bearer gagt1_"+"device_secret"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"proposals": []ConfigProposalItem{
					{
						ID:        "cfgp_abc123",
						AgentID:   "agt_1",
						RiskTier:  2,
						Status:    "pending",
						Reason:    "raise ram",
						Diff:      []configspec.FieldDiff{{Path: "resources.max_memory_mb", Before: 2048, After: 4096, Tier: configspec.TierExpand, Classification: "expand"}},
						ExpiresAt: time.Now().Add(10 * time.Minute),
					},
				},
			})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/me/config-proposals/"):
			sawApprovePath = r.URL.Path
			sawOpTokOnApprove = r.Header.Get("Authorization") == "Bearer op_secret_token"
			_ = json.NewEncoder(w).Encode(ConfigProposalItem{
				ID:     "cfgp_abc123",
				Status: "approved",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockConsole.Close()

	dir := t.TempDir()
	tokPath := filepath.Join(dir, "token")
	if err := SaveToken(tokPath, "gagt1_"+"device_secret"); err != nil {
		t.Fatalf("SaveToken: %v", err)
	}
	cfg := DefaultConfig()
	cfg.ConsoleURL = mockConsole.URL
	cfg.DataDir = dir
	cfg.TokenFile = tokPath
	cfg.AllowedRoots = []string{dir}
	cfgPath := filepath.Join(dir, "agent.json")
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	gs, err := NewGitHostStore(dir)
	if err != nil {
		t.Fatalf("NewGitHostStore: %v", err)
	}
	api, err := NewLocalAPIServer(cfgPath, "local_api_token_123456", "1.3.0", false, gs)
	if err != nil {
		t.Fatalf("NewLocalAPIServer: %v", err)
	}
	h := api.TrustedSocketHandler()

	// 1. List uses device token and populates approve_url.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/local/v1/proposals?status=pending", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !sawDeviceTokOnList {
		t.Fatalf("list proposals failed: code=%d sawTok=%v body=%s", rec.Code, sawDeviceTokOnList, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "/console/proposals/cfgp_abc123") {
		t.Fatalf("expected approve_url in response, got %s", rec.Body.String())
	}

	// 2. Decide without operator token must fail closed (400).
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/local/v1/proposals/cfgp_abc123/decide", bytes.NewBufferString(`{"decision":"approve"}`))
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without operator token, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 3. Decide with invalid decision must fail closed (400).
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/local/v1/proposals/cfgp_abc123/decide", bytes.NewBufferString(`{"decision":"yolo"}`))
	req.Header.Set("X-Graft-Operator-Token", "op_secret_token")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid decision, got %d", rec.Code)
	}

	// 4. Decide with transient X-Graft-Operator-Token calls /api/v1/me/config-proposals/{id}/approve.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/local/v1/proposals/cfgp_abc123/decide", bytes.NewBufferString(`{"decision":"approve"}`))
	req.Header.Set("X-Graft-Operator-Token", "op_secret_token")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !sawOpTokOnApprove || sawApprovePath != "/api/v1/me/config-proposals/cfgp_abc123/approve" {
		t.Fatalf("decide failed: code=%d sawOpTok=%v path=%q body=%s", rec.Code, sawOpTokOnApprove, sawApprovePath, rec.Body.String())
	}
}
