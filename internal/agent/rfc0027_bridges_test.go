package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
)

func TestGitHubRFC0027BridgeRESTAndGraphQL(t *testing.T) {
	var sawAuthOnLogBlob bool
	var uploadedBody string
	var mux http.ServeMux
	srv := httptest.NewServer(&mux)
	defer srv.Close()

	mux.HandleFunc("GET /api/v3/repos/dervgen/app/actions/runs", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"total_count": 1, "workflow_runs": []map[string]any{{"id": 101}}})
	})
	mux.HandleFunc("GET /api/v3/repos/dervgen/app/actions/jobs/55/logs", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/signed-blob/logs", http.StatusFound)
	})
	mux.HandleFunc("GET /signed-blob/logs", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			sawAuthOnLogBlob = true
		}
		_, _ = w.Write([]byte("line1\nline2\n"))
	})
	mux.HandleFunc("GET /api/v3/search/issues", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"total_count": 2,
			"items": []map[string]any{
				{"title": "allowed", "repository_url": "https://api.github.com/repos/dervgen/app"},
				{"title": "blocked", "repository_url": "https://api.github.com/repos/other/secret"},
			},
		})
	})
	mux.HandleFunc("POST /api/v3/repos/dervgen/app/issues", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"number": 7, "title": "bug"})
	})
	mux.HandleFunc("GET /api/v3/repos/dervgen/app/pulls/9", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"number": 9, "node_id": "PR_node_9", "head": map[string]any{"sha": "abc"}})
	})
	mux.HandleFunc("POST /api/graphql", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		q, _ := body["query"].(string)
		if strings.Contains(q, "markPullRequestReadyForReview") {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"markPullRequestReadyForReview": map[string]any{"pullRequest": map[string]any{"number": 9, "isDraft": false}}}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"resolveReviewThread": map[string]any{"thread": map[string]any{"id": "T1", "isResolved": true}}}})
	})
	mux.HandleFunc("GET /api/v3/repos/dervgen/app/releases/42", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 42, "upload_url": srv.URL + "/upload/releases/42/assets{?name,label}"})
	})
	mux.HandleFunc("POST /upload/releases/42/assets", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		uploadedBody = string(raw)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 99, "name": r.URL.Query().Get("name")})
	})

	tmp := t.TempDir()
	wsDir := filepath.Join(tmp, "ws")
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "artifact.bin"), []byte("hello-release"), 0o644); err != nil {
		t.Fatal(err)
	}
	store, err := NewGitHostStore(filepath.Join(tmp, "state"))
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	store.items["gh_test"] = gitAccountRecord{
		Summary: GitAccountSummary{
			ID:            "gh_test",
			Provider:      ProviderGitHub,
			Host:          srv.URL,
			RepoAllowlist: []string{"dervgen/*"},
			IsDefault:     true,
		},
		Token: "ghp_test_fake_token_123456",
	}
	store.mu.Unlock()

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{
		ID:      "ws_rel",
		Repo:    "dervgen/app",
		RepoURL: srv.URL + "/dervgen/app",
		Root:    wsDir,
		Mode:    workspace.ModeWrite,
	})
	b := newLocalGitHubBridge(tmp, reg, store)
	ctx := context.Background()

	// Actions list_runs + signed redirect log download (no PAT leak!).
	if _, err := b.Actions(ctx, tools.GitHubActionsRequest{Action: "list_runs", WorkspaceID: "ws_rel", Limit: 10}); err != nil {
		t.Fatalf("Actions(list_runs): %v", err)
	}
	logs, err := b.Actions(ctx, tools.GitHubActionsRequest{Action: "get_job_logs", WorkspaceID: "ws_rel", JobID: 55})
	if err != nil {
		t.Fatalf("Actions(get_job_logs): %v", err)
	}
	if sawAuthOnLogBlob {
		t.Fatal("Authorization header leaked across job logs redirect!")
	}
	if lm, _ := logs.(map[string]any); lm["logs"] != "line1\nline2\n" {
		t.Fatalf("unexpected logs payload: %+v", logs)
	}

	// Search filters by RepoAllowlist.
	sRes, err := b.Search(ctx, tools.GitHubSearchRequest{Scope: "issues", Query: "bug", Limit: 10})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if sm, _ := sRes.(map[string]any); sm["count"] != 1 {
		t.Fatalf("expected 1 allowlisted search result, got %+v", sRes)
	}

	// Issue create, PR ready_for_review (GraphQL), PR resolve_thread (GraphQL), Release upload_asset.
	if _, err := b.IssueManage(ctx, tools.GitHubIssueManageRequest{Action: "create", WorkspaceID: "ws_rel", Title: "bug"}); err != nil {
		t.Fatalf("IssueManage(create): %v", err)
	}
	if _, err := b.PRManage(ctx, tools.GitHubPRManageRequest{Action: "ready_for_review", WorkspaceID: "ws_rel", PullNumber: 9}); err != nil {
		t.Fatalf("PRManage(ready_for_review): %v", err)
	}
	if _, err := b.PRReview(ctx, tools.GitHubPRReviewRequest{Action: "resolve_thread", WorkspaceID: "ws_rel", ThreadID: "T1"}); err != nil {
		t.Fatalf("PRReview(resolve_thread): %v", err)
	}
	if _, err := b.Release(ctx, tools.GitHubReleaseRequest{Action: "upload_asset", WorkspaceID: "ws_rel", ReleaseID: 42, AssetPath: "../escape"}); err == nil {
		t.Fatal("expected traversal asset_path to fail")
	}
	if _, err := b.Release(ctx, tools.GitHubReleaseRequest{Action: "upload_asset", WorkspaceID: "ws_rel", ReleaseID: 42, AssetPath: "artifact.bin"}); err != nil || uploadedBody != "hello-release" {
		t.Fatalf("Release(upload_asset): err=%v body=%q", err, uploadedBody)
	}
	// Cross-origin upload_url MUST be rejected before sending PAT.
	if isAllowedReleaseUploadURL("https://github.com", "https://evil.example.com/upload") {
		t.Fatal("expected cross-origin upload_url rejected for github.com")
	}
	if !isAllowedReleaseUploadURL("https://github.com", "https://uploads.github.com/repos/a/b/releases/1/assets") {
		t.Fatal("expected uploads.github.com allowed for github.com")
	}
	if isAllowedReleaseUploadURL(srv.URL, "https://other.example.com/upload") {
		t.Fatal("expected cross-origin upload_url rejected for loopback/GHE host")
	}
}

func TestDevEnvBridgeMirrorsProxyAndPlan(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	stateDir := filepath.Join(t.TempDir(), "state")
	adapter := newDevEnvBridgeAdapter(nil, stateDir, false)
	adapter.httpClient = srv.Client()
	ctx := context.Background()

	// Doctor succeeds.
	if _, err := adapter.HandleDevEnv(ctx, tools.DevEnvRequest{Action: "doctor"}); err != nil {
		t.Fatalf("doctor: %v", err)
	}
	// Embedded credentials rejected in mirror_set and proxy_set.
	if _, err := adapter.HandleDevEnv(ctx, tools.DevEnvRequest{Action: "mirror_set", Mirrors: map[string]string{"npm": "https://user:secret@mirror.example.com/"}}); err == nil {
		t.Fatal("expected embedded credentials in mirror_set to be rejected")
	}
	if _, err := adapter.HandleDevEnv(ctx, tools.DevEnvRequest{Action: "proxy_set", HTTPSProxy: "https://user:secret@proxy.example.com/"}); err == nil {
		t.Fatal("expected embedded credentials in proxy_set to be rejected")
	}
	// Valid mirror_set + loopback net_diagnose.
	if _, err := adapter.HandleDevEnv(ctx, tools.DevEnvRequest{Action: "mirror_set", MirrorPreset: "cn-mirrors", Mirrors: map[string]string{"go": srv.URL}}); err != nil {
		t.Fatalf("mirror_set: %v", err)
	}
	diag, err := adapter.HandleDevEnv(ctx, tools.DevEnvRequest{Action: "net_diagnose", Ecosystems: []string{"go"}})
	if err != nil {
		t.Fatalf("net_diagnose: %v", err)
	}
	if raw, _ := json.Marshal(diag); !strings.Contains(string(raw), `"reachable":true`) {
		t.Fatalf("expected reachable=true in net_diagnose, got %s", string(raw))
	}
	// Plan rejects system_pkg when allow_system_pkg_install=false.
	if _, err := adapter.HandleDevEnv(ctx, tools.DevEnvRequest{Action: "plan", Toolchains: []string{"cpp-gcc"}}); err == nil || !strings.Contains(err.Error(), "E_TOOLCHAIN_INSTALL_DENIED") {
		t.Fatalf("expected E_TOOLCHAIN_INSTALL_DENIED for cpp-gcc, got %v", err)
	}
}
