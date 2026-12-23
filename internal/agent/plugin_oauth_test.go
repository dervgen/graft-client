package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/graft-common/telemetry"
)

func TestPluginOAuthStoreEncryptedPersistenceAndRedaction(t *testing.T) {
	dir := t.TempDir()
	red := telemetry.NewRedactor()
	store, err := NewPluginOAuthStore(dir, red)
	if err != nil {
		t.Fatalf("NewPluginOAuthStore: %v", err)
	}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	store.SetNowFunc(func() time.Time { return now })

	st, err := store.Status("notion")
	if err != nil || st.Status != "not_logged_in" {
		t.Fatalf("expected not_logged_in, got st=%+v err=%v", st, err)
	}

	rec := PluginOAuthRecord{
		Issuer:        "https://mcp.notion.com",
		TokenEndpoint: "https://mcp.notion.com/oauth/token",
		ClientID:      "cid_notion_1",
		Scopes:        []string{"read", "write"},
		AccessToken:   "oauth_access_secret_value_123456",
		RefreshToken:  "oauth_refresh_secret_value_654321",
		ExpiresAt:     now.Add(1 * time.Hour),
	}
	if err := store.Save("notion", rec); err != nil {
		t.Fatalf("Save: %v", err)
	}

	encPath := filepath.Join(dir, pluginOAuthDirName, "notion.enc")
	rawBytes, err := os.ReadFile(encPath)
	if err != nil {
		t.Fatalf("read enc file: %v", err)
	}
	if strings.Contains(string(rawBytes), rec.AccessToken) || strings.Contains(string(rawBytes), rec.RefreshToken) {
		t.Fatal("plaintext OAuth token leaked into encrypted file on disk")
	}
	if runtime.GOOS != "windows" {
		if info, sErr := os.Stat(encPath); sErr == nil && info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions on %s, got %o", encPath, info.Mode().Perm())
		}
	}

	if got := red.RedactString("hdr Bearer " + rec.AccessToken); strings.Contains(got, rec.AccessToken) {
		t.Fatalf("expected access token redacted, got %q", got)
	}
	if got := red.RedactString("ref " + rec.RefreshToken); strings.Contains(got, rec.RefreshToken) {
		t.Fatalf("expected refresh token redacted, got %q", got)
	}

	loaded, ok, err := store.Load("notion")
	if err != nil || !ok {
		t.Fatalf("Load: ok=%v err=%v", ok, err)
	}
	if loaded.AccessToken != rec.AccessToken || loaded.RefreshToken != rec.RefreshToken || loaded.ClientID != rec.ClientID {
		t.Fatalf("loaded record mismatch: %+v", loaded)
	}

	st, err = store.Status("notion")
	if err != nil || st.Status != "valid" || !st.HasRefresh {
		t.Fatalf("expected valid status with refresh, got %+v err=%v", st, err)
	}

	if err := store.MarkAuthExpired("notion", "invalid_grant "+rec.RefreshToken); err != nil {
		t.Fatalf("MarkAuthExpired: %v", err)
	}
	st, err = store.Status("notion")
	if err != nil || st.Status != "auth_expired" || strings.Contains(st.LastError, rec.RefreshToken) {
		t.Fatalf("expected auth_expired with redacted error, got %+v err=%v", st, err)
	}
	afterExp, ok, err := store.Load("notion")
	if err != nil || !ok || afterExp.ClientID != "cid_notion_1" || afterExp.AccessToken != "" {
		t.Fatalf("expected client_id preserved and access_token cleared on expiry, got %+v", afterExp)
	}

	if err := store.Delete("notion"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, ok, err := store.Load("notion"); err != nil || ok {
		t.Fatalf("expected record deleted, ok=%v err=%v", ok, err)
	}
}

func TestPluginOAuthDiscoveryPKCEEnforcementAndSSRF(t *testing.T) {
	var srv *httptest.Server
	var advertiseS256 atomic.Bool
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource/mcp":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resource":              srv.URL + "/mcp",
				"authorization_servers": []string{srv.URL},
			})
		case "/.well-known/oauth-authorization-server":
			methods := []string{"plain"}
			if advertiseS256.Load() {
				methods = []string{"S256"}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                           srv.URL,
				"authorization_endpoint":           srv.URL + "/oauth/authorize",
				"token_endpoint":                   srv.URL + "/oauth/token",
				"registration_endpoint":            srv.URL + "/oauth/register",
				"code_challenge_methods_supported": methods,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := PluginConfig{
		Transport:      TransportStreamableHTTP,
		URL:            srv.URL + "/mcp",
		AllowedOrigins: []string{srv.URL},
		AuthMode:       PluginAuthOAuth2,
	}

	// Missing S256 must fail closed.
	if _, err := DiscoverPluginOAuth(context.Background(), srv.Client(), cfg); err == nil || !strings.Contains(err.Error(), "S256") {
		t.Fatalf("expected PKCE S256 requirement error, got %v", err)
	}

	advertiseS256.Store(true)
	meta, err := DiscoverPluginOAuth(context.Background(), srv.Client(), cfg)
	if err != nil {
		t.Fatalf("DiscoverPluginOAuth: %v", err)
	}
	if meta.TokenEndpoint != srv.URL+"/oauth/token" || meta.Resource != srv.URL+"/mcp" {
		t.Fatalf("unexpected discovered metadata: %+v", meta)
	}

	// Cloud metadata / blocked hosts must be rejected by ValidatePluginConfig & DiscoverPluginOAuth.
	badCfg := PluginConfig{
		Transport: TransportStreamableHTTP,
		URL:       "https://mcp.example.com/mcp",
		AuthMode:  PluginAuthOAuth2,
		OAuth: &PluginOAuthConfig{
			AuthServer: "http://169.254.169.254/latest/meta-data",
		},
	}
	if err := ValidatePluginConfig("notion", badCfg); err == nil {
		t.Fatal("expected ValidatePluginConfig to reject cloud metadata auth_server")
	}
}

func TestPluginOAuthLoginDCRSingleflight401RefreshAndLogout(t *testing.T) {
	var (
		mu              sync.Mutex
		registeredCID   string
		expectedCode    = "auth_code_123"
		expectedChlg    string
		currentAccess   = "tok_initial_access_0001"
		currentRefresh  = "tok_initial_refresh_0001"
		refreshCount    atomic.Int32
		revokedCount    atomic.Int32
		failRefresh     atomic.Bool
		requireNewToken atomic.Bool
	)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource/mcp":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resource":              srv.URL + "/mcp",
				"authorization_servers": []string{srv.URL},
			})
		case "/.well-known/oauth-authorization-server":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                           srv.URL,
				"authorization_endpoint":           srv.URL + "/oauth/authorize",
				"token_endpoint":                   srv.URL + "/oauth/token",
				"registration_endpoint":            srv.URL + "/oauth/register",
				"revocation_endpoint":              srv.URL + "/oauth/revoke",
				"code_challenge_methods_supported": []string{"S256"},
			})
		case "/oauth/register":
			w.Header().Set("Content-Type", "application/json")
			mu.Lock()
			registeredCID = "dcr_client_linear_1"
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"client_id": "dcr_client_linear_1"})
		case "/oauth/token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.Form.Get("grant_type") {
			case "authorization_code":
				mu.Lock()
				wantChlg := expectedChlg
				cid := registeredCID
				mu.Unlock()
				if r.Form.Get("client_id") != cid || r.Form.Get("code") != expectedCode {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
					return
				}
				if pkceS256Challenge(r.Form.Get("code_verifier")) != wantChlg {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant", "error_description": "pkce mismatch"})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  currentAccess,
					"refresh_token": currentRefresh,
					"token_type":    "Bearer",
					"expires_in":    3600,
					"scope":         "read write",
				})
			case "refresh_token":
				refreshCount.Add(1)
				time.Sleep(40 * time.Millisecond)
				if failRefresh.Load() {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant", "error_description": "refresh token revoked"})
					return
				}
				mu.Lock()
				currentAccess = "tok_refreshed_access_0002"
				currentRefresh = "tok_refreshed_refresh_0002"
				acc := currentAccess
				ref := currentRefresh
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  acc,
					"refresh_token": ref,
					"token_type":    "Bearer",
					"expires_in":    3600,
				})
			default:
				http.Error(w, "unsupported grant", http.StatusBadRequest)
			}
		case "/oauth/revoke":
			revokedCount.Add(1)
			w.WriteHeader(http.StatusOK)
		case "/mcp":
			authHdr := r.Header.Get("Authorization")
			mu.Lock()
			want := "Bearer " + currentAccess
			mu.Unlock()
			if requireNewToken.Load() && authHdr == "Bearer tok_initial_access_0001" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if authHdr != want {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var req struct {
				ID     *int64 `json:"id"`
				Method string `json:"method"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Method == "notifications/initialized" {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch req.Method {
			case "initialize":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      *req.ID,
					"result":  map[string]any{"protocolVersion": pluginProtocolVersion},
				})
			case "tools/list":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      *req.ID,
					"result": map[string]any{
						"tools": []map[string]any{
							{
								"name":        "search_issues",
								"description": "Search Linear issues",
								"annotations": map[string]any{"readOnlyHint": true},
							},
						},
					},
				})
			case "tools/call":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      *req.ID,
					"result": map[string]any{
						"content": []map[string]any{{"type": "text", "text": "linear ok"}},
					},
				})
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	red := telemetry.NewRedactor()
	store, err := NewPluginOAuthStore(dir, red)
	if err != nil {
		t.Fatalf("NewPluginOAuthStore: %v", err)
	}
	store.SetHTTPClient(srv.Client())

	cfg := PluginConfig{
		Enabled:        true,
		Transport:      TransportStreamableHTTP,
		URL:            srv.URL + "/mcp",
		AllowedOrigins: []string{srv.URL},
		AuthMode:       PluginAuthOAuth2,
		MaxTier:        "B",
		OAuth:          &PluginOAuthConfig{Scopes: []string{"read", "write"}},
	}

	// Simulate interactive browser login: verify PKCE challenge, bad state rejection, then valid callback.
	rec, err := LoginPluginOAuth(context.Background(), store, "linear", cfg, PluginOAuthLoginOptions{
		HTTPClient: srv.Client(),
		Timeout:    10 * time.Second,
		OpenBrowser: func(authURL string) error {
			u, pErr := url.Parse(authURL)
			if pErr != nil {
				return pErr
			}
			q := u.Query()
			if q.Get("code_challenge_method") != "S256" || q.Get("resource") != srv.URL+"/mcp" {
				return errors.New("missing S256 or resource parameter")
			}
			mu.Lock()
			expectedChlg = q.Get("code_challenge")
			mu.Unlock()

			cbBase := q.Get("redirect_uri")
			go func() {
				// Bad state must be rejected with 400.
				badResp, _ := http.Get(cbBase + "?state=wrong&code=" + expectedCode)
				if badResp != nil {
					_ = badResp.Body.Close()
				}
				// Valid state delivers authorization code.
				okResp, _ := http.Get(cbBase + "?state=" + url.QueryEscape(q.Get("state")) + "&code=" + expectedCode)
				if okResp != nil {
					_ = okResp.Body.Close()
				}
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("LoginPluginOAuth: %v", err)
	}
	if rec.AccessToken != "tok_initial_access_0001" || rec.ClientID != "dcr_client_linear_1" {
		t.Fatalf("unexpected login record: %+v", rec)
	}

	// Start PluginHost with oauthStore + DependencyTracker.
	deps := NewDependencyTracker(nil)
	host := NewPluginHost(red)
	host.SetOAuthStore(store)
	host.SetDependencyTracker(deps)
	defer host.Close()

	descs, err := host.Start(context.Background(), "linear", cfg)
	if err != nil || len(descs) != 1 || descs[0].Name != "ext_linear_search_issues" {
		t.Fatalf("host.Start: descs=%+v err=%v", descs, err)
	}

	// Force server to return 401 for the initial token; concurrent calls must singleflight refresh once.
	requireNewToken.Store(true)
	var wg sync.WaitGroup
	errs := make(chan string, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := host.Call(context.Background(), "ext_linear_search_issues", nil)
			if res.IsError || res.Text != "linear ok" {
				errs <- res.Text
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatalf("concurrent call failed after 401 refresh: %s", msg)
	}
	if got := refreshCount.Load(); got != 1 {
		t.Fatalf("expected singleflight refresh count=1, got %d", got)
	}
	if snap := deps.Snapshot(); snap["plugin:linear"].Status != "ok" {
		t.Fatalf("expected plugin:linear dependency status=ok, got %+v", snap["plugin:linear"])
	}

	// When refresh fails with invalid_grant, mark auth_expired and record auth_failed dependency.
	failRefresh.Store(true)
	if _, err := store.AccessToken(context.Background(), "linear", true); !errors.Is(err, ErrPluginOAuthExpired) {
		t.Fatalf("expected ErrPluginOAuthExpired on failed refresh, got %v", err)
	}
	res := host.Call(context.Background(), "ext_linear_search_issues", nil)
	if !res.IsError || !strings.Contains(res.Text, "graft-agent plugin login linear") {
		t.Fatalf("expected actionable re-login error, got %+v", res)
	}
	if snap := deps.Snapshot(); snap["plugin:linear"].Status != "auth_failed" {
		t.Fatalf("expected plugin:linear dependency status=auth_failed, got %+v", snap["plugin:linear"])
	}

	// Logout revokes tokens and deletes local encrypted file.
	if err := LogoutPluginOAuth(context.Background(), store, "linear", srv.Client()); err != nil {
		t.Fatalf("LogoutPluginOAuth: %v", err)
	}
	if revokedCount.Load() == 0 {
		t.Fatal("expected RFC 7009 revocation endpoint to be called")
	}
	st, err := store.Status("linear")
	if err != nil || st.Status != "not_logged_in" {
		t.Fatalf("expected not_logged_in after logout, got %+v err=%v", st, err)
	}
}

func TestPluginOAuthHardeningSSRFMixUpTransientAndFailedTokenDedup(t *testing.T) {
	// 1. Metadata-driven SSRF guard: non-loopback plugin must reject loopback OAuth endpoints.
	if _, err := validatePluginOAuthEndpointURL("http://127.0.0.1:8080/oauth/token", false); err == nil {
		t.Fatal("expected loopback OAuth endpoint rejected for non-loopback plugin")
	}
	if _, err := validatePluginOAuthEndpointURL("http://127.0.0.1:8080/oauth/token", true); err != nil {
		t.Fatalf("expected loopback OAuth endpoint allowed for loopback test plugin: %v", err)
	}

	// 2. Transient 503 refresh error must NOT mark auth_expired; terminal invalid_grant MUST.
	var refreshCalls atomic.Int32
	var return503 atomic.Bool
	return503.Store(true)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                           "http://" + r.Host,
				"authorization_endpoint":           "http://" + r.Host + "/authorize",
				"token_endpoint":                   "http://" + r.Host + "/token",
				"code_challenge_methods_supported": []string{"S256"},
				"authorization_response_iss_parameter_supported": true,
			})
		case "/token":
			refreshCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if return503.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "temporarily_unavailable"})
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	store, err := NewPluginOAuthStore(t.TempDir(), telemetry.NewRedactor())
	if err != nil {
		t.Fatalf("NewPluginOAuthStore: %v", err)
	}
	store.SetHTTPClient(ts.Client())

	now := time.Now().UTC()
	if err := store.Save("notion", PluginOAuthRecord{
		Issuer:        ts.URL,
		TokenEndpoint: ts.URL + "/token",
		Resource:      ts.URL + "/mcp",
		ClientID:      "cid_1",
		AccessToken:   "tok_fresh_rotated_2",
		RefreshToken:  "ref_1",
		ExpiresAt:     now.Add(1 * time.Hour),
	}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// Stale failedToken must reuse already-rotated token without calling /token.
	tok, err := store.AccessTokenWithFailed(context.Background(), "notion", "tok_stale_1", true)
	if err != nil || tok != "tok_fresh_rotated_2" || refreshCalls.Load() != 0 {
		t.Fatalf("expected stale failedToken to reuse rotated token without refresh, tok=%q err=%v calls=%d", tok, err, refreshCalls.Load())
	}

	// Transient 503 on forced refresh of current token must NOT mark auth_expired.
	if _, err := store.AccessTokenWithFailed(context.Background(), "notion", "tok_fresh_rotated_2", true); err == nil || errors.Is(err, ErrPluginOAuthExpired) {
		t.Fatalf("expected non-terminal transient error on 503, got %v", err)
	}
	st, err := store.Status("notion")
	if err != nil || st.Status != "valid" {
		t.Fatalf("expected status to remain valid after transient 503, got %+v err=%v", st, err)
	}

	// Terminal invalid_grant MUST mark auth_expired, and subsequent calls fast-fail without hitting /token.
	return503.Store(false)
	if _, err := store.AccessTokenWithFailed(context.Background(), "notion", "tok_fresh_rotated_2", true); !errors.Is(err, ErrPluginOAuthExpired) {
		t.Fatalf("expected ErrPluginOAuthExpired on invalid_grant, got %v", err)
	}
	beforeCalls := refreshCalls.Load()
	if _, err := store.AccessToken(context.Background(), "notion", false); !errors.Is(err, ErrPluginOAuthExpired) {
		t.Fatalf("expected fast-fail ErrPluginOAuthExpired, got %v", err)
	}
	if refreshCalls.Load() != beforeCalls {
		t.Fatalf("expected zero IdP calls when already auth_expired, got %d -> %d", beforeCalls, refreshCalls.Load())
	}

	// 3. RFC 9207 iss mismatch rejected on callback.
	cfg := PluginConfig{
		Transport:      TransportStreamableHTTP,
		URL:            ts.URL + "/mcp",
		AllowedOrigins: []string{ts.URL},
		AuthMode:       PluginAuthOAuth2,
		OAuth:          &PluginOAuthConfig{ClientID: "cid_1", AuthServer: ts.URL},
	}
	var badIssStatus atomic.Int32
	_, loginErr := LoginPluginOAuth(context.Background(), store, "notion", cfg, PluginOAuthLoginOptions{
		HTTPClient: ts.Client(),
		Timeout:    400 * time.Millisecond,
		OpenBrowser: func(authURL string) error {
			u, _ := url.Parse(authURL)
			q := u.Query()
			go func() {
				resp, _ := http.Get(q.Get("redirect_uri") + "?state=" + url.QueryEscape(q.Get("state")) + "&code=abc&iss=https://evil.example.com")
				if resp != nil {
					badIssStatus.Store(int32(resp.StatusCode))
					_ = resp.Body.Close()
				}
			}()
			return nil
		},
	})
	if loginErr == nil || badIssStatus.Load() != http.StatusBadRequest {
		t.Fatalf("expected RFC 9207 iss mismatch to return 400 and fail login, status=%d err=%v", badIssStatus.Load(), loginErr)
	}
}
