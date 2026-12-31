package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-common/redact"
)

func isResourceLoopback(rawResource string) bool {
	u, err := url.Parse(strings.TrimSpace(rawResource))
	if err != nil || u.Hostname() == "" {
		return false
	}
	return isLoopbackHost(u.Hostname())
}

// validatePluginOAuthEndpointURL enforces ValidatePluginURL and additionally forbids loopback
// OAuth endpoints when the target MCP plugin itself is a non-loopback remote origin (preventing
// metadata-driven SSRF to localhost services).
func validatePluginOAuthEndpointURL(rawURL string, allowLoopback bool) (*url.URL, error) {
	u, err := ValidatePluginURL(rawURL, nil)
	if err != nil {
		return nil, err
	}
	if !allowLoopback && isLoopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("plugin_oauth: loopback endpoint %q is not permitted for non-loopback plugin", rawURL)
	}
	return u, nil
}

// newPluginOAuthHTTPClient builds an SSRF-hardened HTTP client for OAuth discovery, DCR, and token calls.
// Loopback hosts are allowed only when ValidatePluginURL permits them (local tests); non-loopback
// hosts are strictly dial-validated against netguard.IsDisallowedIP and same-origin redirects.
func newPluginOAuthHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	tr := &http.Transport{}
	if defTr, ok := http.DefaultTransport.(*http.Transport); ok && defTr != nil {
		tr = defTr.Clone()
	}
	tr.Proxy = nil
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		return dialPluginValidatedIP(ctx, network, addr, isLoopbackHost(strings.Trim(strings.ToLower(host), "[]")))
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxPluginHTTPRedirect {
				return errors.New("plugin_oauth: exceeded max redirects")
			}
			origin := normalizedOrigin(via[0].URL)
			ru, rErr := ValidatePluginURL(req.URL.String(), []string{origin})
			if rErr != nil {
				return fmt.Errorf("plugin_oauth: redirect blocked: %w", rErr)
			}
			if normalizedOrigin(ru) != origin {
				return fmt.Errorf("plugin_oauth: cross-origin redirect to %q blocked", normalizedOrigin(ru))
			}
			return nil
		},
	}
}

// DiscoverPluginOAuth resolves RFC 9728 protected-resource metadata and RFC 8414 authorization-server
// metadata, enforcing PKCE S256 support and ValidatePluginURL on all discovered endpoints.
func DiscoverPluginOAuth(ctx context.Context, client *http.Client, cfg PluginConfig) (PluginOAuthMetadata, error) {
	targetURL, err := ValidatePluginURL(cfg.URL, cfg.AllowedOrigins)
	if err != nil {
		return PluginOAuthMetadata{}, fmt.Errorf("plugin_oauth: %w", err)
	}
	if client == nil {
		client = newPluginOAuthHTTPClient(20 * time.Second)
	}

	resource := targetURL.String()
	var authServer string
	if cfg.OAuth != nil {
		if strings.TrimSpace(cfg.OAuth.Resource) != "" {
			resource = strings.TrimSpace(cfg.OAuth.Resource)
		}
		authServer = strings.TrimSpace(cfg.OAuth.AuthServer)
	}

	if authServer == "" {
		prmURLs := buildPRMURLs(targetURL)
		var lastErr error
		for _, prmURL := range prmURLs {
			var prm struct {
				Resource             string   `json:"resource"`
				AuthorizationServers []string `json:"authorization_servers"`
			}
			if err := fetchOAuthJSON(ctx, client, prmURL, &prm); err != nil {
				lastErr = err
				continue
			}
			if len(prm.AuthorizationServers) > 0 && strings.TrimSpace(prm.AuthorizationServers[0]) != "" {
				authServer = strings.TrimSpace(prm.AuthorizationServers[0])
				if strings.TrimSpace(prm.Resource) != "" && (cfg.OAuth == nil || strings.TrimSpace(cfg.OAuth.Resource) == "") {
					resource = strings.TrimSpace(prm.Resource)
				}
				break
			}
		}
		if authServer == "" {
			if lastErr != nil {
				return PluginOAuthMetadata{}, fmt.Errorf("plugin_oauth: protected resource discovery failed: %w", lastErr)
			}
			return PluginOAuthMetadata{}, errors.New("plugin_oauth: protected resource metadata returned no authorization_servers")
		}
	}

	allowLoopback := isLoopbackHost(targetURL.Hostname())
	asURL, err := validatePluginOAuthEndpointURL(authServer, allowLoopback)
	if err != nil {
		return PluginOAuthMetadata{}, fmt.Errorf("plugin_oauth: invalid authorization server %q: %w", authServer, err)
	}

	asMetaURLs := buildASMetadataURLs(asURL)
	var meta PluginOAuthMetadata
	var discErr error
	found := false
	for _, u := range asMetaURLs {
		if err := fetchOAuthJSON(ctx, client, u, &meta); err == nil && meta.AuthorizationEndpoint != "" && meta.TokenEndpoint != "" {
			found = true
			break
		} else if err != nil {
			discErr = err
		}
	}
	if !found {
		return PluginOAuthMetadata{}, fmt.Errorf("plugin_oauth: authorization server metadata discovery failed: %w", discErr)
	}
	if !slices.Contains(meta.CodeChallengeMethodsSupported, "S256") {
		return PluginOAuthMetadata{}, errors.New("plugin_oauth: authorization server does not advertise PKCE S256 support")
	}
	for label, rawEndpoint := range map[string]string{
		"authorization_endpoint": meta.AuthorizationEndpoint,
		"token_endpoint":         meta.TokenEndpoint,
		"registration_endpoint":  meta.RegistrationEndpoint,
		"revocation_endpoint":    meta.RevocationEndpoint,
	} {
		if strings.TrimSpace(rawEndpoint) == "" {
			continue
		}
		if _, err := validatePluginOAuthEndpointURL(rawEndpoint, allowLoopback); err != nil {
			return PluginOAuthMetadata{}, fmt.Errorf("plugin_oauth: unsafe %s: %w", label, err)
		}
	}
	if meta.Issuer == "" {
		meta.Issuer = asURL.String()
	}
	meta.Resource = resource
	return meta, nil
}

func buildPRMURLs(target *url.URL) []string {
	origin := normalizedOrigin(target)
	p := strings.TrimPrefix(target.Path, "/")
	var out []string
	if p != "" {
		out = append(out, origin+"/.well-known/oauth-protected-resource/"+p)
	}
	out = append(out, origin+"/.well-known/oauth-protected-resource")
	return out
}

func buildASMetadataURLs(asURL *url.URL) []string {
	origin := normalizedOrigin(asURL)
	p := strings.Trim(asURL.Path, "/")
	if p == "" {
		return []string{
			origin + "/.well-known/oauth-authorization-server",
			origin + "/.well-known/openid-configuration",
		}
	}
	return []string{
		origin + "/.well-known/oauth-authorization-server/" + p,
		origin + "/.well-known/openid-configuration/" + p,
		origin + "/" + p + "/.well-known/openid-configuration",
	}
}

func fetchOAuthJSON(ctx context.Context, client *http.Client, rawURL string, dst any) error {
	if _, err := ValidatePluginURL(rawURL, nil); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, pluginOAuthMaxRespBytes+1))
	if err != nil {
		return err
	}
	if len(body) > pluginOAuthMaxRespBytes {
		return errors.New("plugin_oauth: metadata response exceeds 256 KiB limit")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	return json.Unmarshal(body, dst)
}

// RegisterPluginOAuthClient performs RFC 7591 Dynamic Client Registration for a public loopback client.
func RegisterPluginOAuthClient(ctx context.Context, client *http.Client, regEndpoint, redirectURI, pluginID string) (string, error) {
	if _, err := ValidatePluginURL(regEndpoint, nil); err != nil {
		return "", fmt.Errorf("plugin_oauth: invalid registration_endpoint: %w", err)
	}
	if client == nil {
		client = newPluginOAuthHTTPClient(20 * time.Second)
	}
	payload, err := json.Marshal(map[string]any{
		"client_name":                "graft-agent (" + pluginID + ")",
		"redirect_uris":              []string{redirectURI},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, regEndpoint, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, pluginOAuthMaxRespBytes))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("plugin_oauth: DCR failed with HTTP %d", resp.StatusCode)
	}
	var out struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("plugin_oauth: decode DCR response: %w", err)
	}
	if strings.TrimSpace(out.ClientID) == "" {
		return "", errors.New("plugin_oauth: DCR returned empty client_id")
	}
	return strings.TrimSpace(out.ClientID), nil
}

type oauthTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	Scope        string `json:"scope"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
	ExpiresIn    int64  `json:"expires_in"`
}

type oauthTokenHTTPError struct {
	Code        string
	Description string
	StatusCode  int
}

func (e *oauthTokenHTTPError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Description)
	}
	return fmt.Sprintf("token endpoint returned %s", e.Code)
}

func (e *oauthTokenHTTPError) IsTerminal() bool {
	switch strings.ToLower(strings.TrimSpace(e.Code)) {
	case "invalid_grant", "invalid_client", "unauthorized_client", "access_denied", "invalid_token":
		return true
	}
	if e.StatusCode == http.StatusUnauthorized || e.StatusCode == http.StatusForbidden {
		return true
	}
	return false
}

func isTerminalOAuthError(err error) bool {
	var httpErr *oauthTokenHTTPError
	if errors.As(err, &httpErr) {
		return httpErr.IsTerminal()
	}
	return false
}

func postOAuthTokenForm(ctx context.Context, client *http.Client, tokenEndpoint string, form url.Values, redactor *redact.Redactor) (oauthTokenResponse, error) {
	if _, err := ValidatePluginURL(tokenEndpoint, nil); err != nil {
		return oauthTokenResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return oauthTokenResponse{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		if redactor != nil {
			return oauthTokenResponse{}, errors.New(redactor.RedactString(err.Error()))
		}
		return oauthTokenResponse{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, pluginOAuthMaxRespBytes))
	if err != nil {
		return oauthTokenResponse{}, err
	}
	var parsed oauthTokenResponse
	unmarshalErr := json.Unmarshal(body, &parsed)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if unmarshalErr != nil && len(bytes.TrimSpace(body)) > 0 {
			slog.Warn("plugin_oauth: token endpoint returned non-JSON error response", "status", resp.StatusCode, "error", unmarshalErr)
		}
		code := parsed.Error
		if code == "" {
			code = fmt.Sprintf("http_%d", resp.StatusCode)
		}
		desc := parsed.ErrorDesc
		if desc != "" && redactor != nil {
			desc = redactor.RedactString(desc)
		}
		return oauthTokenResponse{}, &oauthTokenHTTPError{
			StatusCode:  resp.StatusCode,
			Code:        code,
			Description: desc,
		}
	}
	if unmarshalErr != nil {
		return oauthTokenResponse{}, fmt.Errorf("plugin_oauth: decode token response: %w", unmarshalErr)
	}
	if parsed.Error != "" {
		desc := parsed.ErrorDesc
		if desc != "" && redactor != nil {
			desc = redactor.RedactString(desc)
		}
		return oauthTokenResponse{}, &oauthTokenHTTPError{
			StatusCode:  resp.StatusCode,
			Code:        parsed.Error,
			Description: desc,
		}
	}
	if strings.TrimSpace(parsed.AccessToken) == "" {
		return oauthTokenResponse{}, errors.New("token endpoint returned empty access_token")
	}
	return parsed, nil
}

func randomBase64URL(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func pkceS256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// LoginPluginOAuth executes an interactive client-local OAuth 2.1 + PKCE S256 login flow
// using an ephemeral loopback callback server and persists encrypted tokens in store.
func LoginPluginOAuth(ctx context.Context, store *PluginOAuthStore, pluginID string, cfg PluginConfig, opts PluginOAuthLoginOptions) (PluginOAuthRecord, error) {
	if store == nil {
		return PluginOAuthRecord{}, errors.New("plugin_oauth: store is required")
	}
	if err := ValidatePluginConfig(pluginID, cfg); err != nil {
		return PluginOAuthRecord{}, err
	}
	tr, err := NormalizePluginTransport(cfg.Transport)
	if err != nil || tr != TransportStreamableHTTP {
		return PluginOAuthRecord{}, fmt.Errorf("plugin_oauth: plugin %q must use transport=streamable_http", pluginID)
	}
	httpCli := opts.HTTPClient
	if httpCli == nil {
		httpCli = newPluginOAuthHTTPClient(20 * time.Second)
	}
	meta, err := DiscoverPluginOAuth(ctx, httpCli, cfg)
	if err != nil {
		return PluginOAuthRecord{}, err
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return PluginOAuthRecord{}, fmt.Errorf("plugin_oauth: listen loopback callback: %w", err)
	}
	defer func() { _ = ln.Close() }()
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return PluginOAuthRecord{}, errors.New("plugin_oauth: loopback listener did not return TCPAddr")
	}
	port := tcpAddr.Port
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d/callback", port)

	var clientID string
	if cfg.OAuth != nil {
		clientID = strings.TrimSpace(cfg.OAuth.ClientID)
	}
	if clientID == "" {
		if existing, ok, lErr := store.Load(pluginID); lErr == nil && ok && strings.TrimSpace(existing.ClientID) != "" && existing.Issuer == meta.Issuer {
			clientID = strings.TrimSpace(existing.ClientID)
		}
	}
	if clientID == "" {
		if meta.RegistrationEndpoint == "" {
			return PluginOAuthRecord{}, errors.New("plugin_oauth: oauth.client_id is required (server does not support RFC 7591 DCR)")
		}
		clientID, err = RegisterPluginOAuthClient(ctx, httpCli, meta.RegistrationEndpoint, redirectURI, pluginID)
		if err != nil {
			return PluginOAuthRecord{}, err
		}
	}

	state, err := randomBase64URL(32)
	if err != nil {
		return PluginOAuthRecord{}, err
	}
	verifier, err := randomBase64URL(32)
	if err != nil {
		return PluginOAuthRecord{}, err
	}
	challenge := pkceS256Challenge(verifier)

	authU, err := url.Parse(meta.AuthorizationEndpoint)
	if err != nil {
		return PluginOAuthRecord{}, err
	}
	q := authU.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("state", state)
	if cfg.OAuth != nil && len(cfg.OAuth.Scopes) > 0 {
		q.Set("scope", strings.Join(cfg.OAuth.Scopes, " "))
	}
	if meta.Resource != "" {
		q.Set("resource", meta.Resource)
	}
	authU.RawQuery = q.Encode()
	authorizeURL := authU.String()

	type cbResult struct {
		err  error
		code string
	}
	resCh := make(chan cbResult, 1)
	var once sync.Once
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		gotState := r.URL.Query().Get("state")
		if len(gotState) != len(state) || subtle.ConstantTimeCompare([]byte(gotState), []byte(state)) != 1 {
			http.Error(w, "invalid oauth state", http.StatusBadRequest)
			return
		}
		// RFC 9207: verify iss parameter when present or when advertised as supported by the AS.
		gotIss := strings.TrimSpace(r.URL.Query().Get("iss"))
		if gotIss != "" || meta.AuthorizationResponseIssParameterSupport {
			if gotIss != strings.TrimSpace(meta.Issuer) {
				http.Error(w, "invalid oauth issuer", http.StatusBadRequest)
				return
			}
		}
		if errCode := strings.TrimSpace(r.URL.Query().Get("error")); errCode != "" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("Authorization denied. You may close this window.\n"))
			once.Do(func() {
				resCh <- cbResult{err: fmt.Errorf("plugin_oauth: authorization failed (%s)", errCode)}
			})
			return
		}
		code := strings.TrimSpace(r.URL.Query().Get("code"))
		if code == "" {
			http.Error(w, "missing authorization code", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Graft plugin authorization complete. You may close this window.\n"))
		once.Do(func() {
			resCh <- cbResult{code: code}
		})
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
	}()

	if opts.OnAuthorizeURL != nil {
		opts.OnAuthorizeURL(authorizeURL)
	}
	openFn := opts.OpenBrowser
	if openFn == nil {
		openFn = OpenBrowser
	}
	if err := openFn(authorizeURL); err != nil && opts.OnAuthorizeURL == nil {
		return PluginOAuthRecord{}, fmt.Errorf("plugin_oauth: open browser: %w", err)
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = pluginOAuthDefaultTTL
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var code string
	select {
	case res := <-resCh:
		if res.err != nil {
			return PluginOAuthRecord{}, res.err
		}
		code = res.code
	case <-waitCtx.Done():
		return PluginOAuthRecord{}, fmt.Errorf("plugin_oauth: timed out waiting for browser callback: %w", waitCtx.Err())
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", clientID)
	form.Set("code_verifier", verifier)
	if meta.Resource != "" {
		form.Set("resource", meta.Resource)
	}
	tokResp, err := postOAuthTokenForm(ctx, httpCli, meta.TokenEndpoint, form, store.redactor)
	if err != nil {
		return PluginOAuthRecord{}, fmt.Errorf("plugin_oauth: token exchange failed: %w", err)
	}

	rec := PluginOAuthRecord{
		PluginID:           pluginID,
		Issuer:             meta.Issuer,
		TokenEndpoint:      meta.TokenEndpoint,
		RevocationEndpoint: meta.RevocationEndpoint,
		ClientID:           clientID,
		Resource:           meta.Resource,
		AccessToken:        tokResp.AccessToken,
		RefreshToken:       tokResp.RefreshToken,
		TokenType:          tokResp.TokenType,
	}
	if strings.TrimSpace(tokResp.Scope) != "" {
		rec.Scopes = strings.Fields(tokResp.Scope)
	} else if cfg.OAuth != nil {
		rec.Scopes = slices.Clone(cfg.OAuth.Scopes)
	}
	if tokResp.ExpiresIn > 0 {
		rec.ExpiresAt = store.now().UTC().Add(time.Duration(tokResp.ExpiresIn) * time.Second)
	}
	if err := store.Save(pluginID, rec); err != nil {
		return PluginOAuthRecord{}, err
	}
	return rec, nil
}

// LogoutPluginOAuth performs best-effort RFC 7009 token revocation (if supported) and deletes the local encrypted record.
func LogoutPluginOAuth(ctx context.Context, store *PluginOAuthStore, pluginID string, httpClient *http.Client) error {
	if store == nil {
		return errors.New("plugin_oauth: store is required")
	}
	rec, ok, err := store.Load(pluginID)
	if err != nil {
		return err
	}
	if ok && strings.TrimSpace(rec.RevocationEndpoint) != "" {
		if _, vErr := validatePluginOAuthEndpointURL(rec.RevocationEndpoint, isResourceLoopback(rec.Resource)); vErr == nil {
			cli := httpClient
			if cli == nil {
				cli = newPluginOAuthHTTPClient(10 * time.Second)
			}
			for _, pair := range [][2]string{
				{rec.RefreshToken, "refresh_token"},
				{rec.AccessToken, "access_token"},
			} {
				if strings.TrimSpace(pair[0]) == "" {
					continue
				}
				form := url.Values{}
				form.Set("token", pair[0])
				form.Set("token_type_hint", pair[1])
				if rec.ClientID != "" {
					form.Set("client_id", rec.ClientID)
				}
				req, rErr := http.NewRequestWithContext(ctx, http.MethodPost, rec.RevocationEndpoint, strings.NewReader(form.Encode()))
				if rErr == nil {
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					if resp, dErr := cli.Do(req); dErr == nil {
						_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
						_ = resp.Body.Close()
					}
				}
			}
		}
	}
	return store.Delete(pluginID)
}
