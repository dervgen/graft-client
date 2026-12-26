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
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/envelope"
	"github.com/dervgen/solum/core/redact"
)

const (
	// PluginAuthNone disables automatic credential injection.
	PluginAuthNone = "none"
	// PluginAuthSecretEnv injects child process env vars referenced via secret_env.
	PluginAuthSecretEnv = "secret_env"
	// PluginAuthSecretHeader injects HTTP headers referenced via secret_header_env.
	PluginAuthSecretHeader = "secret_header"
	// PluginAuthOAuth2 uses client-local OAuth 2.1 + PKCE S256 for streamable_http plugins.
	PluginAuthOAuth2 = "oauth2"

	pluginOAuthDirName       = "plugin-oauth"
	pluginOAuthMasterKeyFile = ".master.key"
	pluginOAuthDomainPrefix  = "graft-plugin-oauth-v1:"
	pluginOAuthRefreshSkew   = 60 * time.Second
	pluginOAuthDefaultTTL    = 180 * time.Second
	pluginOAuthMaxRespBytes  = 256 * 1024
)

var (
	// ErrPluginOAuthNotLoggedIn is returned when no local OAuth record exists for a plugin.
	ErrPluginOAuthNotLoggedIn = errors.New("plugin_oauth: not logged in")
	// ErrPluginOAuthExpired is returned when the OAuth token expired and refresh failed or is unavailable.
	ErrPluginOAuthExpired = errors.New("plugin_oauth: authentication expired")
)

// PluginOAuthConfig configures client-local OAuth 2.1 parameters for a streamable_http MCP plugin.
// All credentials remain strictly on the local agent host and are never sent to graft-server.
type PluginOAuthConfig struct {
	ClientID   string   `json:"client_id,omitempty"`
	Resource   string   `json:"resource,omitempty"`
	AuthServer string   `json:"auth_server,omitempty"`
	Scopes     []string `json:"scopes,omitempty"`
}

// NormalizePluginAuthMode normalizes empty or mixed-case auth_mode values.
func NormalizePluginAuthMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", PluginAuthNone:
		return PluginAuthNone, nil
	case PluginAuthSecretEnv:
		return PluginAuthSecretEnv, nil
	case PluginAuthSecretHeader:
		return PluginAuthSecretHeader, nil
	case PluginAuthOAuth2:
		return PluginAuthOAuth2, nil
	default:
		return "", fmt.Errorf("plugin_oauth: unsupported auth_mode %q (expected none, secret_env, secret_header, or oauth2)", raw)
	}
}

// PluginOAuthRecord stores encrypted client-local OAuth 2.1 credentials for a single plugin.
type PluginOAuthRecord struct {
	ExpiresAt          time.Time `json:"expires_at,omitempty"`
	UpdatedAt          time.Time `json:"updated_at"`
	TokenType          string    `json:"token_type,omitempty"`
	RevocationEndpoint string    `json:"revocation_endpoint,omitempty"`
	ClientID           string    `json:"client_id,omitempty"`
	Resource           string    `json:"resource,omitempty"`
	AccessToken        string    `json:"access_token,omitempty"`
	RefreshToken       string    `json:"refresh_token,omitempty"`
	PluginID           string    `json:"plugin_id"`
	TokenEndpoint      string    `json:"token_endpoint,omitempty"`
	LastError          string    `json:"last_error,omitempty"`
	Issuer             string    `json:"issuer,omitempty"`
	Scopes             []string  `json:"scopes,omitempty"`
	AuthExpired        bool      `json:"auth_expired,omitempty"`
}

// PluginOAuthStatus exposes non-secret OAuth status metadata for CLI, UI, and diagnostics.
type PluginOAuthStatus struct {
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
	UpdatedAt  time.Time `json:"updated_at,omitempty"`
	PluginID   string    `json:"plugin_id"`
	Status     string    `json:"status"`
	Issuer     string    `json:"issuer,omitempty"`
	LastError  string    `json:"last_error,omitempty"`
	Scopes     []string  `json:"scopes,omitempty"`
	HasRefresh bool      `json:"has_refresh"`
}

// PluginOAuthMetadata holds discovered RFC 9728 / RFC 8414 OAuth 2.1 server endpoints.
type PluginOAuthMetadata struct {
	Issuer                                   string   `json:"issuer"`
	AuthorizationEndpoint                    string   `json:"authorization_endpoint"`
	TokenEndpoint                            string   `json:"token_endpoint"`
	RegistrationEndpoint                     string   `json:"registration_endpoint,omitempty"`
	RevocationEndpoint                       string   `json:"revocation_endpoint,omitempty"`
	Resource                                 string   `json:"resource,omitempty"`
	CodeChallengeMethodsSupported            []string `json:"code_challenge_methods_supported,omitempty"`
	AuthorizationResponseIssParameterSupport bool     `json:"authorization_response_iss_parameter_supported,omitempty"`
}

// PluginOAuthLoginOptions customizes interactive loopback OAuth login (primarily for CLI and tests).
type PluginOAuthLoginOptions struct {
	OpenBrowser    func(string) error
	OnAuthorizeURL func(string)
	HTTPClient     *http.Client
	Timeout        time.Duration
}

type oauthRefreshCall struct {
	err   error
	token string
	wg    sync.WaitGroup
}

// PluginOAuthStore persists per-plugin OAuth tokens encrypted at rest under <DataDir>/plugin-oauth/
// using HKDF-SHA256 + AES-256-GCM (graft-common/envelope) and 0600 atomic writes.
type PluginOAuthStore struct {
	redactor   *redact.Redactor
	now        func() time.Time
	httpClient *http.Client
	inflight   map[string]*oauthRefreshCall
	dir        string
	keyPath    string
	masterKey  []byte
	mu         sync.Mutex
}

// NewPluginOAuthStore creates a local encrypted OAuth token store under <dataDir>/plugin-oauth.
func NewPluginOAuthStore(dataDir string, redactor *redact.Redactor) (*PluginOAuthStore, error) {
	base := strings.TrimSpace(dataDir)
	if base == "" {
		base = DefaultDataDir()
	}
	dir := filepath.Join(base, pluginOAuthDirName)
	return &PluginOAuthStore{
		dir:      dir,
		keyPath:  filepath.Join(dir, pluginOAuthMasterKeyFile),
		redactor: redactor,
		now:      func() time.Time { return time.Now().UTC() },
		inflight: make(map[string]*oauthRefreshCall),
	}, nil
}

// SetHTTPClient overrides the outbound HTTP client used for token refresh (primarily for tests).
func (s *PluginOAuthStore) SetHTTPClient(cli *http.Client) {
	s.mu.Lock()
	s.httpClient = cli
	s.mu.Unlock()
}

// SetNowFunc overrides the wall clock (primarily for tests).
func (s *PluginOAuthStore) SetNowFunc(fn func() time.Time) {
	s.mu.Lock()
	if fn != nil {
		s.now = fn
	}
	s.mu.Unlock()
}

func (s *PluginOAuthStore) recordPath(pluginID string) (string, error) {
	if err := ValidatePluginID(pluginID); err != nil {
		return "", err
	}
	return filepath.Join(s.dir, pluginID+".enc"), nil
}

func (s *PluginOAuthStore) ensureMasterKeyLocked() ([]byte, error) {
	if len(s.masterKey) == 32 {
		return s.masterKey, nil
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, fmt.Errorf("plugin_oauth: mkdir %s: %w", s.dir, err)
	}
	key, _, err := envelope.EnsureAutoMasterKey(s.keyPath, true)
	if err != nil {
		return nil, fmt.Errorf("plugin_oauth: master key: %w", err)
	}
	s.masterKey = key
	return key, nil
}

func (s *PluginOAuthStore) loadMasterKeyIfExistsLocked() ([]byte, bool, error) {
	if len(s.masterKey) == 32 {
		return s.masterKey, true, nil
	}
	key, _, err := envelope.ResolveMasterKey("", s.keyPath, true)
	if err != nil {
		return nil, false, fmt.Errorf("plugin_oauth: load master key: %w", err)
	}
	if len(key) != 32 {
		return nil, false, nil
	}
	s.masterKey = key
	return key, true, nil
}

func (s *PluginOAuthStore) registerSecrets(rec PluginOAuthRecord) {
	if s.redactor == nil {
		return
	}
	if len(rec.AccessToken) >= 8 {
		s.redactor.RegisterSecret(rec.AccessToken)
	}
	if len(rec.RefreshToken) >= 8 {
		s.redactor.RegisterSecret(rec.RefreshToken)
	}
}

// Load reads and decrypts the OAuth record for pluginID if present.
func (s *PluginOAuthStore) Load(pluginID string) (PluginOAuthRecord, bool, error) {
	path, err := s.recordPath(pluginID)
	if err != nil {
		return PluginOAuthRecord{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked(pluginID, path)
}

func (s *PluginOAuthStore) loadLocked(pluginID, path string) (PluginOAuthRecord, bool, error) {
	raw, err := atomicfile.ReadFileNoFollow(path, pluginOAuthMaxRespBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PluginOAuthRecord{}, false, nil
		}
		return PluginOAuthRecord{}, false, fmt.Errorf("plugin_oauth: read %s: %w", pluginID, err)
	}
	key, ok, err := s.loadMasterKeyIfExistsLocked()
	if err != nil {
		return PluginOAuthRecord{}, false, err
	}
	if !ok {
		return PluginOAuthRecord{}, false, fmt.Errorf("plugin_oauth: master key missing for %s", pluginID)
	}
	plain, err := envelope.OpenEnvelope(key, pluginOAuthDomainPrefix+pluginID, raw)
	if err != nil {
		return PluginOAuthRecord{}, false, fmt.Errorf("plugin_oauth: decrypt %s: %w", pluginID, err)
	}
	defer clear(plain)
	var rec PluginOAuthRecord
	if err := json.Unmarshal(plain, &rec); err != nil {
		return PluginOAuthRecord{}, false, fmt.Errorf("plugin_oauth: decode %s: %w", pluginID, err)
	}
	rec.PluginID = pluginID
	s.registerSecrets(rec)
	return rec, true, nil
}

// Save encrypts and atomically writes rec for pluginID with 0600 permissions.
func (s *PluginOAuthStore) Save(pluginID string, rec PluginOAuthRecord) error {
	path, err := s.recordPath(pluginID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked(pluginID, path, rec)
}

func (s *PluginOAuthStore) saveLocked(pluginID, path string, rec PluginOAuthRecord) error {
	key, err := s.ensureMasterKeyLocked()
	if err != nil {
		return err
	}
	rec.PluginID = pluginID
	rec.UpdatedAt = s.now().UTC()
	plain, err := json.Marshal(rec) //nolint:gosec // plaintext is immediately encrypted with SealEnvelope and zeroed via defer clear(plain)
	if err != nil {
		return fmt.Errorf("plugin_oauth: marshal %s: %w", pluginID, err)
	}
	defer clear(plain)
	sealed, err := envelope.SealEnvelope(key, pluginOAuthDomainPrefix+pluginID, plain)
	if err != nil {
		return fmt.Errorf("plugin_oauth: seal %s: %w", pluginID, err)
	}
	if err := atomicfile.WriteFile0600(path, sealed); err != nil {
		return fmt.Errorf("plugin_oauth: write %s: %w", pluginID, err)
	}
	s.registerSecrets(rec)
	return nil
}

// Delete removes the encrypted OAuth token file for pluginID if it exists.
func (s *PluginOAuthStore) Delete(pluginID string) error {
	path, err := s.recordPath(pluginID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("plugin_oauth: remove %s: %w", pluginID, err)
	}
	return nil
}

// MarkAuthExpired marks pluginID as auth_expired while retaining client registration metadata.
func (s *PluginOAuthStore) MarkAuthExpired(pluginID, reason string) error {
	path, err := s.recordPath(pluginID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok, err := s.loadLocked(pluginID, path)
	if err != nil || !ok {
		return err
	}
	rec.AuthExpired = true
	rec.AccessToken = ""
	if s.redactor != nil {
		reason = s.redactor.RedactString(reason)
	}
	rec.LastError = strings.TrimSpace(reason)
	return s.saveLocked(pluginID, path, rec)
}

// Status returns non-secret OAuth status metadata for pluginID.
func (s *PluginOAuthStore) Status(pluginID string) (PluginOAuthStatus, error) {
	rec, ok, err := s.Load(pluginID)
	if err != nil {
		return PluginOAuthStatus{}, err
	}
	if !ok {
		return PluginOAuthStatus{
			PluginID: pluginID,
			Status:   "not_logged_in",
		}, nil
	}
	now := s.now().UTC()
	st := "valid"
	switch {
	case rec.AuthExpired || strings.TrimSpace(rec.AccessToken) == "":
		st = "auth_expired"
	case !rec.ExpiresAt.IsZero() && !now.Before(rec.ExpiresAt):
		if strings.TrimSpace(rec.RefreshToken) != "" {
			st = "expiring"
		} else {
			st = "auth_expired"
		}
	case !rec.ExpiresAt.IsZero() && !now.Before(rec.ExpiresAt.Add(-pluginOAuthRefreshSkew)):
		st = "expiring"
	}
	return PluginOAuthStatus{
		PluginID:   pluginID,
		Status:     st,
		Issuer:     rec.Issuer,
		Scopes:     slices.Clone(rec.Scopes),
		HasRefresh: strings.TrimSpace(rec.RefreshToken) != "",
		ExpiresAt:  rec.ExpiresAt,
		UpdatedAt:  rec.UpdatedAt,
		LastError:  rec.LastError,
	}, nil
}

// AccessToken returns a valid Bearer access token for pluginID, performing a singleflight
// refresh when forceRefresh is true or the token is within pluginOAuthRefreshSkew of expiry.
func (s *PluginOAuthStore) AccessToken(ctx context.Context, pluginID string, forceRefresh bool) (string, error) {
	return s.AccessTokenWithFailed(ctx, pluginID, "", forceRefresh)
}

// AccessTokenWithFailed behaves like AccessToken but deduplicates staggered concurrent 401
// retries: if failedToken is non-empty and the persisted token has already rotated to a newer
// value, the newer token is returned immediately without triggering a redundant refresh.
func (s *PluginOAuthStore) AccessTokenWithFailed(ctx context.Context, pluginID, failedToken string, forceRefresh bool) (string, error) {
	rec, ok, err := s.Load(pluginID)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("%w: plugin %q (run 'graft-agent plugin login %s')", ErrPluginOAuthNotLoggedIn, pluginID, pluginID)
	}
	if rec.AuthExpired {
		return "", fmt.Errorf("%w: plugin %q (run 'graft-agent plugin login %s')", ErrPluginOAuthExpired, pluginID, pluginID)
	}
	now := s.now().UTC()
	if forceRefresh && failedToken != "" && strings.TrimSpace(rec.AccessToken) != "" && rec.AccessToken != failedToken {
		if rec.ExpiresAt.IsZero() || now.Before(rec.ExpiresAt.Add(-pluginOAuthRefreshSkew)) {
			return rec.AccessToken, nil
		}
	}
	needsRefresh := forceRefresh || strings.TrimSpace(rec.AccessToken) == "" ||
		(!rec.ExpiresAt.IsZero() && !now.Before(rec.ExpiresAt.Add(-pluginOAuthRefreshSkew)))
	if !needsRefresh {
		return rec.AccessToken, nil
	}

	// Singleflight per pluginID so concurrent 401s trigger only one refresh token exchange.
	s.mu.Lock()
	if call, busy := s.inflight[pluginID]; busy {
		s.mu.Unlock()
		call.wg.Wait()
		return call.token, call.err
	}
	call := &oauthRefreshCall{}
	call.wg.Add(1)
	s.inflight[pluginID] = call
	httpCli := s.httpClient
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.inflight, pluginID)
		s.mu.Unlock()
		call.wg.Done()
	}()

	call.token, call.err = s.refreshLockedSingleflight(ctx, pluginID, failedToken, httpCli)
	return call.token, call.err
}

func (s *PluginOAuthStore) refreshLockedSingleflight(ctx context.Context, pluginID, failedToken string, httpCli *http.Client) (string, error) {
	rec, ok, err := s.Load(pluginID)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("%w: plugin %q", ErrPluginOAuthNotLoggedIn, pluginID)
	}
	if rec.AuthExpired {
		return "", fmt.Errorf("%w: plugin %q (run 'graft-agent plugin login %s')", ErrPluginOAuthExpired, pluginID, pluginID)
	}
	if failedToken != "" && strings.TrimSpace(rec.AccessToken) != "" && rec.AccessToken != failedToken {
		now := s.now().UTC()
		if rec.ExpiresAt.IsZero() || now.Before(rec.ExpiresAt.Add(-pluginOAuthRefreshSkew)) {
			return rec.AccessToken, nil
		}
	}
	if strings.TrimSpace(rec.RefreshToken) == "" || strings.TrimSpace(rec.TokenEndpoint) == "" {
		_ = s.MarkAuthExpired(pluginID, "no refresh_token available")
		return "", fmt.Errorf("%w: plugin %q has no refresh_token (run 'graft-agent plugin login %s')", ErrPluginOAuthExpired, pluginID, pluginID)
	}
	allowLoopback := isResourceLoopback(rec.Resource)
	if _, err := validatePluginOAuthEndpointURL(rec.TokenEndpoint, allowLoopback); err != nil {
		return "", fmt.Errorf("plugin_oauth: invalid token_endpoint: %w", err)
	}
	if httpCli == nil {
		httpCli = newPluginOAuthHTTPClient(20 * time.Second)
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", rec.RefreshToken)
	if rec.ClientID != "" {
		form.Set("client_id", rec.ClientID)
	}
	if rec.Resource != "" {
		form.Set("resource", rec.Resource)
	}
	tokResp, err := postOAuthTokenForm(ctx, httpCli, rec.TokenEndpoint, form, s.redactor)
	if err != nil {
		if isTerminalOAuthError(err) {
			_ = s.MarkAuthExpired(pluginID, err.Error())
			return "", fmt.Errorf("%w: plugin %q refresh failed: %w", ErrPluginOAuthExpired, pluginID, err)
		}
		return "", fmt.Errorf("plugin_oauth: plugin %q transient refresh error: %w", pluginID, err)
	}
	rec.AccessToken = tokResp.AccessToken
	if strings.TrimSpace(tokResp.RefreshToken) != "" {
		rec.RefreshToken = tokResp.RefreshToken
	}
	if strings.TrimSpace(tokResp.TokenType) != "" {
		rec.TokenType = tokResp.TokenType
	}
	if tokResp.ExpiresIn > 0 {
		rec.ExpiresAt = s.now().UTC().Add(time.Duration(tokResp.ExpiresIn) * time.Second)
	} else {
		rec.ExpiresAt = time.Time{}
	}
	if strings.TrimSpace(tokResp.Scope) != "" {
		rec.Scopes = strings.Fields(tokResp.Scope)
	}
	rec.AuthExpired = false
	rec.LastError = ""
	if err := s.Save(pluginID, rec); err != nil {
		return "", err
	}
	return rec.AccessToken, nil
}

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
	_ = json.Unmarshal(body, &parsed)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || parsed.Error != "" {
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
