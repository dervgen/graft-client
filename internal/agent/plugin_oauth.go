package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/envelope"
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
// using HKDF-SHA256 + AES-256-GCM (solum/core/envelope) and 0600 atomic writes.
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
