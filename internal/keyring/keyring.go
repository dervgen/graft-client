// Package keyring manages encrypted host-side GitHub PAT credentials.
// Raw tokens are persisted with AES-256-GCM, never returned via summary APIs,
// never written to .git/config, and never exposed inside bwrap sandboxes.
package keyring

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-client/internal/atomicfile"
)

const (
	// KindPAT identifies a GitHub Personal Access Token (fine-grained or classic).
	KindPAT = "pat"

	// StatusUnverified indicates the credential has not been tested against GitHub yet.
	StatusUnverified = "unverified"
	// StatusVerified indicates the last GitHub API connectivity check succeeded.
	StatusVerified = "verified"
	// StatusError indicates the last GitHub API connectivity check failed.
	StatusError = "error"

	// KeySourceEnv indicates encryption uses GRAFT_KEY_ENCRYPTION_KEY.
	KeySourceEnv = "env"
	// KeySourceLocalFile indicates encryption uses an auto-generated local master.key file.
	KeySourceLocalFile = "local_file"
	// KeySourceUnconfigured indicates non-loopback mode lacks GRAFT_KEY_ENCRYPTION_KEY.
	KeySourceUnconfigured = "unconfigured"

	envelopeVersion    = 1
	hkdfInfo           = "graft-github-keys-v1"
	maxStoredKeys      = 64
	maxTokenBytes      = 512
	defaultHTTPTimeout = 10 * time.Second
)

var (
	// ErrMasterKeyRequired is returned when non-loopback mode attempts writes without GRAFT_KEY_ENCRYPTION_KEY.
	ErrMasterKeyRequired = errors.New("keyring: GRAFT_KEY_ENCRYPTION_KEY is required in non-loopback mode")
	// ErrInvalidMasterKey is returned when the configured encryption key cannot decode to 32 bytes.
	ErrInvalidMasterKey = errors.New("keyring: master key must decode to 32 bytes (64 hex chars or base64)")
	// ErrNotFound is returned when a credential ID does not exist.
	ErrNotFound = errors.New("keyring: key not found")
	// ErrInvalidInput is returned when caller input violates field constraints.
	ErrInvalidInput = errors.New("keyring: invalid input")
	// ErrHostNotAllowed is returned when a Git host is outside the configured allowlist.
	ErrHostNotAllowed = errors.New("keyring: git host not allowed")
	// ErrRepoNotAllowed is returned when a repository violates the credential allowlist.
	ErrRepoNotAllowed = errors.New("keyring: repository not permitted by key allowlist")

	keyIDPattern = regexp.MustCompile(`^gk_[a-f0-9]{16}$`)
	segPattern   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// Config configures the encrypted GitHub PAT vault.
type Config struct {
	StatePath           string
	MasterKey           string
	PrevMasterKey       string
	DeferRotationCommit bool
	MasterKeyFilePath   string
	AllowAutoKeyFile    bool
	AllowedHosts        []string
	HTTPClient          *http.Client
	APIBaseURLFunc      func(host string) string
	Now                 func() time.Time
	OnSecret            func(secret string)
}

// KeySummary describes a stored credential without ever exposing its secret token.
type KeySummary struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Kind           string    `json:"kind"`
	Host           string    `json:"host"`
	MaskedHint     string    `json:"masked_hint"`
	RepoAllowlist  []string  `json:"repo_allowlist,omitempty"`
	IsDefault      bool      `json:"is_default"`
	Status         string    `json:"status"`
	GitHubLogin    string    `json:"github_login,omitempty"`
	Scopes         []string  `json:"scopes,omitempty"`
	LastError      string    `json:"last_error,omitempty"`
	LastVerifiedAt time.Time `json:"last_verified_at,omitzero"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// AddInput carries parameters to register a new GitHub PAT.
type AddInput struct {
	Name          string   `json:"name"`
	Kind          string   `json:"kind"`
	Host          string   `json:"host,omitempty"`
	Token         string   `json:"token"`
	RepoAllowlist []string `json:"repo_allowlist,omitempty"`
	IsDefault     bool     `json:"is_default"`
}

// UpdateInput carries mutable metadata fields for an existing credential.
type UpdateInput struct {
	Name          *string   `json:"name,omitempty"`
	RepoAllowlist *[]string `json:"repo_allowlist,omitempty"`
	IsDefault     *bool     `json:"is_default,omitempty"`
}

// VerifyResult contains the updated credential summary and optional repository probe info.
type VerifyResult struct {
	Key            KeySummary      `json:"key"`
	RepoAccess     *RepoAccessInfo `json:"repo_access,omitempty"`
	CheckedAt      time.Time       `json:"checked_at"`
	PermissionNote string          `json:"permission_note,omitempty"`
}

// RepoAccessInfo reports repository-level permissions when a test_repo_url is verified.
type RepoAccessInfo struct {
	FullName string `json:"full_name"`
	Private  bool   `json:"private"`
	Pull     bool   `json:"pull"`
	Push     bool   `json:"push"`
	Admin    bool   `json:"admin"`
}

// GitHubRepoSummary describes one repository accessible via a host-managed PAT.
type GitHubRepoSummary struct {
	Host            string `json:"host,omitempty"`
	FullName        string `json:"full_name"`
	Owner           string `json:"owner"`
	Name            string `json:"name"`
	DefaultBranch   string `json:"default_branch,omitempty"`
	Description     string `json:"description,omitempty"`
	Private         bool   `json:"private"`
	Archived        bool   `json:"archived,omitempty"`
	AlreadyMirrored bool   `json:"already_mirrored,omitempty"`
	BaselineID      string `json:"baseline_id,omitempty"`
}

// ListReposInput configures querying repositories accessible through the keyring.
type ListReposInput struct {
	KeyID           string
	Org             string
	Query           string
	IncludeArchived bool
	Limit           int
}

// ResolvedCredential provides the decrypted PAT strictly for trusted host-side Git/API calls.
type ResolvedCredential struct {
	KeyID string
	Host  string
	Token string
	Owner string
	Repo  string
}

type storedRecord struct {
	Summary KeySummary `json:"summary"`
	Token   string     `json:"token"`
}

type vaultPayload struct {
	Version int            `json:"version"`
	Keys    []storedRecord `json:"keys"`
}

// Store manages encrypted persistence and GitHub API verification for PAT credentials.
type Store struct {
	mu                sync.Mutex
	statePath         string
	masterKeyFilePath string
	allowAutoKeyFile  bool
	allowedHosts      []string
	httpClient        *http.Client
	apiBaseURLFunc    func(host string) string
	now               func() time.Time
	onSecret          func(secret string)

	masterKey           []byte
	prevMasterKey       []byte
	deferRotationCommit bool
	rotationPending     bool
	prevKeyID           string
	keySource           string
	records             map[string]storedRecord
}

// NewStore opens or initializes a keyring Store.
func NewStore(cfg Config) (*Store, error) {
	if strings.TrimSpace(cfg.StatePath) == "" {
		return nil, fmt.Errorf("%w: StatePath is required", ErrInvalidInput)
	}
	hosts := normalizeAllowedHosts(cfg.AllowedHosts)
	if len(hosts) == 0 {
		hosts = []string{"github.com"}
	}
	keyFile := strings.TrimSpace(cfg.MasterKeyFilePath)
	if keyFile == "" {
		keyFile = filepath.Join(filepath.Dir(cfg.StatePath), "master.key")
	}
	client := cfg.HTTPClient
	if client == nil {
		if cfg.APIBaseURLFunc == nil {
			client = NewSafeHTTPClient(defaultHTTPTimeout)
		} else {
			client = &http.Client{
				Timeout: defaultHTTPTimeout,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
		}
	}
	apiFunc := cfg.APIBaseURLFunc
	if apiFunc == nil {
		apiFunc = defaultAPIBaseURL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	s := &Store{
		statePath:           cfg.StatePath,
		masterKeyFilePath:   keyFile,
		allowAutoKeyFile:    cfg.AllowAutoKeyFile,
		allowedHosts:        hosts,
		httpClient:          client,
		apiBaseURLFunc:      apiFunc,
		now:                 nowFn,
		onSecret:            cfg.OnSecret,
		deferRotationCommit: cfg.DeferRotationCommit,
		records:             make(map[string]storedRecord),
	}

	masterKey, keySource, err := ResolveMasterKey(cfg.MasterKey, keyFile, cfg.AllowAutoKeyFile)
	if err != nil {
		return nil, err
	}
	s.masterKey = masterKey
	s.keySource = keySource
	if prevRaw := strings.TrimSpace(cfg.PrevMasterKey); prevRaw != "" {
		prevKey, pErr := DecodeMasterKey(prevRaw)
		if pErr != nil {
			clear(s.masterKey)
			return nil, fmt.Errorf("keyring: invalid prev master key: %w", pErr)
		}
		s.prevMasterKey = prevKey
	}

	if err := s.loadIfExists(); err != nil {
		clear(s.masterKey)
		clear(s.prevMasterKey)
		return nil, err
	}
	clear(s.prevMasterKey)
	s.prevMasterKey = nil
	if s.onSecret != nil {
		for _, rec := range s.records {
			if rec.Token != "" {
				s.onSecret(rec.Token)
			}
		}
	}
	return s, nil
}

// Close zeros in-memory master key material held by the keyring store.
func (s *Store) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	clear(s.masterKey)
	s.masterKey = nil
	clear(s.prevMasterKey)
	s.prevMasterKey = nil
	s.mu.Unlock()
}

// KeySource reports where the encryption key comes from ("env", "local_file", or "unconfigured").
func (s *Store) KeySource() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keySource
}

// AllowedHosts returns a copy of the permitted Git hosts.
func (s *Store) AllowedHosts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.allowedHosts)
}

// List returns masked summaries of all stored GitHub credentials plus the encryption key source.
func (s *Store) List() ([]KeySummary, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]KeySummary, 0, len(s.records))
	for _, rec := range s.records {
		out = append(out, cloneSummary(rec.Summary))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDefault != out[j].IsDefault {
			return out[i].IsDefault
		}
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, s.keySource
}

// Get returns the masked summary for a single key ID.
func (s *Store) Get(id string) (KeySummary, error) {
	if !keyIDPattern.MatchString(id) {
		return KeySummary{}, fmt.Errorf("%w: invalid key id %q", ErrInvalidInput, id)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[id]
	if !ok {
		return KeySummary{}, fmt.Errorf("%w: %q", ErrNotFound, id)
	}
	return cloneSummary(rec.Summary), nil
}

// Add encrypts and persists a new GitHub PAT credential.
func (s *Store) Add(in AddInput) (KeySummary, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 64 || strings.ContainsAny(name, "\r\n\x00") {
		return KeySummary{}, fmt.Errorf("%w: name must be 1-64 printable characters", ErrInvalidInput)
	}
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind == "" {
		kind = KindPAT
	}
	if kind != KindPAT {
		return KeySummary{}, fmt.Errorf("%w: unsupported credential kind %q (only \"pat\" is enabled)", ErrInvalidInput, kind)
	}
	host := strings.ToLower(strings.TrimSpace(in.Host))
	if host == "" {
		host = "github.com"
	}
	tok := strings.TrimSpace(in.Token)
	if tok == "" || len(tok) > maxTokenBytes || strings.ContainsAny(tok, "\r\n\x00") {
		return KeySummary{}, fmt.Errorf("%w: token must be 1-%d characters without whitespace control chars", ErrInvalidInput, maxTokenBytes)
	}
	allowlist, err := normalizeRepoAllowlist(in.RepoAllowlist)
	if err != nil {
		return KeySummary{}, err
	}

	s.mu.Lock()
	if !s.isHostAllowedLocked(host) {
		s.mu.Unlock()
		return KeySummary{}, fmt.Errorf("%w: %q", ErrHostNotAllowed, host)
	}
	if len(s.records) >= maxStoredKeys {
		s.mu.Unlock()
		return KeySummary{}, fmt.Errorf("%w: maximum stored key limit (%d) reached", ErrInvalidInput, maxStoredKeys)
	}
	if err := s.ensureMasterKeyLocked(); err != nil {
		s.mu.Unlock()
		return KeySummary{}, err
	}

	id, err := newKeyID()
	if err != nil {
		s.mu.Unlock()
		return KeySummary{}, err
	}
	now := s.now().UTC()
	isDefault := in.IsDefault || len(s.records) == 0

	prevRecords := cloneRecordsMap(s.records)
	if isDefault {
		for k, rec := range s.records {
			rec.Summary.IsDefault = false
			s.records[k] = rec
		}
	}

	rec := storedRecord{
		Summary: KeySummary{
			ID:            id,
			Name:          name,
			Kind:          KindPAT,
			Host:          host,
			MaskedHint:    maskToken(tok),
			RepoAllowlist: allowlist,
			IsDefault:     isDefault,
			Status:        StatusUnverified,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		Token: tok,
	}
	s.records[id] = rec
	if err := s.saveLocked(); err != nil {
		s.records = prevRecords
		s.mu.Unlock()
		return KeySummary{}, err
	}
	onSecret := s.onSecret
	summary := cloneSummary(rec.Summary)
	s.mu.Unlock()
	if onSecret != nil {
		onSecret(tok)
	}
	return summary, nil
}

// Update modifies mutable metadata (name, repo_allowlist, is_default) for an existing key.
func (s *Store) Update(id string, in UpdateInput) (KeySummary, error) {
	if !keyIDPattern.MatchString(id) {
		return KeySummary{}, fmt.Errorf("%w: invalid key id %q", ErrInvalidInput, id)
	}
	var normalizedAllowlist []string
	if in.RepoAllowlist != nil {
		var err error
		normalizedAllowlist, err = normalizeRepoAllowlist(*in.RepoAllowlist)
		if err != nil {
			return KeySummary{}, err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.ensureMasterKeyLocked(); err != nil {
		return KeySummary{}, err
	}
	rec, ok := s.records[id]
	if !ok {
		return KeySummary{}, fmt.Errorf("%w: %q", ErrNotFound, id)
	}

	prevRecords := cloneRecordsMap(s.records)
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" || len(name) > 64 || strings.ContainsAny(name, "\r\n\x00") {
			return KeySummary{}, fmt.Errorf("%w: name must be 1-64 printable characters", ErrInvalidInput)
		}
		rec.Summary.Name = name
	}
	if in.RepoAllowlist != nil {
		rec.Summary.RepoAllowlist = normalizedAllowlist
	}
	if in.IsDefault != nil {
		if *in.IsDefault {
			for k, other := range s.records {
				other.Summary.IsDefault = false
				s.records[k] = other
			}
		}
		rec.Summary.IsDefault = *in.IsDefault
	}
	rec.Summary.UpdatedAt = s.now().UTC()
	s.records[id] = rec

	if err := s.saveLocked(); err != nil {
		s.records = prevRecords
		return KeySummary{}, err
	}
	return cloneSummary(rec.Summary), nil
}

// Delete removes a stored credential by ID.
func (s *Store) Delete(id string) error {
	if !keyIDPattern.MatchString(id) {
		return fmt.Errorf("%w: invalid key id %q", ErrInvalidInput, id)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.ensureMasterKeyLocked(); err != nil {
		return err
	}
	if _, ok := s.records[id]; !ok {
		return fmt.Errorf("%w: %q", ErrNotFound, id)
	}
	prevRecords := cloneRecordsMap(s.records)
	delete(s.records, id)
	if err := s.saveLocked(); err != nil {
		s.records = prevRecords
		return err
	}
	return nil
}

// Verify checks PAT connectivity against the GitHub REST API (/user and optional testRepoURL).
func (s *Store) Verify(ctx context.Context, id, testRepoURL string) (VerifyResult, error) {
	if !keyIDPattern.MatchString(id) {
		return VerifyResult{}, fmt.Errorf("%w: invalid key id %q", ErrInvalidInput, id)
	}

	s.mu.Lock()
	rec, ok := s.records[id]
	if !ok {
		s.mu.Unlock()
		return VerifyResult{}, fmt.Errorf("%w: %q", ErrNotFound, id)
	}
	if err := s.ensureMasterKeyLocked(); err != nil {
		s.mu.Unlock()
		return VerifyResult{}, err
	}
	host := rec.Summary.Host
	if !s.isHostAllowedLocked(host) {
		s.mu.Unlock()
		return VerifyResult{}, fmt.Errorf("%w: %q", ErrHostNotAllowed, host)
	}
	token := rec.Token
	allowlist := slices.Clone(rec.Summary.RepoAllowlist)
	apiBase := strings.TrimRight(s.apiBaseURLFunc(host), "/")
	s.mu.Unlock()

	var probeHost, probeOwner, probeRepo string
	if strings.TrimSpace(testRepoURL) != "" {
		var err error
		probeHost, probeOwner, probeRepo, err = ParseRepoURL(testRepoURL)
		if err != nil {
			return VerifyResult{}, err
		}
		if probeHost != host {
			return VerifyResult{}, fmt.Errorf("%w: repo host %q does not match key host %q", ErrHostNotAllowed, probeHost, host)
		}
		if !isRepoAllowed(allowlist, probeOwner, probeRepo) {
			return VerifyResult{}, fmt.Errorf("%w: %s/%s", ErrRepoNotAllowed, probeOwner, probeRepo)
		}
	}

	userResp, scopes, userErr := s.fetchGitHubUser(ctx, apiBase, token)
	checkedAt := s.now().UTC()

	var repoAccess *RepoAccessInfo
	var repoErr error
	if userErr == nil && probeOwner != "" {
		repoAccess, repoErr = s.fetchGitHubRepo(ctx, apiBase, token, probeOwner, probeRepo)
	}
	err := userErr
	if err == nil && repoErr != nil {
		err = repoErr
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	cur, exists := s.records[id]
	if !exists {
		return VerifyResult{}, fmt.Errorf("%w: %q", ErrNotFound, id)
	}
	cur.Summary.LastVerifiedAt = checkedAt
	cur.Summary.UpdatedAt = checkedAt
	if userErr != nil {
		cur.Summary.Status = StatusError
		cur.Summary.LastError = sanitizeVerifyError(userErr.Error(), token)
	} else {
		cur.Summary.Status = StatusVerified
		cur.Summary.GitHubLogin = userResp.Login
		cur.Summary.Scopes = scopes
		if repoErr != nil {
			cur.Summary.LastError = sanitizeVerifyError(repoErr.Error(), token)
		} else {
			cur.Summary.LastError = ""
		}
	}
	prevRecords := cloneRecordsMap(s.records)
	s.records[id] = cur
	if saveErr := s.saveLocked(); saveErr != nil {
		s.records = prevRecords
		return VerifyResult{}, saveErr
	}

	res := VerifyResult{
		Key:        cloneSummary(cur.Summary),
		RepoAccess: repoAccess,
		CheckedAt:  checkedAt,
	}
	if err == nil && len(scopes) == 0 {
		res.PermissionNote = "Fine-grained PAT detected (no X-OAuth-Scopes header); ensure Contents: Read and write & Pull requests: Read and write are enabled."
	}
	if err != nil {
		return res, fmt.Errorf("verify key: %s", cur.Summary.LastError)
	}
	return res, nil
}

// ResolveTokenForRepo resolves the decrypted PAT for a trusted host-side Git/API operation.
// If keyID is empty, the default key (or sole matching key) for repoURL's host is selected.
func (s *Store) ResolveTokenForRepo(keyID, repoURL string) (ResolvedCredential, error) {
	host, owner, repo, err := ParseRepoURL(repoURL)
	if err != nil {
		return ResolvedCredential{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.isHostAllowedLocked(host) {
		return ResolvedCredential{}, fmt.Errorf("%w: %q", ErrHostNotAllowed, host)
	}

	if strings.TrimSpace(keyID) != "" {
		if !keyIDPattern.MatchString(keyID) {
			return ResolvedCredential{}, fmt.Errorf("%w: invalid key id %q", ErrInvalidInput, keyID)
		}
		rec, ok := s.records[keyID]
		if !ok {
			return ResolvedCredential{}, fmt.Errorf("%w: %q", ErrNotFound, keyID)
		}
		if rec.Summary.Host != host {
			return ResolvedCredential{}, fmt.Errorf("%w: key host %q != repo host %q", ErrHostNotAllowed, rec.Summary.Host, host)
		}
		if !isRepoAllowed(rec.Summary.RepoAllowlist, owner, repo) {
			return ResolvedCredential{}, fmt.Errorf("%w: %s/%s", ErrRepoNotAllowed, owner, repo)
		}
		return ResolvedCredential{
			KeyID: rec.Summary.ID,
			Host:  rec.Summary.Host,
			Token: rec.Token,
			Owner: owner,
			Repo:  repo,
		}, nil
	}

	var candidates []storedRecord
	var allowlistDenied bool
	for _, rec := range s.records {
		if rec.Summary.Host != host {
			continue
		}
		if !isRepoAllowed(rec.Summary.RepoAllowlist, owner, repo) {
			allowlistDenied = true
			continue
		}
		if rec.Summary.IsDefault {
			return ResolvedCredential{
				KeyID: rec.Summary.ID,
				Host:  rec.Summary.Host,
				Token: rec.Token,
				Owner: owner,
				Repo:  repo,
			}, nil
		}
		candidates = append(candidates, rec)
	}
	if len(candidates) == 1 {
		rec := candidates[0]
		return ResolvedCredential{
			KeyID: rec.Summary.ID,
			Host:  rec.Summary.Host,
			Token: rec.Token,
			Owner: owner,
			Repo:  repo,
		}, nil
	}
	if len(candidates) == 0 {
		if allowlistDenied {
			return ResolvedCredential{}, fmt.Errorf("%w: no configured key on %s allows %s/%s", ErrRepoNotAllowed, host, owner, repo)
		}
		return ResolvedCredential{}, fmt.Errorf("%w: no matching GitHub PAT configured for %s/%s", ErrNotFound, owner, repo)
	}
	return ResolvedCredential{}, fmt.Errorf("%w: multiple keys match %s/%s; specify key_id explicitly", ErrInvalidInput, owner, repo)
}

// NewSafeHTTPClient builds an HTTP client with DNS-rebinding-resistant SSRF dial filtering,
// Proxy disabled (so env proxies cannot bypass IP filtering), and automatic redirects disabled.
func NewSafeHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			return nil, splitErr
		}
		ips, lookupErr := net.DefaultResolver.LookupIPAddr(ctx, host)
		if lookupErr != nil {
			return nil, lookupErr
		}
		for _, ipAddr := range ips {
			if isDisallowedDialIP(ipAddr.IP) {
				return nil, fmt.Errorf("refusing connection to restricted IP %s", ipAddr.IP.String())
			}
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}
		var lastErr error
		for _, ipAddr := range ips {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// HTTPClient returns the store's configured outbound HTTP client (SSRF-hardened unless a test APIBaseURLFunc override is active).
func (s *Store) HTTPClient() *http.Client {
	if s != nil && s.httpClient != nil {
		return s.httpClient
	}
	return NewSafeHTTPClient(defaultHTTPTimeout)
}

// APIBaseURLForHost returns the REST API base URL for host.
func (s *Store) APIBaseURLForHost(host string) string {
	s.mu.Lock()
	fn := s.apiBaseURLFunc
	s.mu.Unlock()
	return strings.TrimRight(fn(strings.ToLower(strings.TrimSpace(host))), "/")
}

// ParseRepoURL validates an HTTPS GitHub repository URL and extracts host, owner, and repo name.
func ParseRepoURL(rawURL string) (host, owner, repo string, err error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", "", "", fmt.Errorf("%w: repo_url is required", ErrInvalidInput)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", "", "", fmt.Errorf("%w: invalid repo_url: %w", ErrInvalidInput, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", "", "", fmt.Errorf("%w: repo_url must use https scheme", ErrInvalidInput)
	}
	if u.User != nil {
		return "", "", "", fmt.Errorf("%w: embedded credentials in repo_url are forbidden", ErrInvalidInput)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", "", "", fmt.Errorf("%w: query or fragment not allowed in repo_url", ErrInvalidInput)
	}
	if u.Port() != "" {
		return "", "", "", fmt.Errorf("%w: custom port not allowed in repo_url", ErrInvalidInput)
	}
	host = strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", "", "", fmt.Errorf("%w: repo_url missing host", ErrInvalidInput)
	}
	cleanPath := strings.Trim(strings.TrimSpace(u.Path), "/")
	parts := strings.Split(cleanPath, "/")
	if len(parts) != 2 {
		return "", "", "", fmt.Errorf("%w: repo_url path must be /<owner>/<repo>", ErrInvalidInput)
	}
	owner = parts[0]
	repo = strings.TrimSuffix(parts[1], ".git")
	if !segPattern.MatchString(owner) || !segPattern.MatchString(repo) ||
		owner == "." || owner == ".." || repo == "." || repo == ".." ||
		strings.Contains(owner, "..") || strings.Contains(repo, "..") {
		return "", "", "", fmt.Errorf("%w: invalid repository owner/name in %q", ErrInvalidInput, rawURL)
	}
	return host, owner, repo, nil
}

type githubUserResponse struct {
	Login string `json:"login"`
}

func (s *Store) fetchGitHubUser(ctx context.Context, apiBase, token string) (githubUserResponse, []string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiBase+"/user", nil)
	if err != nil {
		return githubUserResponse{}, nil, err
	}
	applyGitHubHeaders(req, token)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return githubUserResponse{}, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return githubUserResponse{}, nil, fmt.Errorf("github API /user returned HTTP %d: %s", resp.StatusCode, extractGitHubMsg(body))
	}
	var user githubUserResponse
	if err := json.Unmarshal(body, &user); err != nil {
		return githubUserResponse{}, nil, fmt.Errorf("decode github /user: %w", err)
	}
	var scopes []string
	if raw := resp.Header.Get("X-OAuth-Scopes"); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			if sc := strings.TrimSpace(part); sc != "" {
				scopes = append(scopes, sc)
			}
		}
	}
	return user, scopes, nil
}

func (s *Store) fetchGitHubRepo(ctx context.Context, apiBase, token, owner, repo string) (*RepoAccessInfo, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/%s", apiBase, url.PathEscape(owner), url.PathEscape(repo))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	applyGitHubHeaders(req, token)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("github API /repos/%s/%s returned HTTP %d: %s", owner, repo, resp.StatusCode, extractGitHubMsg(body))
	}
	var payload struct {
		FullName    string `json:"full_name"`
		Private     bool   `json:"private"`
		Permissions struct {
			Pull  bool `json:"pull"`
			Push  bool `json:"push"`
			Admin bool `json:"admin"`
		} `json:"permissions"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("decode github repo: %w", err)
	}
	return &RepoAccessInfo{
		FullName: payload.FullName,
		Private:  payload.Private,
		Pull:     payload.Permissions.Pull,
		Push:     payload.Permissions.Push,
		Admin:    payload.Permissions.Admin,
	}, nil
}

// ListRepos queries GitHub for repositories accessible via a host-managed PAT.
func (s *Store) ListRepos(ctx context.Context, in ListReposInput) ([]GitHubRepoSummary, error) {
	s.mu.Lock()
	rec, err := s.pickKeyLocked(strings.TrimSpace(in.KeyID))
	if err == nil && !s.isHostAllowedLocked(rec.Summary.Host) {
		err = fmt.Errorf("%w: %q", ErrHostNotAllowed, rec.Summary.Host)
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	apiBase := strings.TrimRight(s.apiBaseURLFunc(rec.Summary.Host), "/")
	apiBaseParsed, err := url.Parse(apiBase)
	if err != nil {
		return nil, fmt.Errorf("invalid github API base URL: %w", err)
	}
	org := strings.TrimSpace(in.Org)
	nextURL := apiBase + "/user/repos?per_page=100&sort=updated&affiliation=owner,collaborator,organization_member"
	if org != "" {
		if !segPattern.MatchString(org) || strings.Contains(org, "..") {
			return nil, fmt.Errorf("%w: invalid org name %q", ErrInvalidInput, org)
		}
		nextURL = fmt.Sprintf("%s/orgs/%s/repos?per_page=100&type=all&sort=updated", apiBase, url.PathEscape(org))
	}

	limit := in.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 128 {
		limit = 128
	}
	q := strings.ToLower(strings.TrimSpace(in.Query))
	out := make([]GitHubRepoSummary, 0, limit)
	const maxListReposPages = 10

	for page := 0; page < maxListReposPages && nextURL != "" && len(out) < limit; page++ {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, nextURL, nil)
		if reqErr != nil {
			return nil, reqErr
		}
		applyGitHubHeaders(req, rec.Token)

		resp, doErr := s.httpClient.Do(req)
		if doErr != nil {
			return nil, doErr
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
		linkHdr := resp.Header.Get("Link")
		_ = resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("github API list repos returned HTTP %d: %s", resp.StatusCode, sanitizeVerifyError(extractGitHubMsg(body), rec.Token))
		}
		var payload []struct {
			FullName      string `json:"full_name"`
			Name          string `json:"name"`
			DefaultBranch string `json:"default_branch"`
			Description   string `json:"description"`
			Private       bool   `json:"private"`
			Archived      bool   `json:"archived"`
			Owner         struct {
				Login string `json:"login"`
			} `json:"owner"`
		}
		if uErr := json.Unmarshal(body, &payload); uErr != nil {
			return nil, fmt.Errorf("decode github repos: %w", uErr)
		}
		for _, item := range payload {
			if item.Archived && !in.IncludeArchived {
				continue
			}
			owner := item.Owner.Login
			if !isRepoAllowed(rec.Summary.RepoAllowlist, owner, item.Name) {
				continue
			}
			if q != "" {
				if !strings.Contains(strings.ToLower(item.FullName), q) && !strings.Contains(strings.ToLower(item.Description), q) {
					continue
				}
			}
			out = append(out, GitHubRepoSummary{
				Host:          rec.Summary.Host,
				FullName:      item.FullName,
				Owner:         owner,
				Name:          item.Name,
				DefaultBranch: item.DefaultBranch,
				Description:   item.Description,
				Private:       item.Private,
				Archived:      item.Archived,
			})
			if len(out) >= limit {
				break
			}
		}
		nextURL = parseNextLinkSameOrigin(linkHdr, apiBaseParsed)
	}
	return out, nil
}

func parseNextLinkSameOrigin(linkHeader string, expectedBase *url.URL) string {
	if strings.TrimSpace(linkHeader) == "" || expectedBase == nil {
		return ""
	}
	for _, part := range strings.Split(linkHeader, ",") {
		segments := strings.Split(strings.TrimSpace(part), ";")
		if len(segments) < 2 {
			continue
		}
		rawURL := strings.TrimSpace(segments[0])
		if !strings.HasPrefix(rawURL, "<") || !strings.HasSuffix(rawURL, ">") {
			continue
		}
		isNext := false
		for _, param := range segments[1:] {
			if strings.EqualFold(strings.TrimSpace(param), `rel="next"`) {
				isNext = true
				break
			}
		}
		if !isNext {
			continue
		}
		candidate := strings.TrimSpace(rawURL[1 : len(rawURL)-1])
		parsed, err := url.Parse(candidate)
		if err != nil {
			return ""
		}
		if parsed.User != nil || !strings.EqualFold(parsed.Scheme, expectedBase.Scheme) || !strings.EqualFold(parsed.Host, expectedBase.Host) {
			return ""
		}
		return parsed.String()
	}
	return ""
}

func (s *Store) pickKeyLocked(keyID string) (storedRecord, error) {
	if keyID != "" {
		if !keyIDPattern.MatchString(keyID) {
			return storedRecord{}, fmt.Errorf("%w: invalid key id %q", ErrInvalidInput, keyID)
		}
		rec, ok := s.records[keyID]
		if !ok {
			return storedRecord{}, fmt.Errorf("%w: %q", ErrNotFound, keyID)
		}
		return rec, nil
	}
	var fallback *storedRecord
	for _, rec := range s.records {
		if rec.Summary.IsDefault {
			return rec, nil
		}
		if fallback == nil || rec.Summary.ID < fallback.Summary.ID {
			r := rec
			fallback = &r
		}
	}
	if fallback != nil {
		return *fallback, nil
	}
	return storedRecord{}, fmt.Errorf("%w: no GitHub PAT configured in keyring", ErrNotFound)
}

func applyGitHubHeaders(req *http.Request, token string) {
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "graft-mcp-gateway")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
}

func extractGitHubMsg(body []byte) string {
	var parsed struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &parsed); err == nil && strings.TrimSpace(parsed.Message) != "" {
		return parsed.Message
	}
	txt := strings.TrimSpace(string(body))
	if len([]rune(txt)) > 160 {
		return string([]rune(txt)[:160])
	}
	return txt
}

func sanitizeVerifyError(msg, token string) string {
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "***")
	}
	return msg
}

func (s *Store) ensureMasterKeyLocked() error {
	if len(s.masterKey) == 32 {
		return nil
	}
	raw, src, err := EnsureAutoMasterKey(s.masterKeyFilePath, s.allowAutoKeyFile)
	if err != nil {
		return err
	}
	s.masterKey = raw
	s.keySource = src
	return nil
}

func (s *Store) loadIfExists() error {
	raw, err := atomicfile.ReadFileNoFollow(s.statePath, 4<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read keyring state: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return atomicfile.ErrEmptyStateFile(s.statePath)
	}
	plain, usedPrev, err := OpenEnvelopeWithPrev(s.masterKey, s.prevMasterKey, hkdfInfo, raw)
	if err != nil {
		return err
	}
	defer clear(plain)

	var payload vaultPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return fmt.Errorf("decode decrypted keyring payload: %w", err)
	}
	if payload.Version != 0 && payload.Version != envelopeVersion {
		return fmt.Errorf("unsupported keyring payload version %d", payload.Version)
	}
	for _, rec := range payload.Keys {
		s.records[rec.Summary.ID] = rec
	}
	if usedPrev {
		s.prevKeyID = KeyID(s.prevMasterKey)
		if s.deferRotationCommit {
			s.rotationPending = true
		} else if err := s.saveLocked(); err != nil {
			return fmt.Errorf("re-encrypt keyring state with new master key: %w", err)
		}
	}
	return nil
}

// NeedsKeyRotation reports whether the vault was decrypted with PrevMasterKey and awaits commit under MasterKey.
func (s *Store) NeedsKeyRotation() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rotationPending
}

// RotationKeyIDs returns the previous and current non-secret key identifiers for rotation logging.
func (s *Store) RotationKeyIDs() (oldKeyID, newKeyID string) {
	if s == nil {
		return "", ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.prevKeyID, KeyID(s.masterKey)
}

// CommitKeyRotation re-encrypts the keyring vault with the active MasterKey.
func (s *Store) CommitKeyRotation() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.rotationPending {
		return nil
	}
	if err := s.saveLocked(); err != nil {
		return fmt.Errorf("re-encrypt keyring state with new master key: %w", err)
	}
	s.rotationPending = false
	return nil
}

func (s *Store) saveLocked() error {
	items := make([]storedRecord, 0, len(s.records))
	for _, rec := range s.records {
		items = append(items, rec)
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].Summary.ID < items[j].Summary.ID
	})
	plain, err := json.Marshal(vaultPayload{
		Version: envelopeVersion,
		Keys:    items,
	})
	if err != nil {
		return fmt.Errorf("marshal keyring payload: %w", err)
	}
	defer clear(plain)

	envBytes, err := SealEnvelope(s.masterKey, hkdfInfo, plain)
	if err != nil {
		return err
	}
	return WriteAtomic0600(s.statePath, envBytes)
}

func (s *Store) isHostAllowedLocked(host string) bool {
	return slices.Contains(s.allowedHosts, host)
}

func defaultAPIBaseURL(host string) string {
	if host == "github.com" {
		return "https://api.github.com"
	}
	return "https://" + host + "/api/v3"
}

var extraBlockedDialCIDRs = mustParseCIDRs([]string{
	"100.64.0.0/10",      // CGNAT / Tailscale / Headscale mesh
	"192.0.0.0/24",       // IETF protocol assignments
	"198.18.0.0/15",      // benchmarking
	"240.0.0.0/4",        // reserved
	"255.255.255.255/32", // limited broadcast
	"64:ff9b::/96",       // NAT64 well-known prefix
	"64:ff9b:1::/48",     // NAT64 local-use prefix
})

func mustParseCIDRs(raws []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(raws))
	for _, raw := range raws {
		_, n, err := net.ParseCIDR(raw)
		if err != nil {
			panic("invalid CIDR " + raw + ": " + err.Error())
		}
		out = append(out, n)
	}
	return out
}

func isDisallowedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || IsMetadataOrSpecialIP(ip) {
		return true
	}
	for _, n := range extraBlockedDialCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func isStrictGitHost(host string) bool {
	if host == "" || len(host) > 253 || host == "localhost" || net.ParseIP(host) != nil {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
			if !valid {
				return false
			}
		}
	}
	return true
}

func normalizeAllowedHosts(hosts []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, h := range hosts {
		clean := strings.ToLower(strings.TrimSpace(h))
		if !isStrictGitHost(clean) {
			continue
		}
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	return out
}

func normalizeRepoAllowlist(patterns []string) ([]string, error) {
	if len(patterns) == 0 {
		return nil, nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		p = strings.TrimSuffix(p, ".git")
		parts := strings.Split(p, "/")
		if len(parts) != 2 {
			return nil, fmt.Errorf("%w: repo_allowlist entry %q must be owner/repo or owner/*", ErrInvalidInput, raw)
		}
		owner, repo := parts[0], parts[1]
		if !segPattern.MatchString(owner) || owner == "." || owner == ".." {
			return nil, fmt.Errorf("%w: invalid owner in allowlist %q", ErrInvalidInput, raw)
		}
		if repo != "*" && (!segPattern.MatchString(repo) || repo == "." || repo == "..") {
			return nil, fmt.Errorf("%w: invalid repo in allowlist %q", ErrInvalidInput, raw)
		}
		norm := owner + "/" + repo
		key := strings.ToLower(norm)
		if !seen[key] {
			seen[key] = true
			out = append(out, norm)
		}
	}
	return out, nil
}

func isRepoAllowed(allowlist []string, owner, repo string) bool {
	if len(allowlist) == 0 {
		return true
	}
	for _, entry := range allowlist {
		parts := strings.Split(entry, "/")
		if len(parts) != 2 {
			continue
		}
		if !strings.EqualFold(parts[0], owner) {
			continue
		}
		if parts[1] == "*" || strings.EqualFold(parts[1], repo) {
			return true
		}
	}
	return false
}

func maskToken(tok string) string {
	n := len(tok)
	if n <= 8 {
		return "****"
	}
	tail := tok[n-4:]
	for _, prefix := range []string{"github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"} {
		if strings.HasPrefix(tok, prefix) {
			return prefix + "****" + tail
		}
	}
	return "****" + tail
}

func newKeyID() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "gk_" + hex.EncodeToString(buf), nil
}

func cloneSummary(s KeySummary) KeySummary {
	s.RepoAllowlist = slices.Clone(s.RepoAllowlist)
	s.Scopes = slices.Clone(s.Scopes)
	return s
}

func cloneRecordsMap(src map[string]storedRecord) map[string]storedRecord {
	out := make(map[string]storedRecord, len(src))
	for k, v := range src {
		v.Summary = cloneSummary(v.Summary)
		out[k] = v
	}
	return out
}
