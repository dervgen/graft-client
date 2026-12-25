package agent

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-common/atomicfile"
	"github.com/dervgen/graft-common/envelope"
)

// GitProvider identifies a supported Git hosting platform.
type GitProvider string

const (
	ProviderGitHub GitProvider = "github"
	ProviderGitLab GitProvider = "gitlab"
)

// ErrGitAccountNotFound is returned when a referenced git account ID does not exist.
var ErrGitAccountNotFound = errors.New("agent: git account not found")

// GitAccountSummary exposes non-secret metadata for UI and JSON responses.
type GitAccountSummary struct {
	ID            string      `json:"id"`
	Provider      GitProvider `json:"provider"`
	Host          string      `json:"host"` // e.g. https://github.com or https://gitlab.example.com
	Label         string      `json:"label"`
	MaskedHint    string      `json:"masked_hint"`
	Username      string      `json:"username,omitempty"`
	RepoAllowlist []string    `json:"repo_allowlist,omitempty"`
	IsDefault     bool        `json:"is_default,omitempty"`
	Status        string      `json:"status"` // "unverified" | "verified" | "error"
	LastError     string      `json:"last_error,omitempty"`
	UpdatedAt     time.Time   `json:"updated_at"`
}

// AddGitAccountInput creates a new local encrypted GitHub or GitLab credential entry.
type AddGitAccountInput struct {
	Provider      GitProvider `json:"provider"`
	Host          string      `json:"host"`
	Label         string      `json:"label"`
	Token         string      `json:"token"`
	RepoAllowlist []string    `json:"repo_allowlist,omitempty"`
	IsDefault     bool        `json:"is_default,omitempty"`
}

type gitAccountRecord struct {
	Summary GitAccountSummary `json:"summary"`
	Token   string            `json:"token"`
}

type gitVaultPayload struct {
	Version  int                `json:"version"`
	Accounts []gitAccountRecord `json:"accounts"`
}

// GitHostStore stores GitHub and GitLab PATs strictly on the local machine encrypted with AES-256-GCM.
type GitHostStore struct {
	mu      sync.RWMutex
	path    string
	key     []byte
	httpCli *http.Client
	loopCli *http.Client
	now     func() time.Time
	items   map[string]gitAccountRecord
}

func loadOrCreateLocalKey(keyPath string) ([]byte, error) {
	raw, err := atomicfile.ReadFileNoFollow(keyPath, 4096)
	if err == nil {
		k, dErr := hex.DecodeString(strings.TrimSpace(string(raw)))
		if dErr != nil || len(k) != 32 {
			return nil, fmt.Errorf("agent: corrupted git vault key %q", keyPath)
		}
		return k, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("agent: read git vault key %q: %w", keyPath, err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	f, oErr := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if oErr != nil {
		if errors.Is(oErr, os.ErrExist) {
			return loadOrCreateLocalKey(keyPath)
		}
		return nil, oErr
	}
	if _, wErr := f.WriteString(hex.EncodeToString(key) + "\n"); wErr != nil {
		_ = f.Close()
		_ = os.Remove(keyPath)
		return nil, wErr
	}
	if sErr := f.Sync(); sErr != nil {
		_ = f.Close()
		_ = os.Remove(keyPath)
		return nil, sErr
	}
	if cErr := f.Close(); cErr != nil {
		return nil, cErr
	}
	_ = atomicfile.SyncDir(filepath.Dir(keyPath))
	return key, nil
}

// NewGitHostStore opens or initializes git-hosts.enc under stateDir.
func NewGitHostStore(stateDir string) (*GitHostStore, error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, errors.New("agent: stateDir is required for GitHostStore")
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	key, err := loadOrCreateLocalKey(filepath.Join(stateDir, "git-hosts.key"))
	if err != nil {
		return nil, err
	}
	st := &GitHostStore{
		path:    filepath.Join(stateDir, "git-hosts.enc"),
		key:     key,
		httpCli: envelope.NewSafeHTTPClient(15 * time.Second),
		loopCli: newLoopbackOnlyHTTPClient(15 * time.Second),
		now:     func() time.Time { return time.Now().UTC() },
		items:   make(map[string]gitAccountRecord),
	}
	if err := st.load(); err != nil {
		return nil, err
	}
	return st, nil
}

func deriveVaultKey(master []byte) []byte {
	sum := sha256.Sum256(append([]byte("graft-agent-githosts-v1:"), master...))
	return sum[:]
}

func (s *GitHostStore) load() error {
	raw, err := atomicfile.ReadFileNoFollow(s.path, 4<<20)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return fmt.Errorf("agent: decode git vault: %w", err)
	}
	vk := deriveVaultKey(s.key)
	defer clear(vk)
	blk, err := aes.NewCipher(vk)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return err
	}
	if len(sealed) < gcm.NonceSize() {
		return errors.New("agent: corrupted git vault")
	}
	nonce, ct := sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, []byte("graft-git-vault-v1"))
	if err != nil {
		return fmt.Errorf("agent: decrypt git vault: %w", err)
	}
	defer clear(pt)
	var payload gitVaultPayload
	if err := json.Unmarshal(pt, &payload); err != nil {
		return err
	}
	for _, rec := range payload.Accounts {
		if rec.Summary.ID != "" {
			s.items[rec.Summary.ID] = rec
		}
	}
	return nil
}

func (s *GitHostStore) saveLocked() error {
	list := make([]gitAccountRecord, 0, len(s.items))
	for _, rec := range s.items {
		list = append(list, rec)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Summary.ID < list[j].Summary.ID })
	pt, err := json.Marshal(gitVaultPayload{Version: 1, Accounts: list})
	if err != nil {
		return err
	}
	defer clear(pt)
	vk := deriveVaultKey(s.key)
	defer clear(vk)
	blk, err := aes.NewCipher(vk)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	sealed := gcm.Seal(nonce, nonce, pt, []byte("graft-git-vault-v1"))
	return atomicfile.WriteFile0600(s.path, []byte(base64.StdEncoding.EncodeToString(sealed)+"\n"))
}

func normalizeGitHostURL(provider GitProvider, raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		if provider == ProviderGitLab {
			return "https://gitlab.com", nil
		}
		return "https://github.com", nil
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "https://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("agent: invalid git host URL %q", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("agent: git host URL must not contain credentials, query, or fragment")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		h := strings.Trim(strings.ToLower(u.Hostname()), "[]")
		ip := net.ParseIP(h)
		if h != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", errors.New("agent: git host URL must use https:// (http:// allowed on loopback only)")
		}
	default:
		return "", fmt.Errorf("agent: unsupported git host scheme %q", u.Scheme)
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), nil
}

func maskToken(tok string) string {
	t := strings.TrimSpace(tok)
	if len(t) <= 8 {
		return "****"
	}
	return t[:4] + "****" + t[len(t)-4:]
}

// List returns masked GitHub/GitLab account summaries.
func (s *GitHostStore) List() []GitAccountSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]GitAccountSummary, 0, len(s.items))
	for _, rec := range s.items {
		sum := rec.Summary
		sum.RepoAllowlist = slices.Clone(sum.RepoAllowlist)
		out = append(out, sum)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// SecretsForRedaction returns active stored tokens solely for registering with a local telemetry.Redactor.
func (s *GitHostStore) SecretsForRedaction() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.items))
	for _, rec := range s.items {
		if tok := strings.TrimSpace(rec.Token); tok != "" {
			out = append(out, tok)
		}
	}
	return out
}

// Add encrypts and persists a new GitHub or GitLab credential.
func (s *GitHostStore) Add(in AddGitAccountInput) (GitAccountSummary, error) {
	prov := GitProvider(strings.ToLower(strings.TrimSpace(string(in.Provider))))
	if prov != ProviderGitHub && prov != ProviderGitLab {
		return GitAccountSummary{}, fmt.Errorf("agent: unsupported provider %q (expected github or gitlab)", in.Provider)
	}
	host, err := normalizeGitHostURL(prov, in.Host)
	if err != nil {
		return GitAccountSummary{}, err
	}
	tok := strings.TrimSpace(in.Token)
	if len(tok) < 8 {
		return GitAccountSummary{}, errors.New("agent: token must be at least 8 characters")
	}
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return GitAccountSummary{}, err
	}
	id := "git_" + hex.EncodeToString(b)
	label := strings.TrimSpace(in.Label)
	if label == "" {
		label = fmt.Sprintf("%s (%s)", prov, host)
	}
	now := s.now()
	rec := gitAccountRecord{
		Summary: GitAccountSummary{
			ID:            id,
			Provider:      prov,
			Host:          host,
			Label:         label,
			MaskedHint:    maskToken(tok),
			RepoAllowlist: slices.Clone(in.RepoAllowlist),
			IsDefault:     in.IsDefault,
			Status:        "unverified",
			UpdatedAt:     now,
		},
		Token: tok,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if in.IsDefault {
		for k, existing := range s.items {
			if existing.Summary.Provider == prov && existing.Summary.Host == host {
				existing.Summary.IsDefault = false
				s.items[k] = existing
			}
		}
	}
	s.items[id] = rec
	if err := s.saveLocked(); err != nil {
		delete(s.items, id)
		return GitAccountSummary{}, err
	}
	return rec.Summary, nil
}

// UpdateGitAccountInput mutates non-secret GitHub/GitLab account metadata.
type UpdateGitAccountInput struct {
	Label         *string  `json:"label,omitempty"`
	RepoAllowlist []string `json:"repo_allowlist,omitempty"`
	HasAllowlist  bool     `json:"has_allowlist,omitempty"`
	IsDefault     *bool    `json:"is_default,omitempty"`
}

// Update modifies non-secret metadata for an existing GitHub/GitLab entry without exposing tokens.
func (s *GitHostStore) Update(id string, in UpdateGitAccountInput) (GitAccountSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.items[id]
	if !ok {
		return GitAccountSummary{}, ErrGitAccountNotFound
	}
	prev := cur
	if in.Label != nil {
		if lbl := strings.TrimSpace(*in.Label); lbl != "" {
			cur.Summary.Label = lbl
		}
	}
	if in.HasAllowlist {
		cur.Summary.RepoAllowlist = slices.Clone(in.RepoAllowlist)
	}
	if in.IsDefault != nil {
		cur.Summary.IsDefault = *in.IsDefault
		if *in.IsDefault {
			for k, existing := range s.items {
				if k != id && existing.Summary.Provider == cur.Summary.Provider && existing.Summary.Host == cur.Summary.Host {
					existing.Summary.IsDefault = false
					s.items[k] = existing
				}
			}
		}
	}
	cur.Summary.UpdatedAt = s.now()
	s.items[id] = cur
	if err := s.saveLocked(); err != nil {
		s.items[id] = prev
		return GitAccountSummary{}, err
	}
	res := cur.Summary
	res.RepoAllowlist = slices.Clone(res.RepoAllowlist)
	return res, nil
}

// RotateToken updates the encrypted token for an existing account ID in place.
func (s *GitHostStore) RotateToken(id, newToken string) (GitAccountSummary, error) {
	tok := strings.TrimSpace(newToken)
	if len(tok) < 8 {
		return GitAccountSummary{}, errors.New("agent: token must be at least 8 characters")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.items[id]
	if !ok {
		return GitAccountSummary{}, ErrGitAccountNotFound
	}
	prev := cur
	cur.Token = tok
	cur.Summary.MaskedHint = maskToken(tok)
	cur.Summary.Status = "unverified"
	cur.Summary.LastError = ""
	cur.Summary.UpdatedAt = s.now()
	s.items[id] = cur
	if err := s.saveLocked(); err != nil {
		s.items[id] = prev
		return GitAccountSummary{}, err
	}
	res := cur.Summary
	res.RepoAllowlist = slices.Clone(res.RepoAllowlist)
	return res, nil
}

// Delete removes a stored GitHub/GitLab account by ID.
func (s *GitHostStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, ok := s.items[id]
	if !ok {
		return ErrGitAccountNotFound
	}
	delete(s.items, id)
	if err := s.saveLocked(); err != nil {
		s.items[id] = prev
		return err
	}
	return nil
}

// RecordHostStatus updates runtime health status for an account in memory and persists it best-effort.
func (s *GitHostStore) RecordHostStatus(id, status, lastErr string) {
	if s == nil || id == "" {
		return
	}
	s.mu.Lock()
	cur, ok := s.items[id]
	if !ok {
		s.mu.Unlock()
		return
	}
	if cur.Summary.Status == status && cur.Summary.LastError == lastErr {
		s.mu.Unlock()
		return
	}
	cur.Summary.Status = status
	cur.Summary.LastError = lastErr
	cur.Summary.UpdatedAt = s.now()
	s.items[id] = cur
	_ = s.saveLocked()
	s.mu.Unlock()
}

// Verify checks credentials against GitHub (/user) or GitLab (/api/v4/user).
func (s *GitHostStore) Verify(ctx context.Context, id string) (GitAccountSummary, error) {
	s.mu.RLock()
	rec, ok := s.items[id]
	s.mu.RUnlock()
	if !ok {
		return GitAccountSummary{}, ErrGitAccountNotFound
	}

	var endpoint string
	if rec.Summary.Provider == ProviderGitLab {
		endpoint = rec.Summary.Host + "/api/v4/user"
	} else {
		if strings.EqualFold(rec.Summary.Host, "https://github.com") {
			endpoint = "https://api.github.com/user"
		} else {
			endpoint = rec.Summary.Host + "/api/v3/user"
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return GitAccountSummary{}, err
	}
	if rec.Summary.Provider == ProviderGitLab {
		req.Header.Set("PRIVATE-TOKEN", rec.Token)
	} else {
		req.Header.Set("Authorization", "Bearer "+rec.Token)
		req.Header.Set("Accept", "application/vnd.github+json")
	}

	httpCli := s.httpCli
	if IsLoopbackURL(endpoint) && s.loopCli != nil {
		httpCli = s.loopCli
	}
	resp, err := httpCli.Do(req)
	status := "verified"
	username := ""
	lastErr := ""
	if err != nil {
		status = "error"
		lastErr = err.Error()
	} else {
		defer func() { _ = resp.Body.Close() }()
		body, rErr := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		if rErr != nil {
			status = "error"
			lastErr = fmt.Sprintf("read response from %s: %v", endpoint, rErr)
		} else if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			status = "error"
			lastErr = fmt.Sprintf("HTTP %d from %s", resp.StatusCode, endpoint)
		} else {
			var info struct {
				Login    string `json:"login"`
				Username string `json:"username"`
			}
			if uErr := json.Unmarshal(body, &info); uErr != nil {
				status = "error"
				lastErr = fmt.Sprintf("decode response from %s: %v", endpoint, uErr)
			} else {
				if rec.Summary.Provider == ProviderGitLab {
					username = strings.TrimSpace(info.Username)
				} else {
					username = strings.TrimSpace(info.Login)
				}
				if username == "" {
					status = "error"
					lastErr = fmt.Sprintf("response from %s missing username", endpoint)
				}
			}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.items[id]
	if !ok {
		return GitAccountSummary{}, ErrGitAccountNotFound
	}
	prev := cur
	cur.Summary.Status = status
	cur.Summary.LastError = lastErr
	if username != "" {
		cur.Summary.Username = username
	}
	cur.Summary.UpdatedAt = s.now()
	s.items[id] = cur
	if err := s.saveLocked(); err != nil {
		s.items[id] = prev
		return GitAccountSummary{}, err
	}
	res := cur.Summary
	res.RepoAllowlist = slices.Clone(res.RepoAllowlist)
	return res, nil
}
