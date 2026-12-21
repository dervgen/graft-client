package workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/dervgen/graft-client/internal/atomicfile"
)

const (
	// MaxFleets bounds the total number of persisted fleet definitions.
	MaxFleets = 32
	// MaxReposPerFleet bounds the number of repositories tracked inside one fleet.
	MaxReposPerFleet = 128
	maxFleetBytes    = 1 << 20 // 1 MiB
	maxFleetTags     = 16
)

var (
	// ErrFleetNotFound indicates the requested fleet definition does not exist.
	ErrFleetNotFound = errors.New("workspace: fleet not found")
	// ErrFleetInvalid indicates malformed fleet input or quota overflow.
	ErrFleetInvalid = errors.New("workspace: invalid fleet")

	fleetSegPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
)

// FleetRepo describes one repository tracked as part of a reusable Fleet.
type FleetRepo struct {
	Repo        string   `json:"repo"`
	RepoURL     string   `json:"repo_url"`
	Ref         string   `json:"ref,omitempty"`
	Layer       string   `json:"layer,omitempty"`
	Category    string   `json:"category,omitempty"`
	Status      string   `json:"status,omitempty"`
	WorkspaceID string   `json:"workspace_id,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

// Fleet represents a named, repo-agnostic collection of repositories that can be
// mirrored and inspected together as read-only baselines.
type Fleet struct {
	ID              string      `json:"id"`
	Name            string      `json:"name,omitempty"`
	Description     string      `json:"description,omitempty"`
	SourceOrg       string      `json:"source_org,omitempty"`
	SourceQuery     string      `json:"source_query,omitempty"`
	IncludeArchived bool        `json:"include_archived,omitempty"`
	ExcludeRepos    []string    `json:"exclude_repos,omitempty"`
	DefaultRef      string      `json:"default_ref,omitempty"`
	Repos           []FleetRepo `json:"repos,omitempty"`
	CreatedAt       time.Time   `json:"created_at"`
	UpdatedAt       time.Time   `json:"updated_at"`
}

// FleetStore persists fleet definitions atomically under <DataDir>/state/fleets/<id>.json
// (or in memory when dir is empty).
type FleetStore struct {
	mu    sync.Mutex
	dir   string
	mem   map[string]Fleet
	nowFn func() time.Time
}

// NewFleetStore initializes a FleetStore backed by dir (or memory-only if dir == "").
func NewFleetStore(dir string) (*FleetStore, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed != "" {
		if err := os.MkdirAll(trimmed, 0o700); err != nil {
			return nil, fmt.Errorf("workspace: mkdir fleets dir: %w", err)
		}
	}
	return &FleetStore{
		dir:   trimmed,
		mem:   make(map[string]Fleet),
		nowFn: func() time.Time { return time.Now().UTC() },
	}, nil
}

// FleetWorkspaceID returns a deterministic, collision-resistant baseline workspace_id
// matching ^[a-z0-9][a-z0-9_-]{1,31}$ for a fleet member repository.
func FleetWorkspaceID(fleetID, repoKey string) string {
	shortName := repoKey
	if idx := strings.LastIndex(shortName, "/"); idx >= 0 {
		shortName = shortName[idx+1:]
	}
	shortName = strings.TrimSuffix(shortName, ".git")
	slug := sanitizeWorkspaceSlug(shortName, 14)
	if slug == "" {
		slug = "repo"
	}
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(fleetID)) + "\x00" + strings.ToLower(strings.TrimSpace(repoKey))))
	hash6 := hex.EncodeToString(sum[:])[:6]
	id := "fl_" + slug + "_" + hash6
	if len(id) > 32 {
		id = id[:32]
	}
	return id
}

func sanitizeWorkspaceSlug(raw string, maxLen int) string {
	var b strings.Builder
	prevSep := false
	for i := 0; i < len(raw) && b.Len() < maxLen; i++ {
		c := raw[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			prevSep = false
		} else if c == '-' || c == '_' || c == '.' {
			if b.Len() > 0 && !prevSep {
				b.WriteByte('-')
				prevSep = true
			}
		}
	}
	return strings.Trim(b.String(), "-_")
}

// NormalizeFleetRepo validates and canonicalizes a repository entry given either an
// HTTPS URL (https://host/owner/repo), an owner/repo shorthand, or a bare repo name
// paired with defaultOwner.
func NormalizeFleetRepo(defaultOwner string, in FleetRepo) (FleetRepo, error) {
	rawURL := strings.TrimSpace(in.RepoURL)
	rawRepo := strings.TrimSpace(in.Repo)
	if rawURL == "" && rawRepo == "" {
		return FleetRepo{}, fmt.Errorf("%w: repo or repo_url is required", ErrFleetInvalid)
	}
	if rawURL == "" {
		if strings.Contains(rawRepo, "://") {
			rawURL = rawRepo
		} else if strings.Count(strings.Trim(rawRepo, "/"), "/") == 1 {
			rawURL = "https://github.com/" + strings.Trim(rawRepo, "/")
		} else if strings.TrimSpace(defaultOwner) != "" && fleetSegPattern.MatchString(rawRepo) && !strings.Contains(rawRepo, "..") {
			rawURL = "https://github.com/" + strings.TrimSpace(defaultOwner) + "/" + strings.TrimSuffix(rawRepo, ".git")
		} else {
			return FleetRepo{}, fmt.Errorf("%w: repo %q must be owner/repo, HTTPS URL, or paired with source_org/default_owner", ErrFleetInvalid, rawRepo)
		}
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return FleetRepo{}, fmt.Errorf("%w: invalid repo_url %q: %w", ErrFleetInvalid, rawURL, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return FleetRepo{}, fmt.Errorf("%w: repo_url %q must use https scheme", ErrFleetInvalid, rawURL)
	}
	if u.User != nil {
		return FleetRepo{}, fmt.Errorf("%w: embedded credentials in repo_url %q are forbidden", ErrFleetInvalid, rawURL)
	}
	if u.RawQuery != "" || u.Fragment != "" || u.Port() != "" {
		return FleetRepo{}, fmt.Errorf("%w: query, fragment, or custom port not allowed in repo_url %q", ErrFleetInvalid, rawURL)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	parts := strings.Split(strings.Trim(strings.TrimSpace(u.Path), "/"), "/")
	if host == "" || len(parts) != 2 {
		return FleetRepo{}, fmt.Errorf("%w: repo_url %q path must be /<owner>/<repo>", ErrFleetInvalid, rawURL)
	}
	owner := parts[0]
	name := strings.TrimSuffix(parts[1], ".git")
	if !fleetSegPattern.MatchString(owner) || !fleetSegPattern.MatchString(name) || strings.Contains(owner, "..") || strings.Contains(name, "..") {
		return FleetRepo{}, fmt.Errorf("%w: invalid owner/repo in %q", ErrFleetInvalid, rawURL)
	}

	ref := strings.TrimSpace(in.Ref)
	if ref != "" && !IsSafeGitRef(ref) {
		return FleetRepo{}, fmt.Errorf("%w: unsafe git ref %q", ErrFleetInvalid, ref)
	}

	tags := normalizeFleetTags(in.Tags)
	if len(tags) > maxFleetTags {
		tags = tags[:maxFleetTags]
	}

	canonicalRepo := owner + "/" + name
	canonicalURL := "https://" + host + "/" + owner + "/" + name
	return FleetRepo{
		Repo:        canonicalRepo,
		RepoURL:     canonicalURL,
		Ref:         ref,
		Layer:       truncatePlain(in.Layer, 32),
		Category:    truncatePlain(in.Category, 48),
		Status:      strings.ToLower(truncatePlain(in.Status, 24)),
		WorkspaceID: strings.TrimSpace(in.WorkspaceID),
		Tags:        tags,
	}, nil
}

func normalizeFleetTags(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, t := range raw {
		clean := strings.ToLower(truncatePlain(t, 48))
		if clean == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	sort.Strings(out)
	return out
}

func normalizeExcludeRepos(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		clean := strings.ToLower(truncatePlain(item, 200))
		if clean == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	sort.Strings(out)
	return out
}

func truncatePlain(s string, maxRunes int) string {
	clean := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	clean = strings.ReplaceAll(clean, "\x00", "")
	return truncateRunesUTF8(clean, maxRunes)
}

func truncateRunesUTF8(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i]
		}
		count++
	}
	return s
}

func (s *FleetStore) fleetPath(id string) (string, error) {
	if err := ValidateID(id); err != nil {
		return "", fmt.Errorf("%w: %w", ErrFleetInvalid, err)
	}
	if s.dir == "" {
		return "", nil
	}
	return filepath.Join(s.dir, id+".json"), nil
}

func cloneFleet(f Fleet) Fleet {
	cp := f
	if f.ExcludeRepos != nil {
		cp.ExcludeRepos = slices.Clone(f.ExcludeRepos)
	}
	if f.Repos != nil {
		cp.Repos = make([]FleetRepo, len(f.Repos))
		for i, r := range f.Repos {
			rc := r
			if r.Tags != nil {
				rc.Tags = slices.Clone(r.Tags)
			}
			cp.Repos[i] = rc
		}
	}
	return cp
}

func (s *FleetStore) readFileLocked(id string) (Fleet, bool, error) {
	p := filepath.Join(s.dir, id+".json")
	raw, err := atomicfile.ReadFileNoFollow(p, maxFleetBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Fleet{}, false, nil
		}
		return Fleet{}, false, fmt.Errorf("workspace: read fleet %q: %w", id, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return Fleet{}, false, fmt.Errorf("workspace: %w", atomicfile.ErrEmptyStateFile(p))
	}
	var f Fleet
	if err := json.Unmarshal(raw, &f); err != nil {
		return Fleet{}, false, fmt.Errorf("workspace: decode fleet %q: %w", id, err)
	}
	f.ID = id
	return f, true, nil
}

// Get loads a Fleet by ID.
func (s *FleetStore) Get(id string) (Fleet, error) {
	if s == nil {
		return Fleet{}, fmt.Errorf("%w: fleet store is nil", ErrFleetNotFound)
	}
	p, err := s.fleetPath(id)
	if err != nil {
		return Fleet{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p == "" {
		f, ok := s.mem[id]
		if !ok {
			return Fleet{}, fmt.Errorf("%w: %q", ErrFleetNotFound, id)
		}
		return cloneFleet(f), nil
	}
	f, ok, err := s.readFileLocked(id)
	if err != nil {
		return Fleet{}, err
	}
	if !ok {
		return Fleet{}, fmt.Errorf("%w: %q", ErrFleetNotFound, id)
	}
	return cloneFleet(f), nil
}

// List returns all persisted fleets sorted by ID.
func (s *FleetStore) List() ([]Fleet, error) {
	if s == nil {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Fleet
	if s.dir == "" {
		out = make([]Fleet, 0, len(s.mem))
		for _, f := range s.mem {
			out = append(out, cloneFleet(f))
		}
	} else {
		entries, err := os.ReadDir(s.dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil
			}
			return nil, fmt.Errorf("workspace: list fleets: %w", err)
		}
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
				continue
			}
			id := strings.TrimSuffix(ent.Name(), ".json")
			if ValidateID(id) != nil {
				continue
			}
			f, ok, rErr := s.readFileLocked(id)
			if rErr != nil || !ok {
				continue
			}
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// Count returns the number of persisted fleet definitions with valid IDs without decoding JSON payloads.
func (s *FleetStore) Count() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir == "" {
		return len(s.mem)
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return 0
	}
	count := 0
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(ent.Name(), ".json")
		if ValidateID(id) == nil {
			count++
		}
	}
	return count
}

// Upsert validates, normalizes, and atomically persists a Fleet definition.
func (s *FleetStore) Upsert(in Fleet) (Fleet, error) {
	if s == nil {
		return Fleet{}, errors.New("workspace: fleet store is nil")
	}
	p, err := s.fleetPath(in.ID)
	if err != nil {
		return Fleet{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.upsertLocked(p, in)
}

// Mutate atomically loads an existing Fleet (if present), applies fn, validates,
// and persists the result under the store mutex to prevent lost concurrent updates.
func (s *FleetStore) Mutate(id string, fn func(existing Fleet, existed bool) (Fleet, error)) (Fleet, error) {
	if s == nil {
		return Fleet{}, errors.New("workspace: fleet store is nil")
	}
	p, err := s.fleetPath(id)
	if err != nil {
		return Fleet{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var existing Fleet
	var existed bool
	if p == "" {
		existing, existed = s.mem[id]
		if existed {
			existing = cloneFleet(existing)
		}
	} else {
		existing, existed, err = s.readFileLocked(id)
		if err != nil {
			return Fleet{}, err
		}
	}
	next, err := fn(existing, existed)
	if err != nil {
		return Fleet{}, err
	}
	next.ID = id
	return s.upsertLocked(p, next)
}

func (s *FleetStore) upsertLocked(p string, in Fleet) (Fleet, error) {
	defaultRef := strings.TrimSpace(in.DefaultRef)
	if defaultRef != "" && !IsSafeGitRef(defaultRef) {
		return Fleet{}, fmt.Errorf("%w: unsafe default_ref %q", ErrFleetInvalid, defaultRef)
	}
	sourceOrg := strings.TrimSpace(in.SourceOrg)
	if sourceOrg != "" && (!fleetSegPattern.MatchString(sourceOrg) || strings.Contains(sourceOrg, "..")) {
		return Fleet{}, fmt.Errorf("%w: invalid source_org %q", ErrFleetInvalid, sourceOrg)
	}
	if len(in.Repos) > MaxReposPerFleet {
		return Fleet{}, fmt.Errorf("%w: repos count %d exceeds maximum %d", ErrFleetInvalid, len(in.Repos), MaxReposPerFleet)
	}

	seen := make(map[string]bool, len(in.Repos))
	seenWSID := make(map[string]string, len(in.Repos))
	repos := make([]FleetRepo, 0, len(in.Repos))
	for _, r := range in.Repos {
		norm, nErr := NormalizeFleetRepo(sourceOrg, r)
		if nErr != nil {
			return Fleet{}, nErr
		}
		key := strings.ToLower(norm.RepoURL)
		if seen[key] {
			continue
		}
		seen[key] = true
		if norm.WorkspaceID == "" {
			norm.WorkspaceID = FleetWorkspaceID(in.ID, norm.RepoURL)
		} else if err := ValidateID(norm.WorkspaceID); err != nil {
			return Fleet{}, fmt.Errorf("%w: invalid workspace_id %q for %s: %w", ErrFleetInvalid, norm.WorkspaceID, norm.Repo, err)
		}
		if prevRepo, dup := seenWSID[norm.WorkspaceID]; dup {
			return Fleet{}, fmt.Errorf("%w: duplicate workspace_id %q shared by %s and %s", ErrFleetInvalid, norm.WorkspaceID, prevRepo, norm.Repo)
		}
		seenWSID[norm.WorkspaceID] = norm.Repo
		repos = append(repos, norm)
	}
	sort.Slice(repos, func(i, j int) bool {
		return repos[i].Repo < repos[j].Repo
	})

	excludes := normalizeExcludeRepos(in.ExcludeRepos)
	now := s.nowFn().UTC()

	var existing Fleet
	var existed bool
	var err error
	if p == "" {
		existing, existed = s.mem[in.ID]
	} else {
		existing, existed, err = s.readFileLocked(in.ID)
		if err != nil {
			return Fleet{}, err
		}
	}
	if !existed {
		count := len(s.mem)
		if p != "" {
			entries, _ := os.ReadDir(s.dir)
			validIDs := make([]string, 0, len(entries))
			for _, ent := range entries {
				if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
					continue
				}
				id := strings.TrimSuffix(ent.Name(), ".json")
				if ValidateID(id) == nil {
					validIDs = append(validIDs, id)
				}
			}
			count = len(validIDs)
			if count >= MaxFleets {
				// Re-count readable records only when at cap so corrupt stray files never cause phantom quota exhaustion.
				readable := 0
				for _, id := range validIDs {
					if _, ok, rErr := s.readFileLocked(id); rErr == nil && ok {
						readable++
					}
				}
				count = readable
			}
		}
		if count >= MaxFleets {
			return Fleet{}, fmt.Errorf("%w: fleet count reached limit (%d)", ErrFleetInvalid, MaxFleets)
		}
	}

	createdAt := now
	if existed && !existing.CreatedAt.IsZero() {
		createdAt = existing.CreatedAt
	}
	f := Fleet{
		ID:              in.ID,
		Name:            truncatePlain(in.Name, 80),
		Description:     truncatePlain(in.Description, 400),
		SourceOrg:       sourceOrg,
		SourceQuery:     truncatePlain(in.SourceQuery, 120),
		IncludeArchived: in.IncludeArchived,
		ExcludeRepos:    excludes,
		DefaultRef:      defaultRef,
		Repos:           repos,
		CreatedAt:       createdAt,
		UpdatedAt:       now,
	}
	if f.Name == "" {
		f.Name = f.ID
	}

	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return Fleet{}, fmt.Errorf("workspace: encode fleet %q: %w", f.ID, err)
	}
	if len(raw) > maxFleetBytes {
		return Fleet{}, fmt.Errorf("%w: fleet JSON exceeds %d byte limit", ErrFleetInvalid, maxFleetBytes)
	}
	if p == "" {
		s.mem[f.ID] = cloneFleet(f)
		return cloneFleet(f), nil
	}
	if err := atomicfile.WriteFile0600(p, raw); err != nil {
		return Fleet{}, err
	}
	return cloneFleet(f), nil
}

// Delete removes a persisted Fleet definition (leaving synced bare mirrors and baselines untouched).
func (s *FleetStore) Delete(id string) error {
	if s == nil {
		return fmt.Errorf("%w: fleet store is nil", ErrFleetNotFound)
	}
	p, err := s.fleetPath(id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p == "" {
		if _, ok := s.mem[id]; !ok {
			return fmt.Errorf("%w: %q", ErrFleetNotFound, id)
		}
		delete(s.mem, id)
		return nil
	}
	if err := os.Remove(p); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %q", ErrFleetNotFound, id)
		}
		return fmt.Errorf("workspace: remove fleet %q: %w", id, err)
	}
	return atomicfile.SyncDir(s.dir)
}
