package workspace

import (
	"crypto/rand"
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

	"github.com/dervgen/graft-client/internal/atomicfile"
)

const (
	// MaxReviewCampaigns bounds the number of persisted review campaigns.
	MaxReviewCampaigns = 64
	// MaxReviewFindings bounds the number of findings tracked inside one campaign.
	MaxReviewFindings = 500
	maxReviewBytes    = 2 << 20 // 2 MiB
)

var (
	// ErrReviewNotFound indicates the requested review campaign or finding does not exist.
	ErrReviewNotFound = errors.New("workspace: review campaign not found")
	// ErrReviewInvalid indicates malformed review campaign input or quota overflow.
	ErrReviewInvalid = errors.New("workspace: invalid review campaign")

	findingIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// ReviewRepoEntry tracks per-repository audit progress and reviewed commit SHA.
type ReviewRepoEntry struct {
	Repo         string    `json:"repo"`
	WorkspaceID  string    `json:"workspace_id,omitempty"`
	Status       string    `json:"status"` // pending|in_progress|reviewed|skipped|blocked
	ReviewedSHA  string    `json:"reviewed_sha,omitempty"`
	LatestSHA    string    `json:"latest_sha,omitempty"`
	Summary      string    `json:"summary,omitempty"`
	ReviewerNote string    `json:"reviewer_note,omitempty"`
	Tags         []string  `json:"tags,omitempty"`
	UpdatedAt    time.Time `json:"updated_at,omitzero"`
}

// ReviewFinding captures one structured audit finding tied to repository evidence.
type ReviewFinding struct {
	ID             string    `json:"id"`
	Repo           string    `json:"repo"`
	WorkspaceID    string    `json:"workspace_id,omitempty"`
	Severity       string    `json:"severity"` // P0|P1|P2|P3
	Category       string    `json:"category"` // arch|security|quality|debt|docs|deps|perf|test
	Path           string    `json:"path,omitempty"`
	Line           int       `json:"line,omitempty"`
	Title          string    `json:"title"`
	Evidence       string    `json:"evidence,omitempty"`
	Recommendation string    `json:"recommendation,omitempty"`
	Status         string    `json:"status"` // open|fixed|wontfix|issue_filed
	IssueURL       string    `json:"issue_url,omitempty"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// ReviewCampaign persists cross-conversation, cross-repo audit state outside git working trees.
type ReviewCampaign struct {
	ID        string            `json:"id"`
	Title     string            `json:"title"`
	Goal      string            `json:"goal,omitempty"`
	FleetID   string            `json:"fleet_id,omitempty"`
	Repos     []ReviewRepoEntry `json:"repos,omitempty"`
	Findings  []ReviewFinding   `json:"findings,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
	UpdatedAt time.Time         `json:"updated_at"`
}

// ReviewRepoUpdate specifies partial updates for one repository entry in a campaign.
type ReviewRepoUpdate struct {
	WorkspaceID  *string
	Status       *string
	ReviewedSHA  *string
	LatestSHA    *string
	Summary      *string
	ReviewerNote *string
	Tags         *[]string
}

// ReviewBatchItem describes one pending or drifted repository returned by NextBatch.
type ReviewBatchItem struct {
	Repo           string   `json:"repo"`
	WorkspaceID    string   `json:"workspace_id,omitempty"`
	Status         string   `json:"status"`
	ReviewedSHA    string   `json:"reviewed_sha,omitempty"`
	LatestSHA      string   `json:"latest_sha,omitempty"`
	Drifted        bool     `json:"drifted,omitempty"`
	DriftedFromSHA string   `json:"drifted_from_sha,omitempty"`
	Tags           []string `json:"tags,omitempty"`
}

// ReviewSummary provides a compact cross-repo rollup that fits comfortably in one LLM turn.
type ReviewSummary struct {
	ID                 string                    `json:"id"`
	Title              string                    `json:"title"`
	FleetID            string                    `json:"fleet_id,omitempty"`
	TotalRepos         int                       `json:"total_repos"`
	StatusCounts       map[string]int            `json:"status_counts"`
	DriftedCount       int                       `json:"drifted_count"`
	DriftedRepos       []string                  `json:"drifted_repos,omitempty"`
	TotalFindings      int                       `json:"total_findings"`
	OpenFindings       int                       `json:"open_findings"`
	SeverityCounts     map[string]int            `json:"severity_counts"`
	OpenSeverityCounts map[string]int            `json:"open_severity_counts,omitempty"`
	CategoryCounts     map[string]int            `json:"category_counts"`
	SeverityByCategory map[string]map[string]int `json:"severity_by_category,omitempty"`
	OpenP0P1           []ReviewFinding           `json:"open_p0_p1,omitempty"`
	UpdatedAt          time.Time                 `json:"updated_at"`
}

// ReviewStore persists review campaigns atomically under <DataDir>/state/reviews/<id>.json
// (or in memory when dir is empty).
type ReviewStore struct {
	mu    sync.Mutex
	dir   string
	mem   map[string]ReviewCampaign
	nowFn func() time.Time
}

// NewReviewStore initializes a ReviewStore backed by dir (or memory-only if dir == "").
func NewReviewStore(dir string) (*ReviewStore, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed != "" {
		if err := os.MkdirAll(trimmed, 0o700); err != nil {
			return nil, fmt.Errorf("workspace: mkdir reviews dir: %w", err)
		}
	}
	return &ReviewStore{
		dir:   trimmed,
		mem:   make(map[string]ReviewCampaign),
		nowFn: func() time.Time { return time.Now().UTC() },
	}, nil
}

func isValidReviewRepoStatus(s string) bool {
	switch s {
	case "pending", "in_progress", "reviewed", "skipped", "blocked":
		return true
	default:
		return false
	}
}

func isValidFindingSeverity(s string) bool {
	switch s {
	case "P0", "P1", "P2", "P3":
		return true
	default:
		return false
	}
}

func isValidFindingCategory(s string) bool {
	switch s {
	case "arch", "security", "quality", "debt", "docs", "deps", "perf", "test":
		return true
	default:
		return false
	}
}

func isValidFindingStatus(s string) bool {
	switch s {
	case "open", "fixed", "wontfix", "issue_filed":
		return true
	default:
		return false
	}
}

func validateOptionalHTTPURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: invalid issue_url %q", ErrReviewInvalid, raw)
	}
	if !strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http") {
		return "", fmt.Errorf("%w: issue_url must use https or http scheme", ErrReviewInvalid)
	}
	if u.Host == "" || u.User != nil {
		return "", fmt.Errorf("%w: invalid issue_url host/credentials", ErrReviewInvalid)
	}
	return trimmed, nil
}

func (s *ReviewStore) reviewPath(id string) (string, error) {
	if err := ValidateID(id); err != nil {
		return "", fmt.Errorf("%w: %w", ErrReviewInvalid, err)
	}
	if s.dir == "" {
		return "", nil
	}
	return filepath.Join(s.dir, id+".json"), nil
}

func cloneCampaign(c ReviewCampaign) ReviewCampaign {
	cp := c
	if c.Repos != nil {
		cp.Repos = make([]ReviewRepoEntry, len(c.Repos))
		for i, r := range c.Repos {
			rc := r
			if r.Tags != nil {
				rc.Tags = slices.Clone(r.Tags)
			}
			cp.Repos[i] = rc
		}
	}
	if c.Findings != nil {
		cp.Findings = slices.Clone(c.Findings)
	}
	return cp
}

func (s *ReviewStore) readLocked(id string) (ReviewCampaign, bool, error) {
	p := filepath.Join(s.dir, id+".json")
	raw, err := atomicfile.ReadFileNoFollow(p, maxReviewBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ReviewCampaign{}, false, nil
		}
		return ReviewCampaign{}, false, fmt.Errorf("workspace: read review %q: %w", id, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return ReviewCampaign{}, false, fmt.Errorf("workspace: %w", atomicfile.ErrEmptyStateFile(p))
	}
	var c ReviewCampaign
	if err := json.Unmarshal(raw, &c); err != nil {
		return ReviewCampaign{}, false, fmt.Errorf("workspace: decode review %q: %w", id, err)
	}
	c.ID = id
	return c, true, nil
}

func (s *ReviewStore) saveLocked(p string, c ReviewCampaign) error {
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("workspace: encode review %q: %w", c.ID, err)
	}
	if len(raw) > maxReviewBytes {
		return fmt.Errorf("%w: review campaign exceeds %d byte limit", ErrReviewInvalid, maxReviewBytes)
	}
	if p == "" {
		s.mem[c.ID] = cloneCampaign(c)
		return nil
	}
	return atomicfile.WriteFile0600(p, raw)
}

// Get loads a ReviewCampaign by ID.
func (s *ReviewStore) Get(id string) (ReviewCampaign, error) {
	if s == nil {
		return ReviewCampaign{}, fmt.Errorf("%w: review store is nil", ErrReviewNotFound)
	}
	p, err := s.reviewPath(id)
	if err != nil {
		return ReviewCampaign{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p == "" {
		c, ok := s.mem[id]
		if !ok {
			return ReviewCampaign{}, fmt.Errorf("%w: %q", ErrReviewNotFound, id)
		}
		return cloneCampaign(c), nil
	}
	c, ok, err := s.readLocked(id)
	if err != nil {
		return ReviewCampaign{}, err
	}
	if !ok {
		return ReviewCampaign{}, fmt.Errorf("%w: %q", ErrReviewNotFound, id)
	}
	return cloneCampaign(c), nil
}

// List returns all review campaigns sorted by ID.
func (s *ReviewStore) List() ([]ReviewCampaign, error) {
	if s == nil {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []ReviewCampaign
	if s.dir == "" {
		out = make([]ReviewCampaign, 0, len(s.mem))
		for _, c := range s.mem {
			out = append(out, cloneCampaign(c))
		}
	} else {
		entries, err := os.ReadDir(s.dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil
			}
			return nil, fmt.Errorf("workspace: list reviews: %w", err)
		}
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
				continue
			}
			id := strings.TrimSuffix(ent.Name(), ".json")
			if ValidateID(id) != nil {
				continue
			}
			c, ok, rErr := s.readLocked(id)
			if rErr != nil || !ok {
				continue
			}
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// Count returns the total number of persisted review campaigns with valid IDs without decoding JSON payloads.
func (s *ReviewStore) Count() int {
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

// Create creates a new review campaign, failing if id already exists or quota is reached.
func (s *ReviewStore) Create(in ReviewCampaign) (ReviewCampaign, error) {
	if s == nil {
		return ReviewCampaign{}, errors.New("workspace: review store is nil")
	}
	p, err := s.reviewPath(in.ID)
	if err != nil {
		return ReviewCampaign{}, err
	}
	if in.FleetID != "" {
		if err := ValidateID(in.FleetID); err != nil {
			return ReviewCampaign{}, fmt.Errorf("%w: invalid fleet_id %q", ErrReviewInvalid, in.FleetID)
		}
	}
	title := truncatePlain(in.Title, 120)
	if title == "" {
		title = in.ID
	}

	if len(in.Findings) > 0 {
		return ReviewCampaign{}, fmt.Errorf("%w: initial findings are not accepted on create; use UpsertFinding", ErrReviewInvalid)
	}
	if len(in.Repos) > MaxReposPerFleet {
		return ReviewCampaign{}, fmt.Errorf("%w: repos count %d exceeds maximum %d", ErrReviewInvalid, len(in.Repos), MaxReposPerFleet)
	}

	seen := make(map[string]bool, len(in.Repos))
	repos := make([]ReviewRepoEntry, 0, len(in.Repos))
	for _, r := range in.Repos {
		key := strings.TrimSpace(r.Repo)
		if key == "" {
			continue
		}
		low := strings.ToLower(key)
		if seen[low] {
			continue
		}
		seen[low] = true
		wsID := strings.TrimSpace(r.WorkspaceID)
		if wsID != "" {
			if err := ValidateID(wsID); err != nil {
				return ReviewCampaign{}, fmt.Errorf("%w: invalid workspace_id %q for %s", ErrReviewInvalid, wsID, key)
			}
		}
		status := strings.ToLower(strings.TrimSpace(r.Status))
		if status == "" {
			status = "pending"
		}
		if !isValidReviewRepoStatus(status) {
			return ReviewCampaign{}, fmt.Errorf("%w: invalid repo status %q", ErrReviewInvalid, r.Status)
		}
		repos = append(repos, ReviewRepoEntry{
			Repo:         key,
			WorkspaceID:  wsID,
			Status:       status,
			ReviewedSHA:  strings.TrimSpace(r.ReviewedSHA),
			LatestSHA:    strings.TrimSpace(r.LatestSHA),
			Summary:      truncatePlain(r.Summary, 512),
			ReviewerNote: truncatePlain(r.ReviewerNote, 512),
			Tags:         normalizeFleetTags(r.Tags),
		})
	}
	sort.Slice(repos, func(i, j int) bool {
		return repos[i].Repo < repos[j].Repo
	})

	now := s.nowFn().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if p == "" {
		if _, exists := s.mem[in.ID]; exists {
			return ReviewCampaign{}, fmt.Errorf("%w: review %q already exists", ErrReviewInvalid, in.ID)
		}
		if len(s.mem) >= MaxReviewCampaigns {
			return ReviewCampaign{}, fmt.Errorf("%w: review campaign limit reached (%d)", ErrReviewInvalid, MaxReviewCampaigns)
		}
	} else {
		_, exists, rErr := s.readLocked(in.ID)
		if rErr != nil {
			return ReviewCampaign{}, rErr
		}
		if exists {
			return ReviewCampaign{}, fmt.Errorf("%w: review %q already exists", ErrReviewInvalid, in.ID)
		}
		entries, err := os.ReadDir(s.dir)
		if err != nil {
			return ReviewCampaign{}, fmt.Errorf("workspace: read reviews dir: %w", err)
		}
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
		count := len(validIDs)
		if count >= MaxReviewCampaigns {
			readable := 0
			for _, id := range validIDs {
				if _, ok, rErr := s.readLocked(id); rErr == nil && ok {
					readable++
				}
			}
			count = readable
		}
		if count >= MaxReviewCampaigns {
			return ReviewCampaign{}, fmt.Errorf("%w: review campaign limit reached (%d)", ErrReviewInvalid, MaxReviewCampaigns)
		}
	}

	c := ReviewCampaign{
		ID:        in.ID,
		Title:     title,
		Goal:      truncatePlain(in.Goal, 2048),
		FleetID:   in.FleetID,
		Repos:     repos,
		Findings:  []ReviewFinding{},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.saveLocked(p, c); err != nil {
		return ReviewCampaign{}, err
	}
	return cloneCampaign(c), nil
}

// Delete removes a review campaign.
func (s *ReviewStore) Delete(id string) error {
	if s == nil {
		return fmt.Errorf("%w: review store is nil", ErrReviewNotFound)
	}
	p, err := s.reviewPath(id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p == "" {
		if _, ok := s.mem[id]; !ok {
			return fmt.Errorf("%w: %q", ErrReviewNotFound, id)
		}
		delete(s.mem, id)
		return nil
	}
	if err := os.Remove(p); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %q", ErrReviewNotFound, id)
		}
		return fmt.Errorf("workspace: remove review %q: %w", id, err)
	}
	return atomicfile.SyncDir(s.dir)
}

func (s *ReviewStore) loadForMutationLocked(id, p string) (ReviewCampaign, error) {
	if p == "" {
		c, ok := s.mem[id]
		if !ok {
			return ReviewCampaign{}, fmt.Errorf("%w: %q", ErrReviewNotFound, id)
		}
		return cloneCampaign(c), nil
	}
	c, ok, err := s.readLocked(id)
	if err != nil {
		return ReviewCampaign{}, err
	}
	if !ok {
		return ReviewCampaign{}, fmt.Errorf("%w: %q", ErrReviewNotFound, id)
	}
	return c, nil
}

// UpdateRepo updates (or inserts) a repository progress record inside a review campaign.
func (s *ReviewStore) UpdateRepo(id, repoKey string, upd ReviewRepoUpdate) (ReviewCampaign, error) {
	if s == nil {
		return ReviewCampaign{}, fmt.Errorf("%w: review store is nil", ErrReviewNotFound)
	}
	p, err := s.reviewPath(id)
	if err != nil {
		return ReviewCampaign{}, err
	}
	repoKey = strings.TrimSpace(repoKey)
	if repoKey == "" {
		return ReviewCampaign{}, fmt.Errorf("%w: repo is required", ErrReviewInvalid)
	}
	if upd.Status != nil {
		st := strings.ToLower(strings.TrimSpace(*upd.Status))
		if !isValidReviewRepoStatus(st) {
			return ReviewCampaign{}, fmt.Errorf("%w: invalid repo status %q", ErrReviewInvalid, *upd.Status)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.loadForMutationLocked(id, p)
	if err != nil {
		return ReviewCampaign{}, err
	}
	now := s.nowFn().UTC()
	idx := -1
	for i := range c.Repos {
		if strings.EqualFold(c.Repos[i].Repo, repoKey) {
			idx = i
			break
		}
	}
	if idx < 0 {
		if len(c.Repos) >= MaxReposPerFleet {
			return ReviewCampaign{}, fmt.Errorf("%w: campaign repo limit reached (%d)", ErrReviewInvalid, MaxReposPerFleet)
		}
		c.Repos = append(c.Repos, ReviewRepoEntry{Repo: repoKey, Status: "pending"})
		idx = len(c.Repos) - 1
	}
	entry := &c.Repos[idx]
	if upd.WorkspaceID != nil {
		wsID := strings.TrimSpace(*upd.WorkspaceID)
		if wsID != "" {
			if err := ValidateID(wsID); err != nil {
				return ReviewCampaign{}, fmt.Errorf("%w: invalid workspace_id %q", ErrReviewInvalid, wsID)
			}
		}
		entry.WorkspaceID = wsID
	}
	if upd.Status != nil {
		entry.Status = strings.ToLower(strings.TrimSpace(*upd.Status))
	}
	if upd.ReviewedSHA != nil {
		entry.ReviewedSHA = strings.TrimSpace(*upd.ReviewedSHA)
	}
	if upd.LatestSHA != nil {
		entry.LatestSHA = strings.TrimSpace(*upd.LatestSHA)
	}
	if upd.Summary != nil {
		entry.Summary = truncatePlain(*upd.Summary, 1024)
	}
	if upd.ReviewerNote != nil {
		entry.ReviewerNote = truncatePlain(*upd.ReviewerNote, 1024)
	}
	if upd.Tags != nil {
		entry.Tags = normalizeFleetTags(*upd.Tags)
	}
	entry.UpdatedAt = now
	sort.Slice(c.Repos, func(i, j int) bool {
		return c.Repos[i].Repo < c.Repos[j].Repo
	})
	c.UpdatedAt = now
	if err := s.saveLocked(p, c); err != nil {
		return ReviewCampaign{}, err
	}
	return cloneCampaign(c), nil
}

func generateFindingID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("f_%x", time.Now().UTC().UnixNano())
	}
	return "f_" + hex.EncodeToString(b[:])
}

// UpsertFinding adds or updates a structured finding inside a review campaign.
func (s *ReviewStore) UpsertFinding(id string, f ReviewFinding) (ReviewFinding, error) {
	if s == nil {
		return ReviewFinding{}, fmt.Errorf("%w: review store is nil", ErrReviewNotFound)
	}
	p, err := s.reviewPath(id)
	if err != nil {
		return ReviewFinding{}, err
	}
	repo := strings.TrimSpace(f.Repo)
	title := truncatePlain(f.Title, 180)
	if repo == "" || title == "" {
		return ReviewFinding{}, fmt.Errorf("%w: repo and title are required", ErrReviewInvalid)
	}
	sev := strings.ToUpper(strings.TrimSpace(f.Severity))
	if sev == "" {
		sev = "P2"
	}
	if !isValidFindingSeverity(sev) {
		return ReviewFinding{}, fmt.Errorf("%w: invalid severity %q (expected P0, P1, P2, or P3)", ErrReviewInvalid, f.Severity)
	}
	cat := strings.ToLower(strings.TrimSpace(f.Category))
	if cat == "" {
		cat = "quality"
	}
	if !isValidFindingCategory(cat) {
		return ReviewFinding{}, fmt.Errorf("%w: invalid category %q", ErrReviewInvalid, f.Category)
	}
	status := strings.ToLower(strings.TrimSpace(f.Status))
	if status == "" {
		status = "open"
	}
	if !isValidFindingStatus(status) {
		return ReviewFinding{}, fmt.Errorf("%w: invalid finding status %q", ErrReviewInvalid, f.Status)
	}
	issueURL, err := validateOptionalHTTPURL(f.IssueURL)
	if err != nil {
		return ReviewFinding{}, err
	}
	fid := strings.TrimSpace(f.ID)
	autoGeneratedID := false
	if fid == "" {
		fid = generateFindingID()
		autoGeneratedID = true
	} else if !findingIDPattern.MatchString(fid) {
		return ReviewFinding{}, fmt.Errorf("%w: invalid finding_id %q (expected ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$)", ErrReviewInvalid, fid)
	}
	wsID := strings.TrimSpace(f.WorkspaceID)
	if wsID != "" {
		if err := ValidateID(wsID); err != nil {
			return ReviewFinding{}, fmt.Errorf("%w: invalid workspace_id %q", ErrReviewInvalid, wsID)
		}
	}
	if f.Line < 0 {
		f.Line = 0
	}

	now := s.nowFn().UTC()
	clean := ReviewFinding{
		ID:             fid,
		Repo:           repo,
		WorkspaceID:    wsID,
		Severity:       sev,
		Category:       cat,
		Path:           truncatePlain(f.Path, 240),
		Line:           f.Line,
		Title:          title,
		Evidence:       truncateRunesUTF8(strings.TrimSpace(strings.ReplaceAll(f.Evidence, "\x00", "")), 1024),
		Recommendation: truncateRunesUTF8(strings.TrimSpace(strings.ReplaceAll(f.Recommendation, "\x00", "")), 1024),
		Status:         status,
		IssueURL:       issueURL,
		UpdatedAt:      now,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.loadForMutationLocked(id, p)
	if err != nil {
		return ReviewFinding{}, err
	}
	if autoGeneratedID {
		for attempt := 0; attempt < 8; attempt++ {
			collision := false
			for i := range c.Findings {
				if c.Findings[i].ID == clean.ID {
					collision = true
					break
				}
			}
			if !collision {
				break
			}
			clean.ID = generateFindingID()
		}
	}
	found := false
	for i := range c.Findings {
		if c.Findings[i].ID == clean.ID {
			if autoGeneratedID {
				return ReviewFinding{}, fmt.Errorf("%w: failed to allocate unique finding ID", ErrReviewInvalid)
			}
			c.Findings[i] = clean
			found = true
			break
		}
	}
	if !found {
		if len(c.Findings) >= MaxReviewFindings {
			return ReviewFinding{}, fmt.Errorf("%w: finding limit reached (%d)", ErrReviewInvalid, MaxReviewFindings)
		}
		c.Findings = append(c.Findings, clean)
	}
	c.UpdatedAt = now
	if err := s.saveLocked(p, c); err != nil {
		return ReviewFinding{}, err
	}
	return clean, nil
}

// DeleteFinding removes a finding by ID from a review campaign.
func (s *ReviewStore) DeleteFinding(id, findingID string) error {
	if s == nil {
		return fmt.Errorf("%w: review store is nil", ErrReviewNotFound)
	}
	p, err := s.reviewPath(id)
	if err != nil {
		return err
	}
	findingID = strings.TrimSpace(findingID)
	if findingID == "" {
		return fmt.Errorf("%w: finding_id is required", ErrReviewInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.loadForMutationLocked(id, p)
	if err != nil {
		return err
	}
	idx := -1
	for i := range c.Findings {
		if c.Findings[i].ID == findingID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("%w: finding %q", ErrReviewNotFound, findingID)
	}
	c.Findings = append(c.Findings[:idx], c.Findings[idx+1:]...)
	c.UpdatedAt = s.nowFn().UTC()
	return s.saveLocked(p, c)
}

func resolveLatestSHA(entry ReviewRepoEntry, latestByKey map[string]string) string {
	if len(latestByKey) > 0 {
		if sha := strings.TrimSpace(latestByKey[strings.ToLower(entry.Repo)]); sha != "" {
			return sha
		}
		if entry.WorkspaceID != "" {
			if sha := strings.TrimSpace(latestByKey[entry.WorkspaceID]); sha != "" {
				return sha
			}
		}
	}
	return strings.TrimSpace(entry.LatestSHA)
}

func isRepoDrifted(entry ReviewRepoEntry, latestSHA string) bool {
	return entry.Status == "reviewed" && entry.ReviewedSHA != "" && latestSHA != "" && !strings.EqualFold(entry.ReviewedSHA, latestSHA)
}

// BuildReviewSummary computes a compact rollup across repositories and findings.
func BuildReviewSummary(c ReviewCampaign, latestByKey map[string]string) ReviewSummary {
	statusCounts := map[string]int{
		"pending":     0,
		"in_progress": 0,
		"reviewed":    0,
		"skipped":     0,
		"blocked":     0,
	}
	sevCounts := map[string]int{"P0": 0, "P1": 0, "P2": 0, "P3": 0}
	openSevCounts := map[string]int{"P0": 0, "P1": 0, "P2": 0, "P3": 0}
	catCounts := make(map[string]int)
	sevByCat := make(map[string]map[string]int)
	var drifted []string

	for _, r := range c.Repos {
		statusCounts[r.Status]++
		latest := resolveLatestSHA(r, latestByKey)
		if isRepoDrifted(r, latest) {
			drifted = append(drifted, r.Repo)
		}
	}
	sort.Strings(drifted)

	openCount := 0
	var openP0P1 []ReviewFinding
	for _, f := range c.Findings {
		sevCounts[f.Severity]++
		catCounts[f.Category]++
		if sevByCat[f.Severity] == nil {
			sevByCat[f.Severity] = make(map[string]int)
		}
		sevByCat[f.Severity][f.Category]++
		if f.Status == "open" {
			openCount++
			openSevCounts[f.Severity]++
			if f.Severity == "P0" || f.Severity == "P1" {
				openP0P1 = append(openP0P1, f)
			}
		}
	}
	sort.Slice(openP0P1, func(i, j int) bool {
		if openP0P1[i].Severity != openP0P1[j].Severity {
			return openP0P1[i].Severity < openP0P1[j].Severity
		}
		if openP0P1[i].Repo != openP0P1[j].Repo {
			return openP0P1[i].Repo < openP0P1[j].Repo
		}
		return openP0P1[i].ID < openP0P1[j].ID
	})
	if len(openP0P1) > 25 {
		openP0P1 = openP0P1[:25]
	}

	return ReviewSummary{
		ID:                 c.ID,
		Title:              c.Title,
		FleetID:            c.FleetID,
		TotalRepos:         len(c.Repos),
		StatusCounts:       statusCounts,
		DriftedCount:       len(drifted),
		DriftedRepos:       drifted,
		TotalFindings:      len(c.Findings),
		OpenFindings:       openCount,
		SeverityCounts:     sevCounts,
		OpenSeverityCounts: openSevCounts,
		CategoryCounts:     catCounts,
		SeverityByCategory: sevByCat,
		OpenP0P1:           openP0P1,
		UpdatedAt:          c.UpdatedAt,
	}
}

// SelectNextReviewBatch returns up to batchSize repositories needing review, prioritizing
// drifted -> in_progress -> pending.
func SelectNextReviewBatch(c ReviewCampaign, batchSize int, latestByKey map[string]string, tagFilter string) []ReviewBatchItem {
	if batchSize <= 0 {
		batchSize = 5
	}
	if batchSize > 10 {
		batchSize = 10
	}
	tagFilter = strings.ToLower(strings.TrimSpace(tagFilter))

	type candidate struct {
		prio int
		item ReviewBatchItem
	}
	var cands []candidate
	for _, r := range c.Repos {
		if tagFilter != "" && !slices.Contains(r.Tags, tagFilter) {
			continue
		}
		latest := resolveLatestSHA(r, latestByKey)
		drifted := isRepoDrifted(r, latest)
		var prio int
		switch {
		case drifted:
			prio = 0
		case r.Status == "in_progress":
			prio = 1
		case r.Status == "pending":
			prio = 2
		default:
			continue
		}
		item := ReviewBatchItem{
			Repo:        r.Repo,
			WorkspaceID: r.WorkspaceID,
			Status:      r.Status,
			ReviewedSHA: r.ReviewedSHA,
			LatestSHA:   latest,
			Drifted:     drifted,
			Tags:        slices.Clone(r.Tags),
		}
		if drifted {
			item.DriftedFromSHA = r.ReviewedSHA
		}
		cands = append(cands, candidate{prio: prio, item: item})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].prio != cands[j].prio {
			return cands[i].prio < cands[j].prio
		}
		return cands[i].item.Repo < cands[j].item.Repo
	})
	if len(cands) > batchSize {
		cands = cands[:batchSize]
	}
	out := make([]ReviewBatchItem, 0, len(cands))
	for _, cand := range cands {
		out = append(out, cand.item)
	}
	return out
}

// RenderReviewMarkdown renders a full Markdown audit report suitable for export or issues.
func RenderReviewMarkdown(c ReviewCampaign, latestByKey map[string]string) string {
	sum := BuildReviewSummary(c, latestByKey)
	var b strings.Builder
	fmt.Fprintf(&b, "# Review Report: %s (`%s`)\n\n", escapeMDInline(c.Title), escapeMDCode(c.ID))
	if c.FleetID != "" {
		fmt.Fprintf(&b, "- **Fleet**: `%s`\n", escapeMDCode(c.FleetID))
	}
	if c.Goal != "" {
		fmt.Fprintf(&b, "- **Goal**: %s\n", escapeMDInline(c.Goal))
	}
	fmt.Fprintf(&b, "- **Updated**: %s\n", c.UpdatedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Coverage**: %d repos (reviewed=%d, in_progress=%d, pending=%d, skipped=%d, blocked=%d, drifted=%d)\n",
		sum.TotalRepos,
		sum.StatusCounts["reviewed"],
		sum.StatusCounts["in_progress"],
		sum.StatusCounts["pending"],
		sum.StatusCounts["skipped"],
		sum.StatusCounts["blocked"],
		sum.DriftedCount,
	)
	fmt.Fprintf(&b, "- **Findings**: %d total (%d open) — P0=%d, P1=%d, P2=%d, P3=%d\n\n",
		sum.TotalFindings, sum.OpenFindings,
		sum.SeverityCounts["P0"], sum.SeverityCounts["P1"], sum.SeverityCounts["P2"], sum.SeverityCounts["P3"],
	)

	if len(sum.DriftedRepos) > 0 {
		b.WriteString("## Drifted Repositories (Re-review Recommended)\n\n")
		for _, r := range sum.DriftedRepos {
			fmt.Fprintf(&b, "- `%s`\n", escapeMDCode(r))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Repository Matrix\n\n")
	b.WriteString("| Repo | Workspace | Status | Reviewed SHA | Latest SHA | Summary |\n")
	b.WriteString("|---|---|---|---|---|---|\n")
	for _, r := range c.Repos {
		latest := resolveLatestSHA(r, latestByKey)
		st := r.Status
		if isRepoDrifted(r, latest) {
			st += " (drifted)"
		}
		revShort := shortSHA(r.ReviewedSHA)
		latShort := shortSHA(latest)
		summary := escapeMDTableCell(r.Summary)
		fmt.Fprintf(&b, "| `%s` | `%s` | %s | `%s` | `%s` | %s |\n",
			escapeMDCodeTableCell(r.Repo),
			escapeMDCodeTableCell(r.WorkspaceID),
			escapeMDTableCell(st),
			escapeMDCode(revShort),
			escapeMDCode(latShort),
			summary)
	}
	b.WriteString("\n")

	b.WriteString("## Findings\n\n")
	if len(c.Findings) == 0 {
		b.WriteString("_No findings recorded yet._\n")
		return b.String()
	}
	bySev := map[string][]ReviewFinding{}
	for _, f := range c.Findings {
		bySev[f.Severity] = append(bySev[f.Severity], f)
	}
	for _, sev := range []string{"P0", "P1", "P2", "P3"} {
		items := bySev[sev]
		if len(items) == 0 {
			continue
		}
		sort.Slice(items, func(i, j int) bool {
			if items[i].Repo != items[j].Repo {
				return items[i].Repo < items[j].Repo
			}
			return items[i].ID < items[j].ID
		})
		fmt.Fprintf(&b, "### %s (%d)\n\n", sev, len(items))
		for _, f := range items {
			loc := ""
			if f.Path != "" {
				loc = f.Path
				if f.Line > 0 {
					loc = fmt.Sprintf("%s:%d", loc, f.Line)
				}
			}
			fmt.Fprintf(&b, "- **[%s] `%s` (%s / %s)**: %s",
				escapeMDInline(f.ID),
				escapeMDCode(f.Repo),
				escapeMDInline(f.Category),
				escapeMDInline(f.Status),
				escapeMDInline(f.Title))
			if loc != "" {
				fmt.Fprintf(&b, " — `%s`", escapeMDCode(loc))
			}
			b.WriteString("\n")
			if f.Evidence != "" {
				fmt.Fprintf(&b, "  - Evidence: %s\n", escapeMDInline(f.Evidence))
			}
			if f.Recommendation != "" {
				fmt.Fprintf(&b, "  - Recommendation: %s\n", escapeMDInline(f.Recommendation))
			}
			if f.IssueURL != "" {
				fmt.Fprintf(&b, "  - Issue: %s\n", escapeMDIssueURL(f.IssueURL))
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

func escapeMDInline(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	r := strings.NewReplacer(
		"<", "&lt;",
		">", "&gt;",
		"[", "\\[",
		"]", "\\]",
		"`", "\\`",
	)
	return r.Replace(s)
}

func escapeMDCode(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.ReplaceAll(s, "`", "'")
}

func escapeMDCodeTableCell(s string) string {
	s = escapeMDCode(s)
	s = strings.ReplaceAll(s, "\\", "\\\\")
	return strings.ReplaceAll(s, "|", "\\|")
}

func escapeMDTableCell(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = escapeMDInline(s)
	return strings.ReplaceAll(s, "|", "\\|")
}

func escapeMDIssueURL(raw string) string {
	trimmed := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(raw, "\r", ""), "\n", ""))
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://") {
		return escapeMDInline(trimmed)
	}
	return "`" + escapeMDCode(trimmed) + "`"
}

func shortSHA(sha string) string {
	sha = strings.TrimSpace(sha)
	if len(sha) > 10 {
		return sha[:10]
	}
	if sha == "" {
		return "-"
	}
	return sha
}
