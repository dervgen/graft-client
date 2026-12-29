package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/gitx"
)

const (
	headSnapshotStateFile = "state.json"
	headSnapshotStateVer  = 1
)

// ErrHeadSnapshotNotFound indicates the requested SHA-keyed HEAD snapshot does not exist.
var ErrHeadSnapshotNotFound = errors.New("sandbox: head snapshot not found")

// HeadSnapshotRecord tracks one immutable SHA-keyed read-only HEAD checkout inside
// <DataDir>/sandbox/heads/<alias>/<sha>/.
type HeadSnapshotRecord struct {
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at,omitzero"`
	Alias      string    `json:"alias"`
	Repo       string    `json:"repo"`
	SHA        string    `json:"sha"`
	Root       string    `json:"root"`
	RefCount   int       `json:"ref_count"`
	SizeBytes  int64     `json:"size_bytes,omitempty"`
	Pinned     bool      `json:"pinned,omitempty"`
}

func (r HeadSnapshotRecord) activityTime() time.Time {
	if !r.LastUsedAt.IsZero() {
		return r.LastUsedAt
	}
	return r.CreatedAt
}

type persistedHeadSnapshotState struct {
	Current map[string]string    `json:"current"`
	Records []HeadSnapshotRecord `json:"records"`
	Version int                  `json:"version"`
}

type repoLockEntry struct {
	mu   sync.Mutex
	refs int
}

// HeadSnapshotStore manages immutable SHA-keyed read-only HEAD snapshots (RFC-0026).
// Refreshing a repository's HEAD always materializes a brand-new <alias>/<new_sha>/
// directory and atomically flips Current[alias] without ever mutating an existing
// SHA directory that active readers or worktrees may still reference.
type HeadSnapshotStore struct {
	layout    *SandboxLayout
	now       func() time.Time
	current   map[string]string
	snapshots map[string]map[string]HeadSnapshotRecord
	repoLocks map[string]*repoLockEntry
	statePath string
	mu        sync.RWMutex
}

// NewHeadSnapshotStore opens or initializes the HeadSnapshotStore backed by layout.
func NewHeadSnapshotStore(layout *SandboxLayout) (*HeadSnapshotStore, error) {
	if layout == nil || layout.HeadsDir == "" {
		return nil, fmt.Errorf("%w: sandbox layout is required", ErrSandboxInvalid)
	}
	s := &HeadSnapshotStore{
		layout:    layout,
		statePath: filepath.Join(layout.HeadsDir, headSnapshotStateFile),
		now:       func() time.Time { return time.Now().UTC() },
		current:   make(map[string]string),
		snapshots: make(map[string]map[string]HeadSnapshotRecord),
		repoLocks: make(map[string]*repoLockEntry),
	}
	data, err := atomicfile.ReadFileNoFollow(s.statePath, 16<<20)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("sandbox: read head snapshot state: %w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, fmt.Errorf("sandbox: %w", atomicfile.ErrEmptyStateFile(s.statePath))
	}
	var st persistedHeadSnapshotState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("sandbox: decode head snapshot state: %w", err)
	}
	if st.Version != 0 && st.Version != headSnapshotStateVer {
		return nil, fmt.Errorf("sandbox: unsupported head snapshot state version %d", st.Version)
	}
	for _, rec := range st.Records {
		if workspace.ValidateRoDepMountName(rec.Alias) != nil || ValidateGitSHA(rec.SHA) != nil || rec.Root == "" {
			continue
		}
		if rec.RefCount < 0 {
			rec.RefCount = 0
		}
		bySHA, ok := s.snapshots[rec.Alias]
		if !ok {
			bySHA = make(map[string]HeadSnapshotRecord)
			s.snapshots[rec.Alias] = bySHA
		}
		bySHA[rec.SHA] = rec
	}
	for alias, sha := range st.Current {
		if bySHA, ok := s.snapshots[alias]; ok {
			if _, exists := bySHA[sha]; exists {
				s.current[alias] = sha
			}
		}
	}
	return s, nil
}

// LockRepo acquires the per-repository refcounted mutex for alias and returns an
// idempotent unlock function.
func (s *HeadSnapshotStore) LockRepo(alias string) func() {
	s.mu.Lock()
	entry, ok := s.repoLocks[alias]
	if !ok {
		entry = &repoLockEntry{}
		s.repoLocks[alias] = entry
	}
	entry.refs++
	s.mu.Unlock()

	entry.mu.Lock()
	var once sync.Once
	return func() {
		once.Do(func() {
			entry.mu.Unlock()
			s.mu.Lock()
			entry.refs--
			if entry.refs == 0 && s.repoLocks[alias] == entry {
				delete(s.repoLocks, alias)
			}
			s.mu.Unlock()
		})
	}
}

// LockRepos acquires per-repository mutexes in strictly sorted lexicographical order
// (deduplicated) to guarantee deadlock-free multi-repository operations.
func (s *HeadSnapshotStore) LockRepos(aliases ...string) func() {
	if len(aliases) == 0 {
		return func() {}
	}
	seen := make(map[string]struct{}, len(aliases))
	sorted := make([]string, 0, len(aliases))
	for _, a := range aliases {
		trimmed := strings.TrimSpace(a)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		sorted = append(sorted, trimmed)
	}
	sort.Strings(sorted)
	unlocks := make([]func(), 0, len(sorted))
	for _, a := range sorted {
		unlocks = append(unlocks, s.LockRepo(a))
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			for i := len(unlocks) - 1; i >= 0; i-- {
				unlocks[i]()
			}
		})
	}
}

func (s *HeadSnapshotStore) saveLocked() error {
	records := make([]HeadSnapshotRecord, 0)
	for _, bySHA := range s.snapshots {
		for _, rec := range bySHA {
			records = append(records, rec)
		}
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].Alias != records[j].Alias {
			return records[i].Alias < records[j].Alias
		}
		return records[i].SHA < records[j].SHA
	})
	cur := make(map[string]string, len(s.current))
	for k, v := range s.current {
		cur[k] = v
	}
	payload, err := json.MarshalIndent(persistedHeadSnapshotState{
		Version: headSnapshotStateVer,
		Current: cur,
		Records: records,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("sandbox: encode head snapshot state: %w", err)
	}
	payload = append(payload, '\n')
	if err := atomicfile.WriteFile0600(s.statePath, payload); err != nil {
		return fmt.Errorf("sandbox: write head snapshot state: %w", err)
	}
	return nil
}

// EnsureSnapshotOptions configures zero-network resolution when materializing
// an immutable read-only snapshot (RFC-0041).
type EnsureSnapshotOptions struct {
	SHA           string
	Ref           string
	HintBranch    string
	FetchedSHA    string
	FetchedBranch string
}

// shouldUpdateCurrentSnapshot prevents explicit one-off overrides (ref="HEAD" on a
// temporary branch or pinned historical sha) from hijacking Current[alias] (Q-41-02).
func shouldUpdateCurrentSnapshot(src workspace.BaseRefSource, existingCurrent string) bool {
	if existingCurrent == "" {
		return true
	}
	return src != workspace.BaseRefSourceExplicitRef && src != workspace.BaseRefSourceExplicitSHA
}

// EnsureSnapshot guarantees an immutable read-only checkout exists at
// <HeadsDir>/<alias>/<sha>/ for sourceGitDir and updates Current[alias] = sha.
// If sha is empty, resolves the local remote-aligned default branch (RFC-0041)
// with offline fallback to local main/master/HEAD.
// Repeated calls for an already-materialized SHA create zero new directories.
func (s *HeadSnapshotStore) EnsureSnapshot(ctx context.Context, alias, repo, sourceGitDir, sha string) (HeadSnapshotRecord, error) {
	rec, _, err := s.EnsureSnapshotWithOptions(ctx, alias, repo, sourceGitDir, EnsureSnapshotOptions{SHA: sha})
	return rec, err
}

// EnsureSnapshotWithOptions materializes an immutable read-only checkout and also
// returns the ResolvedBaseRef provenance (base_ref, base_ref_source, source HEAD diff).
func (s *HeadSnapshotStore) EnsureSnapshotWithOptions(ctx context.Context, alias, repo, sourceGitDir string, opts EnsureSnapshotOptions) (HeadSnapshotRecord, ResolvedBaseRef, error) {
	if s == nil || s.layout == nil {
		return HeadSnapshotRecord{}, ResolvedBaseRef{}, fmt.Errorf("%w: head snapshot store not initialized", ErrSandboxInvalid)
	}
	cleanAlias := strings.TrimSpace(alias)
	if err := workspace.ValidateRoDepMountName(cleanAlias); err != nil {
		return HeadSnapshotRecord{}, ResolvedBaseRef{}, fmt.Errorf("%w: invalid alias %q: %w", ErrSandboxInvalid, alias, err)
	}
	srcDir := strings.TrimSpace(sourceGitDir)
	if srcDir == "" {
		return HeadSnapshotRecord{}, ResolvedBaseRef{}, fmt.Errorf("%w: empty source git directory", ErrSandboxInvalid)
	}

	absSrc, err := filepath.Abs(srcDir)
	if err != nil {
		return HeadSnapshotRecord{}, ResolvedBaseRef{}, fmt.Errorf("%w: resolve source git directory: %w", ErrSandboxInvalid, err)
	}
	if st, statErr := os.Stat(absSrc); statErr != nil || !st.IsDir() {
		return HeadSnapshotRecord{}, ResolvedBaseRef{}, fmt.Errorf("%w: source git directory not found: %q", ErrSandboxInvalid, srcDir)
	}

	unlock := s.LockRepo(cleanAlias)
	defer unlock()

	resolved, err := resolveWorktreeBaseRef(ctx, absSrc, BaseRefResolveOptions{
		ExplicitSHA:   opts.SHA,
		ExplicitRef:   opts.Ref,
		HintBranch:    opts.HintBranch,
		FetchedSHA:    opts.FetchedSHA,
		FetchedBranch: opts.FetchedBranch,
	})
	if err != nil {
		return HeadSnapshotRecord{}, ResolvedBaseRef{}, fmt.Errorf("sandbox: resolve base commit for %q: %w", cleanAlias, err)
	}
	targetSHA := resolved.SHA

	dstDir, err := s.layout.HeadSnapshotDir(cleanAlias, targetSHA)
	if err != nil {
		return HeadSnapshotRecord{}, ResolvedBaseRef{}, err
	}

	// Fast path: already materialized on disk and tracked in store.
	now := s.now().UTC()
	s.mu.Lock()
	if bySHA, ok := s.snapshots[cleanAlias]; ok {
		if existing, exists := bySHA[targetSHA]; exists {
			if st, statErr := os.Stat(existing.Root); statErr == nil && st.IsDir() {
				existing.LastUsedAt = now
				if repo != "" && existing.Repo == "" {
					existing.Repo = repo
				}
				bySHA[targetSHA] = existing
				if shouldUpdateCurrentSnapshot(resolved.Source, s.current[cleanAlias]) && s.current[cleanAlias] != targetSHA {
					s.current[cleanAlias] = targetSHA
					_ = s.saveLocked()
				}
				s.mu.Unlock()
				return existing, resolved, nil
			}
		}
	}
	s.mu.Unlock()

	aliasDir, err := s.layout.HeadAliasDir(cleanAlias)
	if err != nil {
		return HeadSnapshotRecord{}, ResolvedBaseRef{}, err
	}
	if err := os.MkdirAll(aliasDir, 0o700); err != nil {
		return HeadSnapshotRecord{}, ResolvedBaseRef{}, fmt.Errorf("sandbox: create head alias dir: %w", err)
	}

	// If the directory already exists on disk (e.g. crash right after rename before state flush),
	// adopt it without re-cloning.
	if st, statErr := os.Stat(dstDir); statErr != nil || !st.IsDir() {
		var rnd [4]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return HeadSnapshotRecord{}, ResolvedBaseRef{}, err
		}
		tmpDir := filepath.Join(aliasDir, ".tmp-"+targetSHA+"-"+hex.EncodeToString(rnd[:]))
		cleanupTmp := true
		defer func() {
			if cleanupTmp {
				_ = makeTreeWritable(tmpDir)
				_ = os.RemoveAll(tmpDir)
			}
		}()

		if _, err := gitx.Run(ctx, gitx.Options{
			AllowLocalFileProtocol: true,
			StdoutLimit:            gitOutputLimitBytes,
			StderrLimit:            gitOutputLimitBytes,
		}, "clone", "--shared", "--no-checkout", "--quiet", "--", absSrc, tmpDir); err != nil {
			return HeadSnapshotRecord{}, ResolvedBaseRef{}, fmt.Errorf("sandbox: clone head snapshot %s@%s: %w", cleanAlias, targetSHA, err)
		}
		if _, err := gitx.Run(ctx, gitx.Options{
			Dir:         tmpDir,
			StdoutLimit: gitOutputLimitBytes,
			StderrLimit: gitOutputLimitBytes,
		}, "checkout", "--detach", "--quiet", targetSHA); err != nil {
			return HeadSnapshotRecord{}, ResolvedBaseRef{}, fmt.Errorf("sandbox: checkout head snapshot %s@%s: %w", cleanAlias, targetSHA, err)
		}
		if err := makeTreeReadOnly(tmpDir); err != nil {
			return HeadSnapshotRecord{}, ResolvedBaseRef{}, fmt.Errorf("sandbox: chmod read-only %s@%s: %w", cleanAlias, targetSHA, err)
		}
		if err := os.Rename(tmpDir, dstDir); err != nil {
			return HeadSnapshotRecord{}, ResolvedBaseRef{}, fmt.Errorf("sandbox: publish head snapshot %s@%s: %w", cleanAlias, targetSHA, err)
		}
		cleanupTmp = false
	}

	sizeBytes := measureDirBytes(dstDir)
	rec := HeadSnapshotRecord{
		Alias:      cleanAlias,
		Repo:       strings.TrimSpace(repo),
		SHA:        targetSHA,
		Root:       dstDir,
		CreatedAt:  now,
		LastUsedAt: now,
		SizeBytes:  sizeBytes,
	}

	s.mu.Lock()
	bySHA, ok := s.snapshots[cleanAlias]
	if !ok {
		bySHA = make(map[string]HeadSnapshotRecord)
		s.snapshots[cleanAlias] = bySHA
	}
	if prev, existed := bySHA[targetSHA]; existed {
		rec.RefCount = prev.RefCount
		rec.Pinned = prev.Pinned
		if !prev.CreatedAt.IsZero() {
			rec.CreatedAt = prev.CreatedAt
		}
	}
	bySHA[targetSHA] = rec
	if shouldUpdateCurrentSnapshot(resolved.Source, s.current[cleanAlias]) {
		s.current[cleanAlias] = targetSHA
	}
	err = s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		return HeadSnapshotRecord{}, ResolvedBaseRef{}, err
	}
	return rec, resolved, nil
}

// CurrentSnapshot returns the currently active immutable HEAD snapshot for alias.
func (s *HeadSnapshotStore) CurrentSnapshot(alias string) (HeadSnapshotRecord, bool) {
	if s == nil {
		return HeadSnapshotRecord{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	sha, ok := s.current[alias]
	if !ok {
		return HeadSnapshotRecord{}, false
	}
	rec, ok := s.snapshots[alias][sha]
	return rec, ok
}

// GetSnapshot returns the snapshot record for a specific (alias, sha) pair.
func (s *HeadSnapshotStore) GetSnapshot(alias, sha string) (HeadSnapshotRecord, bool) {
	if s == nil {
		return HeadSnapshotRecord{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.snapshots[alias][strings.ToLower(strings.TrimSpace(sha))]
	return rec, ok
}

// ListSnapshots returns all known snapshots for alias (or all aliases when alias == "").
func (s *HeadSnapshotStore) ListSnapshots(alias string) []HeadSnapshotRecord {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []HeadSnapshotRecord
	if alias != "" {
		for _, rec := range s.snapshots[alias] {
			out = append(out, rec)
		}
	} else {
		for _, bySHA := range s.snapshots {
			for _, rec := range bySHA {
				out = append(out, rec)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Alias != out[j].Alias {
			return out[i].Alias < out[j].Alias
		}
		return out[i].SHA < out[j].SHA
	})
	return out
}

// AcquireRef increments the reference count on (alias, sha) so GC never reclaims it
// while a worktree or active job depends on this snapshot.
func (s *HeadSnapshotStore) AcquireRef(alias, sha string) (HeadSnapshotRecord, error) {
	normSHA := strings.ToLower(strings.TrimSpace(sha))
	s.mu.Lock()
	defer s.mu.Unlock()
	bySHA, ok := s.snapshots[alias]
	if !ok {
		return HeadSnapshotRecord{}, fmt.Errorf("%w: %s@%s", ErrHeadSnapshotNotFound, alias, normSHA)
	}
	rec, ok := bySHA[normSHA]
	if !ok {
		return HeadSnapshotRecord{}, fmt.Errorf("%w: %s@%s", ErrHeadSnapshotNotFound, alias, normSHA)
	}
	rec.RefCount++
	rec.LastUsedAt = s.now().UTC()
	bySHA[normSHA] = rec
	if err := s.saveLocked(); err != nil {
		rec.RefCount--
		bySHA[normSHA] = rec
		return HeadSnapshotRecord{}, err
	}
	return rec, nil
}

// ReleaseRef decrements the reference count on (alias, sha) (floored at 0).
func (s *HeadSnapshotStore) ReleaseRef(alias, sha string) (HeadSnapshotRecord, error) {
	normSHA := strings.ToLower(strings.TrimSpace(sha))
	s.mu.Lock()
	defer s.mu.Unlock()
	bySHA, ok := s.snapshots[alias]
	if !ok {
		return HeadSnapshotRecord{}, fmt.Errorf("%w: %s@%s", ErrHeadSnapshotNotFound, alias, normSHA)
	}
	rec, ok := bySHA[normSHA]
	if !ok {
		return HeadSnapshotRecord{}, fmt.Errorf("%w: %s@%s", ErrHeadSnapshotNotFound, alias, normSHA)
	}
	prev := rec
	if rec.RefCount > 0 {
		rec.RefCount--
	}
	rec.LastUsedAt = s.now().UTC()
	bySHA[normSHA] = rec
	if err := s.saveLocked(); err != nil {
		bySHA[normSHA] = prev
		return HeadSnapshotRecord{}, err
	}
	return rec, nil
}

// ReclaimableSnapshots returns non-current, non-pinned snapshots with RefCount == 0
// that have been idle for at least idleTTL.
func (s *HeadSnapshotStore) ReclaimableSnapshots(now time.Time, idleTTL time.Duration) []HeadSnapshotRecord {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []HeadSnapshotRecord
	for alias, bySHA := range s.snapshots {
		curSHA := s.current[alias]
		for sha, rec := range bySHA {
			if sha == curSHA || rec.Pinned || rec.RefCount > 0 {
				continue
			}
			if idleTTL > 0 && now.Sub(rec.activityTime()) < idleTTL {
				continue
			}
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		at, bt := out[i].activityTime(), out[j].activityTime()
		if !at.Equal(bt) {
			return at.Before(bt)
		}
		if out[i].Alias != out[j].Alias {
			return out[i].Alias < out[j].Alias
		}
		return out[i].SHA < out[j].SHA
	})
	return out
}

// PruneSnapshots removes reclaimable old SHA snapshots (or reports candidates when dryRun=true)
// and returns the pruned records along with total reclaimed bytes.
func (s *HeadSnapshotStore) PruneSnapshots(now time.Time, idleTTL time.Duration, dryRun bool) ([]HeadSnapshotRecord, int64, error) {
	candidates := s.ReclaimableSnapshots(now, idleTTL)
	if len(candidates) == 0 {
		return nil, 0, nil
	}
	if dryRun {
		var bytes int64
		for _, c := range candidates {
			bytes += c.SizeBytes
		}
		return candidates, bytes, nil
	}

	aliases := make([]string, 0, len(candidates))
	for _, c := range candidates {
		aliases = append(aliases, c.Alias)
	}
	unlock := s.LockRepos(aliases...)
	defer unlock()

	var pruned []HeadSnapshotRecord
	var reclaimed int64
	var firstErr error
	for _, cand := range candidates {
		// Re-check under repo lock + store lock to guard against concurrent AcquireRef.
		s.mu.RLock()
		rec, exists := s.snapshots[cand.Alias][cand.SHA]
		isCurrent := s.current[cand.Alias] == cand.SHA
		s.mu.RUnlock()
		if !exists || isCurrent || rec.Pinned || rec.RefCount > 0 {
			continue
		}
		if idleTTL > 0 && now.Sub(rec.activityTime()) < idleTTL {
			continue
		}
		_ = makeTreeWritable(rec.Root)
		if err := os.RemoveAll(rec.Root); err != nil && !errors.Is(err, os.ErrNotExist) {
			if firstErr == nil {
				firstErr = fmt.Errorf("sandbox: remove snapshot %s@%s: %w", rec.Alias, rec.SHA, err)
			}
			continue
		}
		s.mu.Lock()
		delete(s.snapshots[rec.Alias], rec.SHA)
		if len(s.snapshots[rec.Alias]) == 0 {
			delete(s.snapshots, rec.Alias)
		}
		s.mu.Unlock()
		pruned = append(pruned, rec)
		reclaimed += rec.SizeBytes
	}
	if len(pruned) > 0 {
		s.mu.Lock()
		if err := s.saveLocked(); err != nil && firstErr == nil {
			firstErr = err
		}
		s.mu.Unlock()
	}
	return pruned, reclaimed, firstErr
}

func makeTreeReadOnly(root string) error {
	var dirs []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			dirs = append(dirs, path)
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode().Perm() &^ 0o222
		if mode == 0 {
			mode = 0o400
		}
		return os.Chmod(path, mode) //nolint:gosec // symlinks skipped above inside agent-owned snapshot tree
	})
	if err != nil {
		return err
	}
	// Apply read-only directory permissions bottom-up so child chmods succeed first.
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := os.Chmod(dirs[i], 0o500); err != nil { //nolint:gosec // directory requires execute bit (0500)
			return err
		}
	}
	return nil
}

func makeTreeWritable(root string) error {
	if _, err := os.Lstat(root); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	_ = os.Chmod(root, 0o700) //nolint:gosec // directory requires rwx (0700)
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			_ = os.Chmod(path, 0o700) //nolint:gosec // directory requires rwx (0700)
			return nil                //nolint:nilerr // best-effort chmod to allow removal of read-only tree
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return os.Chmod(path, 0o700) //nolint:gosec // directory requires rwx (0700)
		}
		return os.Chmod(path, 0o600) //nolint:gosec // symlinks skipped above inside agent-owned snapshot tree
	})
}

func measureDirBytes(root string) int64 {
	var total int64
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil //nolint:nilerr // best-effort size measurement skips unreadable entries
		}
		if info, iErr := d.Info(); iErr == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}
