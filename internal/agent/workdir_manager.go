package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/gitx"
)

const (
	workdirStateFile       = "state.json"
	workdirStateVersion    = 1
	defaultWorkdirTTL      = 24 * time.Hour
	defaultSnapshotIdleTTL = 30 * time.Minute
	maxActiveWorkdirs      = DefaultMaxWorkdirs
)

// WorkdirManager orchestrates RFC-0026 multi-repo Workdir and Worktree lifecycles
// inside <DataDir>/sandbox/workdirs/ with pluggable storage backends and refcounted
// immutable HEAD snapshots.
type WorkdirManager struct {
	hasRunningTasks func(string) bool
	snapshots       *HeadSnapshotStore
	backends        map[StorageBackendKind]WorktreeBackend
	now             func() time.Time
	diskFreeFn      func(string) (uint64, error)
	layout          *SandboxLayout
	workdirs        map[string]ManagedWorkdir
	wdLocks         map[string]*repoLockEntry
	statePath       string
	caps            StorageCapabilities
	softDiskBytes   uint64
	hardDiskBytes   uint64
	maxWorkdirs     int
	defaultTTL      time.Duration
	mu              sync.RWMutex
}

// SetLimits dynamically updates the active workdir quota and default workdir TTL.
func (m *WorkdirManager) SetLimits(maxWorkdirs int, defaultTTL time.Duration) {
	if m == nil {
		return
	}
	m.mu.Lock()
	if maxWorkdirs > 0 {
		m.maxWorkdirs = maxWorkdirs
	}
	if defaultTTL > 0 {
		m.defaultTTL = defaultTTL
	}
	m.mu.Unlock()
}

// MaxWorkdirs returns the active workdir capacity limit (defaulting to DefaultMaxWorkdirs).
func (m *WorkdirManager) MaxWorkdirs() int {
	if m == nil {
		return maxActiveWorkdirs
	}
	m.mu.RLock()
	limit := m.maxWorkdirs
	m.mu.RUnlock()
	if limit <= 0 {
		return maxActiveWorkdirs
	}
	return limit
}

func (m *WorkdirManager) effectiveDefaultTTL() time.Duration {
	if m == nil {
		return defaultWorkdirTTL
	}
	m.mu.RLock()
	ttl := m.defaultTTL
	m.mu.RUnlock()
	if ttl <= 0 {
		return defaultWorkdirTTL
	}
	return ttl
}

// SetRunningTaskChecker registers a live callback used by preflight checks,
// PR-merge cleanup, and background GC when callers do not supply an explicit checker.
func (m *WorkdirManager) SetRunningTaskChecker(fn func(string) bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.hasRunningTasks = fn
	m.mu.Unlock()
}

func (m *WorkdirManager) runningTaskChecker(override func(string) bool) func(string) bool {
	if override != nil {
		return override
	}
	if m == nil {
		return nil
	}
	m.mu.RLock()
	fn := m.hasRunningTasks
	m.mu.RUnlock()
	return fn
}

// NewWorkdirManager initializes a persistent WorkdirManager backed by layout and snapshots.
func NewWorkdirManager(layout *SandboxLayout, snapshots *HeadSnapshotStore, caps StorageCapabilities) (*WorkdirManager, error) {
	if layout == nil || layout.WorkdirsDir == "" {
		return nil, fmt.Errorf("%w: sandbox layout is required", ErrWorkdirInvalid)
	}
	if snapshots == nil {
		return nil, fmt.Errorf("%w: head snapshot store is required", ErrWorkdirInvalid)
	}
	m := &WorkdirManager{
		layout:    layout,
		snapshots: snapshots,
		caps:      caps,
		statePath: filepath.Join(layout.WorkdirsDir, workdirStateFile),
		backends: map[StorageBackendKind]WorktreeBackend{
			StorageBackendGitWorktree:   gitWorktreeBackend{},
			StorageBackendReflinkShared: reflinkSharedBackend{},
			StorageBackendBwrapOverlay:  bwrapOverlayBackend{},
			StorageBackendSharedClone:   sharedCloneBackend{},
		},
		now:      func() time.Time { return time.Now().UTC() },
		workdirs: make(map[string]ManagedWorkdir),
		wdLocks:  make(map[string]*repoLockEntry),
	}
	data, err := atomicfile.ReadFileNoFollow(m.statePath, 16<<20)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return m, nil
		}
		return nil, fmt.Errorf("workdir: read state: %w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, fmt.Errorf("workdir: %w", atomicfile.ErrEmptyStateFile(m.statePath))
	}
	var st persistedWorkdirManagerState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("workdir: decode state: %w", err)
	}
	if st.Version != 0 && st.Version != workdirStateVersion {
		return nil, fmt.Errorf("workdir: unsupported state version %d", st.Version)
	}
	for _, wd := range st.Workdirs {
		if wd.ID == "" || wd.Root == "" || !wd.Mode.Valid() {
			continue
		}
		m.workdirs[wd.ID] = cloneManagedWorkdir(wd)
		m.wdLocks[wd.ID] = &repoLockEntry{}
	}
	return m, nil
}

// Capabilities returns the probed storage capabilities for this WorkdirManager.
func (m *WorkdirManager) Capabilities() StorageCapabilities {
	if m == nil {
		return StorageCapabilities{DefaultBackend: StorageBackendGitWorktree}
	}
	return m.caps
}

func (m *WorkdirManager) lockWorkdir(id string) func() {
	m.mu.Lock()
	entry, ok := m.wdLocks[id]
	if !ok {
		entry = &repoLockEntry{}
		m.wdLocks[id] = entry
	}
	entry.refs++
	m.mu.Unlock()

	entry.mu.Lock()
	var once sync.Once
	return func() {
		once.Do(func() {
			entry.mu.Unlock()
			m.mu.Lock()
			entry.refs--
			if entry.refs == 0 {
				if _, active := m.workdirs[id]; !active && m.wdLocks[id] == entry {
					delete(m.wdLocks, id)
				}
			}
			m.mu.Unlock()
		})
	}
}

func (m *WorkdirManager) saveLocked() error {
	items := make([]ManagedWorkdir, 0, len(m.workdirs))
	for _, wd := range m.workdirs {
		items = append(items, wd)
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].ID < items[j].ID
	})
	payload, err := json.MarshalIndent(persistedWorkdirManagerState{
		Version:  workdirStateVersion,
		Workdirs: items,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("workdir: encode state: %w", err)
	}
	payload = append(payload, '\n')
	if err := atomicfile.WriteFile0600(m.statePath, payload); err != nil {
		return fmt.Errorf("workdir: write state: %w", err)
	}
	return nil
}

func (m *WorkdirManager) resolveBackend(requested StorageBackendKind) (WorktreeBackend, error) {
	kind := requested
	if kind == "" || kind == StorageBackendAuto {
		if m.caps.ReflinkSupported {
			kind = StorageBackendReflinkShared
		} else {
			kind = StorageBackendGitWorktree
		}
	}
	if kind == StorageBackendReflinkShared && !m.caps.ReflinkSupported {
		return nil, fmt.Errorf("%w: reflink_shared unavailable (%s)", ErrStorageBackendUnavailable, m.caps.ReflinkError)
	}
	if kind == StorageBackendBwrapOverlay && !m.caps.BwrapOverlaySupported {
		return nil, fmt.Errorf("%w: bwrap_overlay unavailable (%s)", ErrStorageBackendUnavailable, m.caps.BwrapOverlayError)
	}
	b, ok := m.backends[kind]
	if !ok {
		return nil, fmt.Errorf("%w: backend %q not registered", ErrStorageBackendUnavailable, kind)
	}
	return b, nil
}

// CheckOwner verifies caller does not conflict with the recorded session owner of workdirID.
// Empty callers (stateless reconnects, host-local CLI, LocalAPI, and Auto-GC) are allowed.
func (m *WorkdirManager) CheckOwner(workdirID string, caller tools.SessionOwner) error {
	if m == nil {
		return nil
	}
	cleanCaller := caller.Normalize()
	if cleanCaller.IsEmpty() {
		return nil
	}
	m.mu.RLock()
	wd, ok := m.workdirs[workdirID]
	now := m.now().UTC()
	m.mu.RUnlock()
	if !ok || wd.IsExpired(now) {
		return fmt.Errorf("%w: %q", ErrWorkdirNotFound, workdirID)
	}
	return checkWorkdirOwner(wd, cleanCaller)
}

// IsOwnedWorkdir reports whether workdirID exists (non-expired) and is explicitly
// bound to a session owner or SessionID (RFC-0040 fail-closed discovery guard).
func (m *WorkdirManager) IsOwnedWorkdir(workdirID string) bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	wd, ok := m.workdirs[workdirID]
	now := m.now().UTC()
	m.mu.RUnlock()
	if !ok || wd.IsExpired(now) {
		return false
	}
	return strings.TrimSpace(wd.SessionID) != "" || !wd.Owner.Normalize().IsEmpty()
}

// CreateWorkdir creates a new isolated multi-repo Workdir inside <DataDir>/sandbox/workdirs/,
// attaches any requested read-only sibling snapshots, and materializes initial writable worktrees.
func (m *WorkdirManager) CreateWorkdir(ctx context.Context, req CreateWorkdirRequest) (ManagedWorkdir, error) {
	if m == nil {
		return ManagedWorkdir{}, fmt.Errorf("%w: workdir manager not initialized", ErrWorkdirInvalid)
	}
	mode := req.Mode
	if mode == "" {
		mode = workspace.ModeExec
	}
	if !mode.Valid() {
		return ManagedWorkdir{}, fmt.Errorf("%w: invalid mode %q", ErrWorkdirInvalid, mode)
	}
	if err := m.CheckDiskAndQuotaPreflight(ctx, m.runningTaskChecker(nil)); err != nil {
		return ManagedWorkdir{}, err
	}
	ttl := req.TTL
	if ttl <= 0 {
		ttl = m.effectiveDefaultTTL()
	}

	limit := m.MaxWorkdirs()
	m.mu.RLock()
	activeCount := 0
	now := m.now().UTC()
	for _, existing := range m.workdirs {
		if !existing.IsExpired(now) {
			activeCount++
		}
	}
	m.mu.RUnlock()
	if activeCount >= limit {
		return ManagedWorkdir{}, fmt.Errorf("%w: active workdir limit (%d) reached; run sandbox_manage(action='cleanup') or increase max_workdirs", ErrWorkdirQuotaExceeded, limit)
	}

	wdID, err := workspace.NewWorkdirID()
	if err != nil {
		return ManagedWorkdir{}, err
	}
	wdRoot, err := m.layout.WorkdirPath(wdID)
	if err != nil {
		return ManagedWorkdir{}, err
	}
	reposDir := filepath.Join(wdRoot, "repos")
	tmpDir := filepath.Join(wdRoot, "tmp")
	if err := os.MkdirAll(reposDir, 0o700); err != nil {
		return ManagedWorkdir{}, fmt.Errorf("workdir: create repos dir: %w", err)
	}
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		_ = os.RemoveAll(wdRoot)
		return ManagedWorkdir{}, fmt.Errorf("workdir: create tmp dir: %w", err)
	}

	owner := req.Owner.Normalize()
	if owner.IsEmpty() {
		owner = tools.SessionOwnerFromContext(ctx)
	}
	sessionID := strings.TrimSpace(req.SessionID)
	if !owner.IsEmpty() {
		sessionID = owner.DisplayID()
	}

	wd := ManagedWorkdir{
		ID:         wdID,
		Purpose:    workspace.SanitizePurpose(req.Purpose),
		Mode:       mode,
		Root:       wdRoot,
		TmpDir:     tmpDir,
		Worktrees:  make(map[string]ManagedWorktree),
		RoMounts:   make(map[string]ManagedRoMount),
		Pinned:     req.Pinned,
		CreatedAt:  now,
		LastUsedAt: now,
		ExpiresAt:  now.Add(ttl),
		SessionID:  sessionID,
		Owner:      owner,
	}

	// Track acquired snapshot refs for clean rollback if any step fails.
	type refPair struct{ alias, sha string }
	var acquiredRefs []refPair
	var createdWorktrees []ManagedWorktree
	rollback := func() {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		for _, wt := range createdWorktrees {
			if b, ok := m.backends[wt.Backend]; ok {
				_ = b.Remove(cleanCtx, wt, true)
			}
		}
		for _, rp := range acquiredRefs {
			_, _ = m.snapshots.ReleaseRef(rp.alias, rp.sha)
		}
		_ = os.RemoveAll(wdRoot)
	}

	for _, rmIn := range req.RoMounts {
		alias := strings.TrimSpace(rmIn.Alias)
		if err := workspace.ValidateMountAlias(alias); err != nil {
			rollback()
			return ManagedWorkdir{}, fmt.Errorf("%w: invalid ro_mount alias %q: %w", ErrWorkdirInvalid, alias, err)
		}
		snap, resolved, err := m.snapshots.EnsureSnapshotWithOptions(ctx, alias, rmIn.Repo, rmIn.SourceGitDir, EnsureSnapshotOptions{
			SHA:        rmIn.SHA,
			Ref:        rmIn.Ref,
			HintBranch: rmIn.HintBranch,
		})
		if err != nil {
			rollback()
			return ManagedWorkdir{}, err
		}
		if _, err := m.snapshots.AcquireRef(alias, snap.SHA); err != nil {
			rollback()
			return ManagedWorkdir{}, err
		}
		acquiredRefs = append(acquiredRefs, refPair{alias: alias, sha: snap.SHA})
		wd.RoMounts[alias] = ManagedRoMount{
			Alias:             alias,
			Repo:              strings.TrimSpace(rmIn.Repo),
			SourceWorkspaceID: strings.TrimSpace(rmIn.SourceWorkspaceID),
			PinnedHeadSHA:     snap.SHA,
			BaseRef:           resolved.Ref,
			BaseRefSource:     resolved.Source,
			BaseRefNote:       resolved.Note(),
			Root:              snap.Root,
		}
	}

	// Register the workdir before attaching initial worktrees so AddWorktree shares one code path.
	m.mu.Lock()
	m.workdirs[wd.ID] = cloneManagedWorkdir(wd)
	m.wdLocks[wd.ID] = &repoLockEntry{}
	if err := m.saveLocked(); err != nil {
		delete(m.workdirs, wd.ID)
		delete(m.wdLocks, wd.ID)
		m.mu.Unlock()
		rollback()
		return ManagedWorkdir{}, err
	}
	m.mu.Unlock()

	for _, wtIn := range req.Worktrees {
		updated, wt, err := m.AddWorktree(ctx, wd.ID, wtIn)
		if err != nil {
			m.mu.Lock()
			delete(m.workdirs, wd.ID)
			_ = m.saveLocked()
			m.mu.Unlock()
			rollback()
			return ManagedWorkdir{}, err
		}
		createdWorktrees = append(createdWorktrees, wt)
		wd = updated
	}
	return wd, nil
}

// AddWorktree materializes a writable worktree inside workdirID. If a read-only mount
// with the same alias already exists on workdirID, it is atomically upgraded to writable
// (releasing the old RO mount's snapshot ref and pinning the new worktree's snapshot ref).
func (m *WorkdirManager) AddWorktree(ctx context.Context, workdirID string, in WorktreeInput) (ManagedWorkdir, ManagedWorktree, error) {
	if m == nil {
		return ManagedWorkdir{}, ManagedWorktree{}, fmt.Errorf("%w: workdir manager not initialized", ErrWorkdirInvalid)
	}
	alias := strings.TrimSpace(in.Alias)
	if err := workspace.ValidateRoDepMountName(alias); err != nil {
		return ManagedWorkdir{}, ManagedWorktree{}, fmt.Errorf("%w: invalid worktree alias %q: %w", ErrWorkdirInvalid, alias, err)
	}
	srcGitDir := strings.TrimSpace(in.SourceGitDir)
	if srcGitDir == "" {
		return ManagedWorkdir{}, ManagedWorktree{}, fmt.Errorf("%w: source git directory is required", ErrWorkdirInvalid)
	}

	backend, err := m.resolveBackend(in.Backend)
	if err != nil {
		return ManagedWorkdir{}, ManagedWorktree{}, err
	}

	unlockWD := m.lockWorkdir(workdirID)
	defer unlockWD()

	m.mu.RLock()
	wd, ok := m.workdirs[workdirID]
	now := m.now().UTC()
	m.mu.RUnlock()
	if !ok || wd.IsExpired(now) {
		return ManagedWorkdir{}, ManagedWorktree{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, workdirID)
	}
	if err := checkWorkdirOwner(wd, tools.SessionOwnerFromContext(ctx)); err != nil {
		return ManagedWorkdir{}, ManagedWorktree{}, err
	}
	if _, exists := wd.Worktrees[alias]; exists {
		return ManagedWorkdir{}, ManagedWorktree{}, fmt.Errorf("%w: worktree alias %q already exists in %q", ErrWorkdirInvalid, alias, workdirID)
	}

	// Ensure immutable HEAD snapshot exists (resolving remote-aligned base per RFC-0041) and pin its RefCount.
	snap, resolved, err := m.snapshots.EnsureSnapshotWithOptions(ctx, alias, in.Repo, srcGitDir, EnsureSnapshotOptions{
		SHA:        in.SHA,
		Ref:        in.Ref,
		HintBranch: in.HintBranch,
	})
	if err != nil {
		return ManagedWorkdir{}, ManagedWorktree{}, err
	}
	if _, err := m.snapshots.AcquireRef(alias, snap.SHA); err != nil {
		return ManagedWorkdir{}, ManagedWorktree{}, err
	}
	releaseNewRef := true
	defer func() {
		if releaseNewRef {
			_, _ = m.snapshots.ReleaseRef(alias, snap.SHA)
		}
	}()

	wtID, err := workspace.NewWorktreeID()
	if err != nil {
		return ManagedWorkdir{}, ManagedWorktree{}, err
	}
	branch := strings.TrimSpace(in.Branch)
	if branch == "" {
		branch = fmt.Sprintf("graft/%s/%s", workdirID, alias)
	}
	if !gitx.IsSafeBranchName(branch) {
		return ManagedWorkdir{}, ManagedWorktree{}, fmt.Errorf("%w: unsafe branch name %q", ErrWorkdirInvalid, branch)
	}

	dstRoot := filepath.Join(wd.Root, "repos", alias)
	unlockRepo := m.snapshots.LockRepo(alias)
	mat, matErr := backend.Create(ctx, WorktreeCreateSpec{
		WorkdirID:        workdirID,
		WorktreeID:       wtID,
		Alias:            alias,
		Repo:             strings.TrimSpace(in.Repo),
		SourceGitDir:     srcGitDir,
		HeadSnapshotRoot: snap.Root,
		BaseSHA:          snap.SHA,
		Branch:           branch,
		DstRoot:          dstRoot,
		OverlayBaseDir:   filepath.Join(wd.Root, "overlay", alias),
	})
	unlockRepo()
	if matErr != nil {
		return ManagedWorkdir{}, ManagedWorktree{}, matErr
	}

	wt := ManagedWorktree{
		ID:                wtID,
		WorkdirID:         workdirID,
		Alias:             alias,
		Repo:              strings.TrimSpace(in.Repo),
		SourceWorkspaceID: strings.TrimSpace(in.SourceWorkspaceID),
		SourceGitDir:      srcGitDir,
		Branch:            branch,
		BaseSHA:           snap.SHA,
		BaseRef:           resolved.Ref,
		BaseRefSource:     resolved.Source,
		BaseRefNote:       resolved.Note(),
		PinnedHeadSHA:     snap.SHA,
		Backend:           mat.Backend,
		Root:              mat.Root,
		UpperDir:          mat.UpperDir,
		WorkDir:           mat.WorkDir,
		CreatedAt:         now,
		LastUsedAt:        now,
	}

	var replacedRoMount *ManagedRoMount
	m.mu.Lock()
	cur := cloneManagedWorkdir(m.workdirs[workdirID])
	prev := cloneManagedWorkdir(cur)
	if cur.Worktrees == nil {
		cur.Worktrees = make(map[string]ManagedWorktree)
	}
	if cur.RoMounts != nil {
		if rm, hadRO := cur.RoMounts[alias]; hadRO {
			rmCopy := rm
			replacedRoMount = &rmCopy
			delete(cur.RoMounts, alias)
		}
	}
	cur.Worktrees[alias] = wt
	cur.LastUsedAt = now
	m.workdirs[workdirID] = cur
	saveErr := m.saveLocked()
	if saveErr != nil {
		m.workdirs[workdirID] = prev
	}
	m.mu.Unlock()
	if saveErr != nil {
		_ = backend.Remove(ctx, wt, true)
		return ManagedWorkdir{}, ManagedWorktree{}, saveErr
	}

	releaseNewRef = false
	if replacedRoMount != nil && replacedRoMount.PinnedHeadSHA != "" {
		_, _ = m.snapshots.ReleaseRef(replacedRoMount.Alias, replacedRoMount.PinnedHeadSHA)
	}
	return cloneManagedWorkdir(cur), wt, nil
}

// GetWorkdir returns an active, non-expired ManagedWorkdir by ID.
func (m *WorkdirManager) GetWorkdir(id string) (ManagedWorkdir, error) {
	if m == nil {
		return ManagedWorkdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, id)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	wd, ok := m.workdirs[id]
	if !ok || wd.IsExpired(m.now().UTC()) {
		return ManagedWorkdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, id)
	}
	return cloneManagedWorkdir(wd), nil
}

// SetPinned updates auto-GC protection for workdirID and persists state atomically.
func (m *WorkdirManager) SetPinned(workdirID string, pinned bool) (ManagedWorkdir, error) {
	if m == nil {
		return ManagedWorkdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, workdirID)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	wd, ok := m.workdirs[workdirID]
	if !ok {
		return ManagedWorkdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, workdirID)
	}
	prev := cloneManagedWorkdir(wd)
	wd = cloneManagedWorkdir(wd)
	wd.Pinned = pinned
	wd.LastUsedAt = m.now().UTC()
	m.workdirs[workdirID] = wd
	if err := m.saveLocked(); err != nil {
		m.workdirs[workdirID] = prev
		return ManagedWorkdir{}, err
	}
	return cloneManagedWorkdir(wd), nil
}

// ExtendTTL updates ExpiresAt and LastUsedAt for workdirID and persists state atomically.
func (m *WorkdirManager) ExtendTTL(workdirID string, expiresAt time.Time) (ManagedWorkdir, error) {
	if m == nil {
		return ManagedWorkdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, workdirID)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	wd, ok := m.workdirs[workdirID]
	if !ok {
		return ManagedWorkdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, workdirID)
	}
	prev := cloneManagedWorkdir(wd)
	wd = cloneManagedWorkdir(wd)
	wd.ExpiresAt = expiresAt.UTC()
	wd.LastUsedAt = m.now().UTC()
	m.workdirs[workdirID] = wd
	if err := m.saveLocked(); err != nil {
		m.workdirs[workdirID] = prev
		return ManagedWorkdir{}, err
	}
	return cloneManagedWorkdir(wd), nil
}

// ListAllWorkdirs returns all workdirs (including expired entries) sorted by ID.
func (m *WorkdirManager) ListAllWorkdirs(ctx context.Context, includeStatus bool) []WorkdirSummary {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	list := make([]ManagedWorkdir, 0, len(m.workdirs))
	for _, wd := range m.workdirs {
		list = append(list, cloneManagedWorkdir(wd))
	}
	m.mu.RUnlock()
	return m.buildWorkdirSummaries(ctx, list, includeStatus)
}

// ListWorkdirs returns active workdirs sorted by ID, optionally attaching live git status.
func (m *WorkdirManager) ListWorkdirs(ctx context.Context, includeStatus bool) []WorkdirSummary {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	now := m.now().UTC()
	list := make([]ManagedWorkdir, 0, len(m.workdirs))
	for _, wd := range m.workdirs {
		if !wd.IsExpired(now) {
			list = append(list, cloneManagedWorkdir(wd))
		}
	}
	m.mu.RUnlock()
	return m.buildWorkdirSummaries(ctx, list, includeStatus)
}

func (m *WorkdirManager) buildWorkdirSummaries(ctx context.Context, list []ManagedWorkdir, includeStatus bool) []WorkdirSummary {
	sort.Slice(list, func(i, j int) bool {
		return list[i].ID < list[j].ID
	})

	out := make([]WorkdirSummary, 0, len(list))
	for _, wd := range list {
		sum := WorkdirSummary{
			ID:         wd.ID,
			Purpose:    wd.Purpose,
			Mode:       wd.Mode,
			Pinned:     wd.Pinned,
			CreatedAt:  wd.CreatedAt,
			LastUsedAt: wd.LastUsedAt,
			ExpiresAt:  wd.ExpiresAt,
			Worktrees:  make([]WorktreeSummary, 0, len(wd.Worktrees)),
			RoMounts:   make([]ManagedRoMount, 0, len(wd.RoMounts)),
		}
		for _, rm := range wd.RoMounts {
			sum.RoMounts = append(sum.RoMounts, rm)
		}
		sort.Slice(sum.RoMounts, func(i, j int) bool {
			return sum.RoMounts[i].Alias < sum.RoMounts[j].Alias
		})
		for _, wt := range wd.Worktrees {
			ws := WorktreeSummary{ManagedWorktree: wt}
			if includeStatus {
				if b, ok := m.backends[wt.Backend]; ok {
					if st, err := b.Status(ctx, wt); err == nil {
						ws.Status = &st
						sum.DiskBytes += st.DiskBytes
					}
				}
			}
			sum.Worktrees = append(sum.Worktrees, ws)
		}
		sort.Slice(sum.Worktrees, func(i, j int) bool {
			return sum.Worktrees[i].Alias < sum.Worktrees[j].Alias
		})
		out = append(out, sum)
	}
	return out
}

// RemoveWorktree enforces the RFC-0026 four-step guardrail:
// (1) workdir + repo lock -> (2) busy task check -> (3) dirty/unpushed check unless force=true
// -> (4) backend cleanup + HeadSnapshot RefCount release + atomic state persistence.
func (m *WorkdirManager) RemoveWorktree(
	ctx context.Context,
	workdirID, aliasOrID string,
	force, deleteBranch bool,
	hasRunningTasks func(string) bool,
) (ManagedWorktree, ManagedWorkdir, error) {
	if m == nil {
		return ManagedWorktree{}, ManagedWorkdir{}, fmt.Errorf("%w: workdir manager not initialized", ErrWorkdirInvalid)
	}
	unlockWD := m.lockWorkdir(workdirID)
	defer unlockWD()

	m.mu.RLock()
	wd, ok := m.workdirs[workdirID]
	m.mu.RUnlock()
	if !ok {
		return ManagedWorktree{}, ManagedWorkdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, workdirID)
	}
	if err := checkWorkdirOwner(wd, tools.SessionOwnerFromContext(ctx)); err != nil {
		return ManagedWorktree{}, ManagedWorkdir{}, err
	}

	hasRunningTasks = m.runningTaskChecker(hasRunningTasks)
	if hasRunningTasks != nil && hasRunningTasks(workdirID) {
		return ManagedWorktree{}, ManagedWorkdir{}, fmt.Errorf("%w: workdir %q has active running tasks", ErrWorkdirBusy, workdirID)
	}

	key := strings.TrimSpace(aliasOrID)
	targetAlias := ""
	var target ManagedWorktree
	if wt, exists := wd.Worktrees[key]; exists {
		targetAlias = key
		target = wt
	} else {
		for alias, wt := range wd.Worktrees {
			if wt.ID == key {
				targetAlias = alias
				target = wt
				break
			}
		}
	}
	if targetAlias == "" {
		return ManagedWorktree{}, ManagedWorkdir{}, fmt.Errorf("%w: %q in workdir %q", ErrWorktreeNotFound, key, workdirID)
	}

	backend, ok := m.backends[target.Backend]
	if !ok {
		backend = gitWorktreeBackend{}
	}
	if !force {
		st, err := backend.Status(ctx, target)
		if err != nil {
			return ManagedWorktree{}, ManagedWorkdir{}, err
		}
		if st.Dirty || st.UnpushedCommits > 0 {
			return ManagedWorktree{}, ManagedWorkdir{}, fmt.Errorf(
				"%w: worktree %q has %d dirty files and %d unpushed commits (pass force=true to override)",
				ErrWorktreeDirty, target.Alias, st.DirtyFiles, st.UnpushedCommits,
			)
		}
	}

	unlockRepo := m.snapshots.LockRepo(target.Alias)
	rmErr := backend.Remove(ctx, target, deleteBranch)
	unlockRepo()
	if rmErr != nil {
		return ManagedWorktree{}, ManagedWorkdir{}, rmErr
	}

	m.mu.Lock()
	cur := cloneManagedWorkdir(m.workdirs[workdirID])
	delete(cur.Worktrees, targetAlias)
	cur.LastUsedAt = m.now().UTC()
	m.workdirs[workdirID] = cur
	saveErr := m.saveLocked()
	m.mu.Unlock()
	if saveErr != nil {
		return ManagedWorktree{}, ManagedWorkdir{}, saveErr
	}
	if target.PinnedHeadSHA != "" {
		_, _ = m.snapshots.ReleaseRef(target.Alias, target.PinnedHeadSHA)
	}
	return target, cloneManagedWorkdir(cur), nil
}

// DeleteWorkdir removes an entire Workdir and all attached worktrees under the RFC-0026
// four-step guardrail, releasing all pinned HeadSnapshot references.
func (m *WorkdirManager) DeleteWorkdir(
	ctx context.Context,
	workdirID string,
	force, deleteBranches bool,
	hasRunningTasks func(string) bool,
) (ManagedWorkdir, error) {
	if m == nil {
		return ManagedWorkdir{}, fmt.Errorf("%w: workdir manager not initialized", ErrWorkdirInvalid)
	}
	unlockWD := m.lockWorkdir(workdirID)
	defer unlockWD()

	m.mu.RLock()
	wd, ok := m.workdirs[workdirID]
	m.mu.RUnlock()
	if !ok {
		return ManagedWorkdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, workdirID)
	}
	if err := checkWorkdirOwner(wd, tools.SessionOwnerFromContext(ctx)); err != nil {
		return ManagedWorkdir{}, err
	}

	hasRunningTasks = m.runningTaskChecker(hasRunningTasks)
	if hasRunningTasks != nil && hasRunningTasks(workdirID) {
		return ManagedWorkdir{}, fmt.Errorf("%w: workdir %q has active running tasks", ErrWorkdirBusy, workdirID)
	}
	wd = cloneManagedWorkdir(wd)

	// Step 1: Pre-check all worktrees for dirty/unpushed before mutating anything.
	if !force {
		if err := m.precheckWorkdirClean(ctx, wd); err != nil {
			return ManagedWorkdir{}, err
		}
	}

	// Step 2: Acquire repo locks in deterministic sorted order and remove all worktrees.
	aliases := make([]string, 0, len(wd.Worktrees))
	for alias := range wd.Worktrees {
		aliases = append(aliases, alias)
	}
	unlockRepos := m.snapshots.LockRepos(aliases...)
	for _, wt := range wd.Worktrees {
		b := m.backends[wt.Backend]
		if b == nil {
			b = gitWorktreeBackend{}
		}
		if err := b.Remove(ctx, wt, deleteBranches); err != nil {
			unlockRepos()
			return ManagedWorkdir{}, err
		}
	}
	unlockRepos()

	_ = makeTreeWritable(wd.Root)
	if err := os.RemoveAll(wd.Root); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ManagedWorkdir{}, fmt.Errorf("workdir: remove root %q: %w", wd.Root, err)
	}

	// Step 3: Remove from registry and persist atomically.
	m.mu.Lock()
	delete(m.workdirs, workdirID)
	saveErr := m.saveLocked()
	m.mu.Unlock()
	if saveErr != nil {
		return ManagedWorkdir{}, saveErr
	}

	// Step 4: Release all HeadSnapshot references held by worktrees and RO mounts.
	for _, wt := range wd.Worktrees {
		if wt.PinnedHeadSHA != "" {
			_, _ = m.snapshots.ReleaseRef(wt.Alias, wt.PinnedHeadSHA)
		}
	}
	for _, rm := range wd.RoMounts {
		if rm.PinnedHeadSHA != "" {
			_, _ = m.snapshots.ReleaseRef(rm.Alias, rm.PinnedHeadSHA)
		}
	}
	return wd, nil
}

// PruneWorkdirs reclaims expired or merged clean workdirs and unreferenced old HEAD snapshots.
func (m *WorkdirManager) PruneWorkdirs(
	ctx context.Context,
	now time.Time,
	opts PruneWorkdirsOptions,
	hasRunningTasks func(string) bool,
) (PruneWorkdirsResult, error) {
	res := PruneWorkdirsResult{DryRun: opts.DryRun}
	if m == nil {
		return res, nil
	}
	hasRunningTasks = m.runningTaskChecker(hasRunningTasks)
	m.mu.RLock()
	candidates := make([]ManagedWorkdir, 0, len(m.workdirs))
	for _, wd := range m.workdirs {
		if wd.Pinned {
			continue
		}
		expired := wd.IsExpired(now)
		allMerged := len(wd.Worktrees) > 0
		for _, wt := range wd.Worktrees {
			if !strings.EqualFold(wt.PRState, "merged") {
				allMerged = false
				break
			}
		}
		if (opts.ExpiredOnly && expired) || (opts.MergedOnly && allMerged) || (!opts.ExpiredOnly && !opts.MergedOnly && expired) {
			candidates = append(candidates, cloneManagedWorkdir(wd))
		}
	}
	m.mu.RUnlock()

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].ID < candidates[j].ID
	})

	callerOwner := tools.SessionOwnerFromContext(ctx)
	for _, cand := range candidates {
		if !isWorkdirVisibleToCaller(cand, callerOwner) {
			continue
		}
		if hasRunningTasks != nil && hasRunningTasks(cand.ID) {
			continue
		}
		bytes := measureDirBytes(cand.Root)
		if opts.DryRun {
			if err := m.precheckWorkdirClean(ctx, cand); err != nil {
				continue
			}
			res.RemovedWorkdirs = append(res.RemovedWorkdirs, cand.ID)
			res.ReclaimedBytes += bytes
			continue
		}
		if _, err := m.DeleteWorkdir(ctx, cand.ID, false, true, hasRunningTasks); err != nil {
			continue
		}
		res.RemovedWorkdirs = append(res.RemovedWorkdirs, cand.ID)
		res.ReclaimedBytes += bytes
	}

	snapTTL := opts.SnapshotIdleTTL
	if snapTTL <= 0 {
		snapTTL = defaultSnapshotIdleTTL
	}
	prunedSnaps, snapBytes, err := m.snapshots.PruneSnapshots(now, snapTTL, opts.DryRun)
	res.PrunedSnapshots = prunedSnaps
	res.ReclaimedBytes += snapBytes
	return res, err
}

func (m *WorkdirManager) precheckWorkdirClean(ctx context.Context, wd ManagedWorkdir) error {
	for _, wt := range wd.Worktrees {
		b := m.backends[wt.Backend]
		if b == nil {
			b = gitWorktreeBackend{}
		}
		st, err := b.Status(ctx, wt)
		if err != nil {
			return err
		}
		if st.Dirty || st.UnpushedCommits > 0 {
			return fmt.Errorf(
				"%w: worktree %q in %q has %d dirty files and %d unpushed commits (pass force=true to override)",
				ErrWorktreeDirty, wt.Alias, wd.ID, st.DirtyFiles, st.UnpushedCommits,
			)
		}
	}
	return nil
}

// ResolveWorkdirMounts returns the ordered list of writable worktree mounts and read-only
// sibling mounts for constructing the multi-repo bwrap sandbox view.
func (m *WorkdirManager) ResolveWorkdirMounts(workdirID string) ([]WorkdirMountEntry, string, error) {
	wd, err := m.GetWorkdir(workdirID)
	if err != nil {
		return nil, "", err
	}
	entries := make([]WorkdirMountEntry, 0, len(wd.Worktrees)+len(wd.RoMounts))
	for _, wt := range wd.Worktrees {
		entries = append(entries, WorkdirMountEntry{
			Alias:           wt.Alias,
			HostRoot:        wt.Root,
			ReadOnly:        false,
			Backend:         wt.Backend,
			OverlayUpperDir: wt.UpperDir,
			OverlayWorkDir:  wt.WorkDir,
		})
	}
	for _, rm := range wd.RoMounts {
		entries = append(entries, WorkdirMountEntry{
			Alias:    rm.Alias,
			HostRoot: rm.Root,
			ReadOnly: true,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Alias < entries[j].Alias
	})
	return entries, wd.TmpDir, nil
}

// ResolveWorktreeWorkspace resolves a managed worktree ID (wt_*) or workdir ID (wd_* + optional repo alias)
// into a workspace.Workspace view after enforcing session ownership and expiration checks.
func (m *WorkdirManager) ResolveWorktreeWorkspace(ctx context.Context, id, repoAlias string) (workspace.Workspace, bool, error) {
	if m == nil {
		return workspace.Workspace{}, false, nil
	}
	cleanID := strings.TrimSpace(id)
	if !strings.HasPrefix(cleanID, "wt_") && !strings.HasPrefix(cleanID, "wd_") {
		return workspace.Workspace{}, false, nil
	}
	cleanAlias := strings.TrimSpace(repoAlias)
	caller := tools.SessionOwnerFromContext(ctx)

	m.mu.RLock()
	now := m.now().UTC()
	var matchedWD ManagedWorkdir
	var matchedWT *ManagedWorktree
	var matchedRO *ManagedRoMount
	found := false

	if strings.HasPrefix(cleanID, "wt_") {
		for _, wd := range m.workdirs {
			if wd.IsExpired(now) {
				continue
			}
			for _, wt := range wd.Worktrees {
				if wt.ID == cleanID {
					matchedWD = cloneManagedWorkdir(wd)
					wtCopy := wt
					matchedWT = &wtCopy
					found = true
					break
				}
			}
			if found {
				break
			}
		}
	} else if wd, ok := m.workdirs[cleanID]; ok && !wd.IsExpired(now) {
		matchedWD = cloneManagedWorkdir(wd)
		if cleanAlias != "" {
			if wt, exists := matchedWD.Worktrees[cleanAlias]; exists {
				wtCopy := wt
				matchedWT = &wtCopy
				found = true
			} else if rm, exists := matchedWD.RoMounts[cleanAlias]; exists {
				rmCopy := rm
				matchedRO = &rmCopy
				found = true
			}
		} else if len(matchedWD.Worktrees) == 1 {
			for _, wt := range matchedWD.Worktrees {
				wtCopy := wt
				matchedWT = &wtCopy
				found = true
			}
		}
	}
	m.mu.RUnlock()

	if !found {
		return workspace.Workspace{}, false, nil
	}
	if err := checkWorkdirOwner(matchedWD, caller); err != nil {
		return workspace.Workspace{}, true, err
	}
	if matchedWT != nil {
		return workspace.Workspace{
			ID:            matchedWT.ID,
			Repo:          matchedWT.Repo,
			Branch:        matchedWT.Branch,
			BaseSHA:       matchedWT.BaseSHA,
			BaseRef:       matchedWT.BaseRef,
			BaseRefSource: matchedWT.BaseRefSource,
			Root:          matchedWT.Root,
			Mode:          matchedWD.Mode,
			Kind:          workspace.KindSession,
			Purpose:       matchedWD.Purpose,
			ParentID:      matchedWT.SourceWorkspaceID,
			CreatedAt:     matchedWT.CreatedAt,
			ExpiresAt:     matchedWD.ExpiresAt,
		}, true, nil
	}
	return workspace.Workspace{
		ID:            matchedWD.ID + ":" + matchedRO.Alias,
		Repo:          matchedRO.Repo,
		BaseSHA:       matchedRO.PinnedHeadSHA,
		BaseRef:       matchedRO.BaseRef,
		BaseRefSource: matchedRO.BaseRefSource,
		Root:          matchedRO.Root,
		Mode:          workspace.ModeRead,
		Kind:          workspace.KindBaseline,
		ReadOnly:      true,
		Immutable:     true,
		Purpose:       matchedWD.Purpose,
		ParentID:      matchedRO.SourceWorkspaceID,
	}, true, nil
}
