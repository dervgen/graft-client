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
	healthTracker   *HealthTracker
	layout          *SandboxLayout
	workdirs        map[string]ManagedWorkdir
	wdLocks         map[string]*repoLockEntry
	statePath       string
	caps            StorageCapabilities
	softDiskBytes   uint64
	hardDiskBytes   uint64
	maxWorkdirs     int
	defaultTTL      time.Duration
	activeGrace     time.Duration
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

// SetLRUActiveGrace dynamically updates the active grace window protecting recently used
// workdirs from soft-watermark/quota LRU eviction.
func (m *WorkdirManager) SetLRUActiveGrace(grace time.Duration) {
	if m == nil {
		return
	}
	m.mu.Lock()
	if grace > 0 {
		m.activeGrace = grace
	}
	m.mu.Unlock()
}

// SetHealthTracker binds a HealthTracker used to report non-fatal disk-soft-low warnings.
func (m *WorkdirManager) SetHealthTracker(ht *HealthTracker) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.healthTracker = ht
	m.mu.Unlock()
}

func (m *WorkdirManager) effectiveActiveGrace() time.Duration {
	if m == nil {
		return defaultLRUActiveGrace
	}
	m.mu.RLock()
	grace := m.activeGrace
	m.mu.RUnlock()
	if grace <= 0 {
		return defaultLRUActiveGrace
	}
	return grace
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
			SHA:           rmIn.SHA,
			Ref:           rmIn.Ref,
			HintBranch:    rmIn.HintBranch,
			FetchedSHA:    rmIn.FetchedSHA,
			FetchedBranch: rmIn.FetchedBranch,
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
		SHA:           in.SHA,
		Ref:           in.Ref,
		HintBranch:    in.HintBranch,
		FetchedSHA:    in.FetchedSHA,
		FetchedBranch: in.FetchedBranch,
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
