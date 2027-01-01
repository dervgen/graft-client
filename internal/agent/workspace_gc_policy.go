package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
)

func normalizeResourcePolicy(p ResourceConfig) ResourceConfig {
	out := p
	if out.MaxWorkspaces <= 0 {
		out.MaxWorkspaces = DefaultMaxWorkspaces
	}
	if out.MaxWorkdirs <= 0 {
		out.MaxWorkdirs = DefaultMaxWorkdirs
	}
	if out.WorkspaceTTLHours <= 0 {
		out.WorkspaceTTLHours = DefaultWorkspaceTTLHours
	}
	if out.WorkspaceIdleTTLHours <= 0 {
		out.WorkspaceIdleTTLHours = DefaultWorkspaceIdleTTLHours
	}
	if out.AutoGCIntervalMinutes <= 0 {
		out.AutoGCIntervalMinutes = DefaultAutoGCIntervalMinutes
	}
	if out.LRUActiveGraceMinutes <= 0 {
		out.LRUActiveGraceMinutes = DefaultLRUActiveGraceMinutes
	}
	if out.AutoCleanupMergedPR == nil {
		v := true
		out.AutoCleanupMergedPR = &v
	}
	return out
}

func limitsViewFromPolicy(p ResourceConfig) SandboxLimitsView {
	n := normalizeResourcePolicy(p)
	return SandboxLimitsView{
		MaxWorkspaces:         n.EffectiveMaxWorkspaces(),
		MaxWorkdirs:           n.EffectiveMaxWorkdirs(),
		WorkspaceTTLHours:     n.WorkspaceTTLHours,
		WorkspaceIdleTTLHours: n.WorkspaceIdleTTLHours,
		AutoGCIntervalMinutes: n.AutoGCIntervalMinutes,
		LRUActiveGraceMinutes: n.LRUActiveGraceMinutes,
		AutoCleanupMergedPR:   n.EffectiveAutoCleanupMergedPR(),
	}
}

// softDiskBackoffGrace computes a reduced LRU grace duration when free disk remains below
// defaultSoftDiskFreeBytes (10 GiB) after the primary activeGrace pass:
//   - < 2 GiB (hard emergency): 0 (evict any clean, non-running, unpinned, non-roRefd session)
//   - 2..4 GiB (critical low disk): min(activeGrace/4, 2m)
//   - 4..10 GiB (soft low disk): activeGrace / 2 (15m for default 30m grace, preserving <=10m active sessions)
func softDiskBackoffGrace(activeGrace time.Duration, diskFree uint64) time.Duration {
	if activeGrace <= 0 {
		return 0
	}
	if diskFree == 0 || diskFree >= defaultSoftDiskFreeBytes {
		return activeGrace
	}
	if diskFree < defaultHardDiskFreeBytes {
		return 0
	}
	if diskFree < softDiskCriticalFreeBytes {
		return min(activeGrace/4, softDiskCriticalGrace)
	}
	return activeGrace / 2
}

// SetHealthTracker binds a HealthTracker so auto-GC can report or clear disk-soft-low warnings,
// and wires rising-edge disk-soft-low activation to wake the background auto-GC loop immediately.
func (s *SandboxManager) SetHealthTracker(ht *HealthTracker) {
	if s == nil {
		return
	}
	s.mu.Lock()
	prev := s.healthTracker
	s.healthTracker = ht
	s.mu.Unlock()
	if ht != nil && ht != prev {
		ht.OnCodeActivated(healthCodeDiskSoftLow, s.TriggerAutoGC)
	}
}

// SetRunningTaskChecker wires live background-task checks so active workspaces are never evicted.
func (s *SandboxManager) SetRunningTaskChecker(fn func(string) bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.hasRunningTasks = fn
	s.mu.Unlock()
}

// SetPRMergedChecker wires remote GitHub/GitLab merged-PR probing for externally merged PRs.
func (s *SandboxManager) SetPRMergedChecker(fn func(ctx context.Context, ws workspace.Workspace) (bool, error)) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.checkPRMerged = fn
	s.mu.Unlock()
}

// SetApplyLimitsHandler registers the callback that persists updated ResourceConfig to agent.json
// and propagates live limits across runtime bridges.
func (s *SandboxManager) SetApplyLimitsHandler(fn func(next ResourceConfig) (ResourceConfig, error)) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.onApplyLimits = fn
	s.mu.Unlock()
}

// UpdatePolicy refreshes live capacity and auto-GC settings and wakes the GC loop if interval changed.
func (s *SandboxManager) UpdatePolicy(next ResourceConfig) {
	if s == nil {
		return
	}
	norm := normalizeResourcePolicy(next)
	s.mu.Lock()
	prevInterval := s.policy.EffectiveAutoGCInterval()
	s.policy = norm
	s.mu.Unlock()
	if norm.EffectiveAutoGCInterval() != prevInterval {
		if s.isDiskBelowSoftWatermark() {
			s.TriggerAutoGC()
			return
		}
		select {
		case s.gcWakeCh <- struct{}{}:
		default:
		}
	}
}

func (s *SandboxManager) policySnapshot() ResourceConfig {
	if s == nil {
		return normalizeResourcePolicy(ResourceConfig{})
	}
	s.mu.RLock()
	p := s.policy
	s.mu.RUnlock()
	return normalizeResourcePolicy(p)
}

func (s *SandboxManager) isRunning(id string) bool {
	if s == nil || strings.TrimSpace(id) == "" {
		return false
	}
	s.mu.RLock()
	fn := s.hasRunningTasks
	s.mu.RUnlock()
	return fn != nil && fn(id)
}

// MaxWorkspaces implements tools.SandboxBridge and returns the live workspace cap.
func (s *SandboxManager) MaxWorkspaces() int {
	return s.policySnapshot().EffectiveMaxWorkspaces()
}

const externalDiskSmallSandboxThreshold = int64(512 << 20) // 512 MiB

func formatDiskSoftLowWarning(diskFree uint64, activeGrace time.Duration) string {
	return formatDiskSoftLowWarningWithUsage(diskFree, activeGrace, -1, 0)
}

func formatDiskSoftLowWarningWithUsage(diskFree uint64, activeGrace time.Duration, graftUsedBytes, reclaimedBytes int64) string {
	if reclaimedBytes == 0 && graftUsedBytes >= 0 && graftUsedBytes < externalDiskSmallSandboxThreshold {
		return fmt.Sprintf(
			"external host disk pressure (free %.2f GiB below %.0f GiB soft watermark; graft sandbox uses %.1f MiB; clean non-graft host files/Docker caches)",
			float64(diskFree)/float64(1<<30),
			float64(defaultSoftDiskFreeBytes)/float64(1<<30),
			float64(graftUsedBytes)/float64(1<<20),
		)
	}
	effectiveGrace := softDiskBackoffGrace(activeGrace, diskFree)
	return fmt.Sprintf(
		"sandbox free disk %.2f GiB below %.0f GiB soft watermark; active workspaces protected by %s grace (clean unused caches or baselines)",
		float64(diskFree)/float64(1<<30),
		float64(defaultSoftDiskFreeBytes)/float64(1<<30),
		effectiveGrace,
	)
}

func (s *SandboxManager) totalGraftStorageBytes() int64 {
	var total int64
	if wsDir := s.workspacesDir(); wsDir != "" {
		total += measureDirBytes(wsDir)
	}
	if s.layout != nil && s.layout.Root != "" {
		total += measureDirBytes(s.layout.Root)
	}
	return total
}

// StorageUsageSnapshot returns current managed graft storage bytes and the last Auto-GC
// reclaimed bytes so Runner heartbeat/diag_probe disk checks preserve external host disk
// pressure wording instead of clobbering it.
func (s *SandboxManager) StorageUsageSnapshot() (usedBytes, lastReclaimedBytes int64) {
	if s == nil {
		return -1, 0
	}
	s.mu.RLock()
	if s.lastGCResult != nil {
		lastReclaimedBytes = s.lastGCResult.ReclaimedBytes
	}
	s.mu.RUnlock()
	return s.totalGraftStorageBytes(), lastReclaimedBytes
}

func (s *SandboxManager) syncDiskSoftLowHealth(pol ResourceConfig, res *SandboxCleanupResult) {
	s.mu.RLock()
	ht := s.healthTracker
	s.mu.RUnlock()
	if ht == nil {
		return
	}
	diskFree := res.DiskFreeBytes
	var diskErr error
	if df, err := s.currentDiskFree(); err == nil {
		diskFree = df
		res.DiskFreeBytes = df
	} else if diskFree == 0 {
		diskErr = err
	}
	if diskErr != nil || diskFree == 0 {
		return
	}
	if diskFree >= defaultSoftDiskFreeBytes {
		ht.Clear(healthCodeDiskSoftLow)
		return
	}
	graftUsed := s.totalGraftStorageBytes()
	ht.SetWithSeverity(
		healthCodeDiskSoftLow,
		"warn",
		formatDiskSoftLowWarningWithUsage(diskFree, pol.EffectiveLRUActiveGrace(), graftUsed, res.ReclaimedBytes),
	)
}

func (s *SandboxManager) shouldCheckRemotePR(wsID string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastPRCheck == nil {
		s.lastPRCheck = make(map[string]time.Time)
	}
	if last, ok := s.lastPRCheck[wsID]; ok && now.Sub(last) < remotePRCheckCooldown {
		return false
	}
	s.lastPRCheck[wsID] = now
	return true
}

// SetPinned implements tools.SandboxBridge.
func (s *SandboxManager) SetPinned(_ context.Context, targetID string, pinned bool) (any, error) {
	if s == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	id := strings.TrimSpace(targetID)
	if strings.HasPrefix(id, "wd_") {
		if s.workdirs == nil {
			return nil, wrapWorkdirToolError(ErrWorkdirNotFound)
		}
		wd, err := s.workdirs.SetPinned(id, pinned)
		if err != nil {
			return nil, wrapWorkdirToolError(err)
		}
		return map[string]any{
			"workdir_id": wd.ID,
			"pinned":     wd.Pinned,
		}, nil
	}
	if s.registry == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirNotFound)
	}
	ws, err := s.registry.SetPinned(id, pinned)
	if err != nil {
		return nil, wrapWorkdirToolError(err)
	}
	return map[string]any{
		"workspace_id": ws.ID,
		"pinned":       ws.Pinned,
	}, nil
}

// ExtendTTL implements tools.SandboxBridge.
func (s *SandboxManager) ExtendTTL(_ context.Context, targetID string, ttl time.Duration) (any, error) {
	if s == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	id := strings.TrimSpace(targetID)
	expiresAt := s.now().UTC().Add(ttl)
	if strings.HasPrefix(id, "wd_") {
		if s.workdirs == nil {
			return nil, wrapWorkdirToolError(ErrWorkdirNotFound)
		}
		wd, err := s.workdirs.ExtendTTL(id, expiresAt)
		if err != nil {
			return nil, wrapWorkdirToolError(err)
		}
		return map[string]any{
			"workdir_id": wd.ID,
			"expires_at": wd.ExpiresAt,
		}, nil
	}
	if s.registry == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirNotFound)
	}
	ws, err := s.registry.ExtendTTL(id, expiresAt)
	if err != nil {
		return nil, wrapWorkdirToolError(err)
	}
	return map[string]any{
		"workspace_id": ws.ID,
		"expires_at":   ws.ExpiresAt,
	}, nil
}

// GetLimits implements tools.SandboxBridge.
func (s *SandboxManager) GetLimits(_ context.Context) (any, error) {
	if s == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	return map[string]any{
		"limits": limitsViewFromPolicy(s.policySnapshot()),
		"bounds": map[string]any{
			"max_workspaces":           map[string]int{"min": MinMaxWorkspaces, "max": MaxAllowedWorkspaces, "default": DefaultMaxWorkspaces},
			"max_workdirs":             map[string]int{"min": MinMaxWorkdirs, "max": MaxAllowedWorkdirs, "default": DefaultMaxWorkdirs},
			"workspace_ttl_hours":      map[string]int{"min": MinWorkspaceTTLHours, "max": MaxWorkspaceTTLHours, "default": DefaultWorkspaceTTLHours},
			"workspace_idle_ttl_hours": map[string]int{"min": MinWorkspaceIdleTTLHours, "max": MaxWorkspaceIdleTTLHours, "default": DefaultWorkspaceIdleTTLHours},
			"auto_gc_interval_minutes": map[string]int{"min": MinAutoGCIntervalMinutes, "max": MaxAutoGCIntervalMinutes, "default": DefaultAutoGCIntervalMinutes},
			"lru_active_grace_minutes": map[string]int{"min": MinLRUActiveGraceMinutes, "max": MaxLRUActiveGraceMinutes, "default": DefaultLRUActiveGraceMinutes},
		},
	}, nil
}

// SetLimits implements tools.SandboxBridge.
func (s *SandboxManager) SetLimits(_ context.Context, patch tools.SandboxLimitsPatch) (any, error) {
	if s == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	cur := s.policySnapshot()
	next := cur
	if patch.MaxWorkspaces != nil {
		next.MaxWorkspaces = *patch.MaxWorkspaces
	}
	if patch.MaxWorkdirs != nil {
		next.MaxWorkdirs = *patch.MaxWorkdirs
	}
	if patch.WorkspaceTTLHours != nil {
		next.WorkspaceTTLHours = *patch.WorkspaceTTLHours
	}
	if patch.WorkspaceIdleTTLHours != nil {
		next.WorkspaceIdleTTLHours = *patch.WorkspaceIdleTTLHours
	}
	if patch.AutoGCIntervalMinutes != nil {
		next.AutoGCIntervalMinutes = *patch.AutoGCIntervalMinutes
	}
	if patch.AutoCleanupMergedPR != nil {
		v := *patch.AutoCleanupMergedPR
		next.AutoCleanupMergedPR = &v
	}
	if patch.DryRun {
		return map[string]any{
			"dry_run": true,
			"before":  limitsViewFromPolicy(cur),
			"after":   limitsViewFromPolicy(next),
		}, nil
	}

	s.mu.RLock()
	applyFn := s.onApplyLimits
	s.mu.RUnlock()
	if applyFn != nil {
		applied, err := applyFn(next)
		if err != nil {
			return nil, wrapWorkdirToolError(err)
		}
		next = normalizeResourcePolicy(applied)
	}
	s.UpdatePolicy(next)
	return map[string]any{
		"updated":   true,
		"persisted": applyFn != nil,
		"before":    limitsViewFromPolicy(cur),
		"limits":    limitsViewFromPolicy(next),
	}, nil
}

// ListTrash implements tools.SandboxBridge.
func (s *SandboxManager) ListTrash(_ context.Context) (any, error) {
	if s == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	items := s.readTrashItems()
	var total int64
	for _, it := range items {
		total += it.SizeBytes
	}
	return map[string]any{
		"files":       items,
		"count":       len(items),
		"total_bytes": total,
	}, nil
}

// PurgeTrash implements tools.SandboxBridge.
func (s *SandboxManager) PurgeTrash(_ context.Context, dryRun bool) (any, error) {
	if s == nil {
		return nil, wrapWorkdirToolError(ErrWorkdirInvalid)
	}
	if s.layout == nil || s.layout.TrashDir == "" {
		return map[string]any{
			"purged_files":    []string{},
			"reclaimed_bytes": int64(0),
			"dry_run":         dryRun,
		}, nil
	}
	items := s.readTrashItems()
	purged := make([]string, 0, len(items))
	var reclaimed int64
	for _, it := range items {
		full := filepath.Join(s.layout.TrashDir, it.Name)
		if !dryRun {
			if err := os.Remove(full); err != nil && !errors.Is(err, os.ErrNotExist) {
				continue
			}
		}
		purged = append(purged, it.Name)
		reclaimed += it.SizeBytes
	}
	return map[string]any{
		"purged_files":    purged,
		"reclaimed_bytes": reclaimed,
		"dry_run":         dryRun,
	}, nil
}
