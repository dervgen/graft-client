package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/dervgen/graft-common/atomicfile"
)

const (
	defaultUpdateStartupJitterMin = 30 * time.Second
	defaultUpdateStartupJitterMax = 5 * time.Minute
	defaultUpdateBusyRetryDelay   = 5 * time.Minute
	defaultUpdateMaxBusyDefer     = 4 * time.Hour
	defaultUpdateHintMinInterval  = 30 * time.Minute
	defaultUpdateDrainTimeout     = 60 * time.Second
)

var updateFailureBackoffs = []time.Duration{
	5 * time.Minute,
	15 * time.Minute,
	1 * time.Hour,
	6 * time.Hour,
}

type updateTrigger struct {
	apply        bool
	ignoreWindow bool
}

// UpdateSchedulerConfig configures the Supervisor-owned background auto-update scheduler.
type UpdateSchedulerConfig struct {
	StateDir          string
	ConfigPath        string
	Executable        string
	ProcessArgs       []string
	Version           string
	Commit            string
	AgentID           string
	AutoUpdate        AutoUpdateConfig
	ManifestURL       string // optional template override (defaults to DefaultUpdateManifestURL)
	PubKeys           []ed25519.PublicKey
	AllowLoopbackHTTP bool
	StartupJitterMin  time.Duration
	StartupJitterMax  time.Duration
	DrainTimeout      time.Duration
	BusyRetryDelay    time.Duration
	HintMinInterval   time.Duration
	HTTPClient        *http.Client
	SelfCheck         func(ctx context.Context, binaryPath, expectedVersion string) error
	DiskFreeFn        func(path string) (uint64, error)
	DrainFn           func(ctx context.Context, toVersion string, timeout time.Duration) error
	RestartFn         func(targetPath string, args []string) error
	OnStatus          func(UpdateStatusSnapshot)
	OnEvent           func(kind, summary string, detail map[string]any)
	OnSwapDone        func()
	Logger            *slog.Logger
	Now               func() time.Time
}

// UpdateScheduler coordinates periodic signed update checks, background staging,
// idle drain, atomic binary replacement, and cross-platform supervisor restart.
type UpdateScheduler struct {
	cfg      UpdateSchedulerConfig
	now      func() time.Time
	triggerC chan updateTrigger

	mu               sync.Mutex
	stateMu          sync.Mutex
	autoCfg          AutoUpdateConfig
	status           UpdateStatusSnapshot
	consecutiveFails int
	firstBusyAt      time.Time
	lastHintAt       time.Time
	runInFlight      bool
}

// NewUpdateScheduler constructs an UpdateScheduler initialized from persisted state.
func NewUpdateScheduler(cfg UpdateSchedulerConfig) *UpdateScheduler {
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	if cfg.AutoUpdate.Mode == "" {
		cfg.AutoUpdate.Mode = "apply"
	}
	if cfg.AutoUpdate.Track == "" {
		cfg.AutoUpdate.Track = "stable"
	}
	if cfg.AutoUpdate.CheckIntervalHours <= 0 {
		cfg.AutoUpdate.CheckIntervalHours = 6
	}
	if cfg.DrainTimeout <= 0 {
		cfg.DrainTimeout = defaultUpdateDrainTimeout
	}
	if cfg.BusyRetryDelay <= 0 {
		cfg.BusyRetryDelay = defaultUpdateBusyRetryDelay
	}
	if cfg.HintMinInterval <= 0 {
		cfg.HintMinInterval = defaultUpdateHintMinInterval
	}
	if cfg.RestartFn == nil {
		cfg.RestartFn = RestartSelf
	}
	st, _ := LoadUpdateState(cfg.StateDir)
	snap := st.Snapshot(cfg.AutoUpdate, cfg.Version)
	if cfg.AutoUpdate.Mode == "off" {
		snap.State = "disabled"
	}
	return &UpdateScheduler{
		cfg:      cfg,
		now:      cfg.Now,
		triggerC: make(chan updateTrigger, 4),
		autoCfg:  cfg.AutoUpdate,
		status:   snap,
	}
}

// Status returns the current redacted UpdateStatusSnapshot.
func (u *UpdateScheduler) Status() UpdateStatusSnapshot {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.status
}

// SyncFromState refreshes the in-memory status snapshot from persisted UpdateState.
func (u *UpdateScheduler) SyncFromState(st UpdateState) {
	u.mu.Lock()
	snap := st.Snapshot(u.autoCfg, u.cfg.Version)
	if u.autoCfg.Mode == "off" {
		snap.State = "disabled"
	}
	u.status = snap
	u.mu.Unlock()
	u.emitStatus(snap)
}

// SetConfig updates hot-reloadable auto-update preferences and clears cached ETags
// when switching modes or tracks so a deferred/notified release is re-evaluated immediately.
func (u *UpdateScheduler) SetConfig(autoCfg AutoUpdateConfig) {
	u.mu.Lock()
	if autoCfg.Mode == "" {
		autoCfg.Mode = "apply"
	}
	if autoCfg.Track == "" {
		autoCfg.Track = "stable"
	}
	if autoCfg.CheckIntervalHours <= 0 {
		autoCfg.CheckIntervalHours = 6
	}
	changedModeOrTrack := autoCfg.Mode != u.autoCfg.Mode || autoCfg.Track != u.autoCfg.Track
	u.autoCfg = autoCfg
	u.status.Mode = autoCfg.Mode
	u.status.Track = autoCfg.Track
	u.status.CheckIntervalHours = autoCfg.CheckIntervalHours
	if autoCfg.Mode == "off" {
		u.status.State = "disabled"
	} else if u.status.State == "disabled" {
		if u.status.PendingVersion != "" {
			u.status.State = "pending_verify"
		} else {
			u.status.State = "idle"
		}
	}
	snap := u.status
	u.mu.Unlock()
	if changedModeOrTrack && u.cfg.StateDir != "" {
		u.stateMu.Lock()
		if st, err := LoadUpdateState(u.cfg.StateDir); err == nil && len(st.ETagByTrack) > 0 {
			delete(st.ETagByTrack, autoCfg.Track)
			_ = SaveUpdateState(u.cfg.StateDir, st)
		}
		u.stateMu.Unlock()
	}
	u.emitStatus(snap)
	if changedModeOrTrack && autoCfg.Mode == "apply" {
		// Respect maintenance_window on hot-reload; only explicit manual requests bypass it.
		u.trigger(true, false)
	}
}

func (u *UpdateScheduler) emitStatus(snap UpdateStatusSnapshot) {
	if u.cfg.OnStatus != nil {
		u.cfg.OnStatus(snap)
	}
}

func (u *UpdateScheduler) updateStatus(fn func(*UpdateStatusSnapshot)) {
	u.mu.Lock()
	fn(&u.status)
	snap := u.status
	u.mu.Unlock()
	u.emitStatus(snap)
}

func (u *UpdateScheduler) currentAutoCfg() AutoUpdateConfig {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.autoCfg
}

// TriggerCheck requests a non-blocking update check (and optional immediate apply ignoring maintenance window).
func (u *UpdateScheduler) TriggerCheck(apply bool) {
	u.trigger(apply, apply)
}

func (u *UpdateScheduler) trigger(apply, ignoreWindow bool) {
	select {
	case u.triggerC <- updateTrigger{apply: apply, ignoreWindow: ignoreWindow}:
	default:
	}
}

// NotifyHint requests an accelerated check when graft-console advertises a newer version.
// Respects the configured maintenance_window for non-security updates.
func (u *UpdateScheduler) NotifyHint(minVer, recVer string) {
	newer := (minVer != "" && CompareSemVer(minVer, u.cfg.Version) > 0) ||
		(recVer != "" && CompareSemVer(recVer, u.cfg.Version) > 0)
	if !newer {
		return
	}
	u.mu.Lock()
	if !u.lastHintAt.IsZero() && u.now().Sub(u.lastHintAt) < u.cfg.HintMinInterval {
		u.mu.Unlock()
		return
	}
	u.lastHintAt = u.now()
	u.mu.Unlock()
	u.trigger(u.currentAutoCfg().Mode == "apply", false)
}

// CheckAndApplyNow executes one immediate check/apply cycle synchronously (used by LocalAPI and tests).
func (u *UpdateScheduler) CheckAndApplyNow(ctx context.Context, apply bool) (UpdateResult, error) {
	return u.runOnce(ctx, apply, apply)
}

func randomDurationBetween(lo, hi time.Duration) time.Duration {
	if hi <= lo {
		return lo
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return lo
	}
	span := uint64(hi - lo)
	return lo + time.Duration(binary.BigEndian.Uint64(b[:])%span)
}

func jitterInterval(base time.Duration) time.Duration {
	if base <= 0 {
		return 6 * time.Hour
	}
	delta := base * 15 / 100
	if delta <= 0 {
		return base
	}
	return randomDurationBetween(base-delta, base+delta)
}

// Run executes the background auto-update loop until ctx is canceled.
func (u *UpdateScheduler) Run(ctx context.Context) {
	lo, hi := u.cfg.StartupJitterMin, u.cfg.StartupJitterMax
	if lo == 0 && hi == 0 {
		lo, hi = defaultUpdateStartupJitterMin, defaultUpdateStartupJitterMax
	}
	nextDelay := randomDurationBetween(lo, hi)
	timer := time.NewTimer(nextDelay)
	defer timer.Stop()

	for {
		var applyNow, ignoreWin bool
		select {
		case <-ctx.Done():
			return
		case trig := <-u.triggerC:
			timer.Stop()
			applyNow, ignoreWin = trig.apply, trig.ignoreWindow
		case <-timer.C:
			applyNow = u.currentAutoCfg().Mode == "apply"
		}

		res, err := u.runOnce(ctx, applyNow, ignoreWin)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			if errors.Is(err, ErrUpdateBusy) {
				u.mu.Lock()
				if u.firstBusyAt.IsZero() {
					u.firstBusyAt = u.now()
				}
				elapsed := u.now().Sub(u.firstBusyAt)
				u.mu.Unlock()
				if elapsed >= defaultUpdateMaxBusyDefer && u.cfg.Logger != nil {
					u.cfg.Logger.Warn("updater: update still deferred waiting for idle daemon; restart manually when convenient",
						"target_version", res.LatestVersion,
						"deferred_for", elapsed.String(),
					)
				}
				timer.Reset(u.cfg.BusyRetryDelay)
				continue
			}
			u.mu.Lock()
			idx := min(u.consecutiveFails, len(updateFailureBackoffs)-1)
			u.consecutiveFails++
			u.mu.Unlock()
			timer.Reset(updateFailureBackoffs[idx])
			continue
		}

		u.mu.Lock()
		u.consecutiveFails = 0
		if res.Status != "deferred_busy" {
			u.firstBusyAt = time.Time{}
		}
		u.mu.Unlock()

		base := time.Duration(u.currentAutoCfg().CheckIntervalHours) * time.Hour
		timer.Reset(jitterInterval(base))
	}
}

func (u *UpdateScheduler) runOnce(ctx context.Context, applyRequested, ignoreWindow bool) (UpdateResult, error) {
	u.mu.Lock()
	if u.runInFlight {
		u.mu.Unlock()
		return UpdateResult{Status: "busy", Mode: u.autoCfg.Mode, Track: u.autoCfg.Track, CurrentVersion: u.cfg.Version}, nil
	}
	u.runInFlight = true
	autoCfg := u.autoCfg
	u.mu.Unlock()
	defer func() {
		u.mu.Lock()
		u.runInFlight = false
		u.mu.Unlock()
	}()

	mode := autoCfg.Mode
	if mode == "off" {
		u.updateStatus(func(s *UpdateStatusSnapshot) {
			s.Mode = "off"
			s.State = "disabled"
		})
		return UpdateResult{Track: autoCfg.Track, CurrentVersion: u.cfg.Version, Mode: "off", Status: "disabled"}, nil
	}
	if !applyRequested && mode == "apply" {
		mode = "notify"
	}

	targetPath, err := ResolveUpdateTargetPath(u.cfg.Executable)
	if err != nil {
		u.updateStatus(func(s *UpdateStatusSnapshot) {
			s.State = "error"
			s.LastError = err.Error()
		})
		return UpdateResult{}, err
	}
	env := DetectUpdateEnvironment(targetPath, u.cfg.Version, u.cfg.Commit, u.cfg.PubKeys)
	if env.IsDevBuild {
		u.updateStatus(func(s *UpdateStatusSnapshot) {
			s.State = "skipped_dev_build"
			s.LastError = ""
		})
		return UpdateResult{Track: autoCfg.Track, CurrentVersion: u.cfg.Version, Mode: mode, Status: "skipped_dev_build", Message: env.Reason}, nil
	}

	manifestOverride := autoCfg.ManifestURL
	if manifestOverride == "" {
		manifestOverride = u.cfg.ManifestURL
	}
	manifestURL := ResolveDefaultManifestURL(manifestOverride, autoCfg.Track)
	if manifestURL == "" {
		u.updateStatus(func(s *UpdateStatusSnapshot) {
			s.State = "skipped_dev_build"
			s.LastError = ""
		})
		return UpdateResult{Track: autoCfg.Track, CurrentVersion: u.cfg.Version, Mode: mode, Status: "skipped_dev_build", Message: "no manifest URL configured"}, nil
	}

	u.stateMu.Lock()
	st, _ := LoadUpdateState(u.cfg.StateDir)
	if st.Phase == "pending_verify" {
		u.stateMu.Unlock()
		return UpdateResult{Track: autoCfg.Track, CurrentVersion: u.cfg.Version, Mode: mode, Status: "pending_verify", LatestVersion: st.ToVersion}, nil
	}
	installID, genID := EnsureInstallID(&st, u.cfg.AgentID)
	if genID {
		_ = SaveUpdateState(u.cfg.StateDir, st)
	}
	minSeq := uint64(0)
	if st.LastSeqByTrack != nil {
		minSeq = st.LastSeqByTrack[autoCfg.Track]
	}
	// Only send conditional If-None-Match when the previous check confirmed we were
	// already up to date (or explicitly skipping a rolled-back version). Otherwise a
	// deferred_window / deferred_busy / deferred_disk_low / notify release would get
	// 304 Not Modified and stall permanently until the next manifest publish.
	etag := ""
	if st.ETagByTrack != nil && (st.LastStatus == "up_to_date" || st.LastStatus == "skipped_failed_version") {
		etag = st.ETagByTrack[autoCfg.Track]
	}
	failedSnapshot := append([]string(nil), st.FailedVersions...)
	u.stateMu.Unlock()

	u.updateStatus(func(s *UpdateStatusSnapshot) {
		s.State = "checking"
		s.LastError = ""
		s.ManagedExternally = env.ManagedExternally
		s.ReadOnlyBinary = env.ReadOnlyDir
	})

	res, err := RunSelfUpdate(ctx, UpdateOptions{
		Track:             autoCfg.Track,
		CurrentVersion:    u.cfg.Version,
		Commit:            u.cfg.Commit,
		ManifestURL:       manifestURL,
		TrustedPubKeys:    u.cfg.PubKeys,
		TargetPath:        targetPath,
		ConfigPath:        u.cfg.ConfigPath,
		StateDir:          u.cfg.StateDir,
		InstallID:         installID,
		AutoUpdateMode:    mode,
		StageOnly:         mode == "apply",
		KeepBackup:        true,
		Unattended:        true,
		AllowPrerelease:   autoCfg.AllowPrerelease,
		AllowLoopbackHTTP: u.cfg.AllowLoopbackHTTP,
		IfNoneMatch:       etag,
		MinSeq:            minSeq,
		FailedVersions:    failedSnapshot,
		MaintenanceWindow: autoCfg.MaintenanceWindow,
		IgnoreWindow:      ignoreWindow,
		Now:               u.now,
		HTTPClient:        u.cfg.HTTPClient,
		SelfCheck:         u.cfg.SelfCheck,
		DiskFreeFn:        u.cfg.DiskFreeFn,
	})
	now := u.now().UTC()
	// Reload latest state from disk before applying updates so concurrent SetConfig ETag clears
	// or FailedVersions additions made during the HTTP download are never clobbered.
	if err != nil {
		u.stateMu.Lock()
		if latest, lErr := LoadUpdateState(u.cfg.StateDir); lErr == nil {
			st = latest
		}
		st.LastCheckAt = now
		st.LastStatus = "error"
		st.LastError = err.Error()
		_ = SaveUpdateState(u.cfg.StateDir, st)
		u.stateMu.Unlock()
		u.updateStatus(func(s *UpdateStatusSnapshot) {
			s.State = "error"
			s.LastCheckAt = now
			s.LastError = err.Error()
		})
		if u.cfg.Logger != nil {
			u.cfg.Logger.Warn("updater: update check/stage failed", "error", err)
		}
		return res, err
	}

	u.stateMu.Lock()
	if latest, lErr := LoadUpdateState(u.cfg.StateDir); lErr == nil {
		st = latest
	}
	st.LastCheckAt = now
	if res.Status == "up_to_date" || res.Status == "skipped_failed_version" {
		if res.ManifestETag != "" {
			if st.ETagByTrack == nil {
				st.ETagByTrack = make(map[string]string)
			}
			st.ETagByTrack[autoCfg.Track] = res.ManifestETag
		}
	} else if st.ETagByTrack != nil {
		delete(st.ETagByTrack, autoCfg.Track)
	}
	if res.ManifestSeq > 0 {
		if st.LastSeqByTrack == nil {
			st.LastSeqByTrack = make(map[string]uint64)
		}
		if res.ManifestSeq > st.LastSeqByTrack[autoCfg.Track] {
			st.LastSeqByTrack[autoCfg.Track] = res.ManifestSeq
		}
	}
	if res.LatestVersion != "" {
		st.LatestVersion = res.LatestVersion
	}
	st.LastStatus = res.Status
	st.LastError = ""
	if !res.Staged {
		_ = SaveUpdateState(u.cfg.StateDir, st)
		u.stateMu.Unlock()
		u.updateStatus(func(s *UpdateStatusSnapshot) {
			s.State = res.Status
			s.LastCheckAt = now
			s.LatestVersion = st.LatestVersion
			s.UpdateAvailable = res.UpdateAvailable
			s.ReadOnlyBinary = res.Status == "notify_readonly"
			s.ManagedExternally = res.Status == "notify_managed_externally"
			s.LastError = ""
		})
		return res, nil
	}
	u.stateMu.Unlock()

	// Stage 2: Drain active worker calls gracefully before touching the live binary.
	defer func() {
		if res.StagedPath != "" {
			_ = os.Remove(res.StagedPath)
		}
	}()
	if u.cfg.OnSwapDone != nil {
		defer u.cfg.OnSwapDone()
	}
	u.updateStatus(func(s *UpdateStatusSnapshot) {
		s.State = "draining"
		s.PendingVersion = res.LatestVersion
		s.LastCheckAt = now
		s.UpdateAvailable = true
	})
	if u.cfg.DrainFn != nil {
		if dErr := u.cfg.DrainFn(ctx, res.LatestVersion, u.cfg.DrainTimeout); dErr != nil {
			u.stateMu.Lock()
			if latest, lErr := LoadUpdateState(u.cfg.StateDir); lErr == nil {
				st = latest
			}
			if errors.Is(dErr, ErrUpdateBusy) {
				st.LastStatus = "deferred_busy"
				_ = SaveUpdateState(u.cfg.StateDir, st)
				u.stateMu.Unlock()
				u.updateStatus(func(s *UpdateStatusSnapshot) {
					s.State = "deferred_busy"
					s.PendingVersion = ""
				})
				return res, ErrUpdateBusy
			}
			st.LastStatus = "error"
			st.LastError = dErr.Error()
			_ = SaveUpdateState(u.cfg.StateDir, st)
			u.stateMu.Unlock()
			u.updateStatus(func(s *UpdateStatusSnapshot) {
				s.State = "error"
				s.PendingVersion = ""
				s.LastError = dErr.Error()
			})
			return res, dErr
		}
	}

	// Stage 3: Lock, persist pending_verify marker, swap binary with .old backup, and restart.
	if u.cfg.StateDir != "" {
		if mkErr := os.MkdirAll(u.cfg.StateDir, 0o700); mkErr != nil {
			return res, mkErr
		}
		lock, lErr := atomicfile.AcquireDirLock(filepath.Join(u.cfg.StateDir, updateLockFileName))
		if lErr != nil {
			return res, fmt.Errorf("agent: acquire update lock for swap: %w", lErr)
		}
		defer func() { _ = lock.Close() }()
	}

	backupCandidate := targetPath + ".old"
	u.stateMu.Lock()
	if latest, lErr := LoadUpdateState(u.cfg.StateDir); lErr == nil {
		st = latest
	}
	st.Phase = "pending_verify"
	st.FromVersion = u.cfg.Version
	st.ToVersion = res.LatestVersion
	st.Track = autoCfg.Track
	st.BackupPath = backupCandidate
	st.StartedAt = now
	st.VerifyDeadline = now.Add(updateVerifyWindow)
	st.CrashCount = 0
	st.LastAppliedAt = now
	st.LastStatus = "pending_verify"
	st.LastError = ""
	if err := SaveUpdateState(u.cfg.StateDir, st); err != nil {
		u.stateMu.Unlock()
		return res, err
	}
	u.stateMu.Unlock()

	backupPath, err := InstallStagedBinary(res.StagedPath, targetPath, false, true)
	if err != nil {
		// If backupPath is empty, targetPath was NOT replaced; clear pending_verify safely.
		// Otherwise os.Rename succeeded and only SyncDir failed: preserve pending_verify rollback metadata.
		u.stateMu.Lock()
		if backupPath == "" {
			st.Phase = "idle"
			st.BackupPath = ""
			st.LastStatus = "error"
		} else {
			res.StagedPath = "" // consumed by rename
			st.BackupPath = backupPath
		}
		st.LastError = err.Error()
		_ = SaveUpdateState(u.cfg.StateDir, st)
		u.stateMu.Unlock()
		u.updateStatus(func(s *UpdateStatusSnapshot) {
			s.State = "error"
			if backupPath == "" {
				s.PendingVersion = ""
			}
			s.LastError = err.Error()
		})
		return res, err
	}
	res.StagedPath = "" // consumed by rename
	if backupPath != "" {
		u.stateMu.Lock()
		st.BackupPath = backupPath
		_ = SaveUpdateState(u.cfg.StateDir, st)
		u.stateMu.Unlock()
	}
	res.BackupPath = backupPath

	if u.cfg.Logger != nil {
		u.cfg.Logger.Info("updater: installed verified update; restarting supervisor",
			"from_version", u.cfg.Version,
			"to_version", res.LatestVersion,
			"track", autoCfg.Track,
		)
	}
	if u.cfg.RestartFn != nil {
		if rErr := u.cfg.RestartFn(targetPath, u.cfg.ProcessArgs); rErr != nil {
			// Restart failed immediately: restore previous binary and blacklist this version.
			u.stateMu.Lock()
			if rbErr := RollbackFromBackup(backupPath, targetPath); rbErr != nil {
				st.LastError = fmt.Sprintf("restart failed (%v) and rollback failed (%v)", rErr, rbErr)
			} else {
				st.LastError = fmt.Sprintf("restart failed (%v); rolled back to %s", rErr, u.cfg.Version)
				st.BackupPath = ""
			}
			st.Phase = "rolled_back"
			st.LastStatus = "rolled_back"
			st.RecordFailedVersion(res.LatestVersion)
			if sErr := SaveUpdateState(u.cfg.StateDir, st); sErr != nil && u.cfg.Logger != nil {
				u.cfg.Logger.Error("updater: failed to persist rollback state after restart error", "error", sErr)
			}
			u.stateMu.Unlock()
			if u.cfg.OnEvent != nil {
				u.cfg.OnEvent("self_update_rollback", "update_restart_failed", map[string]any{
					"from_version": u.cfg.Version,
					"to_version":   res.LatestVersion,
					"error":        rErr.Error(),
				})
			}
			u.updateStatus(func(s *UpdateStatusSnapshot) {
				s.State = "rolled_back"
				s.PendingVersion = ""
				s.LastError = st.LastError
				s.FailedVersions = append([]string(nil), st.FailedVersions...)
			})
			return res, rErr
		}
	}
	res.Applied = true
	res.Status = "pending_verify"
	res.Message = fmt.Sprintf("updated %s -> %s (restarting for health verification)", u.cfg.Version, res.LatestVersion)
	return res, nil
}
