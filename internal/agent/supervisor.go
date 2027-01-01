package agent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/solum/core/atomicfile"
)

const (
	defaultMaxWorkerRestarts = 5
	defaultRestartWindow     = 60 * time.Second
	defaultHangPingInterval  = 5 * time.Second
	defaultHangTimeout       = 15 * time.Second
	defaultBeaconInterval    = 30 * time.Second
)

var supervisorBackoffSteps = []time.Duration{
	1 * time.Second,
	2 * time.Second,
	5 * time.Second,
	15 * time.Second,
	30 * time.Second,
}

// SupervisorConfig configures the lightweight multi-process worker supervisor.
type SupervisorConfig struct {
	AutoUpdate             *AutoUpdateConfig
	Now                    func() time.Time
	Logger                 *slog.Logger
	Redactor               *redact.Redactor
	HTTPClient             *http.Client
	UpdateDiskFreeFn       func(path string) (uint64, error)
	UpdateSelfCheck        func(ctx context.Context, binaryPath, expectedVersion string) error
	UpdateHTTPClient       *http.Client
	UpdateRestartFn        func(targetPath string, args []string) error
	AgentID                string
	ConsoleURL             string
	Executable             string
	UpdateManifestURL      string
	TokenFile              string
	ConfigPath             string
	BinarySHA              string
	Commit                 string
	Version                string
	StateDir               string
	ExecWorkerMode         ExecWorkerMode
	ProcessArgs            []string
	WorkerArgs             []string
	WorkerSubcommand       []string
	UpdatePubKeys          []ed25519.PublicKey
	UpdateDrainTimeout     time.Duration
	UpdateVerifyStability  time.Duration
	UpdateVerifyWindow     time.Duration
	UpdateBusyRetryDelay   time.Duration
	MaxRestarts            int
	RestartWindow          time.Duration
	HangPingInterval       time.Duration
	HangTimeout            time.Duration
	BeaconInterval         time.Duration
	UpdateStartupJitterMax time.Duration
	UpdateStartupJitterMin time.Duration
	DisableAutoUpdate      bool
	AllowUpdateLoopback    bool
}

// Supervisor owns agent.lock/token rotation/incidents.jsonl and supervises the `_worker core`
// subprocess over Framed NDJSON stdin/stdout with crash-loop breaker and degraded beacon mode.
type Supervisor struct {
	now                func() time.Time
	updater            *UpdateScheduler
	execWorker         *ExecWorkerManager
	verifyCancel       func()
	stderr             *RedactedStderrRing
	activeCmd          *exec.Cmd
	beaconAcked        map[string]bool
	serverCaps         map[string]any
	swapDoneCh         chan struct{}
	httpCli            *http.Client
	activeIPC          *IPCConn
	restartC           chan struct{}
	workerExitCh       chan struct{}
	drainWaiters       map[int64]chan WorkerFrame
	lastErr            string
	pinnedManifestURL  string
	workerState        string
	restartTimes       []time.Time
	crashTimes         []time.Time
	baseUpdateCfg      AutoUpdateConfig
	status             protocol.WorkerStatus
	cfg                SupervisorConfig
	drainSeqGen        atomic.Int64
	mu                 sync.Mutex
	restarting         atomic.Bool
	beaconOn           atomic.Bool
	versionSkew        bool
	updateHandedOf     bool
	serverUpdatePaused bool
}

// NewSupervisor creates a Supervisor initialized with safe RFC-0019 defaults.
func NewSupervisor(cfg SupervisorConfig) *Supervisor {
	if cfg.MaxRestarts <= 0 {
		cfg.MaxRestarts = defaultMaxWorkerRestarts
	}
	if cfg.RestartWindow <= 0 {
		cfg.RestartWindow = defaultRestartWindow
	}
	if cfg.HangPingInterval <= 0 {
		cfg.HangPingInterval = defaultHangPingInterval
	}
	if cfg.HangTimeout <= 0 {
		cfg.HangTimeout = defaultHangTimeout
	}
	if cfg.BeaconInterval <= 0 {
		cfg.BeaconInterval = defaultBeaconInterval
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = newAgentHTTPClient(10 * time.Second)
	}
	if cfg.BinarySHA == "" && cfg.Executable != "" {
		cfg.BinarySHA = BinarySHA256(cfg.Executable)
	}
	if cfg.UpdateVerifyStability <= 0 {
		cfg.UpdateVerifyStability = updateStabilityDuration
	}
	if cfg.UpdateVerifyWindow <= 0 {
		cfg.UpdateVerifyWindow = updateVerifyWindow
	}
	s := &Supervisor{
		cfg:          cfg,
		now:          cfg.Now,
		httpCli:      cfg.HTTPClient,
		stderr:       NewRedactedStderrRing(WorkerStderrRingBytes, cfg.Redactor),
		restartC:     make(chan struct{}, 1),
		beaconAcked:  make(map[string]bool),
		drainWaiters: make(map[int64]chan WorkerFrame),
		status: protocol.WorkerStatus{
			Role:              "core",
			State:             "starting",
			SupervisorVersion: cfg.Version,
		},
	}
	if cfg.ExecWorkerMode == ExecWorkerModeIsolated && cfg.Executable != "" {
		s.execWorker = NewExecWorkerManager(ExecWorkerConfig{
			Executable:       cfg.Executable,
			StateDir:         cfg.StateDir,
			Version:          cfg.Version,
			BinarySHA:        cfg.BinarySHA,
			HangPingInterval: cfg.HangPingInterval,
			HangTimeout:      cfg.HangTimeout,
			MaxRestarts:      cfg.MaxRestarts,
			RestartWindow:    cfg.RestartWindow,
			Logger:           cfg.Logger,
			Redactor:         cfg.Redactor,
			Now:              cfg.Now,
		})
	}
	if cfg.StateDir != "" && strings.TrimSpace(cfg.Version) != "" {
		if archived, rErr := ReconcileUpdateStateForRunningVersion(cfg.StateDir, cfg.Version); rErr != nil && cfg.Logger != nil {
			cfg.Logger.Warn("updater: failed to reconcile stale update state on startup", "error", rErr)
		} else if archived && cfg.Logger != nil {
			cfg.Logger.Info("updater: archived stale update_state below running binary version", "running_version", cfg.Version)
		}
	}
	if !cfg.DisableAutoUpdate && cfg.StateDir != "" {
		effAuto := Config{AutoUpdate: cfg.AutoUpdate}.EffectiveAutoUpdate()
		effAuto.Mode = ResolveAutoUpdateMode(Config{AutoUpdate: cfg.AutoUpdate}, effAuto.Mode)
		pubKeys := cfg.UpdatePubKeys
		if len(pubKeys) == 0 && DefaultUpdatePubKeys != "" {
			if parsed, pErr := ParseEd25519PubKeys(DefaultUpdatePubKeys); pErr == nil {
				pubKeys = parsed
			}
		}
		manifestURL := effAuto.ManifestURL
		if manifestURL == "" {
			manifestURL = cfg.UpdateManifestURL
		}
		resolvedManifest := ResolveDefaultManifestURL(manifestURL, effAuto.Track)
		if len(pubKeys) > 0 && resolvedManifest != "" {
			s.pinnedManifestURL = manifestURL
			s.baseUpdateCfg = effAuto
			s.baseUpdateCfg.ManifestURL = manifestURL
			s.updater = NewUpdateScheduler(UpdateSchedulerConfig{
				StateDir:          cfg.StateDir,
				ConfigPath:        cfg.ConfigPath,
				Executable:        cfg.Executable,
				ProcessArgs:       cfg.ProcessArgs,
				Version:           cfg.Version,
				Commit:            cfg.Commit,
				AgentID:           cfg.AgentID,
				AutoUpdate:        effAuto,
				ManifestURL:       manifestURL,
				PubKeys:           pubKeys,
				AllowLoopbackHTTP: cfg.AllowUpdateLoopback,
				StartupJitterMin:  cfg.UpdateStartupJitterMin,
				StartupJitterMax:  cfg.UpdateStartupJitterMax,
				DrainTimeout:      cfg.UpdateDrainTimeout,
				BusyRetryDelay:    cfg.UpdateBusyRetryDelay,
				HTTPClient:        cfg.UpdateHTTPClient,
				SelfCheck:         cfg.UpdateSelfCheck,
				DiskFreeFn:        cfg.UpdateDiskFreeFn,
				DrainFn:           s.drainActiveWorker,
				RestartFn: func(targetPath string, args []string) error {
					s.mu.Lock()
					s.updateHandedOf = true
					s.mu.Unlock()
					fn := cfg.UpdateRestartFn
					if fn == nil {
						fn = RestartSelf
					}
					err := fn(targetPath, args)
					if err != nil {
						s.mu.Lock()
						s.updateHandedOf = false
						s.mu.Unlock()
					}
					return err
				},
				OnStatus: func(snap UpdateStatusSnapshot) {
					s.pushUpdateStatus(snap)
				},
				OnEvent: func(kind, summary string, detail map[string]any) {
					s.recordIncident(kind, "warn", toolspec.ErrClassUnknown, summary, detail)
				},
				OnSwapDone: func() {
					s.finishSwapWait()
				},
				Logger: cfg.Logger,
				Now:    cfg.Now,
			})
		}
	}
	return s
}

// WorkerStatus returns a thread-safe snapshot of current worker status.
func (s *Supervisor) WorkerStatus() protocol.WorkerStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// VersionSkew reports whether the running worker binary SHA-256 differs from the supervisor's.
func (s *Supervisor) VersionSkew() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.versionSkew
}

// StderrTail returns the redacted trailing stderr output captured from the worker.
func (s *Supervisor) StderrTail() string {
	return s.stderr.String()
}

// BeaconActive reports whether the supervisor is currently emitting degraded beacon heartbeats.
func (s *Supervisor) BeaconActive() bool {
	return s.beaconOn.Load()
}

// IsServerUpdatePaused reports whether console server_caps currently pauses automatic updates.
func (s *Supervisor) IsServerUpdatePaused() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.serverUpdatePaused
}

// ApplyServerCaps applies dynamic server_caps from console heartbeats to pause or resume
// the local UpdateScheduler when `update_paused` is true or the local track is in `update_paused_tracks`.
func (s *Supervisor) ApplyServerCaps(caps map[string]any) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if len(caps) == 0 {
		s.serverCaps = nil
	} else {
		cp := make(map[string]any, len(caps))
		for k, v := range caps {
			cp[k] = v
		}
		s.serverCaps = cp
	}
	eff, paused, changed, upd := s.reconcileUpdaterLocked()
	s.mu.Unlock()
	if upd != nil && changed {
		upd.SetConfig(eff)
		if s.cfg.Logger != nil {
			if paused {
				s.cfg.Logger.Warn("supervisor: paused UpdateScheduler due to console server_caps", "track", eff.Track)
			} else {
				s.cfg.Logger.Info("supervisor: resumed UpdateScheduler after console server_caps cleared", "track", eff.Track, "mode", eff.Mode)
			}
		}
	}
}

func (s *Supervisor) reconcileUpdaterLocked() (eff AutoUpdateConfig, paused, changed bool, upd *UpdateScheduler) {
	upd = s.updater
	eff = s.baseUpdateCfg
	eff.ManifestURL = s.pinnedManifestURL
	if eff.Mode == "" {
		eff.Mode = "apply"
	}
	if eff.Track == "" {
		eff.Track = "stable"
	}
	paused, _ = IsServerUpdatePausedForTrack(s.serverCaps, eff.Track)
	prevPaused := s.serverUpdatePaused
	s.serverUpdatePaused = paused
	if paused {
		eff.Mode = "off"
	}
	changed = paused != prevPaused
	return eff, paused, changed, upd
}

// ExecWorker returns the isolated `_worker exec` manager when --exec-worker=isolated is active.
func (s *Supervisor) ExecWorker() *ExecWorkerManager {
	if s == nil {
		return nil
	}
	return s.execWorker
}

// RestartWorker clears crash-loop state and triggers an immediate core worker relaunch.
func (s *Supervisor) RestartWorker() {
	s.mu.Lock()
	s.crashTimes = nil
	s.status.CrashLoop = false
	s.status.BackoffUntilMS = 0
	cmd := s.activeCmd
	s.mu.Unlock()
	killWorkerProcessGroup(cmd)
	select {
	case s.restartC <- struct{}{}:
	default:
	}
}

// RestartWorkerByRole restarts the specified worker role ("core" or "exec").
func (s *Supervisor) RestartWorkerByRole(role string) error {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "", "core":
		s.RestartWorker()
		return nil
	case "exec":
		if s.execWorker == nil {
			return errors.New("supervisor: isolated exec worker is not enabled (--exec-worker=inline)")
		}
		return s.execWorker.Restart()
	default:
		return fmt.Errorf("supervisor: unsupported worker role %q", role)
	}
}

func (s *Supervisor) recordIncident(kind, sev, errClass, summary string, detail map[string]any) {
	if s.cfg.StateDir == "" {
		return
	}
	now := s.now().UTC()
	_ = AppendIncidentRing(filepath.Join(s.cfg.StateDir, incidentFallbackFileName), protocol.AgentIncident{
		ID:             newIncidentID(),
		OccurredAt:     now,
		LastOccurredAt: now,
		RepeatCount:    1,
		Source:         "supervisor",
		Kind:           kind,
		Severity:       sev,
		Domain:         toolspec.DomainWorker,
		ErrorClass:     errClass,
		SummaryCode:    summary,
		Detail:         detail,
		DedupKey:       fmt.Sprintf("sup:%s:%s:%d", kind, summary, now.Unix()/300),
	})
}

// Run supervises the `_worker core` process until ctx is canceled or a fatal non-restartable
// exit code (78/79/80) halts automatic restarts (in which case degraded beacon mode keeps
// diagnostic visibility alive until re-paired or stopped).
func (s *Supervisor) Run(ctx context.Context) error {
	if s.execWorker != nil {
		if err := s.execWorker.Start(ctx); err != nil {
			if s.cfg.Logger != nil {
				s.cfg.Logger.Warn("supervisor: isolated exec worker failed to start; falling back to core-only supervision", "error", err)
			}
		} else {
			defer func() {
				stopCtx, stopCancel := context.WithTimeout(context.Background(), defaultExecShutdownWait)
				defer stopCancel()
				_ = s.execWorker.Stop(stopCtx)
			}()
		}
	}
	if s.updater != nil {
		updCtx, updCancel := context.WithCancel(ctx)
		defer updCancel()
		safeGo("supervisor_updater", s.cfg.Logger, nil, func() {
			s.updater.Run(updCtx)
		})
	}
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		exitCode, hung, err := s.runWorkerOnce(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.mu.Lock()
		handedOff := s.updateHandedOf
		s.mu.Unlock()
		if handedOff {
			return nil
		}
		if s.restarting.Load() {
			// Wait until the active binary swap finishes (exact signal, no blind timer race).
			s.mu.Lock()
			waitCh := s.swapDoneCh
			s.mu.Unlock()
			if waitCh != nil {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-waitCh:
				}
			}
			s.mu.Lock()
			handedOff = s.updateHandedOf
			s.mu.Unlock()
			if handedOff {
				return nil
			}
			continue
		}
		now := s.now().UTC()
		if exitCode == 0 && !hung {
			s.cancelPendingVerifyTimer()
			s.mu.Lock()
			s.status.State = "stopped"
			s.mu.Unlock()
			return nil
		}
		if rb, rbErr := s.handleVerifyCrashOrDeadline(exitCode); rb {
			if rbErr != nil {
				return rbErr
			}
			return nil
		}

		// Non-retryable fatal exit codes from worker.
		switch exitCode {
		case ExitCodeAuthFatal:
			s.mu.Lock()
			s.status.State = "auth_required"
			s.status.LastExitCode = exitCode
			s.status.LastCrashAt = now
			s.mu.Unlock()
			s.recordIncident("auth", "error", toolspec.ErrClassAuthInvalid, "worker_exit_auth_fatal", map[string]any{"exit_code": exitCode})
			s.runDegradedBeaconUntilSignal(ctx, protocol.RunStateAuthRequired)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		case ExitCodeQuotaExceeded:
			s.mu.Lock()
			s.status.State = "quota_exceeded"
			s.status.LastExitCode = exitCode
			s.status.LastCrashAt = now
			s.mu.Unlock()
			s.recordIncident("quota", "error", toolspec.ErrClassQuotaExceeded, "worker_exit_quota_exceeded", map[string]any{"exit_code": exitCode})
			s.runDegradedBeaconUntilSignal(ctx, protocol.RunStateQuotaExceeded)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		case ExitCodeConfigInvalid, 2:
			s.mu.Lock()
			s.status.State = "stopped"
			s.status.LastExitCode = exitCode
			s.status.LastCrashAt = now
			s.mu.Unlock()
			s.recordIncident("crash", "error", toolspec.ErrClassUnknown, "worker_exit_config_invalid", map[string]any{"exit_code": exitCode})
			return fmt.Errorf("supervisor: %w (worker exit code %d)", ErrConfigInvalid, exitCode)
		}
		stderrLow := strings.ToLower(s.StderrTail())
		if strings.Contains(stderrLow, "flag: help requested") || strings.Contains(stderrLow, "flag provided but not defined") ||
			strings.Contains(stderrLow, "flag needs an argument") || strings.Contains(stderrLow, "invalid boolean value") {
			s.mu.Lock()
			s.status.State = "stopped"
			s.status.LastExitCode = exitCode
			s.status.LastCrashAt = now
			s.mu.Unlock()
			return fmt.Errorf("supervisor: %w (CLI flag usage error, code %d)", ErrConfigInvalid, exitCode)
		}

		// Track crashes for 5/60s crash-loop circuit breaker.
		s.mu.Lock()
		s.crashTimes = pruneTimes(append(s.crashTimes, now), now.Add(-s.cfg.RestartWindow))
		s.restartTimes = pruneTimes(append(s.restartTimes, now), now.Add(-time.Hour))
		s.status.Restarts1H = len(s.restartTimes)
		s.status.LastExitCode = exitCode
		s.status.LastCrashAt = now
		if hung {
			s.status.HangCount++
			s.status.LastCrashCode = toolspec.ErrClassWorkerHang
		} else {
			s.status.LastCrashCode = toolspec.ErrClassWorkerCrashed
		}
		if err != nil {
			s.lastErr = err.Error()
		}
		crashLoop := len(s.crashTimes) >= s.cfg.MaxRestarts
		if crashLoop {
			s.status.State = "crash_loop"
			s.status.CrashLoop = true
		} else {
			s.status.State = "restarting"
		}
		s.mu.Unlock()

		summaryCode := "worker_crashed"
		errClass := toolspec.ErrClassWorkerCrashed
		if hung {
			summaryCode = "worker_hang"
			errClass = toolspec.ErrClassWorkerHang
		}
		if crashLoop {
			summaryCode = "worker_crash_loop"
			errClass = toolspec.ErrClassWorkerCrashLoop
		}
		detail := map[string]any{
			"exit_code": exitCode,
			"hung":      hung,
		}
		if tail := truncateTailSnippet([]byte(s.StderrTail()), 240); tail != "" {
			detail["stderr_tail"] = tail
		}
		s.recordIncident("crash", "error", errClass, summaryCode, detail)

		if crashLoop {
			if s.cfg.Logger != nil {
				s.cfg.Logger.Error("supervisor: core worker hit crash-loop breaker; entering beacon_mode",
					"restarts_window", s.cfg.RestartWindow.String(),
					"max_restarts", s.cfg.MaxRestarts,
				)
			}
			s.runDegradedBeaconUntilSignal(ctx, protocol.RunStateCrashLoop)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}

		step := min(len(s.crashTimes)-1, len(supervisorBackoffSteps)-1)
		delay := supervisorBackoffSteps[step]
		s.mu.Lock()
		s.status.BackoffUntilMS = now.Add(delay).UnixMilli()
		s.mu.Unlock()

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-s.restartC:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (s *Supervisor) runWorkerOnce(ctx context.Context) (exitCode int, hung bool, err error) {
	sub := s.cfg.WorkerSubcommand
	if len(sub) == 0 {
		sub = []string{"_worker", "core"}
	}
	args := append(append([]string(nil), sub...), s.cfg.WorkerArgs...)
	cmd := exec.CommandContext(ctx, s.cfg.Executable, args...)
	configureWorkerCmd(cmd)
	cmd.Stderr = s.stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return -1, false, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return -1, false, err
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return -1, false, err
	}
	releaseJob := attachWorkerJob(cmd)
	defer releaseJob()

	ipc := NewIPCConn(stdout, stdin)
	exitCh := make(chan struct{})
	s.mu.Lock()
	s.activeCmd = cmd
	s.activeIPC = ipc
	s.workerExitCh = exitCh
	s.status.State = "running"
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.activeCmd == cmd {
			s.activeCmd = nil
			s.activeIPC = nil
			s.workerExitCh = nil
		}
		s.mu.Unlock()
		close(exitCh)
		_ = stdin.Close()
		_ = stdout.Close()
	}()

	lastPong := atomic.Int64{}
	lastPong.Store(s.now().UnixNano())
	var hungFlag atomic.Bool

	readDone := make(chan struct{})
	safeGo("supervisor_ipc_read", s.cfg.Logger, nil, func() {
		defer close(readDone)
		for {
			f, rErr := ipc.Recv()
			if rErr != nil {
				return
			}
			lastPong.Store(s.now().UnixNano())
			switch f.Type {
			case "hello":
				skewNow := false
				s.mu.Lock()
				s.status.WorkerVersion = f.WorkerVersion
				s.status.CrashLoop = false
				if s.cfg.BinarySHA != "" && f.BinarySHA256 != "" && s.cfg.BinarySHA != f.BinarySHA256 {
					skewNow = !s.versionSkew
					s.versionSkew = true
				} else {
					s.versionSkew = false
				}
				s.mu.Unlock()
				if skewNow {
					s.recordIncident("dep_state", "warn", toolspec.ErrClassUnknown, protocol.HealthBinaryVersionSkew, map[string]any{
						"worker_version": f.WorkerVersion,
					})
				}
				s.maybeConfirmPendingVerify(ctx, f.BinarySHA256)
			case "pong":
			case "status":
				s.mu.Lock()
				s.workerState = f.RunState
				s.mu.Unlock()
			case "restart_req":
				_ = s.RestartWorkerByRole(f.Role)
			case "token_rotate_req":
				s.handleDelegatedTokenRotate(ipc, f)
			case "drain_ack":
				s.mu.Lock()
				w := s.drainWaiters[f.Seq]
				s.mu.Unlock()
				if w != nil {
					select {
					case w <- f:
					default:
					}
				}
			case "update_hint":
				if s.updater != nil && !s.IsServerUpdatePaused() {
					s.updater.NotifyHint(f.MinAgentVersion, f.RecommendedAgentVersion)
				}
			case "update_check_req":
				if s.updater != nil && !s.IsServerUpdatePaused() {
					s.updater.TriggerCheck(false)
				}
			case "update_apply_req":
				if s.updater != nil && !s.IsServerUpdatePaused() {
					s.updater.TriggerCheck(true)
				}
			case "update_config":
				if s.updater != nil && f.UpdateConfig != nil {
					eff := Config{AutoUpdate: f.UpdateConfig}.EffectiveAutoUpdate()
					eff.Mode = ResolveAutoUpdateMode(Config{AutoUpdate: f.UpdateConfig}, eff.Mode)
					// Defense-in-depth: never let a worker IPC frame override the supervisor's pinned manifest URL.
					eff.ManifestURL = s.pinnedManifestURL
					s.mu.Lock()
					s.baseUpdateCfg = eff
					reconciled, _, _, upd := s.reconcileUpdaterLocked()
					s.mu.Unlock()
					if upd != nil {
						upd.SetConfig(reconciled)
					}
				}
			case "server_caps":
				s.ApplyServerCaps(f.ServerCaps)
			}
		}
	})

	// Hang Watchdog: sends ping every HangPingInterval; kills worker if no frame received in HangTimeout.
	wdStop := make(chan struct{})
	safeGo("supervisor_hang_wd", s.cfg.Logger, nil, func() {
		ticker := time.NewTicker(s.cfg.HangPingInterval)
		defer ticker.Stop()
		var seq int64
		for {
			select {
			case <-wdStop:
				return
			case <-ctx.Done():
				_ = ipc.Send(WorkerFrame{Type: "shutdown"})
				return
			case <-ticker.C:
				seq++
				_ = ipc.Send(WorkerFrame{Type: "ping", Seq: seq})
				elapsed := s.now().Sub(time.Unix(0, lastPong.Load()))
				if elapsed >= s.cfg.HangTimeout {
					hungFlag.Store(true)
					killWorkerProcessGroup(cmd)
					return
				}
			}
		}
	})

	waitErr := cmd.Wait()
	close(wdStop)
	drainTimer := time.NewTimer(500 * time.Millisecond)
	select {
	case <-readDone:
		drainTimer.Stop()
	case <-drainTimer.C:
		_ = stdout.Close()
		<-readDone
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			return exitErr.ExitCode(), hungFlag.Load(), waitErr
		}
		return -1, hungFlag.Load(), waitErr
	}
	return 0, hungFlag.Load(), nil
}

// handleDelegatedTokenRotate persists a worker-rotated token atomically (single-writer rule).
func (s *Supervisor) handleDelegatedTokenRotate(ipc *IPCConn, f WorkerFrame) {
	if s.cfg.TokenFile == "" || !strings.HasPrefix(strings.TrimSpace(f.Token), protocol.AgentTokenPrefix) {
		_ = ipc.Send(WorkerFrame{Type: "token_rotate_ack", Seq: f.Seq, OK: false, Error: "invalid token"})
		return
	}
	err := atomicfile.WriteFile0600(s.cfg.TokenFile, []byte(strings.TrimSpace(f.Token)+"\n"))
	if err != nil {
		_ = ipc.Send(WorkerFrame{Type: "token_rotate_ack", Seq: f.Seq, OK: false, Error: err.Error()})
		return
	}
	_ = ipc.Send(WorkerFrame{Type: "token_rotate_ack", Seq: f.Seq, OK: true})
}
