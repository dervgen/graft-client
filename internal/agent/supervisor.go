package agent

import (
	"context"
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

	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/atomicfile"
	"github.com/dervgen/graft-common/deviceauth"
	"github.com/dervgen/graft-common/telemetry"
	"github.com/dervgen/graft-common/toolspec"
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
	Executable       string
	WorkerSubcommand []string
	WorkerArgs       []string
	ConfigPath       string
	TokenFile        string
	ConsoleURL       string
	StateDir         string
	Version          string
	BinarySHA        string
	MaxRestarts      int
	RestartWindow    time.Duration
	HangPingInterval time.Duration
	HangTimeout      time.Duration
	BeaconInterval   time.Duration
	HTTPClient       *http.Client
	Redactor         *telemetry.Redactor
	Logger           *slog.Logger
	Now              func() time.Time
}

// Supervisor owns agent.lock/token rotation/incidents.jsonl and supervises the `_worker core`
// subprocess over Framed NDJSON stdin/stdout with crash-loop breaker and degraded beacon mode.
type Supervisor struct {
	cfg      SupervisorConfig
	now      func() time.Time
	httpCli  *http.Client
	stderr   *RedactedStderrRing
	restartC chan struct{}
	beaconOn atomic.Bool

	mu           sync.Mutex
	status       protocol.WorkerStatus
	crashTimes   []time.Time
	restartTimes []time.Time
	beaconAcked  map[string]bool
	versionSkew  bool
	workerState  string
	lastErr      string
	activeCmd    *exec.Cmd
	activeIPC    *IPCConn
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
	return &Supervisor{
		cfg:         cfg,
		now:         cfg.Now,
		httpCli:     cfg.HTTPClient,
		stderr:      NewRedactedStderrRing(WorkerStderrRingBytes, cfg.Redactor),
		restartC:    make(chan struct{}, 1),
		beaconAcked: make(map[string]bool),
		status: protocol.WorkerStatus{
			Role:              "core",
			State:             "starting",
			SupervisorVersion: cfg.Version,
		},
	}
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

// RestartWorker clears crash-loop state and triggers an immediate worker relaunch.
func (s *Supervisor) RestartWorker() {
	s.mu.Lock()
	s.crashTimes = nil
	s.status.CrashLoop = false
	s.status.BackoffUntilMS = 0
	cmd := s.activeCmd
	s.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	select {
	case s.restartC <- struct{}{}:
	default:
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
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		exitCode, hung, err := s.runWorkerOnce(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		now := s.now().UTC()
		if exitCode == 0 && !hung {
			s.mu.Lock()
			s.status.State = "stopped"
			s.mu.Unlock()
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
		case ExitCodeConfigInvalid:
			s.mu.Lock()
			s.status.State = "stopped"
			s.status.LastExitCode = exitCode
			s.status.LastCrashAt = now
			s.mu.Unlock()
			s.recordIncident("crash", "error", toolspec.ErrClassUnknown, "worker_exit_config_invalid", map[string]any{"exit_code": exitCode})
			return fmt.Errorf("supervisor: worker exited with invalid config (code %d)", exitCode)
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
		if tail := truncateSnippet([]byte(s.StderrTail()), 240); tail != "" {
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
	s.mu.Lock()
	s.activeCmd = cmd
	s.activeIPC = ipc
	s.status.State = "running"
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.activeCmd == cmd {
			s.activeCmd = nil
			s.activeIPC = nil
		}
		s.mu.Unlock()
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
			case "pong":
			case "status":
				s.mu.Lock()
				s.workerState = f.RunState
				s.mu.Unlock()
			case "restart_req":
				s.RestartWorker()
			case "token_rotate_req":
				s.handleDelegatedTokenRotate(ipc, f)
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
					if cmd.Process != nil {
						_ = cmd.Process.Kill()
					}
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

// runDegradedBeaconUntilSignal sends low-frequency beacon_mode=true HTTP POST heartbeats
// while core is halted (crash_loop/auth_required/quota_exceeded), stopping immediately on
// fatal auth errors and exiting as soon as RestartWorker() or ctx.Done() fires.
func (s *Supervisor) runDegradedBeaconUntilSignal(ctx context.Context, runState protocol.AgentRunState) {
	if s.cfg.ConsoleURL == "" || s.cfg.TokenFile == "" {
		select {
		case <-ctx.Done():
		case <-s.restartC:
		}
		return
	}
	s.beaconOn.Store(true)
	defer s.beaconOn.Store(false)

	send := func() bool {
		tok, err := LoadToken(s.cfg.TokenFile)
		if err != nil {
			return false
		}
		var recent []protocol.AgentIncident
		if s.cfg.StateDir != "" {
			all := ReadIncidentRing(filepath.Join(s.cfg.StateDir, incidentFallbackFileName), protocol.MaxIncidentsPerHeartbeat*4)
			s.mu.Lock()
			for _, inc := range all {
				if len(recent) >= protocol.MaxIncidentsPerHeartbeat {
					break
				}
				if !s.beaconAcked[inc.ID] {
					recent = append(recent, inc)
				}
			}
			s.mu.Unlock()
		}
		var healthCodes []string
		if runState == protocol.RunStateCrashLoop {
			healthCodes = []string{protocol.HealthWorkerCrashLoop}
		}
		ws := s.WorkerStatus()
		hb := protocol.AgentHeartbeatRequest{
			Version:         s.cfg.Version,
			CapVer:          protocol.CapVerCurrent,
			BeaconMode:      true,
			RunState:        runState,
			HealthCodes:     healthCodes,
			WorkerStatus:    &ws,
			RecentIncidents: recent,
		}
		bCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		var resp protocol.AgentHeartbeatResponse
		if err := doJSON(bCtx, s.httpCli, http.MethodPost, strings.TrimRight(s.cfg.ConsoleURL, "/")+"/api/v1/agent/heartbeat", tok, hb, &resp); err != nil {
			if deviceauth.IsFatalAuthError(err) {
				return false
			}
		} else if len(resp.AckedIncidentIDs) > 0 {
			s.mu.Lock()
			for _, id := range resp.AckedIncidentIDs {
				s.beaconAcked[id] = true
			}
			s.mu.Unlock()
		}
		return true
	}

	if !send() {
		select {
		case <-ctx.Done():
		case <-s.restartC:
		}
		return
	}
	ticker := time.NewTicker(s.cfg.BeaconInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.restartC:
			return
		case <-ticker.C:
			if !send() {
				// Stop polling on fatal auth error; wait for manual restart or shutdown.
				select {
				case <-ctx.Done():
				case <-s.restartC:
				}
				return
			}
		}
	}
}
