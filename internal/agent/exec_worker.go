package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/redact"
)

// ExecWorkerMode selects whether background command execution runs inside `_worker core`
// (inline, default) or inside an independently supervised `_worker exec` subprocess (isolated).
type ExecWorkerMode string

const (
	// ExecWorkerModeInline runs background tasks in-process inside `_worker core` (default).
	ExecWorkerModeInline ExecWorkerMode = "inline"
	// ExecWorkerModeIsolated runs a dedicated `_worker exec` subprocess that survives `_worker core` restarts.
	ExecWorkerModeIsolated ExecWorkerMode = "isolated"

	execWorkerMetaFileName   = "exec-worker.json"
	defaultExecShutdownWait  = 3 * time.Second
	defaultExecHandshakeWait = 5 * time.Second
	defaultExecRPCTimeout    = 3 * time.Second
)

// ParseExecWorkerMode validates and normalizes the --exec-worker runtime flag value.
func ParseExecWorkerMode(raw string) (ExecWorkerMode, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch norm {
	case "", string(ExecWorkerModeInline):
		return ExecWorkerModeInline, nil
	case string(ExecWorkerModeIsolated):
		return ExecWorkerModeIsolated, nil
	default:
		return "", fmt.Errorf("invalid --exec-worker %q (expected inline or isolated)", raw)
	}
}

// ParseDaemonSupervisorFlags extracts --process-mode and --exec-worker from daemon CLI args,
// returning remaining flags untouched for downstream flag parsing.
func ParseDaemonSupervisorFlags(args []string) (processMode string, execMode ExecWorkerMode, filtered []string, err error) {
	processMode = "supervised"
	execMode = ExecWorkerModeInline
	filtered = make([]string, 0, len(args))
	rem := args
	for len(rem) > 0 {
		a := rem[0]
		rem = rem[1:]
		if v, ok := strings.CutPrefix(a, "--process-mode="); ok {
			processMode = strings.ToLower(strings.TrimSpace(v))
			continue
		}
		if v, ok := strings.CutPrefix(a, "-process-mode="); ok {
			processMode = strings.ToLower(strings.TrimSpace(v))
			continue
		}
		if a == "--process-mode" || a == "-process-mode" {
			if len(rem) == 0 {
				return "", "", nil, errors.New("flag --process-mode requires a value (supervised or single)")
			}
			processMode = strings.ToLower(strings.TrimSpace(rem[0]))
			rem = rem[1:]
			continue
		}
		if v, ok := strings.CutPrefix(a, "--exec-worker="); ok {
			execMode, err = ParseExecWorkerMode(v)
			if err != nil {
				return "", "", nil, err
			}
			continue
		}
		if v, ok := strings.CutPrefix(a, "-exec-worker="); ok {
			execMode, err = ParseExecWorkerMode(v)
			if err != nil {
				return "", "", nil, err
			}
			continue
		}
		if a == "--exec-worker" || a == "-exec-worker" {
			if len(rem) == 0 {
				return "", "", nil, errors.New("flag --exec-worker requires a value (inline or isolated)")
			}
			execMode, err = ParseExecWorkerMode(rem[0])
			if err != nil {
				return "", "", nil, err
			}
			rem = rem[1:]
			continue
		}
		filtered = append(filtered, a)
	}
	if processMode != "supervised" && processMode != "single" {
		return "", "", nil, fmt.Errorf("invalid --process-mode %q (expected supervised or single)", processMode)
	}
	return processMode, execMode, filtered, nil
}

// ExecWorkerMetadata is atomically persisted to <StateDir>/exec-worker.json (0600) so
// restarted `_worker core` instances can discover and reattach to surviving tasks.
type ExecWorkerMetadata struct {
	StartedAt       time.Time `json:"started_at"`
	BinarySHA256    string    `json:"binary_sha256,omitempty"`
	WorkerVersion   string    `json:"worker_version,omitempty"`
	ActiveTaskIDs   []string  `json:"active_task_ids,omitempty"`
	PID             int       `json:"pid"`
	ProtocolVersion int       `json:"protocol_version"`
}

// WriteExecWorkerMetadata persists exec-worker discovery metadata atomically with 0600 permissions.
func WriteExecWorkerMetadata(stateDir string, meta ExecWorkerMetadata) error {
	if strings.TrimSpace(stateDir) == "" {
		return nil
	}
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return atomicfile.WriteFile0600(filepath.Join(stateDir, execWorkerMetaFileName), raw)
}

// ReadExecWorkerMetadata reads persisted exec-worker metadata from <StateDir>/exec-worker.json.
func ReadExecWorkerMetadata(stateDir string) (ExecWorkerMetadata, error) {
	raw, err := atomicfile.ReadFileNoFollow(filepath.Join(stateDir, execWorkerMetaFileName), 32*1024)
	if err != nil {
		return ExecWorkerMetadata{}, err
	}
	var meta ExecWorkerMetadata
	if err := json.Unmarshal(raw, &meta); err != nil {
		return ExecWorkerMetadata{}, err
	}
	return meta, nil
}

// RemoveExecWorkerMetadata removes <StateDir>/exec-worker.json best-effort on clean shutdown.
func RemoveExecWorkerMetadata(stateDir string) {
	if strings.TrimSpace(stateDir) == "" {
		return
	}
	_ = os.Remove(filepath.Join(stateDir, execWorkerMetaFileName))
}

// ExecWorkerConfig configures an isolated `_worker exec` subprocess supervisor.
type ExecWorkerConfig struct {
	Now              func() time.Time
	Logger           *slog.Logger
	Redactor         *redact.Redactor
	Executable       string
	StateDir         string
	Version          string
	BinarySHA        string
	Subcommand       []string
	Args             []string
	HangPingInterval time.Duration
	HangTimeout      time.Duration
	ShutdownTimeout  time.Duration
	HandshakeTimeout time.Duration
	RestartWindow    time.Duration
	MaxRestarts      int
}

// ExecWorkerManager supervises an optional isolated `_worker exec` subprocess independently
// of `_worker core`, allowing background task tracking to survive core worker restarts and
// ensuring clean process-group / Windows JobObject teardown on shutdown.
type ExecWorkerManager struct {
	now          func() time.Time
	stderr       *RedactedStderrRing
	activeCmd    *exec.Cmd
	activeIPC    *IPCConn
	cancel       context.CancelFunc
	loopDone     chan struct{}
	restartC     chan struct{}
	readyCh      chan struct{}
	waiters      map[int64]chan WorkerFrame
	crashTimes   []time.Time
	restartTimes []time.Time
	status       protocol.WorkerStatus
	meta         ExecWorkerMetadata
	cfg          ExecWorkerConfig
	seqGen       atomic.Int64
	mu           sync.Mutex
	started      bool
}

// NewExecWorkerManager creates a new ExecWorkerManager with safe defaults.
func NewExecWorkerManager(cfg ExecWorkerConfig) *ExecWorkerManager {
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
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
	if cfg.ShutdownTimeout <= 0 {
		cfg.ShutdownTimeout = defaultExecShutdownWait
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = defaultExecHandshakeWait
	}
	if cfg.BinarySHA == "" && cfg.Executable != "" {
		cfg.BinarySHA = BinarySHA256(cfg.Executable)
	}
	return &ExecWorkerManager{
		cfg:      cfg,
		now:      cfg.Now,
		stderr:   NewRedactedStderrRing(WorkerStderrRingBytes, cfg.Redactor),
		restartC: make(chan struct{}, 1),
		waiters:  make(map[int64]chan WorkerFrame),
		status: protocol.WorkerStatus{
			Role:              "exec",
			State:             "stopped",
			SupervisorVersion: cfg.Version,
		},
	}
}

// Start launches the `_worker exec` supervision loop and waits for the initial `hello` handshake.
func (m *ExecWorkerManager) Start(ctx context.Context) error {
	if m == nil {
		return errors.New("exec_worker: manager is nil")
	}
	if strings.TrimSpace(m.cfg.Executable) == "" {
		return errors.New("exec_worker: executable path is required")
	}
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	readyCh := make(chan struct{})
	loopDone := make(chan struct{})
	m.cancel = cancel
	m.readyCh = readyCh
	m.loopDone = loopDone
	m.started = true
	m.status.State = "starting"
	m.mu.Unlock()

	safeGo("exec_worker_supervisor", m.cfg.Logger, nil, func() {
		defer close(loopDone)
		m.superviseLoop(runCtx)
	})

	timer := time.NewTimer(m.cfg.HandshakeTimeout)
	defer timer.Stop()
	select {
	case <-readyCh:
		return nil
	case <-loopDone:
		return errors.New("exec_worker: exited before hello handshake")
	case <-ctx.Done():
		_ = m.Stop(context.Background())
		return ctx.Err()
	case <-timer.C:
		_ = m.Stop(context.Background())
		return fmt.Errorf("exec_worker: hello handshake timed out after %s", m.cfg.HandshakeTimeout)
	}
}

// Status returns a thread-safe snapshot of `_worker exec` status.
func (m *ExecWorkerManager) Status() protocol.WorkerStatus {
	if m == nil {
		return protocol.WorkerStatus{Role: "exec", State: "stopped"}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

// PID returns the active `_worker exec` subprocess PID (0 when not running).
func (m *ExecWorkerManager) PID() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.activeCmd != nil && m.activeCmd.Process != nil {
		return m.activeCmd.Process.Pid
	}
	return 0
}

// StderrTail returns the redacted stderr ring buffer tail captured from `_worker exec`.
func (m *ExecWorkerManager) StderrTail() string {
	if m == nil || m.stderr == nil {
		return ""
	}
	return m.stderr.String()
}

// Restart triggers an immediate restart of `_worker exec`, clearing any crash-loop breaker.
func (m *ExecWorkerManager) Restart() error {
	if m == nil {
		return errors.New("exec_worker: manager is nil")
	}
	m.mu.Lock()
	if !m.started {
		m.mu.Unlock()
		return errors.New("exec_worker: not running")
	}
	m.crashTimes = nil
	m.status.CrashLoop = false
	m.status.BackoffUntilMS = 0
	ipc := m.activeIPC
	cmd := m.activeCmd
	m.mu.Unlock()

	if ipc != nil {
		_ = ipc.Send(WorkerFrame{Type: "shutdown"})
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	select {
	case m.restartC <- struct{}{}:
	default:
	}
	return nil
}

// Stop gracefully shuts down `_worker exec` and waits for process-group / JobObject teardown.
func (m *ExecWorkerManager) Stop(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	if !m.started {
		m.mu.Unlock()
		return nil
	}
	cancel := m.cancel
	loopDone := m.loopDone
	ipc := m.activeIPC
	cmd := m.activeCmd
	m.mu.Unlock()

	if ipc != nil {
		_ = ipc.Send(WorkerFrame{Type: "shutdown"})
	}
	if cancel != nil {
		cancel()
	}

	waitTimeout := m.cfg.ShutdownTimeout
	if waitTimeout <= 0 {
		waitTimeout = defaultExecShutdownWait
	}
	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()
	select {
	case <-loopDone:
	case <-ctx.Done():
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-loopDone
	case <-timer.C:
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-loopDone
	}

	RemoveExecWorkerMetadata(m.cfg.StateDir)
	m.mu.Lock()
	m.started = false
	m.status.State = "stopped"
	m.mu.Unlock()
	return nil
}

// RegisterTask registers an active background task ID with `_worker exec` so it can be
// rediscovered across `_worker core` restarts.
func (m *ExecWorkerManager) RegisterTask(ctx context.Context, taskID string) error {
	id := strings.TrimSpace(taskID)
	if id == "" {
		return errors.New("exec_worker: task_id is required")
	}
	resp, err := m.roundTrip(ctx, WorkerFrame{Type: "task_register", TaskID: id})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("exec_worker: task_register failed: %s", resp.Error)
	}
	m.updatePersistedTasks(resp.TaskIDs)
	return nil
}

// CompleteTask removes a completed/canceled task ID from `_worker exec` tracking.
func (m *ExecWorkerManager) CompleteTask(ctx context.Context, taskID string) error {
	id := strings.TrimSpace(taskID)
	if id == "" {
		return errors.New("exec_worker: task_id is required")
	}
	resp, err := m.roundTrip(ctx, WorkerFrame{Type: "task_complete", TaskID: id})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("exec_worker: task_complete failed: %s", resp.Error)
	}
	m.updatePersistedTasks(resp.TaskIDs)
	return nil
}

// ReattachTasks queries the running `_worker exec` for surviving active background task IDs
// after a `_worker core` restart or reconnect.
func (m *ExecWorkerManager) ReattachTasks(ctx context.Context) ([]string, error) {
	resp, err := m.roundTrip(ctx, WorkerFrame{Type: "reattach_tasks"})
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("exec_worker: reattach_tasks failed: %s", resp.Error)
	}
	m.updatePersistedTasks(resp.TaskIDs)
	return slices.Clone(resp.TaskIDs), nil
}

func (m *ExecWorkerManager) updatePersistedTasks(taskIDs []string) {
	m.mu.Lock()
	m.meta.ActiveTaskIDs = slices.Clone(taskIDs)
	metaCopy := m.meta
	stateDir := m.cfg.StateDir
	m.mu.Unlock()
	if metaCopy.PID > 0 && stateDir != "" {
		_ = WriteExecWorkerMetadata(stateDir, metaCopy)
	}
}

func (m *ExecWorkerManager) roundTrip(ctx context.Context, frame WorkerFrame) (WorkerFrame, error) {
	if m == nil {
		return WorkerFrame{}, errors.New("exec_worker: manager is nil")
	}
	m.mu.Lock()
	ipc := m.activeIPC
	if ipc == nil {
		m.mu.Unlock()
		return WorkerFrame{}, errors.New("exec_worker: worker IPC is not connected")
	}
	seq := m.seqGen.Add(1)
	ch := make(chan WorkerFrame, 1)
	m.waiters[seq] = ch
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		delete(m.waiters, seq)
		m.mu.Unlock()
	}()

	frame.Seq = seq
	if err := ipc.Send(frame); err != nil {
		return WorkerFrame{}, err
	}
	rpcCtx, cancel := context.WithTimeout(ctx, defaultExecRPCTimeout)
	defer cancel()
	select {
	case resp := <-ch:
		return resp, nil
	case <-rpcCtx.Done():
		return WorkerFrame{}, rpcCtx.Err()
	}
}

func (m *ExecWorkerManager) superviseLoop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		exitCode, hung := m.runExecOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		now := m.now().UTC()
		m.mu.Lock()
		m.crashTimes = pruneTimes(append(m.crashTimes, now), now.Add(-m.cfg.RestartWindow))
		m.restartTimes = pruneTimes(append(m.restartTimes, now), now.Add(-time.Hour))
		m.status.Restarts1H = len(m.restartTimes)
		m.status.LastExitCode = exitCode
		m.status.LastCrashAt = now
		if hung {
			m.status.HangCount++
			m.status.LastCrashCode = toolspec.ErrClassWorkerHang
		} else {
			m.status.LastCrashCode = toolspec.ErrClassWorkerCrashed
		}
		crashLoop := len(m.crashTimes) >= m.cfg.MaxRestarts
		if crashLoop {
			m.status.State = "crash_loop"
			m.status.CrashLoop = true
		} else {
			m.status.State = "restarting"
		}
		m.mu.Unlock()

		if crashLoop {
			select {
			case <-ctx.Done():
				return
			case <-m.restartC:
				continue
			}
		}

		step := min(len(m.crashTimes)-1, len(supervisorBackoffSteps)-1)
		delay := supervisorBackoffSteps[step]
		m.mu.Lock()
		m.status.BackoffUntilMS = now.Add(delay).UnixMilli()
		m.mu.Unlock()

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-m.restartC:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (m *ExecWorkerManager) runExecOnce(ctx context.Context) (exitCode int, hung bool) {
	sub := m.cfg.Subcommand
	if len(sub) == 0 {
		sub = []string{"_worker", "exec"}
	}
	args := append(append([]string(nil), sub...), m.cfg.Args...)
	cmd := exec.CommandContext(ctx, m.cfg.Executable, args...)
	configureWorkerCmd(cmd)
	cmd.Stderr = m.stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return -1, false
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return -1, false
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return -1, false
	}
	releaseJob := attachWorkerJob(cmd)
	defer releaseJob()

	ipc := NewIPCConn(stdout, stdin)
	m.mu.Lock()
	m.activeCmd = cmd
	m.activeIPC = ipc
	m.status.State = "running"
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		if m.activeCmd == cmd {
			m.activeCmd = nil
			m.activeIPC = nil
		}
		// Unblock any pending IPC waiters on process exit.
		for seq, ch := range m.waiters {
			select {
			case ch <- WorkerFrame{Type: "error", Seq: seq, OK: false, Error: "exec worker exited"}:
			default:
			}
			delete(m.waiters, seq)
		}
		m.mu.Unlock()
		_ = stdin.Close()
		_ = stdout.Close()
	}()

	lastPong := atomic.Int64{}
	lastPong.Store(m.now().UnixNano())
	var hungFlag atomic.Bool

	readDone := make(chan struct{})
	safeGo("exec_worker_ipc_read", m.cfg.Logger, nil, func() {
		defer close(readDone)
		for {
			f, rErr := ipc.Recv()
			if rErr != nil {
				return
			}
			lastPong.Store(m.now().UnixNano())
			switch f.Type {
			case "hello":
				m.mu.Lock()
				m.status.WorkerVersion = f.WorkerVersion
				m.status.CrashLoop = false
				m.meta = ExecWorkerMetadata{
					StartedAt:       m.now().UTC(),
					PID:             f.PID,
					ProtocolVersion: f.ProtocolVersion,
					BinarySHA256:    f.BinarySHA256,
					WorkerVersion:   f.WorkerVersion,
					ActiveTaskIDs:   slices.Clone(f.TaskIDs),
				}
				metaCopy := m.meta
				readyCh := m.readyCh
				m.readyCh = nil
				m.mu.Unlock()
				_ = WriteExecWorkerMetadata(m.cfg.StateDir, metaCopy)
				if readyCh != nil {
					close(readyCh)
				}
			case "pong", "shutdown_ack":
			case "task_ack", "reattach_ack":
				m.mu.Lock()
				w := m.waiters[f.Seq]
				m.mu.Unlock()
				if w != nil {
					select {
					case w <- f:
					default:
					}
				}
			}
		}
	})

	wdStop := make(chan struct{})
	safeGo("exec_worker_hang_wd", m.cfg.Logger, nil, func() {
		ticker := time.NewTicker(m.cfg.HangPingInterval)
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
				elapsed := m.now().Sub(time.Unix(0, lastPong.Load()))
				if elapsed >= m.cfg.HangTimeout {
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
			return exitErr.ExitCode(), hungFlag.Load()
		}
		return -1, hungFlag.Load()
	}
	return 0, hungFlag.Load()
}

// RunExecWorkerLoop implements the `_worker exec` subprocess NDJSON IPC loop.
// It tracks active task IDs independently of `_worker core` and exits cleanly on
// `shutdown` or parent stdin EOF.
func RunExecWorkerLoop(r io.Reader, w io.Writer, workerVersion, exePath string) error {
	ipc := NewIPCConn(r, w)
	if err := ipc.Send(WorkerFrame{
		Type:            "hello",
		Role:            "exec",
		ProtocolVersion: IPCProtocolVersion,
		BinarySHA256:    BinarySHA256(exePath),
		WorkerVersion:   workerVersion,
		PID:             os.Getpid(),
	}); err != nil {
		return err
	}

	activeTasks := make(map[string]struct{})
	sortedTasks := func() []string {
		if len(activeTasks) == 0 {
			return nil
		}
		ids := make([]string, 0, len(activeTasks))
		for id := range activeTasks {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		return ids
	}

	for {
		f, err := ipc.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return nil
		}
		switch f.Type {
		case "ping":
			_ = ipc.Send(WorkerFrame{Type: "pong", Role: "exec", Seq: f.Seq})
		case "task_register":
			id := strings.TrimSpace(f.TaskID)
			if id == "" {
				_ = ipc.Send(WorkerFrame{Type: "task_ack", Role: "exec", Seq: f.Seq, OK: false, Error: "task_id is required"})
				continue
			}
			activeTasks[id] = struct{}{}
			ids := sortedTasks()
			_ = ipc.Send(WorkerFrame{Type: "task_ack", Role: "exec", Seq: f.Seq, OK: true, TaskID: id, TaskIDs: ids, RunningTasks: len(ids)})
		case "task_complete":
			id := strings.TrimSpace(f.TaskID)
			delete(activeTasks, id)
			ids := sortedTasks()
			_ = ipc.Send(WorkerFrame{Type: "task_ack", Role: "exec", Seq: f.Seq, OK: true, TaskID: id, TaskIDs: ids, RunningTasks: len(ids)})
		case "list_tasks", "reattach_tasks":
			ids := sortedTasks()
			_ = ipc.Send(WorkerFrame{Type: "reattach_ack", Role: "exec", Seq: f.Seq, OK: true, TaskIDs: ids, RunningTasks: len(ids)})
		case "shutdown":
			_ = ipc.Send(WorkerFrame{Type: "shutdown_ack", Role: "exec", Seq: f.Seq, OK: true})
			return nil
		}
	}
}
