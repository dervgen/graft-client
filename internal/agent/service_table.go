package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/workspace"
)

const (
	defaultServiceIdleTTL = 15 * time.Minute
	maxServiceLogBytes    = 64 * 1024
	maxConcurrentServices = 4
	maxRetainedServices   = 32
	serviceStatusRunning  = "running"
	serviceStatusStopped  = "stopped"
	serviceStatusExited   = "exited"
	serviceStatusTimedOut = "idle_expired"
)

// ServiceRecord describes a bounded background loopback service (e.g. dev server
// started for Playwright verification and torn down automatically after idle TTL).
type ServiceRecord struct {
	StartedAt     time.Time `json:"started_at"`
	LastTouchedAt time.Time `json:"last_touched_at"`
	ID            string    `json:"id"`
	WorkspaceID   string    `json:"workspace_id"`
	Label         string    `json:"label"`
	Status        string    `json:"status"`
	IdleTTL       string    `json:"idle_ttl"`
	Argv          []string  `json:"argv"`
	LoopbackPort  int       `json:"loopback_port,omitempty"`
	PID           int       `json:"pid,omitempty"`
}

type managedService struct {
	cmd     *exec.Cmd
	cancel  context.CancelFunc
	done    chan struct{}
	rec     ServiceRecord
	logs    bytes.Buffer
	idleTTL time.Duration
	mu      sync.Mutex
}

func (s *managedService) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.logs.Len()+len(p) > maxServiceLogBytes {
		overflow := s.logs.Len() + len(p) - maxServiceLogBytes
		if overflow >= s.logs.Len() {
			s.logs.Reset()
		} else {
			rem := append([]byte(nil), s.logs.Bytes()[overflow:]...)
			s.logs.Reset()
			_, _ = s.logs.Write(rem)
		}
	}
	return s.logs.Write(p)
}

func (s *managedService) readLogs() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logs.String()
}

// ServiceTable supervises bounded background dev/preview services per workspace
// with atomic slot reservation, process-group cleanup, log redaction, and idle expiration
// (inspired by E2B envd Process API).
type ServiceTable struct {
	services map[string]*managedService
	redactor *redact.Redactor
	reserved int
	maxCount int
	mu       sync.Mutex
}

// NewServiceTable creates a ServiceTable bounded to maxCount concurrent services.
func NewServiceTable(maxCount int) *ServiceTable {
	if maxCount <= 0 {
		maxCount = maxConcurrentServices
	}
	return &ServiceTable{
		services: make(map[string]*managedService),
		maxCount: maxCount,
		redactor: redact.NewRedactor(),
	}
}

// SetRedactor overrides the redactor used by ReadLogs.
func (t *ServiceTable) SetRedactor(r *redact.Redactor) {
	t.mu.Lock()
	t.redactor = r
	t.mu.Unlock()
}

// Start launches a managed background process in workDir with a scrubbed environment
// inheriting safe runtime variables (PATH, HOME, etc.).
func (t *ServiceTable) Start(wsID, label, workDir string, argv []string, loopbackPort int, idleTTL time.Duration) (ServiceRecord, error) {
	return t.startWithExtraEnv(wsID, label, workDir, argv, loopbackPort, idleTTL, nil)
}

func (t *ServiceTable) startWithExtraEnv(wsID, label, workDir string, argv []string, loopbackPort int, idleTTL time.Duration, extraEnv []string) (ServiceRecord, error) {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return ServiceRecord{}, errors.New("service_table: argv must not be empty")
	}
	if IsUnsafeWindowsShim(argv[0]) {
		return ServiceRecord{}, fmt.Errorf("service_table: unsafe Windows script shim %q", argv[0])
	}
	if loopbackPort < 0 || loopbackPort > 65535 {
		return ServiceRecord{}, fmt.Errorf("service_table: invalid loopback port %d", loopbackPort)
	}
	if idleTTL <= 0 {
		idleTTL = defaultServiceIdleTTL
	}

	// Atomically reserve a concurrency slot before starting the subprocess so parallel callers cannot exceed maxCount.
	t.mu.Lock()
	t.pruneExitedLocked()
	active := t.reserved
	for _, s := range t.services {
		s.mu.Lock()
		if s.rec.Status == serviceStatusRunning {
			active++
		}
		s.mu.Unlock()
	}
	if active >= t.maxCount {
		t.mu.Unlock()
		return ServiceRecord{}, fmt.Errorf("service_table: max concurrent services (%d) reached", t.maxCount)
	}
	t.reserved++
	t.mu.Unlock()

	releaseReserve := func() {
		t.mu.Lock()
		t.reserved--
		t.mu.Unlock()
	}

	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		releaseReserve()
		return ServiceRecord{}, err
	}
	id := "svc_" + hex.EncodeToString(raw[:])

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // executes fixed host service manager command (systemctl/launchctl/sc)
	cmd.Dir = workDir
	cmd.Env = append(ScrubbedPluginEnv(os.Environ(), id, nil), extraEnv...)
	workspace.ConfigureCommandCancellation(cmd, 3*time.Second)

	now := time.Now().UTC()
	ms := &managedService{
		rec: ServiceRecord{
			ID:            id,
			WorkspaceID:   wsID,
			Label:         strings.TrimSpace(label),
			Argv:          slices.Clone(argv),
			LoopbackPort:  loopbackPort,
			Status:        serviceStatusRunning,
			StartedAt:     now,
			LastTouchedAt: now,
			IdleTTL:       idleTTL.String(),
		},
		idleTTL: idleTTL,
		cmd:     cmd,
		cancel:  cancel,
		done:    make(chan struct{}),
	}
	cmd.Stdout = ms
	cmd.Stderr = ms
	if err := cmd.Start(); err != nil {
		cancel()
		releaseReserve()
		return ServiceRecord{}, fmt.Errorf("service_table: start %q: %w", argv[0], err)
	}
	ms.mu.Lock()
	ms.rec.PID = cmd.Process.Pid
	ms.mu.Unlock()

	t.mu.Lock()
	t.reserved--
	t.services[id] = ms
	t.mu.Unlock()

	go func() {
		defer close(ms.done)
		err := cmd.Wait()
		ms.mu.Lock()
		if ms.rec.Status == serviceStatusRunning {
			if err != nil {
				ms.rec.Status = serviceStatusExited
			} else {
				ms.rec.Status = serviceStatusStopped
			}
		}
		ms.mu.Unlock()
	}()

	ms.mu.Lock()
	snap := ms.rec
	snap.Argv = slices.Clone(snap.Argv)
	ms.mu.Unlock()
	return snap, nil
}

func (t *ServiceTable) pruneExitedLocked() {
	if len(t.services) <= maxRetainedServices {
		return
	}
	type candidate struct {
		at time.Time
		id string
	}
	var exited []candidate
	for id, s := range t.services {
		s.mu.Lock()
		if s.rec.Status != serviceStatusRunning {
			exited = append(exited, candidate{id: id, at: s.rec.LastTouchedAt})
		}
		s.mu.Unlock()
	}
	slices.SortFunc(exited, func(a, b candidate) int {
		return a.at.Compare(b.at)
	})
	for _, c := range exited {
		if len(t.services) <= maxRetainedServices {
			break
		}
		delete(t.services, c.id)
	}
}

// List returns snapshots of tracked services (optionally filtered by workspace ID).
func (t *ServiceTable) List(wsID string) []ServiceRecord {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]ServiceRecord, 0, len(t.services))
	for _, s := range t.services {
		s.mu.Lock()
		if wsID == "" || s.rec.WorkspaceID == wsID {
			snap := s.rec
			snap.Argv = slices.Clone(snap.Argv)
			out = append(out, snap)
		}
		s.mu.Unlock()
	}
	slices.SortFunc(out, func(a, b ServiceRecord) int {
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// ReadLogs returns redacted captured stdout/stderr and refreshes LastTouchedAt while running.
func (t *ServiceTable) ReadLogs(id string) (string, error) {
	t.mu.Lock()
	s, ok := t.services[id]
	r := t.redactor
	t.mu.Unlock()
	if !ok {
		return "", fmt.Errorf("service_table: service %q not found", id)
	}
	s.mu.Lock()
	if s.rec.Status == serviceStatusRunning {
		s.rec.LastTouchedAt = time.Now().UTC()
	}
	s.mu.Unlock()
	txt := s.readLogs()
	if r != nil {
		txt = r.RedactString(txt)
	}
	return txt, nil
}

// AllowedLoopbackOrigins returns http://127.0.0.1:<port> origins for running services
// so local plugins (Playwright / web_fetch) can bind strictly to managed preview servers.
func (t *ServiceTable) AllowedLoopbackOrigins(wsID string) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []string
	for _, s := range t.services {
		s.mu.Lock()
		if (wsID == "" || s.rec.WorkspaceID == wsID) && s.rec.Status == serviceStatusRunning && s.rec.LoopbackPort > 0 {
			out = append(out, fmt.Sprintf("http://127.0.0.1:%d", s.rec.LoopbackPort))
		}
		s.mu.Unlock()
	}
	slices.Sort(out)
	return out
}

func waitServiceDone(done <-chan struct{}, timeout time.Duration) {
	timer := time.NewTimer(timeout)
	select {
	case <-done:
		timer.Stop()
	case <-timer.C:
	}
}

// ReapExpired stops services that have exceeded their idle TTL.
func (t *ServiceTable) ReapExpired(now time.Time) int {
	t.mu.Lock()
	var toStop []*managedService
	for _, s := range t.services {
		s.mu.Lock()
		if s.rec.Status == serviceStatusRunning && now.Sub(s.rec.LastTouchedAt) >= s.idleTTL {
			s.rec.Status = serviceStatusTimedOut
			toStop = append(toStop, s)
		}
		s.mu.Unlock()
	}
	t.mu.Unlock()
	for _, s := range toStop {
		s.cancel()
		waitServiceDone(s.done, 5*time.Second)
	}
	return len(toStop)
}

// Stop terminates one managed service.
func (t *ServiceTable) Stop(id string) error {
	t.mu.Lock()
	s, ok := t.services[id]
	t.mu.Unlock()
	if !ok {
		return fmt.Errorf("service_table: service %q not found", id)
	}
	s.mu.Lock()
	if s.rec.Status == serviceStatusRunning {
		s.rec.Status = serviceStatusStopped
	}
	s.mu.Unlock()
	s.cancel()
	waitServiceDone(s.done, 5*time.Second)
	return nil
}

// CloseAll terminates all running services.
func (t *ServiceTable) CloseAll() {
	t.mu.Lock()
	list := make([]*managedService, 0, len(t.services))
	for _, s := range t.services {
		s.mu.Lock()
		if s.rec.Status == serviceStatusRunning {
			s.rec.Status = serviceStatusStopped
		}
		s.mu.Unlock()
		list = append(list, s)
	}
	t.mu.Unlock()
	for _, s := range list {
		s.cancel()
		waitServiceDone(s.done, 5*time.Second)
	}
}
