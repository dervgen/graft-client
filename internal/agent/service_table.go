package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultServiceIdleTTL = 15 * time.Minute
	maxServiceLogBytes    = 64 * 1024
	maxConcurrentServices = 4
	serviceStatusRunning  = "running"
	serviceStatusStopped  = "stopped"
	serviceStatusExited   = "exited"
	serviceStatusTimedOut = "idle_expired"
)

// ServiceRecord describes a bounded background loopback service (e.g. dev server
// started for Playwright verification and torn down automatically after idle TTL).
type ServiceRecord struct {
	ID            string    `json:"id"`
	WorkspaceID   string    `json:"workspace_id"`
	Label         string    `json:"label"`
	Argv          []string  `json:"argv"`
	LoopbackPort  int       `json:"loopback_port,omitempty"`
	Status        string    `json:"status"`
	PID           int       `json:"pid,omitempty"`
	StartedAt     time.Time `json:"started_at"`
	LastTouchedAt time.Time `json:"last_touched_at"`
	IdleTTL       string    `json:"idle_ttl"`
}

type managedService struct {
	rec     ServiceRecord
	idleTTL time.Duration
	cmd     *exec.Cmd
	cancel  context.CancelFunc
	done    chan struct{}
	mu      sync.Mutex
	logs    bytes.Buffer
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
// with automatic idle expiration (inspired by E2B envd Process API).
type ServiceTable struct {
	mu       sync.Mutex
	services map[string]*managedService
	maxCount int
}

// NewServiceTable creates a ServiceTable bounded to maxCount concurrent services.
func NewServiceTable(maxCount int) *ServiceTable {
	if maxCount <= 0 {
		maxCount = maxConcurrentServices
	}
	return &ServiceTable{
		services: make(map[string]*managedService),
		maxCount: maxCount,
	}
}

// Start launches a managed background process in workDir with a scrubbed environment.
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

	t.mu.Lock()
	running := 0
	for _, s := range t.services {
		s.mu.Lock()
		if s.rec.Status == serviceStatusRunning {
			running++
		}
		s.mu.Unlock()
	}
	if running >= t.maxCount {
		t.mu.Unlock()
		return ServiceRecord{}, fmt.Errorf("service_table: max concurrent services (%d) reached", t.maxCount)
	}
	t.mu.Unlock()

	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return ServiceRecord{}, err
	}
	id := "svc_" + hex.EncodeToString(raw[:])

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = workDir
	cmd.Env = append(ScrubbedPluginEnv(nil, id, nil), extraEnv...)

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
		return ServiceRecord{}, fmt.Errorf("service_table: start %q: %w", argv[0], err)
	}
	ms.mu.Lock()
	ms.rec.PID = cmd.Process.Pid
	ms.mu.Unlock()

	t.mu.Lock()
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
	ms.mu.Unlock()
	return snap, nil
}

// List returns snapshots of tracked services (optionally filtered by workspace ID).
func (t *ServiceTable) List(wsID string) []ServiceRecord {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]ServiceRecord, 0, len(t.services))
	for _, s := range t.services {
		s.mu.Lock()
		if wsID == "" || s.rec.WorkspaceID == wsID {
			out = append(out, s.rec)
		}
		s.mu.Unlock()
	}
	slices.SortFunc(out, func(a, b ServiceRecord) int {
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// ReadLogs returns captured stdout/stderr and updates LastTouchedAt.
func (t *ServiceTable) ReadLogs(id string) (string, error) {
	t.mu.Lock()
	s, ok := t.services[id]
	t.mu.Unlock()
	if !ok {
		return "", fmt.Errorf("service_table: service %q not found", id)
	}
	s.mu.Lock()
	s.rec.LastTouchedAt = time.Now().UTC()
	s.mu.Unlock()
	return s.readLogs(), nil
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
		<-s.done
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
	<-s.done
	return nil
}

// CloseAll terminates all running services.
func (t *ServiceTable) CloseAll() {
	t.mu.Lock()
	list := make([]*managedService, 0, len(t.services))
	for _, s := range t.services {
		list = append(list, s)
	}
	t.mu.Unlock()
	for _, s := range list {
		s.cancel()
		<-s.done
	}
}
