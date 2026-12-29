package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/deviceauth"
)

var (
	// ErrNotPaired indicates no valid gagt1_* device token is stored locally.
	ErrNotPaired = errors.New("agent: not paired")
	// ErrAlreadyRunning indicates another graft-agent process holds state/agent.lock.
	ErrAlreadyRunning = errors.New("agent: another graft-agent tunnel is already running")
)

// PairingSnapshot exposes non-sensitive Device Code pairing state to LocalAPI and UI clients.
// It intentionally omits device_code, gkey1_* auth keys, and gagt1_* device tokens.
type PairingSnapshot struct {
	ExpiresAt       time.Time `json:"expires_at,omitzero"`
	State           string    `json:"state"`
	UserCode        string    `json:"user_code,omitempty"`
	VerificationURI string    `json:"verification_uri,omitempty"`
	ConsoleURL      string    `json:"console_url,omitempty"`
	AgentName       string    `json:"agent_name,omitempty"`
	AgentID         string    `json:"agent_id,omitempty"`
	ApprovalStatus  string    `json:"approval_status,omitempty"`
	Error           string    `json:"error,omitempty"`
	Ephemeral       bool      `json:"ephemeral,omitempty"`
}

// StartPairingInput carries optional overrides passed to POST /local/v1/pair/start.
type StartPairingInput struct {
	ConsoleURL string `json:"console_url,omitempty"`
	AgentName  string `json:"agent_name,omitempty"`
	MaxMode    string `json:"max_mode,omitempty"`
}

// AuthKeyPairingInput carries inputs passed to POST /local/v1/pair/auth-key.
type AuthKeyPairingInput struct {
	AuthKey          string `json:"auth_key"`
	ConsoleURL       string `json:"console_url,omitempty"`
	AgentName        string `json:"agent_name,omitempty"`
	MaxMode          string `json:"max_mode,omitempty"`
	Ephemeral        bool   `json:"ephemeral,omitempty"`
	OfflineGCSeconds int64  `json:"offline_gc_seconds,omitempty"`
}

// SavePairedCredentials writes agent.json and agent.token atomically with rollback if token persistence fails.
func SavePairedCredentials(cfgPath string, cfg Config, token string) error {
	prevCfgRaw, prevCfgErr := os.ReadFile(cfgPath)
	if err := SaveConfig(cfgPath, cfg); err != nil {
		return err
	}
	if err := SaveToken(cfg.TokenFile, token); err != nil {
		if prevCfgErr == nil {
			_ = os.WriteFile(cfgPath, prevCfgRaw, 0o600) //nolint:gosec // rollback of local agent config file
		} else if errors.Is(prevCfgErr, os.ErrNotExist) {
			_ = os.Remove(cfgPath)
		}
		return err
	}
	return nil
}

// LogoutResult reports the outcome of LogoutAgent, distinguishing remote revocation warnings from local cleanup.
type LogoutResult struct {
	RevokeErr error
	ClearedID string
}

// LogoutAgent revokes the remote token best-effort, deletes the local token file,
// clears agent_id in agent.json (keeping console_url and agent_name for easy re-pairing),
// and records a redacted logout audit event when act is non-nil.
func LogoutAgent(ctx context.Context, cfgPath string, act *ActivityStore) (LogoutResult, error) {
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		return LogoutResult{}, err
	}
	clearedID := cfg.AgentID
	tok, tokErr := LoadToken(cfg.TokenFile)
	tok = strings.TrimSpace(tok)
	if act != nil && act.redactor != nil && tok != "" {
		act.redactor.RegisterSecret(tok)
	}
	var revokeErr error
	if tokErr == nil && tok != "" && strings.TrimSpace(cfg.ConsoleURL) != "" {
		revokeErr = RevokeSelf(ctx, cfg.ConsoleURL, tok)
	}
	if err := DeleteToken(cfg.TokenFile); err != nil {
		return LogoutResult{RevokeErr: revokeErr, ClearedID: clearedID}, err
	}
	if cfg.AgentID != "" {
		cfg.AgentID = ""
		if saveErr := SaveConfig(cfgPath, cfg); saveErr != nil {
			return LogoutResult{RevokeErr: revokeErr, ClearedID: clearedID}, saveErr
		}
	}
	if act != nil {
		status := "ok"
		if revokeErr != nil {
			status = "error"
		}
		if recErr := act.RecordOperation(OperationRecord{
			Event:   "logout",
			AgentID: clearedID,
			Action:  cfg.ConsoleURL,
			Status:  status,
			IsError: revokeErr != nil,
		}); recErr != nil {
			slog.Warn("agent: failed to record logout audit event", "error", recErr)
		}
		logger := slog.New(act.NewLogHandler(nil))
		if revokeErr != nil {
			logger.Warn("failed to revoke remote agent token during logout", "agent_id", clearedID, "error", revokeErr)
		}
		logger.Info("logged out graft-agent", "agent_id", clearedID)
	}
	return LogoutResult{RevokeErr: revokeErr, ClearedID: clearedID}, nil
}

// TokenVerifyResult describes the result of checking local credentials against graft-console.
type TokenVerifyResult struct {
	ErrorCode  string `json:"error_code,omitempty"`
	Message    string `json:"message,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	Reachable  bool   `json:"reachable"`
	Valid      bool   `json:"valid"`
}

// VerifyAgentToken performs a lightweight read-only authenticated check against /api/v1/agent/policy.
func VerifyAgentToken(ctx context.Context, cfg Config) TokenVerifyResult {
	tok, err := LoadToken(cfg.TokenFile)
	if err != nil {
		return TokenVerifyResult{Valid: false, ErrorCode: "not_paired", Message: err.Error()}
	}
	base, err := deviceauth.ValidateServerURL(cfg.ConsoleURL)
	if err != nil {
		return TokenVerifyResult{Valid: false, ErrorCode: "invalid_console_url", Message: err.Error()}
	}
	var doc map[string]any
	err = doJSON(ctx, newAgentHTTPClient(10*time.Second), http.MethodGet, base+"/api/v1/agent/policy", tok, nil, &doc)
	if err == nil {
		return TokenVerifyResult{Reachable: true, Valid: true, StatusCode: http.StatusOK}
	}
	var apiErr *deviceauth.APIError
	if errors.As(err, &apiErr) {
		return TokenVerifyResult{
			Reachable:  true,
			Valid:      false,
			StatusCode: apiErr.StatusCode,
			ErrorCode:  apiErr.Code,
			Message:    apiErr.Message,
		}
	}
	return TokenVerifyResult{Reachable: false, Valid: false, ErrorCode: "unreachable", Message: err.Error()}
}

// PairingManager owns an in-process RFC 8628 Device Code polling flow for LocalAPIServer.
type PairingManager struct {
	activity   func() *ActivityStore
	cfgMu      *sync.Mutex
	onPaired   func()
	pollCancel context.CancelFunc
	configPath string
	version    string
	snap       PairingSnapshot
	pollGen    uint64
	mu         sync.Mutex
	hasBwrap   bool
}

// NewPairingManager creates a PairingManager targeting configPath.
func NewPairingManager(configPath, version string, hasBwrap bool, activityFn func() *ActivityStore) *PairingManager {
	return &PairingManager{
		configPath: configPath,
		version:    version,
		hasBwrap:   hasBwrap,
		activity:   activityFn,
		snap:       PairingSnapshot{State: "idle"},
	}
}

// SetConfigMutex attaches the LocalAPIServer config mutex so credential commits serialize with PUT /local/v1/config.
func (pm *PairingManager) SetConfigMutex(mu *sync.Mutex) {
	pm.mu.Lock()
	pm.cfgMu = mu
	pm.mu.Unlock()
}

func (pm *PairingManager) lockConfig() func() {
	pm.mu.Lock()
	mu := pm.cfgMu
	pm.mu.Unlock()
	if mu == nil {
		return func() {}
	}
	mu.Lock()
	return mu.Unlock
}

func (pm *PairingManager) isStale(gen uint64) bool {
	pm.mu.Lock()
	stale := pm.pollGen != gen
	pm.mu.Unlock()
	return stale
}

func (pm *PairingManager) commitPairedCredentials(gen *uint64, desired Config, deviceID, token string) (Config, bool, error) {
	unlock := pm.lockConfig()
	defer unlock()
	if gen != nil && pm.isStale(*gen) {
		return Config{}, true, nil
	}
	// Reload latest config so edits made while waiting for browser approval are preserved.
	latest, err := LoadConfig(pm.configPath)
	if err != nil {
		return Config{}, false, err
	}
	latest.ConsoleURL = desired.ConsoleURL
	latest.AgentName = desired.AgentName
	latest.MaxMode = desired.MaxMode
	latest.AgentID = deviceID
	if err := SavePairedCredentials(pm.configPath, latest, token); err != nil {
		return Config{}, false, err
	}
	return latest, false, nil
}

// SetOnPaired registers an optional callback fired after paired credentials are committed.
func (pm *PairingManager) SetOnPaired(fn func()) {
	pm.mu.Lock()
	pm.onPaired = fn
	pm.mu.Unlock()
}

// Status returns a snapshot of the current pairing state.
func (pm *PairingManager) Status() PairingSnapshot {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if pm.snap.State == "" {
		return PairingSnapshot{State: "idle"}
	}
	return pm.snap
}

// Cancel stops any active Device Code polling goroutine and resets pending state to idle.
func (pm *PairingManager) Cancel() PairingSnapshot {
	pm.mu.Lock()
	if pm.pollCancel != nil {
		pm.pollCancel()
		pm.pollCancel = nil
	}
	pm.pollGen++
	if pm.snap.State == "pending" {
		pm.snap = PairingSnapshot{State: "idle"}
	}
	snap := pm.snap
	pm.mu.Unlock()
	return snap
}

func (pm *PairingManager) resolveConfigForPair(consoleURL, agentName, maxMode string) (Config, protocol.SandboxTier, error) {
	cfg, err := LoadConfig(pm.configPath)
	if err != nil {
		return Config{}, "", err
	}
	if strings.TrimSpace(consoleURL) != "" {
		cfg.ConsoleURL = strings.TrimSpace(consoleURL)
	}
	if strings.TrimSpace(agentName) != "" {
		cfg.AgentName = strings.TrimSpace(agentName)
	}
	if strings.TrimSpace(maxMode) != "" {
		cfg.MaxMode = strings.TrimSpace(maxMode)
	}
	normURL, err := deviceauth.ValidateServerURL(cfg.ConsoleURL)
	if err != nil {
		return Config{}, "", err
	}
	cfg.ConsoleURL = normURL
	if err := ValidateConfig(cfg); err != nil {
		return Config{}, "", err
	}
	tier := DetectDefaultSandboxTier(cfg.AllowUnsandboxed, pm.hasBwrap)
	return cfg, tier, nil
}

func (pm *PairingManager) recordPairAudit(cfg Config, tier protocol.SandboxTier, secretValues ...string) {
	if pm.activity == nil {
		return
	}
	act := pm.activity()
	if act == nil {
		return
	}
	for _, s := range secretValues {
		if strings.TrimSpace(s) != "" && act.redactor != nil {
			act.redactor.RegisterSecret(s)
		}
	}
	if err := act.RecordOperation(OperationRecord{
		Event:       "pair",
		AgentID:     cfg.AgentID,
		SandboxTier: string(tier),
		Action:      cfg.ConsoleURL,
		Status:      "ok",
	}); err != nil {
		slog.Warn("agent: failed to record pair audit event", "error", err)
	}
	slog.New(act.NewLogHandler(nil)).Info("paired graft-agent", "agent_id", cfg.AgentID, "console_url", cfg.ConsoleURL, "sandbox_tier", string(tier))
}

// Start initiates a Device Code pairing request and begins polling in the background.
func (pm *PairingManager) Start(ctx context.Context, in StartPairingInput) (PairingSnapshot, error) {
	cfg, tier, err := pm.resolveConfigForPair(in.ConsoleURL, in.AgentName, in.MaxMode)
	if err != nil {
		return PairingSnapshot{}, err
	}
	dc, err := StartDevicePairing(ctx, cfg.ConsoleURL, protocol.DeviceCodeRequest{
		Name:            cfg.AgentName,
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		Version:         pm.version,
		SandboxTier:     tier,
		MaxMode:         cfg.MaxMode,
		Capabilities:    cfg.Capabilities.AgentCapabilities,
		MCPScopes:       cfg.Capabilities.EffectiveMCPScopePolicy(),
		Labels:          cfg.Labels,
		NodeLabels:      cloneStringMap(cfg.NodeLabels),
		HardwareSummary: ProbeHardware(ctx),
		CapVer:          protocol.CapVerCurrent,
	})
	if err != nil {
		return PairingSnapshot{}, err
	}
	expiresIn := time.Duration(dc.ExpiresIn) * time.Second
	if expiresIn <= 0 {
		expiresIn = protocol.DeviceCodeExpiresInSeconds * time.Second
	}
	interval := time.Duration(dc.Interval) * time.Second
	if interval <= 0 {
		interval = protocol.DevicePollIntervalSeconds * time.Second
	}
	pollCtx, cancel := context.WithTimeout(context.Background(), expiresIn+5*time.Second)

	pm.mu.Lock()
	if pm.pollCancel != nil {
		pm.pollCancel()
	}
	pm.pollGen++
	gen := pm.pollGen
	pm.pollCancel = cancel
	pm.snap = PairingSnapshot{
		State:           "pending",
		UserCode:        dc.UserCode,
		VerificationURI: dc.VerificationURI,
		ConsoleURL:      cfg.ConsoleURL,
		AgentName:       cfg.AgentName,
		ExpiresAt:       time.Now().UTC().Add(expiresIn),
	}
	initialSnap := pm.snap
	pm.mu.Unlock()

	go pm.pollLoop(pollCtx, gen, cfg, tier, dc.DeviceCode, interval, expiresIn)
	return initialSnap, nil
}

func (pm *PairingManager) pollLoop(ctx context.Context, gen uint64, cfg Config, tier protocol.SandboxTier, deviceCode string, interval, expiresIn time.Duration) {
	defer func() {
		pm.mu.Lock()
		if pm.pollGen == gen && pm.pollCancel != nil {
			pm.pollCancel()
			pm.pollCancel = nil
		}
		pm.mu.Unlock()
	}()
	tok, err := PollDevicePairingWithOptions(ctx, cfg.ConsoleURL, deviceCode, deviceauth.PollOptions{
		Interval:  interval,
		ExpiresIn: expiresIn,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		nextState := "error"
		switch {
		case errors.Is(err, deviceauth.ErrDenied):
			nextState = "denied"
		case errors.Is(err, deviceauth.ErrExpired), errors.Is(err, context.DeadlineExceeded):
			nextState = "expired"
		}
		pm.mu.Lock()
		if pm.pollGen == gen {
			pm.snap.State = nextState
			pm.snap.Error = err.Error()
		}
		pm.mu.Unlock()
		return
	}
	if pm.isStale(gen) {
		return
	}
	savedCfg, stale, saveErr := pm.commitPairedCredentials(&gen, cfg, tok.DeviceID, tok.Token)
	if stale {
		return
	}
	if saveErr != nil {
		pm.mu.Lock()
		if pm.pollGen == gen {
			pm.snap.State = "error"
			pm.snap.Error = fmt.Sprintf("failed to save credentials: %v", saveErr)
		}
		pm.mu.Unlock()
		return
	}
	pm.recordPairAudit(savedCfg, tier, tok.Token)
	pm.mu.Lock()
	var onPaired func()
	if pm.pollGen == gen {
		pm.snap = PairingSnapshot{
			State:      "approved",
			ConsoleURL: savedCfg.ConsoleURL,
			AgentName:  savedCfg.AgentName,
			AgentID:    savedCfg.AgentID,
		}
		onPaired = pm.onPaired
	}
	pm.mu.Unlock()
	if onPaired != nil {
		onPaired()
	}
}

// PairWithAuthKey synchronously registers with a gkey1_* pre-auth key and persists credentials.
func (pm *PairingManager) PairWithAuthKey(ctx context.Context, in AuthKeyPairingInput) (PairingSnapshot, error) {
	rawKey := strings.TrimSpace(in.AuthKey)
	if !strings.HasPrefix(rawKey, protocol.AuthKeyPrefix) {
		return PairingSnapshot{}, errors.New("agent: auth key must start with " + protocol.AuthKeyPrefix)
	}
	cfg, tier, err := pm.resolveConfigForPair(in.ConsoleURL, in.AgentName, in.MaxMode)
	if err != nil {
		return PairingSnapshot{}, err
	}
	pm.mu.Lock()
	if pm.pollCancel != nil {
		pm.pollCancel()
		pm.pollCancel = nil
	}
	pm.pollGen++
	gen := pm.pollGen
	pairCtx, pairCancel := context.WithCancel(ctx)
	pm.pollCancel = pairCancel
	pm.mu.Unlock()
	defer func() {
		pairCancel()
		pm.mu.Lock()
		if pm.pollGen == gen {
			pm.pollCancel = nil
		}
		pm.mu.Unlock()
	}()
	failPair := func(err error) (PairingSnapshot, error) {
		pm.mu.Lock()
		if pm.pollGen == gen {
			if errors.Is(err, context.Canceled) {
				if pm.snap.State == "pending" {
					pm.snap = PairingSnapshot{State: "idle"}
				}
			} else {
				pm.snap = PairingSnapshot{State: "error", Error: err.Error()}
			}
		}
		pm.mu.Unlock()
		return PairingSnapshot{}, err
	}
	reg, err := RegisterWithAuthKey(pairCtx, cfg.ConsoleURL, rawKey, protocol.AuthKeyRegisterRequest{
		Name:             cfg.AgentName,
		OS:               runtime.GOOS,
		Arch:             runtime.GOARCH,
		Version:          pm.version,
		SandboxTier:      tier,
		MaxMode:          cfg.MaxMode,
		Capabilities:     cfg.Capabilities.AgentCapabilities,
		Labels:           cfg.Labels,
		NodeLabels:       cloneStringMap(cfg.NodeLabels),
		HardwareSummary:  ProbeHardware(pairCtx),
		Ephemeral:        in.Ephemeral,
		OfflineGCSeconds: in.OfflineGCSeconds,
		CapVer:           protocol.CapVerCurrent,
		CapabilitiesExt: []string{
			protocol.CapSSEHelloV1,
			protocol.CapPolicyPullV1,
			protocol.CapTaskKillV1,
			protocol.CapTokenRotateV1,
			protocol.CapHealthReportV1,
			protocol.CapAuthKeyV1,
		},
	})
	if err != nil {
		return failPair(err)
	}
	savedCfg, stale, err := pm.commitPairedCredentials(&gen, cfg, reg.DeviceID, reg.Token)
	if err != nil {
		return failPair(err)
	}
	if stale {
		return PairingSnapshot{}, context.Canceled
	}
	pm.recordPairAudit(savedCfg, tier, reg.Token, rawKey)
	snap := PairingSnapshot{
		State:          "approved",
		ConsoleURL:     savedCfg.ConsoleURL,
		AgentName:      savedCfg.AgentName,
		AgentID:        savedCfg.AgentID,
		Ephemeral:      reg.Ephemeral,
		ApprovalStatus: reg.ApprovalStatus,
	}
	pm.mu.Lock()
	if pm.pollGen != gen {
		pm.mu.Unlock()
		return PairingSnapshot{}, context.Canceled
	}
	pm.snap = snap
	onPaired := pm.onPaired
	pm.mu.Unlock()
	if onPaired != nil {
		onPaired()
	}
	return snap, nil
}

// TunnelSnapshot describes the state of the in-process TunnelManager used in standalone ui-api mode.
type TunnelSnapshot struct {
	ConnectedSince time.Time `json:"connected_since,omitzero"`
	TokenExpiresAt time.Time `json:"token_expires_at,omitzero"`
	State          string    `json:"tunnel_state"`
	Error          string    `json:"tunnel_error,omitempty"`
	HealthWarnings []string  `json:"health_warnings,omitempty"`
	ActiveCalls    int       `json:"active_calls,omitempty"`
	Running        bool      `json:"tunnel_running"`
	ExternalActive bool      `json:"external_tunnel_active,omitempty"`
}

// TunnelManager supervises an in-process Runner inside `graft-agent ui-api` so Electron
// can Connect/Disconnect cleanly without spawning a competing child process.
type TunnelManager struct {
	connectedSince time.Time
	cancel         context.CancelFunc
	done           chan struct{}
	activity       func() *ActivityStore
	buildRuntimeFn func(context.Context, RuntimeOptions) (*Runtime, error)
	workdirMgr     *WorkdirManager
	workdirLayout  *SandboxLayout
	sandboxMgr     *SandboxManager
	runner         *Runner
	lastError      string
	version        string
	state          string
	configPath     string
	storageCaps    StorageCapabilities
	runGen         uint64
	mu             sync.Mutex
	hasBwrap       bool
	starting       bool
	running        bool
}

// WorkdirRuntime returns the live WorkdirManager owned by the active in-process tunnel, if running.
func (tm *TunnelManager) WorkdirRuntime() (*SandboxLayout, *WorkdirManager, StorageCapabilities) {
	if tm == nil {
		return nil, nil, StorageCapabilities{}
	}
	tm.mu.Lock()
	defer tm.mu.Unlock()
	return tm.workdirLayout, tm.workdirMgr, tm.storageCaps
}

// SandboxRuntime returns the live SandboxManager owned by the active in-process tunnel, if running.
func (tm *TunnelManager) SandboxRuntime() *SandboxManager {
	if tm == nil {
		return nil
	}
	tm.mu.Lock()
	defer tm.mu.Unlock()
	return tm.sandboxMgr
}

// NewTunnelManager creates a TunnelManager for standalone `ui-api` sessions.
func NewTunnelManager(configPath, version string, hasBwrap bool, activityFn func() *ActivityStore) *TunnelManager {
	return &TunnelManager{
		configPath: configPath,
		version:    version,
		hasBwrap:   hasBwrap,
		activity:   activityFn,
		state:      "stopped",
	}
}

func probeExternalAgentLock(cfg Config) bool {
	if strings.TrimSpace(cfg.DataDir) == "" {
		return false
	}
	lockPath := filepath.Join(cfg.DataDir, "state", "agent.lock")
	if _, err := os.Stat(lockPath); err != nil {
		return false
	}
	lock, err := atomicfile.AcquireDirLock(lockPath)
	if err != nil {
		return true
	}
	_ = lock.Close()
	return false
}

// Status returns a point-in-time snapshot of the managed tunnel.
func (tm *TunnelManager) Status() TunnelSnapshot {
	tm.mu.Lock()
	starting := tm.starting
	snap := TunnelSnapshot{
		State:          tm.state,
		Running:        tm.running,
		Error:          tm.lastError,
		ConnectedSince: tm.connectedSince,
	}
	r := tm.runner
	tm.mu.Unlock()
	if r != nil {
		snap.ActiveCalls = r.ActiveCalls()
		snap.HealthWarnings = r.HealthWarnings()
		snap.TokenExpiresAt = r.TokenExpiresAt()
	}
	if !snap.Running && !starting {
		if cfg, err := LoadConfig(tm.configPath); err == nil {
			snap.ExternalActive = probeExternalAgentLock(cfg)
		}
	}
	return snap
}

// Start launches the managed outbound SSE tunnel if not already starting or running.
func (tm *TunnelManager) Start() error {
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var closeDoneOnce sync.Once
	closeDone := func() {
		closeDoneOnce.Do(func() { close(done) })
	}

	tm.mu.Lock()
	if tm.running || tm.starting {
		tm.mu.Unlock()
		cancel()
		return nil
	}
	tm.runGen++
	gen := tm.runGen
	tm.starting = true
	tm.state = "starting"
	tm.lastError = ""
	tm.cancel = cancel
	tm.done = done
	buildFn := tm.buildRuntimeFn
	tm.mu.Unlock()
	if buildFn == nil {
		buildFn = BuildRuntime
	}

	resetStopped := func(errMsg, state string) {
		tm.mu.Lock()
		if tm.runGen == gen {
			tm.running = false
			tm.starting = false
			tm.runner = nil
			tm.workdirLayout = nil
			tm.workdirMgr = nil
			tm.sandboxMgr = nil
			tm.storageCaps = StorageCapabilities{}
			tm.cancel = nil
			tm.done = nil
			tm.connectedSince = time.Time{}
			tm.state = state
			tm.lastError = errMsg
		}
		tm.mu.Unlock()
	}
	failStart := func(err error, state string) error {
		cancel()
		resetStopped(err.Error(), state)
		closeDone()
		return err
	}

	if runCtx.Err() != nil {
		return failStart(runCtx.Err(), "stopped")
	}
	cfg, err := LoadConfig(tm.configPath)
	if err != nil {
		return failStart(err, "error")
	}
	if err := ValidateConfig(cfg); err != nil {
		return failStart(err, "error")
	}
	tok, err := LoadToken(cfg.TokenFile)
	if err != nil {
		cancel()
		resetStopped(ErrNotPaired.Error(), "stopped")
		closeDone()
		return fmt.Errorf("%w: %w", ErrNotPaired, err)
	}
	if runCtx.Err() != nil {
		return failStart(runCtx.Err(), "stopped")
	}
	stateDir := filepath.Join(cfg.DataDir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return failStart(err, "error")
	}
	lock, err := atomicfile.AcquireDirLock(filepath.Join(stateDir, "agent.lock"))
	if err != nil {
		cancel()
		resetStopped(ErrAlreadyRunning.Error(), "stopped")
		closeDone()
		return fmt.Errorf("%w: %w", ErrAlreadyRunning, err)
	}

	var act *ActivityStore
	var redactor *redact.Redactor
	if tm.activity != nil {
		act = tm.activity()
	}
	if act != nil && act.redactor != nil {
		redactor = act.redactor
		redactor.RegisterSecret(tok)
	} else {
		redactor = redact.NewRedactor()
		redactor.RegisterSecret(tok)
	}
	var logger *slog.Logger
	if act != nil {
		logger = slog.New(act.NewLogHandler(os.Stderr))
	} else {
		logger = slog.Default()
	}

	rt, err := buildFn(runCtx, RuntimeOptions{
		Config:   cfg,
		Token:    tok,
		Version:  tm.version,
		HasBwrap: tm.hasBwrap,
		Activity: act,
		Redactor: redactor,
		Logger:   logger,
	})
	if err != nil {
		_ = lock.Close()
		return failStart(err, "error")
	}

	if runCtx.Err() != nil {
		rt.Close()
		_ = lock.Close()
		return failStart(runCtx.Err(), "stopped")
	}

	rt.Runner.SetOnStateChange(func() {
		st := rt.Runner.StreamState()
		tm.mu.Lock()
		if tm.runGen == gen && tm.runner == rt.Runner {
			tm.state = st
			if st == "online" && tm.connectedSince.IsZero() {
				tm.connectedSince = time.Now().UTC()
			} else if st != "online" {
				tm.connectedSince = time.Time{}
			}
		}
		tm.mu.Unlock()
	})

	tm.mu.Lock()
	if tm.runGen != gen || runCtx.Err() != nil {
		tm.mu.Unlock()
		rt.Close()
		_ = lock.Close()
		cancel()
		resetStopped("", "stopped")
		closeDone()
		return runCtx.Err()
	}
	tm.starting = false
	tm.running = true
	tm.state = "connecting"
	tm.lastError = ""
	tm.connectedSince = time.Time{}
	tm.done = done
	tm.runner = rt.Runner
	tm.workdirLayout = rt.Bridges.Sandbox
	tm.workdirMgr = rt.Bridges.Workdirs
	tm.sandboxMgr = rt.Bridges.SandboxManager
	tm.storageCaps = rt.Bridges.StorageCaps
	tm.mu.Unlock()

	if act != nil {
		_ = act.RecordOperation(OperationRecord{
			Event:       "agent_start",
			AgentID:     cfg.AgentID,
			SandboxTier: string(rt.Tier),
			Action:      cfg.ConsoleURL,
			Status:      "ok",
		})
	}
	go func() {
		nextState := "stopped"
		errMsg := ""
		defer func() {
			// Release runtime and agent.lock BEFORE marking stopped so immediate restarts succeed.
			rt.Close()
			_ = lock.Close()
			cancel()
			if act != nil {
				_ = act.RecordOperation(OperationRecord{
					Event:       "agent_stop",
					AgentID:     cfg.AgentID,
					SandboxTier: string(rt.Tier),
					Status:      "ok",
				})
			}
			resetStopped(errMsg, nextState)
			closeDone()
		}()
		runErr := rt.Runner.Run(runCtx)
		if runErr != nil && !errors.Is(runErr, context.Canceled) {
			errMsg = runErr.Error()
			var apiErr *deviceauth.APIError
			if errors.As(runErr, &apiErr) {
				if apiErr.StatusCode == http.StatusPaymentRequired {
					nextState = "quota_exceeded"
				} else if deviceauth.IsFatalAuthError(runErr) {
					nextState = "auth_required"
				} else {
					nextState = "error"
				}
			} else {
				nextState = "error"
			}
		}
	}()
	return nil
}

// Stop cleanly shuts down the managed tunnel if running and waits up to 5s for exit.
func (tm *TunnelManager) Stop() {
	tm.mu.Lock()
	cancel := tm.cancel
	done := tm.done
	tm.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
}
