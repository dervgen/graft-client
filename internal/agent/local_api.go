package agent

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/dervgen/solum/core/httpx"
)

// LocalAPIServer serves the loopback-only authenticated HTTP API consumed by the
// Electron desktop configuration UI (memory limits, directory access, GitHub/GitLab,
// pairing/auth controls, and local operation history / logs).
type LocalAPIServer struct {
	serviceMgr            *ServiceManager
	daemon                *DaemonController
	workdirLayout         *SandboxLayout
	hwCache               *HardwareCache
	gitStore              *GitHostStore
	saveConfig            func(string, Config) error
	oauthLoginBusy        map[string]bool
	tunnel                *TunnelManager
	workdirMgr            *WorkdirManager
	sandboxMgr            *SandboxManager
	onShutdown            func()
	activity              *ActivityStore
	incidents             *IncidentStore
	onWorkerRestart       func() error
	onWorkerRestartByRole func(role string) error
	pairing               *PairingManager
	serviceCfg            ServiceConfig
	configPath            string
	version               string
	token                 string
	storageCaps           StorageCapabilities
	actMu                 sync.RWMutex
	hwOnce                sync.Once
	oauthLoginMu          sync.Mutex
	autoStartMu           sync.Mutex
	cfgMu                 sync.Mutex
	hasBwrap              bool
}

// SetWorkdirRuntime attaches the live daemon/runtime WorkdirManager so /local/v1/workdirs*
// endpoints share in-memory locks and state.json writes instead of opening a competing handle.
func (s *LocalAPIServer) SetWorkdirRuntime(layout *SandboxLayout, mgr *WorkdirManager, caps StorageCapabilities) {
	s.actMu.Lock()
	s.workdirLayout = layout
	s.workdirMgr = mgr
	s.storageCaps = caps
	s.actMu.Unlock()
}

// SetServiceControl attaches the OS ServiceManager used to reconcile local auto_start changes
// on PUT /local/v1/config without stopping the running daemon.
func (s *LocalAPIServer) SetServiceControl(mgr *ServiceManager, cfg ServiceConfig) {
	s.actMu.Lock()
	s.serviceMgr = mgr
	s.serviceCfg = cfg
	s.actMu.Unlock()
}

// SetWorkerRestartHandler registers a hook triggered by POST /local/v1/worker/restart
// and POST /local/v1/workers/core/restart.
func (s *LocalAPIServer) SetWorkerRestartHandler(fn func() error) {
	s.actMu.Lock()
	s.onWorkerRestart = fn
	s.actMu.Unlock()
}

// SetWorkerRestartByRoleHandler registers a role-aware hook triggered by
// POST /local/v1/workers/{role}/restart (and POST /local/v1/worker/restart for role="core").
func (s *LocalAPIServer) SetWorkerRestartByRoleHandler(fn func(role string) error) {
	s.actMu.Lock()
	s.onWorkerRestartByRole = fn
	s.actMu.Unlock()
}

func (s *LocalAPIServer) hasWorkerRestartHandler() bool {
	s.actMu.RLock()
	ok := s.onWorkerRestart != nil || s.onWorkerRestartByRole != nil
	s.actMu.RUnlock()
	return ok
}

// SetIncidentStore attaches the SQLite-backed IncidentStore serving GET /local/v1/incidents.
func (s *LocalAPIServer) SetIncidentStore(store *IncidentStore) {
	s.actMu.Lock()
	s.incidents = store
	s.actMu.Unlock()
}

func (s *LocalAPIServer) getIncidents() *IncidentStore {
	s.actMu.RLock()
	st := s.incidents
	s.actMu.RUnlock()
	return st
}

// SetTunnelManager attaches an in-process TunnelManager for standalone `ui-api` Connect/Disconnect.
func (s *LocalAPIServer) SetTunnelManager(tm *TunnelManager) {
	s.actMu.Lock()
	s.tunnel = tm
	s.actMu.Unlock()
}

func (s *LocalAPIServer) getTunnel() *TunnelManager {
	s.actMu.RLock()
	tm := s.tunnel
	s.actMu.RUnlock()
	return tm
}

func (s *LocalAPIServer) getPairing() *PairingManager {
	s.actMu.RLock()
	pm := s.pairing
	s.actMu.RUnlock()
	return pm
}

// SetDaemonController attaches a live DaemonController for runtime /status, /watch, /up, /down, /reload, and /approvals.
func (s *LocalAPIServer) SetDaemonController(dc *DaemonController) {
	s.actMu.Lock()
	s.daemon = dc
	pm := s.pairing
	s.actMu.Unlock()
	if pm != nil && dc != nil {
		pm.SetOnPaired(func() {
			if err := dc.RestartTunnel(); err != nil {
				slog.Warn("agent: failed to restart daemon tunnel after pairing", "error", err)
			}
		})
	}
}

func (s *LocalAPIServer) getDaemon() *DaemonController {
	s.actMu.RLock()
	dc := s.daemon
	s.actMu.RUnlock()
	return dc
}

// SetShutdownHandler registers an optional callback invoked asynchronously after
// POST /local/v1/shutdown succeeds so Electron can trigger graceful SQLite WAL checkpointing.
func (s *LocalAPIServer) SetShutdownHandler(fn func()) {
	s.actMu.Lock()
	s.onShutdown = fn
	s.actMu.Unlock()
}

// SetActivityStore attaches the local ActivityStore backing /local/v1/operations and /local/v1/logs.
func (s *LocalAPIServer) SetActivityStore(store *ActivityStore) {
	s.actMu.Lock()
	s.activity = store
	s.actMu.Unlock()
}

func (s *LocalAPIServer) getActivity() *ActivityStore {
	s.actMu.RLock()
	st := s.activity
	s.actMu.RUnlock()
	return st
}

// NewLocalAPIServer constructs a LocalAPIServer enforcing a non-empty bearer token.
func NewLocalAPIServer(configPath, token, version string, hasBwrap bool, gitStore *GitHostStore) (*LocalAPIServer, error) {
	tok := strings.TrimSpace(token)
	if len(tok) < 16 {
		return nil, errors.New("agent: local API bearer token must be at least 16 characters")
	}
	if gitStore == nil {
		return nil, errors.New("agent: GitHostStore is required")
	}
	srv := &LocalAPIServer{
		configPath: configPath,
		token:      tok,
		version:    version,
		hasBwrap:   hasBwrap,
		gitStore:   gitStore,
	}
	srv.pairing = NewPairingManager(configPath, version, hasBwrap, srv.getActivity)
	srv.pairing.SetConfigMutex(&srv.cfgMu)
	return srv, nil
}

// WithConfigLock runs fn while holding LocalAPIServer's config mutex so remote config_sync
// writes cannot race with LocalAPI config updates.
func (s *LocalAPIServer) WithConfigLock(fn func()) {
	if s == nil || fn == nil {
		return
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	fn()
}

// IsLoopbackBind reports whether addr strictly targets localhost / loopback.
func IsLoopbackBind(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		host = strings.TrimSpace(addr)
	}
	h := strings.Trim(strings.ToLower(host), "[]")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// IsLoopbackURL reports whether rawURL parses cleanly and targets localhost / loopback.
func IsLoopbackURL(rawURL string) bool {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return false
	}
	if !strings.Contains(trimmed, "://") {
		return IsLoopbackBind(trimmed)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" {
		return false
	}
	return IsLoopbackBind(u.Hostname())
}

// Handler returns the Bearer-authenticated HTTP router for loopback TCP /local/v1/*.
func (s *LocalAPIServer) Handler() http.Handler {
	return s.buildMux(true)
}

// TrustedSocketHandler returns the /local/v1/* router for OS-verified local IPC listeners
// (0600 Unix domain socket with SO_PEERCRED UID check, or current-user-SID Windows named pipe).
// Never mount TrustedSocketHandler on a TCP listener.
func (s *LocalAPIServer) TrustedSocketHandler() http.Handler {
	return s.buildMux(false)
}

func (s *LocalAPIServer) buildMux(requireAuth bool) http.Handler {
	wrap := func(h http.HandlerFunc) http.HandlerFunc {
		if requireAuth {
			return s.withAuth(h)
		}
		return h
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /local/v1/status", wrap(s.handleStatus))
	mux.HandleFunc("GET /local/v1/watch", wrap(s.handleWatch))
	mux.HandleFunc("POST /local/v1/up", wrap(s.handleUp))
	mux.HandleFunc("POST /local/v1/down", wrap(s.handleDown))
	mux.HandleFunc("POST /local/v1/reload", wrap(s.handleReload))
	mux.HandleFunc("POST /local/v1/pair/start", wrap(s.handlePairStart))
	mux.HandleFunc("POST /local/v1/pair/auth-key", wrap(s.handlePairAuthKey))
	mux.HandleFunc("GET /local/v1/pair/status", wrap(s.handlePairStatus))
	mux.HandleFunc("POST /local/v1/pair/cancel", wrap(s.handlePairCancel))
	mux.HandleFunc("POST /local/v1/auth/rotate", wrap(s.handleAuthRotate))
	mux.HandleFunc("POST /local/v1/logout", wrap(s.handleLogout))
	mux.HandleFunc("POST /local/v1/tunnel/start", wrap(s.handleTunnelStart))
	mux.HandleFunc("POST /local/v1/tunnel/stop", wrap(s.handleTunnelStop))
	mux.HandleFunc("GET /local/v1/approvals", wrap(s.handleListApprovals))
	mux.HandleFunc("POST /local/v1/approvals/{id}/decide", wrap(s.handleDecideApproval))
	mux.HandleFunc("GET /local/v1/proposals", wrap(s.handleListConfigProposals))
	mux.HandleFunc("POST /local/v1/proposals/{id}/decide", wrap(s.handleDecideConfigProposal))
	mux.HandleFunc("GET /local/v1/netcheck", wrap(s.handleNetcheck))
	mux.HandleFunc("GET /local/v1/incidents", wrap(s.handleIncidents))
	mux.HandleFunc("POST /local/v1/worker/restart", wrap(s.handleWorkerRestart))
	mux.HandleFunc("POST /local/v1/workers/{role}/restart", wrap(s.handleWorkerRestart))
	mux.HandleFunc("POST /local/v1/update/check", wrap(s.handleUpdateCheck))
	mux.HandleFunc("POST /local/v1/update/apply", wrap(s.handleUpdateApply))
	mux.HandleFunc("POST /local/v1/bugreport", wrap(s.handleBugreport))
	mux.HandleFunc("GET /local/v1/config", wrap(s.handleGetConfig))
	mux.HandleFunc("PUT /local/v1/config", wrap(s.handlePutConfig))
	mux.HandleFunc("POST /local/v1/projects/check", wrap(s.handleCheckProject))
	mux.HandleFunc("GET /local/v1/git-accounts", wrap(s.handleListGit))
	mux.HandleFunc("POST /local/v1/git-accounts", wrap(s.handleAddGit))
	mux.HandleFunc("POST /local/v1/git-accounts/{id}/verify", wrap(s.handleVerifyGit))
	mux.HandleFunc("DELETE /local/v1/git-accounts/{id}", wrap(s.handleDeleteGit))
	mux.HandleFunc("GET /local/v1/plugins", wrap(s.handleListPlugins))
	mux.HandleFunc("POST /local/v1/plugins/{id}/add", wrap(s.handleAddPluginPreset))
	mux.HandleFunc("POST /local/v1/plugins/{id}/toggle", wrap(s.handleTogglePlugin))
	mux.HandleFunc("POST /local/v1/plugins/{id}/oauth/login", wrap(s.handleLoginPluginOAuth))
	mux.HandleFunc("POST /local/v1/plugins/{id}/oauth/logout", wrap(s.handleLogoutPluginOAuth))
	mux.HandleFunc("DELETE /local/v1/plugins/{id}", wrap(s.handleRemovePlugin))
	mux.HandleFunc("GET /local/v1/operations", wrap(s.handleListOperations))
	mux.HandleFunc("DELETE /local/v1/operations", wrap(s.handleClearOperations))
	mux.HandleFunc("GET /local/v1/sessions", wrap(s.handleListSessions))
	mux.HandleFunc("GET /local/v1/commands", wrap(s.handleListCommands))
	mux.HandleFunc("GET /local/v1/files", wrap(s.handleListFileAccesses))
	mux.HandleFunc("GET /local/v1/prs", wrap(s.handleListPullRequests))
	mux.HandleFunc("GET /local/v1/logs", wrap(s.handleListLogs))
	mux.HandleFunc("DELETE /local/v1/logs", wrap(s.handleClearLogs))
	mux.HandleFunc("GET /local/v1/workdirs", wrap(s.handleListWorkdirs))
	mux.HandleFunc("DELETE /local/v1/workdirs/{id}", wrap(s.handleDeleteWorkdir))
	mux.HandleFunc("DELETE /local/v1/workdirs/{id}/worktrees/{alias}", wrap(s.handleDeleteWorktree))
	mux.HandleFunc("POST /local/v1/workdirs/prune", wrap(s.handlePruneWorkdirs))
	mux.HandleFunc("GET /local/v1/storage/capabilities", wrap(s.handleStorageCapabilities))
	mux.HandleFunc("GET /local/v1/sandbox/status", wrap(s.handleSandboxStatus))
	mux.HandleFunc("GET /local/v1/sandbox/workspaces", wrap(s.handleSandboxList))
	mux.HandleFunc("POST /local/v1/sandbox/cleanup", wrap(s.handleSandboxCleanup))
	mux.HandleFunc("DELETE /local/v1/sandbox/workspaces/{id}", wrap(s.handleSandboxDeleteWorkspace))
	mux.HandleFunc("POST /local/v1/sandbox/workspaces/{id}/pin", wrap(s.handleSandboxPinWorkspace))
	mux.HandleFunc("POST /local/v1/sandbox/workspaces/{id}/ttl", wrap(s.handleSandboxExtendTTL))
	mux.HandleFunc("GET /local/v1/sandbox/limits", wrap(s.handleSandboxGetLimits))
	mux.HandleFunc("PATCH /local/v1/sandbox/limits", wrap(s.handleSandboxSetLimits))
	mux.HandleFunc("GET /local/v1/sandbox/trash", wrap(s.handleSandboxListTrash))
	mux.HandleFunc("POST /local/v1/sandbox/trash/purge", wrap(s.handleSandboxPurgeTrash))
	mux.HandleFunc("GET /local/v1/rtc/status", wrap(s.handleRTCStatus))
	mux.HandleFunc("POST /local/v1/rtc/reject", wrap(s.handleRTCReject))
	mux.HandleFunc("POST /local/v1/shutdown", wrap(s.handleShutdown))
	return mux
}

func (s *LocalAPIServer) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hdr := strings.TrimSpace(r.Header.Get("Authorization"))
		scheme, got, ok := strings.Cut(hdr, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(got)), []byte(s.token)) != 1 {
			writeLocalAPIError(w, http.StatusUnauthorized, "unauthorized", "valid local API bearer token required")
			return
		}
		next(w, r)
	}
}

func decodeLocalJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	defer func() { _ = r.Body.Close() }()
	r.Body = http.MaxBytesReader(w, r.Body, 256*1024)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_json", "malformed JSON request")
		return false
	}
	var extra struct{}
	if err := dec.Decode(&extra); err != io.EOF {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_json", "unexpected trailing JSON data")
		return false
	}
	return true
}

func decodeOptionalLocalJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	defer func() { _ = r.Body.Close() }()
	r.Body = http.MaxBytesReader(w, r.Body, 256*1024)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_json", "malformed JSON request")
		return false
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return true
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(dst); err != nil {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_json", "malformed JSON request")
		return false
	}
	var extra struct{}
	if err := dec.Decode(&extra); err != io.EOF {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_json", "unexpected trailing JSON data")
		return false
	}
	return true
}

func (s *LocalAPIServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	_, tokErr := LoadToken(cfg.TokenFile)
	tier := DetectDefaultSandboxTier(cfg.AllowUnsandboxed, s.hasBwrap)
	s.hwOnce.Do(func() {
		s.hwCache = NewHardwareCache()
	})
	hw := s.hwCache.Get(r.Context())
	effLabels := EffectiveNodeLabels(cfg, tier, hw)
	opsCount, logsCount := 0, 0
	logsDir := DefaultLogsDir(cfg)
	dbPath := filepath.Join(logsDir, auditDBFileName)
	if act := s.getActivity(); act != nil {
		opsCount, logsCount = act.Stats()
		logsDir = act.Dir()
		dbPath = act.DBPath()
	}
	resp := map[string]any{
		"version":               s.version,
		"os":                    runtime.GOOS,
		"arch":                  runtime.GOARCH,
		"agent_id":              cfg.AgentID,
		"agent_name":            cfg.AgentName,
		"console_url":           cfg.ConsoleURL,
		"paired":                tokErr == nil,
		"sandbox_tier":          tier,
		"run_command_risk_tier": tier.DefaultRunCommandTier(),
		"config_path":           s.configPath,
		"logs_dir":              logsDir,
		"audit_db":              dbPath,
		"operations_count":      opsCount,
		"logs_count":            logsCount,
		"git_accounts_count":    len(s.gitStore.List()),
		"hardware_summary":      hw,
		"effective_labels":      effLabels,
		"supervised":            s.hasWorkerRestartHandler(),
		"allow_remote_view":     cfg.RemoteViewEnabled(),
		"active_rtc_viewers":    0,
		"components": map[string]bool{
			"cli":               true,
			"electron_optional": true,
		},
	}
	if pm := s.getPairing(); pm != nil {
		resp["pairing"] = pm.Status()
	}
	if dc := s.getDaemon(); dc != nil {
		snap := dc.Snapshot()
		resp["daemon"] = true
		resp["state"] = snap.State
		resp["paused"] = snap.Paused
		if snap.LastError != "" {
			resp["last_error"] = snap.LastError
		}
		resp["boot_epoch"] = snap.BootEpoch
		resp["rtt_ms"] = snap.RTTMillis
		resp["clock_skew_ms"] = snap.ClockSkewMS
		resp["policy_revision"] = snap.PolicyRevision
		resp["health_warnings"] = snap.HealthWarnings
		resp["health_snapshot"] = snap.HealthSnapshot
		if len(snap.Dependencies) > 0 {
			resp["dependencies"] = snap.Dependencies
		}
		resp["active_calls"] = snap.ActiveCalls
		resp["active_rtc_viewers"] = snap.ActiveRTCViewers
		resp["allow_remote_view"] = snap.AllowRemoteView
		resp["pending_approvals"] = snap.PendingApprovals
		if !snap.TokenExpiresAt.IsZero() {
			resp["token_expires_at"] = snap.TokenExpiresAt
		}
		if snap.AutoUpdate != nil {
			resp["auto_update"] = snap.AutoUpdate
		} else {
			effAuto := cfg.EffectiveAutoUpdate()
			effAuto.Mode = ResolveAutoUpdateMode(cfg, effAuto.Mode)
			st, _ := LoadUpdateState(filepath.Join(cfg.DataDir, "state"))
			resp["auto_update"] = st.Snapshot(effAuto, s.version)
		}
	} else if tm := s.getTunnel(); tm != nil {
		ts := tm.Status()
		resp["tunnel_state"] = ts.State
		resp["tunnel_running"] = ts.Running
		if ts.Error != "" {
			resp["tunnel_error"] = ts.Error
		}
		if !ts.ConnectedSince.IsZero() {
			resp["connected_since"] = ts.ConnectedSince
		}
		if ts.ExternalActive {
			resp["external_tunnel_active"] = true
		}
		if ts.ActiveCalls > 0 {
			resp["active_calls"] = ts.ActiveCalls
		}
		if len(ts.HealthWarnings) > 0 {
			resp["health_warnings"] = ts.HealthWarnings
		}
		if !ts.TokenExpiresAt.IsZero() {
			resp["token_expires_at"] = ts.TokenExpiresAt
		}
		tm.mu.Lock()
		tr := tm.runner
		tm.mu.Unlock()
		if tr != nil {
			resp["active_rtc_viewers"] = tr.ActiveRTCViewers()
			resp["allow_remote_view"] = tr.RemoteViewEnabled()
			if dt := tr.Dependencies(); dt != nil {
				if deps := dt.Snapshot(); len(deps) > 0 {
					resp["dependencies"] = deps
				}
			}
		}
	}
	httpx.WriteJSON(w, http.StatusOK, resp)
}

func (s *LocalAPIServer) handleShutdown(w http.ResponseWriter, _ *http.Request) {
	s.actMu.RLock()
	fn := s.onShutdown
	s.actMu.RUnlock()
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	if fn != nil {
		go fn()
	}
}
