package agent

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/solum/core/deviceauth"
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

func (s *LocalAPIServer) handleIncidents(w http.ResponseWriter, r *http.Request) {
	limit := 30
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	if inc := s.getIncidents(); inc != nil {
		items := inc.List(limit)
		if items == nil {
			items = []protocol.AgentIncident{}
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"incidents": items})
		return
	}
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "config_error", err.Error())
		return
	}
	stateDir := filepath.Join(cfg.DataDir, "state")
	items := ReadIncidentRing(filepath.Join(stateDir, incidentFallbackFileName), limit)
	if items == nil {
		items = []protocol.AgentIncident{}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"incidents": items})
}

func (s *LocalAPIServer) handleWorkerRestart(w http.ResponseWriter, r *http.Request) {
	role := strings.ToLower(strings.TrimSpace(r.PathValue("role")))
	if role == "" {
		role = "core"
	}
	if role != "core" && role != "exec" {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_role", fmt.Sprintf("unsupported worker role %q (expected core or exec)", role))
		return
	}
	s.actMu.RLock()
	byRole := s.onWorkerRestartByRole
	coreOnly := s.onWorkerRestart
	s.actMu.RUnlock()
	if byRole != nil {
		if err := byRole(role); err != nil {
			writeLocalAPIError(w, http.StatusInternalServerError, "restart_failed", err.Error())
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "role": role})
		return
	}
	if coreOnly == nil {
		writeLocalAPIError(w, http.StatusConflict, "not_supervised", "worker restart is only supported in supervised daemon mode")
		return
	}
	if role != "core" {
		writeLocalAPIError(w, http.StatusConflict, "role_unavailable", fmt.Sprintf("worker role %q is not enabled in this mode", role))
		return
	}
	if err := coreOnly(); err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "restart_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "role": role})
}

func (s *LocalAPIServer) handleUpdateCheck(w http.ResponseWriter, _ *http.Request) {
	dc := s.getDaemon()
	if dc == nil {
		writeLocalAPIError(w, http.StatusNotImplemented, "daemon_required", "update check requires `graft-agent daemon`")
		return
	}
	if err := dc.RequestUpdateCheck(); err != nil {
		writeLocalAPIError(w, http.StatusConflict, "update_unavailable", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, map[string]any{"ok": true, "requested": "check"})
}

func (s *LocalAPIServer) handleUpdateApply(w http.ResponseWriter, _ *http.Request) {
	dc := s.getDaemon()
	if dc == nil {
		writeLocalAPIError(w, http.StatusNotImplemented, "daemon_required", "update apply requires `graft-agent daemon`")
		return
	}
	if err := dc.RequestUpdateApply(); err != nil {
		writeLocalAPIError(w, http.StatusConflict, "update_unavailable", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, map[string]any{"ok": true, "requested": "apply"})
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

func pairErrorStatus(err error) int {
	var apiErr *deviceauth.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.StatusCode {
		case http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden, http.StatusTooManyRequests:
			return apiErr.StatusCode
		default:
			if apiErr.StatusCode >= 500 {
				return http.StatusBadGateway
			}
			return http.StatusBadRequest
		}
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return http.StatusBadGateway
	}
	return http.StatusBadRequest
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
			if dt := tr.Dependencies(); dt != nil {
				if deps := dt.Snapshot(); len(deps) > 0 {
					resp["dependencies"] = deps
				}
			}
		}
	}
	httpx.WriteJSON(w, http.StatusOK, resp)
}

func (s *LocalAPIServer) handlePairStart(w http.ResponseWriter, r *http.Request) {
	pm := s.getPairing()
	if pm == nil {
		writeLocalAPIError(w, http.StatusNotImplemented, "pairing_unavailable", "pairing manager is not initialized")
		return
	}
	var in StartPairingInput
	if !decodeOptionalLocalJSON(w, r, &in) {
		return
	}
	snap, err := pm.Start(r.Context(), in)
	if err != nil {
		writeLocalAPIError(w, pairErrorStatus(err), "pair_start_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, snap)
}

func (s *LocalAPIServer) handlePairAuthKey(w http.ResponseWriter, r *http.Request) {
	pm := s.getPairing()
	if pm == nil {
		writeLocalAPIError(w, http.StatusNotImplemented, "pairing_unavailable", "pairing manager is not initialized")
		return
	}
	var in AuthKeyPairingInput
	if !decodeLocalJSON(w, r, &in) {
		return
	}
	snap, err := pm.PairWithAuthKey(r.Context(), in)
	if err != nil {
		writeLocalAPIError(w, pairErrorStatus(err), "pair_auth_key_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, snap)
}

func (s *LocalAPIServer) handlePairStatus(w http.ResponseWriter, _ *http.Request) {
	pm := s.getPairing()
	if pm == nil {
		httpx.WriteJSON(w, http.StatusOK, PairingSnapshot{State: "idle"})
		return
	}
	httpx.WriteJSON(w, http.StatusOK, pm.Status())
}

func (s *LocalAPIServer) handlePairCancel(w http.ResponseWriter, _ *http.Request) {
	pm := s.getPairing()
	if pm == nil {
		httpx.WriteJSON(w, http.StatusOK, PairingSnapshot{State: "idle"})
		return
	}
	httpx.WriteJSON(w, http.StatusOK, pm.Cancel())
}

func (s *LocalAPIServer) handleAuthRotate(w http.ResponseWriter, r *http.Request) {
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	tok, err := LoadToken(cfg.TokenFile)
	if err != nil {
		writeLocalAPIError(w, http.StatusBadRequest, "not_paired", err.Error())
		return
	}
	rot, err := RotateTokenWithVerify(r.Context(), cfg.ConsoleURL, cfg.TokenFile, tok, nil)
	if err != nil {
		status := http.StatusBadGateway
		if deviceauth.IsFatalAuthError(err) {
			status = http.StatusUnauthorized
		}
		writeLocalAPIError(w, status, "rotate_failed", err.Error())
		return
	}
	if dc := s.getDaemon(); dc != nil {
		if dr := dc.Runner(); dr != nil {
			dr.setToken(rot.Token)
			dr.updateTokenExpiry(rot.ExpiresAt, false)
		}
	}
	if tm := s.getTunnel(); tm != nil {
		tm.mu.Lock()
		tr := tm.runner
		tm.mu.Unlock()
		if tr != nil {
			tr.setToken(rot.Token)
			tr.updateTokenExpiry(rot.ExpiresAt, false)
		}
	}
	if act := s.getActivity(); act != nil {
		if act.redactor != nil {
			act.redactor.RegisterSecret(tok)
			act.redactor.RegisterSecret(rot.Token)
		}
		_ = act.RecordOperation(OperationRecord{
			Event:   "token_rotate",
			AgentID: cfg.AgentID,
			Action:  cfg.ConsoleURL,
			Status:  "ok",
		})
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":                    true,
		"device_id":             rot.DeviceID,
		"expires_at":            rot.ExpiresAt,
		"prev_token_expires_at": rot.PrevTokenExpiresAt,
	})
}

func (s *LocalAPIServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	if pm := s.getPairing(); pm != nil {
		pm.Cancel()
	}
	if tm := s.getTunnel(); tm != nil {
		tm.Stop()
	}
	if dc := s.getDaemon(); dc != nil {
		dc.SetLastError("")
		dc.StopTunnel()
	}
	s.cfgMu.Lock()
	res, err := LogoutAgent(r.Context(), s.configPath, s.getActivity())
	s.cfgMu.Unlock()
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "logout_failed", err.Error())
		return
	}
	resp := map[string]any{
		"ok":         true,
		"cleared_id": res.ClearedID,
	}
	if res.RevokeErr != nil {
		resp["remote_revoke_warning"] = res.RevokeErr.Error()
	}
	httpx.WriteJSON(w, http.StatusOK, resp)
}

func (s *LocalAPIServer) handleTunnelStart(w http.ResponseWriter, _ *http.Request) {
	tm := s.getTunnel()
	if tm == nil {
		if dc := s.getDaemon(); dc != nil {
			snap := dc.Snapshot()
			if snap.State == "auth_required" || snap.State == "quota_exceeded" || snap.State == "stopped" || snap.State == "error" {
				if err := dc.RestartTunnel(); err != nil {
					writeLocalAPIError(w, http.StatusBadRequest, "tunnel_start_failed", err.Error())
					return
				}
			} else {
				dc.Resume()
			}
			httpx.WriteJSON(w, http.StatusOK, dc.Snapshot())
			return
		}
		writeLocalAPIError(w, http.StatusNotImplemented, "tunnel_unavailable", "managed tunnel unavailable in this mode")
		return
	}
	if err := tm.Start(); err != nil {
		switch {
		case errors.Is(err, ErrNotPaired):
			writeLocalAPIError(w, http.StatusBadRequest, "not_paired", err.Error())
		case errors.Is(err, ErrAlreadyRunning):
			writeLocalAPIError(w, http.StatusConflict, "already_running", err.Error())
		default:
			writeLocalAPIError(w, http.StatusInternalServerError, "tunnel_start_failed", err.Error())
		}
		return
	}
	httpx.WriteJSON(w, http.StatusOK, tm.Status())
}

func (s *LocalAPIServer) handleTunnelStop(w http.ResponseWriter, _ *http.Request) {
	tm := s.getTunnel()
	if tm == nil {
		if dc := s.getDaemon(); dc != nil {
			dc.Pause()
			httpx.WriteJSON(w, http.StatusOK, dc.Snapshot())
			return
		}
		writeLocalAPIError(w, http.StatusNotImplemented, "tunnel_unavailable", "managed tunnel unavailable in this mode")
		return
	}
	tm.Stop()
	httpx.WriteJSON(w, http.StatusOK, tm.Status())
}

func (s *LocalAPIServer) handleWatch(w http.ResponseWriter, r *http.Request) {
	dc := s.getDaemon()
	if dc == nil {
		writeLocalAPIError(w, http.StatusNotImplemented, "daemon_required", "live /watch requires `graft-agent daemon`")
		return
	}
	dc.HandleWatchSSE(w, r)
}

func (s *LocalAPIServer) handleUp(w http.ResponseWriter, _ *http.Request) {
	dc := s.getDaemon()
	if dc == nil {
		writeLocalAPIError(w, http.StatusNotImplemented, "daemon_required", "/up requires `graft-agent daemon`")
		return
	}
	dc.Resume()
	httpx.WriteJSON(w, http.StatusOK, dc.Snapshot())
}

func (s *LocalAPIServer) handleDown(w http.ResponseWriter, _ *http.Request) {
	dc := s.getDaemon()
	if dc == nil {
		writeLocalAPIError(w, http.StatusNotImplemented, "daemon_required", "/down requires `graft-agent daemon`")
		return
	}
	dc.Pause()
	httpx.WriteJSON(w, http.StatusOK, dc.Snapshot())
}

func (s *LocalAPIServer) handleReload(w http.ResponseWriter, _ *http.Request) {
	dc := s.getDaemon()
	if dc == nil {
		writeLocalAPIError(w, http.StatusNotImplemented, "daemon_required", "/reload requires `graft-agent daemon`")
		return
	}
	next, err := dc.Reload()
	if err != nil {
		if errors.Is(err, errForbiddenConfigField) {
			writeLocalAPIError(w, http.StatusForbidden, "forbidden_field", err.Error())
			return
		}
		writeLocalAPIError(w, http.StatusBadRequest, "reload_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "config": next})
}

func (s *LocalAPIServer) handleListApprovals(w http.ResponseWriter, _ *http.Request) {
	dc := s.getDaemon()
	if dc == nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"approvals": []PendingLocalApproval{}})
		return
	}
	list := dc.PendingApprovals()
	if list == nil {
		list = []PendingLocalApproval{}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"approvals": list})
}

func (s *LocalAPIServer) handleDecideApproval(w http.ResponseWriter, r *http.Request) {
	dc := s.getDaemon()
	if dc == nil {
		writeLocalAPIError(w, http.StatusNotImplemented, "daemon_required", "approval handling requires `graft-agent daemon`")
		return
	}
	var body struct {
		Decision string `json:"decision"`
	}
	if !decodeLocalJSON(w, r, &body) {
		return
	}
	if err := dc.DecideApproval(r.PathValue("id"), body.Decision); err != nil {
		writeLocalAPIError(w, http.StatusNotFound, "approval_error", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *LocalAPIServer) handleNetcheck(w http.ResponseWriter, r *http.Request) {
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	tok, _ := LoadToken(cfg.TokenFile)
	if dc := s.getDaemon(); dc != nil {
		if dr := dc.Runner(); dr != nil {
			if live := dr.getToken(); live != "" {
				tok = live
			}
		}
	}
	tier := DetectDefaultSandboxTier(cfg.AllowUnsandboxed, s.hasBwrap)
	rep := RunNetcheck(r.Context(), NetcheckOptions{
		ConsoleURL:    cfg.ConsoleURL,
		Token:         tok,
		ClientVersion: s.version,
		SandboxTier:   tier,
	})
	httpx.WriteJSON(w, http.StatusOK, rep)
}

func (s *LocalAPIServer) handleBugreport(w http.ResponseWriter, r *http.Request) {
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	tok, _ := LoadToken(cfg.TokenFile)
	extraSecrets := []string{tok}
	if s.gitStore != nil {
		extraSecrets = append(extraSecrets, s.gitStore.SecretsForRedaction()...)
	}
	tier := DetectDefaultSandboxTier(cfg.AllowUnsandboxed, s.hasBwrap)
	var warnings []string
	var nc *NetcheckReport
	deps := make(map[string]any)
	var liveRunner *Runner
	if dc := s.getDaemon(); dc != nil {
		warnings = dc.Snapshot().HealthWarnings
		liveRunner = dc.Runner()
	} else if tm := s.getTunnel(); tm != nil {
		tm.mu.Lock()
		liveRunner = tm.runner
		tm.mu.Unlock()
	}
	if liveRunner != nil {
		if liveTok := liveRunner.getToken(); liveTok != "" && liveTok != tok {
			extraSecrets = append(extraSecrets, liveTok)
		}
		if dt := liveRunner.Dependencies(); dt != nil {
			for k, v := range dt.Snapshot() {
				deps[k] = v
			}
		}
	}
	if r.URL.Query().Get("netcheck") != "0" && strings.TrimSpace(cfg.ConsoleURL) != "" {
		rep := RunNetcheck(r.Context(), NetcheckOptions{
			ConsoleURL:    cfg.ConsoleURL,
			Token:         tok,
			ClientVersion: s.version,
			SandboxTier:   tier,
		})
		nc = &rep
		warnings = protocol.SanitizeHealthCodes(append(warnings, rep.Warnings...))
		if _, exists := deps[toolspec.DomainConsoleHTTP]; !exists {
			status := "ok"
			if !rep.Healthz.OK {
				status = "down"
			} else if !rep.Meta.OK || !rep.SSE.OK {
				status = "degraded"
			}
			deps[toolspec.DomainConsoleHTTP] = map[string]any{
				"status":     status,
				"healthz_ok": rep.Healthz.OK,
				"meta_ok":    rep.Meta.OK,
				"sse_ok":     rep.SSE.OK,
			}
		}
	}
	var recent []OperationRecord
	logsDir := DefaultLogsDir(cfg)
	if act := s.getActivity(); act != nil {
		if recs, _, qErr := act.QueryOperations(OperationFilter{Limit: 20}); qErr == nil {
			recent = recs
		}
		logsDir = act.Dir()
	}
	var incidentsPath string
	if strings.TrimSpace(cfg.DataDir) != "" {
		incidentsPath = filepath.Join(cfg.DataDir, "state", incidentFallbackFileName)
	}
	res, err := GenerateBugreport(BugreportInput{
		Config:        cfg,
		ClientVersion: s.version,
		SandboxTier:   string(tier),
		Netcheck:      nc,
		Warnings:      warnings,
		RecentCalls:   recent,
		LogPath:       filepath.Join(logsDir, "agent.log"),
		IncidentsPath: incidentsPath,
		Dependencies:  deps,
		ExtraSecrets:  extraSecrets,
	})
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "bugreport_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]string{
		"report_id": res.ReportID,
		"content":   res.Content,
	})
}

func (s *LocalAPIServer) handleGetConfig(w http.ResponseWriter, _ *http.Request) {
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, cfg)
}

var errForbiddenConfigField = errors.New("agent: forbidden config field mutation")

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func mergeConfigPatch(base Config, patch map[string]json.RawMessage) (Config, error) {
	if raw, ok := patch["agent_id"]; ok {
		var agentID string
		if !isJSONNull(raw) {
			if err := json.Unmarshal(raw, &agentID); err != nil {
				return Config{}, fmt.Errorf("agent_id must be a string: %w", err)
			}
		}
		if agentID != base.AgentID {
			return Config{}, fmt.Errorf("%w: agent_id cannot be modified via ui-api", errForbiddenConfigField)
		}
	}
	if raw, ok := patch["token_file"]; ok {
		var tokenFile string
		if !isJSONNull(raw) {
			if err := json.Unmarshal(raw, &tokenFile); err != nil {
				return Config{}, fmt.Errorf("token_file must be a string: %w", err)
			}
		}
		if tokenFile != base.TokenFile {
			return Config{}, fmt.Errorf("%w: token_file cannot be modified via ui-api", errForbiddenConfigField)
		}
	}
	if raw, ok := patch["allow_unsandboxed_exec"]; ok {
		var allow bool
		if !isJSONNull(raw) {
			if err := json.Unmarshal(raw, &allow); err != nil {
				return Config{}, fmt.Errorf("allow_unsandboxed_exec must be a boolean: %w", err)
			}
		}
		if allow && !base.AllowUnsandboxed {
			return Config{}, fmt.Errorf("%w: allow_unsandboxed_exec cannot be enabled via ui-api", errForbiddenConfigField)
		}
	}

	for k, raw := range patch {
		if strings.EqualFold(k, "auto_start") {
			if isJSONNull(raw) {
				return Config{}, errors.New("auto_start must be a boolean (not null)")
			}
			var v bool
			if err := json.Unmarshal(raw, &v); err != nil {
				return Config{}, fmt.Errorf("auto_start must be a boolean: %w", err)
			}
			continue
		}
		if !strings.EqualFold(k, "auto_update") {
			continue
		}
		if isJSONNull(raw) {
			if base.AutoUpdate != nil && strings.TrimSpace(base.AutoUpdate.ManifestURL) != "" {
				return Config{}, fmt.Errorf("%w: auto_update.manifest_url cannot be cleared via ui-api", errForbiddenConfigField)
			}
			continue
		}
		var auPatch map[string]json.RawMessage
		if err := json.Unmarshal(raw, &auPatch); err != nil {
			return Config{}, fmt.Errorf("auto_update must be an object: %w", err)
		}
		for ak, mRaw := range auPatch {
			if !strings.EqualFold(ak, "manifest_url") {
				continue
			}
			var nextURL string
			if !isJSONNull(mRaw) {
				if err := json.Unmarshal(mRaw, &nextURL); err != nil {
					return Config{}, fmt.Errorf("auto_update.manifest_url must be a string: %w", err)
				}
			}
			prevURL := ""
			if base.AutoUpdate != nil {
				prevURL = strings.TrimSpace(base.AutoUpdate.ManifestURL)
			}
			if strings.TrimSpace(nextURL) != prevURL {
				return Config{}, fmt.Errorf("%w: auto_update.manifest_url cannot be modified via ui-api", errForbiddenConfigField)
			}
		}
	}
	baseBytes, err := json.Marshal(base)
	if err != nil {
		return Config{}, err
	}
	var mergedMap map[string]json.RawMessage
	if err := json.Unmarshal(baseBytes, &mergedMap); err != nil {
		return Config{}, err
	}
	nestedObjects := map[string]bool{
		"resources":    true,
		"logging":      true,
		"capabilities": true,
		"auto_update":  true,
	}
	for k, v := range patch {
		if nestedObjects[k] {
			if isJSONNull(v) {
				continue
			}
			var subPatch map[string]json.RawMessage
			if err := json.Unmarshal(v, &subPatch); err != nil {
				return Config{}, fmt.Errorf("%s must be an object: %w", k, err)
			}
			subBase := make(map[string]json.RawMessage)
			if curRaw, exists := mergedMap[k]; exists && !isJSONNull(curRaw) {
				if err := json.Unmarshal(curRaw, &subBase); err != nil {
					return Config{}, err
				}
			}
			for sk, sv := range subPatch {
				subBase[sk] = sv
			}
			mergedSub, err := json.Marshal(subBase)
			if err != nil {
				return Config{}, err
			}
			mergedMap[k] = mergedSub
			continue
		}
		mergedMap[k] = v
	}
	outBytes, err := json.Marshal(mergedMap)
	if err != nil {
		return Config{}, err
	}
	var merged Config
	if err := json.Unmarshal(outBytes, &merged); err != nil {
		return Config{}, err
	}
	return merged, nil
}

func (s *LocalAPIServer) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	var patch map[string]json.RawMessage
	if !decodeLocalJSON(w, r, &patch) {
		return
	}
	if patch == nil {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_config", "config payload must be a JSON object")
		return
	}
	saveFn := s.saveConfig
	if saveFn == nil {
		saveFn = SaveConfig
	}
	s.cfgMu.Lock()
	cur, err := LoadConfig(s.configPath)
	if err != nil {
		s.cfgMu.Unlock()
		writeLocalAPIError(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	cfg, err := mergeConfigPatch(cur, patch)
	if err != nil {
		s.cfgMu.Unlock()
		if errors.Is(err, errForbiddenConfigField) {
			writeLocalAPIError(w, http.StatusForbidden, "forbidden_field", err.Error())
			return
		}
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_config", err.Error())
		return
	}
	if err := ValidateConfig(cfg); err != nil {
		s.cfgMu.Unlock()
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_config", err.Error())
		return
	}
	if cfg.AutoStart != cur.AutoStart {
		prevAutoStart := cur.AutoStart
		wantAutoStart := cfg.AutoStart
		s.actMu.RLock()
		svcMgr := s.serviceMgr
		svcCfg := s.serviceCfg
		s.actMu.RUnlock()
		s.cfgMu.Unlock()

		if svcMgr == nil {
			writeLocalAPIError(w, http.StatusNotImplemented, "auto_start_unavailable", "auto_start management requires `graft-agent daemon` or `graft-agent ui-api`")
			return
		}
		if strings.TrimSpace(svcCfg.ConfigPath) == "" {
			if absCfg, aErr := filepath.Abs(s.configPath); aErr == nil {
				svcCfg.ConfigPath = absCfg
			} else {
				svcCfg.ConfigPath = s.configPath
			}
		}

		s.autoStartMu.Lock()
		defer s.autoStartMu.Unlock()

		svcCtx, svcCancel := context.WithTimeout(r.Context(), 15*time.Second)
		_, svcErr := ReconcileAutoStart(svcCtx, svcMgr, svcCfg, wantAutoStart)
		svcCancel()
		if svcErr != nil {
			writeLocalAPIError(w, http.StatusInternalServerError, "auto_start_failed", svcErr.Error())
			return
		}
		rollbackAutoStart := func(target bool) {
			rbCtx, rbCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer rbCancel()
			if _, rbErr := ReconcileAutoStart(rbCtx, svcMgr, svcCfg, target); rbErr != nil {
				slog.Warn("agent: failed to roll back auto_start after config save failure", "target", target, "error", rbErr)
			}
		}

		s.cfgMu.Lock()
		latest, lErr := LoadConfig(s.configPath)
		if lErr != nil {
			s.cfgMu.Unlock()
			rollbackAutoStart(prevAutoStart)
			writeLocalAPIError(w, http.StatusInternalServerError, "config_read_failed", lErr.Error())
			return
		}
		cfg, err = mergeConfigPatch(latest, patch)
		if err != nil {
			s.cfgMu.Unlock()
			rollbackAutoStart(latest.AutoStart)
			if errors.Is(err, errForbiddenConfigField) {
				writeLocalAPIError(w, http.StatusForbidden, "forbidden_field", err.Error())
				return
			}
			writeLocalAPIError(w, http.StatusBadRequest, "invalid_config", err.Error())
			return
		}
		if err := ValidateConfig(cfg); err != nil {
			s.cfgMu.Unlock()
			rollbackAutoStart(latest.AutoStart)
			writeLocalAPIError(w, http.StatusBadRequest, "invalid_config", err.Error())
			return
		}
		if err := saveFn(s.configPath, cfg); err != nil {
			s.cfgMu.Unlock()
			rollbackAutoStart(latest.AutoStart)
			writeLocalAPIError(w, http.StatusInternalServerError, "config_write_failed", err.Error())
			return
		}
	} else {
		if err := saveFn(s.configPath, cfg); err != nil {
			s.cfgMu.Unlock()
			writeLocalAPIError(w, http.StatusInternalServerError, "config_write_failed", err.Error())
			return
		}
	}
	act := s.getActivity()
	if act != nil {
		// Apply logging config while cfgMu is held so concurrent PUTs cannot regress retention settings.
		act.UpdateLoggingConfig(cfg.Logging)
	}
	s.cfgMu.Unlock()
	if act != nil {
		if err := act.RecordOperation(OperationRecord{
			Event:   "config_update",
			AgentID: cfg.AgentID,
			Action:  "ui_api",
			Status:  "ok",
		}); err != nil {
			slog.Warn("agent: failed to record config_update audit event", "error", err)
		}
	}
	httpx.WriteJSON(w, http.StatusOK, cfg)
}

func (s *LocalAPIServer) handleCheckProject(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path string `json:"path"`
	}
	if !decodeLocalJSON(w, r, &body) {
		return
	}
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	if err := ValidatePathWithinAllowedRoots(body.Path, cfg.AllowedRoots); err != nil {
		writeLocalAPIError(w, http.StatusForbidden, "outside_allowed_roots", err.Error())
		return
	}
	clean := filepath.Clean(strings.TrimSpace(body.Path))
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_directory", "path must be an existing directory")
		return
	}
	if err := ValidatePathWithinAllowedRoots(resolved, cfg.AllowedRoots); err != nil {
		writeLocalAPIError(w, http.StatusForbidden, "outside_allowed_roots", err.Error())
		return
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_directory", "path must be an existing directory")
		return
	}
	_, gitErr := os.Stat(filepath.Join(resolved, ".git"))
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"path":   resolved,
		"is_git": gitErr == nil,
		"alias":  filepath.Base(resolved),
	})
}

func (s *LocalAPIServer) handleListGit(w http.ResponseWriter, _ *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"accounts": s.gitStore.List()})
}

func (s *LocalAPIServer) handleAddGit(w http.ResponseWriter, r *http.Request) {
	var in AddGitAccountInput
	if !decodeLocalJSON(w, r, &in) {
		return
	}
	sum, err := s.gitStore.Add(in)
	if err != nil {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_git_account", err.Error())
		return
	}
	if act := s.getActivity(); act != nil {
		if err := act.RecordOperation(OperationRecord{
			Event:  "git_account_add",
			Action: string(sum.Provider),
			Status: "ok",
		}); err != nil {
			slog.Warn("agent: failed to record git_account_add audit event", "error", err)
		}
	}
	httpx.WriteJSON(w, http.StatusCreated, sum)
}

func (s *LocalAPIServer) handleVerifyGit(w http.ResponseWriter, r *http.Request) {
	sum, err := s.gitStore.Verify(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, ErrGitAccountNotFound) {
			writeLocalAPIError(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		writeLocalAPIError(w, http.StatusInternalServerError, "verify_failed", err.Error())
		return
	}
	if act := s.getActivity(); act != nil {
		status := "ok"
		if sum.Status != "verified" {
			status = "error"
		}
		if err := act.RecordOperation(OperationRecord{
			Event:   "git_account_verify",
			Action:  string(sum.Provider),
			Status:  status,
			IsError: status == "error",
		}); err != nil {
			slog.Warn("agent: failed to record git_account_verify audit event", "error", err)
		}
	}
	httpx.WriteJSON(w, http.StatusOK, sum)
}

func (s *LocalAPIServer) handleDeleteGit(w http.ResponseWriter, r *http.Request) {
	if err := s.gitStore.Delete(r.PathValue("id")); err != nil {
		if errors.Is(err, ErrGitAccountNotFound) {
			writeLocalAPIError(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		writeLocalAPIError(w, http.StatusInternalServerError, "delete_failed", err.Error())
		return
	}
	if act := s.getActivity(); act != nil {
		if err := act.RecordOperation(OperationRecord{
			Event:  "git_account_delete",
			Status: "ok",
		}); err != nil {
			slog.Warn("agent: failed to record git_account_delete audit event", "error", err)
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func parseLimitParam(raw string, fallback int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && n > 0 {
		return n
	}
	return fallback
}

func (s *LocalAPIServer) handleListOperations(w http.ResponseWriter, r *http.Request) {
	act := s.getActivity()
	if act == nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"operations": []OperationRecord{}, "total": 0, "path": "", "db_path": ""})
		return
	}
	q := r.URL.Query()
	items, total, err := act.QueryOperations(OperationFilter{
		Limit:             parseLimitParam(q.Get("limit"), defaultOpsQueryLimit),
		Tool:              q.Get("tool"),
		Status:            q.Get("status"),
		SessionID:         q.Get("session_id"),
		ClientSessionID:   q.Get("client_session_id"),
		ParentSessionID:   q.Get("parent_session_id"),
		SubAgentID:        q.Get("sub_agent_id"),
		SubAgentRole:      q.Get("sub_agent_role"),
		AttributionSource: q.Get("attribution_source"),
		Query:             q.Get("q"),
	})
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "operations_read_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"operations": items,
		"total":      total,
		"path":       act.OperationsPath(),
		"db_path":    act.DBPath(),
	})
}

func (s *LocalAPIServer) handleListSessions(w http.ResponseWriter, r *http.Request) {
	act := s.getActivity()
	if act == nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"sessions": []SessionRecord{}, "total": 0, "db_path": ""})
		return
	}
	q := r.URL.Query()
	items, total, err := act.QuerySessions(SessionFilter{
		Limit:             parseLimitParam(q.Get("limit"), defaultOpsQueryLimit),
		WorkspaceID:       q.Get("workspace_id"),
		Repo:              q.Get("repo"),
		Status:            q.Get("status"),
		ClientSessionID:   q.Get("client_session_id"),
		ParentSessionID:   q.Get("parent_session_id"),
		SubAgentID:        q.Get("sub_agent_id"),
		SubAgentRole:      q.Get("sub_agent_role"),
		AttributionSource: q.Get("attribution_source"),
	})
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "sessions_read_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"sessions": items, "total": total, "db_path": act.DBPath()})
}

func (s *LocalAPIServer) handleListCommands(w http.ResponseWriter, r *http.Request) {
	act := s.getActivity()
	if act == nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"commands": []CommandRunRecord{}, "total": 0, "db_path": ""})
		return
	}
	q := r.URL.Query()
	items, total, err := act.QueryCommands(CommandFilter{
		Limit:       parseLimitParam(q.Get("limit"), defaultOpsQueryLimit),
		SessionID:   q.Get("session_id"),
		WorkspaceID: q.Get("workspace_id"),
		Status:      q.Get("status"),
		Query:       q.Get("q"),
	})
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "commands_read_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"commands": items, "total": total, "db_path": act.DBPath()})
}

func (s *LocalAPIServer) handleListFileAccesses(w http.ResponseWriter, r *http.Request) {
	act := s.getActivity()
	if act == nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"files": []FileAccessRecord{}, "total": 0, "db_path": ""})
		return
	}
	q := r.URL.Query()
	items, total, err := act.QueryFileAccesses(FileAccessFilter{
		Limit:       parseLimitParam(q.Get("limit"), defaultOpsQueryLimit),
		SessionID:   q.Get("session_id"),
		WorkspaceID: q.Get("workspace_id"),
		Path:        q.Get("path"),
		AccessKind:  q.Get("kind"),
	})
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "files_read_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"files": items, "total": total, "db_path": act.DBPath()})
}

func (s *LocalAPIServer) handleListPullRequests(w http.ResponseWriter, r *http.Request) {
	act := s.getActivity()
	if act == nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"pull_requests": []PullRequestRecord{}, "total": 0, "db_path": ""})
		return
	}
	q := r.URL.Query()
	items, total, err := act.QueryPullRequests(PRFilter{
		Limit:       parseLimitParam(q.Get("limit"), defaultOpsQueryLimit),
		SessionID:   q.Get("session_id"),
		WorkspaceID: q.Get("workspace_id"),
		Repo:        q.Get("repo"),
		Status:      q.Get("status"),
	})
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "prs_read_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"pull_requests": items, "total": total, "db_path": act.DBPath()})
}

func (s *LocalAPIServer) handleClearOperations(w http.ResponseWriter, _ *http.Request) {
	if act := s.getActivity(); act != nil {
		if err := act.ClearOperations(); err != nil {
			writeLocalAPIError(w, http.StatusInternalServerError, "operations_clear_failed", err.Error())
			return
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *LocalAPIServer) handleListLogs(w http.ResponseWriter, r *http.Request) {
	act := s.getActivity()
	if act == nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"logs": []LogEntry{}, "total": 0, "path": ""})
		return
	}
	q := r.URL.Query()
	items, total, err := act.QueryLogs(LogFilter{
		Limit: parseLimitParam(q.Get("limit"), defaultLogQueryLimit),
		Level: q.Get("level"),
		Query: q.Get("q"),
	})
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "logs_read_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"logs":  items,
		"total": total,
		"path":  act.LogPath(),
	})
}

func (s *LocalAPIServer) handleClearLogs(w http.ResponseWriter, _ *http.Request) {
	if act := s.getActivity(); act != nil {
		if err := act.ClearLogs(); err != nil {
			writeLocalAPIError(w, http.StatusInternalServerError, "logs_clear_failed", err.Error())
			return
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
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
