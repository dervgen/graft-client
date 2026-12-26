package agent

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/dervgen/solum/core/deviceauth"
	"github.com/dervgen/solum/core/httpx"
)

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
