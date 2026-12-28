package agent

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/solum/core/httpx"
)

func (s *LocalAPIServer) activeRunner() *Runner {
	if dc := s.getDaemon(); dc != nil {
		if r := dc.Runner(); r != nil {
			return r
		}
	}
	if tm := s.getTunnel(); tm != nil {
		tm.mu.Lock()
		tr := tm.runner
		tm.mu.Unlock()
		return tr
	}
	return nil
}

func (s *LocalAPIServer) handleRTCStatus(w http.ResponseWriter, _ *http.Request) {
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	allowRemoteView := cfg.RemoteViewEnabled()
	sessions := make([]RTCViewerSessionInfo, 0)
	r := s.activeRunner()
	if r != nil {
		allowRemoteView = r.RemoteViewEnabled()
		if list := r.ListRTCViewers(); len(list) > 0 {
			sessions = list
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"allow_remote_view":  allowRemoteView,
		"active_rtc_viewers": len(sessions),
		"sessions":           sessions,
		"runtime_attached":   r != nil,
	})
}

func (s *LocalAPIServer) handleRTCReject(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SessionID         string `json:"session_id"`
		Reason            string `json:"reason"`
		DisableRemoteView bool   `json:"disable_remote_view"`
	}
	if r.ContentLength != 0 && !decodeLocalJSON(w, r, &body) {
		return
	}
	sessionID := strings.TrimSpace(body.SessionID)
	if sessionID != "" {
		if err := protocol.ValidateRTCSessionID(sessionID); err != nil {
			writeLocalAPIError(w, http.StatusBadRequest, "invalid_session_id", err.Error())
			return
		}
	}
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		reason = protocol.RTCCloseRejectedByUser
	}
	if len(reason) > 128 || strings.ContainsAny(reason, "\x00\r\n") {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_reason", "reason exceeds 128 bytes or contains control characters")
		return
	}

	runner := s.activeRunner()
	closedIDs := make([]string, 0)
	if runner != nil {
		if closed := runner.RejectRTCViewers(sessionID, reason); len(closed) > 0 {
			closedIDs = closed
		}
	}

	allowRemoteView := true
	if body.DisableRemoteView {
		saveFn := s.saveConfig
		if saveFn == nil {
			saveFn = SaveConfig
		}
		s.cfgMu.Lock()
		cfg, err := LoadConfig(s.configPath)
		if err != nil {
			s.cfgMu.Unlock()
			writeLocalAPIError(w, http.StatusInternalServerError, "config_read_failed", err.Error())
			return
		}
		v := false
		cfg.AllowRemoteView = &v
		if err := ValidateConfig(cfg); err != nil {
			s.cfgMu.Unlock()
			writeLocalAPIError(w, http.StatusBadRequest, "invalid_config", err.Error())
			return
		}
		if err := saveFn(s.configPath, cfg); err != nil {
			s.cfgMu.Unlock()
			writeLocalAPIError(w, http.StatusInternalServerError, "config_write_failed", err.Error())
			return
		}
		s.cfgMu.Unlock()

		allowRemoteView = false
		if runner != nil {
			runner.SetRemoteViewEnabled(false)
		}
		if dc := s.getDaemon(); dc != nil {
			dc.UpdateConfig(cfg)
		}
		if act := s.getActivity(); act != nil {
			if recErr := act.RecordOperation(OperationRecord{
				Event:   "config_update",
				AgentID: cfg.AgentID,
				Action:  "rtc_reject_disable",
				Status:  "ok",
			}); recErr != nil {
				slog.Warn("agent: failed to record rtc_reject_disable audit event", "error", recErr)
			}
		}
	} else {
		if runner != nil {
			allowRemoteView = runner.RemoteViewEnabled()
		} else if cfg, err := LoadConfig(s.configPath); err == nil {
			allowRemoteView = cfg.RemoteViewEnabled()
		}
	}

	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"disconnected":       len(closedIDs),
		"closed_session_ids": closedIDs,
		"allow_remote_view":  allowRemoteView,
	})
}
