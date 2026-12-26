package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dervgen/graft-common/protocol"
	"github.com/pion/webrtc/v4"
)

type rtcDataRequest struct {
	Type   string          `json:"type"`
	ID     string          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type rtcDataError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type rtcDataResponse struct {
	Data  any           `json:"data,omitempty"`
	Error *rtcDataError `json:"error,omitempty"`
	Type  string        `json:"type"`
	ID    string        `json:"id"`
	OK    bool          `json:"ok"`
}

type rtcDataChunk struct {
	Type  string `json:"type"`
	ID    string `json:"id"`
	Data  string `json:"data"`
	Seq   int    `json:"seq"`
	Total int    `json:"total"`
}

type rtcDataEvent struct {
	Data  any    `json:"data,omitempty"`
	Type  string `json:"type"`
	Event string `json:"event"`
}

func (s *rtcViewerSession) attachDataChannel(dc *webrtc.DataChannel, act *ActivityStore) {
	s.mu.Lock()
	if s.closed || s.dc != nil {
		s.mu.Unlock()
		_ = dc.Close()
		return
	}
	s.dc = dc
	s.mu.Unlock()

	unsub := act.AddEventListener(func(event string, payload any) {
		// Always push records_cleared immediately so open viewers wipe stale memory and inform the user.
		if event == "records_cleared" {
			s.sendEvent(event, payload)
			return
		}
		if s.live.Load() && (event == "operation_recorded" || event == "log_entry") {
			s.sendEvent(event, payload)
		}
	})
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		unsub()
		_ = dc.Close()
		return
	}
	s.unsubActivity = unsub
	s.mu.Unlock()

	dc.OnOpen(func() {
		s.mu.Lock()
		if !s.auditedOpen {
			s.auditedOpen = true
			s.startedAt = time.Now().UTC()
			s.mu.Unlock()
			meta := s.manager.getMeta()
			_ = act.RecordOperation(OperationRecord{
				Event:   "remote_view_start",
				AgentID: meta.AgentID,
				Action:  s.id,
				Status:  "ok",
			})
			return
		}
		s.mu.Unlock()
	})

	dc.OnClose(func() {
		s.close("datachannel_closed", false)
	})

	dc.OnMessage(func(msg webrtc.DataChannelMessage) {
		if !msg.IsString {
			s.sendError("", "invalid_frame", "expected UTF-8 text frame")
			return
		}
		if len(msg.Data) == 0 {
			return
		}
		if len(msg.Data) > maxRTCInboundMsgBytes {
			s.sendError("", "payload_too_large", "request exceeds 32 KiB limit")
			return
		}
		var req rtcDataRequest
		if err := json.Unmarshal(msg.Data, &req); err != nil {
			s.sendError("", "invalid_json", "malformed request frame")
			return
		}
		if len(req.ID) > maxRTCRequestIDBytes || strings.ContainsAny(req.ID, "\x00\r\n") {
			s.sendError("", "invalid_id", "request id exceeds 128 bytes or contains control characters")
			return
		}
		if !s.allowRequest() {
			s.sendError(req.ID, "rate_limited", "request rate limit exceeded")
			return
		}
		if req.Type != "" && req.Type != "req" {
			s.sendError(req.ID, "invalid_type", "expected type=req")
			return
		}
		s.handleRequest(req, act)
	})
}

func (s *rtcViewerSession) allowRequest() bool {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	now := time.Now()
	if s.rateLast.IsZero() {
		s.rateTokens = rtcReqRateBurst - 1
		s.rateLast = now
		return true
	}
	elapsed := now.Sub(s.rateLast).Seconds()
	if elapsed > 0 {
		s.rateTokens += elapsed * rtcReqRatePerSec
		if s.rateTokens > rtcReqRateBurst {
			s.rateTokens = rtcReqRateBurst
		}
		s.rateLast = now
	}
	if s.rateTokens < 1 {
		return false
	}
	s.rateTokens--
	return true
}

func (s *rtcViewerSession) handleRequest(req rtcDataRequest, act *ActivityStore) {
	switch req.Method {
	case "ping":
		s.sendResult(req.ID, map[string]any{
			"pong":        true,
			"server_time": time.Now().UTC(),
		})
	case "summary":
		opsCount, logsCount := act.Stats()
		sessCount, cmdCount, fileCount, prCount := act.AuditCounts()
		modFilesCount := act.ModifiedFilesCount()
		lcfg := act.LoggingConfig()
		meta := s.manager.getMeta()
		s.sendResult(req.ID, map[string]any{
			"agent_id":             meta.AgentID,
			"agent_name":           meta.AgentName,
			"hostname":             meta.Hostname,
			"os":                   meta.OS,
			"arch":                 meta.Arch,
			"version":              meta.Version,
			"retention_days":       lcfg.RetentionDays,
			"max_file_mb":          lcfg.MaxFileMB,
			"payload_mode":         lcfg.PayloadMode,
			"log_level":            lcfg.Level,
			"operations_count":     opsCount,
			"logs_count":           logsCount,
			"sessions_count":       sessCount,
			"commands_count":       cmdCount,
			"files_count":          fileCount,
			"modified_files_count": modFilesCount,
			"prs_count":            prCount,
			"resources":            meta.Resources,
		})
	case "subscribe_live":
		s.live.Store(true)
		s.sendResult(req.ID, map[string]bool{"subscribed": true})
	case "unsubscribe_live":
		s.live.Store(false)
		s.sendResult(req.ID, map[string]bool{"subscribed": false})
	case "list_sessions":
		var p struct {
			WorkspaceID       string `json:"workspace_id"`
			Repo              string `json:"repo"`
			Status            string `json:"status"`
			ClientSessionID   string `json:"client_session_id"`
			ParentSessionID   string `json:"parent_session_id"`
			SubAgentID        string `json:"sub_agent_id"`
			SubAgentRole      string `json:"sub_agent_role"`
			AttributionSource string `json:"attribution_source"`
			Limit             int    `json:"limit"`
		}
		if err := decodeOptionalRTCParams(req.Params, &p); err != nil {
			s.sendError(req.ID, "invalid_params", err.Error())
			return
		}
		lim := clampRTCLimit(p.Limit)
		items, total, err := act.QuerySessions(SessionFilter{
			Limit:             lim,
			WorkspaceID:       p.WorkspaceID,
			Repo:              p.Repo,
			Status:            p.Status,
			ClientSessionID:   p.ClientSessionID,
			ParentSessionID:   p.ParentSessionID,
			SubAgentID:        p.SubAgentID,
			SubAgentRole:      p.SubAgentRole,
			AttributionSource: p.AttributionSource,
		})
		if err != nil {
			s.sendError(req.ID, "query_failed", err.Error())
			return
		}
		s.sendResult(req.ID, map[string]any{"sessions": items, "total": total, "has_more": total > len(items)})
	case "list_operations":
		var p struct {
			Tool              string `json:"tool"`
			Status            string `json:"status"`
			SessionID         string `json:"session_id"`
			ClientSessionID   string `json:"client_session_id"`
			ParentSessionID   string `json:"parent_session_id"`
			SubAgentID        string `json:"sub_agent_id"`
			SubAgentRole      string `json:"sub_agent_role"`
			AttributionSource string `json:"attribution_source"`
			Query             string `json:"q"`
			Limit             int    `json:"limit"`
		}
		if err := decodeOptionalRTCParams(req.Params, &p); err != nil {
			s.sendError(req.ID, "invalid_params", err.Error())
			return
		}
		lim := clampRTCLimit(p.Limit)
		items, total, err := act.QueryOperations(OperationFilter{
			Limit:             lim,
			Tool:              p.Tool,
			Status:            p.Status,
			SessionID:         p.SessionID,
			ClientSessionID:   p.ClientSessionID,
			ParentSessionID:   p.ParentSessionID,
			SubAgentID:        p.SubAgentID,
			SubAgentRole:      p.SubAgentRole,
			AttributionSource: p.AttributionSource,
			Query:             p.Query,
		})
		if err != nil {
			s.sendError(req.ID, "query_failed", err.Error())
			return
		}
		s.sendResult(req.ID, map[string]any{"operations": items, "total": total, "has_more": total > len(items)})
	case "list_commands":
		var p struct {
			SessionID   string `json:"session_id"`
			WorkspaceID string `json:"workspace_id"`
			Status      string `json:"status"`
			Query       string `json:"q"`
			Limit       int    `json:"limit"`
		}
		if err := decodeOptionalRTCParams(req.Params, &p); err != nil {
			s.sendError(req.ID, "invalid_params", err.Error())
			return
		}
		lim := clampRTCLimit(p.Limit)
		items, total, err := act.QueryCommands(CommandFilter{
			Limit: lim, SessionID: p.SessionID, WorkspaceID: p.WorkspaceID, Status: p.Status, Query: p.Query,
		})
		if err != nil {
			s.sendError(req.ID, "query_failed", err.Error())
			return
		}
		s.sendResult(req.ID, map[string]any{"commands": items, "total": total, "has_more": total > len(items)})
	case "list_files":
		var p struct {
			SessionID   string `json:"session_id"`
			WorkspaceID string `json:"workspace_id"`
			Path        string `json:"path"`
			Kind        string `json:"kind"`
			Limit       int    `json:"limit"`
		}
		if err := decodeOptionalRTCParams(req.Params, &p); err != nil {
			s.sendError(req.ID, "invalid_params", err.Error())
			return
		}
		lim := clampRTCLimit(p.Limit)
		items, total, err := act.QueryFileAccesses(FileAccessFilter{
			Limit: lim, SessionID: p.SessionID, WorkspaceID: p.WorkspaceID, Path: p.Path, AccessKind: p.Kind,
		})
		if err != nil {
			s.sendError(req.ID, "query_failed", err.Error())
			return
		}
		s.sendResult(req.ID, map[string]any{"files": items, "total": total, "has_more": total > len(items)})
	case "list_prs":
		var p struct {
			SessionID   string `json:"session_id"`
			WorkspaceID string `json:"workspace_id"`
			Repo        string `json:"repo"`
			Status      string `json:"status"`
			Limit       int    `json:"limit"`
		}
		if err := decodeOptionalRTCParams(req.Params, &p); err != nil {
			s.sendError(req.ID, "invalid_params", err.Error())
			return
		}
		lim := clampRTCLimit(p.Limit)
		items, total, err := act.QueryPullRequests(PRFilter{
			Limit: lim, SessionID: p.SessionID, WorkspaceID: p.WorkspaceID, Repo: p.Repo, Status: p.Status,
		})
		if err != nil {
			s.sendError(req.ID, "query_failed", err.Error())
			return
		}
		s.sendResult(req.ID, map[string]any{"pull_requests": items, "total": total, "has_more": total > len(items)})
	case "list_logs":
		var p struct {
			Level string `json:"level"`
			Query string `json:"q"`
			Limit int    `json:"limit"`
		}
		if err := decodeOptionalRTCParams(req.Params, &p); err != nil {
			s.sendError(req.ID, "invalid_params", err.Error())
			return
		}
		lim := clampRTCLimit(p.Limit)
		items, total, err := act.QueryLogs(LogFilter{
			Limit: lim, Level: p.Level, Query: p.Query,
		})
		if err != nil {
			s.sendError(req.ID, "query_failed", err.Error())
			return
		}
		s.sendResult(req.ID, map[string]any{"logs": items, "total": total, "has_more": total > len(items)})
	case "clear_operations":
		var p struct{}
		if err := decodeOptionalRTCParams(req.Params, &p); err != nil {
			s.sendError(req.ID, "invalid_params", err.Error())
			return
		}
		if err := act.ClearOperations(); err != nil {
			s.sendError(req.ID, "clear_failed", err.Error())
			return
		}
		s.sendResult(req.ID, map[string]any{"ok": true, "cleared": true, "scope": "operations"})
	case "clear_logs":
		var p struct{}
		if err := decodeOptionalRTCParams(req.Params, &p); err != nil {
			s.sendError(req.ID, "invalid_params", err.Error())
			return
		}
		if err := act.ClearLogs(); err != nil {
			s.sendError(req.ID, "clear_failed", err.Error())
			return
		}
		s.sendResult(req.ID, map[string]any{"ok": true, "cleared": true, "scope": "logs"})
	default:
		s.sendError(req.ID, "method_not_allowed", fmt.Sprintf("unsupported method %q", req.Method))
	}
}

func decodeOptionalRTCParams(raw json.RawMessage, dst any) error {
	if len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

func clampRTCLimit(limit int) int {
	if limit <= 0 {
		return defaultRTCRPCQueryLim
	}
	if limit > maxRTCRPCQueryLimit {
		return maxRTCRPCQueryLimit
	}
	return limit
}

func splitUTF8Chunks(s string, maxBytes int) []string {
	if len(s) <= maxBytes {
		return []string{s}
	}
	var out []string
	start := 0
	for start < len(s) {
		end := min(start+maxBytes, len(s))
		for end < len(s) && end > start && !utf8.RuneStart(s[end]) {
			end--
		}
		if end == start {
			end = min(start+maxBytes, len(s))
		}
		out = append(out, s[start:end])
		start = end
	}
	return out
}

func (s *rtcViewerSession) sendResult(id string, data any) {
	raw, err := json.Marshal(rtcDataResponse{Type: "res", ID: id, OK: true, Data: data})
	if err != nil {
		s.sendError(id, "encode_failed", err.Error())
		return
	}
	if len(raw) > maxRTCTotalRespBytes {
		s.sendError(id, "response_too_large", "response exceeds 2 MiB; apply a filter or smaller limit")
		return
	}
	s.sendFramed(id, raw)
}

func (s *rtcViewerSession) sendError(id, code, message string) {
	raw, err := json.Marshal(rtcDataResponse{
		Type:  "res",
		ID:    id,
		OK:    false,
		Error: &rtcDataError{Code: code, Message: message},
	})
	if err != nil {
		return
	}
	s.sendFramed(id, raw)
}

func marshalChunkedFrames(id string, raw []byte, initialSliceBytes, maxWireBytes int) ([][]byte, error) {
	if initialSliceBytes <= 0 {
		initialSliceBytes = maxRTCChunkSliceBytes
	}
	sliceBytes := initialSliceBytes
	for sliceBytes >= 512 {
		parts := splitUTF8Chunks(string(raw), sliceBytes)
		total := len(parts)
		frames := make([][]byte, 0, total)
		oversized := false
		for i, part := range parts {
			frame, err := json.Marshal(rtcDataChunk{
				Type:  "chunk",
				ID:    id,
				Seq:   i,
				Total: total,
				Data:  part,
			})
			if err != nil {
				return nil, err
			}
			if len(frame) > maxWireBytes {
				oversized = true
				break
			}
			frames = append(frames, frame)
		}
		if !oversized {
			return frames, nil
		}
		sliceBytes /= 2
	}
	return nil, errors.New("chunk frame exceeds maximum DataChannel message size")
}

func (s *rtcViewerSession) sendEvent(event string, data any) {
	raw, err := json.Marshal(rtcDataEvent{Type: "event", Event: event, Data: data})
	if err != nil {
		return
	}
	if len(raw) > maxRTCTotalRespBytes {
		if s.manager.opts.Logger != nil {
			s.manager.opts.Logger.Debug("rtc viewer dropping oversized live event", "session_id", s.id, "event", event, "bytes", len(raw))
		}
		return
	}
	if len(raw) > protocol.MaxRTCDataMessageBytes {
		evID := fmt.Sprintf("ev_%d", s.eventSeq.Add(1))
		s.sendFramed(evID, raw)
		return
	}
	s.mu.Lock()
	dc := s.dc
	closed := s.closed
	s.mu.Unlock()
	if closed || dc == nil || dc.ReadyState() != webrtc.DataChannelStateOpen {
		return
	}
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if err := dc.SendText(string(raw)); err != nil && !errors.Is(err, webrtc.ErrConnectionClosed) && s.manager.opts.Logger != nil {
		s.manager.opts.Logger.Debug("rtc viewer send event failed", "session_id", s.id, "event", event, "error", err)
	}
}

func (s *rtcViewerSession) sendFramed(id string, raw []byte) {
	s.mu.Lock()
	dc := s.dc
	closed := s.closed
	s.mu.Unlock()
	if closed || dc == nil || dc.ReadyState() != webrtc.DataChannelStateOpen {
		return
	}
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if len(raw) <= protocol.MaxRTCDataMessageBytes {
		if err := dc.SendText(string(raw)); err != nil && !errors.Is(err, webrtc.ErrConnectionClosed) && s.manager.opts.Logger != nil {
			s.manager.opts.Logger.Debug("rtc viewer send failed", "session_id", s.id, "error", err)
		}
		return
	}
	frames, err := marshalChunkedFrames(id, raw, maxRTCChunkSliceBytes, protocol.MaxRTCDataMessageBytes)
	if err != nil {
		if s.manager.opts.Logger != nil {
			s.manager.opts.Logger.Debug("rtc viewer chunk framing failed", "session_id", s.id, "error", err)
		}
		return
	}
	for _, frame := range frames {
		if err := dc.SendText(string(frame)); err != nil {
			return
		}
	}
}
