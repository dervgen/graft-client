package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/dervgen/graft-client/protocol"
	"github.com/pion/webrtc/v4"
)

const (
	maxRTCInboundMsgBytes  = 32 * 1024
	maxRTCChunkSliceBytes  = 16 * 1024
	maxRTCTotalRespBytes   = 2 * 1024 * 1024
	maxRTCRPCQueryLimit    = 200
	defaultRTCRPCQueryLim  = 50
	rtcSignalQueueCapacity = 64
	maxRTCPendingSignals   = 64
	rtcCloseSignalTimeout  = 2 * time.Second
	maxRTCICEServers       = 8
	maxRTCICEURLsPerServer = 8
	maxRTCICEURLBytes      = 512
	maxRTCICECredBytes     = 256
	maxRTCRequestIDBytes   = 128
	rtcReqRatePerSec       = 20.0
	rtcReqRateBurst        = 40.0
)

// RTCAgentResources captures zero-CGO process/sandbox resource metrics sent only over WebRTC.
type RTCAgentResources struct {
	CPUCount       int    `json:"cpu_count"`
	Goroutines     int    `json:"goroutines"`
	HeapAllocBytes uint64 `json:"heap_alloc_bytes"`
	HeapSysBytes   uint64 `json:"heap_sys_bytes"`
	FreeDiskBytes  uint64 `json:"free_disk_bytes,omitempty"`
	UptimeSeconds  int64  `json:"uptime_seconds"`
	ActiveCalls    int    `json:"active_calls"`
	RunningTasks   int    `json:"running_tasks"`
	MaxMemoryMB    int    `json:"max_memory_mb,omitempty"`
	MaxDiskGB      int    `json:"max_disk_gb,omitempty"`
	MaxConcurrency int    `json:"max_concurrency,omitempty"`
	SandboxTier    string `json:"sandbox_tier,omitempty"`
	MaxMode        string `json:"max_mode,omitempty"`
}

// RTCAgentMeta carries non-sensitive device identity and runtime resources displayed in the WebRTC task viewer summary.
type RTCAgentMeta struct {
	AgentID   string            `json:"agent_id"`
	AgentName string            `json:"agent_name"`
	Hostname  string            `json:"hostname,omitempty"`
	OS        string            `json:"os"`
	Arch      string            `json:"arch"`
	Version   string            `json:"version"`
	Resources RTCAgentResources `json:"resources"`
}

// RTCViewerOptions configures the agent-side read-only WebRTC DataChannel viewer.
type RTCViewerOptions struct {
	Enabled         func() bool
	Activity        func() *ActivityStore
	Meta            func() RTCAgentMeta
	Signal          func(ctx context.Context, sessionID string, msg protocol.RTCSignalMessage) error
	Logger          *slog.Logger
	IncludeLoopback bool
	MaxSessions     int
	SessionTTL      time.Duration
}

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
	Type  string        `json:"type"`
	ID    string        `json:"id"`
	OK    bool          `json:"ok"`
	Data  any           `json:"data,omitempty"`
	Error *rtcDataError `json:"error,omitempty"`
}

type rtcDataChunk struct {
	Type  string `json:"type"`
	ID    string `json:"id"`
	Seq   int    `json:"seq"`
	Total int    `json:"total"`
	Data  string `json:"data"`
}

type rtcDataEvent struct {
	Type  string `json:"type"`
	Event string `json:"event"`
	Data  any    `json:"data,omitempty"`
}

type rtcViewerSession struct {
	id        string
	manager   *RTCViewerManager
	pc        *webrtc.PeerConnection
	startedAt time.Time
	live      atomic.Bool
	eventSeq  atomic.Uint64

	mu            sync.Mutex
	dc            *webrtc.DataChannel
	remoteDescSet bool
	pendingICE    []webrtc.ICECandidateInit
	closed        bool
	auditedOpen   bool
	unsubActivity func()
	ttlTimer      *time.Timer
	sendMu        sync.Mutex
	rateMu        sync.Mutex
	rateTokens    float64
	rateLast      time.Time
}

// RTCViewerManager accepts blind WebRTC signaling from graft-console and serves
// local redacted ActivityStore views (plus owner-initiated clear_operations / clear_logs)
// directly over DTLS/SCTP DataChannels.
// Zero task content ever leaves over the control-plane SSE/HTTP tunnel.
type RTCViewerManager struct {
	opts RTCViewerOptions
	api  *webrtc.API

	mu       sync.Mutex
	closed   bool
	sessions map[string]*rtcViewerSession
	inCh     chan protocol.RTCSignalMessage
	wg       sync.WaitGroup
	ctx      context.Context
	cancel   context.CancelFunc
}

// NewRTCViewerManager creates a read-only WebRTC DataChannel viewer manager.
func NewRTCViewerManager(opts RTCViewerOptions) *RTCViewerManager {
	if opts.MaxSessions <= 0 {
		opts.MaxSessions = protocol.MaxRTCSessionsPerAgent
	}
	if opts.SessionTTL <= 0 {
		opts.SessionTTL = protocol.RTCSessionMaxTTL
	}
	se := webrtc.SettingEngine{}
	if opts.IncludeLoopback {
		se.SetIncludeLoopbackCandidate(true)
	}
	api := webrtc.NewAPI(webrtc.WithSettingEngine(se))
	ctx, cancel := context.WithCancel(context.Background())
	m := &RTCViewerManager{
		opts:     opts,
		api:      api,
		sessions: make(map[string]*rtcViewerSession),
		inCh:     make(chan protocol.RTCSignalMessage, rtcSignalQueueCapacity),
		ctx:      ctx,
		cancel:   cancel,
	}
	m.wg.Add(1)
	go m.signalWorker()
	return m
}

func (m *RTCViewerManager) signalWorker() {
	defer m.wg.Done()
	for {
		select {
		case <-m.ctx.Done():
			return
		case msg := <-m.inCh:
			m.HandleSignal(m.ctx, msg)
		}
	}
}

// EnqueueSignal queues an inbound signaling message for strict FIFO processing without blocking SSE reads.
func (m *RTCViewerManager) EnqueueSignal(msg protocol.RTCSignalMessage) bool {
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return false
	}
	select {
	case m.inCh <- msg:
		return true
	default:
		if m.opts.Logger != nil {
			m.opts.Logger.Warn("rtc viewer signal queue full; dropping frame", "session_id", msg.SessionID, "kind", msg.Kind)
		}
		return false
	}
}

// Close tears down all active WebRTC viewer sessions and waits for the signaling worker to exit.
func (m *RTCViewerManager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	m.cancel()
	targets := make([]*rtcViewerSession, 0, len(m.sessions))
	for id, s := range m.sessions {
		targets = append(targets, s)
		delete(m.sessions, id)
	}
	m.mu.Unlock()

	for _, s := range targets {
		s.close("agent_shutdown", true)
	}
	m.wg.Wait()
}

// CloseActiveSessions closes all currently open viewer sessions without shutting down the manager.
func (m *RTCViewerManager) CloseActiveSessions(reason string) {
	m.mu.Lock()
	targets := make([]*rtcViewerSession, 0, len(m.sessions))
	for id, s := range m.sessions {
		targets = append(targets, s)
		delete(m.sessions, id)
	}
	m.mu.Unlock()
	for _, s := range targets {
		s.close(reason, true)
	}
}

// ActiveSessions returns the number of currently tracked WebRTC viewer sessions.
func (m *RTCViewerManager) ActiveSessions() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

func (m *RTCViewerManager) emitSignal(ctx context.Context, sessionID string, msg protocol.RTCSignalMessage) {
	if m.opts.Signal == nil {
		return
	}
	msg.SessionID = sessionID
	sendCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := m.opts.Signal(sendCtx, sessionID, msg); err != nil && m.opts.Logger != nil && ctx.Err() == nil {
		m.opts.Logger.Debug("rtc viewer failed to send signaling frame", "session_id", sessionID, "kind", msg.Kind, "error", err)
	}
}

func (m *RTCViewerManager) isEnabled() bool {
	if m.opts.Enabled == nil {
		return true
	}
	return m.opts.Enabled()
}

func (m *RTCViewerManager) getActivity() *ActivityStore {
	if m.opts.Activity == nil {
		return nil
	}
	return m.opts.Activity()
}

func (m *RTCViewerManager) getMeta() RTCAgentMeta {
	if m.opts.Meta != nil {
		return m.opts.Meta()
	}
	return RTCAgentMeta{OS: runtime.GOOS, Arch: runtime.GOARCH}
}

// HandleSignal processes one validated RTCSignalMessage ("offer", "candidate", or "close").
func (m *RTCViewerManager) HandleSignal(ctx context.Context, msg protocol.RTCSignalMessage) {
	if err := protocol.ValidateRTCSignal(msg); err != nil {
		if m.opts.Logger != nil {
			m.opts.Logger.Warn("ignoring invalid rtc signal", "error", err)
		}
		return
	}
	switch msg.Kind {
	case "close":
		m.mu.Lock()
		sess := m.sessions[msg.SessionID]
		delete(m.sessions, msg.SessionID)
		m.mu.Unlock()
		if sess != nil {
			reason := msg.Reason
			if reason == "" {
				reason = "remote_closed"
			}
			sess.close(reason, false)
		}
	case "candidate":
		m.handleCandidate(msg)
	case "offer":
		m.handleOffer(ctx, msg)
	}
}

func (m *RTCViewerManager) handleCandidate(msg protocol.RTCSignalMessage) {
	if strings.TrimSpace(msg.Candidate) == "" {
		return // end-of-candidates signal
	}
	cand := webrtc.ICECandidateInit{Candidate: msg.Candidate}
	if msg.SDPMid != "" {
		mid := msg.SDPMid
		cand.SDPMid = &mid
	}
	if msg.SDPMLineIndex != nil {
		idx := *msg.SDPMLineIndex
		cand.SDPMLineIndex = &idx
	}
	m.mu.Lock()
	sess := m.sessions[msg.SessionID]
	m.mu.Unlock()
	if sess == nil {
		return
	}
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	if !sess.remoteDescSet {
		if len(sess.pendingICE) < maxRTCPendingSignals {
			sess.pendingICE = append(sess.pendingICE, cand)
		}
		sess.mu.Unlock()
		return
	}
	pc := sess.pc
	sess.mu.Unlock()
	if err := pc.AddICECandidate(cand); err != nil && m.opts.Logger != nil {
		m.opts.Logger.Debug("rtc viewer failed to add ICE candidate", "session_id", msg.SessionID, "error", err)
	}
}

func isAllowedICEURL(raw string, allowLoopback bool) bool {
	u := strings.TrimSpace(raw)
	if u == "" || len(u) > maxRTCICEURLBytes || strings.ContainsAny(u, "\x00\r\n\t ") {
		return false
	}
	lower := strings.ToLower(u)
	var rest string
	switch {
	case strings.HasPrefix(lower, "stun:"):
		rest = u[len("stun:"):]
	case strings.HasPrefix(lower, "stuns:"):
		rest = u[len("stuns:"):]
	case strings.HasPrefix(lower, "turn:"):
		rest = u[len("turn:"):]
	case strings.HasPrefix(lower, "turns:"):
		rest = u[len("turns:"):]
	default:
		return false
	}
	rest = strings.TrimPrefix(rest, "//")
	if idx := strings.IndexAny(rest, "?#/"); idx >= 0 {
		rest = rest[:idx]
	}
	if rest == "" {
		return false
	}
	host := rest
	if h, _, err := net.SplitHostPort(rest); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return false
	}
	if !allowLoopback && strings.EqualFold(host, "localhost") {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
			return false
		}
		if addr.IsLoopback() {
			return allowLoopback
		}
		if addr.IsPrivate() {
			return allowLoopback
		}
	}
	return true
}

func convertICEServers(in []protocol.RTCICEServer, allowLoopback bool) []webrtc.ICEServer {
	if len(in) == 0 {
		return nil
	}
	limit := len(in)
	if limit > maxRTCICEServers {
		limit = maxRTCICEServers
	}
	out := make([]webrtc.ICEServer, 0, limit)
	for _, srv := range in[:limit] {
		if len(srv.URLs) == 0 || len(srv.Username) > maxRTCICECredBytes || len(srv.Credential) > maxRTCICECredBytes {
			continue
		}
		urlLimit := len(srv.URLs)
		if urlLimit > maxRTCICEURLsPerServer {
			urlLimit = maxRTCICEURLsPerServer
		}
		urls := make([]string, 0, urlLimit)
		for _, rawURL := range srv.URLs[:urlLimit] {
			if isAllowedICEURL(rawURL, allowLoopback) {
				urls = append(urls, strings.TrimSpace(rawURL))
			}
		}
		if len(urls) == 0 {
			continue
		}
		ws := webrtc.ICEServer{URLs: urls}
		if srv.Username != "" {
			ws.Username = srv.Username
		}
		if srv.Credential != "" {
			ws.Credential = srv.Credential
			ws.CredentialType = webrtc.ICECredentialTypePassword
		}
		out = append(out, ws)
	}
	return out
}

func (m *RTCViewerManager) handleOffer(ctx context.Context, msg protocol.RTCSignalMessage) {
	if !m.isEnabled() {
		m.emitSignal(ctx, msg.SessionID, protocol.RTCSignalMessage{
			Kind:   "error",
			Code:   "remote_view_disabled",
			Reason: "remote task viewing is disabled locally in agent.json (allow_remote_view: false)",
		})
		return
	}
	act := m.getActivity()
	if act == nil {
		m.emitSignal(ctx, msg.SessionID, protocol.RTCSignalMessage{
			Kind:   "error",
			Code:   "activity_store_unavailable",
			Reason: "local audit store is unavailable on this agent",
		})
		return
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	if _, exists := m.sessions[msg.SessionID]; exists {
		m.mu.Unlock()
		return
	}
	if len(m.sessions) >= m.opts.MaxSessions {
		m.mu.Unlock()
		m.emitSignal(ctx, msg.SessionID, protocol.RTCSignalMessage{
			Kind:   "error",
			Code:   "too_many_sessions",
			Reason: "agent reached maximum concurrent WebRTC viewer sessions",
		})
		return
	}
	m.mu.Unlock()

	pc, err := m.api.NewPeerConnection(webrtc.Configuration{
		ICEServers: convertICEServers(msg.ICEServers, m.opts.IncludeLoopback),
	})
	if err != nil {
		m.emitSignal(ctx, msg.SessionID, protocol.RTCSignalMessage{
			Kind:   "error",
			Code:   "webrtc_init_failed",
			Reason: err.Error(),
		})
		return
	}

	sess := &rtcViewerSession{
		id:        msg.SessionID,
		manager:   m,
		pc:        pc,
		startedAt: time.Now().UTC(),
	}

	m.mu.Lock()
	if m.closed || len(m.sessions) >= m.opts.MaxSessions {
		m.mu.Unlock()
		_ = pc.Close()
		return
	}
	m.sessions[msg.SessionID] = sess
	m.mu.Unlock()

	ttlTimer := time.AfterFunc(m.opts.SessionTTL, func() {
		sess.close("session_ttl_expired", true)
	})
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		ttlTimer.Stop()
		return
	}
	sess.ttlTimer = ttlTimer
	sess.mu.Unlock()

	pc.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c == nil {
			m.emitSignal(m.ctx, sess.id, protocol.RTCSignalMessage{Kind: "candidate", Candidate: ""})
			return
		}
		init := c.ToJSON()
		var mid string
		if init.SDPMid != nil {
			mid = *init.SDPMid
		}
		m.emitSignal(m.ctx, sess.id, protocol.RTCSignalMessage{
			Kind:          "candidate",
			Candidate:     init.Candidate,
			SDPMid:        mid,
			SDPMLineIndex: init.SDPMLineIndex,
		})
	})

	pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		switch state {
		case webrtc.PeerConnectionStateFailed, webrtc.PeerConnectionStateClosed:
			sess.close("peer_"+strings.ToLower(state.String()), false)
		}
	})

	pc.OnDataChannel(func(dc *webrtc.DataChannel) {
		if dc.Label() != protocol.RTCDataChannelLabel {
			_ = dc.Close()
			return
		}
		sess.attachDataChannel(dc, act)
	})

	if err := pc.SetRemoteDescription(webrtc.SessionDescription{
		Type: webrtc.SDPTypeOffer,
		SDP:  msg.SDP,
	}); err != nil {
		sess.close("invalid_offer", false)
		m.emitSignal(ctx, msg.SessionID, protocol.RTCSignalMessage{
			Kind:   "error",
			Code:   "invalid_offer",
			Reason: err.Error(),
		})
		return
	}

	sess.mu.Lock()
	sess.remoteDescSet = true
	queued := sess.pendingICE
	sess.pendingICE = nil
	sess.mu.Unlock()
	for _, cand := range queued {
		_ = pc.AddICECandidate(cand)
	}

	answer, err := pc.CreateAnswer(nil)
	if err != nil {
		sess.close("create_answer_failed", false)
		m.emitSignal(ctx, msg.SessionID, protocol.RTCSignalMessage{
			Kind:   "error",
			Code:   "create_answer_failed",
			Reason: err.Error(),
		})
		return
	}
	if err := pc.SetLocalDescription(answer); err != nil {
		sess.close("set_local_desc_failed", false)
		m.emitSignal(ctx, msg.SessionID, protocol.RTCSignalMessage{
			Kind:   "error",
			Code:   "set_local_desc_failed",
			Reason: err.Error(),
		})
		return
	}

	localSDP := answer.SDP
	if ld := pc.LocalDescription(); ld != nil && ld.SDP != "" {
		localSDP = ld.SDP
	}
	m.emitSignal(ctx, msg.SessionID, protocol.RTCSignalMessage{
		Kind: "answer",
		SDP:  localSDP,
	})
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
			Limit             int    `json:"limit"`
			WorkspaceID       string `json:"workspace_id"`
			Repo              string `json:"repo"`
			Status            string `json:"status"`
			ClientSessionID   string `json:"client_session_id"`
			ParentSessionID   string `json:"parent_session_id"`
			SubAgentID        string `json:"sub_agent_id"`
			SubAgentRole      string `json:"sub_agent_role"`
			AttributionSource string `json:"attribution_source"`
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
			Limit             int    `json:"limit"`
			Tool              string `json:"tool"`
			Status            string `json:"status"`
			SessionID         string `json:"session_id"`
			ClientSessionID   string `json:"client_session_id"`
			ParentSessionID   string `json:"parent_session_id"`
			SubAgentID        string `json:"sub_agent_id"`
			SubAgentRole      string `json:"sub_agent_role"`
			AttributionSource string `json:"attribution_source"`
			Query             string `json:"q"`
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
			Limit       int    `json:"limit"`
			SessionID   string `json:"session_id"`
			WorkspaceID string `json:"workspace_id"`
			Status      string `json:"status"`
			Query       string `json:"q"`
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
			Limit       int    `json:"limit"`
			SessionID   string `json:"session_id"`
			WorkspaceID string `json:"workspace_id"`
			Path        string `json:"path"`
			Kind        string `json:"kind"`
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
			Limit       int    `json:"limit"`
			SessionID   string `json:"session_id"`
			WorkspaceID string `json:"workspace_id"`
			Repo        string `json:"repo"`
			Status      string `json:"status"`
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
			Limit int    `json:"limit"`
			Level string `json:"level"`
			Query string `json:"q"`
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

func (s *rtcViewerSession) close(reason string, notifyPeer bool) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	timer := s.ttlTimer
	s.ttlTimer = nil
	unsub := s.unsubActivity
	s.unsubActivity = nil
	dc := s.dc
	pc := s.pc
	auditedOpen := s.auditedOpen
	s.mu.Unlock()

	if timer != nil {
		timer.Stop()
	}
	if unsub != nil {
		unsub()
	}
	s.manager.mu.Lock()
	if cur := s.manager.sessions[s.id]; cur == s {
		delete(s.manager.sessions, s.id)
	}
	s.manager.mu.Unlock()

	if notifyPeer && dc != nil && dc.ReadyState() == webrtc.DataChannelStateOpen {
		if raw, err := json.Marshal(rtcDataEvent{Type: "event", Event: "agent_closing", Data: map[string]string{"reason": reason}}); err == nil {
			s.sendMu.Lock()
			_ = dc.SendText(string(raw))
			s.sendMu.Unlock()
		}
	}
	if notifyPeer && reason != "agent_shutdown" {
		sigCtx, sigCancel := context.WithTimeout(context.Background(), rtcCloseSignalTimeout)
		s.manager.emitSignal(sigCtx, s.id, protocol.RTCSignalMessage{
			Kind:   "close",
			Reason: reason,
		})
		sigCancel()
	}
	if dc != nil {
		_ = dc.Close()
	}
	if pc != nil {
		_ = pc.Close()
	}
	if auditedOpen {
		if act := s.manager.getActivity(); act != nil {
			meta := s.manager.getMeta()
			_ = act.RecordOperation(OperationRecord{
				Event:      "remote_view_end",
				AgentID:    meta.AgentID,
				Action:     s.id,
				Status:     "ok",
				DurationMS: time.Since(s.startedAt).Milliseconds(),
			})
		}
	}
}
