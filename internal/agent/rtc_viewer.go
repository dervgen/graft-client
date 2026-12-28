package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dervgen/graft-common/protocol"
	solumrtc "github.com/dervgen/solum/rtc"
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
	SandboxTier    string `json:"sandbox_tier,omitempty"`
	MaxMode        string `json:"max_mode,omitempty"`
	ActiveCalls    int    `json:"active_calls"`
	HeapSysBytes   uint64 `json:"heap_sys_bytes"`
	FreeDiskBytes  uint64 `json:"free_disk_bytes,omitempty"`
	UptimeSeconds  int64  `json:"uptime_seconds"`
	CPUCount       int    `json:"cpu_count"`
	RunningTasks   int    `json:"running_tasks"`
	MaxMemoryMB    int    `json:"max_memory_mb,omitempty"`
	MaxDiskGB      int    `json:"max_disk_gb,omitempty"`
	MaxConcurrency int    `json:"max_concurrency,omitempty"`
	HeapAllocBytes uint64 `json:"heap_alloc_bytes"`
	Goroutines     int    `json:"goroutines"`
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

type rtcViewerSession struct {
	rateLast      time.Time
	startedAt     time.Time
	manager       *RTCViewerManager
	pc            *webrtc.PeerConnection
	ttlTimer      *time.Timer
	unsubActivity func()
	dc            *webrtc.DataChannel
	id            string
	pendingICE    []webrtc.ICECandidateInit
	rateTokens    float64
	eventSeq      atomic.Uint64
	sendMu        sync.Mutex
	rateMu        sync.Mutex
	mu            sync.Mutex
	live          atomic.Bool
	auditedOpen   bool
	closed        bool
	remoteDescSet bool
}

// RTCViewerManager accepts blind WebRTC signaling from graft-console and serves
// local redacted ActivityStore views (plus owner-initiated clear_operations / clear_logs)
// directly over DTLS/SCTP DataChannels.
// Zero task content ever leaves over the control-plane SSE/HTTP tunnel.
type RTCViewerManager struct {
	ctx      context.Context
	api      *webrtc.API
	sessions map[string]*rtcViewerSession
	inCh     chan protocol.RTCSignalMessage
	cancel   context.CancelFunc
	opts     RTCViewerOptions
	wg       sync.WaitGroup
	mu       sync.Mutex
	closed   bool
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

// RTCViewerSessionInfo summarizes an active P2P WebRTC task viewer session on this machine.
type RTCViewerSessionInfo struct {
	StartedAt       time.Time `json:"started_at"`
	SessionID       string    `json:"session_id"`
	LiveSubscribed  bool      `json:"live_subscribed"`
	DataChannelOpen bool      `json:"datachannel_open"`
}

// ActiveSessions returns the number of currently tracked WebRTC viewer sessions.
func (m *RTCViewerManager) ActiveSessions() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

// ListSessions returns non-sensitive metadata for all currently active WebRTC viewer sessions.
func (m *RTCViewerManager) ListSessions() []RTCViewerSessionInfo {
	m.mu.Lock()
	list := make([]*rtcViewerSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		list = append(list, s)
	}
	m.mu.Unlock()

	out := make([]RTCViewerSessionInfo, 0, len(list))
	for _, s := range list {
		s.mu.Lock()
		started := s.startedAt
		dc := s.dc
		closed := s.closed
		s.mu.Unlock()
		if closed {
			continue
		}
		dcOpen := dc != nil && dc.ReadyState() == webrtc.DataChannelStateOpen
		out = append(out, RTCViewerSessionInfo{
			SessionID:       s.id,
			StartedAt:       started,
			LiveSubscribed:  s.live.Load(),
			DataChannelOpen: dcOpen,
		})
	}
	slices.SortFunc(out, func(a, b RTCViewerSessionInfo) int {
		if !a.StartedAt.Equal(b.StartedAt) {
			if a.StartedAt.Before(b.StartedAt) {
				return -1
			}
			return 1
		}
		return strings.Compare(a.SessionID, b.SessionID)
	})
	return out
}

// RejectSessions disconnects either a specific sessionID or all active viewer sessions
// when sessionID is empty, notifying connected peers with agent_closing(reason).
func (m *RTCViewerManager) RejectSessions(sessionID, reason string) []string {
	targetID := strings.TrimSpace(sessionID)
	closeReason := strings.TrimSpace(reason)
	if closeReason == "" {
		closeReason = protocol.RTCCloseRejectedByUser
	}
	m.mu.Lock()
	var targets []*rtcViewerSession
	if targetID != "" {
		if s, ok := m.sessions[targetID]; ok {
			targets = append(targets, s)
			delete(m.sessions, targetID)
		}
	} else {
		targets = make([]*rtcViewerSession, 0, len(m.sessions))
		for id, s := range m.sessions {
			targets = append(targets, s)
			delete(m.sessions, id)
		}
	}
	m.mu.Unlock()

	closedIDs := make([]string, 0, len(targets))
	for _, s := range targets {
		closedIDs = append(closedIDs, s.id)
		s.close(closeReason, true)
	}
	slices.Sort(closedIDs)
	return closedIDs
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
			Code:   protocol.RTCCodeRemoteViewDisabled,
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

	iceServers := convertICEServers(msg.ICEServers, m.opts.IncludeLoopback)
	if len(iceServers) == 0 && !m.opts.IncludeLoopback {
		for _, rawURL := range solumrtc.DefaultConfig().ICEServers {
			iceServers = append(iceServers, webrtc.ICEServer{URLs: []string{rawURL}})
		}
	}
	pc, err := m.api.NewPeerConnection(webrtc.Configuration{
		ICEServers: iceServers,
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

	sentClosing := false
	if notifyPeer && dc != nil && dc.ReadyState() == webrtc.DataChannelStateOpen {
		if raw, err := json.Marshal(rtcDataEvent{Type: "event", Event: "agent_closing", Data: map[string]string{"reason": reason}}); err == nil {
			s.sendMu.Lock()
			sendErr := dc.SendText(string(raw))
			s.sendMu.Unlock()
			sentClosing = sendErr == nil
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
	if sentClosing && dc != nil {
		flushDeadline := time.Now().Add(80 * time.Millisecond)
		for dc.BufferedAmount() > 0 && time.Now().Before(flushDeadline) {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(15 * time.Millisecond)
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
