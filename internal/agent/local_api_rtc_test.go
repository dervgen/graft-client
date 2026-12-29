package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/redact"
	"github.com/pion/webrtc/v4"
)

func TestRunnerHeartbeatAdvertisesWebRTCViewDisabledAndLocalAPIRejectsViewers(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")

	// Mock console server capturing heartbeats.
	var (
		hbMu   sync.Mutex
		lastHB protocol.AgentHeartbeatRequest
		hbSeq  int
	)
	consoleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agent/heartbeat" {
			var req protocol.AgentHeartbeatRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			hbMu.Lock()
			lastHB = req
			hbSeq++
			hbMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer consoleSrv.Close()

	cfg := DefaultConfig()
	cfg.ConsoleURL = consoleSrv.URL
	cfg.DataDir = dir
	cfg.AllowedRoots = []string{dir}
	cfg.AgentID = "agt_0123456789ab"
	cfg.AgentName = "rtc-reject-box"
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	act, err := NewActivityStore(filepath.Join(dir, "logs"), cfg.Logging, redact.NewRedactor())
	if err != nil {
		t.Fatalf("NewActivityStore: %v", err)
	}
	defer func() { _ = act.Close() }()

	runner, err := NewRunner(cfg, protocol.AgentTokenPrefix+"testtoken0123456789abcdef", "1.16.0", killingStubExec{}, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	runner.SetActivityStore(act)
	defer func() {
		runner.mu.Lock()
		curRTC := runner.rtc
		runner.mu.Unlock()
		if curRTC != nil {
			curRTC.Close()
		}
	}()

	// 1. Default allow_remote_view=true -> CapWebRTCViewV1.
	runner.sendHeartbeat(context.Background())
	hbMu.Lock()
	caps1 := slices.Clone(lastHB.CapabilitiesExt)
	hbMu.Unlock()
	if !slices.Contains(caps1, protocol.CapWebRTCViewV1) || slices.Contains(caps1, protocol.CapWebRTCViewDisabled) {
		t.Fatalf("expected CapWebRTCViewV1 when enabled, got %v", caps1)
	}

	// 2. Establish a real loopback WebRTC DataChannel viewer session against runner.rtc.
	var (
		sigMu     sync.Mutex
		agentSigs []protocol.RTCSignalMessage
		sigNotify = make(chan struct{}, 16)
	)
	rtcMgr := NewRTCViewerManager(RTCViewerOptions{
		IncludeLoopback: true,
		Enabled:         runner.RemoteViewEnabled,
		Activity:        func() *ActivityStore { return act },
		Meta: func() RTCAgentMeta {
			return RTCAgentMeta{AgentID: cfg.AgentID, AgentName: cfg.AgentName, OS: "linux", Arch: "amd64"}
		},
		Signal: func(_ context.Context, _ string, msg protocol.RTCSignalMessage) error {
			sigMu.Lock()
			agentSigs = append(agentSigs, msg)
			sigMu.Unlock()
			select {
			case sigNotify <- struct{}{}:
			default:
			}
			return nil
		},
	})
	defer rtcMgr.Close()
	runner.mu.Lock()
	if runner.rtc != nil {
		runner.rtc.Close()
	}
	runner.rtc = rtcMgr
	runner.mu.Unlock()

	se := webrtc.SettingEngine{}
	se.SetIncludeLoopbackCandidate(true)
	browserPC, err := webrtc.NewAPI(webrtc.WithSettingEngine(se)).NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatalf("browser NewPeerConnection: %v", err)
	}
	defer func() { _ = browserPC.Close() }()

	sessID := "rtc_0123456789abcdef"
	browserPC.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c == nil {
			return
		}
		init := c.ToJSON()
		var mid string
		if init.SDPMid != nil {
			mid = *init.SDPMid
		}
		rtcMgr.HandleSignal(context.Background(), protocol.RTCSignalMessage{
			SessionID:     sessID,
			Kind:          "candidate",
			Candidate:     init.Candidate,
			SDPMid:        mid,
			SDPMLineIndex: init.SDPMLineIndex,
		})
	})

	dcOpen := make(chan struct{})
	pongReady := make(chan struct{}, 1)
	closingEvents := make(chan string, 4)
	dc, err := browserPC.CreateDataChannel(protocol.RTCDataChannelLabel, nil)
	if err != nil {
		t.Fatalf("CreateDataChannel: %v", err)
	}
	dc.OnOpen(func() { close(dcOpen) })
	dc.OnMessage(func(msg webrtc.DataChannelMessage) {
		txt := string(msg.Data)
		if strings.Contains(txt, `"pong"`) {
			select {
			case pongReady <- struct{}{}:
			default:
			}
		}
		if strings.Contains(txt, `"agent_closing"`) {
			closingEvents <- txt
		}
	})

	offer, err := browserPC.CreateOffer(nil)
	if err != nil {
		t.Fatalf("CreateOffer: %v", err)
	}
	if err := browserPC.SetLocalDescription(offer); err != nil {
		t.Fatalf("SetLocalDescription: %v", err)
	}
	rtcMgr.HandleSignal(context.Background(), protocol.RTCSignalMessage{
		SessionID: sessID,
		AgentID:   cfg.AgentID,
		Kind:      "offer",
		SDP:       offer.SDP,
	})

	// Feed agent's answer & ICE candidates back into browserPC.
	applied := 0
	answerSet := false
	deadline := time.After(5 * time.Second)
	for {
		sigMu.Lock()
		pending := slices.Clone(agentSigs[applied:])
		applied = len(agentSigs)
		sigMu.Unlock()
		for _, m := range pending {
			switch m.Kind {
			case "answer":
				if err := browserPC.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: m.SDP}); err != nil {
					t.Fatalf("browser SetRemoteDescription: %v", err)
				}
				answerSet = true
			case "candidate":
				if answerSet && m.Candidate != "" {
					mid := m.SDPMid
					_ = browserPC.AddICECandidate(webrtc.ICECandidateInit{
						Candidate:     m.Candidate,
						SDPMid:        &mid,
						SDPMLineIndex: m.SDPMLineIndex,
					})
				}
			}
		}
		select {
		case <-dcOpen:
			goto connected
		case <-sigNotify:
		case <-deadline:
			t.Fatal("timed out waiting for WebRTC DataChannel to open")
		}
	}

connected:
	if err := dc.SendText(`{"type":"req","id":"r_ping","method":"ping"}`); err != nil {
		t.Fatalf("dc.SendText ping: %v", err)
	}
	select {
	case <-pongReady:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for initial DataChannel ping/pong handshake")
	}

	// 3. Wire LocalAPIServer and verify GET /local/v1/rtc/status + POST /local/v1/rtc/reject (NEG-WB-04).
	gitStore, err := NewGitHostStore(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatalf("NewGitHostStore: %v", err)
	}
	apiTok := "local_bearer_token_for_rtc_test_12345"
	api, err := NewLocalAPIServer(cfgPath, apiTok, "1.15.0", false, gitStore)
	if err != nil {
		t.Fatalf("NewLocalAPIServer: %v", err)
	}
	daemonCtrl := NewDaemonController(cfgPath, cfg, runner, nil)
	api.SetDaemonController(daemonCtrl)
	api.SetActivityStore(act)

	stReq := httptest.NewRequest(http.MethodGet, "/local/v1/rtc/status", nil)
	stReq.Header.Set("Authorization", "Bearer "+apiTok)
	stRec := httptest.NewRecorder()
	api.Handler().ServeHTTP(stRec, stReq)
	if stRec.Code != http.StatusOK {
		t.Fatalf("GET /local/v1/rtc/status = %d: %s", stRec.Code, stRec.Body.String())
	}
	var stBody struct {
		ActiveRTCViewers int                    `json:"active_rtc_viewers"`
		AllowRemoteView  bool                   `json:"allow_remote_view"`
		Sessions         []RTCViewerSessionInfo `json:"sessions"`
	}
	if err := json.Unmarshal(stRec.Body.Bytes(), &stBody); err != nil || stBody.ActiveRTCViewers != 1 || !stBody.AllowRemoteView || len(stBody.Sessions) != 1 {
		t.Fatalf("unexpected /local/v1/rtc/status payload: %s (err=%v)", stRec.Body.String(), err)
	}

	rejPayload, _ := json.Marshal(map[string]any{"disable_remote_view": true})
	rejReq := httptest.NewRequest(http.MethodPost, "/local/v1/rtc/reject", bytes.NewReader(rejPayload))
	rejReq.Header.Set("Authorization", "Bearer "+apiTok)
	rejReq.Header.Set("Content-Type", "application/json")
	rejRec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rejRec, rejReq)
	if rejRec.Code != http.StatusOK {
		t.Fatalf("POST /local/v1/rtc/reject = %d: %s", rejRec.Code, rejRec.Body.String())
	}
	var rejBody struct {
		Disconnected     int      `json:"disconnected"`
		ClosedSessionIDs []string `json:"closed_session_ids"`
		AllowRemoteView  bool     `json:"allow_remote_view"`
	}
	if err := json.Unmarshal(rejRec.Body.Bytes(), &rejBody); err != nil || rejBody.Disconnected != 1 || rejBody.AllowRemoteView {
		t.Fatalf("unexpected /local/v1/rtc/reject response: %s (err=%v)", rejRec.Body.String(), err)
	}

	select {
	case evRaw := <-closingEvents:
		if !strings.Contains(evRaw, protocol.RTCCloseRejectedByUser) {
			t.Fatalf("expected agent_closing reason %q, got %s", protocol.RTCCloseRejectedByUser, evRaw)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for DataChannel agent_closing(rejected_by_user) event")
	}

	// 4. Subsequent heartbeat advertises CapWebRTCViewDisabled instead of CapWebRTCViewV1.
	runner.sendHeartbeat(context.Background())
	hbMu.Lock()
	caps2 := slices.Clone(lastHB.CapabilitiesExt)
	hbMu.Unlock()
	if slices.Contains(caps2, protocol.CapWebRTCViewV1) || !slices.Contains(caps2, protocol.CapWebRTCViewDisabled) {
		t.Fatalf("expected CapWebRTCViewDisabled when disabled, got %v", caps2)
	}
}
