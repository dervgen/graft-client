package agent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dervgen/graft-client/protocol"
	"github.com/pion/webrtc/v4"
)

func TestRTCViewerManagerEndToEndDataChannelAndClearNotification(t *testing.T) {
	act, err := NewActivityStore(filepath.Join(t.TempDir(), "logs"), LoggingConfig{
		RetentionDays: 3,
		PayloadMode:   "full",
		Level:         "info",
	}, nil)
	if err != nil {
		t.Fatalf("NewActivityStore: %v", err)
	}
	defer func() { _ = act.Close() }()

	// Seed a session and enough large payload operations to exercise >32 KiB chunked responses.
	largeText := strings.Repeat("x", 12*1024)
	for i := 0; i < 4; i++ {
		if err := act.RecordOperation(OperationRecord{
			Event:         "tool_call",
			SessionID:     "sess_webrtc_1",
			CallID:        "call_000000000000000" + string(rune('1'+i)),
			AgentID:       "agt_0123456789ab",
			WorkspaceID:   "ws_demo",
			Repo:          "org/repo",
			Tool:          "run_command",
			Action:        "exec",
			Status:        "completed",
			ArgvPreview:   "go test ./...",
			ResultPreview: largeText,
			AccessedPaths: []string{"internal/a.go"},
		}); err != nil {
			t.Fatalf("RecordOperation: %v", err)
		}
	}
	if err := act.RecordOperation(OperationRecord{
		Event:         "tool_call",
		SessionID:     "sess_webrtc_1",
		CallID:        "call_0000000000000099",
		AgentID:       "agt_0123456789ab",
		WorkspaceID:   "ws_demo",
		Repo:          "org/repo",
		Tool:          "edit_file",
		Action:        "write",
		Status:        "completed",
		AccessedPaths: []string{"internal/generated.go"},
	}); err != nil {
		t.Fatalf("RecordOperation write: %v", err)
	}

	const sessionID = "rtc_0123456789abcdef"
	se := webrtc.SettingEngine{}
	se.SetIncludeLoopbackCandidate(true)
	browserAPI := webrtc.NewAPI(webrtc.WithSettingEngine(se))
	browserPC, err := browserAPI.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatalf("browser NewPeerConnection: %v", err)
	}
	defer func() { _ = browserPC.Close() }()

	ordered := true
	dc, err := browserPC.CreateDataChannel(protocol.RTCDataChannelLabel, &webrtc.DataChannelInit{Ordered: &ordered})
	if err != nil {
		t.Fatalf("CreateDataChannel: %v", err)
	}

	msgCh := make(chan string, 128)
	openCh := make(chan struct{})
	dc.OnOpen(func() { close(openCh) })
	dc.OnMessage(func(m webrtc.DataChannelMessage) {
		msgCh <- string(m.Data)
	})

	var mu sync.Mutex
	var remoteDescSet bool
	var pendingCands []webrtc.ICECandidateInit
	agentMgr := NewRTCViewerManager(RTCViewerOptions{
		Enabled:  func() bool { return true },
		Activity: func() *ActivityStore { return act },
		Meta: func() RTCAgentMeta {
			return RTCAgentMeta{
				AgentID:   "agt_0123456789ab",
				AgentName: "dev-box",
				Hostname:  "workstation-01",
				OS:        "linux",
				Arch:      "amd64",
				Version:   "1.2.1",
				Resources: RTCAgentResources{
					CPUCount:       8,
					Goroutines:     12,
					HeapAllocBytes: 4 * 1024 * 1024,
					HeapSysBytes:   16 * 1024 * 1024,
					FreeDiskBytes:  50 * 1024 * 1024 * 1024,
					UptimeSeconds:  120,
					MaxMemoryMB:    2048,
					MaxDiskGB:      20,
					MaxConcurrency: 2,
				},
			}
		},
		IncludeLoopback: true,
		Signal: func(_ context.Context, _ string, msg protocol.RTCSignalMessage) error {
			switch msg.Kind {
			case "answer":
				if err := browserPC.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: msg.SDP}); err != nil {
					t.Errorf("browser SetRemoteDescription: %v", err)
					return err
				}
				mu.Lock()
				remoteDescSet = true
				q := pendingCands
				pendingCands = nil
				mu.Unlock()
				for _, c := range q {
					_ = browserPC.AddICECandidate(c)
				}
			case "candidate":
				if msg.Candidate == "" {
					return nil
				}
				c := webrtc.ICECandidateInit{Candidate: msg.Candidate}
				if msg.SDPMid != "" {
					mid := msg.SDPMid
					c.SDPMid = &mid
				}
				c.SDPMLineIndex = msg.SDPMLineIndex
				mu.Lock()
				ready := remoteDescSet
				if !ready {
					pendingCands = append(pendingCands, c)
				}
				mu.Unlock()
				if ready {
					_ = browserPC.AddICECandidate(c)
				}
			}
			return nil
		},
	})
	defer agentMgr.Close()

	browserPC.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c == nil {
			return
		}
		init := c.ToJSON()
		var mid string
		if init.SDPMid != nil {
			mid = *init.SDPMid
		}
		agentMgr.EnqueueSignal(protocol.RTCSignalMessage{
			SessionID:     sessionID,
			Kind:          "candidate",
			Candidate:     init.Candidate,
			SDPMid:        mid,
			SDPMLineIndex: init.SDPMLineIndex,
		})
	})

	offer, err := browserPC.CreateOffer(nil)
	if err != nil {
		t.Fatalf("CreateOffer: %v", err)
	}
	if err := browserPC.SetLocalDescription(offer); err != nil {
		t.Fatalf("SetLocalDescription: %v", err)
	}
	agentMgr.EnqueueSignal(protocol.RTCSignalMessage{
		SessionID: sessionID,
		AgentID:   "agt_0123456789ab",
		Kind:      "offer",
		SDP:       offer.SDP,
	})

	select {
	case <-openCh:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for WebRTC DataChannel open")
	}

	readResp := func(wantID string) (rtcDataResponse, []rtcDataEvent) {
		t.Helper()
		chunks := make(map[int]string)
		var events []rtcDataEvent
		timeout := time.After(5 * time.Second)
		for {
			select {
			case <-timeout:
				t.Fatalf("timed out waiting for response %s", wantID)
			case raw := <-msgCh:
				var probe struct {
					Type string `json:"type"`
					ID   string `json:"id"`
				}
				if err := json.Unmarshal([]byte(raw), &probe); err != nil {
					t.Fatalf("decode frame: %v", err)
				}
				switch probe.Type {
				case "event":
					var ev rtcDataEvent
					_ = json.Unmarshal([]byte(raw), &ev)
					events = append(events, ev)
				case "res":
					if probe.ID == wantID {
						var res rtcDataResponse
						if err := json.Unmarshal([]byte(raw), &res); err != nil {
							t.Fatalf("decode res: %v", err)
						}
						return res, events
					}
				case "chunk":
					var ch rtcDataChunk
					if err := json.Unmarshal([]byte(raw), &ch); err != nil {
						t.Fatalf("decode chunk: %v", err)
					}
					if ch.ID == wantID {
						chunks[ch.Seq] = ch.Data
						if len(chunks) == ch.Total {
							var b strings.Builder
							for i := 0; i < ch.Total; i++ {
								b.WriteString(chunks[i])
							}
							var res rtcDataResponse
							if err := json.Unmarshal([]byte(b.String()), &res); err != nil {
								t.Fatalf("decode reassembled res: %v", err)
							}
							return res, events
						}
					}
				}
			}
		}
	}

	sendReq := func(id, method string, params map[string]any) {
		t.Helper()
		var rawParams json.RawMessage
		if params != nil {
			rawParams, _ = json.Marshal(params)
		}
		b, _ := json.Marshal(rtcDataRequest{Type: "req", ID: id, Method: method, Params: rawParams})
		if err := dc.SendText(string(b)); err != nil {
			t.Fatalf("dc.SendText(%s): %v", method, err)
		}
	}

	// 1. Summary returns exact counts & retention metadata.
	sendReq("r1", "summary", nil)
	sumRes, _ := readResp("r1")
	if !sumRes.OK {
		t.Fatalf("summary failed: %+v", sumRes.Error)
	}
	sumMap := sumRes.Data.(map[string]any)
	if int(sumMap["retention_days"].(float64)) != 3 || int(sumMap["sessions_count"].(float64)) != 1 {
		t.Fatalf("unexpected summary: %+v", sumMap)
	}
	if sumMap["hostname"] != "workstation-01" || int(sumMap["modified_files_count"].(float64)) != 1 {
		t.Fatalf("expected hostname=workstation-01 and modified_files_count=1, got %+v", sumMap)
	}
	resMap := sumMap["resources"].(map[string]any)
	if int(resMap["cpu_count"].(float64)) != 8 {
		t.Fatalf("unexpected resources: %+v", resMap)
	}

	// 1b. list_files kind=modified filters to write/edit/delete/move only.
	sendReq("r1b", "list_files", map[string]any{"kind": "modified", "limit": 10})
	modRes, _ := readResp("r1b")
	if !modRes.OK || int(modRes.Data.(map[string]any)["total"].(float64)) != 1 {
		t.Fatalf("expected 1 modified file, got %+v", modRes)
	}

	// 2. Large list_operations response exercises multi-chunk reassembly cleanly.
	sendReq("r2", "list_operations", map[string]any{"session_id": "sess_webrtc_1", "limit": 10})
	opsRes, _ := readResp("r2")
	if !opsRes.OK {
		t.Fatalf("list_operations failed: %+v", opsRes.Error)
	}
	opsMap := opsRes.Data.(map[string]any)
	if int(opsMap["total"].(float64)) != 5 {
		t.Fatalf("expected 5 operations, got %+v", opsMap["total"])
	}

	// 2b. List commands always emits exit_code (including 0) without omitempty.
	sendReq("r2b", "list_commands", map[string]any{"limit": 10})
	cmdsRes, _ := readResp("r2b")
	if !cmdsRes.OK {
		t.Fatalf("list_commands failed: %+v", cmdsRes.Error)
	}
	cmdList := cmdsRes.Data.(map[string]any)["commands"].([]any)
	if len(cmdList) == 0 {
		t.Fatalf("expected seeded commands, got %+v", cmdsRes.Data)
	}
	firstCmd := cmdList[0].(map[string]any)
	if exitVal, hasExit := firstCmd["exit_code"]; !hasExit || int(exitVal.(float64)) != 0 {
		t.Fatalf("expected explicit exit_code=0 in list_commands response, got %+v", firstCmd)
	}

	// 3. Unknown/arbitrary mutating method rejected strictly.
	sendReq("r3", "delete_operations", nil)
	errRes, _ := readResp("r3")
	if errRes.OK || errRes.Error == nil || errRes.Error.Code != "method_not_allowed" {
		t.Fatalf("expected method_not_allowed, got %+v", errRes)
	}

	// Malformed RPC params must return invalid_params instead of silently returning unfiltered rows.
	sendReq("r_bad", "list_operations", map[string]any{"limit": "not-a-number"})
	badRes, _ := readResp("r_bad")
	if badRes.OK || badRes.Error == nil || badRes.Error.Code != "invalid_params" {
		t.Fatalf("expected invalid_params error, got %+v", badRes)
	}

	// 4. Clearing operations via WebRTC DataChannel emits records_cleared and wipes records.
	sendReq("r_clear_ops", "clear_operations", nil)
	clearOpsRes, clearOpsEvs := readResp("r_clear_ops")
	if !clearOpsRes.OK || clearOpsRes.Data.(map[string]any)["scope"] != "operations" {
		t.Fatalf("clear_operations failed: %+v", clearOpsRes)
	}
	gotCleared := false
	for _, ev := range clearOpsEvs {
		if ev.Event == "records_cleared" {
			gotCleared = true
		}
	}
	timeout := time.After(3 * time.Second)
	for !gotCleared {
		select {
		case <-timeout:
			t.Fatal("timed out waiting for records_cleared event")
		case raw := <-msgCh:
			var ev rtcDataEvent
			if json.Unmarshal([]byte(raw), &ev) == nil && ev.Type == "event" && ev.Event == "records_cleared" {
				gotCleared = true
			}
		}
	}

	// Subsequent query confirms records are permanently gone.
	sendReq("r4", "list_operations", map[string]any{"limit": 10})
	afterClearRes, _ := readResp("r4")
	if !afterClearRes.OK || int(afterClearRes.Data.(map[string]any)["total"].(float64)) != 0 {
		t.Fatalf("expected 0 operations after clear, got %+v", afterClearRes)
	}

	// 5. Clearing logs via WebRTC DataChannel succeeds and emits records_cleared (scope=logs).
	sendReq("r_clear_logs", "clear_logs", nil)
	clearLogsRes, clearLogsEvs := readResp("r_clear_logs")
	if !clearLogsRes.OK || clearLogsRes.Data.(map[string]any)["scope"] != "logs" {
		t.Fatalf("clear_logs failed: %+v", clearLogsRes)
	}
	gotLogsCleared := false
	for _, ev := range clearLogsEvs {
		if ev.Event == "records_cleared" {
			if m, ok := ev.Data.(map[string]any); ok && m["scope"] == "logs" {
				gotLogsCleared = true
			}
		}
	}
	timeoutLogs := time.After(3 * time.Second)
	for !gotLogsCleared {
		select {
		case <-timeoutLogs:
			t.Fatal("timed out waiting for logs records_cleared event")
		case raw := <-msgCh:
			var ev rtcDataEvent
			if json.Unmarshal([]byte(raw), &ev) == nil && ev.Type == "event" && ev.Event == "records_cleared" {
				if m, ok := ev.Data.(map[string]any); ok && m["scope"] == "logs" {
					gotLogsCleared = true
				}
			}
		}
	}
}

func TestRTCViewerManagerDisabledRejectsOffer(t *testing.T) {
	var gotErr protocol.RTCSignalMessage
	mgr := NewRTCViewerManager(RTCViewerOptions{
		Enabled: func() bool { return false },
		Signal: func(_ context.Context, _ string, msg protocol.RTCSignalMessage) error {
			gotErr = msg
			return nil
		},
	})
	defer mgr.Close()

	mgr.HandleSignal(context.Background(), protocol.RTCSignalMessage{
		SessionID: "rtc_0123456789abcdef",
		Kind:      "offer",
		SDP:       "v=0\r\n",
	})
	if gotErr.Kind != "error" || gotErr.Code != "remote_view_disabled" {
		t.Fatalf("expected remote_view_disabled error, got %+v", gotErr)
	}
}

func TestMarshalChunkedFramesEscapedPayloadWithinWireLimit(t *testing.T) {
	// Heavy quotes/backslashes/angle brackets expand significantly under JSON escaping.
	inner := strings.Repeat(`"a\b<c>&`, 6000)
	raw, err := json.Marshal(rtcDataResponse{
		Type: "res",
		ID:   "r_big",
		OK:   true,
		Data: map[string]string{"text": inner},
	})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	frames, err := marshalChunkedFrames("r_big", raw, maxRTCChunkSliceBytes, protocol.MaxRTCDataMessageBytes)
	if err != nil {
		t.Fatalf("marshalChunkedFrames: %v", err)
	}
	if len(frames) < 2 {
		t.Fatalf("expected multiple chunks, got %d", len(frames))
	}
	parts := make([]string, len(frames))
	for i, f := range frames {
		if len(f) > protocol.MaxRTCDataMessageBytes {
			t.Fatalf("chunk frame %d exceeds wire limit: %d > %d", i, len(f), protocol.MaxRTCDataMessageBytes)
		}
		var ch rtcDataChunk
		if err := json.Unmarshal(f, &ch); err != nil {
			t.Fatalf("unmarshal chunk %d: %v", i, err)
		}
		if ch.Seq != i || ch.Total != len(frames) || ch.ID != "r_big" {
			t.Fatalf("unexpected chunk header: %+v", ch)
		}
		parts[i] = ch.Data
	}
	if got := strings.Join(parts, ""); got != string(raw) {
		t.Fatalf("reassembled payload mismatch: got %d bytes, want %d", len(got), len(raw))
	}
}
