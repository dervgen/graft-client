package protocol

import (
	"strings"
	"testing"
)

func TestValidateRTCSessionIDAndSignal(t *testing.T) {
	validID := "rtc_0123456789abcdef"
	if err := ValidateRTCSessionID(validID); err != nil {
		t.Fatalf("expected valid session id, got %v", err)
	}
	for _, bad := range []string{"", "rtc_short", "call_0123456789abcdef", "rtc_zzzzzzzzzzzzzzzz"} {
		if err := ValidateRTCSessionID(bad); err == nil {
			t.Errorf("expected error for bad session id %q", bad)
		}
	}

	mLine := uint16(0)
	validSignals := []RTCSignalMessage{
		{SessionID: validID, AgentID: "agt_0123456789ab", Kind: "offer", SDP: "v=0\r\n"},
		{SessionID: validID, Kind: "answer", SDP: "v=0\r\n"},
		{SessionID: validID, Kind: "candidate", Candidate: "candidate:1 1 UDP 2130706431 127.0.0.1 9999 typ host", SDPMid: "0", SDPMLineIndex: &mLine},
		{SessionID: validID, Kind: "candidate", Candidate: ""},
		{SessionID: validID, Kind: "close", Reason: "user_closed"},
		{SessionID: validID, Kind: "error", Code: "remote_view_disabled", Reason: "disabled locally"},
	}
	for _, sig := range validSignals {
		if err := ValidateRTCSignal(sig); err != nil {
			t.Errorf("expected valid signal %+v, got %v", sig, err)
		}
	}

	invalidSignals := []RTCSignalMessage{
		{SessionID: "bad", Kind: "offer", SDP: "v=0"},
		{SessionID: validID, Kind: "offer", SDP: ""},
		{SessionID: validID, Kind: "answer", SDP: strings.Repeat("a", MaxRTCSDPBytes+1)},
		{SessionID: validID, Kind: "offer", SDP: "v=0\x00bad"},
		{SessionID: validID, Kind: "candidate", Candidate: strings.Repeat("c", MaxRTCCandidateBytes+1)},
		{SessionID: validID, Kind: "candidate", SDPMid: strings.Repeat("m", 65)},
		{SessionID: validID, Kind: "error", Code: strings.Repeat("e", 65)},
		{SessionID: validID, Kind: "error", Reason: strings.Repeat("r", 257)},
		{SessionID: validID, Kind: "unknown"},
	}
	for _, sig := range invalidSignals {
		if err := ValidateRTCSignal(sig); err == nil {
			t.Errorf("expected error for invalid signal %+v", sig)
		}
	}
}
