package protocol

import (
	_ "embed"
	"encoding/json"
	"slices"
	"testing"
)

//go:embed contract.json
var contractJSON []byte

func TestContractMatchesGoConstants(t *testing.T) {
	var spec struct {
		ProtocolVersion string            `json:"protocol_version"`
		TokenPrefixes   map[string]string `json:"token_prefixes"`
		SSEEvents       []string          `json:"sse_events"`
		SandboxTiers    map[string]string `json:"sandbox_tiers"`
		ErrorCodes      []string          `json:"error_codes"`
	}
	if err := json.Unmarshal(contractJSON, &spec); err != nil {
		t.Fatalf("decode contract.json: %v", err)
	}
	if spec.ProtocolVersion != ProtocolVersion {
		t.Fatalf("protocol_version mismatch: contract=%q go=%q", spec.ProtocolVersion, ProtocolVersion)
	}
	if spec.TokenPrefixes["agent"] != AgentTokenPrefix || spec.TokenPrefixes["plugin"] != PluginTokenPrefix || spec.TokenPrefixes["auth_key"] != AuthKeyPrefix {
		t.Fatalf("token_prefixes mismatch: %+v", spec.TokenPrefixes)
	}
	wantEvents := []string{
		EventHello, EventPing, EventToolCall, EventCallCancel, EventTaskKill, EventPolicySync,
		EventConfigSync, EventSecretSealedPush, EventControlAction,
		EventAgentStatus, EventCallStarted, EventCallChunk, EventCallFinished,
		EventApprovalRequest, EventApprovalDecided, EventPolicyUpdated, EventRTCSignal, EventDiagProbe,
	}
	for _, ev := range wantEvents {
		if !slices.Contains(spec.SSEEvents, ev) {
			t.Errorf("contract.json missing SSE event %q", ev)
		}
	}
	for rawTier, wantRisk := range spec.SandboxTiers {
		tier := SandboxTier(rawTier)
		if !tier.Valid() {
			t.Errorf("contract.json declares unknown sandbox_tier %q", rawTier)
			continue
		}
		if got := tier.DefaultRunCommandTier(); got != wantRisk {
			t.Errorf("sandbox_tier %q risk mismatch: contract=%q go=%q", rawTier, wantRisk, got)
		}
	}
	wantCodes := []ErrorCode{
		ErrCodeAgentOffline, ErrCodeAgentUnreachable, ErrCodeAgentAmbiguous,
		ErrCodeAgentDisconnected, ErrCodeAgentDenied, ErrCodeApprovalDenied, ErrCodeApprovalPending,
		ErrCodeApprovalTimeout, ErrCodeSandboxTierBlocked, ErrCodeKilled,
		ErrCodePlanQuotaExceeded, ErrCodeSessionQuotaExceeded,
	}
	wantCodeStrings := make([]string, len(wantCodes))
	for i, c := range wantCodes {
		wantCodeStrings[i] = string(c)
		if !slices.Contains(spec.ErrorCodes, string(c)) {
			t.Errorf("contract.json missing error_code %q", c)
		}
	}
	for _, c := range spec.ErrorCodes {
		if !slices.Contains(wantCodeStrings, c) {
			t.Errorf("Go protocol ErrCode constants missing contract.json error_code %q", c)
		}
	}
}
