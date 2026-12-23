package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestSandboxTierRiskMapping(t *testing.T) {
	cases := []struct {
		tier     SandboxTier
		valid    bool
		strong   bool
		wantRisk string
	}{
		{SandboxLinuxBwrap, true, true, "A"},
		{SandboxWindowsWSL2Bwrap, true, true, "A"},
		{SandboxMacOSSeatbelt, true, false, "B"},
		{SandboxWindowsAppContainer, true, false, "B"},
		{SandboxWindowsJobRestricted, true, false, "B"},
		{SandboxUnsandboxedTrusted, true, false, "C"},
		{SandboxTier("unknown"), false, false, "C"},
	}
	for _, tc := range cases {
		if got := tc.tier.Valid(); got != tc.valid {
			t.Errorf("SandboxTier(%q).Valid() = %v, want %v", tc.tier, got, tc.valid)
		}
		if got := tc.tier.IsStrongIsolation(); got != tc.strong {
			t.Errorf("SandboxTier(%q).IsStrongIsolation() = %v, want %v", tc.tier, got, tc.strong)
		}
		if got := tc.tier.DefaultRunCommandTier(); got != tc.wantRisk {
			t.Errorf("SandboxTier(%q).DefaultRunCommandTier() = %q, want %q", tc.tier, got, tc.wantRisk)
		}
	}
}

func TestSSEFormatAndReaderRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	in := []SSEEvent{
		{ID: "1", Event: EventToolCall, Data: "{\"tool\":\"read_file\"}\n{\"ok\":true}", Retry: 3000},
		{ID: "2", Event: EventPing, Data: "{}"},
	}
	for _, ev := range in {
		raw, err := FormatSSEEvent(ev)
		if err != nil {
			t.Fatalf("FormatSSEEvent failed: %v", err)
		}
		buf.Write(raw)
	}
	buf.WriteString(": keepalive comment\n\n")

	reader := NewSSEReader(&buf)
	for i, want := range in {
		got, err := reader.Next()
		if err != nil {
			t.Fatalf("event %d: unexpected error: %v", i, err)
		}
		if got != want {
			t.Fatalf("event %d: got %+v, want %+v", i, got, want)
		}
	}
	if _, err := reader.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
}

func TestSSERejectsHeaderInjectionAndOversizedLine(t *testing.T) {
	if _, err := FormatSSEEvent(SSEEvent{ID: "1\nevent:evil", Event: EventPing, Data: "{}"}); err == nil {
		t.Fatal("expected newline injection error in SSE id")
	}
	if _, err := FormatSSEEvent(SSEEvent{ID: "1", Event: "ping\r\n", Data: "{}"}); err == nil {
		t.Fatal("expected CRLF injection error in SSE event")
	}
	oversized := "data: " + strings.Repeat("a", MaxSSELineBytes+10) + "\n\n"
	if _, err := NewSSEReader(strings.NewReader(oversized)).Next(); !errors.Is(err, ErrSSELineTooLong) {
		t.Fatalf("expected ErrSSELineTooLong, got %v", err)
	}
}

func TestValidators(t *testing.T) {
	if err := ValidateUserID("usr_0123456789abcdef"); err != nil {
		t.Fatalf("valid user_id rejected: %v", err)
	}
	if err := ValidateUserID("usr_bad"); err == nil {
		t.Fatal("invalid user_id accepted")
	}
	if err := ValidateAgentID("agt_0123456789ab"); err != nil {
		t.Fatalf("valid agent_id rejected: %v", err)
	}
	if err := ValidatePluginID("plg_0123456789ab"); err != nil {
		t.Fatalf("valid plugin_id rejected: %v", err)
	}
	if err := ValidateCallID("call_0123456789abcdef"); err != nil {
		t.Fatalf("valid call_id rejected: %v", err)
	}
	if err := ValidateUserCode("GRFT-7K4M"); err != nil {
		t.Fatalf("valid user_code rejected: %v", err)
	}
	if got, err := ValidateConsoleURL("https://graft.example.com/"); err != nil || got != "https://graft.example.com" {
		t.Fatalf("valid https URL got (%q, %v)", got, err)
	}
	if got, err := ValidateConsoleURL("http://127.0.0.1:8790"); err != nil || got != "http://127.0.0.1:8790" {
		t.Fatalf("loopback http URL got (%q, %v)", got, err)
	}
	if _, err := ValidateConsoleURL("http://graft.example.com"); err == nil {
		t.Fatal("non-loopback http URL accepted")
	}
	if _, err := ValidateConsoleURL("https://user:pass@graft.example.com"); err == nil {
		t.Fatal("URL with userinfo accepted")
	}
	if err := ValidateChunk(CallChunkRequest{Seq: 0, Stream: "stdout", Data: "ok"}); err != nil {
		t.Fatalf("valid chunk rejected: %v", err)
	}
	if err := ValidateChunk(CallChunkRequest{Seq: 0, Stream: "stdout", Data: strings.Repeat("x", MaxChunkBytes+1)}); err == nil {
		t.Fatal("oversized chunk accepted")
	}
	if err := ValidateResult(CallResult{Text: "ok", Images: []CallImage{{MIMEType: "image/png", Data: "abcd"}}}); err != nil {
		t.Fatalf("valid result rejected: %v", err)
	}
	if err := ValidateResult(CallResult{Images: []CallImage{{MIMEType: "image/svg+xml", Data: "abcd"}}}); err == nil {
		t.Fatal("unsupported image mime accepted")
	}
}

func TestPolicyAndCommandRuleEvaluation(t *testing.T) {
	pol := PolicyDocument{
		Revision:            1,
		DefaultMode:         "auto",
		EscalateUnsandboxed: true,
		TierOverrides:       map[string]bool{"C": false},
		CommandRules: []CommandRule{
			{Effect: "allow", Program: "go", Prefix: []string{"test"}},
			{Effect: "deny", Program: "go", Prefix: []string{"test", "./danger/..."}},
		},
	}
	if err := ValidatePolicyDocument(pol); err != nil {
		t.Fatalf("valid policy rejected: %v", err)
	}
	if got := EvaluateCommandRules([]string{"go", "test", "./..."}, pol.CommandRules); got != "allow" {
		t.Fatalf("got %q, want allow", got)
	}
	if got := EvaluateCommandRules([]string{"go.exe", "test", "./danger/..."}, pol.CommandRules); got != "deny" {
		t.Fatalf("deny must win over allow; got %q", got)
	}
	if got := EvaluateCommandRules([]string{"bazel", "test"}, pol.CommandRules); got != "" {
		t.Fatalf("unmatched rule should return empty, got %q", got)
	}
	pol.DefaultMode = "yolo"
	if err := ValidatePolicyDocument(pol); err == nil {
		t.Fatal("invalid default_mode accepted")
	}
}

func TestStripANSIAndIdempotency(t *testing.T) {
	raw := "\x1b[32mPASS\x1b[0m\r\n\x00hello\tworld\x1b]0;title\x07!"
	got := StripANSI(raw)
	want := "PASS\nhello\tworld!"
	if got != want {
		t.Fatalf("StripANSI() = %q, want %q", got, want)
	}
	if !IsIdempotentTool("list_agents") || !IsIdempotentTool("list_sessions") || !IsIdempotentTool("read_file") || !IsIdempotentTool("inspect_file") {
		t.Fatal("expected read-only tools to be idempotent")
	}
	if IsIdempotentTool("edit_file") || IsIdempotentTool("run_command") || IsIdempotentTool("github_merge_pr") || IsIdempotentTool("close_session") {
		t.Fatal("mutating tools must not be classified as idempotent")
	}
	if ErrCodeSessionQuotaExceeded != "E_SESSION_QUOTA_EXCEEDED" {
		t.Fatalf("unexpected ErrCodeSessionQuotaExceeded: %q", ErrCodeSessionQuotaExceeded)
	}
}

func TestCallRequestJSONRoundTrip(t *testing.T) {
	orig := CallRequest{
		CallID:        "call_0123456789abcdef",
		UserID:        "usr_0123456789abcdef",
		AgentID:       "agt_0123456789ab",
		Tool:          "run_command",
		Arguments:     map[string]any{"argv": []any{"go", "test", "./..."}},
		CallerMaxMode: "exec",
		RiskTier:      "A",
		Idempotent:    false,
	}
	raw, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	var got CallRequest
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if got.CallID != orig.CallID || got.AgentID != orig.AgentID || got.UserID != orig.UserID {
		t.Fatalf("round-trip mismatch: %+v vs %+v", got, orig)
	}
}
