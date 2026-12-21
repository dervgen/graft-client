package protocol

import (
	"strings"
	"testing"
)

func TestProtocolWave1Fixes(t *testing.T) {
	if ErrCodePlanQuotaExceeded != "E_PLAN_QUOTA_EXCEEDED" {
		t.Fatalf("unexpected ErrCodePlanQuotaExceeded: %q", ErrCodePlanQuotaExceeded)
	}
	if !IsIdempotentTool("init_workspace_env") || !IsIdempotentTool("select_agent") {
		t.Fatal("expected init_workspace_env and select_agent to be idempotent")
	}
	c, err := LoadToolContract()
	if err != nil {
		t.Fatalf("LoadToolContract: %v", err)
	}
	for _, tool := range c.ActiveTools {
		if tool.Name == "workspace_notes" && tool.Idempotent {
			t.Fatal("workspace_notes must have idempotent=false in tools.json")
		}
	}

	// SSEReader must reject trailing garbage on retry field.
	ev, err := NewSSEReader(strings.NewReader("event: ping\nretry: 3000abc\ndata: {}\n\n")).Next()
	if err != nil {
		t.Fatalf("SSEReader.Next: %v", err)
	}
	if ev.Retry != 0 {
		t.Fatalf("expected trailing garbage retry ignored, got %d", ev.Retry)
	}
	ev, err = NewSSEReader(strings.NewReader("event: ping\nretry: 3000\ndata: {}\n\n")).Next()
	if err != nil {
		t.Fatalf("SSEReader.Next valid retry: %v", err)
	}
	if ev.Retry != 3000 {
		t.Fatalf("expected retry=3000, got %d", ev.Retry)
	}

	// ValidateConsoleURL lowercases scheme/host and rejects ASCII control characters.
	gotURL, err := ValidateConsoleURL("HTTPS://Graft.Example.COM/")
	if err != nil || gotURL != "https://graft.example.com" {
		t.Fatalf("ValidateConsoleURL uppercase = (%q, %v)", gotURL, err)
	}
	if _, err := ValidateConsoleURL("https://graft.example.com\r\n"); err == nil {
		t.Fatal("expected CRLF control char rejected")
	}
	if _, err := ValidateConsoleURL("https://graft.example.com/\x00bad"); err == nil {
		t.Fatal("expected NUL control char rejected")
	}
}
