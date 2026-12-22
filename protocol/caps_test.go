package protocol

import (
	"slices"
	"testing"
)

func TestParseCapVerAndSanitizeExtCaps(t *testing.T) {
	if got := ParseCapVer(""); got != 1 {
		t.Fatalf("empty cap ver = %d, want 1", got)
	}
	if got := ParseCapVer("invalid"); got != 1 {
		t.Fatalf("invalid cap ver = %d, want 1", got)
	}
	if got := ParseCapVer("0"); got != 1 {
		t.Fatalf("zero cap ver = %d, want 1", got)
	}
	if got := ParseCapVer(" 2 "); got != 2 {
		t.Fatalf("cap ver ' 2 ' = %d, want 2", got)
	}

	got := SanitizeExtCaps([]string{"SSE_HELLO_V1", "sse_hello_v1", "bad cap!", "", "policy_pull_v1"})
	want := []string{"sse_hello_v1", "policy_pull_v1"}
	if !slices.Equal(got, want) {
		t.Fatalf("SanitizeExtCaps = %v, want %v", got, want)
	}
}

func TestFormatAndParseCursor(t *testing.T) {
	if got := FormatCursor("ep_abc123", 42); got != "ep_abc123:42" {
		t.Fatalf("FormatCursor = %q, want ep_abc123:42", got)
	}
	if got := FormatCursor("", 42); got != "42" {
		t.Fatalf("legacy FormatCursor = %q, want 42", got)
	}
	ep, seq, hasEpoch := ParseCursor("ep_abc123:42")
	if !hasEpoch || ep != "ep_abc123" || seq != 42 {
		t.Fatalf("ParseCursor(epoch) = (%q, %d, %v)", ep, seq, hasEpoch)
	}
	ep, seq, hasEpoch = ParseCursor("17")
	if hasEpoch || ep != "" || seq != 17 {
		t.Fatalf("ParseCursor(legacy) = (%q, %d, %v)", ep, seq, hasEpoch)
	}
	if _, _, ok := ParseCursor("ep_only:"); ok {
		t.Fatal("expected invalid cursor 'ep_only:' to fail")
	}
	if _, _, ok := ParseCursor("-5"); ok {
		t.Fatal("expected negative cursor '-5' to fail")
	}
}
