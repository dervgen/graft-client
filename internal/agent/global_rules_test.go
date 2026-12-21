package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadGlobalRulesSummaryAbsentAndTruncated(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{GlobalRulesPath: filepath.Join(dir, "AGENTS.md")}
	got, err := LoadGlobalRulesSummary(cfg)
	if err != nil || got != nil {
		t.Fatalf("expected (nil, nil) when absent, got (%v, %v)", got, err)
	}

	large := strings.Repeat("Always run unit tests.\n", 200)
	if err := os.WriteFile(cfg.GlobalRulesPath, []byte(large), 0o600); err != nil {
		t.Fatalf("write AGENTS.md: %v", err)
	}
	got, err = LoadGlobalRulesSummary(cfg)
	if err != nil || got == nil {
		t.Fatalf("expected summary, got (%v, %v)", got, err)
	}
	if !got.Truncated || len(got.Content) > MaxGlobalRulesBytes {
		t.Fatalf("expected truncated <= %d bytes, got truncated=%v len=%d", MaxGlobalRulesBytes, got.Truncated, len(got.Content))
	}
}
