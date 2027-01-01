package main

import (
	"errors"
	"testing"
	"time"
)

// TestCmdDaemonPrevalidatesHelpAndUnknownFlags_NEG05801 verifies LIVE-BUG-01:
// `graft-agent daemon --help` exits cleanly without spawning a supervisor/worker,
// and unknown flags return cliUsageError (exit code 2) immediately.
func TestCmdDaemonPrevalidatesHelpAndUnknownFlags_NEG05801(t *testing.T) {
	start := time.Now()
	if err := cmdDaemon([]string{"--help"}); err != nil {
		t.Fatalf("cmdDaemon(--help) returned error: %v", err)
	}
	if err := cmdDaemon([]string{"-h"}); err != nil {
		t.Fatalf("cmdDaemon(-h) returned error: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("cmdDaemon(--help) took %s, want < 2s", elapsed)
	}

	err := cmdDaemon([]string{"--nonexistent-flag-0058"})
	if err == nil {
		t.Fatal("expected error for unknown flag")
	}
	var usageErr *cliUsageError
	if !errors.As(err, &usageErr) {
		t.Fatalf("expected *cliUsageError (exit 2), got %T: %v", err, err)
	}
}
