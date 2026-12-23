package protocol

import "testing"

func TestSanitizeUpdateStatus(t *testing.T) {
	if got := SanitizeUpdateStatus(nil); got != nil {
		t.Fatalf("expected nil for nil input, got %+v", got)
	}
	if got := SanitizeUpdateStatus(&UpdateStatusSummary{}); got != nil {
		t.Fatalf("expected nil for empty input, got %+v", got)
	}

	got := SanitizeUpdateStatus(&UpdateStatusSummary{
		Track:         "  Canary ",
		Phase:         " ROLLED_BACK ",
		TargetVersion: " v1.4.0-rc.1 ",
		LastErrorCode: " E_VERIFY_TIMEOUT ",
		FailedCount:   25000,
	})
	if got == nil {
		t.Fatal("expected sanitized summary, got nil")
	}
	if got.Track != "canary" {
		t.Fatalf("track = %q, want canary", got.Track)
	}
	if got.Phase != UpdatePhaseRolledBack {
		t.Fatalf("phase = %q, want %q", got.Phase, UpdatePhaseRolledBack)
	}
	if got.TargetVersion != "v1.4.0-rc.1" {
		t.Fatalf("target_version = %q, want v1.4.0-rc.1", got.TargetVersion)
	}
	if got.LastErrorCode != "e_verify_timeout" {
		t.Fatalf("last_error_code = %q, want e_verify_timeout", got.LastErrorCode)
	}
	if got.FailedCount != MaxUpdateFailedCount {
		t.Fatalf("failed_count = %d, want %d", got.FailedCount, MaxUpdateFailedCount)
	}

	// Rejects paths, newlines, and injection-like values while keeping valid fields.
	dirty := SanitizeUpdateStatus(&UpdateStatusSummary{
		Track:         "../etc/passwd",
		Phase:         "verified",
		TargetVersion: "v1.2.3\nDROP TABLE",
		LastErrorCode: "/usr/local/bin/graft-agent failed",
		FailedCount:   -5,
	})
	if dirty == nil {
		t.Fatal("expected partial sanitized result")
	}
	if dirty.Track != "" || dirty.TargetVersion != "" || dirty.LastErrorCode != "" || dirty.FailedCount != 0 {
		t.Fatalf("unexpected dirty fields retained: %+v", dirty)
	}
	if dirty.Phase != UpdatePhaseVerified {
		t.Fatalf("phase = %q, want verified", dirty.Phase)
	}
}
