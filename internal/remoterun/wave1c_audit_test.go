package remoterun

import "testing"

func TestWave1CEmptyRunIDDoesNotFallbackToLegacySentinel(t *testing.T) {
	if rc, ok := ParseColabExitSentinelForRun("ok\nGRAFT_EXIT_CODE=0\n", ""); ok || rc != -1 {
		t.Fatalf("ParseColabExitSentinelForRun empty runID = (%d, %v), want (-1, false)", rc, ok)
	}
}
