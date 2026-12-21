package remoterun

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPRJ_ColabSessionGPUNameWrapperAndSweep(t *testing.T) {
	// 1. Session name containing "cpu"/"t4" must NOT override the actual GPU column.
	out := "graft-cpu-a1b2c3  T4  Running\ngraft-t4-d4e5f6  A100  Running\n[graft-l4-112233]  H100  Running\n"
	sessions, ok := parseColabSessionsVerified(out)
	if !ok || len(sessions) != 3 {
		t.Fatalf("parseColabSessionsVerified = (%+v, %v), want 3 sessions", sessions, ok)
	}
	want := map[string]string{
		"graft-cpu-a1b2c3": "T4",
		"graft-t4-d4e5f6":  "A100",
		"graft-l4-112233":  "H100",
	}
	for _, s := range sessions {
		if s.BaseModel != want[s.Name] {
			t.Fatalf("session %s BaseModel = %q, want %q", s.Name, s.BaseModel, want[s.Name])
		}
	}

	// 2. Wrapper script must not leak run_id in run_root prefix and must ensure trailing newline before sentinel.
	script, err := buildColabWrapperScriptWithArtifacts("run_deadbeef1234", false, "", false, "", "", ".", "auto", []string{"echo", "hi"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(script, `prefix=f"graft_{CFG['run_id']}_"`) {
		t.Fatal("wrapper script still exposes run_id in cwd run_root prefix")
	}
	if !strings.Contains(script, "ended_with_nl") {
		t.Fatal("wrapper script missing trailing newline guard before sentinel")
	}
	// Verify early exception before Popen still emits the sentinel without NameError on ended_with_nl.
	badSubScript, err := buildColabWrapperScriptWithArtifacts("run_deadbeef1234", false, "", false, "", "", "../escape", "auto", []string{"echo", "hi"})
	if err != nil {
		t.Fatal(err)
	}
	if pyBin, lErr := exec.LookPath("python3"); lErr == nil {
		cmd := exec.Command(pyBin, "-c", badSubScript)
		combined, _ := cmd.CombinedOutput()
		text := string(combined)
		if strings.Contains(text, "NameError") {
			t.Fatalf("wrapper raised NameError on early exception: %s", text)
		}
		if code, ok := ParseColabExitSentinelForRun(text, "run_deadbeef1234"); !ok || code != 1 {
			t.Fatalf("expected sentinel exit=1 on early exception, got (%d, %v): %s", code, ok, text)
		}
	}

	// 3. Startup sweeper cleans .graft-colab-clean-* and stale tmpDir/jobs/*.
	tmp := t.TempDir()
	store := &Store{tmpDir: filepath.Join(tmp, ".tmp")}
	jobsDir := filepath.Join(store.tmpDir, "jobs", "job_0123456789ab")
	if err := os.MkdirAll(jobsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cleanScript := filepath.Join(store.tmpDir, ".graft-colab-clean-xyz.py")
	if err := os.WriteFile(cleanScript, []byte("pass"), 0o600); err != nil {
		t.Fatal(err)
	}
	store.sweepOrphanedTempFiles()
	if _, err := os.Stat(cleanScript); !os.IsNotExist(err) {
		t.Fatal("expected .graft-colab-clean-* removed")
	}
	if _, err := os.Stat(filepath.Join(store.tmpDir, "jobs")); !os.IsNotExist(err) {
		t.Fatal("expected orphaned tmpDir/jobs removed")
	}

	// 4. ApplyColabLease returns ctx.Err() directly when already canceled.
	store.colabBinary = "/bin/true"
	store.maxColabTTL = 2 * time.Hour
	store.defaultColabIdleTTL = 10 * time.Minute
	store.colabAccounts = map[string]colabAccountRecord{
		"ca_1": {Summary: ColabAccountSummary{ID: "ca_1", Alias: "acc1", Status: StatusVerified, AllowedGPUs: []string{"T4"}, MaxTotalSessions: 1, MaxSameGPU: 1}},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.ApplyColabLease(ctx, ApplyColabInput{Accelerator: "T4"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("ApplyColabLease canceled err = %v, want context.Canceled", err)
	}
}
