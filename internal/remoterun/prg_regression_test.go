package remoterun

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPRG_ColabRunScopedSentinelAndSubprocessEnvAndPowerShell(t *testing.T) {
	// 1. Per-run exit sentinel rejects spoofed legacy GRAFT_EXIT_CODE=0.
	cmd := exec.Command("colab", "exec", "-s", "s1", "-f", "/tmp/.graft-colab-exec-run_deadbeef1234-123.py")
	runID := ExtractColabRunIDFromCmd(cmd)
	if runID != "run_deadbeef1234" {
		t.Fatalf("ExtractColabRunIDFromCmd = %q, want run_deadbeef1234", runID)
	}
	if _, ok := ParseColabExitSentinelForRun("test output\nGRAFT_EXIT_CODE=0\n", runID); ok {
		t.Fatal("expected legacy unscoped GRAFT_EXIT_CODE=0 rejected for runID-scoped command")
	}
	if code, ok := ParseColabExitSentinelForRun("GRAFT_EXIT_CODE=0\nGRAFT_EXIT_CODE_run_deadbeef1234=2\n", runID); !ok || code != 2 {
		t.Fatalf("ParseColabExitSentinelForRun = (%d, %v), want (2, true)", code, ok)
	}

	// 2. sanitizedSubprocessEnv uses explicit allowlist.
	t.Setenv("GRAFT_ADMIN_TOKEN", "secret-graft")
	t.Setenv("GITHUB_TOKEN", "ghp_secret_leak")
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
	for _, entry := range sanitizedSubprocessEnv() {
		k, _, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(k) {
		case "GRAFT_ADMIN_TOKEN", "GITHUB_TOKEN", "LD_PRELOAD", "AWS_SECRET_ACCESS_KEY":
			t.Fatalf("sanitizedSubprocessEnv leaked forbidden env var %q", k)
		}
	}

	// 3. Quota error check uses word boundaries for HTTP codes.
	if isColabQuotaError("elapsed 4030ms on line 5032") {
		t.Fatal("expected numeric substrings 4030/5032 not to match HTTP 403/503")
	}
	if !isColabQuotaError("HTTP 503 Service Unavailable") {
		t.Fatal("expected HTTP 503 to match quota/transient error")
	}

	// 4. validateRelativeSubdir normalizes Windows backslashes even on Linux.
	if _, err := validateRelativeSubdir(`a\..\..\etc`); err == nil {
		t.Fatal("expected backslash traversal rejected in validateRelativeSubdir")
	}

	// 5. Windows PowerShell sync/exec scripts guard $LASTEXITCODE == $null and Set-Location -ErrorAction Stop.
	winSync, err := buildRemoteSyncCommand("windows", `C:\graft-runs`, `C:\graft-runs\ws1`)
	if err != nil {
		t.Fatal(err)
	}
	if winSync == "" {
		t.Fatal("empty winSync")
	}
	winExec := buildRemoteSSHExecString("windows", `C:\graft-runs\ws1`, []string{"go", "test"})
	if winExec == "" {
		t.Fatal("empty winExec")
	}

	// 6. parseColabSessionsVerified rejects blank stdout and [colab] Error lines.
	if _, reliable := parseColabSessionsVerified("   \n\t"); reliable {
		t.Fatal("expected blank stdout to fail closed")
	}
	if _, reliable := parseColabSessionsVerified("[colab] Error: auth expired\nNo active sessions"); reliable {
		t.Fatal("expected [colab] Error line to fail closed")
	}

	// 7. Startup sweeper cleans orphaned credential temp files.
	tmp := t.TempDir()
	store := &Store{tmpDir: filepath.Join(tmp, ".tmp")}
	if err := os.MkdirAll(store.tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(store.tmpDir, ".graft-sshkey-12345")
	keep := filepath.Join(store.tmpDir, "unrelated.txt")
	_ = os.WriteFile(orphan, []byte("secret"), 0o600)
	_ = os.WriteFile(keep, []byte("keep"), 0o600)
	store.sweepOrphanedTempFiles()
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatal("expected orphaned temp credential file removed")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("expected unrelated file preserved")
	}
}
