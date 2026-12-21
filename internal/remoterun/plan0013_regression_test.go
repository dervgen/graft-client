package remoterun

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"
)

func decodeUTF16LEBase64(t *testing.T, encoded string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode UTF-16LE base64: %v", err)
	}
	if len(raw)%2 != 0 {
		t.Fatalf("expected even byte length for UTF-16LE, got %d", len(raw))
	}
	u16 := make([]uint16, len(raw)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(raw[i*2:])
	}
	return string(utf16.Decode(u16))
}

func TestPlan0013_ColabParsingAndSafetyHelpers(t *testing.T) {
	// Unparseable, misleading, malformed JSON, and ambiguous text must fail closed (reliable=false).
	for _, raw := range []string{
		"unexpected table format garbage",
		`[{}]`,
		`[{"session_id":"x"}]`,
		`[{"name":"s1","accelerator":"T4"},`,
		"WARNING: there are no active sessions yet? Check config",
		"deprecated T4 flag; use --gpu instead",
		"col1 | col2",
		"graft-foo missing",
	} {
		if sessions, reliable := parseColabSessionsVerified(raw); reliable {
			t.Errorf("parseColabSessionsVerified(%q) = (reliable=true, %v), want reliable=false", raw, sessions)
		}
	}

	if sessions, reliable := parseColabSessionsVerified("No active sessions"); !reliable || len(sessions) != 0 {
		t.Fatalf("expected 'No active sessions' to be reliable empty, got reliable=%v sessions=%v", reliable, sessions)
	}
	if sessions, reliable := parseColabSessionsVerified("[]"); !reliable || len(sessions) != 0 {
		t.Fatalf("expected JSON '[]' to be reliable empty, got reliable=%v sessions=%v", reliable, sessions)
	}
	// Duplicate JSON session rows must be deduplicated cleanly.
	if sessions, reliable := parseColabSessionsVerified(`[{"name":"s1","accelerator":"T4"},{"name":"s1","accelerator":"T4"}]`); !reliable || len(sessions) != 1 || sessions[0].BaseModel != "T4" {
		t.Fatalf("expected deduped JSON session row parsed, got reliable=%v sessions=%v", reliable, sessions)
	}
	if sessions, reliable := parseColabSessionsVerified("graft-acc1-abc123  T4  Running"); !reliable || len(sessions) != 1 {
		t.Fatalf("expected parsed row to be reliable, got reliable=%v sessions=%v", reliable, sessions)
	}
	if sessions, reliable := parseColabSessionsVerified("[s2] Running on L4"); !reliable || len(sessions) != 1 || sessions[0].BaseModel != "L4" {
		t.Fatalf("expected bracket session row parsed, got reliable=%v sessions=%v", reliable, sessions)
	}
	if sessions, reliable := parseColabSessionsVerified("s3 | active | unknown-hw"); !reliable || len(sessions) != 1 || sessions[0].BaseModel != "UNKNOWN" {
		t.Fatalf("expected pipe session row with UNKNOWN GPU parsed, got reliable=%v sessions=%v", reliable, sessions)
	}

	for _, tc := range []struct {
		in   string
		want float64
	}{
		{`{"balance": 88.25}`, 88.25},
		{`{"balance": "12.5"}`, 12.5},
		{`{"cu_balance": 12.5}`, 12.5},
		{`{"compute_units": "7.75"}`, 7.75},
		{`{"remaining": 3.0}`, 3.0},
	} {
		got := ParseColabUsageCU(tc.in)
		if got == nil || *got != tc.want {
			t.Errorf("ParseColabUsageCU(%s) = %v, want %v", tc.in, got, tc.want)
		}
	}
	// Valid JSON object without known balance field must NOT fall through to regex scanning.
	for _, raw := range []string{
		`{"unrelated": "text"}`,
		`{"used": 50, "note": "balance: 99"}`,
		`{"balance": "NaN"}`,
		`{"balance": "Inf"}`,
	} {
		if got := ParseColabUsageCU(raw); got != nil {
			t.Errorf("ParseColabUsageCU(%s) = %v, want nil", raw, *got)
		}
	}

	s := &Store{colabBinary: ""}
	if err := s.stopColabSessionBestEffort(context.Background(), colabAccountRecord{}, "graft-test"); err == nil {
		t.Fatal("expected error when colab binary is missing during teardown")
	}

	script, err := buildColabWrapperScript("r1", false, "", "repo", ".", "auto", []string{"python3", "-c", "print('hi')"})
	if err != nil {
		t.Fatalf("buildColabWrapperScript: %v", err)
	}
	const prefix = `CFG = json.loads(base64.b64decode("`
	idx := strings.Index(script, prefix)
	if idx < 0 {
		t.Fatalf("expected base64-encoded CFG in wrapper script:\n%s", script)
	}
	rest := script[idx+len(prefix):]
	end := strings.Index(rest, `"`)
	if end < 0 {
		t.Fatal("unterminated base64 literal in wrapper script")
	}
	decoded, err := base64.StdEncoding.DecodeString(rest[:end])
	if err != nil {
		t.Fatalf("decode wrapper CFG base64: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(decoded, &parsed); err != nil {
		t.Fatalf("unmarshal wrapper CFG: %v", err)
	}
	if parsed["run_id"] != "r1" {
		t.Fatalf("unexpected run_id %v", parsed["run_id"])
	}
}

func TestPlan0013_ColabFailClosedUsageUnknownGPUAndUnreliableRelease(t *testing.T) {
	dir := t.TempDir()
	minCU := 1.0
	maxSame := 1
	maxTotal := 4
	usageOut := "unparseable garbage"
	sessionsSeq := []string{"no active sessions"}
	sessionsIdx := 0

	store, err := NewStore(StoreConfig{
		DataDir:          dir,
		MasterKey:        strings.Repeat("ef", 32),
		ColabBinary:      "/bin/true",
		AllowLoopbackSSH: true,
		CommandRunner: func(_ context.Context, _ []string, _ []byte, _ string, args ...string) ([]byte, []byte, int, error) {
			joined := strings.Join(args, " ")
			switch {
			case strings.Contains(joined, " sessions"):
				out := sessionsSeq[len(sessionsSeq)-1]
				if sessionsIdx < len(sessionsSeq) {
					out = sessionsSeq[sessionsIdx]
					sessionsIdx++
				}
				return []byte(out), nil, 0, nil
			case strings.Contains(joined, " usage"):
				return []byte(usageOut), nil, 0, nil
			case strings.Contains(joined, " new"):
				return []byte(`{"session":"graft-pool-1"}`), nil, 0, nil
			case strings.Contains(joined, " stop"):
				return []byte("stopped"), nil, 0, nil
			default:
				return nil, nil, 0, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	_, err = store.AddColabAccount(AddColabAccountInput{
		Alias:            "pool",
		AuthMode:         "adc",
		CredentialsJSON:  `{"type":"authorized_user","refresh_token":"tok-p13"}`,
		MinCUReserve:     &minCU,
		MaxSameGPU:       maxSame,
		MaxTotalSessions: maxTotal,
		IsDefault:        true,
	})
	if err != nil {
		t.Fatalf("AddColabAccount: %v", err)
	}

	// 1. Unparseable usage with MinCUReserve > 0 must fail closed.
	if _, err := store.ApplyColabLease(context.Background(), ApplyColabInput{Accelerator: "T4"}); err == nil {
		t.Fatal("expected ApplyColabLease to fail closed when usage output is unparseable")
	}

	// 2. Unparseable sessions output must fail closed on allocation.
	usageOut = `{"balance": 20.0}`
	sessionsSeq = []string{"corrupted table garbage"}
	sessionsIdx = 0
	if _, err := store.ApplyColabLease(context.Background(), ApplyColabInput{Accelerator: "T4"}); err == nil {
		t.Fatal("expected ApplyColabLease to fail closed when sessions output is unparseable")
	}

	// 3. UNKNOWN GPU row must conservatively count toward MaxSameGPU=1.
	sessionsSeq = []string{"graft-pool-mystery | active | MysteryChip"}
	sessionsIdx = 0
	if _, err := store.ApplyColabLease(context.Background(), ApplyColabInput{Accelerator: "T4"}); err == nil {
		t.Fatal("expected ApplyColabLease to block when UNKNOWN GPU session hits MaxSameGPU")
	}

	// 4. Clean lease succeeds; release check #1 sees active session, stop returns ok,
	// and check #2 returns unreliable output -> must NOT clear stillActiveAfterCheck.
	sessionsSeq = []string{"no active sessions"}
	sessionsIdx = 0
	lease, err := store.ApplyColabLease(context.Background(), ApplyColabInput{Accelerator: "T4"})
	if err != nil {
		t.Fatalf("expected clean ApplyColabLease to succeed, got %v", err)
	}
	sessionsSeq = []string{
		lease.SessionName + "  T4  Running",
		"corrupted non-table output without marker",
	}
	sessionsIdx = 0
	rel, relErr := store.ReleaseColabLease(context.Background(), lease.ID)
	if rel.VerifiedStopped {
		t.Fatalf("expected VerifiedStopped=false on unparseable sessions output, got rel=%+v err=%v", rel, relErr)
	}
	if rel.Lease.Status != LeaseError {
		t.Fatalf("expected LeaseError on unverified release, got %s", rel.Lease.Status)
	}
	if relErr == nil || !strings.Contains(relErr.Error(), "still appears active") {
		t.Fatalf("expected release error to preserve active-session warning when re-check is unreliable, got %v", relErr)
	}
}

func TestPlan0013_BuildRemoteSyncCommandAtomicSwap(t *testing.T) {
	baseDir := "/tmp/graft-test-sync"
	dstDir := "/tmp/graft-test-sync/ws_1"
	if runtime.GOOS == "linux" {
		baseDir = t.TempDir()
		dstDir = filepath.Join(baseDir, "ws_1")
	}
	posixCmd, err := buildRemoteSyncCommand("linux", baseDir, dstDir)
	if err != nil {
		t.Fatalf("linux buildRemoteSyncCommand: %v", err)
	}

	if runtime.GOOS == "linux" {
		// Execute the REAL generated POSIX script with a failing mv wrapper to verify rollback
		// restores both a regular directory and a broken symlink.
		binDir := t.TempDir()
		realMV, err := exec.LookPath("mv")
		if err != nil {
			t.Fatalf("lookup mv: %v", err)
		}
		fakeMV := filepath.Join(binDir, "mv")
		wrapper := "#!/bin/sh\n" +
			"if [ \"$FAIL_STAGE_MV\" = \"1\" ]; then\n" +
			"  case \"$1\" in *.graft-stage.*) echo 'injected mv failure' >&2; exit 1;; esac\n" +
			"fi\n" +
			"exec " + realMV + " \"$@\"\n"
		if err := os.WriteFile(fakeMV, []byte(wrapper), 0o755); err != nil {
			t.Fatalf("write fake mv: %v", err)
		}

		// Case A: regular directory restored on failed stage->dst move.
		if err := os.MkdirAll(dstDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dstDir, "keep.txt"), []byte("original"), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", posixCmd)
		cmd.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"), "FAIL_STAGE_MV=1")
		var tarBuf strings.Builder
		tarCmd := exec.Command("tar", "-czf", "-", "-T", "/dev/null")
		tarCmd.Stdout = &tarBuf
		if err := tarCmd.Run(); err != nil {
			t.Fatalf("create empty tar.gz: %v", err)
		}
		cmd.Stdin = strings.NewReader(tarBuf.String())
		if out, err := cmd.CombinedOutput(); err == nil {
			t.Fatalf("expected POSIX sync script to fail on injected mv error, output:\n%s", out)
		}
		got, err := os.ReadFile(filepath.Join(dstDir, "keep.txt"))
		if err != nil || string(got) != "original" {
			t.Fatalf("expected original dst restored after failed swap, got content=%q err=%v", string(got), err)
		}

		// Case B: broken symlink restored on failed stage->dst move.
		if err := os.RemoveAll(dstDir); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/nonexistent/graft-target", dstDir); err != nil {
			t.Fatal(err)
		}
		cmdSym := exec.Command("sh", "-c", posixCmd)
		cmdSym.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"), "FAIL_STAGE_MV=1")
		cmdSym.Stdin = strings.NewReader(tarBuf.String())
		if out, err := cmdSym.CombinedOutput(); err == nil {
			t.Fatalf("expected POSIX sync script (symlink) to fail on injected mv error, output:\n%s", out)
		}
		target, err := os.Readlink(dstDir)
		if err != nil || target != "/nonexistent/graft-target" {
			t.Fatalf("expected broken symlink restored after failed swap, got target=%q err=%v", target, err)
		}
	}

	winCmd, err := buildRemoteSyncCommand("windows", `C:\graft-runs`, `C:\graft-runs\ws_1`)
	if err != nil {
		t.Fatalf("windows buildRemoteSyncCommand: %v", err)
	}
	const encFlag = "-EncodedCommand "
	idx := strings.Index(winCmd, encFlag)
	if idx < 0 {
		t.Fatalf("expected PowerShell -EncodedCommand, got: %s", winCmd)
	}
	psScript := decodeUTF16LEBase64(t, strings.TrimSpace(winCmd[idx+len(encFlag):]))
	for _, want := range []string{"-ErrorAction Stop", "try {", "catch {", "$old", "Move-Item -LiteralPath $old -Destination $dst"} {
		if !strings.Contains(psScript, want) {
			t.Errorf("expected decoded PowerShell sync script to contain %q, got:\n%s", want, psScript)
		}
	}

	if _, err := buildRemoteSyncCommand("linux", "/tmp/graft-runs", "/etc/passwd"); err == nil {
		t.Fatal("expected unsafe remote sync path to be rejected")
	}
}
