package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/toolspec"
)

func TestActivityStoreRecoversFromCorruptSQLite(t *testing.T) {
	logsDir := t.TempDir()
	dbPath := filepath.Join(logsDir, auditDBFileName)
	if err := os.WriteFile(dbPath, []byte("corrupted-sqlite-bytes-rfc0019"), 0o600); err != nil {
		t.Fatal(err)
	}
	act, err := NewActivityStore(logsDir, LoggingConfig{}, nil)
	if err != nil {
		t.Fatalf("NewActivityStore must quarantine and reopen cleanly, got err=%v", err)
	}
	defer func() { _ = act.Close() }()
	if !act.WasDBQuarantined() {
		t.Fatal("expected WasDBQuarantined() == true")
	}
	entries, _ := os.ReadDir(logsDir)
	foundCorrupt := false
	for _, e := range entries {
		if strings.Contains(e.Name(), ".corrupt.") {
			foundCorrupt = true
		}
	}
	if !foundCorrupt {
		t.Fatalf("expected .corrupt.* backup in %s, got %v", logsDir, entries)
	}
	if err := act.RecordOperation(OperationRecord{Event: "agent_start", Status: "ok"}); err != nil {
		t.Fatalf("RecordOperation on recreated DB failed: %v", err)
	}
}

func TestClassifiedHostErrorIncludesHintAndLocalAPIEndpoints(t *testing.T) {
	ce := &ClassifiedHostError{
		Err: tools.ErrGitHubAPI,
		Failure: toolspec.FailureInfo{
			Domain:     toolspec.DomainGitHub,
			ErrorClass: toolspec.ErrClassAuthInvalid,
			Hint:       "rotate or re-enter the token",
		},
	}
	if !strings.Contains(ce.Error(), "rotate or re-enter") || !errors.Is(ce, tools.ErrGitHubAPI) {
		t.Fatalf("unexpected ClassifiedHostError formatting: %q", ce.Error())
	}

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "agent.json")
	dataDir := filepath.Join(tmp, "data")
	stateDir := filepath.Join(dataDir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.DataDir = dataDir
	cfg.ConsoleURL = "http://127.0.0.1:9999"
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	_ = AppendIncidentRing(filepath.Join(stateDir, incidentFallbackFileName), protocol.AgentIncident{
		ID:          "inc_local_api_1",
		OccurredAt:  time.Now().UTC(),
		Source:      "supervisor",
		Kind:        "crash",
		Severity:    "error",
		SummaryCode: "worker_crashed",
	})
	gitStore, err := NewGitHostStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	apiTok := "local_api_tok_" + "0123456789abcdef"
	srv, err := NewLocalAPIServer(cfgPath, apiTok, "1.3.0", false, gitStore)
	if err != nil {
		t.Fatal(err)
	}
	var restarted atomic.Bool
	srv.SetWorkerRestartHandler(func() error {
		restarted.Store(true)
		return nil
	})
	h := srv.Handler()

	// GET /local/v1/incidents
	req := httptest.NewRequest(http.MethodGet, "/local/v1/incidents?limit=10", nil)
	req.Header.Set("Authorization", "Bearer "+apiTok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "inc_local_api_1") {
		t.Fatalf("unexpected /local/v1/incidents response: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// POST /local/v1/worker/restart
	req2 := httptest.NewRequest(http.MethodPost, "/local/v1/worker/restart", nil)
	req2.Header.Set("Authorization", "Bearer "+apiTok)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || !restarted.Load() {
		t.Fatalf("unexpected /local/v1/worker/restart response: code=%d restarted=%v body=%s", rec2.Code, restarted.Load(), rec2.Body.String())
	}
}

func TestBeaconHealthCodesAndAckDedup(t *testing.T) {
	var seenCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req protocol.AgentHeartbeatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		n := seenCalls.Add(1)
		if req.RunState == protocol.RunStateAuthRequired && len(req.HealthCodes) != 0 {
			t.Errorf("auth_required beacon must not emit worker-crash-loop: %+v", req.HealthCodes)
		}
		if n == 1 && len(req.RecentIncidents) != 1 {
			t.Errorf("expected 1 unacked incident on first beacon, got %d", len(req.RecentIncidents))
		}
		if n >= 2 && len(req.RecentIncidents) != 0 {
			t.Errorf("expected ACKed incident omitted on subsequent beacon, got %+v", req.RecentIncidents)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":                 true,
			"acked_incident_ids": []string{"inc_once_1"},
		})
	}))
	defer srv.Close()

	stateDir := t.TempDir()
	tokPath := filepath.Join(stateDir, "agent.token")
	if err := os.WriteFile(tokPath, []byte("gagt1_"+"beacon_ack"+"123456\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = AppendIncidentRing(filepath.Join(stateDir, incidentFallbackFileName), protocol.AgentIncident{
		ID:          "inc_once_1",
		OccurredAt:  time.Now().UTC(),
		Source:      "supervisor",
		Kind:        "auth",
		Severity:    "error",
		SummaryCode: "worker_exit_auth_fatal",
	})
	sup := NewSupervisor(SupervisorConfig{
		ConsoleURL:     srv.URL,
		TokenFile:      tokPath,
		StateDir:       stateDir,
		Version:        "1.3.0",
		BeaconInterval: 40 * time.Millisecond,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	sup.runDegradedBeaconUntilSignal(ctx, protocol.RunStateAuthRequired)
	if seenCalls.Load() < 2 {
		t.Fatalf("expected >=2 beacon calls to verify ACK dedup, got %d", seenCalls.Load())
	}
}

func TestSupervisorChildHelper(t *testing.T) {
	mode := os.Getenv("GRAFT_TEST_WORKER_MODE")
	if mode == "" {
		return
	}
	ipc := NewIPCConn(os.Stdin, os.Stdout)
	_ = ipc.Send(WorkerFrame{
		Type:            "hello",
		ProtocolVersion: IPCProtocolVersion,
		BinarySHA256:    "different-sha-for-skew-test",
		WorkerVersion:   "9.9.9-worker",
		PID:             os.Getpid(),
	})
	switch mode {
	case "exit78":
		os.Exit(ExitCodeAuthFatal)
	case "hang":
		// Stop reading/answering pings to trip Hang Watchdog.
		time.Sleep(10 * time.Second)
	case "rotate_and_exit0":
		newTok := "gagt1_" + "rotated_tok" + "987654"
		_ = ipc.Send(WorkerFrame{Type: "token_rotate_req", Seq: 1, Token: newTok})
		f, err := ipc.Recv()
		if err != nil || f.Type != "token_rotate_ack" || !f.OK {
			os.Exit(2)
		}
		os.Exit(0)
	}
}

func TestSupervisorRealChildProcessIPC(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Delegated token_rotate_req + binary-version-skew + clean exit 0.
	stateDir := t.TempDir()
	tokPath := filepath.Join(stateDir, "agent.token")
	if err := os.WriteFile(tokPath, []byte("gagt1_"+"initial_tok"+"123456\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GRAFT_TEST_WORKER_MODE", "rotate_and_exit0")
	sup := NewSupervisor(SupervisorConfig{
		Executable:       exe,
		WorkerSubcommand: []string{"-test.run=^TestSupervisorChildHelper$"},
		TokenFile:        tokPath,
		StateDir:         stateDir,
		Version:          "1.3.0",
		BinarySHA:        "expected-sha-123",
	})
	if err := sup.Run(context.Background()); err != nil {
		t.Fatalf("rotate_and_exit0 Run failed: %v", err)
	}
	if !sup.VersionSkew() {
		t.Fatal("expected VersionSkew() == true on mismatched BinarySHA256")
	}
	rawTok, _ := os.ReadFile(tokPath)
	if !strings.Contains(string(rawTok), "rotated_tok") {
		t.Fatalf("expected delegated rotated token written atomically, got %q", string(rawTok))
	}

	// 2. Exit code 78 marks auth_required and halts restarts (beacon enters).
	t.Setenv("GRAFT_TEST_WORKER_MODE", "exit78")
	sup78 := NewSupervisor(SupervisorConfig{
		Executable:       exe,
		WorkerSubcommand: []string{"-test.run=^TestSupervisorChildHelper$"},
		StateDir:         t.TempDir(),
		Version:          "1.3.0",
	})
	ctx78, cancel78 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel78()
	go func() {
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx78.Done():
				return
			case <-tick.C:
				if st := sup78.WorkerStatus(); st.State == "auth_required" && st.LastExitCode == ExitCodeAuthFatal {
					cancel78()
					return
				}
			}
		}
	}()
	_ = sup78.Run(ctx78)
	if st := sup78.WorkerStatus(); st.State != "auth_required" || st.LastExitCode != ExitCodeAuthFatal {
		t.Fatalf("expected auth_required/exit 78, got %+v", st)
	}

	// 3. Hang Watchdog kills unresponsive child worker.
	t.Setenv("GRAFT_TEST_WORKER_MODE", "hang")
	supHang := NewSupervisor(SupervisorConfig{
		Executable:       exe,
		WorkerSubcommand: []string{"-test.run=^TestSupervisorChildHelper$"},
		StateDir:         t.TempDir(),
		Version:          "1.3.0",
		HangPingInterval: 40 * time.Millisecond,
		HangTimeout:      120 * time.Millisecond,
		MaxRestarts:      1,
	})
	ctxHang, cancelHang := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelHang()
	_ = supHang.Run(ctxHang)
	if st := supHang.WorkerStatus(); st.HangCount < 1 || !st.CrashLoop {
		t.Fatalf("expected HangCount>=1 and CrashLoop=true after hang watchdog kill, got %+v", st)
	}
}
