package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/telemetry"
)

func TestIPCConnRoundTripAndSizeLimit(t *testing.T) {
	var buf bytes.Buffer
	ipc := NewIPCConn(&buf, &buf)
	want := WorkerFrame{Type: "hello", ProtocolVersion: IPCProtocolVersion, BinarySHA256: "abc123", PID: 42}
	if err := ipc.Send(want); err != nil {
		t.Fatalf("Send: %v", err)
	}
	got, err := ipc.Recv()
	if err != nil {
		t.Fatalf("Recv: %v", err)
	}
	if got.Type != want.Type || got.BinarySHA256 != want.BinarySHA256 || got.PID != want.PID {
		t.Fatalf("mismatch: got=%+v want=%+v", got, want)
	}
	oversize := WorkerFrame{Type: "status", RunState: strings.Repeat("x", MaxIPCFrameBytes)}
	if err := ipc.Send(oversize); err == nil {
		t.Fatal("expected oversized NDJSON frame error")
	}
}

func TestRedactedStderrRing(t *testing.T) {
	red := telemetry.NewRedactor()
	sec := "super_secret_" + "value_999999"
	red.RegisterSecret(sec)
	ring := NewRedactedStderrRing(128, red)
	_, _ = ring.Write([]byte("prefix " + sec + " suffix"))
	out := ring.String()
	if strings.Contains(out, sec) {
		t.Fatalf("stderr ring leaked secret: %q", out)
	}
}

func TestSupervisorCrashLoopBreakerAndDegradedBeacon(t *testing.T) {
	var beaconCalls atomic.Int32
	var fatalAuth atomic.Bool
	var wantState atomic.Value
	wantState.Store(string(protocol.RunStateCrashLoop))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/heartbeat" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req protocol.AgentHeartbeatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		exp, _ := wantState.Load().(string)
		if !req.BeaconMode || string(req.RunState) != exp {
			t.Errorf("expected beacon_mode=true state=%s, got %+v", exp, req)
		}
		beaconCalls.Add(1)
		if fatalAuth.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_token"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer srv.Close()

	stateDir := t.TempDir()
	tokPath := filepath.Join(stateDir, "agent.token")
	if err := os.WriteFile(tokPath, []byte("gagt1_"+"beacon_tok"+"123456\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sup := NewSupervisor(SupervisorConfig{
		ConsoleURL:     srv.URL,
		TokenFile:      tokPath,
		StateDir:       stateDir,
		Version:        "1.3.0",
		BeaconInterval: 40 * time.Millisecond,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	sup.runDegradedBeaconUntilSignal(ctx, protocol.RunStateCrashLoop)
	if beaconCalls.Load() < 2 {
		t.Fatalf("expected >=2 beacon POST calls, got %d", beaconCalls.Load())
	}

	// Fatal 401 stops beacon loop immediately.
	wantState.Store(string(protocol.RunStateAuthRequired))
	fatalAuth.Store(true)
	beaconCalls.Store(0)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel2()
	sup.runDegradedBeaconUntilSignal(ctx2, protocol.RunStateAuthRequired)
	if beaconCalls.Load() != 1 {
		t.Fatalf("expected fatal 401 to stop beacon loop after 1 attempt, got %d", beaconCalls.Load())
	}
}
