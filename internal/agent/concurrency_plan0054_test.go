package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

type concurrencyMockExecutor struct {
	execSem chan struct{}
	block   chan struct{}
	active  atomic.Int32
	maxSeen atomic.Int32
}

func (m *concurrencyMockExecutor) Execute(ctx context.Context, call protocol.CallRequest, _ func(string, string)) protocol.CallResult {
	cur := m.active.Add(1)
	defer m.active.Add(-1)
	for {
		prev := m.maxSeen.Load()
		if cur <= prev || m.maxSeen.CompareAndSwap(prev, cur) {
			break
		}
	}
	if call.Tool == "run_tests" {
		select {
		case m.execSem <- struct{}{}:
			defer func() { <-m.execSem }()
		default:
			return protocol.CallResult{
				Text:      "exec slots full",
				IsError:   true,
				ErrorCode: protocol.ErrorCode(toolspec.ErrCodeExecSlotsFull),
			}
		}
		select {
		case <-m.block:
		case <-ctx.Done():
			return protocol.CallResult{Text: "canceled", IsError: true}
		}
		return protocol.CallResult{Text: "exec_ok"}
	}
	if call.Tool == "slow_call" {
		select {
		case <-m.block:
		case <-ctx.Done():
			return protocol.CallResult{Text: "canceled", IsError: true}
		}
		return protocol.CallResult{Text: "slow_ok"}
	}
	return protocol.CallResult{Text: "read_ok"}
}

func (m *concurrencyMockExecutor) SandboxTier() protocol.SandboxTier {
	return protocol.SandboxLinuxBwrap
}
func (m *concurrencyMockExecutor) Workspaces() []protocol.WorkspaceBrief { return nil }
func (m *concurrencyMockExecutor) RunningTaskIDs() []string              { return nil }

func TestNEG054_03ConfigConcurrencyDefaultsAndValidation(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.MaxExecConcurrency != 4 {
		t.Fatalf("DefaultConfig().MaxExecConcurrency = %d, want 4", cfg.MaxExecConcurrency)
	}
	if cfg.MaxCallConcurrency != 0 {
		t.Fatalf("DefaultConfig().MaxCallConcurrency = %d, want 0 (auto)", cfg.MaxCallConcurrency)
	}
	if got := cfg.EffectiveMaxCallConcurrency(); got != 16 {
		t.Fatalf("EffectiveMaxCallConcurrency() with default exec=4 = %d, want 16", got)
	}

	// Auto-derivation scales with MaxExecConcurrency while honoring floor of 16.
	cfg.MaxExecConcurrency = 2
	if got := cfg.EffectiveMaxCallConcurrency(); got != 16 {
		t.Fatalf("EffectiveMaxCallConcurrency() with exec=2 = %d, want 16", got)
	}
	cfg.MaxExecConcurrency = 8
	if got := cfg.EffectiveMaxCallConcurrency(); got != 32 {
		t.Fatalf("EffectiveMaxCallConcurrency() with exec=8 = %d, want 32", got)
	}
	if err := ValidateConfig(cfg); err != nil {
		t.Fatalf("ValidateConfig(exec=8, call=0) unexpected error: %v", err)
	}

	// Explicit valid MaxCallConcurrency.
	cfg.MaxCallConcurrency = 24
	if err := ValidateConfig(cfg); err != nil {
		t.Fatalf("ValidateConfig(exec=8, call=24) unexpected error: %v", err)
	}
	if got := cfg.EffectiveMaxCallConcurrency(); got != 24 {
		t.Fatalf("EffectiveMaxCallConcurrency() explicit = %d, want 24", got)
	}

	// Fail-closed invalid values: negative, below min (8), above max (128), and < MaxExecConcurrency.
	invalidCases := []struct {
		name string
		exec int
		call int
	}{
		{name: "negative", exec: 4, call: -1},
		{name: "below_min", exec: 4, call: 4},
		{name: "above_max", exec: 4, call: 256},
		{name: "below_exec", exec: 16, call: 12},
	}
	for _, tc := range invalidCases {
		bad := DefaultConfig()
		bad.MaxExecConcurrency = tc.exec
		bad.MaxCallConcurrency = tc.call
		if err := ValidateConfig(bad); err == nil {
			t.Errorf("NEG-054-03(%s): expected ValidateConfig to reject exec=%d call=%d", tc.name, tc.exec, tc.call)
		}
	}

	// Verify tools.Executor defaults to 4 exec slots when MaxExecConcurrency is 0.
	execSvc, err := tools.NewExecutor(tools.ExecutorConfig{
		Registry: workspace.NewRegistry(),
	})
	if err != nil {
		t.Fatalf("tools.NewExecutor: %v", err)
	}
	defer execSvc.Close()
	if _, limit := execSvc.ExecSlots(); limit != 4 {
		t.Fatalf("tools.NewExecutor default ExecSlots limit = %d, want 4", limit)
	}
}

func TestNEG054_01ReadCallsNotStarvedWhenExecSlotsSaturated(t *testing.T) {
	var (
		mu      sync.Mutex
		results = make(map[string]protocol.CallResult)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/ack") {
			w.WriteHeader(http.StatusOK)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/result") {
			parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
			callID := parts[len(parts)-2]
			var res protocol.CallResult
			_ = json.NewDecoder(r.Body).Decode(&res)
			mu.Lock()
			results[callID] = res
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	exec := &concurrencyMockExecutor{
		execSem: make(chan struct{}, 4),
		block:   make(chan struct{}),
	}
	cfg := DefaultConfig()
	cfg.ConsoleURL = srv.URL
	runner, err := NewRunner(cfg, protocol.AgentTokenPrefix+"testtoken", "1.20.4", exec, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	if cap(runner.callSem) != 16 {
		t.Fatalf("default callSem cap = %d, want 16", cap(runner.callSem))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Saturate all 4 exec slots with blocking run_tests calls.
	for i := range 4 {
		runner.dispatchToolCall(ctx, protocol.CallRequest{
			CallID: fmt.Sprintf("call_exec_%02d", i),
			Tool:   "run_tests",
		}, srv.URL)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(exec.execSem) < 4 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(exec.execSem) != 4 {
		t.Fatalf("expected 4 saturated exec slots, got %d", len(exec.execSem))
	}

	// Dispatch 8 concurrent read-only calls while all 4 exec slots remain occupied.
	for i := range 8 {
		runner.dispatchToolCall(ctx, protocol.CallRequest{
			CallID: fmt.Sprintf("call_read_%02d", i),
			Tool:   "read_file",
		}, srv.URL)
	}
	// Also dispatch a 5th run_tests to confirm execSem still protects heavy execution.
	runner.dispatchToolCall(ctx, protocol.CallRequest{
		CallID: "call_exec_overflow",
		Tool:   "run_tests",
	}, srv.URL)

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := len(results)
		mu.Unlock()
		if done >= 9 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	for i := range 8 {
		id := fmt.Sprintf("call_read_%02d", i)
		res, ok := results[id]
		if !ok || res.IsError || res.Text != "read_ok" {
			mu.Unlock()
			t.Fatalf("NEG-054-01: read call %s failed under saturated execSem: ok=%v res=%+v", id, ok, res)
		}
	}
	overflow, ok := results["call_exec_overflow"]
	mu.Unlock()
	if !ok || !overflow.IsError || overflow.ErrorCode != protocol.ErrorCode(toolspec.ErrCodeExecSlotsFull) {
		t.Fatalf("NEG-054-01: 5th run_tests should hit execSem protection, got ok=%v res=%+v", ok, overflow)
	}

	close(exec.block)
	runner.callWG.Wait()
}

func TestNEG054_02BoundedCallQueueAbsorbsBurstsCancelsAndRejectsTimeout(t *testing.T) {
	var (
		mu      sync.Mutex
		results = make(map[string]protocol.CallResult)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/ack") {
			w.WriteHeader(http.StatusOK)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/result") {
			parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
			callID := parts[len(parts)-2]
			var res protocol.CallResult
			_ = json.NewDecoder(r.Body).Decode(&res)
			mu.Lock()
			results[callID] = res
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	exec := &concurrencyMockExecutor{
		execSem: make(chan struct{}, 2),
		block:   make(chan struct{}),
	}
	cfg := DefaultConfig()
	cfg.ConsoleURL = srv.URL
	runner, err := NewRunner(cfg, protocol.AgentTokenPrefix+"testtoken", "1.20.4", exec, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	// Narrow semaphore and wait timeout for fast deterministic testing.
	runner.callSem = make(chan struct{}, 2)
	runner.callWaitSem = make(chan struct{}, 2)
	runner.callQueueWait = 250 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Burst absorption: saturate both slots, queue a 3rd call, release slots after 60ms -> 3rd call succeeds.
	runner.callSem <- struct{}{}
	runner.callSem <- struct{}{}
	runner.dispatchToolCall(ctx, protocol.CallRequest{
		CallID: "call_burst_ok",
		Tool:   "read_file",
	}, srv.URL)
	time.Sleep(60 * time.Millisecond)
	<-runner.callSem
	<-runner.callSem

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		res, ok := results["call_burst_ok"]
		mu.Unlock()
		if ok {
			if res.IsError || res.Text != "read_ok" {
				t.Fatalf("NEG-054-02 burst call failed: %+v", res)
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if _, ok := results["call_burst_ok"]; !ok {
		mu.Unlock()
		t.Fatal("NEG-054-02: expected call_burst_ok to succeed after slot release")
	}
	mu.Unlock()

	// 2. Timeout + Cancel + Queue-overflow rejection while both slots stay saturated.
	runner.callSem <- struct{}{}
	runner.callSem <- struct{}{}

	runner.dispatchToolCall(ctx, protocol.CallRequest{
		CallID: "call_wait_timeout",
		Tool:   "read_file",
	}, srv.URL)
	runner.dispatchToolCall(ctx, protocol.CallRequest{
		CallID: "call_wait_cancel",
		Tool:   "read_file",
	}, srv.URL)
	// Wait queue capacity is 2 -> 3rd queued call must be rejected immediately as busy with in_use/limit detail.
	runner.dispatchToolCall(ctx, protocol.CallRequest{
		CallID: "call_queue_overflow",
		Tool:   "read_file",
	}, srv.URL)

	// Cancel call_wait_cancel immediately while it is waiting in the queue.
	if !runner.cancelCall("call_wait_cancel") {
		t.Fatal("NEG-054-02: expected cancelCall to cancel queued call_wait_cancel")
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		_, hasOverflow := results["call_queue_overflow"]
		_, hasTimeout := results["call_wait_timeout"]
		mu.Unlock()
		if hasOverflow && hasTimeout {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	<-runner.callSem
	<-runner.callSem
	runner.callWG.Wait()

	mu.Lock()
	defer mu.Unlock()
	for _, id := range []string{"call_queue_overflow", "call_wait_timeout"} {
		res, ok := results[id]
		if !ok || !res.IsError || res.ErrorCode != protocol.ErrCodeAgentDenied || !strings.Contains(res.Text, "2/2 active") {
			t.Fatalf("NEG-054-02(%s): want reject_busy with (2/2 active), got ok=%v res=%+v", id, ok, res)
		}
	}
	if res, exists := results["call_wait_cancel"]; exists {
		t.Fatalf("NEG-054-02: canceled queued call should not post busy rejection or run, got %+v", res)
	}
}
