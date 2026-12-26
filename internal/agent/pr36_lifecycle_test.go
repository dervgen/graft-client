package agent

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/graft-common/protocol"
)

func TestDependencyTrackerStopPreventsPostStopDelta(t *testing.T) {
	var fired atomic.Int32
	dt := NewDependencyTracker(nil)
	dt.SetDeltaHandler(func() {
		fired.Add(1)
	})
	dt.Stop()
	dt.RecordSuccess("github")
	if fired.Load() != 0 {
		t.Fatalf("expected zero delta callbacks after Stop, got %d", fired.Load())
	}
}

func TestPluginSupervisorReportFailureUsesLifecycleContext(t *testing.T) {
	origSteps := pluginBackoffSteps
	pluginBackoffSteps = []time.Duration{5 * time.Millisecond}
	defer func() { pluginBackoffSteps = origSteps }()

	sup := NewPluginSupervisor(NewPluginHost(nil), NewDependencyTracker(nil), nil)
	defer sup.Close()

	sup.mu.Lock()
	sup.entries["demo"] = &pluginSuperEntry{
		cfg:    PluginConfig{Enabled: true, Command: "nonexistent-graft-test-bin"},
		status: PluginRuntimeStatus{ID: "demo", State: "running"},
	}
	sup.mu.Unlock()

	callerCtx, cancel := context.WithCancel(context.Background())
	cancel() // already canceled request context
	sup.ReportFailure(callerCtx, "demo", errors.New("transport timeout"))

	// Wait briefly to confirm restart executes against supervisor's own baseCtx, not canceled callerCtx.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := sup.Statuses()
		if len(st) == 1 && st[0].State != "restarting" {
			if st[0].LastError != "" && st[0].LastError == context.Canceled.Error() {
				t.Fatalf("restart unexpectedly failed with caller's canceled context: %+v", st[0])
			}
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for supervised restart; statuses=%+v", sup.Statuses())
}

func TestHandleToolCallHonorsDeadlineUnixMS(t *testing.T) {
	r, err := NewRunner(Config{ConsoleURL: "http://127.0.0.1:1"}, "gagt1_test", "", stubDeadlineExec{}, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	if r.version != "dev" {
		t.Fatalf("expected default version 'dev', got %q", r.version)
	}
	past := time.Now().Add(-5 * time.Second).UnixMilli()
	gotCanceled := make(chan bool, 1)
	r.exec = stubDeadlineExec{onExec: func(ctx context.Context) {
		gotCanceled <- ctx.Err() != nil
	}}
	r.handleToolCall(context.Background(), protocol.CallRequest{
		CallID:         "call_deadline_1",
		Tool:           "list_files",
		DeadlineUnixMS: past,
	})
	select {
	case canceled := <-gotCanceled:
		if !canceled {
			t.Fatal("expected already-expired DeadlineUnixMS to yield canceled callCtx")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stub executor")
	}
}

type stubDeadlineExec struct {
	onExec func(ctx context.Context)
}

func (s stubDeadlineExec) Execute(ctx context.Context, _ protocol.CallRequest, _ func(stream, data string)) protocol.CallResult {
	if s.onExec != nil {
		s.onExec(ctx)
	}
	return protocol.CallResult{IsError: true, Text: "deadline"}
}

func (stubDeadlineExec) SandboxTier() protocol.SandboxTier     { return protocol.SandboxUnsandboxedTrusted }
func (stubDeadlineExec) Workspaces() []protocol.WorkspaceBrief { return nil }
func (stubDeadlineExec) RunningTaskIDs() []string              { return nil }
