package tools

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/workspace"
)

func TestExecutorRunningTaskIDs(t *testing.T) {
	var nilExec *Executor
	if ids := nilExec.RunningTaskIDs(); len(ids) != 0 {
		t.Fatalf("expected empty IDs for nil executor, got %v", ids)
	}

	reg := workspace.NewRegistry()
	now := time.Now().UTC()
	for _, id := range []string{"ws_a", "ws_b"} {
		if err := reg.Register(workspace.Workspace{
			ID:        id,
			Repo:      "repo-" + id,
			Branch:    "main",
			Root:      t.TempDir(),
			Mode:      workspace.ModeExec,
			Kind:      workspace.KindSession,
			CreatedAt: now,
			ExpiresAt: now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("register %s: %v", id, err)
		}
	}

	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeExec})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	if ids := execSvc.RunningTaskIDs(); len(ids) != 0 {
		t.Fatalf("expected no running tasks initially, got %v", ids)
	}

	_, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	_, cancelB := context.WithCancel(context.Background())
	defer cancelB()

	taskA, busyA, err := execSvc.tasks.ReserveWithSource("ws_a", "ws_a", []string{"sleep", "5"}, cancelA)
	if err != nil || busyA != "" {
		t.Fatalf("reserve ws_a: busy=%q err=%v", busyA, err)
	}
	taskB, busyB, err := execSvc.tasks.ReserveWithSource("ws_b", "ws_b", []string{"sleep", "5"}, cancelB)
	if err != nil || busyB != "" {
		t.Fatalf("reserve ws_b: busy=%q err=%v", busyB, err)
	}

	want := []string{taskA.id, taskB.id}
	slices.Sort(want)
	got := execSvc.RunningTaskIDs()
	if !slices.Equal(got, want) {
		t.Fatalf("RunningTaskIDs() = %v, want %v", got, want)
	}

	execSvc.tasks.Complete(taskA, commandExecResult{ExitCode: 0}, nil)
	got = execSvc.RunningTaskIDs()
	if !slices.Equal(got, []string{taskB.id}) {
		t.Fatalf("after completing taskA: got %v, want [%s]", got, taskB.id)
	}

	execSvc.tasks.Complete(taskB, commandExecResult{ExitCode: 0}, nil)
	if got := execSvc.RunningTaskIDs(); len(got) != 0 {
		t.Fatalf("after completing all tasks: got %v, want empty", got)
	}
}
