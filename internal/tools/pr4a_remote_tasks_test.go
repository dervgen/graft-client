package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestPR4aReserveWithSourceCrossToolConflict(t *testing.T) {
	tm := newTaskManager(time.Minute, 16)
	_, cancel := context.WithCancel(context.Background())
	defer cancel()

	sshTask, busyID, busyTask, err := tm.reserveWithConflict("ssh:dev1:ws_a", "ws_a", []string{"go", "test"}, cancel, false)
	if err != nil || busyID != "" || busyTask != nil {
		t.Fatalf("expected ssh reserve success, got busyID=%q err=%v", busyID, err)
	}
	defer tm.Complete(sshTask, commandExecResult{ExitCode: 0}, nil)

	// Local run_command on ws_a must conflict with running ssh_exec sourced from ws_a.
	_, conflictID, conflictTask, err := tm.reserveWithConflict("ws_a", "ws_a", []string{"go", "test"}, cancel, false)
	if err != nil || conflictID != sshTask.id || conflictTask != sshTask {
		t.Fatalf("expected local conflict against ssh task %q, got id=%q task=%v err=%v", sshTask.id, conflictID, conflictTask, err)
	}
	if msg := busyTaskMessage("ws_a", conflictID, conflictTask); !strings.Contains(msg, "ssh task") || !strings.Contains(msg, "task_cancel") {
		t.Fatalf("expected ssh task and task_cancel hint in busy message, got %q", msg)
	}

	// Colab exec on ws_a must also conflict with running ssh_exec sourced from ws_a.
	_, colabBusyID, colabBusyTask, err := tm.reserveWithConflict("colab:cl_1:ws_a", "ws_a", []string{"pytest"}, cancel, false)
	if err != nil || colabBusyID != sshTask.id || colabBusyTask != sshTask {
		t.Fatalf("expected colab conflict against ssh task %q, got id=%q err=%v", sshTask.id, colabBusyID, err)
	}
}

func TestPR4aRemoteStatusKillEnforcesSourceWSIDAndColabMode(t *testing.T) {
	reg := workspace.NewRegistry()
	wsDirA := t.TempDir()
	wsDirB := t.TempDir()
	wsDirRO := t.TempDir()
	for _, ws := range []workspace.Workspace{
		{ID: "ws_a", Root: wsDirA, Mode: workspace.ModeExec, Repo: "org/a", ExpiresAt: time.Now().Add(time.Hour)},
		{ID: "ws_b", Root: wsDirB, Mode: workspace.ModeExec, Repo: "org/b", ExpiresAt: time.Now().Add(time.Hour)},
		{ID: "ws_ro", Root: wsDirRO, Mode: workspace.ModeRead, Repo: "org/ro", ExpiresAt: time.Now().Add(time.Hour)},
	} {
		if err := reg.Register(ws); err != nil {
			t.Fatal(err)
		}
	}

	fake := &fakeRemoteRunner{
		sshTargets: []remoterun.SSHTargetSummary{{ID: "dev1", Host: "10.0.0.1", User: "dev", OS: "linux", IsDefault: true}},
		colabResult: remoterun.ListColabResult{
			ColabAvailable: true,
			Accounts:       []remoterun.ColabAccountSummary{{ID: "ca_1"}},
		},
		sshOutput: "ok",
	}
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:        reg,
		RemoteRunner:    fake,
		MaxMode:         workspace.ModeExec,
		Capabilities:    toolspec.CapabilityPolicy{AllowMCPSSH: true, AllowMCPColab: true},
		UnsafeNoSandbox: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	// colab_apply must reject missing workspace and read-only workspace.
	if res := execSvc.Execute(context.Background(), "colab_apply", map[string]any{
		"workspace_id": "ws_missing",
		"accelerator":  "T4",
	}, workspace.ModeExec); !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeWSNotFound {
		t.Fatalf("expected colab_apply missing workspace error, got %+v", res)
	}
	if res := execSvc.Execute(context.Background(), "colab_apply", map[string]any{
		"workspace_id": "ws_ro",
		"accelerator":  "T4",
	}, workspace.ModeExec); !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied {
		t.Fatalf("expected colab_apply read-only denial, got %+v", res)
	}

	// Detached ssh_run_task task bound to ws_a cannot be queried/killed via ws_b or empty workspace_id.
	start := execSvc.Execute(context.Background(), "ssh_run_task", map[string]any{
		"target_id":    "dev1",
		"workspace_id": "ws_a",
		"category":     "check",
		"argv":         []any{"go", "version"},
		"wait_seconds": 0,
	}, workspace.ModeExec)
	if start.IsError {
		t.Fatalf("unexpected ssh_run_task start error: %s", start.Text)
	}
	var started struct {
		TaskID string `json:"task_id"`
	}
	if err := json.Unmarshal([]byte(start.Text), &started); err != nil || started.TaskID == "" {
		t.Fatalf("failed to parse task_id from %s: %v", start.Text, err)
	}

	for _, wrongWS := range []string{"ws_b", ""} {
		if st := execSvc.Execute(context.Background(), "task_status", map[string]any{
			"runner":       "ssh",
			"workspace_id": wrongWS,
			"task_id":      started.TaskID,
		}, workspace.ModeExec); !st.IsError || st.Telemetry.ErrorCode != toolspec.ErrCodeNotFound {
			t.Fatalf("expected status denial for wrong workspace %q, got %+v", wrongWS, st)
		}
		if kl := execSvc.Execute(context.Background(), "task_cancel", map[string]any{
			"runner":       "ssh",
			"workspace_id": wrongWS,
			"task_id":      started.TaskID,
		}, workspace.ModeExec); !kl.IsError || kl.Telemetry.ErrorCode != toolspec.ErrCodeNotFound {
			t.Fatalf("expected kill denial for wrong workspace %q, got %+v", wrongWS, kl)
		}
	}

	okStatus := execSvc.Execute(context.Background(), "task_status", map[string]any{
		"runner":       "ssh",
		"workspace_id": "ws_a",
		"task_id":      started.TaskID,
	}, workspace.ModeExec)
	if okStatus.IsError {
		t.Fatalf("expected owner ws_a status check to succeed, got %s", okStatus.Text)
	}
}

func TestTaskManagerCancelAllNoWaitGroupRace(t *testing.T) {
	tm := newTaskManager(time.Minute, 16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 200 {
			_, cancel := context.WithCancel(context.Background())
			task, busyID, _, err := tm.reserveWithConflict("ws_race", "ws_race", []string{"go", "test"}, cancel, true)
			if err != nil {
				cancel()
				return
			}
			if busyID != "" {
				cancel()
				continue
			}
			if i%2 == 0 {
				tm.Abort(task)
			} else {
				go func(ct *commandTask, cf context.CancelFunc) {
					defer tm.finishWG(ct)
					defer cf()
					tm.Complete(ct, commandExecResult{ExitCode: 0}, nil)
				}(task, cancel)
			}
		}
	}()
	time.Sleep(time.Millisecond)
	tm.CancelAll()
	<-done
}
