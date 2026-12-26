package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestTaskStatusToolIsolationPagingAndRunners(t *testing.T) {
	reg := workspace.NewRegistry()
	now := time.Now().UTC()
	for _, ws := range []workspace.Workspace{
		{ID: "ws_exec_a", Repo: "repo-a", Branch: "main", Root: t.TempDir(), Mode: workspace.ModeExec, Kind: workspace.KindSession, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		{ID: "ws_exec_b", Repo: "repo-b", Branch: "main", Root: t.TempDir(), Mode: workspace.ModeExec, Kind: workspace.KindSession, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		{ID: "ws_base_exec", Repo: "repo-base", Branch: "main", Root: t.TempDir(), Mode: workspace.ModeExec, Kind: workspace.KindBaseline, Immutable: true, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		{ID: "ws_write_only", Repo: "repo-w", Branch: "main", Root: t.TempDir(), Mode: workspace.ModeWrite, Kind: workspace.KindSession, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
	} {
		if err := reg.Register(ws); err != nil {
			t.Fatalf("register %s: %v", ws.ID, err)
		}
	}

	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeExec})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	defer execSvc.Close()

	seedTask := func(taskKey, sourceWS, output string) string {
		t.Helper()
		_, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		task, busyID, err := execSvc.tasks.ReserveWithSource(taskKey, sourceWS, []string{"go", "test", "./..."}, cancel)
		if err != nil || busyID != "" {
			t.Fatalf("reserve %s: busy=%q err=%v", taskKey, busyID, err)
		}
		_, _ = task.outBuf.Write([]byte(output))
		execSvc.tasks.Complete(task, commandExecResult{ExitCode: 0, DurationMS: 42}, nil)
		return task.id
	}

	localID := seedTask("ws_exec_a", "ws_exec_a", "line1\nline2\nline3\n")
	sshWSID := seedTask("ssh:dev2:ws_base_exec", "ws_base_exec", "ssh-ok-output")
	colabStandaloneID := seedTask("colab:lease1:standalone", "", "colab-standalone-ok")

	// 1. Local task polled via auto and local, including paging.
	for _, runner := range []string{"auto", "local"} {
		res := execSvc.Execute(context.Background(), "task_status", map[string]any{
			"workspace_id": "ws_exec_a",
			"task_id":      localID,
			"runner":       runner,
			"offset_bytes": 6,
			"max_bytes":    5,
		}, workspace.ModeExec)
		if res.IsError {
			t.Fatalf("runner=%s unexpected error: %s", runner, res.Text)
		}
		if res.Telemetry.Action != "task_status" || res.Telemetry.Engine != "sandbox" {
			t.Fatalf("runner=%s unexpected telemetry: %+v", runner, res.Telemetry)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(res.Text), &doc); err != nil {
			t.Fatalf("decode task_status: %v", err)
		}
		if doc["output"] != "line2\nline3\n" || doc["status"] != "completed" || doc["next_offset"] != float64(18) {
			t.Fatalf("runner=%s unexpected doc: %+v", runner, doc)
		}
	}

	// 2. Cross-workspace isolation blocks polling another workspace's task.
	cross := execSvc.Execute(context.Background(), "task_status", map[string]any{
		"workspace_id": "ws_exec_b",
		"task_id":      localID,
	}, workspace.ModeExec)
	if !cross.IsError || cross.Telemetry.ErrorCode != toolspec.ErrCodeNotFound {
		t.Fatalf("expected E_NOT_FOUND for cross-workspace poll, got %+v", cross)
	}

	// 3. Mode ceilings enforce exec requirement.
	if readToken := execSvc.Execute(context.Background(), "task_status", map[string]any{
		"workspace_id": "ws_exec_a",
		"task_id":      localID,
	}, workspace.ModeRead); !readToken.IsError || readToken.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied {
		t.Fatalf("expected E_MODE_DENIED for read token, got %+v", readToken)
	}
	if writeWS := execSvc.Execute(context.Background(), "task_status", map[string]any{
		"workspace_id": "ws_write_only",
		"task_id":      localID,
	}, workspace.ModeExec); !writeWS.IsError || writeWS.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied {
		t.Fatalf("expected E_MODE_DENIED for write workspace, got %+v", writeWS)
	}

	// 4. Immutable exec baseline SSH task is readable via task_status; wrong/empty workspace rejected.
	sshRes := execSvc.Execute(context.Background(), "task_status", map[string]any{
		"workspace_id": "ws_base_exec",
		"task_id":      sshWSID,
		"runner":       "ssh",
	}, workspace.ModeExec)
	if sshRes.IsError || !strings.Contains(sshRes.Text, "ssh-ok-output") || sshRes.Telemetry.Engine != "ssh" {
		t.Fatalf("expected ssh baseline poll to succeed, got %+v", sshRes)
	}
	if wrongRunner := execSvc.Execute(context.Background(), "task_status", map[string]any{
		"workspace_id": "ws_base_exec",
		"task_id":      sshWSID,
		"runner":       "colab",
	}, workspace.ModeExec); !wrongRunner.IsError || wrongRunner.Telemetry.ErrorCode != toolspec.ErrCodeNotFound {
		t.Fatalf("expected E_NOT_FOUND for mismatched runner filter, got %+v", wrongRunner)
	}
	if missingWS := execSvc.Execute(context.Background(), "task_status", map[string]any{
		"task_id": sshWSID,
	}, workspace.ModeExec); !missingWS.IsError || missingWS.Telemetry.ErrorCode != toolspec.ErrCodeNotFound {
		t.Fatalf("expected E_NOT_FOUND when omitting workspace_id for workspace-bound ssh task, got %+v", missingWS)
	}

	// 5. Standalone Colab task works with empty workspace_id and rejects non-empty workspace_id.
	colabRes := execSvc.Execute(context.Background(), "task_status", map[string]any{
		"task_id": colabStandaloneID,
	}, workspace.ModeExec)
	if colabRes.IsError || !strings.Contains(colabRes.Text, "colab-standalone-ok") || colabRes.Telemetry.Engine != "colab" {
		t.Fatalf("expected standalone colab poll to succeed, got %+v", colabRes)
	}
	if wrongWS := execSvc.Execute(context.Background(), "task_status", map[string]any{
		"workspace_id": "ws_exec_a",
		"task_id":      colabStandaloneID,
	}, workspace.ModeExec); !wrongWS.IsError || wrongWS.Telemetry.ErrorCode != toolspec.ErrCodeNotFound {
		t.Fatalf("expected E_NOT_FOUND when passing workspace_id for standalone colab task, got %+v", wrongWS)
	}

	// 6. Invalid runner / local without workspace_id / negative offset fail with E_INVALID_PARAMS.
	for _, bad := range []map[string]any{
		{"task_id": localID, "runner": "local"},
		{"task_id": localID, "runner": "bogus"},
		{"workspace_id": "ws_exec_a", "task_id": localID, "offset_bytes": -1},
	} {
		res := execSvc.Execute(context.Background(), "task_status", bad, workspace.ModeExec)
		if !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams {
			t.Fatalf("args=%v expected E_INVALID_PARAMS, got %+v", bad, res)
		}
	}

	// 7. Unknown task_id and offset past EOF behavior.
	if unknown := execSvc.Execute(context.Background(), "task_status", map[string]any{
		"workspace_id": "ws_exec_a",
		"task_id":      "task_does_not_exist",
	}, workspace.ModeExec); !unknown.IsError || unknown.Telemetry.ErrorCode != toolspec.ErrCodeNotFound {
		t.Fatalf("expected E_NOT_FOUND for unknown task_id, got %+v", unknown)
	}
	eofRes := execSvc.Execute(context.Background(), "task_status", map[string]any{
		"workspace_id": "ws_exec_a",
		"task_id":      localID,
		"offset_bytes": 999,
	}, workspace.ModeExec)
	if eofRes.IsError {
		t.Fatalf("unexpected error for EOF offset: %s", eofRes.Text)
	}
	var eofDoc map[string]any
	if err := json.Unmarshal([]byte(eofRes.Text), &eofDoc); err != nil {
		t.Fatalf("decode eof doc: %v", err)
	}
	if eofDoc["output"] != "" || eofDoc["next_offset"] != float64(18) {
		t.Fatalf("unexpected EOF doc: %+v", eofDoc)
	}

	// 8. Failed task returns isError=true, E_CMD_NONZERO_EXIT, and error_summary in summary mode.
	_, failCancel := context.WithCancel(context.Background())
	t.Cleanup(failCancel)
	failTask, busyID, err := execSvc.tasks.ReserveWithSource("ws_exec_a", "ws_exec_a", []string{"go", "test", "./..."}, failCancel)
	if err != nil || busyID != "" {
		t.Fatalf("reserve fail task: busy=%q err=%v", busyID, err)
	}
	_, _ = failTask.outBuf.Write([]byte("--- FAIL: TestBoom (0.01s)\n    boom_test.go:10: expected 1 got 2\nFAIL\n"))
	execSvc.tasks.Complete(failTask, commandExecResult{ExitCode: 1, DurationMS: 12}, nil)
	failRes := execSvc.Execute(context.Background(), "task_status", map[string]any{
		"workspace_id": "ws_exec_a",
		"task_id":      failTask.id,
	}, workspace.ModeExec)
	if !failRes.IsError || failRes.Telemetry.ErrorCode != toolspec.ErrCodeCmdNonZeroExit {
		t.Fatalf("expected E_CMD_NONZERO_EXIT for failed task, got %+v", failRes)
	}
	if !strings.Contains(failRes.Text, "error_summary") {
		t.Fatalf("expected error_summary on failed summary response, got %s", failRes.Text)
	}

	// 9. Detached running task messages include exact task_status args (workspace_id + runner when needed).
	_, runCancel := context.WithCancel(context.Background())
	t.Cleanup(runCancel)
	runTask, busyID, err := execSvc.tasks.ReserveWithSource("ws_exec_a", "ws_exec_a", []string{"sleep", "5"}, runCancel)
	if err != nil || busyID != "" {
		t.Fatalf("reserve running task: busy=%q err=%v", busyID, err)
	}
	localMsg := taskStatusResultRedacted("ws_exec_a", runTask, runTask.snapshot(), true, -1, maxTaskOutputPageLen, "run_command", "", nil).Text
	if !strings.Contains(localMsg, `task_status(workspace_id=\"ws_exec_a\", task_id=\"`+runTask.id+`\")`) {
		t.Fatalf("local detached hint missing workspace_id/task_id: %s", localMsg)
	}
	sshMsg := taskStatusResultRedacted("ws_base_exec", &commandTask{sourceWSID: "ws_base_exec", outBuf: newTaskOutputBuffer()}, taskSnapshot{ID: sshWSID, Status: taskStatusRunning}, true, -1, maxTaskOutputPageLen, "ssh_exec", "", nil).Text
	if !strings.Contains(sshMsg, `runner='ssh'`) || !strings.Contains(sshMsg, `workspace_id=\"ws_base_exec\"`) {
		t.Fatalf("ssh detached hint missing workspace_id/runner: %s", sshMsg)
	}
	standaloneMsg := taskStatusResultRedacted("standalone", &commandTask{sourceWSID: "", outBuf: newTaskOutputBuffer()}, taskSnapshot{ID: colabStandaloneID, Status: taskStatusRunning}, true, -1, maxTaskOutputPageLen, "colab_exec", "", nil).Text
	if !strings.Contains(standaloneMsg, `runner='colab'`) || strings.Contains(standaloneMsg, `workspace_id=`) {
		t.Fatalf("standalone colab detached hint unexpected: %s", standaloneMsg)
	}
	execSvc.tasks.Complete(runTask, commandExecResult{ExitCode: 0, DurationMS: 1}, nil)
}
