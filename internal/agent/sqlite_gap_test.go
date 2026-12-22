package agent

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/dervgen/graft-common/telemetry"
)

func TestSQLiteConcurrentRaceStress(t *testing.T) {
	dir := t.TempDir()
	st, err := NewActivityStore(dir, LoggingConfig{
		RetentionDays: 30,
		PayloadMode:   "preview",
	}, telemetry.NewRedactor())
	if err != nil {
		t.Fatalf("NewActivityStore: %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 512)
	recordErr := func(err error) {
		if err != nil {
			select {
			case errCh <- err:
			default:
			}
		}
	}

	for w := 0; w < 6; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				sessID := fmt.Sprintf("sess_race_%d", worker)
				switch i % 4 {
				case 0:
					recordErr(st.RecordOperation(OperationRecord{
						Event:       "tool_call",
						SessionID:   sessID,
						WorkspaceID: "ws_race",
						Repo:        "dervgen/graft-client",
						Tool:        "run_command",
						Status:      "ok",
						ArgvPreview: fmt.Sprintf("echo %d-%d", worker, i),
						RawArgsJSON: fmt.Sprintf(`{"action":"run","argv":["echo","%d","%d"]}`, worker, i),
					}))
				case 1:
					recordErr(st.RecordOperation(OperationRecord{
						Event:         "tool_call",
						SessionID:     sessID,
						WorkspaceID:   "ws_race",
						Repo:          "dervgen/graft-client",
						Tool:          "edit_file",
						Status:        "ok",
						AccessedPaths: []string{fmt.Sprintf("internal/agent/f_%d_%d.go", worker, i)},
					}))
				case 2:
					recordErr(st.RecordOperation(OperationRecord{
						Event:         "tool_call",
						SessionID:     sessID,
						WorkspaceID:   "ws_race",
						Repo:          "dervgen/graft-client",
						Tool:          "github_submit_pr",
						Status:        "ok",
						RawArgsJSON:   fmt.Sprintf(`{"repo":"dervgen/graft-client","head":"feat/%d-%d","base":"main","title":"race %d-%d"}`, worker, i, worker, i),
						RawResultJSON: fmt.Sprintf(`{"pr":{"number":%d,"html_url":"https://github.com/dervgen/graft-client/pull/%d","title":"race","state":"open","head_branch":"feat/%d-%d"}}`, worker*100+i+1, worker*100+i+1, worker, i),
					}))
				default:
					recordErr(st.RecordOperation(OperationRecord{
						Event:       "tool_call",
						SessionID:   sessID,
						WorkspaceID: "ws_race",
						Repo:        "dervgen/graft-client",
						Tool:        "search_text",
						Status:      "ok",
					}))
				}
			}
		}(w)
	}

	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if _, _, err := st.QueryOperations(OperationFilter{Limit: 10}); err != nil {
					recordErr(err)
				}
				if _, _, err := st.QuerySessions(SessionFilter{Limit: 10}); err != nil {
					recordErr(err)
				}
				if _, _, err := st.QueryCommands(CommandFilter{Limit: 10}); err != nil {
					recordErr(err)
				}
				if _, _, err := st.QueryFileAccesses(FileAccessFilter{Limit: 10}); err != nil {
					recordErr(err)
				}
				if _, _, err := st.QueryPullRequests(PRFilter{Limit: 10}); err != nil {
					recordErr(err)
				}
				_, _ = st.Stats()
			}
		}()
	}

	wg.Wait()

	// Clear mid-lifecycle under concurrent reads, then verify healthy post-clear writes.
	var clearWG sync.WaitGroup
	clearWG.Add(2)
	go func() {
		defer clearWG.Done()
		recordErr(st.ClearOperations())
	}()
	go func() {
		defer clearWG.Done()
		for i := 0; i < 10; i++ {
			_, _, err := st.QuerySessions(SessionFilter{Limit: 5})
			recordErr(err)
		}
	}()
	clearWG.Wait()

	if err := st.RecordOperation(OperationRecord{
		Event:     "tool_call",
		SessionID: "sess_post_clear",
		Tool:      "read_file",
		Status:    "ok",
	}); err != nil {
		t.Fatalf("post-clear RecordOperation failed: %v", err)
	}

	// Concurrent Close + RecordOperation must never panic; post-Close writes fail closed.
	var closeWG sync.WaitGroup
	closeWG.Add(2)
	go func() {
		defer closeWG.Done()
		_ = st.Close()
	}()
	go func() {
		defer closeWG.Done()
		for i := 0; i < 10; i++ {
			err := st.RecordOperation(OperationRecord{
				Event:     "tool_call",
				SessionID: "sess_closing",
				Tool:      "read_file",
				Status:    "ok",
			})
			if err != nil && !errors.Is(err, errAuditStoreClosed) {
				recordErr(err)
			}
		}
	}()
	closeWG.Wait()

	close(errCh)
	for err := range errCh {
		t.Fatalf("unexpected concurrent SQLite error: %v", err)
	}
	if err := st.RecordOperation(OperationRecord{Event: "tool_call", Tool: "read_file", Status: "ok"}); !errors.Is(err, errAuditStoreClosed) {
		t.Fatalf("expected errAuditStoreClosed after Close, got %v", err)
	}
}

func TestSQLiteReadOnlyCorruptAndBusyFaultInjection(t *testing.T) {
	t.Run("corrupt_header_quarantines_and_recovers", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, auditDBFileName), []byte("not a valid sqlite database header"), 0o600); err != nil {
			t.Fatal(err)
		}
		st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 30, PayloadMode: "preview"}, telemetry.NewRedactor())
		if err != nil {
			t.Fatalf("expected NewActivityStore to quarantine corrupt DB and recover, got %v", err)
		}
		defer func() { _ = st.Close() }()
		if !st.WasDBQuarantined() {
			t.Fatal("expected WasDBQuarantined() == true after corrupt database header")
		}
		matches, err := filepath.Glob(filepath.Join(dir, auditDBFileName+".corrupt.*"))
		if err != nil || len(matches) == 0 {
			t.Fatalf("expected quarantined .corrupt.* backup file, got matches=%v err=%v", matches, err)
		}
	})

	t.Run("busy_timeout_recovery_and_deadline_error", func(t *testing.T) {
		dir := t.TempDir()
		st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 30, PayloadMode: "preview"}, telemetry.NewRedactor())
		if err != nil {
			t.Fatalf("NewActivityStore: %v", err)
		}
		defer func() { _ = st.Close() }()

		blocker, err := sql.Open("sqlite", buildSQLiteDSN(st.DBPath()))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = blocker.Close() }()

		// Short lock (< busy_timeout=5000ms): RecordOperation waits and succeeds.
		conn1, err := blocker.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn1.ExecContext(context.Background(), "BEGIN EXCLUSIVE"); err != nil {
			_ = conn1.Close()
			t.Fatal(err)
		}
		go func() {
			time.Sleep(300 * time.Millisecond)
			_, _ = conn1.ExecContext(context.Background(), "ROLLBACK")
			_ = conn1.Close()
		}()
		if err := st.RecordOperation(OperationRecord{
			Event:     "tool_call",
			SessionID: "sess_busy_recover",
			Tool:      "read_file",
			Status:    "ok",
		}); err != nil {
			t.Fatalf("expected short lock contention to recover cleanly, got %v", err)
		}

		// Long lock (> busy_timeout=5000ms): RecordOperation returns an error instead of hanging.
		conn2, err := blocker.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn2.ExecContext(context.Background(), "BEGIN EXCLUSIVE"); err != nil {
			_ = conn2.Close()
			t.Fatal(err)
		}
		released := false
		defer func() {
			if !released {
				_, _ = conn2.ExecContext(context.Background(), "ROLLBACK")
				_ = conn2.Close()
			}
		}()

		start := time.Now()
		err = st.RecordOperation(OperationRecord{
			Event:     "tool_call",
			SessionID: "sess_busy_timeout",
			Tool:      "read_file",
			Status:    "ok",
		})
		elapsed := time.Since(start)
		_, _ = conn2.ExecContext(context.Background(), "ROLLBACK")
		_ = conn2.Close()
		released = true

		if err == nil {
			t.Fatal("expected RecordOperation to fail under sustained EXCLUSIVE lock")
		}
		if elapsed > 12*time.Second {
			t.Fatalf("RecordOperation hung past expected busy/op timeout: %v", elapsed)
		}

		// After lock release, subsequent write succeeds cleanly.
		if err := st.RecordOperation(OperationRecord{
			Event:     "tool_call",
			SessionID: "sess_after_busy",
			Tool:      "read_file",
			Status:    "ok",
		}); err != nil {
			t.Fatalf("expected recovery write after lock release, got %v", err)
		}
	})
}

func TestSQLiteRealQuestionMarkDirAndPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("NTFS forbids '?' in directory names")
	}
	dir := filepath.Join(t.TempDir(), "dir#1?a=%20x")
	st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 30, PayloadMode: "preview"}, telemetry.NewRedactor())
	if err != nil {
		t.Fatalf("NewActivityStore on special URI dir: %v", err)
	}
	defer func() { _ = st.Close() }()

	if err := st.RecordOperation(OperationRecord{
		Event:         "tool_call",
		SessionID:     "sess_uri_q",
		Tool:          "edit_file",
		Status:        "ok",
		AccessedPaths: []string{"pkg/a.go"},
	}); err != nil {
		t.Fatalf("RecordOperation: %v", err)
	}

	dirInfo, err := os.Stat(filepath.Dir(st.DBPath()))
	if err != nil {
		t.Fatal(err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("audit dir perm = %o, want 0700", perm)
	}
	for _, p := range []string{st.DBPath(), st.DBPath() + "-wal", st.DBPath() + "-shm"} {
		info, sErr := os.Stat(p)
		if sErr != nil {
			if os.IsNotExist(sErr) && p != st.DBPath() {
				continue
			}
			t.Fatalf("stat %s: %v", p, sErr)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("%s perm = %o, want 0600", p, perm)
		}
	}

	if err := st.ClearOperations(); err != nil {
		t.Fatalf("ClearOperations: %v", err)
	}
	info, err := os.Stat(st.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("agent.db perm after VACUUM = %o, want 0600", perm)
	}
}
