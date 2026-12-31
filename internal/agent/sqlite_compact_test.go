package agent

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dervgen/graft-common/redact"
)

func TestSQLiteAutoCompactPhysicalCap(t *testing.T) {
	t.Run("new_db_enables_incremental_auto_vacuum_and_wal_limit", func(t *testing.T) {
		if defaultAuditMaxPhysicalBytes != 128<<20 {
			t.Fatalf("defaultAuditMaxPhysicalBytes = %d, want 128 MiB", defaultAuditMaxPhysicalBytes)
		}
		if sqliteVacuumTimeout < 60*time.Second {
			t.Fatalf("sqliteVacuumTimeout = %s, want >= 60s", sqliteVacuumTimeout)
		}
		dir := t.TempDir()
		st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewActivityStore: %v", err)
		}
		defer func() { _ = st.Close() }()

		var autoVacuum, journalSizeLimit int64
		if err := st.db.QueryRow("PRAGMA auto_vacuum").Scan(&autoVacuum); err != nil {
			t.Fatalf("PRAGMA auto_vacuum: %v", err)
		}
		if autoVacuum != 2 {
			t.Fatalf("expected new DB auto_vacuum=2 (INCREMENTAL), got %d", autoVacuum)
		}
		if err := st.db.QueryRow("PRAGMA journal_size_limit").Scan(&journalSizeLimit); err != nil {
			t.Fatalf("PRAGMA journal_size_limit: %v", err)
		}
		if journalSizeLimit != 16777216 {
			t.Fatalf("expected journal_size_limit=16777216, got %d", journalSizeLimit)
		}
	})

	t.Run("legacy_auto_vacuum_none_db_migrates_and_shrinks_below_cap", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, auditDBFileName)

		// Create a legacy database with auto_vacuum=0 (NONE) before opening via NewActivityStore.
		legacyDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?_pragma=auto_vacuum(NONE)&_pragma=journal_mode(WAL)")
		if err != nil {
			t.Fatalf("open legacy db: %v", err)
		}
		if _, err := legacyDB.Exec("CREATE TABLE legacy_seed (id INTEGER PRIMARY KEY)"); err != nil {
			_ = legacyDB.Close()
			t.Fatalf("seed legacy db: %v", err)
		}
		if _, err := legacyDB.Exec("DROP TABLE legacy_seed"); err != nil {
			_ = legacyDB.Close()
			t.Fatalf("drop legacy seed: %v", err)
		}
		_ = legacyDB.Close()

		st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewActivityStore on legacy db: %v", err)
		}
		defer func() { _ = st.Close() }()
		st.pruneWG.Wait()

		var autoVacuumBefore int
		if err := st.db.QueryRow("PRAGMA auto_vacuum").Scan(&autoVacuumBefore); err != nil {
			t.Fatalf("PRAGMA auto_vacuum before: %v", err)
		}
		if autoVacuumBefore != 0 {
			t.Fatalf("expected legacy db auto_vacuum=0 before compaction, got %d", autoVacuumBefore)
		}

		// Grow the DB with ~500+ KiB of operations, then delete most of them so freelist dominates.
		base := time.Now().UTC().Add(-30 * time.Minute)
		payload := strings.Repeat("a", 1800)
		for i := 0; i < 260; i++ {
			if err := st.RecordOperation(OperationRecord{
				ID:          fmt.Sprintf("op_leg_%03d", i),
				Timestamp:   base.Add(time.Duration(i) * time.Second),
				Event:       "tool_call",
				SessionID:   "sess_legacy",
				Tool:        "read_file",
				Action:      "read",
				Status:      "ok",
				ArgsPreview: payload,
			}); err != nil {
				t.Fatalf("RecordOperation %d: %v", i, err)
			}
		}
		if _, err := st.db.Exec(`DELETE FROM operations WHERE id IN (SELECT id FROM operations ORDER BY created_at ASC, id ASC LIMIT 250)`); err != nil {
			t.Fatalf("delete 250 rows: %v", err)
		}
		var busy, logPages, ckpt int
		_ = st.db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logPages, &ckpt)

		physBefore := st.sqlitePhysicalBytes()
		liveBefore, err := st.sqliteLiveBytes(context.Background())
		if err != nil {
			t.Fatalf("sqliteLiveBytes: %v", err)
		}
		if physBefore <= liveBefore*3 {
			t.Fatalf("expected bloated physical size (%d) > 3*live (%d)", physBefore, liveBefore)
		}

		// Set physical ceiling strictly below physBefore while keeping capBytes/2 > liveBefore
		// so unexpired rows remain untouched and compaction is driven purely by freelist bloat.
		capBytes := liveBefore*2 + (physBefore-liveBefore*2)/2
		st.mu.Lock()
		st.maxPhysicalDBBytes = capBytes
		st.maxDBBytes = defaultAuditMaxDBBytes
		st.mu.Unlock()

		st.PruneExpired()
		st.pruneWG.Wait()

		physAfter := st.sqlitePhysicalBytes()
		if physAfter > capBytes {
			t.Fatalf("expected physical size <= %d after auto VACUUM, got %d (before=%d)", capBytes, physAfter, physBefore)
		}

		var autoVacuumAfter, remaining int
		if err := st.db.QueryRow("PRAGMA auto_vacuum").Scan(&autoVacuumAfter); err != nil {
			t.Fatalf("PRAGMA auto_vacuum after: %v", err)
		}
		if autoVacuumAfter != 2 {
			t.Fatalf("expected legacy db auto_vacuum migrated to 2 (INCREMENTAL), got %d", autoVacuumAfter)
		}
		if err := st.db.QueryRow("SELECT COUNT(*) FROM operations").Scan(&remaining); err != nil {
			t.Fatalf("count remaining: %v", err)
		}
		if remaining != 10 {
			t.Fatalf("expected 10 unexpired rows preserved, got %d", remaining)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(st.dbPath)
			if err != nil {
				t.Fatalf("stat dbPath: %v", err)
			}
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Fatalf("agent.db perm after auto VACUUM = %o, want 0600", perm)
			}
		}
	})

	t.Run("incremental_db_trims_and_reclaims_below_cap_without_full_vacuum", func(t *testing.T) {
		dir := t.TempDir()
		st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewActivityStore: %v", err)
		}
		defer func() { _ = st.Close() }()
		st.pruneWG.Wait()

		base := time.Now().UTC().Add(-20 * time.Minute)
		payload := strings.Repeat("b", 1800)
		for i := 0; i < 150; i++ {
			if err := st.RecordOperation(OperationRecord{
				ID:          fmt.Sprintf("op_inc_%03d", i),
				Timestamp:   base.Add(time.Duration(i) * time.Second),
				Event:       "tool_call",
				SessionID:   "sess_inc",
				Tool:        "read_file",
				Action:      "read",
				Status:      "ok",
				ArgsPreview: payload,
			}); err != nil {
				t.Fatalf("RecordOperation %d: %v", i, err)
			}
		}
		var busy, logPages, ckpt int
		_ = st.db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logPages, &ckpt)

		physBefore := st.sqlitePhysicalBytes()
		capBytes := physBefore / 2
		if capBytes < 128<<10 {
			t.Fatalf("unexpectedly small test DB: physBefore=%d", physBefore)
		}

		st.mu.Lock()
		st.maxPhysicalDBBytes = capBytes
		st.pruneBatchSize = 25
		st.mu.Unlock()

		st.PruneExpired()
		st.pruneWG.Wait()

		physAfter := st.sqlitePhysicalBytes()
		if physAfter > capBytes {
			t.Fatalf("expected physical size <= %d after incremental trim+reclaim, got %d (before=%d)", capBytes, physAfter, physBefore)
		}
		st.mu.RLock()
		vacAt := st.lastVacuumAt
		st.mu.RUnlock()
		if !vacAt.IsZero() {
			t.Fatalf("expected incremental_vacuum to satisfy physical cap without full VACUUM, but lastVacuumAt=%v", vacAt)
		}
	})

	t.Run("wal_bloat_reclaimed_by_truncate_checkpoint_and_cooldown_prevents_thrash", func(t *testing.T) {
		dir := t.TempDir()
		st, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewActivityStore: %v", err)
		}
		defer func() { _ = st.Close() }()
		st.pruneWG.Wait()

		// Disable autocheckpoint briefly so writes accumulate in -wal.
		if _, err := st.db.Exec("PRAGMA wal_autocheckpoint = 0"); err != nil {
			t.Fatalf("disable autocheckpoint: %v", err)
		}
		base := time.Now().UTC().Add(-10 * time.Minute)
		payload := strings.Repeat("w", 1800)
		for i := 0; i < 60; i++ {
			if err := st.RecordOperation(OperationRecord{
				ID:          fmt.Sprintf("op_wal_%03d", i),
				Timestamp:   base.Add(time.Duration(i) * time.Second),
				Event:       "tool_call",
				SessionID:   "sess_wal",
				Tool:        "read_file",
				Action:      "read",
				Status:      "ok",
				ArgsPreview: payload,
			}); err != nil {
				t.Fatalf("RecordOperation %d: %v", i, err)
			}
		}

		walInfo, err := os.Stat(st.dbPath + "-wal")
		if err != nil || walInfo.Size() == 0 {
			t.Fatalf("expected non-empty -wal before compaction, err=%v", err)
		}
		mainInfo, err := os.Stat(st.dbPath)
		if err != nil {
			t.Fatalf("stat main db: %v", err)
		}
		physBefore := st.sqlitePhysicalBytes()
		// Cap strictly above main DB + live data after checkpoint, but below main + uncheckpointed WAL.
		capBytes := mainInfo.Size() + walInfo.Size()/2
		if physBefore <= capBytes {
			t.Fatalf("expected physBefore (%d) > capBytes (%d)", physBefore, capBytes)
		}

		st.mu.Lock()
		st.maxPhysicalDBBytes = capBytes
		st.maxDBBytes = defaultAuditMaxDBBytes
		st.mu.Unlock()

		st.PruneExpired()
		st.pruneWG.Wait()

		walAfter, _ := os.Stat(st.dbPath + "-wal")
		if walAfter != nil && walAfter.Size() != 0 {
			t.Fatalf("expected -wal truncated to 0 bytes, got %d", walAfter.Size())
		}
		st.mu.RLock()
		vacAt := st.lastVacuumAt
		st.mu.RUnlock()
		if !vacAt.IsZero() {
			t.Fatalf("expected WAL truncate alone to avoid full VACUUM, got lastVacuumAt=%v", vacAt)
		}

		// Verify cooldown prevents repeated full VACUUM calls when cap is impossibly small.
		fixedNow := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
		st.mu.Lock()
		st.now = func() time.Time { return fixedNow }
		st.vacuumCooldown = 10 * time.Minute
		st.lastVacuumAt = fixedNow.Add(-1 * time.Minute)
		st.maxPhysicalDBBytes = 1024 // impossibly small
		st.mu.Unlock()

		st.PruneExpired()
		st.pruneWG.Wait()

		st.mu.RLock()
		afterCooldownCheck := st.lastVacuumAt
		st.mu.RUnlock()
		if !afterCooldownCheck.Equal(fixedNow.Add(-1 * time.Minute)) {
			t.Fatalf("expected cooldown to suppress full VACUUM, but lastVacuumAt updated to %v", afterCooldownCheck)
		}
	})

	t.Run("cli_store_never_compacts_and_concurrent_writes_are_race_free", func(t *testing.T) {
		dir := t.TempDir()
		daemonStore, err := NewActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
		if err != nil {
			t.Fatalf("NewActivityStore: %v", err)
		}
		daemonStore.pruneWG.Wait()

		cliStore, err := NewCLIActivityStore(dir, LoggingConfig{RetentionDays: 3, PayloadMode: "preview"}, redact.NewRedactor())
		if err != nil {
			_ = daemonStore.Close()
			t.Fatalf("NewCLIActivityStore: %v", err)
		}
		cliStore.mu.Lock()
		cliStore.maxPhysicalDBBytes = 1024
		cliStore.mu.Unlock()
		cliStore.PruneExpired()
		cliStore.pruneWG.Wait()
		cliStore.mu.RLock()
		cliVacAt := cliStore.lastVacuumAt
		cliStore.mu.RUnlock()
		if !cliVacAt.IsZero() {
			_ = cliStore.Close()
			_ = daemonStore.Close()
			t.Fatalf("CLI store must never run VACUUM compaction, got lastVacuumAt=%v", cliVacAt)
		}
		if err := cliStore.Close(); err != nil {
			_ = daemonStore.Close()
			t.Fatalf("close cliStore: %v", err)
		}

		// Concurrent writes + PruneExpired under -race.
		daemonStore.mu.Lock()
		daemonStore.maxPhysicalDBBytes = 256 << 10
		daemonStore.incrementalMinBytes = 32 << 10
		daemonStore.pruneBatchSize = 10
		daemonStore.mu.Unlock()

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			payload := strings.Repeat("r", 1500)
			for i := 0; i < 40; i++ {
				_ = daemonStore.RecordOperation(OperationRecord{
					ID:          fmt.Sprintf("op_race_%03d", i),
					Timestamp:   time.Now().UTC(),
					Event:       "tool_call",
					SessionID:   "sess_race",
					Tool:        "read_file",
					Action:      "read",
					Status:      "ok",
					ArgsPreview: payload,
				})
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				daemonStore.PruneExpired()
				time.Sleep(5 * time.Millisecond)
			}
		}()
		wg.Wait()
		if err := daemonStore.Close(); err != nil {
			t.Fatalf("Close daemonStore: %v", err)
		}
	})
}
