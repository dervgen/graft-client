package agent

import (
	"context"
	"database/sql"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/remoterun"
)

// TestSQLiteMigration0003CloudLeasesUpgradeAndIdempotency verifies TC-CLD-09:
// an existing agent.db with only 0001+0002 upgrades cleanly to 0003_cloud_leases.sql,
// and repeated startups remain 100% idempotent.
func TestSQLiteMigration0003CloudLeasesUpgradeAndIdempotency(t *testing.T) {
	logsDir := filepath.Join(t.TempDir(), "logs")
	dbPath := filepath.Join(logsDir, auditDBFileName)

	// Step 1: Create a simulated legacy DB with only migrations 0001 and 0002 applied.
	migs, err := loadAuditMigrations()
	if err != nil {
		t.Fatalf("loadAuditMigrations: %v", err)
	}
	if len(migs) < 3 {
		t.Fatalf("expected at least 3 embedded migrations (including 0003_cloud_leases.sql), got %d", len(migs))
	}

	if _, err := fs.Stat(auditMigrationsFS, "migrations/0003_cloud_leases.sql"); err != nil {
		t.Fatalf("missing embedded 0003_cloud_leases.sql: %v", err)
	}

	if err := os.MkdirAll(logsDir, 0o700); err != nil {
		t.Fatalf("mkdir logsDir: %v", err)
	}
	db, err := sql.Open("sqlite", buildSQLiteDSN(dbPath))
	if err != nil {
		t.Fatalf("open legacy sqlite: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL, checksum TEXT NOT NULL DEFAULT '')`); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	for _, m := range migs {
		if m.version >= 3 {
			continue
		}
		if _, err := db.Exec(m.sql); err != nil {
			t.Fatalf("apply legacy migration %s: %v", m.name, err)
		}
		if _, err := db.Exec("INSERT INTO schema_migrations (version, name, applied_at, checksum) VALUES (?, ?, ?, ?)",
			m.version, m.name, formatSQLiteTime(time.Now().UTC()), m.checksum); err != nil {
			t.Fatalf("record legacy migration %s: %v", m.name, err)
		}
	}
	_ = db.Close()

	// Step 2: Re-open via NewActivityStore -> applies 0003_cloud_leases.sql seamlessly.
	st1, err := NewActivityStore(logsDir, LoggingConfig{Level: "info"}, nil)
	if err != nil {
		t.Fatalf("NewActivityStore upgrade to 0003 failed: %v", err)
	}
	var migCount int
	if err := st1.db.QueryRow("SELECT COUNT(*) FROM schema_migrations WHERE version = 3").Scan(&migCount); err != nil || migCount != 1 {
		t.Fatalf("expected migration version 3 applied, count=%d err=%v", migCount, err)
	}

	// Verify cloud_leases table accepts unified lease rows.
	leaseStore, err := remoterun.NewSQLiteCloudLeaseStoreFromDB(st1.db)
	if err != nil {
		t.Fatalf("NewSQLiteCloudLeaseStoreFromDB: %v", err)
	}
	now := time.Now().UTC()
	if err := leaseStore.UpsertCloudLease(context.Background(), remoterun.CloudLease{
		LeaseID:              "gcp_mig_1",
		Provider:             remoterun.CloudProviderGCP,
		ResourceRef:          "us-central1-a/graft-mig-1",
		OwnerSessionID:       "sess-mig",
		WorkspaceID:          "ws-mig",
		AcceleratorOrMachine: "e2-standard-4",
		CreatedAt:            now,
		LastUsedAt:           now,
		TTLExpiresAt:         now.Add(time.Hour),
		IdleExpiresAt:        now.Add(15 * time.Minute),
		Status:               remoterun.CloudLeaseStatusActive,
	}); err != nil {
		t.Fatalf("UpsertCloudLease after migration: %v", err)
	}
	_ = st1.Close()

	// Step 3: Re-open again -> idempotent and existing row preserved.
	st2, err := NewActivityStore(logsDir, LoggingConfig{Level: "info"}, nil)
	if err != nil {
		t.Fatalf("second NewActivityStore open not idempotent: %v", err)
	}
	defer func() { _ = st2.Close() }()
	var rowCount int
	if err := st2.db.QueryRow("SELECT COUNT(*) FROM cloud_leases WHERE lease_id = 'gcp_mig_1'").Scan(&rowCount); err != nil || rowCount != 1 {
		t.Fatalf("expected preserved cloud_leases row after idempotent reopen, count=%d err=%v", rowCount, err)
	}
}
