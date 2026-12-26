package remoterun

import (
	"context"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/solum/core/clock"
)

func TestWave5P05AtomicCASClaimAndStaleReapingRecovery(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "logs", "agent.db")
	storeA, err := OpenSQLiteCloudLeaseStore(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLiteCloudLeaseStore A: %v", err)
	}
	defer func() { _ = storeA.Close() }()

	// Second independent store handle simulating cross-process plugin-serve vs daemon reaper.
	storeB, err := OpenSQLiteCloudLeaseStore(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLiteCloudLeaseStore B: %v", err)
	}
	defer func() { _ = storeB.Close() }()

	baseTime := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()
	if err := storeA.UpsertCloudLease(ctx, CloudLease{
		LeaseID:       "gcp_cas_1",
		Provider:      CloudProviderGCP,
		ResourceRef:   "us-central1-a/graft-cas-1",
		CreatedAt:     baseTime,
		LastUsedAt:    baseTime,
		TTLExpiresAt:  baseTime.Add(-time.Minute),
		IdleExpiresAt: baseTime.Add(-time.Minute),
		Status:        CloudLeaseStatusActive,
	}); err != nil {
		t.Fatalf("UpsertCloudLease: %v", err)
	}

	// Concurrent CAS claims across two independent SQLite stores: exactly ONE must win.
	var winners atomic.Int32
	var wg sync.WaitGroup
	for _, st := range []*SQLiteCloudLeaseStore{storeA, storeB, storeA, storeB} {
		wg.Add(1)
		go func(s *SQLiteCloudLeaseStore) {
			defer wg.Done()
			claimed, cErr := s.ClaimCloudLeaseForReap(ctx, "gcp_cas_1", baseTime)
			if cErr == nil && claimed {
				winners.Add(1)
			}
		}(st)
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("P0-5 expected exactly 1 CAS winner across connections, got %d", winners.Load())
	}

	// Lease is now stuck in status='reaping' (simulating SIGKILL mid-teardown).
	// Within 5 minutes, ListDueCloudLeases must NOT recover it yet.
	dueEarly, err := storeA.ListDueCloudLeases(ctx, baseTime.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("ListDueCloudLeases early: %v", err)
	}
	if len(dueEarly) != 0 {
		t.Fatalf("P0-5 expected in-flight reaping lease not recovered before 5m, got %+v", dueEarly)
	}

	// After >5 minutes, ListDueCloudLeases recovers stale reaping -> reap_failed and returns it for teardown.
	fakeClk := clock.NewFake(baseTime.Add(6 * time.Minute))
	var reapCalls atomic.Int32
	reaper := NewCloudLeaseReaper(CloudLeaseReaperConfig{
		Ledger: storeA,
		Clock:  fakeClk,
		Providers: map[string]CloudReapProvider{
			CloudProviderGCP: CloudReapFunc(func(_ context.Context, _ CloudLease) error {
				reapCalls.Add(1)
				return nil
			}),
		},
	})
	reaped, failed := reaper.SweepOnce(ctx)
	if reaped != 1 || failed != 0 || reapCalls.Load() != 1 {
		t.Fatalf("P0-5 expected stale reaping lease recovered & reaped after >5m: reaped=%d failed=%d calls=%d", reaped, failed, reapCalls.Load())
	}
	got, ok, _ := storeA.GetCloudLease(ctx, "gcp_cas_1")
	if !ok || got.Status != CloudLeaseStatusReleased {
		t.Fatalf("P0-5 expected final status=released, got %+v", got)
	}

	// Startup recovery: insert a stale reaping row (>5m in the past) and reopen DB.
	old := time.Now().UTC().Add(-10 * time.Minute)
	if err := storeA.UpsertCloudLease(ctx, CloudLease{
		LeaseID:       "gcp_stale_boot",
		Provider:      CloudProviderGCP,
		ResourceRef:   "us-central1-a/graft-stale-boot",
		CreatedAt:     old,
		LastUsedAt:    old,
		TTLExpiresAt:  old.Add(time.Minute),
		IdleExpiresAt: old.Add(time.Minute),
		Status:        CloudLeaseStatusReaping,
	}); err != nil {
		t.Fatalf("insert stale boot lease: %v", err)
	}
	reopened, err := OpenSQLiteCloudLeaseStore(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	bootLease, ok, _ := reopened.GetCloudLease(ctx, "gcp_stale_boot")
	if !ok || bootLease.Status != CloudLeaseStatusReapFailed {
		t.Fatalf("P0-5 expected startup recovery to reap_failed, got %+v", bootLease)
	}
}

func TestWave5P10CheckConstraintsNullColumnsAndOrderTieBreakers(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "logs", "agent.db")
	store, err := OpenSQLiteCloudLeaseStore(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLiteCloudLeaseStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	// CHECK constraint rejects invalid provider, invalid status, and negative reap_attempts.
	if err := store.UpsertCloudLease(ctx, CloudLease{
		LeaseID: "bad_prov", Provider: "aws", ResourceRef: "r", CreatedAt: now, LastUsedAt: now, TTLExpiresAt: now, IdleExpiresAt: now, Status: CloudLeaseStatusActive,
	}); err == nil {
		t.Fatal("P1-10 expected CHECK constraint error for invalid provider")
	}
	if err := store.UpsertCloudLease(ctx, CloudLease{
		LeaseID: "bad_stat", Provider: CloudProviderGCP, ResourceRef: "r", CreatedAt: now, LastUsedAt: now, TTLExpiresAt: now, IdleExpiresAt: now, Status: "bogus",
	}); err == nil {
		t.Fatal("P1-10 expected CHECK constraint error for invalid status")
	}
	if err := store.UpsertCloudLease(ctx, CloudLease{
		LeaseID: "bad_att", Provider: CloudProviderGCP, ResourceRef: "r", CreatedAt: now, LastUsedAt: now, TTLExpiresAt: now, IdleExpiresAt: now, Status: CloudLeaseStatusActive, ReapAttempts: -1,
	}); err == nil {
		t.Fatal("P1-10 expected CHECK constraint error for negative reap_attempts")
	}

	// Insert two leases with identical timestamps and empty optional text columns (stored as NULL).
	for _, id := range []string{"gcp_tie_b", "gcp_tie_a"} {
		if err := store.UpsertCloudLease(ctx, CloudLease{
			LeaseID:       id,
			Provider:      CloudProviderGCP,
			ResourceRef:   "us-central1-a/" + id,
			CreatedAt:     now,
			LastUsedAt:    now,
			TTLExpiresAt:  now.Add(time.Hour),
			IdleExpiresAt: now.Add(time.Hour),
			Status:        CloudLeaseStatusActive,
		}); err != nil {
			t.Fatalf("UpsertCloudLease %s: %v", id, err)
		}
	}

	// Verify NULL storage for optional columns.
	var nullCount int
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cloud_leases WHERE lease_id = 'gcp_tie_a' AND owner_session_id IS NULL AND workspace_id IS NULL AND last_error IS NULL`).Scan(&nullCount); err != nil || nullCount != 1 {
		t.Fatalf("P1-10 expected NULL optional columns, count=%d err=%v", nullCount, err)
	}

	// Deterministic lease_id ASC tie-breaker across FindReusableCloudLease, ListActiveCloudLeases, ListDueCloudLeases.
	reused, ok, err := store.FindReusableCloudLease(ctx, CloudProviderGCP, "", "", "", now)
	if err != nil || !ok || reused.LeaseID != "gcp_tie_a" {
		t.Fatalf("P1-10 FindReusableCloudLease tie-breaker expected gcp_tie_a, got ok=%v id=%q err=%v", ok, reused.LeaseID, err)
	}
	active, err := store.ListActiveCloudLeases(ctx, now)
	if err != nil || len(active) != 2 || active[0].LeaseID != "gcp_tie_a" || active[1].LeaseID != "gcp_tie_b" {
		t.Fatalf("P1-10 ListActiveCloudLeases tie-breaker order mismatch: %+v err=%v", active, err)
	}
	due, err := store.ListDueCloudLeases(ctx, now.Add(2*time.Hour))
	if err != nil || len(due) != 2 || due[0].LeaseID != "gcp_tie_a" || due[1].LeaseID != "gcp_tie_b" {
		t.Fatalf("P1-10 ListDueCloudLeases tie-breaker order mismatch: %+v err=%v", due, err)
	}
}
