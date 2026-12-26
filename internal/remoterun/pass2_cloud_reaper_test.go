package remoterun

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/dervgen/solum/core/clock"
)

func TestCloudReaperLeaseLocksEvictionAndClockInjectedListActive(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "agent.db")
	store, err := OpenSQLiteCloudLeaseStore(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLiteCloudLeaseStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	fc := clock.NewFake(base)

	// 1. Insert 32 leases and release them concurrently + sequentially -> leaseLocks map must evict to 0.
	const totalLeases = 32
	for i := range totalLeases {
		id := fmt.Sprintf("gcp_evict_%02d", i)
		if err := store.UpsertCloudLease(ctx, CloudLease{
			LeaseID:       id,
			Provider:      CloudProviderGCP,
			ResourceRef:   fmt.Sprintf("proj/zone/vm-%02d", i),
			CreatedAt:     base,
			LastUsedAt:    base,
			TTLExpiresAt:  base.Add(time.Hour),
			IdleExpiresAt: base.Add(30 * time.Minute),
			Status:        CloudLeaseStatusActive,
		}); err != nil {
			t.Fatalf("UpsertCloudLease %s: %v", id, err)
		}
	}

	reaper := NewCloudLeaseReaper(CloudLeaseReaperConfig{
		Ledger: store,
		Clock:  fc,
		Providers: map[string]CloudReapProvider{
			CloudProviderGCP: CloudReapFunc(func(_ context.Context, _ CloudLease) error { return nil }),
		},
	})

	var wg sync.WaitGroup
	for i := range totalLeases {
		id := fmt.Sprintf("gcp_evict_%02d", i)
		for range 2 {
			wg.Add(1)
			go func(leaseID string) {
				defer wg.Done()
				_, _ = reaper.ReleaseLease(ctx, leaseID)
			}(id)
		}
	}
	wg.Wait()

	reaper.mu.Lock()
	remainingLocks := len(reaper.leaseLocks)
	reaper.mu.Unlock()
	if remainingLocks != 0 {
		t.Fatalf("leaseLocks leaked %d entries after all releases completed, want 0", remainingLocks)
	}

	// 2. ListActiveCloudLeases(ctx, now) must recover stale 'reaping' rows relative to injected now, not wall-clock time.Now().
	staleID := "gcp_stale_clock_test"
	if err := store.UpsertCloudLease(ctx, CloudLease{
		LeaseID:       staleID,
		Provider:      CloudProviderGCP,
		ResourceRef:   "proj/zone/vm-stale",
		CreatedAt:     base,
		LastUsedAt:    base,
		TTLExpiresAt:  base.Add(time.Hour),
		IdleExpiresAt: base.Add(30 * time.Minute),
		Status:        CloudLeaseStatusReaping,
	}); err != nil {
		t.Fatalf("UpsertCloudLease stale: %v", err)
	}

	// Only 1 minute elapsed (< 5m threshold) -> should NOT be recovered yet.
	activeEarly, err := store.ListActiveCloudLeases(ctx, base.Add(1*time.Minute))
	if err != nil {
		t.Fatalf("ListActiveCloudLeases early: %v", err)
	}
	if len(activeEarly) != 0 {
		t.Fatalf("expected 0 active leases before stale threshold, got %+v", activeEarly)
	}

	// 10 minutes elapsed (> 5m threshold) -> MUST recover to reap_failed and appear in ListActiveCloudLeases.
	activeLate, err := store.ListActiveCloudLeases(ctx, base.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("ListActiveCloudLeases late: %v", err)
	}
	if len(activeLate) != 1 || activeLate[0].LeaseID != staleID || activeLate[0].Status != CloudLeaseStatusReapFailed {
		t.Fatalf("expected stale reaping lease recovered to reap_failed via injected now, got %+v", activeLate)
	}
}
