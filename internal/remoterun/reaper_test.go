package remoterun

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/solum/core/clock"
)

func TestCloudLeaseReaperTTLIdleBackoffAndRace(t *testing.T) {
	baseTime := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	fakeClk := clock.NewFake(baseTime)

	dbPath := filepath.Join(t.TempDir(), "logs", "agent.db")
	store, err := OpenSQLiteCloudLeaseStore(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLiteCloudLeaseStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	// TC-CLD-10: TTL expiry triggers automatic provider teardown -> status=released.
	var ttlCalls atomic.Int32
	reaper := NewCloudLeaseReaper(CloudLeaseReaperConfig{
		Ledger: store,
		Clock:  fakeClk,
		Providers: map[string]CloudReapProvider{
			CloudProviderGCP: CloudReapFunc(func(_ context.Context, _ CloudLease) error {
				ttlCalls.Add(1)
				return nil
			}),
		},
	})

	ctx := context.Background()
	if err := store.UpsertCloudLease(ctx, CloudLease{
		LeaseID:              "gcp_ttl_1",
		Provider:             CloudProviderGCP,
		ResourceRef:          "us-central1-a/graft-ttl-1",
		AcceleratorOrMachine: "e2-standard-4",
		CreatedAt:            baseTime,
		LastUsedAt:           baseTime,
		TTLExpiresAt:         baseTime.Add(30 * time.Minute),
		IdleExpiresAt:        baseTime.Add(30 * time.Minute),
		Status:               CloudLeaseStatusActive,
	}); err != nil {
		t.Fatalf("UpsertCloudLease TTL: %v", err)
	}
	reaped, failed := reaper.SweepOnce(ctx)
	if reaped != 0 || failed != 0 || ttlCalls.Load() != 0 {
		t.Fatalf("TC-CLD-10 premature reap before TTL: reaped=%d failed=%d calls=%d", reaped, failed, ttlCalls.Load())
	}

	fakeClk.Advance(31 * time.Minute)
	reaped, failed = reaper.SweepOnce(ctx)
	if reaped != 1 || failed != 0 || ttlCalls.Load() != 1 {
		t.Fatalf("TC-CLD-10 expected 1 reaped after TTL: reaped=%d failed=%d calls=%d", reaped, failed, ttlCalls.Load())
	}
	got, ok, _ := store.GetCloudLease(ctx, "gcp_ttl_1")
	if !ok || got.Status != CloudLeaseStatusReleased {
		t.Fatalf("TC-CLD-10 expected status=released, got %+v", got)
	}

	// TC-CLD-11: IdleTTL expiry triggers automatic teardown even before TTLExpiresAt.
	var idleCalls atomic.Int32
	now := fakeClk.Now().UTC()
	reaperIdle := NewCloudLeaseReaper(CloudLeaseReaperConfig{
		Ledger: store,
		Clock:  fakeClk,
		Providers: map[string]CloudReapProvider{
			CloudProviderColab: CloudReapFunc(func(_ context.Context, _ CloudLease) error {
				idleCalls.Add(1)
				return nil
			}),
		},
	})
	if err := store.UpsertCloudLease(ctx, CloudLease{
		LeaseID:              "cl_idle_1",
		Provider:             CloudProviderColab,
		ResourceRef:          "graft-colab-idle",
		AcceleratorOrMachine: "T4",
		CreatedAt:            now,
		LastUsedAt:           now,
		TTLExpiresAt:         now.Add(2 * time.Hour),
		IdleExpiresAt:        now.Add(15 * time.Minute),
		Status:               CloudLeaseStatusActive,
	}); err != nil {
		t.Fatalf("UpsertCloudLease Idle: %v", err)
	}
	fakeClk.Advance(16 * time.Minute)
	reaped, failed = reaperIdle.SweepOnce(ctx)
	if reaped != 1 || failed != 0 || idleCalls.Load() != 1 {
		t.Fatalf("TC-CLD-11 expected idle reap: reaped=%d failed=%d calls=%d", reaped, failed, idleCalls.Load())
	}
	got, _, _ = store.GetCloudLease(ctx, "cl_idle_1")
	if got.Status != CloudLeaseStatusReleased {
		t.Fatalf("TC-CLD-11 expected status=released, got %+v", got)
	}

	// TC-CLD-12: Exponential backoff (1m -> 5m -> 15m), health warning cloud_reap_failed, and recovery.
	var (
		failAttempt atomic.Int32
		warnMu      sync.Mutex
		warnActive  bool
		warnSawTrue bool
	)
	reaperRetry := NewCloudLeaseReaper(CloudLeaseReaperConfig{
		Ledger: store,
		Clock:  fakeClk,
		OnHealthWarning: func(code string, active bool) {
			if code != HealthCloudReapFailed {
				return
			}
			warnMu.Lock()
			warnActive = active
			if active {
				warnSawTrue = true
			}
			warnMu.Unlock()
		},
		Providers: map[string]CloudReapProvider{
			CloudProviderGCP: CloudReapFunc(func(_ context.Context, _ CloudLease) error {
				n := failAttempt.Add(1)
				if n <= 3 {
					return errors.New("temporary network error")
				}
				return nil
			}),
		},
	})
	now = fakeClk.Now().UTC()
	if err := store.UpsertCloudLease(ctx, CloudLease{
		LeaseID:       "gcp_retry_1",
		Provider:      CloudProviderGCP,
		ResourceRef:   "us-central1-a/graft-retry-1",
		CreatedAt:     now,
		LastUsedAt:    now,
		TTLExpiresAt:  now.Add(-time.Second),
		IdleExpiresAt: now.Add(-time.Second),
		Status:        CloudLeaseStatusActive,
	}); err != nil {
		t.Fatalf("UpsertCloudLease retry: %v", err)
	}

	// Attempt 1 fails -> backoff 1m.
	_, failed = reaperRetry.SweepOnce(ctx)
	if failed != 1 {
		t.Fatalf("attempt 1 expected failed=1, got %d", failed)
	}
	// Sweeping after 30s must be skipped by 1m backoff.
	fakeClk.Advance(30 * time.Second)
	_, _ = reaperRetry.SweepOnce(ctx)
	if failAttempt.Load() != 1 {
		t.Fatalf("TC-CLD-12 backoff 1m violated: attempts=%d", failAttempt.Load())
	}
	// Attempt 2 fails after 1m -> backoff 5m.
	fakeClk.Advance(31 * time.Second)
	_, _ = reaperRetry.SweepOnce(ctx)
	if failAttempt.Load() != 2 {
		t.Fatalf("expected attempt 2, got %d", failAttempt.Load())
	}
	fakeClk.Advance(4 * time.Minute)
	_, _ = reaperRetry.SweepOnce(ctx)
	if failAttempt.Load() != 2 {
		t.Fatalf("TC-CLD-12 backoff 5m violated: attempts=%d", failAttempt.Load())
	}
	// Attempt 3 fails after 5m -> triggers health warning cloud_reap_failed + backoff 15m.
	fakeClk.Advance(2 * time.Minute)
	_, _ = reaperRetry.SweepOnce(ctx)
	if failAttempt.Load() != 3 {
		t.Fatalf("expected attempt 3, got %d", failAttempt.Load())
	}
	warnMu.Lock()
	sawWarn := warnSawTrue
	warnMu.Unlock()
	if !sawWarn {
		t.Fatal("TC-CLD-12 expected cloud_reap_failed health warning after 3 consecutive failures")
	}
	// Attempt 4 succeeds after 15m -> status=released, health warning cleared.
	fakeClk.Advance(15*time.Minute + time.Second)
	reaped, failed = reaperRetry.SweepOnce(ctx)
	if reaped != 1 || failed != 0 {
		t.Fatalf("TC-CLD-12 expected recovery on attempt 4: reaped=%d failed=%d", reaped, failed)
	}
	got, _, _ = store.GetCloudLease(ctx, "gcp_retry_1")
	if got.Status != CloudLeaseStatusReleased {
		t.Fatalf("TC-CLD-12 expected recovered status=released, got %+v", got)
	}
	warnMu.Lock()
	stillWarn := warnActive
	warnMu.Unlock()
	if stillWarn {
		t.Fatal("TC-CLD-12 expected cloud_reap_failed health warning cleared after recovery")
	}

	// TC-CLD-13: Concurrent manual ReleaseLease + SweepOnce under -race executes teardown ONCE.
	var raceCalls atomic.Int32
	reaperRace := NewCloudLeaseReaper(CloudLeaseReaperConfig{
		Ledger: store,
		Clock:  fakeClk,
		Providers: map[string]CloudReapProvider{
			CloudProviderColab: CloudReapFunc(func(_ context.Context, _ CloudLease) error {
				time.Sleep(15 * time.Millisecond)
				raceCalls.Add(1)
				return nil
			}),
		},
	})
	now = fakeClk.Now().UTC()
	if err := store.UpsertCloudLease(ctx, CloudLease{
		LeaseID:       "cl_race_1",
		Provider:      CloudProviderColab,
		ResourceRef:   "graft-race-1",
		CreatedAt:     now,
		LastUsedAt:    now,
		TTLExpiresAt:  now.Add(-time.Second),
		IdleExpiresAt: now.Add(-time.Second),
		Status:        CloudLeaseStatusActive,
	}); err != nil {
		t.Fatalf("UpsertCloudLease race: %v", err)
	}
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = reaperRace.ReleaseLease(ctx, "cl_race_1")
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		reaperRace.SweepOnce(ctx)
	}()
	wg.Wait()
	if raceCalls.Load() != 1 {
		t.Fatalf("TC-CLD-13 concurrent release invoked provider %d times, want 1", raceCalls.Load())
	}

	// Verify ReapAllOnShutdown reaps active leases cleanly.
	var shutCalls atomic.Int32
	reaperShut := NewCloudLeaseReaper(CloudLeaseReaperConfig{
		Ledger:         store,
		Clock:          fakeClk,
		ReapOnShutdown: true,
		Providers: map[string]CloudReapProvider{
			CloudProviderGCP: CloudReapFunc(func(_ context.Context, _ CloudLease) error {
				shutCalls.Add(1)
				return nil
			}),
		},
	})
	_ = store.UpsertCloudLease(ctx, CloudLease{
		LeaseID:       "gcp_shut_1",
		Provider:      CloudProviderGCP,
		ResourceRef:   "us-central1-a/graft-shut-1",
		CreatedAt:     now,
		LastUsedAt:    now,
		TTLExpiresAt:  now.Add(2 * time.Hour),
		IdleExpiresAt: now.Add(2 * time.Hour),
		Status:        CloudLeaseStatusActive,
	})
	if n := reaperShut.ReapAllOnShutdown(ctx); n != 1 || shutCalls.Load() != 1 {
		t.Fatalf("ReapAllOnShutdown expected 1 reaped, got n=%d calls=%d", n, shutCalls.Load())
	}
}
