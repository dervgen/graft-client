package remoterun

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseColabExitSentinelForRunRejectsBadRunIDAndFindsLast(t *testing.T) {
	if _, ok := ParseColabExitSentinelForRun("GRAFT_EXIT_CODE_bad=0\n", "bad/../id"); ok {
		t.Fatal("expected invalid runID rejected")
	}
	out := "GRAFT_EXIT_CODE_run_ab12=0\nmore logs\nGRAFT_EXIT_CODE_run_ab12=7\r\n"
	rc, ok := ParseColabExitSentinelForRun(out, "run_ab12")
	if !ok || rc != 7 {
		t.Fatalf("got (%d, %v), want (7, true)", rc, ok)
	}
}

func TestReleaseColabLeaseMissingAccountNoRetryAndCanceledSchedulesBackoff(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	store, err := NewStore(StoreConfig{
		DataDir:          t.TempDir(),
		AllowAutoKeyFile: true,
		ColabBinary:      "/bin/echo",
		Now:              func() time.Time { return now },
		CommandRunner: func(context.Context, []string, []byte, string, ...string) ([]byte, []byte, int, error) {
			return []byte("error"), nil, 1, errors.New("boom")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	store.colabLeases["cl_0000000000000001"] = ColabLease{
		ID:        "cl_0000000000000001",
		AccountID: "ca_0000000000000099",
		Status:    LeaseActive,
	}
	store.mu.Unlock()

	if _, err := store.ReleaseColabLease(context.Background(), "cl_0000000000000001"); err == nil {
		t.Fatal("expected missing account error")
	}
	if store.ErrorColabLeaseCount() != 1 {
		t.Fatalf("ErrorColabLeaseCount() = %d, want 1", store.ErrorColabLeaseCount())
	}
	store.mu.Lock()
	_, hasRetry := store.leaseRetryAfter["cl_0000000000000001"]
	store.mu.Unlock()
	if hasRetry {
		t.Fatal("expected missing-account lease not to schedule infinite retry")
	}

	// Canceled ctx must still schedule bounded backoff.
	store.mu.Lock()
	store.colabAccounts["ca_0000000000000002"] = colabAccountRecord{
		Summary: ColabAccountSummary{ID: "ca_0000000000000002", Alias: "acct2"},
	}
	store.colabLeases["cl_0000000000000002"] = ColabLease{
		ID:           "cl_0000000000000002",
		AccountID:    "ca_0000000000000002",
		AccountAlias: "acct2",
		SessionName:  "sess2",
		Status:       LeaseActive,
	}
	store.mu.Unlock()
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = store.ReleaseColabLease(canceledCtx, "cl_0000000000000002")
	store.mu.Lock()
	retryAt, hasRetry2 := store.leaseRetryAfter["cl_0000000000000002"]
	store.mu.Unlock()
	if !hasRetry2 || !retryAt.After(now) {
		t.Fatalf("expected canceled release to schedule future backoff, got has=%v retryAt=%v", hasRetry2, retryAt)
	}
}

func TestSSHTargetWSLockBlocksMutationAndDeletion(t *testing.T) {
	store, err := NewStore(StoreConfig{
		DataDir:          t.TempDir(),
		AllowAutoKeyFile: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	store.sshTargets["gpu1"] = sshTargetRecord{
		Summary: SSHTargetSummary{ID: "gpu1", Name: "GPU1", Host: "10.0.0.5", Port: 22, User: "root", OS: "linux"},
	}
	store.mu.Unlock()

	unlock, ok := store.TryLockSSHTargetWS("gpu1", "ws_a")
	if !ok {
		t.Fatal("expected first lock to succeed")
	}
	if _, ok2 := store.TryLockSSHTargetWS("gpu1", "ws_a"); ok2 {
		t.Fatal("expected second lock on same (target, ws) to fail")
	}
	newPort := 2222
	if _, err := store.UpdateSSHTarget(context.Background(), "gpu1", UpdateSSHTargetInput{Port: &newPort}); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected ErrBusy on UpdateSSHTarget while active, got %v", err)
	}
	if err := store.DeleteSSHTarget("gpu1"); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected ErrBusy on DeleteSSHTarget while active, got %v", err)
	}
	unlock()
	if err := store.DeleteSSHTarget("gpu1"); err != nil {
		t.Fatalf("expected DeleteSSHTarget to succeed after unlock, got %v", err)
	}
}

func TestReapExpiredLeasesParallelDistinctAccounts(t *testing.T) {
	now := time.Date(2026, 12, 21, 1, 0, 0, 0, time.UTC)
	var inFlight atomic.Int64
	var maxInFlight atomic.Int64
	var mu sync.Mutex
	seen := 0
	allStarted := make(chan struct{})

	store, err := NewStore(StoreConfig{
		DataDir:          t.TempDir(),
		AllowAutoKeyFile: true,
		ColabBinary:      "/bin/echo",
		Now:              func() time.Time { return now },
		CommandRunner: func(_ context.Context, _ []string, _ []byte, _ string, args ...string) ([]byte, []byte, int, error) {
			if slices.Contains(args, "stop") {
				cur := inFlight.Add(1)
				for {
					prev := maxInFlight.Load()
					if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
						break
					}
				}
				mu.Lock()
				seen++
				if seen == 2 {
					close(allStarted)
				}
				mu.Unlock()
				select {
				case <-allStarted:
				case <-time.After(2 * time.Second):
				}
				inFlight.Add(-1)
				return []byte("stopped"), nil, 0, nil
			}
			return []byte("No active sessions"), nil, 0, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	for i, id := range []string{"ca_0000000000000001", "ca_0000000000000002"} {
		alias := "acct-a"
		lid := "cl_0000000000000001"
		if i == 1 {
			alias = "acct-b"
			lid = "cl_0000000000000002"
		}
		store.colabAccounts[id] = colabAccountRecord{Summary: ColabAccountSummary{ID: id, Alias: alias}}
		store.colabLeases[lid] = ColabLease{
			ID: lid, AccountID: id, AccountAlias: alias, SessionName: "s-" + alias,
			Status: LeaseActive, ExpiresAt: now.Add(-time.Minute),
		}
	}
	store.mu.Unlock()

	if n := store.ReapExpiredLeases(context.Background()); n != 2 {
		t.Fatalf("ReapExpiredLeases() = %d, want 2", n)
	}
	if maxInFlight.Load() < 2 {
		t.Fatalf("expected distinct accounts reaped concurrently, maxInFlight=%d", maxInFlight.Load())
	}
}

func TestSanitizedSubprocessEnvAllowsProxyAndCABundle(t *testing.T) {
	t.Setenv("ALL_PROXY", "socks5://127.0.0.1:1080")
	t.Setenv("REQUESTS_CA_BUNDLE", "/etc/ssl/certs/ca-bundle.crt")
	t.Setenv("CURL_CA_BUNDLE", "/etc/ssl/certs/ca-bundle.crt")
	t.Setenv("XDG_CONFIG_HOME", "/tmp/cfg")
	t.Setenv("XDG_CACHE_HOME", "/tmp/cache")
	t.Setenv("GRAFT_ADMIN_TOKEN", "should-not-leak")

	env := strings.Join(sanitizedSubprocessEnv(), "\n")
	for _, want := range []string{"ALL_PROXY=", "REQUESTS_CA_BUNDLE=", "CURL_CA_BUNDLE=", "XDG_CONFIG_HOME=", "XDG_CACHE_HOME="} {
		if !strings.Contains(env, want) {
			t.Fatalf("expected %s in sanitizedSubprocessEnv", want)
		}
	}
	if strings.Contains(env, "GRAFT_ADMIN_TOKEN=") {
		t.Fatal("expected GRAFT_ADMIN_TOKEN stripped from sanitizedSubprocessEnv")
	}
}

func TestColabExecInFlightSkipsIdleTTLAndBlocksDelete(t *testing.T) {
	now := time.Date(2026, 12, 21, 2, 0, 0, 0, time.UTC)
	store, err := NewStore(StoreConfig{
		DataDir:          t.TempDir(),
		AllowAutoKeyFile: true,
		ColabBinary:      "/bin/echo",
		Now:              func() time.Time { return now },
		CommandRunner: func(context.Context, []string, []byte, string, ...string) ([]byte, []byte, int, error) {
			return []byte("[]"), nil, 0, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	store.colabAccounts["ca_0000000000000010"] = colabAccountRecord{
		Summary: ColabAccountSummary{ID: "ca_0000000000000010", Alias: "acct-exec"},
	}
	store.colabLeases["cl_0000000000000010"] = ColabLease{
		ID:             "cl_0000000000000010",
		AccountID:      "ca_0000000000000010",
		AccountAlias:   "acct-exec",
		SessionName:    "s-exec",
		Status:         LeaseActive,
		LastActiveAt:   now.Add(-2 * time.Hour),
		IdleTTLSeconds: 60,
		ExpiresAt:      now.Add(2 * time.Hour),
	}
	store.mu.Unlock()

	_, cleanup, err := store.SyncAndPrepareColabExec(context.Background(), "cl_0000000000000010", nil, false, ".", "auto", []string{"python3", "-c", "print(1)"}, 30*time.Second)
	if err != nil {
		t.Fatalf("SyncAndPrepareColabExec: %v", err)
	}
	defer cleanup()

	if err := store.DeleteColabAccount("ca_0000000000000010"); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected ErrBusy deleting account during active exec, got %v", err)
	}
	if n := store.ReapExpiredLeases(context.Background()); n != 0 {
		t.Fatalf("expected IdleTTL reap skipped while exec in flight, reaped %d", n)
	}
	cleanup()
	if n := store.ReapExpiredLeases(context.Background()); n != 0 {
		t.Fatalf("expected cleanup to refresh LastActiveAt and prevent immediate IdleTTL reap, reaped %d", n)
	}
}
