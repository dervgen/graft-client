package remoterun

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestVerifyColabAccountRedactsSubfieldsOnError(t *testing.T) {
	dir := t.TempDir()
	const credJSON = `{"type":"authorized_user","refresh_token":"1//SUPER_SECRET_REFRESH_TOKEN","client_secret":"GOCSPX-SUPER_CLIENT_SECRET","client_id":"cid.apps.googleusercontent.com"}`
	store, err := NewStore(StoreConfig{
		DataDir:          dir,
		MasterKey:        strings.Repeat("ab", 32),
		ColabBinary:      "/bin/true",
		AllowLoopbackSSH: true,
		CommandRunner: func(_ context.Context, _ []string, _ []byte, _ string, _ ...string) ([]byte, []byte, int, error) {
			return nil, nil, 1, errors.New("boom refresh_token=1//SUPER_SECRET_REFRESH_TOKEN secret=GOCSPX-SUPER_CLIENT_SECRET")
		},
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	acc, err := store.AddColabAccount(AddColabAccountInput{
		Alias:           "acct-redact",
		AuthMode:        "adc",
		CredentialsJSON: credJSON,
	})
	if err != nil {
		t.Fatalf("AddColabAccount: %v", err)
	}
	res, vErr := store.VerifyColabAccount(context.Background(), acc.ID)
	if vErr == nil {
		t.Fatal("expected verify error")
	}
	if strings.Contains(res.Account.LastError, "SUPER_SECRET_REFRESH_TOKEN") || strings.Contains(res.Account.LastError, "GOCSPX-SUPER_CLIENT_SECRET") {
		t.Fatalf("LastError leaked secret subfield: %q", res.Account.LastError)
	}
	if strings.Contains(vErr.Error(), "SUPER_SECRET_REFRESH_TOKEN") || strings.Contains(vErr.Error(), "GOCSPX-SUPER_CLIENT_SECRET") {
		t.Fatalf("returned error leaked secret subfield: %q", vErr.Error())
	}
}

func TestDeleteColabAccountSerializesWithConcurrentVerify(t *testing.T) {
	dir := t.TempDir()
	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce sync.Once
	store, err := NewStore(StoreConfig{
		DataDir:          dir,
		MasterKey:        strings.Repeat("cd", 32),
		ColabBinary:      "/bin/true",
		AllowLoopbackSSH: true,
		CommandRunner: func(_ context.Context, _ []string, _ []byte, _ string, args ...string) ([]byte, []byte, int, error) {
			if len(args) > 0 && args[len(args)-1] == "sessions" {
				startOnce.Do(func() { close(started) })
				<-release
				return []byte("no active sessions\n"), nil, 0, nil
			}
			return []byte("Balance: 10.0\n"), nil, 0, nil
		},
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	acc, err := store.AddColabAccount(AddColabAccountInput{
		Alias:           "acct-lock",
		AuthMode:        "adc",
		CredentialsJSON: `{"type":"authorized_user","refresh_token":"tok-123456789"}`,
	})
	if err != nil {
		t.Fatalf("AddColabAccount: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = store.VerifyColabAccount(context.Background(), acc.ID)
	}()

	<-started
	delDone := make(chan error, 1)
	go func() {
		delDone <- store.DeleteColabAccount(acc.ID)
	}()

	select {
	case dErr := <-delDone:
		t.Fatalf("DeleteColabAccount should block until in-flight Verify finishes, got %v", dErr)
	case <-time.After(50 * time.Millisecond):
	}

	close(release)
	wg.Wait()
	if dErr := <-delDone; dErr != nil {
		t.Fatalf("DeleteColabAccount: %v", dErr)
	}
	for _, remaining := range store.ListColab().Accounts {
		if remaining.ID == acc.ID {
			t.Fatalf("deleted account %s still present in ListColab().Accounts", acc.ID)
		}
	}
	accountStateDir := filepath.Join(dir, "state", "colab", acc.Alias)
	if _, statErr := os.Stat(accountStateDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected account state dir %s to be removed, statErr=%v", accountStateDir, statErr)
	}
	store.mu.Lock()
	lockEntries := len(store.colabAccLocks)
	store.mu.Unlock()
	if lockEntries != 0 {
		t.Fatalf("expected colabAccLocks to be empty after delete, got %d entries", lockEntries)
	}
}

func TestVerifyColabAccountWrapsContextErrorsWithoutSecretLeak(t *testing.T) {
	const credJSON = `{"type":"authorized_user","refresh_token":"1//CTX_SECRET_TOKEN","client_secret":"GOCSPX-CTX_SECRET_VAL"}`
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "canceled", err: context.Canceled},
		{name: "deadline", err: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := NewStore(StoreConfig{
				DataDir:          t.TempDir(),
				MasterKey:        strings.Repeat("ef", 32),
				ColabBinary:      "/bin/true",
				AllowLoopbackSSH: true,
				CommandRunner: func(_ context.Context, _ []string, _ []byte, _ string, _ ...string) ([]byte, []byte, int, error) {
					return nil, []byte("err refresh_token=1//CTX_SECRET_TOKEN secret=GOCSPX-CTX_SECRET_VAL"), 1, tc.err
				},
			})
			if err != nil {
				t.Fatalf("NewStore: %v", err)
			}
			defer store.Close()

			acc, err := store.AddColabAccount(AddColabAccountInput{
				Alias:           "acct-ctx",
				AuthMode:        "adc",
				CredentialsJSON: credJSON,
			})
			if err != nil {
				t.Fatalf("AddColabAccount: %v", err)
			}
			res, vErr := store.VerifyColabAccount(context.Background(), acc.ID)
			if !errors.Is(vErr, tc.err) {
				t.Fatalf("expected errors.Is(%v, %v)", vErr, tc.err)
			}
			if strings.Contains(vErr.Error(), "CTX_SECRET") || strings.Contains(res.Account.LastError, "CTX_SECRET") {
				t.Fatalf("secret leaked: err=%q last_error=%q", vErr.Error(), res.Account.LastError)
			}
		})
	}
}

func TestApplyColabLeaseConcurrentMaxTotalSessionsOne(t *testing.T) {
	var (
		mu             sync.Mutex
		createdSession string
		newCalls       atomic.Int32
		lastLeaseCount atomic.Int32
	)
	store, err := NewStore(StoreConfig{
		DataDir:          t.TempDir(),
		MasterKey:        strings.Repeat("12", 32),
		ColabBinary:      "/bin/true",
		AllowLoopbackSSH: true,
		OnLeaseCountChanged: func(active int) {
			lastLeaseCount.Store(int32(active))
		},
		CommandRunner: func(_ context.Context, _ []string, _ []byte, _ string, args ...string) ([]byte, []byte, int, error) {
			cmd := ""
			for i := 0; i < len(args); i++ {
				switch args[i] {
				case "sessions", "usage", "new", "stop":
					cmd = args[i]
				}
				if cmd != "" {
					break
				}
			}
			switch cmd {
			case "sessions":
				mu.Lock()
				s := createdSession
				mu.Unlock()
				if s == "" {
					return []byte("no active sessions\n"), nil, 0, nil
				}
				return []byte("[" + s + "] T4 running\n"), nil, 0, nil
			case "usage":
				return []byte("Balance: 50.0\n"), nil, 0, nil
			case "new":
				newCalls.Add(1)
				time.Sleep(40 * time.Millisecond)
				for i := 0; i+1 < len(args); i++ {
					if args[i] == "-s" {
						mu.Lock()
						createdSession = args[i+1]
						mu.Unlock()
						break
					}
				}
				return []byte("created\n"), nil, 0, nil
			default:
				return []byte("ok\n"), nil, 0, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	minReserve := 1.0
	_, err = store.AddColabAccount(AddColabAccountInput{
		Alias:            "acct-cap1",
		AuthMode:         "adc",
		CredentialsJSON:  `{"type":"authorized_user","refresh_token":"1//cap1-secret-tok"}`,
		MaxSameGPU:       1,
		MaxTotalSessions: 1,
		MinCUReserve:     &minReserve,
	})
	if err != nil {
		t.Fatalf("AddColabAccount: %v", err)
	}

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, errs[idx] = store.ApplyColabLease(context.Background(), ApplyColabInput{
				Accelerator: "T4",
				Purpose:     "concurrent cap test",
			})
		}(i)
	}
	wg.Wait()

	okCount := 0
	quotaCount := 0
	for _, e := range errs {
		if e == nil {
			okCount++
		} else if errors.Is(e, ErrQuotaExceeded) {
			quotaCount++
		} else {
			t.Fatalf("unexpected error: %v", e)
		}
	}
	if okCount != 1 || quotaCount != 1 || newCalls.Load() != 1 {
		t.Fatalf("expected 1 success + 1 ErrQuotaExceeded + 1 new call, got ok=%d quota=%d newCalls=%d errs=%v", okCount, quotaCount, newCalls.Load(), errs)
	}
	if lastLeaseCount.Load() != 1 {
		t.Fatalf("expected OnLeaseCountChanged=1, got %d", lastLeaseCount.Load())
	}
}

func TestStopColabBestEffortAndDoubleFailureRetainsLeaseError(t *testing.T) {
	dir := t.TempDir()
	var notified atomic.Int32
	store, err := NewStore(StoreConfig{
		DataDir:          dir,
		MasterKey:        strings.Repeat("34", 32),
		ColabBinary:      "/bin/true",
		AllowLoopbackSSH: true,
		OnLeaseCountChanged: func(active int) {
			notified.Store(int32(active))
		},
		CommandRunner: func(_ context.Context, _ []string, _ []byte, _ string, args ...string) ([]byte, []byte, int, error) {
			cmd := ""
			for _, a := range args {
				if a == "sessions" || a == "usage" || a == "new" || a == "stop" {
					cmd = a
					break
				}
			}
			switch cmd {
			case "sessions":
				return []byte("no active sessions\n"), nil, 0, nil
			case "usage":
				return []byte("Balance: 50.0\n"), nil, 0, nil
			case "new":
				return []byte("created\n"), nil, 0, nil
			case "stop":
				return nil, []byte("stop boom refresh_token=1//STOP_SECRET_TOKEN"), 1, nil
			default:
				return nil, nil, 0, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	acc, err := store.AddColabAccount(AddColabAccountInput{
		Alias:           "acct-dblfail",
		AuthMode:        "adc",
		CredentialsJSON: `{"type":"authorized_user","refresh_token":"1//STOP_SECRET_TOKEN"}`,
	})
	if err != nil {
		t.Fatalf("AddColabAccount: %v", err)
	}
	store.mu.Lock()
	rec := store.colabAccounts[acc.ID]
	store.mu.Unlock()

	// 1. Direct check: rc != 0 with nil runErr must return a sanitized error.
	stopErr := store.stopColabSessionBestEffort(context.Background(), rec, "graft-test-stop")
	if stopErr == nil {
		t.Fatal("expected error when colab stop exits non-zero with nil runErr")
	}
	if strings.Contains(stopErr.Error(), "STOP_SECRET_TOKEN") {
		t.Fatalf("stopColabSessionBestEffort leaked secret: %q", stopErr.Error())
	}

	// 2. Force saveLeasesLocked failure by replacing leasesPath with a non-empty directory.
	if err := os.MkdirAll(filepath.Join(store.leasesPath, "blocker"), 0o700); err != nil {
		t.Fatalf("mkdir leasesPath blocker: %v", err)
	}
	if _, applyErr := store.ApplyColabLease(context.Background(), ApplyColabInput{
		Accelerator: "T4",
		Purpose:     "double-failure retention test",
	}); applyErr == nil {
		t.Fatal("expected ApplyColabLease to fail when leasesPath cannot be written")
	}

	leases := store.ListColab().Leases
	if len(leases) != 1 || leases[0].Status != LeaseError {
		t.Fatalf("expected 1 retained LeaseError entry, got %+v", leases)
	}
	if strings.Contains(leases[0].LastError, "STOP_SECRET_TOKEN") {
		t.Fatalf("retained LeaseError leaked secret: %q", leases[0].LastError)
	}
	if notified.Load() != 1 {
		t.Fatalf("expected OnLeaseCountChanged=1 for retained LeaseError, got %d", notified.Load())
	}

	// 3. ReapExpiredLeases must STILL attempt `colab stop` even while leasesPath remains unwritable.
	var stopCalled atomic.Bool
	store.mu.Lock()
	delete(store.leaseRetryAfter, leases[0].ID)
	prevRunner := store.runner
	store.runner = func(ctx context.Context, env []string, stdin []byte, name string, args ...string) ([]byte, []byte, int, error) {
		for _, a := range args {
			if a == "stop" {
				stopCalled.Store(true)
			}
		}
		return prevRunner(ctx, env, stdin, name, args...)
	}
	store.mu.Unlock()
	_ = store.ReapExpiredLeases(context.Background())
	if !stopCalled.Load() {
		t.Fatal("expected ReapExpiredLeases to call colab stop for retained LeaseError even when leasesPath is unwritable")
	}
}

func TestFailedColabNewWithFailedStopRetainsLeaseErrorAndLongQuotaError(t *testing.T) {
	var sessionsFail atomic.Bool
	store, err := NewStore(StoreConfig{
		DataDir:          t.TempDir(),
		MasterKey:        strings.Repeat("56", 32),
		ColabBinary:      "/bin/true",
		AllowLoopbackSSH: true,
		CommandRunner: func(_ context.Context, _ []string, _ []byte, _ string, args ...string) ([]byte, []byte, int, error) {
			cmd := ""
			for _, a := range args {
				if a == "sessions" || a == "usage" || a == "new" || a == "stop" {
					cmd = a
					break
				}
			}
			switch cmd {
			case "sessions":
				if sessionsFail.Load() {
					return nil, nil, 1, nil
				}
				return []byte("no active sessions\n"), nil, 0, nil
			case "usage":
				return []byte("Balance: 50.0\n"), nil, 0, nil
			case "new":
				return nil, []byte("HTTP 412 TooManyAssignments " + strings.Repeat("trace_tail_line ", 30)), 1, nil
			case "stop":
				return nil, nil, 1, nil
			default:
				return nil, nil, 0, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	_, err = store.AddColabAccount(AddColabAccountInput{
		Alias:           "acct-newfail",
		AuthMode:        "adc",
		CredentialsJSON: `{"type":"service_account","private_key":"SA_PRIVATE_KEY_SECRET_XYZ","private_key_id":"SA_KEY_ID_123"}`,
	})
	if err != nil {
		t.Fatalf("AddColabAccount: %v", err)
	}
	if vars := extractColabSecretVariants(`{"type":"service_account","private_key":"SA_PRIVATE_KEY_SECRET_XYZ","private_key_id":"SA_KEY_ID_123"}`); !strings.Contains(strings.Join(vars, ","), "SA_PRIVATE_KEY_SECRET_XYZ") || !strings.Contains(strings.Join(vars, ","), "SA_KEY_ID_123") {
		t.Fatalf("extractColabSecretVariants missed service account secrets: %v", vars)
	}

	_, applyErr := store.ApplyColabLease(context.Background(), ApplyColabInput{
		Accelerator:  "T4",
		FallbackGPUs: []string{"CPU"},
		Purpose:      "failed new retention",
	})
	if !errors.Is(applyErr, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded, got %v", applyErr)
	}
	leases := store.ListColab().Leases
	if len(leases) != 2 || leases[0].Status != LeaseError || leases[1].Status != LeaseError {
		t.Fatalf("expected 2 retained LeaseError entries (T4 quota failover -> CPU), got %+v", leases)
	}
	// Verify silent stop rc=1 with failing sessions probe produces a non-empty LastError message.
	sessionsFail.Store(true)
	_, relErr := store.ReleaseColabLease(context.Background(), leases[0].ID)
	if relErr == nil || !strings.Contains(relErr.Error(), "colab stop exited 1 with empty output") {
		t.Fatalf("expected descriptive silent stop rc=1 error, got %v", relErr)
	}
}

func TestVerifyColabAccountAfterDeleteDoesNotRecreateStateDir(t *testing.T) {
	dir := t.TempDir()
	started := make(chan struct{})
	release := make(chan struct{})
	store, err := NewStore(StoreConfig{
		DataDir:          dir,
		MasterKey:        strings.Repeat("78", 32),
		ColabBinary:      "/bin/true",
		AllowLoopbackSSH: true,
		CommandRunner: func(_ context.Context, _ []string, _ []byte, _ string, _ ...string) ([]byte, []byte, int, error) {
			return []byte("no active sessions\n"), nil, 0, nil
		},
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	acc, err := store.AddColabAccount(AddColabAccountInput{
		Alias:           "acct-delrace",
		AuthMode:        "adc",
		CredentialsJSON: `{"type":"authorized_user","refresh_token":"1//delrace-tok"}`,
	})
	if err != nil {
		t.Fatalf("AddColabAccount: %v", err)
	}
	// Hold account mutex so VerifyColabAccount blocks while Delete waits behind or runs first.
	hold := store.acquireColabAccountMutex(acc.Alias)
	verifyDone := make(chan error, 1)
	go func() {
		close(started)
		_, vErr := store.VerifyColabAccount(context.Background(), acc.ID)
		verifyDone <- vErr
	}()
	<-started
	time.Sleep(30 * time.Millisecond)
	store.mu.Lock()
	delete(store.colabAccounts, acc.ID)
	store.mu.Unlock()
	close(release)
	hold()
	<-release
	vErr := <-verifyDone
	if !errors.Is(vErr, ErrNotFound) {
		t.Fatalf("expected ErrNotFound when account deleted before Verify acquired lock, got %v", vErr)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "state", "colab", acc.Alias)); !os.IsNotExist(statErr) {
		t.Fatalf("VerifyColabAccount recreated state/colab/%s after delete: %v", acc.Alias, statErr)
	}
}
