package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/solum/core/gitx"
)

func TestRunReadOnlyGitWithRetry_TransientTLSSucceeds(t *testing.T) {
	origRun := gitRunForRetry
	origSleep := gitRetrySleep
	t.Cleanup(func() {
		gitRunForRetry = origRun
		gitRetrySleep = origSleep
	})

	attempts := 0
	var sleeps []time.Duration
	gitRetrySleep = func(_ context.Context, d time.Duration) error {
		sleeps = append(sleeps, d)
		return nil
	}
	gitRunForRetry = func(_ context.Context, _ gitx.Options, _ ...string) (gitx.Result, error) {
		attempts++
		if attempts < 3 {
			return gitx.Result{
				Stderr: "fatal: unable to access 'https://github.com/dervgen/graft-server.git/': GnuTLS recv error (-110): The TLS connection was non-properly terminated.",
			}, errors.New("exit status 128")
		}
		return gitx.Result{Stdout: "ok"}, nil
	}

	res, info, err := runReadOnlyGitWithRetry(context.Background(), toolspec.DomainGitHub, gitx.Options{}, "fetch", "--depth", "50", "https://github.com/dervgen/graft-server.git", "HEAD")
	if err != nil {
		t.Fatalf("expected retry to succeed on attempt 3, got err=%v info=%+v", err, info)
	}
	if res.Stdout != "ok" || attempts != 3 || len(sleeps) != 2 {
		t.Fatalf("unexpected retry stats: stdout=%q attempts=%d sleeps=%d", res.Stdout, attempts, len(sleeps))
	}
}

func TestRunReadOnlyGitWithRetry_NonRetryableCertFailsImmediately(t *testing.T) {
	origRun := gitRunForRetry
	origSleep := gitRetrySleep
	t.Cleanup(func() {
		gitRunForRetry = origRun
		gitRetrySleep = origSleep
	})

	attempts := 0
	gitRetrySleep = func(_ context.Context, _ time.Duration) error {
		t.Fatal("sleep must not be called for non-retryable TLS certificate errors")
		return nil
	}
	gitRunForRetry = func(_ context.Context, _ gitx.Options, _ ...string) (gitx.Result, error) {
		attempts++
		return gitx.Result{
			Stderr: "fatal: unable to access 'https://github.com/a/b.git/': SSL certificate problem: certificate has expired",
		}, errors.New("exit status 128")
	}

	_, info, err := runReadOnlyGitWithRetry(context.Background(), toolspec.DomainGitHub, gitx.Options{}, "fetch", "https://github.com/a/b.git", "HEAD")
	if err == nil {
		t.Fatal("expected error for expired certificate")
	}
	if attempts != 1 {
		t.Fatalf("expected strictly 1 attempt for non-retryable cert error, got %d", attempts)
	}
	if info.ErrorClass != toolspec.ErrClassTLSError || info.Retryable {
		t.Fatalf("expected non-retryable ErrClassTLSError, got %+v", info)
	}
}

// NEG-41-04: Mutating git commands (e.g. git push) must NEVER be retried automatically,
// even when stderr reports a transient TLS reset.
func TestRunReadOnlyGitWithRetry_NeverRetriesMutatingGitPush(t *testing.T) {
	origRun := gitRunForRetry
	origSleep := gitRetrySleep
	t.Cleanup(func() {
		gitRunForRetry = origRun
		gitRetrySleep = origSleep
	})

	attempts := 0
	gitRetrySleep = func(_ context.Context, _ time.Duration) error {
		t.Fatal("NEG-41-04 violation: sleep/retry invoked for mutating git push")
		return nil
	}
	gitRunForRetry = func(_ context.Context, _ gitx.Options, _ ...string) (gitx.Result, error) {
		attempts++
		return gitx.Result{
			Stderr: "error: RPC failed; curl 56 GnuTLS recv error (-110): The TLS connection was non-properly terminated.",
		}, errors.New("exit status 128")
	}

	_, info, err := runReadOnlyGitWithRetry(context.Background(), toolspec.DomainGitHub, gitx.Options{}, "push", "origin", "feat/x")
	if err == nil {
		t.Fatal("expected git push error")
	}
	if attempts != 1 {
		t.Fatalf("NEG-41-04 violation: expected strictly 1 attempt for git push, got %d", attempts)
	}
	if !info.Retryable {
		t.Fatalf("expected transient TLS error to be classified Retryable=true (but not auto-retried for push), got %+v", info)
	}
}

func TestRunReadOnlyGitWithRetry_RespectsContextCancel(t *testing.T) {
	origRun := gitRunForRetry
	origSleep := gitRetrySleep
	t.Cleanup(func() {
		gitRunForRetry = origRun
		gitRetrySleep = origSleep
	})

	ctx, cancel := context.WithCancel(context.Background())
	attempts := 0
	gitRetrySleep = func(c context.Context, _ time.Duration) error {
		cancel()
		return c.Err()
	}
	gitRunForRetry = func(_ context.Context, _ gitx.Options, _ ...string) (gitx.Result, error) {
		attempts++
		return gitx.Result{Stderr: "fatal: early EOF"}, errors.New("exit status 128")
	}

	_, _, err := runReadOnlyGitWithRetry(ctx, toolspec.DomainGitHub, gitx.Options{}, "ls-remote", "--symref", "https://github.com/a/b.git", "HEAD")
	if err == nil {
		t.Fatal("expected error after context cancel")
	}
	if attempts != 1 {
		t.Fatalf("expected 1 attempt before cancel aborted backoff, got %d", attempts)
	}
}

func TestReconcileAndSummarizeUpdateState_HigherRunningVersionSelfHeals(t *testing.T) {
	stateDir := t.TempDir()
	orig := UpdateState{
		InstallID:       "inst_test_123",
		LastSeqByTrack:  map[string]uint64{"stable": 42},
		Phase:           UpdatePhaseVerified,
		ToVersion:       "1.12.0",
		LatestVersion:   "1.12.0",
		LastGoodVersion: "1.12.0",
		LastStatus:      "verified",
		LastError:       "old error",
		CrashCount:      2,
		FailedVersions:  []string{"1.12.0"},
	}
	if err := SaveUpdateState(stateDir, orig); err != nil {
		t.Fatalf("SaveUpdateState: %v", err)
	}

	// Same version must not be archived.
	archived, err := ReconcileUpdateStateForRunningVersion(stateDir, "1.12.0")
	if err != nil || archived {
		t.Fatalf("expected no archive for equal version, got archived=%v err=%v", archived, err)
	}
	if sum := SummarizeUpdateStateForVersion(orig, "1.12.0"); sum == nil || sum.TargetVersion != "1.12.0" {
		t.Fatalf("expected summary preserved for equal version, got %+v", sum)
	}

	// Non-SemVer dev string must not clobber persisted state.
	archived, err = ReconcileUpdateStateForRunningVersion(stateDir, "dev")
	if err != nil || archived {
		t.Fatalf("expected no archive for non-semver version, got archived=%v err=%v", archived, err)
	}

	// Strictly newer manually deployed version (1.14.0-dev > 1.12.0) must archive stale target
	// while preserving InstallID and anti-rollback LastSeq.
	if sum := SummarizeUpdateStateForVersion(orig, "1.14.0-dev"); sum != nil {
		t.Fatalf("expected nil summary for stale target below running version, got %+v", sum)
	}
	archived, err = ReconcileUpdateStateForRunningVersion(stateDir, "1.14.0-dev")
	if err != nil || !archived {
		t.Fatalf("expected stale state to be archived for 1.14.0-dev > 1.12.0, got archived=%v err=%v", archived, err)
	}
	reloaded, err := LoadUpdateState(stateDir)
	if err != nil {
		t.Fatalf("LoadUpdateState: %v", err)
	}
	if reloaded.Phase != UpdatePhaseIdle || reloaded.ToVersion != "" || reloaded.LatestVersion != "" || reloaded.LastError != "" || reloaded.CrashCount != 0 || len(reloaded.FailedVersions) != 0 {
		t.Fatalf("expected stale fields cleared, got %+v", reloaded)
	}
	if reloaded.InstallID != "inst_test_123" || reloaded.LastSeqByTrack["stable"] != 42 || reloaded.LastGoodVersion != "1.14.0-dev" {
		t.Fatalf("expected InstallID/LastSeqByTrack preserved and LastGoodVersion updated, got %+v", reloaded)
	}
	if sum := loadUpdateStatusSummary(stateDir, "", "1.14.0-dev"); sum != nil && sum.TargetVersion != "" {
		t.Fatalf("expected no stale target_version after reconciliation, got %+v", sum)
	}
}
