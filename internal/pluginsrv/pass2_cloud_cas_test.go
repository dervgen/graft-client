package pluginsrv

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/remoterun"
)

type stubCloudLedger struct {
	leases         map[string]remoterun.CloudLease
	claimErr       error
	claimResult    bool
	markedStatus   string
	markedAttempts int
	markedLastErr  string
	markCalls      int
}

func (s *stubCloudLedger) UpsertCloudLease(_ context.Context, lease remoterun.CloudLease) error {
	if s.leases == nil {
		s.leases = make(map[string]remoterun.CloudLease)
	}
	s.leases[lease.LeaseID] = lease
	return nil
}

func (s *stubCloudLedger) TouchCloudLease(_ context.Context, _ string, _ time.Time, _ time.Duration) error {
	return nil
}

func (s *stubCloudLedger) FindReusableCloudLease(_ context.Context, _, _, _, _ string, _ time.Time) (remoterun.CloudLease, bool, error) {
	return remoterun.CloudLease{}, false, nil
}

func (s *stubCloudLedger) GetCloudLease(_ context.Context, leaseID string) (remoterun.CloudLease, bool, error) {
	l, ok := s.leases[leaseID]
	return l, ok, nil
}

func (s *stubCloudLedger) ClaimCloudLeaseForReap(_ context.Context, _ string, _ time.Time) (bool, error) {
	if s.claimErr != nil {
		return false, s.claimErr
	}
	return s.claimResult, nil
}

func (s *stubCloudLedger) MarkCloudLeaseStatus(_ context.Context, leaseID, status, lastErr string, attempts int) error {
	s.markCalls++
	s.markedStatus = status
	s.markedLastErr = lastErr
	s.markedAttempts = attempts
	if l, ok := s.leases[leaseID]; ok {
		l.Status = status
		l.LastError = lastErr
		l.ReapAttempts = attempts
		s.leases[leaseID] = l
	}
	return nil
}

func (s *stubCloudLedger) ListDueCloudLeases(_ context.Context, _ time.Time) ([]remoterun.CloudLease, error) {
	return nil, nil
}

func (s *stubCloudLedger) ListActiveCloudLeases(_ context.Context, _ time.Time) ([]remoterun.CloudLease, error) {
	return nil, nil
}

func TestPluginGCPReapClaimErrorFailClosedAndAttemptIncrement(t *testing.T) {
	describeJSON := `{"name":"graft-vm-1","zone":"zones/us-central1-a","status":"RUNNING","labels":{"managed-by":"graft-agent","graft-lease":"gcp-lease-1"}}`

	// 1. Non-nil cErr from ClaimCloudLeaseForReap must fail closed / skip without invoking stop.
	var stopCalled atomic.Int32
	runner := &fakeCommandRunner{
		bins: map[string]string{"gcloud": "/usr/bin/gcloud"},
		handle: func(_ string, args []string) ([]byte, []byte, error) {
			if len(args) >= 3 && args[2] == "describe" {
				return []byte(describeJSON), nil, nil
			}
			if len(args) >= 3 && args[2] == "stop" {
				stopCalled.Add(1)
				return nil, []byte("should not stop"), errors.New("unexpected stop")
			}
			return nil, nil, errors.New("unexpected gcloud args")
		},
	}
	ledgerErr := &stubCloudLedger{
		leases: map[string]remoterun.CloudLease{
			"gcp_lease_1": {LeaseID: "gcp_lease_1", Provider: remoterun.CloudProviderGCP, Status: remoterun.CloudLeaseStatusActive, ReapAttempts: 2},
		},
		claimErr: errors.New("sqlite busy"),
	}
	h1 := &gcpHandler{runner: runner, ledger: ledgerErr, now: time.Now}
	out1, err := h1.handleReap(context.Background(), map[string]any{
		"instance": "graft-vm-1",
		"zone":     "us-central1-a",
		"dry_run":  false,
	})
	if err != nil {
		t.Fatalf("handleReap claim error should skip cleanly, got err=%v", err)
	}
	if stopCalled.Load() != 0 {
		t.Fatalf("gcloud stop must NOT run when ClaimCloudLeaseForReap errors")
	}
	m1 := out1.(map[string]any)
	targets := m1["targets"].([]map[string]any)
	if len(targets) != 1 || targets[0]["skipped_reason"] != "ledger_claim_error" {
		t.Fatalf("expected skipped_reason=ledger_claim_error, got %+v", targets)
	}

	// 2. Stop failure after claiming must increment ReapAttempts (2 -> 3), not reset to 1.
	ledgerInc := &stubCloudLedger{
		leases: map[string]remoterun.CloudLease{
			"gcp_lease_1": {LeaseID: "gcp_lease_1", Provider: remoterun.CloudProviderGCP, Status: remoterun.CloudLeaseStatusReapFailed, ReapAttempts: 2},
		},
		claimResult: true,
	}
	h2 := &gcpHandler{runner: runner, ledger: ledgerInc, now: time.Now}
	_, err = h2.handleReap(context.Background(), map[string]any{
		"instance": "graft-vm-1",
		"zone":     "us-central1-a",
		"dry_run":  false,
	})
	if err == nil {
		t.Fatal("expected stop failure error")
	}
	if ledgerInc.markedStatus != remoterun.CloudLeaseStatusReapFailed || ledgerInc.markedAttempts != 3 {
		t.Fatalf("expected reap_failed with attempts=3 (rec.ReapAttempts+1), got status=%q attempts=%d", ledgerInc.markedStatus, ledgerInc.markedAttempts)
	}
}

type mockColabCASBackend struct {
	releaseCalls atomic.Int32
	releaseErr   error
}

func (m *mockColabCASBackend) ListColab() remoterun.ListColabResult {
	return remoterun.ListColabResult{}
}

func (m *mockColabCASBackend) ApplyColabLease(_ context.Context, _ remoterun.ApplyColabInput) (remoterun.ColabLease, error) {
	return remoterun.ColabLease{}, nil
}

func (m *mockColabCASBackend) ReleaseColabLease(_ context.Context, leaseID string) (remoterun.ReleaseColabResult, error) {
	m.releaseCalls.Add(1)
	if m.releaseErr != nil {
		return remoterun.ReleaseColabResult{}, m.releaseErr
	}
	return remoterun.ReleaseColabResult{Lease: remoterun.ColabLease{ID: leaseID, Status: remoterun.LeaseReleased}}, nil
}

func (m *mockColabCASBackend) SyncAndPrepareColabExec(_ context.Context, _ string, _ []remoterun.SyncSource, _ bool, _, _ string, _ []string, _ time.Duration) (*exec.Cmd, func(), error) {
	return nil, nil, errors.New("unused")
}

func (m *mockColabCASBackend) CleanupColabRunArtifacts(_ context.Context, _, _ string) {}

func TestPluginColabReleaseCASGuards(t *testing.T) {
	t.Run("reap_in_progress_skips_double_reap", func(t *testing.T) {
		backend := &mockColabCASBackend{}
		ledger := &stubCloudLedger{
			leases: map[string]remoterun.CloudLease{
				"cl_1": {LeaseID: "cl_1", Provider: remoterun.CloudProviderColab, Status: remoterun.CloudLeaseStatusActive},
			},
			claimResult: false, // Another reaper already holds the CAS claim.
		}
		h := &colabHandler{backend: backend, ledger: ledger, now: time.Now}
		res, err := h.handleRelease(context.Background(), map[string]any{"lease_id": "cl_1"})
		if err != nil {
			t.Fatalf("handleRelease: %v", err)
		}
		if backend.releaseCalls.Load() != 0 {
			t.Fatalf("ReleaseColabLease must NOT run when CAS claim returns false (calls=%d)", backend.releaseCalls.Load())
		}
		m := res.(map[string]any)
		if m["skipped_reason"] != "reap_in_progress" {
			t.Fatalf("expected skipped_reason=reap_in_progress, got %+v", m)
		}
	})

	t.Run("already_released_skips", func(t *testing.T) {
		backend := &mockColabCASBackend{}
		ledger := &stubCloudLedger{
			leases: map[string]remoterun.CloudLease{
				"cl_done": {LeaseID: "cl_done", Provider: remoterun.CloudProviderColab, Status: remoterun.CloudLeaseStatusReleased},
			},
		}
		h := &colabHandler{backend: backend, ledger: ledger, now: time.Now}
		res, err := h.handleRelease(context.Background(), map[string]any{"lease_id": "cl_done"})
		if err != nil {
			t.Fatalf("handleRelease: %v", err)
		}
		if backend.releaseCalls.Load() != 0 {
			t.Fatalf("ReleaseColabLease must NOT run for already released lease")
		}
		m := res.(map[string]any)
		if m["skipped_reason"] != "already_released" {
			t.Fatalf("expected skipped_reason=already_released, got %+v", m)
		}
	})

	t.Run("claim_error_fails_closed", func(t *testing.T) {
		backend := &mockColabCASBackend{}
		ledger := &stubCloudLedger{
			leases: map[string]remoterun.CloudLease{
				"cl_err": {LeaseID: "cl_err", Provider: remoterun.CloudProviderColab, Status: remoterun.CloudLeaseStatusActive},
			},
			claimErr: errors.New("db locked"),
		}
		h := &colabHandler{backend: backend, ledger: ledger, now: time.Now}
		if _, err := h.handleRelease(context.Background(), map[string]any{"lease_id": "cl_err"}); err == nil || !strings.Contains(err.Error(), "db locked") {
			t.Fatalf("expected fail-closed claim error, got err=%v", err)
		}
		if backend.releaseCalls.Load() != 0 {
			t.Fatalf("ReleaseColabLease must NOT run when CAS claim errors")
		}
	})

	t.Run("release_failure_marks_reap_failed_with_incremented_attempts", func(t *testing.T) {
		backend := &mockColabCASBackend{releaseErr: errors.New("colab cli exit 1")}
		ledger := &stubCloudLedger{
			leases: map[string]remoterun.CloudLease{
				"cl_fail": {LeaseID: "cl_fail", Provider: remoterun.CloudProviderColab, Status: remoterun.CloudLeaseStatusReapFailed, ReapAttempts: 2},
			},
			claimResult: true,
		}
		h := &colabHandler{backend: backend, ledger: ledger, now: time.Now}
		if _, err := h.handleRelease(context.Background(), map[string]any{"lease_id": "cl_fail"}); err == nil {
			t.Fatal("expected release error")
		}
		if ledger.markedStatus != remoterun.CloudLeaseStatusReapFailed || ledger.markedAttempts != 3 {
			t.Fatalf("expected reap_failed attempts=3, got status=%q attempts=%d", ledger.markedStatus, ledger.markedAttempts)
		}
	})
}
