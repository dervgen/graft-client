package remoterun

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// GPUResource identifies one acquired GPU execution slot returned by a GPURunner.
type GPUResource struct {
	Backend      string
	LeaseID      string
	SessionName  string
	Accelerator  string
	TargetID     string
	AccountAlias string
	ExpiresAt    time.Time
}

// GPURunRequest describes a GPU test invocation against a workspace and optional prebuilt artifacts.
type GPURunRequest struct {
	AccountID       string
	Accelerator     string
	FallbackGPUs    []string
	Purpose         string
	WorkspaceID     string
	TTL             string
	IdleTTL         string
	Confirm         bool
	TargetID        string
	Sources         []SyncSource
	MultiRepoLayout bool
	Subdir          string
	PythonEnv       string
	ArtifactTarPath string
	Argv            []string
	Timeout         time.Duration
}

// GPURunner abstracts allocating, preparing, and releasing GPU test backends
// (Google Colab, SSH GPU hosts, and future pluggable backends).
type GPURunner interface {
	Backend() string
	Acquire(ctx context.Context, req GPURunRequest) (GPUResource, error)
	PrepareExec(ctx context.Context, res GPUResource, req GPURunRequest) (*exec.Cmd, func(), error)
	Release(ctx context.Context, res GPUResource) error
}

// ParseGPUSpec parses --gpu values such as "colab", "colab:L4", "colab:T4 --high-mem",
// bare Colab tiers ("T4", "L4", "A100"), or "ssh:<target_id>".
func ParseGPUSpec(raw string) (backend, targetOrTier string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", nil
	}
	low := strings.ToLower(trimmed)
	if low == "colab" {
		return "colab", "T4", nil
	}
	if strings.HasPrefix(low, "colab:") {
		tierRaw := strings.TrimSpace(trimmed[len("colab:"):])
		tier, nErr := NormalizeColabAccelerator(tierRaw)
		if nErr != nil {
			return "", "", nErr
		}
		return "colab", tier, nil
	}
	if strings.HasPrefix(low, "ssh:") {
		targetID := strings.TrimSpace(trimmed[len("ssh:"):])
		if !targetIDPattern.MatchString(targetID) {
			return "", "", fmt.Errorf("%w: invalid ssh gpu target id %q", ErrInvalidInput, targetID)
		}
		return "ssh", targetID, nil
	}
	if tier, nErr := NormalizeColabAccelerator(trimmed); nErr == nil {
		return "colab", tier, nil
	}
	return "", "", fmt.Errorf("%w: unsupported gpu spec %q (expected colab, colab:<tier>, or ssh:<target_id>)", ErrInvalidInput, raw)
}

// ColabGPURunner implements GPURunner using graft's encrypted multi-account Colab lease pool.
type ColabGPURunner struct {
	Store *Store
}

// Backend returns the runner identifier "colab".
func (r ColabGPURunner) Backend() string {
	return "colab"
}

// Acquire allocates a bounded Google Colab VM lease.
func (r ColabGPURunner) Acquire(ctx context.Context, req GPURunRequest) (GPUResource, error) {
	if r.Store == nil {
		return GPUResource{}, fmt.Errorf("%w: colab runner store unavailable", ErrUnavailable)
	}
	lease, err := r.Store.ApplyColabLease(ctx, ApplyColabInput{
		AccountID:    req.AccountID,
		Accelerator:  req.Accelerator,
		FallbackGPUs: req.FallbackGPUs,
		Purpose:      req.Purpose,
		WorkspaceID:  req.WorkspaceID,
		TTL:          req.TTL,
		IdleTTL:      req.IdleTTL,
		Confirm:      req.Confirm,
	})
	if err != nil {
		return GPUResource{}, err
	}
	return GPUResource{
		Backend:      "colab",
		LeaseID:      lease.ID,
		SessionName:  lease.SessionName,
		Accelerator:  lease.Accelerator,
		AccountAlias: lease.AccountAlias,
		ExpiresAt:    lease.ExpiresAt,
	}, nil
}

// PrepareExec uploads sanitized sources and optional prebuilt artifacts to the leased Colab VM.
func (r ColabGPURunner) PrepareExec(ctx context.Context, res GPUResource, req GPURunRequest) (*exec.Cmd, func(), error) {
	if r.Store == nil {
		return nil, nil, fmt.Errorf("%w: colab runner store unavailable", ErrUnavailable)
	}
	return r.Store.SyncAndPrepareColabExecWithArtifacts(
		ctx,
		res.LeaseID,
		req.Sources,
		req.MultiRepoLayout,
		req.Subdir,
		req.PythonEnv,
		req.ArtifactTarPath,
		req.Argv,
		req.Timeout,
	)
}

// Release stops the leased Colab VM and verifies disappearance from active sessions.
func (r ColabGPURunner) Release(ctx context.Context, res GPUResource) error {
	if r.Store == nil || res.LeaseID == "" {
		return nil
	}
	_, err := r.Store.ReleaseColabLease(ctx, res.LeaseID)
	return err
}

// SSHGPURunner implements GPURunner against a registered remote SSH host with GPU hardware.
type SSHGPURunner struct {
	Store *Store
}

// Backend returns the runner identifier "ssh".
func (r SSHGPURunner) Backend() string {
	return "ssh"
}

// Acquire resolves and validates the target SSH host and command allowlist.
func (r SSHGPURunner) Acquire(_ context.Context, req GPURunRequest) (GPUResource, error) {
	if r.Store == nil {
		return GPUResource{}, fmt.Errorf("%w: ssh runner store unavailable", ErrUnavailable)
	}
	tgt, err := r.Store.ValidateSSHExec(req.TargetID, req.Argv)
	if err != nil {
		return GPUResource{}, err
	}
	return GPUResource{
		Backend:  "ssh",
		TargetID: tgt.ID,
	}, nil
}

// PrepareExec syncs sanitized workspace files and prepares the SSH command execution.
func (r SSHGPURunner) PrepareExec(ctx context.Context, res GPUResource, req GPURunRequest) (*exec.Cmd, func(), error) {
	if r.Store == nil {
		return nil, nil, fmt.Errorf("%w: ssh runner store unavailable", ErrUnavailable)
	}
	wsID := strings.TrimSpace(req.WorkspaceID)
	if wsID == "" {
		wsID = "standalone"
	}
	var primaryMount string
	if req.MultiRepoLayout && len(req.Sources) > 0 {
		primaryMount = req.Sources[0].MountName
	}
	unlock, pinnedRec, ok := r.Store.tryLockSSHTargetWSRecord(res.TargetID, wsID)
	if !ok {
		return nil, nil, fmt.Errorf("%w: SSH target %q (%s) is busy with another remote job", ErrBusy, res.TargetID, wsID)
	}
	if len(req.Sources) > 0 {
		if _, _, err := r.Store.syncWorkspaceToSSHRecord(ctx, pinnedRec, wsID, req.Sources, req.MultiRepoLayout); err != nil {
			unlock()
			return nil, nil, err
		}
	}
	cmd, cleanup, err := r.Store.prepareSSHExecCmdRecord(ctx, pinnedRec, wsID, req.Subdir, primaryMount, req.Argv)
	if err != nil {
		unlock()
		return nil, nil, err
	}
	return cmd, func() {
		cleanup()
		unlock()
	}, nil
}

// Release is a no-op for persistent SSH GPU hosts.
func (r SSHGPURunner) Release(_ context.Context, _ GPUResource) error {
	return nil
}
