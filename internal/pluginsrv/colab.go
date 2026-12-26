package pluginsrv

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-common/toolspec"
)

// ColabBackend abstracts remoterun.Store operations for the bundled Colab MCP plugin.
type ColabBackend interface {
	ListColab() remoterun.ListColabResult
	ApplyColabLease(ctx context.Context, in remoterun.ApplyColabInput) (remoterun.ColabLease, error)
	ReleaseColabLease(ctx context.Context, leaseID string) (remoterun.ReleaseColabResult, error)
	SyncAndPrepareColabExec(ctx context.Context, leaseID string, sources []remoterun.SyncSource, multiRepoLayout bool, subdir, pythonEnv string, argv []string, timeout time.Duration) (*exec.Cmd, func(), error)
	CleanupColabRunArtifacts(ctx context.Context, leaseID, runID string)
}

// ColabOptions configures the bundled Google Colab MCP plugin server.
type ColabOptions struct {
	Backend     ColabBackend
	LeaseLedger remoterun.CloudLeaseLedger
	Now         func() time.Time
}

// NewColabServer constructs the bundled Google Colab MCP stdio server reusing local remoterun.Store.
func NewColabServer(opts ColabOptions) *Server {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	h := &colabHandler{
		backend: opts.Backend,
		ledger:  opts.LeaseLedger,
		now:     nowFn,
	}
	return NewServer("graft-plugin-colab", "1.1.0", []ToolDef{
		{
			Name:        "colab_list",
			Description: "List host Google Colab CLI readiness, structured auth_status guidance, enrolled masked account pool slots, and active/recent GPU runtime leases (read-only).",
			Annotations: ToolAnnotations{
				Title:           "List Google Colab Accounts & Leases",
				ReadOnlyHint:    boolPtr(true),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
			Handler: h.handleList,
		},
		{
			Name:        "colab_apply",
			Description: "Allocate (or reuse an existing active) Google Colab GPU runtime lease (defaults to T4 and reuse_existing=true; expensive tiers A100/H100/G4 require confirm=true).",
			Annotations: ToolAnnotations{
				Title:           "Allocate Google Colab Lease",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"account_id":     map[string]any{"type": "string", "description": "Optional specific Colab account ID."},
					"accelerator":    map[string]any{"type": "string", "description": "Accelerator tier (CPU, T4, T4 --high-mem, L4, A100, H100, G4; default T4)."},
					"fallback_gpus":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"purpose":        map[string]any{"type": "string"},
					"workspace_id":   map[string]any{"type": "string", "description": "Optional workspace identifier for session lease reuse and tracking."},
					"session_scope":  map[string]any{"type": "string", "description": "Optional session scope identifier for reusing an active matching lease."},
					"reuse_existing": map[string]any{"type": "boolean", "description": "Reuse an existing active lease with matching accelerator/scope when true (default true)."},
					"ttl":            map[string]any{"type": "string", "description": "Lease TTL (e.g. 1h, max 4h)."},
					"idle_ttl":       map[string]any{"type": "string", "description": "Idle timeout (e.g. 15m)."},
					"confirm":        map[string]any{"type": "boolean", "description": "Required true for A100/H100/G4 tiers."},
				},
			},
			Handler: h.handleApply,
		},
		{
			Name:        "colab_run_task",
			Description: "Run an allowlisted command inside an active Google Colab lease with verifiable exit-code sentinel enforcement.",
			Annotations: ToolAnnotations{
				Title:           "Run Task on Google Colab Lease",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"lease_id":        map[string]any{"type": "string", "description": "Active Colab lease ID returned by colab_apply."},
					"argv":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Allowlisted command argv to execute."},
					"python_env":      map[string]any{"type": "string", "enum": []string{"auto", "venv312", "system"}},
					"timeout_seconds": map[string]any{"type": "integer", "description": "Command timeout in seconds (10..1800, default 300)."},
				},
				"required": []string{"lease_id", "argv"},
			},
			Handler: h.handleRunTask,
		},
		{
			Name:        "colab_release",
			Description: "Stop and release an owned Google Colab runtime lease by lease_id (ownership-scoped teardown).",
			Annotations: ToolAnnotations{
				Title:           "Release Google Colab Lease",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"lease_id": map[string]any{"type": "string", "description": "Colab lease ID to stop and release."},
				},
				"required": []string{"lease_id"},
			},
			Handler: h.handleRelease,
		},
	})
}

type colabHandler struct {
	backend ColabBackend
	ledger  remoterun.CloudLeaseLedger
	now     func() time.Time
}

func (h *colabHandler) requireBackend() (ColabBackend, error) {
	if h.backend == nil {
		return nil, errors.New("colab runner store is unavailable on this agent host")
	}
	return h.backend, nil
}

func (h *colabHandler) handleList(_ context.Context, _ map[string]any) (any, error) {
	b, err := h.requireBackend()
	if err != nil {
		return nil, err
	}
	listed := b.ListColab()
	enrolled := len(listed.Accounts)
	expired := 0
	healthy := 0
	for _, acc := range listed.Accounts {
		if strings.EqualFold(acc.Status, remoterun.StatusError) {
			expired++
		} else {
			healthy++
		}
	}
	authenticated := listed.ColabAvailable && healthy > 0
	authStatus := map[string]any{
		"cli_installed":     listed.ColabAvailable,
		"authenticated":     authenticated,
		"enrolled_accounts": enrolled,
		"expired_accounts":  expired,
	}
	out := map[string]any{
		"colab_available": listed.ColabAvailable,
		"colab_binary":    listed.ColabBinary,
		"accounts":        listed.Accounts,
		"leases":          listed.Leases,
		"auth_status":     authStatus,
	}
	if !authenticated {
		summary := "No enrolled healthy Google Colab ADC accounts found on this graft-agent host."
		localCmd := "gcloud auth application-default login && colab login"
		if !listed.ColabAvailable {
			summary = "google-colab-cli (colab) is not installed on this graft-agent host."
			localCmd = "Install google-colab-cli (`colab`), run `colab login`, and enroll an ADC account in graft-agent."
		} else if expired > 0 && healthy == 0 {
			summary = "All enrolled Google Colab ADC accounts have expired credentials; re-authenticate locally."
		}
		actionReq := map[string]any{
			"kind":          "local_cli_auth",
			"summary":       summary,
			"local_command": localCmd,
			"verify_tool":   "ext_colab_colab_list",
		}
		authStatus["action_required"] = actionReq
		out["error_code"] = string(toolspec.ErrCodeCloudAuthRequired)
		out["action_required"] = actionReq
	}
	return out, nil
}

func (h *colabHandler) handleApply(ctx context.Context, args map[string]any) (any, error) {
	b, err := h.requireBackend()
	if err != nil {
		return nil, err
	}
	wantAccel := strings.TrimSpace(stringArg(args, "accelerator"))
	if wantAccel == "" {
		wantAccel = "T4"
	}
	if norm, nErr := remoterun.NormalizeColabAccelerator(wantAccel); nErr == nil {
		wantAccel = norm
	}
	wsID := stringArg(args, "workspace_id")
	sessionScope := stringArg(args, "session_scope")
	reuseExisting := boolArg(args, "reuse_existing", true)
	now := h.now().UTC()

	if reuseExisting {
		// 1. Prefer unified SQLite cloud_leases ledger when attached.
		if h.ledger != nil {
			if existing, found, lErr := h.ledger.FindReusableCloudLease(ctx, remoterun.CloudProviderColab, sessionScope, wsID, wantAccel, now); lErr == nil && found {
				_ = h.ledger.TouchCloudLease(ctx, existing.LeaseID, now, remoterun.DefaultColabIdleTTL)
				return map[string]any{
					"id":           existing.LeaseID,
					"lease_id":     existing.LeaseID,
					"session_name": existing.ResourceRef,
					"accelerator":  existing.AcceleratorOrMachine,
					"workspace_id": existing.WorkspaceID,
					"status":       existing.Status,
					"reused":       true,
					"expires_at":   existing.TTLExpiresAt,
				}, nil
			}
		}
		// 2. Also reuse active matching lease directly from remoterun.Store while respecting session_scope isolation (P2-4).
		listed := b.ListColab()
		for _, lease := range listed.Leases {
			if lease.Status != remoterun.LeaseActive {
				continue
			}
			if !lease.ExpiresAt.IsZero() && !lease.ExpiresAt.After(now) {
				continue
			}
			if !strings.EqualFold(lease.Accelerator, wantAccel) {
				continue
			}
			if wsID != "" && lease.WorkspaceID != wsID {
				continue
			}
			if sessionScope != "" {
				if h.ledger == nil {
					continue
				}
				rec, ok, gErr := h.ledger.GetCloudLease(ctx, lease.ID)
				if gErr != nil || !ok || rec.OwnerSessionID != sessionScope {
					continue
				}
			} else if h.ledger != nil {
				if rec, ok, gErr := h.ledger.GetCloudLease(ctx, lease.ID); gErr == nil && ok && rec.OwnerSessionID != "" {
					continue
				}
			}
			if h.ledger != nil {
				_ = h.ledger.TouchCloudLease(ctx, lease.ID, now, remoterun.DefaultColabIdleTTL)
			}
			return map[string]any{
				"id":            lease.ID,
				"lease_id":      lease.ID,
				"session_name":  lease.SessionName,
				"account_alias": lease.AccountAlias,
				"accelerator":   lease.Accelerator,
				"workspace_id":  lease.WorkspaceID,
				"status":        lease.Status,
				"reused":        true,
				"expires_at":    lease.ExpiresAt,
			}, nil
		}
	}

	in := remoterun.ApplyColabInput{
		AccountID:    stringArg(args, "account_id"),
		Accelerator:  stringArg(args, "accelerator"),
		FallbackGPUs: stringSliceArg(args, "fallback_gpus"),
		Purpose:      stringArg(args, "purpose"),
		WorkspaceID:  wsID,
		TTL:          stringArg(args, "ttl"),
		IdleTTL:      stringArg(args, "idle_ttl"),
		Confirm:      boolArg(args, "confirm", false),
	}
	lease, err := b.ApplyColabLease(ctx, in)
	if err != nil {
		return nil, err
	}
	if h.ledger != nil {
		ttlExp := lease.ExpiresAt
		if ttlExp.IsZero() {
			ttlExp = now.Add(remoterun.DefaultColabTTL)
		}
		idleDur := remoterun.DefaultColabIdleTTL
		if lease.IdleTTLSeconds > 0 {
			idleDur = time.Duration(lease.IdleTTLSeconds) * time.Second
		}
		idleExp := now.Add(idleDur)
		if idleExp.After(ttlExp) {
			idleExp = ttlExp
		}
		_ = h.ledger.UpsertCloudLease(ctx, remoterun.CloudLease{
			LeaseID:              lease.ID,
			Provider:             remoterun.CloudProviderColab,
			ResourceRef:          lease.SessionName,
			OwnerSessionID:       sessionScope,
			WorkspaceID:          lease.WorkspaceID,
			AcceleratorOrMachine: lease.Accelerator,
			CreatedAt:            lease.CreatedAt,
			LastUsedAt:           now,
			TTLExpiresAt:         ttlExp,
			IdleExpiresAt:        idleExp,
			Status:               remoterun.CloudLeaseStatusActive,
		})
	}
	return lease, nil
}

func (h *colabHandler) handleRunTask(ctx context.Context, args map[string]any) (any, error) {
	b, err := h.requireBackend()
	if err != nil {
		return nil, err
	}
	leaseID := stringArg(args, "lease_id")
	if leaseID == "" {
		return nil, errors.New("lease_id is required")
	}
	argv := stringSliceArg(args, "argv")
	if len(argv) == 0 {
		return nil, errors.New("argv must be a non-empty string array")
	}
	if err := remoterun.ValidateRemoteCommandArgv(argv, nil); err != nil {
		return nil, err
	}
	pyEnv := strings.ToLower(stringArg(args, "python_env"))
	if pyEnv == "" {
		pyEnv = "auto"
	}
	switch pyEnv {
	case "auto", "venv312", "system":
	default:
		return nil, fmt.Errorf("invalid python_env %q (expected auto, venv312, or system)", pyEnv)
	}
	timeoutSec := intArg(args, "timeout_seconds", 300)
	if timeoutSec < 10 {
		timeoutSec = 10
	}
	if timeoutSec > 1800 {
		timeoutSec = 1800
	}
	if h.ledger != nil {
		_ = h.ledger.TouchCloudLease(ctx, leaseID, h.now().UTC(), remoterun.DefaultColabIdleTTL)
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	cmd, cleanup, err := b.SyncAndPrepareColabExec(runCtx, leaseID, nil, false, ".", pyEnv, argv, time.Duration(timeoutSec)*time.Second)
	if err != nil {
		return nil, err
	}
	if cleanup != nil {
		defer cleanup()
	}
	combined := &tailBuffer{max: maxCommandOutputBytes}
	cmd.Stdout = combined
	cmd.Stderr = combined
	runErr := cmd.Run()
	output := combined.String()
	runID := remoterun.ExtractColabRunIDFromCmd(cmd)
	if runErr != nil {
		if runID != "" {
			b.CleanupColabRunArtifacts(context.Background(), leaseID, runID)
		}
		return nil, fmt.Errorf("colab command failed: %w\n%s", runErr, truncateOutput(output, 4096))
	}
	if runID == "" {
		return nil, errors.New("colab command finished without verifiable per-run sentinel ID")
	}
	exitCode, found := remoterun.ParseColabExitSentinelForRun(output, runID)
	if !found {
		b.CleanupColabRunArtifacts(context.Background(), leaseID, runID)
		return nil, fmt.Errorf("colab command finished without required exit sentinel %s", remoterun.ColabExitSentinelPrefixForRun(runID))
	}
	return map[string]any{
		"lease_id":  leaseID,
		"exit_code": exitCode,
		"output":    truncateOutput(output, 8192),
	}, nil
}

func (h *colabHandler) handleRelease(ctx context.Context, args map[string]any) (any, error) {
	b, err := h.requireBackend()
	if err != nil {
		return nil, err
	}
	leaseID := stringArg(args, "lease_id")
	if leaseID == "" {
		return nil, errors.New("lease_id is required")
	}

	claimedInLedger := false
	prevReapAttempts := 0
	if h.ledger != nil {
		if rec, exists, gErr := h.ledger.GetCloudLease(ctx, leaseID); gErr == nil && exists {
			if rec.Status == remoterun.CloudLeaseStatusReleased {
				return map[string]any{
					"ok":             true,
					"lease_id":       leaseID,
					"released":       false,
					"skipped_reason": "already_released",
				}, nil
			}
			claimed, cErr := h.ledger.ClaimCloudLeaseForReap(ctx, leaseID, h.now().UTC())
			if cErr != nil {
				return nil, fmt.Errorf("claim cloud lease %q for release failed: %w", leaseID, cErr)
			}
			if !claimed {
				return map[string]any{
					"ok":             true,
					"lease_id":       leaseID,
					"released":       false,
					"skipped_reason": "reap_in_progress",
				}, nil
			}
			claimedInLedger = true
			prevReapAttempts = rec.ReapAttempts
		}
	}

	res, err := b.ReleaseColabLease(ctx, leaseID)
	if err != nil {
		if claimedInLedger {
			_ = h.ledger.MarkCloudLeaseStatus(ctx, leaseID, remoterun.CloudLeaseStatusReapFailed, truncateOutput(strings.TrimSpace(err.Error()), 512), prevReapAttempts+1)
		}
		return nil, err
	}
	if h.ledger != nil {
		_ = h.ledger.MarkCloudLeaseStatus(ctx, leaseID, remoterun.CloudLeaseStatusReleased, "", prevReapAttempts)
	}
	return res, nil
}
