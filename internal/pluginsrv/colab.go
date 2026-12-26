package pluginsrv

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/remoterun"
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
	Backend ColabBackend
}

// NewColabServer constructs the bundled Google Colab MCP stdio server reusing local remoterun.Store.
func NewColabServer(opts ColabOptions) *Server {
	h := &colabHandler{backend: opts.Backend}
	return NewServer("graft-plugin-colab", "1.0.0", []ToolDef{
		{
			Name:        "colab_list",
			Description: "List host Google Colab CLI readiness, enrolled masked account pool slots, and active/recent GPU runtime leases (read-only).",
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
			Description: "Allocate a Google Colab GPU runtime lease (defaults to T4; expensive tiers A100/H100/G4 require confirm=true).",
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
					"account_id":    map[string]any{"type": "string", "description": "Optional specific Colab account ID."},
					"accelerator":   map[string]any{"type": "string", "description": "Accelerator tier (CPU, T4, T4 --high-mem, L4, A100, H100, G4; default T4)."},
					"fallback_gpus": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"purpose":       map[string]any{"type": "string"},
					"ttl":           map[string]any{"type": "string", "description": "Lease TTL (e.g. 1h, max 4h)."},
					"idle_ttl":      map[string]any{"type": "string", "description": "Idle timeout (e.g. 15m)."},
					"confirm":       map[string]any{"type": "boolean", "description": "Required true for A100/H100/G4 tiers."},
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
	return b.ListColab(), nil
}

func (h *colabHandler) handleApply(ctx context.Context, args map[string]any) (any, error) {
	b, err := h.requireBackend()
	if err != nil {
		return nil, err
	}
	in := remoterun.ApplyColabInput{
		AccountID:    stringArg(args, "account_id"),
		Accelerator:  stringArg(args, "accelerator"),
		FallbackGPUs: stringSliceArg(args, "fallback_gpus"),
		Purpose:      stringArg(args, "purpose"),
		TTL:          stringArg(args, "ttl"),
		IdleTTL:      stringArg(args, "idle_ttl"),
		Confirm:      boolArg(args, "confirm", false),
	}
	return b.ApplyColabLease(ctx, in)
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
	return b.ReleaseColabLease(ctx, leaseID)
}
