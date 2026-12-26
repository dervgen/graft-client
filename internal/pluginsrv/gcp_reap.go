package pluginsrv

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-common/toolspec"
)

func (h *gcpHandler) handleReap(ctx context.Context, args map[string]any) (any, error) {
	// P1-8: Keep gcp_reap strictly non-destructive stop-only so /mcp/v1 destructive gating can never be bypassed.
	if boolArg(args, "delete", false) {
		return nil, fmt.Errorf("%s: gcp_reap is strictly stop-only; use Tier C gcp_delete with confirm=true to delete a GCP instance", toolspec.ErrCodeConfirmRequired)
	}

	bin, err := h.requireGcloud()
	if err != nil {
		return nil, err
	}
	project, err := validateGCPProject(stringArg(args, "project"))
	if err != nil {
		return nil, err
	}
	instance, err := validateGCPInstance(stringArg(args, "instance"), false)
	if err != nil {
		return nil, err
	}
	zone, err := validateGCPZone(stringArg(args, "zone"), instance != "")
	if err != nil {
		return nil, err
	}
	leaseFilter := strings.ReplaceAll(strings.ToLower(stringArg(args, "lease_id")), "_", "-")
	expiredOnly := boolArg(args, "expired_only", false)
	dryRun := boolArg(args, "dry_run", true)

	var candidates []gcpInstanceRaw
	if instance != "" {
		descArgs := []string{"compute", "instances", "describe", instance, "--zone=" + zone, "--format=json"}
		if project != "" {
			descArgs = append(descArgs, "--project="+project)
		}
		out, stderr, runErr := h.runner.Run(ctx, bin, descArgs...)
		if runErr != nil {
			return nil, fmt.Errorf("gcloud compute instances describe failed: %w (%s)", runErr, truncateOutput(strings.TrimSpace(string(stderr)), 400))
		}
		var item gcpInstanceRaw
		if jErr := json.Unmarshal(out, &item); jErr != nil {
			return nil, fmt.Errorf("parse gcloud describe output: %w", jErr)
		}
		if item.Labels[remoterun.ManagedByLabelKey] != remoterun.ManagedByLabelValue {
			return nil, fmt.Errorf("permission denied: refusing to reap unmanaged GCP instance %q (missing required label %s=%s)",
				item.Name, remoterun.ManagedByLabelKey, remoterun.ManagedByLabelValue)
		}
		candidates = []gcpInstanceRaw{item}
	} else {
		listArgs := []string{"compute", "instances", "list", "--format=json"}
		if zone != "" {
			listArgs = append(listArgs, "--zones="+zone)
		}
		if project != "" {
			listArgs = append(listArgs, "--project="+project)
		}
		out, stderr, runErr := h.runner.Run(ctx, bin, listArgs...)
		if runErr != nil {
			return nil, fmt.Errorf("gcloud compute instances list failed: %w (%s)", runErr, truncateOutput(strings.TrimSpace(string(stderr)), 400))
		}
		var all []gcpInstanceRaw
		if jErr := json.Unmarshal(out, &all); jErr != nil {
			return nil, fmt.Errorf("parse gcloud list output: %w", jErr)
		}
		nowUnix := h.now().UTC().Unix()
		for _, it := range all {
			if it.Labels[remoterun.ManagedByLabelKey] != remoterun.ManagedByLabelValue {
				continue
			}
			if leaseFilter != "" && strings.ToLower(it.Labels["graft-lease"]) != leaseFilter {
				continue
			}
			if expiredOnly {
				ttlEpoch, parseErr := strconv.ParseInt(strings.TrimSpace(it.Labels["graft-ttl"]), 10, 64)
				if parseErr != nil || ttlEpoch > nowUnix {
					continue
				}
			}
			candidates = append(candidates, it)
		}
	}

	const verb = "stop"
	results := make([]map[string]any, 0, len(candidates))
	for _, it := range candidates {
		itZone := path.Base(it.Zone)
		if itZone == "" || itZone == "." {
			itZone = zone
		}
		cmdArgs := []string{"compute", "instances", verb, it.Name, "--zone=" + itZone, "--quiet"}
		if project != "" {
			cmdArgs = append(cmdArgs, "--project="+project)
		}
		lid := strings.ReplaceAll(it.Labels["graft-lease"], "-", "_")
		entry := map[string]any{
			"instance": it.Name,
			"zone":     itZone,
			"action":   verb,
			"lease_id": lid,
			"preview":  "gcloud " + strings.Join(cmdArgs, " "),
		}
		if dryRun {
			entry["dry_run"] = true
			results = append(results, entry)
			continue
		}

		// P0-5: Coordinate via atomic SQL CAS when the lease is tracked in local SQLite ledger.
		claimedInLedger := false
		prevReapAttempts := 0
		if h.ledger != nil && lid != "" {
			if rec, exists, gErr := h.ledger.GetCloudLease(ctx, lid); gErr == nil && exists {
				if rec.Status == remoterun.CloudLeaseStatusReleased {
					entry["dry_run"] = false
					entry["reaped"] = false
					entry["skipped_reason"] = "already_released"
					results = append(results, entry)
					continue
				}
				claimed, cErr := h.ledger.ClaimCloudLeaseForReap(ctx, lid, h.now().UTC())
				if cErr != nil {
					entry["dry_run"] = false
					entry["reaped"] = false
					entry["skipped_reason"] = "ledger_claim_error"
					results = append(results, entry)
					continue
				}
				if !claimed {
					entry["dry_run"] = false
					entry["reaped"] = false
					entry["skipped_reason"] = "reap_in_progress"
					results = append(results, entry)
					continue
				}
				claimedInLedger = true
				prevReapAttempts = rec.ReapAttempts
			}
		}

		_, stderr, runErr := h.runner.Run(ctx, bin, cmdArgs...)
		if runErr != nil {
			if claimedInLedger {
				_ = h.ledger.MarkCloudLeaseStatus(ctx, lid, remoterun.CloudLeaseStatusReapFailed, truncateOutput(strings.TrimSpace(runErr.Error()), 512), prevReapAttempts+1)
			}
			return nil, fmt.Errorf("gcloud compute instances %s %q failed: %w (%s)", verb, it.Name, runErr, truncateOutput(strings.TrimSpace(string(stderr)), 400))
		}
		entry["dry_run"] = false
		entry["reaped"] = true
		if h.ledger != nil && lid != "" {
			_ = h.ledger.MarkCloudLeaseStatus(ctx, lid, remoterun.CloudLeaseStatusReleased, "", prevReapAttempts)
		}
		results = append(results, entry)
	}

	return map[string]any{
		"ok":      true,
		"dry_run": dryRun,
		"action":  verb,
		"count":   len(results),
		"targets": results,
	}, nil
}
